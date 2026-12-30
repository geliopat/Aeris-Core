//! The lazy TCP Fast Open stream (C7 tfo consumption — срез 12-40d).
//!
//! # Parity target
//!
//! mihomo `component/dialer/tfo.go` (`tfoConn` @ `08d83ec08c84`
//! checkout): the reference defers the ACTUAL dial to the first
//! `Write` — the written bytes ride the `ConnectEx` early-data slot
//! (`tfo.go:47-59`: `Conn == nil` → `Dial(b)` → the write is satisfied
//! by the early data itself, `return len(b), nil`). The crate boundary
//! sequence (socket → nodelay → TFO → wildcard bind → ConnectEx →
//! completion grid) rides [`aeris_winsock::dial_tfo`] (the safe
//! winsock facade — this crate keeps its `#![forbid(unsafe_code)]`
//! guarantee).
//!
//! # Semantics (tfoConn matrix)
//!
//! - **First non-empty `Write`** arms the deferred dial: the written
//!   bytes become the early data; the write is satisfied by the dial
//!   itself (NO re-write — `tfo.go:52-56`).
//! - **EMPTY `Write`** rides the plain dial path (the reference gate
//!   `tfo.go:179-181`: `len(b) == 0` dials without TFO) and returns 0.
//! - **`Read` before the dial** does NOT trigger it (the reference
//!   waits on the `dialed` channel — only a write drives); it stalls
//!   until the deadline and then surfaces `UnexpectedEof` (the
//!   reference `ctx.Done()` shape — `tfo.go:37-42`). A timer wakes the
//!   reader AT the deadline (the reference context timer parity —
//!   without it a read-first caller would sleep waker-less).
//! - **Dial failure PROPAGATES** on the write side (`Fallback=false`
//!   parity — `component/dialer/tfo.go:130`); the reference keeps
//!   `Conn == nil` and the NEXT write retries (`tfo.go:51-56`) — this
//!   wrapper mirrors the retry (the deadline still bounds it).
//! - **`Close`/shutdown before the dial** does NOT dial
//!   (`tfo.go:61-68`: `Conn == nil` → nil). The blocking dial task is
//!   NOT cancellable (`spawn_blocking` discipline): an armed-but-
//!   undropped task ends within its deadline and the socket closes
//!   with it (the bounded boundary — documented, no leak).
//! - **Writes/reads after close** fail `BrokenPipe` (the reference
//!   `io.ErrClosedPipe` shape).
//!
//! # Deadline
//!
//! The reference TFO context is FRESH from `context.Background()`
//! with `DefaultTCPTimeout` (5s) AT WRAPPER CREATION
//! (`tfo.go:129`) — the caller's dial context does NOT feed it. The
//! deadline bounds the deferred connect grid AND the read-before-dial
//! wait.
//!
//! # Concurrency boundary
//!
//! The reference is single-goroutine (a Go `Write` blocks until the
//! dial completes — no interleaving). A write polled WHILE the dial is
//! pending stalls (the `AsyncWrite` retry discipline: the caller
//! re-polls the SAME buffer after the waker); interleaved writes with
//! DIFFERENT buffers are outside the contract (documented deviation
//! surface — the protocol stacks above write sequentially).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

/// The reference TFO connect budget (mihomo `component/dialer/tfo.go:129`
/// — `DefaultTCPTimeout` = 5s, fresh from wrapper creation).
const TFO_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The deferred-dial state machine.
struct LazyDial {
    /// The running blocking task (None once it completed).
    handle: Option<JoinHandle<io::Result<std::net::TcpStream>>>,
    /// The cached terminal result (set once the task completes; the
    /// handle is polled EXACTLY once — the post-completion re-poll
    /// semantics are not relied upon). The std stream rides until the
    /// adoption (`from_std` — the runtime-context discipline).
    result: Option<io::Result<std::net::TcpStream>>,
}

/// A lazily-dialed TCP stream: the actual connect happens on the first
/// non-empty `Write` (the written bytes ride the `ConnectEx` early
/// data — the [`LazyTfoStream` parity matrix lives at the module
/// docs).
///
/// Produced by [`crate::Transport::connect_tcp_tfo`] (transport sites)
/// and by the node dial helper (the direct REALITY compositions). The
/// host gate (`aeris_winsock::supports_tfo()` — mihomo `DisableTFO`)
/// is owned by the CONSUMERS: below 1607 they never arm the wrapper
/// (the silent no-op decision, C7).
pub struct LazyTfoStream {
    addr: SocketAddr,
    if_index: Option<u32>,
    deadline: Instant,
    /// The deferred dial (None until the first write arms it; reset
    /// on failure — the retry parity).
    dial: Option<LazyDial>,
    /// The established tokio stream (None until the dial completes).
    stream: Option<TcpStream>,
    /// The close flag (the reference `closed` — post-close I/O fails).
    closed: bool,
    /// The deadline timer for the read-before-dial wait (armed on
    /// demand — the reference context-timer parity; `Sleep` is
    /// `!Unpin`, so it rides a pinned box).
    deadline_wake: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl LazyTfoStream {
    /// Wrap the lazy dial parameters. The deadline bounds the deferred
    /// connect grid and the read-before-dial wait (the reference
    /// context shape — `tfo.go:129`); the callers own its computation.
    #[must_use]
    pub fn new(addr: SocketAddr, if_index: Option<u32>, deadline: Instant) -> Self {
        LazyTfoStream {
            addr,
            if_index,
            deadline,
            dial: None,
            stream: None,
            closed: false,
            deadline_wake: None,
        }
    }

    /// The parity connect budget (5s — `DefaultTCPTimeout`).
    #[must_use]
    pub const fn timeout() -> std::time::Duration {
        TFO_DIAL_TIMEOUT
    }

    /// The peer address (the dial target — known upfront; the
    /// reference returns an empty `TCPAddr` before the dial,
    /// `tfo.go:77-82` — this shape is strictly more honest).
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The local address of the ESTABLISHED socket (`None` until the
    /// deferred dial completes — the reference empty-addr shape).
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.as_ref()?.local_addr().ok()
    }

    /// Drive the deferred dial to its terminal state (the cached
    /// result resolves; the running task is polled exactly once per
    /// call chain). On success the stream is adopted and stored; on
    /// failure the dial state resets (the write-side retry parity).
    fn drive_dial(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some(dial) = self.dial.as_mut() else {
                return Poll::Ready(Err(io::Error::other("the lazy tfo dial is not armed")));
            };
            if let Some(result) = dial.result.take() {
                // Terminal: resolve the adoption exactly once.
                self.dial = None;
                self.deadline_wake = None;
                return Poll::Ready(match result {
                    Ok(std_stream) => match TcpStream::from_std(std_stream) {
                        Ok(stream) => {
                            self.stream = Some(stream);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(error),
                });
            }
            // JoinHandle — Unpin Future; poll ровно ОДИН раз (кэш
            // результата — пост-комплит ре-полл не опирается).
            let handle = dial
                .handle
                .as_mut()
                .expect("состояние диала: handle до result");
            match Pin::new(handle).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(std_result)) => {
                    dial.handle = None;
                    dial.result = Some(std_result);
                }
                Poll::Ready(Err(_join_error)) => {
                    // The task panicked or was aborted — the defensive
                    // shape (the dial sequence has no unwraps).
                    dial.handle = None;
                    dial.result = Some(Err(io::Error::other("the lazy tfo dial task failed")));
                }
            }
            // The next iteration resolves the cached result.
        }
    }

    /// Arm the deferred dial with the triggering write's bytes (the
    /// early-data copy — the task frame is `'static`).
    fn arm_dial(&mut self, early: &[u8]) {
        let addr = self.addr;
        let if_index = self.if_index;
        let deadline = self.deadline;
        let early = early.to_vec();
        // nodelay=true: tfo-go ставит TCP_NODELAY безусловно на
        // TFO-пути (`tfo_windows.go:76-79`); пустая early-data едет
        // обычным диалом БЕЗ nodelay (`tfo.go:179-181` — гейт внутри
        // `dial_tfo_sequence`).
        let handle = tokio::task::spawn_blocking(move || {
            aeris_winsock::dial_tfo(addr, &early, if_index, true, deadline)
        });
        self.dial = Some(LazyDial {
            handle: Some(handle),
            result: None,
        });
    }

    /// The closed-stream error shape (the reference `io.ErrClosedPipe`).
    fn closed_error() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "the lazy tfo stream is closed")
    }

    /// The read-before-dial wait: the deadline gate + the timer wake
    /// (the reference `ctx.Done()` parity — `tfo.go:37-42`).
    fn wait_for_dial(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if Instant::now() >= self.deadline {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the lazy tfo dial deadline expired before the first write",
            )));
        }
        // The timer value is computed OUTSIDE the closure (the
        // `get_or_insert_with` borrow shape).
        let deadline = tokio::time::Instant::from_std(self.deadline);
        let sleep = self
            .deadline_wake
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        match sleep.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the lazy tfo dial deadline expired before the first write",
            ))),
        }
    }
}

impl AsyncRead for LazyTfoStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(LazyTfoStream::closed_error()));
        }
        if let Some(stream) = this.stream.as_mut() {
            return Pin::new(stream).poll_read(cx, buf);
        }
        // Ленивая ветвь: чтение НЕ запускает диал (паритет tfoConn —
        // диал триггерит WRITE; чтение ждёт дедлайн).
        if this.dial.is_some() {
            match this.drive_dial(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let stream = this.stream.as_mut().expect("drive_dial установил стрим");
            return Pin::new(stream).poll_read(cx, buf);
        }
        this.wait_for_dial(cx)
    }
}

impl AsyncWrite for LazyTfoStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(LazyTfoStream::closed_error()));
        }
        if let Some(stream) = this.stream.as_mut() {
            return Pin::new(stream).poll_write(cx, buf);
        }
        // ПЕРВЫЙ Write триггерит диал (паритет tfoConn:51-56): байты
        // становятся early-данными ConnectEx.
        if Instant::now() >= this.deadline {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the lazy tfo dial deadline expired",
            )));
        }
        if this.dial.is_none() {
            this.arm_dial(buf);
        }
        match this.drive_dial(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                // Паритет tfoConn:52-56 — ранние данные УЖЕ на проводе
                // (доставка буфера — контракт стекa целевой матрицы,
                // граница счётчика — `aeris_winsock::connect_ex`):
                // Write УДОВЛЕТВОРЯЕТСЯ самим диалом (повторной записи
                // НЕТ; пустая форма — обычный диал, 0 байт).
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(LazyTfoStream::closed_error()));
        }
        if let Some(stream) = this.stream.as_mut() {
            return Pin::new(stream).poll_flush(cx);
        }
        if this.dial.is_some() {
            // Write-триггерный диал ещё в полёте — flush ждёт его
            // (байты уходят через early-данные).
            return this.drive_dial(cx);
        }
        // Ни диала, ни стрима: писать было нечего — flush — no-op.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closed = true;
        if let Some(stream) = this.stream.as_mut() {
            return Pin::new(stream).poll_shutdown(cx);
        }
        // Паритет tfoConn.Close:61-68 — диал НЕ запускается; arma-но-
        // незавершённая задача доживает дедлайн и выбрасывает сокет
        // (spawn_blocking не отменяем — документированная граница).
        this.dial = None;
        Poll::Ready(Ok(()))
    }
}

// All fields are owned values and Unpin futures — Unpin by construction;
// the explicit impl documents the intent (the `RealityStream` precedent).
impl Unpin for LazyTfoStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Лупбэк-порт (эфемерный; тесты не пересекаются).
    fn loopback_port() -> u16 {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(0);
        47_000 + NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// Тестовый сервер: читает ранний чанк, эхо-отвечает, ждёт
    /// обычный трафик клиента до закрытия (иначе RST на записи —
    /// гонка закрытия, не дефект обёртки).
    fn echo_server(listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 64];
            let read = conn.read(&mut buffer).await.expect("read");
            let early = buffer[..read].to_vec();
            conn.write_all(b"echo").await.expect("echo");
            let mut tail = [0u8; 16];
            let _ = conn.read(&mut tail).await;
            early
        })
    }

    /// Первый непустой Write триггерит отложенный диал: ранние данные
    /// доходят до пира, Write УДОВЛЕТВОРЯЕТСЯ диалом (паритет tfoConn),
    /// обычный трафик едет поверх установленного соединения.
    #[tokio::test]
    async fn first_write_dials_with_early_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = echo_server(listener);
        let mut stream = LazyTfoStream::new(addr, None, Instant::now() + TFO_DIAL_TIMEOUT);
        // ДIAL ЕЩЁ НЕ ЗАПУЩЕН: стрим создаётся, соединения нет.
        assert_eq!(stream.peer_addr(), addr);
        assert_eq!(stream.write(b"early-bytes").await.expect("write"), 11);
        // Паритет tfoConn:52-56 — запись УДОВЛЕТВОРЕНА диалом; эхо-
        // сервер уже получил ранние данные.
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"echo");
        stream.write_all(b"ping").await.expect("write2");
        let received = server.await.expect("server");
        assert_eq!(received, b"early-bytes");
    }

    /// Пустой Write едет ОБЫЧНЫМ диалом (гейт эталона `tfo.go:179-181`)
    /// и возвращается как 0.
    #[tokio::test]
    async fn empty_write_rides_the_plain_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 16];
            let read = conn.read(&mut buffer).await.expect("read");
            conn.write_all(&buffer[..read]).await.expect("echo");
        });
        let mut stream = LazyTfoStream::new(addr, None, Instant::now() + TFO_DIAL_TIMEOUT);
        assert_eq!(stream.write(b"").await.expect("empty write"), 0);
        stream.write_all(b"plain").await.expect("write");
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"plain");
        server.await.expect("server");
    }

    /// Чтение ДО диала не запускает его и ждёт дедлайн (паритет
    /// tfoConn ctx.Done → ErrUnexpectedEOF — форма UnexpectedEof).
    #[tokio::test]
    async fn read_before_dial_waits_for_the_deadline() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut stream = LazyTfoStream::new(addr, None, Instant::now());
        let mut buffer = [0u8; 8];
        let error = stream.read(&mut buffer).await.expect_err("дедлайн истёк");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// Отказ диала ПРОПАГИРУЕТ на записи (Fallback=false паритет);
    /// состояние сбрасывается — следующий Write ретраит (паритет
    /// tfoConn: Conn остаётся nil после отказа).
    #[tokio::test]
    async fn dial_failure_propagates_and_retries() {
        let port = loopback_port();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener); // порт отказывает
        let mut stream = LazyTfoStream::new(addr, None, Instant::now() + TFO_DIAL_TIMEOUT);
        let first = stream.write(b"x").await.expect_err("отказ пропагирует");
        // Форма отказа: ошибка ФАЗЫ ДИАЛА (сетка завершения заворачивает
        // сокст-ошибку в сообщение) — НЕ состояние машинки.
        assert!(
            first.to_string().contains("failed") || first.raw_os_error().is_some(),
            "отказ диала должен нести фазу диала: {first}"
        );
        // Retry-паритет: второй Write снова запускает диал (дедлайн
        // не истёк) — и снова получает отказ (порт тот же).
        let second = stream.write(b"x").await.expect_err("retry отказывает");
        assert!(
            !second.to_string().contains("not armed"),
            "состояние диала сбрасывается для ретрая: {second}"
        );
    }

    /// Shutdown ДО диала не запускает его (паритет tfoConn.Close:61-68);
    /// последующая запись — BrokenPipe.
    #[tokio::test]
    async fn shutdown_before_dial_does_not_dial() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut stream = LazyTfoStream::new(addr, None, Instant::now() + TFO_DIAL_TIMEOUT);
        stream.shutdown().await.expect("shutdown");
        let error = stream.write(b"x").await.expect_err("запись после закрытия");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Дедлайн записи: истёкший дедлайн отклоняет Write WITHOUT диала
    /// (паритет истёкшего ctx эталона — мгновенный отказ).
    #[tokio::test]
    async fn expired_deadline_rejects_the_write() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut stream = LazyTfoStream::new(addr, None, Instant::now());
        let error = stream.write(b"x").await.expect_err("дедлайн истёк");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
