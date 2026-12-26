//! Интеграционные тесты PING-keepalive (парити A10: mihomo
//! `gun.Config.PingInterval` → `SendPingTimeout` / `PingTimeout`).
//!
//! Wire-доказательства на лупбэке: h2-сервер-фикстура с фрейм-тэпом
//! (счётчик PING-фреймов — тип 6 — на пути чтения сервера) + безмолвный
//! пир (duplex, ручные SETTINGS, PONG не отправляется → дедлайн
//! [`PING_TIMEOUT_SECS`] → [`Error::PingTimeout`]).
//!
//! Машина состояния каденции/дедлайна на синтетических часах —
//! юнит-тесты крейта (`ping_keepalive_decide_vectors` в `src/lib.rs`).
//! Live-интероп против реального Xray grpc-go (серверный
//! `EnforcementPolicy.MinTime` = 5 мин) —
//! `aeris-connect/tests/grpc_ping_interop.rs`.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aeris_gun::{Error, GunConfig, gun_connect};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Фрейм-тэп: счётчик PING-фреймов на пути чтения
// ---------------------------------------------------------------------------

/// Обёртка-счётчик на стороне сервера: разбирает h2-фреймы на пути
/// чтения и считает PING (тип 6, флаги 0 — PING клиент→сервер;
/// PONG-фреймы сервер не получает). Байты проброшены вызывающему
/// без изменений (прозрачный тэп).
struct PingTap<S> {
    inner: S,
    /// Хвост неполного фрейма (фрейм может стыковаться с границей
    /// `poll_read`).
    carry: Vec<u8>,
    /// 24-байтный префикс h2 пропущен (первое чтение).
    preface_done: bool,
    pings: Arc<AtomicUsize>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PingTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let remaining = buf.remaining();
        if remaining == 0 {
            return Poll::Ready(Ok(()));
        }
        let cap = remaining.min(16 * 1024);
        let mut temp = vec![0u8; cap];
        let n = {
            let mut tb = ReadBuf::new(&mut temp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut tb) {
                Poll::Ready(Ok(())) => tb.filled().len(),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        };
        if n == 0 {
            return Poll::Ready(Ok(())); // EOF.
        }
        // Проброс: байты вызывающему как есть.
        buf.put_slice(&temp[..n]);
        // Обход фреймов на (carry + свежие байты).
        self.carry.extend_from_slice(&temp[..n]);
        if !self.preface_done {
            if self.carry.len() < 24 {
                return Poll::Ready(Ok(()));
            }
            self.carry.drain(..24);
            self.preface_done = true;
        }
        loop {
            if self.carry.len() < 9 {
                break;
            }
            let len = (self.carry[0] as usize) << 16
                | (self.carry[1] as usize) << 8
                | self.carry[2] as usize;
            if self.carry.len() < 9 + len {
                break;
            }
            if self.carry[3] == 0x06 && self.carry[4] == 0x00 {
                self.pings.fetch_add(1, Ordering::Relaxed);
            }
            self.carry.drain(..9 + len);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PingTap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Тестовые дубли GUN-фрейминга (прецедент gun_stream.rs: зеркала приватных
// функций крейта для серверной стороны фикстур)
// ---------------------------------------------------------------------------

/// Разбор GUN-чанка из накопленных байт; `(тело, consumed)` либо
/// `None` при нехватке данных.
fn parse_hunk(raw: &[u8]) -> Option<(Vec<u8>, usize)> {
    if raw.len() < 6 {
        return None;
    }
    assert_eq!(raw[0], 0x00, "compressed flag");
    assert_eq!(raw[5], 0x0A, "protobuf tag");
    let declared = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    let mut body_len = 0usize;
    let mut var_len = 0usize;
    let mut shift = 0u32;
    for (i, &byte) in raw[6..].iter().enumerate() {
        body_len |= ((byte & 0x7F) as usize) << shift;
        var_len = i + 1;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if var_len == 0 {
        return None; // uvarint неполон.
    }
    let total = 6 + var_len + body_len;
    if raw.len() < total {
        return None;
    }
    assert_eq!(declared, 1 + var_len + body_len, "declared length");
    Some((raw[6 + var_len..total].to_vec(), total))
}

/// Кодировка GUN-чанка (зеркало крейтового `encode_hunk`).
fn encode_hunk(data: &[u8]) -> Vec<u8> {
    let mut var_len = 1usize;
    let mut v = data.len();
    while v >= 0x80 {
        v >>= 7;
        var_len += 1;
    }
    let declared = 1 + var_len + data.len();
    let mut frame = vec![0x00];
    frame.extend_from_slice(&(declared as u32).to_be_bytes());
    frame.push(0x0A);
    let mut v = data.len();
    while v >= 0x80 {
        frame.push((v as u8) | 0x80);
        v >>= 7;
    }
    frame.push(v as u8);
    frame.extend_from_slice(data);
    frame
}

// ---------------------------------------------------------------------------
// Фикстура: h2 echo-сервер + фрейм-тэп
// ---------------------------------------------------------------------------

/// Запустить h2 echo-сервер-фикстуру с фрейм-тэпом; вернуть (адрес,
/// хендл сервера, счётчик PING).
async fn spawn_echo_fixture() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<usize>,
    Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pings = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&pings);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(PingTap {
            inner: stream,
            carry: Vec::new(),
            preface_done: false,
            pings: counter,
        })
        .await
        .unwrap();
        let Some(Ok((request, mut respond))) = connection.accept().await else {
            return 0;
        };
        let response = http::Response::builder().status(200u16).body(()).unwrap();
        let mut send_stream = match respond.send_response(response, false) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let mut recv_stream = request.into_body();
        let mut raw: Vec<u8> = Vec::new();
        let mut chunks = 0usize;
        // Эхо-цикл: инлайн-драйв соединения через `accept()` (ветка
        // select) — паритет фикстуры gun_stream.rs.
        loop {
            tokio::select! {
                d = recv_stream.data() => {
                    match d {
                        Some(Ok(chunk)) => {
                            let len = chunk.len();
                            raw.extend_from_slice(&chunk);
                            let _ = recv_stream.flow_control().release_capacity(len);
                            while let Some((body, consumed)) = parse_hunk(&raw) {
                                raw.drain(..consumed);
                                chunks += 1;
                                let out = encode_hunk(&body);
                                if send_stream.send_data(Bytes::from(out), false).is_err() {
                                    return chunks;
                                }
                            }
                        }
                        Some(Err(_)) => break,
                        None => {
                            // Полу-закрытие клиента: EOS ответа.
                            let _ = send_stream.send_data(Bytes::new(), true);
                            break;
                        }
                    }
                }
                a = connection.accept() => {
                    if a.is_none() {
                        break;
                    }
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while connection.accept().await.is_some() {}
        })
        .await;
        chunks
    });
    (addr, server, pings)
}

fn config(interval_secs: u32) -> GunConfig {
    GunConfig {
        host: "example.invalid".to_owned(),
        ping_interval_secs: interval_secs,
        ..Default::default()
    }
}

/// Драйвить соединение холостыми чтениями (pending read — паритет
/// рантайма событийного цикла): каждая истёкшая источность
/// ре-поллит `stream.read` → `drive_connection` → такт keepalive.
async fn idle_drive<S>(stream: &mut S, total: Duration)
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + total;
    let mut buf = [0u8; 1];
    while tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(Duration::from_millis(100), stream.read(&mut buf)).await;
    }
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn gun_ping_idle_emits_and_pong_cycle() {
    // Интервал 1 с: PING на read-idle ~1 с/~2 с/~3 с в 4-секонном окне;
    // сервер авто-PONG-ает; клиент обрабатывает PONG → отсчёт
    // сбрасывается → повторная отправка (полный цикл, паритет
    // readIdleTimeout/healthCheck форка).
    let (addr, server, pings) = spawn_echo_fixture().await;
    let mut stream = gun_connect(TcpStream::connect(addr).await.unwrap(), &config(1))
        .await
        .unwrap();

    // Раунд 1 (установка туннеля; принятый DATA → сброс read-idle).
    stream.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"hello");

    // Простой с драйвом соединения ~4 с.
    idle_drive(&mut stream, Duration::from_secs(4)).await;
    assert!(
        pings.load(Ordering::Relaxed) >= 2,
        "PING не отправлены на read-idle (счётчик: {})",
        pings.load(Ordering::Relaxed)
    );

    // Раунд 2: туннель жив (PONG обработан, дедлайн снят, соединение
    // не потеряно).
    stream.write_all(b"world").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"world");

    stream.shutdown().await.unwrap();
    drop(stream); // FIN — серверный хвост завершится.
    let chunks = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunks, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn gun_ping_disabled_emits_nothing() {
    // `ping_interval_secs = 0` (дефолт): выключен — ни одного PING на
    // проводе за 2.5 с простоя (паритет: `SendPingTimeout = 0` →
    // healthCheck не выполняется, gun.go:310).
    let (addr, server, pings) = spawn_echo_fixture().await;
    let mut stream = gun_connect(TcpStream::connect(addr).await.unwrap(), &config(0))
        .await
        .unwrap();
    stream.write_all(b"x").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"x");

    idle_drive(&mut stream, Duration::from_millis(2500)).await;
    assert_eq!(
        pings.load(Ordering::Relaxed),
        0,
        "PING при выключенном keepalive"
    );

    stream.write_all(b"y").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"y");

    stream.shutdown().await.unwrap();
    drop(stream);
    let chunks = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunks, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn gun_ping_dead_peer_timeout() {
    // Мёртвый пир: ручной h2-эндпоинт на duplex — отвечает SETTINGS и
    // дальше БЕЗМОЛВЕН (PONG не отправляет). Клиент: PING на read-idle
    // ~1 с → дедлайн [`aeris_gun::PING_TIMEOUT_SECS`] (15 с, паритет
    // `PingTimeout` форка) → на следующем драйве
    // [`Error::PingTimeout`] (паритет `closeForLostPing`: "http2:
    // client connection lost").
    let (client_side, peer_side) = tokio::io::duplex(1 << 16);
    let peer_pings = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&peer_pings);
    let peer = tokio::spawn(async move {
        let mut peer = peer_side;
        let mut buf = [0u8; 4096];
        let mut carry: Vec<u8> = Vec::new();
        let mut settings_sent = false;
        let mut preface_done = false;
        loop {
            let n = match tokio::time::timeout(Duration::from_secs(40), peer.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => break,
            };
            if n == 0 {
                break;
            }
            carry.extend_from_slice(&buf[..n]);
            if !preface_done {
                if carry.len() < 24 {
                    continue;
                }
                carry.drain(..24);
                preface_done = true;
            }
            // Разбор фреймов (длина/тип — по заголовку 9 байт).
            loop {
                if carry.len() < 9 {
                    break;
                }
                let len = (carry[0] as usize) << 16 | (carry[1] as usize) << 8 | carry[2] as usize;
                if carry.len() < 9 + len {
                    break;
                }
                let ftype = carry[3];
                if ftype == 0x04 && !settings_sent {
                    // SETTINGS: отвечаем пустым (иначе хендшейк клиента
                    // не завершится).
                    let _ = peer.write_all(&[0x00, 0x00, 0x00, 0x04, 0x00]).await;
                    settings_sent = true;
                } else if ftype == 0x06 {
                    // PING: считаем; БЕЗМОЛВНЫ — PONG не отправляем.
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                carry.drain(..9 + len);
            }
        }
        counter.load(Ordering::Relaxed)
    });

    let mut stream = gun_connect(client_side, &config(1)).await.unwrap();
    // Драйв-цикл холостыми чтениями: PING уходит на ~1 с простоя;
    // дедлайн 15 с; детект на следующем драйве (шаг ≤ 0.3 с).
    let mut buf = [0u8; 16];
    let start = tokio::time::Instant::now();
    let deadline_err = loop {
        match tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
            Err(_) => {
                // Таймаут истёк — туннель всё ещё жив; продолжай драйв.
                if start.elapsed() > Duration::from_secs(30) {
                    panic!("PingTimeout не наступил за 30 с");
                }
                continue;
            }
            Ok(Err(err)) => break err,
            Ok(Ok(n)) => panic!("неожиданный результат чтения: {n} байт"),
        }
    };
    let gun_err = deadline_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .expect("gun error payload");
    assert!(
        matches!(gun_err, Error::PingTimeout),
        "ожидался PingTimeout, получено: {gun_err:?}"
    );

    drop(stream); // duplex закрыт — пир завершится.
    let peer_count = tokio::time::timeout(Duration::from_secs(5), peer)
        .await
        .unwrap()
        .unwrap();
    assert!(
        peer_count >= 1,
        "PING не вышел на провод (счётчик пира: {peer_count})"
    );
}
