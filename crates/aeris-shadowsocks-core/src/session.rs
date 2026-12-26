//! TCP-сессия классического Shadowsocks ([`TcpSession`]) — паритет
//! sing-shadowsocks2 `clientConn` (`shadowaead/method.go:161-294` +
//! `shadowstream/method.go:148-229`) и Xray `WriteTCPRequest`/
//! `ReadTCPResponse` (`proxy/shadowsocks/protocol.go:133-205`),
//! прочитанных полностью построчно 26.12.
//!
//! # Семантика (тройной паритет)
//!
//! * **Write-направление**: ПЕРВОЕ write-направление =
//!   `соль/IV(случайная) ‖ шифр(addr ‖ данные)` — addr-прелюдия
//!   (SOCKS5-стиль [`Addr`]/[`AddrPort`]) входит в ШИФРОВАННУЮ
//!   область ПЕРВЫМ (паритет `writeRequest`: соль → KDF →
//!   `WriteAddrPort` → payload через shadowio.Writer; Xray
//!   `WriteTCPRequest`: IV → `w.WriteMultiBuffer(addr)`).
//!   Последующие записи — чистое продолжение потока (паритет
//!   `clientConn.Write` ветка `writeStream != nil`).
//! * **Read-направление**: `соль/IV` с wire → чистый поток БЕЗ addr
//!   (паритет `readResponse`/`ReadTCPResponse`: сервер адрес НЕ
//!   эхоирует — addr только client→server).
//! * [`SsStream`] выполняет весь фрейминг (соль/IV, чанки ≤ 0x3FFF,
//!   XOR-поток, nonce-цепочки) — [`TcpSession`] добавляет только
//!   addr-прелюдию записи.
//!
//! # Инициализация (D-36 фиксация)
//!
//! Референс `DialConn` отправляет заголовок (соль/IV + addr) СРАЗУ
//! при dial-е (`writeRequest(nil)` / `Write(nil)`). Aeris: ленивая
//! прелюдия — [`TcpSession::init`] (явный вызов, паритет DialConn)
//! ИЛИ первое [`tokio::io::AsyncWriteExt::write`] (запасной путь).
//! Wire-эквивалентно на любой реальной сессии: сервер блокируется на
//! чтении addr до первой записи клиента; различие — только тайминг
//! байтов заголовка (документировано).
//!
//! # Границы
//!
//! * `DUMMY` — [`Error::CipherNotSupported`] (внутренний passthrough
//!   без addr-семантики сессий — модуль-док lib.rs).
//! * Транспортно-агностично: [`tokio::io::AsyncRead`] +
//!   [`tokio::io::AsyncWrite`] (прецедент ss2022 TcpSession).

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::addr::AddrPort;
use crate::{Cipher, Error, Method, Rng, SsStream};

/// TCP-сессия классического Shadowsocks: addr-прелюдия записи
/// поверх [`SsStream`] (чтение — чистый поток).
pub struct TcpSession<S, R = crate::OsRng> {
    inner: SsStream<S, R>,
    dest: AddrPort,
    /// Прелюдия уже отправлена (init() или первое write).
    write_preamble_done: bool,
    /// Stage-буфер прелюдии/частичной записи (не отправленные
    /// байты — паритет дисциплины SsStream::frame_buf).
    stage: Vec<u8>,
    stage_pos: usize,
}

impl<S, R> std::fmt::Debug for TcpSession<S, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ключ редуцирован внутри Cipher (§2); stage — открытый
        // текст сессии (не surface'ится).
        f.debug_struct("TcpSession")
            .field("dest", &self.dest)
            .field("preamble_done", &self.write_preamble_done)
            .finish()
    }
}

impl<S, R> TcpSession<S, R> {
    /// Новая сессия (прелюдия — ленивая: [`TcpSession::init`] или
    /// первое [`tokio::io::AsyncWriteExt::write`]).
    ///
    /// # Errors
    /// [`Error::CipherNotSupported`] — `DUMMY` (без addr-семантики
    /// сессий).
    pub fn new(cipher: Cipher, rng: R, inner: S, dest: AddrPort) -> Result<Self, Error> {
        if matches!(cipher.method(), Method::Dummy) {
            return Err(Error::CipherNotSupported(
                "DUMMY has no session addr semantics".to_owned(),
            ));
        }
        Ok(Self {
            inner: SsStream::new(cipher, rng, inner),
            dest,
            write_preamble_done: false,
            stage: Vec::new(),
            stage_pos: 0,
        })
    }

    /// Целевой адрес сессии (диагностика).
    #[must_use]
    pub fn dest(&self) -> &AddrPort {
        &self.dest
    }

    /// Отправить addr-прелюдию СРАЗУ (паритет `DialConn`:
    /// `writeRequest(nil)` — заголовок при dial-е). Идемпотентна.
    ///
    /// # Errors
    /// Транспортные ошибки внутреннего стрима.
    pub async fn init(&mut self) -> Result<(), Error>
    where
        S: AsyncWrite + Unpin,
        R: Rng + Unpin,
    {
        if self.write_preamble_done {
            return Ok(());
        }
        let preamble = self.dest.encode()?;
        tokio::io::AsyncWriteExt::write_all(&mut self.inner, &preamble)
            .await
            .map_err(Error::Io)?;
        self.write_preamble_done = true;
        Ok(())
    }
}

impl<S, R> AsyncWrite for TcpSession<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 1. Stage прелюдии при ПЕРВОМ write (ленивый путь: если
        //    init() не вызывался — addr ‖ buf одним фрейминг-юнитом).
        if !this.write_preamble_done {
            let mut stage = Vec::with_capacity(this.dest.len() + buf.len());
            if let Err(e) = this.dest.write_to(&mut stage) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, e)));
            }
            stage.extend_from_slice(buf);
            this.stage = stage;
            this.stage_pos = 0;
            this.write_preamble_done = true;
        } else if this.stage_pos < this.stage.len() {
            // Неотправленный остаток — продолжение того же вызова
            // (ретрай-контракт AsyncWrite: тот же buf).
        } else {
            // Прелюдия отправлена: stage — буфер ТЕКУЩЕГО вызова.
            this.stage.clear();
            this.stage.extend_from_slice(buf);
            this.stage_pos = 0;
        }
        // 2. Выталкивание stage во внутренний стрим.
        loop {
            if this.stage_pos >= this.stage.len() {
                // Полный выталкивание: вызывающему — длина ЕГО буфера
                // (прелюдия — внутренняя деталь протокола).
                return Poll::Ready(Ok(buf.len()));
            }
            match Pin::new(&mut this.inner).poll_write(cx, &this.stage[this.stage_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    this.stage_pos += n;
                }
                Poll::Ready(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks: write returned 0",
                    )));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort: выталкивание остатка stage (ретрай-путь).
        if this.stage_pos < this.stage.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.stage[this.stage_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    this.stage_pos += n;
                }
                Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) | Poll::Pending => {}
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(r) => Poll::Ready(r),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Best-effort выталкивание остатка (прецедент SsStream).
        if this.stage_pos < this.stage.len() {
            let _ = Pin::new(&mut this.inner).poll_write(cx, &this.stage[this.stage_pos..]);
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S, R> AsyncRead for TcpSession<S, R>
where
    S: AsyncRead + Unpin,
    R: Rng + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Read-направление: чистый поток БЕЗ addr (паритет
        // readResponse/ReadTCPResponse — сервер адрес не эхоирует).
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// Детерминированный Rng (прецедент FixedRng ss_stream).
    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), Error> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    fn target() -> AddrPort {
        AddrPort::new(Addr::Domain("example.com".to_string()), 443)
    }

    /// Roundtrip сессии: запись (прелюдия + данные) → чтение
    /// (чистый поток) в обе стороны, T1+T2-выборка. Серверная
    /// сторона — сырой [`SsStream`]: addr читается ОТДЕЛЬНО от
    /// потока (паритет серверной стороны референса — addr не
    /// эхоируется, ответ пишется чистым потоком).
    #[tokio::test]
    async fn session_roundtrip() {
        for name in [
            "AEAD_AES_128_GCM",
            "AEAD_XCHACHA20_POLY1305",
            "AES-256-CFB",
            "RC4-MD5",
            "CHACHA20",
            "XCHACHA20",
        ] {
            let (client_inner, server_inner) = duplex(64 * 1024);
            let mut client = TcpSession::new(
                Cipher::pick(name, "session-pw").expect("метод"),
                FixedRng(0),
                client_inner,
                target(),
            )
            .expect("сессия");
            let mut server = Cipher::pick(name, "session-pw")
                .expect("метод")
                .wrap_with(FixedRng(7), server_inner);

            client
                .write_all(b"GET / HTTP/1.1\r\n")
                .await
                .expect("write 1");
            client
                .write_all(b"host: example.com\r\n\r\n")
                .await
                .expect("write 2");
            client.flush().await.expect("flush");

            // addr "example.com":443 = 15 байт; данные = 16 + 21 = 37.
            let mut got = vec![0u8; 15 + 37];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                server.read_exact(&mut got),
            )
            .await
            .expect("timeout")
            .expect("read");
            let (addr, port, consumed) = Addr::read_from(&got).expect("addr");
            assert_eq!(addr, Addr::Domain("example.com".to_string()), "{name}");
            assert_eq!(port, 443, "{name}");
            assert_eq!(consumed, 15, "{name}");
            assert_eq!(
                &got[15..],
                b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n",
                "{name}"
            );

            // Ответ: сервер адрес НЕ эхоирует (паритет
            // readResponse/ReadTCPResponse) — сырой SsStream пишет
            // чистый поток со своей солью/IV.
            server
                .write_all(b"HTTP/1.1 200 OK\r\n")
                .await
                .expect("reply");
            let mut reply = vec![0u8; 17];
            client.read_exact(&mut reply).await.expect("reply read");
            assert_eq!(&reply, b"HTTP/1.1 200 OK\r\n", "{name}");
        }
    }

    /// init() — явная прелюдия (паритет DialConn): заголовок уходит
    /// ДО первого write вызывающего; последующая запись — чистый
    /// поток. Wire-проверка: «серверный» SsStream с тем же паролем
    /// читает расшифрованный поток = addr ‖ данные (addr — внутри
    /// шифрованной области, паритет writeRequest).
    #[tokio::test]
    async fn init_sends_preamble_eagerly() {
        let (writer_inner, reader_inner) = duplex(64 * 1024);
        let mut session = TcpSession::new(
            Cipher::pick("AEAD_AES_128_GCM", "init-pw").expect("метод"),
            FixedRng(0),
            writer_inner,
            target(),
        )
        .expect("сессия");
        session.init().await.expect("init");
        session.write_all(b"late-data").await.expect("write");
        session.flush().await.expect("flush");
        drop(session); // чистый EOF после кадра.

        // Серверная сторона: обычный SsStream (тот же пароль → тот
        // же субключ из той же соли) — расшифрованный поток.
        let mut server = Cipher::pick("AEAD_AES_128_GCM", "init-pw")
            .expect("метод")
            .wrap_with(FixedRng(0), reader_inner);
        // addr домена "example.com" = 15 байт + 9 байт данных.
        let mut got = vec![0u8; 15 + 9];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.read_exact(&mut got),
        )
        .await
        .expect("timeout")
        .expect("read");
        let (addr, port, consumed) = Addr::read_from(&got).expect("addr");
        assert_eq!(addr, Addr::Domain("example.com".to_string()));
        assert_eq!(port, 443);
        assert_eq!(consumed, 15);
        assert_eq!(&got[15..], b"late-data");

        // Идемпотентность init(): повторный вызов — без эффекта
        // (пир duplex держим живым: запись должна куда-то уйти).
        let (again_inner, again_peer) = duplex(64 * 1024);
        let mut again = TcpSession::new(
            Cipher::pick("AEAD_AES_128_GCM", "init-pw").expect("метод"),
            FixedRng(0),
            again_inner,
            target(),
        )
        .expect("сессия");
        again.init().await.expect("init 1");
        again.init().await.expect("init 2 идемпотентен");
        drop(again_peer);
    }

    /// Ленивая прелюдия (без init()): ПЕРВЫЙ write = addr ‖ buf —
    /// та же wire-структура (соль ‖ шифр(addr ‖ данные)), что и у
    /// явного init().
    #[tokio::test]
    async fn lazy_preamble_first_write() {
        let (writer_inner, reader_inner) = duplex(64 * 1024);
        let mut session = TcpSession::new(
            Cipher::pick("AEAD_AES_128_GCM", "lazy-pw").expect("метод"),
            FixedRng(0),
            writer_inner,
            target(),
        )
        .expect("сессия");
        session.write_all(b"late-data").await.expect("write");
        session.flush().await.expect("flush");
        drop(session);

        let mut server = Cipher::pick("AEAD_AES_128_GCM", "lazy-pw")
            .expect("метод")
            .wrap_with(FixedRng(0), reader_inner);
        let mut got = vec![0u8; 15 + 9];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.read_exact(&mut got),
        )
        .await
        .expect("timeout")
        .expect("read");
        let (addr, port, _) = Addr::read_from(&got).expect("addr");
        assert_eq!(addr, Addr::Domain("example.com".to_string()));
        assert_eq!(port, 443);
        assert_eq!(&got[15..], b"late-data");
    }

    /// DUMMY → CipherNotSupported (без addr-семантики сессий).
    #[test]
    fn dummy_rejected() {
        let (_a, b) = duplex(64);
        let err = TcpSession::new(Cipher::dummy(), FixedRng(0), b, target()).unwrap_err();
        assert!(matches!(err, Error::CipherNotSupported(_)), "DUMMY: {err}");
    }
}
