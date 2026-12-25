//! Asynchronous Trojan sessions over a generic transport stream.
//!
//! Stream-agnostic by design (same separation as `aeris-vmess`/`aeris-vless`):
//! the session never opens sockets — the caller wires an `AsyncRead +
//! AsyncWrite` stream (the Aeris transport surface supplies TCP + TLS) into
//! [`TrojanClient::connect_tcp`] / [`TrojanClient::connect_udp`].
//!
//! # Response semantics (reference)
//!
//! The Trojan TCP connection carries NO response header: after the request
//! header the stream is raw bidirectional bytes (Xray `client.go` reads the
//! target response straight off the connection; contrast VMess's lazy
//! response header). The UDP association rides the same connection with
//! per-datagram address framing in both directions.
//!
//! Secret hygiene: the wire key (SHA-224 hex of the password) is written to
//! the wire but never logged; [`TrojanClient`] redacts its `Debug`.

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::{self, Address};
use crate::header::{Command, encode};
use crate::{Error, ErrorKind, KEY_LEN, MAX_PACKET_LEN, Result};

/// Lowercase hex table (reference `hex.Encode` output — lowercase only).
const HEX: [u8; 16] = *b"0123456789abcdef";

fn io_to_error(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::new(ErrorKind::Eof, "stream ended")
    } else {
        Error::new(ErrorKind::Io, "stream error")
    }
}

/// Resolved Trojan client: the wire key derived from the password.
///
/// Key derivation (both references agree): `hex(SHA-224(password))` as 56
/// lowercase ASCII hex characters — Xray `hexSha224` (`sha256.New224()` +
/// `hex.Encode`) and Mihomo `trojan.Key` (`sha256.Sum224` + `hex.Encode`).
/// The password itself is arbitrary UTF-8 (hashed over its UTF-8 bytes); the
/// derived key is secret material.
pub struct TrojanClient {
    key: [u8; KEY_LEN],
}

impl TrojanClient {
    /// Derive the wire key from the password.
    pub fn new(password: &str) -> Self {
        let mut hasher = Sha224::new();
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; KEY_LEN];
        for (i, &b) in digest.iter().enumerate() {
            key[i * 2] = HEX[(b >> 4) as usize];
            key[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        }
        Self { key }
    }

    /// The wire key (secret — for diagnostics-free wiring only; never log).
    #[cfg(test)]
    pub(crate) fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// Establish a TCP stream session: write the request header
    /// (command `1`), then the stream is raw bidirectional bytes.
    pub async fn connect_tcp<S>(
        &self,
        mut stream: S,
        addr: &Address,
        port: u16,
    ) -> Result<TrojanTcpSession<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let wire = encode(&self.key, Command::Tcp, addr, port);
        stream.write_all(&wire).await.map_err(io_to_error)?;
        stream.flush().await.map_err(io_to_error)?;
        Ok(TrojanTcpSession { stream })
    }

    /// Establish a UDP association: write the request header (command `3`).
    /// Datagrams then ride the same connection with per-packet address
    /// framing (fixed destination = the association target — Mihomo client
    /// semantics; the reference per-packet destination override is out of
    /// scope, see the crate docs).
    pub async fn connect_udp<S>(
        &self,
        mut stream: S,
        addr: &Address,
        port: u16,
    ) -> Result<TrojanUdpSession<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let wire = encode(&self.key, Command::Udp, addr, port);
        stream.write_all(&wire).await.map_err(io_to_error)?;
        stream.flush().await.map_err(io_to_error)?;
        Ok(TrojanUdpSession {
            stream,
            addr: addr.clone(),
            port,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
        })
    }
}

impl std::fmt::Debug for TrojanClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the key is secret material (AGENTS §2).
        f.debug_struct("TrojanClient")
            .field("key", &"<redacted>")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TCP session
// ---------------------------------------------------------------------------

/// An established Trojan TCP session: application bytes stream through
/// transparently (no response header, no body framing).
pub struct TrojanTcpSession<S> {
    stream: S,
}

impl<S> TrojanTcpSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Write application bytes to the target.
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Read up to `buf.len()` application bytes. Zero means EOF.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = self.stream.read(buf).await.map_err(io_to_error)?;
        Ok(n)
    }

    /// Consume the session, returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

// ---------------------------------------------------------------------------
// UDP session
// ---------------------------------------------------------------------------

/// An established Trojan UDP association: fixed destination at connect time
/// (Mihomo client semantics), per-datagram address framing in both
/// directions (reference `PacketWriter`/`PacketReader`).
pub struct TrojanUdpSession<S> {
    stream: S,
    addr: Address,
    port: u16,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

impl<S> TrojanUdpSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Send one datagram to the association's fixed destination.
    ///
    /// Payload ceiling: [`MAX_PACKET_LEN`] (8192) — the wire contract is the
    /// reference server's read limit. (The reference *client* stages packets
    /// in an 8192-byte buffer and so tops out at 8181 payload bytes for a v4
    /// destination; Aeris enforces the server contract — see the crate docs.)
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_PACKET_LEN {
            return Err(Error::new(ErrorKind::OversizePacket, "udp payload length"));
        }
        let mut wire = Vec::with_capacity(address::addrport_len(&self.addr) + 4 + payload.len());
        address::write_addrport(&mut wire, self.port, &self.addr);
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(payload);
        self.stream.write_all(&wire).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Receive the next datagram: `(source address, port, payload)`.
    ///
    /// Enforces the reference read-path limit (`len > 8192` →
    /// [`ErrorKind::OversizePacket`], parity with `oversize payload`); an
    /// empty datagram yields an empty payload. Remote close mid-header or
    /// mid-payload surfaces as [`ErrorKind::Eof`].
    pub async fn recv(&mut self) -> Result<(Address, u16, Vec<u8>)> {
        loop {
            if let Some(packet) = self.try_parse_packet()? {
                return Ok(packet);
            }
            if self.eof {
                return Err(Error::new(ErrorKind::Eof, "udp session closed"));
            }
            // Compact the buffer when the consumed prefix grows large.
            if self.read_pos > 0 && self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            } else if self.read_pos >= 4096 {
                self.read_buf.drain(..self.read_pos);
                self.read_pos = 0;
            }
            let mut tmp = vec![0u8; 65_536];
            let n = match self.stream.read(&mut tmp).await.map_err(io_to_error)? {
                0 => {
                    self.eof = true;
                    continue;
                }
                n => n,
            };
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    /// Try to parse one packet from the buffered bytes.
    ///
    /// `Ok(None)` means "need more data" (truncated prefix); hard errors
    /// (charset, oversize) propagate immediately — reference parity.
    fn try_parse_packet(&mut self) -> Result<Option<(Address, u16, Vec<u8>)>> {
        let buf = &self.read_buf[self.read_pos..];
        if buf.is_empty() {
            return Ok(None);
        }
        let (alen, port, addr) = match address::read_addrport(buf, 0) {
            Ok(v) => v,
            Err(e) if e.kind() == ErrorKind::Truncated => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut p = alen;
        if buf.len() < p + 2 {
            return Ok(None);
        }
        let plen = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
        p += 2;
        if plen > MAX_PACKET_LEN {
            return Err(Error::new(ErrorKind::OversizePacket, "udp payload length"));
        }
        if buf.len() < p + 2 + plen {
            return Ok(None);
        }
        // CRLF markers: skipped, not validated (reference parity).
        p += 2;
        let payload = buf[p..p + plen].to_vec();
        self.read_pos += p + plen;
        Ok(Some((addr, port, payload)))
    }

    /// Consume the session, returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Oracle key vector: hex(SHA-224("password")).
    const KEY_PASSWORD: &str = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

    #[test]
    fn key_derivation_oracle_vector() {
        let client = TrojanClient::new("password");
        assert_eq!(client.key(), KEY_PASSWORD.as_bytes());
    }

    #[test]
    fn key_derivation_empty_password() {
        // Oracle vector: hex(SHA-224("")).
        let client = TrojanClient::new("");
        assert_eq!(
            client.key(),
            b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f".as_slice()
        );
    }

    #[test]
    fn key_derivation_utf8_password() {
        // Oracle vector: UTF-8 multi-byte input hashed over its bytes.
        let client = TrojanClient::new("пароль-тест-2026");
        assert_eq!(
            client.key(),
            b"22fe9a663c0bbd4f0d4efff2716942174d9b0e696c5668f47079b81a".as_slice()
        );
    }

    #[test]
    fn key_derivation_is_lowercase_hex() {
        let client = TrojanClient::new("aBc123-_.~");
        assert_eq!(
            client.key(),
            b"d6526269e2de7802fb4a211c0dd1aff085d6cf2b8bcf80e69371abdb".as_slice()
        );
        assert!(
            client
                .key()
                .iter()
                .all(|&b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[tokio::test]
    async fn tcp_session_writes_header_then_raw() {
        let (client_side, server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::domain("example.com").unwrap();
        let mut session = client
            .connect_tcp(client_side, &addr, 443)
            .await
            .expect("connect");
        // The server side must see exactly the oracle header, then raw bytes.
        let mut server = server_side;
        let mut buf = vec![0u8; 256];
        let n = server.read(&mut buf).await.expect("server read");
        let expected = crate::header::encode(client.key(), Command::Tcp, &addr, 443);
        assert_eq!(&buf[..n], &expected[..]);
        // Raw bytes flow through transparently.
        session.write(b"GET / HTTP/1.1\r\n").await.expect("write");
        let mut echo = vec![0u8; 64];
        let n = server.read(&mut echo).await.expect("server read2");
        assert_eq!(&echo[..n], b"GET / HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn udp_session_roundtrip() {
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([8, 8, 8, 8]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        session.send(b"hello udp").await.expect("send");
        // Server side: header (cmd=3) + packet.
        let mut buf = vec![0u8; 256];
        let n = server_side.read(&mut buf).await.expect("server read");
        let header = crate::header::encode(client.key(), Command::Udp, &addr, 53);
        assert_eq!(&buf[..header.len()], &header[..]);
        let packet = &buf[header.len()..n];
        assert_eq!(packet, b"\x01\x08\x08\x08\x08\x00\x35\x00\x09\r\nhello udp");
        // Server responds with a framed datagram.
        let resp = b"\x01\x08\x08\x08\x08\x00\x35\x00\x05\r\nworld";
        server_side.write_all(resp).await.expect("server write");
        server_side.flush().await.expect("server flush");
        let (src, port, payload) = session.recv().await.expect("recv");
        assert_eq!(src, addr);
        assert_eq!(port, 53);
        assert_eq!(payload, b"world");
    }

    #[tokio::test]
    async fn udp_session_empty_datagram() {
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::domain("dns.example").unwrap();
        let mut session = client
            .connect_udp(client_side, &addr, 5353)
            .await
            .expect("connect");
        // Empty datagram: len = 0 (oracle semantics: empty MultiBuffer).
        let resp = b"\x03\x0bdns.example\x14\xe9\x00\x00\r\n";
        server_side.write_all(resp).await.expect("write");
        server_side.flush().await.expect("flush");
        let (src, port, payload) = session.recv().await.expect("recv");
        assert_eq!(src, addr);
        assert_eq!(port, 5353);
        assert!(payload.is_empty());
    }

    #[tokio::test]
    async fn udp_session_oversize_rejected() {
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([127, 0, 0, 1]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        // len field = 8193 (oracle edge: oversize payload).
        let mut resp = vec![0x01, 127, 0, 0, 1, 0x00, 0x35, 0x20, 0x01, b'\r', b'\n'];
        resp.extend(std::iter::repeat_n(b'q', 8193));
        server_side.write_all(&resp).await.expect("write");
        server_side.flush().await.expect("flush");
        let err = session.recv().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OversizePacket);
    }

    #[tokio::test]
    async fn udp_session_send_ceiling() {
        let (client_side, _server) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([127, 0, 0, 1]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        let ok = vec![0u8; MAX_PACKET_LEN];
        session.send(&ok).await.expect("send at ceiling");
        let too_big = vec![0u8; MAX_PACKET_LEN + 1];
        let err = session.send(&too_big).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OversizePacket);
    }

    #[tokio::test]
    async fn udp_session_eof() {
        let (client_side, server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        drop(server_side);
        let err = session.recv().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Eof);
    }

    #[tokio::test]
    async fn tcp_session_read_eof() {
        let (client_side, server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut session = client
            .connect_tcp(client_side, &addr, 80)
            .await
            .expect("connect");
        drop(server_side);
        let mut buf = [0u8; 16];
        let n = session.read(&mut buf).await.expect("read");
        assert_eq!(n, 0);
    }

    // -----------------------------------------------------------------------
    // D-54 б3 с2: фикстуры и тесты отказных/буферных путей.
    // -----------------------------------------------------------------------

    /// Поток с инжектированными отказами чтения/записи.
    ///
    /// Запись «успешна» (заявляет полную длину) если `write_err` не задан;
    /// чтение падает с `read_err` если задан, иначе отдаёт EOF (0 байт).
    struct FailStream {
        read_err: Option<std::io::Error>,
        write_err: Option<std::io::Error>,
    }

    /// Извлечь ошибку из результата сессии без Debug-гранса на T
    /// (D-54 б3 с2: `unwrap_err` требует `T: Debug`, а сессии его не несут).
    fn session_err<T>(r: Result<T>) -> Error {
        match r {
            Ok(_) => panic!("expected an error, got Ok"),
            Err(e) => e,
        }
    }

    impl AsyncRead for FailStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &self.read_err {
                Some(e) => std::task::Poll::Ready(Err(std::io::Error::new(e.kind(), "injected"))),
                None => std::task::Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for FailStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match &self.write_err {
                Some(e) => std::task::Poll::Ready(Err(std::io::Error::new(e.kind(), "injected"))),
                None => std::task::Poll::Ready(Ok(buf.len())),
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn debug_output_is_redacted() {
        // D-54 б3 с2: Debug не раскрывает ключ (AGENTS §2, секреты).
        let client = TrojanClient::new("password");
        let rendered = format!("{client:?}");
        assert!(rendered.contains("<redacted>"));
        let key = String::from_utf8_lossy(client.key()).into_owned();
        assert!(!rendered.contains(&key));
    }

    #[tokio::test]
    async fn udp_recv_hard_address_error_propagates() {
        // D-54 б3 с2: не-Truncated ошибка read_addrport (неизвестный
        // семейный байт) прокидывается из recv немедленно.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        // atyp=0x7f — байт Mux-слушателя Mihomo, клиент его не шлёт.
        server_side
            .write_all(b"\x7f\x00\x00\x00\x00\x00\x00\x00")
            .await
            .expect("write");
        server_side.flush().await.expect("flush");
        let err = session_err(session.recv().await);
        assert_eq!(err.kind(), ErrorKind::InvalidAddress);
    }

    #[tokio::test]
    async fn fail_stream_read_none_arm_reports_eof() {
        // D-54 б3 с2: ветка None у чтения фикстуры — 0 байт = EOF.
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut stream = FailStream {
            read_err: None,
            write_err: None,
        };
        let mut session = client
            .connect_tcp(&mut stream, &addr, 80)
            .await
            .expect("connect");
        let mut buf = [0u8; 16];
        let n = session.read(&mut buf).await.expect("read");
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn fail_fixture_supports_shutdown() {
        // D-54 б3 с2: фикстура реализует всю AsyncWrite-поверхность
        // (прецедент: write_fixtures_delegate_flush_and_shutdown).
        let mut stream = FailStream {
            read_err: None,
            write_err: None,
        };
        stream.shutdown().await.expect("shutdown");
        stream.flush().await.expect("flush");
    }

    #[tokio::test]
    async fn connect_tcp_write_error_maps_to_io_kind() {
        // D-54 б3 с2: io_to_error — не-EOF ветка (Io).
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut stream = FailStream {
            read_err: None,
            write_err: Some(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
        };
        let err = session_err(client.connect_tcp(&mut stream, &addr, 80).await);
        assert_eq!(err.kind(), ErrorKind::Io);
    }

    #[tokio::test]
    async fn connect_udp_write_error_maps_to_io_kind() {
        // D-54 б3 с2: тот же маппинг на UDP-ассоциации.
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut stream = FailStream {
            read_err: None,
            write_err: Some(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            )),
        };
        let err = session_err(client.connect_udp(&mut stream, &addr, 53).await);
        assert_eq!(err.kind(), ErrorKind::Io);
    }

    #[tokio::test]
    async fn tcp_read_unexpected_eof_maps_to_eof_kind() {
        // D-54 б3 с2: io_to_error — ветка UnexpectedEof (Eof).
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let mut stream = FailStream {
            read_err: Some(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            )),
            write_err: None,
        };
        let mut session = client
            .connect_tcp(&mut stream, &addr, 80)
            .await
            .expect("connect");
        let mut buf = [0u8; 16];
        let err = session_err(session.read(&mut buf).await);
        assert_eq!(err.kind(), ErrorKind::Eof);
    }

    #[tokio::test]
    async fn tcp_session_into_inner_returns_stream() {
        // D-54 б3 с2: into_inner возвращает поток; заголовок при этом жив.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let session = client
            .connect_tcp(client_side, &addr, 80)
            .await
            .expect("connect");
        let _stream = session.into_inner();
        let mut buf = vec![0u8; 128];
        let n = server_side.read(&mut buf).await.expect("server read");
        assert!(n > 0);
    }

    #[tokio::test]
    async fn udp_session_into_inner_returns_stream() {
        // D-54 б3 с2: into_inner UDP-сессии.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([1, 1, 1, 1]);
        let session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        let _stream = session.into_inner();
        let mut buf = vec![0u8; 128];
        let n = server_side.read(&mut buf).await.expect("server read");
        assert!(n > 0);
    }

    #[tokio::test]
    async fn udp_recv_compacts_fully_consumed_buffer() {
        // D-54 б3 с2: после полного разбора буфер очищается
        // (read_pos == len) перед следующим чтением.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        let pkt = b"\x01\x09\x09\x09\x09\x00\x35\x00\x02\r\nhi";
        server_side.write_all(pkt).await.expect("write");
        server_side.flush().await.expect("flush");
        let (_, _, p1) = session.recv().await.expect("recv1");
        assert_eq!(p1, b"hi");
        // Буфер полностью потреблён: следующий recv чистит его до чтения.
        let pkt2 = b"\x01\x09\x09\x09\x09\x00\x35\x00\x02\r\nho";
        server_side.write_all(pkt2).await.expect("write2");
        server_side.flush().await.expect("flush2");
        let (_, _, p2) = session.recv().await.expect("recv2");
        assert_eq!(p2, b"ho");
    }

    #[tokio::test]
    async fn udp_recv_drains_large_consumed_prefix() {
        // D-54 б3 с2: read_pos >= 4096 при непустом остатке — drain
        // потребленного префикса перед чтением.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        // Крупный пакет: payload 5000 байт -> read_pos ~ 5011 >= 4096.
        let mut big = vec![0x01, 9, 9, 9, 9, 0x00, 0x35, 0x13, 0x88, b'\r', b'\n'];
        big.extend(std::iter::repeat_n(b'z', 5000));
        // Усечённый хвост (IPv6: нужно ещё 13 байт) — в этом чанке не
        // завершён, поэтому второй recv сначала чистит большой префикс.
        big.extend_from_slice(&[0x04, 9, 9, 9, 9, 0x00]);
        server_side.write_all(&big).await.expect("write");
        server_side.flush().await.expect("flush");
        let (_, _, payload) = session.recv().await.expect("recv1");
        assert_eq!(payload.len(), 5000);
        // Добор хвоста из конкурентной задачи: recv2 не должен зависать.
        let writer = tokio::spawn(async move {
            let mut rest = vec![9u8; 11];
            rest.extend_from_slice(&[0x00, 0x35, 0x00, 0x02, b'\r', b'\n']);
            rest.extend_from_slice(b"ho");
            server_side.write_all(&rest).await.expect("write rest");
            server_side.flush().await.expect("flush rest");
        });
        let (src2, port2, p2) = session.recv().await.expect("recv2");
        // Хвост: [9,9,9,9,0] из первого чанка + 11 байт из второго.
        assert_eq!(
            src2,
            Address::V6([9, 9, 9, 9, 0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9])
        );
        assert_eq!(port2, 53);
        assert_eq!(p2, b"ho");
        writer.await.expect("writer");
    }

    #[tokio::test]
    async fn udp_recv_truncated_prefix_waits_for_more() {
        // D-54 б3 с2: неполный addrport -> Ok(None), чтение продолжается.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        server_side.write_all(b"\x01\x01\x02").await.expect("write");
        server_side.flush().await.expect("flush");
        let writer = tokio::spawn(async move {
            server_side
                .write_all(b"\x03\x04\x00\x35\x00\x02\r\nok")
                .await
                .expect("write2");
            server_side.flush().await.expect("flush2");
        });
        let (src, port, payload) = session.recv().await.expect("recv");
        assert_eq!(src, Address::V4([1, 2, 3, 4]));
        assert_eq!(port, 53);
        assert_eq!(payload, b"ok");
        writer.await.expect("writer");
    }

    #[tokio::test]
    async fn udp_recv_missing_len_field_waits() {
        // D-54 б3 с2: полный addrport без 2-байтного поля длины -> None.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        server_side
            .write_all(b"\x01\x01\x02\x03\x04\x00\x35")
            .await
            .expect("write");
        server_side.flush().await.expect("flush");
        let writer = tokio::spawn(async move {
            server_side
                .write_all(b"\x00\x02\r\nyo")
                .await
                .expect("write2");
            server_side.flush().await.expect("flush2");
        });
        let (_, port, payload) = session.recv().await.expect("recv");
        assert_eq!(port, 53);
        assert_eq!(payload, b"yo");
        writer.await.expect("writer");
    }

    #[tokio::test]
    async fn udp_recv_split_payload_waits() {
        // D-54 б3 с2: поле длины известно, payload добран не полностью.
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([9, 9, 9, 9]);
        let mut session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        server_side
            .write_all(b"\x01\x01\x02\x03\x04\x00\x35\x00\x0a\r\nab")
            .await
            .expect("write");
        server_side.flush().await.expect("flush");
        let writer = tokio::spawn(async move {
            server_side.write_all(b"cdefghijkl").await.expect("write2");
            server_side.flush().await.expect("flush2");
        });
        let (_, _, payload) = session.recv().await.expect("recv");
        assert_eq!(payload, b"abcdefghij");
        writer.await.expect("writer");
    }
}
