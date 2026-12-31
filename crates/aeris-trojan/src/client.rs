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
// Единые тела (M-16в — паритет-программа: сессии и половины делегируют,
// логика НЕ дублируется (AGENTS §3); прецедент — тела `aeris-vmess`)
// ---------------------------------------------------------------------------

/// TCP-тело: запись (write_all + flush) — ЕДИНОЕ тело сессии и
/// write-половины.
async fn tcp_body_write<S>(stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(data).await.map_err(io_to_error)?;
    stream.flush().await.map_err(io_to_error)?;
    Ok(())
}

/// TCP-тело: чтение (0 = EOF) — ЕДИНОЕ тело сессии и read-половины.
async fn tcp_body_read<S>(stream: &mut S, buf: &mut [u8]) -> Result<usize>
where
    S: AsyncRead + Unpin,
{
    let n = stream.read(buf).await.map_err(io_to_error)?;
    Ok(n)
}

/// UDP-тело: отправка (потолок размера + addrport-фрейминг + запись) —
/// ЕДИНОЕ тело сессии и send-половины.
async fn udp_body_send<S>(stream: &mut S, addr: &Address, port: u16, payload: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.len() > MAX_PACKET_LEN {
        return Err(Error::new(ErrorKind::OversizePacket, "udp payload length"));
    }
    let mut wire = Vec::with_capacity(address::addrport_len(addr) + 4 + payload.len());
    address::write_addrport(&mut wire, port, addr);
    wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(payload);
    stream.write_all(&wire).await.map_err(io_to_error)?;
    stream.flush().await.map_err(io_to_error)?;
    Ok(())
}

/// UDP-тело: парсер ОДНОГО пакета из буферизованных байт (ЕДИНОЕ тело —
/// луп приёма делегирует в него же).
///
/// `Ok(None)` means "need more data" (truncated prefix); hard errors
/// (charset, oversize) propagate immediately — reference parity.
fn udp_parse_packet(
    read_buf: &[u8],
    read_pos: &mut usize,
) -> Result<Option<(Address, u16, Vec<u8>)>> {
    let buf = &read_buf[*read_pos..];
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
    *read_pos += p + plen;
    Ok(Some((addr, port, payload)))
}

/// UDP-тело: приём (луп + компактизация буфера + EOF) — ЕДИНОЕ тело
/// сессии и recv-половины.
async fn udp_body_recv<S>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    eof: &mut bool,
) -> Result<(Address, u16, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    loop {
        if let Some(packet) = udp_parse_packet(read_buf, read_pos)? {
            return Ok(packet);
        }
        if *eof {
            return Err(Error::new(ErrorKind::Eof, "udp session closed"));
        }
        // Compact the buffer when the consumed prefix grows large.
        if *read_pos > 0 && *read_pos == read_buf.len() {
            read_buf.clear();
            *read_pos = 0;
        } else if *read_pos >= 4096 {
            read_buf.drain(..*read_pos);
            *read_pos = 0;
        }
        let mut tmp = vec![0u8; 65_536];
        let n = match stream.read(&mut tmp).await.map_err(io_to_error)? {
            0 => {
                *eof = true;
                continue;
            }
            n => n,
        };
        read_buf.extend_from_slice(&tmp[..n]);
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
    ///
    /// M-16в: тело — [`tcp_body_write`] (единое;
    /// [`TrojanTcpWriteHalf`] делегирует в него же).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.stream, data).await
    }

    /// Read up to `buf.len()` application bytes. Zero means EOF.
    ///
    /// M-16в: тело — [`tcp_body_read`] (единое;
    /// [`TrojanTcpReadHalf`] делегирует в него же).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.stream, buf).await
    }

    /// Расщепить сессию на НЕЗАВИСИМые read/write-половины (M-16в —
    /// паритет сплита `aeris-vmess`/SS: TUN-мост требует full-duplex
    /// БЕЗ сериализации направлений; у Trojan TCP НЕТ ответ-заголовка —
    /// стрим после request-заголовка есть сырые двусторонние байты,
    /// сплит прямой `tokio::io::split`).
    pub fn split(self) -> (TrojanTcpReadHalf<S>, TrojanTcpWriteHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        (
            TrojanTcpReadHalf {
                stream: read_stream,
            },
            TrojanTcpWriteHalf {
                stream: write_stream,
            },
        )
    }

    /// Consume the session, returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Read-половина расщеплённой [`TrojanTcpSession`] (M-16в): сырые
/// байты стрима (единое тело — [`tcp_body_read`]).
pub struct TrojanTcpReadHalf<S> {
    stream: tokio::io::ReadHalf<S>,
}

/// Write-половина расщеплённой [`TrojanTcpSession`] (M-16в): сырые
/// байты стрима (единое тело — [`tcp_body_write`]).
pub struct TrojanTcpWriteHalf<S> {
    stream: tokio::io::WriteHalf<S>,
}

impl<S> TrojanTcpReadHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Прочитать до `buf.len()` байт приложения (семантика сессии —
    /// [`TrojanTcpSession::read`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_body_read(&mut self.stream, buf).await
    }
}

impl<S> TrojanTcpWriteHalf<S>
where
    S: AsyncWrite + Unpin,
{
    /// Записать байты приложения (семантика сессии —
    /// [`TrojanTcpSession::write`]).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        tcp_body_write(&mut self.stream, data).await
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
    ///
    /// M-16в: тело — [`udp_body_send`] (единое; [`TrojanUdpSendHalf`]
    /// делегирует в него же).
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        udp_body_send(&mut self.stream, &self.addr, self.port, payload).await
    }

    /// Receive the next datagram: `(source address, port, payload)`.
    ///
    /// Enforces the reference read-path limit (`len > 8192` →
    /// [`ErrorKind::OversizePacket`], parity with `oversize payload`); an
    /// empty datagram yields an empty payload. Remote close mid-header or
    /// mid-payload surfaces as [`ErrorKind::Eof`].
    ///
    /// M-16в: тело — [`udp_body_recv`] (единое; [`TrojanUdpRecvHalf`]
    /// делегирует в него же).
    pub async fn recv(&mut self) -> Result<(Address, u16, Vec<u8>)> {
        udp_body_recv(
            &mut self.stream,
            &mut self.read_buf,
            &mut self.read_pos,
            &mut self.eof,
        )
        .await
    }

    /// Расщепить сессию на НЕЗАВИСИМые send/recv-половины (M-16в —
    /// паритет сплита `aeris-vmess`/SS: TUN-мост требует
    /// конкурентных направлений датаграмм без сериализации;
    /// send-состояние — ФИКСИРОВАННОЕ назначение (`addr`/`port`,
    /// семантика Mihomo-клиента), recv-состояние — буфер/позиция/EOF:
    /// состояния направленно раздельны; тела —
    /// [`udp_body_send`]/[`udp_body_recv`]). Подстрим щепится
    /// `tokio::io::split`.
    pub fn split(self) -> (TrojanUdpSendHalf<S>, TrojanUdpRecvHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        let TrojanUdpSession {
            stream: _,
            addr,
            port,
            read_buf,
            read_pos,
            eof,
        } = self;
        (
            TrojanUdpSendHalf {
                stream: write_stream,
                addr,
                port,
            },
            TrojanUdpRecvHalf {
                stream: read_stream,
                read_buf,
                read_pos,
                eof,
            },
        )
    }

    /// Consume the session, returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Send-половина расщеплённой [`TrojanUdpSession`] (M-16в):
/// ФИКСИРОВАННОЕ назначение ассоциации (семантика Mihomo-клиента —
/// назначение едет в addrport-фрейме каждого пакета) + write-стрим
/// (единое тело — [`udp_body_send`]).
pub struct TrojanUdpSendHalf<S> {
    stream: tokio::io::WriteHalf<S>,
    addr: Address,
    port: u16,
}

/// Recv-половина расщеплённой [`TrojanUdpSession`] (M-16в): буфер/
/// позиция/EOF приёма + read-стрим (единое тело — [`udp_body_recv`];
/// эхо-назначение пакета в мост-контракте ОТБРАСЫВАЕТСЯ — см.
/// `trojan_dialer` в `aeris-core`).
pub struct TrojanUdpRecvHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

impl<S> TrojanUdpSendHalf<S>
where
    S: AsyncWrite + Unpin,
{
    /// Отправить одну датаграмму в фиксированное назначение
    /// (семантика сессии — [`TrojanUdpSession::send`]).
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        udp_body_send(&mut self.stream, &self.addr, self.port, payload).await
    }
}

impl<S> TrojanUdpRecvHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Принять следующую датаграмму (семантика сессии —
    /// [`TrojanUdpSession::recv`]).
    pub async fn recv(&mut self) -> Result<(Address, u16, Vec<u8>)> {
        udp_body_recv(
            &mut self.stream,
            &mut self.read_buf,
            &mut self.read_pos,
            &mut self.eof,
        )
        .await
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

    // ===== M-16в: сплит-хирургия (половины делегируют в ЕДИНЫЕ тела) =====

    #[tokio::test]
    async fn tcp_split_halves_round_trip() {
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([8, 8, 8, 8]);
        let session = client
            .connect_tcp(client_side, &addr, 443)
            .await
            .expect("connect");
        let (mut read_half, mut write_half) = session.split();
        // Write-половина: сырые байты уходят серверной стороне ПОСЛЕ
        // request-заголовка (ответ-заголовка у Trojan НЕТ — сессия есть
        // сырой двусторонний стрим).
        let payload = b"GET / HTTP/1.1\r\n";
        write_half.write(payload).await.expect("write");
        // Серверная сторона: заголовок, затем payload (детерминированный
        // сбор — duplex может фрагментировать чтение).
        let header = crate::header::encode(client.key(), Command::Tcp, &addr, 443);
        let mut buf = vec![0u8; 512];
        let mut acc = Vec::new();
        while acc.len() < header.len() + payload.len() {
            let n = server_side.read(&mut buf).await.expect("server read");
            assert!(n > 0, "unexpected EOF");
            acc.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&acc[..header.len()], &header[..], "header rides first");
        assert_eq!(&acc[header.len()..], payload, "raw bytes follow");
        // Read-половина: ответ серверной стороны течёт обратно.
        let response = b"HTTP/1.1 200 OK\r\n";
        server_side.write_all(response).await.expect("server write");
        server_side.flush().await.expect("server flush");
        let mut echo = [0u8; 64];
        let n = read_half.read(&mut echo).await.expect("read");
        assert_eq!(&echo[..n], response);
    }

    #[tokio::test]
    async fn udp_split_halves_round_trip() {
        let (client_side, mut server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([8, 8, 8, 8]);
        let session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        let (mut send_half, mut recv_half) = session.split();
        // Send-половина: ФИКСИРОВАННОЕ назначение едет в addrport-фрейме
        // (семантика Mihomo-клиента — состояние направленно раздельно).
        send_half.send(b"hello udp").await.expect("send");
        // Серверная сторона: заголовок (cmd=3) + пакет (оркл-фрейминг).
        let mut buf = vec![0u8; 256];
        let n = server_side.read(&mut buf).await.expect("server read");
        let header = crate::header::encode(client.key(), Command::Udp, &addr, 53);
        assert_eq!(&buf[..header.len()], &header[..]);
        let packet = &buf[header.len()..n];
        assert_eq!(packet, b"\x01\x08\x08\x08\x08\x00\x35\x00\x09\r\nhello udp");
        // Recv-половина: фрейм сервера парсится ЕДИНЫМ телом приёма
        // (эхо-назначение — семантика сервера-эхо; мост его отбрасывает).
        let resp = b"\x01\x08\x08\x08\x08\x00\x35\x00\x05\r\nworld";
        server_side.write_all(resp).await.expect("server write");
        server_side.flush().await.expect("server flush");
        let (src, port, payload) = recv_half.recv().await.expect("recv");
        assert_eq!(src, addr);
        assert_eq!(port, 53);
        assert_eq!(payload, b"world");
    }

    #[tokio::test]
    async fn udp_split_send_half_ceiling_and_eof() {
        // Send-половина: потолок [`MAX_PACKET_LEN`] — ЕДИНОЕ тело
        // [`udp_body_send`] консумируется и из половины (гейт не потерян).
        let (client_side, server_side) = duplex(65_536);
        let client = TrojanClient::new("password");
        let addr = Address::V4([127, 0, 0, 1]);
        let session = client
            .connect_udp(client_side, &addr, 53)
            .await
            .expect("connect");
        let (mut send_half, mut recv_half) = session.split();
        let ok = vec![0u8; MAX_PACKET_LEN];
        send_half.send(&ok).await.expect("send at ceiling");
        let too_big = vec![0u8; MAX_PACKET_LEN + 1];
        let err = send_half.send(&too_big).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OversizePacket);
        // Recv-половина: закрытие серверной стороны — EOF-семантика
        // (ЕДИНОЕ тело [`udp_body_recv`] консумируется из половины).
        drop(server_side);
        let err = recv_half.recv().await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Eof);
    }
}
