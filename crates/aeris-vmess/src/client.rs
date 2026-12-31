//! Asynchronous VMess sessions over a generic transport stream.
//!
//! Stream-agnostic by design (same separation as `aeris-vless`): the session
//! never opens sockets — the caller wires an `AsyncRead + AsyncWrite` stream
//! (the Aeris transport surface supplies TCP/xhttp + TLS/reality) into
//! [`VmessClient::connect_tcp`] / [`connect_udp`] / [`connect_xudp`] /
//! [`connect_packet_addr`].
//!
//! # Response-header timing (reference semantics)
//!
//! The response header is **lazy** in the reference too: the server only emits
//! it once it has something to send back (Xray buffers it until the first
//! response flush; sing-vmess writes it on the first server write). Reading it
//! eagerly here would deadlock UDP sessions (server waits for a datagram,
//! client waits for the response). Every session therefore exchanges the
//! response header on its first read — exactly mirroring `clientConn.Read`.
//!
//! Legacy nuance: the response-header CFB stream **continues into the body**
//! (reference: `CreateReader(c.Conn, headerReader, ...)`), so the stream state
//! advanced by the 4-byte response header is handed to [`BodyReader`] via
//! [`BodyReader::with_legacy_stream`].
//!
//! Randomness and time are injected explicitly ([`HandshakeMaterial`],
//! [`crate::chunk::Rng`]): production uses [`OsRng`] + system clock, tests use
//! fixture constants (deterministic oracle replays). Secret material (UUID,
//! keys, nonces) is written to the wire but never logged (AGENTS §2).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::{self, Address};
use crate::chunk::{BodyReader, BodyWriter, Rng};
use crate::crypto::{AeadAlgorithm, Cfb128, aead_open};
use crate::header::{
    HandshakeInputs, RequestHeader, encode_handshake_aead, encode_handshake_legacy,
};
use crate::kdf::{
    self, SALT_RESP_HEADER_LEN_IV, SALT_RESP_HEADER_LEN_KEY, SALT_RESP_HEADER_PAYLOAD_IV,
    SALT_RESP_HEADER_PAYLOAD_KEY,
};
use crate::xudp::{self, FrameEvent};
use crate::{COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, Error, ErrorKind, Result};

// ---------------------------------------------------------------------------
// OS randomness (D-30: aws-lc-rs backend, same pin as aeris-vless/aeris-tls)
// ---------------------------------------------------------------------------

/// OS CSPRNG source backed by aws-lc-rs (the workspace-wide crypto policy).
pub struct OsRng;

impl Rng for OsRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        aws_lc_rs::rand::fill(buf).map_err(|_| Error::new(ErrorKind::CsprngFailure, "os rng"))
    }
}

/// Current Unix time in seconds (system clock). NTP-offset-aware callers
/// use `aeris_ntp::now_unix()` and [`HandshakeMaterial::generate_with_time`]
/// instead; this bare-clock form is the zero-offset default.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One-shot handshake randomness + timestamp.
#[derive(Clone)]
pub struct HandshakeMaterial {
    /// 4 random bytes inside the authID block.
    pub auth_rand4: [u8; 4],
    /// 8 random connection-nonce bytes (AEAD envelope).
    pub conn_nonce: [u8; 8],
    /// 16 random request key bytes.
    pub request_key: [u8; 16],
    /// 16 random request nonce bytes.
    pub request_nonce: [u8; 16],
    /// 1 random response-header byte.
    pub response_header: u8,
    /// Random padding bytes, length 0..=15.
    pub padding: Vec<u8>,
    /// Unix timestamp for authID / legacy id-prefix.
    pub unix_time: i64,
}

/// M-04 (решение владельца 31.12): ручной `Debug` с редацией — ключи /
/// нонсы / паддинг — секретный материал хендшейка (AGENTS §2); видны
/// только длина паддинга и timestamp.
impl std::fmt::Debug for HandshakeMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeMaterial")
            .field("auth_rand4", &"<redacted>")
            .field("conn_nonce", &"<redacted>")
            .field("request_key", &"<redacted>")
            .field("request_nonce", &"<redacted>")
            .field("response_header", &self.response_header)
            .field("padding_len", &self.padding.len())
            .field("unix_time", &self.unix_time)
            .finish()
    }
}

impl HandshakeMaterial {
    /// Generate production material from the OS CSPRNG and the supplied
    /// Unix timestamp.
    ///
    /// Time is injected explicitly (codec purity — the reference wires
    /// `ClientWithTimeFunc(ntp.Now)` the same way): callers pass
    /// `aeris_ntp::now_unix()` for NTP-offset awareness, or the bare
    /// system clock via [`now_unix`].
    ///
    /// Padding length follows the reference `mRand.Intn(16)` (0..=15).
    /// Fail-closed on CSPRNG failure.
    pub fn generate_with_time(rng: &mut dyn Rng, unix_time: i64) -> Result<Self> {
        let mut auth_rand4 = [0u8; 4];
        rng.fill_random(&mut auth_rand4)?;
        let mut conn_nonce = [0u8; 8];
        rng.fill_random(&mut conn_nonce)?;
        let mut request_key = [0u8; 16];
        rng.fill_random(&mut request_key)?;
        let mut request_nonce = [0u8; 16];
        rng.fill_random(&mut request_nonce)?;
        let mut response_header = [0u8; 1];
        rng.fill_random(&mut response_header)?;
        let mut len_byte = [0u8; 1];
        rng.fill_random(&mut len_byte)?;
        let padding_len = (len_byte[0] % 16) as usize;
        let mut padding = vec![0u8; padding_len];
        rng.fill_random(&mut padding)?;
        Ok(Self {
            auth_rand4,
            conn_nonce,
            request_key,
            request_nonce,
            response_header: response_header[0],
            padding,
            unix_time,
        })
    }

    /// Generate production material from the OS CSPRNG and the system clock.
    ///
    /// Byte-identical to the pre-NTP behavior (zero offset ⇒
    /// `aeris_ntp::now_unix() == now_unix()`); kept for callers that do
    /// not wire the NTP offset store.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self> {
        Self::generate_with_time(rng, now_unix())
    }
}

/// Reference `AutoSecurityType()` mapping: AES-128-GCM on amd64/s390x/arm64,
/// ChaCha20-Poly1305 elsewhere. Aeris targets Windows x64/arm64 → AES-128-GCM.
pub fn auto_security() -> u8 {
    match std::env::consts::ARCH {
        "x86_64" | "aarch64" | "s390x" => 3,
        _ => 4,
    }
}

fn io_to_error(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::new(ErrorKind::Eof, "stream ended")
    } else {
        Error::new(ErrorKind::Io, "stream error")
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Resolved VMess client configuration.
///
/// `security` must be a resolved wire byte (1/3/4/5); use [`auto_security`]
/// for the Mihomo `auto` cipher setting. The legacy wire format is selected
/// by `alter_id > 0` exactly like the reference `writeHandshake` branch; the
/// body pipeline follows the security byte. Mixed configurations (e.g.
/// legacy alter-id with an AEAD security byte) are passed through verbatim
/// for wire parity — the reference branches the handshake on `alterId` and
/// the body pipeline on `security` independently.
#[derive(Clone)]
pub struct VmessClient {
    alter_id: u32,
    security: u8,
    global_padding: bool,
    authenticated_length: bool,
    cmd_key: [u8; 16],
    alter_key: [u8; 16],
}

/// M-04 (решение владельца 31.12): ручной `Debug` с редацией —
/// `cmd_key`/`alter_key` производны от UUID (секретный материал,
/// AGENTS §2; kdf.rs); протокольные опции видны для диагностики.
impl std::fmt::Debug for VmessClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessClient")
            .field("alter_id", &self.alter_id)
            .field("security", &self.security)
            .field("global_padding", &self.global_padding)
            .field("authenticated_length", &self.authenticated_length)
            .field("cmd_key", &"<redacted>")
            .field("alter_key", &"<redacted>")
            .finish()
    }
}

impl VmessClient {
    /// Build a client from the raw 16-byte UUID and protocol options.
    pub fn new(
        uuid: &[u8; 16],
        alter_id: u32,
        security: u8,
        global_padding: bool,
        authenticated_length: bool,
    ) -> Result<Self> {
        if !matches!(security, 1 | 3 | 4 | 5) {
            return Err(Error::new(
                ErrorKind::UnsupportedSecurity,
                "vmess security byte",
            ));
        }
        let alter_key = if alter_id > 0 {
            kdf::alter_id_key(uuid)
        } else {
            [0u8; 16]
        };
        Ok(Self {
            alter_id,
            security,
            global_padding,
            authenticated_length,
            cmd_key: kdf::cmd_key(uuid),
            alter_key,
        })
    }

    /// The derived command key (secret — never log).
    pub fn cmd_key(&self) -> &[u8; 16] {
        &self.cmd_key
    }

    /// Establish a TCP session (command 1).
    pub async fn connect_tcp<S, R>(
        &self,
        stream: S,
        port: u16,
        dest: &Address,
        material: &HandshakeMaterial,
        rng: R,
    ) -> Result<VmessTcpSession<S, R>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Rng,
    {
        let (stream, state) = self
            .establish(stream, COMMAND_TCP, port, dest, material)
            .await?;
        Ok(VmessTcpSession {
            stream,
            state,
            rng,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
        })
    }

    /// Establish a UDP session (command 2): one body chunk per datagram.
    pub async fn connect_udp<S, R>(
        &self,
        stream: S,
        port: u16,
        dest: &Address,
        material: &HandshakeMaterial,
        rng: R,
    ) -> Result<VmessUdpSession<S, R>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Rng,
    {
        let (stream, state) = self
            .establish(stream, COMMAND_UDP, port, dest, material)
            .await?;
        Ok(VmessUdpSession {
            stream,
            state,
            rng,
            pending: Vec::new(),
            eof: false,
        })
    }

    /// Establish a packet-addr session (command 2 + magic destination):
    /// each datagram is framed `atyp ‖ addr ‖ BE16(port) ‖ payload` inside
    /// the body (reference: `packetaddr.NewBindConn`).
    pub async fn connect_packet_addr<S, R>(
        &self,
        stream: S,
        material: &HandshakeMaterial,
        rng: R,
    ) -> Result<VmessPacketAddrSession<S, R>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Rng,
    {
        let (magic_port, magic) = address::packet_addr_magic();
        let (stream, state) = self
            .establish(stream, COMMAND_UDP, magic_port, &magic, material)
            .await?;
        Ok(VmessPacketAddrSession {
            stream,
            state,
            rng,
            pending: Vec::new(),
            eof: false,
        })
    }

    /// Establish an XUDP/Mux session (command 3). `global_id`: 8 bytes;
    /// all-zero omits the field from the first frame (reference behavior:
    /// `if c.globalID != [8]byte{}`).
    pub async fn connect_xudp<S, R>(
        &self,
        stream: S,
        global_id: &[u8; 8],
        material: &HandshakeMaterial,
        rng: R,
    ) -> Result<VmessXudpSession<S, R>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Rng,
    {
        // Mux header carries no address; destinations ride in the frames.
        let dummy = Address::V4([0, 0, 0, 0]);
        let (stream, state) = self
            .establish(stream, COMMAND_MUX, 0, &dummy, material)
            .await?;
        Ok(VmessXudpSession {
            stream,
            state,
            rng,
            xudp: XudpSendState {
                global_id: *global_id,
                request_written: false,
            },
            stream_buf: Vec::new(),
            stream_pos: 0,
            eof: false,
        })
    }

    /// Shared handshake establishment: encode + write the request header,
    /// build the request-direction body writer. The response exchange and
    /// the response-direction reader stay lazy (see module docs).
    async fn establish<S>(
        &self,
        mut stream: S,
        command: u8,
        port: u16,
        dest: &Address,
        material: &HandshakeMaterial,
    ) -> Result<(S, SessionState)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let option = RequestHeader::compute_option(
            self.security,
            command,
            self.global_padding,
            self.authenticated_length,
        );
        let inputs = HandshakeInputs {
            cmd_key: &self.cmd_key,
            alter_key: &self.alter_key,
            security: self.security,
            command,
            port,
            address: dest,
            global_padding: self.global_padding,
            authenticated_length: self.authenticated_length,
            unix_time: material.unix_time,
            auth_rand4: material.auth_rand4,
            conn_nonce: material.conn_nonce,
            request_key: material.request_key,
            request_nonce: material.request_nonce,
            response_header: material.response_header,
            padding: &material.padding,
        };

        let legacy = self.alter_id > 0;
        let wire = if legacy {
            encode_handshake_legacy(&inputs)?
        } else {
            encode_handshake_aead(&inputs)?
        };
        stream.write_all(&wire).await.map_err(io_to_error)?;
        stream.flush().await.map_err(io_to_error)?;

        // Writer direction: outer parameters equal the request pair (response
        // direction is derived lazily by `establish_response_reader`).
        let writer = BodyWriter::new(
            self.security,
            option,
            &material.request_key,
            &material.request_nonce,
            &material.request_key,
            &material.request_nonce,
        )?;

        Ok((
            stream,
            SessionState {
                writer,
                ctx: ResponseContext {
                    legacy,
                    security: self.security,
                    option,
                    request_key: material.request_key,
                    request_nonce: material.request_nonce,
                    response_header: material.response_header,
                },
                reader: None,
            },
        ))
    }
}

// ---------------------------------------------------------------------------
// Lazy response exchange
// ---------------------------------------------------------------------------

/// Everything a session needs to finish the response exchange lazily.
struct ResponseContext {
    legacy: bool,
    security: u8,
    option: u8,
    request_key: [u8; 16],
    request_nonce: [u8; 16],
    response_header: u8,
}

/// Writer half + lazy reader half shared by all session kinds.
struct SessionState {
    writer: BodyWriter,
    ctx: ResponseContext,
    reader: Option<BodyReader>,
}

/// Exchange the response header on first use and build the body reader.
///
/// M-16б: `ctx`/`reader` — раздельные параметры (сплит-половины не
/// владеют [`SessionState`] целиком; тело единственно — AGENTS §3).
async fn ensure_reader<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    if reader.is_some() {
        return Ok(());
    }
    *reader = Some(
        establish_response_reader(
            stream,
            ctx.legacy,
            ctx.security,
            ctx.option,
            &ctx.request_key,
            &ctx.request_nonce,
            ctx.response_header,
        )
        .await?,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// M-16б (паритет-программа): общие тела сессий и сплит-половин
// (AGENTS §3 — логика НЕ дублируется: половины параметризуются
// состоянием, тела — единственные реализации).
// ---------------------------------------------------------------------------

/// Записать одну кодированную единицу тела в поток: [`BodyWriter`] →
/// wire → `write_all` + `flush`. Тело TCP/UDP/packet-addr/XUDP-сессий
/// и их send-половин.
async fn body_write<W, R>(
    stream: &mut W,
    writer: &mut BodyWriter,
    rng: &mut R,
    data: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
    R: Rng,
{
    let mut wire = Vec::new();
    writer.write(data, rng, &mut wire)?;
    stream.write_all(&wire).await.map_err(io_to_error)?;
    stream.flush().await.map_err(io_to_error)?;
    Ok(())
}

/// Общий приёмный насос UDP-сессий (M-16б): ленивый ридер ответа +
/// ОДИН сырой чтение из потока + `feed` в [`BodyReader`]; декодированные
/// чанки — в `sink`. EOF потока поднимает флаг `eof`. Тело UDP/
/// packet-addr/XUDP-сессий и их recv-половин.
///
/// Размер чтения унифицирован 64 KiB (XUDP ранее читал
/// [`crate::READ_CHUNK_SIZE`] — размер влияет ТОЛЬКО на гранулярность
/// чтений; семантика `feed`/фреймов не зависит от него).
async fn pump_datagrams<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
    sink: &mut Vec<Vec<u8>>,
    eof: &mut bool,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    ensure_reader(stream, ctx, reader).await?;
    let mut raw = vec![0u8; 65_536];
    let n = match stream.read(&mut raw).await.map_err(io_to_error)? {
        0 => {
            *eof = true;
            return Ok(());
        }
        n => n,
    };
    let reader = reader
        .as_mut()
        .expect("reader established by ensure_reader");
    let out = reader.feed(&raw[..n])?;
    sink.extend(out.chunks);
    if out.eof {
        *eof = true;
    }
    Ok(())
}

/// Тело приёма обычного UDP (M-16б): очередь `pending` + насос.
async fn udp_recv<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
    pending: &mut Vec<Vec<u8>>,
    eof: &mut bool,
) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    loop {
        if !pending.is_empty() {
            return Ok(pending.remove(0));
        }
        if *eof {
            return Err(Error::new(ErrorKind::Eof, "udp session closed"));
        }
        pump_datagrams(stream, ctx, reader, pending, eof).await?;
    }
}

/// Фрейм packet-addr: `atyp ‖ addr ‖ BE16(port) ‖ payload` (домены
/// отклоняет референс-сериализатор).
async fn packet_addr_send<S, R>(
    stream: &mut S,
    writer: &mut BodyWriter,
    rng: &mut R,
    port: u16,
    dest: &Address,
    payload: &[u8],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    let mut frame = Vec::with_capacity(19 + payload.len());
    address::write_packetaddr(&mut frame, port, dest)?;
    frame.extend_from_slice(payload);
    body_write(stream, writer, rng, &frame).await
}

/// Тело приёма packet-addr (M-16б): парсинг чанк-фреймов
/// `atyp ‖ addr ‖ BE16(port) ‖ payload`.
async fn packet_addr_recv<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
    pending: &mut Vec<(u16, Address, Vec<u8>)>,
    eof: &mut bool,
) -> Result<(u16, Address, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    loop {
        if !pending.is_empty() {
            let (port, addr, payload) = pending.remove(0);
            return Ok((port, addr, payload));
        }
        if *eof {
            return Err(Error::new(ErrorKind::Eof, "packet-addr session closed"));
        }
        let mut sink = Vec::new();
        pump_datagrams(stream, ctx, reader, &mut sink, eof).await?;
        for chunk in sink {
            let (consumed, port, addr) = address::read_packetaddr(&chunk, 0)?;
            pending.push((port, addr, chunk[consumed..].to_vec()));
        }
    }
}

/// XUDP-состояние отправки (M-16б): global ID + флаг первого фрейма —
/// единая форма сессии и send-половины.
struct XudpSendState {
    global_id: [u8; 8],
    request_written: bool,
}

/// Тело отправки XUDP (M-16б): первый фрейм несёт назначение + global
/// ID, последующие — keep-фреймы (референс-поведение ленивой записи).
async fn xudp_send<S, R>(
    stream: &mut S,
    writer: &mut BodyWriter,
    rng: &mut R,
    state: &mut XudpSendState,
    port: u16,
    dest: &Address,
    payload: &[u8],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    let frame = if state.request_written {
        xudp::encode_keep_frame(port, dest, payload)?
    } else {
        xudp::encode_first_frame(port, dest, &state.global_id, payload)?
    };
    state.request_written = true;
    body_write(stream, writer, rng, &frame).await
}

/// Сжать накопленный буфер XUDP (съесть потреблённые байты).
fn compact_stream_buf(stream_buf: &mut Vec<u8>, stream_pos: &mut usize) {
    if *stream_pos > 0 {
        stream_buf.drain(..*stream_pos);
        *stream_pos = 0;
    }
}

/// Тело приёма XUDP (M-16б): парсинг сервер-фреймов из накопленного
/// буфера + насос. `StatusEnd` — [`ErrorKind::Eof`]; keep/data-less
/// фреймы прозрачно пропускаются.
async fn xudp_recv<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
    stream_buf: &mut Vec<u8>,
    stream_pos: &mut usize,
    eof: &mut bool,
) -> Result<(Option<(u16, Address)>, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    loop {
        // Try to parse a frame from the accumulated stream buffer.
        loop {
            if *stream_pos >= stream_buf.len() {
                break;
            }
            match xudp::decode_server_frame(stream_buf, *stream_pos) {
                Ok((consumed, FrameEvent::Datagram { address, payload })) => {
                    *stream_pos += consumed;
                    compact_stream_buf(stream_buf, stream_pos);
                    return Ok((address, payload));
                }
                Ok((consumed, FrameEvent::End)) => {
                    *stream_pos += consumed;
                    *eof = true;
                    compact_stream_buf(stream_buf, stream_pos);
                    return Err(Error::new(ErrorKind::Eof, "xudp session ended"));
                }
                Ok((consumed, FrameEvent::Skipped)) => {
                    *stream_pos += consumed;
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Truncated => break,
                Err(e) => return Err(e),
            }
        }
        if *eof {
            return Err(Error::new(ErrorKind::Eof, "xudp session closed"));
        }
        let mut sink = Vec::new();
        pump_datagrams(stream, ctx, reader, &mut sink, eof).await?;
        for c in sink {
            stream_buf.extend_from_slice(&c);
        }
    }
}

/// Тело чтения TCP-сессии (M-16б): буфер + ленивый ридер + чанк-фид.
/// Сессия и сплит read-половина разделяют его (единственное тело).
async fn tcp_read<S>(
    stream: &mut S,
    ctx: &ResponseContext,
    reader: &mut Option<BodyReader>,
    read_buf: &mut Vec<u8>,
    read_pos: &mut usize,
    eof: &mut bool,
    buf: &mut [u8],
) -> Result<usize>
where
    S: AsyncRead + Unpin,
{
    loop {
        if *read_pos < read_buf.len() {
            let avail = read_buf.len() - *read_pos;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&read_buf[*read_pos..*read_pos + take]);
            *read_pos += take;
            if *read_pos == read_buf.len() {
                read_buf.clear();
                *read_pos = 0;
            }
            return Ok(take);
        }
        if *eof {
            return Ok(0);
        }
        ensure_reader(stream, ctx, reader).await?;
        let mut raw = vec![0u8; crate::READ_CHUNK_SIZE];
        let n = match stream.read(&mut raw).await.map_err(io_to_error)? {
            0 => {
                *eof = true;
                continue;
            }
            n => n,
        };
        let reader = reader
            .as_mut()
            .expect("reader established by ensure_reader");
        let out = reader.feed(&raw[..n])?;
        if !out.chunks.is_empty() {
            let mut decoded = Vec::new();
            for c in &out.chunks {
                decoded.extend_from_slice(c);
            }
            *read_buf = decoded;
            *read_pos = 0;
        }
        if out.eof {
            *eof = true;
        }
    }
}

/// Consume the server's response header from `stream` and build the
/// response-direction body reader.
///
/// The exchange mirrors the reference `readResponse` exactly:
///
/// * **legacy (alter-id > 0)**: a 4-byte CFB stream keyed with
///   `MD5(requestKey)` / `MD5(requestNonce)`; byte 0 must echo the request's
///   response header; byte 3 carries an extra command length to skip (raw
///   wire bytes). The CFB stream then **continues into the body** (reference:
///   `CreateReader(c.Conn, headerReader, ...)`) — the returned reader is
///   built on the pre-advanced stream.
/// * **AEAD**: `sealedLen(18) ‖ sealedHeader(headerLen+16)` with keys derived
///   from `SHA256(requestKey/Nonce)[:16]` plus the response salts; AAD = nil.
///
/// Aeris deviation (documented, stricter than the sing-vmess client): the
/// AEAD path validates the echo `plain[0] == response_header` — matching the
/// Xray client and the sing-vmess legacy client (fail-closed, D-35).
pub async fn establish_response_reader<S>(
    stream: &mut S,
    legacy: bool,
    security: u8,
    option: u8,
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
    response_header: u8,
) -> Result<BodyReader>
where
    S: AsyncRead + Unpin,
{
    let (outer_key, outer_nonce) = if legacy {
        kdf::legacy_response_keys(request_key, request_nonce)
    } else {
        kdf::aead_response_keys(request_key, request_nonce)
    };

    if legacy {
        let mut cfb = Cfb128::new_decrypt(&outer_key, &outer_nonce);
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.map_err(io_to_error)?;
        cfb.process(&mut buf);
        if buf[0] != response_header {
            return Err(Error::new(
                ErrorKind::BadResponseHeader,
                "legacy response echo",
            ));
        }
        // Byte 3 = extra command length to skip (raw wire bytes).
        let cmd_len = buf[3] as usize;
        if cmd_len > 0 {
            let mut skip = vec![0u8; cmd_len];
            stream.read_exact(&mut skip).await.map_err(io_to_error)?;
        }
        // The CFB stream continues into the body (reference semantics).
        BodyReader::with_legacy_stream(
            security,
            option,
            request_key,
            request_nonce,
            &outer_key,
            &outer_nonce,
            cfb,
        )
    } else {
        read_response_aead(stream, request_key, request_nonce, response_header).await?;
        BodyReader::new(
            security,
            option,
            request_key,
            request_nonce,
            &outer_key,
            &outer_nonce,
        )
    }
}

/// AEAD response: `sealedLen(18) ‖ sealedPayload(headerLen+16)`, AAD = nil.
///
/// Plaintext: `[respHeader, option, 0, 0]` (both reference servers send
/// exactly 4 bytes; Xray's command fallback appends `0x00 0x00`).
///
/// Deviation (stricter, documented): the sing-vmess client does not validate
/// the echo on the AEAD path (GCM integrity suffices); Aeris validates
/// `plain[0] == response_header` anyway — matching the Xray client and the
/// sing-vmess legacy client (fail-closed, D-35).
async fn read_response_aead<S>(
    stream: &mut S,
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
    expected_header: u8,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let (response_key, response_nonce) = kdf::aead_response_keys(request_key, request_nonce);
    let len_key = &kdf::kdf(&response_key, SALT_RESP_HEADER_LEN_KEY, &[])[..16];
    let len_nonce = &kdf::kdf(&response_nonce, SALT_RESP_HEADER_LEN_IV, &[])[..12];

    let mut len_seal = [0u8; 2 + crate::CIPHER_OVERHEAD];
    stream
        .read_exact(&mut len_seal)
        .await
        .map_err(io_to_error)?;
    let len_plain = aead_open(AeadAlgorithm::Aes128Gcm, len_key, len_nonce, &[], &len_seal)?;
    if len_plain.len() != 2 {
        return Err(Error::new(
            ErrorKind::BadChunkLength,
            "response length field",
        ));
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    let hdr_key = &kdf::kdf(&response_key, SALT_RESP_HEADER_PAYLOAD_KEY, &[])[..16];
    let hdr_nonce = &kdf::kdf(&response_nonce, SALT_RESP_HEADER_PAYLOAD_IV, &[])[..12];
    let mut hdr_seal = vec![0u8; header_len + crate::CIPHER_OVERHEAD];
    stream
        .read_exact(&mut hdr_seal)
        .await
        .map_err(io_to_error)?;
    let plain = aead_open(AeadAlgorithm::Aes128Gcm, hdr_key, hdr_nonce, &[], &hdr_seal)?;

    if plain.len() < 4 {
        return Err(Error::new(
            ErrorKind::BadResponseHeader,
            "response header size",
        ));
    }
    if plain[0] != expected_header {
        return Err(Error::new(
            ErrorKind::BadResponseHeader,
            "response header echo",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TCP session
// ---------------------------------------------------------------------------

/// An established VMess TCP session: application bytes stream through the
/// body pipeline transparently.
pub struct VmessTcpSession<S, R> {
    stream: S,
    state: SessionState,
    rng: R,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

impl<S, R> VmessTcpSession<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Rng,
{
    /// Write application bytes (split into body chunks internally).
    ///
    /// M-16б: тело — [`body_write`] (единое; [`VmessTcpWriteHalf`]
    /// делегирует в него же).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        body_write(
            &mut self.stream,
            &mut self.state.writer,
            &mut self.rng,
            data,
        )
        .await
    }

    /// Read up to `buf.len()` application bytes. Zero means EOF (zero-length
    /// chunk or stream end).
    ///
    /// M-16б: тело — [`tcp_read`] (единое; [`VmessTcpReadHalf`]
    /// делегирует в него же).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_read(
            &mut self.stream,
            &self.state.ctx,
            &mut self.state.reader,
            &mut self.read_buf,
            &mut self.read_pos,
            &mut self.eof,
            buf,
        )
        .await
    }

    /// Расщепить сессию на конкурентные read/write-половины (M-16б —
    /// паритет `VlessSession::split` / `TcpSession::split` (ss2022):
    /// TUN-мост требует full-duplex БЕЗ сериализации направлений;
    /// каунт-дисциплина тела направленно-независима — writer-каунт в
    /// write-половине, ридер/нонсы ответа в read-половине; ленивый
    /// ответ-хендшейк и legacy CFB-поток сохранены). Подстрим щепится
    /// `tokio::io::split` (половины независимы).
    pub fn split(self) -> (VmessTcpReadHalf<S>, VmessTcpWriteHalf<S, R>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        let VmessTcpSession {
            stream: _,
            state,
            rng,
            read_buf,
            read_pos,
            eof,
        } = self;
        let SessionState {
            writer,
            ctx,
            reader,
        } = state;
        (
            VmessTcpReadHalf {
                stream: read_stream,
                ctx,
                reader,
                read_buf,
                read_pos,
                eof,
            },
            VmessTcpWriteHalf {
                stream: write_stream,
                writer,
                rng,
            },
        )
    }
}

/// Read-половина расщеплённой [`VmessTcpSession`] (M-16б): ленивый
/// ответ-хендшейк + чанки тела (единое тело — [`tcp_read`]).
pub struct VmessTcpReadHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    ctx: ResponseContext,
    reader: Option<BodyReader>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

/// Write-половина расщеплённой [`VmessTcpSession`] (M-16б): чанки тела
/// (единое тело — [`body_write`]); writer-каунт нонсов — в половине
/// (направленная независимость).
pub struct VmessTcpWriteHalf<S, R> {
    stream: tokio::io::WriteHalf<S>,
    writer: BodyWriter,
    rng: R,
}

impl<S> VmessTcpReadHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Прочитать до `buf.len()` байт приложения (семантика сессии —
    /// [`VmessTcpSession::read`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tcp_read(
            &mut self.stream,
            &self.ctx,
            &mut self.reader,
            &mut self.read_buf,
            &mut self.read_pos,
            &mut self.eof,
            buf,
        )
        .await
    }
}

impl<S, R> VmessTcpWriteHalf<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    /// Записать байты приложения (семантика сессии —
    /// [`VmessTcpSession::write`]).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        body_write(&mut self.stream, &mut self.writer, &mut self.rng, data).await
    }
}

// ---------------------------------------------------------------------------
// UDP session
// ---------------------------------------------------------------------------

/// An established VMess UDP session: one body chunk per datagram. The
/// destination is fixed at connect time (reference: `clientPacketConn`
/// reports `c.destination` for every received datagram).
pub struct VmessUdpSession<S, R> {
    stream: S,
    state: SessionState,
    rng: R,
    pending: Vec<Vec<u8>>,
    eof: bool,
}

impl<S, R> VmessUdpSession<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Rng,
{
    /// Send one datagram.
    ///
    /// M-16б: тело — [`body_write`] (единое; [`VmessUdpSendHalf`]
    /// делегирует в него же).
    pub async fn send(&mut self, datagram: &[u8]) -> Result<()> {
        body_write(
            &mut self.stream,
            &mut self.state.writer,
            &mut self.rng,
            datagram,
        )
        .await
    }

    /// Receive the next datagram payload.
    ///
    /// M-16б: тело — [`udp_recv`] (единое; [`VmessUdpRecvHalf`]
    /// делегирует в него же).
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        udp_recv(
            &mut self.stream,
            &self.state.ctx,
            &mut self.state.reader,
            &mut self.pending,
            &mut self.eof,
        )
        .await
    }

    /// Расщепить сессию на НЕЗАВИСИМые send/recv-половины (M-16б —
    /// TUN-мост: конкурентные направления датаграмм без сериализации;
    /// тела — [`body_write`]/[`udp_recv`], состояния направленно
    /// раздельны). Подстрим щепится `tokio::io::split`.
    pub fn split(self) -> (VmessUdpSendHalf<S, R>, VmessUdpRecvHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        let VmessUdpSession {
            stream: _,
            state,
            rng,
            pending,
            eof,
        } = self;
        let SessionState {
            writer,
            ctx,
            reader,
        } = state;
        (
            VmessUdpSendHalf {
                stream: write_stream,
                writer,
                rng,
            },
            VmessUdpRecvHalf {
                stream: read_stream,
                ctx,
                reader,
                pending,
                eof,
            },
        )
    }
}

/// Send-половина расщеплённой [`VmessUdpSession`] (M-16б).
pub struct VmessUdpSendHalf<S, R> {
    stream: tokio::io::WriteHalf<S>,
    writer: BodyWriter,
    rng: R,
}

/// Recv-половина расщеплённой [`VmessUdpSession`] (M-16б).
pub struct VmessUdpRecvHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    ctx: ResponseContext,
    reader: Option<BodyReader>,
    pending: Vec<Vec<u8>>,
    eof: bool,
}

impl<S, R> VmessUdpSendHalf<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    /// Отправить одну датаграмму (семантика сессии —
    /// [`VmessUdpSession::send`]).
    pub async fn send(&mut self, datagram: &[u8]) -> Result<()> {
        body_write(&mut self.stream, &mut self.writer, &mut self.rng, datagram).await
    }
}

impl<S> VmessUdpRecvHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Принять следующую датаграмму (семантика сессии —
    /// [`VmessUdpSession::recv`]).
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        udp_recv(
            &mut self.stream,
            &self.ctx,
            &mut self.reader,
            &mut self.pending,
            &mut self.eof,
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Packet-addr session
// ---------------------------------------------------------------------------

/// An established packet-addr session: each datagram carries its own
/// destination inside the body (`atyp ‖ addr ‖ BE16(port) ‖ payload`).
/// Domains are rejected by the reference serializer.
pub struct VmessPacketAddrSession<S, R> {
    stream: S,
    state: SessionState,
    rng: R,
    pending: Vec<(u16, Address, Vec<u8>)>,
    eof: bool,
}

impl<S, R> VmessPacketAddrSession<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Rng,
{
    /// Send one framed datagram. Domains are rejected
    /// (reference: `ErrFqdnUnsupported`).
    ///
    /// M-16б: тело — [`packet_addr_send`] (единое;
    /// [`VmessPacketAddrSendHalf`] делегирует в него же).
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        packet_addr_send(
            &mut self.stream,
            &mut self.state.writer,
            &mut self.rng,
            port,
            dest,
            payload,
        )
        .await
    }

    /// Receive the next framed datagram `(port, address, payload)`.
    ///
    /// M-16б: тело — [`packet_addr_recv`] (единое;
    /// [`VmessPacketAddrRecvHalf`] делегирует в него же).
    pub async fn recv(&mut self) -> Result<(u16, Address, Vec<u8>)> {
        packet_addr_recv(
            &mut self.stream,
            &self.state.ctx,
            &mut self.state.reader,
            &mut self.pending,
            &mut self.eof,
        )
        .await
    }

    /// Расщепить сессию на НЕЗАВИСИМые send/recv-половины (M-16б —
    /// дисциплина [`VmessUdpSession::split`]).
    pub fn split(self) -> (VmessPacketAddrSendHalf<S, R>, VmessPacketAddrRecvHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        let VmessPacketAddrSession {
            stream: _,
            state,
            rng,
            pending,
            eof,
        } = self;
        let SessionState {
            writer,
            ctx,
            reader,
        } = state;
        (
            VmessPacketAddrSendHalf {
                stream: write_stream,
                writer,
                rng,
            },
            VmessPacketAddrRecvHalf {
                stream: read_stream,
                ctx,
                reader,
                pending,
                eof,
            },
        )
    }
}

/// Send-половина расщеплённой [`VmessPacketAddrSession`] (M-16б).
pub struct VmessPacketAddrSendHalf<S, R> {
    stream: tokio::io::WriteHalf<S>,
    writer: BodyWriter,
    rng: R,
}

/// Recv-половина расщеплённой [`VmessPacketAddrSession`] (M-16б).
pub struct VmessPacketAddrRecvHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    ctx: ResponseContext,
    reader: Option<BodyReader>,
    pending: Vec<(u16, Address, Vec<u8>)>,
    eof: bool,
}

impl<S, R> VmessPacketAddrSendHalf<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    /// Отправить один фрейм-датаграмму (семантика сессии —
    /// [`VmessPacketAddrSession::send`]).
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        packet_addr_send(
            &mut self.stream,
            &mut self.writer,
            &mut self.rng,
            port,
            dest,
            payload,
        )
        .await
    }
}

impl<S> VmessPacketAddrRecvHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Принять следующий фрейм-датаграмму (семантика сессии —
    /// [`VmessPacketAddrSession::recv`]).
    pub async fn recv(&mut self) -> Result<(u16, Address, Vec<u8>)> {
        packet_addr_recv(
            &mut self.stream,
            &self.ctx,
            &mut self.reader,
            &mut self.pending,
            &mut self.eof,
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// XUDP session
// ---------------------------------------------------------------------------

/// An established XUDP/Mux session: datagrams are framed into XUDP frames
/// inside the ordinary body pipeline; server frames are parsed from the
/// decoded stream. The first frame written carries the destination + global
/// ID (written lazily with the first payload, reference behavior).
pub struct VmessXudpSession<S, R> {
    stream: S,
    state: SessionState,
    rng: R,
    xudp: XudpSendState,
    stream_buf: Vec<u8>,
    stream_pos: usize,
    eof: bool,
}

impl<S, R> VmessXudpSession<S, R>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Rng,
{
    /// Send one datagram as an XUDP frame to `(port, dest)` (first frame
    /// carries the destination + global ID; subsequent frames are keep
    /// frames).
    ///
    /// M-16б: тело — [`xudp_send`] (единое; [`VmessXudpSendHalf`]
    /// делегирует в него же).
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        xudp_send(
            &mut self.stream,
            &mut self.state.writer,
            &mut self.rng,
            &mut self.xudp,
            port,
            dest,
            payload,
        )
        .await
    }

    /// Receive the next server datagram `(Option<(port, source)>, payload)`.
    ///
    /// `StatusEnd` surfaces as [`ErrorKind::Eof`]; keep-alive and data-less
    /// frames are skipped transparently.
    ///
    /// M-16б: тело — [`xudp_recv`] (единое; [`VmessXudpRecvHalf`]
    /// делегирует в него же).
    pub async fn recv(&mut self) -> Result<(Option<(u16, Address)>, Vec<u8>)> {
        xudp_recv(
            &mut self.stream,
            &self.state.ctx,
            &mut self.state.reader,
            &mut self.stream_buf,
            &mut self.stream_pos,
            &mut self.eof,
        )
        .await
    }

    /// Расщепить сессию на НЕЗАВИСИМые send/recv-половины (M-16б —
    /// дисциплина [`VmessUdpSession::split`]; тела — [`xudp_send`]/
    /// [`xudp_recv`]).
    pub fn split(self) -> (VmessXudpSendHalf<S, R>, VmessXudpRecvHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        let VmessXudpSession {
            stream: _,
            state,
            rng,
            xudp,
            stream_buf,
            stream_pos,
            eof,
        } = self;
        let SessionState {
            writer,
            ctx,
            reader,
        } = state;
        (
            VmessXudpSendHalf {
                stream: write_stream,
                writer,
                rng,
                xudp,
            },
            VmessXudpRecvHalf {
                stream: read_stream,
                ctx,
                reader,
                stream_buf,
                stream_pos,
                eof,
            },
        )
    }
}

/// Send-половина расщеплённой [`VmessXudpSession`] (M-16б).
pub struct VmessXudpSendHalf<S, R> {
    stream: tokio::io::WriteHalf<S>,
    writer: BodyWriter,
    rng: R,
    xudp: XudpSendState,
}

/// Recv-половина расщеплённой [`VmessXudpSession`] (M-16б).
pub struct VmessXudpRecvHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    ctx: ResponseContext,
    reader: Option<BodyReader>,
    stream_buf: Vec<u8>,
    stream_pos: usize,
    eof: bool,
}

impl<S, R> VmessXudpSendHalf<S, R>
where
    S: AsyncWrite + Unpin,
    R: Rng,
{
    /// Отправить одну датаграмму XUDP-фреймом (семантика сессии —
    /// [`VmessXudpSession::send`]).
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        xudp_send(
            &mut self.stream,
            &mut self.writer,
            &mut self.rng,
            &mut self.xudp,
            port,
            dest,
            payload,
        )
        .await
    }
}

impl<S> VmessXudpRecvHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Принять следующую сервер-датаграмму (семантика сессии —
    /// [`VmessXudpSession::recv`]).
    pub async fn recv(&mut self) -> Result<(Option<(u16, Address)>, Vec<u8>)> {
        xudp_recv(
            &mut self.stream,
            &self.ctx,
            &mut self.reader,
            &mut self.stream_buf,
            &mut self.stream_pos,
            &mut self.eof,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_debug_redacts_secrets() {
        // M-04 (решение владельца 31.12): ключи/нонсы/паддинг —
        // секретный материал хендшейка (AGENTS §2).
        let mut rng = OsRng;
        let material = HandshakeMaterial::generate(&mut rng).expect("material");
        let dbg = format!("{material:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(dbg.contains("padding_len"), "{dbg}");
    }

    #[test]
    fn client_debug_redacts_keys() {
        // M-04 (решение владельца 31.12): cmd_key/alter_key производны
        // от UUID (kdf.rs) — секретный материал.
        let uuid = [7u8; 16];
        let client = VmessClient::new(&uuid, 0, 3, false, false).expect("client");
        let dbg = format!("{client:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(dbg.contains("alter_id"), "{dbg}");
    }

    // -- M-16б (паритет-программа): сплит-половины ---------------------------
    //
    // Сессии конструируются НАПРУМУЮ (без хендшейка): тело теста —
    // синтетическое состояние (security 5 = none, option 0 — тело
    // сырого пропускания в оба направления) + тест-«сервер», который
    // выдаёт ответ-заголовок и эхо-возвращает байты. XUDP-половины
    // не покрыты здесь: сервер-сторона требует декодера клиент-фреймов
    // (вне объёма кодека) — паритет подтверждается общим телом
    // (`xudp_send`/`xudp_recv`) + interop-гейтом реального Xray.

    /// Синтетическое состояние сессии для тестов сплита.
    fn synthetic_state(
        request_key: [u8; 16],
        request_nonce: [u8; 16],
        response_header: u8,
    ) -> SessionState {
        SessionState {
            writer: BodyWriter::new(
                5,
                0,
                &request_key,
                &request_nonce,
                &request_key,
                &request_nonce,
            )
            .expect("writer"),
            ctx: ResponseContext {
                legacy: false,
                security: 5,
                option: 0,
                request_key,
                request_nonce,
                response_header,
            },
            reader: None,
        }
    }

    /// Выдать ответ-заголовок как референс-сервер (AEAD-путь):
    /// `sealedLen(18) ‖ sealedHeader(4+16)`, открытое —
    /// `[response_header, option, 0, 0]`.
    async fn write_response_header<W>(
        stream: &mut W,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        response_header: u8,
        option: u8,
    ) where
        W: tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        let (response_key, response_nonce) = kdf::aead_response_keys(request_key, request_nonce);
        let len_key = &kdf::kdf(&response_key, SALT_RESP_HEADER_LEN_KEY, &[])[..16];
        let len_nonce = &kdf::kdf(&response_nonce, SALT_RESP_HEADER_LEN_IV, &[])[..12];
        let len_seal = crate::crypto::aead_seal(
            AeadAlgorithm::Aes128Gcm,
            len_key,
            len_nonce,
            &[],
            &(4u16).to_be_bytes(),
        )
        .expect("len seal");
        let hdr_key = &kdf::kdf(&response_key, SALT_RESP_HEADER_PAYLOAD_KEY, &[])[..16];
        let hdr_nonce = &kdf::kdf(&response_nonce, SALT_RESP_HEADER_PAYLOAD_IV, &[])[..12];
        let plain = [response_header, option, 0, 0];
        let hdr_seal =
            crate::crypto::aead_seal(AeadAlgorithm::Aes128Gcm, hdr_key, hdr_nonce, &[], &plain)
                .expect("hdr seal");
        stream.write_all(&len_seal).await.expect("len seal");
        stream.write_all(&hdr_seal).await.expect("hdr seal");
        stream.flush().await.expect("flush");
    }

    /// Тест-«сервер»: ответ-заголовок + сырое эхо (прочитанное —
    /// обратно), до закрытия клиентом.
    async fn echo_server<S>(
        mut stream: S,
        request_key: [u8; 16],
        request_nonce: [u8; 16],
        response_header: u8,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        write_response_header(
            &mut stream,
            &request_key,
            &request_nonce,
            response_header,
            0,
        )
        .await;
        let mut buf = vec![0u8; 65_536];
        loop {
            match stream.read(&mut buf).await.expect("server read") {
                0 => break,
                n => {
                    stream.write_all(&buf[..n]).await.expect("server echo");
                    stream.flush().await.expect("server flush");
                }
            }
        }
    }

    const SPLIT_KEY: [u8; 16] = [0xA5; 16];
    const SPLIT_NONCE: [u8; 16] = [0x5C; 16];
    const SPLIT_HEADER: u8 = 0x07;

    #[tokio::test]
    async fn tcp_split_halves_round_trip() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let session = VmessTcpSession {
            stream: client_stream,
            state: synthetic_state(SPLIT_KEY, SPLIT_NONCE, SPLIT_HEADER),
            rng: OsRng,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
        };
        let server = tokio::spawn(echo_server(
            server_stream,
            SPLIT_KEY,
            SPLIT_NONCE,
            SPLIT_HEADER,
        ));
        let (mut reader, mut writer) = session.split();
        writer
            .write(b"vmess-split-echo")
            .await
            .expect("write via half");
        let mut got = Vec::new();
        while got.len() < b"vmess-split-echo".len() {
            let mut tmp = [0u8; 32];
            let n = reader.read(&mut tmp).await.expect("read via half");
            assert!(n > 0, "unexpected EOF");
            got.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(got, b"vmess-split-echo");
        server.abort();
    }

    #[tokio::test]
    async fn udp_split_halves_round_trip() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let session = VmessUdpSession {
            stream: client_stream,
            state: synthetic_state(SPLIT_KEY, SPLIT_NONCE, SPLIT_HEADER),
            rng: OsRng,
            pending: Vec::new(),
            eof: false,
        };
        let server = tokio::spawn(echo_server(
            server_stream,
            SPLIT_KEY,
            SPLIT_NONCE,
            SPLIT_HEADER,
        ));
        let (mut sender, mut receiver) = session.split();
        sender.send(b"datagram-1").await.expect("send via half");
        let got = receiver.recv().await.expect("recv via half");
        assert_eq!(got, b"datagram-1");
        server.abort();
    }

    #[tokio::test]
    async fn packet_addr_split_halves_round_trip() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let session = VmessPacketAddrSession {
            stream: client_stream,
            state: synthetic_state(SPLIT_KEY, SPLIT_NONCE, SPLIT_HEADER),
            rng: OsRng,
            pending: Vec::new(),
            eof: false,
        };
        let server = tokio::spawn(echo_server(
            server_stream,
            SPLIT_KEY,
            SPLIT_NONCE,
            SPLIT_HEADER,
        ));
        let (mut sender, mut receiver) = session.split();
        let dest = Address::V4([127, 0, 0, 1]);
        sender
            .send(443, &dest, b"pa-payload")
            .await
            .expect("send via half");
        let (port, addr, payload) = receiver.recv().await.expect("recv via half");
        assert_eq!(port, 443);
        assert_eq!(addr, dest);
        assert_eq!(payload, b"pa-payload");
        server.abort();
    }
}
