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
            global_id: *global_id,
            request_written: false,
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
async fn ensure_reader<S>(stream: &mut S, state: &mut SessionState) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    if state.reader.is_some() {
        return Ok(());
    }
    // Copy out the context fields (avoids borrow-checker friction).
    let (legacy, security, option) = (state.ctx.legacy, state.ctx.security, state.ctx.option);
    let (request_key, request_nonce) = (state.ctx.request_key, state.ctx.request_nonce);
    let response_header = state.ctx.response_header;
    state.reader = Some(
        establish_response_reader(
            stream,
            legacy,
            security,
            option,
            &request_key,
            &request_nonce,
            response_header,
        )
        .await?,
    );
    Ok(())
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
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        let mut wire = Vec::new();
        self.state.writer.write(data, &mut self.rng, &mut wire)?;
        self.stream.write_all(&wire).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Read up to `buf.len()` application bytes. Zero means EOF (zero-length
    /// chunk or stream end).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let avail = self.read_buf.len() - self.read_pos;
                let take = avail.min(buf.len());
                buf[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            ensure_reader(&mut self.stream, &mut self.state).await?;
            let mut raw = vec![0u8; crate::READ_CHUNK_SIZE];
            let n = match self.stream.read(&mut raw).await.map_err(io_to_error)? {
                0 => {
                    self.eof = true;
                    continue;
                }
                n => n,
            };
            let reader = self
                .state
                .reader
                .as_mut()
                .expect("reader established by ensure_reader");
            let out = reader.feed(&raw[..n])?;
            if !out.chunks.is_empty() {
                let mut decoded = Vec::new();
                for c in &out.chunks {
                    decoded.extend_from_slice(c);
                }
                self.read_buf = decoded;
                self.read_pos = 0;
            }
            if out.eof {
                self.eof = true;
            }
        }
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
    pub async fn send(&mut self, datagram: &[u8]) -> Result<()> {
        let mut wire = Vec::new();
        self.state
            .writer
            .write(datagram, &mut self.rng, &mut wire)?;
        self.stream.write_all(&wire).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Receive the next datagram payload.
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            if !self.pending.is_empty() {
                return Ok(self.pending.remove(0));
            }
            if self.eof {
                return Err(Error::new(ErrorKind::Eof, "udp session closed"));
            }
            ensure_reader(&mut self.stream, &mut self.state).await?;
            let mut raw = vec![0u8; 65_536];
            let n = match self.stream.read(&mut raw).await.map_err(io_to_error)? {
                0 => {
                    self.eof = true;
                    continue;
                }
                n => n,
            };
            let reader = self
                .state
                .reader
                .as_mut()
                .expect("reader established by ensure_reader");
            let out = reader.feed(&raw[..n])?;
            self.pending.extend(out.chunks);
            if out.eof {
                self.eof = true;
            }
        }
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
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(19 + payload.len());
        address::write_packetaddr(&mut frame, port, dest)?;
        frame.extend_from_slice(payload);
        let mut wire = Vec::new();
        self.state.writer.write(&frame, &mut self.rng, &mut wire)?;
        self.stream.write_all(&wire).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Receive the next framed datagram `(port, address, payload)`.
    pub async fn recv(&mut self) -> Result<(u16, Address, Vec<u8>)> {
        loop {
            if !self.pending.is_empty() {
                let (port, addr, payload) = self.pending.remove(0);
                return Ok((port, addr, payload));
            }
            if self.eof {
                return Err(Error::new(ErrorKind::Eof, "packet-addr session closed"));
            }
            ensure_reader(&mut self.stream, &mut self.state).await?;
            let mut raw = vec![0u8; 65_536];
            let n = match self.stream.read(&mut raw).await.map_err(io_to_error)? {
                0 => {
                    self.eof = true;
                    continue;
                }
                n => n,
            };
            let reader = self
                .state
                .reader
                .as_mut()
                .expect("reader established by ensure_reader");
            let out = reader.feed(&raw[..n])?;
            for chunk in out.chunks {
                let (consumed, port, addr) = address::read_packetaddr(&chunk, 0)?;
                let payload = chunk[consumed..].to_vec();
                self.pending.push((port, addr, payload));
            }
            if out.eof {
                self.eof = true;
            }
        }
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
    global_id: [u8; 8],
    request_written: bool,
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
    pub async fn send(&mut self, port: u16, dest: &Address, payload: &[u8]) -> Result<()> {
        let frame = if self.request_written {
            xudp::encode_keep_frame(port, dest, payload)?
        } else {
            xudp::encode_first_frame(port, dest, &self.global_id, payload)?
        };
        self.request_written = true;
        let mut wire = Vec::new();
        self.state.writer.write(&frame, &mut self.rng, &mut wire)?;
        self.stream.write_all(&wire).await.map_err(io_to_error)?;
        self.stream.flush().await.map_err(io_to_error)?;
        Ok(())
    }

    /// Receive the next server datagram `(Option<(port, source)>, payload)`.
    ///
    /// `StatusEnd` surfaces as [`ErrorKind::Eof`]; keep-alive and data-less
    /// frames are skipped transparently.
    pub async fn recv(&mut self) -> Result<(Option<(u16, Address)>, Vec<u8>)> {
        loop {
            // Try to parse a frame from the accumulated stream buffer.
            loop {
                if self.stream_pos >= self.stream_buf.len() {
                    break;
                }
                match xudp::decode_server_frame(&self.stream_buf, self.stream_pos) {
                    Ok((consumed, FrameEvent::Datagram { address, payload })) => {
                        self.stream_pos += consumed;
                        self.compact();
                        return Ok((address, payload));
                    }
                    Ok((consumed, FrameEvent::End)) => {
                        self.stream_pos += consumed;
                        self.eof = true;
                        self.compact();
                        return Err(Error::new(ErrorKind::Eof, "xudp session ended"));
                    }
                    Ok((consumed, FrameEvent::Skipped)) => {
                        self.stream_pos += consumed;
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::Truncated => break,
                    Err(e) => return Err(e),
                }
            }
            if self.eof {
                return Err(Error::new(ErrorKind::Eof, "xudp session closed"));
            }
            ensure_reader(&mut self.stream, &mut self.state).await?;
            let mut raw = vec![0u8; crate::READ_CHUNK_SIZE];
            let n = match self.stream.read(&mut raw).await.map_err(io_to_error)? {
                0 => {
                    self.eof = true;
                    continue;
                }
                n => n,
            };
            let reader = self
                .state
                .reader
                .as_mut()
                .expect("reader established by ensure_reader");
            let out = reader.feed(&raw[..n])?;
            for c in out.chunks {
                self.stream_buf.extend_from_slice(&c);
            }
            if out.eof {
                self.eof = true;
            }
        }
    }

    fn compact(&mut self) {
        if self.stream_pos > 0 {
            self.stream_buf.drain(..self.stream_pos);
            self.stream_pos = 0;
        }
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
}
