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

/// Current Unix time in seconds (system clock; NTP sync is out of scope).
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One-shot handshake randomness + timestamp.
#[derive(Debug, Clone)]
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

impl HandshakeMaterial {
    /// Generate production material from the OS CSPRNG and system clock.
    ///
    /// Padding length follows the reference `mRand.Intn(16)` (0..=15).
    /// Fail-closed on CSPRNG failure.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self> {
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
            unix_time: now_unix(),
        })
    }
}

/// Reference `AutoSecurityType()` mapping: AES-128-GCM on amd64/s390x/arm64,
/// ChaCha20-Poly1305 elsewhere. Aeris targets Windows x64/arm64 → AES-128-GCM.
pub fn auto_security() -> u8 {
    match std::env::consts::ARCH {
        "x86_64" | "aarch64" | "s390x" => 3,
        // J (D-54 б3 с2): Aeris ships Windows x64/arm64 only — the chacha
        // fallback arm is unreachable on supported platforms (the reference
        // keeps it for other ISAs).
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
#[derive(Debug, Clone)]
pub struct VmessClient {
    alter_id: u32,
    security: u8,
    global_padding: bool,
    authenticated_length: bool,
    cmd_key: [u8; 16],
    alter_key: [u8; 16],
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
    // J (D-54 б3 с2): unreachable — len_seal is a fixed 18-byte buffer, so a
    // valid GCM open always yields exactly 2 plaintext bytes; the check is
    // defensive fidelity for the variable-length reference reader.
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

    /// Minimal in-memory `AsyncRead` over a byte slice.
    struct SliceReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> SliceReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }
    }

    impl tokio::io::AsyncRead for SliceReader<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let n = (self.data.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Stream that fails every read with a fixed io error kind.
    struct FailingReader(std::io::ErrorKind);

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                self.0,
                "test stream failure with detail that must never surface",
            )))
        }
    }

    /// RNG filling every byte with a fixed value (deterministic material).
    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf.iter_mut() {
                *b = self.0;
            }
            Ok(())
        }
    }

    /// RNG that must never be called by the path under test.
    struct NoRng;

    impl Rng for NoRng {
        fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
            Err(Error::new(
                ErrorKind::CsprngFailure,
                "path must not draw randomness",
            ))
        }
    }

    /// `unwrap_err` alternative: the Ok type ([`BodyReader`]) intentionally
    /// does not implement Debug (it holds decrypted wire bytes — secret
    /// hygiene), so the panic-free extraction goes through a match.
    fn err_of<T>(r: Result<T>) -> Error {
        match r {
            Err(e) => e,
            Ok(_) => panic!("expected an error, got Ok"),
        }
    }

    #[tokio::test]
    async fn io_error_classification() {
        let req_key = [0u8; 16];
        let req_nonce = [0u8; 16];
        // UnexpectedEof → Eof classification.
        let mut r = FailingReader(std::io::ErrorKind::UnexpectedEof);
        let e =
            err_of(establish_response_reader(&mut r, true, 1, 1, &req_key, &req_nonce, 0x5a).await);
        assert_eq!(e.kind(), ErrorKind::Eof);
        // Generic io error → Io classification; the underlying message never
        // surfaces (no leak of stream context).
        let mut r = FailingReader(std::io::ErrorKind::ConnectionReset);
        let e =
            err_of(establish_response_reader(&mut r, true, 1, 1, &req_key, &req_nonce, 0x5a).await);
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "stream error");
        assert!(!e.to_string().contains("test stream failure"));
    }

    #[test]
    fn os_rng_and_clock() {
        let mut rng = OsRng;
        let mut buf = [0u8; 32];
        rng.fill_random(&mut buf).expect("os rng");
        // Two independent fills must differ (sanity; collision ~2^-256).
        let mut buf2 = [0u8; 32];
        rng.fill_random(&mut buf2).expect("os rng");
        assert_ne!(buf, buf2);
        // System clock is well past the VMess era (NTP sync out of scope).
        assert!(now_unix() > 1_700_000_000);
    }

    #[test]
    fn handshake_material_generation() {
        // Padding length follows the reference mRand.Intn(16) = byte % 16.
        let m = HandshakeMaterial::generate(&mut FixedRng(0xFF)).unwrap();
        assert_eq!(m.padding.len(), 15); // 255 % 16
        assert_eq!(m.padding, vec![0xFF; 15]);
        assert_eq!(m.response_header, 0xFF);
        assert_eq!(m.auth_rand4, [0xFF; 4]);
        assert_eq!(m.conn_nonce, [0xFF; 8]);
        assert_eq!(m.request_key, [0xFF; 16]);
        assert_eq!(m.request_nonce, [0xFF; 16]);
        assert!(m.unix_time > 1_700_000_000);

        // Zero draw → empty padding boundary.
        let m0 = HandshakeMaterial::generate(&mut FixedRng(0x00)).unwrap();
        assert!(m0.padding.is_empty());

        // Fail-closed: an RNG failure anywhere aborts generation.
        struct FailingRng;
        impl Rng for FailingRng {
            fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
                Err(Error::new(ErrorKind::CsprngFailure, "test rng failure"))
            }
        }
        let mut failing = FailingRng;
        assert_eq!(
            HandshakeMaterial::generate(&mut failing)
                .unwrap_err()
                .kind(),
            ErrorKind::CsprngFailure
        );
    }

    #[test]
    fn client_config_validation() {
        let uuid = [0x39u8; 16];
        // Unsupported security bytes → fail-closed with a static detail
        // string (no secret material can reach errors — D-35).
        for bad in [0u8, 2, 6, 255] {
            let e = VmessClient::new(&uuid, 0, bad, false, false).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::UnsupportedSecurity);
            assert_eq!(e.detail(), "vmess security byte");
        }
        // Accepted modes resolve; the alter-id key branch differs.
        for ok in [1u8, 3, 4, 5] {
            let c = VmessClient::new(&uuid, 0, ok, false, false).unwrap();
            let legacy = VmessClient::new(&uuid, 65, ok, true, true).unwrap();
            assert_eq!(c.cmd_key(), legacy.cmd_key());
        }
        // cmd key wiring: derived from the uuid via the documented chain.
        let c = VmessClient::new(&uuid, 1, 3, false, false).unwrap();
        assert_eq!(c.cmd_key(), &kdf::cmd_key(&uuid));
        // The alter-id chain element differs from the raw uuid.
        assert_ne!(kdf::alter_id_key(&uuid), uuid);
    }

    #[tokio::test]
    async fn legacy_response_reader_paths() {
        use tokio::io::AsyncReadExt;

        let req_key = [0x11u8; 16];
        let req_nonce = [0x22u8; 16];
        let resp_header = 0x5a;
        let (rk, rn) = kdf::legacy_response_keys(&req_key, &req_nonce);

        // Echo mismatch → BadResponseHeader.
        let mut head = [0x00u8, 1, 0, 0];
        Cfb128::new_encrypt(&rk, &rn).process(&mut head);
        let mut r = SliceReader::new(&head);
        let e = err_of(
            establish_response_reader(&mut r, true, 1, 1, &req_key, &req_nonce, resp_header).await,
        );
        assert_eq!(e.kind(), ErrorKind::BadResponseHeader);

        // (b) Extra command bytes are skipped raw; the CFB stream state
        // after the 4-byte header continues into the body.
        let mut stream = Cfb128::new_encrypt(&rk, &rn);
        let mut head = [resp_header, 1, 0, 3]; // byte 3: cmd_len = 3
        stream.process(&mut head);
        let mut wire = head.to_vec();
        wire.extend_from_slice(&[0xDE, 0xAD, 0xBE]); // raw skip bytes
        let piece = [0xAAu8, 0xBB];
        let mut body = Vec::new();
        body.extend_from_slice(&6u16.to_be_bytes()); // 4 (checksum) + 2 (piece)
        body.extend_from_slice(&crate::hash::fnv1a32(&piece).to_be_bytes());
        body.extend_from_slice(&piece);
        stream.process(&mut body);
        wire.extend_from_slice(&body);

        let mut r = SliceReader::new(&wire);
        let mut reader =
            establish_response_reader(&mut r, true, 1, 1, &req_key, &req_nonce, resp_header)
                .await
                .unwrap();
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).await.unwrap();
        let out = reader.feed(&rest).unwrap();
        assert_eq!(out.chunks.len(), 1);
        assert_eq!(&out.chunks[0], &piece[..]);
    }

    #[tokio::test]
    async fn aead_response_reader_paths() {
        let req_key = [0x11u8; 16];
        let req_nonce = [0x22u8; 16];
        let resp_header = 0x5a;
        let resp_key_full = kdf::aead_response_keys(&req_key, &req_nonce);
        let (rk, rn) = resp_key_full;
        let len_key_full = kdf::kdf(&rk, kdf::SALT_RESP_HEADER_LEN_KEY, &[]);
        let len_nonce_full = kdf::kdf(&rn, kdf::SALT_RESP_HEADER_LEN_IV, &[]);
        let hdr_key_full = kdf::kdf(&rk, kdf::SALT_RESP_HEADER_PAYLOAD_KEY, &[]);
        let hdr_nonce_full = kdf::kdf(&rn, kdf::SALT_RESP_HEADER_PAYLOAD_IV, &[]);
        let len_key = &len_key_full[..16];
        let len_nonce = &len_nonce_full[..12];
        let hdr_key = &hdr_key_full[..16];
        let hdr_nonce = &hdr_nonce_full[..12];

        // Build `sealedLen ‖ sealedHeader` for a chosen header plaintext.
        let wire_for = |hdr_plain: &[u8]| {
            let len_seal = crate::crypto::aead_seal(
                AeadAlgorithm::Aes128Gcm,
                len_key,
                len_nonce,
                &[],
                &(hdr_plain.len() as u16).to_be_bytes(),
            )
            .unwrap();
            let hdr_seal = crate::crypto::aead_seal(
                AeadAlgorithm::Aes128Gcm,
                hdr_key,
                hdr_nonce,
                &[],
                hdr_plain,
            )
            .unwrap();
            let mut w = len_seal;
            w.extend_from_slice(&hdr_seal);
            w
        };

        // (a) Corrupted length seal → auth failure propagates.
        let mut wire = wire_for(&[resp_header, 5, 0, 0]);
        wire[0] ^= 0xFF;
        let mut r = SliceReader::new(&wire);
        assert_eq!(
            err_of(
                establish_response_reader(&mut r, false, 3, 5, &req_key, &req_nonce, resp_header)
                    .await
            )
            .kind(),
            ErrorKind::AuthFailed
        );

        // (b) Header plaintext shorter than 4 bytes.
        let wire = wire_for(&[resp_header, 5, 0]);
        let mut r = SliceReader::new(&wire);
        assert_eq!(
            err_of(
                establish_response_reader(&mut r, false, 3, 5, &req_key, &req_nonce, resp_header)
                    .await
            )
            .kind(),
            ErrorKind::BadResponseHeader
        );

        // (c) Echo mismatch (documented stricter-than-reference deviation).
        let wire = wire_for(&[0x00, 5, 0, 0]);
        let mut r = SliceReader::new(&wire);
        assert_eq!(
            err_of(
                establish_response_reader(&mut r, false, 3, 5, &req_key, &req_nonce, resp_header)
                    .await
            )
            .kind(),
            ErrorKind::BadResponseHeader
        );

        // (d) Happy path: reader established on response-direction keys;
        // a gcm stream chunk (option 5, no gp → no randomness draws) decodes.
        let wire = wire_for(&[resp_header, 5, 0, 0]);
        let mut r = SliceReader::new(&wire);
        let mut reader =
            establish_response_reader(&mut r, false, 3, 5, &req_key, &req_nonce, resp_header)
                .await
                .unwrap();
        let mut writer = BodyWriter::new(3, 5, &req_key, &req_nonce, &rk, &rn).unwrap();
        let mut rng = NoRng;
        let mut body = Vec::new();
        writer.write(b"resp payload", &mut rng, &mut body).unwrap();
        let out = reader.feed(&body).unwrap();
        assert_eq!(out.chunks.len(), 1);
        assert_eq!(&out.chunks[0], b"resp payload");
    }
}
