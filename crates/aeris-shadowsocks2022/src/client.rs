//! Shadowsocks 2022 client and TCP sessions (SIP022 §3.1).
//!
//! Stream-agnostic by design (same separation as `aeris-vmess` /
//! `aeris-trojan`): [`TcpSession`] never opens sockets — the caller wires
//! an `AsyncRead + AsyncWrite` stream (for ss2022 there is NO TLS layer:
//! the protocol carries its own AEAD, so the stream is raw TCP from
//! `aeris-transport`).
//!
//! # TCP request (reference Xray `WriteTCPRequest` / Mihomo `writeRequest`)
//!
//! `salt(key_len) ‖ EIH blocks ‖ Seal(fixed chunk) ‖ Seal(var chunk)`:
//!
//! * `salt` — `key_len` random bytes; the session key is
//!   `derive_session_subkey(psk_last, salt)`.
//! * EIH blocks (multi-PSK only, i in 0..psk_count-1):
//!   `AES-ECB(derive_identity_subkey(psk_i, salt), blake3(psk_{i+1})[..16])`
//!   — the derived identity subkey keys the block, and there is NO XOR with
//!   the header (contrast the UDP extended headers).
//! * fixed chunk plaintext: `type(0) ‖ BE64(now) ‖ BE16(var_len)` where
//!   `var_len = addrport_len + 2 + padding_len` (+ early data — Aeris
//!   sends none; documented).
//! * var chunk plaintext: `addrport ‖ BE16(padding_len) ‖ zero-padding`.
//! * Padding: `1..=900` random zero bytes (the reference rule
//!   `Intn(900)+1` for an empty payload; the length is drawn from the
//!   injected CSPRNG — documented randomness-mechanism divergence).
//!
//! # TCP response (reference Xray `ReadTCPResponse` / Mihomo `readResponse`)
//!
//! `server_salt(key_len) ‖ Seal(fixed: type(1) ‖ BE64(now) ‖ echoed-salt ‖
//! BE16(len)) ‖ [Seal(payload) if len > 0]` — then the length-framed body.
//! Checks: type byte, ±30 s timestamp, echoed salt equals the request salt.
//! The payload frame is read ONLY when `len > 0` (Xray semantics; Mihomo
//! reads unconditionally — documented divergence, strictly safer).
//!
//! Response reading is LAZY (on the first [`TcpSession::read`), mirroring
//! Mihomo's `clientConn.Read`; the request is written eagerly by `connect`.

use std::collections::VecDeque;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address::{Addr, AddrPort};
use crate::crypto::{AesBlock, StreamAead};
use crate::method::{CipherMethod, PskSet, derive_identity_subkey, derive_session_subkey};
use crate::stream::{MAX_INCOMING_FRAME_LEN, StreamCipher, write_framed};
use crate::{
    AEAD_TAG_SIZE, Error, ErrorKind, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN,
    Result, Rng, TIMESTAMP_TOLERANCE_SECS, now_unix,
};

/// The Shadowsocks 2022 client: a parsed method + PSK set, reusable across
/// sessions.
///
/// Secret hygiene: PSKs never reach logs and [`Shadowsocks2022Client`]'s
/// `Debug` is redacted (AGENTS §2).
#[derive(Clone)]
pub struct Shadowsocks2022Client {
    method: CipherMethod,
    psks: PskSet,
}

impl Shadowsocks2022Client {
    /// Parse the method name (exact match, Mihomo registry semantics) and
    /// the password (strict base64 per part; multi-PSK with chacha is
    /// rejected). Fail-closed on anything outside the standard set.
    pub fn new(method_name: &str, password: &str) -> Result<Self> {
        let method = CipherMethod::from_name(method_name)?;
        let psks = PskSet::parse(method, password)?;
        Ok(Self { method, psks })
    }

    /// The resolved cipher method.
    pub fn method(&self) -> CipherMethod {
        self.method
    }

    /// The parsed PSK set (session material source for [`UdpSession`]-style
    /// wiring in the dispatch layer).
    pub fn psks(&self) -> &PskSet {
        &self.psks
    }

    /// Number of PSKs in the list.
    pub fn psk_count(&self) -> usize {
        self.psks.len()
    }

    /// The i-th PSK (secret material — never log).
    pub fn psk(&self, i: usize) -> &[u8] {
        self.psks.psk(i)
    }

    /// The final PSK (session-key source).
    pub fn psk_last(&self) -> &[u8] {
        self.psks.psk_last()
    }

    /// The first PSK (UDP header-block key).
    pub fn psk_first(&self) -> &[u8] {
        self.psks.psk_first()
    }

    /// EIH PSK hash i: `blake3(psk[i+1])[..16]`.
    pub fn psk_hash(&self, i: usize) -> &[u8; 16] {
        self.psks.psk_hash(i)
    }

    /// Open a TCP session to `dest` (reference `DialConn`: writes the
    /// request eagerly; the response is read lazily on the first read).
    ///
    /// Randomness (salt, padding length) comes from the injected `rng`;
    /// the timestamp from the system clock (NTP sync is a documented
    /// operational follow-up).
    ///
    /// `rng` is generic (not `&mut dyn Rng`) so the returned future is
    /// `Send` for concrete sources like [`OsRng`](crate::OsRng): the
    /// borrow lives across the handshake awaits, and a `dyn Rng`
    /// trait object would pin the future to the current thread
    /// (aeris-vmess client.rs precedent — async paths generic, sync
    /// paths `dyn`).
    pub async fn connect_tcp<S, R>(
        &self,
        stream: S,
        dest: &AddrPort,
        rng: &mut R,
    ) -> Result<TcpSession<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        R: Rng,
    {
        TcpSession::connect(stream, self, dest, rng, now_unix()).await
    }
}

impl std::fmt::Debug for Shadowsocks2022Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022Client")
            .field("method", &self.method.name())
            .field("psks", &self.psks)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// TCP session
// ---------------------------------------------------------------------------

/// An established Shadowsocks 2022 TCP session over a generic stream.
///
/// Write side: length-framed AEAD chunks continuing the handshake nonce
/// counter. Read side: the lazy response handshake primes a cached buffer;
/// subsequent reads pull length-framed chunks.
///
/// M-16а (паритет-программа): [`TcpSession::split`] расщепляет сессию на
/// конкурентные половины (чтение/запись раздельно) — мост TUN-пайплайна
/// требует full-duplex без сериализации направлений (прецедент
/// `VlessSession::split`; каунт-дисциплина AEAD направленно-независима).
pub struct TcpSession<S> {
    stream: S,
    write_cipher: StreamCipher,
    read_side: ReadSide,
    method: CipherMethod,
}

/// Read-side state of [`TcpSession`] (M-16а: сплит-половины — логики
/// чтения/записи не дублируются: тело остаётся ЕДИНСТВЕННЫМ, стороны
/// параметризуются стримом).Cancel-safety-дисциплина — в доках методов
/// (перенесена без изменений).
struct ReadSide {
    read_cipher: Option<StreamCipher>,
    request_salt: Vec<u8>,
    read_cache: VecDeque<u8>,
    response_done: bool,
    method: CipherMethod,
    psk_last: Vec<u8>,
    // --- Cancel-safe raw input staging (see `fill_to`) ---------------------
    //
    // Every stream byte lands in `raw` BEFORE any parse step consumes it,
    // so a `select!` cancellation at an await point drops only the pending
    // poll — never committed bytes. `raw_pos` is the canonical cursor (the
    // first unconsumed byte); `raw_len` is the logical end of valid data
    // (capacity beyond it is zero-filled scratch from a cancelled resize).
    // The read cursor and the AEAD counter are committed together only when
    // a whole handshake/frame has been buffered and opened synchronously.
    raw: Vec<u8>,
    raw_len: usize,
    raw_pos: usize,
}

/// Spare-capacity chunk for cancel-safe stream reads into [`TcpSession::raw`].
const RAW_READ_CHUNK: usize = 16 * 1024;

impl<S> TcpSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Perform the request handshake and return the session.
    ///
    /// `now` is injected for deterministic oracle tests; production paths
    /// use [`TcpSession::connect`] (system clock).
    ///
    /// `rng` is generic for `Send`-future reasons — see
    /// [`Shadowsocks2022Client::connect_tcp`].
    pub async fn connect<R>(
        stream: S,
        client: &Shadowsocks2022Client,
        dest: &AddrPort,
        rng: &mut R,
        now: u64,
    ) -> Result<Self>
    where
        R: Rng,
    {
        let key_len = client.method().key_len();

        // Salt + session key (reference writeRequest step 1-2).
        let mut salt = vec![0u8; key_len];
        rng.fill_random(&mut salt)?;
        let session_key = derive_session_subkey(client.psk_last(), &salt, key_len);
        let write_cipher = StreamCipher::new(StreamAead::new(client.method(), &session_key)?);
        let mut write_cipher = write_cipher;

        // Padding: the request carries no early data in Aeris (Mihomo
        // semantics — documented), so the reference rule reduces to
        // Intn(900)+1 = 1..=900.
        let padding_len = crate::rand_below(rng, MAX_PADDING_LEN)? + 1;

        // Fixed chunk plaintext: type ‖ BE64(now) ‖ BE16(var_len).
        let var_len = dest.len() + 2 + padding_len;
        if var_len > u16::MAX as usize {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "variable chunk length exceeds the wire field",
            ));
        }
        let mut fixed_plain = Vec::with_capacity(11);
        fixed_plain.push(HEADER_TYPE_CLIENT);
        fixed_plain.extend_from_slice(&now.to_be_bytes());
        fixed_plain.extend_from_slice(&(var_len as u16).to_be_bytes());
        let fixed_chunk = write_cipher.seal_raw(&fixed_plain)?;

        // Variable chunk plaintext: addrport ‖ BE16(pad) ‖ zero-padding.
        let mut var_plain = Vec::with_capacity(var_len);
        dest.write_to(&mut var_plain)?;
        var_plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
        var_plain.extend(std::iter::repeat_n(0u8, padding_len));
        let var_chunk = write_cipher.seal_raw(&var_plain)?;

        // Assemble: salt ‖ EIH blocks ‖ fixed ‖ var, one write (reference
        // WriteTCPRequest stages the whole handshake into one buffer).
        let mut handshake = Vec::with_capacity(
            salt.len() + (client.psk_count() - 1) * 16 + fixed_chunk.len() + var_chunk.len(),
        );
        handshake.extend_from_slice(&salt);
        for i in 0..client.psk_count() - 1 {
            let identity_subkey = derive_identity_subkey(client.psk(i), &salt, key_len);
            let block = AesBlock::new(client.method(), &identity_subkey)?;
            let mut eih_plain = *client.psk_hash(i);
            block.encrypt_block(&mut eih_plain);
            handshake.extend_from_slice(&eih_plain);
        }
        handshake.extend_from_slice(&fixed_chunk);
        handshake.extend_from_slice(&var_chunk);

        let mut stream = stream;
        stream
            .write_all(&handshake)
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream write (request handshake)"))?;
        stream
            .flush()
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream flush (request handshake)"))?;

        Ok(Self {
            stream,
            write_cipher,
            read_side: ReadSide {
                read_cipher: None,
                request_salt: salt,
                read_cache: VecDeque::new(),
                response_done: false,
                method: client.method(),
                psk_last: client.psk_last().to_vec(),
                raw: Vec::new(),
                raw_len: 0,
                raw_pos: 0,
            },
            method: client.method(),
        })
    }

    /// Read up to `buf.len()` bytes of response data (pulls the lazy
    /// response handshake on the first call, then framed chunks).
    ///
    /// Cancel-safe: the logic lives ONCE in `ReadSide::read` (the
    /// session and the split halves share it — M-16а сплит-дисциплина).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.read_side.read(&mut self.stream, buf).await
    }

    /// Write one or more framed chunks (reference `shadowio.Writer.Write`
    /// chunking at [`STREAM_CHUNK_MAX`](crate::STREAM_CHUNK_MAX)).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        write_framed(&mut self.write_cipher, &mut self.stream, data).await
    }

    /// Flush the underlying stream.
    pub async fn flush(&mut self) -> Result<()> {
        self.stream
            .flush()
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream flush"))
    }

    /// Consume the session and return the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Split the session into CONCURRENT read/write halves (M-16а —
    /// паритет `VlessSession::split`: TUN-мост требует full-duplex БЕЗ
    /// сериализации направлений; AEAD-нонс-дисциплина направленно
    /// независима, каунты — в своих половинах). Подстрим щепится
    /// `tokio::io::split` (половины независимы).
    pub fn split(self) -> (SsTcpReadHalf<S>, SsTcpWriteHalf<S>) {
        let (read_stream, write_stream) = tokio::io::split(self.stream);
        (
            SsTcpReadHalf {
                stream: read_stream,
                read_side: self.read_side,
            },
            SsTcpWriteHalf {
                stream: write_stream,
                write_cipher: self.write_cipher,
            },
        )
    }
}

/// Read-половина расщеплённой [`TcpSession`] (M-16а): ленивый
/// response-хендшейк + фрейм-чанки (cancel-safety — доки `ReadSide`).
pub struct SsTcpReadHalf<S> {
    stream: tokio::io::ReadHalf<S>,
    read_side: ReadSide,
}

/// Write-половина расщеплённой [`TcpSession`] (M-16а):
/// длинно-фреймовые AEAD-чанки (нонс-каунт продолжает сессионный).
pub struct SsTcpWriteHalf<S> {
    stream: tokio::io::WriteHalf<S>,
    write_cipher: StreamCipher,
}

impl<S> SsTcpReadHalf<S>
where
    S: AsyncRead + Unpin,
{
    /// Прочитать до `buf.len()` байт (семантика сессии —
    /// [`TcpSession::read`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.read_side.read(&mut self.stream, buf).await
    }
}

impl<S> SsTcpWriteHalf<S>
where
    S: AsyncWrite + Unpin,
{
    /// Записать один или несколько фрейм-чанков (семантика сессии —
    /// [`TcpSession::write`]).
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        write_framed(&mut self.write_cipher, &mut self.stream, data).await
    }

    /// Сбросить буферы подстрима.
    pub async fn flush(&mut self) -> Result<()> {
        self.stream
            .flush()
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream flush"))
    }
}

impl ReadSide {
    // --- Cancel-safe raw input helpers -------------------------------------

    /// One cancel-safe stream read appended to `raw`. Returns the number of
    /// bytes appended (0 = clean EOF).
    ///
    /// Cancellation safety: the single `stream.read` poll either completes
    /// (bytes land in `raw`, committed synchronously below) or returns
    /// Pending without consuming anything — a cancellation at the await
    /// therefore loses no stream bytes. The pre-resize zeroes are scratch:
    /// `raw_len` (not `raw.len()`) tracks the logical end, so a cancelled
    /// resize is simply re-read on the next call.
    async fn read_into_raw<S>(&mut self, stream: &mut S) -> Result<usize>
    where
        S: AsyncRead + Unpin,
    {
        let spare_start = self.raw_len;
        self.raw.resize(spare_start + RAW_READ_CHUNK, 0);
        let n = stream
            .read(&mut self.raw[spare_start..])
            .await
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::new(ErrorKind::Eof, "stream eof"),
                // Preserve the OS error kind in the detail: socket-level
                // failures (reset, aborted, timed out) are otherwise
                // indistinguishable in diagnostics (workspace convention:
                // aeris-transport carries `io::ErrorKind` alongside Io).
                // `Error::new` takes `&'static str`, so the common socket
                // kinds map to static labels (the rest stay generic).
                _ => Error::new(
                    ErrorKind::Io,
                    match err.kind() {
                        std::io::ErrorKind::ConnectionReset => "stream read (ConnectionReset)",
                        std::io::ErrorKind::ConnectionAborted => "stream read (ConnectionAborted)",
                        std::io::ErrorKind::ConnectionRefused => "stream read (ConnectionRefused)",
                        std::io::ErrorKind::NotConnected => "stream read (NotConnected)",
                        std::io::ErrorKind::BrokenPipe => "stream read (BrokenPipe)",
                        std::io::ErrorKind::TimedOut => "stream read (TimedOut)",
                        _ => "stream read",
                    },
                ),
            })?;
        self.raw_len = spare_start + n;
        self.raw.truncate(self.raw_len);
        Ok(n)
    }

    /// Ensure `raw[..end]` holds at least `end` valid bytes (reading from
    /// the stream as needed). Cancel-safe: the awaits live in
    /// [`ReadSide::read_into_raw`], which never loses committed bytes.
    /// Returns [`ErrorKind::Eof`] if the stream ends before `end` is reached.
    async fn fill_to<S>(&mut self, stream: &mut S, end: usize) -> Result<()>
    where
        S: AsyncRead + Unpin,
    {
        while self.raw_len < end {
            if self.read_into_raw(stream).await? == 0 {
                return Err(Error::new(ErrorKind::Eof, "stream eof"));
            }
        }
        Ok(())
    }

    /// Reclaim the consumed prefix of `raw` when it dominates the buffer.
    /// Called only at operation boundaries (the cursor `raw_pos` is stable
    /// there), never mid-handshake/mid-frame.
    fn compact_raw(&mut self) {
        if self.raw_pos > 0 && self.raw_pos * 2 >= self.raw_len {
            self.raw.drain(..self.raw_pos);
            self.raw_len -= self.raw_pos;
            self.raw_pos = 0;
        }
    }

    /// Read up to `buf.len()` bytes of response data (pulls the lazy
    /// response handshake on the first call, then framed chunks).
    ///
    /// Cancel-safe: every await point sits inside [`ReadSide::fill_to`]
    /// (which never loses committed bytes), and the read cursor plus the
    /// AEAD counter are committed together only after a whole
    /// handshake/frame is buffered and opened synchronously. A `select!`
    /// cancellation — the standard way a bidirectional tunnel pump
    /// interleaves this read with the write side — therefore cannot
    /// desynchronise the stream (see the cancel-safety regression test).
    async fn read<S>(&mut self, stream: &mut S, buf: &mut [u8]) -> Result<usize>
    where
        S: AsyncRead + Unpin,
    {
        if !self.response_done {
            self.compact_raw();
            self.ensure_response(stream).await?;
        }
        if buf.is_empty() {
            return Ok(0);
        }
        while self.read_cache.is_empty() {
            self.compact_raw();
            self.read_one_frame(stream).await?;
        }
        let n = buf.len().min(self.read_cache.len());
        for (dst, src) in buf.iter_mut().zip(self.read_cache.iter().take(n)) {
            *dst = *src;
        }
        self.read_cache.drain(..n);
        Ok(n)
    }

    /// Read one length-framed body chunk into `read_cache` (cancel-safe —
    /// see [`ReadSide::read`]). The encrypted length prefix is decoded
    /// with a nonce-preserving [`StreamCipher::peek_open`] so the chunk size
    /// is known before the data frame is buffered; cursor and counter are
    /// committed atomically after both frames are read.
    async fn read_one_frame<S>(&mut self, stream: &mut S) -> Result<()>
    where
        S: AsyncRead + Unpin,
    {
        // Length frame: 2 plaintext bytes + tag.
        let len_end = self.raw_pos + 2 + AEAD_TAG_SIZE;
        self.fill_to(stream, len_end).await?;
        let chunk_len = {
            let cipher = self
                .read_cipher
                .as_mut()
                .ok_or_else(|| Error::new(ErrorKind::Io, "read cipher missing"))?;
            let len_plain = cipher.peek_open(&self.raw[self.raw_pos..len_end])?;
            if len_plain.len() != 2 {
                return Err(Error::new(ErrorKind::Truncated, "chunk length frame"));
            }
            let chunk_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if chunk_len == 0 || chunk_len > MAX_INCOMING_FRAME_LEN {
                return Err(Error::new(
                    ErrorKind::InvalidFrame,
                    "chunk length out of range",
                ));
            }
            chunk_len
        };

        // Data frame.
        let data_end = len_end + chunk_len + AEAD_TAG_SIZE;
        self.fill_to(stream, data_end).await?;

        // Commit atomically (no awaits): advance the length slot, open the
        // data frame under the next nonce, then move the cursor.
        let frame = {
            let cipher = self
                .read_cipher
                .as_mut()
                .ok_or_else(|| Error::new(ErrorKind::Io, "read cipher missing"))?;
            cipher.advance_nonce();
            cipher.open(&self.raw[len_end..data_end])?
        };
        self.raw_pos = data_end;
        self.read_cache.extend(frame);
        Ok(())
    }

    /// The lazy response handshake (reference `readResponse` /
    /// `ReadTCPResponse`): server salt → fixed chunk → optional payload
    /// chunk.
    ///
    /// Cancel-safe (see [`ReadSide::read`]): all stream reads go through
    /// [`ReadSide::fill_to`] into the session-owned `raw` buffer, and the
    /// cursor plus the (locally built, deterministically re-derived)
    /// response cipher are committed only on success. A cancellation
    /// mid-handshake therefore resumes from the buffered bytes with a
    /// fresh nonce-zero cipher.
    async fn ensure_response<S>(&mut self, stream: &mut S) -> Result<()>
    where
        S: AsyncRead + Unpin,
    {
        let key_len = self.method.key_len();
        let start = self.raw_pos;

        // Salt (raw — not encrypted).
        let salt_end = start + key_len;
        self.fill_to(stream, salt_end).await?;
        let server_salt = self.raw[start..salt_end].to_vec();

        let session_key = derive_session_subkey(&self.psk_last, &server_salt, key_len);
        let mut read_cipher = StreamCipher::new(StreamAead::new(self.method, &session_key)?);

        // Fixed response chunk: type(1) ‖ BE64(now) ‖ echoed-salt(key_len)
        // ‖ BE16(len), sealed (no length prefix — length known out-of-band).
        let fixed_len = 1 + 8 + key_len + 2 + AEAD_TAG_SIZE;
        let fixed_end = salt_end + fixed_len;
        self.fill_to(stream, fixed_end).await?;
        // Peek (nonce preserved) to learn the payload length; the nonce slot
        // is committed below together with the payload open.
        let fixed_plain = {
            let plain = read_cipher.peek_open(&self.raw[salt_end..fixed_end])?;
            if plain.len() != 1 + 8 + key_len + 2 {
                return Err(Error::new(ErrorKind::Truncated, "response fixed chunk"));
            }
            plain
        };
        if fixed_plain[0] != HEADER_TYPE_SERVER {
            return Err(Error::new(
                ErrorKind::BadHeaderType,
                "response header type is not server",
            ));
        }
        let epoch = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
        if now_unix().abs_diff(epoch) > TIMESTAMP_TOLERANCE_SECS as u64 {
            return Err(Error::new(ErrorKind::BadTimestamp, "response timestamp"));
        }
        if fixed_plain[9..9 + key_len] != self.request_salt[..] {
            return Err(Error::new(
                ErrorKind::SaltMismatch,
                "response did not echo the request salt",
            ));
        }
        let payload_len =
            u16::from_be_bytes([fixed_plain[9 + key_len], fixed_plain[10 + key_len]]) as usize;

        // The payload frame rides only when len > 0 (Xray semantics;
        // documented divergence from Mihomo's unconditional read). With
        // len == 0 there is NO payload chunk — the cursor stays right after
        // the fixed chunk so the first body frame aligns.
        let payload_end = if payload_len > 0 {
            fixed_end + payload_len + AEAD_TAG_SIZE
        } else {
            fixed_end
        };
        if payload_len > 0 {
            self.fill_to(stream, payload_end).await?;
        }

        // Commit atomically (no awaits): open the fixed chunk (nonce slot 0)
        // and the payload (nonce slot 1), then move the cursor.
        {
            let _fixed = read_cipher.open(&self.raw[salt_end..fixed_end])?;
            if payload_len > 0 {
                let payload = read_cipher.open(&self.raw[fixed_end..payload_end])?;
                self.read_cache.extend(payload);
            }
        }
        self.raw_pos = payload_end;
        self.read_cipher = Some(read_cipher);
        self.response_done = true;
        Ok(())
    }
}

impl<S> std::fmt::Debug for TcpSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpSession")
            .field("method", &self.method.name())
            .field("response_done", &self.read_side.response_done)
            .finish_non_exhaustive()
    }
}

/// Convenience constructor for an IPv4 destination addr/port pair.
pub fn ipv4_addr_port(ip: [u8; 4], port: u16) -> AddrPort {
    AddrPort::new(Addr::Ipv4(ip), port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    struct FixedRng(u8);

    impl Rng for FixedRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for byte in buf.iter_mut() {
                *byte = self.0;
                self.0 = self.0.wrapping_add(0x9E);
            }
            Ok(())
        }
    }

    fn test_client(method: &str, psk: &[u8]) -> Shadowsocks2022Client {
        Shadowsocks2022Client::new(method, &STANDARD.encode(psk)).unwrap()
    }

    /// Test server: consumes the client request handshake (salt, EIH, fixed
    /// chunk, var chunk) and returns the parsed pieces plus the request
    /// salt (needed to build the echoed response). Mirrors the reference
    /// server reading path (Xray `InitServerStream`).
    async fn read_request<S>(
        stream: &mut S,
        client: &Shadowsocks2022Client,
    ) -> (AddrPort, usize, Vec<u8>, Vec<u8>)
    where
        S: AsyncRead + Unpin,
    {
        let key_len = client.method().key_len();
        let mut salt = vec![0u8; key_len];
        stream.read_exact(&mut salt).await.unwrap();

        let session_key = derive_session_subkey(client.psk_last(), &salt, key_len);
        let mut cipher = StreamCipher::new(StreamAead::new(client.method(), &session_key).unwrap());

        // EIH blocks (multi-PSK tests consume and discard them).
        let eih_len = (client.psk_count() - 1) * 16;
        if eih_len > 0 {
            let mut skip = vec![0u8; eih_len];
            stream.read_exact(&mut skip).await.unwrap();
        }

        // Fixed request chunk.
        let mut fixed_ct = vec![0u8; 11 + AEAD_TAG_SIZE];
        stream.read_exact(&mut fixed_ct).await.unwrap();
        let fixed = cipher.open(&fixed_ct).unwrap();
        assert_eq!(fixed[0], HEADER_TYPE_CLIENT);
        let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;

        // Variable request chunk.
        let mut var_ct = vec![0u8; var_len + AEAD_TAG_SIZE];
        stream.read_exact(&mut var_ct).await.unwrap();
        let var_plain = cipher.open(&var_ct).unwrap();
        let (addr, port, consumed) = crate::address::Addr::read_from(&var_plain).unwrap();
        let pad_len = u16::from_be_bytes([var_plain[consumed], var_plain[consumed + 1]]) as usize;
        let early = var_plain[consumed + 2 + pad_len..].to_vec();
        (AddrPort::new(addr, port), pad_len, early, salt)
    }

    /// Build the response wire bytes (server salt + fixed chunk + optional
    /// payload chunk) and the response-direction cipher whose nonce state
    /// is ready for the body frames.
    fn build_response(
        client: &Shadowsocks2022Client,
        request_salt: &[u8],
        now: u64,
        initial_payload: &[u8],
        echo_override: Option<&[u8]>,
    ) -> (Vec<u8>, StreamCipher) {
        let key_len = client.method().key_len();
        let mut server_salt = vec![0u8; key_len];
        for (i, byte) in server_salt.iter_mut().enumerate() {
            *byte = 0xC0u8.wrapping_add(i as u8);
        }
        let echoed = echo_override.unwrap_or(request_salt);
        let resp_key = derive_session_subkey(client.psk_last(), &server_salt, key_len);
        let mut resp_cipher =
            StreamCipher::new(StreamAead::new(client.method(), &resp_key).unwrap());
        let mut fixed_plain = Vec::with_capacity(11 + key_len);
        fixed_plain.push(HEADER_TYPE_SERVER);
        fixed_plain.extend_from_slice(&now.to_be_bytes());
        fixed_plain.extend_from_slice(echoed);
        fixed_plain.extend_from_slice(&(initial_payload.len() as u16).to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&server_salt);
        out.extend_from_slice(&resp_cipher.seal_raw(&fixed_plain).unwrap());
        if !initial_payload.is_empty() {
            out.extend_from_slice(&resp_cipher.seal_raw(initial_payload).unwrap());
        }
        (out, resp_cipher)
    }

    /// A `select!`-driven tunnel pump cancels the pending `session.read`
    /// whenever the opposite direction becomes ready — the real consumption
    /// pattern for a bidirectional tunnel (the harness/proxy pumps do this).
    ///
    /// The response handshake spans several awaits (salt, fixed chunk,
    /// payload chunk). A cancel-unsafe read path loses the partially
    /// buffered salt when the future is dropped mid-handshake and
    /// desynchronises the stream (wrong salt → AEAD failure, or a blocked
    /// read). This test forces the race: the server trickles the salt
    /// prefix, pauses; the pump's competing branch fires during the pause
    /// and cancels the handshake read mid-way. A cancel-safe read delivers
    /// the payload intact regardless of the cancellation.
    #[tokio::test]
    async fn read_is_cancel_safe_under_select_pump() {
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let dest = ipv4_addr_port([93, 184, 216, 34], 443);
        let now = now_unix();
        let (client_stream, mut server_stream) = duplex(256 * 1024);

        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let (_, _, _, salt) = read_request(&mut server_stream, &server_client).await;
            let (response, _resp_cipher) =
                build_response(&server_client, &salt, now, b"payload-after-cancel", None);
            // Salt prefix first (lands well before the pump's competing
            // branch), then a long pause, then the remainder.
            server_stream.write_all(&response[..16]).await.unwrap();
            server_stream.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            server_stream.write_all(&response[16..]).await.unwrap();
            server_stream.flush().await.unwrap();
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x11))
            .await
            .unwrap();

        // Let the server's salt prefix land before pumping.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut buf = [0u8; 64];
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while got.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::select! {
                r = session.read(&mut buf) => {
                    match r {
                        Ok(0) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                        Err(_) => break,
                    }
                }
                // Competing branch (stands in for tunnel uplink traffic):
                // fires during the server pause and drops the pending
                // session.read future — the cancellation that desyncs a
                // cancel-unsafe read path.
                _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
            }
        }
        let _ = server.await;
        assert_eq!(
            got, b"payload-after-cancel",
            "session.read must be cancel-safe: select! cancellation mid-handshake must not lose stream bytes"
        );
    }

    #[tokio::test]
    async fn full_handshake_with_initial_payload() {
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let dest = ipv4_addr_port([93, 184, 216, 34], 443);
        let now = now_unix();

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server_dest = dest.clone();
        let server = tokio::spawn(async move {
            let (parsed_dest, pad_len, early, salt) =
                read_request(&mut server_stream, &server_client).await;
            assert_eq!(parsed_dest, server_dest);
            assert!((1..=900).contains(&pad_len), "padding in 1..=900");
            assert!(early.is_empty(), "Aeris sends no early data");
            let (response, mut resp_cipher) =
                build_response(&server_client, &salt, now, b"early-response", None);
            server_stream.write_all(&response).await.unwrap();
            server_stream.flush().await.unwrap();
            // A length-framed body chunk follows the handshake
            // (server → client).
            write_framed(
                &mut resp_cipher,
                &mut server_stream,
                b"body-after-handshake",
            )
            .await
            .unwrap();
            server_stream.flush().await.unwrap();
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x11))
            .await
            .unwrap();

        // The initial payload chunk arrives first...
        let mut buf = [0u8; 32];
        let n = session.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"early-response");
        // ...then the framed body (the len==0 skip must NOT eat it).
        let mut rest = Vec::new();
        loop {
            let n = session.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&buf[..n]);
            if rest.len() >= "body-after-handshake".len() {
                break;
            }
        }
        assert_eq!(rest, b"body-after-handshake");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn zero_length_response_payload_skips_the_frame() {
        // Server responds with len == 0 (no payload chunk) and then sends a
        // body frame. Xray semantics: the client must NOT consume a frame
        // for the empty payload — the body frame must arrive intact.
        let client = test_client(crate::method::METHOD_AES_128_GCM, &[0x77u8; 16]);
        let dest = ipv4_addr_port([1, 1, 1, 1], 53);
        let now = now_unix();

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let (_parsed, _pad, _early, salt) =
                read_request(&mut server_stream, &server_client).await;
            let (response, mut resp_cipher) = build_response(&server_client, &salt, now, b"", None);
            server_stream.write_all(&response).await.unwrap();
            server_stream.flush().await.unwrap();
            write_framed(&mut resp_cipher, &mut server_stream, b"first-body-frame")
                .await
                .unwrap();
            server_stream.flush().await.unwrap();
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x22))
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let n = session.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first-body-frame");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn response_rejects_salt_mismatch() {
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let dest = ipv4_addr_port([10, 0, 0, 1], 80);
        let now = now_unix();

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let (_parsed, _pad, _early, salt) =
                read_request(&mut server_stream, &server_client).await;
            // Echo the WRONG salt (all zeros of the same length).
            let wrong = vec![0u8; salt.len()];
            let (response, _cipher) = build_response(&server_client, &salt, now, b"", Some(&wrong));
            server_stream.write_all(&response).await.unwrap();
            server_stream.flush().await.unwrap();
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x33))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = session.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SaltMismatch);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn response_rejects_stale_timestamp() {
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let dest = ipv4_addr_port([10, 0, 0, 1], 80);
        let now = now_unix();

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let (_parsed, _pad, _early, salt) =
                read_request(&mut server_stream, &server_client).await;
            let (response, _cipher) = build_response(&server_client, &salt, now - 120, b"", None);
            server_stream.write_all(&response).await.unwrap();
            server_stream.flush().await.unwrap();
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x44))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = session.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadTimestamp);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn request_handshake_structure_multi_psk() {
        // Two PSKs: the request must carry exactly one EIH block between
        // the salt and the fixed chunk, and the server side must still
        // parse the handshake (AEAD over the session key of psk_last).
        let psk0 = [0x01u8; 32];
        let psk1 = [0x02u8; 32];
        let client = Shadowsocks2022Client::new(
            crate::method::METHOD_AES_256_GCM,
            &format!("{}:{}", STANDARD.encode(psk0), STANDARD.encode(psk1)),
        )
        .unwrap();
        assert_eq!(client.psk_count(), 2);
        let dest = ipv4_addr_port([203, 0, 113, 1], 8443);

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server_dest = dest.clone();
        let server = tokio::spawn(async move {
            let (parsed, _pad, _early, _salt) =
                read_request(&mut server_stream, &server_client).await;
            assert_eq!(parsed, server_dest);
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x55))
            .await
            .unwrap();
        // Write a body frame; the server task only parses the handshake,
        // so just verify the session is usable and Debug is redacted.
        session.write(b"probe").await.unwrap();
        session.flush().await.unwrap();
        let debug = format!("{session:?}");
        assert!(debug.contains("TcpSession"));
        assert!(!debug.contains(&STANDARD.encode(psk0)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn write_frames_roundtrip_through_server_perspective() {
        // Client writes body frames; the server reconstructs the write-side
        // nonce state from the handshake (fixed + var chunks consume
        // nonces 0 and 1) and decrypts the frames with read_framed.
        let client = test_client(crate::method::METHOD_CHACHA20_POLY1305, &[0x99u8; 32]);
        let dest = ipv4_addr_port([192, 168, 0, 1], 22);

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let key_len = server_client.method().key_len();
            let mut salt = vec![0u8; key_len];
            server_stream.read_exact(&mut salt).await.unwrap();
            let session_key = derive_session_subkey(server_client.psk_last(), &salt, key_len);
            let mut cipher =
                StreamCipher::new(StreamAead::new(server_client.method(), &session_key)?);
            // Fixed request chunk (nonce 0).
            let mut fixed_ct = vec![0u8; 11 + AEAD_TAG_SIZE];
            server_stream.read_exact(&mut fixed_ct).await.unwrap();
            let fixed = cipher.open(&fixed_ct)?;
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            // Variable request chunk (nonce 1); nonce state now matches the
            // client's write cipher (nonce 2).
            let mut var_ct = vec![0u8; var_len + AEAD_TAG_SIZE];
            server_stream.read_exact(&mut var_ct).await.unwrap();
            cipher.open(&var_ct)?;
            // Body frames.
            let frame1 = crate::stream::read_framed(&mut cipher, &mut server_stream).await?;
            assert_eq!(frame1, b"client-to-server-frame-1");
            let frame2 = crate::stream::read_framed(&mut cipher, &mut server_stream).await?;
            assert_eq!(frame2, b"frame-2");
            Ok::<(), Error>(())
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x88))
            .await
            .unwrap();
        session.write(b"client-to-server-frame-1").await.unwrap();
        session.write(b"frame-2").await.unwrap();
        session.flush().await.unwrap();
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn eof_before_response_maps_to_eof() {
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let dest = ipv4_addr_port([10, 0, 0, 1], 80);

        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            // Consume the full request, then close WITHOUT responding: the
            // client's response read must surface a clean EOF.
            let (_parsed, _pad, _early, _salt) =
                read_request(&mut server_stream, &server_client).await;
            drop(server_stream);
        });

        let mut session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x66))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = session.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Eof);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_debug_redacts_psks() {
        let client = test_client(crate::method::METHOD_AES_128_GCM, &[0xABu8; 16]);
        let debug = format!("{client:?}");
        assert!(!debug.contains(&STANDARD.encode([0xABu8; 16])));
        assert!(debug.contains("2022-blake3-aes-128-gcm"));
    }

    #[tokio::test]
    async fn connect_rejects_oversize_destination_guard() {
        // var_len is bounded by addrport_len + 2 + 900 — always < 65536 for
        // wire-valid addresses; the guard is defensive. Verify a domain at
        // the wire maximum still connects.
        let client = test_client(crate::method::METHOD_AES_256_GCM, &[0x42u8; 32]);
        let big_domain = "a".repeat(255);
        let dest = AddrPort::new(crate::address::Addr::Domain(big_domain), 443);
        let (client_stream, mut server_stream) = duplex(256 * 1024);
        let server_client = client.clone();
        let server = tokio::spawn(async move {
            let (parsed, pad, _early, _salt) =
                read_request(&mut server_stream, &server_client).await;
            assert_eq!(parsed.port(), 443);
            assert!((1..=900).contains(&pad));
            match parsed.addr() {
                crate::address::Addr::Domain(d) => assert_eq!(d.len(), 255),
                other => panic!("unexpected addr {other:?}"),
            }
        });
        let session = client
            .connect_tcp(client_stream, &dest, &mut FixedRng(0x77))
            .await;
        assert!(session.is_ok());
        server.await.unwrap();
    }
}
