//! Async `CommonConn` counterpart (track P5, slice 12-49B): the
//! post-handshake encrypted stream wrapper.
//!
//! Parity targets (reference mihomo `common.go` / Xray `common.go` — the
//! two implementations are identical in this file's scope):
//! - `CommonConn.Write`: 8192-byte payload chunks, each framed as
//!   `header(5) ‖ ciphertext ‖ tag(16)` with the header as AAD; the
//!   `MaxNonce` counter state is checked BEFORE the seal and the AEAD is
//!   re-derived over the whole sealed frame afterwards; a pending
//!   `PreWrite` (0-RTT hello prefix) is prepended to the first frame;
//!   the optional `XorConn` transform (mode 2) runs last, over the
//!   combined bytes (its initial skip passes the raw `PreWrite` through).
//! - `CommonConn.Read`: lazy 0-RTT peer-AEAD initialisation over the
//!   server's 16-byte random prefix (with the matching lazy `PeerCTR`
//!   install), the 1-RTT peer-padding drain, the peer cache (a frame
//!   larger than the caller buffer spills its remainder), the frame
//!   header/body decode with AAD, the `MaxNonce` re-derivation over
//!   `header ‖ sealed ciphertext` (computed BEFORE the open, installed
//!   even when the open fails — reference ordering), and the 0-RTT
//!   invalid-header path: expire the stored ticket (iff it still belongs
//!   to this connection) and report [`Error::NeedHandshake`].
//!
//! The reference wraps a single `net.Conn` (Go conns are safe for
//! concurrent use). The async port mirrors the crate's `VlessSession`
//! precedent: [`EncryptionConn`] owns the [`tokio::io::split`] halves and
//! [`EncryptionConn::split`] hands them to concurrent tasks; the
//! direction-disjoint state (write: `data_aead`/`pre_write`/`xor_out`;
//! read: `peer_aead`/`peer_padding`/cache/`xor_in`) maps cleanly onto the
//! halves.
//!
//! Secret hygiene: `united_key`, `pfs_key`, `pre_write` (sealed hello)
//! and the plaintext cache are never formatted (AGENTS §2).
//!
//! # Poll machines (slice 12-49C)
//!
//! The halves expose their IO through discard-safe poll machines
//! (`poll_read_step` / `poll_write_step`): EVERY partial wire byte and
//! flush position lives in `self`, so a pending poll that the executor
//! drops loses nothing — the async trait discipline re-polls with a
//! fresh cycle over the same caller buffer. [`EncryptedStream`] is the
//! `connect_over`/`tokio::io::split` composition point: the encryption
//! stream as ONE `AsyncRead + AsyncWrite` object under the VLESS
//! session layer. The inherent `read`/`write` methods keep their
//! await-to-completion API on top of the same machines.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

use crate::encryption::aead::StreamAead;
use crate::encryption::client::ClientInstance;
use crate::encryption::codec;
use crate::encryption::xor::{XorIn, XorOut, new_ctr};
use crate::encryption::{Error, HEADER_LEN, HELLO_CHUNK, IV_LEN, Result, TAG_LEN};

/// Post-handshake encrypted connection (reference `CommonConn`, with the
/// optional mode-2 `XorConn` wrapper folded into the halves). Produced by
/// [`ClientInstance::handshake`](crate::encryption::client::ClientInstance).
///
/// `read`/`write` delegate to the halves and serialize on `&mut self`;
/// concurrent tasks take [`EncryptionConn::split`].
pub struct EncryptionConn<S> {
    // pub(crate): assembled field-wise by `handshake.rs` (sibling module).
    pub(crate) reader: EncryptionRead<S>,
    pub(crate) writer: EncryptionWrite<S>,
}

impl<S> std::fmt::Debug for EncryptionConn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionConn")
            .field("reader", &self.reader)
            .field("writer", &self.writer)
            .finish()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptionConn<S> {
    /// Read up to `buf.len()` decrypted application bytes (reference
    /// `CommonConn.Read`). Never returns `Ok(0)` for a nonempty buffer:
    /// a closed stream surfaces as [`Error::Io`] (the reference `ReadFull`
    /// semantics).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        self.reader.read(buf).await
    }

    /// Write application bytes as sealed frames (reference
    /// `CommonConn.Write`): chunked at [`HELLO_CHUNK`], returns the full
    /// input length on success.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.writer.write(buf).await
    }

    /// Split into the independent read/write halves (C.7d4b precedent:
    /// the TUN bridge drives both directions from a task pair).
    #[must_use]
    pub fn split(self) -> (EncryptionRead<S>, EncryptionWrite<S>) {
        (self.reader, self.writer)
    }
}

/// In-flight read stage (slice 12-49C): the discard-safe scratch state
/// of [`EncryptionRead`] — a pending poll that the executor drops loses
/// nothing because every partial wire byte lives in `self`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadStage {
    /// Entry: derive the stage from the connection state.
    Idle,
    /// 0-RTT: the server's 16-byte random prefix.
    ServerRandom,
    /// 1-RTT: the server padding section drain.
    Padding,
    /// The 5-byte frame header.
    Header,
    /// The sealed frame body.
    Body,
}

/// Partial wire state of an in-flight read (see [`ReadStage`]).
#[derive(Debug)]
pub(crate) struct ReadScratch {
    stage: ReadStage,
    /// 0-RTT: the server random prefix bytes read so far.
    server_random: [u8; IV_LEN],
    random_filled: usize,
    /// 1-RTT: the padding section bytes drained so far.
    padding_filled: usize,
    /// The frame header bytes read so far.
    header: [u8; HEADER_LEN],
    header_filled: usize,
    /// The sealed frame body bytes read so far.
    sealed: Vec<u8>,
    sealed_filled: usize,
}

impl Default for ReadScratch {
    fn default() -> Self {
        Self {
            stage: ReadStage::Idle,
            server_random: [0u8; IV_LEN],
            random_filled: 0,
            padding_filled: 0,
            header: [0u8; HEADER_LEN],
            header_filled: 0,
            sealed: Vec::new(),
            sealed_filled: 0,
        }
    }
}

/// The EOF projection of a closed wire mid-section (the reference
/// `io.ReadFull` semantics: `ErrUnexpectedEOF`/EOF — the frame stream
/// never surfaces a silent short read as data).
fn closed_mid_section() -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "connection closed mid-section",
    ))
}

/// The read half of an encrypted connection (reference `CommonConn` read
/// side + `XorConn` inbound transform).
pub struct EncryptionRead<S> {
    // pub(crate): assembled field-wise by `handshake.rs`.
    pub(crate) stream: ReadHalf<S>,
    /// Discard-safe partial wire state of the in-flight read (12-49C).
    pub(crate) scratch: ReadScratch,
    /// Reference `PeerAEAD`: `None` until the 0-RTT lazy initialisation
    /// over the server random prefix (the 1-RTT handshake installs it).
    pub(crate) peer_aead: Option<StreamAead>,
    /// Reference `PeerPadding`: the 1-RTT server padding section drained
    /// on the first read (sized by the sealed length section); `None`
    /// once drained or in 0-RTT mode.
    pub(crate) peer_padding: Option<Vec<u8>>,
    /// Reference `input bytes.Buffer` (PeerCache): decrypted frame
    /// remainder not yet copied out.
    pub(crate) input: Vec<u8>,
    /// Reference `XorConn` inbound state (mode 2 only): the peer CTR is
    /// installed lazily in 0-RTT (initial skip 16 covers the raw server
    /// random prefix) or at handshake time in 1-RTT (skip = server
    /// padding length).
    pub(crate) xor_in: Option<XorIn>,
    /// Secret: `pfs_key ‖ nfs_key` (96 bytes).
    pub(crate) united_key: Vec<u8>,
    /// AEAD selection for this connection (reference `UseAES`).
    pub(crate) use_aes: bool,
    /// Secret: the 64-byte PFS key of THIS connection — the 0-RTT
    /// invalid-header expiry compares it against the stored ticket's key
    /// (reference `HasPrefix(UnitedKey, Client.PfsKey)`).
    pub(crate) pfs_key: Vec<u8>,
    /// Reference `CommonConn.Client`: set only on 0-RTT connections
    /// (the invalid-header expiry path); `None` for 1-RTT.
    pub(crate) client: Option<Arc<ClientInstance>>,
}

impl<S> std::fmt::Debug for EncryptionRead<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionRead")
            .field("peer_aead", &self.peer_aead.is_some())
            .field("peer_padding_pending", &self.peer_padding.is_some())
            .field("cached", &self.input.len())
            .field("xor_mode2", &self.xor_in.is_some())
            .field("united_key", &"«redacted»")
            .field("pfs_key", &"«redacted»")
            .field("zero_rtt_client", &self.client.is_some())
            .finish()
    }
}

/// Partial wire state of an in-flight write (slice 12-49C): the
/// caller-buffer progress and the assembled-but-not-fully-flushed frame
/// live in `self`, so a pending poll that the executor drops loses
/// nothing — resuming continues the SAME frame (the seal nonce is
/// consumed exactly once per chunk, the mode-2 CTR advances exactly once
/// per assembled frame).
#[derive(Debug, Default)]
pub(crate) struct WriteScratch {
    /// Caller-buffer bytes already framed AND fully flushed.
    written: usize,
    /// The assembled wire frame of the current chunk (header ‖ sealed ‖
    /// optional PreWrite prefix, mode-2 transformed), partially flushed.
    frame: Vec<u8>,
    /// Bytes of `frame` already handed to the underlying writer.
    frame_written: usize,
}

/// The write half of an encrypted connection (reference `CommonConn`
/// write side + `XorConn` outbound transform).
pub struct EncryptionWrite<S> {
    // pub(crate): assembled field-wise by `handshake.rs`.
    pub(crate) stream: WriteHalf<S>,
    /// Discard-safe partial wire state of the in-flight write (12-49C).
    pub(crate) scratch: WriteScratch,
    /// Reference `c.AEAD`: seals client→server frames.
    pub(crate) data_aead: StreamAead,
    /// Reference `PreWrite`: the raw 0-RTT hello prefix prepended to the
    /// first frame (and skipped raw by the mode-2 outbound CTR).
    pub(crate) pre_write: Option<Vec<u8>>,
    /// Secret: `pfs_key ‖ nfs_key` (96 bytes) — the re-derivation key.
    pub(crate) united_key: Vec<u8>,
    /// AEAD selection for this connection (reference `UseAES`).
    pub(crate) use_aes: bool,
    /// Reference `XorConn` outbound state (mode 2 only): initial skip =
    /// `len(PreWrite)` (0-RTT) or 0 (1-RTT).
    pub(crate) xor_out: Option<XorOut>,
}

impl<S> std::fmt::Debug for EncryptionWrite<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionWrite")
            .field("pre_write_pending", &self.pre_write.is_some())
            .field("united_key", &"«redacted»")
            .field("xor_mode2", &self.xor_out.is_some())
            .finish()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptionRead<S> {
    /// Read up to `buf.len()` decrypted application bytes (reference
    /// `CommonConn.Read`, exact ordering preserved). Never returns `Ok(0)`
    /// for a nonempty buffer: a closed stream surfaces as [`Error::Io`]
    /// (the reference `ReadFull` semantics).
    ///
    /// Drives [`EncryptionRead::poll_read_step`] to completion — the
    /// await-to-completion API over the discard-safe machine. Unlike
    /// the write half there is NO per-call reset: a decoded frame is a
    /// wire-side entity, so a dropped read future resumes the SAME
    /// frame into the next caller's buffer (no data loss; the write
    /// half's reset documents the caller-data asymmetry).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        ReadStep { read: self, buf }.await
    }

    /// One poll cycle of the frame read machine (reference
    /// `CommonConn.Read` ordering: PeerAEAD init → PeerPadding drain →
    /// cache → header → body). Every partial wire byte and the section
    /// progress live in `self.scratch` — a pending poll that the executor
    /// drops loses nothing; the next cycle resumes mid-section.
    fn poll_read_step(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            // Entry stage derivation (the reference order lives in the
            // branch sequence below).
            if self.scratch.stage == ReadStage::Idle {
                if self.peer_aead.is_none() {
                    // 0-RTT lazy peer AEAD (reference common.go:79-88):
                    // the server's 16-byte random prefix arrives raw — the
                    // mode-2 inbound skip (16) passes it through untouched.
                    self.scratch.stage = ReadStage::ServerRandom;
                    self.scratch.random_filled = 0;
                } else if self.peer_padding.is_some() {
                    // 1-RTT peer padding drain (reference common.go:89-97):
                    // the raw section arrives under the mode-2 inbound skip.
                    self.scratch.stage = ReadStage::Padding;
                    self.scratch.padding_filled = 0;
                } else if !self.input.is_empty() {
                    // Peer cache first (reference common.go:98-100).
                    let n = buf.len().min(self.input.len());
                    buf[..n].copy_from_slice(&self.input[..n]);
                    self.input.drain(..n);
                    return Poll::Ready(Ok(n));
                } else {
                    self.scratch.stage = ReadStage::Header;
                    self.scratch.header_filled = 0;
                }
                continue;
            }

            // One underlying read per poll cycle into the section buffer.
            match self.scratch.stage {
                ReadStage::ServerRandom => {
                    let filled = self.scratch.random_filled;
                    let mut section = ReadBuf::new(&mut self.scratch.server_random[filled..]);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut section) {
                        Poll::Ready(Ok(())) => {
                            let n = section.filled().len();
                            if n == 0 {
                                self.scratch = ReadScratch::default();
                                return Poll::Ready(Err(closed_mid_section()));
                            }
                            if let Some(xor_in) = self.xor_in.as_mut() {
                                xor_in.transform(
                                    &mut self.scratch.server_random[filled..filled + n],
                                    n,
                                )?;
                            }
                            self.scratch.random_filled = filled + n;
                            if self.scratch.random_filled == IV_LEN {
                                // The peer CTR + AEAD derive from the random
                                // prefix (reference common.go:84-88).
                                if let Some(xor_in) = self.xor_in.as_mut() {
                                    xor_in.set_peer_ctr(new_ctr(
                                        &self.united_key,
                                        &self.scratch.server_random,
                                    )?);
                                }
                                self.peer_aead = Some(StreamAead::new(
                                    &self.scratch.server_random,
                                    &self.united_key,
                                    self.use_aes,
                                )?);
                                self.scratch = ReadScratch::default();
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            self.scratch = ReadScratch::default();
                            return Poll::Ready(Err(Error::Io(err)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadStage::Padding => {
                    // Drain the padding section IN PLACE (the reference
                    // `PeerPadding` buffer; a dropped poll resumes
                    // mid-drain — the section is never `take`n early).
                    let Some(padding) = self.peer_padding.as_mut() else {
                        self.scratch = ReadScratch::default();
                        continue;
                    };
                    let filled = self.scratch.padding_filled;
                    let mut section = ReadBuf::new(&mut padding[filled..]);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut section) {
                        Poll::Ready(Ok(())) => {
                            let n = section.filled().len();
                            if n == 0 {
                                self.scratch = ReadScratch::default();
                                return Poll::Ready(Err(closed_mid_section()));
                            }
                            if let Some(xor_in) = self.xor_in.as_mut() {
                                xor_in.transform(&mut padding[filled..filled + n], n)?;
                            }
                            self.scratch.padding_filled = filled + n;
                            if self.scratch.padding_filled == padding.len() {
                                // Open through the peer AEAD (auto nonce —
                                // the handshake consumed nonces 1 (ticket)
                                // and 2 (length); reference common.go:93-96).
                                let peer_aead = self
                                    .peer_aead
                                    .as_mut()
                                    .expect("peer AEAD initialised by the ServerRandom stage");
                                peer_aead.open(None, padding, &[])?;
                                self.peer_padding = None;
                                self.scratch = ReadScratch::default();
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            self.scratch = ReadScratch::default();
                            return Poll::Ready(Err(Error::Io(err)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadStage::Header => {
                    let filled = self.scratch.header_filled;
                    let mut section = ReadBuf::new(&mut self.scratch.header[filled..]);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut section) {
                        Poll::Ready(Ok(())) => {
                            let n = section.filled().len();
                            if n == 0 {
                                self.scratch = ReadScratch::default();
                                return Poll::Ready(Err(closed_mid_section()));
                            }
                            if let Some(xor_in) = self.xor_in.as_mut() {
                                xor_in
                                    .transform(&mut self.scratch.header[filled..filled + n], n)?;
                            }
                            self.scratch.header_filled = filled + n;
                            if self.scratch.header_filled == HEADER_LEN {
                                let header = self.scratch.header;
                                match codec::decode_header(&header) {
                                    Ok(frame_len) => {
                                        // Reference common.go:116: the expiry
                                        // handle is consumed by the first
                                        // successfully decoded frame — a
                                        // later corrupted header on the same
                                        // connection is a plain InvalidHeader.
                                        self.client = None;
                                        self.scratch.sealed = vec![0u8; frame_len];
                                        self.scratch.sealed_filled = 0;
                                        self.scratch.stage = ReadStage::Body;
                                    }
                                    Err(err) => {
                                        self.scratch = ReadScratch::default();
                                        // 0-RTT invalid-header path (reference
                                        // common.go:107-114): the server
                                        // answered with noise because it
                                        // rejected the ticket. Expire the
                                        // stored ticket — iff it still belongs
                                        // to this connection (another
                                        // connection may have replaced it
                                        // with a fresher one) — and request a
                                        // new handshake.
                                        if matches!(err, Error::InvalidHeader)
                                            && let Some(client) = &self.client
                                        {
                                            if self.united_key.starts_with(&self.pfs_key) {
                                                client.invalidate_ticket(&self.pfs_key);
                                            }
                                            return Poll::Ready(Err(Error::NeedHandshake));
                                        }
                                        return Poll::Ready(Err(err));
                                    }
                                }
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            self.scratch = ReadScratch::default();
                            return Poll::Ready(Err(Error::Io(err)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadStage::Body => {
                    let filled = self.scratch.sealed_filled;
                    let mut section = ReadBuf::new(&mut self.scratch.sealed[filled..]);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut section) {
                        Poll::Ready(Ok(())) => {
                            let n = section.filled().len();
                            if n == 0 {
                                self.scratch = ReadScratch::default();
                                return Poll::Ready(Err(closed_mid_section()));
                            }
                            if let Some(xor_in) = self.xor_in.as_mut() {
                                xor_in
                                    .transform(&mut self.scratch.sealed[filled..filled + n], n)?;
                            }
                            self.scratch.sealed_filled = filled + n;
                            if self.scratch.sealed_filled == self.scratch.sealed.len() {
                                let header = self.scratch.header;
                                let sealed = std::mem::take(&mut self.scratch.sealed);
                                let peer_aead = self
                                    .peer_aead
                                    .as_mut()
                                    .expect("peer AEAD initialised by the ServerRandom stage");
                                // The MaxNonce check runs BEFORE the open (the
                                // open wraps the counter to zero); the
                                // re-derivation context is the header ‖ sealed
                                // ciphertext — computed from the still-sealed
                                // bytes (the reference builds it before the
                                // in-place open; this port's open does not
                                // mutate `sealed`, so the bytes are identical).
                                let rederive = codec::nonce_is_max(&peer_aead.nonce());
                                let opened = peer_aead.open(None, &sealed, &header);
                                if rederive {
                                    let mut context = Vec::with_capacity(HEADER_LEN + sealed.len());
                                    context.extend_from_slice(&header);
                                    context.extend_from_slice(&sealed);
                                    // Reference ordering: the replacement
                                    // installs even when the open fails (the
                                    // connection is dead either way).
                                    self.peer_aead = Some(StreamAead::new(
                                        &context,
                                        &self.united_key,
                                        self.use_aes,
                                    )?);
                                }
                                let plain = opened?;
                                self.scratch = ReadScratch::default();
                                // Copy out with cache spill (reference
                                // common.go:125-143).
                                if plain.len() <= buf.len() {
                                    buf[..plain.len()].copy_from_slice(&plain);
                                    return Poll::Ready(Ok(plain.len()));
                                }
                                buf.copy_from_slice(&plain[..buf.len()]);
                                self.input = plain[buf.len()..].to_vec();
                                return Poll::Ready(Ok(buf.len()));
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            self.scratch = ReadScratch::default();
                            return Poll::Ready(Err(Error::Io(err)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadStage::Idle => unreachable!("the loop entry derives the stage"),
            }
        }
    }
}

/// The await-to-completion driver of [`EncryptionRead::poll_read_step`]
/// (the inherent `read` API; the trait surface is [`EncryptedStream`]).
struct ReadStep<'a, S> {
    read: &'a mut EncryptionRead<S>,
    buf: &'a mut [u8],
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for ReadStep<'_, S> {
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // `ReadStep` holds plain references — always Unpin.
        let this = self.get_mut();
        this.read.poll_read_step(cx, this.buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptionWrite<S> {
    /// Write application bytes as sealed frames (reference
    /// `CommonConn.Write`, exact ordering preserved). Returns the full
    /// input length on success.
    ///
    /// Drives [`EncryptionWrite::poll_write_step`] to completion — the
    /// await-to-completion API over the discard-safe machine. EACH CALL
    /// resets the per-call progress: a new `write` is a new logical
    /// operation (the async trait discipline re-polls the SAME future —
    /// that path never re-enters this body — and the step machine keeps
    /// its state in `self` across pending polls). Abandoning a future
    /// MID-call after wire bytes went out corrupts the stream — the
    /// caller error contract is the same as the reference `net.Conn`:
    /// handle the error or the connection is dead.
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.scratch = WriteScratch::default();
        WriteStep { write: self, buf }.await
    }

    /// One poll cycle of the frame write machine (reference
    /// `CommonConn.Write` ordering: chunk at [`HELLO_CHUNK`] → seal with
    /// the pre-seal MaxNonce check → re-derive over the sealed frame →
    /// PreWrite prefix → mode-2 transform → flush). Every partial wire
    /// byte lives in `self.scratch` — a pending poll that the executor
    /// drops loses nothing; the next cycle resumes the SAME assembled
    /// frame (no re-seal, no duplicated chunk, no nonce skip).
    ///
    /// PER-OPERATION COMPLETION RESET: `scratch.written` tracks progress
    /// over the CALLER's buffer — caller-side state, NOT wire-side state
    /// (contrast the read half, whose decoded frames live in the `input`
    /// cache). When a logical operation completes (`Ready(Ok(n))`), the
    /// scratch resets so the NEXT `poll_write` call (a new logical
    /// operation, new buffer) starts fresh. Without the reset a carried
    /// `written` from a previous operation would (a) short-circuit a
    /// shorter-or-equal next buffer into a silent no-op and (b) slice the
    /// wrong range out of a longer one — found by the TLS+encryption
    /// interop probe (12-49C): the VLESS request frame left `written=26`
    /// behind, so the 18-byte payload write returned `Ok(18)` having put
    /// NOTHING on the wire.
    fn poll_write_step(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if self.scratch.frame.is_empty() {
                if self.scratch.written >= buf.len() {
                    // Operation complete: clean slate for the next logical
                    // write (see the per-operation reset note above).
                    self.scratch = WriteScratch::default();
                    return Poll::Ready(Ok(buf.len()));
                }
                // Assemble the next chunk frame (seal happens exactly once
                // per chunk: the assembled frame is stored in `self`
                // before any IO, so a dropped poll can never re-seal).
                let start = self.scratch.written;
                let take = (buf.len() - start).min(HELLO_CHUNK);
                let chunk = &buf[start..start + take];

                let mut header = [0u8; HEADER_LEN];
                codec::encode_header(&mut header, chunk.len() + TAG_LEN);
                let mut frame = Vec::with_capacity(HEADER_LEN + chunk.len() + TAG_LEN);
                frame.extend_from_slice(&header);
                // Reserve the sealed slot (ciphertext ‖ tag) — the seal
                // output is copied in place over the zeros.
                let seal_start = frame.len();
                frame.resize(seal_start + chunk.len() + TAG_LEN, 0);

                // The MaxNonce check runs BEFORE the seal (the seal wraps
                // the counter to zero — used exactly once — and the
                // re-derivation restarts the sequence at 1; reference
                // common.go:56-63).
                let rederive = codec::nonce_is_max(&self.data_aead.nonce());
                let sealed = self.data_aead.seal(None, chunk, &frame[..HEADER_LEN])?;
                frame[seal_start..seal_start + sealed.len()].copy_from_slice(&sealed);
                if rederive {
                    // New context = the whole sealed frame (reference
                    // `NewAEAD(headerAndData, ...)` after the seal filled
                    // it).
                    self.data_aead = StreamAead::new(&frame, &self.united_key, self.use_aes)?;
                }

                // 0-RTT hello prefix (reference common.go:64-67):
                // prepended AFTER the re-derivation (the context covers
                // the frame only).
                if let Some(pre) = self.pre_write.take() {
                    let mut combined = Vec::with_capacity(pre.len() + frame.len());
                    combined.extend_from_slice(&pre);
                    combined.extend_from_slice(&frame);
                    frame = combined;
                }

                // Mode-2 obfuscation last (reference: `c.Conn.Write` where
                // Conn may be the XorConn; its initial skip passes the raw
                // PreWrite through). The CTR advances once per assembled
                // frame — a dropped poll resumes the TRANSFORMED bytes.
                if let Some(xor_out) = self.xor_out.as_mut() {
                    xor_out.transform(&mut frame);
                }

                self.scratch.written += take;
                self.scratch.frame = frame;
                self.scratch.frame_written = 0;
                continue;
            }

            // Flush the assembled frame (resume mid-frame after a dropped
            // poll — the remaining bytes are the SAME transformed frame).
            let frame_written = self.scratch.frame_written;
            let pending = &self.scratch.frame[frame_written..];
            match Pin::new(&mut self.stream).poll_write(cx, pending) {
                Poll::Ready(Ok(0)) => {
                    self.scratch = WriteScratch::default();
                    return Poll::Ready(Err(Error::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "writer closed mid-frame",
                    ))));
                }
                Poll::Ready(Ok(n)) => {
                    self.scratch.frame_written = frame_written + n;
                    if self.scratch.frame_written >= self.scratch.frame.len() {
                        // The frame is fully on the wire: the next cycle
                        // assembles the following chunk.
                        self.scratch.frame = Vec::new();
                        self.scratch.frame_written = 0;
                    }
                }
                Poll::Ready(Err(err)) => {
                    self.scratch = WriteScratch::default();
                    return Poll::Ready(Err(Error::Io(err)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// The await-to-completion driver of [`EncryptionWrite::poll_write_step`]
/// (the inherent `write` API; the trait surface is [`EncryptedStream`]).
struct WriteStep<'a, S> {
    write: &'a mut EncryptionWrite<S>,
    buf: &'a [u8],
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for WriteStep<'_, S> {
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // `WriteStep` holds plain references — always Unpin.
        let this = self.get_mut();
        this.write.poll_write_step(cx, this.buf)
    }
}

/// Map an encryption error onto the `io::Error` trait surface:
/// [`Error::Io`] passes through; the protocol errors stringify (the
/// bridge precedent — `aeris-connect` stringifies session errors anyway).
/// The typed error stays reachable through the halves' inherent API, and
/// the 0-RTT ticket expiry already happened inside the read machine
/// BEFORE the error surfaced — the next dial runs a fresh handshake
/// regardless of the error typing at this boundary.
fn io_err(err: Error) -> io::Error {
    match err {
        Error::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// The encrypted stream as ONE `AsyncRead + AsyncWrite` object — the
/// `connect_over` composition point (slice 12-49C): encryption rides ON
/// TOP of whatever the transport produced (TLS included — reference
/// mihomo `streamConnContext` vless.go:273-306 / Xray `outbound.go`
/// ordering: transport+TLS first, encryption handshake second, VLESS
/// exchange third). The direction-disjoint halves make the poll impls
/// borrow-clean without an extra mutex; a `tokio::io::split` above
/// (inside `connect_over`) serialises concurrent polls if needed.
///
/// Auto traits: `Unpin` for any `S` (the `tokio::io::split` halves are
/// `Unpin` unconditionally); `Send` when `S: Send`.
pub struct EncryptedStream<S> {
    conn: EncryptionConn<S>,
}

impl<S> EncryptedStream<S> {
    /// Wrap a post-handshake connection.
    pub fn new(conn: EncryptionConn<S>) -> Self {
        Self { conn }
    }

    /// Unwrap back to the connection (halves-level API: `split`,
    /// inherent `read`/`write`).
    pub fn into_inner(self) -> EncryptionConn<S> {
        self.conn
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let section = buf.initialize_unfilled();
        if section.is_empty() {
            // Degenerate empty-buffer poll: nothing to fill (the trait's
            // EOF signal is reserved for real end-of-stream — the read
            // machine never produces `Ok(0)` for a nonempty buffer).
            return Poll::Ready(Ok(()));
        }
        match this.conn.reader.poll_read_step(cx, section) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(io_err(err))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.conn.writer.poll_write_step(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(io_err(err))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // No user-visible buffer above the frames: flushing the writer
        // half flushes the underlying transport.
        Pin::new(&mut this.conn.writer.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.conn.writer.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{MAX_NONCE, NONCE_LEN};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // -- helpers ---------------------------------------------------------

    /// Build a write half over a duplex sink with a fixed key (test-only
    /// construction: the handshake paths are covered in `handshake.rs`).
    fn test_writer<S: AsyncRead + AsyncWrite + Unpin>(
        writer_stream: WriteHalf<S>,
        key: &[u8; 32],
    ) -> EncryptionWrite<S> {
        EncryptionWrite {
            stream: writer_stream,
            scratch: WriteScratch::default(),
            data_aead: StreamAead::from_derived_key(key, true).unwrap(),
            pre_write: None,
            united_key: key.to_vec(),
            use_aes: true,
            xor_out: None,
        }
    }

    #[tokio::test]
    async fn write_chunks_at_8192_with_frame_layout() {
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let key = [0x42u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);

        // 20000 bytes → 8192 + 8192 + 3616.
        let payload = vec![0xa5u8; 20_000];
        let n = writer.write(&payload).await.unwrap();
        assert_eq!(n, 20_000);

        // Read the three frames back (writer nonces: 1, 2, 3).
        for (i, expect) in [8192usize, 8192, 3616].into_iter().enumerate() {
            let mut header = [0u8; HEADER_LEN];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                server.read_exact(&mut header),
            )
            .await
            .expect("frame header within timeout")
            .unwrap();
            assert_eq!(&header[..3], &[23, 3, 3]);
            let l = (header[3] as usize) << 8 | header[4] as usize;
            assert_eq!(l, expect + TAG_LEN);
            let mut body = vec![0u8; l];
            server.read_exact(&mut body).await.unwrap();
            // Open with a mirror AEAD under the explicit frame nonce.
            let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
            let plain = mirror
                .open(Some(&nonce_of((i + 1) as u8)), &body, &header)
                .unwrap();
            assert_eq!(plain.len(), expect);
            assert!(plain.iter().all(|&b| b == 0xa5));
        }
    }

    /// The n-th auto nonce of a fresh counter (little-endian byte order).
    fn nonce_of(n: u8) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        out[NONCE_LEN - 1] = n;
        out
    }

    #[tokio::test]
    async fn write_empty_is_noop() {
        let (client, _server) = tokio::io::duplex(1024);
        let key = [0x77u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);
        assert_eq!(writer.write(&[]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn write_maxnonce_rederives_over_sealed_frame() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x11u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);
        // Force the counter to MaxNonce: the next seal must use the
        // wrapped nonce 0 and then re-derive over the sealed frame.
        writer.data_aead.set_nonce_for_test(MAX_NONCE);

        writer.write(b"max-test").await.unwrap();

        // The wire frame must open under nonce 0 (wrapped) with the
        // original key...
        let mut header = [0u8; HEADER_LEN];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..3], &[23, 3, 3]);
        let l = (header[3] as usize) << 8 | header[4] as usize;
        let mut body = vec![0u8; l];
        server.read_exact(&mut body).await.unwrap();
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        mirror
            .open(Some(&[0u8; NONCE_LEN]), &body, &header)
            .unwrap();

        // ...and the writer's AEAD must now be re-derived over the whole
        // sealed frame: the next frame opens under nonce 1 with the new
        // derived key, NOT the old one.
        writer.write(b"after").await.unwrap();
        let mut header2 = [0u8; HEADER_LEN];
        server.read_exact(&mut header2).await.unwrap();
        let l2 = (header2[3] as usize) << 8 | header2[4] as usize;
        let mut body2 = vec![0u8; l2];
        server.read_exact(&mut body2).await.unwrap();
        // The re-derivation context is the FIRST sealed frame:
        // rebuild it (header ‖ body of frame 1) and derive.
        let mut frame1 = header.to_vec();
        frame1.extend_from_slice(&body);
        let mut mirror2 = StreamAead::new(&frame1, &key, true).unwrap();
        mirror2.open(Some(&nonce_of(1)), &body2, &header2).unwrap();
        // Sanity: the old key must NOT open frame 2 under nonce 1.
        let mut old = StreamAead::from_derived_key(&key, true).unwrap();
        assert!(old.open(Some(&nonce_of(1)), &body2, &header2).is_err());
    }

    #[tokio::test]
    async fn write_prewrite_prepended_to_first_frame() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x22u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);
        writer.pre_write = Some(vec![0xde, 0xad, 0xbe, 0xef]);

        writer.write(b"pw").await.unwrap();

        // Raw prefix + frame.
        let mut head = [0u8; 4 + HEADER_LEN];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..4], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&head[4..7], &[23, 3, 3]);
        // The prefix is consumed after the first frame.
        assert!(writer.pre_write.is_none());
        let l = (head[7] as usize) << 8 | head[8] as usize;
        let mut body = vec![0u8; l];
        server.read_exact(&mut body).await.unwrap();
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        mirror.open(Some(&nonce_of(1)), &body, &head[4..]).unwrap();

        // Second frame: no prefix.
        writer.write(b"x").await.unwrap();
        let mut header2 = [0u8; HEADER_LEN];
        server.read_exact(&mut header2).await.unwrap();
        assert_eq!(&header2[..3], &[23, 3, 3]);
    }

    // -- read side ---------------------------------------------------------

    fn test_reader<S: AsyncRead + AsyncWrite + Unpin>(
        reader_stream: ReadHalf<S>,
        key: &[u8; 32],
        peer_padding: Option<usize>,
    ) -> EncryptionRead<S> {
        EncryptionRead {
            stream: reader_stream,
            scratch: ReadScratch::default(),
            peer_aead: Some(StreamAead::from_derived_key(key, true).unwrap()),
            peer_padding: peer_padding.map(|n| vec![0u8; n]),
            input: Vec::new(),
            xor_in: None,
            united_key: key.to_vec(),
            use_aes: true,
            pfs_key: Vec::new(),
            client: None,
        }
    }

    /// Seal one frame as the server would (auto nonce sequence shared by
    /// the test driver).
    fn server_frame(aead: &mut StreamAead, payload: &[u8]) -> Vec<u8> {
        let mut header = [0u8; HEADER_LEN];
        codec::encode_header(&mut header, payload.len() + TAG_LEN);
        let mut frame = header.to_vec();
        frame.extend_from_slice(&aead.seal(None, payload, &header).unwrap());
        frame
    }

    #[tokio::test]
    async fn read_frame_roundtrip_and_cache_spill() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x33u8; 32];
        let (rh, wh) = tokio::io::split(client);
        let mut reader = test_reader(rh, &key, None);
        drop(wh);
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();

        // Frame 1: 10 bytes into a 4-byte buffer → 4 out + 6 cached.
        let frame = server_frame(&mut mirror, b"0123456789");
        server.write_all(&frame).await.unwrap();
        let mut small = [0u8; 4];
        assert_eq!(reader.read(&mut small).await.unwrap(), 4);
        assert_eq!(&small, b"0123");
        assert_eq!(reader.input.len(), 6);

        // Cache served first (no wire read).
        let mut rest = [0u8; 8];
        assert_eq!(reader.read(&mut rest).await.unwrap(), 6);
        assert_eq!(&rest[..6], b"456789");

        // Frame 2: exact fit.
        let frame2 = server_frame(&mut mirror, b"exact");
        server.write_all(&frame2).await.unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 5);
        assert_eq!(&buf, b"exact");

        // Empty buffer is a no-op.
        assert_eq!(reader.read(&mut []).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn read_rejects_tampered_frame() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x55u8; 32];
        let (rh, _wh) = tokio::io::split(client);
        let mut reader = test_reader(rh, &key, None);
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        let mut frame = server_frame(&mut mirror, b"tamper-me");
        frame[HEADER_LEN] ^= 0x01;
        server.write_all(&frame).await.unwrap();
        let mut buf = [0u8; 16];
        assert!(matches!(
            reader.read(&mut buf).await,
            Err(Error::Crypto("aes-256-gcm open"))
        ));
    }

    #[tokio::test]
    async fn read_rejects_bad_header_without_client() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x66u8; 32];
        let (rh, _wh) = tokio::io::split(client);
        let mut reader = test_reader(rh, &key, None);
        // 1-RTT connections carry no client handle: a bad magic is a
        // plain InvalidHeader (no NeedHandshake, no expiry).
        server.write_all(&[22u8, 3, 3, 0, 20]).await.unwrap();
        let mut buf = [0u8; 4];
        assert!(matches!(
            reader.read(&mut buf).await,
            Err(Error::InvalidHeader)
        ));
    }

    #[tokio::test]
    async fn read_maxnonce_peer_rederives() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x88u8; 32];
        let (rh, _wh) = tokio::io::split(client);
        let mut reader = test_reader(rh, &key, None);
        reader
            .peer_aead
            .as_mut()
            .unwrap()
            .set_nonce_for_test(MAX_NONCE);
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        mirror.set_nonce_for_test(MAX_NONCE);

        // Frame opens under the wrapped nonce 0; both sides re-derive:
        // the server over header‖ciphertext, the client likewise.
        let mut header = [0u8; HEADER_LEN];
        codec::encode_header(&mut header, 5 + TAG_LEN);
        let mut frame = header.to_vec();
        frame.extend_from_slice(&mirror.seal(None, b"renew", &header).unwrap());
        server.write_all(&frame).await.unwrap();

        let mut buf = [0u8; 8];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 5);
        assert_eq!(&buf[..5], b"renew");

        // Next frame under the re-derived keys, nonce 1.
        let mut frame2_ctx = header.to_vec();
        frame2_ctx.extend_from_slice(&frame[HEADER_LEN..]);
        let mut mirror2 = StreamAead::new(&frame2_ctx, &key, true).unwrap();
        let mut header2 = [0u8; HEADER_LEN];
        codec::encode_header(&mut header2, 4 + TAG_LEN);
        let mut frame2 = header2.to_vec();
        frame2.extend_from_slice(&mirror2.seal(None, b"next", &header2).unwrap());
        server.write_all(&frame2).await.unwrap();
        let mut buf2 = [0u8; 8];
        assert_eq!(reader.read(&mut buf2).await.unwrap(), 4);
        assert_eq!(&buf2[..4], b"next");
    }

    #[tokio::test]
    async fn read_eof_mid_section_is_io_error() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x99u8; 32];
        let (rh, _wh) = tokio::io::split(client);
        let mut reader = test_reader(rh, &key, None);
        // Partial header then close.
        server.write_all(&[23, 3, 3]).await.unwrap();
        drop(server);
        let mut buf = [0u8; 4];
        match reader.read(&mut buf).await {
            Err(Error::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            other => panic!("expected UnexpectedEof, got {other:?}"),
        }
    }

    // -- discard safety (12-49C) -------------------------------------------

    /// A safe stand-in waker for the manual-poll probes: extracted from
    /// the running task's context via [`std::future::poll_fn`] (the
    /// crate forbids unsafe code — a hand-rolled vtable is out). The
    /// probes never wake through it: they re-poll explicitly.
    async fn task_waker() -> std::task::Waker {
        std::future::poll_fn(|cx| std::task::Poll::Ready(cx.waker().clone())).await
    }

    /// Poll `fut` once; assert it is Pending, then drop it (the
    /// executor-drop simulation: the future object itself goes away).
    async fn poll_pending_then_drop<F: std::future::Future>(fut: F) {
        let mut fut = Box::pin(fut);
        let waker = task_waker().await;
        let mut cx = Context::from_waker(&waker);
        assert!(
            fut.as_mut().poll(&mut cx).is_pending(),
            "the probe must answer Pending on the first poll"
        );
        // `fut` drops here — every partial wire byte must have survived
        // in `self.scratch`, not in the future's locals.
    }

    /// Poll `fut` to completion (the probe never pends twice).
    async fn poll_to_ready<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let waker = task_waker().await;
        let mut cx = Context::from_waker(&waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("the probe must not pend twice"),
        }
    }

    /// How [`Probe`]'s first write/read calls behave.
    #[derive(Clone, Copy)]
    enum ProbeMode {
        /// Call 0 answers `Pending` (nothing moved), then forwards.
        PendingFirst,
        /// Call 0 forwards a truncated slice (half the buffer for
        /// writes, a 1-byte window for reads), call 1 answers `Pending`,
        /// then forwards.
        PartialFirst,
    }

    /// Direction probe for the discard-safety tests: simulates an
    /// executor that drops pending futures mid-IO — the machine must
    /// lose/duplicate nothing across the drop (every partial wire byte
    /// lives in `self.scratch`).
    struct Probe<S> {
        inner: S,
        mode: ProbeMode,
        read_calls: usize,
        write_calls: usize,
        /// 1-byte window for the read partial phase.
        window: [u8; 1],
    }

    impl<S> Probe<S> {
        fn new(inner: S, mode: ProbeMode) -> Self {
            Self {
                inner,
                mode,
                read_calls: 0,
                write_calls: 0,
                window: [0u8; 1],
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Probe<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match this.mode {
                ProbeMode::PendingFirst if this.read_calls == 0 => {
                    this.read_calls += 1;
                    Poll::Pending
                }
                ProbeMode::PartialFirst if this.read_calls == 0 => {
                    // Fill at most ONE byte of the CALLER's buffer: read
                    // through a 1-byte window, then copy the byte over
                    // (a ReadBuf cannot be truncated without aliasing).
                    this.window = [0u8; 1];
                    let mut window = ReadBuf::new(&mut this.window);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut window) {
                        Poll::Ready(Ok(())) => {
                            this.read_calls += 1;
                            let got = window.filled().len().min(1);
                            if got > 0 {
                                // The caller's section is ≥ 1 byte on
                                // every machine path (put_slice copies
                                // `got` ≤ 1 into the unfilled region).
                                buf.put_slice(&this.window[..got]);
                            }
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                        Poll::Pending => Poll::Pending,
                    }
                }
                ProbeMode::PartialFirst if this.read_calls == 1 => {
                    this.read_calls += 1;
                    Poll::Pending
                }
                _ => Pin::new(&mut this.inner).poll_read(cx, buf),
            }
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Probe<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            match this.mode {
                ProbeMode::PendingFirst if this.write_calls == 0 => {
                    this.write_calls += 1;
                    Poll::Pending
                }
                ProbeMode::PartialFirst if this.write_calls == 0 => {
                    // Forward only the first half (≥ 1 byte).
                    let half = (buf.len() / 2).max(1);
                    this.write_calls += 1;
                    Pin::new(&mut this.inner).poll_write(cx, &buf[..half])
                }
                ProbeMode::PartialFirst if this.write_calls == 1 => {
                    this.write_calls += 1;
                    Poll::Pending
                }
                _ => Pin::new(&mut this.inner).poll_write(cx, buf),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// The discard-safe write surface (12-49C): `poll_write_step` keeps
    /// EVERY partial wire byte in `self.scratch` — an executor that
    /// drops pending polls loses nothing (no future object exists on
    /// this path; the step call IS the contract the trait surface and
    /// the poll bridges drive).
    #[tokio::test]
    async fn write_step_partial_then_pending_resumes_without_duplication() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xb2u8; 32];
        let probe = Probe::new(client, ProbeMode::PartialFirst);
        let (_rh, wh) = tokio::io::split(probe);
        let mut writer = test_writer(wh, &key);

        let payload = b"no-duplication";
        let waker = task_waker().await;
        let mut cx = Context::from_waker(&waker);

        // Step 1: half the frame is flushed, then the probe answers
        // Pending → the step returns Pending with the partial progress
        // in `self`.
        assert!(writer.poll_write_step(&mut cx, payload).is_pending());
        assert!(writer.scratch.frame_written > 0);
        assert!(!writer.scratch.frame.is_empty());

        // Step 2: resumes the SAME assembled frame — no re-seal (nonce
        // 1 consumed exactly once), no duplicated chunk.
        match writer.poll_write_step(&mut cx, payload) {
            Poll::Ready(Ok(n)) => assert_eq!(n, payload.len()),
            other => panic!("expected Ready(Ok), got {other:?}"),
        }

        // One frame on the wire, correct plaintext under nonce 1.
        let mut header = [0u8; HEADER_LEN];
        server.read_exact(&mut header).await.unwrap();
        let l = (header[3] as usize) << 8 | header[4] as usize;
        let mut body = vec![0u8; l];
        server.read_exact(&mut body).await.unwrap();
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        let plain = mirror.open(Some(&nonce_of(1)), &body, &header).unwrap();
        assert_eq!(plain, payload);

        // No second frame on the wire (a re-assembled duplicate would
        // surface here — the re-seal under nonce 2 would also fail the
        // nonce-1 open above).
        let mut probe_byte = [0u8; 1];
        let extra = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            server.read(&mut probe_byte),
        )
        .await;
        assert!(
            extra.is_err(),
            "the wire must carry exactly one frame, got extra bytes"
        );
    }

    /// Two SEQUENTIAL `write` calls are two independent logical
    /// operations: the per-call progress resets (the wire-frame
    /// assembly of call 1 must not leak into call 2 — the second call
    /// frames and flushes its own payload).
    #[tokio::test]
    async fn write_sequential_calls_frame_independently() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xa1u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);

        // Call 1: longer payload; call 2: SHORTER — the regression
        // shape (stale `written` would short-circuit call 2 without
        // any wire bytes and hang the server read).
        writer.write(b"first-call").await.unwrap();
        writer.write(b"2").await.unwrap();

        for (i, expect) in [b"first-call".as_slice(), b"2".as_slice()]
            .into_iter()
            .enumerate()
        {
            let mut header = [0u8; HEADER_LEN];
            server.read_exact(&mut header).await.unwrap();
            let l = (header[3] as usize) << 8 | header[4] as usize;
            let mut body = vec![0u8; l];
            server.read_exact(&mut body).await.unwrap();
            let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
            let plain = mirror
                .open(Some(&nonce_of((i + 1) as u8)), &body, &header)
                .unwrap();
            assert_eq!(plain, expect, "frame {}", i + 1);
        }
    }

    /// The SAME regression shape on the STEP surface (12-49C TLS+encryption
    /// interop finding): `poll_write_step` is driven directly by the trait
    /// surface and the poll bridges, and — unlike the inherent `write()` —
    /// it does NOT reset per call (resumed polls must keep the scratch).
    /// The completion reset is therefore the only safe reset point: a
    /// stale `written` from operation 1 must not short-circuit (shorter
    /// operation 2) or mis-slice (longer operation 2) the next one.
    #[tokio::test]
    async fn write_step_sequential_operations_frame_independently() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xf6u8; 32];
        let mut writer = test_writer(tokio::io::split(client).1, &key);
        let waker = task_waker().await;
        let mut cx = Context::from_waker(&waker);

        // Operation 1: longer payload via the step surface.
        match writer.poll_write_step(&mut cx, b"first-step-op") {
            Poll::Ready(Ok(n)) => assert_eq!(n, b"first-step-op".len()),
            other => panic!("expected Ready(Ok), got {other:?}"),
        }
        // Operation 2: SHORTER payload — the stale `written` (13) would
        // short-circuit this into a silent no-op (13 >= 1) without the
        // completion reset.
        match writer.poll_write_step(&mut cx, b"2") {
            Poll::Ready(Ok(n)) => assert_eq!(n, 1),
            other => panic!("expected Ready(Ok), got {other:?}"),
        }

        // Two independent frames, each carrying its FULL payload.
        for (i, expect) in [b"first-step-op".as_slice(), b"2".as_slice()]
            .into_iter()
            .enumerate()
        {
            let mut header = [0u8; HEADER_LEN];
            server.read_exact(&mut header).await.unwrap();
            let l = (header[3] as usize) << 8 | header[4] as usize;
            let mut body = vec![0u8; l];
            server.read_exact(&mut body).await.unwrap();
            let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
            let plain = mirror
                .open(Some(&nonce_of((i + 1) as u8)), &body, &header)
                .unwrap();
            assert_eq!(plain, expect, "frame {}", i + 1);
        }
    }

    /// The interop-exact regression (12-49C): sequential `write_all` calls
    /// through the `EncryptedStream` trait surface — the VLESS request
    /// frame (longer) followed by the session payload (shorter). The stale
    /// `written` left by the request write silently turned the payload into
    /// a no-op against the real Xray server.
    #[tokio::test]
    async fn encrypted_stream_sequential_writes_frame_independently() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0x07u8; 32];
        let (rh, wh) = tokio::io::split(client);
        let conn = EncryptionConn {
            reader: test_reader(rh, &key, None),
            writer: test_writer(wh, &key),
        };
        let mut stream = EncryptedStream::new(conn);

        // Write 1 (the "request header" shape): longer.
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"request-header-shape!!")
            .await
            .unwrap();
        // Write 2 (the "payload" shape): SHORTER — the exact interop ratio.
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"short payload")
            .await
            .unwrap();

        for (i, expect) in [
            b"request-header-shape!!".as_slice(),
            b"short payload".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let mut header = [0u8; HEADER_LEN];
            server.read_exact(&mut header).await.unwrap();
            let l = (header[3] as usize) << 8 | header[4] as usize;
            let mut body = vec![0u8; l];
            server.read_exact(&mut body).await.unwrap();
            let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
            let plain = mirror
                .open(Some(&nonce_of((i + 1) as u8)), &body, &header)
                .unwrap();
            assert_eq!(plain, expect, "frame {}", i + 1);
        }
    }

    #[tokio::test]
    async fn read_pending_drop_resumes_same_section() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xc3u8; 32];
        let probe = Probe::new(client, ProbeMode::PendingFirst);
        let (rh, wh) = tokio::io::split(probe);
        let mut reader = test_reader(rh, &key, None);
        drop(wh);
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        let frame = server_frame(&mut mirror, b"resumed-frame");
        server.write_all(&frame).await.unwrap();

        let mut buf = [0u8; 16];
        // Poll 1: the probe answers Pending → nothing consumed → drop.
        poll_pending_then_drop(reader.read(&mut buf)).await;

        // Poll 2: fresh future, same buffer — the full frame decodes.
        assert_eq!(poll_to_ready(reader.read(&mut buf)).await.unwrap(), 13);
        assert_eq!(&buf[..13], b"resumed-frame");
    }

    #[tokio::test]
    async fn read_partial_header_then_pending_drop_resumes_mid_header() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xd4u8; 32];
        let probe = Probe::new(client, ProbeMode::PartialFirst);
        let (rh, wh) = tokio::io::split(probe);
        let mut reader = test_reader(rh, &key, None);
        drop(wh);
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        let frame = server_frame(&mut mirror, b"mid-header!!");
        server.write_all(&frame).await.unwrap();

        let mut buf = [0u8; 16];
        // Poll 1: one header byte fills, then the probe answers Pending
        // → drop the future MID-HEADER.
        poll_pending_then_drop(reader.read(&mut buf)).await;
        // The partial progress survived in `self`.
        assert_eq!(reader.scratch.stage, ReadStage::Header);
        assert_eq!(reader.scratch.header_filled, 1);

        // Poll 2: fresh future — resumes mid-header, the frame decodes.
        assert_eq!(poll_to_ready(reader.read(&mut buf)).await.unwrap(), 12);
        assert_eq!(&buf[..12], b"mid-header!!");
    }

    #[tokio::test]
    async fn encrypted_stream_trait_surface_roundtrip() {
        // The `connect_over` composition point: one AsyncRead+AsyncWrite
        // object over the post-handshake conn (direction-disjoint poll
        // impls, no extra mutex).
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let key = [0xe5u8; 32];
        let (rh, wh) = tokio::io::split(client);
        let conn = EncryptionConn {
            reader: test_reader(rh, &key, None),
            writer: test_writer(wh, &key),
        };
        let mut stream = EncryptedStream::new(conn);

        // Write through the trait surface.
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"trait-surface")
            .await
            .unwrap();

        // Read it back through the trait surface (mirror AEAD on the
        // server side would need the handshake context — instead verify
        // the wire frame decodes via a mirror and the trait read path
        // returns the plaintext).
        let mut header = [0u8; HEADER_LEN];
        server.read_exact(&mut header).await.unwrap();
        let l = (header[3] as usize) << 8 | header[4] as usize;
        let mut body = vec![0u8; l];
        server.read_exact(&mut body).await.unwrap();
        let mut mirror = StreamAead::from_derived_key(&key, true).unwrap();
        let plain = mirror.open(Some(&nonce_of(1)), &body, &header).unwrap();
        assert_eq!(plain, b"trait-surface");

        // Now feed the plaintext back as a server frame and read it via
        // the trait (peer AEAD initialises lazily only for 0-RTT — this
        // reader has one installed, so the frame decodes directly).
        let mut mirror2 = StreamAead::from_derived_key(&key, true).unwrap();
        let frame = server_frame(&mut mirror2, b"downlink");
        server.write_all(&frame).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 8);
        assert_eq!(&buf[..8], b"downlink");
    }
}
