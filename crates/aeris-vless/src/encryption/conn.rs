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

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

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

/// The read half of an encrypted connection (reference `CommonConn` read
/// side + `XorConn` inbound transform).
pub struct EncryptionRead<S> {
    // pub(crate): assembled field-wise by `handshake.rs`.
    pub(crate) stream: ReadHalf<S>,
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

/// The write half of an encrypted connection (reference `CommonConn`
/// write side + `XorConn` outbound transform).
pub struct EncryptionWrite<S> {
    // pub(crate): assembled field-wise by `handshake.rs`.
    pub(crate) stream: WriteHalf<S>,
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
    /// `CommonConn.Read`, exact ordering preserved).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // 0-RTT lazy peer AEAD (reference common.go:79-88): the server's
        // 16-byte random prefix arrives raw — the mode-2 inbound skip
        // (16) passes it through untouched — then the peer AEAD and the
        // peer CTR derive from it.
        if self.peer_aead.is_none() {
            let mut server_random = vec![0u8; IV_LEN];
            self.wire_read_exact(&mut server_random).await?;
            if let Some(xor_in) = self.xor_in.as_mut() {
                xor_in.set_peer_ctr(new_ctr(&self.united_key, &server_random)?);
            }
            self.peer_aead = Some(StreamAead::new(
                &server_random,
                &self.united_key,
                self.use_aes,
            )?);
        }

        // 1-RTT peer padding drain (reference common.go:89-97): the raw
        // section arrives under the mode-2 inbound skip and is then
        // opened through the peer AEAD (auto nonce — the handshake
        // consumed nonces 1 (ticket) and 2 (length)).
        if let Some(mut padding) = self.peer_padding.take() {
            self.wire_read_exact(&mut padding).await?;
            let peer_aead = self
                .peer_aead
                .as_mut()
                .expect("peer AEAD initialised by the branch above");
            peer_aead.open(None, &padding, &[])?;
        }

        // Peer cache first (reference common.go:98-100).
        if !self.input.is_empty() {
            let n = buf.len().min(self.input.len());
            buf[..n].copy_from_slice(&self.input[..n]);
            self.input.drain(..n);
            return Ok(n);
        }

        // Frame header (reference common.go:101-116).
        let mut header = [0u8; HEADER_LEN];
        self.wire_read_exact(&mut header).await?;
        let frame_len = match codec::decode_header(&header) {
            Ok(l) => l,
            Err(err) => {
                // 0-RTT invalid-header path (reference common.go:107-114):
                // the server answered with noise because it rejected the
                // ticket. Expire the stored ticket — iff it still belongs
                // to this connection (another connection may have
                // replaced it with a fresher one) — and request a new
                // handshake.
                if matches!(err, Error::InvalidHeader)
                    && let Some(client) = &self.client
                {
                    if self.united_key.starts_with(&self.pfs_key) {
                        client.invalidate_ticket(&self.pfs_key);
                    }
                    return Err(Error::NeedHandshake);
                }
                return Err(err);
            }
        };
        // Reference common.go:116: the expiry handle is consumed by the
        // first successfully decoded frame — a later corrupted header on
        // the same connection is a plain InvalidHeader (no ticket expiry,
        // no NeedHandshake).
        self.client = None;

        // Frame body (reference common.go:118-138).
        let mut sealed = vec![0u8; frame_len];
        self.wire_read_exact(&mut sealed).await?;
        let peer_aead = self
            .peer_aead
            .as_mut()
            .expect("peer AEAD initialised by the 0-RTT branch");
        // The MaxNonce check runs BEFORE the open (the open wraps the
        // counter to zero); the re-derivation context is the header ‖
        // sealed ciphertext — computed from the still-sealed bytes (the
        // reference builds it before the in-place open; this port's open
        // does not mutate `sealed`, so the bytes are identical).
        let rederive = codec::nonce_is_max(&peer_aead.nonce());
        let opened = peer_aead.open(None, &sealed, &header);
        if rederive {
            let mut context = Vec::with_capacity(HEADER_LEN + sealed.len());
            context.extend_from_slice(&header);
            context.extend_from_slice(&sealed);
            // Reference ordering: the replacement installs even when the
            // open fails (the connection is dead either way).
            self.peer_aead = Some(StreamAead::new(&context, &self.united_key, self.use_aes)?);
        }
        let plain = opened?;

        // Copy out with cache spill (reference common.go:125-143).
        if plain.len() <= buf.len() {
            buf[..plain.len()].copy_from_slice(&plain);
            Ok(plain.len())
        } else {
            buf.copy_from_slice(&plain[..buf.len()]);
            self.input = plain[buf.len()..].to_vec();
            Ok(buf.len())
        }
    }

    /// Read exactly `buf.len()` bytes through the wire (reference
    /// `io.ReadFull` over the possibly-XorConn-wrapped conn): each fresh
    /// chunk is transformed in place — the XorConn state machine carries
    /// skip/header state across calls, so per-chunk transforms match the
    /// reference per-`Read`-call transforms exactly.
    async fn wire_read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.stream.read(&mut buf[filled..]).await?;
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed mid-section",
                )));
            }
            if let Some(xor_in) = self.xor_in.as_mut() {
                xor_in.transform(&mut buf[filled..filled + n], n)?;
            }
            filled += n;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptionWrite<S> {
    /// Write application bytes as sealed frames (reference
    /// `CommonConn.Write`, exact ordering preserved).
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let total = buf.len();
        let mut remaining = buf;
        while !remaining.is_empty() {
            let take = remaining.len().min(HELLO_CHUNK);
            let chunk = &remaining[..take];
            remaining = &remaining[take..];

            let mut header = [0u8; HEADER_LEN];
            codec::encode_header(&mut header, chunk.len() + TAG_LEN);
            let mut frame = Vec::with_capacity(HEADER_LEN + chunk.len() + TAG_LEN);
            frame.extend_from_slice(&header);
            // Reserve the sealed slot (ciphertext ‖ tag) — the seal
            // output is copied in place over the zeros.
            let seal_start = frame.len();
            frame.resize(seal_start + chunk.len() + TAG_LEN, 0);

            // The MaxNonce check runs BEFORE the seal (the seal wraps the
            // counter to zero — used exactly once — and the re-derivation
            // restarts the sequence at 1; reference common.go:56-63).
            let rederive = codec::nonce_is_max(&self.data_aead.nonce());
            let sealed = self.data_aead.seal(None, chunk, &frame[..HEADER_LEN])?;
            frame[seal_start..seal_start + sealed.len()].copy_from_slice(&sealed);
            if rederive {
                // New context = the whole sealed frame (reference
                // `NewAEAD(headerAndData, ...)` after the seal filled it).
                self.data_aead = StreamAead::new(&frame, &self.united_key, self.use_aes)?;
            }

            // 0-RTT hello prefix (reference common.go:64-67): prepended
            // AFTER the re-derivation (the context covers the frame only).
            if let Some(pre) = self.pre_write.take() {
                let mut combined = Vec::with_capacity(pre.len() + frame.len());
                combined.extend_from_slice(&pre);
                combined.extend_from_slice(&frame);
                frame = combined;
            }

            // Mode-2 obfuscation last (reference: `c.Conn.Write` where
            // Conn may be the XorConn; its initial skip passes the raw
            // PreWrite through).
            if let Some(xor_out) = self.xor_out.as_mut() {
                xor_out.transform(&mut frame);
            }

            self.stream.write_all(&frame).await?;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{MAX_NONCE, NONCE_LEN};

    // -- helpers ---------------------------------------------------------

    /// Build a write half over a duplex sink with a fixed key (test-only
    /// construction: the handshake paths are covered in `handshake.rs`).
    fn test_writer(
        writer_stream: WriteHalf<tokio::io::DuplexStream>,
        key: &[u8; 32],
    ) -> EncryptionWrite<tokio::io::DuplexStream> {
        EncryptionWrite {
            stream: writer_stream,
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

    fn test_reader(
        reader_stream: ReadHalf<tokio::io::DuplexStream>,
        key: &[u8; 32],
        peer_padding: Option<usize>,
    ) -> EncryptionRead<tokio::io::DuplexStream> {
        EncryptionRead {
            stream: reader_stream,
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
}
