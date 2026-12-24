//! TCP stream chunk framing (SIP022 §3.1.2): the AEAD nonce-counter state
//! and the length-framed body chunks.
//!
//! Reference parity (Xray `StreamWriter`/`StreamReader` + Mihomo
//! `shadowio.Writer`/`shadowio.Reader` — the framing is byte-identical):
//!
//! * Every body chunk is TWO AEAD frames sharing one 12-byte nonce counter
//!   that starts at zero and increments with carry after every seal/open:
//!   `Seal(BE16(chunk_len))` (2 + 16 bytes on the wire) then
//!   `Seal(chunk_data)` (len + 16 bytes).
//! * The handshake chunks (request fixed/var, response fixed/initial
//!   payload) are sealed/opened RAW through the same counter — their
//!   lengths are known out-of-band from the fixed header, so no length
//!   prefix rides the wire for them.
//!
//! Divergences (crate docs): Aeris chunks outgoing data at
//! [`STREAM_CHUNK_MAX`](crate::STREAM_CHUNK_MAX) (Mihomo staging ceiling)
//! while the reference servers chunk at their own ceilings (Xray 65535) —
//! frames are self-delimiting, so any ceiling is wire-compatible. On the
//! read path Aeris rejects `chunk_len == 0` (Xray `ErrInvalidRequest`
//! guard; Mihomo's shadowio has no such guard — documented).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::StreamAead;
use crate::{AEAD_TAG_SIZE, Error, ErrorKind, Result, STREAM_CHUNK_MAX};

/// Maximum plaintext length accepted in an incoming stream frame (reference
/// Xray `MaxPacketSize`; a u16-decoded length cannot exceed it, the guard
/// exists for symmetry with the reference).
pub const MAX_INCOMING_FRAME_LEN: usize = 65535;

/// Increment a 12-byte nonce counter with carry (little-endian byte order —
/// reference `IncreaseNonce` / `shadowio.increaseNonce`: byte 0 is the LSB).
pub fn increase_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

/// AEAD + nonce-counter state for one stream direction.
///
/// The counter is shared across the handshake chunks and the body frames
/// (reference: the same `StreamWriter`/`StreamReader` instance seals the
/// handshake chunks and continues with the body).
pub struct StreamCipher {
    aead: StreamAead,
    nonce: [u8; 12],
}

impl StreamCipher {
    /// New cipher state with a zero-started nonce counter.
    pub fn new(aead: StreamAead) -> Self {
        Self {
            aead,
            nonce: [0u8; 12],
        }
    }

    /// Seal `plaintext` and advance the counter (reference
    /// `StreamWriter.WriteChunk` seal steps / `shadowio.Writer.Encrypt`).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let sealed = self.aead.seal(&self.nonce, plaintext)?;
        increase_nonce(&mut self.nonce);
        Ok(sealed)
    }

    /// Open `ciphertext ‖ tag` and advance the counter (reference
    /// `StreamReader` open steps / `shadowio.Reader.Decrypt`).
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let opened = self.aead.open(&self.nonce, ciphertext)?;
        increase_nonce(&mut self.nonce);
        Ok(opened)
    }

    /// Open `ciphertext ‖ tag` WITHOUT advancing the counter (a "peek").
    ///
    /// Used by the cancel-safe framed read path in the TCP session: the
    /// incoming chunk length is encrypted, so it must be decoded before
    /// the matching data frame is buffered — but the counter may only be
    /// committed once the whole frame (length + data) has been read and
    /// opened atomically (a `select!` cancellation between the two frames
    /// must not desynchronise the counter). The peek decodes the length
    /// without consuming the nonce slot; [`StreamCipher::advance_nonce`]
    /// then commits it, and [`StreamCipher::open`] reads the data frame
    /// under the next nonce — keeping the wire nonce sequence identical to
    /// the advancing `open`-only path.
    pub fn peek_open(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.aead.open(&self.nonce, ciphertext)
    }

    /// Advance the nonce counter without opening anything (commits the
    /// current slot after a [`StreamCipher::peek_open`]).
    pub fn advance_nonce(&mut self) {
        increase_nonce(&mut self.nonce);
    }

    /// Raw sealed handshake chunk (NO length prefix — reference
    /// `WriteTCPRequest` fixed/var chunks and `ReadTCPResponse` header
    /// chunks are length-known-out-of-band).
    pub fn seal_raw(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext)
    }

    /// Current nonce (diagnostics/tests only).
    pub fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }
}

/// Write `data` as length-framed chunks (reference `StreamWriter.Write` /
/// `shadowio.Writer.Write`): each chunk is `Seal(BE16(len))` followed by
/// `Seal(data)`, chunked at [`STREAM_CHUNK_MAX`].
pub async fn write_framed<S>(cipher: &mut StreamCipher, stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    for chunk in data.chunks(STREAM_CHUNK_MAX) {
        debug_assert!(!chunk.is_empty());
        let mut len_plain = [0u8; 2];
        len_plain.copy_from_slice(&(chunk.len() as u16).to_be_bytes());
        let sealed_len = cipher.seal(&len_plain)?;
        stream
            .write_all(&sealed_len)
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream write (chunk length)"))?;
        let sealed_data = cipher.seal(chunk)?;
        stream
            .write_all(&sealed_data)
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream write (chunk data)"))?;
    }
    Ok(())
}

/// Read one length-framed chunk (reference `StreamReader.Read` /
/// `shadowio.Reader.readBuffer`): 18-byte length frame then the payload
/// frame. Rejects `len == 0` (Xray guard) and `len > 65535`.
pub async fn read_framed<S>(cipher: &mut StreamCipher, stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut len_frame = [0u8; 2 + AEAD_TAG_SIZE];
    read_exact_or_eof(stream, &mut len_frame).await?;
    let len_plain = cipher.open(&len_frame)?;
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
    let mut data_frame = vec![0u8; chunk_len + AEAD_TAG_SIZE];
    read_exact_or_eof(stream, &mut data_frame).await?;
    cipher.open(&data_frame)
}

/// `read_exact` mapping: clean EOF becomes [`ErrorKind::Eof`], everything
/// else [`ErrorKind::Io`]. (tokio ≥ 1.54 resolves the future to
/// `io::Result<usize>`; the count is irrelevant here — the buffer length is
/// fixed by the caller.)
async fn read_exact_or_eof<S>(stream: &mut S, buf: &mut [u8]) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    stream
        .read_exact(buf)
        .await
        .map(|_| ())
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::UnexpectedEof => Error::new(ErrorKind::Eof, "stream eof"),
            _ => Error::new(ErrorKind::Io, "stream read"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method::CipherMethod;
    use tokio::io::duplex;

    fn test_aead() -> StreamAead {
        StreamAead::new(CipherMethod::Aes256Gcm, &[0x42u8; 32]).unwrap()
    }

    #[test]
    fn nonce_increment_with_carry() {
        // Byte 0 is the LSB (little-endian counter).
        let mut nonce = [0u8; 12];
        increase_nonce(&mut nonce);
        assert_eq!(nonce[0], 1);
        nonce[0] = 0xFF;
        increase_nonce(&mut nonce);
        assert_eq!(nonce[0], 0);
        assert_eq!(nonce[1], 1);
        // Full 12-byte carry wraps to zero (no panic).
        let mut all_ff = [0xFFu8; 12];
        increase_nonce(&mut all_ff);
        assert_eq!(all_ff, [0u8; 12]);
    }

    #[test]
    fn stream_cipher_shares_counter_across_operations() {
        let mut cipher = StreamCipher::new(test_aead());
        assert_eq!(cipher.nonce(), &[0u8; 12]);
        let a = cipher.seal(b"first").unwrap();
        assert_eq!(cipher.nonce()[0], 1);
        let b = cipher.seal(b"second").unwrap();
        assert_eq!(cipher.nonce()[0], 2);
        // The two seals differ (different nonces).
        assert_ne!(a, b);
        // Open on a mirrored cipher yields the same plaintexts.
        let mut mirror = StreamCipher::new(test_aead());
        assert_eq!(&mirror.open(&a).unwrap(), b"first");
        assert_eq!(&mirror.open(&b).unwrap(), b"second");
    }

    #[tokio::test]
    async fn framed_chunk_roundtrip_over_duplex() {
        let (mut client_stream, mut server_stream) = duplex(64 * 1024);
        let mut client_cipher = StreamCipher::new(test_aead());
        let payload = vec![0xA5u8; 1000];
        write_framed(&mut client_cipher, &mut client_stream, &payload)
            .await
            .unwrap();
        drop(client_stream);

        let mut server_cipher = StreamCipher::new(test_aead());
        let received = read_framed(&mut server_cipher, &mut server_stream)
            .await
            .unwrap();
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn framed_chunk_splitting_preserves_reassembly() {
        // Payload larger than STREAM_CHUNK_MAX must reassemble identically.
        let (mut client_stream, mut server_stream) = duplex(256 * 1024);
        let payload: Vec<u8> = (0..(STREAM_CHUNK_MAX * 2 + 7))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected_len = payload.len();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            let mut cipher = StreamCipher::new(test_aead());
            write_framed(&mut cipher, &mut client_stream, &payload)
                .await
                .unwrap();
        });
        let mut cipher = StreamCipher::new(test_aead());
        let mut reassembled = Vec::new();
        while reassembled.len() < expected_len {
            let frame = read_framed(&mut cipher, &mut server_stream).await.unwrap();
            reassembled.extend_from_slice(&frame);
        }
        assert_eq!(reassembled, expected);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_rejects_zero_length_frame() {
        // A hand-crafted frame with BE16(0) length must be rejected
        // (Xray ErrInvalidRequest parity).
        let (mut client_stream, mut server_stream) = duplex(1024);
        let mut cipher = StreamCipher::new(test_aead());
        let zero_len_frame = cipher.seal(&[0, 0]).unwrap();
        client_stream.write_all(&zero_len_frame).await.unwrap();
        drop(client_stream);
        let mut read_cipher = StreamCipher::new(test_aead());
        let err = read_framed(&mut read_cipher, &mut server_stream)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
    }

    #[tokio::test]
    async fn read_maps_eof() {
        let (client_stream, mut server_stream) = duplex(1024);
        drop(client_stream);
        let mut cipher = StreamCipher::new(test_aead());
        let err = read_framed(&mut cipher, &mut server_stream)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Eof);
    }

    #[tokio::test]
    async fn nonce_desync_breaks_authentication() {
        // Writer and reader with DIFFERENT counter starts must fail closed.
        let (mut client_stream, mut server_stream) = duplex(4096);
        let mut writer = StreamCipher::new(test_aead());
        // Advance the writer counter by one (simulating a desync).
        writer.seal(b"warmup").unwrap();
        write_framed(&mut writer, &mut client_stream, b"payload")
            .await
            .unwrap();
        drop(client_stream);
        let mut reader = StreamCipher::new(test_aead());
        let err = read_framed(&mut reader, &mut server_stream)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Aead);
    }
}
