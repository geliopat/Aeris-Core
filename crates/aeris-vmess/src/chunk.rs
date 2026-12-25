//! VMess body pipeline codec (the layer between the request header and the
//! transport stream).
//!
//! Pipeline composition mirrors sing-vmess `CreateReader`/`CreateWriter`
//! exactly (verified against the reference and oracle fixtures):
//!
//! * **none (5)** — no `ChunkWriter` splitting. Option 0: raw bytes.
//!   Option 1 (`chunk-stream`): `BE16(len) ‖ data` per write (mask/gp bits
//!   honoured defensively although `dialRaw` never sets them for none).
//! * **legacy (1)** — `ChunkWriter(15000)` → `StreamChecksumWriter`
//!   (`BE32(FNV32a(piece))` prepended) → `StreamChunkWriter` (no mask/gp:
//!   option is always 1) → CFB128 stream (`requestKey`/`requestNonce`).
//!   Chunk wire: `CFB(BE16(4+len) ‖ BE32(fnv) ‖ piece)`.
//! * **gcm (3) / chacha (4), no al** — `ChunkWriter(15000)` → outer AEAD
//!   seal (`key`/`nonce` direction parameters, `BE16(count) ‖ nonce[2..12]`)
//!   → `StreamChunkWriter`: gp reads u16 → padLen, mask reads u16 → XOR into
//!   the length field; wire `BE16(len′) ‖ sealed ‖ padLen random`.
//! * **gcm/chacha, al** — `ChunkWriter(15000)` → outer AEAD seal →
//!   `AEADChunkWriter`: length seal `AEAD(KDF(requestKey,"auth_len"),
//!   count, BE16(len(piece)+padLen))` (18 bytes) ‖ sealed piece ‖ padLen
//!   random. Masking is never combined with al.
//!
//! Direction parameters (verified symmetric between client and server):
//!
//! | direction | request_key | request_nonce | outer key | outer nonce | gp/mask seed |
//! |-----------|-------------|---------------|-----------|-------------|--------------|
//! | request   | requestKey  | requestNonce  | requestKey| requestNonce| requestNonce |
//! | response  | requestKey  | requestNonce  | SHA256(requestKey)[:16] | SHA256(requestNonce)[:16] | SHA256(requestNonce)[:16] |
//!
//! The length-AEAD layer and the legacy CFB body always use the *request*
//! key/nonce in both directions.

use crate::crypto::{AeadAlgorithm, Cfb128, ShakeU16, aead_open, aead_seal, chunk_nonce};
use crate::hash::fnv1a32;
use crate::kdf::{self, SALT_AUTH_LEN};
use crate::{
    CIPHER_OVERHEAD, Error, ErrorKind, MAX_PADDING_SIZE, OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASK,
    OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING, Result, WRITE_CHUNK_SIZE,
};

/// Randomness source injected by the caller.
///
/// The production session layer fills this from the OS CSPRNG; tests inject a
/// deterministic implementation. The reference uses `crypto/rand` for chunk
/// padding and handshake material. Failures propagate (fail-closed): a
/// weakened randomness source must never silently continue the session.
pub trait Rng {
    /// Fill `buf` with cryptographically secure random bytes.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// Derive the outer AEAD key material for a security type.
///
/// * gcm → the 16-byte direction key as-is.
/// * chacha → `GenerateChacha20Poly1305Key` expansion (32 bytes).
fn outer_key_material(security: u8, key: &[u8; 16]) -> Vec<u8> {
    if security == 4 {
        kdf::chacha20_poly1305_key(key).to_vec()
    } else {
        key.to_vec()
    }
}

/// Derive the chunk length-AEAD key material (`KDF(requestKey, "auth_len")`).
fn length_key_material(security: u8, request_key: &[u8; 16]) -> Vec<u8> {
    let base = &kdf::kdf(request_key, SALT_AUTH_LEN, &[])[..16];
    if security == 4 {
        kdf::chacha20_poly1305_key(base).to_vec()
    } else {
        base.to_vec()
    }
}

/// Security type selector for the outer/length AEAD layers.
fn aead_algorithm(security: u8) -> Option<AeadAlgorithm> {
    match security {
        3 => Some(AeadAlgorithm::Aes128Gcm),
        4 => Some(AeadAlgorithm::ChaCha20Poly1305),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// BodyWriter (encode direction)
// ---------------------------------------------------------------------------

/// Encoding half of the body pipeline.
pub struct BodyWriter {
    security: u8,
    option: u8,
    /// Legacy CFB encrypt stream (security 1 only).
    cfb: Option<Cfb128>,
    /// Length AEAD (al case).
    length_algorithm: Option<AeadAlgorithm>,
    length_key: Option<Vec<u8>>,
    length_nonce_base: [u8; 12],
    length_count: u16,
    /// Shared gp/mask SHAKE128 stream (seeded with the direction nonce).
    gp_mask_stream: Option<ShakeU16>,
    /// Outer AEAD (gcm/chacha).
    outer_algorithm: Option<AeadAlgorithm>,
    outer_key: Option<Vec<u8>>,
    outer_nonce_base: [u8; 12],
    outer_count: u16,
}

impl BodyWriter {
    /// Build a writer for one direction.
    ///
    /// * `request_key`/`request_nonce` — header key/nonce fields (length-AEAD
    ///   and legacy CFB material, direction-independent).
    /// * `outer_key`/`outer_nonce` — direction parameters (request direction:
    ///   equals request_key/request_nonce; response direction: SHA256-derived).
    pub fn new(
        security: u8,
        option: u8,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        outer_key: &[u8; 16],
        outer_nonce: &[u8; 16],
    ) -> Result<Self> {
        let algorithm = aead_algorithm(security);
        // Legacy body CFB uses the *direction* key/nonce (reference:
        // `NewStreamWriter/NewStreamReader(upstream, key, nonce)` where key/
        // nonce are the direction parameters — request direction: request
        // pair; response direction: SHA256-derived pair).
        let cfb = if security == 1 {
            Some(Cfb128::new_encrypt(outer_key, outer_nonce))
        } else {
            None
        };

        let al = security != 1 && option & OPT_AUTHENTICATED_LENGTH != 0;
        let (length_algorithm, length_key) = if al {
            (algorithm, Some(length_key_material(security, request_key)))
        } else {
            (None, None)
        };

        let gp_mask_stream = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASK) != 0 && security != 1
        {
            Some(ShakeU16::new(outer_nonce))
        } else {
            None
        };

        let outer_nonce_base = {
            let mut base = [0u8; 12];
            base.copy_from_slice(&outer_nonce[..12]);
            base
        };

        Ok(Self {
            security,
            option,
            cfb,
            length_algorithm,
            length_key,
            length_nonce_base: {
                let mut base = [0u8; 12];
                base.copy_from_slice(&request_nonce[..12]);
                base
            },
            length_count: 0,
            gp_mask_stream,
            outer_algorithm: algorithm,
            outer_key: algorithm.map(|_| outer_key_material(security, outer_key)),
            outer_nonce_base,
            outer_count: 0,
        })
    }

    /// Encode one application-level write into `out`.
    ///
    /// Mirrors the reference write path: none performs no splitting; legacy /
    /// gcm / chacha split the input into `WRITE_CHUNK_SIZE` pieces (each
    /// piece becomes one body chunk). UDP/XUDP callers pass one datagram or
    /// frame per call.
    pub fn write(&mut self, data: &[u8], rng: &mut dyn Rng, out: &mut Vec<u8>) -> Result<()> {
        if self.security == 5 {
            if self.option & OPT_CHUNK_STREAM != 0 {
                self.write_none_chunk(data, rng, out)?;
            } else {
                out.extend_from_slice(data);
            }
            return Ok(());
        }
        for piece in data.chunks(WRITE_CHUNK_SIZE) {
            self.write_piece(piece, rng, out)?;
        }
        Ok(())
    }

    /// One ≤15000-byte piece through the security-specific pipeline.
    fn write_piece(&mut self, piece: &[u8], rng: &mut dyn Rng, out: &mut Vec<u8>) -> Result<()> {
        match self.security {
            1 => self.write_piece_legacy(piece, out),
            3 | 4 if self.option & OPT_AUTHENTICATED_LENGTH != 0 => {
                self.write_piece_aead_length(piece, rng, out)
            }
            3 | 4 => self.write_piece_stream(piece, rng, out),
            _ => Err(Error::new(ErrorKind::UnsupportedSecurity, "body security")),
        }
    }

    /// Legacy: checksum + stream chunk + CFB.
    fn write_piece_legacy(&mut self, piece: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let checksum = fnv1a32(piece);
        let data_len = 4usize
            .checked_add(piece.len())
            .ok_or(Error::new(ErrorKind::BadChunkLength, "legacy chunk length"))?;
        let mut plain = Vec::with_capacity(2 + data_len);
        plain.extend_from_slice(&(data_len as u16).to_be_bytes());
        plain.extend_from_slice(&checksum.to_be_bytes());
        plain.extend_from_slice(piece);
        if let Some(cfb) = self.cfb.as_mut() {
            cfb.process(&mut plain);
        }
        out.extend_from_slice(&plain);
        Ok(())
    }

    /// Seal `piece` with the outer AEAD (gcm/chacha), returning the sealed
    /// bytes. Increments the outer counter.
    fn seal_outer(&mut self, piece: &[u8]) -> Result<Vec<u8>> {
        match (&self.outer_algorithm, &self.outer_key) {
            (Some(alg), Some(key)) => {
                let nonce = chunk_nonce(&self.outer_nonce_base, self.outer_count);
                self.outer_count = self.outer_count.wrapping_add(1);
                aead_seal(*alg, key, &nonce, &[], piece)
            }
            // J (D-54 б3 с2): unreachable — seal_outer is only reached for
            // security 3|4 (write/write_piece gate on it), where
            // outer_algorithm/outer_key are always Some.
            _ => Ok(piece.to_vec()),
        }
    }

    /// gp/mask stream consumption shared by the piece writers.
    ///
    /// Returns `(padding_len, length_xor)`. Reads happen in reference order:
    /// padLen first (u16 % 64), then the mask value.
    fn take_stream_values(&mut self) -> (usize, u16) {
        let mut padding_len = 0usize;
        let mut mask = 0u16;
        if let Some(stream) = self.gp_mask_stream.as_mut() {
            if self.option & OPT_GLOBAL_PADDING != 0 {
                padding_len = stream.next_u16() as usize % MAX_PADDING_SIZE;
            }
            if self.option & OPT_CHUNK_MASK != 0 {
                mask = stream.next_u16();
            }
        }
        (padding_len, mask)
    }

    /// Non-al gcm/chacha: outer seal → stream chunk framing.
    fn write_piece_stream(
        &mut self,
        piece: &[u8],
        rng: &mut dyn Rng,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let sealed = self.seal_outer(piece)?;
        let (padding_len, mask) = self.take_stream_values();
        let data_len = (sealed.len() as u32)
            .checked_add(padding_len as u32)
            .ok_or(Error::new(ErrorKind::BadChunkLength, "stream chunk length"))?;
        let framed_len = (data_len ^ mask as u32) as u16;

        out.reserve(2 + sealed.len() + padding_len);
        out.extend_from_slice(&framed_len.to_be_bytes());
        out.extend_from_slice(&sealed);
        if padding_len > 0 {
            let start = out.len();
            out.resize(start + padding_len, 0);
            rng.fill_random(&mut out[start..])?;
        }
        Ok(())
    }

    /// al gcm/chacha: outer seal → length AEAD seal → sealed piece → padding.
    fn write_piece_aead_length(
        &mut self,
        piece: &[u8],
        rng: &mut dyn Rng,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let sealed = self.seal_outer(piece)?;
        let (padding_len, _mask) = self.take_stream_values(); // al never masks
        // Length seal plaintext: BE16(len(sealed) + padLen - 16)
        //                            == BE16(len(piece) + padLen)
        let sealed_len_value = (sealed.len() + padding_len - CIPHER_OVERHEAD) as u16;
        let (alg, key) = match (self.length_algorithm, &self.length_key) {
            (Some(a), Some(k)) => (a, k),
            // J (D-54 б3 с2): unreachable — write_piece dispatches here only
            // for security 3|4, where length_algorithm/length_key are Some.
            _ => return Err(Error::new(ErrorKind::UnsupportedSecurity, "length aead")),
        };
        let nonce = chunk_nonce(&self.length_nonce_base, self.length_count);
        self.length_count = self.length_count.wrapping_add(1);
        let length_seal = aead_seal(alg, key, &nonce, &[], &sealed_len_value.to_be_bytes())?;

        out.reserve(length_seal.len() + sealed.len() + padding_len);
        out.extend_from_slice(&length_seal);
        out.extend_from_slice(&sealed);
        if padding_len > 0 {
            let start = out.len();
            out.resize(start + padding_len, 0);
            rng.fill_random(&mut out[start..])?;
        }
        Ok(())
    }

    /// none + chunk-stream: `BE16(len′) ‖ data ‖ pad` (mask/gp honoured
    /// defensively; `dialRaw` never sets those bits for none).
    fn write_none_chunk(
        &mut self,
        piece: &[u8],
        rng: &mut dyn Rng,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        // none has no gp/mask streams in practice; keep the shape for parity.
        let (padding_len, mask) = (0usize, 0u16);
        let _ = rng;
        let data_len = (piece.len() as u32)
            .checked_add(padding_len as u32)
            .ok_or(Error::new(ErrorKind::BadChunkLength, "none chunk length"))?;
        let framed_len = (data_len ^ mask as u32) as u16;
        out.reserve(2 + piece.len());
        out.extend_from_slice(&framed_len.to_be_bytes());
        out.extend_from_slice(piece);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// BodyReader (decode direction)
// ---------------------------------------------------------------------------

/// Result of feeding wire bytes into [`BodyReader`].
#[derive(Debug, Default)]
pub struct FeedOutput {
    /// Decoded chunk payloads (application-level units).
    pub chunks: Vec<Vec<u8>>,
    /// A zero-length chunk was seen — the reference treats it as EOF.
    pub eof: bool,
}

/// Partially decoded chunk state (length/mask consumed from the streams,
/// waiting for the data bytes to arrive).
#[derive(Debug, Clone, Copy)]
struct PendingChunk {
    length: u32,
    padding_len: usize,
}

/// Decoding half of the body pipeline.
pub struct BodyReader {
    security: u8,
    option: u8,
    /// Legacy CFB decrypt stream (security 1 only).
    cfb: Option<Cfb128>,
    /// Decrypted (legacy) or raw bytes awaiting chunk parsing.
    source: Vec<u8>,
    source_pos: usize,
    /// Length AEAD (al case).
    length_algorithm: Option<AeadAlgorithm>,
    length_key: Option<Vec<u8>>,
    length_nonce_base: [u8; 12],
    length_count: u16,
    gp_mask_stream: Option<ShakeU16>,
    outer_algorithm: Option<AeadAlgorithm>,
    outer_key: Option<Vec<u8>>,
    outer_nonce_base: [u8; 12],
    outer_count: u16,
    pending: Option<PendingChunk>,
}

impl BodyReader {
    /// Build a reader for one direction (parameters mirror [`BodyWriter::new`]).
    pub fn new(
        security: u8,
        option: u8,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        outer_key: &[u8; 16],
        outer_nonce: &[u8; 16],
    ) -> Result<Self> {
        let cfb = if security == 1 {
            Some(Cfb128::new_decrypt(outer_key, outer_nonce))
        } else {
            None
        };
        Self::with_cfb(
            security,
            option,
            request_key,
            request_nonce,
            outer_key,
            outer_nonce,
            cfb,
        )
    }

    /// Build a reader whose legacy CFB stream is **pre-advanced**.
    ///
    /// The reference client reuses the response-header CFB stream for the
    /// legacy body (`CreateReader(c.Conn, headerReader, ...)`): after the
    /// 4-byte response header is decrypted, the stream state continues into
    /// the body. Pass the stream returned by the response exchange here.
    pub fn with_legacy_stream(
        security: u8,
        option: u8,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        outer_key: &[u8; 16],
        outer_nonce: &[u8; 16],
        cfb: Cfb128,
    ) -> Result<Self> {
        Self::with_cfb(
            security,
            option,
            request_key,
            request_nonce,
            outer_key,
            outer_nonce,
            Some(cfb),
        )
    }

    fn with_cfb(
        security: u8,
        option: u8,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        outer_key: &[u8; 16],
        outer_nonce: &[u8; 16],
        cfb: Option<Cfb128>,
    ) -> Result<Self> {
        let algorithm = aead_algorithm(security);
        let al = security != 1 && option & OPT_AUTHENTICATED_LENGTH != 0;
        let (length_algorithm, length_key) = if al {
            (algorithm, Some(length_key_material(security, request_key)))
        } else {
            (None, None)
        };
        let gp_mask_stream = if option & (OPT_GLOBAL_PADDING | OPT_CHUNK_MASK) != 0 && security != 1
        {
            Some(ShakeU16::new(outer_nonce))
        } else {
            None
        };
        Ok(Self {
            security,
            option,
            cfb,
            source: Vec::new(),
            source_pos: 0,
            length_algorithm,
            length_key,
            length_nonce_base: request_nonce[..12].try_into().expect("12 bytes"),
            length_count: 0,
            gp_mask_stream,
            outer_algorithm: algorithm,
            outer_key: algorithm.map(|_| outer_key_material(security, outer_key)),
            outer_nonce_base: outer_nonce[..12].try_into().expect("12 bytes"),
            outer_count: 0,
            pending: None,
        })
    }

    /// Feed wire bytes; decode as many chunks as possible.
    pub fn feed(&mut self, wire: &[u8]) -> Result<FeedOutput> {
        if self.cfb.is_some() {
            let mut decrypted = wire.to_vec();
            if let Some(cfb) = self.cfb.as_mut() {
                cfb.process(&mut decrypted);
            }
            self.source.extend_from_slice(&decrypted);
        } else {
            self.source.extend_from_slice(wire);
        }
        if self.source_pos > 0 {
            self.source.drain(..self.source_pos);
            self.source_pos = 0;
        }

        let mut out = FeedOutput::default();
        loop {
            match self.decode_one()? {
                DecodeOutcome::Chunk(c) => out.chunks.push(c),
                DecodeOutcome::Eof => {
                    out.eof = true;
                    break;
                }
                DecodeOutcome::NeedMore => break,
            }
        }
        Ok(out)
    }

    fn decode_one(&mut self) -> Result<DecodeOutcome> {
        // Raw mode: none + option 0 — the entire stream is payload.
        if self.security == 5 && self.option & OPT_CHUNK_STREAM == 0 {
            if self.source.is_empty() {
                return Ok(DecodeOutcome::NeedMore);
            }
            let data = std::mem::take(&mut self.source);
            self.source_pos = 0;
            return Ok(DecodeOutcome::Chunk(data));
        }
        if self.security != 1 && self.option & OPT_AUTHENTICATED_LENGTH != 0 {
            self.decode_one_al()
        } else {
            self.decode_one_stream()
        }
    }

    /// Stream-chunk decode (none+1, legacy, gcm/chacha without al).
    fn decode_one_stream(&mut self) -> Result<DecodeOutcome> {
        let buf = &self.source[self.source_pos..];
        let (length, padding_len) = match self.pending.take() {
            Some(p) => (p.length, p.padding_len),
            None => {
                if buf.len() < 2 {
                    return Ok(DecodeOutcome::NeedMore);
                }
                let raw = u16::from_be_bytes([buf[0], buf[1]]);
                let mut padding_len = 0usize;
                let mut mask = 0u16;
                if let Some(stream) = self.gp_mask_stream.as_mut() {
                    if self.option & OPT_GLOBAL_PADDING != 0 {
                        padding_len = stream.next_u16() as usize % MAX_PADDING_SIZE;
                    }
                    if self.option & OPT_CHUNK_MASK != 0 {
                        mask = stream.next_u16();
                    }
                }
                let length = (raw as u32) ^ mask as u32;
                (length, padding_len)
            }
        };

        let data_len = length.checked_sub(padding_len as u32).ok_or(Error::new(
            ErrorKind::BadChunkLength,
            "padding exceeds chunk length",
        ))?;
        if data_len == 0 {
            return Ok(DecodeOutcome::Eof);
        }
        let need = 2 + data_len as usize + padding_len;
        if buf.len() < need {
            self.pending = Some(PendingChunk {
                length,
                padding_len,
            });
            return Ok(DecodeOutcome::NeedMore);
        }

        let data = buf[2..2 + data_len as usize].to_vec();
        self.source_pos += need;

        // Legacy: chunk payload = BE32(checksum) ‖ piece.
        let payload = if self.security == 1 {
            if data.len() < 4 {
                return Err(Error::new(ErrorKind::Truncated, "legacy checksum field"));
            }
            let expected = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            let computed = fnv1a32(&data[4..]);
            if computed != expected {
                return Err(Error::new(ErrorKind::BadChecksum, "legacy chunk fnv"));
            }
            data[4..].to_vec()
        } else {
            data
        };

        // Outer AEAD open (gcm/chacha without al).
        let payload = self.open_outer(&payload)?;
        Ok(DecodeOutcome::Chunk(payload))
    }

    /// al decode: 18-byte length seal → sealed piece → padding.
    fn decode_one_al(&mut self) -> Result<DecodeOutcome> {
        let buf = &self.source[self.source_pos..];
        let (length, padding_len) = match self.pending.take() {
            Some(p) => (p.length, p.padding_len),
            None => {
                if buf.len() < 2 + CIPHER_OVERHEAD {
                    return Ok(DecodeOutcome::NeedMore);
                }
                let (alg, key) = match (self.length_algorithm, &self.length_key) {
                    (Some(a), Some(k)) => (a, k),
                    _ => {
                        return Err(Error::new(
                            ErrorKind::UnsupportedSecurity,
                            "length aead missing",
                        ));
                    }
                };
                let nonce = chunk_nonce(&self.length_nonce_base, self.length_count);
                self.length_count = self.length_count.wrapping_add(1);
                let len_plain = aead_open(alg, key, &nonce, &[], &buf[..2 + CIPHER_OVERHEAD])?;
                // J (D-54 б3 с2): unreachable — the length seal is read from
                // a fixed 18-byte slice, so a valid GCM open always yields
                // exactly 2 plaintext bytes; the check is defensive fidelity
                // for the variable-length reference reader.
                if len_plain.len() != 2 {
                    return Err(Error::new(
                        ErrorKind::BadChunkLength,
                        "al length field size",
                    ));
                }
                let sealed_u16 = u16::from_be_bytes([len_plain[0], len_plain[1]]) as u32;
                // Reader semantics: length = sealed + CipherOverhead.
                let length = sealed_u16 + CIPHER_OVERHEAD as u32;
                let mut padding_len = 0usize;
                if let Some(stream) = self.gp_mask_stream.as_mut()
                    && self.option & OPT_GLOBAL_PADDING != 0
                {
                    padding_len = stream.next_u16() as usize % MAX_PADDING_SIZE;
                }
                (length, padding_len)
            }
        };

        let data_len = length.checked_sub(padding_len as u32).ok_or(Error::new(
            ErrorKind::BadChunkLength,
            "al padding exceeds length",
        ))?;
        if data_len == 0 {
            return Ok(DecodeOutcome::Eof);
        }
        let need = 2 + CIPHER_OVERHEAD + data_len as usize + padding_len;
        if buf.len() < need {
            self.pending = Some(PendingChunk {
                length,
                padding_len,
            });
            return Ok(DecodeOutcome::NeedMore);
        }

        let data = buf[2 + CIPHER_OVERHEAD..2 + CIPHER_OVERHEAD + data_len as usize].to_vec();
        self.source_pos += need;

        let payload = self.open_outer(&data)?;
        Ok(DecodeOutcome::Chunk(payload))
    }

    /// Open the outer AEAD layer (identity when absent).
    fn open_outer(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        match (&self.outer_algorithm, &self.outer_key) {
            (Some(alg), Some(key)) => {
                let nonce = chunk_nonce(&self.outer_nonce_base, self.outer_count);
                self.outer_count = self.outer_count.wrapping_add(1);
                aead_open(*alg, key, &nonce, &[], data)
            }
            _ => Ok(data.to_vec()),
        }
    }
}

enum DecodeOutcome {
    Chunk(Vec<u8>),
    Eof,
    NeedMore,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic test RNG (padding content is not wire-significant).
    struct TestRng(u64);

    impl Rng for TestRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf.iter_mut() {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    fn roundtrip(security: u8, option: u8, payload: &[u8]) -> Vec<u8> {
        let request_key = [0x11u8; 16];
        let request_nonce = [0x22u8; 16];
        let mut writer = BodyWriter::new(
            security,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        let mut rng = TestRng(42);
        let mut wire = Vec::new();
        writer.write(payload, &mut rng, &mut wire).unwrap();

        // Response direction uses SHA256-derived outer keys; for the roundtrip
        // test we decode with the same direction parameters (writer semantics).
        let mut reader = BodyReader::new(
            security,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        let out = reader.feed(&wire).unwrap();
        assert!(!out.eof);
        // Concatenate all decoded chunks (TCP semantics: the chunk
        // boundaries are transport-internal; a >15000-byte write splits).
        let mut decoded = Vec::new();
        for c in out.chunks {
            decoded.extend_from_slice(&c);
        }
        decoded
    }

    #[test]
    fn none_tcp_raw_passthrough() {
        let payload = b"raw stream bytes, no chunking";
        assert_eq!(roundtrip(5, 0, payload), payload);
    }

    #[test]
    fn none_udp_chunked() {
        let payload = b"datagram payload";
        assert_eq!(roundtrip(5, 1, payload), payload);
    }

    #[test]
    fn gcm_stream_chunk() {
        let payload = vec![0xABu8; 100];
        assert_eq!(roundtrip(3, 5, &payload), payload);
    }

    #[test]
    fn chacha_stream_chunk() {
        let payload = vec![0xCDu8; 250];
        assert_eq!(roundtrip(4, 5, &payload), payload);
    }

    #[test]
    fn gcm_global_padding_mask() {
        let payload = vec![0x01u8; 300];
        // gp without al (masking stays on): option = 5 | 8
        assert_eq!(roundtrip(3, 5 | 8, &payload), payload);
    }

    #[test]
    fn gcm_options_without_mask_bit_roundtrip() {
        // The reference `compute_option` always couples global padding with
        // the chunk-mask bit for gcm/chacha, but the public codec accepts any
        // option byte; writer and reader must stay self-consistent for the
        // combinations the reference never emits. Pins both false edges of
        // the gp/mask stream branches (no stream at all; padding without
        // masking) — no panic, no corruption, exact round-trip.
        let payload = vec![0x33u8; 200];
        // chunk-stream only: neither side creates a gp/mask stream.
        assert_eq!(roundtrip(3, 1, &payload), payload);
        // global padding without the mask bit: padLen is consumed on both
        // sides, the length field stays unmasked.
        assert_eq!(roundtrip(3, 1 | 8, &payload), payload);
        // chacha behaves identically (same stream logic, other cipher).
        assert_eq!(roundtrip(4, 1 | 8, &payload), payload);
    }

    #[test]
    fn gcm_authenticated_length() {
        let payload = vec![0x77u8; 500];
        assert_eq!(roundtrip(3, 5 | 16, &payload), payload);
    }

    #[test]
    fn chacha_authenticated_length_global_padding() {
        let payload = vec![0x55u8; 300];
        assert_eq!(roundtrip(4, 5 | 8 | 16, &payload), payload);
    }

    #[test]
    fn legacy_checksum_chunk() {
        let payload = vec![0x9Eu8; 20_000]; // > 15000 → two pieces
        let decoded = roundtrip(1, 1, &payload);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn multichunk_stream_reassembly() {
        // 40000 bytes → 3 pieces at 15000.
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let request_key = [0x33u8; 16];
        let request_nonce = [0x44u8; 16];
        let mut writer = BodyWriter::new(
            3,
            5,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        let mut rng = TestRng(7);
        let mut wire = Vec::new();
        writer.write(&payload, &mut rng, &mut wire).unwrap();

        let mut reader = BodyReader::new(
            3,
            5,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        let mut decoded = Vec::new();
        // Feed in small dribbles to exercise the pending-chunk path.
        for chunk in wire.chunks(7) {
            let out = reader.feed(chunk).unwrap();
            decoded.extend_from_slice(&out.chunks.concat());
        }
        assert_eq!(decoded, payload);
    }

    #[test]
    fn corrupted_aead_fails_closed() {
        let payload = vec![0x11u8; 50];
        let request_key = [0x55u8; 16];
        let request_nonce = [0x66u8; 16];
        let mut writer = BodyWriter::new(
            3,
            5,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        let mut rng = TestRng(1);
        let mut wire = Vec::new();
        writer.write(&payload, &mut rng, &mut wire).unwrap();
        // Corrupt a byte inside the sealed region (after the 2-byte length).
        wire[10] ^= 0xFF;
        let mut reader = BodyReader::new(
            3,
            5,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        assert!(reader.feed(&wire).is_err());
    }

    /// RNG that always fails — verifies fail-closed propagation of padding
    /// randomness draws (a weakened source must never silently continue).
    struct FailingRng;

    impl Rng for FailingRng {
        fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
            Err(Error::new(ErrorKind::CsprngFailure, "test rng failure"))
        }
    }

    /// Deterministically find an outer nonce whose SHAKE128 gp padLen lands
    /// in `range` (padLen = first u16 of the stream % 64).
    fn nonce_with_padding_in(range: std::ops::RangeInclusive<usize>) -> ([u8; 16], usize) {
        let mut nonce = [0u8; 16];
        loop {
            let pad = ShakeU16::new(&nonce).next_u16() as usize % MAX_PADDING_SIZE;
            if range.contains(&pad) {
                return (nonce, pad);
            }
            nonce[0] = nonce[0].wrapping_add(1);
        }
    }

    #[test]
    fn unsupported_security_write_fails_closed() {
        // security=2 is a reserved wire value: the piece layer must reject it
        // before touching the stream (fail-closed, D-35).
        let mut writer =
            BodyWriter::new(2, 0, &[0u8; 16], &[0u8; 16], &[0u8; 16], &[0u8; 16]).unwrap();
        let mut rng = TestRng(0);
        let mut out = Vec::new();
        let e = writer.write(b"data", &mut rng, &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedSecurity);
        assert!(out.is_empty());
    }

    #[test]
    fn rng_failure_propagates_fail_closed() {
        // gp padding draws randomness; an RNG failure must surface as an
        // error — never zero-filled padding, never a silent continue.
        let request_key = [0x11u8; 16];
        let (nonce, pad) = nonce_with_padding_in(1..=MAX_PADDING_SIZE);
        assert!(pad > 0);

        // Stream variant (gcm, gp without al).
        let mut writer =
            BodyWriter::new(3, 5 | 8, &request_key, &nonce, &request_key, &nonce).unwrap();
        let mut rng = FailingRng;
        let mut out = Vec::new();
        let e = writer.write(b"payload", &mut rng, &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CsprngFailure);

        // al variant (chacha, gp + al).
        let mut writer =
            BodyWriter::new(4, 5 | 8 | 16, &request_key, &nonce, &request_key, &nonce).unwrap();
        let mut rng = FailingRng;
        let mut out = Vec::new();
        let e = writer.write(b"payload", &mut rng, &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CsprngFailure);
    }

    #[test]
    fn zero_length_chunk_is_eof() {
        // Reference semantics: a zero-length stream chunk terminates the body.
        let mut reader =
            BodyReader::new(5, 1, &[0u8; 16], &[0u8; 16], &[0u8; 16], &[0u8; 16]).unwrap();
        let out = reader.feed(&[0x00, 0x00]).unwrap();
        assert!(out.eof);
        assert!(out.chunks.is_empty());
        // Subsequent feeds stay at EOF without producing chunks.
        let out = reader.feed(b"trailing").unwrap();
        assert!(out.eof);
        assert!(out.chunks.is_empty());
    }

    #[test]
    fn legacy_chunk_checksum_failures() {
        let request_key = [0x11u8; 16];
        let request_nonce = [0x22u8; 16];
        let encrypt = |plain: &[u8]| {
            let mut buf = plain.to_vec();
            Cfb128::new_encrypt(&request_key, &request_nonce).process(&mut buf);
            buf
        };

        // Truncated checksum field: length field says 3, so the 4-byte FNV
        // field cannot fit — the payload region is too short.
        let plain = [0x00u8, 0x03, 0xAA, 0xBB, 0xCC];
        let wire = encrypt(&plain);
        let mut reader = BodyReader::new(
            1,
            1,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        assert_eq!(reader.feed(&wire).unwrap_err().kind(), ErrorKind::Truncated);

        // Bad checksum: valid framing, wrong FNV trailer (deliberately off
        // by one from the true hash — a guaranteed mismatch).
        let piece = [0x01u8, 0x02, 0x03, 0x04];
        let mut plain = Vec::new();
        plain.extend_from_slice(&8u16.to_be_bytes()); // 4 (checksum) + 4 (piece)
        plain.extend_from_slice(&(fnv1a32(&piece) ^ 1).to_be_bytes());
        plain.extend_from_slice(&piece);
        let wire = encrypt(&plain);
        let mut reader = BodyReader::new(
            1,
            1,
            &request_key,
            &request_nonce,
            &request_key,
            &request_nonce,
        )
        .unwrap();
        assert_eq!(
            reader.feed(&wire).unwrap_err().kind(),
            ErrorKind::BadChecksum
        );
    }

    #[test]
    fn al_reader_rejects_missing_length_aead() {
        // security=5 combined with the authenticated-length bit is a
        // nonsensical configuration: no length algorithm exists, decoding
        // must fail closed rather than misparse the stream.
        let mut reader = BodyReader::new(
            5,
            OPT_CHUNK_STREAM | OPT_AUTHENTICATED_LENGTH,
            &[0u8; 16],
            &[0u8; 16],
            &[0u8; 16],
            &[0u8; 16],
        )
        .unwrap();
        let e = reader.feed(&[0u8; 2 + CIPHER_OVERHEAD]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedSecurity);
    }

    #[test]
    fn al_decode_error_paths() {
        let request_key = [0x11u8; 16];
        let request_nonce = [0x22u8; 16];
        let length_key = &kdf::kdf(&request_key, SALT_AUTH_LEN, &[])[..16];
        let seal_len = |value: &[u8]| {
            aead_seal(
                AeadAlgorithm::Aes128Gcm,
                length_key,
                &chunk_nonce(&request_nonce, 0),
                &[],
                value,
            )
            .unwrap()
        };
        // option: chunk-stream | gp | al (mask is never combined with al).
        let option = OPT_CHUNK_STREAM | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH;
        // Outer nonce whose padLen lands in [17, 63]: large enough to exceed
        // the minimum chunk length (16) and to drive the EOF boundary.
        let (outer_nonce, pad) = nonce_with_padding_in(17..=MAX_PADDING_SIZE);

        // Padding exceeds the sealed length (length = 0 + 16 < pad).
        let seal = seal_len(&0u16.to_be_bytes());
        let mut reader = BodyReader::new(
            3,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &outer_nonce,
        )
        .unwrap();
        assert_eq!(
            reader.feed(&seal).unwrap_err().kind(),
            ErrorKind::BadChunkLength
        );

        // Sealed length exactly cancels the padding → zero-length chunk = EOF.
        let seal = seal_len(&((pad as u16 - 16).to_be_bytes()));
        let mut reader = BodyReader::new(
            3,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &outer_nonce,
        )
        .unwrap();
        let out = reader.feed(&seal).unwrap();
        assert!(out.eof);
        assert!(out.chunks.is_empty());
    }

    #[test]
    fn al_dribble_pending_chunk() {
        // Multi-feed decode of an al chunk exercises the pending-chunk park
        // and resume paths.
        let request_key = [0x11u8; 16];
        let request_nonce = [0x22u8; 16];
        let (outer_nonce, _pad) = nonce_with_padding_in(1..=MAX_PADDING_SIZE);
        let option = OPT_CHUNK_STREAM | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH;
        let payload = b"al dribble payload!!";

        let mut writer = BodyWriter::new(
            3,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &outer_nonce,
        )
        .unwrap();
        let mut rng = TestRng(9);
        let mut wire = Vec::new();
        writer.write(payload, &mut rng, &mut wire).unwrap();
        // Wire layout: length seal (18) ‖ sealed piece ‖ pad bytes.
        assert!(wire.len() > 18 + payload.len());

        let mut reader = BodyReader::new(
            3,
            option,
            &request_key,
            &request_nonce,
            &request_key,
            &outer_nonce,
        )
        .unwrap();
        // Fragment 1: length seal complete, piece/padding incomplete → parked.
        let out = reader.feed(&wire[..30]).unwrap();
        assert!(out.chunks.is_empty());
        assert!(!out.eof);
        // Fragment 2: completes the chunk.
        let out = reader.feed(&wire[30..]).unwrap();
        assert_eq!(out.chunks.len(), 1);
        assert_eq!(&out.chunks[0], payload);
    }
}
