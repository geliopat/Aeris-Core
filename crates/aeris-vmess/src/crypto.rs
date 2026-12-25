//! Cryptographic primitives shared across the VMess pipeline:
//!
//! * [`Cfb128`] — AES-128-CFB128 stream reproducing Go's `crypto/cipher` CFB
//!   state machine exactly (ciphertext feedback, stateful across calls,
//!   partial-block semantics preserved).
//! * AEAD seal/open helpers for AES-128-GCM and ChaCha20-Poly1305.
//! * [`ShakeU16`] — SHAKE128 output reader yielding big-endian u16 values
//!   (chunk masking / global padding streams).
//! * Chunk nonce construction (`BE16(count) ‖ nonce[2..12]`).

use crate::{Error, ErrorKind, Result};
use aead::generic_array::{GenericArray, typenum::U12};
use aead::{Aead, KeyInit, Payload};
use aes::Aes128;
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use cipher::BlockEncrypt;
// shake 0.1.0 re-exports its digest 0.11 trait surface (the workspace graph
// carries both digest generations; using shake's own re-exports keeps the
// XOF trait resolution consistent without a direct digest dependency).
use shake::{ExtendableOutput, Shake128, Update, XofReader};

/// AES block size (bytes).
const BLOCK_SIZE: usize = 16;

// ---------------------------------------------------------------------------
// CFB128 (Go crypto/cipher compatible)
// ---------------------------------------------------------------------------

/// Stateful AES-128-CFB128 stream.
///
/// Reproduces Go's `crypto/cipher` CFB state machine exactly: feedback
/// register `next`, keystream block `out`, and `out_used` cursor.
/// Initialization mirrors `newCFB` (`out_used = blockSize`, `next = IV`), so
/// the first processed byte triggers `Encrypt(out, IV)`.
///
/// The feedback register always receives the **ciphertext** byte, matching
/// Go's mode split: the encrypter feeds back `dst` (the output ciphertext),
/// the decrypter feeds back `src` (the input ciphertext). Partial blocks
/// leave the untouched tail of `next` as-is, exactly like Go.
#[derive(Clone)]
pub struct Cfb128 {
    block: Aes128,
    next: [u8; BLOCK_SIZE],
    out: [u8; BLOCK_SIZE],
    out_used: usize,
    /// Decrypt direction: input bytes are the ciphertext (feedback source),
    /// output bytes are plaintext. Encrypt direction: input is plaintext,
    /// output is ciphertext (feedback source).
    decrypt: bool,
}

impl Cfb128 {
    /// New **encrypting** stream (plaintext in → ciphertext out).
    pub fn new_encrypt(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::new_inner(key, iv, false)
    }

    /// New **decrypting** stream (ciphertext in → plaintext out).
    pub fn new_decrypt(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self::new_inner(key, iv, true)
    }

    fn new_inner(key: &[u8; 16], iv: &[u8; 16], decrypt: bool) -> Self {
        let block = Aes128::new_from_slice(key).expect("AES-128 key length");
        Self {
            block,
            next: *iv,
            out: [0u8; BLOCK_SIZE],
            out_used: BLOCK_SIZE,
            decrypt,
        }
    }

    /// XORKeyStream equivalent: process `data` in place.
    pub fn process(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.out_used == BLOCK_SIZE {
                let mut keystream: cipher::Block<Aes128> = self.next.into();
                self.block.encrypt_block(&mut keystream);
                self.out = keystream.into();
                self.out_used = 0;
            }
            let ks = self.out[self.out_used];
            let result = *byte ^ ks;
            // Feedback = ciphertext byte: the input byte when decrypting,
            // the produced byte when encrypting (Go's src/dst split).
            let wire = if self.decrypt { *byte } else { result };
            self.next[self.out_used] = wire;
            *byte = result;
            self.out_used += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// AEAD helpers
// ---------------------------------------------------------------------------

/// AEAD algorithm selector for VMess body/envelope ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-128-GCM (16-byte key, 12-byte nonce).
    Aes128Gcm,
    /// ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
    ChaCha20Poly1305,
}

/// Convert a 12-byte slice into the fixed-size nonce array.
fn nonce12(bytes: &[u8]) -> Result<GenericArray<u8, U12>> {
    if bytes.len() != 12 {
        return Err(Error::new(ErrorKind::Truncated, "nonce length"));
    }
    Ok(GenericArray::clone_from_slice(bytes))
}

/// Seal `plaintext` under the given key/nonce/AAD.
///
/// `key` must be 16 bytes for AES-GCM, 32 bytes for ChaCha20-Poly1305.
/// `nonce` must be 12 bytes. Returns `ciphertext ‖ tag(16)`.
pub fn aead_seal(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let n = nonce12(nonce)?;
    match algorithm {
        AeadAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| Error::new(ErrorKind::Io, "aes-gcm key length"))?;
            cipher
                .encrypt(
                    &n,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                // J (D-54 б3 с2): unreachable — encryption cannot fail once
                // key length (new_from_slice) and nonce length (nonce12) are
                // validated; the arm is defensive only.
                .map_err(|_| Error::new(ErrorKind::AuthFailed, "aes-gcm seal"))
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| Error::new(ErrorKind::Io, "chacha key length"))?;
            cipher
                .encrypt(
                    &n,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                // J (D-54 б3 с2): unreachable — encryption cannot fail once
                // key length (new_from_slice) and nonce length (nonce12) are
                // validated; the arm is defensive only.
                .map_err(|_| Error::new(ErrorKind::AuthFailed, "chacha seal"))
        }
    }
}

/// Open `ciphertext ‖ tag` under the given key/nonce/AAD.
pub fn aead_open(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let n = nonce12(nonce)?;
    match algorithm {
        AeadAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| Error::new(ErrorKind::Io, "aes-gcm key length"))?;
            cipher
                .decrypt(
                    &n,
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::new(ErrorKind::AuthFailed, "aes-gcm open"))
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| Error::new(ErrorKind::Io, "chacha key length"))?;
            cipher
                .decrypt(
                    &n,
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| Error::new(ErrorKind::AuthFailed, "chacha open"))
        }
    }
}

// ---------------------------------------------------------------------------
// SHAKE128 u16 reader (chunk mask / global padding streams)
// ---------------------------------------------------------------------------

/// SHAKE128 extendable-output reader producing big-endian u16 values.
///
/// Mirrors Go's `binary.Read(shake, BigEndian, &u16)` consumption pattern:
/// each `next_u16` pulls exactly 2 bytes from the XOF stream in order.
pub struct ShakeU16 {
    reader: <Shake128 as ExtendableOutput>::Reader,
}

impl ShakeU16 {
    /// Seed the SHAKE128 instance with `seed` bytes and finalize to a reader.
    pub fn new(seed: &[u8]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(seed);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    /// Read one big-endian u16 from the stream.
    pub fn next_u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.reader.read(&mut buf);
        u16::from_be_bytes(buf)
    }

    /// Read `n` raw bytes from the stream.
    pub fn read_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        self.reader.read(&mut buf);
        buf
    }
}

// ---------------------------------------------------------------------------
// Chunk nonce helpers
// ---------------------------------------------------------------------------

/// Build a 12-byte chunk nonce: `BE16(count) ‖ base_nonce[2..12]`.
///
/// `base_nonce` is the 12-byte slice taken from the direction's nonce
/// (bytes 2..12); the first two bytes carry the per-chunk counter.
pub fn chunk_nonce(base_nonce: &[u8], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&base_nonce[2..12]);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfb128_first_block_keystream() {
        // keystream block 0 = AES-128.Encrypt(key, IV); first output byte =
        // plaintext[0] ^ keystream[0].
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let mut stream = Cfb128::new_encrypt(&key, &iv);
        let mut data = [0x41u8; 16];
        stream.process(&mut data);
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut expected_ks: cipher::Block<Aes128> = iv.into();
        cipher.encrypt_block(&mut expected_ks);
        let expected_ks: [u8; 16] = expected_ks.into();
        for i in 0..16 {
            assert_eq!(data[i], 0x41 ^ expected_ks[i]);
        }
    }

    #[test]
    fn cfb128_stateful_across_calls() {
        // Two calls (10+10 bytes) must equal one 20-byte call: CFB feedback
        // depends only on ciphertext and the keystream blocks align.
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut two_calls = Cfb128::new_encrypt(&key, &iv);
        let mut first = [0xAAu8; 10];
        two_calls.process(&mut first);
        let mut second = [0xBBu8; 10];
        two_calls.process(&mut second);

        let mut one_call = Cfb128::new_encrypt(&key, &iv);
        let mut combined = [0u8; 20];
        combined[..10].copy_from_slice(&[0xAAu8; 10]);
        combined[10..].copy_from_slice(&[0xBBu8; 10]);
        one_call.process(&mut combined);

        let mut from_two = Vec::new();
        from_two.extend_from_slice(&first);
        from_two.extend_from_slice(&second);
        assert_eq!(from_two.as_slice(), &combined[..]);
    }

    #[test]
    fn cfb128_decrypt_is_inverse_of_encrypt() {
        // CFB is symmetric (same keystream both ways): decrypt(encrypt(pt))
        // == pt. Multi-byte input exercises the ciphertext-feedback path
        // across block boundaries (the feedback byte differs per mode:
        // encrypt feeds back the produced byte, decrypt feeds back the
        // input byte — both are the wire ciphertext).
        let key = [0x77u8; 16];
        let iv = [0x9Au8; 16];
        let plaintext = b"aeris vmess legacy body payload!!";
        let mut enc = Cfb128::new_encrypt(&key, &iv);
        let mut buf = plaintext.to_vec();
        enc.process(&mut buf);
        let mut dec = Cfb128::new_decrypt(&key, &iv);
        dec.process(&mut buf);
        assert_eq!(&buf, plaintext);
    }

    #[test]
    fn cfb128_partial_block_feedback() {
        // Partial-block semantics: processing 10 bytes then 10 more must
        // match a single 20-byte decryption of the same wire bytes (the
        // untouched tail of `next` carries over, exactly like Go).
        let key = [0x31u8; 16];
        let iv = [0x62u8; 16];
        let plaintext = b"partial block feedback check!";
        let mut enc = Cfb128::new_encrypt(&key, &iv);
        let mut ct = plaintext.to_vec();
        enc.process(&mut ct);

        let mut dec_split = Cfb128::new_decrypt(&key, &iv);
        let mut a = ct[..10].to_vec();
        dec_split.process(&mut a);
        let mut b = ct[10..].to_vec();
        dec_split.process(&mut b);
        let mut combined = a;
        combined.extend_from_slice(&b);
        assert_eq!(&combined, plaintext);
    }

    #[test]
    fn aead_roundtrip_gcm_and_chacha() {
        let key16 = [0x42u8; 16];
        let key32 = [0x42u8; 32];
        let nonce = [0x07u8; 12];
        let aad = b"aad-bytes";
        let plaintext = b"hello vmess";

        let sealed = aead_seal(AeadAlgorithm::Aes128Gcm, &key16, &nonce, aad, plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + 16);
        let opened = aead_open(AeadAlgorithm::Aes128Gcm, &key16, &nonce, aad, &sealed).unwrap();
        assert_eq!(&opened, plaintext);

        let sealed = aead_seal(
            AeadAlgorithm::ChaCha20Poly1305,
            &key32,
            &nonce,
            aad,
            plaintext,
        )
        .unwrap();
        let opened = aead_open(
            AeadAlgorithm::ChaCha20Poly1305,
            &key32,
            &nonce,
            aad,
            &sealed,
        )
        .unwrap();
        assert_eq!(&opened, plaintext);
    }

    #[test]
    fn aead_wrong_key_fails_closed() {
        let nonce = [0x01u8; 12];
        let sealed = aead_seal(
            AeadAlgorithm::Aes128Gcm,
            &[0x01u8; 16],
            &nonce,
            b"",
            b"data",
        )
        .unwrap();
        assert!(
            aead_open(
                AeadAlgorithm::Aes128Gcm,
                &[0x02u8; 16],
                &nonce,
                b"",
                &sealed
            )
            .is_err()
        );
    }

    #[test]
    fn shake_u16_stream_deterministic() {
        let mut stream = ShakeU16::new(b"");
        let a = stream.next_u16();
        let b = stream.next_u16();
        let mut stream2 = ShakeU16::new(b"");
        assert_eq!(stream2.next_u16(), a);
        assert_eq!(stream2.next_u16(), b);
        // Different seeds diverge.
        let mut stream3 = ShakeU16::new(b"x");
        assert_ne!(stream3.next_u16(), a);
    }

    #[test]
    fn chunk_nonce_layout() {
        let base = [0xFFu8; 12];
        let nonce = chunk_nonce(&base, 0x0102);
        assert_eq!(nonce[0], 0x01);
        assert_eq!(nonce[1], 0x02);
        assert_eq!(&nonce[2..], &[0xFFu8; 10]);
    }

    #[test]
    fn aead_bad_nonce_length_fails_closed() {
        // Both algorithms require exactly 12 bytes; wrong lengths must be
        // rejected before any cipher state is created.
        assert_eq!(
            aead_seal(AeadAlgorithm::Aes128Gcm, &[0u8; 16], &[0u8; 11], b"", b"x")
                .unwrap_err()
                .kind(),
            ErrorKind::Truncated
        );
        assert_eq!(
            aead_open(
                AeadAlgorithm::ChaCha20Poly1305,
                &[0u8; 32],
                &[0u8; 13],
                b"",
                b"x"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn aead_bad_key_length_fails_closed() {
        let nonce = [0u8; 12];
        // AES-128-GCM requires exactly 16 bytes.
        assert_eq!(
            aead_seal(AeadAlgorithm::Aes128Gcm, &[0u8; 15], &nonce, b"", b"x")
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert_eq!(
            aead_open(AeadAlgorithm::Aes128Gcm, &[0u8; 17], &nonce, b"", b"x")
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        // ChaCha20-Poly1305 requires exactly 32 bytes.
        assert_eq!(
            aead_seal(
                AeadAlgorithm::ChaCha20Poly1305,
                &[0u8; 16],
                &nonce,
                b"",
                b"x"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Io
        );
        assert_eq!(
            aead_open(
                AeadAlgorithm::ChaCha20Poly1305,
                &[0u8; 31],
                &nonce,
                b"",
                b"x"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Io
        );
    }

    #[test]
    fn chacha_open_auth_failure_fails_closed() {
        let key = [0x42u8; 32];
        let nonce = [0x07u8; 12];
        let sealed = aead_seal(
            AeadAlgorithm::ChaCha20Poly1305,
            &key,
            &nonce,
            b"",
            b"payload",
        )
        .unwrap();
        let mut corrupt = sealed.clone();
        corrupt[0] ^= 0xFF;
        assert_eq!(
            aead_open(AeadAlgorithm::ChaCha20Poly1305, &key, &nonce, b"", &corrupt)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
    }

    #[test]
    fn shake_read_bytes_stream_continuity() {
        // Raw-byte reads must follow the same XOF order as next_u16: two
        // sequential 5-byte reads equal one 10-byte read on a fresh stream.
        let mut split = ShakeU16::new(b"seed");
        let five_a = split.read_bytes(5);
        let five_b = split.read_bytes(5);
        let mut one = ShakeU16::new(b"seed");
        let ten = one.read_bytes(10);
        let mut combined = five_a;
        combined.extend_from_slice(&five_b);
        assert_eq!(combined, ten);
        // Different seeds diverge.
        let mut other = ShakeU16::new(b"seed2");
        assert_ne!(other.read_bytes(10), ten);
        // Zero-length reads are harmless.
        assert!(ShakeU16::new(b"seed").read_bytes(0).is_empty());
    }
}
