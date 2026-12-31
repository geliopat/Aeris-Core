//! Wire AEAD: BLAKE3-derived key + AES-256-GCM or ChaCha20-Poly1305 with
//! an in-place 12-byte nonce counter.
//!
//! Parity target (reference `common.go` `NewAEAD`/`Seal`/`Open`):
//! the 32-byte cipher key is `BLAKE3-DeriveKey(context, key)` where the
//! context is arbitrary protocol bytes (the hello IV, sealed tickets,
//! public keys) — hence the byte-form derive-key API of the vendored
//! blake3 fork. `Seal`/`Open` with a nil nonce increment the stored
//! counter (which starts at zero — the reference `AEAD.Nonce` field is
//! never initialised); an explicit nonce (the server's `MaxNonce` pfs
//! response seal, the client's matching open) leaves the state untouched.
//!
//! Cipher selection follows the reference `UseAES` flag: AES-256-GCM when
//! the machine has hardware AES-GCM support, ChaCha20-Poly1305 otherwise.
//! The flag is a performance choice only — the reference server flips to
//! ChaCha when the client sealed with ChaCha, so both sides agree after
//! the handshake regardless of the flag value.

use aead::generic_array::{GenericArray, typenum::U12};
use aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;

use crate::encryption::codec;
use crate::encryption::{Error, NONCE_LEN, Result};

/// A wire AEAD with its nonce counter state.
pub struct StreamAead {
    inner: AeadInner,
    /// Reference `AEAD.Nonce`: starts at zero, mutated by auto-nonce
    /// seal/open operations.
    nonce: [u8; NONCE_LEN],
}

enum AeadInner {
    /// AES-256-GCM (boxed: the key schedule is bulky, matching the
    /// aeris-shadowsocks2022 `StreamAead` precedent).
    Aes(Box<Aes256Gcm>),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

impl StreamAead {
    /// Construct from a derive-key context and key material (reference
    /// `NewAEAD(ctx, key, useAES)`): the 32-byte cipher key is the BLAKE3
    /// derive-key of `key` under the byte context `ctx`.
    ///
    /// # Errors
    /// Never for valid 32-byte derivations; kept `Result` for symmetry
    /// with the explicit-key constructor.
    pub fn new(context: &[u8], key: &[u8], use_aes: bool) -> Result<Self> {
        let derived = blake3::derive_key_from_bytes(context, key);
        Self::from_derived_key(&derived, use_aes)
    }

    /// Construct from an already-derived 32-byte key (test/verification
    /// helper; production paths go through [`StreamAead::new`]).
    pub fn from_derived_key(key: &[u8; 32], use_aes: bool) -> Result<Self> {
        let inner = if use_aes {
            AeadInner::Aes(Box::new(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| Error::crypto("aes-256-gcm key length"))?,
            ))
        } else {
            AeadInner::ChaCha(
                ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| Error::crypto("chacha20-poly1305 key length"))?,
            )
        };
        Ok(Self {
            inner,
            nonce: [0u8; NONCE_LEN],
        })
    }

    /// The current nonce counter value (reference `AEAD.Nonce`).
    #[must_use]
    pub fn nonce(&self) -> [u8; NONCE_LEN] {
        self.nonce
    }

    /// Seal `plaintext` (returns `ciphertext ‖ tag(16)`); AAD is the
    /// frame header in the reference flow. `nonce = None` increments the
    /// stored counter (reference `Seal(dst, nil, ...)`); an explicit
    /// nonce is used as-is without mutating the state (reference
    /// server-side `MaxNonce` seal).
    pub fn seal(
        &mut self,
        nonce: Option<&[u8; NONCE_LEN]>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let n = self.next_nonce(nonce);
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match &self.inner {
            AeadInner::Aes(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::crypto("aes-256-gcm seal")),
            AeadInner::ChaCha(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::crypto("chacha20-poly1305 seal")),
        }
    }

    /// Open `ciphertext ‖ tag`; fails closed with
    /// [`Error::Crypto`](crate::encryption::Error::Crypto) on
    /// authentication failure. Nonce semantics mirror [`StreamAead::seal`].
    pub fn open(
        &mut self,
        nonce: Option<&[u8; NONCE_LEN]>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let n = self.next_nonce(nonce);
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match &self.inner {
            AeadInner::Aes(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::crypto("aes-256-gcm open")),
            AeadInner::ChaCha(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::crypto("chacha20-poly1305 open")),
        }
    }

    fn next_nonce(&mut self, explicit: Option<&[u8; NONCE_LEN]>) -> GenericArray<u8, U12> {
        let value = match explicit {
            Some(n) => *n,
            None => {
                codec::increase_nonce(&mut self.nonce);
                self.nonce
            }
        };
        GenericArray::clone_from_slice(&value)
    }
}

impl std::fmt::Debug for StreamAead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The nonce is not secret; the key never is (AGENTS §2).
        f.debug_struct("StreamAead")
            .field("aes", &matches!(self.inner, AeadInner::Aes(_)))
            .field("nonce", &self.nonce)
            .finish()
    }
}

#[cfg(test)]
impl StreamAead {
    /// Test-only nonce counter override: the `MaxNonce` re-derivation
    /// paths in `CommonConn` (write and read) are 2^96 operations away
    /// from a fresh counter — unit tests force the state instead of
    /// grinding the sequence. Production code never mutates the counter
    /// except through the auto/explicit nonce operations.
    pub(crate) fn set_nonce_for_test(&mut self, nonce: [u8; NONCE_LEN]) {
        self.nonce = nonce;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::MAX_NONCE;

    #[test]
    fn derived_key_matches_oracle_b0() {
        // Oracle vector B0 (Go metacubex/blake3 DeriveKey, ctx16/key32).
        let ctx = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ];
        let key: Vec<u8> = (0..32u32).map(|i| ((i * 37 + 101) % 251) as u8).collect();
        let derived = blake3::derive_key_from_bytes(&ctx, &key);
        let expected =
            hex_decode("411562dd8992e5543585d8ca7591486446699109990c35f20b8c78602c52059c");
        assert_eq!(derived.to_vec(), expected);
    }

    #[test]
    fn aes_gcm_seal_matches_oracle_b1() {
        // Oracle vector B1: AES-256-GCM seal, ctx16-derived key, nonce
        // 00..0b, AAD [23,3,3,0x20,0x00], 100-byte pattern plaintext.
        let aead = StreamAead::new(&oracle_b_ctx(), &oracle_pattern(32), true).unwrap();
        let pt = oracle_pattern(100);
        let aad = [23u8, 3, 3, 0x20, 0x00];
        // The oracle sealed under the explicit nonce inc(12) =
        // [0x00, 0x01, ..., 0x0b] (every byte is its index) — re-create
        // with that exact nonce.
        let mut aead = aead;
        let nonce: [u8; 12] = std::array::from_fn(|i| i as u8);
        let ct = aead.seal(Some(&nonce), &pt, &aad).unwrap();
        let expected = hex_decode(
            "0cdbe63c21adc0bf8bb9bbcaf39dd806b50092905c1465084cba1c60b0900ccfec0b8a2bcaecca66\
ba54cd19dfa469652854a94539ccfec2a6da69a9dac079ed92707c927d573db5e09989c7ebd7822f148c162f30a76c51c9990a6374dbf86aff77c72ee\
2bf63e92a1d2c87b33c0d713197cf47",
        );
        assert_eq!(ct, expected);
        // Explicit nonce must not mutate the counter state.
        assert_eq!(aead.nonce(), [0u8; 12]);
    }

    #[test]
    fn chacha_seal_matches_oracle_b2() {
        // Oracle vector B2: ChaCha20-Poly1305, same key/nonce/AAD/pt.
        let mut aead = StreamAead::new(&oracle_b_ctx(), &oracle_pattern(32), false).unwrap();
        let pt = oracle_pattern(100);
        let aad = [23u8, 3, 3, 0x20, 0x00];
        // Oracle nonce inc(12) = [0x00, 0x01, ..., 0x0b] (see B1).
        let nonce: [u8; 12] = std::array::from_fn(|i| i as u8);
        let ct = aead.seal(Some(&nonce), &pt, &aad).unwrap();
        let expected = hex_decode(
            "fda8675d814637edb3a651e612eb0b5439c26cf878b6d06ac95dfcab535a6478c9e426e4ccaa5593a6cc691985cb2f025bd2d20724c699bdd03520450b\
77f855fe6409a6f9cb4ff5ce0ebc0fa2ea8c61d9bd21efb4eac20d288f9e1b0e06107e7d5c239feb2036207232f3211b7f80e3f1fc0e42",
        );
        assert_eq!(ct, expected);
    }

    #[test]
    fn open_roundtrip_and_fail_closed() {
        let mut aead = StreamAead::new(b"ctx", b"key-material-32-bytes-long!!!!", true).unwrap();
        let pt = b"parity payload";
        let aad = b"header-aad";
        let ct = aead.seal(None, pt, aad).unwrap();
        assert_eq!(aead.nonce()[11], 1); // first auto nonce = 00..01
        let mut other = StreamAead::new(b"ctx", b"key-material-32-bytes-long!!!!", true).unwrap();
        assert_eq!(other.open(None, &ct, aad).unwrap(), pt);
        // Tampered ciphertext fails closed.
        let mut bad = ct.clone();
        bad[0] ^= 0x80;
        assert!(matches!(
            other.open(None, &bad, aad),
            Err(Error::Crypto("aes-256-gcm open"))
        ));
        // Wrong AAD fails closed.
        assert!(other.open(None, &ct, b"other-aad").is_err());
    }

    #[test]
    fn auto_nonce_sequence_increments() {
        // Oracle vector B3 semantics: consecutive auto seals use
        // consecutive counters (00..01, 00..02, ...).
        let mut aead = StreamAead::new(
            b"seq-ctx-16-bytes-long!!!",
            b"seq-key-32-bytes-long!!!!!!!",
            false,
        )
        .unwrap();
        let c1 = aead.seal(None, b"x", b"").unwrap();
        assert_eq!(aead.nonce()[11], 1);
        let c2 = aead.seal(None, b"x", b"").unwrap();
        assert_eq!(aead.nonce()[11], 2);
        assert_ne!(c1, c2);
    }

    #[test]
    fn max_nonce_explicit_does_not_wrap_state() {
        // The reference server seals the pfs response under the explicit
        // MaxNonce without touching the counter state.
        let mut aead = StreamAead::new(
            b"max-ctx-16-bytes-long!!!!",
            b"max-key-32-bytes-long!!!!!",
            true,
        )
        .unwrap();
        let ct = aead.seal(Some(&MAX_NONCE), b"pfs", b"").unwrap();
        assert_eq!(aead.nonce(), [0u8; 12]);
        let mut other = StreamAead::new(
            b"max-ctx-16-bytes-long!!!!",
            b"max-key-32-bytes-long!!!!!",
            true,
        )
        .unwrap();
        assert_eq!(other.open(Some(&MAX_NONCE), &ct, b"").unwrap(), b"pfs");
    }

    // -- oracle helpers (vectors generated by the Go probe, see journal) --

    fn oracle_b_ctx() -> [u8; 16] {
        [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]
    }

    /// The Go probe's `pattern(n)` generator: `(i*37 + 101) mod 251`.
    fn oracle_pattern(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| ((i as u32 * 37 + 101) % 251) as u8)
            .collect()
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(s.len() % 2, 0);
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
}
