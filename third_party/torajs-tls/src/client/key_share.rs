//! The client's key shares and the (EC)DHE shared secret (§4.2.8, §7.4).

use core::fmt;

use ml_kem::{Decapsulate, FromSeed, KeyExport, MlKem768};
use torajs_crypto::ct::zeroize::zeroize;
use torajs_crypto::hmac::Hmac;
use torajs_crypto::rand::{EntropyError, EntropySource};
use torajs_crypto::sha2::{Sha256, Sha384};
use torajs_crypto::{p256, p384, x25519};

use crate::error::Error;
use crate::registry::NamedGroup;

/// ML-KEM-768 wire sizes (FIPS 203 §6.4, §7): the encapsulation key the
/// client sends, the ciphertext the server answers with, the 32-byte
/// shared secret, and the 64-byte seed both derive from.
pub(crate) const MLKEM768_EK_LEN: usize = 1184;
/// The ML-KEM-768 ciphertext length (FIPS 203 §7.3).
pub(crate) const MLKEM768_CT_LEN: usize = 1088;
/// The ML-KEM-768 shared secret length (FIPS 203 §7.4).
pub(crate) const MLKEM768_SS_LEN: usize = 32;
/// The ML-KEM seed length: 64 bytes at every security level.
pub(crate) const MLKEM768_SEED_LEN: usize = 64;

/// The `key_exchange` length of an `X25519MLKEM768` `KeyShareEntry`,
/// draft-ietf-tls-ecdhe-mlkem-02 §4.1: encapsulation key || X25519 public
/// key in the client direction, ciphertext || X25519 public key in the
/// server direction. The Xray REALITY server pins exactly these lengths
/// (`reality` `tls.go`: `mlkem.EncapsulationKeySize768+32`).
pub(crate) const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + x25519::KEY_LEN;
/// The server-direction hybrid `key_exchange` length: 1088 + 32.
pub(crate) const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + x25519::KEY_LEN;

// Pin the wire sizes to the pinned `ml-kem` release: a drift fails the
// build instead of emitting a malformed ClientHello that the REALITY
// server would reject (it checks the length before any crypto).
const _: () = assert!(
    core::mem::size_of::<ml_kem::ml_kem_768::Ciphertext>() == MLKEM768_CT_LEN
);
const _: () = assert!(core::mem::size_of::<ml_kem::Seed>() == MLKEM768_SEED_LEN);
const _: () = assert!(
    core::mem::size_of::<ml_kem::Key<ml_kem::ml_kem_768::EncapsulationKey>>() == MLKEM768_EK_LEN
);

/// Length of the seed the P-256 and P-384 keys are derived from.
const SEED_LEN: usize = 32;

/// `info` of the derivation of the P-256 key from the seed; a counter
/// byte follows it.
const P256_INFO: &[u8] = b"torajs-tls client p256 key share";

/// `info` of the derivation of the P-384 key from the seed; a counter
/// byte follows it.
const P384_INFO: &[u8] = b"torajs-tls client p384 key share";

/// The longest public value of a share: the 1216-byte hybrid
/// X25519MLKEM768 payload, longer than an uncompressed P-384 point.
const MAX_PUBLIC_LEN: usize = if p384::UNCOMPRESSED_LEN > HYBRID_CLIENT_SHARE_LEN {
    p384::UNCOMPRESSED_LEN
} else {
    HYBRID_CLIENT_SHARE_LEN
};

/// The longest shared secret: the 64-byte hybrid X25519MLKEM768 secret
/// (ML-KEM-768 || X25519), longer than any single-curve secret.
const MAX_SHARED_LEN: usize = MLKEM768_SS_LEN + x25519::KEY_LEN;

/// The (EC)DHE shared secret of the handshake (§7.4): 32 bytes for
/// X25519 and P-256, 48 for P-384, the input to
/// [`EarlySecret::into_handshake_secret`](crate::key_schedule::EarlySecret::into_handshake_secret).
/// Wiped on drop; `Debug` prints only the type.
///
/// ```
/// # use torajs_crypto::rand::{EntropyError, EntropySource};
/// use torajs_crypto::sha2::Sha256;
/// use torajs_tls::Error;
/// # use torajs_tls::client::{ClientConfig, ClientHello, DnsName, ServerHelloMessage};
/// use torajs_tls::key_schedule::EarlySecret;
///
/// # struct Os;
/// # impl EntropySource for Os {
/// #     fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
/// #         buf.fill(0x42);
/// #         Ok(())
/// #     }
/// # }
/// # let config = ClientConfig::new()
/// #     .with_server_name(DnsName::new("example.com")?)
/// #     .with_middlebox_compatibility(false);
/// # let hello = ClientHello::new(config, &mut Os)?;
/// # // a ServerHello for TLS_AES_128_GCM_SHA256 with an X25519 key share
/// # let mut message = vec![2, 0, 0, 0, 0x03, 0x03];
/// # message.extend_from_slice(&[0x5a; 32]); // random
/// # message.extend_from_slice(&[0, 0x13, 0x01, 0]); // no session id, suite, compression
/// # let exts = [0, 0x2b, 0, 2, 0x03, 0x04, 0, 0x33, 0, 36, 0, 0x1d, 0, 32];
/// # message.extend_from_slice(&[0, (exts.len() + 32) as u8]);
/// # message.extend_from_slice(&exts);
/// # message.extend_from_slice(&[9; 32]); // the server's X25519 public key
/// # message[3] = (message.len() - 4) as u8;
/// # let ServerHelloMessage::ServerHello(server_hello) = ServerHelloMessage::parse(&message)? else {
/// #     return Err(Error::UnexpectedMessage);
/// # };
/// #
/// let shared = hello.agree(&server_hello)?;
/// // the input keying material of the handshake secret (§7.1)
/// let handshake = EarlySecret::<Sha256>::new().into_handshake_secret(shared.as_bytes());
/// assert_eq!(handshake.as_bytes().len(), 32);
/// # Ok::<(), Error>(())
/// ```
pub struct SharedSecret {
    bytes: [u8; MAX_SHARED_LEN],
    len: usize,
}

impl SharedSecret {
    pub(crate) fn new(secret: &[u8]) -> Self {
        let mut bytes = [0; MAX_SHARED_LEN];
        bytes[..secret.len()].copy_from_slice(secret);
        SharedSecret {
            bytes,
            len: secret.len(),
        }
    }

    /// The secret's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        zeroize(&mut self.bytes);
    }
}

/// The private keys drawn for one connection: the X25519 key, with its
/// public key, and the seed the P-256 and P-384 keys are derived from
/// when the configuration or a `HelloRetryRequest` asks for a share in
/// those groups.
///
/// Drawing the seed up front keeps every use of the entropy source in
/// [`ClientHello::new`](super::ClientHello::new); deriving a key from it
/// only when a share in its group is sent saves the scalar
/// multiplication otherwise.
pub(crate) struct KeyShares {
    x25519: x25519::SecretKey,
    x25519_public: x25519::PublicKey,
    seed: [u8; SEED_LEN],
    /// The ML-KEM-768 seed of the hybrid share; both key directions derive
    /// from it, and it is wiped with the rest of [`KeyShares`].
    mlkem_seed: [u8; MLKEM768_SEED_LEN],
}

impl Drop for KeyShares {
    fn drop(&mut self) {
        zeroize(&mut self.seed);
        zeroize(&mut self.mlkem_seed);
    }
}

/// The private key of a share in a NIST curve group; an X25519 share
/// uses the key of [`KeyShares`].
enum EcKey {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    /// `X25519MLKEM768`: both private keys live in [`KeyShares`] (the
    /// X25519 scalar and the ML-KEM seed), not in this enum.
    X25519MlKem768,
}

/// One `KeyShareEntry` the client sends (§4.2.8): its group, its public
/// value, and the private key when the group is a NIST curve.
pub(crate) struct Share {
    group: NamedGroup,
    ec: Option<EcKey>,
    public: [u8; MAX_PUBLIC_LEN],
    len: usize,
}

impl Share {
    fn new(group: NamedGroup, ec: Option<EcKey>, public: &[u8]) -> Self {
        let mut bytes = [0; MAX_PUBLIC_LEN];
        bytes[..public.len()].copy_from_slice(public);
        Share {
            group,
            ec,
            public: bytes,
            len: public.len(),
        }
    }

    pub(crate) const fn group(&self) -> NamedGroup {
        self.group
    }

    /// The `key_exchange` field: the X25519 public key or the
    /// uncompressed point (§4.2.8.2).
    pub(crate) fn public(&self) -> &[u8] {
        &self.public[..self.len]
    }
}

impl KeyShares {
    /// Draws the X25519 key, then the NIST seed, then the ML-KEM seed.
    pub(super) fn generate(entropy: &mut impl EntropySource) -> Result<Self, EntropyError> {
        let x25519 = x25519::SecretKey::generate(entropy)?;
        let mut shares = KeyShares {
            x25519_public: x25519.public_key(),
            x25519,
            seed: [0; SEED_LEN],
            mlkem_seed: [0; MLKEM768_SEED_LEN],
        };
        entropy.fill(&mut shares.seed)?;
        entropy.fill(&mut shares.mlkem_seed)?;
        Ok(shares)
    }

    pub(super) const fn x25519_public(&self) -> &[u8; x25519::KEY_LEN] {
        self.x25519_public.as_bytes()
    }

    /// The X25519 ephemeral private key (for REALITY AuthKey derivation).
    pub(super) const fn x25519_private(&self) -> &x25519::SecretKey {
        &self.x25519
    }

    /// The share in `group`. A P-256 or P-384 key is derived from the
    /// seed here, the same key each time.
    pub(crate) fn share(&self, group: NamedGroup) -> Share {
        match group {
            NamedGroup::X25519 => Share::new(group, None, self.x25519_public()),
            NamedGroup::X25519MLKEM768 => {
                // draft-ietf-tls-ecdhe-mlkem-02 §4.1: the ML-KEM-768
                // encapsulation key comes first, the X25519 public key
                // follows; the same X25519 key also goes out as a separate
                // X25519 entry (the Xray REALITY server extracts it from
                // either slot, `reality` `tls.go`).
                let mut payload = [0u8; HYBRID_CLIENT_SHARE_LEN];
                let ek = self.mlkem768_encapsulation_key();
                // the length is pinned by the compile-time assert above
                payload[..MLKEM768_EK_LEN].copy_from_slice(ek.to_bytes().as_slice());
                payload[MLKEM768_EK_LEN..].copy_from_slice(self.x25519_public());
                Share::new(group, Some(EcKey::X25519MlKem768), &payload)
            }
            NamedGroup::Secp256r1 => {
                let key = self.p256_key();
                let public = key.public_key().to_sec1_uncompressed();
                Share::new(group, Some(EcKey::P256(key)), &public)
            }
            NamedGroup::Secp384r1 => {
                let key = self.p384_key();
                let public = key.public_key().to_sec1_uncompressed();
                Share::new(group, Some(EcKey::P384(key)), &public)
            }
        }
    }

    /// The P-256 private key: the first candidate
    /// `HKDF-Expand(HKDF-Extract(salt = "", IKM = seed), P256_INFO || i, 32)`,
    /// for `i` = 0, 1, ..., over SHA-256, that is a scalar in `[1, n - 1]`
    /// read big-endian. A candidate fails with probability below 2^-32.
    fn p256_key(&self) -> p256::SecretKey {
        let mut prk = Hmac::<Sha256>::mac(&[], &self.seed);
        let mut counter = 0u8;
        let key = loop {
            // one block of HKDF-Expand: T(1) = HMAC(PRK, info || 0x01)
            let mut candidate = Hmac::<Sha256>::new(&prk)
                .chain(P256_INFO)
                .chain(&[counter, 1])
                .finish();
            let key = p256::SecretKey::from_bytes(&candidate);
            zeroize(&mut candidate);
            if let Ok(key) = key {
                break key;
            }
            // each candidate is out of range with probability below 2^-32,
            // so the counter wraps only after 256 failures in a row (below
            // 2^-8192); candidates would then repeat, which costs time but
            // never yields a key outside [1, n - 1]
            counter = counter.wrapping_add(1);
        };
        zeroize(&mut prk);
        key
    }

    /// The P-384 private key, derived as the P-256 one but over SHA-384,
    /// whose 48-byte blocks are as long as a P-384 scalar, with
    /// [`P384_INFO`]. A candidate fails with probability below 2^-189.
    fn p384_key(&self) -> p384::SecretKey {
        let mut prk = Hmac::<Sha384>::mac(&[], &self.seed);
        let mut counter = 0u8;
        let key = loop {
            let mut candidate = Hmac::<Sha384>::new(&prk)
                .chain(P384_INFO)
                .chain(&[counter, 1])
                .finish();
            let key = p384::SecretKey::from_bytes(&candidate);
            zeroize(&mut candidate);
            if let Ok(key) = key {
                break key;
            }
            counter = counter.wrapping_add(1);
        };
        zeroize(&mut prk);
        key
    }

    /// The ML-KEM-768 encapsulation key derived from [`mlkem_seed`](Self::mlkem_seed).
    /// The decapsulation key is re-derived from the same seed in [`agree`](Self::agree)
    /// on demand: keeping the expanded secret key (several KiB) alive for the
    /// life of the connection would buy nothing.
    fn mlkem768_encapsulation_key(&self) -> ml_kem::ml_kem_768::EncapsulationKey {
        let seed: &ml_kem::Seed = (&self.mlkem_seed).into();
        let (_decapsulation_key, encapsulation_key) = MlKem768::from_seed(seed);
        encapsulation_key
    }

    /// The shared secret of `share` with the server's public value
    /// (§7.4.2): an X25519 value of 32 bytes that is not of low order, or
    /// an uncompressed point on the share's curve (§4.2.8.2); otherwise
    /// `illegal_parameter`.
    pub(crate) fn agree(&self, share: &Share, peer: &[u8]) -> Result<SharedSecret, Error> {
        match &share.ec {
            None => {
                let peer: [u8; x25519::KEY_LEN] =
                    peer.try_into().map_err(|_| Error::IllegalParameter)?;
                let shared = self
                    .x25519
                    .agree(&x25519::PublicKey::from(peer))
                    .map_err(|_| Error::IllegalParameter)?;
                Ok(SharedSecret::new(shared.as_bytes()))
            }
            Some(EcKey::P256(key)) => {
                if peer.len() != p256::UNCOMPRESSED_LEN || peer.first() != Some(&4) {
                    return Err(Error::IllegalParameter);
                }
                let peer = p256::PublicKey::from_sec1(peer).map_err(|_| Error::IllegalParameter)?;
                Ok(SharedSecret::new(key.agree(&peer).as_bytes()))
            }
            Some(EcKey::P384(key)) => {
                if peer.len() != p384::UNCOMPRESSED_LEN || peer.first() != Some(&4) {
                    return Err(Error::IllegalParameter);
                }
                let peer = p384::PublicKey::from_sec1(peer).map_err(|_| Error::IllegalParameter)?;
                Ok(SharedSecret::new(key.agree(&peer).as_bytes()))
            }
            Some(EcKey::X25519MlKem768) => {
                // The server's hybrid share: ciphertext || X25519 public
                // key, draft-ietf-tls-ecdhe-mlkem-02 §4.1 (the REALITY
                // server builds exactly this order, `reality`
                // `key_schedule.go` `serverSharedSecret`).
                if peer.len() != HYBRID_SERVER_SHARE_LEN {
                    return Err(Error::IllegalParameter);
                }
                let (ciphertext, server_public) = peer.split_at(MLKEM768_CT_LEN);
                let server_public: [u8; x25519::KEY_LEN] = server_public
                    .try_into()
                    .map_err(|_| Error::IllegalParameter)?;
                let x25519_shared = self
                    .x25519
                    .agree(&x25519::PublicKey::from(server_public))
                    .map_err(|_| Error::IllegalParameter)?;
                let seed: &ml_kem::Seed = (&self.mlkem_seed).into();
                let (decapsulation_key, _encapsulation_key) = MlKem768::from_seed(seed);
                let mlkem_shared = decapsulation_key
                    .decapsulate_slice(ciphertext)
                    .map_err(|_| Error::IllegalParameter)?;
                // The key schedule input is ML-KEM secret || X25519 secret
                // (reality `key_schedule.go` / `handshake_server_tls13.go`:
                // `append(mlkemSharedSecret, hs.sharedKey...)`).
                let mut secret = [0u8; MAX_SHARED_LEN];
                secret[..MLKEM768_SS_LEN].copy_from_slice(mlkem_shared.as_slice());
                secret[MLKEM768_SS_LEN..].copy_from_slice(x25519_shared.as_bytes());
                Ok(SharedSecret::new(&secret))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientConfig, ClientHello, DnsName};

    /// Fixed entropy: the same bytes every call, so a failure is
    /// reproducible and the wire layout can be asserted exactly.
    struct FixedEntropy;

    impl EntropySource for FixedEntropy {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(3);
            }
            Ok(())
        }
    }

    /// The hybrid `KeyShareEntry`: 1184-byte encapsulation key from the
    /// seed, then the same X25519 public key the plain entry carries
    /// (draft-ietf-tls-ecdhe-mlkem-02 §4.1; the REALITY server extracts
    /// the X25519 key from either slot).
    #[test]
    fn hybrid_share_layout_matches_draft() {
        let shares = KeyShares::generate(&mut FixedEntropy).expect("fixed entropy");
        let hybrid = shares.share(NamedGroup::X25519MLKEM768);
        assert_eq!(hybrid.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(hybrid.public().len(), HYBRID_CLIENT_SHARE_LEN);

        let seed: &ml_kem::Seed = (&shares.mlkem_seed).into();
        let (_dk, ek) = MlKem768::from_seed(seed);
        assert_eq!(&hybrid.public()[..MLKEM768_EK_LEN], ek.to_bytes().as_slice());

        let plain = shares.share(NamedGroup::X25519);
        assert_eq!(&hybrid.public()[MLKEM768_EK_LEN..], plain.public());
    }

    /// Full round-trip of the hybrid exchange: the client's encapsulation
    /// key goes out, the test server encapsulates to it, and `agree`
    /// rebuilds `ML-KEM secret || X25519 secret` — the exact input the
    /// Xray server feeds its key schedule (reality `key_schedule.go`).
    #[test]
    fn hybrid_agree_round_trips() {
        let shares = KeyShares::generate(&mut FixedEntropy).expect("fixed entropy");
        let hybrid = shares.share(NamedGroup::X25519MLKEM768);

        // server role: a fixed X25519 key (the ML-KEM side needs none —
        // the client's share carries its own encapsulation key)
        let server_x25519 = torajs_crypto::x25519::SecretKey::from_bytes([0x42u8; 32]);

        // client role: parse the encapsulation key back out of the wire
        let client_ek = ml_kem::EncapsulationKey::<MlKem768>::new(
            hybrid.public()[..MLKEM768_EK_LEN].try_into().expect("1184 bytes"),
        )
        .expect("valid encapsulation key");
        // Deterministic encapsulation under a fixed 32-byte message: a
        // fixed test vector, which is exactly what the method is for.
        let m = ml_kem::B32::from([0x5au8; 32]);
        let (ct, mlkem_ss) = client_ek.encapsulate_deterministic(&m);

        let client_x25519_pub: [u8; x25519::KEY_LEN] =
            hybrid.public()[MLKEM768_EK_LEN..].try_into().expect("32 bytes");
        let x25519_ss = server_x25519
            .agree(&torajs_crypto::x25519::PublicKey::from(client_x25519_pub))
            .expect("ecdh");

        let mut server_share = [0u8; HYBRID_SERVER_SHARE_LEN];
        server_share[..MLKEM768_CT_LEN].copy_from_slice(ct.as_slice());
        server_share[MLKEM768_CT_LEN..].copy_from_slice(server_x25519.public_key().as_bytes());

        let secret = shares.agree(&hybrid, &server_share).expect("hybrid agree");
        assert_eq!(secret.as_bytes().len(), MLKEM768_SS_LEN + x25519::KEY_LEN);
        assert_eq!(&secret.as_bytes()[..MLKEM768_SS_LEN], mlkem_ss.as_slice());
        assert_eq!(&secret.as_bytes()[MLKEM768_SS_LEN..], x25519_ss.as_bytes());
    }

    /// A server share of the wrong length is an `illegal_parameter`, not
    /// a panic or a silent downgrade (fail-closed).
    #[test]
    fn hybrid_agree_rejects_wrong_length() {
        let shares = KeyShares::generate(&mut FixedEntropy).expect("fixed entropy");
        let hybrid = shares.share(NamedGroup::X25519MLKEM768);
        let short = [0u8; HYBRID_SERVER_SHARE_LEN - 1];
        let long = [0u8; HYBRID_SERVER_SHARE_LEN + 1];
        assert!(matches!(shares.agree(&hybrid, &short), Err(Error::IllegalParameter)));
        assert!(matches!(shares.agree(&hybrid, &long), Err(Error::IllegalParameter)));
    }

    /// The encoded `ClientHello` carries both entries in the order the
    /// Xray server scans them: hybrid (0x11EC, 1216 bytes) first, plain
    /// X25519 (0x001D, 32 bytes) second.
    #[test]
    fn client_hello_carries_hybrid_then_x25519_entries() {
        let config = ClientConfig::new()
            .with_server_name(DnsName::new("example.com").expect("valid name"))
            .with_middlebox_compatibility(false)
            .with_groups(&[NamedGroup::X25519MLKEM768, NamedGroup::X25519])
            .expect("valid groups");
        let hello = ClientHello::new(config, &mut FixedEntropy).expect("client hello");
        let mut buf = [0u8; 8192];
        let len = hello.encode(&mut buf).expect("encode");
        let msg = &buf[..len];

        // walk to the extensions: handshake type(1) len(3) ver(2) random(32)
        let mut off = 4 + 2 + 32;
        let sid_len = msg[off] as usize;
        off += 1 + sid_len;
        let suites_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
        off += 2 + suites_len;
        let comp_len = msg[off] as usize;
        off += 1 + comp_len;
        let exts_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
        off += 2;
        let exts_end = off + exts_len;

        // no alloc in this crate: capture at most the first few entries
        let mut entry_count = 0usize;
        let mut first = (0u16, 0usize);
        let mut second = (0u16, 0usize);
        while off + 4 <= exts_end {
            let etype = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let elen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            off += 4;
            if etype == 0x0033 {
                // key_share: u16 list length, then entries
                let list_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
                let mut s = off + 2;
                let list_end = s + list_len;
                while s + 4 <= list_end {
                    let group = u16::from_be_bytes([msg[s], msg[s + 1]]);
                    let data = u16::from_be_bytes([msg[s + 2], msg[s + 3]]) as usize;
                    entry_count += 1;
                    if entry_count == 1 {
                        first = (group, data);
                    } else if entry_count == 2 {
                        second = (group, data);
                    }
                    s += 4 + data;
                }
            }
            off += elen;
        }
        assert_eq!(entry_count, 2, "exactly two key_share entries");
        assert_eq!(first, (0x11EC, HYBRID_CLIENT_SHARE_LEN));
        assert_eq!(second, (0x001D, 32));
    }
}
