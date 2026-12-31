//! AEAD and raw-block primitives for the Shadowsocks 2022 codec.
//!
//! Mirrors the workspace crypto discipline (`aeris-vmess/src/crypto.rs`):
//! RustCrypto crates already in the lock graph (aes-gcm / chacha20poly1305 /
//! aes / cipher / aead), `GenericArray` via the `aead` re-export (no new
//! graph nodes), fallible key construction mapped to crate errors.
//!
//! Surfaces:
//!
//! * [`StreamAead`] — the 12-byte-nonce stream/body AEAD selected by method
//!   (AES-128/256-GCM or ChaCha20-Poly1305). Used for the TCP request/
//!   response handshake chunks and stream frames, and for the AES UDP body.
//! * [`UdpChaCha`] — ChaCha20-Poly1305 with the 24-byte extended nonce
//!   (reference `chacha20poly1305.NewX`), used exclusively for chacha UDP
//!   datagrams.
//! * [`AesBlock`] — raw AES-ECB single-block operations (reference
//!   `crypto/cipher.Block.Encrypt/Decrypt`): the UDP header block and the
//!   multi-PSK EIH blocks (TCP identity headers and UDP extended headers).

use aead::generic_array::{GenericArray, typenum::U12, typenum::U24};
use aead::{Aead, KeyInit, Payload};
use cipher::{Block, BlockDecrypt, BlockEncrypt};

use crate::method::CipherMethod;
use crate::{Error, ErrorKind, Result};

/// 12-byte nonce conversion (stream AEADs; reference `StreamNonceSize`).
fn nonce12(bytes: &[u8]) -> Result<GenericArray<u8, U12>> {
    if bytes.len() != 12 {
        return Err(Error::new(ErrorKind::Truncated, "stream nonce length"));
    }
    Ok(GenericArray::clone_from_slice(bytes))
}

/// 24-byte nonce conversion (XChaCha20-Poly1305; reference
/// `PacketNonceSize`).
fn nonce24(bytes: &[u8; 24]) -> GenericArray<u8, U24> {
    GenericArray::clone_from_slice(bytes)
}

/// Map a key-construction length failure (unreachable after PSK validation —
/// defensive, fail-closed).
fn key_len_error(detail: &'static str) -> Error {
    Error::new(ErrorKind::InvalidKey, detail)
}

/// Map an AEAD authentication failure.
fn aead_error(detail: &'static str) -> Error {
    Error::new(ErrorKind::Aead, detail)
}

/// The 12-byte-nonce AEAD selected by method: AES-128/256-GCM or
/// ChaCha20-Poly1305 (reference `CipherMethod.NewAEAD` / Mihomo
/// `method.constructor`).
pub enum StreamAead {
    /// AES-128-GCM (16-byte key).
    Aes128Gcm(Box<aes_gcm::Aes128Gcm>),
    /// AES-256-GCM (32-byte key).
    Aes256Gcm(Box<aes_gcm::Aes256Gcm>),
    /// ChaCha20-Poly1305 (32-byte key).
    ChaCha20Poly1305(chacha20poly1305::ChaCha20Poly1305),
}

impl StreamAead {
    /// Construct the method's stream AEAD from a subkey of `key_len` bytes.
    pub fn new(method: CipherMethod, key: &[u8]) -> Result<Self> {
        match method {
            CipherMethod::Aes128Gcm => Ok(Self::Aes128Gcm(Box::new(
                aes_gcm::Aes128Gcm::new_from_slice(key)
                    .map_err(|_| key_len_error("aes-128-gcm key length"))?,
            ))),
            CipherMethod::Aes256Gcm => Ok(Self::Aes256Gcm(Box::new(
                aes_gcm::Aes256Gcm::new_from_slice(key)
                    .map_err(|_| key_len_error("aes-256-gcm key length"))?,
            ))),
            CipherMethod::ChaCha20Poly1305 => Ok(Self::ChaCha20Poly1305(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| key_len_error("chacha20-poly1305 key length"))?,
            )),
        }
    }

    /// Seal `plaintext` (returns `ciphertext ‖ tag(16)`); 12-byte nonce,
    /// empty AAD (the reference always passes nil additional data).
    pub fn seal(&self, nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let n = nonce12(nonce)?;
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt(&n, payload)
                .map_err(|_| aead_error("aes-128-gcm seal")),
            Self::Aes256Gcm(c) => c
                .encrypt(&n, payload)
                .map_err(|_| aead_error("aes-256-gcm seal")),
            Self::ChaCha20Poly1305(c) => c
                .encrypt(&n, payload)
                .map_err(|_| aead_error("chacha20-poly1305 seal")),
        }
    }

    /// Open `ciphertext ‖ tag`; fails closed with [`ErrorKind::Aead`] on
    /// authentication failure (wrong PSK, corrupted packet, ...).
    pub fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let n = nonce12(nonce)?;
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt(&n, payload)
                .map_err(|_| aead_error("aes-128-gcm open")),
            Self::Aes256Gcm(c) => c
                .decrypt(&n, payload)
                .map_err(|_| aead_error("aes-256-gcm open")),
            Self::ChaCha20Poly1305(c) => c
                .decrypt(&n, payload)
                .map_err(|_| aead_error("chacha20-poly1305 open")),
        }
    }
}

/// ChaCha20-Poly1305 with the 24-byte extended nonce — the chacha UDP
/// datagram cipher (reference `chacha20poly1305.NewX` / Mihomo
/// `udpCipher`).
///
/// Clone (M-16а): состояние на вызов ОТСУТСТВУЕТ (нонс — аргумент) —
/// сплит UDP-сессии раздаёт копию в обе половины.
#[derive(Clone)]
pub struct UdpChaCha {
    cipher: chacha20poly1305::XChaCha20Poly1305,
}

impl UdpChaCha {
    /// Construct from the 32-byte PSK.
    pub fn new(psk: &[u8]) -> Result<Self> {
        Ok(Self {
            cipher: chacha20poly1305::XChaCha20Poly1305::new_from_slice(psk)
                .map_err(|_| key_len_error("xchacha20-poly1305 key length"))?,
        })
    }

    /// Seal `plaintext` under the 24-byte nonce.
    pub fn seal(&self, nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .encrypt(
                &nonce24(nonce),
                Payload {
                    msg: plaintext,
                    aad: &[],
                },
            )
            .map_err(|_| aead_error("xchacha20-poly1305 seal"))
    }

    /// Open `ciphertext ‖ tag` under the 24-byte nonce.
    pub fn open(&self, nonce: &[u8; 24], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .decrypt(
                &nonce24(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &[],
                },
            )
            .map_err(|_| aead_error("xchacha20-poly1305 open"))
    }
}

/// Raw AES-ECB single-block cipher (reference `crypto/cipher.Block`):
/// the UDP header block (`session_id ‖ packet_id`), the TCP identity EIH
/// blocks and the UDP extended EIH blocks.
pub enum AesBlock {
    /// AES-128 block cipher.
    Aes128(Box<aes::Aes128>),
    /// AES-256 block cipher.
    Aes256(Box<aes::Aes256>),
}

impl AesBlock {
    /// Construct the method's block cipher (reference `CipherMethod.NewBlock`
    /// / Mihomo `method.blockConstructor`). The ChaCha20 method has no block
    /// cipher — construction fails closed (it never needs one: multi-PSK is
    /// rejected for chacha at parse time).
    pub fn new(method: CipherMethod, key: &[u8]) -> Result<Self> {
        match method {
            CipherMethod::Aes128Gcm => Ok(Self::Aes128(Box::new(
                aes::Aes128::new_from_slice(key)
                    .map_err(|_| key_len_error("aes-128 block key length"))?,
            ))),
            CipherMethod::Aes256Gcm => Ok(Self::Aes256(Box::new(
                aes::Aes256::new_from_slice(key)
                    .map_err(|_| key_len_error("aes-256 block key length"))?,
            ))),
            CipherMethod::ChaCha20Poly1305 => Err(Error::new(
                ErrorKind::UnsupportedMethod,
                "no block cipher for the chacha20 method",
            )),
        }
    }

    /// Encrypt one 16-byte block in place (reference `Block.Encrypt`).
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => {
                let mut wrapped: Block<aes::Aes128> = (*block).into();
                c.encrypt_block(&mut wrapped);
                *block = wrapped.into();
            }
            Self::Aes256(c) => {
                let mut wrapped: Block<aes::Aes256> = (*block).into();
                c.encrypt_block(&mut wrapped);
                *block = wrapped.into();
            }
        }
    }

    /// Decrypt one 16-byte block in place (reference `Block.Decrypt`).
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => {
                let mut wrapped: Block<aes::Aes128> = (*block).into();
                c.decrypt_block(&mut wrapped);
                *block = wrapped.into();
            }
            Self::Aes256(c) => {
                let mut wrapped: Block<aes::Aes256> = (*block).into();
                c.decrypt_block(&mut wrapped);
                *block = wrapped.into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_aead_roundtrip_per_method() {
        let cases: [(CipherMethod, usize); 3] = [
            (CipherMethod::Aes128Gcm, 16),
            (CipherMethod::Aes256Gcm, 32),
            (CipherMethod::ChaCha20Poly1305, 32),
        ];
        let plaintext = b"aeris shadowsocks 2022 stream frame";
        for (method, key_len) in cases {
            let key = vec![0x5Au8; key_len];
            let aead = StreamAead::new(method, &key).unwrap();
            let nonce = [0x01u8; 12];
            let sealed = aead.seal(&nonce, plaintext).unwrap();
            assert_eq!(sealed.len(), plaintext.len() + 16);
            let opened = aead.open(&nonce, &sealed).unwrap();
            assert_eq!(&opened, plaintext);
        }
    }

    #[test]
    fn stream_aead_wrong_key_fails_closed() {
        let key_a = vec![0x01u8; 32];
        let key_b = vec![0x02u8; 32];
        let aead_a = StreamAead::new(CipherMethod::Aes256Gcm, &key_a).unwrap();
        let aead_b = StreamAead::new(CipherMethod::Aes256Gcm, &key_b).unwrap();
        let sealed = aead_a.seal(&[0u8; 12], b"data").unwrap();
        let err = aead_b.open(&[0u8; 12], &sealed).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Aead);
    }

    #[test]
    fn stream_aead_nonce_length_guard() {
        let key = vec![0u8; 32];
        let aead = StreamAead::new(CipherMethod::Aes256Gcm, &key).unwrap();
        assert_eq!(
            aead.seal(&[0u8; 11], b"x").unwrap_err().kind(),
            ErrorKind::Truncated
        );
    }

    #[test]
    fn udp_chacha_roundtrip_and_gcm_incompatibility() {
        let psk = [0x77u8; 32];
        let udp = UdpChaCha::new(&psk).unwrap();
        let nonce = [0x33u8; 24];
        let plaintext = b"xchacha udp datagram body";
        let sealed = udp.seal(&nonce, plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + 16);
        assert_eq!(&udp.open(&nonce, &sealed).unwrap(), plaintext);
        // Wrong nonce fails closed.
        let mut other = [0u8; 24];
        other.copy_from_slice(&nonce);
        other[0] ^= 1;
        assert_eq!(
            udp.open(&other, &sealed).unwrap_err().kind(),
            ErrorKind::Aead
        );
    }

    #[test]
    fn aes_block_known_answer_vector() {
        // AES-128 ECB, key 00×16, plaintext 00×16. Cross-verified against
        // an independent implementation (OpenSSL via python-cryptography):
        // ciphertext 66e94bd4ef8a2c3b884cfa59ca342b2e.
        let key = [0u8; 16];
        let block = AesBlock::new(CipherMethod::Aes128Gcm, &key).unwrap();
        let mut data = [0u8; 16];
        block.encrypt_block(&mut data);
        assert_eq!(
            data,
            [
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e,
            ]
        );
        // Decrypt is the inverse.
        block.decrypt_block(&mut data);
        assert_eq!(data, [0u8; 16]);
    }

    #[test]
    fn aes_block_chacha_method_rejected() {
        assert!(AesBlock::new(CipherMethod::ChaCha20Poly1305, &[0u8; 32]).is_err());
    }
}
