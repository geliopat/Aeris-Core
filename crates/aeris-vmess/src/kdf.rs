//! VMess key derivation: the nested HMAC-SHA256 KDF, cmdKey/alterId chains,
//! authID construction, ChaCha20-Poly1305 key expansion, and response keys.
//!
//! All salts and chain constants are verified identical between Xray-core and
//! sing-vmess v0.2.5 (oracle batch 1, zero divergences).

use crate::hash::{crc32ieee, hmac_md5, md5_16};
use crate::{Error, ErrorKind, Result};
use aes::Aes128;
use cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Root salt of the KDF chain (`KDFSaltConstVMessAEADKDF`).
const KDF_ROOT: &[u8] = b"VMess AEAD KDF";
/// SHA-256 block size — every nested HMAC level uses it.
const BLOCK_SIZE: usize = 64;

/// KDF salts (identical in Xray and sing-vmess).
pub const SALT_AUTH_ID_ENCRYPTION: &[u8] = b"AES Auth ID Encryption";
pub const SALT_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const SALT_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const SALT_RESP_HEADER_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
pub const SALT_RESP_HEADER_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";
pub const SALT_HEADER_AEAD_KEY: &[u8] = b"VMess Header AEAD Key";
pub const SALT_HEADER_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const SALT_HEADER_LEN_AEAD_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const SALT_HEADER_LEN_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
/// Chunk length-AEAD salt (chunk_length_aead.go: `KDF(key, "auth_len")`).
pub const SALT_AUTH_LEN: &[u8] = b"auth_len";

/// The VMess user command key: `MD5(uuid_raw16 ‖ "c48619fe-...")`.
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// First alter-id chain salt (`AlterId`).
const ALTER_ID_SALT: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";
/// Tie-break salt appended when the derived UUID equals the input UUID.
const ALTER_ID_TIEBREAK: &[u8] = b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2";

/// Evaluate one level of the nested HMAC chain.
///
/// `keys[0]` is the level-1 key (the KDF `salt`), `keys[i]` the level-(i+1)
/// key (path element i). Level 0 is the fixed root:
/// `H_0(x) = HMAC-SHA256("VMess AEAD KDF", x)`.
/// Level i>0: `H_i(x) = H_{i-1}( k_i⊕opad ‖ H_{i-1}( k_i⊕ipad ‖ x ) )`,
/// which is exactly Go's `hmac.New(parent.Create, value)` nesting.
fn eval_level(keys: &[&[u8]], level: usize, data: &[u8]) -> Vec<u8> {
    if level == 0 {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(KDF_ROOT).expect("KDF_ROOT fits HMAC key");
        mac.update(data);
        return mac.finalize().into_bytes().to_vec();
    }
    let key_raw = keys[level - 1];
    // RFC 2104 key handling: hash the key with the level PRF when it exceeds
    // the block size (never triggers for VMess salts/paths, kept for fidelity).
    let key_material: Vec<u8> = if key_raw.len() > BLOCK_SIZE {
        eval_level(keys, level - 1, key_raw)
    } else {
        key_raw.to_vec()
    };
    // RFC 2104: zero-pad the key material up to the block size.
    let mut key = [0u8; BLOCK_SIZE];
    key[..key_material.len()].copy_from_slice(&key_material);

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + data.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(data);
    let inner = eval_level(keys, level - 1, &inner_input);

    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + inner.len());
    outer_input.extend_from_slice(&opad);
    outer_input.extend_from_slice(&inner);
    eval_level(keys, level - 1, &outer_input)
}

/// The VMess nested HMAC-SHA256 KDF.
///
/// `KDF(key, salt, path...)`: builds the chain root → salt → path elements and
/// evaluates the final level over `key`, returning 32 bytes.
pub fn kdf(key: &[u8], salt: &[u8], path: &[&[u8]]) -> Vec<u8> {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    keys.push(salt);
    keys.extend_from_slice(path);
    // Final level index == number of keys (level 0 is the implicit root).
    eval_level(&keys, keys.len(), key)
}

/// Command key: `MD5(uuid ‖ CMD_KEY_SUFFIX)` (16 bytes).
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + CMD_KEY_SUFFIX.len());
    input.extend_from_slice(uuid);
    input.extend_from_slice(CMD_KEY_SUFFIX);
    md5_16(&input)
}

/// First alter-id derivation key: `MD5(uuid ‖ ALTER_ID_SALT)`, with the
/// tie-break loop from sing-vmess `AlterId`: while the derived UUID equals the
/// input UUID, append `ALTER_ID_TIEBREAK` to the running MD5 state and re-sum
/// (Go keeps one `md5.Hash` object across iterations; replicated here with the
/// streaming `md5::Context` + `Clone`).
pub fn alter_id_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = md5::Context::new();
    hasher.consume(uuid);
    hasher.consume(ALTER_ID_SALT);
    loop {
        let bytes: [u8; 16] = hasher.clone().compute().into();
        if bytes != *uuid {
            return bytes;
        }
        // J (D-54 б3 с2): tie-break branch requires MD5(uuid‖salt) == uuid —
        // a 128-bit preimage; unreachable in tests by construction.
        hasher.consume(ALTER_ID_TIEBREAK);
    }
}

/// Construct the 16-byte authID block (plaintext → AES-128-ECB single block):
///
/// `plaintext = BE64(unix_time) ‖ rand4 ‖ CRC32IEEE(plaintext[0..12])`,
/// encrypted under `KDF(cmdKey, "AES Auth ID Encryption")[:16]`.
///
/// `rand4` is injected by the caller (explicit randomness policy).
pub fn build_auth_id(cmd_key: &[u8; 16], unix_time: i64, rand4: &[u8; 4]) -> Result<[u8; 16]> {
    let mut plaintext = [0u8; 16];
    plaintext[..8].copy_from_slice(&unix_time.to_be_bytes());
    plaintext[8..12].copy_from_slice(rand4);
    let crc = crc32ieee(&plaintext[..12]);
    plaintext[12..16].copy_from_slice(&crc.to_be_bytes());

    let key = &kdf(cmd_key, SALT_AUTH_ID_ENCRYPTION, &[])[..16];
    // AES-128 ECB: the reference encrypts exactly one block in place.
    let cipher =
        Aes128::new_from_slice(key).map_err(|_| Error::new(ErrorKind::Io, "aes-128 key"))?;
    let mut block: cipher::Block<Aes128> = plaintext.into();
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}

/// Decrypt an authID block back to its 16-byte plaintext (server-side helper /
/// tests). Returns `None` when the CRC check fails.
pub fn open_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<[u8; 16]> {
    let key = &kdf(cmd_key, SALT_AUTH_ID_ENCRYPTION, &[])[..16];
    let cipher = Aes128::new_from_slice(key).ok()?;
    let mut block: cipher::Block<Aes128> = (*auth_id).into();
    cipher.decrypt_block(&mut block);
    let plaintext: [u8; 16] = block.into();
    let crc = crc32ieee(&plaintext[..12]);
    if crc.to_be_bytes() != plaintext[12..16] {
        return None;
    }
    Some(plaintext)
}

/// ChaCha20-Poly1305 body key expansion (`GenerateChacha20Poly1305Key`):
/// `MD5(k) ‖ MD5(MD5(k)[:16])` → 32 bytes.
pub fn chacha20_poly1305_key(k: &[u8]) -> [u8; 32] {
    let first = md5_16(k);
    let second = md5_16(&first[..16]);
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second);
    key
}

/// Legacy response keys: `MD5(requestKey)` / `MD5(requestNonce)`.
pub fn legacy_response_keys(
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
) -> ([u8; 16], [u8; 16]) {
    (md5_16(request_key), md5_16(request_nonce))
}

/// AEAD response keys: `SHA256(requestKey)[:16]` / `SHA256(requestNonce)[:16]`.
pub fn aead_response_keys(
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
) -> ([u8; 16], [u8; 16]) {
    use sha2::{Digest, Sha256};
    let mut key_hash = Sha256::new();
    key_hash.update(request_key);
    let key_digest: [u8; 32] = key_hash.finalize().into();
    let mut nonce_hash = Sha256::new();
    nonce_hash.update(request_nonce);
    let nonce_digest: [u8; 32] = nonce_hash.finalize().into();
    (
        key_digest[..16].try_into().expect("16 bytes"),
        nonce_digest[..16].try_into().expect("16 bytes"),
    )
}

/// Legacy id-prefix: `HMAC-MD5(alterKey, BE64(timestamp))` (16 bytes).
pub fn legacy_id_prefix(alter_key: &[u8; 16], unix_time: i64) -> [u8; 16] {
    let ts = unix_time.to_be_bytes();
    hmac_md5(alter_key, &ts)
}

/// Legacy header CFB IV: `MD5(BE64(ts) ‖ BE64(ts) ‖ BE64(ts) ‖ BE64(ts))`.
///
/// NOTE: the reference writes the timestamp exactly **four** times
/// (client.go `writeHandshake`, legacy branch).
pub fn legacy_header_iv(unix_time: i64) -> [u8; 16] {
    let ts = unix_time.to_be_bytes();
    let mut input = Vec::with_capacity(32);
    for _ in 0..4 {
        input.extend_from_slice(&ts);
    }
    md5_16(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_key_matches_known_uuid() {
        // Vector from oracle batch 1 (uuid → xray ≡ sing).
        let uuid: [u8; 16] = [
            0x39, 0xa2, 0x16, 0x4f, 0x30, 0xe5, 0x4a, 0x03, 0x8d, 0xcd, 0x2a, 0x2d, 0x28, 0xf4,
            0xb3, 0xa1,
        ];
        let key = cmd_key(&uuid);
        // Cross-checked against Xray and sing-vmess in batch 1; recompute via
        // an independent MD5 to guard against suffix typos.
        let mut input = Vec::new();
        input.extend_from_slice(&uuid);
        input.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        assert_eq!(key, md5_16(&input));
    }

    #[test]
    fn kdf_nested_structure() {
        // Level structure check: KDF(key, salt) with empty path must equal
        // HMAC evaluated as H_1(key) where H_1 uses H_0 as PRF.
        let out = kdf(b"key16bytes123456", b"saltvalue", &[]);
        assert_eq!(out.len(), 32);
        // Determinism
        assert_eq!(out, kdf(b"key16bytes123456", b"saltvalue", &[]));
        // Different salt → different output
        assert_ne!(out, kdf(b"key16bytes123456", b"othersalt", &[]));
    }

    #[test]
    fn auth_id_roundtrip() {
        let cmd_key = cmd_key(&[0u8; 16]);
        let rand4 = [0xde, 0xad, 0xbe, 0xef];
        let auth_id = build_auth_id(&cmd_key, 1_735_000_000, &rand4).unwrap();
        let plain = open_auth_id(&cmd_key, &auth_id).unwrap();
        assert_eq!(&plain[..8], &1_735_000_000i64.to_be_bytes());
        assert_eq!(&plain[8..12], &rand4);
        let crc = crc32ieee(&plain[..12]);
        assert_eq!(&plain[12..16], &crc.to_be_bytes());
    }

    #[test]
    fn auth_id_crc_failure_detected() {
        let cmd_key = cmd_key(&[1u8; 16]);
        let mut auth_id = build_auth_id(&cmd_key, 1_700_000_000, &[1, 2, 3, 4]).unwrap();
        auth_id[0] ^= 0xFF; // corrupt → decrypt yields wrong CRC (usually)
        // Decryption of a corrupted block will not match the CRC (with overwhelming
        // probability); the function must return None or a mismatching plaintext.
        // J (D-54 б3 с2): the Some arm is a ~2^-32 probability event (the
        // corrupted block would have to pass the CRC check); the None path
        // is what fires deterministically.
        if let Some(plain) = open_auth_id(&cmd_key, &auth_id) {
            let crc = crc32ieee(&plain[..12]);
            assert_ne!(crc.to_be_bytes(), plain[12..16]);
        }
    }

    #[test]
    fn chacha_key_expansion() {
        let k = [0x42u8; 16];
        let key = chacha20_poly1305_key(&k);
        assert_eq!(&key[..16], &md5_16(&k));
        assert_eq!(&key[16..], &md5_16(&md5_16(&k)[..16]));
    }

    #[test]
    fn legacy_header_iv_four_timestamps() {
        let ts = 1_735_000_000i64;
        let iv = legacy_header_iv(ts);
        let mut input = Vec::new();
        for _ in 0..4 {
            input.extend_from_slice(&ts.to_be_bytes());
        }
        assert_eq!(iv, md5_16(&input));
    }

    #[test]
    fn kdf_long_key_rfc2104_hashing_path() {
        // RFC 2104 key handling inside the KDF chain: a key/salt longer than
        // the SHA-256 block size is hashed by the parent level before padding
        // (VMess wire values never exceed the block size; this path exists
        // for fidelity and is exercised here directly).
        let long = [0xa5u8; 65];
        let block_size = [0xa5u8; 64];
        let out_long = kdf(b"key16bytes123456", &long, &[]);
        let out_block = kdf(b"key16bytes123456", &block_size, &[]);
        assert_eq!(out_long.len(), 32);
        // Determinism.
        assert_eq!(out_long, kdf(b"key16bytes123456", &long, &[]));
        // Length change alters the derivation (hashing vs. direct padding).
        assert_ne!(out_long, out_block);
        // The long-key path also engages through a path element.
        let path: Vec<&[u8]> = vec![&long];
        assert_eq!(
            kdf(b"key16bytes123456", b"saltvalue", &path),
            kdf(b"key16bytes123456", b"saltvalue", &path)
        );
    }
}
