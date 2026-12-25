//! Обёртка пакета mKCP — чистая комната оркл `transport/mkcp/auth.go`
//! @ `af0c8cd6` (simpleAuth) и `config.go security()` (AES-128-GCM).
//!
//! * `seed == ""` → **simpleAuth** (наследие v2ray `transport/internet/
//!   kcp`): `[fnv1a32 BE над len+plain][len u16 BE][plain]`, затем
//!   XOR-обфускация `x[i] ^= x[i-4]` вперёд (упаковка) / назад
//!   (распаковка). Overhead 6, nonce 0. Паддинг до кратности 4 в оркл
//!   выполняется **до** преобразования и отбрасывается **после** — для
//!   сохраняемых байт результат идентичен преобразованию без паддинга
//!   (каждый `x[i]` зависит только от байт с меньшими индексами);
//!   реализовано побайтово как у оркл (падинг → преобразование →
//!   усечение) для документирования контракта.
//! * `seed != ""` → **AES-128-GCM**: ключ = `sha256(seed)[:16]`
//!   (оркл `config.go security()`), 12-байтовый случайный nonce на
//!   датаграмму (генерирует [`crate::packet`]), AAD пуста, overhead 16.

use crate::Error;
use aead::generic_array::{GenericArray, typenum::U12};
use aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use sha2::{Digest, Sha256};

/// Overhead simpleAuth-обёртки (4 байта FNV + 2 байта длины).
pub const SIMPLE_AUTH_OVERHEAD: usize = 6;
/// Размер nonce AES-128-GCM (оркл `cipher.NewGCM`).
pub const GCM_NONCE_SIZE: usize = 12;
/// Overhead AES-128-GCM (тег GCM).
pub const GCM_OVERHEAD: usize = 16;

/// FNV-1a 32 бита (оркл `hash/fnv New32a`).
fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

/// XOR-обфускация вперёд: `x[i] ^= x[i-4]` для `i >= 4`
/// (оркл `xorfwd`).
fn xorfwd(x: &mut [u8]) {
    for i in 4..x.len() {
        x[i] ^= x[i - 4];
    }
}

/// XOR-обфускация назад: `x[i] ^= x[i-4]` для `i >= 4` в обратном
/// порядке (оркл `xorbkd`).
fn xorbkd(x: &mut [u8]) {
    for i in (4..x.len()).rev() {
        x[i] ^= x[i - 4];
    }
}

/// simpleAuth Seal (оркл `simpleAuthenticator.Seal`): упаковка
/// `[FNV][len][plain]` + XOR-обфускация. Padding-семантика оркл
/// сохранена побайтово.
pub fn simple_seal(plain: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(6 + plain.len());
    dst.extend_from_slice(&[0u8; 6]);
    // Оркл: длина записывается ДО хеширования (хеш покрывает len+plain).
    dst[4..6].copy_from_slice(&(plain.len() as u16).to_be_bytes());
    dst.extend_from_slice(plain);
    let hash = fnv1a32(&dst[4..]);
    dst[0..4].copy_from_slice(&hash.to_be_bytes());

    // Оркл: при необходимости дополняет нулями до кратности 4,
    // xorfwd по всему буферу, возвращает префикс исходной длины.
    let dst_len = dst.len();
    let extra = 4 - dst_len % 4;
    if extra != 4 {
        dst.extend(std::iter::repeat_n(0u8, extra));
        xorfwd(&mut dst);
        dst.truncate(dst_len);
    } else {
        xorfwd(&mut dst);
    }
    dst
}

/// simpleAuth Open (оркл `simpleAuthenticator.Open`): распаковка
/// `[FNV][len][plain]` из XOR-обфусцированного буфера.
///
/// `Err(Error::Auth)` — длина < 6, несовпадение FNV или несовпадение
/// объявленной длины (оркл `errors.New("mkcp: invalid auth")`).
pub fn simple_open(ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut dst = ciphertext.to_vec();
    // Оркл: дополняет нулями до кратности 4, xorbkd, усечение.
    let dst_len = dst.len();
    let extra = 4 - dst_len % 4;
    if extra != 4 {
        dst.extend(std::iter::repeat_n(0u8, extra));
        xorbkd(&mut dst);
        dst.truncate(dst_len);
    } else {
        xorbkd(&mut dst);
    }

    if dst.len() < 6 {
        return Err(Error::Auth);
    }
    let hash = fnv1a32(&dst[4..]);
    let wire_hash = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]);
    if wire_hash != hash {
        return Err(Error::Auth);
    }
    let length = u16::from_be_bytes([dst[4], dst[5]]) as usize;
    if dst.len() - 6 != length {
        return Err(Error::Auth);
    }
    Ok(dst[6..].to_vec())
}

/// Ключ AES-128-GCM из seed (оркл `config.go security()`:
/// `sha256(seed)[:16]`).
pub fn gcm_key(seed: &str) -> [u8; 16] {
    let hashed = Sha256::digest(seed.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&hashed[..16]);
    key
}

fn nonce12(bytes: &[u8]) -> Result<GenericArray<u8, U12>, Error> {
    if bytes.len() != GCM_NONCE_SIZE {
        return Err(Error::Auth);
    }
    Ok(GenericArray::clone_from_slice(bytes))
}

/// AES-128-GCM Seal (оркл `cipher.NewGCM(...).Seal`, AAD пуста).
/// Возвращает `ciphertext ‖ tag(16)`.
pub fn gcm_seal(
    key: &[u8; 16],
    nonce: &[u8; GCM_NONCE_SIZE],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher =
        Aes128Gcm::new_from_slice(key).map_err(|_| Error::InvalidConfig("mkcp-opts.seed"))?;
    let n = nonce12(nonce)?;
    cipher
        .encrypt(
            &n,
            Payload {
                msg: plain,
                aad: &[],
            },
        )
        .map_err(|_| Error::Auth)
}

/// AES-128-GCM Open (оркл `Open`, AAD пуста). `Err(Error::Auth)` —
/// несовпадение тега.
pub fn gcm_open(
    key: &[u8; 16],
    nonce: &[u8; GCM_NONCE_SIZE],
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher =
        Aes128Gcm::new_from_slice(key).map_err(|_| Error::InvalidConfig("mkcp-opts.seed"))?;
    let n = nonce12(nonce)?;
    cipher
        .decrypt(
            &n,
            Payload {
                msg: sealed,
                aad: &[],
            },
        )
        .map_err(|_| Error::Auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a32_known_vectors() {
        // Векторы FNV-1a 32 (эталонные значения алгоритма).
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn simple_roundtrip() {
        for len in [0usize, 1, 2, 3, 4, 5, 6, 7, 13, 64, 1000] {
            let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = simple_seal(&plain);
            // Overhead ровно 6 байт.
            assert_eq!(sealed.len(), 6 + len);
            let opened = simple_open(&sealed).unwrap();
            assert_eq!(opened, plain, "roundtrip len {len}");
        }
    }

    #[test]
    fn simple_open_rejects_tampered() {
        let plain = b"hello mkcp world";
        let sealed = simple_seal(plain);
        // Порт FNV-хеша.
        let mut bad = sealed.clone();
        bad[0] ^= 0x01;
        assert!(matches!(simple_open(&bad), Err(Error::Auth)));
        // Порт длины.
        let mut bad = sealed.clone();
        bad[5] ^= 0x01;
        assert!(matches!(simple_open(&bad), Err(Error::Auth)));
        // Слишком короткий.
        assert!(matches!(simple_open(&[1, 2, 3, 4, 5]), Err(Error::Auth)));
    }

    #[test]
    fn simple_seal_matches_hand_computed_layout() {
        // Ручной расчёт для пустого plain: до обфускации
        // `[FNV(02 00 00)][00 00]`; затем xorfwd (x[4]^=x[0],
        // x[5]^=x[1]) — на проводе все 6 байт обфусцированы.
        let sealed = simple_seal(&[]);
        assert_eq!(sealed.len(), 6);
        let mut expect: u32 = 2166136261;
        for _ in 0..2 {
            // FNV-1a: `hash ^= byte` при byte=0 — XOR тождественен
            // нулю, остаётся умножение на простой.
            expect = expect.wrapping_mul(16777619);
        }
        let e = expect.to_be_bytes();
        assert_eq!(sealed[0..4], e);
        // байты длины до xorfwd = [00 00] → после: [e0 e1].
        assert_eq!(sealed[4], e[0]);
        assert_eq!(sealed[5], e[1]);
    }

    #[test]
    fn gcm_roundtrip_and_key_derivation() {
        let seed = "test-seed";
        let key = gcm_key(seed);
        // Ключ = sha256(seed)[:16] — сверяется с независимым SHA-256.
        let hashed = Sha256::digest(seed.as_bytes());
        assert_eq!(key.as_slice(), &hashed[..16]);

        let nonce = [7u8; GCM_NONCE_SIZE];
        let plain = b"payload under AES-128-GCM";
        let sealed = gcm_seal(&key, &nonce, plain).unwrap();
        assert_eq!(sealed.len(), plain.len() + GCM_OVERHEAD);
        assert_eq!(gcm_open(&key, &nonce, &sealed).unwrap(), plain);

        // Порт тега → отказ.
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(matches!(gcm_open(&key, &nonce, &bad), Err(Error::Auth)));
        // Чужой ключ → отказ.
        let other = gcm_key("other-seed");
        assert!(matches!(
            gcm_open(&other, &nonce, &sealed),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn simple_open_rejects_u16_length_truncation() {
        // Оркл simple_seal пишет длину как uint16: payload > 65535
        // байт усёкся в поле длины; FNV при этом совпадает (хеш
        // считается над теми же байтами), но объявленная длина ≠
        // фактической → fail-closed (оркл Open: "mkcp: invalid
        // auth"). В проде недостижимо (mss ≤ mtu ≤ 65535) —
        // фиксируем поведение кодека на границе.
        for plain_len in [65536usize, 65541] {
            let plain = vec![0xa5u8; plain_len];
            let sealed = simple_seal(&plain);
            assert_eq!(sealed.len(), 6 + plain_len);
            assert!(
                matches!(simple_open(&sealed), Err(Error::Auth)),
                "отказ для длины {plain_len}"
            );
        }
    }

    #[test]
    fn nonce12_size_gate() {
        // Прямая проверка приватного гейта: публичные API типизированы
        // на &[u8; 12], но хелпер отклоняет любой иной размер.
        assert!(nonce12(&[0u8; 12]).is_ok());
        assert!(matches!(nonce12(&[0u8; 11]), Err(Error::Auth)));
        assert!(matches!(nonce12(&[0u8; 13]), Err(Error::Auth)));
        assert!(matches!(nonce12(&[]), Err(Error::Auth)));
    }
}
