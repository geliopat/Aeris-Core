//! Salamander per-packet obfuscation (оффициальный `extras/obfs/salamander.go`).
//!
//! Wire-формат датаграммы: `[8-байтный salt][payload XOR key]`, где
//! `key = BLAKE2b-256(password || salt)`. Salt передаётся in-band с каждым
//! пакетом — принимающая сторона восстанавливает ключ из полученного salt;
//! PSK на wire не попадает.
//!
//! # Отклонения от референса (задокументированы, wire-совместимы)
//!
//! * PSK минимум [`PSK_MIN_LEN`] байт: оффициал форсит `ErrPSKTooShort` —
//!   принимаем оффициал (sing-quic не валидирует; fail-closed при
//!   констрекции).
//! * Входящие датаграммы ≤ 8 байт: оффициальный `Deobfuscate` возвращает 0
//!   (дроп с retry в `obfsPacketConn.ReadFrom`) — принимаем оффициал
//!   (sing-quic такие пакеты пропускает как есть).
//! * Случайность salt: референс использует `math/rand` (некриптографический);
//!   у нас — инжектируемый [`Rng`] (прод = [`OsRng`](crate::OsRng), aws-lc-rs
//!   CSPRNG, D-30): строго более сильная энтропия, wire-совместимо
//!   (сервер не ограничивает распределение salt).
//!
//! KAT-векторы сгенерированы независимо (Python `hashlib.blake2b`,
//! `digest_size=32`) и встроены в тесты ниже.

use blake2::Blake2b;
use digest::{Digest, typenum::U32};

use crate::{Error, ErrorKind, Result, Rng};

/// Длина salt на wire (оффициальный `smSaltLen`).
pub const SALT_LEN: usize = 8;
/// Длина ключа BLAKE2b-256 (оффициальный `smKeyLen` = `blake2b.Size256`).
pub const KEY_LEN: usize = 32;
/// Минимальная длина PSK (оффициальный `smPSKMinLen`): fail-closed при
/// констрекции.
pub const PSK_MIN_LEN: usize = 4;

/// blake2b-256 (тот же алиас, что в aeris-reload: blake2 0.10.6 не экспортирует
/// отдельного 256-битного алиаса — размерная форма `Blake2b<U32>`).
type Blake2b256 = Blake2b<U32>;

/// `key = BLAKE2b-256(password || salt)` (оффициальный `keyLocked`).
pub fn key(password: &[u8], salt: &[u8; SALT_LEN]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Валидация PSK (оффициальный `ErrPSKTooShort`): fail-closed.
pub fn validate_psk(password: &[u8]) -> Result<()> {
    if password.len() < PSK_MIN_LEN {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "obfs: salamander password must be at least 4 bytes",
        ));
    }
    Ok(())
}

/// `Obfuscate`: `out = [salt(rng)][payload XOR key]`. Возвращает число байт,
/// записанных в `out`, или `None`, если `out` мал или Rng недоступен
/// (OsRng-сбой в проде практически невозможен; см. модуль-док).
pub fn wrap(password: &[u8], payload: &[u8], rng: &mut dyn Rng, out: &mut [u8]) -> Option<usize> {
    let mut salt = [0u8; SALT_LEN];
    rng.fill_random(&mut salt).ok()?;
    wrap_with_salt(password, &salt, payload, out)
}

/// `wrap` с заданным salt — детерминированные тесты и KAT.
pub fn wrap_with_salt(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let out_len = payload.len() + SALT_LEN;
    if out.len() < out_len {
        return None;
    }
    out[..SALT_LEN].copy_from_slice(salt);
    let k = key(password, salt);
    for (index, byte) in payload.iter().enumerate() {
        out[SALT_LEN + index] = byte ^ k[index % KEY_LEN];
    }
    Some(out_len)
}

/// `Deobfuscate`: `out = деобфусцированные(wire)`. `None` — дроп (оффициал):
/// wire ≤ [`SALT_LEN`] байт или `out` мал.
pub fn unwrap(password: &[u8], wire: &[u8], out: &mut [u8]) -> Option<usize> {
    // Оффициал: outLen <= 0 → 0 (пакеты ≤ 8 байт дропаются с retry).
    let out_len = wire.len().checked_sub(SALT_LEN)?;
    if out_len == 0 || out.len() < out_len {
        return None;
    }
    // J (D-54 б3): срез `wire[..SALT_LEN]` при доказанной длине ≥ SALT_LEN+1
    // (проверена выше) всегда даёт слайс ровно SALT_LEN → try_into формально
    // успешен; `?` — защитная тотальность, недостижима для теста.
    let salt: &[u8; SALT_LEN] = wire[..SALT_LEN].try_into().ok()?;
    let k = key(password, salt);
    for (index, byte) in wire[SALT_LEN..].iter().enumerate() {
        out[index] = byte ^ k[index % KEY_LEN];
    }
    Some(out_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hex-декодер для KAT (тестовый хелпер).
    fn unhex(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2), "нечётная hex-строка");
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("валидный hex"))
            .collect()
    }

    /// Детерминированный тестовый Rng (конвенция padding.rs: xorshift64*).
    struct LcgRng(u64);

    impl Rng for LcgRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf.iter_mut() {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                *b = x.wrapping_mul(0x2545_F491_4F6C_DD1D) as u8;
            }
            Ok(())
        }
    }

    // --- KAT (независимая генерация: Python hashlib.blake2b, digest_size=32) ---

    #[test]
    fn kat_key_derivation() {
        // KAT1: blake2b-256("test-password-1234" || 00..07).
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7];
        assert_eq!(
            key(b"test-password-1234", &salt)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "8164bcc395e6f970f89ca98cc11207b16d47c9a4cd15255f1a6ba59f2d125ed7"
        );
        // KAT2: граница PSK — ровно 4 байта.
        let salt2 = [0xffu8; 8];
        assert_eq!(
            key(b"abcd", &salt2)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "dc7e6703a193d7843cb29227a28e3bc06eca733b5cdf750e6f4994b9243dca30"
        );
        // KAT4: контроль алгоритма — известный вектор blake2b-256("abc").
        // (Соль не влияет на проверку: считаем хэш от "abc" напрямую.)
        let mut hasher = Blake2b256::new();
        hasher.update(b"abc");
        assert_eq!(
            hasher
                .finalize()
                .as_slice()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn kat_wrap_known_vectors() {
        // KAT1: payload = 00..FF, соль 00..07.
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7];
        let payload: Vec<u8> = (0..=255u8).collect();
        let mut out = vec![0u8; payload.len() + SALT_LEN];
        let n = wrap_with_salt(b"test-password-1234", &salt, &payload, &mut out).unwrap();
        assert_eq!(n, out.len());
        let expected = unhex(concat!(
            "0001020304050607",
            "8165bec091e3ff77",
            "f095a387cd1f09be",
            "7d56dbb7d9003348",
            "0272bf84310f40c8",
            "a1459ee0b1c3df57",
            "d0b583a7ed3f299e",
            "5d76fb97f9201368",
            "22529fa4112f60e8",
            "c125fe80d1a3bf37",
            "b0d5e3c78d5f49fe",
            "3d169bf799407308",
            "4232ffc4714f0088",
            "e105dea0f1839f17",
            "90f5c3e7ad7f69de",
            "1d36bbd7b9605328",
            "6212dfe4516f20a8",
            "01e53e4011637ff7",
            "701523074d9f893e",
            "fdd65b375980b3c8",
            "82f23f04b18fc048",
            "21c51e6031435fd7",
            "503503276dbfa91e",
            "ddf67b1779a093e8",
            "a2d21f2491afe068",
            "41a57e0051233fb7",
            "305563470ddfc97e",
            "bd961b7719c0f388",
            "c2b27f44f1cf8008",
            "61855e2071031f97",
            "107543672dffe95e",
            "9db63b5739e0d3a8",
            "e2925f64d1efa028",
        ));
        assert_eq!(out, expected, "KAT1 wrap расхождение");

        // KAT2: PSK "abcd" (граница), соль FF*8, payload "A"*13.
        let salt2 = [0xffu8; 8];
        let mut out2 = vec![0u8; 13 + SALT_LEN];
        wrap_with_salt(b"abcd", &salt2, b"AAAAAAAAAAAAA", &mut out2).unwrap();
        assert_eq!(
            out2.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            concat!("ffffffffffffffff", "9d3f2642e0d296c57df3d366e3"),
            "KAT2 wrap расхождение"
        );

        // KAT3: пустой payload — на wire только соль.
        let mut out3 = vec![0u8; SALT_LEN];
        let n3 = wrap_with_salt(b"pw", &salt, b"", &mut out3).unwrap();
        assert_eq!(n3, SALT_LEN);
        assert_eq!(&out3[..], &salt[..]);
    }

    #[test]
    fn kat_unwrap_known_vectors() {
        // Reverse KAT1: wire → payload 00..FF.
        let wire = unhex(concat!(
            "0001020304050607",
            "8165bec091e3ff77",
            "f095a387cd1f09be",
            "7d56dbb7d9003348",
            "0272bf84310f40c8",
            "a1459ee0b1c3df57",
            "d0b583a7ed3f299e",
            "5d76fb97f9201368",
            "22529fa4112f60e8",
            "c125fe80d1a3bf37",
            "b0d5e3c78d5f49fe",
            "3d169bf799407308",
            "4232ffc4714f0088",
            "e105dea0f1839f17",
            "90f5c3e7ad7f69de",
            "1d36bbd7b9605328",
            "6212dfe4516f20a8",
            "01e53e4011637ff7",
            "701523074d9f893e",
            "fdd65b375980b3c8",
            "82f23f04b18fc048",
            "21c51e6031435fd7",
            "503503276dbfa91e",
            "ddf67b1779a093e8",
            "a2d21f2491afe068",
            "41a57e0051233fb7",
            "305563470ddfc97e",
            "bd961b7719c0f388",
            "c2b27f44f1cf8008",
            "61855e2071031f97",
            "107543672dffe95e",
            "9db63b5739e0d3a8",
            "e2925f64d1efa028",
        ));
        let mut out = vec![0u8; wire.len() - SALT_LEN];
        let n = unwrap(b"test-password-1234", &wire, &mut out).unwrap();
        assert_eq!(n, 256);
        assert_eq!(out, (0..=255u8).collect::<Vec<u8>>());
    }

    #[test]
    fn roundtrip_random_lengths() {
        let mut rng = LcgRng(0xabcd_1234_5678_9ef0);
        let password = b"roundtrip-password";
        for len in [0usize, 1, 7, 8, 9, 63, 64, 512, 1472, 2040] {
            let payload: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8)
                .collect();
            let mut wire = vec![0u8; len + SALT_LEN];
            let n = wrap(password, &payload, &mut rng, &mut wire).unwrap();
            assert_eq!(n, len + SALT_LEN);
            let mut plain = vec![0u8; len + SALT_LEN];
            if len == 0 {
                // Оффициал: wire = голый salt (8 байт) → Deobfuscate
                // дропает (≤ SALT_LEN → 0). Нулевой payload не roundtrip'ится.
                assert!(unwrap(password, &wire[..n], &mut plain).is_none());
                continue;
            }
            let m = unwrap(password, &wire[..n], &mut plain).unwrap();
            assert_eq!(m, len);
            assert_eq!(
                &plain[..m],
                &payload[..],
                "roundtrip расхождение на длине {len}"
            );
        }
    }

    #[test]
    fn short_wire_dropped() {
        // Оффициал: wire ≤ 8 байт → дроп (Deobfuscate возвращает 0).
        let mut out = [0u8; 64];
        for len in 0..=SALT_LEN {
            let wire = vec![0xa5u8; len];
            assert!(
                unwrap(b"password", &wire, &mut out).is_none(),
                "wire длины {len} должен дропаться"
            );
        }
    }

    #[test]
    fn out_too_small_is_none() {
        let salt = [7u8; 8];
        let mut tiny = [0u8; SALT_LEN + 3];
        assert!(wrap_with_salt(b"password", &salt, &[1, 2, 3, 4], &mut tiny).is_none());
        // Ровно впритык — ок.
        let mut exact = [0u8; SALT_LEN + 4];
        assert!(wrap_with_salt(b"password", &salt, &[1, 2, 3, 4], &mut exact).is_some());
    }

    #[test]
    fn psk_validation_boundary() {
        // Оффициальный smPSKMinLen = 4: < 4 — ошибка, = 4 — ок.
        assert!(validate_psk(b"abc").is_err());
        assert!(validate_psk(b"").is_err());
        assert!(validate_psk(b"abcd").is_ok());
        // Ошибка не содержит секрет.
        let err = validate_psk(b"abc").unwrap_err();
        assert!(!err.to_string().contains("abc"));
    }

    #[test]
    fn wrap_uses_rng_salt_deterministically() {
        // Один и тот же seed → один и тот же wire (детерминизм для тестов).
        let payload = b"det";
        let mut rng1 = LcgRng(42);
        let mut rng2 = LcgRng(42);
        let mut w1 = vec![0u8; 3 + SALT_LEN];
        let mut w2 = vec![0u8; 3 + SALT_LEN];
        wrap(b"pw-pw", payload, &mut rng1, &mut w1).unwrap();
        wrap(b"pw-pw", payload, &mut rng2, &mut w2).unwrap();
        assert_eq!(w1, w2);
        // Разные секции — разные соли (проверка различия при разных seed).
        let mut rng3 = LcgRng(43);
        let mut w3 = vec![0u8; 3 + SALT_LEN];
        wrap(b"pw-pw", payload, &mut rng3, &mut w3).unwrap();
        assert_ne!(w1[..SALT_LEN], w3[..SALT_LEN]);
    }

    /// Сбой Rng при генерации соли → wrap возвращает None (не паникует,
    /// не выпускает пакет без соли).
    #[test]
    fn wrap_rng_failure_is_none() {
        let mut rng = crate::test_harness::FailRng;
        let mut out = vec![0u8; 16 + SALT_LEN];
        assert!(wrap(b"password", &[0u8; 16], &mut rng, &mut out).is_none());
    }

    /// unwrap: выходной буфер мал под payload (wire > SALT_LEN, но
    /// out.len() < out_len, где out_len = payload = wire - SALT_LEN) → None
    /// (дроп, не паника, не частичная запись).
    #[test]
    fn unwrap_out_too_small_is_none() {
        let salt = [3u8; SALT_LEN];
        let payload = [7u8; 12];
        let mut wire = vec![0u8; payload.len() + SALT_LEN];
        wrap_with_salt(b"password", &salt, &payload, &mut wire).unwrap();
        // out ровно на 1 байт меньше необходимого (out_len = 12).
        let mut out = vec![0u8; payload.len() - 1];
        assert!(unwrap(b"password", &wire, &mut out).is_none());
        // Ровно впритык — ок.
        let mut exact = vec![0u8; payload.len()];
        assert_eq!(
            unwrap(b"password", &wire, &mut exact).unwrap(),
            payload.len()
        );
        assert_eq!(exact, payload);
        // out больше необходимого — лишний хвост не читается.
        let mut roomy = vec![0xff; payload.len() + 8];
        assert_eq!(
            unwrap(b"password", &wire, &mut roomy).unwrap(),
            payload.len()
        );
        assert_eq!(&roomy[..payload.len()], &payload[..]);
        // Хвост нетронут (заполнен 0xff до вызова).
        assert!(roomy[payload.len()..].iter().all(|&b| b == 0xff));
        // wire ≤ SALT_LEN → дроп: короче соли и ровно соль (out_len=0).
        let mut sink = [0u8; 16];
        assert!(unwrap(b"password", &[1, 2, 3], &mut sink).is_none());
        assert!(unwrap(b"password", &[9u8; SALT_LEN], &mut sink).is_none());
    }

    /// Ключ зависит от СОЛИ и пароля одновременно (инъективность на малых
    /// входах): разные соли/пароли → разные ключи.
    #[test]
    fn key_depends_on_password_and_salt() {
        let salt_a = [0u8; SALT_LEN];
        let salt_b = [1u8; SALT_LEN];
        assert_ne!(key(b"pw", &salt_a), key(b"pw", &salt_b));
        assert_ne!(key(b"pw", &salt_a), key(b"pw2", &salt_a));
        // Пустой пароль валидируется отдельно (validate_psk); сама функция
        // ключа тотальна.
        let k_empty = key(b"", &salt_a);
        assert_eq!(k_empty.len(), KEY_LEN);
    }
}
