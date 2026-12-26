//! HKDF-SHA1 (RFC 5869) через `aws-lc-rs` (D-30: в графе; отдельный
//! `sha1`/`hkdf` узел НЕ добавляется — DEPENDENCY-POLICY).
//!
//! Паритет mihomo `shadowaead/cipher.go hkdfSHA1` @ `af0c8cd6`
//! (extract: PRK = HMAC-SHA1(salt, ikm); expand: T(i) = HMAC-SHA1
//! (PRK, T(i-1) ‖ info ‖ i)).

/// HKDF-SHA1: `out_len` байт из `(ikm, salt, info)`.
pub(super) fn hkdf_sha1(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    use aws_lc_rs::hmac;

    // SHA-1 — легаси-выбор классической SS-спеки (паритет mihomo
    // `hkdfSHA1` с `sha1.New`); константа aws-lc-rs помечена
    // legacy-исключением ОСОЗНАННО (не рекомендация — паритет).
    const ALG: hmac::Algorithm = hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;

    // extract: PRK = HMAC(key=salt, msg=ikm)
    let prk_key = hmac::Key::new(ALG, salt);
    let prk = hmac::sign(&prk_key, ikm);

    // expand: T(i) = HMAC(key=PRK, msg=T(i-1) ‖ info ‖ i)
    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(counter);
        let expand_key = hmac::Key::new(ALG, prk.as_ref());
        let done = hmac::sign(&expand_key, &msg);
        t = done.as_ref().to_vec();
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Векторы НЕЗАВИСИМОГО вычисления (Python hmac/hashlib
    /// HKDF-SHA1 поверх KDF-ключей, сгенерированы 26.12): паритет
    /// mihomo `hkdfSHA1(psk, salt, "ss-subkey", KeySize)`.
    #[test]
    fn subkey_vectors_independent() {
        // (password, keysize, salt) → HKDF-SHA1(psk, salt, ss-subkey).
        let psk = kdf("password", 16);
        assert_eq!(
            hex(&hkdf_sha1(
                &psk,
                &(0..16u8).collect::<Vec<u8>>(),
                b"ss-subkey",
                16
            )),
            "ed2a618d9490d1701de885d82aa80616"
        );
        let psk = kdf("password", 32);
        assert_eq!(
            hex(&hkdf_sha1(
                &psk,
                &(0..16u8).collect::<Vec<u8>>(),
                b"ss-subkey",
                32
            )),
            "21b989020f67b371530ef9a3818f30db2dc789e804d948098dc5a91ec6fe382f"
        );
        let psk = kdf("test-password", 32);
        assert_eq!(
            hex(&hkdf_sha1(&psk, &[0u8; 32], b"ss-subkey", 32)),
            "65c500f72a361d478e1274af368d936e18df8861dfc513776be32f893ca10c47"
        );
        let psk = kdf("pw", 32);
        assert_eq!(
            hex(&hkdf_sha1(&psk, &[1u8; 32], b"ss-subkey", 32)),
            "e0ad3523883caadf92fc6cfc8f9419310a07f298694f380ef127600c18128668"
        );
    }

    /// Структурная проверка (RFC 5869 A.1 — только SHA-256; здесь
    /// SHA-1: детерминизм + длины + обе ветви expand).
    #[test]
    fn deterministic_and_lengths() {
        let a = hkdf_sha1(b"ikm", b"salt", b"info", 42);
        let b = hkdf_sha1(b"ikm", b"salt", b"info", 42);
        assert_eq!(a, b);
        assert_eq!(a.len(), 42);
        // L ≤ 20 (один блок) и L > 20 (два блока) — обе ветви.
        assert_eq!(hkdf_sha1(b"i", b"s", b"", 20).len(), 20);
        assert_eq!(hkdf_sha1(b"i", b"s", b"", 21).len(), 21);
    }
}
