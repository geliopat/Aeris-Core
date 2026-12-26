//! Стрим-слой: паритет mihomo `shadowstream` @ `af0c8cd6`
//! (`cipher.go` + `chacha20.go` + `stream.go`, прочитаны полностью
//! построчно 26.12).
//!
//! # Wire-фрейминг (паритет `stream.go` Conn)
//!
//! * Запись: IV первого write-направления (случайный, [`crate::Rng`])
//!   → IV на wire ПЕРВЫМ → чистый XOR-поток (паритет `initWriter` /
//!   `Writer.Write`).
//! * Чтение: IV читается с wire ПЕРВЫМ → XOR-поток (паритет
//!   `initReader` / `Reader.Read`).
//! * Буферизация 2048 (`bufSize`) — НЕ wire-значима (XOR-поток
//!   позиционно детерминирован); наш XOR — по всему буферу за раз.
//!
//! # Примитивы (текущий граф — DEPENDENCY-POLICY)
//!
//! * AES-CTR ×3 — `ctr::Ctr128BE` (полный 128-битный BE-инкремент —
//!   паритет Go `cipher.NewCTR`).
//! * CHACHA20-IETF — `chacha20::ChaCha20` (12-байтный IETF-nonce —
//!   паритет `chacha.NewChaCha20IETFIgnoreCounterOverflow`).
//!   Отличие (задокументировано): RustCrypto использует 32-битный
//!   счётчик (лимит 256 GiB на направление); Go-форк игнорирует
//!   переполнение — на практических потоках недостижимо.
//!
//! # Отложенные семейства (очередь A2; [`crate::Error::CipherNotSupported`])
//!
//! AES-CFB ×3 (`cfb-mode`), RC4-MD5 (`rc4`), CHACHA20 оригинальный
//! 8-байтный nonce (`ChaCha20Legacy` — 32-битный счётчик внутри,
//! 64-битный в Go — НЕ паритет), XCHACHA20 (`xsalsa`).

use aes::{Aes128, Aes192, Aes256};
use chacha20::ChaCha20;
use cipher::{KeyIvInit as _, StreamCipher as _};
use ctr::Ctr128BE;

use crate::{Error, StreamMethod};

/// Стрим-шифр направления (keystream-состояние — stateful между
/// вызовами, паритет Go `cipher.Stream`).
pub(crate) enum StreamBox {
    Aes128Ctr(Ctr128BE<Aes128>),
    Aes192Ctr(Ctr128BE<Aes192>),
    Aes256Ctr(Ctr128BE<Aes256>),
    ChaCha20Ietf(ChaCha20),
}

impl std::fmt::Debug for StreamBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ключи/IV не surface'ятся (секретный материал — §2).
        match self {
            Self::Aes128Ctr(_) => f.write_str("StreamBox(Aes128Ctr)"),
            Self::Aes192Ctr(_) => f.write_str("StreamBox(Aes192Ctr)"),
            Self::Aes256Ctr(_) => f.write_str("StreamBox(Aes256Ctr)"),
            Self::ChaCha20Ietf(_) => f.write_str("StreamBox(ChaCha20Ietf)"),
        }
    }
}

impl StreamBox {
    /// Построить из ключа (KDF-результат) и IV размера семейства.
    pub(crate) fn new(method: StreamMethod, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        let expected = method.key_size();
        let key_size_err = || Error::KeySize {
            expected,
            got: key.len(),
        };
        Ok(match method {
            StreamMethod::Aes128Ctr => Self::Aes128Ctr(
                Ctr128BE::<Aes128>::new_from_slices(key, iv).map_err(|_| key_size_err())?,
            ),
            StreamMethod::Aes192Ctr => Self::Aes192Ctr(
                Ctr128BE::<Aes192>::new_from_slices(key, iv).map_err(|_| key_size_err())?,
            ),
            StreamMethod::Aes256Ctr => Self::Aes256Ctr(
                Ctr128BE::<Aes256>::new_from_slices(key, iv).map_err(|_| key_size_err())?,
            ),
            StreamMethod::ChaCha20Ietf => {
                Self::ChaCha20Ietf(ChaCha20::new_from_slices(key, iv).map_err(|_| key_size_err())?)
            }
        })
    }

    /// XOR на месте (паритет `XORKeyStream` — шифр симметричен).
    pub(crate) fn xor(&mut self, buf: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(buf),
            Self::Aes192Ctr(c) => c.apply_keystream(buf),
            Self::Aes256Ctr(c) => c.apply_keystream(buf),
            Self::ChaCha20Ietf(c) => c.apply_keystream(buf),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// НЕЗАВИСИМЫЕ wire-векторы AES-CTR (Python `cryptography` 51.0.1
    /// MODE_CTR — полный 16-байтный BE-инкремент, паритет Go
    /// `cipher.NewCTR`; сгенерированы 26.12): ключ = KDF-результат.
    #[test]
    fn independent_ctr_vectors() {
        // AES-128-CTR: пароль "ctr-pw" → ключ 654d6f0d..., IV = AA×16.
        let key = unhex("654d6f0dafb4c87ee7a009d84ed9e67e");
        let iv = vec![0xAAu8; 16];
        let mut stream = StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv).expect("AES-128-CTR");
        let mut data = (0..32u8).collect::<Vec<u8>>();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "fcc8af01f981871a6d23cfc095e145bbb9fccc46fc7e8a26ca2069dcba86875d"
        );

        // AES-256-CTR: пароль "ctr256" → ключ 732b650b..., IV = 5A×16.
        let key = unhex("732b650b49a9960a1531bbff61bf6eddeb57952cd8f3fc60223ba0b26f0f01df");
        let iv = vec![0x5Au8; 16];
        let mut stream = StreamBox::new(StreamMethod::Aes256Ctr, &key, &iv).expect("AES-256-CTR");
        let mut data = b"aeris classic ss stream layer parity check!!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "2c6b9939a47d7b577c63f61029d50da7c3c9e5701eddf3e289aec9b88d60ff3645d69ae935d1191eb52c657f"
        );
    }

    /// Keystream позиционно детерминирован: два XOR-вызова (10+10) =
    /// один вызов (20) — паритет побайтового XOR-потока (фрагментация
    /// буфера 2048 у Go не wire-значима).
    #[test]
    fn keystream_position_deterministic() {
        let key = [0x77u8; 16];
        let iv = [0x9Au8; 16];
        let plaintext = b"aeris vmess legacy body payload!!";

        let mut split = StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv).expect("ctr");
        let mut a = plaintext[..10].to_vec();
        let mut b = plaintext[10..].to_vec();
        split.xor(&mut a);
        split.xor(&mut b);
        let mut from_split = a;
        from_split.extend_from_slice(&b);

        let mut whole = StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv).expect("ctr");
        let mut combined = plaintext.to_vec();
        whole.xor(&mut combined);

        assert_eq!(from_split, combined);
    }

    /// Symmetric XOR: decrypt(encrypt(pt)) == pt — все семейства
    /// текущего графа.
    #[test]
    fn xor_roundtrip_all_methods() {
        for method in [
            StreamMethod::Aes128Ctr,
            StreamMethod::Aes192Ctr,
            StreamMethod::Aes256Ctr,
            StreamMethod::ChaCha20Ietf,
        ] {
            let key = vec![0x42u8; method.key_size()];
            let iv = vec![0x24u8; method.iv_size()];
            let plaintext = b"classic shadowsocks stream parity!!";
            let mut enc = StreamBox::new(method, &key, &iv).expect("enc");
            let mut ct = plaintext.to_vec();
            enc.xor(&mut ct);
            let mut dec = StreamBox::new(method, &key, &iv).expect("dec");
            dec.xor(&mut ct);
            assert_eq!(&ct, plaintext, "метод {method:?}");
        }
    }

    /// IV-размеры паритета: CTR = 16 (BlockSize), CHACHA20-IETF = 12
    /// (chacha.INonceSize).
    #[test]
    fn iv_sizes_parity() {
        assert_eq!(StreamMethod::Aes128Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::Aes192Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::Aes256Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::ChaCha20Ietf.iv_size(), 12);
    }

    /// Неверная длина ключа → KeySize (defense in depth).
    #[test]
    fn key_size_error() {
        let err = StreamBox::new(StreamMethod::Aes128Ctr, &[0u8; 24], &[0u8; 16]).unwrap_err();
        assert!(
            matches!(
                err,
                Error::KeySize {
                    expected: 16,
                    got: 24
                }
            ),
            "{err}"
        );
    }
}
