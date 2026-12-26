//! AEAD-слой: паритет mihomo `shadowaead` @ `af0c8cd6`
//! (`cipher.go` + `stream.go`, прочитаны полностью построчно 26.12).
//!
//! # Wire-фрейминг (паритет `stream.go`)
//!
//! * Чанк ≤ [`PAYLOAD_SIZE_MASK`] (0x3FFF) = ДВА AEAD-кадра с одним
//!   12-байтным nonce-счётчиком (старт — нули, LE-инкремент с
//!   переносом после каждого seal/open — паритет `increment`):
//!   `Seal(BE16(chunk_len))` (2 + tag на wire) затем `Seal(chunk)`
//!   (len + tag). Байтовый поток идентичен Go (отдельные Write-вызовы
//!   на чанк — не wire-значимы).
//! * Пустая запись — snell-совместимый zero-чанк: `Seal(BE16(0))`,
//!   nonce инкремент (паритет `Writer.Write` ветка `len(p) == 0`).
//! * Чтение: zero-размер → [`Error::ZeroChunk`] (паритет
//!   `ErrZeroChunk`); инкремент nonce выполняется ДО проверки
//!   размера (паритет порядка `Reader.read`).
//!
//! # Примитивы
//!
//! AES-GCM (128/192/256) и ChaCha20-Poly1305 — пины текущего графа
//! воркспейса (DEPENDENCY-POLICY: ноль новых узлов); паттерн
//! `Aead::encrypt/decrypt` + `Payload` — прецедент aeris-vmess
//! crypto.rs.

use aead::generic_array::{GenericArray, typenum::U12};
use aead::{Aead as _, KeyInit as _, Payload};
use aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use chacha20poly1305::ChaCha20Poly1305;

use crate::{AeadMethod, Error};

/// Максимальная длина payload чанка (паритет `payloadSizeMask`).
pub(crate) const PAYLOAD_SIZE_MASK: usize = 0x3FFF;
/// Длина тега AEAD (GCM / ChaCha20-Poly1305 — 16; паритет
/// `Overhead()`).
pub(crate) const TAG_SIZE: usize = 16;
/// Размер nonce (12 — GCM / ChaCha20-Poly1305).
pub(crate) const NONCE_SIZE: usize = 12;
/// Wire-длина кадра длины чанка (2 + тег).
pub(crate) const LEN_FRAME_SIZE: usize = 2 + TAG_SIZE;

/// AEAD-инстанс метода (субключ после HKDF-SHA1).
pub(crate) enum AeadBox {
    Aes128Gcm(Aes128Gcm),
    Aes192Gcm(AesGcm<Aes192, U12>),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl std::fmt::Debug for AeadBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Аутентификаторы не surface'ятся (секретный материал — §2).
        match self {
            Self::Aes128Gcm(_) => f.write_str("AeadBox(Aes128Gcm)"),
            Self::Aes192Gcm(_) => f.write_str("AeadBox(Aes192Gcm)"),
            Self::Aes256Gcm(_) => f.write_str("AeadBox(Aes256Gcm)"),
            Self::ChaCha20Poly1305(_) => f.write_str("AeadBox(ChaCha20Poly1305)"),
        }
    }
}

impl AeadBox {
    /// Построить из субключя (длина = размер ключа семейства —
    /// гарантирован KDF в [`crate::Cipher::pick`]).
    pub(crate) fn new(method: AeadMethod, subkey: &[u8]) -> Result<Self, Error> {
        let expected = method.key_size();
        let key_size_err = || Error::KeySize {
            expected,
            got: subkey.len(),
        };
        Ok(match method {
            AeadMethod::Aes128Gcm => {
                Self::Aes128Gcm(Aes128Gcm::new_from_slice(subkey).map_err(|_| key_size_err())?)
            }
            AeadMethod::Aes192Gcm => Self::Aes192Gcm(
                AesGcm::<Aes192, U12>::new_from_slice(subkey).map_err(|_| key_size_err())?,
            ),
            AeadMethod::Aes256Gcm => {
                Self::Aes256Gcm(Aes256Gcm::new_from_slice(subkey).map_err(|_| key_size_err())?)
            }
            AeadMethod::ChaCha20Poly1305 => Self::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(subkey).map_err(|_| key_size_err())?,
            ),
        })
    }

    /// Seal (`ciphertext ‖ tag`); ошибка шифра →
    /// [`Error::AuthenticationFailed`] (паритет: seal не падает —
    /// но единая маппинг-точка для симметрии с open).
    pub(crate) fn seal(
        &self,
        nonce: &[u8; NONCE_SIZE],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let n = GenericArray::clone_from_slice(nonce);
        let payload = Payload {
            msg: plaintext,
            aad: &[],
        };
        match self {
            Self::Aes128Gcm(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::Aes192Gcm(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::Aes256Gcm(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::ChaCha20Poly1305(c) => c
                .encrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
        }
    }

    /// Open (`ciphertext ‖ tag` → plaintext); провал тега →
    /// [`Error::AuthenticationFailed`] (паритет ошибки Go `Open`).
    pub(crate) fn open(
        &self,
        nonce: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let n = GenericArray::clone_from_slice(nonce);
        let payload = Payload {
            msg: ciphertext,
            aad: &[],
        };
        match self {
            Self::Aes128Gcm(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::Aes192Gcm(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::Aes256Gcm(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
            Self::ChaCha20Poly1305(c) => c
                .decrypt(&n, payload)
                .map_err(|_| Error::AuthenticationFailed),
        }
    }
}

/// Инкремент little-endian счётчика с переносом (паритет `increment`:
/// байт 0 = LSB, wraparound на переполнении).
pub(crate) fn increment(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

/// Запечатать чанк как два кадра (паритет тело `Writer.Write` цикла):
/// `Seal(BE16(len))` + `Seal(chunk)`, nonce инкремент между seal-ами.
pub(crate) fn seal_chunk(
    aead: &AeadBox,
    nonce: &mut [u8; NONCE_SIZE],
    chunk: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    debug_assert!(!chunk.is_empty() && chunk.len() <= PAYLOAD_SIZE_MASK);
    let mut len_plain = [0u8; 2];
    len_plain.copy_from_slice(&(chunk.len() as u16).to_be_bytes());
    let sealed_len = aead.seal(nonce, &len_plain)?;
    increment(nonce);
    let sealed_data = aead.seal(nonce, chunk)?;
    increment(nonce);
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&sealed_data);
    Ok(())
}

/// Пустая запись — snell-совместимый zero-чанк (паритет `Writer.Write`
/// ветка `len(p) == 0`): `Seal(BE16(0))`, nonce инкремент.
pub(crate) fn seal_zero_chunk(
    aead: &AeadBox,
    nonce: &mut [u8; NONCE_SIZE],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let sealed_len = aead.seal(nonce, &[0, 0])?;
    increment(nonce);
    out.extend_from_slice(&sealed_len);
    Ok(())
}

/// Кадр длины чанка → размер payload (паритет `Reader.read` первая
/// половина): open 18-байтного кадра, инкремент nonce ДО проверки
/// размера; размер == 0 → [`Error::ZeroChunk`] (паритет
/// `ErrZeroChunk`); маска 0x3FFF (паритет `& payloadSizeMask`).
pub(crate) fn open_len_frame(
    aead: &AeadBox,
    nonce: &mut [u8; NONCE_SIZE],
    frame: &[u8],
) -> Result<usize, Error> {
    debug_assert_eq!(frame.len(), LEN_FRAME_SIZE);
    let len_plain = aead.open(nonce, frame)?;
    increment(nonce);
    debug_assert_eq!(len_plain.len(), 2);
    let size = (((len_plain[0] as usize) << 8) | (len_plain[1] as usize)) & PAYLOAD_SIZE_MASK;
    if size == 0 {
        return Err(Error::ZeroChunk);
    }
    Ok(size)
}

/// Кадр данных чанка → plaintext (паритет `Reader.read` вторая
/// половина): open + инкремент nonce.
pub(crate) fn open_data_frame(
    aead: &AeadBox,
    nonce: &mut [u8; NONCE_SIZE],
    frame: &[u8],
) -> Result<Vec<u8>, Error> {
    let plaintext = aead.open(nonce, frame)?;
    increment(nonce);
    Ok(plaintext)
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

    /// НЕЗАВИСИМЫЕ wire-векторы (Python `cryptography` 51.0.1
    /// AESGCM/ChaCha20Poly1305 + MD5-KDF + HKDF-SHA1, сгенерированы
    /// 26.12): двойной-seal фрейминг + последовательность nonce +
    /// snell-совместимый empty-кадр.
    ///
    /// V1: AES-128-GCM, пароль "test-password", соль 00..0f →
    /// субключ 780f000955954fb33743812b1002261b.
    /// V2: CHACHA20-POLY1305, пароль "pw", соль 01×32 → субключ
    /// e0ad3523883caadf92fc6cfc8f9419310a07f298694f380ef127600c18128668.
    #[test]
    fn independent_aead_framing_vectors() {
        // --- V1: AES-128-GCM ---
        let aead = AeadBox::new(
            AeadMethod::Aes128Gcm,
            &unhex("780f000955954fb33743812b1002261b"),
        )
        .expect("AEAD");
        let mut nonce = [0u8; NONCE_SIZE];
        let mut out = Vec::new();

        // Чанк 1: "hello" (5).
        seal_chunk(&aead, &mut nonce, b"hello", &mut out).expect("seal 1");
        assert_eq!(
            hex(&out[..LEN_FRAME_SIZE]),
            "e8c5c92bc7672beaf66443ecc6aa8a67c084",
            "кадр длины чанка 1"
        );
        assert_eq!(
            hex(&out[LEN_FRAME_SIZE..]),
            "86b6ae9a8b09e6b5fb9bc3d6100acddfa9a601c7f5",
            "кадр данных чанка 1"
        );
        assert_eq!(
            hex(&nonce),
            "020000000000000000000000",
            "nonce после чанка 1"
        );
        // Open-сторона: те же кадры → plaintext.
        let mut rnonce = [0u8; NONCE_SIZE];
        assert_eq!(
            open_len_frame(&aead, &mut rnonce, &out[..LEN_FRAME_SIZE]).expect("len"),
            5
        );
        assert_eq!(
            open_data_frame(&aead, &mut rnonce, &out[LEN_FRAME_SIZE..]).expect("data"),
            b"hello".to_vec()
        );
        assert_eq!(hex(&rnonce), "020000000000000000000000");

        // Чанк 2: "world" (5) — продолжение той же nonce-цепочки.
        out.clear();
        seal_chunk(&aead, &mut nonce, b"world", &mut out).expect("seal 2");
        assert_eq!(
            hex(&out[..LEN_FRAME_SIZE]),
            "7cba24bd7e3a76692e3b1902e634504fab8c"
        );
        assert_eq!(
            hex(&out[LEN_FRAME_SIZE..]),
            "24b6b834a829b51772f436bf48bbe2d28d340b93ad"
        );
        assert_eq!(
            hex(&nonce),
            "040000000000000000000000",
            "nonce после чанка 2"
        );

        // Пустая запись (nonce-состояние 04..) — snell-кадр.
        out.clear();
        seal_zero_chunk(&aead, &mut nonce, &mut out).expect("zero");
        assert_eq!(out.len(), LEN_FRAME_SIZE);
        assert_eq!(hex(&out), "89df43cf8d8b29a9fa4556d956d2e807cc65");
        assert_eq!(hex(&nonce), "050000000000000000000000");
        // Open-сторона zero-кадра: размер 0 → ZeroChunk (паритет
        // ErrZeroChunk; nonce при этом ИНКРЕМЕНТИРОВАН — паритет
        // порядка Reader.read).
        let mut rnonce = [0u8; NONCE_SIZE];
        rnonce[0] = 4; // состояние после двух чанков
        let err = open_len_frame(
            &aead,
            &mut rnonce,
            &unhex("89df43cf8d8b29a9fa4556d956d2e807cc65"),
        )
        .unwrap_err();
        assert!(matches!(err, Error::ZeroChunk), "{err}");
        assert_eq!(
            hex(&rnonce),
            "050000000000000000000000",
            "nonce инкремент до проверки"
        );

        // --- V2: CHACHA20-POLY1305 ---
        let aead = AeadBox::new(
            AeadMethod::ChaCha20Poly1305,
            &unhex("e0ad3523883caadf92fc6cfc8f9419310a07f298694f380ef127600c18128668"),
        )
        .expect("AEAD");
        let mut nonce = [0u8; NONCE_SIZE];
        let mut out = Vec::new();
        seal_chunk(&aead, &mut nonce, b"aeris", &mut out).expect("seal");
        assert_eq!(
            hex(&out[..LEN_FRAME_SIZE]),
            "ae9f4af60fd6ebf880bdb3002ff531f974af"
        );
        assert_eq!(
            hex(&out[LEN_FRAME_SIZE..]),
            "fff5aa4b7c2e7790236d809ada26aa88d5841c1fd1"
        );
        assert_eq!(hex(&nonce), "020000000000000000000000");
    }

    /// Граница чанка: payload 16384 → два чанка (16383 + 1), четыре
    /// инкремента nonce, оба кадра длины открываются в правильные
    /// размеры (структурная паритет-проверка payloadSizeMask).
    #[test]
    fn chunk_boundary_16383() {
        let aead = AeadBox::new(AeadMethod::Aes256Gcm, &[0x42u8; 32]).expect("AEAD");
        let mut nonce = [0u8; NONCE_SIZE];
        let payload = vec![0xABu8; PAYLOAD_SIZE_MASK + 1];
        let mut out = Vec::new();
        for chunk in payload.chunks(PAYLOAD_SIZE_MASK) {
            seal_chunk(&aead, &mut nonce, chunk, &mut out).expect("seal");
        }
        // 2 кадра: (2+16 + 16383+16) + (2+16 + 1+16).
        assert_eq!(
            out.len(),
            (LEN_FRAME_SIZE + PAYLOAD_SIZE_MASK + TAG_SIZE) + (LEN_FRAME_SIZE + 1 + TAG_SIZE)
        );
        assert_eq!(hex(&nonce), "040000000000000000000000");
        // Open-сторона: размеры чанков 16383 и 1.
        let mut rnonce = [0u8; NONCE_SIZE];
        let len1 = open_len_frame(&aead, &mut rnonce, &out[..LEN_FRAME_SIZE]).expect("len1");
        assert_eq!(len1, PAYLOAD_SIZE_MASK);
        let data1 = open_data_frame(
            &aead,
            &mut rnonce,
            &out[LEN_FRAME_SIZE..LEN_FRAME_SIZE + PAYLOAD_SIZE_MASK + TAG_SIZE],
        )
        .expect("data1");
        assert_eq!(data1.len(), PAYLOAD_SIZE_MASK);
        let rest = &out[LEN_FRAME_SIZE + PAYLOAD_SIZE_MASK + TAG_SIZE..];
        let len2 = open_len_frame(&aead, &mut rnonce, &rest[..LEN_FRAME_SIZE]).expect("len2");
        assert_eq!(len2, 1);
        let data2 = open_data_frame(&aead, &mut rnonce, &rest[LEN_FRAME_SIZE..]).expect("data2");
        assert_eq!(data2, vec![0xABu8]);
    }

    /// Подмена байта кадра → AuthenticationFailed (паритет провала
    /// Go `Open`); неверный субключ → тоже.
    #[test]
    fn tamper_and_wrong_key_fail_closed() {
        let aead = AeadBox::new(AeadMethod::Aes128Gcm, &[0x11u8; 16]).expect("AEAD");
        let mut nonce = [0u8; NONCE_SIZE];
        let mut out = Vec::new();
        seal_chunk(&aead, &mut nonce, b"parity-data", &mut out).expect("seal");

        // Подмена последнего байта тега.
        let mut tampered = out.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let mut rnonce = [0u8; NONCE_SIZE];
        open_len_frame(&aead, &mut rnonce, &tampered[..LEN_FRAME_SIZE]).expect("len ok");
        let err = open_data_frame(&aead, &mut rnonce, &tampered[LEN_FRAME_SIZE..]).unwrap_err();
        assert!(
            matches!(err, Error::AuthenticationFailed),
            "подмена тега: {err}"
        );

        // Неверный субключ.
        let other = AeadBox::new(AeadMethod::Aes128Gcm, &[0x22u8; 16]).expect("AEAD");
        let mut rnonce = [0u8; NONCE_SIZE];
        let err = open_len_frame(&other, &mut rnonce, &out[..LEN_FRAME_SIZE]).unwrap_err();
        assert!(
            matches!(err, Error::AuthenticationFailed),
            "чужой ключ: {err}"
        );
    }

    /// Инкремент nonce: LSB-first с переносом и wraparound (паритет
    /// Go `increment`).
    #[test]
    fn increment_lsb_carry_and_wrap() {
        let mut n = [0u8; 2];
        increment(&mut n);
        assert_eq!(n, [1, 0]);
        n = [0xFF, 0x00];
        increment(&mut n);
        assert_eq!(n, [0x00, 0x01], "перенос");
        n = [0xFF, 0xFF];
        increment(&mut n);
        assert_eq!(n, [0x00, 0x00], "wraparound");
        // Полный 12-байтный nonce: инкремент только байта 0.
        let mut n = [0u8; NONCE_SIZE];
        n[0] = 0xFF;
        increment(&mut n);
        assert_eq!(n[0], 0x00);
        assert_eq!(n[1], 0x01);
    }

    /// Ошибки длины ключа: субключ не семейству → KeySize (defense
    /// in depth — из `Cipher::pick` недостижимо).
    #[test]
    fn key_size_errors() {
        let err = AeadBox::new(AeadMethod::Aes128Gcm, &[0u8; 24]).unwrap_err();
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
        let err = AeadBox::new(AeadMethod::ChaCha20Poly1305, &[0u8; 16]).unwrap_err();
        assert!(
            matches!(
                err,
                Error::KeySize {
                    expected: 32,
                    got: 16
                }
            ),
            "{err}"
        );
    }
}
