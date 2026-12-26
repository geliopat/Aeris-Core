//! Стрим-слой: паритет mihomo `shadowstream` @ `af0c8cd6`
//! (`cipher.go` + `chacha20.go` + `stream.go` + `method.go`
//! sing-shadowsocks2 v0.2.8 — прочитаны полностью построчно 26.12).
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
//! # Реестр T2 (полный — sing-shadowsocks2 shadowstream.MethodList
//! # ≡ mihomo streamList, 10 методов; +1 расширение владельца :5517)
//!
//! * `AES-{128,192,256}-CTR` — IV = 16: `ctr::Ctr128BE` (полный
//!   128-битный BE-инкремент — паритет Go `cipher.NewCTR`).
//! * `AES-{128,192,256}-CFB` — IV = 16: [`crate::cfb::Cfb128`]
//!   (чистая комната, паритет `cipher.NewCFBEncrypter`/`Decrypter`).
//! * `RC4-MD5` — IV = 16, ключ = MD5(KDF-ключ ‖ IV) (паритет
//!   sing-shadowsocks2 `rc4-md5` + mihomo `rc4Md5Key.Encrypter`).
//! * `RC4` (расширение — формулировка решения владельца :5517
//!   «rc4-md5/rc4»; в реестрах обоих Go-оракулов НЕТ — D-36
//!   фиксация): IV = 16, ключ = KDF-ключ напрямую; примитив —
//!   [`crate::rc4::Rc4`] (чистая комната, паритет Go `crypto/rc4`).
//! * `CHACHA20-IETF` — IV = 12: `chacha20::ChaCha20` (паритет
//!   `chacha.NewChaCha20IETFIgnoreCounterOverflow`).
//! * `CHACHA20` (оригинальный djb) — IV = 8:
//!   `chacha20::ChaCha20Legacy` (паритет-анализ A2 :5514+: слова
//!   12-13 форка = 64-битный счётчик, слова 14-15 = соль; RC:
//!   слово 12 = 32-битный счётчик, слово 13 = 0, 14-15 = соль —
//!   байт-идентично пока счётчик < 2^32 = 256 GiB/направление;
//!   за границей — документированное расхождение, недостижимо на
//!   практических SS-потоках).
//! * `XCHACHA20` — IV = 24: `chacha20::XChaCha20` (HChaCha20
//!   идентичен форку — векторы draft-arciszewski-xchacha-03
//!   §2.2.1; та же схема счётчика/соли, что CHACHA20-оригинал).
//!
//! # Направление (CFB)
//!
//! CFB асимметричен (источник обратной связи: шифротекст — но это
//! РАЗНЫЕ байты для шифрования/дешифрования): [`Direction::Encrypt`]
//! для write-направления, [`Direction::Decrypt`] для read
//! (паритет `Encrypter`/`Decrypter` интерфейса mihomo `shadowstream.
//! Cipher`). CTR/ChaCha/RC4 — XOR симметричен (направление не
//! влияет).
//!
//! # Отложенные семейства (T3 — решение владельца :5519-5522)
//!
//! mihomo-only экзотика ×17 (chacha8/xchacha8/rabbit/ccm/siv/
//! aegis/aez/deoxys/lea/ascon) — [`crate::Error::CipherNotSupported`]
//! fail-closed (задокументированное расхождение).

use aes::{Aes128, Aes192, Aes256};
use chacha20::{ChaCha20, ChaCha20Legacy, XChaCha20};
use cipher::{KeyInit as _, KeyIvInit as _, StreamCipher as _};
use ctr::Ctr128BE;

use crate::cfb::{Cfb128, CfbDirection};
use crate::rc4::Rc4;
use crate::{Error, StreamMethod};

/// Направление стрим-операции (знаково только для CFB; CTR/ChaCha/
/// RC4 — XOR симметричен).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Write-направление (паритет `Cipher.Encrypter`).
    Encrypt,
    /// Read-направление (паритет `Cipher.Decrypter`).
    Decrypt,
}

/// Стрим-шифр направления (keystream-состояние — stateful между
/// вызовами, паритет Go `cipher.Stream`).
pub(crate) enum StreamBox {
    Aes128Ctr(Ctr128BE<Aes128>),
    Aes192Ctr(Ctr128BE<Aes192>),
    Aes256Ctr(Ctr128BE<Aes256>),
    Aes128Cfb(Cfb128<Aes128>),
    Aes192Cfb(Cfb128<Aes192>),
    Aes256Cfb(Cfb128<Aes256>),
    Rc4Md5(Rc4),
    Rc4(Rc4),
    ChaCha20Ietf(ChaCha20),
    ChaCha20Legacy(ChaCha20Legacy),
    XChaCha20Stream(XChaCha20),
}

impl std::fmt::Debug for StreamBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ключи/IV не surface'ятся (секретный материал — §2).
        match self {
            Self::Aes128Ctr(_) => f.write_str("StreamBox(Aes128Ctr)"),
            Self::Aes192Ctr(_) => f.write_str("StreamBox(Aes192Ctr)"),
            Self::Aes256Ctr(_) => f.write_str("StreamBox(Aes256Ctr)"),
            Self::Aes128Cfb(_) => f.write_str("StreamBox(Aes128Cfb)"),
            Self::Aes192Cfb(_) => f.write_str("StreamBox(Aes192Cfb)"),
            Self::Aes256Cfb(_) => f.write_str("StreamBox(Aes256Cfb)"),
            Self::Rc4Md5(_) => f.write_str("StreamBox(Rc4Md5)"),
            Self::Rc4(_) => f.write_str("StreamBox(Rc4)"),
            Self::ChaCha20Ietf(_) => f.write_str("StreamBox(ChaCha20Ietf)"),
            Self::ChaCha20Legacy(_) => f.write_str("StreamBox(ChaCha20Legacy)"),
            Self::XChaCha20Stream(_) => f.write_str("StreamBox(XChaCha20Stream)"),
        }
    }
}

impl StreamBox {
    /// Построить из ключа (KDF-результат) и IV размера семейства.
    /// `direction` —знаков только для CFB (источник обратной
    /// связи); прочие семейства XOR-симметричны.
    pub(crate) fn new(
        method: StreamMethod,
        key: &[u8],
        iv: &[u8],
        direction: Direction,
    ) -> Result<Self, Error> {
        let expected = method.key_size();
        let key_size_err = || Error::KeySize {
            expected,
            got: key.len(),
        };
        let cfb_dir = match direction {
            Direction::Encrypt => CfbDirection::Encrypt,
            Direction::Decrypt => CfbDirection::Decrypt,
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
            StreamMethod::Aes128Cfb => Self::Aes128Cfb(Cfb128::new(
                Aes128::new_from_slice(key).map_err(|_| key_size_err())?,
                iv,
                cfb_dir,
            )?),
            StreamMethod::Aes192Cfb => Self::Aes192Cfb(Cfb128::new(
                Aes192::new_from_slice(key).map_err(|_| key_size_err())?,
                iv,
                cfb_dir,
            )?),
            StreamMethod::Aes256Cfb => Self::Aes256Cfb(Cfb128::new(
                Aes256::new_from_slice(key).map_err(|_| key_size_err())?,
                iv,
                cfb_dir,
            )?),
            StreamMethod::Rc4Md5 => {
                // Паритет sing-shadowsocks2 rc4-md5 / mihomo
                // rc4Md5Key: RC4-ключ = MD5(KDF-ключ ‖ IV).
                let mut h = md5::Context::new();
                h.consume(key);
                h.consume(iv);
                let rc4_key = h.compute();
                Self::Rc4Md5(Rc4::new(&rc4_key.0)?)
            }
            StreamMethod::Rc4 => {
                // Расширение владельца :5517 (вне реестров Go-оракулов
                // — D-36 фиксация): RC4-ключ = KDF-ключ напрямую.
                Self::Rc4(Rc4::new(key)?)
            }
            StreamMethod::ChaCha20Ietf => {
                Self::ChaCha20Ietf(ChaCha20::new_from_slices(key, iv).map_err(|_| key_size_err())?)
            }
            StreamMethod::ChaCha20Legacy => Self::ChaCha20Legacy(
                ChaCha20Legacy::new_from_slices(key, iv).map_err(|_| key_size_err())?,
            ),
            StreamMethod::XChaCha20Stream => Self::XChaCha20Stream(
                XChaCha20::new_from_slices(key, iv).map_err(|_| key_size_err())?,
            ),
        })
    }

    /// XOR на месте (паритет `XORKeyStream` — шифр симметричен).
    pub(crate) fn xor(&mut self, buf: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(buf),
            Self::Aes192Ctr(c) => c.apply_keystream(buf),
            Self::Aes256Ctr(c) => c.apply_keystream(buf),
            Self::Aes128Cfb(c) => c.xor(buf),
            Self::Aes192Cfb(c) => c.xor(buf),
            Self::Aes256Cfb(c) => c.xor(buf),
            Self::Rc4Md5(c) => c.xor(buf),
            Self::Rc4(c) => c.xor(buf),
            Self::ChaCha20Ietf(c) => c.apply_keystream(buf),
            Self::ChaCha20Legacy(c) => c.apply_keystream(buf),
            Self::XChaCha20Stream(c) => c.apply_keystream(buf),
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
        let mut stream = StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv, Direction::Encrypt)
            .expect("AES-128-CTR");
        let mut data = (0..32u8).collect::<Vec<u8>>();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "fcc8af01f981871a6d23cfc095e145bbb9fccc46fc7e8a26ca2069dcba86875d"
        );

        // AES-256-CTR: пароль "ctr256" → ключ 732b650b..., IV = 5A×16.
        let key = unhex("732b650b49a9960a1531bbff61bf6eddeb57952cd8f3fc60223ba0b26f0f01df");
        let iv = vec![0x5Au8; 16];
        let mut stream = StreamBox::new(StreamMethod::Aes256Ctr, &key, &iv, Direction::Encrypt)
            .expect("AES-256-CTR");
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

        let mut split =
            StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv, Direction::Encrypt).expect("ctr");
        let mut a = plaintext[..10].to_vec();
        let mut b = plaintext[10..].to_vec();
        split.xor(&mut a);
        split.xor(&mut b);
        let mut from_split = a;
        from_split.extend_from_slice(&b);

        let mut whole =
            StreamBox::new(StreamMethod::Aes128Ctr, &key, &iv, Direction::Encrypt).expect("ctr");
        let mut combined = plaintext.to_vec();
        whole.xor(&mut combined);

        assert_eq!(from_split, combined);
    }

    /// Symmetric XOR: decrypt(encrypt(pt)) == pt — ВСЕ семейства T1+T2
    /// (реестр полон: 10 Go-оракуль + RC4-расширение).
    #[test]
    fn xor_roundtrip_all_methods() {
        for method in [
            StreamMethod::Aes128Ctr,
            StreamMethod::Aes192Ctr,
            StreamMethod::Aes256Ctr,
            StreamMethod::Aes128Cfb,
            StreamMethod::Aes192Cfb,
            StreamMethod::Aes256Cfb,
            StreamMethod::Rc4Md5,
            StreamMethod::Rc4,
            StreamMethod::ChaCha20Ietf,
            StreamMethod::ChaCha20Legacy,
            StreamMethod::XChaCha20Stream,
        ] {
            let key = vec![0x42u8; method.key_size()];
            let iv = vec![0x24u8; method.iv_size()];
            let plaintext = b"classic shadowsocks stream parity!!";
            let mut enc = StreamBox::new(method, &key, &iv, Direction::Encrypt).expect("enc");
            let mut ct = plaintext.to_vec();
            enc.xor(&mut ct);
            let mut dec = StreamBox::new(method, &key, &iv, Direction::Decrypt).expect("dec");
            dec.xor(&mut ct);
            assert_eq!(&ct, plaintext, "метод {method:?}");
        }
    }

    /// IV-размеры паритета (sing-shadowsocks2 shadowstream saltLength
    /// ≡ mihomo Cipher.IVSize): CTR/CFB/RC4* = 16, CHACHA20-IETF = 12,
    /// CHACHA20-orig = 8, XCHACHA20 = 24.
    #[test]
    fn iv_sizes_parity() {
        assert_eq!(StreamMethod::Aes128Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::Aes192Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::Aes256Ctr.iv_size(), 16);
        assert_eq!(StreamMethod::Aes128Cfb.iv_size(), 16);
        assert_eq!(StreamMethod::Aes192Cfb.iv_size(), 16);
        assert_eq!(StreamMethod::Aes256Cfb.iv_size(), 16);
        assert_eq!(StreamMethod::Rc4Md5.iv_size(), 16);
        assert_eq!(StreamMethod::Rc4.iv_size(), 16);
        assert_eq!(StreamMethod::ChaCha20Ietf.iv_size(), 12);
        assert_eq!(StreamMethod::ChaCha20Legacy.iv_size(), 8);
        assert_eq!(StreamMethod::XChaCha20Stream.iv_size(), 24);
    }

    /// Неверная длина ключа → KeySize (defense in depth).
    #[test]
    fn key_size_error() {
        let err = StreamBox::new(
            StreamMethod::Aes128Ctr,
            &[0u8; 24],
            &[0u8; 16],
            Direction::Encrypt,
        )
        .unwrap_err();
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

    /// A2 T2: независимые векторы CFB (двойной оркл 26.12: Go stdlib
    /// `cipher.NewCFBEncrypter` ≡ ручной Python CFB128-цикл поверх
    /// AES-ECB; журнал A2): ключ = KDF("cfb-pw", 16), IV = 0xA5×16.
    #[test]
    fn independent_cfb_vectors() {
        // AES-128-CFB: KDF("cfb-pw", 16), IV = 0xA5×16.
        let key = unhex("aa5ee6da0a48ee129085b7a21f71cc90");
        let iv = vec![0xA5u8; 16];
        let mut stream =
            StreamBox::new(StreamMethod::Aes128Cfb, &key, &iv, Direction::Encrypt).expect("enc");
        let mut data = b"aeris cfb oracle vector 26.12!!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "eff9e21bb2a503f852b1fd948d6d60307b077671a041b213bf106a50954af6"
        );
    }

    /// A2 T2: независимые векторы RC4-MD5 (двойной оркл 26.12:
    /// Go stdlib crypto/rc4 + crypto/md5 ≡ ручной Python KSA/PRGA +
    /// MD5(KDF‖IV); журнал A2): ключ = KDF("rc4md5-pw", 16),
    /// IV = 0x3C×16.
    #[test]
    fn independent_rc4_md5_vectors() {
        let key = unhex("8b2e0c8b4d0063e01bd7c06ad8fe9a05");
        let iv = vec![0x3Cu8; 16];
        let mut stream =
            StreamBox::new(StreamMethod::Rc4Md5, &key, &iv, Direction::Encrypt).expect("enc");
        let mut data = b"aeris rc4-md5 oracle vector 26.12!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "95fede03ef1cfe93bc4be73544c78eea42cc74070335a5036c5cabfce3b43b58f41e"
        );
    }

    /// A2 T2: независимые векторы CHACHA20-оригинал (двойной оркл
    /// 26.12: форк metacubex/chacha v0.1.5 (реальный wire-референс
    /// sing-shadowsocks2/mihomo) ≡ ручной Python-кern с раскладкой
    /// форка (слова 12-13 = 64-бит LE счётчик, 14-15 = соль);
    /// журнал A2): ключ = KDF("chacha-legacy-pw", 32), IV = 0x7B×8.
    #[test]
    fn independent_chacha20_legacy_vectors() {
        let key = unhex("47d04cdee59f30077635744354d7ef9e67f3dd47895cb44dc3a08421d1801b5d");
        let iv = vec![0x7Bu8; 8];
        let mut stream =
            StreamBox::new(StreamMethod::ChaCha20Legacy, &key, &iv, Direction::Encrypt)
                .expect("enc");
        let mut data = b"aeris chacha20 legacy vector 26.12!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "a5f288d3d27c6fd1983817f851fb750aa34b6165f5513dd18bcbfbf62b2419f0b6e40f"
        );
    }

    /// A2 T2: независимые векторы XCHACHA20-потока (двойной оркл
    /// 26.12: форк metacubex/chacha ≡ ручной Python HChaCha20 +
    /// ядро; журнал A2): ключ = KDF("xchacha-stream-pw", 32),
    /// IV = 0x9D×24.
    #[test]
    fn independent_xchacha20_stream_vectors() {
        let key = unhex("2075f92b34eef546e1c40c93ce23c584e2a10ab66481234d8fcbbddf8ed2da4d");
        let iv = vec![0x9Du8; 24];
        let mut stream =
            StreamBox::new(StreamMethod::XChaCha20Stream, &key, &iv, Direction::Encrypt)
                .expect("enc");
        let mut data = b"aeris xchacha20 stream vector 26.12".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "0c0e2c2cb03bb075b026036107dff95a92c8f7660a641c51a9d31d3cb713f119c59cc3"
        );
    }
}
