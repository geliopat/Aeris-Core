//! CFB128 (полноблочная обратная связь по шифротексту) — чистая
//! комната (D-26): паритет Go `crypto/cipher` `NewCFBEncrypter` /
//! `NewCFBDecrypter` @ GOROOT `src/crypto/cipher/cfb.go` (прочитан
//! полностью построчно 26.12).
//!
//! # Семантика Go-оркла (cfb.go:15-53)
//!
//! Состояние: регистр обратной связи `R[16]` (инициализация — IV),
//! блок клавиатуры `K[16]`, смещение `u`. Цикл:
//!
//! * при `u == 16`: `K = AES(R)`, `u = 0`;
//! * `n = min(len(src), 16 − u)`;
//! * XOR: `dst[i] = src[i] ^ K[u+i]`;
//! * обратная связь (шифротекст) in-place по смещению:
//!   encryption — `R[u+i] = dst[i]`; decryption — `R[u+i] = src[i]`
//!   (копируется ДО модификации dst);
//! * `u += n`; сдвигов регистра НЕТ — частичные блоки дополняют
//!   тот же клавиатурный блок со смещения `u` (каждый `AES(R)`
//!   видит полностью записанный R: записи непрерывны от начала
//!   блока, `u == 16` ⟺ все 16 байт записаны).
//!
//! Шифр симметричен: одна структура, различие — источник
//! обратной связи (шифротекст = dst при encryption, = src при
//! decryption). IV обязан равен BlockSize (16) — Go паникует при
//! иной длине (cfb.go:79-82); здесь fail-closed [`crate::Error`].
//!
//! # Границы (D-26)
//!
//! Крейт `cfb-mode` в графе workspace ОТСУТСТВУЕТ (инвентарь A2
//! :5471-5474) — чистая комната поверх `aes`-блока (пины в графе);
//! новых узлов зависимостей ноль (DEPENDENCY-POLICY).

use cipher::{BlockEncrypt, BlockSizeUser, consts::U16, generic_array::GenericArray};

use crate::Error;

/// CFB128-направление (паритет `decrypt`-флага Go `cfb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CfbDirection {
    /// `NewCFBEncrypter`: обратная связь = шифротекст (dst).
    Encrypt,
    /// `NewCFBDecrypter`: обратная связь = шифротекст (src).
    Decrypt,
}

impl<B> std::fmt::Debug for Cfb128<B>
where
    B: BlockEncrypt + BlockSizeUser<BlockSize = U16>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Регистр/клавиатурный блок — секретный материал (обратная
        // связь = шифротекст потока; §2).
        f.debug_struct("Cfb128")
            .field("direction", &self.direction)
            .field("state", &"<redacted>")
            .finish()
    }
}

/// CFB128 поверх блочного шифра (состояние: R/K/u — паритет Go
/// `cfb`; stateful между вызовами, как `cipher.Stream`).
pub(crate) struct Cfb128<B>
where
    B: BlockEncrypt + BlockSizeUser<BlockSize = U16>,
{
    block: B,
    /// Регистр обратной связи R (инициализация — IV; далее —
    /// шифротекст).
    register: GenericArray<u8, U16>,
    /// Текущий клавиатурный блок K = AES(R).
    keystream: GenericArray<u8, U16>,
    /// Смещение u внутри K (16 = «K протух» — при следующем
    /// XOR-вызове пересчитать K = AES(R)).
    used: usize,
    direction: CfbDirection,
}

impl<B> Cfb128<B>
where
    B: BlockEncrypt + BlockSizeUser<BlockSize = U16>,
{
    /// Новый CFB128: IV длиной ровно 16 (паритет Go-паники при
    /// иной длине — здесь fail-closed ошибка).
    ///
    /// # Errors
    /// [`Error::KeySize`] — IV не 16 байт.
    pub(crate) fn new(block: B, iv: &[u8], direction: CfbDirection) -> Result<Self, Error> {
        if iv.len() != 16 {
            return Err(Error::KeySize {
                expected: 16,
                got: iv.len(),
            });
        }
        let mut register = GenericArray::default();
        register.copy_from_slice(iv);
        Ok(Self {
            block,
            register,
            keystream: GenericArray::default(),
            // Паритет Go newCFB: outUsed = blockSize → первый
            // XOR-вызов пересчитывает K = AES(IV).
            used: 16,
            direction,
        })
    }

    /// XOR на месте (паритет `cfb.XORKeyStream`: цикл по
    /// частичным областям с in-place обратной связью).
    pub(crate) fn xor(&mut self, buf: &mut [u8]) {
        let mut pos = 0usize;
        while pos < buf.len() {
            if self.used == 16 {
                // Паритет Go: x.b.Encrypt(x.out, x.next) — b2b-
                // форма (вход R, выход K) без лишнего копирования.
                self.block
                    .encrypt_block_b2b(&self.register, &mut self.keystream);
                self.used = 0;
            }
            let n = (buf.len() - pos).min(16 - self.used);
            for i in 0..n {
                let src = buf[pos + i];
                let out = src ^ self.keystream[self.used + i];
                match self.direction {
                    CfbDirection::Encrypt => {
                        // Паритет Go encryption: copy(next[u:], dst)
                        // — обратная связь = шифротекст.
                        self.register[self.used + i] = out;
                    }
                    CfbDirection::Decrypt => {
                        // Паритет Go decryption: copy(next[u:], src)
                        // ДО XOR — обратная связь = шифротекст (src).
                        self.register[self.used + i] = src;
                    }
                }
                buf[pos + i] = out;
            }
            pos += n;
            self.used += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::{Aes128, Aes192, Aes256};
    use cipher::KeyInit as _;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// Round-trip всех трёх ключевых размеров (шифр симметричен:
    /// decrypt(encrypt(pt)) == pt).
    #[test]
    fn roundtrip_all_key_sizes() {
        let plaintext = b"aeris classic ss cfb parity check!!";
        for (key_len, mk) in [(16usize, 0u8), (24, 1), (32, 2)] {
            let key = vec![0x10u8 + mk * 0x11; key_len];
            let iv = vec![0x5Au8; 16];
            let mut ct = plaintext.to_vec();
            match mk {
                0 => {
                    let mut enc = Cfb128::new(
                        Aes128::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Encrypt,
                    )
                    .expect("enc");
                    enc.xor(&mut ct);
                    let mut dec = Cfb128::new(
                        Aes128::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Decrypt,
                    )
                    .expect("dec");
                    dec.xor(&mut ct);
                }
                1 => {
                    let mut enc = Cfb128::new(
                        Aes192::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Encrypt,
                    )
                    .expect("enc");
                    enc.xor(&mut ct);
                    let mut dec = Cfb128::new(
                        Aes192::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Decrypt,
                    )
                    .expect("dec");
                    dec.xor(&mut ct);
                }
                _ => {
                    let mut enc = Cfb128::new(
                        Aes256::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Encrypt,
                    )
                    .expect("enc");
                    enc.xor(&mut ct);
                    let mut dec = Cfb128::new(
                        Aes256::new_from_slice(&key).expect("key"),
                        &iv,
                        CfbDirection::Decrypt,
                    )
                    .expect("dec");
                    dec.xor(&mut ct);
                }
            }
            assert_eq!(&ct, plaintext, "длина ключа {key_len}");
        }
    }

    /// Позиционная детерминированность фрагментации (паритет Go:
    /// состояние R/K/u переживает вызовы; XOR-поток позиционно
    /// детерминирован): 5+11+48 в трёх вызовах == 64 одним.
    #[test]
    fn fragmentation_determinism() {
        let key = vec![0x77u8; 16];
        let iv = vec![0x9Au8; 16];
        let plaintext: Vec<u8> = (0..64u8).collect();

        // Разбиение на 5+11+48 (частичные блоки внутри клавиатурных
        // блоков — паритет in-place обратной связи).
        let mut split = Cfb128::new(
            Aes128::new_from_slice(&key).expect("key"),
            &iv,
            CfbDirection::Encrypt,
        )
        .expect("enc");
        let mut a = plaintext[..5].to_vec();
        let mut b = plaintext[5..16].to_vec();
        let mut c = plaintext[16..].to_vec();
        split.xor(&mut a);
        split.xor(&mut b);
        split.xor(&mut c);
        let mut from_split = a;
        from_split.extend_from_slice(&b);
        from_split.extend_from_slice(&c);

        // Целиком одним вызовом.
        let mut whole = Cfb128::new(
            Aes128::new_from_slice(&key).expect("key"),
            &iv,
            CfbDirection::Encrypt,
        )
        .expect("enc");
        let mut combined = plaintext.clone();
        whole.xor(&mut combined);

        assert_eq!(from_split, combined, "фрагментация не wire-значима");
    }

    /// Граница клавиатурного блока: данные 15/16/17 байт (частичный
    /// блок + пересчёт K на границе) — round-trip + совпадение с
    /// однопоточным продолжением.
    #[test]
    fn block_boundary_15_16_17() {
        let key = vec![0x31u8; 16];
        let iv = vec![0x62u8; 16];
        let plaintext: Vec<u8> = (0..48u8).collect();
        for sizes in [[15usize, 33], [16, 32], [17, 31]] {
            let mut enc = Cfb128::new(
                Aes128::new_from_slice(&key).expect("key"),
                &iv,
                CfbDirection::Encrypt,
            )
            .expect("enc");
            let mut ct = Vec::new();
            for chunk in plaintext.chunks(sizes[0]) {
                let mut piece = chunk.to_vec();
                enc.xor(&mut piece);
                ct.extend_from_slice(&piece);
            }
            let mut dec = Cfb128::new(
                Aes128::new_from_slice(&key).expect("key"),
                &iv,
                CfbDirection::Decrypt,
            )
            .expect("dec");
            dec.xor(&mut ct);
            assert_eq!(ct, plaintext, "фрагменты {sizes:?}");
        }
    }

    /// IV не 16 байт → KeySize (паритет Go-паники — fail-closed).
    #[test]
    fn iv_length_fail_closed() {
        let key = vec![0x11u8; 16];
        let err = Cfb128::new(
            Aes128::new_from_slice(&key).expect("key"),
            &[0u8; 12],
            CfbDirection::Encrypt,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                Error::KeySize {
                    expected: 16,
                    got: 12
                }
            ),
            "{err}"
        );
    }

    /// Векторы НЕЗАВИСИМОГО вычисления (двойной оркл 26.12: Go
    /// stdlib `cipher.NewCFBEncrypter` ≡ ручной Python CFB128-цикл
    /// поверх AES-ECB `cryptography` — байт-идентичны; журнал A2):
    /// AES-128, ключ = KDF("cfb-pw", 16), IV = 0xA5×16.
    #[test]
    fn independent_cfb_vector() {
        let key = unhex("aa5ee6da0a48ee129085b7a21f71cc90");
        let iv = vec![0xA5u8; 16];
        let mut stream = Cfb128::new(
            Aes128::new_from_slice(&key).expect("key"),
            &iv,
            CfbDirection::Encrypt,
        )
        .expect("enc");
        let mut data = b"aeris cfb oracle vector 26.12!!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "eff9e21bb2a503f852b1fd948d6d60307b077671a041b213bf106a50954af6"
        );
    }
}
