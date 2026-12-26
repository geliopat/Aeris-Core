//! RC4 (KSA + PRGA) — чистая комната (D-26): паритет Go `crypto/rc4`
//! @ GOROOT `src/crypto/rc4/rc4.go` (прочитан полностью построчно
//! 26.12).
//!
//! # Семантика Go-оркла (rc4.go)
//!
//! * **KSA** (rc4.go:41-50): `s[i] = i` для i ∈ 0..256; затем
//!   `j = (j + s[i] + key[i mod k]) mod 256` (арифметика `uint8` —
//!   естественный wrap), `swap(s[i], s[j])`.
//! * **PRGA** (rc4.go:64-83): на каждый байт: `i += 1` (uint8-wrap);
//!   `x = s[i]`; `j += x`; `y = s[j]`; `swap(s[i], s[j])`;
//!   `out = in ^ s[(x + y) mod 256]` (x/y — ЗНАЧЕНИЯ до swap).
//!   Состояние `i`/`j` переживает вызовы (паритет `c.x`/`c.y`).
//! * Длина ключа 1..=256 (rc4.go:37-40 — KeySizeError); наши
//!   призывные места: rc4-md5 → 16 (MD5-вывод), rc4 → 16 (KDF).
//!
//! # Границы (D-26 / D-36)
//!
//! RC4 — легаси-примитив классической SS-спеки (паритет референса,
//! НЕ рекомендация). Крейт `rc4` в графе workspace ОТСУТСТВУЕТ
//! (инвентарь A2 :5475-5476) — чистая комната ~50 строк; новых узлов
//! зависимостей ноль (DEPENDENCY-POLICY).

use crate::Error;

/// RC4-состояние (паритет Go `rc4.Cipher`: s[256] + i/j).
pub(crate) struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl std::fmt::Debug for Rc4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Состояние KSA — секретный материал (ключ; §2).
        f.write_str("Rc4(<redacted>)")
    }
}

impl Rc4 {
    /// KSA (паритет `rc4.NewCipher`): планирование по ключу.
    ///
    /// # Errors
    /// [`Error::KeySize`] — ключ пуст ИЛИ длиннее 256 байт
    /// (паритет Go KeySizeError; defense in depth — призывные места
    /// всегда 16 байт).
    pub(crate) fn new(key: &[u8]) -> Result<Self, Error> {
        if key.is_empty() || key.len() > 256 {
            return Err(Error::KeySize {
                expected: 1,
                got: key.len(),
            });
        }
        let mut state = [0u8; 256];
        for (idx, slot) in state.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        // Паритет KSA (rc4.go:45-49): uint8-арифметика с wrap.
        let mut j: u8 = 0;
        for i in 0..256usize {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, j as usize);
        }
        Ok(Self { state, i: 0, j: 0 })
    }

    /// PRGA XOR на месте (паритет `XORKeyStream`: состояние i/j —
    /// между вызовами; шифр симметричен).
    pub(crate) fn xor(&mut self, buf: &mut [u8]) {
        // Паритет rc4.go:71-82: i/j — u8 с естественным wrap.
        let mut i = self.i;
        let mut j = self.j;
        for byte in buf.iter_mut() {
            i = i.wrapping_add(1);
            let x = self.state[i as usize];
            j = j.wrapping_add(x);
            let y = self.state[j as usize];
            self.state.swap(i as usize, j as usize);
            // Паритет: s[uint8(x+y)] — x/y ЗНАЧЕНИЯ до swap.
            *byte ^= self.state[x.wrapping_add(y) as usize];
        }
        self.i = i;
        self.j = j;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Round-trip (шифр симметричен): несколько размеров ключа.
    #[test]
    fn roundtrip() {
        for key_len in [1usize, 5, 16, 32, 256] {
            let key: Vec<u8> = (0..key_len).map(|i| i.wrapping_mul(7) as u8).collect();
            let plaintext = b"aeris classic ss rc4 parity check!!";
            let mut enc = Rc4::new(&key).expect("rc4");
            let mut ct = plaintext.to_vec();
            enc.xor(&mut ct);
            let mut dec = Rc4::new(&key).expect("rc4");
            dec.xor(&mut ct);
            assert_eq!(&ct, plaintext, "длина ключа {key_len}");
        }
    }

    /// Keystream позиционно детерминирован (состояние i/j переживает
    /// вызовы): 7+9 == 16 одним вызовом.
    #[test]
    fn fragmentation_determinism() {
        let key = vec![0x42u8; 16];
        let plaintext: Vec<u8> = (0..16u8).collect();
        let mut split = Rc4::new(&key).expect("rc4");
        let mut a = plaintext[..7].to_vec();
        let mut b = plaintext[7..].to_vec();
        split.xor(&mut a);
        split.xor(&mut b);
        let mut from_split = a;
        from_split.extend_from_slice(&b);
        let mut whole = Rc4::new(&key).expect("rc4");
        let mut combined = plaintext.clone();
        whole.xor(&mut combined);
        assert_eq!(from_split, combined);
    }

    /// Пустой / сверхдлинный ключ → KeySize (паритет Go KeySizeError).
    #[test]
    fn key_size_fail_closed() {
        let err = Rc4::new(&[]).unwrap_err();
        assert!(matches!(err, Error::KeySize { got: 0, .. }), "{err}");
        let err = Rc4::new(&vec![0u8; 257]).unwrap_err();
        assert!(matches!(err, Error::KeySize { got: 257, .. }), "{err}");
    }

    /// Векторы НЕЗАВИСИМОГО вычисления (двойной оркл 26.12: Go
    /// stdlib `crypto/rc4` ≡ ручной Python KSA/PRGA — байт-идентичны;
    /// журнал A2): ключ 16 байт 0x01..0x10.
    #[test]
    fn independent_rc4_vectors() {
        let key: Vec<u8> = (1..=16u8).collect();
        let mut stream = Rc4::new(&key).expect("rc4");
        let mut data = b"aeris rc4 oracle vector 26.12!!".to_vec();
        stream.xor(&mut data);
        assert_eq!(
            hex(&data),
            "fba2bef313bd6c9486b347ebac8777f2723ea1f6e47b604a5cbcaac02f3bbf"
        );
    }

    /// Классический тест-вектор RC4 (широко публикованные значения:
    /// "Key"/"Plaintext" → BBF316E8D940AF0AD3; "Wiki"/"pedia" и т.д.)
    /// — перекрёстная проверка чистая-комната KSA/PRGA против
    /// общедоступных значений (не оркл-зависимость).
    #[test]
    fn published_rc4_test_vectors() {
        // Вектор 1: ключ "Key", открытый текст "Plaintext".
        let mut c = Rc4::new(b"Key").expect("rc4");
        let mut out = b"Plaintext".to_vec();
        c.xor(&mut out);
        assert_eq!(hex(&out), "bbf316e8d940af0ad3");

        // Вектор 2: ключ "Wiki", открытый текст "pedia".
        let mut c = Rc4::new(b"Wiki").expect("rc4");
        let mut out = b"pedia".to_vec();
        c.xor(&mut out);
        assert_eq!(hex(&out), "1021bf0420");

        // Вектор 3: ключ "Secret", открытый текст "Attack at dawn".
        let mut c = Rc4::new(b"Secret").expect("rc4");
        let mut out = b"Attack at dawn".to_vec();
        c.xor(&mut out);
        assert_eq!(hex(&out), "45a01f645fc35b383552544b9bf5");
    }
}
