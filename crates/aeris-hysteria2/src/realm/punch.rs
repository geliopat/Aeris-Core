//! Punch-wire кодек Hysteria2 Realms (срез A4.3; чистая комната —
//! эталон `sing-quic/hysteria2/realm/punch.go`).
//!
//! Формат пакета (точный паритет):
//!
//! ```text
//! salt(8) ‖ magic "HYRLMv1\0"(8) ‖ type(1) ‖ nonce(16) ‖ padding(0..=1024)
//! ```
//!
//! * `salt` — случайные 8 байт; **НЕ** обфусцируется.
//! * длина паддинга = `BE16(salt[8..10])`… Точнее: два случайных
//!   байта сразу за salt-областью в энкодерном буфере:
//!   `(buf[8] << 8 | buf[9]) % 1025` (эталон `punch.go:61`).
//! * `type`: `PunchHello = 0x01`, `PunchAck = 0x02`.
//! * минимум пакета = 8 + 8 + 1 + 16 = 33; максимум = 33 + 1024 =
//!   1057.
//!
//! Обфускация (`xor_obfuscate`): кейстрим = `SHA-256(obfKey ‖ salt)`
//! (32 байта); `body[i] ^= key[i % 32]` для всего тела (всё после
//! salt). Salt в хэш НЕ входит повторно — он отдельная часть
//! key-material (40 байт: ключ 32 + соль 8).
//!
//! Секретность: `obfuscation_key` и `nonce` — материал аутентификации
//! punch-обмена; в диагностику ошибок не попадают (AGENTS §2).

use sha2::{Digest, Sha256};

use crate::{Error, ErrorKind, Result, Rng};

/// Тип punch-пакета: приветствие (эталон `PunchHello`).
pub(crate) const PUNCH_HELLO: u8 = 0x01;
/// Тип punch-пакета: подтверждение (эталон `PunchAck`).
pub(crate) const PUNCH_ACK: u8 = 0x02;

/// Длина соли (эталон `saltLength`).
pub(crate) const SALT_LEN: usize = 8;
/// Длина магии (эталон `magicLength`).
const MAGIC_LEN: usize = 8;
/// Длина nonce (эталон `nonceLength`).
pub(crate) const NONCE_LEN: usize = 16;
/// Минимальный размер тела: magic + type + nonce (эталон
/// `minBodySize`).
const MIN_BODY_SIZE: usize = MAGIC_LEN + 1 + NONCE_LEN;
/// Максимальный паддинг (эталон `maxPadding`).
const MAX_PADDING: usize = 1024;
/// Минимальная длина пакета (эталон `minPacketLen`).
pub(crate) const MIN_PACKET_LEN: usize = SALT_LEN + MIN_BODY_SIZE;
/// Максимальная длина пакета (эталон: `saltLength + minBodySize +
/// maxPadding`).
pub(crate) const MAX_PACKET_LEN: usize = SALT_LEN + MIN_BODY_SIZE + MAX_PADDING;

/// Магия протокола (эталон `punchMagic`).
const PUNCH_MAGIC: [u8; MAGIC_LEN] = *b"HYRLMv1\0";

/// Метаданные punch-обмена (эталон `PunchMetadata`): случайный
/// nonce (16 байт, проверка «своих» пакетов в гонке) и ключ
/// обфускации (32 байта, кейстрим SHA-256).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PunchMetadata {
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) obfuscation_key: [u8; 32],
}

impl std::fmt::Debug for PunchMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Секретный материал не печатается (AGENTS §2).
        f.debug_struct("PunchMetadata")
            .field("nonce", &"<redacted>")
            .field("obfuscation_key", &"<redacted>")
            .finish()
    }
}

/// Случайные метаданные (эталон `GeneratePunchMetadata`: два
/// последовательных чтения CSPRNG — nonce, затем ключ).
pub(crate) fn generate_punch_metadata<R: Rng + ?Sized>(rng: &mut R) -> Result<PunchMetadata> {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_random(&mut nonce).map_err(|e| {
        Error::with_context(ErrorKind::CsprngFailure, "realm punch nonce", e.to_string())
    })?;
    let mut key = [0u8; 32];
    rng.fill_random(&mut key).map_err(|e| {
        Error::with_context(
            ErrorKind::CsprngFailure,
            "realm punch obf key",
            e.to_string(),
        )
    })?;
    Ok(PunchMetadata {
        nonce,
        obfuscation_key: key,
    })
}

/// XOR-обфускация тела кейстримом `SHA-256(key ‖ salt)` (эталон
/// `xorObfuscate`). `body` мутируется на месте; `salt` — первые
/// `SALT_LEN` байт пакета.
pub(crate) fn xor_obfuscate(obfuscation_key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
    debug_assert_eq!(salt.len(), SALT_LEN);
    let mut key_material = [0u8; 40];
    key_material[..32].copy_from_slice(obfuscation_key);
    key_material[32..].copy_from_slice(salt);
    let key = Sha256::digest(key_material);
    for (i, byte) in body.iter_mut().enumerate() {
        *byte ^= key[i % 32];
    }
}

/// Кодирование punch-пакета (эталон `EncodePunchPacket`): случайный
/// буфер `SALT_LEN + 2 + MAX_PADDING`; длина паддинга из двух
/// случайных байт за солью (модуль `MAX_PADDING + 1` — включительно
/// 0..=1024); тело = магия + тип + nonce + случайный паддинг;
/// обфускация тела (соль — нет).
pub(crate) fn encode_punch_packet<R: Rng + ?Sized>(
    rng: &mut R,
    packet_type: u8,
    metadata: &PunchMetadata,
) -> Result<Vec<u8>> {
    let mut random_buffer = [0u8; SALT_LEN + 2 + MAX_PADDING];
    rng.fill_random(&mut random_buffer).map_err(|e| {
        Error::with_context(
            ErrorKind::CsprngFailure,
            "realm punch random bytes",
            e.to_string(),
        )
    })?;
    let padding_length =
        (u16::from_be_bytes([random_buffer[SALT_LEN], random_buffer[SALT_LEN + 1]])
            % (MAX_PADDING as u16 + 1)) as usize;
    let mut packet = vec![0u8; SALT_LEN + MIN_BODY_SIZE + padding_length];
    packet[..SALT_LEN].copy_from_slice(&random_buffer[..SALT_LEN]);
    let body = &mut packet[SALT_LEN..];
    body[..MAGIC_LEN].copy_from_slice(&PUNCH_MAGIC);
    body[MAGIC_LEN] = packet_type;
    body[MAGIC_LEN + 1..MAGIC_LEN + 1 + NONCE_LEN].copy_from_slice(&metadata.nonce);
    if padding_length > 0 {
        body[MIN_BODY_SIZE..]
            .copy_from_slice(&random_buffer[SALT_LEN + 2..SALT_LEN + 2 + padding_length]);
    }
    // Соль и тело — непересекающиеся срезы одного буфера (split_at_mut:
    // компилятор не видит непересечения индексов).
    let (salt, body) = packet.split_at_mut(SALT_LEN);
    xor_obfuscate(&metadata.obfuscation_key, salt, body);
    Ok(packet)
}

/// Декодирование punch-пакета (эталон `DecodePunchPacket`):
/// границы `[MIN_PACKET_LEN, MAX_PACKET_LEN]`; деобфускация тела;
/// проверка магии; тип ∈ {Hello, Ack}; равенство nonce.
/// Возвращает тип пакета.
pub(crate) fn decode_punch_packet(data: &[u8], metadata: &PunchMetadata) -> Result<u8> {
    if data.len() < MIN_PACKET_LEN {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm punch packet too short",
        ));
    }
    if data.len() > MAX_PACKET_LEN {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm punch packet too long",
        ));
    }
    let mut body = data[SALT_LEN..].to_vec();
    xor_obfuscate(&metadata.obfuscation_key, &data[..SALT_LEN], &mut body);
    if body[..MAGIC_LEN] != PUNCH_MAGIC {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm punch magic mismatch",
        ));
    }
    let packet_type = body[MAGIC_LEN];
    if packet_type != PUNCH_HELLO && packet_type != PUNCH_ACK {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm punch unknown type",
        ));
    }
    if body[MAGIC_LEN + 1..MAGIC_LEN + 1 + NONCE_LEN] != metadata.nonce {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm punch nonce mismatch",
        ));
    }
    Ok(packet_type)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Хелпер для тестов соседних модулей крейта (константы
    /// паритета без CSPRNG).
    pub(crate) fn fixed_metadata_pub() -> PunchMetadata {
        fixed_metadata()
    }

    /// Детерминированный Rng для юнит-тестов кодека: циклический
    /// паттерн (прецедент `hop::tests::CyclingRng` — но байтовый).
    struct PatternRng {
        state: u64,
    }

    impl PatternRng {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }
    }

    impl Rng for PatternRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            // xorshift64* — детерминированный поток байт.
            for b in buf.iter_mut() {
                self.state ^= self.state << 13;
                self.state ^= self.state >> 7;
                self.state ^= self.state << 17;
                *b = (self.state >> 24) as u8;
            }
            Ok(())
        }
    }

    fn fixed_metadata() -> PunchMetadata {
        PunchMetadata {
            nonce: [0xAA; NONCE_LEN],
            obfuscation_key: [0xBB; 32],
        }
    }

    #[test]
    fn encode_decode_roundtrip_all_types() {
        let meta = fixed_metadata();
        let mut rng = PatternRng::new(0x1234_5678);
        for ptype in [PUNCH_HELLO, PUNCH_ACK] {
            let packet = encode_punch_packet(&mut rng, ptype, &meta).expect("encode");
            assert!(
                (MIN_PACKET_LEN..=MAX_PACKET_LEN).contains(&packet.len()),
                "длина {}: {}",
                packet.len(),
                ptype
            );
            let decoded = decode_punch_packet(&packet, &meta).expect("decode");
            assert_eq!(decoded, ptype);
        }
    }

    #[test]
    fn encode_packet_layout_is_exact() {
        // Фиксированный Rng: все байты = 0x41 → соль 0x41×8,
        // padding_len = (0x4141) % 1025.
        struct ConstRng(u8);
        impl Rng for ConstRng {
            fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
                buf.iter_mut().for_each(|b| *b = self.0);
                Ok(())
            }
        }
        let meta = fixed_metadata();
        let packet = encode_punch_packet(&mut ConstRng(0x41), PUNCH_HELLO, &meta).expect("encode");
        let expected_padding = (0x4141u16 % 1025) as usize;
        assert_eq!(packet.len(), MIN_PACKET_LEN + expected_padding);
        assert_eq!(&packet[..SALT_LEN], &[0x41; SALT_LEN]);
        // Тело деобфусцировано → магия/тип/nonce на своих местах.
        let mut body = packet[SALT_LEN..].to_vec();
        xor_obfuscate(&meta.obfuscation_key, &packet[..SALT_LEN], &mut body);
        assert_eq!(&body[..MAGIC_LEN], b"HYRLMv1\0");
        assert_eq!(body[MAGIC_LEN], PUNCH_HELLO);
        assert_eq!(&body[MAGIC_LEN + 1..MAGIC_LEN + 1 + NONCE_LEN], &meta.nonce);
        // Паддинг = случайные байты энкодера (0x41) — но ДО
        // обфускации; после деобфускации виден исходный паттерн.
        assert!(body[MIN_BODY_SIZE..].iter().all(|&b| b == 0x41));
    }

    #[test]
    fn xor_obfuscate_is_self_inverse_and_key_dependent() {
        let key = [7u8; 32];
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut body: Vec<u8> = (0..100u8).collect();
        let original = body.clone();
        xor_obfuscate(&key, &salt, &mut body);
        // Инволюция: повторный XOR тем же ключом/солью возвращает
        // исходные байты (свойство кейстрима).
        assert_ne!(body, original, "обфускация должна менять данные");
        xor_obfuscate(&key, &salt, &mut body);
        assert_eq!(body, original);
        // Другая соль → другой кейстрим.
        let salt2 = [9u8; 8];
        let mut body2 = original.clone();
        xor_obfuscate(&key, &salt2, &mut body2);
        assert_ne!(body2, original);
    }

    #[test]
    fn decode_rejects_bad_length_magic_type_nonce() {
        let meta = fixed_metadata();
        let mut rng = PatternRng::new(99);
        let good = encode_punch_packet(&mut rng, PUNCH_HELLO, &meta).expect("encode");

        // Слишком короткий.
        let short = good[..MIN_PACKET_LEN - 1].to_vec();
        assert!(decode_punch_packet(&short, &meta).is_err());
        // Слишком длинный.
        let mut long = good.clone();
        long.resize(MAX_PACKET_LEN + 1, 0);
        assert!(decode_punch_packet(&long, &meta).is_err());
        // Чужой ключ обфускации → магия не совпадёт.
        let other_meta = PunchMetadata {
            nonce: meta.nonce,
            obfuscation_key: [0xCC; 32],
        };
        assert!(decode_punch_packet(&good, &other_meta).is_err());
        // Чужой nonce (пакет валиден, но nonce не совпадает).
        let other_nonce = PunchMetadata {
            nonce: [0xDD; NONCE_LEN],
            obfuscation_key: meta.obfuscation_key,
        };
        assert!(decode_punch_packet(&good, &other_nonce).is_err());
        // Неизвестный тип: подделка пакета с типом 0x03.
        let mut forged = encode_punch_packet(&mut rng, PUNCH_HELLO, &meta).expect("encode");
        let mut body = forged[SALT_LEN..].to_vec();
        xor_obfuscate(&meta.obfuscation_key, &forged[..SALT_LEN], &mut body);
        body[MAGIC_LEN] = 0x03;
        xor_obfuscate(&meta.obfuscation_key, &forged[..SALT_LEN], &mut body);
        forged[SALT_LEN..].copy_from_slice(&body);
        let err = decode_punch_packet(&forged, &meta).expect_err("тип 0x03");
        assert_eq!(err.kind(), ErrorKind::InvalidFrame);
    }

    #[test]
    fn debug_redacts_secret_material() {
        let meta = fixed_metadata();
        let text = format!("{meta:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("AA"));
    }
}
