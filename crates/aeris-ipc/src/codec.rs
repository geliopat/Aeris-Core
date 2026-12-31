//! MessagePack framing for native channels (contract §5).
//!
//! One frame equals one message-mode pipe write. Structured fields are
//! encoded by name so additive evolution inside a contract version stays
//! decodable. Frames larger than [`crate::contract::MAX_FRAME_BYTES`] are
//! rejected before decoding (contract §3).

use crate::contract::{IpcError, MAX_FRAME_BYTES};
use serde::{Serialize, de::DeserializeOwned};

/// Encodes `value` into a new MessagePack frame.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let bytes =
        rmp_serde::to_vec_named(value).map_err(|_| IpcError::internal("frame encoding failed"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(IpcError::new(
            crate::contract::ErrorCode::RateLimited,
            "frame exceeds the maximum size",
        ));
    }
    Ok(bytes)
}

/// Decodes one MessagePack frame, enforcing the size limit before parsing.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(IpcError::new(
            crate::contract::ErrorCode::Protocol,
            "frame exceeds the maximum size",
        ));
    }
    if !msgpack_within_depth(bytes) {
        return Err(IpcError::new(
            crate::contract::ErrorCode::Protocol,
            "frame nesting exceeds the depth limit",
        ));
    }
    rmp_serde::from_slice(bytes)
        .map_err(|_| IpcError::new(crate::contract::ErrorCode::Protocol, "frame decode failed"))
}

/// The structural MessagePack nesting limit (D-52 волна 1 / M-38, 31.12):
/// `rmp_serde` десериализует рекурсивно — глубокая вложенность переполняет
/// стек (экспериментально подтверждено 31.12: глубина 10 000 на потоке
/// теста 2 MiB — STATUS_STACK_OVERFLOW 0xc00000fd). Реальные кадры
/// контракта глубины ≤10; 64 уровня — огромный запас (безопасно даже на
/// малых стеках). Проверка — структурный пре-воб перед `rmp_serde::from_slice`
/// (без новых зависимостей — DEPENDENCY-POLICY). Обрыв/мусор вобу
/// уступаются декодеру (он даёт типизированную ошибку; мелкая рекурсия
/// безопасна).
const MAX_MSGPACK_DEPTH: usize = 64;

/// Структурный пре-воб одного верхнеуровневого значения: `false`, если
/// вложенность достигает [`MAX_MSGPACK_DEPTH`]. Обрыв входа НЕ является
/// основанием для отказа (уступка декодеру).
fn msgpack_within_depth(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    walk_value(bytes, &mut pos, 0)
}

/// Рекурсивный обход одного значения MessagePack; `depth` — уровень
/// вложенности текущего значения (верхнее — 0).
fn walk_value(bytes: &[u8], pos: &mut usize, depth: usize) -> bool {
    if depth >= MAX_MSGPACK_DEPTH {
        return false;
    }
    if *pos >= bytes.len() {
        return true; // обрыв — уступка декодеру
    }
    let head = bytes[*pos];
    *pos += 1;
    match head {
        0x00..=0x7F | 0xE0..=0xFF => true, // (отрицательный) fixint — без тела
        0x80..=0x8F => walk_sequence(bytes, pos, depth, (head & 0x0F) as usize * 2),
        0x90..=0x9F => walk_sequence(bytes, pos, depth, (head & 0x0F) as usize),
        0xA0..=0xBF => skip_bytes(bytes, pos, (head & 0x1F) as usize),
        0xC0..=0xC3 => true,                       // nil / never / false / true
        0xC4 => skip_sized_payload(bytes, pos, 1), // bin8
        0xC5 => skip_sized_payload(bytes, pos, 2), // bin16
        0xC6 => skip_sized_payload(bytes, pos, 4), // bin32
        0xC7 => skip_ext(bytes, pos, 1),
        0xC8 => skip_ext(bytes, pos, 2),
        0xC9 => skip_ext(bytes, pos, 4),
        0xCA => skip_bytes(bytes, pos, 4),         // float32
        0xCB => skip_bytes(bytes, pos, 8),         // float64
        0xCC => skip_bytes(bytes, pos, 1),         // u8
        0xCD => skip_bytes(bytes, pos, 2),         // u16
        0xCE => skip_bytes(bytes, pos, 4),         // u32
        0xCF => skip_bytes(bytes, pos, 8),         // u64
        0xD0 => skip_bytes(bytes, pos, 1),         // i8
        0xD1 => skip_bytes(bytes, pos, 2),         // i16
        0xD2 => skip_bytes(bytes, pos, 4),         // i32
        0xD3 => skip_bytes(bytes, pos, 8),         // i64
        0xD9 => skip_sized_payload(bytes, pos, 1), // str8
        0xDA => skip_sized_payload(bytes, pos, 2), // str16
        0xDB => skip_sized_payload(bytes, pos, 4), // str32
        0xDC => read_be_uint(bytes, pos, 2).is_none_or(|n| walk_sequence(bytes, pos, depth, n)),
        0xDD => read_be_uint(bytes, pos, 4).is_none_or(|n| walk_sequence(bytes, pos, depth, n)),
        0xDE => read_be_uint(bytes, pos, 2)
            .is_none_or(|n| walk_sequence(bytes, pos, depth, n.saturating_mul(2))),
        0xDF => read_be_uint(bytes, pos, 4)
            .is_none_or(|n| walk_sequence(bytes, pos, depth, n.saturating_mul(2))),
        // Не покрытые коды (в текущем наборе их нет) — уступка декодеру.
        _ => true,
    }
}

/// Обход `units` последовательных значений (элементы массива / пары карты).
fn walk_sequence(bytes: &[u8], pos: &mut usize, depth: usize, units: usize) -> bool {
    for _ in 0..units {
        if *pos >= bytes.len() {
            return true; // обрыв — уступка декодеру
        }
        if !walk_value(bytes, pos, depth + 1) {
            return false;
        }
    }
    true
}

/// Пропуск `n` байт тела; обрыв — уступка декодеру.
fn skip_bytes(bytes: &[u8], pos: &mut usize, n: usize) -> bool {
    match pos.checked_add(n) {
        Some(end) if end <= bytes.len() => {
            *pos = end;
            true
        }
        _ => true,
    }
}

/// Пропуск значения с полем длины в `len_bytes` байтах (bin/str формы).
fn skip_sized_payload(bytes: &[u8], pos: &mut usize, len_bytes: usize) -> bool {
    match read_be_uint(bytes, pos, len_bytes) {
        Some(len) => skip_bytes(bytes, pos, len),
        None => true, // обрыв поля длины — уступка декодеру
    }
}

/// Пропуск ext-значения: поле длины + байт типа + тело длины.
fn skip_ext(bytes: &[u8], pos: &mut usize, len_bytes: usize) -> bool {
    match read_be_uint(bytes, pos, len_bytes) {
        Some(len) => skip_bytes(bytes, pos, len.saturating_add(1)),
        None => true,
    }
}

/// Чтение big-endian целого в `n` байтах; `None` при обрыве.
fn read_be_uint(bytes: &[u8], pos: &mut usize, n: usize) -> Option<usize> {
    let end = pos.checked_add(n)?;
    if end > bytes.len() {
        return None;
    }
    let mut value = 0usize;
    for &byte in &bytes[*pos..end] {
        value = (value << 8) | byte as usize;
    }
    *pos = end;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{ClientIdentity, ClientKind, ClientMessage};
    use serde::Deserialize;

    #[test]
    fn round_trip_client_message() {
        let message = ClientMessage::Ping { correlation_id: 7 };
        let frame = encode_frame(&message).expect("encode");
        let decoded: ClientMessage = decode_frame(&frame).expect("decode");
        assert_eq!(decoded, message);
    }

    #[test]
    fn round_trip_server_message_with_nested_payload() {
        let message = ServerMessageProbe::ok(serde_json::json!({
            "generation": 42u64,
            "nested": { "list": [1, 2, 3], "text": "привет" }
        }));
        let frame = encode_frame(&message).expect("encode");
        let decoded: ServerMessageProbe = decode_frame(&frame).expect("decode");
        assert_eq!(decoded, message);
    }

    #[test]
    fn unknown_struct_fields_are_ignored_on_read() {
        // Additive evolution inside v1: unknown fields must not break readers.
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Legacy {
            a: u32,
        }
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Extended {
            a: u32,
            #[serde(default)]
            b: Option<String>,
        }
        let legacy_frame = encode_frame(&Legacy { a: 1 }).expect("encode");
        let decoded: Extended = decode_frame(&legacy_frame).expect("decode");
        assert_eq!(decoded, Extended { a: 1, b: None });
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        let error = decode_frame::<ClientMessage>(&oversized).expect_err("must reject");
        assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
    }

    #[test]
    fn identity_serializes_with_kind() {
        let identity = ClientIdentity {
            kind: ClientKind::Gui,
            version: "0.1.0".to_owned(),
            name: None,
        };
        let frame = encode_frame(&identity).expect("encode");
        let decoded: ClientIdentity = decode_frame(&frame).expect("decode");
        assert_eq!(decoded, identity);
    }

    // Probe type mirroring ServerMessage shape for framing tests without
    // pulling the full enum; keeps assertions focused on the codec.
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    enum ServerMessageProbe {
        Result {
            correlation_id: u64,
            ok: bool,
            result: Option<serde_json::Value>,
        },
    }

    impl ServerMessageProbe {
        fn ok(result: serde_json::Value) -> Self {
            Self::Result {
                correlation_id: 1,
                ok: true,
                result: Some(result),
            }
        }
    }

    // ===== M-38 / D-52 волна 1 — фаззинг-сиды кодировщика кадров =====
    //
    // Детерминированные в-тестовые корпуса (без новых зависимостей —
    // DEPENDENCY-POLICY; настоящий cargo-fuzz — фоллоу-ап D-52).
    // Дисциплина: НИКАКИХ паник на враждебном входе; ошибки — типизированные.

    /// Детерминированный PRNG (xorshift64*) — фиксированный сид, без зависимостей.
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_byte(&mut self) -> u8 {
            (self.next_u64() >> 32) as u8
        }
    }

    /// Случайный корпус: произвольные байты любых длин — без паник;
    /// ошибки типизированы (Protocol) и не несут байты сообщения.
    #[test]
    fn fuzz_seed_random_frames_never_panic() {
        let mut rng = Rng(0x0A15_E0D3_77B5_9C21);
        let mut errors = 0usize;
        for len in [0usize, 1, 2, 3, 7, 16, 64, 256, 1024] {
            for _ in 0..32 {
                let frame: Vec<u8> = (0..len).map(|_| rng.next_byte()).collect();
                if let Err(error) = decode_frame::<ClientMessage>(&frame) {
                    errors += 1;
                    assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
                    // Типизированная диагностика (редация: без байт входа).
                    assert_eq!(error.message, "frame decode failed");
                }
            }
        }
        // Корпус действительно исполняет путь ошибки (корпус не вырожден).
        assert!(errors > 0, "случайный корпус не дал ни одной ошибки");
    }

    /// Обрезанный корпус: все префиксы валидных кадров — без паник;
    /// ошибки типизированы.
    #[test]
    fn fuzz_seed_truncated_valid_frames_never_panic() {
        let frames = vec![
            encode_frame(&ClientMessage::Ping { correlation_id: 7 }).expect("ping"),
            encode_frame(&ClientIdentity {
                kind: ClientKind::Gui,
                version: "0.1.0".to_owned(),
                name: None,
            })
            .expect("identity"),
            encode_frame(&ServerMessageProbe::ok(serde_json::json!({"a": [1, 2, 3]})))
                .expect("probe"),
        ];
        for frame in &frames {
            for end in 0..frame.len() {
                let truncated = &frame[..end];
                if let Err(error) = decode_frame::<ClientMessage>(truncated) {
                    assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
                }
            }
        }
    }

    /// Кадр неверного типа: валидный MessagePack, но не тот контракт —
    /// типизированная ошибка, без паник.
    #[test]
    fn fuzz_seed_wrong_type_frames_fail_typed() {
        let ping = encode_frame(&ClientMessage::Ping { correlation_id: 7 }).expect("ping");
        assert!(decode_frame::<ServerMessageProbe>(&ping).is_err());
        let identity = encode_frame(&ClientIdentity {
            kind: ClientKind::Cli,
            version: "0.1.0".to_owned(),
            name: Some("probe".to_owned()),
        })
        .expect("identity");
        assert!(decode_frame::<ClientMessage>(&identity).is_err());
        let probe = encode_frame(&ServerMessageProbe::ok(serde_json::json!(1))).expect("probe");
        assert!(decode_frame::<ClientMessage>(&probe).is_err());
    }

    /// Граница `MAX_FRAME_BYTES`: кадр РОВНО MAX принимается (кодируется
    /// и декодируется), MAX+1 отклоняется обеими сторонами.
    #[test]
    fn frame_size_boundary_exact_max_accepted() {
        // Строка кодируется str32 (заголовок 5 байт: 0xDB + u32 BE) при
        // длине ≥ 2^16 — кадр ровно MAX байт.
        let exact = "a".repeat(MAX_FRAME_BYTES - 5);
        let frame = encode_frame(&exact).expect("ровно MAX — ACCEPT");
        assert_eq!(frame.len(), MAX_FRAME_BYTES);
        let decoded: String = decode_frame(&frame).expect("ровно MAX — декод");
        assert_eq!(decoded.len(), MAX_FRAME_BYTES - 5);
        // MAX+1 — отклонение декодом.
        let error =
            decode_frame::<String>(&vec![0u8; MAX_FRAME_BYTES + 1]).expect_err("MAX+1 — reject");
        assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
        // MAX+1 — отклонение кодировщиком.
        let over = "a".repeat(MAX_FRAME_BYTES - 4);
        let error = encode_frame(&over).expect_err("MAX+1 — reject (encode)");
        assert_eq!(error.code, crate::contract::ErrorCode::RateLimited);
    }

    /// Глубина вложенности (D-52: «при подтверждении глубинный лимит»):
    /// переполнение стека подтверждено 31.12 (глубина 10 000 —
    /// STATUS_STACK_OVERFLOW). Лимит: значения уровней 0..63 проходят,
    /// уровень 64+ отклоняется типизированно — БЕЗ паник/переполнения.
    #[test]
    fn deep_nesting_limit_enforced_without_overflow() {
        // N заголовков array16(1) + самый внутренний пустой массив.
        let nested = |levels: usize| {
            let mut body = vec![0x90u8];
            for _ in 0..levels {
                let mut level = vec![0xDCu8, 0x00, 0x01];
                level.append(&mut body);
                body = level;
            }
            body
        };
        // 63 уровня массивов + внутренний = уровни 0..63 — проходят.
        let ok_frame = nested(63);
        let value: serde_json::Value =
            decode_frame(&ok_frame).expect("вложенность 63 уровня — в лимите");
        assert!(value.is_array());
        // 64 уровня (внутреннее значение на уровне 64) — отклонены.
        let err =
            decode_frame::<serde_json::Value>(&nested(64)).expect_err("уровень 64 — за лимитом");
        assert_eq!(err.code, crate::contract::ErrorCode::Protocol);
        // Исходная форма краша (глубина 10 000) — типизированный отказ,
        // БЕЗ переполнения стека (сам факт прогона = доказательство).
        let err = decode_frame::<serde_json::Value>(&nested(10_000))
            .expect_err("глубина 10 000 — за лимитом");
        assert_eq!(err.code, crate::contract::ErrorCode::Protocol);
    }
}
