//! MessagePack framing for native channels (contract §5).
//!
//! One frame equals one message-mode pipe write. Structured fields are
//! encoded by name so additive evolution inside a contract version stays
//! decodable. Frames larger than [`crate::contract::MAX_FRAME_BYTES`] are
//! rejected before decoding (contract §3).

use crate::contract::{IpcError, MAX_FRAME_BYTES};
use serde::{Serialize, de::DeserializeOwned};

/// Maximum accepted container nesting depth of a decoded frame (D-52/D-53
/// hardening). Real contract messages are shallow (a handful of levels);
/// the guard protects the decode stack from adversarial depth — a stack
/// overflow is a process abort, not a catchable panic, so the pipe peer
/// must not be able to trigger one. Checked by an iterative pre-scan
/// (no recursion, linear time) before `rmp_serde` runs.
pub const MAX_NESTING_DEPTH: usize = 64;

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

/// Decodes one MessagePack frame, enforcing the size limit and the nesting
/// depth limit before parsing.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(IpcError::new(
            crate::contract::ErrorCode::Protocol,
            "frame exceeds the maximum size",
        ));
    }
    if !structure_within_limit(bytes) {
        return Err(IpcError::new(
            crate::contract::ErrorCode::Protocol,
            "frame structure invalid or nesting too deep",
        ));
    }
    rmp_serde::from_slice(bytes)
        .map_err(|_| IpcError::new(crate::contract::ErrorCode::Protocol, "frame decode failed"))
}

/// Reads `n` big-endian bytes at `*pos` (advancing it); `None` when the
/// input is too short. Overflow-safe on 32-bit targets.
fn be_len(bytes: &[u8], pos: &mut usize, n: usize) -> Option<usize> {
    let end = pos.checked_add(n)?;
    if end > bytes.len() {
        return None;
    }
    let mut value = 0usize;
    for &byte in &bytes[*pos..end] {
        value = (value << 8) | usize::from(byte);
    }
    *pos = end;
    Some(value)
}

/// Iteratively walks the MessagePack structure at `bytes`: every value is
/// validated for bounds, containers track their remaining child counts on
/// an explicit stack, and the open-container depth must stay within
/// [`MAX_NESTING_DEPTH`]. Returns `false` for truncated, trailing-bytes,
/// never-used-type, or too-deep input. This is a guard, not a full parser:
/// `rmp_serde` still performs semantic validation afterwards.
fn structure_within_limit(bytes: &[u8]) -> bool {
    // Remaining children per open container (maps count key+value as two).
    let mut stack: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos >= bytes.len() {
            // Truncated (or empty frame): no complete value here.
            return false;
        }
        let head = bytes[pos];
        pos += 1;
        let mut payload_len = 0usize;
        let mut children = 0usize;
        let valid = match head {
            0x00..=0x7f => true, // positive fixint
            0x80..=0x8f => {
                // fixmap
                children = 2 * usize::from(head & 0x0f);
                true
            }
            0x90..=0x9f => {
                // fixarray
                children = usize::from(head & 0x0f);
                true
            }
            0xa0..=0xbf => {
                // fixstr
                payload_len = usize::from(head & 0x1f);
                true
            }
            0xc0 => true,        // nil
            0xc1 => false,       // never used
            0xc2 | 0xc3 => true, // false / true
            0xc4 => match be_len(bytes, &mut pos, 1) {
                // bin8
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xc5 => match be_len(bytes, &mut pos, 2) {
                // bin16
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xc6 => match be_len(bytes, &mut pos, 4) {
                // bin32
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xc7 => match be_len(bytes, &mut pos, 1) {
                // ext8: type + data
                Some(len) => {
                    payload_len = 1 + len;
                    true
                }
                None => false,
            },
            0xc8 => match be_len(bytes, &mut pos, 2) {
                // ext16
                Some(len) => {
                    payload_len = 1 + len;
                    true
                }
                None => false,
            },
            0xc9 => match be_len(bytes, &mut pos, 4) {
                // ext32
                Some(len) => {
                    payload_len = 1 + len;
                    true
                }
                None => false,
            },
            0xca => {
                payload_len = 4; // float32
                true
            }
            0xcb => {
                payload_len = 8; // float64
                true
            }
            0xcc => {
                payload_len = 1; // uint8
                true
            }
            0xcd => {
                payload_len = 2; // uint16
                true
            }
            0xce => {
                payload_len = 4; // uint32
                true
            }
            0xcf => {
                payload_len = 8; // uint64
                true
            }
            0xd0 => {
                payload_len = 1; // int8
                true
            }
            0xd1 => {
                payload_len = 2; // int16
                true
            }
            0xd2 => {
                payload_len = 4; // int32
                true
            }
            0xd3 => {
                payload_len = 8; // int64
                true
            }
            0xd4 => {
                payload_len = 2; // fixext1: type + 1
                true
            }
            0xd5 => {
                payload_len = 3; // fixext2
                true
            }
            0xd6 => {
                payload_len = 5; // fixext4
                true
            }
            0xd7 => {
                payload_len = 9; // fixext8
                true
            }
            0xd8 => {
                payload_len = 17; // fixext16
                true
            }
            0xd9 => match be_len(bytes, &mut pos, 1) {
                // str8
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xda => match be_len(bytes, &mut pos, 2) {
                // str16
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xdb => match be_len(bytes, &mut pos, 4) {
                // str32
                Some(len) => {
                    payload_len = len;
                    true
                }
                None => false,
            },
            0xdc => match be_len(bytes, &mut pos, 2) {
                // array16
                Some(count) => {
                    children = count;
                    true
                }
                None => false,
            },
            0xdd => match be_len(bytes, &mut pos, 4) {
                // array32
                Some(count) => {
                    children = count;
                    true
                }
                None => false,
            },
            0xde => match be_len(bytes, &mut pos, 2) {
                // map16
                Some(count) => {
                    // saturating_mul: a map32 declaring more than usize::MAX/2
                    // entries cannot fit any frame (each entry is >= 2 bytes), so
                    // saturating is safe — the truncation guard rejects it anyway,
                    // and this avoids a 32-bit-target overflow on `2 * count`.
                    children = count.saturating_mul(2);
                    true
                }
                None => false,
            },
            0xdf => match be_len(bytes, &mut pos, 4) {
                // map32
                Some(count) => {
                    // saturating_mul: a map32 declaring more than usize::MAX/2
                    // entries cannot fit any frame (each entry is >= 2 bytes), so
                    // saturating is safe — the truncation guard rejects it anyway,
                    // and this avoids a 32-bit-target overflow on `2 * count`.
                    children = count.saturating_mul(2);
                    true
                }
                None => false,
            },
            0xe0..=0xff => true, // negative fixint
        };
        if !valid {
            return false;
        }
        match pos.checked_add(payload_len) {
            Some(end) if end <= bytes.len() => pos = end,
            _ => return false, // payload truncated (or absurd length)
        }
        if children > 0 {
            // A container was opened: its children drive the unwinding,
            // the header itself is not a completed value.
            stack.push(children);
            if stack.len() > MAX_NESTING_DEPTH {
                return false;
            }
            continue;
        }
        // A leaf value is complete: unwind finished containers.
        while let Some(top) = stack.last_mut() {
            *top -= 1;
            if *top == 0 {
                stack.pop();
            } else {
                break;
            }
        }
        if stack.is_empty() {
            // One top-level value consumed; the frame must end exactly here.
            // NOTE (D-53 finding): raw `rmp_serde::from_slice` ignores
            // trailing bytes (it deserializes one value and stops, no
            // exhaustion check), so the pre-Wave-1 `decode_frame` accepted
            // `[valid message][garbage]`. This prescan is intentionally
            // STRICTER: one frame = exactly one value, trailing bytes are a
            // typed Protocol rejection. Strict framing is fail-closed (AGENTS
            // §2/§4) and cannot affect well-behaved peers, which write exactly
            // one `encode_frame` output per pipe message.
            return pos == bytes.len();
        }
    }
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
    fn encode_frame_enforces_the_same_size_bound() {
        // D-54: the encode side had no test — a value whose encoded form
        // exceeds MAX_FRAME_BYTES must be rejected with RateLimited BEFORE
        // it ever reaches the pipe.
        let oversized = "x".repeat(MAX_FRAME_BYTES);
        let error = encode_frame(&oversized).expect_err("oversized value must reject");
        assert_eq!(error.code, crate::contract::ErrorCode::RateLimited);
        // Boundary: a value encoding to exactly MAX_FRAME_BYTES stays
        // legal (str32 header is 5 bytes: 0xdb + 4-byte length).
        let exact = "y".repeat(MAX_FRAME_BYTES - 5);
        let frame = encode_frame(&exact).expect("exact-boundary value must encode");
        assert_eq!(frame.len(), MAX_FRAME_BYTES);
        // One byte over the boundary rejects.
        let over = "z".repeat(MAX_FRAME_BYTES - 4);
        assert!(encode_frame(&over).is_err());
    }

    #[test]
    fn prescan_rejects_truncated_length_prefixes() {
        // D-54 table: every variable-length head whose big-endian length
        // prefix is missing or partial must hit the `None => false` arm of
        // be_len and be rejected as a typed Protocol error — the hand-
        // written prescan is exactly the regression class D-53 found.
        // Heads: bin8/16/32, ext8/16/32, str8/16/32, array16/32, map16/32.
        let heads = [
            0xc4u8, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
        ];
        for head in heads {
            // Head alone: zero length-prefix bytes — the None arm of be_len.
            let error =
                decode_frame::<serde_json::Value>(&[head]).expect_err("bare head must reject");
            assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
            // Heads with multi-byte prefixes also reject a single partial
            // byte. Single-byte-prefix heads (0xc4/0xc7/0xd9) are exempt:
            // one extra byte COMPLETES their prefix, and a zero-length
            // payload is then a valid encoding (boundary pinned below).
            if !matches!(head, 0xc4 | 0xc7 | 0xd9) {
                let error = decode_frame::<serde_json::Value>(&[head, 0x00])
                    .expect_err("partial must reject");
                assert_eq!(error.code, crate::contract::ErrorCode::Protocol);
            }
        }
        // Boundary: with the prefix complete, zero-length bin8/str8 are
        // valid single values and must be accepted by the prescan (typed
        // targets: serde_json::Value cannot represent binary data).
        assert!(decode_frame::<Vec<u8>>(&[0xc4, 0x00]).is_ok());
        assert!(decode_frame::<String>(&[0xd9, 0x00]).is_ok());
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

    // --- Wave-1 differential checks on the structural prescan (D-53) -------
    // The prescan is hand-written type routing; a wrong payload length or a
    // missing type would make `decode_frame` false-reject valid frames — a
    // regression against the old rmp_serde-only path. These tests pin the
    // prescan to "accepts everything valid, rejects only defects".

    #[test]
    fn prescan_accepts_every_msgpack_type() {
        // Minimal valid frame per type family (RFC: msgpack spec).
        let frames: Vec<(&str, Vec<u8>)> = vec![
            ("pos fixint", vec![0x2a]),
            ("neg fixint", vec![0xff]),
            ("nil", vec![0xc0]),
            ("false", vec![0xc2]),
            ("true", vec![0xc3]),
            ("uint8", vec![0xcc, 0x05]),
            ("uint16", vec![0xcd, 0x01, 0x00]),
            ("uint32", vec![0xce, 0x00, 0x00, 0x00, 0x05]),
            ("uint64", vec![0xcf, 0, 0, 0, 0, 0, 0, 0, 5]),
            ("int8", vec![0xd0, 0xff]),
            ("int16", vec![0xd1, 0xff, 0xff]),
            ("int32", vec![0xd2, 0xff, 0xff, 0xff, 0xff]),
            (
                "int64",
                vec![0xd3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
            ("float32", vec![0xca, 0x3f, 0x80, 0x00, 0x00]),
            ("float64", vec![0xcb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
            ("fixstr", vec![0xa3, b'a', b'b', b'c']),
            ("str8", vec![0xd9, 0x03, b'a', b'b', b'c']),
            ("str16", vec![0xda, 0x00, 0x03, b'a', b'b', b'c']),
            ("str32", vec![0xdb, 0, 0, 0, 3, b'a', b'b', b'c']),
            ("bin8", vec![0xc4, 0x03, 1, 2, 3]),
            ("bin16", vec![0xc5, 0x00, 0x03, 1, 2, 3]),
            ("bin32", vec![0xc6, 0, 0, 0, 3, 1, 2, 3]),
            ("fixext1", vec![0xd4, 0x01, 0xaa]),
            ("fixext2", vec![0xd5, 0x01, 0xaa, 0xbb]),
            ("fixext4", vec![0xd6, 0x01, 1, 2, 3, 4]),
            ("fixext8", vec![0xd7, 0x01, 1, 2, 3, 4, 5, 6, 7, 8]),
            (
                "fixext16",
                vec![
                    0xd8, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                ],
            ),
            ("ext8", vec![0xc7, 0x02, 0x01, 0xaa, 0xbb]),
            ("ext16", vec![0xc8, 0x00, 0x02, 0x01, 0xaa, 0xbb]),
            ("ext32", vec![0xc9, 0, 0, 0, 2, 0x01, 0xaa, 0xbb]),
            ("fixarray", vec![0x91, 0x2a]),
            ("array16", vec![0xdc, 0x00, 0x01, 0x2a]),
            ("array32", vec![0xdd, 0, 0, 0, 1, 0x2a]),
            ("fixmap", vec![0x81, 0xa1, b'a', 0x2a]),
            ("map16", vec![0xde, 0x00, 0x01, 0xa1, b'a', 0x2a]),
            ("map32", vec![0xdf, 0, 0, 0, 1, 0xa1, b'a', 0x2a]),
            ("empty fixarray", vec![0x90]),
            ("empty fixmap", vec![0x80]),
            ("empty str", vec![0xa0]),
        ];
        for (name, frame) in frames {
            assert!(
                structure_within_limit(&frame),
                "prescan false-rejected a valid frame: {name}"
            );
        }
    }

    #[test]
    fn prescan_never_rejects_rmp_serde_output() {
        // Differential: every value rmp_serde encodes must pass the prescan.
        let mut values: Vec<serde_json::Value> = vec![
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(false),
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(127),
            serde_json::json!(-128),
            serde_json::json!(u16::MAX),
            serde_json::json!(u32::MAX),
            serde_json::json!(i64::MIN),
            serde_json::json!(i64::MAX),
            serde_json::json!(""),
            serde_json::json!("a"),
            serde_json::json!("x".repeat(31)),
            serde_json::json!("x".repeat(32)),
            serde_json::json!("x".repeat(255)),
            serde_json::json!("x".repeat(256)),
            serde_json::json!("юникод ✓ тест"),
            serde_json::json!([]),
            serde_json::json!([1]),
            serde_json::json!([1, 2, 3]),
            serde_json::json!({}),
            serde_json::json!({"a": 1}),
            serde_json::json!({"a": 1, "b": [2, 3], "c": {"d": null}}),
        ];
        // Nesting right at the depth limit must still be accepted.
        let mut deep = serde_json::json!("leaf");
        for _ in 0..(MAX_NESTING_DEPTH - 1) {
            deep = serde_json::json!([deep]);
        }
        values.push(deep);
        for (i, value) in values.iter().enumerate() {
            let frame = rmp_serde::to_vec_named(value).expect("rmp encode");
            assert!(
                structure_within_limit(&frame),
                "prescan false-rejected rmp_serde output at shape {i}: {value}"
            );
        }
    }

    #[test]
    fn trailing_bytes_rejected_one_value_per_frame() {
        // One frame = one value. decode_frame must reject trailing bytes.
        let value = serde_json::json!({"a": 1});
        let mut frame = rmp_serde::to_vec_named(&value).expect("encode");
        frame.push(0x00);
        // Record what raw rmp_serde does, for the comment's accuracy.
        let raw_accepts = rmp_serde::from_slice::<serde_json::Value>(&frame).is_ok();
        let decoded = decode_frame::<serde_json::Value>(&frame);
        assert!(
            decoded.is_err(),
            "decode_frame accepted trailing bytes (raw rmp_serde accepted: {raw_accepts})"
        );
        // A clean frame still decodes.
        let clean = rmp_serde::to_vec_named(&value).expect("encode");
        assert!(decode_frame::<serde_json::Value>(&clean).is_ok());
        let _ = raw_accepts; // surfaced in the assertion message above.
    }
}
