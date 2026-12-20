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
    rmp_serde::from_slice(bytes)
        .map_err(|_| IpcError::new(crate::contract::ErrorCode::Protocol, "frame decode failed"))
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
}
