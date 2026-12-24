//! Typed contract of the Aeris native IPC/API v1 surface.
//!
//! Canonical description: `docs/IPC-CONTRACT.md` (decision D-27). The types
//! here are the single source of truth for GUI, CLI, service and core; a
//! divergence between the document and these types is a defect. Diagnostics
//! built from these types never carry secrets, subscription URLs, keys or
//! input values (redaction rules of the contract, §5.2).

use serde::{Deserialize, Serialize};

/// Contract version implemented by this crate.
pub const CONTRACT_VERSION: u8 = 1;

/// Contract versions this build serves, highest preference first.
pub const SUPPORTED_CONTRACT_VERSIONS: &[u8] = &[1];

/// Maximum encoded frame size on native channels (contract §3).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Per-connection limit of undelivered client frames before the connection is
/// dropped as a slow client (DoS guard, contract §3).
pub const MAX_PENDING_CLIENT_FRAMES: usize = 32;

/// Control event lane capacity; overflow closes the client session.
pub const CONTROL_LANE_CAPACITY: usize = 64;

/// Bulk event lane capacity per client; oldest events are dropped first.
pub const BULK_LANE_CAPACITY: usize = 256;

/// Result lane capacity per client. Responses are reliable and must not be
/// displaced by events; the in-flight cap keeps this far from saturation.
pub const RESULT_LANE_CAPACITY: usize = 256;

/// Kind of the connecting process (contract §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Gui,
    Cli,
    Service,
    Core,
    Mock,
}

/// Run mode reported by the server (contract §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunMode {
    /// `AerisCore` service hosts the client endpoint and supervises the core.
    Service,
    /// The core hosts the endpoint itself; privileged features are unavailable.
    Standalone,
}

/// Capability identifiers used for authorization (contract §4, IPC-01/IPC-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    Read,
    Operator,
    Admin,
    Custom(String),
}

impl Capability {
    pub fn as_str(&self) -> String {
        match self {
            Self::Read => "read".to_owned(),
            Self::Operator => "operator".to_owned(),
            Self::Admin => "admin".to_owned(),
            Self::Custom(name) => format!("custom:{name}"),
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Self::Read),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => text
                .strip_prefix("custom:")
                .filter(|name| !name.is_empty())
                .map(|name| Self::Custom(name.to_owned())),
        }
    }
}

impl Serialize for Capability {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <String as Deserialize>::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("unknown capability"))
    }
}

/// Stable error codes of the unified error envelope (contract §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Protocol,
    UnknownMethod,
    InvalidParams,
    NotFound,
    Conflict,
    PermissionDenied,
    CapabilityDenied,
    ModuleUnavailable,
    Timeout,
    Cancelled,
    RateLimited,
    Internal,
    Io,
}

impl ErrorCode {
    /// Whether a client retry of the identical request can succeed.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Io | Self::RateLimited | Self::Internal
        )
    }
}

/// Unified error object. `message` is human-readable and sanitized: it never
/// contains secrets, full subscription URLs, keys, HWID or input values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

impl IpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.retryable(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code_name(), self.message)
    }
}

impl std::error::Error for IpcError {}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::UnknownMethod => "unknown_method",
            Self::InvalidParams => "invalid_params",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::PermissionDenied => "permission_denied",
            Self::CapabilityDenied => "capability_denied",
            Self::ModuleUnavailable => "module_unavailable",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::RateLimited => "rate_limited",
            Self::Internal => "internal",
            Self::Io => "io",
        }
    }
}

impl IpcError {
    pub fn code_name(&self) -> &'static str {
        self.code.as_str()
    }
}

/// Identity presented by a client during the handshake (contract §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentity {
    pub kind: ClientKind,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Handshake request (contract §5.1, §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloParams {
    /// Contract versions the client supports; the server picks the highest
    /// common version or rejects with `version_mismatch`.
    pub contract_versions: Vec<u8>,
    pub client: ClientIdentity,
    /// Capabilities the client wants; the server grants per its policy.
    pub capabilities_requested: Vec<Capability>,
}

/// Server identity reported in `HelloOk` (contract §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIdentity {
    pub kind: ClientKind,
    pub version: String,
    /// Version of the core implementation behind this endpoint.
    pub core_version: String,
    pub mode: RunMode,
    /// Random per-instance identifier for diagnostics.
    pub instance_id: String,
}

/// Successful handshake answer (contract §5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloOk {
    pub contract_version: u8,
    pub server: ServerIdentity,
    pub granted_capabilities: Vec<Capability>,
    /// Event streams this endpoint currently offers.
    pub streams: Vec<String>,
}

/// Rejected handshake reasons (contract §5.1).
pub const REJECT_VERSION_MISMATCH: &str = "version_mismatch";
pub const REJECT_POLICY: &str = "policy";
pub const REJECT_BUSY: &str = "busy";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReject {
    pub reason: String,
}

/// Client-to-server envelope (contract §5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello {
        hello: HelloParams,
    },
    Invoke {
        correlation_id: u64,
        method: String,
        params: serde_json::Value,
    },
    Cancel {
        correlation_id: u64,
    },
    Subscribe {
        correlation_id: u64,
        streams: Vec<String>,
    },
    Unsubscribe {
        correlation_id: u64,
        streams: Vec<String>,
    },
    Ping {
        correlation_id: u64,
    },
}

/// Server-to-client envelope (contract §5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    HelloOk(HelloOk),
    HelloReject(HelloReject),
    Result {
        correlation_id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
    },
    Event {
        stream: String,
        seq: u64,
        payload: serde_json::Value,
    },
    Pong {
        correlation_id: u64,
    },
}

impl ServerMessage {
    pub fn result_ok(correlation_id: u64, result: serde_json::Value) -> Self {
        Self::Result {
            correlation_id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn result_err(correlation_id: u64, error: IpcError) -> Self {
        Self::Result {
            correlation_id,
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

/// Method allowlist of contract v1 (contract §8). Methods outside this list
/// are rejected with `unknown_method`; the server never executes arbitrary
/// commands (contract §1, §9).
pub mod methods {
    pub const CORE_PING: &str = "core.ping";
    pub const STATUS_GET: &str = "status.get";
    pub const CORE_SHUTDOWN: &str = "core.shutdown";
    pub const CONFIG_TEST: &str = "config.test";
    pub const CONFIG_SNAPSHOT_GET: &str = "config.snapshot.get";
    pub const PROFILE_LIST: &str = "profile.list";
    pub const PROFILE_SELECT: &str = "profile.select";
    pub const PROFILE_REFRESH: &str = "profile.refresh";
    pub const PROFILE_ROLLBACK: &str = "profile.rollback";
    pub const RULES_USER_LIST: &str = "rules.user.list";
    pub const RULES_USER_ADD: &str = "rules.user.add";
    pub const RULES_USER_UPDATE: &str = "rules.user.update";
    pub const RULES_USER_MOVE: &str = "rules.user.move";
    pub const RULES_USER_REMOVE: &str = "rules.user.remove";

    /// Every method this contract version knows about.
    pub const ALL: &[&str] = &[
        CORE_PING,
        STATUS_GET,
        CORE_SHUTDOWN,
        CONFIG_TEST,
        CONFIG_SNAPSHOT_GET,
        PROFILE_LIST,
        PROFILE_SELECT,
        PROFILE_REFRESH,
        PROFILE_ROLLBACK,
        RULES_USER_LIST,
        RULES_USER_ADD,
        RULES_USER_UPDATE,
        RULES_USER_MOVE,
        RULES_USER_REMOVE,
    ];
}

/// Event stream allowlist (contract §8.3).
pub mod streams {
    /// Immediate component/module status changes.
    pub const STATUS: &str = "status";
    /// Sanitized component errors.
    pub const ERRORS: &str = "errors";
    /// Configuration snapshot changes (generation).
    pub const CONFIG: &str = "config";
    /// ~1 s traffic samples (emitted once transport modules land).
    pub const TRAFFIC: &str = "traffic";
    /// ~2 s CPU/RAM/DNS/DPI aggregates (emitted once modules land).
    pub const AGGREGATES: &str = "aggregates";
    /// Control notification of dropped bulk events.
    pub const EVENTS_DROPPED: &str = "events.dropped";

    /// Streams a client may subscribe to in contract v1.
    pub const ALL: &[&str] = &[STATUS, ERRORS, CONFIG, TRAFFIC, AGGREGATES];
}

/// Minimum capability required by a method (contract §8).
pub fn required_capability(method: &str) -> Option<Capability> {
    use methods::*;
    let capability = match method {
        CORE_PING | STATUS_GET | CONFIG_SNAPSHOT_GET | PROFILE_LIST | RULES_USER_LIST => {
            Capability::Read
        }
        CORE_SHUTDOWN => Capability::Admin,
        CONFIG_TEST | PROFILE_SELECT | PROFILE_REFRESH | PROFILE_ROLLBACK | RULES_USER_ADD
        | RULES_USER_UPDATE | RULES_USER_MOVE | RULES_USER_REMOVE => Capability::Operator,
        _ => return None,
    };
    Some(capability)
}

/// Methods that mutate the configuration snapshot; a successful invocation
/// publishes a `config` stream event with the new generation. Read-only
/// checks (`config.test`) and not-yet-implemented operations never mutate.
pub fn is_config_mutating(method: &str) -> bool {
    use methods::*;
    matches!(
        method,
        PROFILE_REFRESH
            | PROFILE_ROLLBACK
            | RULES_USER_ADD
            | RULES_USER_UPDATE
            | RULES_USER_MOVE
            | RULES_USER_REMOVE
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_strings_round_trip() {
        // D-54: every as_str/parse arm, including the Custom branch that no
        // existing test exercised.
        for (capability, text) in [
            (Capability::Read, "read"),
            (Capability::Operator, "operator"),
            (Capability::Admin, "admin"),
            (Capability::Custom("module.x".to_owned()), "custom:module.x"),
        ] {
            assert_eq!(capability.as_str(), text);
            assert_eq!(Capability::parse(text), Some(capability));
        }
        // Malformed shapes are rejected (fail-closed parse).
        assert_eq!(Capability::parse("custom:"), None);
        assert_eq!(Capability::parse("x"), None);
        assert_eq!(Capability::parse("Admin"), None);
    }

    #[test]
    fn custom_capability_serializes_with_prefix() {
        // The wire shape of Custom must match as_str (serde contract §5).
        let frame =
            crate::codec::encode_frame(&Capability::Custom("m.x".to_owned())).expect("encode");
        let decoded: Capability = crate::codec::decode_frame(&frame).expect("decode");
        assert_eq!(decoded, Capability::Custom("m.x".to_owned()));
        // An unknown wire string fails to deserialize (fail-closed).
        let bad = crate::codec::encode_frame(&"nonsense").expect("encode");
        assert!(crate::codec::decode_frame::<Capability>(&bad).is_err());
    }

    #[test]
    fn internal_error_is_retryable_and_carries_message() {
        // D-54: Internal belongs to the retryable set; the constructor
        // preserves the message verbatim.
        let error = IpcError::internal("boom");
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.retryable);
        assert_eq!(error.message, "boom");
    }

    #[test]
    fn error_codes_have_stable_wire_names() {
        // A typo in a wire string breaks GUI<->core compatibility; pin all
        // 13 codes across as_str, Display and the serde shape at once.
        let expected = [
            (ErrorCode::Protocol, "protocol"),
            (ErrorCode::UnknownMethod, "unknown_method"),
            (ErrorCode::InvalidParams, "invalid_params"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::Conflict, "conflict"),
            (ErrorCode::PermissionDenied, "permission_denied"),
            (ErrorCode::CapabilityDenied, "capability_denied"),
            (ErrorCode::ModuleUnavailable, "module_unavailable"),
            (ErrorCode::Timeout, "timeout"),
            (ErrorCode::Cancelled, "cancelled"),
            (ErrorCode::RateLimited, "rate_limited"),
            (ErrorCode::Internal, "internal"),
            (ErrorCode::Io, "io"),
        ];
        for (code, name) in expected {
            assert_eq!(code.as_str(), name);
            let error = IpcError::new(code, "m");
            assert_eq!(error.to_string(), format!("{name}: m"));
            let json = serde_json::to_string(&code).expect("serialize");
            assert_eq!(json, format!("\"{name}\""));
        }
        // The retryable set is pinned on both sides.
        for code in [
            ErrorCode::Timeout,
            ErrorCode::Io,
            ErrorCode::RateLimited,
            ErrorCode::Internal,
        ] {
            assert!(code.retryable(), "{code:?} must be retryable");
        }
        for code in [
            ErrorCode::Protocol,
            ErrorCode::UnknownMethod,
            ErrorCode::InvalidParams,
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::PermissionDenied,
            ErrorCode::CapabilityDenied,
            ErrorCode::ModuleUnavailable,
            ErrorCode::Cancelled,
        ] {
            assert!(!code.retryable(), "{code:?} must not be retryable");
        }
    }

    #[test]
    fn required_capability_covers_every_known_method() {
        // Consistency guard: every method in methods::ALL maps to a
        // capability (a new method without a mapping would be rejected at
        // runtime); unknown methods yield None (fail-closed).
        for method in methods::ALL {
            assert!(
                required_capability(method).is_some(),
                "{method} must map to a capability"
            );
        }
        assert_eq!(required_capability("bogus.method"), None);
        assert_eq!(required_capability(""), None);
    }
}
