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
    /// `AerisSvc` service hosts the client endpoint and supervises the core.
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

    pub fn name(self) -> &'static str {
        match self {
            Self::Protocol => "Protocol",
            Self::UnknownMethod => "UnknownMethod",
            Self::InvalidParams => "InvalidParams",
            Self::NotFound => "NotFound",
            Self::Conflict => "Conflict",
            Self::PermissionDenied => "PermissionDenied",
            Self::CapabilityDenied => "CapabilityDenied",
            Self::ModuleUnavailable => "ModuleUnavailable",
            Self::Timeout => "Timeout",
            Self::Cancelled => "Cancelled",
            Self::RateLimited => "RateLimited",
            Self::Internal => "Internal",
            Self::Io => "Io",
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
    /// Answer to a [`ServerMessage::Command`] (endpoint B only: the core
    /// answers a service-issued command; additive v1 variant, contract
    /// §5.1/§4 — endpoint-A sessions never see it).
    CommandResult {
        correlation_id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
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
    /// A command issued to the worker (endpoint B only: the service asks
    /// the core to execute an allowlisted method; additive v1 variant,
    /// contract §5.1/§4 — answered with [`ClientMessage::CommandResult`]).
    Command {
        correlation_id: u64,
        method: String,
        params: serde_json::Value,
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

    /// A service→core command frame (endpoint B, contract §4).
    pub fn command(correlation_id: u64, method: &str, params: serde_json::Value) -> Self {
        Self::Command {
            correlation_id,
            method: method.to_owned(),
            params,
        }
    }
}

impl ClientMessage {
    /// A successful core→service command answer (endpoint B, contract §4).
    pub fn command_result_ok(correlation_id: u64, result: serde_json::Value) -> Self {
        Self::CommandResult {
            correlation_id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// A failed core→service command answer (endpoint B, contract §4).
    pub fn command_result_err(correlation_id: u64, error: IpcError) -> Self {
        Self::CommandResult {
            correlation_id,
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

/// The endpoint-B registration method (contract §4: «первая команда
/// канала — регистрация worker'а (`core.register`)»; §7: the core
/// reports its contract version here). Deliberately OUTSIDE the
/// `methods` allowlist: it exists only on the service↔core channel B
/// and endpoint A rejects it as `unknown_method`.
pub const CORE_REGISTER_METHOD: &str = "core.register";

/// The endpoint-B config-sync method (slice 12-6a): the service pushes
/// its current config snapshot to the registered core worker
/// (`params`: `{ generation: u64, config: <YAML string> }`; answer:
/// `{ applied_generation: u64 }`). Like [`CORE_REGISTER_METHOD`] it is
/// DELIBERATELY OUTSIDE the `methods` allowlist: it exists only on the
/// service↔core channel B (the service initiates it through
/// `CoreChannelServer::issue_command`), and endpoint A rejects it as
/// `unknown_method` — a client can neither call nor route it.
/// Additive v1 change (contract §7: documented here and in STATUS.md).
pub const CORE_CONFIG_SYNC_METHOD: &str = "core.config.sync";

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
    /// The WG leg status read (slice 12-17-iii; the 15th method):
    /// reports the state of every wired WireGuard leg (`params`: `{}`;
    /// answer: `{ legs: [ { name, local_ipv4, allowed_ips, transport,
    /// endpoint, tx_frames, rx_frames } ] }`). Value-free by
    /// construction: transport state, counters and addressing only —
    /// NEVER keys (contract §5.2 / WG-SEC-1). Additive v1 change
    /// (contract §7: documented in IPC-CONTRACT §8 and STATUS.md).
    pub const WG_STATUS: &str = "wg.status";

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
        WG_STATUS,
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
    /// Session-level event: the core became unavailable (contract §6,
    /// slice 12-3c-i). Delivered to every HANDSHAKED session, then the
    /// sessions close — clients reconnect and see the core status
    /// separately from their own connection errors. Like
    /// `events.dropped` it sits OUTSIDE the subscription allowlist:
    /// the delivery is unconditional (session-level, not component).
    pub const CORE_UNAVAILABLE: &str = "core.unavailable";
    /// Session-level event: the service re-derived the endpoint-A DACL
    /// after a console-session change (contract §2, slice 12-3c-ii).
    /// Delivered to every HANDSHAKED session, then the sessions close —
    /// clients reconnect against the re-derived DACL. Like
    /// `core.unavailable` it sits OUTSIDE the subscription allowlist.
    pub const SESSION_RESET: &str = "session.reset";

    /// Streams a client may subscribe to in contract v1.
    pub const ALL: &[&str] = &[STATUS, ERRORS, CONFIG, TRAFFIC, AGGREGATES];
}

/// Minimum capability required by a method (contract §8).
pub fn required_capability(method: &str) -> Option<Capability> {
    use methods::*;
    let capability = match method {
        CORE_PING | STATUS_GET | CONFIG_SNAPSHOT_GET | PROFILE_LIST | RULES_USER_LIST
        | WG_STATUS => Capability::Read,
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

/// Cancellation finalization discipline (AUD-T6-04; contract §6
/// «Отмена» + §8.2 CFG-03/generation + §8.3 config-события): a
/// cancellation noticed after the dispatch returned reports
/// `Cancelled` — WITH ONE exception: a config-mutating method whose
/// outcome is `Ok` has already COMMITTED the mutation, and it keeps
/// its honest outcome:
///
/// - the generation bump is a FACT (CFG-03): rewriting the outcome to
///   `Cancelled` would hide it twice — the config event (§8.3 «сразу
///   при изменении снимка») would be skipped, and a client retry with
///   the stale `expected_generation` would then receive `Conflict`
///   (§8.2) — the client would be told a lie about a snapshot that
///   already changed;
/// - a committed mutation therefore passes its outcome through, and
///   the event publication rides it.
///
/// Non-mutating methods (e.g. `config.test`) KEEP the post-check:
/// nothing committed, so `Cancelled` is the honest report — the
/// skeleton guarantee «Cancel → Cancelled» (§6) holds for every
/// operation that can still be abandoned. A mutating method whose
/// dispatch returned `Err` committed nothing either (the mutations are
/// atomic inside the store, §6 «Гарантии сериализации»), so the
/// cancellation may honestly replace that error as well.
pub fn finalize_cancelled(
    method: &str,
    outcome: Result<serde_json::Value, IpcError>,
    cancelled: bool,
) -> Result<serde_json::Value, IpcError> {
    if cancelled && !(outcome.is_ok() && is_config_mutating(method)) {
        Err(IpcError::new(ErrorCode::Cancelled, "operation cancelled"))
    } else {
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// AUD-T6-04 — the cancellation finalization discipline matrix:
    /// «коммит ⇒ честный исход + событие» for committed mutations,
    /// «отмена ⇒ Cancelled» for everything abandonable.
    #[test]
    fn finalize_cancelled_discipline_matrix() {
        // A committed config mutation keeps its honest outcome even
        // though the cancellation was noticed after the commit: the
        // generation bump is a fact (§8.2) and the config event must
        // publish it (§8.3).
        assert_eq!(
            finalize_cancelled(
                methods::RULES_USER_ADD,
                Ok(json!({ "generation": 2 })),
                true,
            ),
            Ok(json!({ "generation": 2 }))
        );

        // EVERY mutating method shares the discipline (the same
        // discriminator the event publication keys on).
        for method in [
            methods::PROFILE_REFRESH,
            methods::PROFILE_ROLLBACK,
            methods::RULES_USER_ADD,
            methods::RULES_USER_UPDATE,
            methods::RULES_USER_MOVE,
            methods::RULES_USER_REMOVE,
        ] {
            assert_eq!(
                finalize_cancelled(method, Ok(json!({ "generation": 2 })), true),
                Ok(json!({ "generation": 2 })),
                "{method} must keep the committed outcome"
            );
        }

        // A non-mutating outcome is replaced by the cancellation:
        // nothing committed (§6 «Cancel → Cancelled» — the skeleton
        // guarantee holds for every abandonable operation).
        let cancelled_error = Err(IpcError::new(ErrorCode::Cancelled, "operation cancelled"));
        assert_eq!(
            finalize_cancelled(methods::CONFIG_TEST, Ok(json!({ "ok": true })), true),
            cancelled_error
        );

        // PROFILE_SELECT is NOT a mutating method for the discriminator
        // (the generation does not change) — the cancellation replaces.
        assert_eq!(
            finalize_cancelled(
                methods::PROFILE_SELECT,
                Ok(json!({ "generation": 1 })),
                true,
            ),
            cancelled_error
        );

        // A mutating method whose dispatch returned Err committed
        // nothing (atomic replace) — the cancellation may honestly
        // replace that error as well (the pre-existing behaviour).
        assert_eq!(
            finalize_cancelled(
                methods::RULES_USER_ADD,
                Err(IpcError::new(ErrorCode::Conflict, "stale generation")),
                true,
            ),
            cancelled_error
        );

        // Without the cancellation the outcome passes through
        // unchanged (both methods, both polarities).
        assert_eq!(
            finalize_cancelled(
                methods::RULES_USER_ADD,
                Ok(json!({ "generation": 2 })),
                false
            ),
            Ok(json!({ "generation": 2 }))
        );
        let conflict = Err(IpcError::new(ErrorCode::Conflict, "stale generation"));
        assert_eq!(
            finalize_cancelled(methods::RULES_USER_ADD, conflict, false),
            Err(IpcError::new(ErrorCode::Conflict, "stale generation"))
        );
    }
}
