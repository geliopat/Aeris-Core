//! TUIC v5 node dispatch slice (PROTO-02, P1 slice E remainder).
//!
//! Wires the proven [`aeris_tuic`] crate — which owns the full transport
//! stack (QUIC quinn + TLS rustls + TUIC v5 framing + RFC 5705 exporter
//! auth + TCP/UDP sessions + heartbeat) — into the connect layer:
//! `TuicNodeSpec` (fail-closed field parsing from one decoded `proxies[]`
//! JSON value) → DNS resolve → crate `connect` (QUIC handshake + auth
//! frame, address by address) → typed tunnel.
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the QUIC endpoint and
//! the auth exporter ride below the dispatcher). The dispatcher's role is
//! node configuration (Mihomo fields → crate options), DNS resolution,
//! error mapping and session lifecycle.
//!
//! # Transport surface (slice E remainder)
//!
//! Proven and served here:
//!
//! * **QUIC connect + auth** — [`connect_tuic`] resolves the node server
//!   (or the `ip` dial override) and calls the crate `connect` per
//!   resolved address. The crate auth is fire-and-forget (Mihomo
//!   semantics: write → FIN; the server validates asynchronously and
//!   closes/rejects later), so connect-time errors are transport-class
//!   ([`aeris_tuic::ErrorKind::Io`], incl. handshake timeouts): those try
//!   the next address (Happy-Eye-Balls style, `dial_transport`
//!   precedent); every other kind is authoritative on a reachable
//!   address (Trojan precedent).
//! * **TCP tunnel** — [`connect_tuic_tcp`] = connect + `dial_tcp`
//!   (Connect command → server response → raw duplex bytes), wrapped in
//!   [`TuicTcpTunnel`]. The connection owns the QUIC endpoint and MUST
//!   outlive the session — the wrapper enforces that ownership.
//! * **UDP** — server-driven, not config-driven: Mihomo hardcodes
//!   `UDP: true` on tuic cards (`af0c8cd6` `NewTuic`), the crate always
//!   exposes `TuicConnection::udp` → `UdpSessionManager::new_session`
//!   (Native = QUIC datagrams with fragmentation, Quic = unidirectional
//!   streams per packet — the `udp-relay-mode` mapping below). The
//!   server echoes the FIRST session's relay mode (SPEC §UDP relaying).
//!   No dispatcher-level gate — Mihomo parity.
//!
//! Fail-closed on everything else (Mihomo `TuicOption` @ `af0c8cd6`):
//!
//! * `token` (TUIC v4 auth) — this slice is v5-only (crate surface) →
//!   [`ConnectError::Unsupported`] when present with content.
//! * `fast-open` (TFO), `reduce-rtt` (0-RTT), `disable-sni` (TLS trust
//!   flip: empty ServerName + skip-verify), `udp-over-stream` (UoT
//!   wrapping), `congestion-controller` / `cwnd` / `bbr-profile` (quic-go
//!   tuning), the quic-go window/stream/datagram fields → no crate
//!   counterpart → [`ConnectError::Unsupported`] when active.
//! * `ech-opts` — Mihomo `enable`-keyed gate; active →
//!   [`ConnectError::Unsupported`].
//! * `tls: false` — QUIC TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent).
//! * TLS trust/profile fields (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`) — not consumed:
//!   the TLS configuration comes from the caller (`Arc<ClientConfig>`,
//!   Trojan/VMess precedent); aeris-config shape-checks them.
//!
//! # Mihomo field mapping (TuicOption, af0c8cd6)
//!
//! * `uuid` + `password` → the v5 credentials (secrets — never logged,
//!   Debug redacted). The UUID must be canonical `8-4-4-4-12` (the crate
//!   parser validates at spec time — fail before DNS).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics).
//! * `ip` → dial-address override: the node server is resolved instead
//!   of `server` (Mihomo: `addr = JoinHostPort(option.Ip, port)`); the
//!   SNI still falls back to `server` (NOT `ip` — Mihomo semantics).
//! * `udp-relay-mode`: `"quic"` → [`UdpRelayMode::Quic`] (unidirectional
//!   streams); `""`/absent/`"native"` → [`UdpRelayMode::Native`]
//!   (QUIC datagrams). Documented strictness deviation: Mihomo silently
//!   maps ANY other string to NATIVE; this slice fails closed on unknown
//!   values (vmess `xudp` precedent — no hidden fallbacks).
//! * `alpn` (string array) → `ConnectOptions::alpn`; absent/null → the
//!   crate default `["h3"]` (Mihomo: nil → `["h3"]`); an EMPTY array is
//!   present and meaningful (Mihomo yaml decode keeps `alpn: []`
//!   distinct from absent → no ALPN extension).
//! * `heartbeat-interval` (int MILLISECONDS) → `ConnectOptions::
//!   heartbeat_interval`; absent/0 → 10s — the Mihomo default
//!   (`HeartbeatInterval <= 0 → 10000`), NOT the crate default 3s
//!   (documented deviation: Mihomo parity wins; Mihomo never disables
//!   the heartbeat). Negative/float → [`ConnectError::InvalidField`].
//!
//! Inert / not consumed (documented, no crate effect):
//!
//! * `request-timeout` — Mihomo v4-only knob (the v5 client ignores it);
//!   this slice is v5-only, so the field is inert exactly as in Mihomo
//!   v5 mode (not consumed, not rejected).
//! * `udp-over-stream-version` — gates nothing without `udp-over-stream`
//!   (which is rejected); consumed only when UoT support lands.
//!
//! # Secret hygiene
//!
//! The UUID and the password are credential material: they are parsed
//! and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors; the
//! spec `Debug` is redacted).
//!
//! [`UdpRelayMode`]: aeris_tuic::UdpRelayMode

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aeris_tuic::{ConnectOptions, ErrorKind, TuicConnection, UdpRelayMode};
use rustls::ClientConfig;

use crate::{ConnectError, TargetSpec};

/// Mihomo default TUIC heartbeat interval (`HeartbeatInterval <= 0 →
/// 10000` ms, `af0c8cd6` `NewTuic`). The crate default (3s) is
/// deliberately overridden — Mihomo parity (module docs).
const MIHOMO_HEARTBEAT_DEFAULT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one TUIC v5 proxy node, sufficient to
/// establish a connection and tunnels. Built from validated config by
/// the caller; this layer does not re-validate the config schema (that
/// is `aeris-config`'s job) but re-checks field shapes fail-closed
/// (defence in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct TuicNodeSpec {
    /// Client UUID credential (secret; never surfaced in diagnostics).
    uuid: String,
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at
    /// connect (also the SNI fallback — NOT the `ip` override).
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// Dial-address override (Mihomo `ip`): when set, this host is
    /// resolved and dialed instead of [`Self::server`]; the SNI still
    /// falls back to `server` (Mihomo semantics).
    pub dial_host: Option<String>,
    /// UDP relay mode (Mihomo `udp-relay-mode`; strict mapping, module
    /// docs).
    pub udp_relay_mode: UdpRelayMode,
    /// TLS ALPN protocols (Mihomo `alpn`). `None` → the crate default
    /// `["h3"]`; `Some(empty)` → no ALPN extension (Mihomo yaml decode
    /// keeps `alpn: []` distinct from absent).
    pub alpn: Option<Vec<String>>,
    /// TUIC heartbeat interval (Mihomo `heartbeat-interval` ms; Mihomo
    /// default 10s applied at parse time — module docs).
    pub heartbeat_interval: Duration,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for TuicNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the UUID and the password are credential material
        // (AGENTS §2).
        f.debug_struct("TuicNodeSpec")
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("dial_host", &self.dial_host)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("alpn", &self.alpn)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("target", &self.target)
            .finish()
    }
}

impl TuicNodeSpec {
    /// Build a [`TuicNodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a missing/
    /// empty or non-canonical `uuid`, an empty `password`, a `token`
    /// (v4), an unknown `udp-relay-mode`, or a feature request the crate
    /// cannot honour (TFO/0-RTT/UoT/CC/quic-go tuning/ECH, `tls: false`)
    /// are rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // UUID: required canonical 8-4-4-4-12 string (the crate parser
        // validates — fail at spec time, before any DNS).
        let uuid = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].uuid"))?;
        if uuid.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].uuid"));
        }
        aeris_tuic::wire::parse_uuid(uuid)
            .map_err(|_| ConnectError::InvalidField("proxies[].uuid"))?;

        // Password: required non-empty string (credential; the crate
        // surfaces an empty password only as a server-side rejection —
        // Aeris rejects it at parse time as a misconfiguration signal,
        // Trojan precedent).
        let password = obj
            .get("password")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].password"))?;
        if password.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].password"));
        }

        // Server identity (re-checked here; aeris-config validated the shape).
        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // SNI (Mihomo: serverName = sni, fallback server; empty = absent).
        let server_name = crate::optional_nonempty_str(obj, "sni", "proxies[].sni")?;

        // Dial-address override (Mihomo `ip`; empty = absent → server).
        let dial_host = crate::optional_nonempty_str(obj, "ip", "proxies[].ip")?;

        // UDP relay mode (strict enum; module docs).
        let udp_relay_mode = parse_udp_relay_mode(obj)?;

        // ALPN (absent → crate default h3; empty array = present).
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        // Heartbeat (int ms; Mihomo default 10s at absent/zero).
        let heartbeat_interval = parse_heartbeat_interval(obj)?;

        // Feature requests the crate cannot honour (fail-closed, module docs).
        reject_unsupported(obj)?;

        // TLS: QUIC TLS is inherent to the protocol; plaintext is a
        // contradiction (Trojan precedent). Raw-value match: a non-bool
        // `tls` fails closed (no silent type downgrade).
        match obj.get("tls") {
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(true)) => {}
            Some(serde_json::Value::Bool(false)) => {
                return Err(ConnectError::Unsupported("tls (plaintext)"));
            }
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        }

        Ok(Self {
            uuid: uuid.to_owned(),
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            dial_host,
            udp_relay_mode,
            alpn,
            heartbeat_interval,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo semantics;
    /// relay mode / ALPN / heartbeat overrides). The spec parser already
    /// validated the credentials, so construction cannot fail in practice;
    /// the error path stays mapped for defence in depth.
    pub(crate) fn connect_options(&self) -> Result<ConnectOptions, ConnectError> {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            &self.uuid,
            self.password.clone(),
        )
        .map_err(ConnectError::Tuic)?;
        opts = opts.with_udp_relay_mode(self.udp_relay_mode);
        if let Some(alpn) = &self.alpn {
            opts = opts.with_alpn(alpn.clone());
        }
        // Always set: the Mihomo default (10s) replaces the crate default
        // (3s) — module docs.
        opts = opts.with_heartbeat(self.heartbeat_interval);
        Ok(opts)
    }

    /// The host to resolve and dial (Mihomo `ip` override, else `server`).
    pub(crate) fn dial_identity(&self) -> &str {
        self.dial_host.as_deref().unwrap_or(&self.server)
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Strict bool field for feature gates: absent/null → false; present must
/// be a JSON bool (defence in depth over the aeris-config shape check).
fn bool_gate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Non-zero integer gate: absent/null/0 → false (inert, crate/Mihomo
/// defaults apply); non-zero integer → true (feature request); float/
/// non-number → [`ConnectError::InvalidField`] at `path`.
fn nonzero_int_gate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(false),
            Some(_) => Ok(true),
            None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Non-empty string gate: absent/null/"" → false (inert); non-empty →
/// true (feature request); non-string → [`ConnectError::InvalidField`]
/// at `path`.
fn nonempty_str_gate(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::String(s)) => Ok(!s.is_empty()),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Mihomo `udp-relay-mode` (strict enum): `"quic"` → Quic (unidirectional
/// streams); `""`/absent/`"native"` → Native (QUIC datagrams). Unknown
/// strings fail closed — documented strictness deviation from Mihomo's
/// silent fallback (module docs).
fn parse_udp_relay_mode(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<UdpRelayMode, ConnectError> {
    match obj.get("udp-relay-mode") {
        None | Some(serde_json::Value::Null) => Ok(UdpRelayMode::Native),
        Some(serde_json::Value::String(s)) => match s.as_str() {
            "" | "native" => Ok(UdpRelayMode::Native),
            "quic" => Ok(UdpRelayMode::Quic),
            _ => Err(ConnectError::InvalidField("proxies[].udp-relay-mode")),
        },
        Some(_) => Err(ConnectError::InvalidField("proxies[].udp-relay-mode")),
    }
}

/// Mihomo `heartbeat-interval` (int ms): absent/0 → the Mihomo default
/// 10s (`HeartbeatInterval <= 0 → 10000`); positive → the value;
/// negative/float → [`ConnectError::InvalidField`] (documented strictness
/// over Mihomo's silent clamp — a negative interval is a misconfiguration
/// signal).
fn parse_heartbeat_interval(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Duration, ConnectError> {
    match obj.get("heartbeat-interval") {
        None | Some(serde_json::Value::Null) => Ok(MIHOMO_HEARTBEAT_DEFAULT),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Duration::from_millis(v as u64)),
            Some(0) => Ok(MIHOMO_HEARTBEAT_DEFAULT),
            Some(_) => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
            None => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
        },
        Some(_) => Err(ConnectError::InvalidField("proxies[].heartbeat-interval")),
    }
}

/// Reject feature requests the crate cannot honour (fail-closed, module
/// docs). Inert values (absent/null/empty strings/zero ints/disabled
/// addon blocks) pass. Field paths are static literals (`ConnectError`
/// discipline — no formatted diagnostics).
fn reject_unsupported(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConnectError> {
    // TUIC v4 auth: this slice is v5-only.
    if let Some(value) = obj.get("token") {
        match value {
            serde_json::Value::Null => {}
            serde_json::Value::String(s) if s.is_empty() => {}
            serde_json::Value::String(_) => {
                return Err(ConnectError::Unsupported("token (TUIC v4)"));
            }
            _ => return Err(ConnectError::InvalidField("proxies[].token")),
        }
    }
    // Bool feature requests (TFO / 0-RTT / disable-sni / MTUD / UoT):
    // (key, unsupported message, type-error path).
    for (key, msg, type_path) in [
        ("fast-open", "fast-open (TFO)", "proxies[].fast-open"),
        ("reduce-rtt", "reduce-rtt (0-RTT)", "proxies[].reduce-rtt"),
        (
            "disable-sni",
            "disable-sni (TLS trust flip)",
            "proxies[].disable-sni",
        ),
        (
            "disable-mtu-discovery",
            "disable-mtu-discovery (quic-go tuning)",
            "proxies[].disable-mtu-discovery",
        ),
        (
            "udp-over-stream",
            "udp-over-stream (UoT)",
            "proxies[].udp-over-stream",
        ),
    ] {
        if bool_gate(obj, key, type_path)? {
            return Err(ConnectError::Unsupported(msg));
        }
    }
    // String feature requests (CC tuning).
    for (key, msg, type_path) in [
        (
            "congestion-controller",
            "congestion-controller (quic-go tuning)",
            "proxies[].congestion-controller",
        ),
        (
            "bbr-profile",
            "bbr-profile (quic-go BBR tuning)",
            "proxies[].bbr-profile",
        ),
    ] {
        if nonempty_str_gate(obj, key, type_path)? {
            return Err(ConnectError::Unsupported(msg));
        }
    }
    // Integer feature requests (quic-go windows / stream / datagram caps).
    for (key, msg, type_path) in [
        (
            "max-udp-relay-packet-size",
            "max-udp-relay-packet-size (quic-go tuning)",
            "proxies[].max-udp-relay-packet-size",
        ),
        (
            "max-open-streams",
            "max-open-streams (quic-go tuning)",
            "proxies[].max-open-streams",
        ),
        (
            "recv-window-conn",
            "recv-window-conn (quic-go tuning)",
            "proxies[].recv-window-conn",
        ),
        (
            "recv-window",
            "recv-window (quic-go tuning)",
            "proxies[].recv-window",
        ),
        (
            "max-datagram-frame-size",
            "max-datagram-frame-size (quic-go tuning)",
            "proxies[].max-datagram-frame-size",
        ),
    ] {
        if nonzero_int_gate(obj, key, type_path)? {
            return Err(ConnectError::Unsupported(msg));
        }
    }
    // Addon block (Mihomo `enable`-keyed gate).
    if crate::enable_gated(obj, "ech-opts", "ech-opts")? {
        return Err(ConnectError::Unsupported("ech-opts"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish and authenticate a TUIC v5 connection to `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: resolve the dial identity (`ip` override, else `server`) → crate
/// `connect` per resolved address (QUIC + TLS + auth frame). The crate
/// auth is fire-and-forget (Mihomo semantics), so connect-time errors are
/// transport-class ([`ErrorKind::Io`], incl. handshake timeouts): those
/// try the next address; every other kind is authoritative (module docs).
/// The returned connection owns the QUIC endpoint: it MUST outlive every
/// session derived from it (TCP tunnels via [`connect_tuic_tcp`], UDP via
/// [`TuicConnection::udp`]).
pub async fn connect_tuic(
    spec: &TuicNodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<TuicConnection, ConnectError> {
    let opts = spec.connect_options()?;
    let addrs = crate::resolve_server(spec.dial_identity(), spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        match aeris_tuic::connect(addr, Arc::clone(&tls), &opts).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.kind() != ErrorKind::Io {
                    // Protocol/config-class — authoritative on a reachable
                    // address (Trojan precedent).
                    return Err(ConnectError::Tuic(err));
                }
                last_err = Some(ConnectError::Tuic(err));
            }
        }
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// A TUIC TCP tunnel: connection + session. The connection owns the QUIC
/// endpoint (it MUST outlive the session); the wrapper enforces that
/// ownership — dropping the tunnel tears down both (session close is
/// best-effort, then the connection close).
pub struct TuicTcpTunnel {
    conn: TuicConnection,
    session: aeris_tuic::TcpSession,
}

impl TuicTcpTunnel {
    /// The underlying connection (UDP manager via [`TuicConnection::udp`],
    /// diagnostics).
    #[must_use]
    pub fn conn(&self) -> &TuicConnection {
        &self.conn
    }

    /// The tunnel session: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn session(&mut self) -> &mut aeris_tuic::TcpSession {
        &mut self.session
    }

    /// Gracefully close the session (idempotent). The connection stays
    /// usable for further tunnels.
    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Establish a TUIC v5 TCP tunnel to `spec.target`: connect + `dial_tcp`
/// (Connect command → server response → raw duplex bytes).
///
/// A server dial refusal surfaces through the session-establishment error
/// (the tunnel already rides an established connection) — authoritative,
/// no cross-address retry.
pub async fn connect_tuic_tcp(
    spec: &TuicNodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<TuicTcpTunnel, ConnectError> {
    let conn = connect_tuic(spec, tls).await?;
    let addr = tuic_target_address(&spec.target)?;
    let session = conn.dial_tcp(&addr).await.map_err(ConnectError::Tuic)?;
    Ok(TuicTcpTunnel { conn, session })
}

/// The target as a TUIC wire [`aeris_tuic::wire::Address`] (domain /
/// IPv4 / bracketed IPv6 + port — the crate parser validates; Mihomo
/// `JoinHostPort` semantics).
fn tuic_target_address(target: &TargetSpec) -> Result<aeris_tuic::wire::Address, ConnectError> {
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    let joined = if target.host.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    aeris_tuic::wire::parse_host_port(&joined).map_err(ConnectError::Tuic)
}

// ---------------------------------------------------------------------------
// Tests (config-shape validation; no network required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    /// Canonical test UUID (not a credential).
    const TEST_UUID: &str = "00000000-0000-0000-0000-000000000001";

    fn tuic_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("uuid".into(), json!(TEST_UUID));
        map.insert("password".into(), json!("test-password"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert!(spec.dial_host.is_none());
        assert_eq!(spec.udp_relay_mode, UdpRelayMode::Native);
        assert!(spec.alpn.is_none());
        // Mihomo default (10s), NOT the crate default (3s).
        assert_eq!(spec.heartbeat_interval, Duration::from_secs(10));
        assert_eq!(spec.dial_identity(), "node.example");
    }

    #[test]
    fn uuid_required_canonical() {
        let err = TuicNodeSpec::from_proxy_json(
            &json!({ "password": "p", "server": "n", "port": 443 }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        // Empty string.
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "uuid": "" })), target()).unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Non-canonical forms (no dashes, wrong length, trailing char).
        let trailing = format!("{TEST_UUID}x");
        for bad in [
            "not-a-uuid",
            "00000000000000000000000000000001",
            trailing.as_str(),
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "uuid": bad })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{bad}");
        }
    }

    #[test]
    fn password_required_nonempty() {
        let err = TuicNodeSpec::from_proxy_json(
            &json!({ "uuid": TEST_UUID, "server": "n", "port": 443 }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "password": "" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn sni_and_ip_mapping() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "sni": "cdn.example", "ip": "1.2.3.4" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        assert_eq!(spec.dial_host.as_deref(), Some("1.2.3.4"));
        // The SNI fallback stays `server`, the dial identity is `ip`
        // (Mihomo semantics).
        assert_eq!(spec.dial_identity(), "1.2.3.4");
        // Empty ip = absent.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "ip": "" })), target()).expect("ok");
        assert!(spec.dial_host.is_none());
    }

    #[test]
    fn udp_relay_mode_strict() {
        for (value, expected) in [
            ("quic", UdpRelayMode::Quic),
            ("native", UdpRelayMode::Native),
            ("", UdpRelayMode::Native),
        ] {
            let spec = TuicNodeSpec::from_proxy_json(
                &tuic_json(json!({ "udp-relay-mode": value })),
                target(),
            )
            .expect("ok");
            assert_eq!(spec.udp_relay_mode, expected, "{value}");
        }
        // Absent → Native (Mihomo default).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert_eq!(spec.udp_relay_mode, UdpRelayMode::Native);
        // Unknown string fails closed (documented strictness deviation).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "udp-relay-mode": "turbo" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Non-string fails closed.
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "udp-relay-mode": 1 })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn alpn_mapping() {
        // Absent → None (crate default ["h3"]).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        assert!(spec.alpn.is_none());
        // Present list.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": ["h3", "h3-29"] })), target())
                .expect("ok");
        assert_eq!(spec.alpn, Some(vec!["h3".to_owned(), "h3-29".to_owned()]));
        // Empty array is present (Mihomo yaml decode keeps it distinct).
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": [] })), target()).expect("ok");
        assert_eq!(spec.alpn, Some(vec![]));
        // Non-string element fails closed.
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "alpn": ["h3", 5] })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn heartbeat_interval_mapping() {
        // Positive ms.
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "heartbeat-interval": 5000 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.heartbeat_interval, Duration::from_millis(5000));
        // 0 → Mihomo default 10s.
        let spec =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "heartbeat-interval": 0 })), target())
                .expect("ok");
        assert_eq!(spec.heartbeat_interval, Duration::from_secs(10));
        // Negative fails closed (documented strictness).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "heartbeat-interval": -1 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn token_v4_rejected() {
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": "legacy-token" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Empty token is inert.
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": "" })), target())
            .expect("inert token");
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "tls": "false" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn unsupported_features_rejected() {
        // Bool feature requests.
        for field in [
            "fast-open",
            "reduce-rtt",
            "disable-sni",
            "disable-mtu-discovery",
            "udp-over-stream",
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: true })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            // false is inert.
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: false })), target())
                .expect("inert bool");
            // Non-bool fails closed.
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "true" })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{field}");
        }
        // String feature requests.
        for field in ["congestion-controller", "bbr-profile"] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "bbr" })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "" })), target())
                .expect("inert empty");
        }
        // Integer feature requests (non-zero rejects, zero inert).
        for field in [
            "max-udp-relay-packet-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "max-datagram-frame-size",
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: 100 })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: 0 })), target())
                .expect("inert zero");
        }
        // Addon block (enable-keyed gate).
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "ech-opts": { "enable": false } })),
            target(),
        )
        .expect("inert ech");
    }

    #[test]
    fn debug_redacts_secrets() {
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains(TEST_UUID),
            "spec debug must redact the uuid: {dbg}"
        );
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the password: {dbg}"
        );
    }

    #[test]
    fn target_address_forms() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        let addr = tuic_target_address(&v6).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Ipv6(_, 443)));
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        let addr = tuic_target_address(&v4).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Ipv4(_, 80)));
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        let addr = tuic_target_address(&domain).expect("ok");
        assert!(matches!(addr, aeris_tuic::wire::Address::Domain { .. }));
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            tuic_target_address(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }

    #[test]
    fn connect_options_built() {
        let spec = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({
                "sni": "cdn.example",
                "udp-relay-mode": "quic",
                "alpn": ["h3"],
                "heartbeat-interval": 7000
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.server_name, "cdn.example");
        assert_eq!(opts.udp_relay_mode, UdpRelayMode::Quic);
        assert_eq!(opts.alpn, vec!["h3".to_owned()]);
        assert_eq!(opts.heartbeat_interval, Duration::from_millis(7000));
        // The password round-trips into the options (crate uses it for the
        // exporter; never logged).
        assert_eq!(opts.password, "test-password");
    }

    // --- D-54 б4: ветки гейтов/дефолтов опций + путь resolve connect_tuic ---

    /// TLS-конфиг с пустым хранилищем доверия: в этих тестах хендшейк не
    /// выполняется (отказ до QUIC-I/O) — важен только тип.
    fn empty_trust_tls() -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("provider versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    #[test]
    fn connect_options_fallbacks_and_defaults() {
        // Минимальный спек: нет sni → SNI-фолбэк = server (ветка замыкания);
        // heartbeat = Mihomo-дефолт 10s (перекрывает crate-дефолт 3s);
        // alpn отсутствует → crate-дефолт ["h3"] (with_alpn не вызывается).
        let spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        let opts = spec.connect_options().expect("options");
        assert_eq!(opts.server_name, "node.example");
        assert_eq!(opts.udp_relay_mode, UdpRelayMode::Native);
        assert_eq!(opts.heartbeat_interval, Duration::from_secs(10));
        assert_eq!(opts.alpn, vec!["h3".to_owned()]);
    }

    #[test]
    fn connect_options_empty_password_fails_closed() {
        // Прямая конструкция в обход парсера (парсер пустой пароль отсекает):
        // crate `ConnectOptions::new` валидирует при конструировании →
        // ConnectError::Tuic из connect_options (до любых адресов/I/O).
        let mut spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        spec.password = String::new();
        let err = spec.connect_options().unwrap_err();
        assert!(
            matches!(err, ConnectError::Tuic(ref e) if e.kind() == ErrorKind::InvalidConfig),
            "{err:?}"
        );
    }

    #[test]
    fn gate_type_error_arms() {
        // nonzero_int_gate: float (as_i64 → None) и не-число.
        for field in [
            "max-open-streams",
            "recv-window",
            "max-udp-relay-packet-size",
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: 1.5 })), target())
                .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField(_)),
                "{field} float"
            );
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ field: "x" })), target())
                .unwrap_err();
            assert!(matches!(err, ConnectError::InvalidField(_)), "{field} str");
        }
        // Отрицательное целое ≠ 0 →feature-запрос (true) → Unsupported.
        let err = TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "recv-window": -5 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // nonempty_str_gate: не-строка.
        let err = TuicNodeSpec::from_proxy_json(
            &tuic_json(json!({ "congestion-controller": 5 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].congestion-controller")
        ));
        // heartbeat: float и не-число.
        for bad in [
            json!({ "heartbeat-interval": 1.5 }),
            json!({ "heartbeat-interval": "x" }),
        ] {
            let err = TuicNodeSpec::from_proxy_json(&tuic_json(bad.clone()), target()).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::InvalidField("proxies[].heartbeat-interval")
                ),
                "{bad}"
            );
        }
        // token: null — инертный; не-строка не-null → InvalidField.
        TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": null })), target())
            .expect("null token inert");
        let err =
            TuicNodeSpec::from_proxy_json(&tuic_json(json!({ "token": 5 })), target()).unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].token")));
    }

    #[tokio::test]
    async fn connect_tuic_resolve_failure_fails_closed() {
        let mut spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        spec.server = "inv@lid host".to_owned();
        let err = connect_tuic(&spec, empty_trust_tls())
            .await
            .expect_err("resolve fails");
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");
    }

    #[tokio::test]
    async fn connect_tuic_invalid_options_propagate_before_io() {
        // Прямая конструкция в обход парсера (парсер пустой пароль отсекает):
        // `connect_options()?` в connect_tuic — Err ДО resolve/адресов/I/O
        // (детерминированно, без единого пакета).
        let mut spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        spec.password = String::new();
        let err = connect_tuic(&spec, empty_trust_tls())
            .await
            .expect_err("invalid options fail fast");
        assert!(
            matches!(err, ConnectError::Tuic(ref e) if e.kind() == ErrorKind::InvalidConfig),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn connect_tuic_io_error_exhausts_addresses() {
        // Blackhole-адрес (сокет-ловушка держит порт: датаграммы поглощаются
        // ОС, без ICMP) → таймаут QUIC-хендшейка (дефолт крейта 10s — срез
        // таймаут не экспонирует) → ErrorKind::Io → ретрай-луп исчерпан →
        // Err(last_err). Guard-таймаут теста: 25s.
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
        let port = sink.local_addr().expect("sink addr").port();
        let mut spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        spec.server = "127.0.0.1".to_owned();
        spec.port = port;
        let res = tokio::time::timeout(
            Duration::from_secs(25),
            connect_tuic(&spec, empty_trust_tls()),
        )
        .await
        .expect("connect completes within guard");
        let err = res.expect_err("blackhole fails");
        assert!(
            matches!(err, ConnectError::Tuic(ref e) if e.kind() == ErrorKind::Io),
            "{err:?}"
        );
        // Ловушка держится до конца теста (датаграмма могла быть в полёте).
        drop(sink);
    }

    #[tokio::test]
    async fn connect_tuic_tcp_resolve_failure_propagates() {
        // TCP-обёртка делегирует `connect_tuic` (отказ до QUIC-I/O): ошибка
        // резолва проходит через `?`-ветку обёртки. (Успешный `dial_tcp`-путь
        // требует ответившего сервера — стенд.)
        let mut spec = TuicNodeSpec::from_proxy_json(&tuic_json(json!({})), target()).expect("ok");
        spec.server = "inv@lid host".to_owned();
        let res = connect_tuic_tcp(&spec, empty_trust_tls()).await;
        // Ok-тип без Debug → `expect_err` неприменим; явный разбор.
        let err = match res {
            Err(e) => e,
            Ok(_) => panic!("resolve fails"),
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");
    }
}
