//! Hysteria2 node dispatch slice (PROTO-02, P1 slice D remainder).
//!
//! Wires the proven [`aeris_hysteria2`] crate — which owns the full
//! transport stack (QUIC quinn + TLS rustls + auth h3 + obfuscation
//! salamander/gecko + CC brutal/bbr/reno + TCP/UDP sessions) — into the
//! connect layer: `Hysteria2NodeSpec` (fail-closed field parsing from one
//! decoded `proxies[]` JSON value) → DNS resolve → crate `connect`
//! (QUIC handshake + auth, address by address) → typed tunnel.
//!
//! Unlike the Trojan/VMess/ss2022 slices the dispatcher performs NO TLS
//! upgrade itself: the crate owns the whole stack (the UDP socket is
//! created inside the crate and the obfuscation wrapper sits below QUIC).
//! The dispatcher's role is node configuration (Mihomo fields → crate
//! options), DNS resolution, error mapping and session lifecycle.
//!
//! # Transport surface (slice D remainder)
//!
//! Proven and served here:
//!
//! * **QUIC connect + auth** — [`connect_hysteria2`] resolves the node
//!   server and calls the crate `connect` per resolved address.
//!   Transport-class errors ([`aeris_hysteria2::ErrorKind::Io`] — which
//!   includes handshake timeouts, the crate folds them into Io) try the
//!   next address (Happy-Eye-Balls style, `dial_transport` precedent);
//!   protocol-class errors (`AuthFailed`, `Unsupported`, `InvalidConfig`,
//!   …) are authoritative on a reachable address (no cross-family retry,
//!   Trojan precedent).
//! * **TCP tunnel** — [`connect_hysteria2_tcp`] = connect + `dial_tcp`
//!   (request/response `0x401` handshake + raw duplex bytes), wrapped in
//!   [`Hysteria2TcpTunnel`]. The connection owns the QUIC endpoint and
//!   MUST outlive the session — the wrapper enforces that ownership.
//! * **UDP** — server-driven, not config-driven: Mihomo hardcodes
//!   `UDP: true` on hysteria2 cards (`af0c8cd6` `NewHysteria2`), the real
//!   gate is the auth response (`Hysteria-UDP` → `AuthInfo::udp_enabled`).
//!   Access: [`Hysteria2Connection::udp`] → `UdpSessionManager::
//!   new_session` → per-datagram addressing (`UdpSession::send(data,
//!   "host:port")` / `recv() -> UdpRecv`). No dispatcher-level gate —
//!   Mihomo parity.
//!
//! Fail-closed on everything else (Mihomo `Hysteria2Option` @ `af0c8cd6`):
//!
//! * `up`/`down` bandwidth strings — the crate surface takes numeric
//!   byte limits (`ConnectOptions::client_rx`, `CcConfig::max_tx`); the
//!   Mihomo `utils.StringToBps` unit parser is not part of the crate →
//!   [`ConnectError::Unsupported`] (parity queue item, documented).
//! * `ports`/`hop-interval` (port hopping), `cwnd`/`bbr-profile`
//!   (quic-go BBR tuning), `udp-mtu`, the quic-go receive-window fields —
//!   no crate counterpart → [`ConnectError::Unsupported`] when present
//!   with content (non-empty string / non-zero integer; zeros inert).
//! * `realm-opts` / `ech-opts` — Mihomo `enable`-keyed gate (`af0c8cd6`:
//!   active ONLY when `enable: true`; `enable: false`/absent = inert) →
//!   [`ConnectError::Unsupported`] when active.
//! * `tls: false` — QUIC TLS is inherent to the protocol →
//!   [`ConnectError::Unsupported`] (Trojan precedent).
//! * TLS trust/profile fields (`skip-cert-verify`, `fingerprint`,
//!   `certificate`, `private-key`, `name-cert-verify`, `alpn`) — not
//!   consumed: the TLS configuration comes from the caller
//!   (`Arc<ClientConfig>`, Trojan/VMess precedent; the crate forces the
//!   protocol-mandated `h3` ALPN); aeris-config shape-checks them.
//!
//! # Mihomo field mapping (Hysteria2Option, af0c8cd6)
//!
//! * `password` → the auth password (secret — never logged, Debug
//!   redacted).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / certificate name (empty/absent → `server`, Mihomo
//!   semantics).
//! * `obfs` (`""`/absent → none; `salamander`/`gecko`) + `obfs-password`
//!   (required non-empty when obfs is set — Mihomo errors "missing obfs
//!   password") + `obfs-min-packet-size` / `obfs-max-packet-size` (gecko;
//!   0/absent → crate defaults) → [`ObfsConfig`]. The obfuscation PSK is
//!   SEPARATE from the auth password (official config semantics).
//! * `handshake-timeout` (int seconds) → `ConnectOptions::
//!   handshake_timeout`; absent/0 → crate default 10s (Mihomo Go zero
//!   value = default); negative → [`ConnectError::InvalidField`].
//!
//! # Async caveat
//!
//! The crate `connect` takes `&mut dyn Rng` (auth padding); the
//! dispatcher supplies [`aeris_hysteria2::OsRng`] internally. The
//! resulting future is `!Send` (the trait object is not declared Send) —
//! await it inline or on a `LocalSet` (slice D harness precedent).
//!
//! # Secret hygiene
//!
//! The auth password and the obfuscation PSK are secret material: they
//! are parsed and used but never logged and never included in error
//! diagnostics (AGENTS §2, SPECIFICATION §7; only field paths appear in
//! errors; the spec `Debug` is redacted).

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use aeris_hysteria2::{ConnectOptions, ErrorKind, Hysteria2Connection, ObfsConfig};
use rustls::ClientConfig;

use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Hysteria2 proxy node, sufficient to
/// establish a connection and tunnels. Built from validated config by the
/// caller; this layer does not re-validate the config schema (that is
/// `aeris-config`'s job) but re-checks field shapes fail-closed (defence
/// in depth, `TrojanNodeSpec` precedent).
#[derive(Clone)]
pub struct Hysteria2NodeSpec {
    /// Auth password (secret; never surfaced in diagnostics).
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// TLS SNI / certificate name (Mihomo `sni`). `None` (or empty)
    /// defaults to [`Self::server`] (Mihomo semantics).
    pub server_name: Option<String>,
    /// Wire obfuscation (Mihomo `obfs`/`obfs-password`/gecko sizes). The
    /// crate `Debug` redacts the obfuscation password.
    pub obfs: ObfsConfig,
    /// QUIC handshake + auth timeout override (Mihomo `handshake-timeout`
    /// seconds). `None` → crate default 10s.
    pub handshake_timeout: Option<Duration>,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Hysteria2NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the auth password is secret material (AGENTS §2);
        // ObfsConfig's Debug redacts the obfuscation password itself.
        f.debug_struct("Hysteria2NodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("obfs", &self.obfs)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("target", &self.target)
            .finish()
    }
}

impl Hysteria2NodeSpec {
    /// Build a [`Hysteria2NodeSpec`] from one already-decoded `proxies[]`
    /// JSON value (as exposed by `aeris-config::ConfigDocument::proxies`).
    /// The destination `target` is supplied by the caller — routing is a
    /// separate concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): a missing/
    /// empty `password`, an `obfs` type without its password, a non-`h3`-
    /// inexpressible feature request (`up`/`down`, port hopping, realm,
    /// ECH, BBR tuning, QUIC window fields), or `tls: false` are rejected
    /// rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the auth credential; the
        // crate surfaces an empty password only as a server-side auth
        // failure — Aeris rejects it at parse time as a misconfiguration
        // signal, Trojan precedent).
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

        // Obfuscation (Mihomo flat fields; the obfuscation PSK is separate
        // from the auth password — official config semantics).
        let obfs = parse_obfs(obj)?;

        // handshake-timeout (int seconds): absent/0 → crate default;
        // negative → fail-closed.
        let handshake_timeout =
            positive_seconds(obj, "handshake-timeout", "proxies[].handshake-timeout")?
                .map(Duration::from_secs);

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
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            obfs,
            handshake_timeout,
            target,
        })
    }

    /// The crate connect options (SNI fallback = server, Mihomo semantics;
    /// obfuscation + handshake timeout overrides).
    pub(crate) fn connect_options(&self) -> ConnectOptions {
        let mut opts = ConnectOptions::new(
            self.server_name
                .clone()
                .unwrap_or_else(|| self.server.clone()),
            self.password.clone(),
        );
        opts = opts.with_obfs(self.obfs.clone());
        if let Some(timeout) = self.handshake_timeout {
            // Pub field (no builder on the crate surface for this one).
            opts.handshake_timeout = timeout;
        }
        opts
    }
}

// ---------------------------------------------------------------------------
// Config-shape helpers (static diagnostic paths — ConnectError discipline)
// ---------------------------------------------------------------------------

/// Non-negative integer field: absent/null/0 → 0 (crate default); positive
/// → the value as `usize`; negative/float/non-integer →
/// [`ConnectError::InvalidField`] at `path`.
fn nonneg_int(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<usize, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ConnectError::InvalidField(path)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional positive integer field (seconds): absent/null/0 → `None`
/// (Mihomo Go zero value = "use default"); positive → the value; negative/
/// float/non-integer → [`ConnectError::InvalidField`] at `path`.
fn positive_seconds(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<u64>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => match n.as_i64() {
            Some(v) if v > 0 => Ok(Some(v as u64)),
            Some(0) => Ok(None),
            Some(_) | None => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Obfuscation PSK: required non-empty string when obfs is set (Mihomo
/// "missing obfs password"); absent → [`ConnectError::MissingField`],
/// empty → [`ConnectError::InvalidField`].
fn obfs_password(obj: &serde_json::Map<String, serde_json::Value>) -> Result<String, ConnectError> {
    match obj.get("obfs-password") {
        None => Err(ConnectError::MissingField("proxies[].obfs-password")),
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(ConnectError::InvalidField("proxies[].obfs-password")),
    }
}

/// Mihomo flat obfuscation fields (`obfs` type + `obfs-password` + gecko
/// sizes) → [`ObfsConfig`]. Unknown type strings fail closed (Mihomo
/// errors "unknown obfs type").
fn parse_obfs(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<ObfsConfig, ConnectError> {
    let obfs_type = match obj.get("obfs") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].obfs")),
    };
    match obfs_type {
        "" => Ok(ObfsConfig::None),
        "salamander" => Ok(ObfsConfig::Salamander {
            password: obfs_password(obj)?,
        }),
        "gecko" => Ok(ObfsConfig::Gecko {
            password: obfs_password(obj)?,
            min_packet_size: nonneg_int(
                obj,
                "obfs-min-packet-size",
                "proxies[].obfs-min-packet-size",
            )?,
            max_packet_size: nonneg_int(
                obj,
                "obfs-max-packet-size",
                "proxies[].obfs-max-packet-size",
            )?,
        }),
        _ => Err(ConnectError::InvalidField("proxies[].obfs")),
    }
}

/// Reject feature requests the crate cannot honour (fail-closed, module
/// docs). Inert values (absent/null/empty strings/zero ints/disabled
/// addon blocks) pass.
fn reject_unsupported(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConnectError> {
    // Non-empty string feature requests.
    for (key, path) in [
        ("up", "up/down bandwidth (StringToBps parity queue)"),
        ("down", "up/down bandwidth (StringToBps parity queue)"),
        ("ports", "ports (port hopping)"),
        ("hop-interval", "hop-interval (port hopping)"),
        ("bbr-profile", "bbr-profile (quic-go BBR tuning)"),
    ] {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) if s.is_empty() => {}
            Some(serde_json::Value::String(_)) => {
                return Err(ConnectError::Unsupported(path));
            }
            Some(_) => return Err(ConnectError::InvalidField(static_path_of(key))),
        }
    }
    // Non-zero integer feature requests (cwnd/udp-mtu/quic-go windows).
    for (key, path) in [
        ("cwnd", "cwnd (quic-go BBR tuning)"),
        ("udp-mtu", "udp-mtu"),
        (
            "initial-stream-receive-window",
            "initial-stream-receive-window (quic-go tuning)",
        ),
        (
            "max-stream-receive-window",
            "max-stream-receive-window (quic-go tuning)",
        ),
        (
            "initial-connection-receive-window",
            "initial-connection-receive-window (quic-go tuning)",
        ),
        (
            "max-connection-receive-window",
            "max-connection-receive-window (quic-go tuning)",
        ),
    ] {
        match obj.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Number(n)) => {
                if n.as_i64().unwrap_or(0) != 0 {
                    return Err(ConnectError::Unsupported(path));
                }
            }
            Some(_) => return Err(ConnectError::InvalidField(static_path_of(key))),
        }
    }
    // Addon blocks (Mihomo `enable`-keyed gate @ af0c8cd6: `ECHOptions` /
    // `Hysteria2RealmOption` are active only when `enable: true`).
    for (key, path) in [("realm-opts", "realm-opts"), ("ech-opts", "ech-opts")] {
        if crate::enable_gated(obj, key, path)? {
            return Err(ConnectError::Unsupported(path));
        }
    }
    Ok(())
}

/// Diagnostic path for a non-string/non-number value on a known Mihomo
/// key. The paths are static literals collected here so the helpers above
/// keep the `&'static str` ConnectError discipline.
fn static_path_of(key: &str) -> &'static str {
    match key {
        "up" => "proxies[].up",
        "down" => "proxies[].down",
        "ports" => "proxies[].ports",
        "hop-interval" => "proxies[].hop-interval",
        "bbr-profile" => "proxies[].bbr-profile",
        "cwnd" => "proxies[].cwnd",
        "udp-mtu" => "proxies[].udp-mtu",
        "initial-stream-receive-window" => "proxies[].initial-stream-receive-window",
        "max-stream-receive-window" => "proxies[].max-stream-receive-window",
        "initial-connection-receive-window" => "proxies[].initial-connection-receive-window",
        "max-connection-receive-window" => "proxies[].max-connection-receive-window",
        // J (D-54 б4): фолбэк недостижим — вызовы идут только с ключей
        // фиксированных списков выше (строковые/целые гейты).
        _ => "proxies[]",
    }
}

// ---------------------------------------------------------------------------
// Connect paths (the crate owns the transport; dispatch owns config+DNS)
// ---------------------------------------------------------------------------

/// Establish and authenticate a Hysteria2 connection to `spec` using the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: resolve the server → crate `connect` per resolved address (QUIC +
/// TLS + auth h3). Transport-class errors ([`ErrorKind::Io`], including
/// handshake timeouts) try the next address; protocol-class errors are
/// authoritative (module docs). The returned connection owns the QUIC
/// endpoint: it MUST outlive every session derived from it (TCP tunnels via
/// [`connect_hysteria2_tcp`], UDP via [`Hysteria2Connection::udp`]).
///
/// The future is `!Send` (the crate `connect` takes `&mut dyn Rng`) —
/// await inline or on a `LocalSet` (module docs).
pub async fn connect_hysteria2(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2Connection, ConnectError> {
    let opts = spec.connect_options();
    let addrs = crate::resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // OsRng: production randomness for the auth padding (the crate
        // injects Rng for testability; dispatch always uses the OS CSPRNG).
        let mut rng = aeris_hysteria2::OsRng;
        match aeris_hysteria2::connect(addr, Arc::clone(&tls), &opts, &mut rng).await {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if err.kind() != ErrorKind::Io {
                    // Protocol-class (auth/capability/config) — authoritative
                    // on a reachable address (Trojan precedent).
                    return Err(ConnectError::Hysteria2(err));
                }
                last_err = Some(ConnectError::Hysteria2(err));
            }
        }
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// A Hysteria2 TCP tunnel: connection + session. The connection owns the
/// QUIC endpoint (it MUST outlive the session); the wrapper enforces that
/// ownership — dropping the tunnel tears down both (session close is
/// best-effort FIN/stop, then the connection close).
pub struct Hysteria2TcpTunnel {
    conn: Hysteria2Connection,
    session: aeris_hysteria2::TcpSession,
}

impl Hysteria2TcpTunnel {
    /// The underlying connection (UDP manager via [`Hysteria2Connection::udp`],
    /// auth info, diagnostics).
    #[must_use]
    pub fn conn(&self) -> &Hysteria2Connection {
        &self.conn
    }

    /// The tunnel session: duplex target bytes (`read`/`write`).
    #[must_use]
    pub fn session(&mut self) -> &mut aeris_hysteria2::TcpSession {
        &mut self.session
    }

    /// Gracefully close the session (FIN on send, stop on receive;
    /// idempotent). The connection stays usable for further tunnels.
    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Establish a Hysteria2 TCP tunnel to `spec.target`: connect + `dial_tcp`
/// (request/response `0x401` handshake, then raw duplex bytes).
///
/// A server dial refusal ([`aeris_hysteria2::ErrorKind::DialFailed`], the
/// server's message travels in the error context) is authoritative — the
/// tunnel already rides an established connection.
pub async fn connect_hysteria2_tcp(
    spec: &Hysteria2NodeSpec,
    tls: Arc<ClientConfig>,
) -> Result<Hysteria2TcpTunnel, ConnectError> {
    let conn = connect_hysteria2(spec, tls).await?;
    let addr = hysteria2_target_addr(&spec.target)?;
    let mut rng = aeris_hysteria2::OsRng;
    let session = conn
        .dial_tcp(&addr, &mut rng)
        .await
        .map_err(ConnectError::Hysteria2)?;
    Ok(Hysteria2TcpTunnel { conn, session })
}

/// The target as a hysteria2 wire address string ("host:port"; IPv6
/// literals bracketed — Mihomo `JoinHostPort` semantics). The string is
/// opaque on the wire (the server hands it to its dialer).
fn hysteria2_target_addr(target: &TargetSpec) -> Result<String, ConnectError> {
    if target.host.parse::<Ipv6Addr>().is_ok() {
        return Ok(format!("[{}]:{}", target.host, target.port));
    }
    if target.host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    Ok(format!("{}:{}", target.host, target.port))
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

    fn hy2_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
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
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert_eq!(spec.obfs, ObfsConfig::None);
        assert!(spec.handshake_timeout.is_none());
    }

    #[test]
    fn sni_maps_to_server_name() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
        // Empty sni = absent (Mihomo semantics: fallback to server).
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "sni": "" })), target())
            .expect("ok");
        assert!(spec.server_name.is_none());
    }

    #[test]
    fn password_required_nonempty() {
        let err =
            Hysteria2NodeSpec::from_proxy_json(&json!({ "server": "n", "port": 443 }), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_salamander_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Salamander {
                password: "obfs-psk".to_owned()
            }
        );
        // Missing obfs password (Mihomo "missing obfs password").
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        // Empty obfs password fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_gecko_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko",
                "obfs-password": "obfs-psk",
                "obfs-min-packet-size": 200,
                "obfs-max-packet-size": 1400
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "obfs-psk".to_owned(),
                min_packet_size: 200,
                max_packet_size: 1400,
            }
        );
        // Sizes absent/0 → crate defaults (0).
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "gecko", "obfs-password": "p" })),
            target(),
        )
        .expect("ok");
        assert_eq!(
            spec.obfs,
            ObfsConfig::Gecko {
                password: "p".to_owned(),
                min_packet_size: 0,
                max_packet_size: 0,
            }
        );
        // Negative size fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko", "obfs-password": "p", "obfs-min-packet-size": -1
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn obfs_unknown_type_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "xor", "obfs-password": "p" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Empty obfs type = none, password not required.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "obfs": "" })), target())
            .expect("ok");
        assert_eq!(spec.obfs, ObfsConfig::None);
    }

    #[test]
    fn handshake_timeout_mapping() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 15 })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.handshake_timeout, Some(Duration::from_secs(15)));
        // 0 = Mihomo Go zero value → crate default.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 0 })),
            target(),
        )
        .expect("ok");
        assert!(spec.handshake_timeout.is_none());
        // Negative fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": -5 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_plaintext_rejected() {
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Absent tls is fine (QUIC TLS is inherent).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        // Non-bool tls fails closed (no silent type downgrade).
        let err =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "tls": "false" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn unsupported_features_rejected() {
        // Bandwidth strings.
        for field in ["up", "down"] {
            let err = Hysteria2NodeSpec::from_proxy_json(
                &hy2_json(json!({ field: "100 Mbps" })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
            // Empty string is inert.
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ field: "" })), target())
                .expect("inert");
        }
        // Port hopping.
        for field in ["ports", "hop-interval"] {
            let err = Hysteria2NodeSpec::from_proxy_json(
                &hy2_json(json!({ field: "20000-30000" })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
        }
        // BBR tuning + udp-mtu + quic-go windows.
        for (field, value) in [
            ("cwnd", json!(64)),
            ("bbr-profile", json!("default")),
            ("udp-mtu", json!(1400)),
            ("initial-stream-receive-window", json!(1)),
            ("max-stream-receive-window", json!(1)),
            ("initial-connection-receive-window", json!(1)),
            ("max-connection-receive-window", json!(1)),
        ] {
            let err =
                Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ field: value })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "{field}");
        }
        // Zero ints are inert.
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "cwnd": 0, "udp-mtu": 0 })), target())
            .expect("inert zeros");
        // Addon blocks (Mihomo `enable`-keyed gate).
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": true } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": true, "config": "abc" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Inert addon blocks pass: `enable: false`, empty objects, absent.
        Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "realm-opts": { "enable": false }, "ech-opts": {} })),
            target(),
        )
        .expect("inert addons");
        // A null addon block is inert (Mihomo zero-value struct).
        Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "realm-opts": null })), target())
            .expect("null addon");
        // Non-bool `enable` fails closed.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "ech-opts": { "enable": "true" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn debug_redacts_secrets() {
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "obfs-psk-secret" })),
            target(),
        )
        .expect("ok");
        let dbg = format!("{spec:?}");
        assert!(
            !dbg.contains("test-password"),
            "spec debug must redact the auth password: {dbg}"
        );
        assert!(
            !dbg.contains("obfs-psk-secret"),
            "spec debug must redact the obfs password: {dbg}"
        );
    }

    #[test]
    fn target_addr_brackets_ipv6() {
        let v6 = TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&v6).unwrap(), "[::1]:443");
        let v4 = TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        };
        assert_eq!(hysteria2_target_addr(&v4).unwrap(), "127.0.0.1:80");
        let domain = TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        };
        assert_eq!(hysteria2_target_addr(&domain).unwrap(), "example.com:443");
        let empty = TargetSpec {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            hysteria2_target_addr(&empty),
            Err(ConnectError::InvalidTarget)
        ));
    }

    // --- D-54 б4: опции, ветки типов хелперов, пути connect ---------------

    /// TLS-конфиг с пустым хранилищем доверия: в этих тестах QUIC-хендшейк
    /// не выполняется (отказ до handshake) — важен только тип.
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
    fn connect_options_matrix() {
        // Минимальный спек: SNI-фолбэк = server (ветка замыкания); obfs none;
        // без таймаут-оверрайда → crate-дефолт 10s.
        let spec = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        let opts = spec.connect_options();
        assert_eq!(opts.server_name, "node.example");
        assert_eq!(opts.obfs, ObfsConfig::None);
        assert_eq!(opts.handshake_timeout, Duration::from_secs(10));
        // Полный спек: sni → SNI; salamander obfs; таймаут-оверрайд.
        let spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "sni": "cdn.example",
                "obfs": "salamander",
                "obfs-password": "obfs-psk",
                "handshake-timeout": 5
            })),
            target(),
        )
        .expect("ok");
        let opts = spec.connect_options();
        assert_eq!(opts.server_name, "cdn.example");
        assert_eq!(
            opts.obfs,
            ObfsConfig::Salamander {
                password: "obfs-psk".to_owned()
            }
        );
        assert_eq!(opts.handshake_timeout, Duration::from_secs(5));
    }

    #[test]
    fn helper_type_error_arms() {
        // nonneg_int: gecko-размеры не-числом.
        let err = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko", "obfs-password": "p", "obfs-min-packet-size": "x"
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].obfs-min-packet-size")
        ));
        // positive_seconds: не-число и float (as_i64 → None).
        for bad in [
            json!({ "handshake-timeout": "x" }),
            json!({ "handshake-timeout": 1.5 }),
        ] {
            let err =
                Hysteria2NodeSpec::from_proxy_json(&hy2_json(bad.clone()), target()).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConnectError::InvalidField("proxies[].handshake-timeout")
                ),
                "{bad}"
            );
        }
        // parse_obfs: не-строковый тип обфускации.
        let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ "obfs": 5 })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField("proxies[].obfs")));
    }

    #[test]
    fn static_path_wrong_type_matrix() {
        // Строковые гейты: не-строковое значение → InvalidField(стат-путь).
        for (field, path) in [
            ("up", "proxies[].up"),
            ("down", "proxies[].down"),
            ("ports", "proxies[].ports"),
            ("hop-interval", "proxies[].hop-interval"),
            ("bbr-profile", "proxies[].bbr-profile"),
        ] {
            let err = Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ field: 5 })), target())
                .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField(p) if p == path),
                "{field}: {err:?}"
            );
        }
        // Целые гейты: не-числовое значение → InvalidField(стат-путь).
        for (field, path) in [
            ("cwnd", "proxies[].cwnd"),
            ("udp-mtu", "proxies[].udp-mtu"),
            (
                "initial-stream-receive-window",
                "proxies[].initial-stream-receive-window",
            ),
            (
                "max-stream-receive-window",
                "proxies[].max-stream-receive-window",
            ),
            (
                "initial-connection-receive-window",
                "proxies[].initial-connection-receive-window",
            ),
            (
                "max-connection-receive-window",
                "proxies[].max-connection-receive-window",
            ),
        ] {
            let err =
                Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({ field: "x" })), target())
                    .unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField(p) if p == path),
                "{field}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn connect_hysteria2_resolve_failure_fails_closed() {
        let mut spec =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        spec.server = "inv@lid host".to_owned();
        let err = connect_hysteria2(&spec, empty_trust_tls())
            .await
            .expect_err("resolve fails");
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");
    }

    #[tokio::test]
    async fn connect_hysteria2_invalid_obfs_authoritative() {
        // Парсер проверяет лишь непустоту PSK; crate-конструкция ObfsSocket
        // валидирует >= 4 байта / gecko-размеры → InvalidConfig (≠ Io) →
        // авторитетная ветка connect_hysteria2 (возврат без ретрая адресов).
        // Детерминированно и быстро: валидация до QUIC-handshake.
        let mut spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "obfs": "salamander", "obfs-password": "abc" })),
            target(),
        )
        .expect("ok");
        spec.server = "127.0.0.1".to_owned();
        let err = connect_hysteria2(&spec, empty_trust_tls())
            .await
            .expect_err("short psk fails");
        assert!(
            matches!(err, ConnectError::Hysteria2(ref e) if e.kind() == ErrorKind::InvalidConfig),
            "{err:?}"
        );
        // Gecko: min > max.
        let mut spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({
                "obfs": "gecko", "obfs-password": "abcd",
                "obfs-min-packet-size": 100, "obfs-max-packet-size": 50
            })),
            target(),
        )
        .expect("ok");
        spec.server = "127.0.0.1".to_owned();
        let err = connect_hysteria2(&spec, empty_trust_tls())
            .await
            .expect_err("inverted gecko sizes fail");
        assert!(
            matches!(err, ConnectError::Hysteria2(ref e) if e.kind() == ErrorKind::InvalidConfig),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn connect_hysteria2_io_error_exhausts_addresses() {
        // Blackhole-адрес (сокет-ловушка держит порт: датаграммы поглощаются
        // ОС, без ICMP) + handshake-timeout 1s → таймаут quinn → Io →
        // ретрай-луп исчерпан → Err(last_err).
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("sink bind");
        let port = sink.local_addr().expect("sink addr").port();
        let mut spec = Hysteria2NodeSpec::from_proxy_json(
            &hy2_json(json!({ "handshake-timeout": 1 })),
            target(),
        )
        .expect("ok");
        spec.server = "127.0.0.1".to_owned();
        spec.port = port;
        let res = tokio::time::timeout(
            Duration::from_secs(8),
            connect_hysteria2(&spec, empty_trust_tls()),
        )
        .await
        .expect("connect completes within guard");
        let err = res.expect_err("blackhole fails");
        assert!(
            matches!(err, ConnectError::Hysteria2(ref e) if e.kind() == ErrorKind::Io),
            "{err:?}"
        );
        // Ловушка держится до конца теста.
        drop(sink);
    }

    #[tokio::test]
    async fn connect_hysteria2_tcp_resolve_failure_propagates() {
        // TCP-обёртка делегирует `connect_hysteria2` (отказ до QUIC-I/O):
        // ошибка резолва проходит через `?`-ветку обёртки. (Успешный
        // `dial_tcp`-путь требует ответившего сервера — стенд.)
        let mut spec =
            Hysteria2NodeSpec::from_proxy_json(&hy2_json(json!({})), target()).expect("ok");
        spec.server = "inv@lid host".to_owned();
        let res = connect_hysteria2_tcp(&spec, empty_trust_tls()).await;
        // Ok-тип без Debug → `expect_err` неприменим; явный разбор.
        let err = match res {
            Err(e) => e,
            Ok(_) => panic!("resolve fails"),
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");
    }
}
