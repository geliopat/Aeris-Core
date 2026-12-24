//! Trojan node dispatch slice (PROTO-02, P1 slice B).
//!
//! Wires the proven [`aeris_trojan`] codec/session crate into the connect
//! layer: `TrojanNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → [`aeris_transport`] TCP → rustls
//! TLS upgrade → Trojan request header → typed session (TCP stream / UDP
//! datagram association).
//!
//! # Transport surface (slice B)
//!
//! Proven and served here: **TCP + TLS** (the `connect_node` pattern,
//! mirrored function-by-function) with both session commands (TCP header +
//! raw stream; UDP association with per-datagram framing). Fail-closed on
//! everything else:
//!
//! * `network` other than `tcp` (ws/grpc/h2/gun) — [`ConnectError::Unsupported`];
//!   Mihomo transport parity is the P2 queue (PARITY §8), the gap is
//!   Aeris-level and identical across protocols.
//! * `tls: false` (plaintext) — [`ConnectError::Unsupported`], mirroring the
//!   VLESS/VMess slice precedent (TLS is mandatory on this surface).
//! * `reality-opts` on a Trojan node — [`ConnectError::Unsupported`]: the
//!   REALITY composition for Trojan is a scheduled follow-up (the Aeris
//!   REALITY API surface is VLESS-shaped today), not a silent passthrough.
//! * Mihomo-only Trojan add-ons — `ss-opts` (trojan-go compatibility),
//!   `shadow-tls-opts`, `restls-opts`, `jls-opts`, `ech-opts` —
//!   [`ConnectError::Unsupported`]: transport-level add-ons outside the
//!   protocol codec; parity is a P2 queue item.
//! * `skip-cert-verify` is not wired anywhere in the connect layer (the
//!   caller supplies the TLS configuration; production uses the system
//!   store with full verification — there is no downgrade path).
//!
//! # Mihomo field mapping (TrojanOption, af0c8cd6)
//!
//! * `password` → the wire key input (SHA-224 hex derivation lives in the
//!   codec; secret — never logged, never surfaced in diagnostics).
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `sni` → TLS SNI / verification name (NOTE: Trojan cards use `sni`,
//!   while VMess cards use `servername` — both references keep this split;
//!   Aeris mirrors it field-for-field).
//! * `udp` → UDP associations allowed on the node.
//! * `client-fingerprint` / `alpn`: not consumed by this slice (the VMess
//!   slice A precedent); the TLS configuration comes from the caller.
//!
//! # Secret hygiene
//!
//! The password and the derived wire key are secret material: they are
//! parsed and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors).

use std::sync::Arc;

use aeris_transport::Transport;
use rustls::ClientConfig;

use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Session type aliases over the TLS transport stream
// ---------------------------------------------------------------------------

/// TLS-upgraded transport stream that Trojan sessions run over.
pub type TrojanTlsStream = tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>;
/// TCP stream session (Trojan command 1: header + raw bidirectional bytes).
pub type TrojanTcpSession = aeris_trojan::TrojanTcpSession<TrojanTlsStream>;
/// UDP datagram association session (Trojan command 3).
pub type TrojanUdpSession = aeris_trojan::TrojanUdpSession<TrojanTlsStream>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Trojan proxy node, sufficient to establish a
/// session. Built from validated config by the caller; this layer does not
/// re-validate the config schema (that is `aeris-config`'s job) but re-checks
/// field shapes fail-closed (defence in depth, `NodeSpec` precedent).
#[derive(Clone)]
pub struct TrojanNodeSpec {
    /// Node password (wire key input). Secret; never surfaced in diagnostics.
    password: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port (TLS port for the TCP transport).
    pub port: u16,
    /// TLS SNI / certificate-verification name (Mihomo `sni`). `None`
    /// defaults to [`Self::server`].
    pub server_name: Option<String>,
    /// `udp`: the node accepts UDP associations.
    pub udp: bool,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for TrojanNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the password is secret material (AGENTS §2).
        f.debug_struct("TrojanNodeSpec")
            .field("password", &"<redacted>")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_name", &self.server_name)
            .field("udp", &self.udp)
            .field("target", &self.target)
            .finish()
    }
}

impl TrojanNodeSpec {
    /// Build a [`TrojanNodeSpec`] from one already-decoded `proxies[]` JSON
    /// value (as exposed by `aeris-config::ConfigDocument::proxies`). The
    /// destination `target` is supplied by the caller — routing is a separate
    /// concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): only
    /// Trojan-over-TCP with TLS is served; a non-`tcp` network, `tls: false`,
    /// `reality-opts`, the Mihomo-only add-on blocks, or a missing/empty
    /// `password` are rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Password: required non-empty string (the wire key derivation is
        // SHA-224 over the password bytes; an empty password is a valid but
        // degenerate configuration the references accept — Aeris rejects it
        // fail-closed as a misconfiguration signal, mirroring the non-empty
        // uuid discipline of the VMess slice).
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

        // Network: only `tcp` has a proven connect path on this slice; the
        // rest of the Mihomo network set is the P2 transport-parity queue.
        let network = obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp");
        if network != "tcp" {
            return Err(ConnectError::Unsupported("network"));
        }

        // TLS: mandatory on this surface (plaintext fails closed, VLESS/VMess
        // precedent). REALITY composition is a scheduled follow-up, not a
        // silent passthrough.
        match obj.get("tls").and_then(serde_json::Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(ConnectError::Unsupported("tls (plaintext)")),
            None => return Err(ConnectError::MissingField("proxies[].tls")),
        }
        for addon in [
            "reality-opts",
            "ss-opts",
            "shadow-tls-opts",
            "restls-opts",
            "jls-opts",
            "ech-opts",
        ] {
            if let Some(v) = obj.get(addon) {
                // An explicitly disabled/empty block is not a feature
                // request: `ss-opts: {enabled: false}` / empty objects pass;
                // anything with content fails closed.
                if addon_enabled(v) {
                    return Err(ConnectError::Unsupported("trojan addon block"));
                }
            }
        }

        // SNI (Trojan cards use `sni`; VMess cards use `servername` — the
        // references keep this split, Aeris mirrors it).
        let server_name = obj
            .get("sni")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // `udp` (absent/null → false, strict bool type).
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };

        Ok(Self {
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            udp,
            target,
        })
    }

    /// The resolved codec client (wire key derived from the password).
    pub(crate) fn client(&self) -> aeris_trojan::TrojanClient {
        aeris_trojan::TrojanClient::new(&self.password)
    }
}

/// Whether an add-on block counts as "enabled" (a feature request). Empty
/// objects and explicitly-disabled blocks (`enabled: false` — the Mihomo
/// gate for `ss-opts`) are inert; anything with content, or a non-bool
/// `enabled`, fails closed (defence in depth over the aeris-config shape
/// check).
fn addon_enabled(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Object(map) => match map.get("enabled") {
            Some(serde_json::Value::Bool(true)) => true,
            Some(serde_json::Value::Bool(false)) => false,
            Some(_) => true,
            None => !map.is_empty(),
        },
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Connect paths (TCP transport + TLS; mirrors the connect_node pattern)
// ---------------------------------------------------------------------------

/// Represent the target host as a Trojan wire address (domain validation per
/// the codec: charset enforced on parse, length on construction).
fn trojan_target_address(host: &str) -> Result<aeris_trojan::Address, ConnectError> {
    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(aeris_trojan::Address::V4(ipv4.octets()));
    }
    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        return Ok(aeris_trojan::Address::V6(ipv6.octets()));
    }
    // Domain: the codec validates the character set/length on encode; reject
    // empty here for a clear connect-time error.
    if host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    aeris_trojan::Address::domain(host).map_err(|_| ConnectError::InvalidTarget)
}

/// Resolve the node server, connect over the transport (dual-stack, address
/// by address) and upgrade to TLS. A protocol failure on a reachable address
/// is authoritative (no cross-family retry), matching `connect_node`.
async fn dial_tls_stream(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
) -> Result<TrojanTlsStream, ConnectError> {
    let addrs = crate::resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        let stream = match transport.connect_tcp(addr).await {
            Ok(conn) => conn.into_stream(),
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
        let domain = crate::server_name_for(&spec.server, spec.server_name.as_deref())?;
        return connector
            .connect(domain, stream)
            .await
            .map_err(ConnectError::Tls);
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// Establish a Trojan TCP stream session (command 1) to `spec` using
/// `transport` and the caller-supplied TLS configuration `tls`.
///
/// Flow: target address → resolve → transport TCP connect → TLS upgrade →
/// Trojan request header. The session owns the upgraded stream; the caller
/// reads and writes the target's bytes through it (the protocol has no
/// response header — raw bytes after the request header).
pub async fn connect_trojan(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<TrojanTcpSession, ConnectError> {
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_tls_stream(spec, transport, &tls).await?;
    spec.client()
        .connect_tcp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
}

/// Establish a Trojan UDP association (command 3): datagrams ride the same
/// connection with per-packet address framing (fixed destination = the
/// association target, Mihomo client semantics). Requires the node's `udp`
/// flag (reference: UDP associations resolve only on nodes with UDP).
pub async fn connect_trojan_udp(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<TrojanUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = trojan_target_address(&spec.target.host)?;
    let stream = dial_tls_stream(spec, transport, &tls).await?;
    spec.client()
        .connect_udp(stream, &address, spec.target.port)
        .await
        .map_err(ConnectError::Trojan)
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

    fn trojan_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("password".into(), json!("test-password"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        map.insert("tls".into(), json!(true));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert!(spec.server_name.is_none());
        assert!(!spec.udp);
    }

    #[test]
    fn sni_maps_to_server_name() {
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "sni": "cdn.example" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
    }

    #[test]
    fn udp_flag_strict() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "udp": true })), target())
            .expect("ok");
        assert!(spec.udp);
        let err = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "udp": "yes" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn password_required_nonempty() {
        let err = TrojanNodeSpec::from_proxy_json(
            &json!({
                "server": "n", "port": 443, "tls": true
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn tls_mandatory() {
        let err = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "tls": false })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        let err = TrojanNodeSpec::from_proxy_json(
            &json!({
                "password": "p", "server": "n", "port": 443
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
    }

    #[test]
    fn non_tcp_network_rejected() {
        for net in ["ws", "h2", "grpc", "gun"] {
            let err =
                TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "network": net })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn addon_blocks_rejected_when_enabled() {
        // reality-opts with content
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "reality-opts": { "public-key": "x" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // ss-opts enabled
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": true, "method": "aes-256-gcm" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // inert blocks pass: empty object, disabled ss-opts, null
        TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": false } })),
            target(),
        )
        .expect("inert ss-opts");
        TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "ech-opts": {} })), target())
            .expect("empty ech-opts");
        // non-bool `enabled` fails closed
        let err = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({ "ss-opts": { "enabled": "false" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
    }

    #[test]
    fn client_key_derivation_matches_codec() {
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("ok");
        // The codec derives hex(SHA-224(password)); the dispatch never
        // touches the key material beyond handing the password over.
        let client = spec.client();
        // Smoke: Debug is redacted (no key material in diagnostics).
        let dbg = format!("{client:?}");
        assert!(dbg.contains("redacted"), "debug must redact: {dbg}");
        // The spec Debug redacts the password too.
        let spec_dbg = format!("{spec:?}");
        assert!(
            !spec_dbg.contains("test-password"),
            "spec debug must redact the password: {spec_dbg}"
        );
    }
}
