#![forbid(unsafe_code)]

//! Connection orchestration layer (PROTO-01, stage 5).
//!
//! Assembles the proven protocol crates into a single end-to-end connect path
//! from a typed node description:
//!
//! ```text
//! NodeSpec ──► DNS resolve ──► aeris-transport (TCP) ──► into_stream
//!          ──► rustls ClientConfig (caller-supplied) ──► aeris-vless::connect
//!          ──► VlessSession
//! ```
//!
//! This crate owns only the *wiring*: address resolution, transport selection,
//! TLS-config handoff and the VLESS header exchange. It adds no cryptography of
//! its own (D-33: the TLS layer stays on the audited rustls stack; the caller
//! supplies the [`rustls::ClientConfig`] — the system trust store via
//! `aeris-tls` in production, a pinned root in tests).
//!
//! Scope of the first slice: VLESS-over-TCP. XHTTP and REALITY transports are
//! layered on the same [`NodeSpec`] in later sub-steps.
//!
//! The VLESS account id (UUID) is secret material: it is parsed and written to
//! the wire but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_transport::{Settings, Transport};
use aeris_vless::Address;
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;

/// The destination requested through the proxy node (what the proxy forwards
/// traffic to). Mirrors [`aeris_vless::client::VlessTarget`] but kept as a
/// plain host string so the spec can be built from unvalidated config text.
#[derive(Clone, Debug)]
pub struct TargetSpec {
    /// Destination host: an IPv4/IPv6 literal or a domain name.
    pub host: String,
    /// Destination port.
    pub port: u16,
}

/// A typed description of one proxy node, sufficient to establish a VLESS
/// connection. Built from validated config by the caller; this layer does not
/// re-validate the config schema (that is `aeris-config`'s job).
#[derive(Clone, Debug)]
pub struct NodeSpec {
    /// VLESS account UUID (canonical text form). Secret; never surfaced.
    pub uuid: String,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port (TLS port for the TCP transport).
    pub port: u16,
    /// TLS SNI / certificate-verification name. `None` defaults to [`Self::server`].
    pub server_name: Option<String>,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

/// Typed connection errors. Diagnostics carry field paths and kinds, never
/// secret values (the account id) nor full remote URLs.
#[derive(Debug)]
pub enum ConnectError {
    /// The node UUID is not a canonical UUID string.
    InvalidUuid,
    /// The node server address could not be resolved or produced no address.
    Resolve(std::io::ErrorKind),
    /// The underlying transport failed (socket connect / I/O / capacity).
    Transport(aeris_transport::Error),
    /// The TLS handshake or the VLESS header exchange failed.
    Protocol(aeris_vless::Error),
    /// XHTTP wire-format preparation or transport execution failed.
    XHttp(aeris_xhttp::Error),
    /// The target host could not be represented as a VLESS address.
    InvalidTarget,
    /// A required config field is absent or not of the expected shape.
    MissingField(&'static str),
    /// A config field is present but of the wrong type or format.
    InvalidField(&'static str),
    /// A config requests a feature not supported by this connect slice
    /// (plaintext TLS, non-TCP transport, Vision flow, REALITY). Fail-closed.
    Unsupported(&'static str),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUuid => f.write_str("node uuid is not a canonical UUID"),
            Self::Resolve(kind) => write!(f, "node server address resolution failed: {kind:?}"),
            Self::Transport(err) => write!(f, "transport failed: {err}"),
            Self::Protocol(err) => write!(f, "protocol failed: {err}"),
            Self::XHttp(err) => write!(f, "xhttp failed: {err}"),
            Self::InvalidTarget => f.write_str("target host is not a valid VLESS address"),
            Self::MissingField(path) => write!(f, "config field is required: {path}"),
            Self::InvalidField(path) => write!(f, "config field has invalid type/format: {path}"),
            Self::Unsupported(field) => {
                write!(f, "config requests unsupported feature: {field}")
            }
        }
    }
}

impl NodeSpec {
    /// Build a [`NodeSpec`] from one already-decoded `proxies[]` JSON value
    /// (as exposed by `aeris-config::ConfigDocument::proxies`). The destination
    /// `target` is supplied by the caller — routing is a separate concern from
    /// node identity.
    ///
    /// Fail-closed on this slice's scope: only VLESS-over-TCP is supported, so
    /// a non-`tcp` network, a Vision `flow`, a `reality-opts` block, or a
    /// missing/false `tls` is rejected as [`ConnectError::Unsupported`] rather
    /// than silently downgraded. Field shapes are re-checked here because this
    /// layer must not trust unvalidated input even when the caller ran the
    /// structural checker (defence in depth).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;
        let uuid = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].uuid"))?;
        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // This slice supports VLESS-over-TCP only; reject unsupported features.
        if let Some(net) = obj.get("network").and_then(serde_json::Value::as_str)
            && net != "tcp"
        {
            return Err(ConnectError::Unsupported("network"));
        }
        if let Some(flow) = obj.get("flow").and_then(serde_json::Value::as_str)
            && !flow.is_empty()
        {
            return Err(ConnectError::Unsupported("flow (Vision)"));
        }
        if obj.get("reality-opts").is_some() {
            return Err(ConnectError::Unsupported("reality-opts"));
        }
        match obj.get("tls").and_then(serde_json::Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(ConnectError::Unsupported("tls (plaintext)")),
            None => return Err(ConnectError::MissingField("proxies[].tls")),
        }

        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        Ok(NodeSpec {
            uuid: uuid.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            target,
        })
    }
}

impl std::error::Error for ConnectError {}

/// Parse a canonical UUID string into the 16-byte VLESS account id.
fn parse_account_id(uuid: &str) -> Result<[u8; 16], ConnectError> {
    let parsed = uuid::Uuid::parse_str(uuid).map_err(|_| ConnectError::InvalidUuid)?;
    Ok(*parsed.as_bytes())
}

/// Resolve the node server host to all its [`SocketAddr`]s, in resolver order.
///
/// Dual-stack hosts (e.g. `localhost` → `::1` + `127.0.0.1`) legitimately
/// return several addresses; the connect path tries them in order until one
/// transport connects (Happy-Eye-Balls style), so a single refused family does
/// not fail the node. Fails closed only when resolution errors or yields none.
async fn resolve_server(host: &str, port: u16) -> Result<Vec<SocketAddr>, ConnectError> {
    // An IP literal needs no DNS.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| ConnectError::Resolve(err.kind()))?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectError::Resolve(std::io::ErrorKind::NotFound));
    }
    Ok(addrs)
}

/// Represent the target host as a VLESS wire address.
fn target_address(host: &str) -> Result<Address, ConnectError> {
    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(Address::Ipv4(ipv4.octets()));
    }
    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        return Ok(Address::Ipv6(ipv6.octets()));
    }
    // Domain: the codec validates the character set on encode; reject empty.
    if host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    Ok(Address::Domain(host.to_owned()))
}

/// Derive the TLS SNI name: an explicit override, else the node server host
/// (only when it is a domain; IP literals have no SNI, handled by caller).
fn server_name(spec: &NodeSpec) -> Result<ServerName<'static>, ConnectError> {
    let name = spec.server_name.as_deref().unwrap_or(spec.server.as_str());
    ServerName::try_from(name.to_owned()).map_err(|_| ConnectError::InvalidTarget)
}

/// Establish a VLESS-over-TCP connection to `spec` using `transport`, with the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: parse the account id → resolve the server → transport TCP connect →
/// streaming handle → VLESS handshake over TLS. The VLESS response header is
/// consumed lazily by the first [`aeris_vless::client::VlessSession::read`]
/// (see `aeris-vless::client::connect`), so this function returns as soon as
/// the request header is sent.
pub async fn connect_node(
    spec: &NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<aeris_vless::client::VlessSession<aeris_transport::TcpStreamHandle>, ConnectError> {
    let account_id = parse_account_id(&spec.uuid)?;
    let server_name = server_name(spec)?;
    let address = target_address(&spec.target.host)?;
    let addrs = resolve_server(&spec.server, spec.port).await?;

    // Try each resolved address until the transport connects, then commit to
    // the protocol exchange (a protocol failure on a reachable address is
    // authoritative and is not retried against other families of the same node).
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        let stream = match transport.connect_tcp(addr).await {
            Ok(conn) => conn.into_stream(),
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        return connect(
            stream,
            VlessClientConfig {
                account_id,
                target: VlessTarget {
                    address: address.clone(),
                    port: spec.target.port,
                },
                tls: Arc::clone(&tls),
                server_name: server_name.clone(),
            },
        )
        .await
        .map_err(ConnectError::Protocol);
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// Establish a VLESS-over-XHTTP (packet-up) exchange over TLS and return the
/// downlink payload bytes (after the VLESS response header).
///
/// This mirrors the proven packet-up flow (Xray `splithttp/hub.go`: POST
/// uplink carries the VLESS request + data, GET downlink returns the response):
/// 1. encode the VLESS request header (target from `spec`) + `uplink_payload`;
/// 2. prepare the packet-up POST and download GET requests sharing a session id;
/// 3. execute POST (expect 200), then GET (expect 200 + streaming body);
/// 4. decode the VLESS response header and return the trailing downlink bytes.
///
/// A single exchange is proven here; a persistent multi-exchange session on the
/// same session id is a later refinement. TLS is caller-supplied (system store
/// in prod, pinned root in tests); no new crypto is introduced (D-33).
pub async fn connect_xhttp(
    spec: &NodeSpec,
    tls: Arc<ClientConfig>,
    options: &aeris_xhttp::XHttpOptions,
    uplink_payload: &[u8],
) -> Result<Vec<u8>, ConnectError> {
    use aeris_xhttp::request::{prepare_download_request, prepare_packet_request};
    use aeris_xhttp::{RequestTarget, SessionIdGenerator, SystemRng, XHttpSettings};
    use aeris_xhttp_transport::client::{HttpClient, HttpClientConfig};

    // 1. VLESS request payload: header (target) + application data.
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let mut payload = Vec::new();
    aeris_vless::encode_request_header(
        &account_id,
        spec.target.port,
        &aeris_vless::RequestHeader {
            command: aeris_vless::Command::Tcp,
            address: Some(address),
            addons: aeris_vless::Addons::default(),
        },
        &mut payload,
    )
    .map_err(ConnectError::Protocol)?;
    payload.extend_from_slice(uplink_payload);

    // 2. Settings + session id.
    let settings = XHttpSettings::try_new(options).map_err(ConnectError::XHttp)?;
    let target = RequestTarget {
        scheme: "https".to_owned(),
        host: format!("{}:{}", spec.server, spec.port),
    };
    let mut rng = SystemRng;
    let session_gen = SessionIdGenerator::new("", "").map_err(ConnectError::XHttp)?;
    let session_id = session_gen
        .generate(&mut rng)
        .map_err(ConnectError::XHttp)?;

    // 3. TLS client (caller-supplied config; SNI override when set).
    let config = HttpClientConfig {
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        server_name: spec.server_name.clone(),
        timeout_secs: Some(30),
    };
    let client =
        HttpClient::with_tls_config(config, (*tls).clone()).map_err(ConnectError::XHttp)?;

    // 4. POST uplink (packet-up): expect 200.
    let post_req = prepare_packet_request(&settings, &target, &session_id, 0, &payload, &mut rng)
        .map_err(ConnectError::XHttp)?;
    client
        .execute(&post_req, &target)
        .await
        .map_err(ConnectError::XHttp)?;

    // 5. GET downlink: expect 200 + streaming body. The packet-up downlink is
    //    streaming and does not terminate on its own, so read incrementally
    //    until the minimum (VLESS response header + echoed data) accumulates.
    let get_req = prepare_download_request(&settings, &target, &session_id, &mut rng)
        .map_err(ConnectError::XHttp)?;
    let min_bytes = 2 + payload.len();
    let body = client
        .execute_packet_downlink(&get_req, &target, min_bytes, Duration::from_secs(15))
        .await
        .map_err(ConnectError::XHttp)?;

    // 6. Decode VLESS response header; return trailing downlink bytes.
    let (_response, offset) =
        aeris_vless::decode_response_header(&body, 0).map_err(ConnectError::Protocol)?;
    Ok(body[offset..].to_vec())
}

/// Convenience: build a transport with default settings for one-shot use.
/// Production callers own the transport lifecycle; this is for tests and the
/// minimal CLI path.
pub fn default_transport() -> Result<Transport, aeris_transport::Error> {
    Transport::new(Settings::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_uuid() {
        let id = parse_account_id("11223344-5566-7788-9900-aabbccddeeff").expect("uuid");
        assert_eq!(id[0], 0x11);
        assert_eq!(id[15], 0xff);
    }

    #[test]
    fn rejects_malformed_uuid() {
        assert!(matches!(
            parse_account_id("not-a-uuid"),
            Err(ConnectError::InvalidUuid)
        ));
        // Diagnostics never carry the secret value.
        let err = parse_account_id("secret-uuid-string").unwrap_err();
        assert!(!err.to_string().contains("secret-uuid-string"));
    }

    #[test]
    fn maps_target_hosts_to_addresses() {
        assert_eq!(
            target_address("127.0.0.1").expect("ipv4"),
            Address::Ipv4([127, 0, 0, 1])
        );
        assert_eq!(
            target_address("::1").expect("ipv6"),
            Address::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            target_address("example.com").expect("domain"),
            Address::Domain("example.com".to_owned())
        );
        assert!(matches!(
            target_address(""),
            Err(ConnectError::InvalidTarget)
        ));
    }

    #[test]
    fn server_name_prefers_override_then_host() {
        let mut spec = NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: "node.example".to_owned(),
            port: 443,
            server_name: None,
            target: TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        };
        // No override: SNI is derived from the server host.
        let name = server_name(&spec).expect("sni from host");
        assert_eq!(
            name,
            ServerName::try_from("node.example".to_owned()).expect("expected sni")
        );
        // Override wins over the host.
        spec.server_name = Some("override.example".to_owned());
        let name = server_name(&spec).expect("sni from override");
        assert_eq!(
            name,
            ServerName::try_from("override.example".to_owned()).expect("expected sni")
        );
    }

    #[tokio::test]
    async fn resolves_ip_literal_without_dns() {
        // IP literals skip DNS; no network needed.
        let addrs = resolve_server("127.0.0.1", 8443).await.expect("literal");
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8443))
        );
    }

    #[tokio::test]
    async fn unresolvable_host_fails_closed() {
        // A `.invalid` TLD never resolves; resolution must surface an error,
        // never silently succeed.
        let result = resolve_server("aeris-interop-invalid.invalid", 443).await;
        assert!(result.is_err(), "must fail closed on unresolvable host");
    }

    fn proxy_json(value: serde_json::Value) -> serde_json::Value {
        value
    }

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    fn minimal_vless() -> serde_json::Value {
        serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "node.example",
            "port": 443,
            "tls": true
        })
    }

    #[test]
    fn from_proxy_json_maps_minimal_vless_tcp_tls() {
        let spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target()).expect("ok");
        assert_eq!(spec.uuid, "11223344-5566-7788-9900-aabbccddeeff");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.target.host, "127.0.0.1");
        assert!(spec.server_name.is_none());
    }

    #[test]
    fn from_proxy_json_requires_uuid_server_port_tls() {
        let mut no_uuid = minimal_vless();
        no_uuid.as_object_mut().unwrap().remove("uuid");
        assert!(matches!(
            NodeSpec::from_proxy_json(&no_uuid, target()),
            Err(ConnectError::MissingField("proxies[].uuid"))
        ));
        let mut no_tls = minimal_vless();
        no_tls.as_object_mut().unwrap().remove("tls");
        assert!(matches!(
            NodeSpec::from_proxy_json(&no_tls, target()),
            Err(ConnectError::MissingField("proxies[].tls"))
        ));
        let bad_port = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "node.example",
            "port": "443",
            "tls": true
        });
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_port, target()),
            Err(ConnectError::InvalidField("proxies[].port"))
        ));
    }

    #[test]
    fn from_proxy_json_rejects_unsupported_features_fail_closed() {
        // Plaintext TLS is unsupported on this slice.
        let mut plaintext = minimal_vless();
        plaintext
            .as_object_mut()
            .unwrap()
            .insert("tls".into(), serde_json::json!(false));
        assert!(matches!(
            NodeSpec::from_proxy_json(&plaintext, target()),
            Err(ConnectError::Unsupported(_))
        ));
        // Non-TCP network unsupported.
        let mut ws = minimal_vless();
        ws.as_object_mut()
            .unwrap()
            .insert("network".into(), serde_json::json!("ws"));
        assert!(matches!(
            NodeSpec::from_proxy_json(&ws, target()),
            Err(ConnectError::Unsupported(_))
        ));
        // Vision flow unsupported.
        let mut vision = minimal_vless();
        vision
            .as_object_mut()
            .unwrap()
            .insert("flow".into(), serde_json::json!("xtls-rprx-vision"));
        assert!(matches!(
            NodeSpec::from_proxy_json(&vision, target()),
            Err(ConnectError::Unsupported(_))
        ));
        // REALITY unsupported on this slice.
        let mut reality = minimal_vless();
        reality.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            serde_json::json!({ "public-key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&reality, target()),
            Err(ConnectError::Unsupported(_))
        ));
    }

    #[test]
    fn from_proxy_json_servername_override() {
        let mut spec_json = minimal_vless();
        spec_json
            .as_object_mut()
            .unwrap()
            .insert("servername".into(), serde_json::json!("sni.example"));
        let spec = NodeSpec::from_proxy_json(&spec_json, target()).expect("ok");
        assert_eq!(spec.server_name.as_deref(), Some("sni.example"));
    }
}
