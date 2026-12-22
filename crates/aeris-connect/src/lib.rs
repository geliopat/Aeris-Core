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
    /// The target host could not be represented as a VLESS address.
    InvalidTarget,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUuid => f.write_str("node uuid is not a canonical UUID"),
            Self::Resolve(kind) => write!(f, "node server address resolution failed: {kind:?}"),
            Self::Transport(err) => write!(f, "transport failed: {err}"),
            Self::Protocol(err) => write!(f, "protocol failed: {err}"),
            Self::InvalidTarget => f.write_str("target host is not a valid VLESS address"),
        }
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
}
