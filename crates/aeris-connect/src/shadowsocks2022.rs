//! Shadowsocks 2022 node dispatch slice (PROTO-02, P1 slice C).
//!
//! Wires the proven [`aeris_shadowsocks2022`] codec/session crate into the
//! connect layer: `Shadowsocks2022NodeSpec` (fail-closed field parsing from
//! one decoded `proxies[]` JSON value, the method + PSK list parsed
//! eagerly) → DNS resolve → raw transport (TCP stream / UDP datagram socket)
//! → typed session.
//!
//! # Transport surface (slice C)
//!
//! Proven and served here:
//!
//! * **TCP** — the session rides the raw transport stream. Shadowsocks 2022
//!   carries its own AEAD (SIP022); there is NO TLS layer (the protocol's
//!   own encryption is the record protection — mirroring the reference,
//!   which never wraps ss2022 in TLS).
//! * **UDP** (`udp: true` on the card) — a bound datagram socket per
//!   connection; every outgoing datagram is encoded with the fixed
//!   connection target (Mihomo association semantics precedent, same as the
//!   Trojan slice), incoming datagrams are decoded with the session's
//!   replay/window and session-id checks.
//!
//! Fail-closed on everything else:
//!
//! * Legacy Shadowsocks ciphers (aes-256-gcm, …) — the codec rejects
//!   non-2022 method names at parse time ([`ConnectError::Shadowsocks2022`]);
//!   legacy SS parity is a separate queue item (PARITY line 28).
//! * Mihomo-only add-ons — `plugin`/`plugin-opts` (obfs/v2ray-plugin),
//!   `udp-over-tcp` (UOT) — [`ConnectError::Unsupported`]; transport-level
//!   add-ons outside the protocol codec, parity is a P2 queue item.
//! * Multi-PSK with the ChaCha20-Poly1305 method — rejected by the codec
//!   (`PskSet::parse`, reference `ErrNoEIH`), surfaced at parse time.
//! * `network` other than `tcp` — [`ConnectError::Unsupported`] (aeris-config
//!   already rejects `network` on ss cards; defence in depth, same discipline
//!   as the Trojan slice).
//!
//! # Mihomo field mapping (ShadowSocksOption, af0c8cd6)
//!
//! * `cipher` → the method name (Mihomo spells the SS method field `cipher`;
//!   the value set is the 2022 method registry — the codec resolves exact
//!   names, fail-closed otherwise).
//! * `password` → the wire key input: strict base64 per `:`-separated part
//!   (Mihomo/sing-shadowsocks2 multi-PSK syntax); secret — never logged,
//!   never surfaced in diagnostics.
//! * `server` / `port` → node identity (re-checked here; aeris-config
//!   validated the shape).
//! * `udp` → the node accepts UDP connections on a bound datagram socket.
//! * `client-fingerprint` / TLS fields: not consumed — ss2022 has no TLS
//!   surface on this slice (the field is inert on plain ss cards in the
//!   reference unless restls/jls add-ons are configured, which this slice
//!   rejects).
//!
//! # Secret hygiene
//!
//! The password and the decoded PSKs are secret material: they are parsed
//! eagerly at spec construction and used by the sessions but never logged
//! and never included in error diagnostics (AGENTS §2, SPECIFICATION §7;
//! only field paths appear in errors; the spec `Debug` is redacted).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aeris_shadowsocks2022::{Addr, AddrPort, UdpSession};
use aeris_transport::{Transport, UdpConnection};

use crate::{ConnectError, TargetSpec};

// ---------------------------------------------------------------------------
// Session type aliases over the raw transport stream
// ---------------------------------------------------------------------------

/// TCP stream session (ss2022 request handshake + length-framed AEAD body).
/// The stream is the raw transport handle — ss2022 has no TLS layer.
pub type Shadowsocks2022TcpSession =
    aeris_shadowsocks2022::TcpSession<aeris_transport::TcpStreamHandle>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one Shadowsocks 2022 proxy node, sufficient to
/// establish a session. Built from validated config by the caller; this layer
/// does not re-validate the config schema (that is `aeris-config`'s job) but
/// re-checks field shapes fail-closed (defence in depth, `NodeSpec` precedent)
/// AND parses the method + PSK list eagerly, so an invalid card fails at
/// spec construction rather than at first connect.
#[derive(Clone)]
pub struct Shadowsocks2022NodeSpec {
    /// Eagerly parsed method + PSK set (session material source; redacted).
    client: aeris_shadowsocks2022::Shadowsocks2022Client,
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// `udp`: the node accepts UDP connections.
    pub udp: bool,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for Shadowsocks2022NodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: the PSKs are secret material (AGENTS §2); only the
        // method name (a registry constant) is shown.
        f.debug_struct("Shadowsocks2022NodeSpec")
            .field("method", &self.client.method().name())
            .field("server", &self.server)
            .field("port", &self.port)
            .field("udp", &self.udp)
            .field("target", &self.target)
            .finish()
    }
}

impl Shadowsocks2022NodeSpec {
    /// Build a [`Shadowsocks2022NodeSpec`] from one already-decoded
    /// `proxies[]` JSON value (as exposed by
    /// `aeris-config::ConfigDocument::proxies`). The destination `target` is
    /// supplied by the caller — routing is a separate concern from node
    /// identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): only ss2022
    /// methods are served; a non-`tcp` network, an obfs/plugin add-on, UOT,
    /// a missing/empty `cipher` or `password`, or a method/PSK set outside
    /// the codec registry are rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Method name (Mihomo spells the SS method field `cipher`): required
        // non-empty string. The value set is validated by the codec below.
        let cipher = obj
            .get("cipher")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].cipher"))?;
        if cipher.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].cipher"));
        }

        // Password: required non-empty string (strict base64 per `:`-separated
        // part; an empty password fails closed as a misconfiguration signal,
        // mirroring the Trojan slice discipline).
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

        // Network: only `tcp` has a proven connect path on this slice (aeris-
        // config already rejects `network` on ss cards; defence in depth).
        if let Some(network) = obj.get("network").and_then(serde_json::Value::as_str)
            && network != "tcp"
        {
            return Err(ConnectError::Unsupported("network"));
        }

        // Obfs/plugin add-on (Mihomo `plugin`: obfs/v2ray-plugin; the switch
        // decides, `plugin-opts` is inert without it — reference semantics).
        if let Some(plugin) = obj.get("plugin").and_then(serde_json::Value::as_str)
            && !plugin.is_empty()
        {
            return Err(ConnectError::Unsupported("plugin (obfs)"));
        }

        // UDP-over-TCP: a feature request outside this slice's codec scope.
        match obj.get("udp-over-tcp") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Bool(true)) => {
                return Err(ConnectError::Unsupported("udp-over-tcp"));
            }
            Some(serde_json::Value::Bool(false)) => {}
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp-over-tcp")),
        }

        // `udp` (absent/null → false, strict bool type).
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };

        // Eager method + PSK parsing (fail at spec construction, not at first
        // connect): rejects legacy ciphers, non-standard method names,
        // malformed base64 PSK parts, wrong PSK lengths and multi-PSK with
        // the ChaCha20-Poly1305 method.
        let client = aeris_shadowsocks2022::Shadowsocks2022Client::new(cipher, password)
            .map_err(ConnectError::Shadowsocks2022)?;

        Ok(Self {
            client,
            server: server.to_owned(),
            port,
            udp,
            target,
        })
    }

    /// The resolved codec client (method + PSK set, eagerly parsed).
    pub(crate) fn client(&self) -> &aeris_shadowsocks2022::Shadowsocks2022Client {
        &self.client
    }
}

// ---------------------------------------------------------------------------
// Target mapping
// ---------------------------------------------------------------------------

/// Represent the target host as an ss2022 wire addrport (family byte FIRST,
/// port LAST — SIP022). Domain length is re-checked here (1..=255) for a
/// clear connect-time error; the codec validates on encode.
fn ss2022_target_addr_port(target: &TargetSpec) -> Result<AddrPort, ConnectError> {
    let addr = if let Ok(ipv4) = target.host.parse::<std::net::Ipv4Addr>() {
        Addr::Ipv4(ipv4.octets())
    } else if let Ok(ipv6) = target.host.parse::<std::net::Ipv6Addr>() {
        Addr::Ipv6(ipv6.octets())
    } else {
        if target.host.is_empty() || target.host.len() > u8::MAX as usize {
            return Err(ConnectError::InvalidTarget);
        }
        Addr::Domain(target.host.clone())
    };
    Ok(AddrPort::new(addr, target.port))
}

// ---------------------------------------------------------------------------
// Connect paths (raw transport; NO TLS — the protocol carries its own AEAD)
// ---------------------------------------------------------------------------

/// Establish a Shadowsocks 2022 TCP session to `spec` using `transport`.
///
/// Flow: target addrport → resolve → transport TCP connect (dual-stack,
/// address by address) → ss2022 request handshake over the RAW stream (no
/// TLS upgrade: SIP022 carries its own AEAD, mirroring the reference which
/// never wraps ss2022 in TLS). A protocol failure on a reachable address is
/// authoritative (no cross-family retry), matching `connect_node`.
///
/// The session owns the stream; the caller reads and writes the target's
/// bytes through it (length-framed AEAD chunks after the handshake).
pub async fn connect_shadowsocks2022(
    spec: &Shadowsocks2022NodeSpec,
    transport: &Transport,
) -> Result<Shadowsocks2022TcpSession, ConnectError> {
    let dest = ss2022_target_addr_port(&spec.target)?;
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
        return spec
            .client()
            .connect_tcp(stream, &dest, &mut aeris_shadowsocks2022::OsRng)
            .await
            .map_err(ConnectError::Shadowsocks2022);
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// A bound Shadowsocks 2022 UDP connection: one datagram socket + one codec
/// session, serving the fixed connection target (Mihomo association
/// semantics precedent — every outgoing datagram carries the spec target).
///
/// Reachability is proven by the first decoded reply (the codec's AEAD gate);
/// UDP has no handshake, so a send to an unreachable peer surfaces as a
/// missing reply at the caller, not as a connect error.
pub struct Shadowsocks2022UdpConnection {
    session: UdpSession,
    socket: UdpConnection,
    peer: SocketAddr,
    dest: AddrPort,
}

impl Shadowsocks2022UdpConnection {
    /// The peer (node server) address this connection sends to.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// The local socket address (diagnostics/tests).
    pub fn local_addr(&self) -> std::result::Result<SocketAddr, aeris_transport::Error> {
        self.socket.local_addr()
    }

    /// The codec session id (diagnostics/tests; it rides the wire inside the
    /// encrypted header block — not a secret).
    pub fn session_id(&self) -> u64 {
        self.session.session_id()
    }

    /// Encode and send one datagram to the fixed connection target.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), ConnectError> {
        let wire = self
            .session
            .encode(
                &self.dest,
                payload,
                &mut aeris_shadowsocks2022::OsRng,
                aeris_shadowsocks2022::now_unix(),
            )
            .map_err(ConnectError::Shadowsocks2022)?;
        self.socket
            .send_to(&wire, self.peer)
            .await
            .map_err(ConnectError::Transport)?;
        Ok(())
    }

    /// Receive one datagram from the bound socket, decode it through the
    /// session (replay/window, timestamp and session-id checks) and copy the
    /// payload into `buf`. Returns the echoed destination and the payload
    /// length. `buf` must be at least
    /// [`aeris_shadowsocks2022::MAX_DATAGRAM_LEN`] bytes.
    pub async fn recv(&mut self, buf: &mut [u8]) -> Result<(AddrPort, usize), ConnectError> {
        let (len, _from) = self
            .socket
            .recv_from(buf)
            .await
            .map_err(ConnectError::Transport)?;
        // The source address is not gated: a forged packet cannot pass the
        // codec's AEAD verification without the PSK (the gate IS the decode).
        let (dest, payload) = self
            .session
            .decode(&buf[..len], aeris_shadowsocks2022::now_unix())
            .map_err(ConnectError::Shadowsocks2022)?;
        if payload.len() > buf.len() {
            // J (D-54 б4): защитная ветка — `payload` происходит из декода
            // полученного датаграмм, который поместился в `buf` по
            // конструкции `recv_from(buf)` (len ≤ buf.len()); превышение
            // недостижимо. Unreachable: decode derives the payload from the
            // received datagram, which fit `buf` by construction of
            // recv_from.
            return Err(ConnectError::Shadowsocks2022(
                aeris_shadowsocks2022::Error::new(
                    aeris_shadowsocks2022::ErrorKind::OversizePacket,
                    "decoded payload exceeds the receive buffer",
                ),
            ));
        }
        buf[..payload.len()].copy_from_slice(&payload);
        Ok((dest, payload.len()))
    }
}

/// Establish a Shadowsocks 2022 UDP connection to `spec` using `transport`:
/// requires the node's `udp` flag, binds a datagram socket of the matching
/// address family and precomputes the codec session material.
///
/// Flow: target addrport → resolve → bind (dual-stack, address by address) →
/// codec session. Unlike the TCP path there is no handshake to prove
/// reachability (UDP is connectionless); the connection commits to the first
/// successful bind — see [`Shadowsocks2022UdpConnection`].
pub async fn connect_shadowsocks2022_udp(
    spec: &Shadowsocks2022NodeSpec,
    transport: &Transport,
) -> Result<Shadowsocks2022UdpConnection, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    let dest = ss2022_target_addr_port(&spec.target)?;
    let addrs = crate::resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // Bind a local socket of the matching family (wildcard, ephemeral
        // port — the peer address is carried per datagram).
        let local = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match transport.bind_udp(local).await {
            Ok(socket) => socket,
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        let session = UdpSession::new(spec.client().psks(), &mut aeris_shadowsocks2022::OsRng)
            .map_err(ConnectError::Shadowsocks2022)?;
        return Ok(Shadowsocks2022UdpConnection {
            session,
            socket,
            peer: addr,
            dest,
        });
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

// ---------------------------------------------------------------------------
// Tests (config-shape validation; no network required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A valid 32-byte base64 PSK (2022-blake3-aes-256-gcm key length).
    const PSK_32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    /// A valid 16-byte base64 PSK (2022-blake3-aes-128-gcm key length).
    const PSK_16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    fn target() -> TargetSpec {
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    fn ss_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("cipher".into(), json!("2022-blake3-aes-256-gcm"));
        map.insert("password".into(), json!(PSK_32));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(8388));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn minimal_spec_parses() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 8388);
        assert!(!spec.udp);
        assert_eq!(spec.client().method().name(), "2022-blake3-aes-256-gcm");
        assert_eq!(spec.client().psk_count(), 1);
    }

    #[test]
    fn multi_psk_parses_and_chacha_multi_rejected() {
        // Two 32-byte PSKs (`:`-separated, Mihomo multi-PSK syntax).
        let spec = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": format!("{PSK_32}:{PSK_32}") })),
            target(),
        )
        .expect("multi-psk");
        assert_eq!(spec.client().psk_count(), 2);
        // Multi-PSK with the ChaCha20-Poly1305 method: codec rejects (ErrNoEIH).
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "cipher": "2022-blake3-chacha20-poly1305",
                "password": format!("{PSK_32}:{PSK_32}"),
                "server": "n", "port": 8388
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn legacy_cipher_rejected_at_parse() {
        // Legacy AEAD ciphers are outside the 2022 registry (PARITY line 28
        // stays open): the codec rejects the method name fail-closed.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "cipher": "aes-256-gcm" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn malformed_password_rejected_at_parse() {
        // Non-base64 part.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": "not base64!" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
        // Wrong decoded length for the method key length.
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "password": PSK_16 })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
    }

    #[test]
    fn debug_is_redacted() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({})), target()).expect("ok");
        let text = format!("{spec:?}");
        // The password (and its base64 form) never reaches diagnostics.
        assert!(!text.contains(PSK_32), "psk leaked into debug: {text}");
        assert!(text.contains("node.example"));
    }

    #[test]
    fn udp_flag_strict() {
        let spec =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "udp": true })), target())
                .expect("ok");
        assert!(spec.udp);
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "udp": "yes" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn cipher_and_password_required_nonempty() {
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "server": "n", "port": 8388
            }),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::MissingField(_)));
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "password": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        let err =
            Shadowsocks2022NodeSpec::from_proxy_json(&ss_json(json!({ "cipher": "" })), target())
                .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn plugin_rejected_when_nonempty() {
        for plugin in ["obfs", "v2ray-plugin"] {
            let err = Shadowsocks2022NodeSpec::from_proxy_json(
                &ss_json(json!({ "plugin": plugin, "plugin-opts": { "mode": "http" } })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(err, ConnectError::Unsupported(_)),
                "plugin={plugin}"
            );
        }
        // Inert: empty plugin string, no plugin at all (plugin-opts alone is
        // inert — the reference switch decides on `plugin`).
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin": "", "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("empty plugin inert");
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "plugin-opts": { "mode": "http" } })),
            target(),
        )
        .expect("plugin-opts without plugin inert");
    }

    #[test]
    fn udp_over_tcp_rejected_when_enabled() {
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": true })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // Inert when explicitly disabled; wrong type fails closed.
        Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": false })),
            target(),
        )
        .expect("uot disabled inert");
        let err = Shadowsocks2022NodeSpec::from_proxy_json(
            &ss_json(json!({ "udp-over-tcp": "yes" })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn non_tcp_network_rejected() {
        for net in ["ws", "h2", "grpc", "quic"] {
            let err = Shadowsocks2022NodeSpec::from_proxy_json(
                &ss_json(json!({ "network": net })),
                target(),
            )
            .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn maps_target_hosts_to_addrs() {
        let v4 = ss2022_target_addr_port(&TargetSpec {
            host: "93.184.216.34".to_owned(),
            port: 443,
        })
        .expect("ipv4");
        assert_eq!(v4.addr(), &Addr::Ipv4([93, 184, 216, 34]));
        let v6 = ss2022_target_addr_port(&TargetSpec {
            host: "::1".to_owned(),
            port: 443,
        })
        .expect("ipv6");
        assert_eq!(
            v6.addr(),
            &Addr::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        let domain = ss2022_target_addr_port(&TargetSpec {
            host: "example.com".to_owned(),
            port: 443,
        })
        .expect("domain");
        assert_eq!(domain.addr(), &Addr::Domain("example.com".to_owned()));
        // Empty host and over-long domains fail closed at dispatch.
        assert!(matches!(
            ss2022_target_addr_port(&TargetSpec {
                host: String::new(),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
        assert!(matches!(
            ss2022_target_addr_port(&TargetSpec {
                host: "a".repeat(256),
                port: 80
            }),
            Err(ConnectError::InvalidTarget)
        ));
    }

    // --- D-54 б4: транспорт-ветки поверх лупбэк-моков -------------------------
    //
    // ss2022 не имеет TLS-слоя, поэтому все ветки connect/UDP мокируются
    // детерминированно: лупбэк-acceptor (TCP), лупбэк-эхо-сервер протокола
    // (UDP) и остановленный `Transport` (детерминированный Cancelled без
    // реальной сети).

    use aeris_shadowsocks2022::{
        AesBlock, CipherMethod, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_DATAGRAM_LEN,
        StreamAead, method::derive_session_subkey, now_unix,
    };
    use aeris_transport::Settings;

    fn test_transport() -> Transport {
        Transport::new(Settings::default()).expect("default settings valid")
    }

    /// Спек узла на лупбэк-адресе (сервер-литерал → resolve без DNS).
    fn loopback_spec(server: &str, port: u16, udp: bool) -> Shadowsocks2022NodeSpec {
        Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "cipher": "2022-blake3-aes-256-gcm",
                "password": PSK_32,
                "server": server,
                "port": u64::from(port),
                "udp": udp,
            }),
            target(),
        )
        .expect("loopback spec parses")
    }

    /// Спек с невалидным для getaddrinfo `server` (пробел + `@` — отклоняется
    /// локально, без DNS-запроса; ветка отказа resolve).
    fn unresolvable_spec(udp: bool) -> Shadowsocks2022NodeSpec {
        Shadowsocks2022NodeSpec::from_proxy_json(
            &json!({
                "cipher": "2022-blake3-aes-256-gcm",
                "password": PSK_32,
                "server": "inv@lid host",
                "port": 8388,
                "udp": udp,
            }),
            target(),
        )
        .expect("spec parses (форма server на разборе не проверяется)")
    }

    #[tokio::test]
    async fn tcp_connect_success_over_loopback_acceptor() {
        // Ветки успеха `connect_shadowsocks2022`: resolve (IP-литерал) →
        // `transport.connect_tcp` (Ok) → клиентский хендшейк поверх сырого
        // стрима. Ответ хендшейка ленивый (первый Read), поэтому
        // acceptor-заглушке достаточно принять и УДЕРЖАТЬ стрим (иначе
        // drop → RST мог бы прервать запись — гонка).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.expect("accept");
            stream
        });
        let spec = loopback_spec("127.0.0.1", addr.port(), false);
        let transport = test_transport();
        let session = connect_shadowsocks2022(&spec, &transport)
            .await
            .expect("tcp connect");
        // Сессия владеет стримом, установленным именно на узел:
        let handle = session.into_inner();
        assert_eq!(handle.peer_addr().expect("peer addr"), addr);
        drop(acceptor);
    }

    #[tokio::test]
    async fn tcp_connect_transport_error_after_shutdown() {
        // Ветка ошибки транспорта: остановленный `Transport` отклоняет
        // `connect_tcp` (Cancelled — biased-select до реальной попытки) →
        // `last_err` → Err после исчерпания адресов.
        let spec = loopback_spec("127.0.0.1", 9, false);
        let transport = test_transport();
        transport.shutdown();
        let err = connect_shadowsocks2022(&spec, &transport)
            .await
            .expect_err("connect fails after shutdown");
        assert!(matches!(
            err,
            ConnectError::Transport(aeris_transport::Error::Cancelled)
        ));
    }

    #[tokio::test]
    async fn tcp_connect_resolve_failure_fails_closed() {
        // Невалидный для getaddrinfo server: локальный отказ (без
        // DNS-запроса) → `ConnectError::Resolve` до цикла адресов.
        let spec = unresolvable_spec(false);
        let transport = test_transport();
        let err = connect_shadowsocks2022(&spec, &transport)
            .await
            .expect_err("resolve fails");
        assert!(matches!(err, ConnectError::Resolve(_)));
    }

    /// Минимальный ss2022 UDP-«сервер» (AES-метод, один PSK) для
    /// лупбэк-мока: декодирует клиентский датаграмм (зеркало
    /// `UdpSession::encode_aes` codec-крейта: AES-ECB-заголовок + AEAD-тело
    /// под `session_subkey(psk, session_id)`) и перекодирует ответ в формате
    /// `parse_plain_server` (`HEADER_TYPE_SERVER` + эхом клиентской сессии,
    /// pad=0). Тестовый мокинг протокольного пира — продуктовый код не
    /// затрагивается.
    struct Ss2022UdpEcho {
        socket: tokio::net::UdpSocket,
        method: CipherMethod,
        psk: Vec<u8>,
        server_session: u64,
        server_packet: u64,
    }

    impl Ss2022UdpEcho {
        fn new(
            socket: tokio::net::UdpSocket,
            client: &aeris_shadowsocks2022::Shadowsocks2022Client,
        ) -> Self {
            Self {
                socket,
                method: client.method(),
                psk: client.psk(0).to_vec(),
                server_session: 0x5E45_C011_E7A1_0001,
                server_packet: 0,
            }
        }

        /// Декодировать клиентский датаграмм → (клиентская сессия, dest,
        /// payload).
        fn decode_client(&self, packet: &[u8]) -> Option<(u64, AddrPort, Vec<u8>)> {
            if packet.len() < 16 + 11 {
                return None;
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&packet[..16]);
            let block = AesBlock::new(self.method, &self.psk).ok()?;
            block.decrypt_block(&mut raw);
            let client_session = u64::from_be_bytes(raw[..8].try_into().unwrap());
            let body_key = derive_session_subkey(&self.psk, &raw[..8], self.method.key_len());
            let aead = StreamAead::new(self.method, &body_key).ok()?;
            let plain = aead.open(&raw[4..16], &packet[16..]).ok()?;
            // Клиентский формат тела: type ‖ BE64(now) ‖ BE16(pad) ‖
            // padding ‖ addrport ‖ payload.
            if plain.len() < 11 || plain[0] != HEADER_TYPE_CLIENT {
                return None;
            }
            let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
            if plain.len() < 11 + pad_len {
                return None;
            }
            let (addr, port, consumed) = Addr::read_from(&plain[11 + pad_len..]).ok()?;
            let payload = plain[11 + pad_len + consumed..].to_vec();
            Some((client_session, AddrPort::new(addr, port), payload))
        }

        /// Закодировать серверный ответ (формат, который `decode_aes`
        /// клиента принимает как новую серверную сессию — slot 2).
        fn encode_server(
            &mut self,
            client_session: u64,
            dest: &AddrPort,
            payload: &[u8],
        ) -> Vec<u8> {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&self.server_session.to_be_bytes());
            raw[8..].copy_from_slice(&self.server_packet.to_be_bytes());
            self.server_packet = self.server_packet.wrapping_add(1);
            let mut header_block = raw;
            AesBlock::new(self.method, &self.psk)
                .expect("aes block")
                .encrypt_block(&mut header_block);
            let body_key = derive_session_subkey(&self.psk, &raw[..8], self.method.key_len());
            let mut plain = Vec::with_capacity(19 + dest.len() + payload.len());
            plain.push(HEADER_TYPE_SERVER);
            plain.extend_from_slice(&now_unix().to_be_bytes());
            plain.extend_from_slice(&client_session.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // серверный pad = 0
            dest.write_to(&mut plain).expect("addrport writes");
            plain.extend_from_slice(payload);
            let sealed = StreamAead::new(self.method, &body_key)
                .expect("aead")
                .seal(&raw[4..16], &plain)
                .expect("seal");
            let mut out = Vec::with_capacity(16 + sealed.len());
            out.extend_from_slice(&header_block);
            out.extend_from_slice(&sealed);
            out
        }
    }

    #[tokio::test]
    async fn udp_connect_and_roundtrip_over_loopback_echo() {
        // Ветки успеха: `connect_shadowsocks2022_udp` (V4 bind + сессия),
        // `send` (encode + send_to), `recv` (recv_from + успешный decode
        // серверного пакета) + аксессоры (`peer_addr`/`local_addr`/
        // `session_id`).
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let spec = loopback_spec("127.0.0.1", server_addr.port(), true);
        let mut echo = Ss2022UdpEcho::new(socket, spec.client());
        // Эхо-задача: один запрос → валидный серверный ответ с эхом dest.
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = echo.socket.recv_from(&mut buf).await.expect("recv");
            let (client_session, dest, payload) = echo
                .decode_client(&buf[..n])
                .expect("client datagram decodes");
            let resp = echo.encode_server(client_session, &dest, &payload);
            echo.socket.send_to(&resp, peer).await.expect("reply");
        });

        let transport = test_transport();
        let mut conn = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .expect("udp connect");
        assert_eq!(conn.peer_addr(), server_addr);
        assert!(conn.local_addr().is_ok());
        let _session_id = conn.session_id();

        conn.send(b"ping").await.expect("send");
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let (dest, len) = conn.recv(&mut buf).await.expect("recv decodes");
        // Эхо-назначение = фиксированная цель спека (ассоциация-семантика):
        assert_eq!(dest.addr(), &Addr::Ipv4([127, 0, 0, 1]));
        assert_eq!(dest.port(), 80);
        assert_eq!(&buf[..len], b"ping");
        echo_task.await.expect("echo task");
    }

    #[tokio::test]
    async fn udp_recv_garbage_reply_maps_to_codec_error() {
        // `recv_from` успешен, но decode мусора падает (AEAD-тег) →
        // `ConnectError::Shadowsocks2022` (ветка map_err декода).
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let reply = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_n, peer) = socket.recv_from(&mut buf).await.expect("recv");
            // Мусор ≥ минимального заголовка (30): декод обязан упасть.
            socket
                .send_to(&[0xA5u8; 48], peer)
                .await
                .expect("garbage reply");
        });
        let spec = loopback_spec("127.0.0.1", server_addr.port(), true);
        let transport = test_transport();
        let mut conn = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .expect("udp connect");
        conn.send(b"x").await.expect("send");
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let err = conn.recv(&mut buf).await.unwrap_err();
        assert!(matches!(err, ConnectError::Shadowsocks2022(_)));
        reply.await.expect("reply task");
    }

    #[tokio::test]
    async fn udp_send_recv_after_transport_shutdown_fail_closed() {
        // `send_to`/`recv_from` через остановленный транспорт → Cancelled →
        // `ConnectError::Transport` (ветки map_err транспорта в send/recv).
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = socket.local_addr().unwrap();
        let spec = loopback_spec("127.0.0.1", server_addr.port(), true);
        let transport = test_transport();
        let mut conn = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .expect("udp connect");
        drop(socket); // пир не используется
        transport.shutdown();
        let err = conn.send(b"x").await.unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Transport(aeris_transport::Error::Cancelled)
        ));
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let err = conn.recv(&mut buf).await.unwrap_err();
        assert!(matches!(
            err,
            ConnectError::Transport(aeris_transport::Error::Cancelled)
        ));
    }

    #[tokio::test]
    async fn udp_connect_after_transport_shutdown_fails_closed() {
        // `bind_udp` отклоняется остановленным транспортом → ветка ошибки
        // цикла (last_err) → Err после исчерпания адресов.
        let spec = loopback_spec("127.0.0.1", 8388, true);
        let transport = test_transport();
        transport.shutdown();
        let err = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .err()
            .expect("bind fails after shutdown");
        assert!(matches!(
            err,
            ConnectError::Transport(aeris_transport::Error::Cancelled)
        ));
    }

    #[tokio::test]
    async fn udp_connect_v6_loopback_binds_v6_wildcard() {
        // Ветка V6 цикла: resolve "::1" → bind `[::]:0` (семейственный
        // матч; IPv6-лупбэк штатен на целевой Win11 x64).
        let spec = loopback_spec("::1", 8388, true);
        let transport = test_transport();
        let conn = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .expect("v6 bind");
        assert!(conn.peer_addr().is_ipv6());
        assert_eq!(conn.peer_addr().port(), 8388);
    }

    #[tokio::test]
    async fn udp_connect_resolve_failure_fails_closed() {
        // Невалидный для getaddrinfo server → локальный отказ → Resolve
        // до bind.
        let spec = unresolvable_spec(true);
        let transport = test_transport();
        let err = connect_shadowsocks2022_udp(&spec, &transport)
            .await
            .err()
            .expect("resolve fails");
        assert!(matches!(err, ConnectError::Resolve(_)));
    }
}
