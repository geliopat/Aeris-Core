//! Trojan node dispatch slice (PROTO-02, P1 slice B).
//!
//! Wires the proven [`aeris_trojan`] codec/session crate into the connect
//! layer: `TrojanNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → [`aeris_transport`] TCP → rustls
//! TLS upgrade → Trojan request header → typed session (TCP stream / UDP
//! datagram association).
//!
//! # Transport surface (slice B + P2 срезы H, I)
//!
//! Proven and served here: **TCP + TLS** (the `connect_node` pattern,
//! mirrored function-by-function) with both session commands (TCP header +
//! raw stream; UDP association with per-datagram framing), plus the P2
//! срез H **WebSocket** transport (`network: ws`, включая `v2ray-http-
//! upgrade`), plus the P2 срез I **GUN** transport (`network: grpc`,
//! [`aeris_gun`]). Fail-closed on everything else:
//!
//! * `network` other than `tcp`/`ws`/`grpc` (http/h2/mkcp/quic) —
//!   [`ConnectError::Unsupported`]. NOTE: `network: http` и `network: h2` —
//!   mihomo-курёзности (trojan-адаптер проваливает их в ветку tcp: его
//!   network-диспетчер — только ws/grpc/tcp-дефолт, h2-транспорта у trojan
//!   в mihomo нет); Aeris отклоняет явно (строже, документированное
//!   отклонение). Mihomo transport parity (mkcp/quic) — очередь P2
//!   (PARITY §8); h2-транспорт закрыт срезом J для vless/vmess
//!   (`aeris-h2`), trojan его не имеет.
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
//! * `client-fingerprint`: not consumed by this slice (VMess slice A
//!   precedent); the TLS configuration comes from the caller. `alpn` —
//!   consumed by the P2 срез H ALPN-матрица (ws → нодный `alpn` ??
//!   `DefaultWebsocketALPN`; grpc → хардкод `["h2"]`, нодный `alpn`
//!   игнорируется; tcp → профиль вызывающей стороны без изменений).
//!
//! # Secret hygiene
//!
//! The password and the derived wire key are secret material: they are
//! parsed and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors).

use std::sync::Arc;

use aeris_transport::Transport;
use rustls::ClientConfig;

use crate::{ConnectError, GrpcOpts, NodeNetwork, TargetSpec, WsOpts};

// ---------------------------------------------------------------------------
// Session type aliases over the transport stream (P2 срез H)
// ---------------------------------------------------------------------------

/// TLS-upgraded transport stream variant (TCP + TLS, без апгрейда).
pub type TrojanTlsStream = tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>;

/// Стрим, над которым работает Trojan-сессия (транспортная поверхность P2
/// среза H): TCP+TLS или WS/HTTPUpgrade-дуплекс ([`crate::TransportStream`];
/// plain HTTP trojan-транспортом не является — mihomo-курёзность отклоняется
/// на разборе).
pub type TrojanStream = crate::TransportStream;

/// TCP stream session (Trojan command 1: header + raw bidirectional bytes).
pub type TrojanTcpSession = aeris_trojan::TrojanTcpSession<TrojanStream>;
/// UDP datagram association session (Trojan command 3).
pub type TrojanUdpSession = aeris_trojan::TrojanUdpSession<TrojanStream>;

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
    /// Transport network (`proxies[].network`): `tcp` (default), `ws` или
    /// `grpc`; всё прочее (включая mihomo-курёзность `http` → tcp-ветка)
    /// отклоняется на разборе.
    pub network: NodeNetwork,
    /// `ws-opts` (используется только при `network == Ws`; при другом
    /// транспорте инертен — семантика mihomo).
    pub ws_opts: Option<WsOpts>,
    /// `grpc-opts` (используется только при `network == Grpc`; при другом
    /// транспорте инертен — семантика mihomo).
    pub grpc_opts: Option<GrpcOpts>,
    /// Нодный `alpn` (ALPN-матрица — [`crate::transport_alpn`]: trojan ws →
    /// нодный `alpn` ?? `DefaultWebsocketALPN`; tcp → профиль вызывающей
    /// стороны без изменений).
    pub alpn: Option<Vec<String>>,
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
    /// Fail-closed on this slice's scope (see the module docs): Trojan over
    /// TCP, WebSocket or GUN with TLS is served; a `network` outside that set
    /// (включая mihomo-курёзность `http`), `tls: false`, `reality-opts`, the
    /// Mihomo-only add-on blocks, or a missing/empty `password` are rejected
    /// rather than silently downgraded.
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

        // Network: `tcp` (default), `ws` и `grpc` имеют проверенные
        // connect-пути (P2 срез I добавил grpc). `http` — mihomo-курёзность
        // (trojan-адаптер проваливает http в ветку tcp); Aeris отклоняет
        // явно (строже, документированное отклонение). h2/mkcp/quic —
        // очередь P2 (PARITY §8).
        let network = match obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
        {
            "tcp" => NodeNetwork::Tcp,
            "ws" => NodeNetwork::Ws,
            "grpc" => NodeNetwork::Grpc,
            _ => return Err(ConnectError::Unsupported("network")),
        };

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
                if crate::addon_enabled(v) {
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

        // Transport option blocks (P2 срез H + I): ws-opts/grpc-opts
        // разбираются fail-closed независимо от `network` (при network=tcp
        // инертен — семантика mihomo); http-opts у trojan-носителя нет
        // (mihomo trojan-адаптер: только ws-opts + grpc-opts).
        let ws_opts = crate::parse_ws_opts(obj)?;
        let grpc_opts = crate::parse_grpc_opts(obj)?;
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        Ok(Self {
            password: password.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            udp,
            network,
            ws_opts,
            grpc_opts,
            alpn,
            target,
        })
    }

    /// The resolved codec client (wire key derived from the password).
    pub(crate) fn client(&self) -> aeris_trojan::TrojanClient {
        aeris_trojan::TrojanClient::new(&self.password)
    }
}

// ---------------------------------------------------------------------------
// Connect paths (transport per node network; mirrors the connect_node pattern)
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
/// by address) и выполнить апгрейд по транспортной сети узла (TCP+TLS или
/// WS/HTTPUpgrade — [`crate::dial_transport`]). Протокольный отказ на
/// доступном адресе авторитетен (без cross-family retry), matching
/// `connect_node`.
///
/// SNI/Host-семантика (mihomo trojan.go + transport/trojan/websocket.go +
/// GUN-ветка trojan.go @ `af0c8cd6`): TLS ServerName = `sni` ?? хост узла
/// (оркл дефолтит SNI сервером на инициализации, trojan.go:286-287; отката
/// на кастомный Host из ws-opts НЕТ, в отличие от vless/vmess); WS Host
/// (дефолт апгрейда) = `sni` ?? хост узла (`wsOpts.Host`), кастомный `Host`
/// из ws-opts.headers переопределяет в хендшейке; GUN Host (`:authority`) =
/// тот же разрешённый `sni` ?? хост узла (оркл GUN-ветка: `option.SNI`
/// после дефолта).
async fn dial_stream(
    spec: &TrojanNodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
) -> Result<TrojanStream, ConnectError> {
    // TLS SNI: ws и grpc — `sni` ?? хост узла (оркл-дефолт SNI = сервер);
    // tcp — существующая семантика (`server_name_for`: сервер → перекрытие;
    // пустая строка → InvalidTarget).
    let tls_sni = match spec.network {
        NodeNetwork::Ws | NodeNetwork::Grpc => {
            let name = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server);
            rustls::pki_types::ServerName::try_from(name.to_owned())
                .map_err(|_| ConnectError::InvalidTarget)?
        }
        NodeNetwork::Tcp => crate::server_name_for(&spec.server, spec.server_name.as_deref())?,
        // Отсекается на разборе (from_proxy_json): только tcp/ws/grpc
        // (mihomo trojan-адаптер h2-транспорт не имеет — http/h2 провали
        // в default TCP-ветку оркл; kcp-ветки у trojan тоже нет —
        // Aeris отклоняет явно, строже — документированное отклонение,
        // прецедент среза H).
        NodeNetwork::Http | NodeNetwork::XHttp | NodeNetwork::H2 | NodeNetwork::Mkcp => {
            return Err(ConnectError::Unsupported("network"));
        }
    };
    // ALPN-матрица: trojan ws → нодный alpn ?? DefaultWebsocketALPN
    // (["http/1.1"]); grpc → хардкод ["h2"] (нодный alpn игнорируется);
    // tcp → профиль вызывающей стороны без изменений.
    let tls_cfg = crate::tls_with_alpn(
        tls,
        crate::transport_alpn(spec.network, true, spec.alpn.as_deref()),
    );
    // WS-опции апгрейда (дефолт Host = sni ?? хост узла — wsOpts.Host).
    let ws_options = match spec.network {
        NodeNetwork::Ws => {
            let host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server)
                .to_owned();
            Some(crate::upgrade_options(host, spec.ws_opts.as_ref()))
        }
        _ => None,
    };
    // GUN-параметры (оркл trojan.go GUN-ветка: gun Host = `option.SNI` —
    // после оркл-дефолта SNI = сервер; тот же разрешённый путь, что и TLS
    // SNI; фолбэка на кастомный Host нет).
    let gun = match spec.network {
        NodeNetwork::Grpc => {
            let opts = spec.grpc_opts.clone().unwrap_or_default();
            let host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&spec.server)
                .to_owned();
            Some(aeris_gun::GunConfig {
                service_name: opts.service_name,
                user_agent: opts.user_agent,
                host,
                ping_interval_secs: opts.ping_interval,
            })
        }
        _ => None,
    };
    crate::dial_transport(
        transport,
        &spec.server,
        spec.port,
        spec.network,
        tls_sni,
        &tls_cfg,
        crate::TransportUpgrade {
            ws: ws_options.as_ref(),
            http: None,
            gun,
            // h2: trojan-адаптер mihomo h2-транспорт не имеет (отсекается
            // на разборе — см. выше).
            h2: None,
            // mKCP: kcp-ветки у trojan-адаптера mihomo нет (отсекается на
            // разборе — см. выше).
            mkcp: None,
        },
    )
    .await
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
    let stream = dial_stream(spec, transport, &tls).await?;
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
    let stream = dial_stream(spec, transport, &tls).await?;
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
    fn unsupported_networks_rejected() {
        // P2 срез I: подаются tcp/ws/grpc. `http` — mihomo-курёзность
        // (trojan-адаптер проваливает http в ветку tcp); Aeris отклоняет
        // явно (строже, документированное отклонение). h2/gun/quic/mkcp —
        // очередь P2 (PARITY §8).
        for net in ["http", "h2", "gun", "quic", "mkcp"] {
            let err =
                TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "network": net })), target())
                    .unwrap_err();
            assert!(matches!(err, ConnectError::Unsupported(_)), "network={net}");
        }
    }

    #[test]
    fn ws_network_parses_with_opts_and_alpn() {
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "network": "ws",
                "ws-opts": { "path": "/trojan", "v2ray-http-upgrade": true },
                "alpn": ["h2"]
            })),
            target(),
        )
        .expect("ws");
        assert_eq!(spec.network, NodeNetwork::Ws);
        assert!(spec.ws_opts.expect("ws-opts").v2ray_http_upgrade);
        assert_eq!(spec.alpn, Some(vec!["h2".to_owned()]));
        // tcp по умолчанию.
        let spec = TrojanNodeSpec::from_proxy_json(&trojan_json(json!({})), target()).expect("tcp");
        assert_eq!(spec.network, NodeNetwork::Tcp);
    }

    #[test]
    fn grpc_network_parses_with_opts() {
        // P2 срез I: grpc принимается; grpc-opts парсятся (инертны при
        // чужой сети — семантика mihomo).
        let spec = TrojanNodeSpec::from_proxy_json(
            &trojan_json(json!({
                "network": "grpc",
                "grpc-opts": { "grpc-service-name": "TrojanSvc", "max-streams": 4 }
            })),
            target(),
        )
        .expect("grpc");
        assert_eq!(spec.network, NodeNetwork::Grpc);
        let opts = spec.grpc_opts.expect("grpc-opts");
        assert_eq!(opts.service_name, "TrojanSvc");
        assert_eq!(opts.max_streams, 4);
        // Пустой grpc-opts блок отсутствует → None (дефолты на диале).
        let spec =
            TrojanNodeSpec::from_proxy_json(&trojan_json(json!({ "network": "grpc" })), target())
                .expect("grpc bare");
        assert!(spec.grpc_opts.is_none());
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

    // --- D-54 б4: таргет-ветки + dial-матрица + успех поверх TLS-мока ---------

    use aeris_transport::Settings;
    use std::time::Duration;

    #[test]
    fn trojan_target_address_branches() {
        // Все ветки `trojan_target_address`: V4/V6/домен/пустота/>255.
        assert_eq!(
            trojan_target_address("93.184.216.34").unwrap(),
            aeris_trojan::Address::V4([93, 184, 216, 34])
        );
        assert_eq!(
            trojan_target_address("::1").unwrap(),
            aeris_trojan::Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            trojan_target_address("example.com").unwrap(),
            aeris_trojan::Address::Domain(b"example.com".to_vec())
        );
        // Пустой хост и домен длиннее u8::MAX — отказ кодика →
        // InvalidTarget (явная connect-time ошибка).
        assert!(matches!(
            trojan_target_address(""),
            Err(ConnectError::InvalidTarget)
        ));
        assert!(matches!(
            trojan_target_address(&"a".repeat(256)),
            Err(ConnectError::InvalidTarget)
        ));
    }

    /// TLS-конфиг с пустым хранилищем доверия: в setup-тестах TLS-хендшейк
    /// никогда не выполняется (транспорт падает раньше) — важен только тип.
    fn setup_tls() -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("provider versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    /// Спек для dial-тестов: сервер-литерал (resolve без DNS), порт 9
    /// (discard — реального диала не будет: транспорт остановлен).
    fn dial_spec(network: NodeNetwork, server_name: Option<&str>) -> TrojanNodeSpec {
        TrojanNodeSpec {
            password: "test-password".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 9,
            server_name: server_name.map(str::to_owned),
            udp: true,
            network,
            ws_opts: None,
            grpc_opts: None,
            alpn: None,
            target: target(),
        }
    }

    #[tokio::test]
    async fn dial_stream_setup_matrix_before_transport() {
        // Setup-ветки `dial_stream` (TLS SNI / ALPN / WS-опции / GUN-конфиг)
        // выполняются ДО диала; остановленный транспорт роняет
        // `dial_transport` детерминированно (Cancelled — biased-select до
        // реальной попытки). Матрица network×sni покрывается без сети;
        // для http/xhttp/h2/mkcp отказ Unsupported происходит ещё раньше.
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = setup_tls();

        // tcp: SNI = сервер (нет перекрытия) → отказ на транспорте.
        let err = connect_trojan(
            &dial_spec(NodeNetwork::Tcp, None),
            &transport,
            Arc::clone(&tls),
        )
        .await
        .err()
        .expect("tcp/none fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // tcp: явное перекрытие SNI — ветка `server_name_for`.
        let err = connect_trojan(
            &dial_spec(NodeNetwork::Tcp, Some("cdn.example")),
            &transport,
            Arc::clone(&tls),
        )
        .await
        .err()
        .expect("tcp/sni fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // tcp: пустое перекрытие → InvalidTarget (до транспорта).
        let err = connect_trojan(
            &dial_spec(NodeNetwork::Tcp, Some("")),
            &transport,
            Arc::clone(&tls),
        )
        .await
        .err()
        .expect("tcp/empty-sni fails");
        assert!(matches!(err, ConnectError::InvalidTarget), "{err:?}");
        // ws: SNI ?? сервер (включая фильтр пустой строки) + WS-опции.
        for sni in [None, Some(""), Some("cdn.example")] {
            let err = connect_trojan(
                &dial_spec(NodeNetwork::Ws, sni),
                &transport,
                Arc::clone(&tls),
            )
            .await
            .err()
            .expect("ws fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "sni={sni:?}: {err:?}"
            );
        }
        // grpc: GUN-конфиг (дефолт grpc-opts) + SNI ?? сервер.
        for sni in [None, Some("cdn.example")] {
            let err = connect_trojan(
                &dial_spec(NodeNetwork::Grpc, sni),
                &transport,
                Arc::clone(&tls),
            )
            .await
            .err()
            .expect("grpc fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "sni={sni:?}: {err:?}"
            );
        }
        // grpc + UDP-ассоциация — та же настройка до диала.
        let err = connect_trojan_udp(
            &dial_spec(NodeNetwork::Grpc, None),
            &transport,
            Arc::clone(&tls),
        )
        .await
        .err()
        .expect("grpc udp fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // http/xhttp/h2/mkcp: Unsupported ДО диала (trojan-адаптер mihomo
        // эти транспорты не имеет — явный отказ строже оркл).
        for net in [
            NodeNetwork::Http,
            NodeNetwork::XHttp,
            NodeNetwork::H2,
            NodeNetwork::Mkcp,
        ] {
            let err = connect_trojan(&dial_spec(net, None), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("unsupported network fails");
            assert!(
                matches!(err, ConnectError::Unsupported(_)),
                "net={net:?}: {err:?}"
            );
        }
    }

    /// Невалидное имя SNI (ws/grpc-ветка): `ServerName::try_from` отказывает
    /// ДО транспорта → InvalidTarget (в отличие от валидных имён матрицы —
    /// они доходят до остановленного транспорта и получают Transport).
    #[tokio::test]
    async fn dial_stream_invalid_sni_fails_closed() {
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = setup_tls();
        for net in [NodeNetwork::Ws, NodeNetwork::Grpc] {
            let err = connect_trojan(
                &dial_spec(net, Some("inv@lid host")),
                &transport,
                Arc::clone(&tls),
            )
            .await
            .err()
            .expect("invalid sni fails");
            assert!(
                matches!(err, ConnectError::InvalidTarget),
                "net={net:?}: {err:?}"
            );
        }
    }

    fn self_signed() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen test cert")
    }

    /// Клиентский конфиг, доверяющий ровно тестовому сертификату
    /// (ALPN `http/1.1` — паритет с серверным).
    fn trust_only(cert: &rcgen::Certificate) -> Arc<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).expect("add test root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("provider versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    fn server_config(certified: &rcgen::CertifiedKey<rcgen::KeyPair>) -> rustls::ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("provider versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::from(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(
                        certified.signing_key.serialize_der(),
                    ),
                ),
            )
            .expect("single cert");
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg
    }

    /// Длина trojan-заголовка для цели V4 (key+CRLF+cmd+addrport(V4)+CRLF).
    const V4_HEADER_LEN: usize = aeris_trojan::KEY_LEN + 2 + 1 + 7 + 2;

    #[tokio::test]
    async fn connect_trojan_tcp_success_over_local_tls_mock() {
        // Полный путь успеха `connect_trojan` (network=tcp): `dial_stream` →
        // `dial_transport` (TCP+TLS к локальному моку, dual-stack ретрай
        // `localhost`) → Trojan-хендшейк (команда 1) → сырой дуплекс-эхо.
        // Мок-сервер проверяет заголовок Codec-парсером крейта.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified)));
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut head = vec![0u8; V4_HEADER_LEN];
            tls_stream
                .read_exact(&mut head)
                .await
                .expect("header bytes");
            let (consumed, header) =
                aeris_trojan::header::parse_header(&head, 0).expect("parse header");
            assert_eq!(consumed, head.len());
            assert_eq!(header.command, aeris_trojan::Command::Tcp);
            assert_eq!(header.port, 80);
            assert_eq!(header.addr, aeris_trojan::Address::V4([127, 0, 0, 1]));
            // Приложение-байты после заголовка: эхо.
            let mut buf = [0u8; 64];
            let n = tls_stream.read(&mut buf).await.expect("app read");
            assert_eq!(&buf[..n], b"ECHO-ME");
            tls_stream.write_all(&buf[..n]).await.expect("echo write");
            tls_stream.flush().await.expect("echo flush");
        });

        let mut spec = dial_spec(NodeNetwork::Tcp, None);
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_trojan(&spec, &transport, trust_only(&certified.cert)),
        )
        .await
        .expect("connect timeout")
        .expect("connect trojan tcp");
        session.write(b"ECHO-ME").await.expect("session write");
        let mut echoed = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(10), session.read(&mut echoed))
            .await
            .expect("read timeout")
            .expect("session read");
        assert_eq!(&echoed[..n], b"ECHO-ME");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn connect_trojan_udp_success_over_local_tls_mock() {
        // Полный путь успеха `connect_trojan_udp` (команда 3): заголовок +
        // датagram-фрейм (addrport + BE16(len) + CRLF + payload); мок эхо-ит
        // фрейм, сессия декодирует его в `recv()`.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified)));
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut head = vec![0u8; V4_HEADER_LEN];
            tls_stream
                .read_exact(&mut head)
                .await
                .expect("header bytes");
            let (_, header) = aeris_trojan::header::parse_header(&head, 0).expect("parse header");
            assert_eq!(header.command, aeris_trojan::Command::Udp);
            assert_eq!(header.port, 80);
            // Фрейм: addrport(V4)=7 + len(2) + CRLF(2) + "PING"(4).
            let mut frame = vec![0u8; 7 + 2 + 2 + 4];
            tls_stream
                .read_exact(&mut frame)
                .await
                .expect("frame bytes");
            tls_stream.write_all(&frame).await.expect("echo write");
            tls_stream.flush().await.expect("echo flush");
        });

        let mut spec = dial_spec(NodeNetwork::Tcp, None);
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_trojan_udp(&spec, &transport, trust_only(&certified.cert)),
        )
        .await
        .expect("connect timeout")
        .expect("connect trojan udp");
        session.send(b"PING").await.expect("session send");
        let (source, port, payload) = tokio::time::timeout(Duration::from_secs(10), session.recv())
            .await
            .expect("recv timeout")
            .expect("session recv");
        assert_eq!(source, aeris_trojan::Address::V4([127, 0, 0, 1]));
        assert_eq!(port, 80);
        assert_eq!(payload, b"PING");
        server.await.expect("server task");
    }
}
