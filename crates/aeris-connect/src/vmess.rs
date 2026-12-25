//! VMess node dispatch slice (PROTO-02, stage 6, P1 slice A).
//!
//! Wires the proven [`aeris_vmess`] codec/session crate into the connect
//! layer: `VmessNodeSpec` (fail-closed field parsing from one decoded
//! `proxies[]` JSON value) → DNS resolve → [`aeris_transport`] TCP → rustls
//! TLS upgrade → VMess handshake → typed session (TCP stream / UDP datagram /
//! packet-addr / XUDP-Mux).
//!
//! # Transport surface (slice A + P2 срезы H, I, J, K)
//!
//! Proven and served here: **TCP + TLS** (the `connect_node` pattern, mirrored
//! function-by-function) with all four VMess session commands, plus the P2
//! срез H transports: **WebSocket** (`network: ws`, включая `v2ray-http-
//! upgrade`) и **plain HTTP** (`network: http`, Mihomo `StreamHTTPConn`
//! семантика), plus the P2 срез I transport: **GUN** (`network: grpc`,
//! `aeris-gun`), plus the P2 срез J transport: **h2** (`network: h2`,
//! `aeris-h2`), plus the P2 срез K transport: **mKCP** (`network:
//! mkcp`/`kcp`, `aeris-kcp`; TLS **сверх** KCP-соединения — семантика
//! оркл `vmess.go dialContext` + default-ветка `StreamConnContext`).
//! Fail-closed on everything else:
//!
//! * `network` other than `tcp`/`ws`/`http`/`grpc`/`h2`/`mkcp`
//!   (mekya/quic) — [`ConnectError::Unsupported`]; Mihomo transport parity
//!   is the P2 queue (PARITY §8), the gap is Aeris-level and identical
//!   across protocols.
//! * `tls: false` (plaintext) — [`ConnectError::Unsupported`], mirroring the
//!   VLESS slice precedent (TLS is mandatory on this surface).
//! * `reality-opts` on a VMess node — [`ConnectError::Unsupported`]: clean
//!   composition needs an `aeris-reality` API extension (handshake → stream
//!   adapter handoff for long-lived sessions); scheduled follow-up within P1
//!   (PARITY §9), never a silent downgrade.
//! * VMess over XHTTP — Xray-only combination (Mihomo has no xhttp VMess
//!   network); P2 transport-parity queue.
//!
//! # User-id resolution (reference parity)
//!
//! sing-vmess (the Mihomo VMess backend) resolves the node `uuid` exactly
//! like this (client.go L37-40 + gofrs/uuid v5.4.0, the version the Mihomo
//! baseline resolves): try a strict text parse (32-hex / canonical 36 /
//! `{…}` braces / `urn:uuid:` forms — gofrs acceptance), and on any parse
//! failure derive `UUIDv5(namespace = Nil, name = user id)` (SHA-1 of the 16
//! zero bytes ‖ UTF-8 name, first 16 bytes, version-5 + RFC 4122 variant
//! bits). Xray's `uuid.ParseString` derives identically for its 1..30-char
//! short-string path (cross-checked byte-for-byte against gofrs in the module
//! tests). The derivation runs on the D-30 backend (aws-lc-rs SHA-1) — no new
//! dependency node.
//!
//! # Secret hygiene
//!
//! The user id and the derived command key are secret material: they are
//! parsed and used but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7; only field paths appear in errors).

use std::sync::Arc;

use aeris_transport::Transport;
use rustls::ClientConfig;

use crate::{ConnectError, GrpcOpts, H2Opts, HttpOpts, MkcpOpts, NodeNetwork, TargetSpec, WsOpts};

// ---------------------------------------------------------------------------
// Session type aliases over the transport stream (P2 срез H)
// ---------------------------------------------------------------------------

/// TLS-upgraded transport stream variant (TCP + TLS, без апгрейда).
pub type VmessTlsStream = tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>;

/// Стрим, над которым работает VMess-сессия (транспортная поверхность P2
/// среза H): TCP+TLS, WS/HTTPUpgrade-дуплекс или plain HTTP
/// ([`crate::TransportStream`]).
pub type VmessStream = crate::TransportStream;

/// TCP stream session (VMess command 1).
pub type VmessTcpSession = aeris_vmess::VmessTcpSession<VmessStream, aeris_vmess::OsRng>;
/// UDP datagram session (VMess command 2).
pub type VmessUdpSession = aeris_vmess::VmessUdpSession<VmessStream, aeris_vmess::OsRng>;
/// packet-addr session (command 2 + magic header destination, per-datagram
/// address framing).
pub type VmessPacketAddrSession =
    aeris_vmess::VmessPacketAddrSession<VmessStream, aeris_vmess::OsRng>;
/// XUDP/Mux session (VMess command 3).
pub type VmessXudpSession = aeris_vmess::VmessXudpSession<VmessStream, aeris_vmess::OsRng>;

// ---------------------------------------------------------------------------
// Node spec
// ---------------------------------------------------------------------------

/// A typed description of one VMess proxy node, sufficient to establish a
/// session. Built from validated config by the caller; this layer does not
/// re-validate the config schema (that is `aeris-config`'s job) but re-checks
/// field shapes fail-closed (defence in depth, `NodeSpec` precedent).
#[derive(Clone, Debug)]
pub struct VmessNodeSpec {
    /// Resolved 16-byte user id (parsed or UUIDv5-derived). Secret; never
    /// surfaced in diagnostics.
    pub uuid: [u8; 16],
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port (TLS port for the TCP transport).
    pub port: u16,
    /// TLS SNI / certificate-verification name. `None` defaults to
    /// [`Self::server`].
    pub server_name: Option<String>,
    /// Legacy alter-id (`alterId`; Mihomo camelCase field). `0` selects the
    /// AEAD handshake; `> 0` the legacy CFB handshake (reference: sing-vmess
    /// branches on `alterId > 0`).
    pub alter_id: u32,
    /// Resolved security byte (1 legacy / 3 AES-128-GCM / 4 ChaCha20-Poly1305
    /// / 5 none) from the `cipher` string.
    pub security: u8,
    /// `global-padding` request option.
    pub global_padding: bool,
    /// `authenticated-length` request option.
    pub authenticated_length: bool,
    /// `udp`: the node accepts UDP associations.
    pub udp: bool,
    /// `xudp`: UDP associations ride the Mux/XUDP session (command 3).
    pub xudp: bool,
    /// `packet-addr`: UDP associations carry per-datagram address framing
    /// (magic header destination). Suppressed when `xudp` is set (reference
    /// precedence: `if option.XUDP { option.PacketAddr = false }`).
    pub packet_addr: bool,
    /// Transport network (`proxies[].network`): `tcp` (default), `ws` или
    /// `http` — всё прочее отклоняется на разборе (P2 очередь).
    pub network: NodeNetwork,
    /// `ws-opts` (используется только при `network == Ws`; при другом
    /// транспорте инертен — семантика mihomo).
    pub ws_opts: Option<WsOpts>,
    /// `http-opts` (используется только при `network == Http`).
    pub http_opts: Option<HttpOpts>,
    /// `grpc-opts` (используется только при `network == Grpc`; при другом
    /// транспорте инертен — семантика mihomo).
    pub grpc_opts: Option<GrpcOpts>,
    /// `h2-opts` (используется только при `network == H2`; при другом
    /// транспорте инертен — семантика mihomo).
    pub h2_opts: Option<H2Opts>,
    /// `mkcp-opts` (используется только при `network == Mkcp`; при другом
    /// транспорте инертен — семантика mihomo). VMess — **единственный**
    /// носитель mKCP (mihomo vless/trojan kcp-веток не имеют).
    pub mkcp_opts: Option<MkcpOpts>,
    /// Нодный `alpn` (ALPN-матрица — [`crate::transport_alpn`]: vmess ws →
    /// хардкод `http/1.1`, нодный `alpn` игнорируется; http → нодный `alpn`;
    /// tcp → профиль вызывающей стороны без изменений).
    pub alpn: Option<Vec<String>>,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl VmessNodeSpec {
    /// Build a [`VmessNodeSpec`] from one already-decoded `proxies[]` JSON
    /// value (as exposed by `aeris-config::ConfigDocument::proxies`). The
    /// destination `target` is supplied by the caller — routing is a separate
    /// concern from node identity.
    ///
    /// Fail-closed on this slice's scope (see the module docs): VMess over
    /// TCP / WebSocket / plain HTTP / GUN / h2 / mKCP with TLS is served; a
    /// `network` outside that set (quic/…), `tls: false`, `reality-opts`, an
    /// unknown `cipher`/`packet-encoding` value, a missing `uuid`/`cipher`,
    /// or a malformed field is rejected rather than silently downgraded.
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // User id: required non-empty string; resolved to the 16-byte key
        // material input (parse or UUIDv5 derivation — reference semantics).
        let uuid_raw = obj
            .get("uuid")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].uuid"))?;
        if uuid_raw.is_empty() {
            return Err(ConnectError::InvalidField("proxies[].uuid"));
        }
        let uuid = resolve_vmess_uuid(uuid_raw);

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

        // Network: `tcp` (default), `ws`, `http`, `grpc`, `h2` и
        // `mkcp`/`kcp` имеют проверенные connect-пути (P2 срез I добавил
        // grpc, срез J — h2, срез K — mkcp); остальное отклоняется
        // fail-closed (quic/mekya — очередь P2, PARITY §8).
        let network = match obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
        {
            "tcp" => NodeNetwork::Tcp,
            "ws" => NodeNetwork::Ws,
            "http" => NodeNetwork::Http,
            "grpc" => NodeNetwork::Grpc,
            "h2" => NodeNetwork::H2,
            "mkcp" | "kcp" => NodeNetwork::Mkcp,
            _ => return Err(ConnectError::Unsupported("network")),
        };

        // TLS: mandatory on this surface (plaintext fails closed, VLESS
        // precedent). REALITY composition is a scheduled follow-up, not a
        // silent passthrough.
        match obj.get("tls").and_then(serde_json::Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(ConnectError::Unsupported("tls (plaintext)")),
            None => return Err(ConnectError::MissingField("proxies[].tls")),
        }
        if obj.get("reality-opts").is_some() {
            return Err(ConnectError::Unsupported("reality-opts (vmess)"));
        }

        // Cipher: required (Mihomo passes the raw string to sing-vmess, which
        // rejects unknown values); case-insensitive per the reference
        // (`strings.ToLower` before `NewClient`).
        let cipher = obj
            .get("cipher")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].cipher"))?;
        let security = security_from_cipher(cipher)?;

        // Legacy alter-id: optional, default 0. Go `int` semantics; negative
        // and out-of-range values fail closed (the reference would produce a
        // broken wire: legacy security byte with a non-legacy handshake).
        let alter_id = match obj.get("alterId") {
            None | Some(serde_json::Value::Null) => 0,
            Some(v) => {
                let n = v
                    .as_u64()
                    .ok_or(ConnectError::InvalidField("proxies[].alterId"))?;
                u32::try_from(n).map_err(|_| ConnectError::InvalidField("proxies[].alterId"))?
            }
        };

        // Request-option booleans (absent/null → false, strict bool type).
        let global_padding = bool_field(obj, "global-padding", "proxies[].global-padding")?;
        let authenticated_length = bool_field(
            obj,
            "authenticated-length",
            "proxies[].authenticated-length",
        )?;
        let udp = bool_field(obj, "udp", "proxies[].udp")?;
        let mut xudp = bool_field(obj, "xudp", "proxies[].xudp")?;
        let mut packet_addr = bool_field(obj, "packet-addr", "proxies[].packet-addr")?;

        // `packet-encoding` sugar (reference NewVmess): "packetaddr"/"packet"
        // → packet-addr, "xudp" → XUDP; empty is absent. Unknown values fail
        // closed (the reference ignores them silently — Aeris rejects rather
        // than downgrades, client-fingerprint precedent).
        if let Some(encoding) = obj
            .get("packet-encoding")
            .and_then(serde_json::Value::as_str)
        {
            match encoding {
                "" => {}
                "packetaddr" | "packet" => packet_addr = true,
                "xudp" => xudp = true,
                _ => return Err(ConnectError::Unsupported("packet-encoding")),
            }
        }
        // XUDP precedence (reference: `if option.XUDP { option.PacketAddr = false }`).
        if xudp {
            packet_addr = false;
        }

        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // Transport option blocks (P2 срез H + I + J + K): разбираются
        // fail-closed независимо от `network`; при несоответствующем
        // транспорте блок инертен (семантика mihomo).
        let ws_opts = crate::parse_ws_opts(obj)?;
        let http_opts = crate::parse_http_opts(obj)?;
        let grpc_opts = crate::parse_grpc_opts(obj)?;
        let h2_opts = crate::parse_h2_opts(obj)?;
        let mkcp_opts = crate::parse_mkcp_opts(obj)?;
        let alpn = crate::optional_str_array(obj, "alpn", "proxies[].alpn")?;

        Ok(Self {
            uuid,
            server: server.to_owned(),
            port,
            server_name,
            alter_id,
            security,
            global_padding,
            authenticated_length,
            udp,
            xudp,
            packet_addr,
            network,
            ws_opts,
            http_opts,
            grpc_opts,
            h2_opts,
            mkcp_opts,
            alpn,
            target,
        })
    }
}

// ---------------------------------------------------------------------------
// User-id resolution (gofrs/uuid v5 parity + UUIDv5 fallback)
// ---------------------------------------------------------------------------

/// One hex digit, both cases (gofrs `fromHexChar` parity).
fn from_hex_char(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict gofrs/uuid v5.4.0 text acceptance (the Mihomo-resolved version):
/// 32-hex, canonical 36 (dashes at 8/13/18/23), `{…}`-braced 32/36, and
/// `urn:uuid:`-prefixed 32/36. Any other shape (or an invalid hex digit
/// inside a correct-length form) is `None` — the caller derives UUIDv5.
fn parse_uuid_form(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    let core: &[u8] = match b.len() {
        32 | 36 => b,
        34 | 38 if b[0] == b'{' && b[b.len() - 1] == b'}' => &b[1..b.len() - 1],
        41 | 45 if &b[..9] == b"urn:uuid:" => &b[9..],
        _ => return None,
    };
    let mut out = [0u8; 16];
    if core.len() == 36 {
        if core[8] != b'-' || core[13] != b'-' || core[18] != b'-' || core[23] != b'-' {
            return None;
        }
        // gofrs hex positions for the canonical form.
        const POSITIONS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
        for (i, &x) in POSITIONS.iter().enumerate() {
            out[i] = from_hex_char(core[x])? << 4 | from_hex_char(core[x + 1])?;
        }
    } else {
        for i in 0..16 {
            out[i] = from_hex_char(core[i * 2])? << 4 | from_hex_char(core[i * 2 + 1])?;
        }
    }
    Some(out)
}

/// `UUIDv5(namespace = Nil, name)`: SHA-1 of the 16 zero bytes ‖ UTF-8 name,
/// first 16 bytes, version-5 and RFC 4122 variant bits set (gofrs
/// `NewV5(uuid.Nil, name)` / Xray `ParseString` short-string path parity).
/// SHA-1 runs on the D-30 backend (aws-lc-rs), already in the lock graph.
fn uuid_v5_nil(name: &str) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(&[0u8; 16]); // Nil namespace
    input.extend_from_slice(name.as_bytes());
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
    let mut u = [0u8; 16];
    u.copy_from_slice(&digest.as_ref()[..16]);
    u[6] = (u[6] & 0x0f) | 0x50; // version 5
    u[8] = (u[8] & 0x3f) | 0x80; // RFC 4122/9562 variant
    u
}

/// Resolve a VMess user id string to the 16 bytes the key derivation chain
/// consumes (reference: sing-vmess client.go — parse, else UUIDv5(Nil)).
fn resolve_vmess_uuid(s: &str) -> [u8; 16] {
    parse_uuid_form(s).unwrap_or_else(|| uuid_v5_nil(s))
}

// ---------------------------------------------------------------------------
// Cipher mapping (sing-vmess NewClient security strings)
// ---------------------------------------------------------------------------

/// Map the Mihomo `cipher` string to the resolved VMess security byte
/// (sing-vmess `NewClient` acceptance set, case-insensitive per the Mihomo
/// `strings.ToLower`): auto → reference auto (AES-128-GCM on x64/arm64),
/// none/zero → 5, aes-128-cfb → 1 (legacy), aes-128-gcm → 3,
/// chacha20-poly1305 → 4. Anything else fails closed.
fn security_from_cipher(cipher: &str) -> Result<u8, ConnectError> {
    match cipher.to_ascii_lowercase().as_str() {
        "auto" => Ok(aeris_vmess::auto_security()),
        "none" | "zero" => Ok(5),
        "aes-128-cfb" => Ok(1),
        "aes-128-gcm" => Ok(3),
        "chacha20-poly1305" => Ok(4),
        _ => Err(ConnectError::InvalidField("proxies[].cipher")),
    }
}

/// Strict bool field: absent/null → false; present must be a JSON bool
/// (defence in depth over the aeris-config shape check).
fn bool_field(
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

// ---------------------------------------------------------------------------
// Connect paths (transport per node network; mirrors the connect_node pattern)
// ---------------------------------------------------------------------------

/// Represent the target host as a VMess wire address (the `aeris-vless`
/// counterpart typed for the VMess codec; domain validation per the codec).
fn vmess_target_address(host: &str) -> Result<aeris_vmess::Address, ConnectError> {
    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(aeris_vmess::Address::V4(ipv4.octets()));
    }
    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        return Ok(aeris_vmess::Address::V6(ipv6.octets()));
    }
    // Domain: the codec validates the character set/length on encode; reject
    // empty here for a clear connect-time error.
    if host.is_empty() {
        return Err(ConnectError::InvalidTarget);
    }
    aeris_vmess::Address::domain(host).map_err(|_| ConnectError::InvalidTarget)
}

/// Resolve the node server, connect over the transport (dual-stack, address
/// by address) и выполнить апгрейд по транспортной сети узла (TCP+TLS,
/// WS/HTTPUpgrade или plain HTTP — [`crate::dial_transport`]). Протокольный
/// отказ на доступном адресе авторитетен (без cross-family retry), matching
/// `connect_node`.
async fn dial_stream(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
) -> Result<VmessStream, ConnectError> {
    // TLS SNI по сети (mihomo vmess.go @ af0c8cd6): ws → servername →
    // кастомный Host из ws-opts → хост узла (`ws_tls_sni`); tcp/http →
    // servername → хост узла (существующая семантика `server_name_for`).
    let tls_sni = match spec.network {
        NodeNetwork::Ws => rustls::pki_types::ServerName::try_from(crate::ws_tls_sni(
            &spec.server,
            spec.server_name.as_deref(),
            spec.ws_opts.as_ref(),
        ))
        .map_err(|_| ConnectError::InvalidTarget)?,
        _ => crate::server_name_for(&spec.server, spec.server_name.as_deref())?,
    };
    // ALPN-матрица: vmess ws → хардкод http/1.1 (нодный alpn игнорируется);
    // http → нодный alpn; tcp → профиль вызывающей стороны без изменений.
    let tls_cfg = crate::tls_with_alpn(
        tls,
        crate::transport_alpn(spec.network, false, spec.alpn.as_deref()),
    );
    // WS-опции апгрейда (дефолт Host = хост узла; кастомный Host из
    // ws-opts.headers переопределяет в хендшейке — семантика
    // aeris-websocket).
    let ws_options = match spec.network {
        NodeNetwork::Ws => Some(crate::upgrade_options(
            spec.server.clone(),
            spec.ws_opts.as_ref(),
        )),
        _ => None,
    };
    // Параметры plain HTTP (случайный выбор один раз на соединение).
    let http = match spec.network {
        NodeNetwork::Http => {
            let opts = spec.http_opts.clone().unwrap_or_default();
            Some(crate::resolve_http_params(&spec.server, &opts)?)
        }
        _ => None,
    };
    // GUN-параметры (оркл: gun Host = servername ?? host:port).
    let gun = match spec.network {
        NodeNetwork::Grpc => Some(crate::gun_config_vless_vmess(
            &spec.server,
            spec.port,
            spec.server_name.as_deref(),
            spec.grpc_opts.as_ref(),
        )),
        _ => None,
    };
    // h2-параметры (оркл: :authority — случайный элемент h2-opts.host,
    // дефолт www.example.com; SNI — servername ?? хост узла — общая
    // семантика `server_name_for`).
    let h2 = match spec.network {
        NodeNetwork::H2 => Some(crate::h2_config_vless_vmess(spec.h2_opts.as_ref())),
        _ => None,
    };
    // mKCP-параметры (оркл `vmess.go dialContext` case "mkcp"/"kcp":
    // UDP-dial + `mkcp.Dial(MKCPOpts.Build())`; валидация инвариантов
    // выполнена на разборе — `parse_mkcp_opts`).
    let mkcp = match spec.network {
        NodeNetwork::Mkcp => Some(
            spec.mkcp_opts
                .as_ref()
                .map(MkcpOpts::to_config)
                .transpose()?
                .unwrap_or_default(),
        ),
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
            http,
            gun,
            h2,
            mkcp,
        },
    )
    .await
}

/// Build the resolved VMess client (keys + handshake parameters).
fn vmess_client(spec: &VmessNodeSpec) -> Result<aeris_vmess::VmessClient, ConnectError> {
    aeris_vmess::VmessClient::new(
        &spec.uuid,
        spec.alter_id,
        spec.security,
        spec.global_padding,
        spec.authenticated_length,
    )
    .map_err(ConnectError::Vmess)
}

/// Establish a VMess TCP stream session (command 1) to `spec` using
/// `transport` and the caller-supplied TLS configuration `tls`.
///
/// Flow: target address → resolve → transport TCP connect → TLS upgrade →
/// VMess handshake. The session owns the upgraded stream; the caller reads
/// and writes the target's bytes through it.
pub async fn connect_vmess(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<VmessTcpSession, ConnectError> {
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate(&mut rng).map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_tcp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess UDP datagram session (command 2): one body chunk per
/// datagram. Requires the node's `udp` flag (reference: `ResolveUDP` rejects
/// associations on nodes without UDP).
pub async fn connect_vmess_udp(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<VmessUdpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP association requires udp: true",
        ));
    }
    let address = vmess_target_address(&spec.target.host)?;
    let stream = dial_stream(spec, transport, &tls).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate(&mut rng).map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_udp(stream, spec.target.port, &address, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess packet-addr session (command 2 + magic header
/// destination): each datagram carries its own address framing inside the
/// body (reference: `packetaddr.NewBindConn`). Requires the node's `udp`
/// flag.
pub async fn connect_vmess_packet_addr(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<VmessPacketAddrSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "packet-addr association requires udp: true",
        ));
    }
    let stream = dial_stream(spec, transport, &tls).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate(&mut rng).map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_packet_addr(stream, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

/// Establish a VMess XUDP/Mux session (command 3). `global_id`: 8 bytes from
/// the association's source address (reference: `utils.GlobalID`); all-zero
/// omits the field from the first frame. Requires the node's `udp` and
/// `xudp` flags.
pub async fn connect_vmess_xudp(
    spec: &VmessNodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    global_id: &[u8; 8],
) -> Result<VmessXudpSession, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "XUDP association requires udp: true",
        ));
    }
    if !spec.xudp {
        return Err(ConnectError::Unsupported("XUDP requires xudp: true"));
    }
    let stream = dial_stream(spec, transport, &tls).await?;
    let mut rng = aeris_vmess::OsRng;
    let material =
        aeris_vmess::HandshakeMaterial::generate(&mut rng).map_err(ConnectError::Vmess)?;
    vmess_client(spec)?
        .connect_xudp(stream, global_id, &material, rng)
        .await
        .map_err(ConnectError::Vmess)
}

// ---------------------------------------------------------------------------
// Tests (oracle-derived vectors; no network required)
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

    fn vmess_json(extra: serde_json::Value) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("uuid".into(), json!("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1"));
        map.insert("server".into(), json!("node.example"));
        map.insert("port".into(), json!(443));
        map.insert("tls".into(), json!(true));
        map.insert("cipher".into(), json!("auto"));
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        serde_json::Value::Object(map)
    }

    // -- UUID resolution: gofrs/uuid v5.4.0 ground-truth vectors ------------
    // Generated by the Go oracle (gofrs/uuid v5.4.0 — the exact version the
    // Mihomo baseline resolves) and cross-checked against the Xray
    // `uuid.ParseString` short-string construction (identical SHA-1 derivation
    // for 1..30-char inputs).

    const UUID_VECTORS: &[(&str, &str, &str)] = &[
        // (input, expected 16-byte hex, reference path)
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "11223344-5566-7788-9900-aabbccddeeff",
            "11223344556677889900aabbccddeeff",
            "parse",
        ),
        (
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "{39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1}",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "{39a2164f30e54a038dcd2a2d28f4b3a1}",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "urn:uuid:39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "urn:uuid:39a2164f30e54a038dcd2a2d28f4b3a1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "39A2164F-30E5-4A03-8DCD-2A2D28F4B3A1",
            "39a2164f30e54a038dcd2a2d28f4b3a1",
            "parse",
        ),
        (
            "my-secret-id",
            "a1213b1db4105d14b92ac11b053baefd",
            "v5-fallback",
        ),
        ("a", "35b65f33a6795e76af3c273ea349ede4", "v5-fallback"),
        ("abc123", "b6a45dd621b353139df97328adc949f8", "v5-fallback"),
        (
            "password",
            "750db9b2386a5d2fa2ea64504781c566",
            "v5-fallback",
        ),
        ("x", "f3e951bba80b5e6ca038a56ee0caa25d", "v5-fallback"),
        // 31 chars: gofrs rejects the length → v5 derivation (Xray errors on
        // this length; the vector records the Mihomo reference behaviour).
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a",
            "6cf80288aab9504680e2fdd997e562c7",
            "v5-fallback",
        ),
        (
            "this-is-a-very-long-vmess-user-id-string-exceeding-36-chars",
            "14ae921b5d445d9a90e3399e08a2adc4",
            "v5-fallback",
        ),
        // Invalid hex digit inside a correct-length form → v5 derivation.
        (
            "39a2164f-30e5-4a03-8dcd-2a2d28f4b3a!",
            "4d68858f625559949b9af2252ac61bde",
            "v5-fallback",
        ),
        // Dashes outside the canonical positions → v5 derivation.
        (
            "39a2164f3-0e5-4a03-8dcd-2a2d28f4b3a1",
            "a5e11f6c430c56cd9310c0d3ab1df0fa",
            "v5-fallback",
        ),
    ];

    fn hex_bytes(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        let b = s.as_bytes();
        for i in 0..16 {
            let hi = (b[i * 2] as char).to_digit(16).expect("hex") as u8;
            let lo = (b[i * 2 + 1] as char).to_digit(16).expect("hex") as u8;
            out[i] = hi << 4 | lo;
        }
        out
    }

    #[test]
    fn uuid_resolution_matches_reference_vectors() {
        for (input, expected_hex, path) in UUID_VECTORS {
            let got = resolve_vmess_uuid(input);
            assert_eq!(
                got,
                hex_bytes(expected_hex),
                "uuid resolution diverged for {input:?} (reference path: {path})"
            );
        }
    }

    #[test]
    fn uuid_v5_sets_version_and_variant_bits() {
        // RFC 4122 bit layout on derived values (gofrs SetVersion/SetVariant).
        for (input, _, _) in UUID_VECTORS.iter().filter(|(_, _, p)| *p == "v5-fallback") {
            let u = resolve_vmess_uuid(input);
            assert_eq!(u[6] & 0xf0, 0x50, "version nibble for {input:?}");
            assert_eq!(u[8] & 0xc0, 0x80, "variant bits for {input:?}");
        }
    }

    #[test]
    fn parse_forms_accept_only_reference_shapes() {
        // Correct shapes parse; near-misses fall through to derivation.
        assert!(parse_uuid_form("39a2164f30e54a038dcd2a2d28f4b3a1").is_some());
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1").is_some());
        // 31 chars is gofrs-rejected (length gate).
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a").is_none());
        // Brace/urn forms with wrong inner length are rejected.
        assert!(parse_uuid_form("{39a2164f-30e5-4a03-8dcd-2a2d28f4b3a}").is_none());
        assert!(parse_uuid_form("urn:uuid:39a2164f").is_none());
        // Invalid hex digit inside a correct-length form.
        assert!(parse_uuid_form("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a!").is_none());
    }

    // -- Cipher mapping ------------------------------------------------------

    #[test]
    fn cipher_mapping_matches_sing_vmess_acceptance() {
        // auto resolves per the reference platform mapping (x64 → GCM).
        assert_eq!(
            security_from_cipher("auto").unwrap(),
            aeris_vmess::auto_security()
        );
        assert_eq!(security_from_cipher("none").unwrap(), 5);
        assert_eq!(security_from_cipher("zero").unwrap(), 5);
        assert_eq!(security_from_cipher("aes-128-cfb").unwrap(), 1);
        assert_eq!(security_from_cipher("aes-128-gcm").unwrap(), 3);
        assert_eq!(security_from_cipher("chacha20-poly1305").unwrap(), 4);
        // Case-insensitivity (Mihomo lowercases before NewClient).
        assert_eq!(security_from_cipher("AES-128-GCM").unwrap(), 3);
        assert_eq!(
            security_from_cipher("Auto").unwrap(),
            aeris_vmess::auto_security()
        );
        // Unknown values fail closed.
        assert!(matches!(
            security_from_cipher("aes-256-gcm"),
            Err(ConnectError::InvalidField("proxies[].cipher"))
        ));
        assert!(security_from_cipher("").is_err());
    }

    // -- from_proxy_json ------------------------------------------------------

    #[test]
    fn maps_minimal_vmess_tcp_tls() {
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({})), target()).expect("ok");
        assert_eq!(spec.uuid, hex_bytes("39a2164f30e54a038dcd2a2d28f4b3a1"));
        assert_eq!(spec.server, "node.example");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.security, aeris_vmess::auto_security());
        assert_eq!(spec.alter_id, 0);
        assert!(!spec.udp && !spec.xudp && !spec.packet_addr);
        assert!(!spec.global_padding && !spec.authenticated_length);
        assert_eq!(spec.server_name, None);
    }

    #[test]
    fn maps_full_option_set() {
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "alterId": 2,
                "cipher": "chacha20-poly1305",
                "udp": true,
                "xudp": true,
                "packet-addr": true,
                "global-padding": true,
                "authenticated-length": true,
                "servername": "sni.example"
            })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.alter_id, 2);
        assert_eq!(spec.security, 4);
        assert!(spec.udp);
        // XUDP precedence over packet-addr (reference NewVmess).
        assert!(spec.xudp);
        assert!(!spec.packet_addr);
        assert!(spec.global_padding && spec.authenticated_length);
        assert_eq!(spec.server_name.as_deref(), Some("sni.example"));
    }

    #[test]
    fn packet_encoding_sugar() {
        let pa = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "packetaddr" })),
            target(),
        )
        .expect("ok");
        assert!(pa.packet_addr);
        let p2 = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "packet" })),
            target(),
        )
        .expect("ok");
        assert!(p2.packet_addr);
        let xu = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "packet-encoding": "xudp" })),
            target(),
        )
        .expect("ok");
        assert!(xu.xudp);
        // Empty string is absent (reference switch has no empty case).
        let empty =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "packet-encoding": "" })), target())
                .expect("ok");
        assert!(!empty.xudp && !empty.packet_addr);
        // Unknown value fails closed (reference ignores silently; Aeris
        // rejects — documented deviation toward strictness).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "packet-encoding": "weird" })),
                target(),
            ),
            Err(ConnectError::Unsupported("packet-encoding"))
        ));
    }

    #[test]
    fn non_canonical_uuid_resolves_without_error() {
        // The reference derives UUIDv5 for arbitrary strings; Aeris mirrors
        // that (documented in the module docs) instead of failing closed.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "uuid": "my-secret-id" })),
            target(),
        )
        .expect("ok");
        assert_eq!(spec.uuid, hex_bytes("a1213b1db4105d14b92ac11b053baefd"));
    }

    #[test]
    fn ws_and_http_networks_parse_with_opts() {
        // P2 срез H: сети ws/http принимаются; блоки опций разбираются
        // fail-closed и инертны для чужого транспорта (семантика mihomo).
        let ws = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "ws",
                "ws-opts": {
                    "path": "/ray",
                    "headers": { "Host": "cdn.example" },
                    "v2ray-http-upgrade": true
                }
            })),
            target(),
        )
        .expect("ws");
        assert_eq!(ws.network, NodeNetwork::Ws);
        let ws_opts = ws.ws_opts.expect("ws-opts");
        assert_eq!(ws_opts.path, "/ray");
        assert!(ws_opts.v2ray_http_upgrade);

        let http = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "http",
                "http-opts": { "method": "PUT", "path": ["/p1", "/p2"] },
                "ws-opts": { "path": "/ignored" }
            })),
            target(),
        )
        .expect("http");
        assert_eq!(http.network, NodeNetwork::Http);
        assert_eq!(http.http_opts.expect("http-opts").method, "PUT");
        // ws-opts при network=http разобраны, но инертны (mihomo).
        assert!(http.ws_opts.is_some());
    }

    #[test]
    fn h2_network_parses_with_opts() {
        // P2 срез J: сеть h2 принимается; h2-opts разбираются fail-closed
        // и инертны для чужого транспорта (семантика mihomo).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "h2",
                "h2-opts": { "host": ["a.example", "b.example"], "path": "/tunnel" },
                "ws-opts": { "path": "/ignored" }
            })),
            target(),
        )
        .expect("h2");
        assert_eq!(spec.network, NodeNetwork::H2);
        let opts = spec.h2_opts.expect("h2-opts");
        assert_eq!(
            opts.hosts,
            vec!["a.example".to_owned(), "b.example".to_owned()]
        );
        assert_eq!(opts.path, "/tunnel");
        // ws-opts при network=h2 разобраны, но инертны (mihomo).
        assert!(spec.ws_opts.is_some());

        // Пустой/отсутствующий h2-opts → дефолты (кривая mihomo
        // `Default()`: hosts → www.example.com — в h2_config_vless_vmess).
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": "h2" })), target())
                .expect("h2 bare");
        assert!(spec.h2_opts.is_none());
        let config = crate::h2_config_vless_vmess(spec.h2_opts.as_ref());
        assert_eq!(config.hosts, vec!["www.example.com".to_owned()]);
        assert!(config.path.is_empty());
        // Пустой список host — допустим (тот же дефолт).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [] } })),
            target(),
        )
        .expect("h2 empty hosts");
        let config = crate::h2_config_vless_vmess(spec.h2_opts.as_ref());
        assert_eq!(config.hosts, vec!["www.example.com".to_owned()]);
    }

    #[test]
    fn h2_opts_fail_closed() {
        // Пустая запись host: невалидный :authority — отклоняем на разборе
        // (оркл упал бы в рантайме — строгее, прецедент http-opts.path).
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [""] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Путь без ведущего `/` — невалидный request-target.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "path": "tunnel" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Не-массив host.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": "a.example" } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Не-строковая запись host.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "host": [42] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Неизвестный ключ.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "h2", "h2-opts": { "hosts": ["a"] } })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // REALITY на VMess отклоняется безусловно (след VMess-диспетчера:
        // `reality-opts (vmess)` — до транспортно-сетевого гейта).
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "h2",
                "reality-opts": { "public-key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" }
            })),
            target(),
        )
        .unwrap_err();
        assert!(matches!(err, ConnectError::Unsupported(_)));
    }

    #[test]
    fn alpn_parsed_and_empty_array_is_present() {
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": ["h3", "h2"] })), target())
                .expect("ok");
        assert_eq!(spec.alpn, Some(vec!["h3".to_owned(), "h2".to_owned()]));
        // Пустой массив — присутствующее значение (mihomo yaml-декод
        // отличает `alpn: []` от отсутствия поля).
        let spec = VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": [] })), target())
            .expect("ok");
        assert_eq!(spec.alpn, Some(vec![]));
        // Не-массив → InvalidField (защита в глубину).
        let err = VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alpn": "h2" })), target())
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn fail_closed_on_missing_and_malformed_fields() {
        // Missing required fields.
        let no_uuid = json!({ "server": "n", "port": 1, "tls": true, "cipher": "auto" });
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&no_uuid, target()),
            Err(ConnectError::MissingField("proxies[].uuid"))
        ));
        let no_cipher = vmess_json(json!({}));
        let no_cipher = {
            let mut map = no_cipher.as_object().expect("obj").clone();
            map.remove("cipher");
            serde_json::Value::Object(map)
        };
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&no_cipher, target()),
            Err(ConnectError::MissingField("proxies[].cipher"))
        ));
        // Empty uuid.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "uuid": "" })), target()),
            Err(ConnectError::InvalidField("proxies[].uuid"))
        ));
        // Unsupported networks: P2 срезы H/I/J/K подают tcp/ws/http/grpc/
        // h2/mkcp; остальное (gun/quic/mekya — очередь P2) отклоняется
        // fail-closed.
        for net in ["gun", "quic", "mekya"] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": net })),
                        target(),
                    ),
                    Err(ConnectError::Unsupported("network"))
                ),
                "network={net}"
            );
        }
        // P2 срез I: grpc принимается.
        let spec =
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": "grpc" })), target())
                .expect("grpc parse");
        assert_eq!(spec.network, NodeNetwork::Grpc);
        // grpc-opts парсятся независимо от сети (инертны при чужой).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "grpc",
                "grpc-opts": { "grpc-service-name": "Svc", "ping-interval": 30 }
            })),
            target(),
        )
        .expect("grpc opts parse");
        let opts = spec.grpc_opts.expect("opts");
        assert_eq!(opts.service_name, "Svc");
        assert_eq!(opts.ping_interval, 30);
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "tls": false })), target()),
            Err(ConnectError::Unsupported("tls (plaintext)"))
        ));
        // tls ОТСУТСТВУЕТ → MissingField (fail-closed; отдельная ветка от
        // явного tls:false).
        let mut no_tls = serde_json::Map::new();
        no_tls.insert("uuid".into(), json!("39a2164f-30e5-4a03-8dcd-2a2d28f4b3a1"));
        no_tls.insert("server".into(), json!("node.example"));
        no_tls.insert("port".into(), json!(443));
        no_tls.insert("cipher".into(), json!("auto"));
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&serde_json::Value::Object(no_tls), target()),
            Err(ConnectError::MissingField("proxies[].tls"))
        ));
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "reality-opts": { "public-key": "x" } })),
                target(),
            ),
            Err(ConnectError::Unsupported("reality-opts (vmess)"))
        ));
        // Unknown cipher.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "cipher": "rc4" })), target()),
            Err(ConnectError::InvalidField("proxies[].cipher"))
        ));
        // Negative / floating alterId.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alterId": -1 })), target()),
            Err(ConnectError::InvalidField("proxies[].alterId"))
        ));
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "alterId": 1.5 })), target()),
            Err(ConnectError::InvalidField("proxies[].alterId"))
        ));
        // Non-bool option field.
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "udp": "yes" })), target()),
            Err(ConnectError::InvalidField("proxies[].udp"))
        ));
    }

    #[test]
    fn mkcp_network_accepted_and_opts_fail_closed() {
        // P2 срез K: `mkcp`/`kcp` принимаются (VMess — единственный
        // носитель mKCP).
        for net in ["mkcp", "kcp"] {
            let spec =
                VmessNodeSpec::from_proxy_json(&vmess_json(json!({ "network": net })), target())
                    .expect("mkcp parse");
            assert_eq!(spec.network, NodeNetwork::Mkcp, "network={net}");
            assert!(spec.mkcp_opts.is_none());
        }
        // Полный блок: значения доходят до спеки без потерь.
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "mkcp",
                "mkcp-opts": {
                    "mtu": 1200,
                    "tti": 30,
                    "uplink-capacity": 10,
                    "downlink-capacity": 40,
                    "congestion": true,
                    "write-buffer": 1048576,
                    "read-buffer": 1048576,
                    "seed": "top-secret-seed",
                    "header": "srtp"
                }
            })),
            target(),
        )
        .expect("mkcp opts parse");
        let opts = spec.mkcp_opts.expect("opts");
        assert_eq!(opts.mtu, 1200);
        assert_eq!(opts.tti, 30);
        assert_eq!(opts.uplink_capacity, 10);
        assert_eq!(opts.downlink_capacity, 40);
        assert!(opts.congestion);
        assert_eq!(opts.write_buffer, 1048576);
        assert_eq!(opts.read_buffer, 1048576);
        assert_eq!(opts.seed, "top-secret-seed");
        assert_eq!(opts.header, "srtp");
        // Блок инертен при чужой сети (парсится, не используется).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "tcp", "mkcp-opts": { "mtu": 1200 } })),
            target(),
        )
        .expect("tcp parse");
        assert!(spec.mkcp_opts.is_some());
        // Неизвестный ключ → отказ (прецедент aeris-config).
        assert!(matches!(
            VmessNodeSpec::from_proxy_json(
                &vmess_json(json!({ "network": "mkcp", "mkcp-opts": { "mtp": 1 } })),
                target(),
            ),
            Err(ConnectError::InvalidField("proxies[].mkcp-opts"))
        ));
        // Инварианты оркл: tti > 1000 (деление на 0 в оркл), mtu < 21
        // (гейт Xray), буфер < mtu (вечная блокировка Write) — отказ на
        // разборе; путь поля — без значений (секрет-гейт ниже).
        for bad in [
            json!({ "tti": 1001 }),
            json!({ "mtu": 20 }),
            json!({ "mtu": 65536 }),
            json!({ "mtu": 1350, "write-buffer": 1000 }),
            json!({ "mtu": 1350, "read-buffer": 1000 }),
        ] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": "mkcp", "mkcp-opts": bad })),
                        target(),
                    ),
                    Err(ConnectError::InvalidField(_))
                ),
                "bad opts {bad}"
            );
        }
        // Строгие типы: не-uint32 / не-bool / не-строка → отказ.
        for bad in [
            json!({ "mtu": -1 }),
            json!({ "mtu": 1.5 }),
            json!({ "congestion": "yes" }),
            json!({ "seed": 42 }),
            json!({ "header": true }),
        ] {
            assert!(
                matches!(
                    VmessNodeSpec::from_proxy_json(
                        &vmess_json(json!({ "network": "mkcp", "mkcp-opts": bad })),
                        target(),
                    ),
                    Err(ConnectError::InvalidField("proxies[].mkcp-opts"))
                ),
                "bad opts {bad}"
            );
        }
        // `null`-значения эквивалентны отсутствию (оркл-дефолты).
        let spec = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "network": "mkcp", "mkcp-opts": { "mtu": null, "seed": null } })),
            target(),
        )
        .expect("null opts parse");
        let opts = spec.mkcp_opts.expect("opts");
        assert_eq!(opts.mtu, 0);
        assert!(opts.seed.is_empty());
    }

    #[test]
    fn mkcp_diagnostics_never_carry_the_seed() {
        // Secret hygiene (AGENTS §2): путь поля — без значений; seed не
        // утекает в текст ошибки.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({
                "network": "mkcp",
                "mkcp-opts": { "tti": 5000, "seed": "sup3r-s3cr3t-seed" }
            })),
            target(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("sup3r-s3cr3t-seed"), "seed leaked: {text}");
    }

    #[test]
    fn diagnostics_never_carry_the_uuid() {
        // Secret hygiene: error strings carry field paths only.
        let err = VmessNodeSpec::from_proxy_json(
            &vmess_json(json!({ "cipher": "my-secret-cipher-value" })),
            target(),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("my-secret-cipher-value"),
            "cipher leaked: {text}"
        );
        assert!(!text.contains("39a2164f"), "uuid leaked: {text}");
    }

    // --- D-54 б4: таргет-ветки + dial-матрица + успех поверх TLS-мока ---------

    use aeris_transport::Settings;
    use std::time::Duration;
    use tokio::sync::oneshot;

    #[test]
    fn vmess_target_address_branches() {
        // Все ветки `vmess_target_address`: V4/V6/домен/пустота/>255.
        assert_eq!(
            vmess_target_address("93.184.216.34").unwrap(),
            aeris_vmess::Address::V4([93, 184, 216, 34])
        );
        assert_eq!(
            vmess_target_address("::1").unwrap(),
            aeris_vmess::Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            vmess_target_address("example.com").unwrap(),
            aeris_vmess::Address::Domain(b"example.com".to_vec())
        );
        // Пустой хост — явный connect-time отказ; домен длиннее u8::MAX
        // отклоняет кодик → InvalidTarget.
        assert!(matches!(
            vmess_target_address(""),
            Err(ConnectError::InvalidTarget)
        ));
        assert!(matches!(
            vmess_target_address(&"a".repeat(256)),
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
    fn dial_spec(extra: serde_json::Value) -> VmessNodeSpec {
        let mut spec = VmessNodeSpec::from_proxy_json(&vmess_json(extra), target()).expect("spec");
        spec.server = "127.0.0.1".to_owned();
        spec.port = 9;
        spec
    }

    #[tokio::test]
    async fn dial_stream_setup_matrix_before_transport() {
        // Setup-ветки `dial_stream` (TLS SNI / ALPN / WS-опции / HTTP-параметры
        // / GUN / h2 / mKCP) выполняются ДО диала; остановленный транспорт
        // роняет `dial_transport` детерминированно (Cancelled — biased-select
        // до реальной попытки). Матрица network×sni покрывается без сети.
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = setup_tls();

        // tcp: SNI = сервер (перекрытия нет) → отказ на транспорте.
        let err = connect_vmess(&dial_spec(json!({})), &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("tcp fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // tcp: явное перекрытие SNI — ветка `server_name_for`.
        let mut spec = dial_spec(json!({}));
        spec.server_name = Some("cdn.example".to_owned());
        let err = connect_vmess(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("tcp/sni fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // tcp: пустое перекрытие → InvalidTarget (до транспорта).
        let mut spec = dial_spec(json!({}));
        spec.server_name = Some(String::new());
        let err = connect_vmess(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("tcp/empty-sni fails");
        assert!(matches!(err, ConnectError::InvalidTarget), "{err:?}");

        // ws: SNI ?? сервер (фильтр пустой строки) + кастомный Host из
        // ws-opts + WS-опции апгрейда.
        for extra in [
            json!({ "network": "ws" }),
            json!({
                "network": "ws",
                "ws-opts": { "path": "/ray", "headers": { "Host": "cdn.example" } }
            }),
        ] {
            let err = connect_vmess(&dial_spec(extra.clone()), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("ws fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "{extra}: {err:?}"
            );
        }
        // ws: пустое перекрытие → откат на сервер/Host (не отказ).
        let mut spec = dial_spec(json!({ "network": "ws" }));
        spec.server_name = Some(String::new());
        let err = connect_vmess(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("ws/empty-sni fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // ws: невалидный SNI → InvalidTarget (ServerName::try_from).
        let mut spec = dial_spec(json!({ "network": "ws" }));
        spec.server_name = Some("inv@lid host".to_owned());
        let err = connect_vmess(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("ws/bad-sni fails");
        assert!(matches!(err, ConnectError::InvalidTarget), "{err:?}");

        // http: дефолтные параметры + явные http-opts (ветка resolve).
        for extra in [
            json!({ "network": "http" }),
            json!({ "network": "http", "http-opts": { "method": "PUT", "path": ["/p"] } }),
        ] {
            let err = connect_vmess(&dial_spec(extra.clone()), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("http fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "{extra}: {err:?}"
            );
        }
        // grpc: GUN-конфиг (дефолт grpc-opts + явные).
        for extra in [
            json!({ "network": "grpc" }),
            json!({ "network": "grpc", "grpc-opts": { "grpc-service-name": "VmSvc" } }),
        ] {
            let err = connect_vmess(&dial_spec(extra.clone()), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("grpc fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "{extra}: {err:?}"
            );
        }
        // h2: h2-конфиг (дефолт www.example.com + явный список хостов).
        for extra in [
            json!({ "network": "h2" }),
            json!({ "network": "h2", "h2-opts": { "host": ["a.example"], "path": "/t" } }),
        ] {
            let err = connect_vmess(&dial_spec(extra.clone()), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("h2 fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "{extra}: {err:?}"
            );
        }
        // mkcp: дефолтный конфиг + явные mkcp-opts (ветка to_config).
        for extra in [
            json!({ "network": "mkcp" }),
            json!({ "network": "mkcp", "mkcp-opts": { "mtu": 1350, "tti": 20 } }),
        ] {
            let err = connect_vmess(&dial_spec(extra.clone()), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("mkcp fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "{extra}: {err:?}"
            );
        }
        // ALPN-матрица: нодный alpn вычисляется для каждой сети (ws/grpc/h2 —
        // хардкод, http/mkcp — нодный, tcp — без изменений); сам хендшейк не
        // выполняется, важен путь вычисления до диала.
        for network in ["tcp", "ws", "http", "grpc", "h2", "mkcp"] {
            let err = connect_vmess(
                &dial_spec(json!({ "network": network, "alpn": ["h3", "h2"] })),
                &transport,
                Arc::clone(&tls),
            )
            .await
            .err()
            .expect("alpn matrix fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "net={network}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn udp_association_gates() {
        // Branch-гейты `connect_vmess_udp`/`_packet_addr`/`_xudp`: флаги узла
        // проверяются ДО диала (остановленный транспорт — страховка: при
        // случайном пробросе вернулась бы Cancelled, а не Unsupported).
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = setup_tls();

        // udp отсутствует (false) → все три ассоциации отклоняются.
        let spec = dial_spec(json!({}));
        assert!(
            matches!(
                connect_vmess_udp(&spec, &transport, Arc::clone(&tls)).await,
                Err(ConnectError::Unsupported(_))
            ),
            "udp gate"
        );
        assert!(
            matches!(
                connect_vmess_packet_addr(&spec, &transport, Arc::clone(&tls)).await,
                Err(ConnectError::Unsupported(_))
            ),
            "packet-addr gate"
        );
        assert!(
            matches!(
                connect_vmess_xudp(&spec, &transport, Arc::clone(&tls), &[0; 8]).await,
                Err(ConnectError::Unsupported(_))
            ),
            "xudp gate (udp)"
        );
        // udp есть, xudp нет → XUDP отклоняется (гейт xudp).
        let spec = dial_spec(json!({ "udp": true }));
        assert!(
            matches!(
                connect_vmess_xudp(&spec, &transport, Arc::clone(&tls), &[0; 8]).await,
                Err(ConnectError::Unsupported(_))
            ),
            "xudp gate (xudp)"
        );
    }

    fn self_signed() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen test cert")
    }

    /// Клиентский конфиг, доверяющий ровно тестовому сертификату
    /// (ALPN `http/1.1` — паритет с серверным; сеть tcp сохраняет профиль
    /// вызывающей стороны без изменений).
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

    /// Мок-сервер VMess: TLS accept → читать, пока AEAD-конверт не декодируется
    /// публичным декодером крейта → отдать заголовок тесту → держать стрим до
    /// сигнала завершения (детерминированный teardown без RST-гонки).
    struct VmessMock {
        handle: tokio::task::JoinHandle<()>,
        header_rx: oneshot::Receiver<aeris_vmess::header::RequestHeader>,
        done_tx: oneshot::Sender<()>,
    }

    fn spawn_vmess_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        cmd_key: [u8; 16],
    ) -> VmessMock {
        let (header_tx, header_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut buf: Vec<u8> = Vec::with_capacity(256);
            let mut chunk = [0u8; 64];
            let decoded = loop {
                if let Ok(d) = aeris_vmess::header::decode_handshake_aead(&cmd_key, &buf) {
                    break d;
                }
                let n = tls_stream.read(&mut chunk).await.expect("mock read");
                assert!(n > 0, "peer closed before the handshake decoded");
                buf.extend_from_slice(&chunk[..n]);
                assert!(buf.len() <= 2048, "handshake envelope oversized");
            };
            let _ = header_tx.send(decoded.header);
            // Стрим держим открытым, пока клиент не сигнализирует завершение.
            let _ = done_rx.await;
        });
        VmessMock {
            handle,
            header_rx,
            done_tx,
        }
    }

    #[tokio::test]
    async fn connect_vmess_tcp_success_over_local_tls_mock() {
        // Полный путь успеха `connect_vmess` (network=tcp): `dial_stream` →
        // `dial_transport` (TCP+TLS к локальному моку, dual-stack ретрай
        // `localhost`) → VMess AEAD-хендшейк (команда 1). Мок декодирует
        // конверт публичным декодером крейта и проверяет таргет.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut spec = dial_spec(json!({ "cipher": "aes-128-gcm" }));
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let cmd_key = aeris_vmess::kdf::cmd_key(&spec.uuid);
        let mock = spawn_vmess_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            cmd_key,
        );

        let transport = Transport::new(Settings::default()).expect("transport");
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_vmess(&spec, &transport, trust_only(&certified.cert)),
        )
        .await
        .expect("connect timeout")
        .expect("connect vmess tcp");
        let header = tokio::time::timeout(Duration::from_secs(10), mock.header_rx)
            .await
            .expect("mock timeout")
            .expect("mock header");
        assert_eq!(header.version, aeris_vmess::VERSION);
        assert_eq!(header.command, aeris_vmess::COMMAND_TCP);
        assert_eq!(header.security, 3);
        assert_eq!(header.port, 80);
        assert_eq!(
            header.address,
            Some(aeris_vmess::Address::V4([127, 0, 0, 1]))
        );
        drop(session);
        mock.done_tx.send(()).expect("done signal");
        mock.handle.await.expect("mock task");
    }

    #[tokio::test]
    async fn connect_vmess_udp_success_over_local_tls_mock() {
        // Успех `connect_vmess_udp` (команда 2): заголовок с целевым адресом;
        // тело-датаграммы — ленивы (первый `send`), здесь покрыт именно
        // установочный путь диспетчера.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut spec = dial_spec(json!({ "cipher": "aes-128-gcm", "udp": true }));
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let cmd_key = aeris_vmess::kdf::cmd_key(&spec.uuid);
        let mock = spawn_vmess_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            cmd_key,
        );

        let transport = Transport::new(Settings::default()).expect("transport");
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_vmess_udp(&spec, &transport, trust_only(&certified.cert)),
        )
        .await
        .expect("connect timeout")
        .expect("connect vmess udp");
        let header = tokio::time::timeout(Duration::from_secs(10), mock.header_rx)
            .await
            .expect("mock timeout")
            .expect("mock header");
        assert_eq!(header.command, aeris_vmess::COMMAND_UDP);
        assert_eq!(header.port, 80);
        assert_eq!(
            header.address,
            Some(aeris_vmess::Address::V4([127, 0, 0, 1]))
        );
        drop(session);
        mock.done_tx.send(()).expect("done signal");
        mock.handle.await.expect("mock task");
    }

    #[tokio::test]
    async fn connect_vmess_packet_addr_success_over_local_tls_mock() {
        // Успех `connect_vmess_packet_addr` (команда 2 + magic-назначение):
        // установочный заголовок несёт magic-порт/адрес крейта.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut spec = dial_spec(json!({ "cipher": "aes-128-gcm", "udp": true }));
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let cmd_key = aeris_vmess::kdf::cmd_key(&spec.uuid);
        let mock = spawn_vmess_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            cmd_key,
        );
        let (magic_port, magic_addr) = aeris_vmess::address::packet_addr_magic();

        let transport = Transport::new(Settings::default()).expect("transport");
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_vmess_packet_addr(&spec, &transport, trust_only(&certified.cert)),
        )
        .await
        .expect("connect timeout")
        .expect("connect vmess packet-addr");
        let header = tokio::time::timeout(Duration::from_secs(10), mock.header_rx)
            .await
            .expect("mock timeout")
            .expect("mock header");
        assert_eq!(header.command, aeris_vmess::COMMAND_UDP);
        assert_eq!(header.port, magic_port);
        assert_eq!(header.address, Some(magic_addr));
        drop(session);
        mock.done_tx.send(()).expect("done signal");
        mock.handle.await.expect("mock task");
    }

    #[tokio::test]
    async fn connect_vmess_xudp_success_over_local_tls_mock() {
        // Успех `connect_vmess_xudp` (команда 3 / Mux): заголовок без адреса
        // (назначения едут в кадрах), порт 0.
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut spec = dial_spec(json!({ "cipher": "aes-128-gcm", "udp": true, "xudp": true }));
        spec.server = "localhost".to_owned();
        spec.port = addr.port();
        let cmd_key = aeris_vmess::kdf::cmd_key(&spec.uuid);
        let mock = spawn_vmess_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            cmd_key,
        );

        let transport = Transport::new(Settings::default()).expect("transport");
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            connect_vmess_xudp(
                &spec,
                &transport,
                trust_only(&certified.cert),
                &[1, 2, 3, 4, 5, 6, 7, 8],
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect vmess xudp");
        let header = tokio::time::timeout(Duration::from_secs(10), mock.header_rx)
            .await
            .expect("mock timeout")
            .expect("mock header");
        assert_eq!(header.command, aeris_vmess::COMMAND_MUX);
        assert_eq!(header.port, 0);
        assert!(header.address.is_none(), "mux header carries no address");
        drop(session);
        mock.done_tx.send(()).expect("done signal");
        mock.handle.await.expect("mock task");
    }
}
