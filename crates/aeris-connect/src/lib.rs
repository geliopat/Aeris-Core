#![forbid(unsafe_code)]

//! Connection orchestration layer (PROTO-01, stage 5).
//!
//! Assembles the proven protocol crates into a single end-to-end connect path
//! from a typed node description:
//!
//! ```text
//! NodeSpec ──► DNS resolve ──► aeris-transport (TCP) ──► into_stream
//!          ──► rustls ClientConfig (caller-supplied) ──► TLS
//!          ──► transport upgrade по `network` узла:
//!                tcp  ──► TCP+TLS
//!                ws   ──► aeris-websocket (RFC 6455 / HTTPUpgrade)
//!                http ──► plain_http (Mihomo StreamHTTPConn)
//!                grpc ──► aeris-gun (Hunk-фрейминг)
//!                h2   ──► aeris-h2 (PUT-стрим)
//!          ──► aeris-vless::connect_over ──► VlessSession<TransportStream>
//! ```
//!
//! This crate owns only the *wiring*: address resolution, transport selection,
//! TLS-config handoff and the protocol header exchanges. It adds no cryptography of
//! its own (D-33: the TLS layer stays on the audited rustls stack; the caller
//! supplies the [`rustls::ClientConfig`] — the system trust store via
//! `aeris-tls` in production, a pinned root in tests).
//!
//! Transport surface (P2 срезы H/I/J): VLESS/VMess/Trojan над TCP+TLS,
//! WebSocket/HTTPUpgrade (`network: ws`) и plain HTTP (`network: http`,
//! VLESS/VMess); GUN (`network: grpc`, P2 срез I) и h2 (`network: h2`,
//! VLESS/VMess, P2 срез J); XHTTP/REALITY — отдельные пути этого же слоя.
//! KCP-семейство/mekya/quic — очередь P2 (PARITY §8).
//!
//! The VLESS account id (UUID) is secret material: it is parsed and written to
//! the wire but never logged and never included in error diagnostics
//! (AGENTS §2, SPECIFICATION §7).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_transport::{Settings, Transport};
use aeris_vless::Address;
use aeris_vless::client::{VlessRequestConfig, VlessTarget, connect_over, connect_over_udp};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption` —
/// парсинг слабых форм эталона и механики диала (бинд интерфейса /
/// фильтр семейств резолва). Реэкспорт — тип публичный (поле спек),
/// модуль приватный (внутренняя механика).
mod basic_dial;
pub use basic_dial::{DialOptions, IpVersion};

/// Процесс-глобальная диал-политика (12-43c N2/F): `tcp-concurrent` +
/// верхнеуровневый `interface-name`-фолбэк (проводка — `run_session`).
pub mod dial_policy;

/// Нодный `smux` (C8, срез 12-41d): обёртка мультиплексора
/// sing-mux над исходящим диалом ноды (паритет mihomo
/// `adapter/parser.go:234-248` + `adapter/outbound/singmux.go` +
/// `metacubex/sing-mux@v0.3.12` клиентские обёртки). Парсинг блока —
/// слабые формы эталона (гейт `aeris-config` отклоняет мусор
/// раньше); консумпция — слой композиции ([`aeris_core::tun_bridge`]).
pub mod smux;
pub use smux::{
    BrutalOpts, SmuxDialer, SmuxOptions, SmuxProtocol, SmuxTcpReadHalf, SmuxTcpStream,
    SmuxTcpWriteHalf, SmuxUdpReadHalf, SmuxUdpStream, SmuxUdpWriteHalf, VlessByteStream,
    bridge_vless_session, placeholder_target,
};

/// WireGuard/AmneziaWG connect slice (PROTO-03, stage 6).
pub mod wireguard;
pub use wireguard::{WireGuardConnectError, WireGuardNodeSpec};

/// VMess node dispatch slice (PROTO-02, stage 6, P1 slice A).
pub mod vmess;
pub use vmess::{
    VmessNodeSpec, VmessPacketAddrSession, VmessRealityPacketAddrSession, VmessRealityStream,
    VmessRealityTcpSession, VmessRealityUdpSession, VmessRealityXudpSession, VmessStream,
    VmessTcpSession, VmessTlsStream, VmessUdpSession, VmessXudpSession, connect_vmess,
    connect_vmess_packet_addr, connect_vmess_reality, connect_vmess_reality_packet_addr,
    connect_vmess_reality_udp, connect_vmess_reality_xudp, connect_vmess_udp, connect_vmess_xudp,
    vmess_client_tls,
};

/// Trojan node dispatch slice (PROTO-02, P1 slice B).
pub mod trojan;
pub use trojan::{
    TrojanDataStream, TrojanNodeSpec, TrojanRealityDataStream, TrojanRealityTcpSession,
    TrojanRealityUdpSession, TrojanStream, TrojanTcpSession, TrojanTlsStream, TrojanUdpSession,
    connect_trojan, connect_trojan_reality, connect_trojan_reality_udp, connect_trojan_udp,
    trojan_client_tls,
};

/// SOCKS5 node dispatch slice (паритет-фоллоу-аут 1а).
pub mod socks5;
pub use socks5::{
    Socks5NodeSpec, Socks5Stream, Socks5UdpRecvHalf, Socks5UdpSendHalf, Socks5UdpSession,
    connect_socks5, connect_socks5_udp, socks5_client_tls, socks5_target_address,
};

/// HTTP proxy node dispatch slice (паритет-фоллоу-аут 1б).
pub mod http_proxy;
pub use http_proxy::{HttpNodeSpec, HttpStream, connect_http, http_client_tls};

/// Shadowsocks 2022 node dispatch slice (PROTO-02, P1 slice C).
pub mod shadowsocks2022;
pub use shadowsocks2022::{
    Shadowsocks2022NodeSpec, Shadowsocks2022RealityTcpSession, Shadowsocks2022TcpSession,
    Shadowsocks2022TlsSession, Shadowsocks2022UdpConnection, Shadowsocks2022UdpRecvHalf,
    Shadowsocks2022UdpSendHalf, SsTcpReadHalf, SsTcpWriteHalf, connect_shadowsocks2022,
    connect_shadowsocks2022_reality, connect_shadowsocks2022_tls, connect_shadowsocks2022_udp,
};

/// Shadowsocks классический — диспетчерский срез (парити-программа A2):
/// `aeris-shadowsocks-core` (реестр T1 AEAD ×5 + T2 потоки ×11, двойной
/// оркл 26.12) → диспетчер. ss2022 остаётся на своём срезе (P1 slice C).
pub mod shadowsocks;
pub use shadowsocks::{
    ShadowsocksNodeSpec, ShadowsocksTcpSession, ShadowsocksUdpConnection, ShadowsocksUdpRecvHalf,
    ShadowsocksUdpSendHalf, connect_shadowsocks, connect_shadowsocks_udp,
};

/// Hysteria2 node dispatch slice (PROTO-02, P1 slice D remainder).
pub mod hysteria2;
pub use hysteria2::{
    Hysteria2NodeSpec, Hysteria2TcpTunnel, connect_hysteria2, connect_hysteria2_tcp,
    hysteria2_client_tls, hysteria2_target_addr,
};

/// Shared ECH module (Mihomo `ECHOptions`): парсинг `ech-opts` + резолв
/// ECH-режима. Извлечён из [`hysteria2`] (срез A4.4) в общий модуль
/// (срез A5, D-A5-8) — Hysteria2/TUIC используют один mihomo-блок.
/// Публичный API сохранён: `aeris_connect::EchSpec` /
/// `aeris_connect::resolve_ech_mode`.
pub mod ech;
pub use ech::{EchSpec, resolve_ech_mode};

/// `skip-cert-verify` верификатор (паритет Go `InsecureSkipVerify`;
/// A4.3 realm → A5 TUIC `disable-sni`, D-A5-4). Внутренний модуль.
pub(crate) mod skip_verify;

/// TLS-trust поля верхнего уровня спеки прокси (срез 12-40b, дефект
/// C6 — паритет mihomo `component/ca`): `TrustFields` (парсинг пяти
/// ключей) + верификаторы пина/имени + загрузчик mTLS-пары +
/// `build_trust`-шов для билдеров четырёх протоколов.
pub mod tls_trust;

// XUDP-сессия vless (срез 12-44 P2 — паритет vless.go:389-398):
// Mux-заголовок + XUDP-фреймы (кодек — переиспользование
// `aeris_vmess::xudp`, ноль дублирования).
pub mod vless_xudp;

/// TUIC v5 node dispatch slice (PROTO-02, P1 slice E remainder).
pub mod tuic;
pub use tuic::{
    TuicNodeSpec, TuicTcpTunnel, connect_tuic, connect_tuic_tcp, tuic_client_tls,
    tuic_target_address,
};

/// AnyTLS node dispatch slice (PROTO-02, P1 slice F remainder).
pub mod anytls;
pub use anytls::{
    AnytlsNodeSpec, AnytlsTcpTunnel, AnytlsUdpTunnel, anytls_client_tls, anytls_target_address,
    connect_anytls, connect_anytls_tcp, connect_anytls_udp,
};

/// Plain HTTP transport slice (P2 срез H): Mihomo `StreamHTTPConn`
/// semantics — первый Write = полный HTTP-запрос, первый Read пропускает
/// status line + заголовки ответа ([`plain_http::PlainHttpStream`]).
pub mod plain_http;
pub use plain_http::{PlainHttpStream, ResolvedHttpParams};

/// Персистентная VLESS-over-XHTTP сессия (XHTTP-2 — находка-фикс
/// «чини», срез 15): семантика mihomo `Client.Dial` — ОДИН
/// session-id на туннель, диспетч по режиму (stream-one /
/// stream-up / packet-up), дуплекс AsyncRead/AsyncWrite поверх
/// h2-примитивов `aeris-xhttp-transport`. VLESS-фрейминг — СВЕРХУ
/// сессии (диспетч `dial_transport` — XHTTP-3).
pub mod xhttp_session;
pub use xhttp_session::{XhttpSession, connect_xhttp_session};

/// XHTTP `download-settings` — download-стриминг (паритет-фоллоу-аут
/// 2а): разбор блока (семантический слой: типы/дефолты/гейты границ) +
/// резолв дефолтов от родителя для сессии
/// ([`xhttp_session::connect_xhttp_session`]). Вложенный
/// `reuse-settings` разобран (паритет-фоллоу-аут 4а — ВТОРОЕ ядро
/// пула, [`xhttp_pool`]); security-аддоны (парсеров на
/// download-уровне нет) — `Unsupported` на разборе; `tls: false` — на
/// конструкторе сессии (прод-путь TLS-only).
pub mod xhttp_download;
pub use xhttp_download::XHttpDownloadBlock;

/// XMUX `reuse-settings` — пул ног с персистентными соединениями
/// (паритет-фоллоу-ауты 4а+4б+5б — решение владельца 01.01 «A — полный
/// паритет»): разбор блока + пул-ядро семантики mihomo `ReuseManager`
/// (`transport/xhttp/reuse.go`). Владение — вызывающая сторона (ОДИН
/// пул на ноду-идентичность для ВСЕХ потребителей генерации — общий
/// реестр `aeris_core::node_pools::NodePoolRegistry`; сессия берёт
/// аренду на время жизни). Reality-нога (4б): [`RealityLeg`] —
/// персистентный рекорд-туннель + h2-мультиплексия; PING-луп
/// долгоживущих h2-ног (паритет-фоллоу-аут 5а — [`xhttp_pool`]).
/// Границы (честные — док модуля): edge-разрешение вложенного блока;
/// не-TUN пути вызова — ПРОВОДКА 5б (шов `SmuxDialer::new`/
/// `new_cascade` — пул параметром; фетч/диагностика — реестр
/// вызывающей стороны; aeris-connect пул-агностичен); rustls-нога —
/// REPORT (PING-поверхности нет).
pub mod xhttp_pool;
pub use xhttp_pool::{PoolGuard, PoolMaker, PooledLeg, RealityLeg, XhttpPool, XmuxSettings};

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

/// REALITY credentials for one node (PROTO-01, stage 5). Parsed from the
/// `reality-opts` block; both fields are secret material — never logged, never
/// surfaced in diagnostics (only field paths).
#[derive(Clone)]
pub struct RealityOpts {
    /// X25519 static public key of the REALITY server (32 bytes).
    pub public_key: [u8; 32],
    /// Short ID the server expects in the sealed session plaintext.
    pub short_id: [u8; 8],
}

impl std::fmt::Debug for RealityOpts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: оба поля — материал по контракту этого типа
        // (никогда не логировать; AGENTS §2). A1: редуцированный
        // Debug действует для всех спеков-носителей (VLESS/VMess/
        // Trojan/SS2022) — производные Debug больше не печатают
        // байты.
        f.debug_struct("RealityOpts")
            .field("public_key", &"<redacted>")
            .field("short_id", &"<redacted>")
            .finish()
    }
}

/// Parse the `reality-opts` block — единый источник для всех
/// протокольных срезов (A1: извлечён из VLESS-прецедента, поведение
/// идентично).
///
/// Absent block → `None` (REALITY не запрошен). Присутствие блока —
/// запрос фичи: fail-closed на шейп-ошибках (защита в глубину;
/// `aeris-config` уже проверил блок структурно): блок — объект,
/// `public-key` — обязательная строка (32 байта; парсер кодека
/// [`aeris_reality::RealityConfig`] решает формат), `short-id` —
/// опционален (дефолт 8×0).
///
/// # Errors
/// [`ConnectError::InvalidField`] / [`ConnectError::MissingField`] —
/// шейп/тип полей блока (путь в ошибке).
pub(crate) fn parse_reality_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<RealityOpts>, ConnectError> {
    if !obj.contains_key("reality-opts") {
        return Ok(None);
    }
    // Присутствие блока (включая явный null) — запрос фичи: шейп
    // перепроверяется здесь (VLESS-прецедент: null не проходит как
    // объект → InvalidField; aeris-config null пропускает, гейт
    // connect-слоя — защита в глубину).
    let opts = obj
        .get("reality-opts")
        .and_then(serde_json::Value::as_object)
        .ok_or(ConnectError::InvalidField("proxies[].reality-opts"))?;
    let public_key = opts
        .get("public-key")
        .and_then(serde_json::Value::as_str)
        .ok_or(ConnectError::MissingField(
            "proxies[].reality-opts.public-key",
        ))?;
    let public_key = aeris_reality::RealityConfig::parse_key32(public_key)
        .map_err(|_| ConnectError::InvalidField("proxies[].reality-opts.public-key"))?;
    let short_id = match opts.get("short-id").and_then(serde_json::Value::as_str) {
        Some(raw) => aeris_reality::RealityConfig::parse_short_id(raw)
            .map_err(|_| ConnectError::InvalidField("proxies[].reality-opts.short-id"))?,
        None => [0u8; 8],
    };
    Ok(Some(RealityOpts {
        public_key,
        short_id,
    }))
}

/// `client-fingerprint` — единый парсер (A1: извлечён из
/// VLESS-прецедента): fail-closed на именах вне реестра
/// [`aeris_tls::profile_for_fingerprint`] (референсы предупреждают и
/// берут дефолт; Aeris отклоняет, а не тихо понижает).
/// Отсутствующее/пустое/`"none"` → `None`.
///
/// # Errors
/// [`ConnectError::Unsupported`] — имя вне реестра.
pub(crate) fn parse_client_fingerprint(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<String>, ConnectError> {
    match obj
        .get("client-fingerprint")
        .and_then(serde_json::Value::as_str)
    {
        Some(name) if !name.is_empty() && name != "none" => {
            if aeris_tls::profile_for_fingerprint(name).is_none() {
                return Err(ConnectError::Unsupported(
                    "client-fingerprint (unknown name)",
                ));
            }
            Ok(Some(name.to_owned()))
        }
        _ => Ok(None),
    }
}

/// Единая конструкция [`aeris_reality::RealityConfig`] из полей узла
/// (A1: извлечена из `connect_reality` / `connect_xhttp_reality`):
/// SNI = `servername` ?? хост узла; `fingerprint` — профиль
/// формовки `ClientHello`; `max_time_diff_secs` 60; набор шифров —
/// продакшн-дефолт (переговоры на стороне сервера).
pub(crate) fn build_reality_config(
    reality: &RealityOpts,
    server: &str,
    server_name: Option<&str>,
    fingerprint: Option<&str>,
) -> aeris_reality::RealityConfig {
    aeris_reality::RealityConfig {
        public_key: reality.public_key,
        short_id: reality.short_id,
        server_name: server_name.unwrap_or(server).to_owned(),
        fingerprint: fingerprint.map(str::to_owned),
        max_time_diff_secs: 60,
        cipher_suite: None, // production default: server negotiates
    }
}

/// Node transport network (the `proxies[].network` field). Fail-closed:
/// only values with a proven connect path are representable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NodeNetwork {
    /// VLESS over TCP (+ optional REALITY / Vision).
    #[default]
    Tcp,
    /// VLESS over XHTTP (splithttp); с `reality-opts` рекорд-слой
    /// оборачивает КАЖДУЮ ногу персистентной сессии
    /// (`connect_xhttp_session`: паритет-фоллоу-аут 3);
    /// single-exchange форма — `connect_xhttp_reality`.
    XHttp,
    /// VLESS/VMess/Trojan over WebSocket (RFC 6455) or HTTPUpgrade
    /// (`ws-opts.v2ray-http-upgrade`) over TCP+TLS (P2 срез H).
    Ws,
    /// VLESS/VMess over plain HTTP (Mihomo `StreamHTTPConn`, P2 срез H).
    /// Trojan не поддерживает этот транспорт (mihomo trojan-адаптер:
    /// только tcp/ws/grpc) — на разборе отклоняется.
    Http,
    /// VLESS/VMess/Trojan over GUN (Mihomo `network: grpc`,
    /// `transport/gun`): один h2-стрим с Hunk-фреймингом поверх TCP+TLS
    /// (P2 срез I; ALPN хардкод `["h2"]`, нодный `alpn` игнорируется).
    Grpc,
    /// VLESS/VMess over HTTP/2 PUT-стрим (Mihomo `network: h2`,
    /// `transport/vmess/h2.go`; P2 срез J; ALPN хардкод `["h2"]`, нодный
    /// `alpn` игнорируется). Trojan не поддерживает этот транспорт
    /// (mihomo trojan-адаптер: только tcp/ws/grpc) — на разборе
    /// отклоняется.
    H2,
    /// VMess over mKCP (Mihomo `network: mkcp`/`kcp`, `transport/mkcp`;
    /// P2 срез K): UDP-датаграммы KCP-сегментов + simpleAuth/GCM-обёртка +
    /// маскировки-заголовки, TLS ложится **сверх** KCP-соединения (оркл
    /// `vmess.go dialContext` + default-ветка `StreamConnContext`).
    /// Носитель — **только vmess** (у vless/trojan kcp-веток в mihomo нет —
    /// на разборе отклоняется). Nодный `alpn` применяется как есть
    /// (семантика оркл `NextProtos: v.option.ALPN`).
    Mkcp,
}

/// `ws-opts` блок (Mihomo `WSOptions` @ `af0c8cd6`; носители — vless/vmess/
/// trojan). Разбирается fail-closed (оборона в глубину поверх shape-проверки
/// `aeris-config`): неизвестные ключи, неверные типы, ключи заголовков вне
/// tchar-набора, дубликаты после канониклизации, управляющие байты в
/// значениях, отрицательный `max-early-data` — [`ConnectError::InvalidField`].
/// Инертен при `network != ws` (семантика mihomo: поле структуры
/// разбирается, но используется только WS-веткой).
#[derive(Clone, Debug, Default)]
pub struct WsOpts {
    /// Путь запроса (может содержать query); пустой → `/`.
    pub path: String,
    /// Дополнительные заголовки (`map[string]string`); ключи как записаны
    /// (канониклизация — на записи, паритет `Header.Add`).
    pub headers: Vec<(String, String)>,
    /// Потолок 0-RTT early data (0 = выкл). `> 0` → отказ на хендшейке
    /// (ленивая прокладка — фап-коммит среза H; `aeris-websocket`
    /// `Error::EarlyDataUnsupported`).
    pub max_early_data: usize,
    /// Имя заголовка для early data (`None`/пусто → режим path).
    pub early_data_header_name: Option<String>,
    /// v2ray-http-upgrade: без `Sec-WebSocket-Key`, сырой дуплекс после 101.
    pub v2ray_http_upgrade: bool,
    /// Fast-open вариант (принят для паритета проксирования).
    pub v2ray_http_upgrade_fast_open: bool,
}

/// `http-opts` блок (Mihomo `HTTPOptions` @ `af0c8cd6`; носители — vless/
/// vmess; trojan HTTP-транспорт не имеет). Семантика случайного выбора на
/// каждое соединение — в [`resolve_http_params`]. Инертен при
/// `network != http`.
#[derive(Clone, Debug, Default)]
pub struct HttpOpts {
    /// Метод запроса; пустой → `GET` (Go `valueOrDefault`).
    pub method: String,
    /// Кандидаты пути (случайный выбор на соединение); пустой список → `/`.
    /// Каждый непустой и начинается с `/` (иначе start-line невалиден).
    pub path: Vec<String>,
    /// Заголовки (`map[string][]string`): случайное значение каждого ключа
    /// на соединение; пустые списки инертны (Go `if len(list) > 0`).
    pub headers: Vec<(String, Vec<String>)>,
}

/// `grpc-opts` блок (Mihomo `GrpcOptions` @ `af0c8cd6`; носители — vless/
/// vmess/trojan). Инертен при `network != grpc` (семантика mihomo: поле
/// структуры разбирается, но используется только GUN-веткой).
///
/// Рантайм-пулинг (`max_connections`/`min_streams`/`max_streams`) — поля
/// mihomo `gun.NewClient`: в архитектуре Aeris диал на сессию (1 h2-
/// коннект + 1 стрим), поля принимаются и валидируются, рантайм-пулинг
/// отложен с документированием (PARITY/STATUS среза I).
#[derive(Clone, Debug, Default)]
pub struct GrpcOpts {
    /// Имя сервиса (`""` → дефолт крейта `GunService`; значение с `/` —
    /// кастомный путь как есть).
    pub service_name: String,
    /// User-Agent (`""` → дефолт крейта `grpc-go/1.36.0`).
    pub user_agent: String,
    /// Период h2-PING-keepalive, сек (`0` = выкл). Принят для паритета
    /// конфигурации; рантайм-отправка не осуществляется (известный разрыв
    /// — [`aeris_gun`] модульный док).
    pub ping_interval: u32,
    /// Пул: потолок соединений (рантайм-пулинг отложен — см. выше).
    pub max_connections: u32,
    /// Пул: минимум стримов (рантайм-пулинг отложен — см. выше).
    pub min_streams: u32,
    /// Пул: максимум стримов (рантайм-пулинг отложен — см. выше).
    pub max_streams: u32,
}

/// `h2-opts` блок (Mihomo `HTTP2Options` @ `af0c8cd6`; носители — vless/
/// vmess; trojan h2-транспорт не имеет). Инертен при `network != h2`
/// (семантика mihomo: поле структуры разбирается, но используется только
/// h2-веткой).
#[derive(Clone, Debug, Default)]
pub struct H2Opts {
    /// Кандидаты `:authority` (оркл: случайный выбор на каждый стрим;
    /// пустой список → дефолт `www.example.com` — кривая mihomo
    /// `Default()`, применяется в [`h2_config_vless_vmess`]).
    pub hosts: Vec<String>,
    /// `:path` (пустой → `/`).
    pub path: String,
}

/// `mkcp-opts` блок (Mihomo `MKCPOptions` @ `af0c8cd6`; носитель — **только
/// vmess**: у vless/trojan kcp-веток в mihomo нет). Инертен при
/// `network != mkcp/kcp` (семантика mihomo: поле структуры разбирается, но
/// используется только KCP-веткой).
///
/// Нулевые/пустые значения — оркл-дефолты (см. [`aeris_kcp::MkcpConfig`]:
/// mtu 1350, tti 50, up 5 / down 20 МБ/с, буферы 2 МиБ).
#[derive(Clone, Debug, Default)]
pub struct MkcpOpts {
    /// MTU датаграммы (оркл `MTU`; 0 → 1350).
    pub mtu: u32,
    /// Интервал передачи, мс (оркл `TTI`; 0 → 50).
    pub tti: u32,
    /// Пропускная способность аплинка, МБ/с (оркл `UplinkCapacity`; 0 → 5).
    pub uplink_capacity: u32,
    /// Пропускная способность даунлинка, МБ/с (оркл `DownlinkCapacity`;
    /// 0 → 20).
    pub downlink_capacity: u32,
    /// Включить контрольный окна (оркл `Congestion`).
    pub congestion: bool,
    /// Буфер отправки, байт (оркл `WriteBuffer`; 0 → 2 МиБ).
    pub write_buffer: u32,
    /// Буфер приёма, байт (оркл `ReadBuffer`; 0 → 2 МиБ).
    pub read_buffer: u32,
    /// Seed шифрования (оркл `Seed`; пусто → simpleAuth, иначе
    /// AES-128-GCM). Секрет — не логировать, в диагностику не выводить.
    pub seed: String,
    /// Имя заголовка-маскировки (оркл `Header`; `none/noop/""` → нет,
    /// иначе `srtp`/`utp`/`wechat-video`/`wechat`/`dtls`/`wireguard`;
    /// неизвестное имя → noop — семантика оркл `newPacketHeader`).
    pub header: String,
}

impl MkcpOpts {
    /// Конвертация в [`aeris_kcp::MkcpConfig`] с fail-closed валидацией
    /// инвариантов оркл (tti/mtu/буферы — [`aeris_kcp::MkcpConfig::validate`];
    /// вызывается на разборе спеки, чтобы конфиг отклонялся до dial-пути).
    pub(crate) fn to_config(&self) -> Result<aeris_kcp::MkcpConfig, ConnectError> {
        let cfg = aeris_kcp::MkcpConfig {
            mtu: self.mtu,
            tti: self.tti,
            uplink_capacity: self.uplink_capacity,
            downlink_capacity: self.downlink_capacity,
            congestion: self.congestion,
            write_buffer: self.write_buffer,
            read_buffer: self.read_buffer,
            seed: self.seed.clone(),
            header: self.header.clone(),
        };
        cfg.validate()
            .map_err(|err| ConnectError::InvalidField(err_field_path(&err)))?;
        Ok(cfg)
    }
}

/// Путь поля ошибки конфигурации mKCP (`aeris_kcp::Error::InvalidConfig`
/// несёт путь вида `mkcp-opts.tti` — не секрет; префиксуем `proxies[]`).
fn err_field_path(err: &aeris_kcp::Error) -> &'static str {
    match err {
        aeris_kcp::Error::InvalidConfig(path) => match *path {
            "mkcp-opts.tti" => "proxies[].mkcp-opts.tti",
            "mkcp-opts.mtu" => "proxies[].mkcp-opts.mtu",
            "mkcp-opts.write-buffer" => "proxies[].mkcp-opts.write-buffer",
            "mkcp-opts.read-buffer" => "proxies[].mkcp-opts.read-buffer",
            _ => "proxies[].mkcp-opts",
        },
        _ => "proxies[].mkcp-opts",
    }
}

/// Стрим, над которым работает сессия протокола (транспортная поверхность
/// P2 среза H):
///
/// * [`Self::Tls`] — TCP + TLS (без апгрейда);
/// * [`Self::Ws`] — WebSocket (кадры RFC 6455) или сырой дуплекс
///   HTTPUpgrade после 101-апгрейда поверх TCP+TLS
///   ([`aeris_websocket::Upgraded`]);
/// * [`Self::Http`] — plain HTTP ([`plain_http::PlainHttpStream`]);
/// * [`Self::ShadowTlsV2`] / [`Self::ShadowTlsV2Ws`] /
///   [`Self::ShadowTlsV2Gun`] — shadow-tls v2 (A7-3): камуфляжный
///   хендшейк через tee-хеш, затем app-data фрейминг
///   ([`aeris_shadowtls_core::V2Stream`] вместо TLS-стрима) и, для
///   ws/grpc, транспортный апгрейд ПОВЕРХ фреймированного стрима.
///
/// Делегирует [`tokio::io::AsyncRead`] / [`AsyncWrite`] (и `Unpin` при
/// `Unpin` внутреннего стрима), поэтому любая сессия, generic-ная над своим
/// стримом (VLESS / VMess / Trojan), принимает его без изменений.
pub enum TransportStream {
    /// TCP + TLS.
    Tls(tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>),
    /// AUD-T3A-09: plaintext TCP (`tls: false` — CONFIGURATION
    /// дефолт): сырой TCP-стрим БЕЗ TLS-хендшейка (паритет mihomo
    /// `streamTLSConn` @ `vless.go:308-339` / `vmess.go:346-379`:
    /// `if option.TLS {...}` — иначе конн как есть).
    ///
    /// AUD-Q12 (паритет-расширение, 02.01.2027): поверхность
    /// расширена с TCP-сети на ВСЕ TCP-сети узла — апгрейды
    /// (ws/http/grpc/h2) ложатся на СЫРОЙ конн (паритет
    /// `dialContext`+`StreamConnContext`: TLS-обёртка — единственное
    /// условное звено, примитивы апгрейда стрим-гамеричны). xHTTP
    /// остаётся TLS-only (прод-путь сессии — архитектурно;
    /// под-срез Q12-b).
    Plain(aeris_transport::TcpStreamHandle),
    /// AUD-Q12: plaintext WS-апгрейд над СЫРЫМ TCP (паритет
    /// `StreamConnContext` при `TLS=false` — 101-апгрейд на голом
    /// конне; формы [`Self::Ws`] — тот же [`aeris_websocket::Upgraded`]
    /// над сырым стримом).
    PlainWs(aeris_websocket::Upgraded<aeris_transport::TcpStreamHandle>),
    /// AUD-Q12: plaintext HTTP-апгрейд (первый Write = полный
    /// запрос) над СЫРЫМ TCP — формы [`Self::Http`] без TLS-звена.
    PlainHttp(plain_http::PlainHttpStream<aeris_transport::TcpStreamHandle>),
    /// AUD-Q12: plaintext GUN (h2c) над СЫРЫМ TCP — формы
    /// [`Self::Gun`] без TLS-звена. Box: та же причина, что у
    /// [`Self::Gun`] (h2-хендлы соединения/стримов).
    PlainGun(Box<aeris_gun::GunStream<aeris_transport::TcpStreamHandle>>),
    /// AUD-Q12: plaintext h2 (PUT-стрим `network: h2`) над СЫРЫМ TCP —
    /// формы [`Self::H2`] без TLS-звена. Box: та же причина, что у
    /// [`Self::H2`].
    PlainH2(Box<aeris_h2::H2Stream<aeris_transport::TcpStreamHandle>>),
    /// AUD-Q12: mKCP БЕЗ TLS-обёртки (`tls: false`, сеть `mkcp` —
    /// VMess): UDP → KCP → СЫРОЙ KCP-стрим (паритет оркл
    /// `StreamConnContext` при `TLS=false`: TLS-звено условно —
    /// `vmess.go` default-ветка).
    PlainMkcp(PlainMkcpStream),
    /// WebSocket / HTTPUpgrade-дуплекс после 101-апгрейда.
    Ws(
        aeris_websocket::Upgraded<
            tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>,
        >,
    ),
    /// Plain HTTP (первый Write = полный запрос; первый Read пропускает
    /// заголовки ответа).
    Http(
        plain_http::PlainHttpStream<
            tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>,
        >,
    ),
    /// GUN (один h2-стрим с Hunk-фреймингом; P2 срез I). Box: вариант
    /// заметно крупнее остальных (h2-хендлы соединения/стримов) —
    /// `clippy::large_enum_variant`.
    Gun(
        Box<
            aeris_gun::GunStream<tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>>,
        >,
    ),
    /// H2 (PUT-стрим `network: h2`; P2 срез J). Box: та же причина, что
    /// у [`Self::Gun`] (h2-хендлы соединения/стримов).
    H2(Box<aeris_h2::H2Stream<tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>>>),
    /// Shadow-tls v2 (A7-3): камуфляжный хендшейк через tee-хеш, затем
    /// app-data фрейминг ([`aeris_shadowtls_core::V2Stream`] принимает
    /// роль TLS-стрима: данные после рукопожатия идут псевдо-TLS
    /// записями, а не TLS-сессионными записями — паритет оркл
    /// `newClientConn(hashConn)`).
    ShadowTlsV2(aeris_shadowtls_core::V2Stream<aeris_transport::TcpStreamHandle>),
    /// Shadow-tls v2 + WS-апгрейд поверх фреймированного стрима
    /// (паритет аддон-ветки trojan.go: `StreamTLSConn(ShadowTLS)` →
    /// `StreamWebsocketConn` над ТЕМ ЖЕ конном — второго TLS нет).
    ShadowTlsV2Ws(
        aeris_websocket::Upgraded<aeris_shadowtls_core::V2Stream<aeris_transport::TcpStreamHandle>>,
    ),
    /// Shadow-tls v2 + GUN (h2-фрейминг поверх фреймированного стрима;
    /// grpc-ветка trojan.go). Box: вариант заметно крупнее остальных
    /// (h2-хендлы соединения/стримов) — `clippy::large_enum_variant`
    /// (прецедент [`Self::Gun`]).
    ShadowTlsV2Gun(
        Box<aeris_gun::GunStream<aeris_shadowtls_core::V2Stream<aeris_transport::TcpStreamHandle>>>,
    ),
    /// mKCP + TLS (`network: mkcp`/`kcp`; P2 срез K): TLS ложится
    /// **сверх** KCP-соединения (семантика оркл `vmess.go dialContext`:
    /// UDP-dial → `mkcp.Dial` → default-ветка `streamTLSConn`).
    Mkcp(MkcpTlsStream),
    /// Несущий транспорт (срез 12-40 C23c — каскад `dialer-proxy`):
    /// протокольный стек (TLS + апгрейд по `network`) ложится на
    /// стрим, ПРЕДОСТАВЛЕННЫЙ вызывающей стороной (сессия несущего
    /// прокси). Box: стек-машина конкретна для каждого типа стрима
    /// несущего — динамизация здесь единственная точка, где продукт
    /// [`TransportStream`] остаётся единообразным.
    Carried(Box<dyn CarriedStream>),
    /// XHTTP-персистентная сессия (XHTTP-3): дуплекс
    /// VLESS-over-XHTTP с собственным TCP+TLS+h2
    /// ([`xhttp_session::XhttpSession`]; общий TCP-цикл
    /// `dial_transport` к ней неприменим — сессия владеет диалом).
    /// Box: вариант крупнее остальных (h2-хендлы/очереди) —
    /// прецедент [`Self::Gun`]/[`Self::H2`].
    XHttp(Box<xhttp_session::XhttpSession>),
    /// VLESS-шифрование (12-49C P5): шифрующий поток ПОВЕРХ результата
    /// транспорта (что бы ни произвёл `dial_node_stream` /
    /// `dial_node_stream_carried` — TLS/апгрейд/shadow-tls). Порядок
    /// референса (mihomo `streamConnContext` vless.go:273-306 ≡ Xray
    /// `outbound.go`): транспорт+TLS → хендшейк шифрования → VLESS-
    /// обмен; шифрование НЕ заменяет TLS, а ложится поверх него.
    /// Box (прецедент `Carried`): `EncryptedStream<TransportStream>`
    /// встраивает половины стрима (2.5 KiB — крупнейший вариант без
    /// шов-динамизации; clippy large_enum_variant).
    Encrypted(Box<aeris_vless::encryption::EncryptedStream<TransportStream>>),
}

/// Поверхность стрима несущего транспорта (срез 12-40 C23c): дуплекс
/// над предоставленным вызывающей стороной стримом (`'static + Send` —
/// границы блока `box`-динамизации [`TransportStream::Carried`]).
/// Blanket-импл: любой дуплекс-стрим, годный для хендшейка
/// [`tokio_rustls::TlsConnector`], годится и как несущий.
pub trait CarriedStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> CarriedStream for T {}

/// mKCP-стрим с TLS-хендшейком (P2 срез K). UDP-гард
/// ([`aeris_transport::UdpStreamHandle`]) удерживает capacity-permit
/// транспорта до завершения стрима — прецедент [`aeris_transport::TcpStreamHandle`];
/// делегирует [`AsyncRead`] / [`AsyncWrite`] внутреннему TLS-стриму.
pub struct MkcpTlsStream {
    _udp_guard: aeris_transport::UdpStreamHandle,
    inner: tokio_rustls::client::TlsStream<aeris_kcp::MkcpStream>,
}

impl MkcpTlsStream {
    pub(crate) fn new(
        udp_guard: aeris_transport::UdpStreamHandle,
        inner: tokio_rustls::client::TlsStream<aeris_kcp::MkcpStream>,
    ) -> Self {
        Self {
            _udp_guard: udp_guard,
            inner,
        }
    }
}

impl AsyncRead for MkcpTlsStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // `MkcpTlsStream` авто-Unpin (гард и TlsStream<MkcpStream> —
        // Unpin: MkcpStream = Arc<Mutex<…>>).
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MkcpTlsStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// AUD-Q12: mKCP-стрим БЕЗ TLS-обёртки (`tls: false` — паритет оркл
/// `StreamConnContext` при `TLS=false`). UDP-гард
/// ([`aeris_transport::UdpStreamHandle`]) удерживает capacity-permit
/// транспорта до завершения стрима — прецедент [`MkcpTlsStream`];
/// делегирует [`AsyncRead`] / [`AsyncWrite`] внутреннему KCP-стриму.
pub struct PlainMkcpStream {
    _udp_guard: aeris_transport::UdpStreamHandle,
    inner: aeris_kcp::MkcpStream,
}

impl PlainMkcpStream {
    pub(crate) fn new(
        udp_guard: aeris_transport::UdpStreamHandle,
        inner: aeris_kcp::MkcpStream,
    ) -> Self {
        Self {
            _udp_guard: udp_guard,
            inner,
        }
    }
}

impl AsyncRead for PlainMkcpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // `PlainMkcpStream` авто-Unpin (гард и MkcpStream — Unpin:
        // MkcpStream = Arc<Mutex<…>> — прецедент `MkcpTlsStream`).
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PlainMkcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncRead for TransportStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Все варианты — Unpin (TcpStreamHandle, Upgraded, PlainHttpStream,
        // GunStream и H2Stream авто-Unpin при Unpin внутреннего стрима;
        // V2Stream — при Unpin внутреннего стрима).
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::PlainWs(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::PlainHttp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::PlainGun(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::PlainH2(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::PlainMkcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Ws(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Http(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Gun(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::ShadowTlsV2(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::ShadowTlsV2Ws(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::ShadowTlsV2Gun(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            // `dyn CarriedStream: Unpin` — супертрейт (`CarriedStream`).
            Self::Carried(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            // `XhttpSession` авто-Unpin (Receiver/PollSender/JoinHandle);
            // `Box` авто-Unpin.
            Self::XHttp(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            // `Box` авто-Unpin; `EncryptedStream` авто-Unpin (халвы
            // `tokio::io::split` — Unpin безусловно).
            Self::Encrypted(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::PlainWs(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::PlainHttp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::PlainGun(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::PlainH2(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::PlainMkcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Ws(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Http(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Gun(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::ShadowTlsV2(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::ShadowTlsV2Ws(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::ShadowTlsV2Gun(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Carried(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            Self::XHttp(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            Self::Encrypted(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::PlainWs(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::PlainHttp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::PlainGun(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::PlainH2(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::PlainMkcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Ws(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Http(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Gun(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::ShadowTlsV2(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::ShadowTlsV2Ws(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::ShadowTlsV2Gun(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Carried(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            Self::XHttp(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            Self::Encrypted(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::PlainWs(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::PlainHttp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::PlainGun(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::PlainH2(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::PlainMkcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Ws(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Http(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Gun(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::ShadowTlsV2(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::ShadowTlsV2Ws(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::ShadowTlsV2Gun(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Carried(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            Self::XHttp(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            Self::Encrypted(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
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
    /// Нодный `tls` (AUD-T3A-09 — CONFIGURATION: допустим для ВСЕХ
    /// протоколов, дефолт `false`): строгий bool; absent/null →
    /// `false` (PARITY mihomo `streamTLSConn` @ `vless.go:308-339`:
    /// `if v.option.TLS {...}` — иначе сырой конн). Консумпция:
    /// гейты security-режимов на разборе («%s requires TLS» @
    /// `vless.go:558-560`) + диал-путь (AUD-Q12: plaintext — все
    /// TCP-сети узла; апгрейды на сыром конне; xhttp — TLS-only,
    /// под-срез Q12-b).
    pub tls: bool,
    /// TLS SNI / certificate-verification name. `None` defaults to [`Self::server`].
    pub server_name: Option<String>,
    /// REALITY credentials; `None` means plain VLESS-over-TLS.
    pub reality: Option<RealityOpts>,
    /// Transport network (see [`NodeNetwork`]).
    pub network: NodeNetwork,
    /// Vision flow (`xtls-rprx-vision`, PROTO-01 stage 5). Requires outer
    /// TLS 1.3; the framing is applied by the VLESS client layer.
    pub vision: bool,
    /// VLESS-шифрование: клиентский инстанс (12-49C P5 — mihomo
    /// `vless.go:71` `Encryption` → фабричный `NewClient` при
    /// конструировании адаптера). `None` — нулевая форма (поле
    /// отсутствует/null/`""`/`"none"` — диал инертен, паритет нулевой
    /// формы эталона: `NewClient` терпим к пустому/`none`); `Some` —
    /// предвалидированный инстанс с ОБЩИМ 0-RTT-тикет-состоянием между
    /// диалами ноды (паритет: эталонный `ClientInstance` один на
    /// адаптер). Парсинг — fail-closed на разборе (эталонный
    /// `NewClient` роняет конфиг на мусоре шейпа). Консумпция в
    /// диал-пути: [`apply_node_encryption`] (шифрование ПОВЕРХ
    /// результата транспорта — `TransportStream::Encrypted`).
    pub encryption: Option<Arc<aeris_vless::encryption::ClientInstance>>,
    /// Нодный `udp` (12-43 P1 — двухчастный паттерн ss/vmess/trojan):
    /// UDP-способность ноды. Эталон: `vless.go:67` парсит `UDP bool` →
    /// `:500` `UDP: option.UDP` в Base → гейт. Парсинг — строгий bool
    /// (absent/null → false, иное — [`ConnectError::InvalidField`]);
    /// гейт — в UDP-путях ([`connect_node_udp`] / [`connect_node_udp_carried`]).
    pub udp: bool,
    /// XUDP-способность ноды (срез 12-44 P2 — sugar эталона
    /// `vless.go:476-487`): `packet-encoding` ∈ {`packetaddr`,
    /// `packet`} (регистр ЧУВСТВИТЕЛЕН — Go switch) → packet-addr-
    /// ветка, XUDP=false; ИНАЧЕ (включая ПУСТОЕ/неизвестное) →
    /// XUDP=true (если packet-addr НЕ выставлен); XUDP →
    /// packet-addr=false. Консумпция: XUDP → XUDP-сессия (Mux-
    /// заголовок + XUDP-фреймы); packet-addr — ОТДЕЛЬНЫЙ трек
    /// (честный Unsupported-гейт на диале, граница-док).
    pub xudp: bool,
    /// Packet-addr-ветка ноды (sugar выше; паритет `PacketAddr` @
    /// vless.go:68): консумпция (packetaddr-фрейминг) — отдельный
    /// трек; до него — Unsupported-гейт на UDP-диале.
    pub packet_addr: bool,
    /// `client-fingerprint` (reference name, case-sensitive; validated
    /// against [`aeris_tls::profile_for_fingerprint`] at parse time). `None`
    /// means the field was absent. The connect layer maps it to a profile
    /// via the registry (interim: all browser families → captured Chromium
    /// profile; per-browser cards land with their captures, PARITY.md §3).
    pub fingerprint: Option<String>,
    /// `ws-opts` (параметры WS/HTTPUpgrade-транспорта); `None` → значения
    /// по умолчанию. Используется только при `network == Ws`.
    pub ws_opts: Option<WsOpts>,
    /// `http-opts` (параметры plain HTTP-транспорта); `None` → значения по
    /// умолчанию. Используется только при `network == Http`.
    pub http_opts: Option<HttpOpts>,
    /// `grpc-opts` (параметры GUN-транспорта); `None` → значения по
    /// умолчанию. Используется только при `network == Grpc`.
    pub grpc_opts: Option<GrpcOpts>,
    /// `h2-opts` (параметры h2-транспорта); `None` → значения по
    /// умолчанию. Используется только при `network == H2`.
    pub h2_opts: Option<H2Opts>,
    /// `mkcp-opts` (параметры mKCP-транспорта); `None` → значения по
    /// умолчанию. VLESS kcp-ветку не имеет (mihomo vless-адаптер) —
    /// `network: mkcp/kcp` отклоняется на разборе; блок парсится
    /// fail-closed и инертен (семантика mihomo: поле структуры
    /// используется только своей веткой).
    pub mkcp_opts: Option<MkcpOpts>,
    /// `xhttp-opts` (параметры XHTTP-транспорта; срез XHTTP-1 —
    /// находка-фикс «чини»): [`aeris_xhttp::XHttpOptions`] —
    /// валидированная схема клиентских полей (enum-гейты режима/
    /// placement'ов — в рантайме: `XHttpSettings::try_new`,
    /// «schema validation is not runtime support» — док
    /// `aeris-xhttp`); `None` → значения по умолчанию.
    /// Используется только при `network == XHttp` (инертность —
    /// семантика mihomo: поле структуры используется только своей
    /// веткой dispatch). Блок `reuse-settings` — разобран в
    /// [`Self::xhttp_reuse`] (паритет-фоллоу-аут 4а);
    /// `download-settings` — разобран в [`Self::xhttp_download`]
    /// (паритет-фоллоу-аут 2а).
    pub xhttp_opts: Option<Box<aeris_xhttp::XHttpOptions>>,
    /// `xhttp-opts.download-settings` (паритет-фоллоу-аут 2а): блок
    /// download-стриминга (mihomo `XHTTPDownloadSettings` @
    /// `vless.go:131-154`) — нисходящий GET сессии уходит на
    /// download-адрес, аплинк (POST stream-up / POST-цикл packet-up)
    /// — на основной адрес ноды (паритет `DialStreamUp`/
    /// `DialPacketUp` @ `transport/xhttp/client.go`); `None` → блок
    /// НЕ задан (диал инертен, нулевая форма D-66 п.1). Инертен вне
    /// `network == XHttp` (семантика mihomo: поле структуры
    /// используется только своей веткой dispatch); вложенный
    /// `reuse-settings` разобран в [`Self::xhttp_reuse`] (паритет-
    /// фоллоу-аут 4а — ВТОРОЕ ядро пула); security-аддоны (парсеров
    /// на download-уровне нет) — честный `Unsupported` на разборе.
    /// Границы и консумпция — док модуля [`xhttp_download`] и
    /// [`xhttp_session::connect_xhttp_session`].
    pub xhttp_download: Option<Box<xhttp_download::XHttpDownloadBlock>>,
    /// `xhttp-opts.reuse-settings` (паритет-фоллоу-ауты 4а+5б — решение
    /// владельца 01.01 «A — полный паритет»): настройки пула ног
    /// (mihomo `ReuseConfig` @ `transport/xhttp/config.go:62-68`) —
    /// пул персистентных исполнителей ноды (`reuse.go` `ReuseManager`
    /// семантика). `None` → пул НЕ запрошен (ноги сессии — свежие
    /// исполнители, дисциплина прежняя). Инертен вне `network ==
    /// XHttp` (семантика mihomo: поле структуры используется только
    /// своей веткой dispatch; парсится НЕЗАВИСИМО от сети — прецедент
    /// `xhttp_opts`/`xhttp_download`). Владение пулом — вызывающая
    /// сторона (ОДИН пул на ноду-идентичность для всех потребителей
    /// генерации — общий реестр `aeris_core::node_pools::
    /// NodePoolRegistry`, паритет-фоллоу-аут 5б):
    /// [`crate::xhttp_pool_for_node`]; вложенный `reuse-settings`
    /// download-блока — ВТОРОЕ ядро пула (паритет `downloadManager` @
    /// `client.go:288`), консумпция —
    /// [`xhttp_session::connect_xhttp_session`]. Границы — док модуля
    /// [`xhttp_pool`].
    pub xhttp_reuse: Option<Box<XmuxSettings>>,
    /// Нодный `alpn` (Mihomo `ALPN []string`): `None` → поле отсутствовало
    /// (протокольный дефолт / профиль вызывающей стороны); `Some(vec![])` →
    /// присутствует, но пусто (ALPN-расширение не отправляется — mihomo
    /// yaml-декод отличает `alpn: []` от отсутствия). Матрица применения —
    /// [`transport_alpn`].
    pub alpn: Option<Vec<String>>,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`basic_dial`].
    pub dial: basic_dial::DialOptions,
    /// Нодный `smux`-блок (C8, срез 12-41d): обёртка мультиплексора
    /// над исходящим диалом ноды (mihomo `adapter/parser.go:234-248`);
    /// `None` → блок НЕ задан (диал инертен, паритет нулевой формы
    /// D-66 п.1). Парсинг — слабые формы эталона (гейт
    /// `aeris-config::check_smux_option` отклоняет мусор раньше);
    /// матрица консумпции — док модуля [`smux`].
    pub smux: Option<smux::SmuxOptions>,
    /// `ech-opts` (срез 12-43d P4): общий [`crate::ech`] парсер
    /// (паритет A4.4/A5/A6/A7-1 — mihomo `vless.go:73` ECHOpts);
    /// ECH входит в TLS-конструкцию ([`vless_client_tls`], НА
    /// БИЛД-ТАЙМЕ). Инертен при отсутствии/`enable: false`.
    pub ech: Option<crate::ech::EchSpec>,
    /// `shadow-tls-opts` (срез 12-43d P4):
    /// [`aeris_shadowtls_core::Spec`] (паритет A7-3 — mihomo
    /// `vless.go:74` ShadowTLSOpts; пароль СЕКРЕТЕН — `Spec`'s Debug
    /// редуцирует). v1 — TLS-конфиг с TLS 1.2-пином
    /// ([`vless_client_tls`]); v2 — tee-хеш + фрейминг в
    /// [`dial_transport`] (сети — только tcp/ws/grpc, гард в
    /// диал-пути; http/h2/mkcp — fail-closed, документированная
    /// граница). Инертен при отсутствии блока; гейта `enabled` НЕТ
    /// (паритет оркл `ShadowTLSOptions.Parse`: инертность = нулевая
    /// пара password/version).
    pub shadow_tls: Option<aeris_shadowtls_core::Spec>,
    /// TLS-trust поля верхнего уровня (срез 12-43d P3 — расширение
    /// C6-скоупа: `skip-cert-verify`/`fingerprint`/`name-cert-verify`
    /// /`certificate`/`private-key`; паритет mihomo `vless.go:84-88`
    /// и `vmess.go:65-69`). Применяются в [`vless_client_tls`]
    /// (единый TLSConfig — паритет: mihomo строит один `GetTLSConfig`
    /// для опции узла); REALITY-композиция (`connect_reality` /
    /// `connect_xhttp_reality`) `ClientConfig` НЕ принимает (рекорд-
    /// слой torajs-tls в aeris-reality) — поля на ней НЕ
    /// распространяются (прецедент C6). `Debug` редуцирует mTLS-пару.
    ///
    ///_NE_ путаница с [`Self::fingerprint`]: тот — `client-
    /// fingerprint` (uTLS-профиль REALITY-хендшейка), этот — SHA-256
    /// пин сертификата (mihomo-паритет `fingerprint`).
    pub trust: crate::tls_trust::TrustFields,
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
    /// The TLS upgrade of the transport stream failed (VMess dispatcher:
    /// tokio-rustls wraps handshake and stream errors as `io::Error`, the
    /// rustls message preserved as the payload).
    Tls(std::io::Error),
    /// The VMess handshake or session I/O failed.
    Vmess(aeris_vmess::Error),
    /// The Trojan header exchange or session I/O failed.
    Trojan(aeris_trojan::Error),
    /// The SOCKS5 handshake, UDP-ассоциация или сессионный I/O
    /// failed (паритет-фоллоу-аут 1а; диагностика крейта — статические
    /// классы + RFC 1928 §6 коды ответа, учётных данных НЕсти —
    /// дисциплина DIAGNOSTICS).
    Socks5(aeris_socks5::Error),
    /// The HTTP proxy CONNECT handshake or session I/O failed (паритет-
    /// фоллоу-аут 1б; диагностика крейта — статические классы + коды
    /// статуса, учётных данных НЕсти — дисциплина DIAGNOSTICS).
    HttpProxy(aeris_http_proxy::Error),
    /// The Shadowsocks 2022 method/PSK parsing, handshake or session I/O
    /// failed (the codec error carries a static detail only — no secret).
    Shadowsocks2022(aeris_shadowsocks2022::Error),
    /// The classic Shadowsocks method/password parsing, session setup or
    /// session I/O failed (the codec error carries a static detail +
    /// method name only — no secret; парити-программа A2).
    Shadowsocks(aeris_shadowsocks_core::Error),
    /// The Hysteria2 QUIC connect/auth or session I/O failed (the crate
    /// error carries a static detail + non-secret peer context only).
    Hysteria2(aeris_hysteria2::Error),
    /// The TUIC v5 QUIC connect/auth or session I/O failed (the crate
    /// error carries a static detail + non-secret peer context only).
    Tuic(aeris_tuic::Error),
    /// The AnyTLS TLS/auth framing or session I/O failed (the crate error
    /// carries a static detail + non-secret peer context only).
    Anytls(aeris_anytls::Error),
    /// XHTTP wire-format preparation or transport execution failed.
    XHttp(aeris_xhttp::Error),
    /// The REALITY handshake or its data exchange failed.
    Reality(aeris_reality::Error),
    /// WebSocket/HTTPUpgrade-хендшейк или сессионный I/O транспорта
    /// (P2 срез H; диагностика крейта несёт пути полей / коды статуса,
    /// никогда — секреты).
    Websocket(aeris_websocket::Error),
    /// GUN-хендшейк или сессионный I/O транспорта (P2 срез I; диагностика
    /// крейта несёт пути полей / коды статуса, никогда — секреты).
    Gun(aeris_gun::Error),
    /// H2-хендшейк или сессионный I/O транспорта (P2 срез J; диагностика
    /// крейта несёт пути полей / коды статуса, никогда — секреты).
    H2(aeris_h2::Error),
    /// mKCP-соединение или сессионный I/O транспорта (P2 срез K;
    /// диагностика крейта несёт пути полей / коды статуса, никогда —
    /// секреты `seed`).
    Kcp(aeris_kcp::Error),
    /// Отказ пула/стримов sing-mux нодного блока `smux` (C8, срез
    /// 12-41d; диагностика крейта — `io::Error` без значений
    /// профиля, дисциплина DIAGNOSTICS).
    Smux(std::io::Error),
    /// XUDP-сессия vless (срез 12-44 P2): грамматика/состояние
    /// фреймов — [`vless_xudp::XudpError`]; диагностика — статические
    /// классы, значений профиля НЕсти (дисциплина DIAGNOSTICS).
    Xudp(vless_xudp::XudpError),
    /// VLESS-шифрование: хендшейк или сессионный I/O (12-49C P5;
    /// диагностика — крейтовая ошибка несёт статические классы,
    /// значений ключей НЕсти — дисциплина DIAGNOSTICS).
    Encryption(aeris_vless::encryption::Error),
    /// Отказ CSPRNG при случайном выборе параметров транспорта
    /// (путь/хост/значения заголовков plain HTTP); fail-closed.
    Random,
    /// AUD-T3A-04: хендшейк прокси (HTTP CONNECT / SOCKS5 CONNECT /
    /// SOCKS5 UDP ASSOCIATE) не завершился за бюджет
    /// [`basic_dial::HANDSHAKE_TIMEOUT`](5s — паритет эталонного
    /// `DefaultTCPTimeout`, охватывающего диал ЦЕЛИКОМ с
    /// хендшейком: mihomo `tunnel/tunnel.go:581-584`). Прежняя
    /// форма: подключившийся, но не отвечающий прокси мог
    /// задержать синхронный насос TUN (дедлайна на чтении ответа
    /// хендшейка не было).
    HandshakeTimeout,
    /// The target host could not be represented as a protocol wire address
    /// (VLESS/VMess), or the TLS SNI name is not a valid domain.
    InvalidTarget,
    /// A required config field is absent or not of the expected shape.
    MissingField(&'static str),
    /// A config field is present but of the wrong type or format.
    InvalidField(&'static str),
    /// A config requests a feature not supported by this connect slice
    /// (plaintext TLS on TLS-mandatory protocols — trojan/anytls/
    /// hysteria2/tuic; VLESS/VMess plaintext — легален с AUD-T3A-09
    /// (CONFIGURATION дефолт `false`), поверхность Q12 — все TCP-
    /// сети узла; xhttp-plaintext — TLS-only сессия, под-срез
    /// Q12-b; non-TCP transport, Vision flow, REALITY, VMess
    /// `packet-encoding`/`reality-opts`, Trojan add-on blocks). Fail-closed.
    Unsupported(&'static str),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUuid => f.write_str("node uuid is not a canonical UUID"),
            Self::Resolve(kind) => write!(f, "node server address resolution failed: {kind:?}"),
            Self::Transport(err) => write!(f, "transport failed: {err}"),
            Self::Protocol(err) => write!(f, "protocol failed: {err}"),
            Self::Tls(err) => write!(f, "tls handshake failed: {err}"),
            Self::Vmess(err) => write!(f, "vmess failed: {err}"),
            Self::Trojan(err) => write!(f, "trojan failed: {err}"),
            Self::Socks5(err) => write!(f, "socks5 failed: {err}"),
            Self::HttpProxy(err) => write!(f, "http proxy failed: {err}"),
            Self::Shadowsocks2022(err) => write!(f, "shadowsocks 2022 failed: {err}"),
            Self::Shadowsocks(err) => write!(f, "shadowsocks failed: {err}"),
            Self::Hysteria2(err) => write!(f, "hysteria2 failed: {err}"),
            Self::Tuic(err) => write!(f, "tuic failed: {err}"),
            Self::Anytls(err) => write!(f, "anytls failed: {err}"),
            Self::XHttp(err) => write!(f, "xhttp failed: {err}"),
            Self::Reality(err) => write!(f, "reality failed: {err}"),
            Self::Websocket(err) => write!(f, "websocket transport failed: {err}"),
            Self::Gun(err) => write!(f, "gun transport failed: {err}"),
            Self::H2(err) => write!(f, "h2 transport failed: {err}"),
            Self::Kcp(err) => write!(f, "kcp transport failed: {err}"),
            Self::Smux(err) => write!(f, "sing-mux wrapper failed: {err}"),
            Self::Xudp(err) => write!(f, "vless xudp session failed: {err}"),
            Self::Encryption(err) => write!(f, "vless encryption failed: {err}"),
            Self::Random => f.write_str("random selection of transport parameters failed (CSPRNG)"),
            Self::HandshakeTimeout => {
                f.write_str("the proxy handshake did not complete within the budget")
            }
            Self::InvalidTarget => f.write_str("target host is not a valid proxy address"),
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
    /// Fail-closed on this slice's scope: only VLESS-over-TCP/TLS is supported
    /// (REALITY now parsed; a non-`tcp` network, a Vision `flow`, or a
    /// missing/false `tls` is rejected as [`ConnectError::Unsupported`] rather
    /// than silently downgraded). Field shapes are re-checked here because this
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

        // Network: `tcp` (default), `xhttp`, `ws`, `http`, `grpc`, `h2` и
        // `mkcp`/`kcp` разбираются; mKCP — носитель **только vmess**
        // (mihomo vless-адаптер kcp-ветку не имеет: тихо падает в TCP —
        // Aeris отклоняет явно, прецедент «отклонять, а не молча
        // ухудшать»); остальное (quic/mekya/…) отклоняется fail-closed
        // (PARITY §8).
        let network = match obj
            .get("network")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("tcp")
        {
            "tcp" => NodeNetwork::Tcp,
            "xhttp" => NodeNetwork::XHttp,
            "ws" => NodeNetwork::Ws,
            "http" => NodeNetwork::Http,
            "grpc" => NodeNetwork::Grpc,
            "h2" => NodeNetwork::H2,
            "mkcp" | "kcp" => {
                return Err(ConnectError::Unsupported(
                    "network (mkcp): carrier is vmess only",
                ));
            }
            _ => return Err(ConnectError::Unsupported("network")),
        };
        // Vision flow: supported on this slice (PROTO-01 stage 5) via
        // aeris-vless Vision framing; anything else fails closed. Vision
        // rides the raw TLS layer in the reference, so xhttp+vision is
        // rejected rather than silently downgraded.
        let mut vision = false;
        if let Some(flow) = obj.get("flow").and_then(serde_json::Value::as_str)
            && !flow.is_empty()
        {
            if flow != aeris_vless::Addons::XRV_FLOW {
                return Err(ConnectError::Unsupported("flow (Vision)"));
            }
            if network == NodeNetwork::XHttp {
                return Err(ConnectError::Unsupported("flow (Vision) over xhttp"));
            }
            vision = true;
        }
        // 12-43 P1: `udp` — строгий bool, двухчастный паттерн
        // (прецедент парсинга trojan.rs/shadowsocks2022.rs; эталон
        // `vless.go:67` → `:500`). Absent/null → false (UDP-
        // способность ноды не заявлена); гейт — в UDP-путях.
        let udp = match obj.get("udp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].udp")),
        };
        // 12-44 P2: UDP-энкодинг-трио (эталон `VlessOption` @
        // vless.go:68-70) + sugar (:476-487 — [`sugar_udp_encoding`]).
        let packet_addr_cfg = match obj.get("packet-addr") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].packet-addr")),
        };
        let xudp_cfg = match obj.get("xudp") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].xudp")),
        };
        let packet_encoding = match obj.get("packet-encoding") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(ConnectError::InvalidField("proxies[].packet-encoding")),
        };
        let (packet_addr, xudp) = sugar_udp_encoding(packet_encoding, packet_addr_cfg, xudp_cfg);
        // A1: единый парсер `reality-opts` (VLESS-прецедент извлечён в
        // [`parse_reality_opts`] — поведение идентично: присутствие
        // блока (включая явный null) — запрос фичи, шейп
        // перепроверяется fail-closed).
        let reality = parse_reality_opts(obj)?;
        // REALITY + ws/http/grpc/h2: mihomo тихо игнорирует reality в WS-/
        // HTTP-ветке (не передаёт `Reality` в TLS-конфиг этой ветки);
        // GUN-/h2-ветки передают его, но рантайм-путь REALITY в Aeris
        // (record-слой) в `dial_transport` не воткнут — Aeris отклоняет
        // такую комбинацию вместо молчаливого отката до открытого TLS
        // (прецедент client-fingerprint: отклонять, а не тихо ухудшать;
        // документированное отклонение от оркл — PARITY среза I/J).
        if reality.is_some()
            && matches!(
                network,
                NodeNetwork::Ws | NodeNetwork::Http | NodeNetwork::Grpc | NodeNetwork::H2
            )
        {
            return Err(ConnectError::Unsupported(
                "reality-opts over ws/http/grpc/h2",
            ));
        }
        // AUD-T3A-09: `tls` — CONFIGURATION (допустим для ВСЕХ
        // протоколов, дефолт `false`): строгий bool; absent/null →
        // `false` (plaintext TCP — паритет mihomo `streamTLSConn` @
        // `vless.go:308-339`: `if v.option.TLS {...}` — иначе сырой
        // конн; `NewVless` НЕ требует ключ — Go-дефолт false).
        // Не-bool → InvalidField (дисциплина строгого парсинга).
        // Гейты security-режимов («%s requires TLS» @
        // `vless.go:558-560`) — ниже (после разбора reality/ech/
        // shadow-tls). Plaintext-диал: [`dial_node_stream`] (AUD-Q12:
        // все TCP-сети узла — апгрейды на сыром конне).
        let tls = match obj.get("tls") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        };
        // 12-49C P5: `encryption` — строка конфигурации VLESS-шифрования
        // (mihomo `vless.go:71`; фабричный `NewClient` при
        // конструировании адаптера). absent/null/`""`/`"none"` → `None`
        // (диал инертен — паритет нулевой формы эталона: `NewClient`
        // терпим к пустому/`none`); непустая строка → предвалидированный
        // инстанс (fail-closed на разборе: эталонный `NewClient` роняет
        // конфиг на мусоре шейпа; Aeris перепроверяет шейп/ключи/пейдинг
        // здесь — defense in depth). Не-строка → InvalidField.
        let encryption = match obj.get("encryption") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => {
                let settings = aeris_vless::encryption::parse_client_encryption(s)
                    .map_err(|_| ConnectError::InvalidField("proxies[].encryption"))?;
                match settings {
                    None => None,
                    Some(settings) => {
                        let instance = aeris_vless::encryption::ClientInstance::new(settings)
                            .map_err(|_| ConnectError::InvalidField("proxies[].encryption"))?;
                        Some(Arc::new(instance))
                    }
                }
            }
            Some(_) => return Err(ConnectError::InvalidField("proxies[].encryption")),
        };

        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // `client-fingerprint`: A1 — единый парсер
        // ([`parse_client_fingerprint`], извлечён из этого места —
        // поведение идентично).
        let fingerprint = parse_client_fingerprint(obj)?;

        // Срез 12-43d P4: `ech-opts` — общий парсер ([`crate::ech`],
        // паритет A4.4/A5/A6/A7-1 — mihomo `vless.go:73`);
        // `shadow-tls-opts` — единый парсер с trojan (паритет A7-3 —
        // mihomo `vless.go:74`). `restls-opts`/`jls-opts` —
        // UNSUPPORTED на разборе (контент-гейт: нулевые строки =
        // инертен — паритет `RestlsOptions.Parse`/`JLSOptions.Parse`;
        // restls — физический блокер D-36 ~500KB форк crypto/tls,
        // jls — форк-ворк-айтем; прецедент anytls `reject_unsupported`).
        // `tlsmirror-opts` — ТОЛЬКО vmess (`vmess.go:76`; у vless-
        // адаптера ключа нет — `vless.go:58-91`).
        let ech = crate::ech::parse_ech(obj)?;
        let shadow_tls = crate::trojan::parse_shadow_tls_opts(obj)?;
        if crate::content_gated(obj, "restls-opts", "proxies[].restls-opts")? {
            return Err(ConnectError::Unsupported("restls-opts"));
        }
        if crate::content_gated(obj, "jls-opts", "proxies[].jls-opts")? {
            return Err(ConnectError::Unsupported("jls-opts"));
        }
        // AUD-T3A-09: security-режимы ТРЕБУЮТ TLS (паритет mihomo
        // `vless.go:558-560`: `securityMode != "" && !option.TLS` →
        // «%s requires TLS»). restls/jls — всегда Unsupported выше
        // (контент-гейт), поэтому в гейт не входят. ECH — НЕ
        // securityMode эталона (без TLS инертен), но Aeris ОТКЛОНЯЕТ
        // вместо тихой инертности (дисциплина client-fingerprint/
        // reality+ws: отклонять, а не тихо ухудшать).
        if reality.is_some() && !tls {
            return Err(ConnectError::Unsupported("reality-opts requires tls"));
        }
        if shadow_tls.is_some() && !tls {
            return Err(ConnectError::Unsupported("shadow-tls-opts requires tls"));
        }
        if ech.is_some() && !tls {
            return Err(ConnectError::Unsupported("ech-opts requires tls"));
        }
        // AUD-T3A-09 + документированный разрыв
        // ([`crate`] тест `tls_encryption_interop` — модуль-док):
        // plaintext + VLESS Encryption — ОТДЕЛЬНАЯ комбинация
        // owner-decision; она остаётся ОТКЛОНЁННОЙ (fail-closed).
        // До фикса T3A-09 отклонение было неявным (гейт `tls`);
        // теперь, когда plaintext легален (CONFIGURATION дефолт
        // `false`), гейт ЯВНЫЙ — поведение комбинации НЕ изменилось.
        if encryption.is_some() && !tls {
            return Err(ConnectError::Unsupported("encryption requires tls"));
        }
        // Взаимоисключения securityModes (паритет mihomo
        // vless.go:538-553: ShadowTLS/REALITY >1 → ошибка; restls/
        // jls уже fail-closed выше). ECH+REALITY:
        // [`aeris_reality::RealityConfig`] ECH-поверхности не имеет —
        // Aeris отклоняет (СТРОЖЕ mihomo — честная фиксация D-36;
        // прецедент trojan A1).
        if reality.is_some() && shadow_tls.is_some() {
            return Err(ConnectError::Unsupported(
                "reality-opts with shadow-tls-opts (vless)",
            ));
        }
        if reality.is_some() && ech.is_some() {
            return Err(ConnectError::Unsupported(
                "reality-opts with ech-opts (vless)",
            ));
        }
        // Срез 12-43d P3: TLS-trust поля верхнего уровня (паритет
        // `GetTLSConfig`; шейп/загрузка пары — на разборе, как у
        // референса). `fingerprint` (пин) НЕ конфликтует с
        // `client-fingerprint` ([`Self::fingerprint`] — uTLS-профиль
        // REALITY): разные YAML-ключи.
        let trust = crate::tls_trust::TrustFields::parse(obj)?;

        // Transport option blocks (P2 срез H + I + J + K): разбираются
        // fail-closed независимо от `network` — при несоответствующем
        // транспорте блок инертен (семантика mihomo: поле структуры
        // используется только своей веткой dispatch).
        let ws_opts = parse_ws_opts(obj)?;
        let http_opts = parse_http_opts(obj)?;
        let grpc_opts = parse_grpc_opts(obj)?;
        let h2_opts = parse_h2_opts(obj)?;
        let mkcp_opts = parse_mkcp_opts(obj)?;
        let xhttp_opts = parse_xhttp_opts(obj)?;
        // Паритет-фоллоу-аут 2а: `download-settings` — семантический
        // слой разбора ([`xhttp_download`]); инертность — та же, что у
        // `xhttp_opts` (блок консумируется только XHttp-ветвью).
        let xhttp_download = xhttp_download::parse_download_settings(obj)?;
        // Паритет-фоллоу-аут 4а: корневой `reuse-settings` — настройки
        // пула ног ([`xhttp_pool`]); инертность — та же дисциплина
        // (блок консумируется XHttp-ветвью; пул строит вызывающая
        // сторона — [`crate::xhttp_pool_for_node`]).
        let xhttp_reuse = xhttp_pool::parse_xmux_block(
            obj.get("xhttp-opts")
                .and_then(|v| v.as_object())
                .and_then(|m| m.get("reuse-settings")),
            "proxies[].xhttp-opts.reuse-settings",
        )?
        .map(Box::new);
        let alpn = optional_str_array(obj, "alpn", "proxies[].alpn")?;
        // C7 12-40c: нодный BasicOption (пять ключей диал-опций — слабые
        // формы эталона; матрица консумпции — [`basic_dial`]).
        let dial = basic_dial::DialOptions::from_proxy(obj)?;
        // C8 12-41d: нодный `smux`-блок (обёртка мультиплексора —
        // матрица консумпции в доке [`smux`]).
        let smux = smux::SmuxOptions::from_proxy(obj)?;

        Ok(NodeSpec {
            uuid: uuid.to_owned(),
            server: server.to_owned(),
            port,
            tls,
            server_name,
            reality,
            network,
            vision,
            encryption,
            udp,
            xudp,
            packet_addr,
            fingerprint,
            ws_opts,
            http_opts,
            grpc_opts,
            h2_opts,
            mkcp_opts,
            xhttp_opts,
            xhttp_download,
            xhttp_reuse,
            alpn,
            dial,
            smux,
            ech,
            shadow_tls,
            trust,
            target,
        })
    }

    /// Активны ли TLS-переопределения узла (срез 12-43d P3/P4 —
    /// публичный гейт для вызывающей стороны: НЕактивный набор =
    /// общий TLS-конфиг вызывающей стороны — нулевое изменение
    /// поведения; активный — пер-нода конфиг [`vless_client_tls`]).
    /// REALITY-композиция `ClientConfig` НЕ принимает — на ней поля
    /// НЕ распространяются (прецедент C6; граница — доки полей).
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.ech.is_some() || self.shadow_tls.is_some() || self.trust.is_active()
    }
}

impl std::error::Error for ConnectError {}

/// Parse a canonical UUID string into the 16-byte VLESS account id.
fn parse_account_id(uuid: &str) -> Result<[u8; 16], ConnectError> {
    let parsed = uuid::Uuid::parse_str(uuid).map_err(|_| ConnectError::InvalidUuid)?;
    Ok(*parsed.as_bytes())
}

/// Шов резолва нод-эндпоинтов (M-15б-2б — паритет
/// `ProxyServerHostResolver` @ executor.go:290-294 + resolver.go:614-622):
/// замыкание вызывающей стороны (адаптер `PolicyProxyResolver`
/// aeris-core — прецедент «TLS/транспорт — вызывающая сторона»).
/// Возвращает ПОЛНЫЙ список адресов хоста (предпочтение семейства
/// `IpVersion::select` применяет вызывающая сторона — паритет
/// `LookupIP*WithResolver`: фильтрация семьи после lookup);
/// БЛОКИРУЮЩИЙ — вызов идёт через `spawn_blocking` (дом-граница
/// прецедент ECH/bootstrap A4.4). `None` — системный путь (форма
/// прежняя: DNS выключен / шов не поставлен).
pub type NodeResolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Resolve the node server host to all its [`SocketAddr`]s, in resolver
/// order, filtered/reordered by the node IP-version preference (C7
/// 12-40c — parity `component/dialer`: `WithOnlySingleStack` constrains
/// the family, `WithPreferIPv4/6` reorders the race; see
/// [`basic_dial::IpVersion::select`]).
///
/// Dual-stack hosts (e.g. `localhost` → `::1` + `127.0.0.1`) legitimately
/// return several addresses; the connect path tries them in order until one
/// transport connects (Happy-Eye-Balls style), so a single refused family does
/// not fail the node. Fails closed when resolution errors, yields none, or
/// the family filter empties the list (the reference `ErrorNoIpAddress`
/// shape — `dialer.go:226-227`).
async fn resolve_server(
    host: &str,
    port: u16,
    prefer: basic_dial::IpVersion,
) -> Result<Vec<SocketAddr>, ConnectError> {
    resolve_server_with(host, port, prefer, None).await
}

/// Резолв с швом (M-15б-2б): литерал → short-circuit; шов — список
/// адресов через `spawn_blocking` (паритет `ProxyServerHostResolver` —
/// замыкание вызывающей стороны); иначе — системный `lookup_host`.
/// Предпочтение семейства (`prefer.select`) — НАД всеми ветвями
/// (паритет `LookupIP*WithResolver`: фильтрация семьи после lookup).
async fn resolve_server_with(
    host: &str,
    port: u16,
    prefer: basic_dial::IpVersion,
    seam: Option<&NodeResolver>,
) -> Result<Vec<SocketAddr>, ConnectError> {
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some(resolver) = seam {
        let resolver = Arc::clone(resolver);
        let host = host.to_owned();
        let resolved = tokio::task::spawn_blocking(move || resolver(&host, port))
            .await
            .map_err(|_| ConnectError::Resolve(std::io::ErrorKind::Other))?
            .map_err(|err| ConnectError::Resolve(err.kind()))?;
        if resolved.is_empty() {
            return Err(ConnectError::Resolve(std::io::ErrorKind::NotFound));
        }
        resolved
    } else {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| ConnectError::Resolve(err.kind()))?
            .collect();
        if resolved.is_empty() {
            return Err(ConnectError::Resolve(std::io::ErrorKind::NotFound));
        }
        resolved
    };
    let selected = prefer.select(addrs);
    if selected.is_empty() {
        return Err(ConnectError::Resolve(std::io::ErrorKind::NotFound));
    }
    Ok(selected)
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
fn server_name_for(
    server: &str,
    override_name: Option<&str>,
) -> Result<ServerName<'static>, ConnectError> {
    let name = override_name.unwrap_or(server);
    ServerName::try_from(name.to_owned()).map_err(|_| ConnectError::InvalidTarget)
}

/// [`server_name_for`] for a [`NodeSpec`].
fn server_name(spec: &NodeSpec) -> Result<ServerName<'static>, ConnectError> {
    server_name_for(&spec.server, spec.server_name.as_deref())
}

/// Whether an add-on block counts as "enabled" (a feature request). Empty
/// objects and explicitly-disabled blocks (`enabled: false` — the Mihomo
/// gate for `ss-opts`) are inert; anything with content, or a non-bool
/// `enabled`, fails closed (defence in depth over the aeris-config shape
/// check). Shared by the dispatch slices that reject add-on blocks they
/// cannot serve (trojan/anytls precedent).
pub(crate) fn addon_enabled(value: &serde_json::Value) -> bool {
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

/// Gate for an add-on block keyed by an explicit `enable` bool (Mihomo
/// `ECHOptions` / `Hysteria2RealmOption` @ `af0c8cd6`: the block is active
/// ONLY when `enable: true`; `enable: false` / absent = inert — the
/// content fields are ignored by Mihomo when disabled). A non-bool
/// `enable` or a non-object block fails closed.
pub(crate) fn enable_gated(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Object(map)) => match map.get("enable") {
            None | Some(serde_json::Value::Null) => Ok(false),
            Some(serde_json::Value::Bool(b)) => Ok(*b),
            Some(_) => Err(ConnectError::InvalidField(path)),
        },
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Gate for a content-keyed add-on block (Mihomo `ShadowTLSOptions` /
/// `RestlsOptions` / `JLSOptions` @ `af0c8cd6`: NO `enable` key — the
/// block is active when ANY field holds a non-empty string or a non-zero
/// integer; empty strings / zero ints / absent = inert, matching the
/// Mihomo `Parse()` zero-value gates). Non-string/non-number/non-object
/// content fails closed.
pub(crate) fn content_gated(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Object(map)) => {
            for value in map.values() {
                match value {
                    serde_json::Value::Null => {}
                    serde_json::Value::String(s) if s.is_empty() => {}
                    serde_json::Value::String(_) => return Ok(true),
                    serde_json::Value::Number(n) => match n.as_i64() {
                        Some(0) => {}
                        Some(_) => return Ok(true),
                        None => return Err(ConnectError::InvalidField(path)),
                    },
                    _ => return Err(ConnectError::InvalidField(path)),
                }
            }
            Ok(false)
        }
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional non-empty string field: absent/null/`""` → `None`; non-string
/// → [`ConnectError::InvalidField`] at `path` (defence in depth over the
/// aeris-config shape check). Shared by the dispatch specs (`sni`, `ip`).
pub(crate) fn optional_nonempty_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<String>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Optional string-array field (Mihomo `alpn: []string`): absent/null →
/// `None` (the caller-side/crate default applies); an array of strings →
/// `Some(vec)` (an EMPTY array is a present, meaningful value — Mihomo
/// yaml decode keeps `alpn: []` distinct from absent); any other shape →
/// [`ConnectError::InvalidField`] at `path`.
pub(crate) fn optional_str_array(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<Vec<String>>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or(ConnectError::InvalidField(path))
            })
            .collect::<Result<Vec<String>, ConnectError>>()
            .map(Some),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

// ---------------------------------------------------------------------------
// Transport option parsing + resolution (P2 срез H)
// ---------------------------------------------------------------------------

/// Байт допустимого имени поля заголовка / метода (RFC 9110 `tchar`:
/// DIGIT / ALPHA / `!#$%&'*+-.^_`|~`) — паритет с Go `validHeaderFieldByte`
/// (`net/textproto`); тот же набор, что в `aeris-websocket/src/handshake.rs`
/// (общий оркл: `textproto.CanonicalMIMEHeaderKey`).
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Есть ли управляющие байты (CR/LF/прочий control) — защита от инъекций в
/// строку запроса / заголовки. Строже Go: Go санитизирует молча
/// (newline→space), Aeris отклоняет (задокументированное отклонение).
fn contains_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| b.is_ascii_control())
}

/// MIME-канониклизация ключа заголовка (семантика Go
/// `CanonicalMIMEHeaderKey`: первая буква и буквы после `-` — в верхний
/// регистр, остальные — в нижний; ключ из tchar-набора).
///
/// Строже Go (fail-closed): ключ с байтами вне набора токена (пробел, `:`,
/// управляющие, не-ASCII) отклоняется — Go оставляет такой ключ как есть, а
/// `writeSubset` молча его теряет; Aeris отклоняет явной ошибкой конфига.
pub(crate) fn canonical_header_key(key: &str, path: &'static str) -> Result<String, ConnectError> {
    if key.is_empty() || !key.bytes().all(is_token_char) {
        return Err(ConnectError::InvalidField(path));
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = true;
    for b in key.bytes() {
        let c = if upper {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        out.push(c as char);
        upper = b == b'-';
    }
    Ok(out)
}

/// Заголовки, управляемые самим транспортом (Go `reqWriteExcludeHeader`:
/// `Request.Write` обрабатывает их отдельными слотами): `Host` (отдельный
/// слот — хост запроса), `User-Agent` (отдельный слот — дефолт/переопределение/
/// опускание), transfer-ключи (исключены из `writeSubset`). Проверяется по
/// уже каноникализованному ключу.
fn is_controlled_http_header(canonical: &str) -> bool {
    matches!(
        canonical,
        "Host" | "User-Agent" | "Content-Length" | "Transfer-Encoding" | "Trailer"
    )
}

/// Случайный индекс `0..len` (CSPRNG aws-lc-rs — D-30). Смещение остатка от
/// деления 2^64 пренебрежимо для списков размера конфигурации (документировано).
fn random_index(len: usize) -> Result<usize, ConnectError> {
    debug_assert!(len > 0);
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| ConnectError::Random)?;
    Ok(u64::from_le_bytes(bytes) as usize % len)
}

/// Метод запроса: набор токена (RFC 9110) — управляющие и пробелы
/// отклоняются (Go метод не валидирует — Aeris строгее, fail-closed).
fn validate_method(method: &str, path: &'static str) -> Result<(), ConnectError> {
    if method.is_empty() || !method.bytes().all(is_token_char) {
        return Err(ConnectError::InvalidField(path));
    }
    Ok(())
}

/// Request-target (путь): обязан начинаться с `/`, без управляющих и пробелов
/// (пробел ломает разбор start-line сервером; Go молча экранирует путь —
/// Aeris требует wire-чистый target). `?` отправляется как есть (готовый
/// request-target; паритет с WS-транспортом).
fn validate_request_target(path: &str, p: &'static str) -> Result<(), ConnectError> {
    if !path.starts_with('/') || contains_control(path.as_bytes()) || path.contains(' ') {
        return Err(ConnectError::InvalidField(p));
    }
    Ok(())
}

/// Значение заголовка `Host`: без управляющих байтов и пробелов (паритет с
/// WS-хендшейком; Go обнуляет невалидный Host — Aeris отклоняет).
fn validate_host_header(host: &str, p: &'static str) -> Result<(), ConnectError> {
    if contains_control(host.as_bytes()) || host.contains(' ') {
        return Err(ConnectError::InvalidField(p));
    }
    Ok(())
}

/// Значение заголовка: управляющие байты отклоняются (защита от инъекции в
/// заголовочную строку; Go санитизирует newline→space + `TrimString` — Aeris
/// отклоняет, строгее и задокументировано).
pub(crate) fn validate_header_value(value: &str, p: &'static str) -> Result<(), ConnectError> {
    if contains_control(value.as_bytes()) {
        return Err(ConnectError::InvalidField(p));
    }
    Ok(())
}

/// Строгий bool в блоке опций: отсутствующий/null → `false`.
fn opt_bool(
    opts: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match opts.get(key) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Неотрицательное целое, вкладывающееся в `u32`, в блоке опций:
/// отсутствующий/null → `0`. mihomo-поле — Go `int` (знаковое); отрицательное
/// значение и переполнение `u32` отклоняются (Aeris строгее референса:
/// отрицательный GUN-параметр смысла не имеет — прецедент `max-early-data`).
fn opt_u32_at(
    opts: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<u32, ConnectError> {
    match opts.get(key) {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(v) => {
            let n = v.as_i64().ok_or(ConnectError::InvalidField(path))?;
            if n < 0 {
                return Err(ConnectError::InvalidField(path));
            }
            u32::try_from(n).map_err(|_| ConnectError::InvalidField(path))
        }
    }
}

/// Разбор `ws-opts` (отсутствующий/null → `None`). Fail-closed (см.
/// [`WsOpts`]: неизвестные ключи, типы, tchar-ключи, дубликаты после
/// канониклизации, управляющие в значениях, отрицательный `max-early-data`).
pub(crate) fn parse_ws_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<WsOpts>, ConnectError> {
    const PREFIX: &str = "proxies[].ws-opts";
    let value = match obj.get("ws-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    // Неизвестные ключи отклоняются (прецедент aeris-config: отклонять, а
    // не молча игнорировать).
    for key in opts.keys() {
        let known = matches!(
            key.as_str(),
            "path"
                | "headers"
                | "max-early-data"
                | "early-data-header-name"
                | "v2ray-http-upgrade"
                | "v2ray-http-upgrade-fast-open"
        );
        if !known {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    let path = match opts.get("path") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].ws-opts.path")),
    };
    // headers: map[string]string. Дедуп канонических ключей: два сырых
    // ключа с одной канонической формой — конфликт конфигурации (в Go
    // недетерминирован из-за порядка map, Aeris отклоняет).
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(headers_value) = opts.get("headers").filter(|v| !v.is_null()) {
        let map = headers_value
            .as_object()
            .ok_or(ConnectError::InvalidField("proxies[].ws-opts.headers"))?;
        let mut seen: Vec<String> = Vec::with_capacity(map.len());
        for (key, value) in map {
            let canonical = canonical_header_key(key, "proxies[].ws-opts.headers")?;
            if seen.contains(&canonical) {
                return Err(ConnectError::InvalidField("proxies[].ws-opts.headers"));
            }
            seen.push(canonical);
            let value = value
                .as_str()
                .ok_or(ConnectError::InvalidField("proxies[].ws-opts.headers"))?;
            validate_header_value(value, "proxies[].ws-opts.headers")?;
            headers.push((key.clone(), value.to_owned()));
        }
    }
    // max-early-data: неотрицательное целое (Go `int`; отрицательное mihomo
    // трактует как 0 — Aeris отклоняет, строгее).
    let max_early_data = match opts.get("max-early-data") {
        None | Some(serde_json::Value::Null) => 0,
        Some(v) => {
            let n = v.as_i64().ok_or(ConnectError::InvalidField(
                "proxies[].ws-opts.max-early-data",
            ))?;
            if n < 0 {
                return Err(ConnectError::InvalidField(
                    "proxies[].ws-opts.max-early-data",
                ));
            }
            usize::try_from(n)
                .map_err(|_| ConnectError::InvalidField("proxies[].ws-opts.max-early-data"))?
        }
    };
    let early_data_header_name = optional_nonempty_str(
        opts,
        "early-data-header-name",
        "proxies[].ws-opts.early-data-header-name",
    )?;
    Ok(Some(WsOpts {
        path,
        headers,
        max_early_data,
        early_data_header_name,
        v2ray_http_upgrade: opt_bool(
            opts,
            "v2ray-http-upgrade",
            "proxies[].ws-opts.v2ray-http-upgrade",
        )?,
        v2ray_http_upgrade_fast_open: opt_bool(
            opts,
            "v2ray-http-upgrade-fast-open",
            "proxies[].ws-opts.v2ray-http-upgrade-fast-open",
        )?,
    }))
}

/// Разбор `http-opts` (отсутствующий/null → `None`). Fail-closed (см.
/// [`HttpOpts`]).
pub(crate) fn parse_http_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<HttpOpts>, ConnectError> {
    const PREFIX: &str = "proxies[].http-opts";
    let value = match obj.get("http-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    for key in opts.keys() {
        if !matches!(key.as_str(), "method" | "path" | "headers") {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    let method = match opts.get("method") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => return Err(ConnectError::InvalidField("proxies[].http-opts.method")),
    };
    if !method.is_empty() {
        validate_method(&method, "proxies[].http-opts.method")?;
    }
    // path: последовательность непустых строк, каждая начинается с `/`.
    let mut path = Vec::new();
    if let Some(path_value) = opts.get("path").filter(|v| !v.is_null()) {
        let items = path_value
            .as_array()
            .ok_or(ConnectError::InvalidField("proxies[].http-opts.path"))?;
        for item in items {
            let s = item
                .as_str()
                .ok_or(ConnectError::InvalidField("proxies[].http-opts.path"))?;
            validate_request_target(s, "proxies[].http-opts.path")?;
            path.push(s.to_owned());
        }
    }
    // headers: map[string][]string; дедуп канонических ключей (см. parse_ws_opts).
    let mut headers: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(headers_value) = opts.get("headers").filter(|v| !v.is_null()) {
        let map = headers_value
            .as_object()
            .ok_or(ConnectError::InvalidField("proxies[].http-opts.headers"))?;
        let mut seen: Vec<String> = Vec::with_capacity(map.len());
        for (key, value) in map {
            let canonical = canonical_header_key(key, "proxies[].http-opts.headers")?;
            if seen.contains(&canonical) {
                return Err(ConnectError::InvalidField("proxies[].http-opts.headers"));
            }
            seen.push(canonical);
            let items = value
                .as_array()
                .ok_or(ConnectError::InvalidField("proxies[].http-opts.headers"))?;
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or(ConnectError::InvalidField("proxies[].http-opts.headers"))?;
                validate_header_value(s, "proxies[].http-opts.headers")?;
                values.push(s.to_owned());
            }
            headers.push((key.clone(), values));
        }
    }
    Ok(Some(HttpOpts {
        method,
        path,
        headers,
    }))
}

/// Разбор `grpc-opts` (отсутствующий/null → `None`). Fail-closed (см.
/// [`GrpcOpts`]): неизвестные ключи, неверные типы, отрицательные целочисленные
/// поля и переполнение `u32` (Aeris строгее mihomo-`int` — см. [`opt_u32_at`]).
pub(crate) fn parse_grpc_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<GrpcOpts>, ConnectError> {
    const PREFIX: &str = "proxies[].grpc-opts";
    let value = match obj.get("grpc-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    // Неизвестные ключи отклоняются (прецедент aeris-config: отклонять, а
    // не молча игнорировать).
    for key in opts.keys() {
        let known = matches!(
            key.as_str(),
            "grpc-service-name"
                | "grpc-user-agent"
                | "ping-interval"
                | "max-connections"
                | "min-streams"
                | "max-streams"
        );
        if !known {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    let service_name = match opts.get("grpc-service-name") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].grpc-opts.grpc-service-name",
            ));
        }
    };
    let user_agent = match opts.get("grpc-user-agent") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].grpc-opts.grpc-user-agent",
            ));
        }
    };
    Ok(Some(GrpcOpts {
        service_name,
        user_agent,
        ping_interval: opt_u32_at(opts, "ping-interval", "proxies[].grpc-opts.ping-interval")?,
        max_connections: opt_u32_at(
            opts,
            "max-connections",
            "proxies[].grpc-opts.max-connections",
        )?,
        min_streams: opt_u32_at(opts, "min-streams", "proxies[].grpc-opts.min-streams")?,
        max_streams: opt_u32_at(opts, "max-streams", "proxies[].grpc-opts.max-streams")?,
    }))
}

/// Разбор `h2-opts` (отсутствующий/null → `None`). Fail-closed (см.
/// [`H2Opts`]): неизвестные ключи, неверные типы, пустые записи `host`,
/// невалидный `path` (Aeris строгее mihomo: оркл падает в рантайме на
/// невалидном `:authority`/`:path` — `PunycodeHostPort`/`validPseudoPath`
/// в форке net/http; Aeris отклоняет на разборе — прецедент
/// `http-opts.path`).
pub(crate) fn parse_h2_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<H2Opts>, ConnectError> {
    const PREFIX: &str = "proxies[].h2-opts";
    let value = match obj.get("h2-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    // Неизвестные ключи отклоняются (прецедент aeris-config: отклонять, а
    // не молча игнорировать).
    for key in opts.keys() {
        if !matches!(key.as_str(), "host" | "path") {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    // host: последовательность непустых строк (оркл: случайный выбор на
    // стрим; пустая запись → невалидный :authority → рантайм-отказ оркл —
    // Aeris отклоняет на разборе). Пустой СПИСОК допустим (кривая
    // mihomo `Default()`: заполняется `www.example.com` — см.
    // [`h2_config_vless_vmess`]).
    let mut hosts = Vec::new();
    if let Some(host_value) = opts.get("host").filter(|v| !v.is_null()) {
        let items = host_value
            .as_array()
            .ok_or(ConnectError::InvalidField("proxies[].h2-opts.host"))?;
        for item in items {
            let s = item
                .as_str()
                .ok_or(ConnectError::InvalidField("proxies[].h2-opts.host"))?;
            if s.is_empty() {
                return Err(ConnectError::InvalidField("proxies[].h2-opts.host"));
            }
            validate_host_header(s, "proxies[].h2-opts.host")?;
            hosts.push(s.to_owned());
        }
    }
    // path: строка; пустая → `/` (оркл: Go URL.RequestURI()). Непустая —
    // wire-чистый request-target (прецедент http-opts.path).
    let path = match opts.get("path") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => {
            if !s.is_empty() {
                validate_request_target(s, "proxies[].h2-opts.path")?;
            }
            s.clone()
        }
        Some(_) => return Err(ConnectError::InvalidField("proxies[].h2-opts.path")),
    };
    Ok(Some(H2Opts { hosts, path }))
}

/// Разбор `mkcp-opts` блока (Mihomo `MKCPOptions` @ `af0c8cd6`; носитель —
/// только vmess, но блок парсится fail-closed независимо от `network` —
/// инертен при другом транспорте, семантика mihomo).
///
/// Ключи (оркл YAML-теги): `mtu`, `tti`, `uplink-capacity`,
/// `downlink-capacity` (uint32), `congestion` (bool), `write-buffer`,
/// `read-buffer` (uint32), `seed`, `header` (string). Неизвестные ключи
/// отклоняются (прецедент aeris-config); `null`-значения эквивалентны
/// отсутствию (оркл-дефолты); диапазоны инвариантов оркл валидируются
/// [`MkcpOpts::to_config`] (`MkcpConfig::validate`) — конфиг, ломающий
/// оркл-семантику (tti > 1000, mtu < 21, буферы < mtu), отклоняется на
/// разборе.
pub(crate) fn parse_mkcp_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<MkcpOpts>, ConnectError> {
    const PREFIX: &str = "proxies[].mkcp-opts";
    let value = match obj.get("mkcp-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    // Неизвестные ключи отклоняются (прецедент aeris-config: отклонять, а
    // не молча игнорировать).
    for key in opts.keys() {
        if !matches!(
            key.as_str(),
            "mtu"
                | "tti"
                | "uplink-capacity"
                | "downlink-capacity"
                | "congestion"
                | "write-buffer"
                | "read-buffer"
                | "seed"
                | "header"
        ) {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    // Числовые поля: строгий uint32 (отрицательные/дробные → отказ);
    // `null`/отсутствие → 0 = оркл-дефолт.
    let uint32_field = |key: &str| -> Result<u32, ConnectError> {
        match opts.get(key) {
            None | Some(serde_json::Value::Null) => Ok(0),
            Some(v) => {
                let n = v.as_u64().ok_or(ConnectError::InvalidField(PREFIX))?;
                u32::try_from(n).map_err(|_| ConnectError::InvalidField(PREFIX))
            }
        }
    };
    let mtu = uint32_field("mtu")?;
    let tti = uint32_field("tti")?;
    let uplink_capacity = uint32_field("uplink-capacity")?;
    let downlink_capacity = uint32_field("downlink-capacity")?;
    let write_buffer = uint32_field("write-buffer")?;
    let read_buffer = uint32_field("read-buffer")?;
    // congestion: строгий bool (оркл `bool`); `null`/отсутствие → false.
    let congestion = match opts.get("congestion") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => return Err(ConnectError::InvalidField(PREFIX)),
    };
    // seed/header: строки; `null`/отсутствие → "" (оркл-дефолты:
    // simpleAuth / noop-заголовок). seed — секрет: в диагностику не
    // выводим, только путь поля.
    let string_field = |key: &str| -> Result<String, ConnectError> {
        match opts.get(key) {
            None | Some(serde_json::Value::Null) => Ok(String::new()),
            Some(serde_json::Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(ConnectError::InvalidField(PREFIX)),
        }
    };
    let seed = string_field("seed")?;
    let header = string_field("header")?;
    let parsed = MkcpOpts {
        mtu,
        tti,
        uplink_capacity,
        downlink_capacity,
        congestion,
        write_buffer,
        read_buffer,
        seed,
        header,
    };
    // Fail-closed валидация инвариантов оркл на разборе (не на dial-пути).
    parsed.to_config()?;
    Ok(Some(parsed))
}

/// Разбор `xhttp-opts` (отсутствующий/null → `None`). Fail-closed (см.
/// [`NodeSpec::xhttp_opts`]): шейп-гейт `aeris-config::check_xhttp_opts`
/// отрабатывает раньше на загрузке; парсер — defense in depth (прецедент
/// `parse_ws_opts`: неизвестные ключи ОТКЛОНЯЮТСЯ, типы строгие).
/// Enum-валидация режима/placement'ов — в рантайме
/// (`XHttpSettings::try_new` на диале — «schema validation is not
/// runtime support», док `aeris-xhttp`).
pub(crate) fn parse_xhttp_opts(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<Box<aeris_xhttp::XHttpOptions>>, ConnectError> {
    const PREFIX: &str = "proxies[].xhttp-opts";
    // Плоские строковые поля схемы (зеркало `aeris-config`
    // `XHTTP_STRING_FIELDS` + `mode` — строка без рантайм-enum-гейта).
    const STRING_FIELDS: [&str; 20] = [
        "mode",
        "path",
        "host",
        "x-padding-bytes",
        "x-padding-key",
        "x-padding-header",
        "x-padding-placement",
        "x-padding-method",
        "uplink-http-method",
        "session-placement",
        "session-key",
        "session-table",
        "session-length",
        "seq-placement",
        "seq-key",
        "uplink-data-placement",
        "uplink-data-key",
        "uplink-chunk-size",
        "sc-max-each-post-bytes",
        "sc-min-posts-interval-ms",
    ];
    let value = match obj.get("xhttp-opts") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let opts = value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;
    // Неизвестные ключи отклоняются (прецедент aeris-config: отклонять, а
    // не молча игнорировать); блоки-фичи: `reuse-settings` — разобран
    // семантическим слоем ([`crate::xhttp_pool::parse_xmux_block`] —
    // паритет-фоллоу-аут 4а, вызов из `from_proxy_json`; здесь ключ
    // известён), `download-settings` — разобран
    // [`crate::xhttp_download::parse_download_settings`] (паритет-
    // фоллоу-аут 2а), здесь — известен (нулевая форма терпима).
    for key in opts.keys() {
        let name = key.as_str();
        if name == "reuse-settings" {
            // Явный null = НЕ задан (D-66 п.1 — шейп-гейт aeris-config
            // фильтрует null: нулевая форма терпима).
            continue;
        }
        if name == "download-settings" {
            continue;
        }
        let known = STRING_FIELDS.contains(&name)
            || matches!(
                name,
                "headers"
                    | "no-grpc-header"
                    | "x-padding-obfs-mode"
                    | "max-receive-buffer-per-stream"
            );
        if !known {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }
    // Строки: `null`/отсутствие → "" (оркл-дефолты; нормализация пути —
    // `XHttpSettings::try_new`).
    let string_field = |key: &str| -> Result<String, ConnectError> {
        match opts.get(key) {
            None | Some(serde_json::Value::Null) => Ok(String::new()),
            Some(serde_json::Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(ConnectError::InvalidField(PREFIX)),
        }
    };
    // headers: map[string]string; дедуп канонических ключей + валидация
    // значений (зеркало `parse_ws_opts` — те же хелперы).
    let mut headers = std::collections::BTreeMap::new();
    if let Some(headers_value) = opts.get("headers").filter(|v| !v.is_null()) {
        let map = headers_value
            .as_object()
            .ok_or(ConnectError::InvalidField("proxies[].xhttp-opts.headers"))?;
        let mut seen: Vec<String> = Vec::with_capacity(map.len());
        for (key, value) in map {
            let canonical = canonical_header_key(key, "proxies[].xhttp-opts.headers")?;
            if seen.contains(&canonical) {
                return Err(ConnectError::InvalidField("proxies[].xhttp-opts.headers"));
            }
            seen.push(canonical);
            let value = value
                .as_str()
                .ok_or(ConnectError::InvalidField("proxies[].xhttp-opts.headers"))?;
            validate_header_value(value, "proxies[].xhttp-opts.headers")?;
            headers.insert(key.clone(), value.to_owned());
        }
    }
    // Целое: `max-receive-buffer-per-stream` (Go `int` — отрицательные
    // проходят шейп-гейта; рантайм-гейт диапазона 0…2147483647 —
    // `XHttpSettings::try_new`, AUD-T3B-06: гейт реализован).
    let max_receive_buffer_per_stream = match opts.get("max-receive-buffer-per-stream") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(v.as_i64().ok_or(ConnectError::InvalidField(
            "proxies[].xhttp-opts.max-receive-buffer-per-stream",
        ))?),
    };
    Ok(Some(Box::new(aeris_xhttp::XHttpOptions {
        mode: string_field("mode")?,
        path: string_field("path")?,
        host: string_field("host")?,
        headers,
        x_padding_bytes: string_field("x-padding-bytes")?,
        x_padding_obfs_mode: opt_bool(
            opts,
            "x-padding-obfs-mode",
            "proxies[].xhttp-opts.x-padding-obfs-mode",
        )?,
        x_padding_key: string_field("x-padding-key")?,
        x_padding_header: string_field("x-padding-header")?,
        x_padding_placement: string_field("x-padding-placement")?,
        x_padding_method: string_field("x-padding-method")?,
        uplink_http_method: string_field("uplink-http-method")?,
        session_placement: string_field("session-placement")?,
        session_key: string_field("session-key")?,
        session_table: string_field("session-table")?,
        session_length: string_field("session-length")?,
        seq_placement: string_field("seq-placement")?,
        seq_key: string_field("seq-key")?,
        uplink_data_placement: string_field("uplink-data-placement")?,
        uplink_data_key: string_field("uplink-data-key")?,
        uplink_chunk_size: string_field("uplink-chunk-size")?,
        sc_max_each_post_bytes: string_field("sc-max-each-post-bytes")?,
        sc_min_posts_interval_ms: string_field("sc-min-posts-interval-ms")?,
        no_grpc_header: opt_bool(
            opts,
            "no-grpc-header",
            "proxies[].xhttp-opts.no-grpc-header",
        )?,
        max_receive_buffer_per_stream,
    })))
}

/// Разрешить параметры первого HTTP-запроса на каждое соединение (семантика
/// mihomo `http.go`): случайный выбор пути/значений заголовков, слоты Host/
/// User-Agent, канониклизованный и отсортированный батч. Wire-валидация
/// выполнена на разборе — здесь отказ возможен только от CSPRNG
/// ([`ConnectError::Random`]).
pub(crate) fn resolve_http_params(
    node_host: &str,
    http_opts: &HttpOpts,
) -> Result<ResolvedHttpParams, ConnectError> {
    // Метод: пустой → GET (Go `valueOrDefault`); непустой прошёл валидацию.
    let method = if http_opts.method.is_empty() {
        "GET".to_owned()
    } else {
        http_opts.method.clone()
    };
    // Путь: случайный выбор из списка; пустой список → "/".
    let path = if http_opts.path.is_empty() {
        "/".to_owned()
    } else {
        http_opts.path[random_index(http_opts.path.len())?].clone()
    };
    // Entries: пустые списки инертны (Go `if len(list) > 0`), случайное
    // значение каждого ключа.
    let mut entries: Vec<(String, String)> = Vec::new();
    for (key, values) in &http_opts.headers {
        if !values.is_empty() {
            entries.push((key.clone(), values[random_index(values.len())?].clone()));
        }
    }
    // Host: ЛИТЕРАЛЬНЫЙ ключ "Host" (сырая карта конфига, регистрозависимо —
    // http.go ищет `Headers["Host"]` до канониклизации); присутствующая
    // запись (список был непустым) → её значение; иначе хост узла.
    let host = match entries.iter().find(|(k, _)| k == "Host") {
        Some((_, value)) => {
            validate_host_header(value, "proxies[].http-opts.headers")?;
            value.clone()
        }
        None => node_host.to_owned(),
    };
    // Слот User-Agent: канонический ключ (регистронезависимо — Go
    // канониклизует через Set, ищет канонически); пустое значение → заголовок
    // опущен; отсутствие → дефолт.
    let user_agent = match entries
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        Some((_, value)) if !value.is_empty() => Some(value.clone()),
        Some(_) => None,
        None => Some(plain_http::DEFAULT_USER_AGENT.to_owned()),
    };
    // Батч: controlled-ключи исключены (отдельные слоты / Go exclude),
    // канониклизация + байтовая сортировка (паритет `writeSubset`).
    let mut batch: Vec<(String, String)> = Vec::new();
    for (key, value) in entries {
        let canonical = canonical_header_key(&key, "proxies[].http-opts.headers")?;
        if is_controlled_http_header(&canonical) {
            continue;
        }
        batch.push((canonical, value));
    }
    batch.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ResolvedHttpParams {
        method,
        host,
        path,
        user_agent,
        headers: batch,
    })
}

/// TLS SNI для WebSocket-транспорта (mihomo vless.go/vmess.go @ `af0c8cd6`:
/// `serverName := host; if ServerName != "" → ServerName; else if
/// ws-opts.headers Host != "" → оно`). Пустой servername считается
/// отсутствующим (семантика Go `!= ""`). Для trojan — без fallback на
/// кастомный Host (trojan.go: `ServerName = SNI`; websocket.go откатывается
/// к `wsOpts.Host` = SNI ?? хост узла).
pub(crate) fn ws_tls_sni(
    server: &str,
    servername: Option<&str>,
    ws_opts: Option<&WsOpts>,
) -> String {
    if let Some(name) = servername.filter(|s| !s.is_empty()) {
        return name.to_owned();
    }
    if let Some(ws_opts) = ws_opts
        && let Some((_, host)) = ws_opts
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        && !host.is_empty()
    {
        return host.clone();
    }
    server.to_owned()
}

/// Матрица ALPN для TLS-хендшейка (mihomo af0c8cd6, outbound-адаптеры):
///
/// * `ws` + vless/vmess → `["http/1.1"]` хардкод (нодный `alpn` игнорируется);
/// * `ws` + trojan → нодный `alpn`, иначе `["http/1.1"]`
///   (`trojan.DefaultWebsocketALPN`);
/// * `ws` + trojan + активный аддон (A7-3 shadow-tls) → `["http/1.1"]`
///   хардкод, нодный `alpn` ПЕРЕКРЫВАЕТСЯ (оркл trojan.go:111-120:
///   ветка аддонов `NextProtos: []string{"http/1.1"}`);
/// * `http` → нодный `alpn` (`None` → профиль вызывающей стороны без
///   изменений: задокументированное отклонение — mihomo при nil не отправляет
///   ALPN-расширение, Aeris держит ALPN fingerprint-профиля);
/// * `grpc` → `["h2"]` хардкод для всех трёх носителей (оркл: `NextProtos:
///   []string{"h2"}` в GUN-ветке vless/vmess/trojan; нодный `alpn`
///   игнорируется — h2-обмен возможен только по h2);
/// * `h2` → `["h2"]` хардкод для vless/vmess (оркл: `streamTLSConn(isH2)`:
///   `NextProtos = []string{"h2"}` — нодный `alpn` игнорируется);
/// * `mkcp` → нодный `alpn` как есть (оркл: `NextProtos: v.option.ALPN`
///   без переопределений; `None` → профиль вызывающей стороны без
///   изменений — задокументированное отклонение, прецедент `http`);
/// * `tcp` → без изменений (профиль вызывающей стороны как есть;
///   скоуп среза H);
/// * `xhttp` → профиль БЕЗ изменений (T3B-05): нодный ALPN консумирует
///   сессионный селектор ([`xhttp_session::xhttp_transport_version`] —
///   паритет `NewTransport` @ `transport/xhttp/client.go:158-195`):
///   h2-ноги строго офферят `["h2"]` ([`xhttp_upload_http_config`]),
///   h3-ноги форсируют `["h3"]`
///   ([`aeris_xhttp_transport::H3Client::with_tls_config`]); профиль
///   rustls здесь не источник ALPN (хендшейк-ноги переопределяют
///   оффер сами).
///
/// `None` — профиль вызывающей стороны применяется без изменений;
/// `Some(protocols)` — переопределяет `ClientConfig::alpn_protocols`.
pub(crate) fn transport_alpn(
    network: NodeNetwork,
    trojan: bool,
    addon: bool,
    node_alpn: Option<&[String]>,
) -> Option<Vec<Vec<u8>>> {
    let to_protocols = |alpn: &[String]| {
        alpn.iter()
            .map(|p| p.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    match network {
        NodeNetwork::Ws => {
            if trojan && !addon {
                // trojan ws без аддона: нодный alpn ?? DefaultWebsocketALPN
                // (паритет trojan.go:106-109, 132).
                Some(
                    node_alpn
                        .map(to_protocols)
                        .unwrap_or_else(|| vec![b"http/1.1".to_vec()]),
                )
            } else {
                // vless/vmess ws (аддонов нет) — ["http/1.1"];
                // trojan ws + активный аддон (A7-3): хардкод ["http/1.1"],
                // нодный alpn ПЕРЕКРЫВАЕТСЯ (паритет trojan.go:111-120:
                // ветка аддонов TLSConfig.NextProtos).
                Some(vec![b"http/1.1".to_vec()])
            }
        }
        NodeNetwork::Http | NodeNetwork::Mkcp => node_alpn.map(to_protocols),
        NodeNetwork::Grpc => Some(vec![b"h2".to_vec()]),
        NodeNetwork::H2 => Some(vec![b"h2".to_vec()]),
        NodeNetwork::Tcp | NodeNetwork::XHttp => None,
    }
}

/// Применить ALPN-переопределение (если есть) к TLS-конфигу вызывающей
/// стороны (rustls `ClientConfig: Clone` — clone на соединение, конфиг
/// вызывающей стороны не мутируется).
pub(crate) fn tls_with_alpn(
    tls: &Arc<ClientConfig>,
    override_alpn: Option<Vec<Vec<u8>>>,
) -> Arc<ClientConfig> {
    match override_alpn {
        None => Arc::clone(tls),
        Some(protocols) => {
            // Явный clone внутреннего значения: `(*tls).clone()` скопировал
            // бы сам `Arc` (указатель), а не конфиг.
            let mut config = ClientConfig::clone(&**tls);
            config.alpn_protocols = protocols;
            Arc::new(config)
        }
    }
}

// ---------------------------------------------------------------------------
// Единый TLS-билдер нодных TLS-аддонов (срез 12-43d, P3/P4)
// ---------------------------------------------------------------------------

/// Единая TLS-конструкция спеки ноды с транспортными аддонами (срез
/// 12-43d, дефекты P3/P4 — паритет mihomo `vmess.StreamTLSConn` @
/// `af0c8cd6` + `ca.GetTLSConfig`): ОДНА композиция на всех трёх
/// носителей (trojan/vless/vmess):
///
/// * активный `shadow-tls-opts` ПРИОРИТЕТЕН над ECH (ECH игнорируется
///   БЕЗ ошибки — паритет приоритета `StreamTLSConn`: ShadowTLS идёт
///   первым; камуфляжный хендшейк принадлежит shadowtls-транспорту);
/// * версия 1 — TLS 1.2-пин ([`aeris_tls::system_client_config_tls12_with_trust`]
///   — паритет `NewShadowTLS` Min/MaxVersion; пароль клиентом не
///   используется); версия 2/инерт — обычный конфиг (v2-хендшейк —
///   обычная TLS-сессия; tee-хеш и фрейминг — забота диал-пути
///   [`dial_transport`]);
/// * TLS-trust поля верхнего уровня спеки (P3 — C6-скоуп):
///   применяются К ВСЕМ веткам билдера (паритет: mihomo строит один
///   `GetTLSConfig` для опции узла — в т.ч. камуфляжный хендшейк
///   shadow-tls v1 несёт те же поля);
/// * `fallback` — имя сверки пина и DNS-вопроса ECH (`sni`/
///   `servername` ?? хост узла — паритет оркл-дефолта `option.SNI =
///   sni ?: server`; для vless/vmess ws — полный SNI-путь
///   [`ws_tls_sni`], паритет `streamTLSConn`-ветки ws).
///
/// Профиль `client-fingerprint` → профиль — забота вызывающей
/// стороны (параметр `profile`); ECH-режим резолвится ЗДЕСЬ (НА
/// БИЛД-ТАЙМЕ — форк `with_ech`, пост-фактум-инъекция невозможна).
///
/// # Errors
/// Ошибки [`crate::ech::resolve_ech_mode`] (см. там) +
/// [`aeris_tls::Error`] (траст-стоп/сборка) + [`crate::tls_trust`]
/// (траст-механизм) → [`ConnectError::Tls`] (сообщение несёт
/// категорию ошибки сборки, без секретов).
pub(crate) async fn addon_client_tls(
    ech: Option<&crate::ech::EchSpec>,
    shadow_tls: Option<&aeris_shadowtls_core::Spec>,
    trust: &crate::tls_trust::TrustFields,
    fallback: &str,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    // Активный shadow-tls → ECH игнорируется (приоритет ShadowTLS,
    // без ошибки). Иначе — общий ECH-путь (A7-1/D-A7-3).
    let ech_mode = if shadow_tls.is_some() {
        None
    } else {
        crate::ech::resolve_ech_mode(ech, fallback).await?
    };
    // Trust-поля верхнего уровня (независимый шов от ECH/версии —
    // паритет `GetTLSConfig`).
    let trust = crate::tls_trust::build_trust(trust, fallback)?;
    let tls = match shadow_tls {
        // v1: passthrough-хендшейк с TLS 1.2-пином (паритет
        // `DialContextConn` case 1: пароль клиентом НЕ используется).
        Some(s) if s.version == aeris_shadowtls_core::Version::V1 => {
            aeris_tls::system_client_config_tls12_with_trust(profile, shuffle, trust)
        }
        // v2 / инертный путь: обычный конфиг (без ECH — см. выше).
        _ => aeris_tls::system_client_config_with_trust(profile, shuffle, ech_mode, trust),
    };
    let tls = tls.map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))?;
    Ok(Arc::new(tls))
}

/// Собрать TLS-конфиг дата-плоскости VLESS (прод-путь вызывающей
/// стороны; срез 12-43d P3/P4 — паритет mihomo `vless.go
/// streamTLSConn` + `vmess.StreamTLSConn`): браузерный профиль
/// (порядки шифров/расширений) + ECH/shadow-tls/trust-поля — общая
/// композиция [`addon_client_tls`].
///
/// Имя сверки/DAQ-имя ECH (`fallback`): ws → полный SNI-путь
/// [`ws_tls_sni`] (servername → кастомный Host → хост узла —
/// паритет ветки ws `streamTLSConn`); прочие сети — `servername` ??
/// хост узла (паритет `option.SNI = servername ?: server`).
///
/// Граница (прецедент C6): REALITY-композиция ([`connect_reality`] /
/// `connect_xhttp_reality`) `ClientConfig` НЕ принимает (рекорд-слой
/// torajs-tls в aeris-reality) — trust/ech/shadow-tls поля на ней НЕ
/// распространяются (задокументировано).
///
/// # Errors
/// Ошибки [`addon_client_tls`].
pub async fn vless_client_tls(
    spec: &NodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    let fallback = match spec.network {
        NodeNetwork::Ws => ws_tls_sni(
            &spec.server,
            spec.server_name.as_deref(),
            spec.ws_opts.as_ref(),
        ),
        _ => spec
            .server_name
            .clone()
            .unwrap_or_else(|| spec.server.clone()),
    };
    addon_client_tls(
        spec.ech.as_ref(),
        spec.shadow_tls.as_ref(),
        &spec.trust,
        &fallback,
        profile,
        shuffle,
    )
    .await
}

/// Собрать WS-опции апгрейда из [`WsOpts`] (дефолт `Host` передаёт
/// вызывающий: хост узла для vless/vmess, SNI ?? хост узла для trojan).
pub(crate) fn upgrade_options(
    host: String,
    ws_opts: Option<&WsOpts>,
) -> aeris_websocket::UpgradeOptions {
    let opts = ws_opts.cloned().unwrap_or_default();
    aeris_websocket::UpgradeOptions {
        host,
        path: opts.path,
        headers: opts.headers,
        max_early_data: opts.max_early_data,
        early_data_header_name: opts.early_data_header_name,
        v2ray_http_upgrade: opts.v2ray_http_upgrade,
        v2ray_http_upgrade_fast_open: opts.v2ray_http_upgrade_fast_open,
    }
}

/// Параметры GUN-подключения для носителей vless/vmess (оркл vless.go/
/// vmess.go @ `af0c8cd6`: gun Host = `servername ?? host:port` — с портом,
/// в отличие от TLS SNI; `grpc-opts` — сервис/UA/PING).
pub(crate) fn gun_config_vless_vmess(
    server: &str,
    port: u16,
    server_name: Option<&str>,
    grpc_opts: Option<&GrpcOpts>,
) -> aeris_gun::GunConfig {
    let opts = grpc_opts.cloned().unwrap_or_default();
    let host = server_name
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{server}:{port}"));
    aeris_gun::GunConfig {
        service_name: opts.service_name,
        user_agent: opts.user_agent,
        host,
        ping_interval_secs: opts.ping_interval,
    }
}

/// Параметры h2-подключения для носителей vless/vmess (оркл vless.go/
/// vmess.go @ `af0c8cd6` + `transport/vmess/h2.go`: `:authority` —
/// случайный элемент `h2-opts.host`, пустой список → литерал
/// `www.example.com` — кривая mihomo `Default()`; `:path` — `h2-opts.path`
/// (пустой → `/` — семантика крейта)).
pub(crate) fn h2_config_vless_vmess(h2_opts: Option<&H2Opts>) -> aeris_h2::H2Config {
    let opts = h2_opts.cloned().unwrap_or_default();
    let hosts = if opts.hosts.is_empty() {
        // Кривая mihomo `Default()` (vless.go/vmess.go @ af0c8cd6):
        // пустой `h2-opts.host` → `["www.example.com"]`.
        vec!["www.example.com".to_owned()]
    } else {
        opts.hosts
    };
    aeris_h2::H2Config {
        hosts,
        path: opts.path,
    }
}

/// Параметры транспортного апгрейда после TLS (P2 срез H + I + J): ровно
/// одно поле непусто, соответствует `network` узла (Ws → ws, Http → http,
/// Grpc → gun, H2 → h2, Tcp → ни одного).
pub(crate) struct TransportUpgrade<'a> {
    /// WS/HTTPUpgrade-опции (`network == Ws`).
    pub ws: Option<&'a aeris_websocket::UpgradeOptions>,
    /// Параметры первого plain HTTP-запроса (`network == Http`).
    pub http: Option<ResolvedHttpParams>,
    /// Параметры GUN-подключения (`network == Grpc`).
    pub gun: Option<aeris_gun::GunConfig>,
    /// Параметры h2-подключения (`network == H2`).
    pub h2: Option<aeris_h2::H2Config>,
    /// Параметры mKCP-соединения (`network == Mkcp`); валидированный
    /// [`aeris_kcp::MkcpConfig`] (инварианты оркл проверены на разборе).
    pub mkcp: Option<aeris_kcp::MkcpConfig>,
}

/// AUD-T3A-09: plaintext TCP-диал (`tls: false` — CONFIGURATION
/// дефолт): тот же цикл адресов/политика что и [`dial_transport`]
/// (резолв с фильтром семейств → индекс интерфейса → гонка/серийно
/// `tcp-concurrent`), НО БЕЗ TLS-хендшейка (паритет mihomo
/// `streamTLSConn` @ `vless.go:308-339`: `if option.TLS {...}` —
/// иначе сырой конн). AUD-Q12: результат консумируется
/// plaintext-ветвями диал-пути — апгрейды (ws/http/grpc/h2)
/// ложатся на СЫРОЙ конн (паритет `dialContext` +
/// `StreamConnContext`).
async fn dial_plaintext_tcp(
    transport: &Transport,
    server: &str,
    port: u16,
    dial: &basic_dial::DialOptions,
    node_resolver: Option<&NodeResolver>,
) -> Result<aeris_transport::TcpStreamHandle, ConnectError> {
    let addrs = resolve_server_with(server, port, dial.ip_version, node_resolver).await?;
    let bind_index = basic_dial::resolve_bind_index(dial)?;
    basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let transport = transport.clone();
        let dial = dial.clone();
        async move {
            basic_dial::connect_transport_stream(&transport, addr, &dial, bind_index)
                .await
                .map_err(ConnectError::Transport)
        }
    })
    .await
}

/// Задиспаться к узлу по его транспортная сеть (dual-stack, адрес за
/// адресом) и вернуть стрим сессии: TCP+TLS, TCP+TLS+WS/HTTPUpgrade-апгрейд
/// или TCP+TLS+plain HTTP. Протокольный отказ на доступном адресе
/// авторитетен (без ретрая по другим семьям) — прецедент `connect_node`.
///
/// `shadow_tls` (A7-3): `Some(Spec)` с `Version::V2` — камуфляжный
/// хендшейк через [`aeris_shadowtls_core::HashTee`] (HMAC-SHA1 по всем
/// прочитанным байтам) и app-data фрейминг [`aeris_shadowtls_core::V2Stream`]
/// поверх сырого стрима (паритет аддон-ветки оркл `StreamTLSConn(ShadowTLS)`;
/// сети — только tcp/ws/grpc, защитный гард ниже). `Version::V1` здесь
/// ИНЕРТЕН: TLS 1.2-пин применён вызывающей стороной
/// (`trojan_client_tls` → `system_client_config_tls12`), хендшейк —
/// обычный passthrough. `None` — исторический путь.
// 8 аргументов: транспортная тройка (сервер/порт/сеть) + TLS-пара
// (SNI/конфиг) + апгрейды + shadow-tls — структурная свёртка в
// параметры диал-фазы отложена за пределами A7-3; прецедент
// `#[allow]` — aeris-tun/tcp_session, aeris-tuic/wire.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_transport(
    transport: &Transport,
    server: &str,
    port: u16,
    dial: &basic_dial::DialOptions,
    network: NodeNetwork,
    tls_sni: ServerName<'static>,
    tls: &Arc<ClientConfig>,
    upgrade: TransportUpgrade<'_>,
    shadow_tls: Option<&aeris_shadowtls_core::Spec>,
    node_resolver: Option<&NodeResolver>,
) -> Result<TransportStream, ConnectError> {
    // mKCP — единственный UDP-транспорт поверхности: свой диал-путь
    // (UDP → KCP → TLS сверх; оркл `vmess.go dialContext`), отдельный от
    // TCP-цикла ниже. UDP-привязка интерфейса — документированный
    // разрыв C7 (решение: бинд только на TCP-диал-сайтах).
    if network == NodeNetwork::Mkcp {
        let cfg = upgrade
            .mkcp
            .as_ref()
            .ok_or(ConnectError::Unsupported("mkcp params (network=mkcp)"))?;
        return dial_mkcp(
            transport,
            server,
            port,
            dial.ip_version,
            cfg,
            tls_sni,
            tls,
            node_resolver,
        )
        .await;
    }
    // A7-3 гард: shadow-tls v2 фрейминг определён для TCP-семейства
    // (tcp/ws/grpc — оркл-ветки аддонов trojan.go); прочие сети у
    // trojan-носителя отсекаются на разборе (`from_proxy_json`), но
    // `dial_transport` — общий: fail-fast ДО диска адресов.
    if shadow_tls.is_some_and(|s| s.version == aeris_shadowtls_core::Version::V2)
        && !matches!(
            network,
            NodeNetwork::Tcp | NodeNetwork::Ws | NodeNetwork::Grpc
        )
    {
        return Err(ConnectError::Unsupported("shadow-tls network"));
    }
    // C7 12-40c/12-40d: порядок — резолв (фильтр семейств `ip-version`) →
    // резолв индекса интерфейса (ошибка пропагирует: тихого
    // разбинженного фолбэка нет — форма эталона `ErrIfaceNotFound`) →
    // цикл адресов (единый хелпер: инертный — `connect_tcp`, привязанный —
    // `connect_tcp_bound`, `tfo` — отложенный `connect_tcp_tfo`; учёт
    // capacity/таймаутов одинаков).
    let addrs = resolve_server_with(server, port, dial.ip_version, node_resolver).await?;
    let bind_index = basic_dial::resolve_bind_index(dial)?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`dial_policy`]); апгрейды/хендшейки после ПОБЕДИТЕЛЯ (эталон
    // `parallelDialContext` гонит ТОЛЬКО диал).
    let stream = basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let transport = transport.clone();
        let dial = dial.clone();
        async move {
            basic_dial::connect_transport_stream(&transport, addr, &dial, bind_index)
                .await
                .map_err(ConnectError::Transport)
        }
    })
    .await?;
    // A7-3: shadow-tls v2 — камуфляжный хендшейк через tee-хеш,
    // затем V2Stream app-data фрейминг принимает роль TLS-стрима
    // (паритет `DialContextConn` case 2: `newHashReadConn` →
    // хендшейк → `newClientConn(hashConn)`; TLS-сессия после
    // рукопожатия НЕ используется — данные идут псевдо-TLS
    // записями).
    if shadow_tls.is_some_and(|s| s.version == aeris_shadowtls_core::Version::V2) {
        let spec = shadow_tls.expect("проверено гардом выше");
        let tee = aeris_shadowtls_core::HashTee::new(stream, spec.password());
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
        let tls_stream = connector
            .connect(tls_sni.clone(), tee)
            .await
            .map_err(ConnectError::Tls)?;
        // Post-handshake: разбор tee (префикс = первые 8 байт
        // HMAC-суммы всего прочитанного за рукопожатие — паритет
        // `Sum()[:8]`) и отбрасывание TLS-сессии (её данные после
        // рукопожатия не используются — паритет оркл).
        let (tee, _session) = tls_stream.into_inner();
        let (raw, prefix) = tee.into_parts();
        let framed = aeris_shadowtls_core::V2Stream::new(raw, prefix);
        return match network {
            NodeNetwork::Tcp => Ok(TransportStream::ShadowTlsV2(framed)),
            NodeNetwork::Ws => {
                let opts = upgrade
                    .ws
                    .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
                // WS-апгрейд ПОВЕРХ фреймированного стрима (паритет
                // аддон-ветки trojan.go: `StreamWebsocketConn` над
                // shadow-tls конном — второго TLS нет).
                let upgraded = aeris_websocket::upgrade(framed, opts)
                    .await
                    .map_err(ConnectError::Websocket)?;
                Ok(TransportStream::ShadowTlsV2Ws(upgraded))
            }
            NodeNetwork::Grpc => {
                let config = upgrade
                    .gun
                    .as_ref()
                    .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
                let gun = aeris_gun::gun_connect(framed, config)
                    .await
                    .map_err(ConnectError::Gun)?;
                Ok(TransportStream::ShadowTlsV2Gun(Box::new(gun)))
            }
            // Недостижимо: гард выше (fail-fast до цикла).
            _ => Err(ConnectError::Unsupported("shadow-tls network")),
        };
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
    let tls_stream = connector
        .connect(tls_sni.clone(), stream)
        .await
        .map_err(ConnectError::Tls)?;
    match network {
        NodeNetwork::Tcp => Ok(TransportStream::Tls(tls_stream)),
        NodeNetwork::Ws => {
            let opts = upgrade
                .ws
                .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
            let upgraded = aeris_websocket::upgrade(tls_stream, opts)
                .await
                .map_err(ConnectError::Websocket)?;
            Ok(TransportStream::Ws(upgraded))
        }
        NodeNetwork::Http => {
            let params = upgrade
                .http
                .ok_or(ConnectError::Unsupported("http params (network=http)"))?;
            Ok(TransportStream::Http(plain_http::PlainHttpStream::new(
                tls_stream, params,
            )))
        }
        NodeNetwork::Grpc => {
            let config = upgrade
                .gun
                .as_ref()
                .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
            // GUN-хендшейк (h2 + POST-голова) — ленивая фаза статуса на
            // первом чтении (семантика крейта); ошибки конфигурации/
            // хендшейка — немедленные.
            let gun = aeris_gun::gun_connect(tls_stream, config)
                .await
                .map_err(ConnectError::Gun)?;
            Ok(TransportStream::Gun(Box::new(gun)))
        }
        NodeNetwork::H2 => {
            let config = upgrade
                .h2
                .as_ref()
                .ok_or(ConnectError::Unsupported("h2 params (network=h2)"))?;
            // h2-хендшейк (PUT-голова) — ленивая фаза статуса на
            // первом чтении (семантика крейта); ошибки конфигурации/
            // хендшейка — немедленные.
            let h2 = aeris_h2::h2_connect(tls_stream, config)
                .await
                .map_err(ConnectError::H2)?;
            Ok(TransportStream::H2(Box::new(h2)))
        }
        // XHTTP-3: диспетчится ВЫШЕ (`dial_node_stream` — сессия
        // владеет диалом); носители xhttp не принимают (vmess/
        // trojan/ss2022 — отсечка на разборе/SNI), ветка —
        // защитная.
        NodeNetwork::XHttp => Err(ConnectError::Unsupported("xhttp (dial path)")),
        // Недостижимо: Mkcp уходит в `dial_mkcp` до цикла.
        NodeNetwork::Mkcp => Err(ConnectError::Unsupported("mkcp (dial path)")),
    }
}

/// AUD-Q12: общее ядро mKCP — UDP-dial → KCP-соединение (TLS-
/// обёртка УСЛОВНА: TLS-путь ([`dial_mkcp`]) кладёт хендшейк сверх,
/// plaintext-путь ([`dial_mkcp_plain`]) консумит сырой KCP-стрим).
/// Dual-stack: адрес за адресом; транспортная ошибка — к следующему
/// адресу, протокольная/конфигурационная — авторитетна (прецедент
/// `dial_transport`).
// 12-43c N2 (документированный разрыв): UDP-поверхность (KCP)
// СЕРИЙНА — `tcp-concurrent` покрывает TCP-диал-сайты; шов
// UDP-dial — кандидат P-queue.
async fn mkcp_dial_stream(
    transport: &Transport,
    server: &str,
    port: u16,
    prefer: basic_dial::IpVersion,
    cfg: &aeris_kcp::MkcpConfig,
    node_resolver: Option<&NodeResolver>,
) -> Result<(aeris_transport::UdpStreamHandle, aeris_kcp::MkcpStream), ConnectError> {
    let addrs = resolve_server_with(server, port, prefer, node_resolver).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        let guard = match transport.connect_udp(addr).await {
            Ok(conn) => conn.into_stream(),
            Err(err) => {
                last_err = Some(ConnectError::Transport(err));
                continue;
            }
        };
        // KCP-соединение: конфигурация уже проверена на разборе
        // (`MkcpOpts::to_config`); здесь возможен только CSPRNG-сбой —
        // авторитетная ошибка.
        let kcp = aeris_kcp::MkcpStream::new(guard.socket(), addr, cfg.clone())
            .map_err(ConnectError::Kcp)?;
        return Ok((guard, kcp));
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// mKCP-диал (оркл `vmess.go dialContext` case `"mkcp", "kcp"` @
/// `af0c8cd6`): UDP-dial → `mkcp.Dial` → TLS **сверх** KCP-соединения
/// (default-ветка `StreamConnContext`; SNI/ALPN — общая семантика
/// узла). Ядро UDP→KCP — общий [`mkcp_dial_stream`].
// 8 аргументов: диал-тройка (транспорт/хост/порт) + семья + KCP-конфиг
// + TLS-пара + шов нодного резолвера (M-15б-2б — паритет
// `ProxyServerHostResolver`); структурная свёртка в параметры
// диал-фазы отложена за пределами подреза; прецедент `#[allow]` —
// `dial_transport` выше (aeris-tun/tcp_session, aeris-tuic/wire).
#[allow(clippy::too_many_arguments)]
async fn dial_mkcp(
    transport: &Transport,
    server: &str,
    port: u16,
    prefer: basic_dial::IpVersion,
    cfg: &aeris_kcp::MkcpConfig,
    tls_sni: ServerName<'static>,
    tls: &Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
) -> Result<TransportStream, ConnectError> {
    let (guard, kcp) =
        mkcp_dial_stream(transport, server, port, prefer, cfg, node_resolver).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
    let tls_stream = connector
        .connect(tls_sni.clone(), kcp)
        .await
        .map_err(ConnectError::Tls)?;
    Ok(TransportStream::Mkcp(MkcpTlsStream::new(guard, tls_stream)))
}

/// AUD-Q12: plaintext mKCP (`tls: false` — VMess): UDP → KCP →
/// СЫРОЙ KCP-стрим (паритет оркл `StreamConnContext` при
/// `TLS=false` — TLS-звено условно, `vmess.go` default-ветка).
/// Ядро UDP→KCP — общий [`mkcp_dial_stream`].
pub(crate) async fn dial_mkcp_plain(
    transport: &Transport,
    server: &str,
    port: u16,
    prefer: basic_dial::IpVersion,
    cfg: &aeris_kcp::MkcpConfig,
    node_resolver: Option<&NodeResolver>,
) -> Result<TransportStream, ConnectError> {
    let (guard, kcp) =
        mkcp_dial_stream(transport, server, port, prefer, cfg, node_resolver).await?;
    Ok(TransportStream::PlainMkcp(PlainMkcpStream::new(guard, kcp)))
}

/// Проводка шифрования результата диала (12-49C P5 — mihomo
/// `streamConnContext` vless.go:273-306 ≡ Xray `outbound.go`:
/// шифрование ложится ПОВЕРХ результата транспорта (TLS/апгрейд/
/// shadow-tls — что бы ни произвёл `dial_node_stream` /
/// `dial_node_stream_carried`) и ДО VLESS-обмена; единый путь для
/// TCP- и UDP-сессий. `None` — у ноды нет шифрования (нулевая форма:
/// результат диала как есть).
///
/// Тикет-состояние шарится между диалами ноды (`Arc` — паритет:
/// эталонный `ClientInstance` один на адаптер); 0-RTT-попадание
/// использует сохранённый тикет, промах — полный хендшейк.
pub(crate) async fn apply_node_encryption(
    spec: &NodeSpec,
    stream: TransportStream,
) -> Result<TransportStream, ConnectError> {
    match spec.encryption.as_ref() {
        None => Ok(stream),
        Some(instance) => {
            let conn = Arc::clone(instance)
                .handshake(stream)
                .await
                .map_err(ConnectError::Encryption)?;
            Ok(TransportStream::Encrypted(Box::new(
                aeris_vless::encryption::EncryptedStream::new(conn),
            )))
        }
    }
}

// ===================== XMUX-пул ноды (паритет-фоллоу-аут 4а) =====================

/// AUD-T3B-06: резолв `max-receive-buffer-per-stream` в окно приёма
/// h2-стрима (`SETTINGS_INITIAL_WINDOW_SIZE`). Семантика эталона
/// (mihomo `vless.go:629-632` + `HTTP2Config.MaxReceiveBufferPerStream`
/// @ `transport/xhttp/client.go:226`): диапазон 0…2147483647; `0` /
/// отсутствие = дефолт (окно отпечатка). Фильтр защитный — значение
/// может прийти из НЕпровалидированного источника (пул-фабрика
/// строится ДО сессионной валидации `XHttpSettings::try_new`):
/// вне диапазона → `None` (дефолт), fail-safe.
pub(crate) fn xhttp_h2_stream_window(value: Option<i64>) -> Option<u32> {
    value
        .filter(|&v| (1..=2_147_483_647).contains(&v))
        .and_then(|v| u32::try_from(v).ok())
}

/// Конфигурация rustls-ноги основной стороны сессии (единый
/// источник: пул-фабрика И сессионный путь без пула — дисциплина
/// сессии паритета `connect_xhttp`: alpn/fingerprint/SNI, таймаут
/// 30 с).
pub(crate) fn xhttp_upload_http_config(spec: &NodeSpec) -> aeris_xhttp_transport::HttpClientConfig {
    aeris_xhttp_transport::HttpClientConfig {
        // Строгий оффер h2-ветки (T3B-05 — паритет isH2-перекрытия
        // `vless.go:328-330`: `NextProtos: ["h2"]` независимо от значения
        // ALPN ноды/блока). Версии h1/h3 селектор сессии
        // ([`xhttp_session::xhttp_transport_version`]) консумирует ДО
        // построения исполнителя: h1/h3 здесь не достижимы.
        alpn: vec!["h2".to_owned()],
        server_name: spec.server_name.clone(),
        timeout_secs: Some(30),
        fingerprint: spec.fingerprint.clone(),
        // PING-луп долгоживущих chromium-ног (5а — h-keep-alive-period):
        // период резолвится из блока ноды (дефолт 45s без блока).
        h2_keep_alive: crate::xhttp_pool::keepalive_period(spec.xhttp_reuse.as_deref()),
        // AUD-T3B-06: окно приёма стрима из `max-receive-buffer-per-
        // stream` ноды (дефолт/0 — окно отпечатка).
        h2_stream_window: xhttp_h2_stream_window(
            spec.xhttp_opts
                .as_ref()
                .and_then(|o| o.max_receive_buffer_per_stream),
        ),
    }
}

/// TLS-конфиг download-стороны (композиция ECH/shadow-tls +
/// download trust-полей — паритет `vless.go:743-756`: родитель —
/// дефолт; вложенные аддоны — `Unsupported` на разборе). Единый
/// источник: пул-фабрика И сессионный путь без пула.
pub(crate) async fn xhttp_download_tls_config(
    spec: &NodeSpec,
    ds: &xhttp_download::XHttpDownloadBlock,
) -> Result<Arc<ClientConfig>, ConnectError> {
    let trust = crate::xhttp_download::download_trust(ds, spec);
    let download_sni = crate::xhttp_download::download_servername(ds, spec);
    let fallback = download_sni
        .clone()
        .unwrap_or_else(|| crate::xhttp_download::download_server(ds, spec).to_owned());
    crate::addon_client_tls(
        spec.ech.as_ref(),
        spec.shadow_tls.as_ref(),
        &trust,
        &fallback,
        None,
        false,
    )
    .await
}

/// Конфигурация rustls-ноги download-стороны сессии (единый
/// источник: пул-фабрика И сессионный путь без пула — дисциплина
/// конструктора сессии: ALPN — строгий оффер h2-ветки (T3B-05),
/// SNI — download-servername (дефолт от родителя),
/// client-fingerprint — из блока (дефолт от родителя; конвенция A1:
/// `"none"`/пусто = отсутствие)).
pub(crate) fn xhttp_download_http_config(
    spec: &NodeSpec,
    ds: &xhttp_download::XHttpDownloadBlock,
) -> aeris_xhttp_transport::HttpClientConfig {
    aeris_xhttp_transport::HttpClientConfig {
        // Строгий оффер h2-ветки (T3B-05 — паритет
        // `downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)` @
        // `vless.go:735` + isH2-перекрытие `vless.go:865-867`:
        // `NextProtos: ["h2"]`). Версии h1/h3 по ЭФФЕКТИВНОМУ ALPN
        // (`ds.alpn ?? spec.alpn`) селектор сессии гейтит ДО
        // построения исполнителя — здесь достижим только H2.
        alpn: vec!["h2".to_owned()],
        server_name: crate::xhttp_download::download_servername(ds, spec),
        timeout_secs: Some(30),
        fingerprint: ds
            .client_fingerprint
            .clone()
            .or_else(|| spec.fingerprint.clone()),
        // PING-луп долгоживущих chromium-ног download-стороны (5а —
        // h-keep-alive-period): вложенный `reuse-settings` ПЕРЕКРЫВАЕТ
        // родительский (паритет `downloadHKeepAlivePeriod` @
        // `vless.go:816/:827-836`).
        h2_keep_alive: crate::xhttp_pool::keepalive_period(
            ds.reuse.as_deref().or(spec.xhttp_reuse.as_deref()),
        ),
        // AUD-T3B-06: окно приёма стрима download-стороны —
        // переопределение блока ПЕРЕКРЫВАЕТ значение ноды (паритет
        // `downloadH2ReceiveWindow := lo.FromPtrOr(ds.MaxReceiveBufferPerStream,
        // h2ReceiveWindow)` @ `vless.go:817`).
        h2_stream_window: xhttp_h2_stream_window(ds.max_receive_buffer_per_stream.or_else(|| {
            spec.xhttp_opts
                .as_ref()
                .and_then(|o| o.max_receive_buffer_per_stream)
        })),
    }
}

/// Собрать пул ног ноды (паритет-фоллоу-аут 4а — mihomo `NewClient`
/// @ `vless.go:923`: клиент на outbound держит upload-менеджер и
/// опционально download-менеджер). `None` → пул НЕ запрошен
/// (`xhttp-opts.reuse-settings` отсутствует — ноги сессии свежие,
/// дисциплина прежняя).
///
/// Владение — вызывающая сторона (решение владельца 01.01
/// «владелец-вызывающий»): TUN-мост держит пер-нодовый пул
/// ([`crate`]: `aeris-core::tun_bridge`) и передаёт его в сессию
/// опциональным параметром ([`xhttp_session::connect_xhttp_session`]
/// через [`connect_node`]-семейство).
///
/// Фабрики записей — та же конфигурация ног, что и сессионного пути
/// (хелперы модуля — единый источник): upload — [`xhttp_upload_http_config`] +
/// [`vless_dial_plan`]-конфиг TLS (единый ALPN-источник);
/// download-ядро — ТОЛЬКО при вложенном `reuse-settings` блока
/// (паритет `downloadManager` @ `client.go:288`; иначе download-
/// сторона едет на upload-аренде — `onlyRoundTripper`-семантика
/// `getTransport` @ `client.go:336`, разрешение — док модуля
/// [`xhttp_pool`]). REALITY-нога (4б): записи пула —
/// [`xhttp_pool::RealityLeg`] — персистентный туннель +
/// h2-мультиплексия (ленивая установка при первом консументе,
/// ВНЕ лока пула; строгий паритет: сессии без `reuse-settings`
/// сохраняют дисциплину 3/4а).
///
/// # Errors
/// [`ConnectError::InvalidField`] / [`ConnectError::Unsupported`] —
/// план диала (SNI-семантика); [`ConnectError::XHttp`] — CSPRNG/
/// диапазоны пула; отказ TLS-композиции download-стороны.
pub async fn xhttp_pool_for_node(
    spec: &NodeSpec,
    tls: &Arc<ClientConfig>,
) -> Result<Option<Arc<XhttpPool>>, ConnectError> {
    let Some(reuse) = spec.xhttp_reuse.as_deref() else {
        return Ok(None);
    };
    // TLS-нога — та же конфигурация, что и сессионного пути: план
    // диала (ALPN-матрица + композиция) — единый источник.
    let VlessDialPlan { tls_cfg, .. } = vless_dial_plan(spec, tls)?;
    // Upload-фабрика: REALITY-нога (4б) — исполнитель персистентного
    // туннеля (материалы рекорда — ОДИН раз на ноду; таргет
    // установки — при первом консументе, ВНЕ лока пула); иначе —
    // rustls-клиент из захваченных материалов (построение синхронно —
    // сети нет; материалы — ОДИН раз на ноду).
    let upload_maker: PoolMaker = if let Some(reality) = spec.reality.as_ref() {
        let reality_config = crate::build_reality_config(
            reality,
            &spec.server,
            spec.server_name.as_deref(),
            spec.fingerprint.as_deref(),
        );
        // PING-луп персистентной сессии (5а — h-keep-alive-period):
        // период резолвится ОДИН раз на ноду (блок ноды задан — пул
        // строится только из него).
        let upload_keepalive = crate::xhttp_pool::keepalive_period(Some(reuse));
        // AUD-T3B-06: окно приёма стрима — ОДИН раз на ноду (значение
        // ноды; download-ядро ниже переопределяет).
        let upload_window = xhttp_h2_stream_window(
            spec.xhttp_opts
                .as_ref()
                .and_then(|o| o.max_receive_buffer_per_stream),
        );
        Arc::new(move || {
            Ok(PooledLeg::Reality(Arc::new(
                crate::xhttp_pool::RealityLeg::new(
                    reality_config.clone(),
                    upload_keepalive,
                    upload_window,
                ),
            )))
        })
    } else {
        let upload_config = xhttp_upload_http_config(spec);
        let upload_tls = Arc::clone(&tls_cfg);
        Arc::new(move || {
            Ok(PooledLeg::Rustls(Arc::new(
                aeris_xhttp_transport::HttpClient::with_tls_config(
                    upload_config.clone(),
                    (*upload_tls).clone(),
                )
                .map_err(ConnectError::XHttp)?,
            )))
        })
    };
    // Download-ядро (ВТОРОЕ ядро — паритет `downloadManager`):
    // только при вложенном `reuse-settings`.
    let download = match spec
        .xhttp_download
        .as_deref()
        .and_then(|ds| ds.reuse.as_deref())
    {
        None => None,
        Some(d_reuse) => {
            let ds = spec
                .xhttp_download
                .as_deref()
                .expect("download block checked above");
            let maker: PoolMaker = if let Some(reality) = spec.reality.as_ref() {
                // Download-ядро: РОДИТЕЛЬСКАЯ конфигурация рекорда
                // (паритет `downloadRealityCfg := v.realityConfig` @
                // `vless.go:771`); таргет установки — download-
                // таргет сессии (при первом консументе).
                let reality_config = crate::build_reality_config(
                    reality,
                    &spec.server,
                    spec.server_name.as_deref(),
                    spec.fingerprint.as_deref(),
                );
                // PING-луп (5а): период вложенного блока download-
                // стороны (перекрывает родительский — паритет
                // `downloadHKeepAlivePeriod` @ `vless.go:835`).
                let download_keepalive = crate::xhttp_pool::keepalive_period(Some(d_reuse));
                // AUD-T3B-06: окно приёма стрима download-ядра —
                // переопределение блока ПЕРЕКРЫВАЕТ значение ноды
                // (паритет `lo.FromPtrOr(ds.MaxReceiveBufferPerStream,
                // h2ReceiveWindow)` @ `vless.go:817`).
                let download_window =
                    xhttp_h2_stream_window(ds.max_receive_buffer_per_stream.or_else(|| {
                        spec.xhttp_opts
                            .as_ref()
                            .and_then(|o| o.max_receive_buffer_per_stream)
                    }));
                Arc::new(move || {
                    Ok(PooledLeg::Reality(Arc::new(
                        crate::xhttp_pool::RealityLeg::new(
                            reality_config.clone(),
                            download_keepalive,
                            download_window,
                        ),
                    )))
                })
            } else {
                let download_tls = xhttp_download_tls_config(spec, ds).await?;
                let download_config = xhttp_download_http_config(spec, ds);
                Arc::new(move || {
                    Ok(PooledLeg::Rustls(Arc::new(
                        aeris_xhttp_transport::HttpClient::with_tls_config(
                            download_config.clone(),
                            (*download_tls).clone(),
                        )
                        .map_err(ConnectError::XHttp)?,
                    )))
                })
            };
            Some((d_reuse, maker))
        }
    };
    Ok(Some(Arc::new(XhttpPool::new(
        reuse,
        upload_maker,
        download,
    )?)))
}

/// Establish a VLESS connection to `spec` over its transport network (TCP+TLS,
/// WebSocket/HTTPUpgrade, or plain HTTP) using `transport`, with the
/// caller-supplied TLS configuration `tls`.
///
/// Flow: parse the account id → dial + transport upgrade per [`NodeNetwork`]
/// (SNI/ALPN/WS/HTTP semantics — mihomo vless.go @ `af0c8cd6`) → VLESS header
/// exchange ([`connect_over`]). The VLESS response header is consumed lazily
/// by the first [`aeris_vless::client::VlessSession::read`], so this function
/// returns as soon as the request header is sent.
///
/// `pool` — пул ног ноды (паритет-фоллоу-аут 4а — mihomo
/// `NewClient` @ `vless.go:923`): консумируется ТОЛЬКО XHTTP-сетью
/// (`network == XHttp` — сессия берёт аренду на время жизни; дроп
/// сессии = release). `None` → пул не запрошен (дисциплина прежняя:
/// свежие исполнители). Прочие сети пул игнорируют (инертность —
/// семантика mihomo: `reuse-settings` — поле XHTTP-клиента).
pub async fn connect_node(
    spec: &NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
    pool: Option<Arc<XhttpPool>>,
) -> Result<aeris_vless::client::VlessSession<TransportStream>, ConnectError> {
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream(spec, transport, &tls, node_resolver, pool).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (порядок
    // паритета — до VLESS-обмена).
    let stream = apply_node_encryption(spec, stream).await?;
    connect_over(
        stream,
        VlessRequestConfig {
            account_id,
            target: VlessTarget {
                address,
                port: spec.target.port,
            },
            vision: spec.vision,
        },
    )
    .await
    .map_err(ConnectError::Protocol)
}

/// UDP-энкодинг-sugar ноды (срез 12-44 P2 — точная копия эталонного
/// switch @ `vless.go:476-487`): `packetaddr`/`packet` (регистр
/// ЧУВСТВИТЕЛЕН) → (packet_addr=true, xudp=false); ИНАЧЕ (включая
/// ПУСТОЕ и неизвестное — default-ветка эталона,
/// Xray-core PR#1567) → xudp=true, если packet-addr НЕ выставлен
/// конфиг-ключом; финально XUDP гасит packet-addr (эталон :485-487).
///
/// Возврат: `(packet_addr, xudp)`.
pub(crate) fn sugar_udp_encoding(
    packet_encoding: Option<&str>,
    packet_addr: bool,
    xudp: bool,
) -> (bool, bool) {
    let mut packet_addr = packet_addr;
    let mut xudp = xudp;
    match packet_encoding {
        Some("packetaddr") | Some("packet") => {
            packet_addr = true;
            xudp = false;
        }
        _ => {
            if !packet_addr {
                xudp = true;
            }
        }
    }
    if xudp {
        packet_addr = false;
    }
    (packet_addr, xudp)
}

/// Establish a VLESS **UDP** session to `spec` over its transport network
/// (TCP+TLS, WebSocket/HTTPUpgrade, or plain HTTP) using `transport`, with
/// the caller-supplied TLS configuration `tls`.
///
/// The UDP mirror of [`connect_node`]: same parse → dial → upgrade flow, but
/// the VLESS request carries the `Command::Udp` byte and the body exchanges
/// length-prefixed datagrams ([`aeris_vless::client::VlessUdpSession`]). The
/// node `vision` flag is passed through but IGNORED for UDP (Vision framing
/// is a TCP-session concern — [`connect_over_udp`] documents this). The
/// response header is consumed lazily by the first
/// [`aeris_vless::client::VlessUdpSession::recv_datagram`], so this function
/// returns as soon as the request header is sent.
///
/// 12-43 P1: нодный флаг `udp` гейтит путь (эталон `vless.go:500` →
/// `Base.UDP`; прецедент [`crate::connect_trojan_udp`] /
/// [`crate::connect_shadowsocks2022_udp`]) — нода без заявленной UDP-
/// способности отклоняется [`ConnectError::Unsupported`] ДО диала.
///
/// AUD-T3A-06: `spec.packet_addr` — честный [`ConnectError::Unsupported`]
/// ДО диала (док [`NodeSpec::packet_addr`]: packetaddr-фрейминг —
/// отдельный трек; PARITY VLESS-строка: «документированный
/// Unsupported-гейт»). Без гейта узел `packet-encoding: packetaddr`
/// (sugar → `packet_addr=true, xudp=false`) СКРЫТНО падал бы в
/// обычный UDP-датаграммный фрейминг вместо обещанного отказа.
pub async fn connect_node_udp(
    spec: &NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
    pool: Option<Arc<XhttpPool>>,
) -> Result<aeris_vless::client::VlessUdpSession<TransportStream>, ConnectError> {
    // 12-43 P1: !udp → отказ ДО любого диала (прецедент trojan.rs:969-973 /
    // shadowsocks2022.rs:594-598 — гейт первое утверждение UDP-пути).
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    // AUD-T3A-06: packet-addr-ветка — честный Unsupported ДО диала
    // (зеркало гейта [`connect_node_xudp`]; сообщение то же).
    if spec.packet_addr {
        return Err(ConnectError::Unsupported("packet-addr framing (dial path)"));
    }
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream(spec, transport, &tls, node_resolver, pool).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (единый путь
    // TCP/UDP — паритет `streamConnContext`).
    let stream = apply_node_encryption(spec, stream).await?;
    connect_over_udp(
        stream,
        VlessRequestConfig {
            account_id,
            target: VlessTarget {
                address,
                port: spec.target.port,
            },
            // Ignored for UDP (connect_over_udp documents it); passed
            // through so this function stays a true mirror of connect_node.
            vision: spec.vision,
        },
    )
    .await
    .map_err(ConnectError::Protocol)
}

/// Establish a VLESS **XUDP** session to `spec` over its transport
/// network (срез 12-44 P2 — паритет `vless.go:371-398`: Mux-
/// заголовок + XUDP-фреймы поверх транспорта ноды).
///
/// Гейты (порядок — первое утверждение пути):
/// 1. `!spec.udp` → [`ConnectError::Unsupported`] (дисциплина P1 —
///    зеркало [`connect_node_udp`]);
/// 2. `spec.packet_addr` → [`ConnectError::Unsupported`] —
///    packet-addr-ветка sugar'а (консумпция packetaddr-фрейминга —
///    ОТДЕЛЬНЫЙ трек; граница-док [`vless_xudp`]);
/// 3. `!spec.xudp` → [`ConnectError::Unsupported`] — путь вызван
///    вне XUDP-вердикта ноды (защита диспетчера).
///
/// globalID — ВСЕГДА нулевой (документированная аппроксимация
/// [`vless_xudp`]: мост не протакивает source-адрес → поле
/// опущено = семантика эталона «источник невалиден»).
///
/// Ответный заголовок — ленивый (первый recv консумит).
pub async fn connect_node_xudp(
    spec: &NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
    pool: Option<Arc<XhttpPool>>,
) -> Result<vless_xudp::VlessXudpSession<TransportStream>, ConnectError> {
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    if spec.packet_addr {
        return Err(ConnectError::Unsupported("packet-addr framing (dial path)"));
    }
    if !spec.xudp {
        return Err(ConnectError::Unsupported(
            "xudp session requires an xudp node",
        ));
    }
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream(spec, transport, &tls, node_resolver, pool).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (XUDP-сессия —
    // консумент; паритет `streamConnContext`).
    let stream = apply_node_encryption(spec, stream).await?;
    vless_xudp::connect_over_xudp(stream, &account_id, spec.target.port, &address, [0u8; 8])
        .await
        .map_err(ConnectError::Xudp)
}

/// План диала VLESS-узла (срез 12-40 C23c): TLS SNI/конфиг + параметры
/// транспортного апгрейда по сети узла (SNI/ALPN/WS/HTTP-семантика —
/// mihomo vless.go @ `af0c8cd6`). Фаза общая для обоих диал-путей:
/// через транспорт ([`dial_node_stream`]) и над стримом несущего
/// ([`dial_node_stream_carried`], каскад `dialer-proxy`).
struct VlessDialPlan {
    tls_sni: ServerName<'static>,
    tls_cfg: Arc<ClientConfig>,
    ws_options: Option<aeris_websocket::UpgradeOptions>,
    http: Option<ResolvedHttpParams>,
    gun: Option<aeris_gun::GunConfig>,
    h2: Option<aeris_h2::H2Config>,
}

/// AUD-Q12: опции транспортного апгрейда по сети узла — TLS-
/// НЕЗАВИСИмы (вынесены из [`vless_dial_plan`]: plaintext-ветка
/// Q12 консумит их БЕЗ TLS-план-части; вычисление — то же, что
/// было инлайн в плане).
struct VlessUpgradeOptions {
    /// WS/HTTPUpgrade-опции (`network == Ws`).
    ws: Option<aeris_websocket::UpgradeOptions>,
    /// Параметры первого plain HTTP-запроса (`network == Http`).
    http: Option<ResolvedHttpParams>,
    /// Параметры GUN-подключения (`network == Grpc`).
    gun: Option<aeris_gun::GunConfig>,
    /// Параметры h2-подключения (`network == H2`).
    h2: Option<aeris_h2::H2Config>,
}

fn vless_upgrade_options(spec: &NodeSpec) -> Result<VlessUpgradeOptions, ConnectError> {
    // WS-опции апгрейда (Host = хост узла; кастомный Host переопределяет в
    // хендшейке — семантика aeris-websocket).
    let ws = match spec.network {
        NodeNetwork::Ws => Some(upgrade_options(spec.server.clone(), spec.ws_opts.as_ref())),
        _ => None,
    };
    // Параметры plain HTTP (случайный выбор один раз на соединение).
    let http = match spec.network {
        NodeNetwork::Http => {
            let opts = spec.http_opts.clone().unwrap_or_default();
            Some(resolve_http_params(&spec.server, &opts)?)
        }
        _ => None,
    };
    // GUN-параметры (оркл: gun Host = servername ?? host:port).
    let gun = match spec.network {
        NodeNetwork::Grpc => Some(gun_config_vless_vmess(
            &spec.server,
            spec.port,
            spec.server_name.as_deref(),
            spec.grpc_opts.as_ref(),
        )),
        _ => None,
    };
    // h2-параметры (оркл: :authority — случайный элемент h2-opts.host,
    // дефолт www.example.com; SNI — servername ?? хост узла — общая
    // семантика `server_name`).
    let h2 = match spec.network {
        NodeNetwork::H2 => Some(h2_config_vless_vmess(spec.h2_opts.as_ref())),
        _ => None,
    };
    Ok(VlessUpgradeOptions { ws, http, gun, h2 })
}

fn vless_dial_plan(
    spec: &NodeSpec,
    tls: &Arc<ClientConfig>,
) -> Result<VlessDialPlan, ConnectError> {
    // TLS SNI по сети: ws → servername → кастомный Host → хост узла
    // (`ws_tls_sni`); tcp/http → существующая семантика `server_name`
    // (servername → хост узла; пустой servername → InvalidTarget).
    let tls_sni = match spec.network {
        NodeNetwork::Ws => ServerName::try_from(ws_tls_sni(
            &spec.server,
            spec.server_name.as_deref(),
            spec.ws_opts.as_ref(),
        ))
        .map_err(|_| ConnectError::InvalidTarget)?,
        _ => server_name(spec)?,
    };
    // ALPN-матрица: ws → хардкод http/1.1 (нодный alpn игнорируется);
    // http → нодный alpn; tcp → без изменений (профиль вызывающей стороны).
    // Аддон-флаг (срез 12-43d P4): активный `shadow-tls-opts` — для
    // vless-носителя исход ws-ветки НЕ меняется (ветка `trojan=false`
    // матрицы хардкодит ["http/1.1"] с/без аддона — паритет
    // `vless.go:187-210`: обе ws-ветки `NextProtos: ["http/1.1"]`),
    // флаг передаётся для документальной точности вызова.
    let tls_cfg = tls_with_alpn(
        tls,
        transport_alpn(
            spec.network,
            false,
            spec.shadow_tls.is_some(),
            spec.alpn.as_deref(),
        ),
    );
    // AUD-Q12: опции апгрейда — общий хелпер (консумируется и
    // TLS-планом, и plaintext-ветвью диал-пути).
    let VlessUpgradeOptions {
        ws: ws_options,
        http,
        gun,
        h2,
    } = vless_upgrade_options(spec)?;
    Ok(VlessDialPlan {
        tls_sni,
        tls_cfg,
        ws_options,
        http,
        gun,
        h2,
    })
}

/// Диал + транспортный апгрейд VLESS-узла (SNI/ALPN/WS/HTTP-семантика по
/// сети — mihomo vless.go @ `af0c8cd6`).
async fn dial_node_stream(
    spec: &NodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
    node_resolver: Option<&NodeResolver>,
    pool: Option<Arc<XhttpPool>>,
) -> Result<TransportStream, ConnectError> {
    // AUD-T3A-09 + AUD-Q12: plaintext (`tls: false` — CONFIGURATION
    // дефолт): сырой TCP БЕЗ хендшейка (паритет `streamTLSConn` @
    // `vless.go:308-339`). Q12 паритет-расширение (владелец
    // 02.01.2027): апгрейды (ws/http/grpc/h2) ложатся на СЫРОЙ конн
    // (паритет `dialContext`+`StreamConnContext`: TLS-обёртка —
    // единственное условное звено; примитивы апгрейда стрим-
    // гамеричны). xHTTP остаётся TLS-only (прод-путь сессии
    // архитектурно — под-срез Q12-b); mkcp vless-разбор отсекает
    // (`from_proxy_json`) — защитная ветка.
    if !spec.tls {
        if spec.network == NodeNetwork::XHttp {
            return Err(ConnectError::Unsupported(
                "plaintext network (xhttp session path is TLS-only)",
            ));
        }
        let stream = dial_plaintext_tcp(
            transport,
            &spec.server,
            spec.port,
            &spec.dial,
            node_resolver,
        )
        .await?;
        // AUD-Q12: опции апгрейда — тот же хелпер, что и TLS-план
        // (вычисление TLS-независимо).
        let upgrade = vless_upgrade_options(spec)?;
        return match spec.network {
            NodeNetwork::Tcp => Ok(TransportStream::Plain(stream)),
            NodeNetwork::Ws => {
                let opts = upgrade
                    .ws
                    .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
                Ok(TransportStream::PlainWs(
                    aeris_websocket::upgrade(stream, &opts)
                        .await
                        .map_err(ConnectError::Websocket)?,
                ))
            }
            NodeNetwork::Http => {
                let params = upgrade
                    .http
                    .ok_or(ConnectError::Unsupported("http params (network=http)"))?;
                Ok(TransportStream::PlainHttp(
                    plain_http::PlainHttpStream::new(stream, params),
                ))
            }
            NodeNetwork::Grpc => {
                let config = upgrade
                    .gun
                    .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
                // GUN-хендшейк (h2c поверх сырого TCP — ленивая фаза
                // статуса, семантика крейта).
                Ok(TransportStream::PlainGun(Box::new(
                    aeris_gun::gun_connect(stream, &config)
                        .await
                        .map_err(ConnectError::Gun)?,
                )))
            }
            NodeNetwork::H2 => {
                let config = upgrade
                    .h2
                    .ok_or(ConnectError::Unsupported("h2 params (network=h2)"))?;
                // h2 (PUT-стрим поверх сырого TCP — ленивая фаза
                // статуса, семантика крейта).
                Ok(TransportStream::PlainH2(Box::new(
                    aeris_h2::h2_connect(stream, &config)
                        .await
                        .map_err(ConnectError::H2)?,
                )))
            }
            // Недостижимо: vless-разбор отсекает mkcp; xhttp —
            // ранний возврат выше (сессия TLS-only, под-срез Q12-b).
            NodeNetwork::Mkcp => Err(ConnectError::Unsupported("mkcp (dial path)")),
            NodeNetwork::XHttp => Err(ConnectError::Unsupported(
                "plaintext network (xhttp session path is TLS-only)",
            )),
        };
    }
    // Destructure: `tls_sni`/`tls_cfg` уходят в диал, опции апгрейда —
    // в `TransportUpgrade` (VLESS kcp-ветку не имеет — `network ==
    // Mkcp` отсекается на разборе (`from_proxy_json`); блок инертен).
    let VlessDialPlan {
        tls_sni,
        tls_cfg,
        ws_options,
        http,
        gun,
        h2,
    } = vless_dial_plan(spec, tls)?;
    // XHTTP-3: диспетч XHTTP — ЗДЕСЬ (полная спека ноды): сессия
    // XHTTP владеет собственным TCP+TLS+h2 (`HttpClient`) ИЛИ
    // рекорд-пампом REALITY-ног (`connect_xhttp_session`:
    // паритет-фоллоу-аут 3; single-exchange форма —
    // `connect_xhttp_reality*`), общий TCP-цикл [`dial_transport`]
    // к ней неприменим (паритет mihomo `Client.Dial`: сессия 1:1 на
    // туннель, VLESS-слой садится СВЕРХУ дуплекс-сессии). Граница
    // композиции: shadow-tls V2 — фрейминг-поверхность
    // `dial_transport` (не rustls-конфиг) — честный отказ;
    // V1/ECH/trust — конфиг-уровень (rustls-семантика): композиция
    // через план (`tls_cfg`).
    if spec.network == NodeNetwork::XHttp {
        if spec
            .shadow_tls
            .as_ref()
            .is_some_and(|s| s.version == aeris_shadowtls_core::Version::V2)
        {
            return Err(ConnectError::Unsupported("shadow-tls v2 over xhttp"));
        }
        let options = spec
            .xhttp_opts
            .clone()
            .map(|boxed| *boxed)
            .unwrap_or_default();
        let session =
            xhttp_session::connect_xhttp_session(spec, tls_cfg, &options, node_resolver, pool)
                .await?;
        return Ok(TransportStream::XHttp(Box::new(session)));
    }
    dial_transport(
        transport,
        &spec.server,
        spec.port,
        &spec.dial,
        spec.network,
        tls_sni,
        &tls_cfg,
        TransportUpgrade {
            ws: ws_options.as_ref(),
            http,
            gun,
            h2,
            mkcp: None,
        },
        // Срез 12-43d P4: `shadow-tls-opts` vless-носителя ОБСЛУЖИВАЕТСЯ
        // (паритет mihomo `vless.go:74` + `StreamTLSConn`-ветка
        // аддонов): v1 — конфиг уже запинен `vless_client_tls`, здесь
        // инертна; v2 — tee-хеш + фрейминг в диал-пути (сети — только
        // tcp/ws/grpc, гард в [`dial_transport`]).
        spec.shadow_tls.as_ref(),
        // M-15б-2б: шов нодного резолвера (паритет
        // `ProxyServerHostResolver`) — вызывающая сторона.
        node_resolver,
    )
    .await
}

/// Диал + транспортный апгрейд VLESS-узла НАД стримом несущего
/// (срез 12-40 C23c — каскад `dialer-proxy`: паритет mihomo
/// `adapter/outbound/base.go:212-215` — `DialerProxy != ""` ⇒ нижний
/// `net.Conn` берётся из `proxydialer.NewByName`, протокольный стек
/// (TLS + апгрейд) ложится ПОВЕРХ него). PLAN-фаза — общая
/// ([`vless_dial_plan`]); адреса/резолв несущего — за вызывающей
/// стороной (она же владеет сессией несущего).
async fn dial_node_stream_carried<S>(
    spec: &NodeSpec,
    carrier: S,
    tls: &Arc<ClientConfig>,
) -> Result<TransportStream, ConnectError>
where
    S: CarriedStream,
{
    // AUD-T3A-09 + AUD-Q12: plaintext carried (`tls: false`) —
    // стрим несущего консумируется БЕЗ TLS-обёртки (паритет
    // `streamTLSConn`); Q12 паритет-расширение: апгрейды
    // (ws/http/grpc/h2) ложатся на СТРИМ НЕСУЩЕГО (та же матрица,
    // что и TLS-ветка; боксинг — на границе enum). xHTTP остаётся
    // TLS-only (под-срез Q12-b); mkcp — UDP-путь (vless-разбор
    // отсекает). Честный отказ, не тихий даунгрейд.
    if !spec.tls {
        let upgrade = vless_upgrade_options(spec)?;
        let boxed: Box<dyn CarriedStream> = match spec.network {
            NodeNetwork::Tcp => Box::new(carrier),
            NodeNetwork::Ws => {
                let opts = upgrade
                    .ws
                    .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
                Box::new(
                    aeris_websocket::upgrade(carrier, &opts)
                        .await
                        .map_err(ConnectError::Websocket)?,
                )
            }
            NodeNetwork::Http => {
                let params = upgrade
                    .http
                    .ok_or(ConnectError::Unsupported("http params (network=http)"))?;
                Box::new(plain_http::PlainHttpStream::new(carrier, params))
            }
            NodeNetwork::Grpc => {
                let config = upgrade
                    .gun
                    .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
                Box::new(
                    aeris_gun::gun_connect(carrier, &config)
                        .await
                        .map_err(ConnectError::Gun)?,
                )
            }
            NodeNetwork::H2 => {
                let config = upgrade
                    .h2
                    .ok_or(ConnectError::Unsupported("h2 params (network=h2)"))?;
                Box::new(
                    aeris_h2::h2_connect(carrier, &config)
                        .await
                        .map_err(ConnectError::H2)?,
                )
            }
            // xhttp — сессия TLS-only (под-срез Q12-b); mkcp —
            // vless-разбор отсекает.
            NodeNetwork::XHttp | NodeNetwork::Mkcp => {
                return Err(ConnectError::Unsupported("network (carried dial path)"));
            }
        };
        return Ok(TransportStream::Carried(boxed));
    }
    let VlessDialPlan {
        tls_sni,
        tls_cfg,
        ws_options,
        http,
        gun,
        h2,
    } = vless_dial_plan(spec, tls)?;
    // TLS-хендшейк над стримом несущего (паритет обычной ветки
    // `dial_transport`: SNI/ALPN — план узла).
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls_cfg));
    let tls_stream = connector
        .connect(tls_sni, carrier)
        .await
        .map_err(ConnectError::Tls)?;
    // Апгрейд по сети узла — та же матрица, что и транспортный путь;
    // результат — в [`TransportStream::Carried`] (динамизация по
    // границе enum — единственный шов единообразного продукта).
    let upgrade = TransportUpgrade {
        ws: ws_options.as_ref(),
        http,
        gun,
        h2,
        mkcp: None,
    };
    let boxed: Box<dyn CarriedStream> = match spec.network {
        NodeNetwork::Tcp => Box::new(tls_stream),
        NodeNetwork::Ws => {
            let opts = upgrade
                .ws
                .ok_or(ConnectError::Unsupported("ws upgrade options (network=ws)"))?;
            Box::new(
                aeris_websocket::upgrade(tls_stream, opts)
                    .await
                    .map_err(ConnectError::Websocket)?,
            )
        }
        NodeNetwork::Http => {
            let params = upgrade
                .http
                .ok_or(ConnectError::Unsupported("http params (network=http)"))?;
            Box::new(plain_http::PlainHttpStream::new(tls_stream, params))
        }
        NodeNetwork::Grpc => {
            let config = upgrade
                .gun
                .ok_or(ConnectError::Unsupported("gun params (network=grpc)"))?;
            // GUN-хендшейк (ленивая фаза статуса — семантика крейта).
            Box::new(
                aeris_gun::gun_connect(tls_stream, &config)
                    .await
                    .map_err(ConnectError::Gun)?,
            )
        }
        NodeNetwork::H2 => {
            let config = upgrade
                .h2
                .ok_or(ConnectError::Unsupported("h2 params (network=h2)"))?;
            Box::new(
                aeris_h2::h2_connect(tls_stream, &config)
                    .await
                    .map_err(ConnectError::H2)?,
            )
        }
        // xhttp — персистентный транспорт с СОБСТВЕННЫМ диалом
        // (TCP+TLS+h2 внутри HttpClient; XHTTP-3): поверхность
        // HTTP-клиента над ВНЕШНИМ конном несущего не заведена —
        // паритет-вопрос к эталону (фоллоу-аут). mkcp — UDP-путь
        // (vless-разбор отсекает). Честный отказ, не тихий даунгрейд.
        NodeNetwork::XHttp | NodeNetwork::Mkcp => {
            return Err(ConnectError::Unsupported("network (carried dial path)"));
        }
    };
    Ok(TransportStream::Carried(boxed))
}

/// Establish a VLESS connection to `spec` over a CARRIED stream (срез
/// 12-40 C23c — каскад `dialer-proxy`): протокольный стек (TLS +
/// транспортный апгрейд + VLESS-заголовок) ложится на стрим несущего
/// прокси, ПРЕДОСТАВЛЕННЫЙ вызывающей стороной (паритет mihomo
/// `base.go:212-215`: `DialerProxy != ""` ⇒ диал через
/// `proxydialer.NewByName`). Зеркало [`connect_node`] для
/// вызывающей стороны нижнего `net.Conn`.
pub async fn connect_node_carried<S>(
    spec: &NodeSpec,
    carrier: S,
    tls: Arc<ClientConfig>,
) -> Result<aeris_vless::client::VlessSession<TransportStream>, ConnectError>
where
    S: CarriedStream,
{
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream_carried(spec, carrier, &tls).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (каскад
    // `dialer-proxy` — шов не меняется: шифрование верхний слой).
    let stream = apply_node_encryption(spec, stream).await?;
    connect_over(
        stream,
        VlessRequestConfig {
            account_id,
            target: VlessTarget {
                address,
                port: spec.target.port,
            },
            vision: spec.vision,
        },
    )
    .await
    .map_err(ConnectError::Protocol)
}

/// Establish a VLESS **UDP** session over a CARRIED stream (UDP-зеркало
/// [`connect_node_carried`]; каскад `dialer-proxy` — срез 12-40 C23c):
/// UDP-ассоциация несётся поверх стрима несущего прокси (паритет:
/// нижний `net.Conn` — из `proxydialer`, сессия — поверх).
///
/// 12-43 P1: нодный флаг `udp` гейтит путь (зеркало [`connect_node_udp`])
/// — отказ [`ConnectError::Unsupported`] ДО диала несущего стрима.
///
/// AUD-T3A-06: `spec.packet_addr` — честный [`ConnectError::Unsupported`]
/// ДО диала несущего стрима (зеркало гейта [`connect_node_udp`]).
pub async fn connect_node_udp_carried<S>(
    spec: &NodeSpec,
    carrier: S,
    tls: Arc<ClientConfig>,
) -> Result<aeris_vless::client::VlessUdpSession<TransportStream>, ConnectError>
where
    S: CarriedStream,
{
    // 12-43 P1: !udp → отказ ДО диала несущего стрима (зеркало
    // `connect_node_udp`).
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    // AUD-T3A-06: packet-addr-ветка — честный Unsupported ДО диала
    // несущего стрима (зеркало [`connect_node_udp`]).
    if spec.packet_addr {
        return Err(ConnectError::Unsupported("packet-addr framing (dial path)"));
    }
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream_carried(spec, carrier, &tls).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (единый путь
    // TCP/UDP — паритет `streamConnContext`).
    let stream = apply_node_encryption(spec, stream).await?;
    connect_over_udp(
        stream,
        VlessRequestConfig {
            account_id,
            target: VlessTarget {
                address,
                port: spec.target.port,
            },
            // Ignored for UDP (документ `connect_over_udp`); passed
            // through (зеркало `connect_node_udp`).
            vision: spec.vision,
        },
    )
    .await
    .map_err(ConnectError::Protocol)
}

/// Establish a VLESS **XUDP** session over a CARRIED stream (срез
/// 12-44 P2 — каскадное зеркало [`connect_node_xudp`]: XUDP-сессия
/// поверх стрима несущего прокси, гейты — те же три, порядок тот
/// же; отказ ДО диала несущего стрима).
pub async fn connect_node_xudp_carried<S>(
    spec: &NodeSpec,
    carrier: S,
    tls: Arc<ClientConfig>,
) -> Result<vless_xudp::VlessXudpSession<TransportStream>, ConnectError>
where
    S: CarriedStream,
{
    // Гейты — зеркало `connect_node_xudp` (порядок тот же).
    if !spec.udp {
        return Err(ConnectError::Unsupported(
            "UDP connection requires udp: true",
        ));
    }
    if spec.packet_addr {
        return Err(ConnectError::Unsupported("packet-addr framing (dial path)"));
    }
    if !spec.xudp {
        return Err(ConnectError::Unsupported(
            "xudp session requires an xudp node",
        ));
    }
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream_carried(spec, carrier, &tls).await?;
    // 12-49C P5: шифрование ПОВЕРХ результата транспорта (XUDP-сессия —
    // консумент).
    let stream = apply_node_encryption(spec, stream).await?;
    vless_xudp::connect_over_xudp(stream, &account_id, spec.target.port, &address, [0u8; 8])
        .await
        .map_err(ConnectError::Xudp)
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

    // 3. TLS client config (caller-supplied; SNI override when set). A FRESH
    //    client per request mirrors the reference `Dial`-per-post semantics
    //    (`splithttp/dialer.go`: every PostPacket dials a new connection);
    //    hyper's h1 pool would otherwise reuse a connection the XHTTP hub has
    //    already closed between paced posts.
    let config = HttpClientConfig {
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        server_name: spec.server_name.clone(),
        timeout_secs: Some(30),
        // Phase B: per-browser fingerprint drives the h2 SETTINGS set + the
        // rustls ClientHello order inside HttpClient::new.
        fingerprint: spec.fingerprint.clone(),
        // Тестовый контур packet-up: PING-луп не запрошен (5а).
        h2_keep_alive: None,
        // AUD-T3B-06: окно приёма стрима (max-receive-buffer-per-stream;
        // дефолт/0 — окно отпечатка).
        h2_stream_window: xhttp_h2_stream_window(settings.max_receive_buffer_per_stream()),
    };

    // 4. GET downlink runs CONCURRENTLY with the POST loop (try_join). The
    //    reference server buffers uploaded packets in a bounded queue
    //    (`splithttp/upload_queue.go`, capacity `scMaxBufferedPosts`,
    //    default 16) and only drains it once the GET binds the session; the
    //    reference dialer therefore opens the GET before/while posting
    //    (`splithttp/dialer.go` goroutines). Sequential POST-then-GET
    //    deadlocks as soon as the queue fills (`Push` blocks → server 500
    //    after the 30s session reaper, `hub.go` `upsertSession`).
    let get_req = prepare_download_request(&settings, &target, &session_id, &mut rng)
        .map_err(ConnectError::XHttp)?;
    // Response carries only the response header + echoed uplink data.
    let min_bytes = 2 + uplink_payload.len();
    let downlink_fut = async {
        let client = HttpClient::with_tls_config(config.clone(), (*tls).clone())
            .map_err(ConnectError::XHttp)?;
        // Chromium-fingerprinted h2 path (D-35 slice 2): fresh TCP+TLS+h2
        // with the Chromium SETTINGS set, mirroring the reference Dial-per-get.
        client
            .execute_chromium_h2(&get_req, &target, min_bytes, Duration::from_secs(15))
            .await
            .map_err(ConnectError::XHttp)
    };

    // 5. POST uplink (packet-up), chunked per `scMaxEachPostBytes` and paced
    //    per `scMinPostsIntervalMs` — parity with the reference seq loop
    //    (`splithttp/dialer.go`: sleep(rand_ms - time.Since(lastWrite))
    //    between consecutive posts). The reference sends posts concurrently;
    //    sequential paced posts are wire-identical and simpler to prove.
    let max_each = settings
        .sc_max_each_post_bytes()
        .rand(&mut rng)
        .map_err(ConnectError::XHttp)?;
    let min_interval = settings.sc_min_posts_interval_ms();
    let posts_fut = async {
        let mut last_write: Option<tokio::time::Instant> = None;
        for (chunk_index, chunk) in payload
            .chunks(usize::try_from(max_each).unwrap_or(usize::MAX))
            .enumerate()
        {
            let seq = u64::try_from(chunk_index).map_err(|_| {
                ConnectError::XHttp(aeris_xhttp::Error::InvalidRange { field: "seq-index" })
            })?;
            if min_interval.from > 0 {
                let interval_ms = min_interval.rand(&mut rng).map_err(ConnectError::XHttp)?;
                let target_gap = Duration::from_millis(u64::from(interval_ms));
                if let Some(lw) = last_write {
                    let elapsed = lw.elapsed();
                    if elapsed < target_gap {
                        tokio::time::sleep(target_gap - elapsed).await;
                    }
                }
            }
            let post_req =
                prepare_packet_request(&settings, &target, &session_id, seq, chunk, &mut rng)
                    .map_err(ConnectError::XHttp)?;
            let client = HttpClient::with_tls_config(config.clone(), (*tls).clone())
                .map_err(ConnectError::XHttp)?;
            client
                .execute_chromium_h2(&post_req, &target, 0, Duration::from_secs(15))
                .await
                .map_err(ConnectError::XHttp)?;
            last_write = Some(tokio::time::Instant::now());
        }
        Ok(())
    };

    let (_, body) = tokio::try_join!(posts_fut, downlink_fut)?;

    // 6. Decode VLESS response header; return trailing downlink bytes.
    let (_response, offset) =
        aeris_vless::decode_response_header(&body, 0).map_err(ConnectError::Protocol)?;
    Ok(body[offset..].to_vec())
}

/// Establish a VLESS-over-REALITY exchange and return the downlink payload
/// bytes (after the VLESS response header).
///
/// Flow (mirrors the proven `aeris-reality` interop path, clean room D-26):
/// resolve the server → TCP connect (dual-stack, address-by-address) →
/// `aeris_reality::reality_exchange` (sealed ClientHello + live HMAC
/// certificate verification, D-33 record hook) → send the VLESS request +
/// uplink payload as one protected record → accumulate decrypted records →
/// decode the VLESS response header → return trailing downlink bytes.
///
/// The REALITY credentials must be present on the spec (`reality-opts`);
/// without them this fails closed as [`ConnectError::Unsupported`]. The
/// account UUID and REALITY keys are secret: never logged, never in errors.
///
/// # Errors
///
/// [`ConnectError::Unsupported`] when the spec carries no `reality-opts`;
/// [`ConnectError::Protocol`] for VLESS codec failures;
/// [`ConnectError::Reality`] for handshake/data-path failures (field paths
/// only); [`ConnectError::Resolve`]/[`ConnectError::Transport`] for address
/// resolution and socket failures.
pub async fn connect_reality(
    spec: &NodeSpec,
    uplink_payload: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<u8>, ConnectError> {
    let reality = spec
        .reality
        .as_ref()
        .ok_or(ConnectError::Unsupported("reality-opts"))?;
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;

    // VLESS request payload: header (target) + application data.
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
    // Response carries only the response header + echoed uplink data — the
    // request header is never echoed back.
    let needed = 2 + uplink_payload.len();

    // A1: единая конструкция ([`build_reality_config`] — извлечена из
    // этого места, поведение идентично).
    let reality_config = build_reality_config(
        reality,
        &spec.server,
        spec.server_name.as_deref(),
        spec.fingerprint.as_deref(),
    );

    let addrs = resolve_server(&spec.server, spec.port, spec.dial.ip_version).await?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`dial_policy`]); протокольный отказ на доступном адресе
    // авторитетен (без retry по семействам — паритет connect_node).
    let mut stream = basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await?;
    // Protocol failure on a reachable address is authoritative (no retry
    // across families of the same node), matching connect_node.
    let acc = aeris_reality::reality_exchange(
        &mut stream,
        &reality_config,
        deadline,
        move |conn, stream| {
            Box::pin(async move {
                aeris_reality::send_record(conn, stream, &payload).await?;
                aeris_reality::recv_records(conn, stream, needed, deadline).await
            })
        },
    )
    .await
    .map_err(ConnectError::Reality)?;

    let (_response, offset) =
        aeris_vless::decode_response_header(&acc, 0).map_err(ConnectError::Protocol)?;
    Ok(acc[offset..].to_vec())
}

/// Extract `xhttp-opts` from a proxy JSON value into [`XHttpOptions`].
///
/// The connect layer must dial with the node's own transport settings
/// (explicit `mode` + custom `path`), never with hardcoded defaults — a
/// mismatched path is rejected by the reference hub. Absent fields fall
/// back to reference defaults (`mode: ""` → auto-resolution, `path:
/// "/xhttp"` per `GetNormalizedPath`).
#[must_use]
pub fn xhttp_options_from_proxy(proxy: &serde_json::Value) -> aeris_xhttp::XHttpOptions {
    let opts = proxy.get("xhttp-opts");
    let str_field = |key: &str| {
        opts.and_then(|o| o.get(key))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    aeris_xhttp::XHttpOptions {
        mode: str_field("mode"),
        path: {
            let p = str_field("path");
            if p.is_empty() { "/xhttp".to_owned() } else { p }
        },
        ..Default::default()
    }
}

/// Establish a VLESS-over-XHTTP (stream-one) connection through the REALITY
/// record layer and return the downlink payload bytes (after the VLESS
/// response header). This is the owner production shape (Remnawave node:
/// VLESS + XHTTP stream-one + REALITY), assembled from the proven blocks:
///
/// ```text
/// NodeSpec ─► TCP ─► reality_exchange (sealed ClientHello + live HMAC
///          ─► RealityStream adapter (AsyncRead/Write over torajs-tls
///            records) ─► chromium_h2_exchange_inline (Chromium SETTINGS,
///            HEADERS priority, no spawn — borrowed stream) ─► VLESS bytes
/// ```
///
/// Fail-closed decisions:
/// - `reality-opts` absent → [`ConnectError::Unsupported`];
/// - resolved mode is not stream-one → `Unsupported` (stream-up/packet-up
///   over REALITY are parity follow-ups; the reference `auto` resolution
///   for a REALITY node without download settings is stream-one,
///   `aeris_xhttp::mode::effective_mode`);
/// - h3/QUIC transport with REALITY is structurally unsupported by the
///   reference (Xray `splithttp/hub.go` @ `cb0b20e`: the `goreality`
///   listener wraps only the TCP branch, lines 554–563) — never dial;
/// - the REALITY HMAC verifier is live (fail-closed): a successful return
///   proves the peer holds the REALITY private key, not a silent fallback
///   to the camo target.
///
/// # Errors
///
/// [`ConnectError::Unsupported`] for missing credentials / unsupported mode;
/// [`ConnectError::XHttp`] for wire-format and exchange failures;
/// [`ConnectError::Reality`] for handshake failures; [`ConnectError::Protocol`]
/// for VLESS codec failures; resolve/transport errors for address issues.
pub async fn connect_xhttp_reality(
    spec: &NodeSpec,
    options: &aeris_xhttp::XHttpOptions,
    uplink_payload: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<u8>, ConnectError> {
    use aeris_xhttp::request::prepare_stream_request;
    use aeris_xhttp::{RequestTarget, SystemRng, XHttpSettings};
    use aeris_xhttp_transport::client::build_h2_request;
    use aeris_xhttp_transport::h2_chromium::{expect_success_h2, h2_exchange_inline_with_profile};
    use bytes::Bytes;

    // 1. Credentials + mode resolution (reference semantics: a REALITY node
    //    without separate download settings resolves to stream-one).
    let reality = spec
        .reality
        .as_ref()
        .ok_or(ConnectError::Unsupported("reality-opts"))?;
    let mode = aeris_xhttp::mode::effective_mode(&options.mode, true, false)
        .map_err(ConnectError::XHttp)?;
    if mode != aeris_xhttp::mode::Mode::StreamOne {
        return Err(ConnectError::Unsupported(
            "xhttp mode over reality (only stream-one proven)",
        ));
    }

    // 2. VLESS request payload: header (target) + application data.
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
    // Response carries the response header + echoed uplink data.
    let min_bytes = 2 + uplink_payload.len();

    // 3. XHTTP settings + prepared request. Stream-one carries NO session
    //    id (reference `dialer.go:358-360`: `sessionId := ""` unless mode
    //    != stream-one); a session id would make the reference hub classify
    //    the uplink as stream-up and reject it under mode=stream-one
    //    (`hub.go:203-209`). The uplink method (POST) carries the VLESS
    //    body; the response streams back on the same exchange.
    let settings = XHttpSettings::try_new(options).map_err(ConnectError::XHttp)?;
    let target = RequestTarget {
        scheme: "https".to_owned(),
        host: format!("{}:{}", spec.server, spec.port),
    };
    let mut rng = SystemRng;
    let session_id = String::new(); // stream-one: no session (proven above)
    let prepared = prepare_stream_request(&settings, &target, &session_id, &mut rng)
        .map_err(ConnectError::XHttp)?;
    // Chromium HEADERS stream priority (fork patch surface, `c2920ca`).
    let request = build_h2_request(&prepared, &target).map_err(ConnectError::XHttp)?;
    let body = Bytes::from(payload);

    // A1: единая конструкция ([`build_reality_config`] — поведение
    // идентично извлечённому инлайн-виду).
    let reality_config = build_reality_config(
        reality,
        &spec.server,
        spec.server_name.as_deref(),
        spec.fingerprint.as_deref(),
    );

    // Phase B: per-browser profile drives the h2 SETTINGS set of the inline
    // exchange (Firefox capture 23.12; Chromium otherwise).
    // Phase C: randomized names pick a card from the weighted pool; fixed
    // names resolve deterministically. h2 SETTINGS follow the picked card.
    let profile =
        aeris_tls::fingerprints::resolve_for_connection(spec.fingerprint.as_deref().unwrap_or(""))
            .0;
    // AUD-T3B-06: окно приёма стрима инлайн h2-ноги
    // (max-receive-buffer-per-stream; дефолт/0 — окно отпечатка).
    let stream_window = xhttp_h2_stream_window(settings.max_receive_buffer_per_stream());

    // 4. Resolve + dial; protocol failure on a reachable address is
    //    authoritative (no cross-family retry), matching connect_node.
    let addrs = resolve_server(&spec.server, spec.port, spec.dial.ip_version).await?;
    // 12-43c N2: гонка/серийный диал адресов (гейт `tcp-concurrent` —
    // [`dial_policy`]); протокольный отказ на доступном адресе
    // авторитетен (без cross-family retry), паритет connect_node.
    let mut stream = basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await?;
    let acc = aeris_reality::reality_exchange(
        &mut stream,
        &reality_config,
        deadline,
        move |conn, tcp| {
            Box::pin(async move {
                // Adapter borrows conn+tcp from this closure frame; the
                // inline h2 driver needs no `Send`/`'static`. The xhttp
                // result is nested inside the REALITY error channel to
                // keep the closure's error type single-valued.
                let mut adapter = aeris_reality::stream::RealityStream::new(conn, tcp);
                Ok(h2_exchange_inline_with_profile(
                    &mut adapter,
                    request,
                    Some(body),
                    min_bytes,
                    std::time::Duration::from_secs(15),
                    profile,
                    // AUD-T3B-06: окно приёма стрима.
                    stream_window,
                )
                .await)
            })
        },
    )
    .await
    .map_err(ConnectError::Reality)?;

    // Unwrap the nested result: the exchange itself may fail (xhttp
    // wire errors) while the REALITY handshake succeeded.
    let (status, body_bytes) = acc.map_err(ConnectError::XHttp)?;
    expect_success_h2(status).map_err(ConnectError::XHttp)?;
    // Contract parity with `connect_reality`: return the RAW downlink
    // bytes (VLESS response header included); the caller decodes the
    // response header and inspects the payload.
    Ok(body_bytes)
}

/// Establish a VLESS-over-XHTTP **stream-up** connection through REALITY.
///
/// Stream-up splits the pipe across two requests sharing one session id
/// (reference `splithttp/dialer.go:441-468` + `hub.go:158-209`):
/// - a long-lived **GET** download stream (`path/{sessionId}`) that carries
///   the target's response;
/// - a **POST** upload stream (`path/{sessionId}`, `Content-Type:
///   application/grpc`) that carries the VLESS request header + uplink body.
///
/// The hub pairs them by session id and rejects uplink POSTs unless the
/// inbound mode is `stream-up`/`auto` (`hub.go:203-209`), so this path
/// requires the node to configure `mode: stream-up` explicitly — an
/// auto-resolved dial with REALITY lands on stream-one instead
/// (`dialer.go:347-356`), which `connect_xhttp_reality` serves.
///
/// The REALITY HMAC verifier stays live on both connections (fail-closed):
/// a successful return proves the peer holds the private key.
///
/// # Errors
///
/// [`ConnectError::Unsupported`] when the effective mode is not stream-up
/// or credentials are missing; [`ConnectError::XHttp`] for wire-format and
/// exchange failures; [`ConnectError::Reality`] for handshake failures;
/// [`ConnectError::Protocol`] for VLESS codec failures.
pub async fn connect_xhttp_reality_stream_up(
    spec: &NodeSpec,
    options: &aeris_xhttp::XHttpOptions,
    uplink_payload: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<u8>, ConnectError> {
    connect_xhttp_reality_split(
        spec,
        options,
        uplink_payload,
        deadline,
        aeris_xhttp::mode::Mode::StreamUp,
    )
    .await
}

/// Establish a VLESS-over-XHTTP **packet-up** connection through REALITY.
///
/// Same split topology as stream-up (GET download + POST upload paired by
/// session id on `path/{sessionId}/{seq}`, reference `hub.go:240-250`), but
/// the upload carries the VLESS payload as a numbered packet (single chunk
/// `seq=0` for one-shot connects; multi-chunk pacing is a stage 7+ concern)
/// without the gRPC content type (`FillPacketRequest` precedent).
///
/// The reference never auto-resolves packet-up for REALITY nodes
/// (`dialer.go:347-356`), so this path requires the node's explicit
/// `mode: packet-up`. Downlink contract is empirical (23.12 interop):
/// identical to stream-up — the hub prefixes the target response with the
/// 2-byte VLESS response header.
///
/// # Errors
///
/// Mirrors [`connect_xhttp_reality_stream_up`].
pub async fn connect_xhttp_reality_packet_up(
    spec: &NodeSpec,
    options: &aeris_xhttp::XHttpOptions,
    uplink_payload: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<u8>, ConnectError> {
    connect_xhttp_reality_split(
        spec,
        options,
        uplink_payload,
        deadline,
        aeris_xhttp::mode::Mode::PacketUp,
    )
    .await
}

/// Shared split-topology engine for stream-up/packet-up over REALITY.
async fn connect_xhttp_reality_split(
    spec: &NodeSpec,
    options: &aeris_xhttp::XHttpOptions,
    uplink_payload: &[u8],
    deadline: std::time::Instant,
    expected: aeris_xhttp::mode::Mode,
) -> Result<Vec<u8>, ConnectError> {
    use aeris_xhttp::request::{
        prepare_download_request, prepare_packet_request, prepare_stream_request,
    };
    use aeris_xhttp::{RequestTarget, SystemRng, XHttpSettings};
    use aeris_xhttp_transport::client::build_h2_request;
    use aeris_xhttp_transport::h2_chromium::h2_exchange_inline_with_profile;
    use bytes::Bytes;

    let reality = spec
        .reality
        .as_ref()
        .ok_or(ConnectError::Unsupported("reality-opts"))?;
    // The split topology is only taken when the node configures it
    // explicitly; auto resolution with REALITY lands on stream-one
    // (reference semantics).
    let mode = aeris_xhttp::mode::effective_mode(&options.mode, true, false)
        .map_err(ConnectError::XHttp)?;
    if mode != expected {
        let reason = match expected {
            aeris_xhttp::mode::Mode::StreamUp => {
                "xhttp stream-up requires explicit mode: stream-up"
            }
            aeris_xhttp::mode::Mode::PacketUp => {
                "xhttp packet-up requires explicit mode: packet-up"
            }
            aeris_xhttp::mode::Mode::StreamOne => "xhttp stream-one uses connect_xhttp_reality",
        };
        return Err(ConnectError::Unsupported(reason));
    }

    // VLESS request payload (header + uplink body) for the upload stream.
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

    let settings = XHttpSettings::try_new(options).map_err(ConnectError::XHttp)?;
    let target = RequestTarget {
        scheme: "https".to_owned(),
        host: format!("{}:{}", spec.server, spec.port),
    };
    let mut rng = SystemRng;
    // Session id shared by both requests (reference: GenerateSessionID on
    // every non-stream-one dial, `dialer.go:358-361`).
    let session_id = settings
        .session_generator()
        .generate(&mut rng)
        .map_err(ConnectError::XHttp)?;

    // A1: единая конструкция ([`build_reality_config`] — поведение
    // идентично извлечённому инлайн-виду).
    let reality_config = build_reality_config(
        reality,
        &spec.server,
        spec.server_name.as_deref(),
        spec.fingerprint.as_deref(),
    );

    // Phase B: per-browser profile drives the h2 SETTINGS set of both inline
    // exchanges (Firefox capture 23.12; Chromium otherwise).
    // Phase C: randomized names pick a card from the weighted pool; fixed
    // names resolve deterministically. h2 SETTINGS follow the picked card.
    let profile =
        aeris_tls::fingerprints::resolve_for_connection(spec.fingerprint.as_deref().unwrap_or(""))
            .0;
    // AUD-T3B-06: окно приёма стрима для ОБОИХ инлайн h2-ног
    // (max-receive-buffer-per-stream ноды; дефолт/0 — окно отпечатка).
    let stream_window = xhttp_h2_stream_window(settings.max_receive_buffer_per_stream());

    let addrs = resolve_server(&spec.server, spec.port, spec.dial.ip_version).await?;
    // 12-43c N2: гонка/серийный диал (гейт `tcp-concurrent` —
    // [`dial_policy`]); ОБА диала гонятся НЕЗАВИСИМО (паритет эталона:
    // stream-up открывает два РАЗДЕЛЬНЫХ DialContext — каждый гонит
    // свои адреса; соединения download/upload независимы). Requests
    // строятся ОДИН раз: h2-запрос одноразов — потребитель только
    // победитель гонки.
    let download_req = build_h2_request(
        &prepare_download_request(&settings, &target, &session_id, &mut rng)
            .map_err(ConnectError::XHttp)?,
        &target,
    )
    .map_err(ConnectError::XHttp)?;
    let upload_req = match expected {
        aeris_xhttp::mode::Mode::PacketUp => build_h2_request(
            &prepare_packet_request(
                &settings,
                &target,
                &session_id,
                0, // single-chunk one-shot connect
                &payload,
                &mut rng,
            )
            .map_err(ConnectError::XHttp)?,
            &target,
        )
        .map_err(ConnectError::XHttp)?,
        _ => build_h2_request(
            &prepare_stream_request(&settings, &target, &session_id, &mut rng)
                .map_err(ConnectError::XHttp)?,
            &target,
        )
        .map_err(ConnectError::XHttp)?,
    };
    let upload_body = Bytes::from(payload.clone());
    let down_min = uplink_payload.len().max(1);
    // Копия списка для диала-загрузки (апблик-диал владеет оригиналом —
    // два независимых гонки-контекста).
    let download_addrs = addrs.clone();

    // Two independent REALITY connections, polled concurrently on this
    // thread (`tokio::join!` — no `spawn`, so the `!Send` inline exchange
    // stays usable). The upload callback deliberately does NOT await the
    // uplink response: the reference notes Xray does not flush it promptly
    // in stream-up mode (failures surface on the downlink stream); the
    // REALITY HMAC verifier stays live on both connections regardless.
    let download = async {
        let mut stream = basic_dial::race_dial(
            download_addrs,
            crate::dial_policy::tcp_concurrent(),
            |addr| {
                let dial = spec.dial.clone();
                async move { basic_dial::connect_node_stream(addr, &dial).await }
            },
        )
        .await?;
        let acc = aeris_reality::reality_exchange(
            &mut stream,
            &reality_config,
            deadline,
            move |conn, tcp| {
                Box::pin(async move {
                    let mut adapter = aeris_reality::stream::RealityStream::new(conn, tcp);
                    Ok(h2_exchange_inline_with_profile(
                        &mut adapter,
                        download_req,
                        None,
                        down_min,
                        std::time::Duration::from_secs(15),
                        profile,
                        // AUD-T3B-06: окно приёма стрима.
                        stream_window,
                    )
                    .await)
                })
            },
        )
        .await
        .map_err(ConnectError::Reality)?
        .map_err(ConnectError::XHttp)?;
        Ok::<(u16, Vec<u8>), ConnectError>(acc)
    };

    let upload = async {
        let mut stream =
            basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
                let dial = spec.dial.clone();
                async move { basic_dial::connect_node_stream(addr, &dial).await }
            })
            .await?;
        aeris_reality::reality_exchange(
            &mut stream,
            &reality_config,
            deadline,
            move |conn, tcp| {
                Box::pin(async move {
                    let mut adapter = aeris_reality::stream::RealityStream::new(conn, tcp);
                    aeris_xhttp_transport::h2_chromium::h2_send_uplink_headless_with_profile(
                        &mut adapter,
                        upload_req,
                        upload_body,
                        profile,
                        // AUD-T3B-06: окно приёма стрима.
                        stream_window,
                    )
                    .await
                    .map_err(|_| aeris_reality::Error::Handshake)
                })
            },
        )
        .await
        .map_err(ConnectError::Reality)?;
        Ok::<(), ConnectError>(())
    };

    // Агрегация — дом-форма прежнего цикла (приоритет ошибок сохранён):
    // down OK + up Err → ошибка вверхлика; down Err → его ошибка
    // (апбликовая — только фолбэк).
    let (down, up) = tokio::join!(download, upload);
    match down {
        Ok((_status, raw)) => match up {
            Ok(()) => {
                // Contract parity with `connect_xhttp_reality`: return the
                // RAW downlink (the hub prefixes the target response with
                // the 2-byte VLESS response header — empirical split-mode
                // interop 23.12); the caller decodes.
                Ok(raw)
            }
            Err(err) => Err(err),
        },
        Err(err) => Err(up.err().unwrap_or(err)),
    }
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
    use std::sync::Mutex;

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

    /// Build the inert transport + TLS pair the [`connect_node_udp`] shape
    /// tests need. The shapes fail closed BEFORE any dial/TLS, so these
    /// values are never touched (empty root store: no handshake is possible
    /// on these paths even if the code order ever changed).
    fn inert_transport_and_tls() -> (aeris_transport::Transport, Arc<ClientConfig>) {
        let transport = aeris_transport::Transport::new(aeris_transport::Settings::default())
            .expect("default transport settings");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        (transport, tls)
    }

    #[tokio::test]
    async fn connect_node_udp_rejects_malformed_uuid_before_dialing() {
        let mut spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target())
            .expect("minimal vless spec");
        spec.uuid = "not-a-uuid".to_owned();
        // 12-43 P1: гейт `!udp` — первое утверждение UDP-пути; фикстура
        // заявляет UDP, тест продолжает проверять порядок uuid-парсинга.
        spec.udp = true;
        let (transport, tls) = inert_transport_and_tls();
        // Fail-closed: the uuid parse precedes any dial — the inert
        // transport/TLS above can never be touched.
        let err = match connect_node_udp(&spec, &transport, tls, None, None).await {
            Err(err) => err,
            Ok(_) => panic!("malformed uuid must fail closed"),
        };
        assert!(matches!(err, ConnectError::InvalidUuid));
        // Diagnostics never carry the secret value (D-39 discipline).
        assert!(!err.to_string().contains("not-a-uuid"));
    }

    #[tokio::test]
    async fn connect_node_udp_rejects_invalid_target_before_dialing() {
        // Empty target host: the uuid is canonical, so the failure must come
        // from the target parse — again before any dial.
        let mut spec = NodeSpec::from_proxy_json(
            &proxy_json(minimal_vless()),
            TargetSpec {
                host: String::new(),
                port: 80,
            },
        )
        .expect("minimal vless spec");
        // 12-43 P1: гейт `!udp` — первое утверждение; фикстура заявляет
        // UDP, тест продолжает проверять порядок target-парсинга.
        spec.udp = true;
        let (transport, tls) = inert_transport_and_tls();
        let err = match connect_node_udp(&spec, &transport, tls, None, None).await {
            Err(err) => err,
            Ok(_) => panic!("empty target host must fail closed"),
        };
        assert!(matches!(err, ConnectError::InvalidTarget));
    }

    // ===== 12-44 P2: UDP-энкодинг sugar (паритет vless.go:476-487) =====

    #[test]
    fn sugar_table_matches_the_reference_switch() {
        // (packet_encoding, packet_addr_cfg, xudp_cfg) -> (packet_addr, xudp)
        // — точная копия эталонного switch @ vless.go:476-487.
        let cases: [(Option<&str>, bool, bool, bool, bool); 9] = [
            // ПУСТО/отсутствует → default-ветка: XUDP=true.
            (None, false, false, false, true),
            // Явный "xudp" → XUDP=true.
            (Some("xudp"), false, false, false, true),
            // Неизвестное значение → default-ветка (эталон: любой
            // не-packet-addr → XUDP).
            (Some("weird"), false, false, false, true),
            // Регистр ЧУВСТВИТЕЛЕН (Go switch): "XUDP" — НЕ packet-
            // -addr → default → XUDP=true.
            (Some("XUDP"), false, false, false, true),
            // "packetaddr"/"packet" → packet-addr-ветка, XUDP=false.
            (Some("packetaddr"), false, false, true, false),
            (Some("packet"), false, false, true, false),
            // "PacketAddr" (регистр) → НЕ packet-ветка → default → XUDP.
            (Some("PacketAddr"), false, false, false, true),
            // Конфиг-ключ packet-addr + default-энкодинг → XUDP НЕ
            // включается (!PacketAddr-гейт), packet-addr сохраняется.
            (None, true, false, true, false),
            // XUDP гасит packet-addr (эталон :485-487): явный xudp-
            // ключ + packet-encoding=packet → XUDP-ветка? НЕТ:
            // packet-ветка срабатывает ПЕРВОЙ → XUDP=false; а
            // xudp_cfg=true + "" → XUDP=true, packet-addr=false.
            (None, true, true, false, true),
        ];
        for (encoding, packet_addr, xudp, want_addr, want_xudp) in cases {
            let (got_addr, got_xudp) = sugar_udp_encoding(encoding, packet_addr, xudp);
            assert_eq!(
                (got_addr, got_xudp),
                (want_addr, want_xudp),
                "sugar({encoding:?}, {packet_addr}, {xudp})"
            );
        }
    }

    #[test]
    fn parse_reads_the_encoding_trio_with_sugar() {
        // Профиль-кейс: `packet-encoding: xudp` → xudp=true.
        let card = {
            let mut card = minimal_vless();
            card["packet-encoding"] = serde_json::json!("xudp");
            card
        };
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("spec");
        assert!(spec.xudp && !spec.packet_addr);
        // ПУСТО (ключа нет) → default-ветка sugar'а → xudp=true
        // (паритет: эталонный vless БЕЗ packet-encoding — XUDP).
        let spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target()).expect("spec");
        assert!(spec.xudp && !spec.packet_addr);
        // `packetaddr` → packet-addr-ветка.
        let card = {
            let mut card = minimal_vless();
            card["packet-encoding"] = serde_json::json!("packetaddr");
            card
        };
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("spec");
        assert!(spec.packet_addr && !spec.xudp);
        // Нестрогий тип → InvalidField (строгий парсинг, прецедент udp).
        let card = {
            let mut card = minimal_vless();
            card["packet-encoding"] = serde_json::json!(true);
            card
        };
        assert!(matches!(
            NodeSpec::from_proxy_json(&proxy_json(card), target()),
            Err(ConnectError::InvalidField("proxies[].packet-encoding"))
        ));
    }

    #[tokio::test]
    async fn connect_node_xudp_gates_before_dialing() {
        // Порядок гейтов (первое утверждение пути): !udp →
        // packet_addr → !xudp. Фикстура минимальна (tls: true и т.д.).
        let mut spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target())
            .expect("minimal vless spec");
        let (transport, tls) = inert_transport_and_tls();
        // 1) !udp → отказ.
        let err = match connect_node_xudp(&spec, &transport, tls.clone(), None, None).await {
            Err(err) => err,
            Ok(_) => panic!("!udp must fail closed"),
        };
        assert!(matches!(err, ConnectError::Unsupported(_)));
        // 2) udp + packet-addr → packet-addr-гейт (отдельный трек).
        spec.udp = true;
        spec.packet_addr = true;
        let err = match connect_node_xudp(&spec, &transport, tls.clone(), None, None).await {
            Err(err) => err,
            Ok(_) => panic!("packet-addr must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("packet-addr framing (dial path)")
        ));
        // 3) udp + !xudp → xudp-гейт.
        spec.packet_addr = false;
        spec.xudp = false;
        let err = match connect_node_xudp(&spec, &transport, tls, None, None).await {
            Err(err) => err,
            Ok(_) => panic!("!xudp must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("xudp session requires an xudp node")
        ));
    }

    /// Карточка ноды с явно заданным `udp` (12-43 P1 — фикстуры гейта
    /// и строгого парсинга).
    fn card_with_udp(card: serde_json::Value, udp: serde_json::Value) -> serde_json::Value {
        let mut card = card;
        card.as_object_mut()
            .expect("object")
            .insert("udp".to_owned(), udp);
        card
    }

    #[tokio::test]
    async fn connect_node_udp_requires_node_udp_flag() {
        // 12-43 P1: гейт `!udp` — отказ ДО любого диала (прецедент
        // trojan.rs:969-973 / shadowsocks2022.rs:594-598). Кейс 1:
        // ключ ОТСУТСТВУЕТ (дефолт false); кейс 2: явный `udp: false`.
        // Инертный транспорт/TLS не трогается: гейт — первое
        // утверждение пути.
        for card in [
            minimal_vless(),
            card_with_udp(minimal_vless(), serde_json::Value::Bool(false)),
        ] {
            let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("vless spec");
            let (transport, tls) = inert_transport_and_tls();
            let err = match connect_node_udp(&spec, &transport, tls, None, None).await {
                Err(err) => err,
                Ok(_) => panic!("нода без udp:true должна отклоняться"),
            };
            assert!(matches!(err, ConnectError::Unsupported(_)));
        }
    }

    /// AUD-T3A-06: узел `packet-encoding: packetaddr` (sugar →
    /// `packet_addr=true, xudp=false`) — UDP-путь отклоняет ЧЕСТНЫМ
    /// [`ConnectError::Unsupported`] ДО диала, а не падает СКРЫТНО в
    /// обычный UDP-датаграммный фрейминг (док [`NodeSpec::packet_addr`]:
    /// «до него — Unsupported-гейт на UDP-диале»; PARITY VLESS-строка:
    /// packetaddr-фрейминг — отдельный трек, документированный гейт).
    /// Зеркало: прямой путь + каскадный (`dialer-proxy`).
    #[tokio::test]
    async fn connect_node_udp_rejects_packet_addr_before_dialing() {
        let card = {
            let mut card = minimal_vless();
            card["packet-encoding"] = serde_json::json!("packetaddr");
            card_with_udp(card, serde_json::Value::Bool(true))
        };
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("spec");
        // Sugar-вердикт ноды: packet-addr-ветка (xudp=false).
        assert!(spec.packet_addr && !spec.xudp);
        let (transport, tls) = inert_transport_and_tls();
        // 1) Прямой путь: гейт — первое утверждение после `!udp`;
        // инертный транспорт/TLS не трогается.
        let err = match connect_node_udp(&spec, &transport, tls.clone(), None, None).await {
            Err(err) => err,
            Ok(_) => panic!("packet-addr must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("packet-addr framing (dial path)")
        ));
        // 2) Каскадный путь (dialer-proxy): зеркало гейта — отказ ДО
        // диала несущего стрима (пустой duplex не консумируется).
        let (carrier, _sink) = tokio::io::duplex(64);
        let err = match connect_node_udp_carried(&spec, carrier, tls).await {
            Err(err) => err,
            Ok(_) => panic!("carried packet-addr must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("packet-addr framing (dial path)")
        ));
    }

    /// AUD-T3A-09 + AUD-Q12: plaintext (`tls: false`) — поверхность
    /// Q12 расширена на все TCP-сети узла (апгрейды на сыром конне);
    /// xHTTP остаётся TLS-only (прод-путь сессии архитектурно —
    /// под-срез Q12-b): честный [`ConnectError::Unsupported`] ДО
    /// диала (зеркало: прямой путь + каскадный `dialer-proxy`).
    #[tokio::test]
    async fn plaintext_xhttp_gate_before_dial() {
        let mut card = minimal_vless();
        card["tls"] = serde_json::json!(false);
        card["network"] = serde_json::json!("xhttp");
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("spec");
        assert!(!spec.tls);
        let (transport, tls) = inert_transport_and_tls();
        // 1) Прямой путь: гейт — первое утверждение plaintext-ветки;
        // инертный транспорт/TLS не трогается.
        let err = match dial_node_stream(&spec, &transport, &tls, None, None).await {
            Err(err) => err,
            Ok(_) => panic!("plaintext xhttp must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("plaintext network (xhttp session path is TLS-only)")
        ));
        // 2) Каскадный путь (dialer-proxy): зеркало гейта — отказ ДО
        // консумации стрима несущего (пустой duplex не читается).
        let (carrier, _sink) = tokio::io::duplex(64);
        let err = match dial_node_stream_carried(&spec, carrier, &tls).await {
            Err(err) => err,
            Ok(_) => panic!("carried plaintext xhttp must fail closed"),
        };
        assert!(matches!(
            err,
            ConnectError::Unsupported("network (carried dial path)")
        ));
    }

    /// AUD-Q12: гейт «plaintext network» СНЯТ для ws/grpc/h2 —
    /// диал-путь доходит до стадии транспорта/апгрейда (не
    /// `Unsupported("plaintext network …")`). Матрица на
    /// закрывающем-соединение loopback-сервере: ws-хендшейк против
    /// не-WS-сервера падает честно (ошибка апгрейда); gun/h2 —
    /// ленивая фаза статуса (крейт-семантика: диал может вернуться
    /// `Ok`); ключевое утверждение — СТАРАЯ форма гейта
    /// недостижима.
    #[tokio::test]
    async fn plaintext_upgrade_networks_past_the_old_gate() {
        for network in ["ws", "grpc", "h2"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            // Сервер: accept → МГНОВЕННЫЙ close (RST клиенту —
            // хендшейк апгрейда не завершится успехом).
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                drop(stream);
            });
            let mut card = minimal_vless();
            card["tls"] = serde_json::json!(false);
            card["network"] = serde_json::json!(network);
            card["server"] = serde_json::json!(addr.ip().to_string());
            card["port"] = serde_json::json!(addr.port());
            let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("spec");
            let (transport, tls) = inert_transport_and_tls();
            let outcome = dial_node_stream(&spec, &transport, &tls, None, None).await;
            // Старый гейт недостижим — какая бы форма ни пришлась.
            if let Err(err) = &outcome {
                let message = err.to_string();
                assert!(
                    !message.contains("plaintext network"),
                    "сеть {network}: старый гейт недостижим, получена {message}"
                );
            }
            // ws: хендшейк против закрытого конна — ошибка апгрейда
            // (не конфигурационный Unsupported). `TransportStream`
            // без Debug — форма ошибки через Display.
            if network == "ws" {
                let shape = match &outcome {
                    Ok(_) => "ok".to_owned(),
                    Err(err) => err.to_string(),
                };
                assert!(
                    matches!(outcome, Err(ConnectError::Websocket(_))),
                    "ws: ожидаема ошибка хендшейка, получена {shape}"
                );
            }
            server.join().expect("server thread");
        }
    }

    /// AUD-Q12: plaintext HTTP — живой loopback-диал: апгрейд
    /// (первый Write = полный запрос; первый Read = ответ) ложится
    /// на СЫРОЙ TCP без хендшейка (паритет `StreamConnContext` при
    /// `TLS=false` — network=http).
    #[tokio::test]
    async fn plaintext_http_rides_raw_tcp_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            use std::io::{BufRead, Write};
            // Запрос: читаем до пустой строки (головки), тело не
            // нужно для проверки формы.
            let mut reader = std::io::BufReader::new(&stream);
            let mut line = String::new();
            loop {
                line.clear();
                let read = reader.read_line(&mut line).expect("read line");
                if read == 0 || line == "\r\n" {
                    break;
                }
            }
            let body = b"plain-http-ok";
            write!(
                &mut stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .expect("write head");
            stream.write_all(body).expect("write body");
            stream.flush().expect("flush");
        });
        let mut card = minimal_vless();
        card["tls"] = serde_json::json!(false);
        card["network"] = serde_json::json!("http");
        card["server"] = serde_json::json!(addr.ip().to_string());
        card["port"] = serde_json::json!(addr.port());
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("plaintext spec");
        let (transport, tls) = inert_transport_and_tls();
        let mut stream = dial_node_stream(&spec, &transport, &tls, None, None)
            .await
            .expect("plaintext http dial");
        // Первый Write — полный запрос (семантика PlainHttpStream).
        stream.write_all(b"PING").await.expect("write");
        let mut buf = [0u8; 13];
        stream.read_exact(&mut buf).await.expect("read body");
        assert_eq!(&buf, b"plain-http-ok", "тело ответа дословно");
        server.join().expect("server thread");
    }

    /// AUD-T3A-09: plaintext (`tls: false`) — диал-путь берёт СЫРОЙ
    /// TCP БЕЗ TLS-хендшейка (паритет mihomo `streamTLSConn` @
    /// `vless.go:308-339`: `if v.option.TLS {...}` — иначе конн как
    /// есть). Живая проверка на loopback: байты клиента доходят до
    /// пассивного слушателя дословно (никакого клиентского hello —
    /// при TLS-ветке здесь был бы хендшейк).
    #[tokio::test]
    async fn plaintext_dial_rides_raw_tcp_without_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            use std::io::{Read, Write};
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).expect("read 5 bytes");
            stream.write_all(&buf).expect("echo back");
        });
        let mut card = minimal_vless();
        card["tls"] = serde_json::json!(false);
        card["server"] = serde_json::json!(addr.ip().to_string());
        card["port"] = serde_json::json!(addr.port());
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("plaintext spec");
        let (transport, tls) = inert_transport_and_tls();
        let mut stream = dial_node_stream(&spec, &transport, &tls, None, None)
            .await
            .expect("plaintext dial");
        stream.write_all(b"HELLO").await.expect("write");
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.expect("read echo");
        assert_eq!(&buf, b"HELLO", "сырой TCP — байты без трансформаций");
        server.join().expect("server thread");
    }

    #[test]
    fn udp_flag_parses_strict_bool() {
        // 12-43 P1: строгий bool — двухчастный паттерн (прецедент
        // trojan.rs:472-477): absent/null → false; bool → значение;
        // иное → InvalidField.
        let spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target()).expect("ok");
        assert!(!spec.udp);
        let spec = NodeSpec::from_proxy_json(
            &proxy_json(card_with_udp(
                minimal_vless(),
                serde_json::Value::Bool(true),
            )),
            target(),
        )
        .expect("udp:true");
        assert!(spec.udp);
        let err = NodeSpec::from_proxy_json(
            &proxy_json(card_with_udp(
                minimal_vless(),
                serde_json::Value::String("yes".to_owned()),
            )),
            target(),
        )
        .expect_err("не-bool udp — отказ");
        assert!(matches!(err, ConnectError::InvalidField("proxies[].udp")));
    }

    #[test]
    fn server_name_prefers_override_then_host() {
        let mut spec = NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: "node.example".to_owned(),
            port: 443,
            tls: true,
            server_name: None,
            reality: None,
            network: NodeNetwork::Tcp,
            vision: false,
            encryption: None,
            udp: false,
            xudp: false,
            packet_addr: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            xhttp_opts: None,
            xhttp_download: None,
            xhttp_reuse: None,
            alpn: None,
            dial: basic_dial::DialOptions::default(),
            smux: None,
            ech: None,
            shadow_tls: None,
            trust: Default::default(),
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
        let addrs = resolve_server("127.0.0.1", 8443, basic_dial::IpVersion::DualStack)
            .await
            .expect("literal");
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
        let result = resolve_server(
            "aeris-interop-invalid.invalid",
            443,
            basic_dial::IpVersion::DualStack,
        )
        .await;
        assert!(result.is_err(), "must fail closed on unresolvable host");
    }

    // -- M-15б-2б: шов нодного резолвера (`resolve_server_with`) ---------

    /// Фейк-шов нодного резолвера: пишет (host, port) каждого вызова
    /// в `calls` и возвращает заданный результат (клон на каждый
    /// вызов — шов звать могут многократно).
    fn recording_seam(
        calls: &Arc<Mutex<Vec<(String, u16)>>>,
        outcome: Arc<dyn Fn() -> std::io::Result<Vec<SocketAddr>> + Send + Sync>,
    ) -> NodeResolver {
        let calls = Arc::clone(calls);
        Arc::new(move |host: &str, port: u16| {
            calls
                .lock()
                .expect("тестовый лок")
                .push((host.to_owned(), port));
            outcome()
        })
    }

    #[tokio::test]
    async fn resolve_server_with_seam_answers_unresolvable_host() {
        // M-15б-2б (паритет `ProxyServerHostResolver` @
        // executor.go:290-294): шов ОТВЕЧАЕТ за хост, который система
        // не резолвит — порядок ветвей: литерал → шов → система.
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let seam = recording_seam(
            &calls,
            Arc::new(|| {
                Ok(vec![SocketAddr::from((
                    std::net::Ipv4Addr::new(192, 0, 2, 1),
                    8443,
                ))])
            }),
        );
        let addrs = resolve_server_with(
            "aeris-seam-only.invalid",
            8443,
            basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect("шов отвечает за домен");
        assert_eq!(
            addrs,
            vec![SocketAddr::from((
                std::net::Ipv4Addr::new(192, 0, 2, 1),
                8443
            ))]
        );
        // Шов получил ИМЕННО координаты ноды (хост + порт).
        assert_eq!(
            *calls.lock().expect("тестовый лок"),
            vec![("aeris-seam-only.invalid".to_owned(), 8443)]
        );
    }

    #[tokio::test]
    async fn resolve_server_with_literal_short_circuits_before_seam() {
        // Литерал — ПЕРВАЯ ветка: шов НЕ звался (DNS-политика к
        // литералам неприменима — паритет resolver.go:169-172).
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let seam = recording_seam(&calls, Arc::new(|| Ok(Vec::new())));
        let addrs = resolve_server_with(
            "127.0.0.1",
            8443,
            basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect("литерал");
        assert_eq!(
            addrs,
            vec![SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8443))]
        );
        assert!(
            calls.lock().expect("тестовый лок").is_empty(),
            "литерал не должен звать шов"
        );
    }

    #[tokio::test]
    async fn resolve_server_with_seam_empty_list_fails_closed() {
        // Пустой список шва — честный отказ формы `ErrorNoIpAddress`
        // (dialer.go:226-227): БЕЗ тихого фолбэка на систему.
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let seam = recording_seam(&calls, Arc::new(|| Ok(Vec::new())));
        let err = resolve_server_with(
            "aeris-seam-empty.invalid",
            443,
            basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect_err("пустой список — отказ");
        assert!(matches!(
            err,
            ConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
        // Ровно ОДИН вызов шва — системный резолв НЕ добавлялся.
        assert_eq!(calls.lock().expect("тестовый лок").len(), 1);
    }

    #[tokio::test]
    async fn resolve_server_with_seam_error_maps_kind() {
        // Ошибка шва — тот же класс резолва; _kind сохраняется
        // (диагностическая дисциплина: форма отказа прежняя).
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let seam = recording_seam(
            &calls,
            Arc::new(|| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "фейковый шов: адрес недоступен",
                ))
            }),
        );
        let err = resolve_server_with(
            "aeris-seam-error.invalid",
            443,
            basic_dial::IpVersion::DualStack,
            Some(&seam),
        )
        .await
        .expect_err("ошибка шва — отказ");
        assert!(matches!(
            err,
            ConnectError::Resolve(std::io::ErrorKind::AddrNotAvailable)
        ));
    }

    #[tokio::test]
    async fn resolve_server_with_family_filter_applies_over_seam() {
        // Паритет `LookupIP*WithResolver`: фильтрация/перестановка
        // семьи (`prefer.select`) — НАД всеми ветвями, включая шов
        // (шов возвращает ПОЛНЫЙ список).
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let v4 = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 443));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let seam = recording_seam(&calls, Arc::new(move || Ok(vec![v6, v4])));
        // V4Only — v6 вырезан.
        let addrs = resolve_server_with(
            "aeris-seam-family.invalid",
            443,
            basic_dial::IpVersion::V4Only,
            Some(&seam),
        )
        .await
        .expect("v4-фильтр");
        assert_eq!(addrs, vec![v4]);
        // V6Prefer — v6 ПЕРВЫМ (порядок внутри семьи сохраняется).
        let addrs = resolve_server_with(
            "aeris-seam-family.invalid",
            443,
            basic_dial::IpVersion::V6Prefer,
            Some(&seam),
        )
        .await
        .expect("v6-prefer");
        assert_eq!(addrs, vec![v6, v4]);
        // V6Only над v4-списком — пусто → честный отказ.
        let seam_v4 = recording_seam(&calls, Arc::new(move || Ok(vec![v4])));
        let err = resolve_server_with(
            "aeris-seam-family.invalid",
            443,
            basic_dial::IpVersion::V6Only,
            Some(&seam_v4),
        )
        .await
        .expect_err("семейный фильтр опустошил список");
        assert!(matches!(
            err,
            ConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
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

    // -- XHTTP-1 (находка-фикс «чини»): `xhttp-opts` в спеке -------------

    /// Vless-карта + `xhttp-opts` блок (хелперы выше: `proxy_json`/
    /// `minimal_vless`/`target`).
    fn vless_with_xhttp_opts(opts: serde_json::Value) -> serde_json::Value {
        let mut card = minimal_vless();
        card["network"] = serde_json::json!("xhttp");
        card["xhttp-opts"] = opts;
        card
    }

    #[test]
    fn xhttp_opts_absent_or_null_is_none() {
        // Absent → None (диал инертен — форма прежняя).
        let spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target()).expect("ok");
        assert!(spec.xhttp_opts.is_none());
        // Явный null → None (D-66 п.1 — нулевая форма).
        let card = vless_with_xhttp_opts(serde_json::Value::Null);
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("ok");
        assert!(spec.xhttp_opts.is_none());
    }

    #[test]
    fn xhttp_opts_full_block_parses_inert_across_networks() {
        // Полный блок клиентских полей (зеркало схемы aeris-config);
        // парсится НЕЗАВИСИМО от `network` (инертность — семантика
        // mihomo: поле используется только своей веткой dispatch).
        let card = vless_with_xhttp_opts(serde_json::json!({
            "mode": "packet-up",
            "path": "/custom",
            "host": "cdn.example",
            "headers": { "X-Custom": "value" },
            "x-padding-bytes": "10-100",
            "x-padding-obfs-mode": true,
            "no-grpc-header": true,
            "max-receive-buffer-per-stream": 4096,
        }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("ok");
        let opts = spec.xhttp_opts.as_deref().expect("блок разобран");
        assert_eq!(opts.mode, "packet-up");
        assert_eq!(opts.path, "/custom");
        assert_eq!(opts.host, "cdn.example");
        assert_eq!(
            opts.headers.get("X-Custom").map(String::as_str),
            Some("value")
        );
        assert_eq!(opts.x_padding_bytes, "10-100");
        assert!(opts.x_padding_obfs_mode);
        assert!(opts.no_grpc_header);
        assert_eq!(opts.max_receive_buffer_per_stream, Some(4096));
        // Остальные поля — оркл-дефолты (пустые строки).
        assert_eq!(opts.session_key, "");
        // Инертность: та же карта при `network: tcp` парсится (блок
        // консумируется только XHttp-ветвью — консумпция XHTTP-3).
        let mut tcp_card = minimal_vless();
        tcp_card["xhttp-opts"] = serde_json::json!({ "path": "/custom" });
        let spec = NodeSpec::from_proxy_json(&proxy_json(tcp_card), target()).expect("ok");
        assert_eq!(
            spec.xhttp_opts.as_deref().map(|o| o.path.as_str()),
            Some("/custom")
        );
    }

    #[test]
    fn xhttp_opts_refuses_unknown_key_and_bad_types() {
        // Неизвестный ключ → отказ (прецедент aeris-config: отклонять,
        // а не молча игнорировать).
        let card = vless_with_xhttp_opts(serde_json::json!({ "nope": 1 }));
        let err = match NodeSpec::from_proxy_json(&proxy_json(card), target()) {
            Err(err) => err,
            Ok(_) => panic!("неизвестный ключ должен отклоняться"),
        };
        assert!(matches!(err, ConnectError::InvalidField(_)), "{err}");
        // Не-строка в строковом поле → отказ.
        let card = vless_with_xhttp_opts(serde_json::json!({ "path": 42 }));
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
        // Не-bool в булевом поле → отказ.
        let card = vless_with_xhttp_opts(serde_json::json!({ "no-grpc-header": "yes" }));
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
        // Не-целое в числовом поле → отказ.
        let card =
            vless_with_xhttp_opts(serde_json::json!({ "max-receive-buffer-per-stream": "big" }));
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
    }

    #[test]
    fn xhttp_opts_reuse_settings_parsed_and_download_parsed() {
        // `reuse-settings` — паритет-фоллоу-аут 4а (решение владельца
        // 01.01 «A — полный паритет»): блок разобран в `xhttp_reuse`
        // (настройки пула ног; консумпция — вызывающая сторона,
        // [`crate::xhttp_pool_for_node`]).
        use aeris_xhttp::range::Range;
        let card = vless_with_xhttp_opts(serde_json::json!({
            "reuse-settings": {
                "max-concurrency": "4",
                "max-connections": "2-8",
                "c-max-reuse-times": "3",
                "h-max-request-times": "100",
                "h-max-reusable-secs": "60",
                "h-keep-alive-period": 30
            }
        }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("спека");
        let reuse = spec.xhttp_reuse.as_deref().expect("reuse-блок разобран");
        assert_eq!(reuse.max_concurrency, Range { from: 4, to: 4 });
        assert_eq!(reuse.max_connections, Range { from: 2, to: 8 });
        assert_eq!(reuse.c_max_reuse_times, Range { from: 3, to: 3 });
        assert_eq!(reuse.h_max_request_times, Range { from: 100, to: 100 });
        assert_eq!(reuse.h_max_reusable_secs, Range { from: 60, to: 60 });
        assert_eq!(reuse.h_keep_alive_period, 30);
        // Пустой блок — все дефолты (`"0"` = не ограничен — паритет
        // `ParseRange(field, value, "0")` @ `config.go:361-399`).
        let card = vless_with_xhttp_opts(serde_json::json!({ "reuse-settings": {} }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("спека");
        let reuse = spec.xhttp_reuse.as_deref().expect("пустой блок разобран");
        assert_eq!(reuse.max_concurrency, Range { from: 0, to: 0 });
        assert_eq!(reuse.h_keep_alive_period, 0);
        // Мусор блока — отказ (диапазон/ключ — fail-closed).
        let card = vless_with_xhttp_opts(
            serde_json::json!({ "reuse-settings": { "max-concurrency": "10-5" } }),
        );
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
        let card =
            vless_with_xhttp_opts(serde_json::json!({ "reuse-settings": { "max-conn": "4" } }));
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
        // Явный null = НЕ задан (нулевая форма — D-66 п.1).
        let card = vless_with_xhttp_opts(serde_json::json!({ "reuse-settings": null }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("нулевая форма");
        assert!(spec.xhttp_reuse.is_none(), "null-блок инертен");
        // Вложенный `reuse-settings` download-блока — ВТОРОЕ ядро
        // пула (паритет `downloadManager` @ `client.go:288`).
        let card = vless_with_xhttp_opts(serde_json::json!({
            "download-settings": {
                "path": "/dl",
                "reuse-settings": { "max-connections": "2" }
            }
        }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("спека");
        let ds = spec
            .xhttp_download
            .as_deref()
            .expect("download-блок разобран");
        assert_eq!(ds.path.as_deref(), Some("/dl"));
        let nested = ds.reuse.as_deref().expect("вложенный блок разобран");
        assert_eq!(nested.max_connections, Range { from: 2, to: 2 });
        // Явный null download-settings = НЕ задан (D-66 п.1).
        let card = vless_with_xhttp_opts(serde_json::json!({ "download-settings": null }));
        let spec = NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("нулевая форма");
        assert!(spec.xhttp_download.is_none(), "null download-блок инертен");
    }

    #[test]
    fn xhttp_opts_headers_canonical_dedup_refuses() {
        // Два сырых ключа одной канонической формы — конфликт
        // конфигурации (зеркало `parse_ws_opts`: в Go недетерминировано
        // из-за порядка map, Aeris отклоняет).
        let card = vless_with_xhttp_opts(serde_json::json!({
            "headers": { "X-Custom": "a", "x-custom": "b" }
        }));
        assert!(NodeSpec::from_proxy_json(&proxy_json(card), target()).is_err());
    }

    // -- XHTTP-3: диспетч XHTTP (`dial_node_stream`) ------------------------

    /// XHTTP-спека с заданным сервером (литерал/домен — по тесту).
    fn xhttp_dispatch_spec(server: &str) -> NodeSpec {
        let mut card = minimal_vless();
        card["network"] = serde_json::json!("xhttp");
        card["server"] = serde_json::json!(server);
        NodeSpec::from_proxy_json(&proxy_json(card), target()).expect("спека")
    }

    #[tokio::test]
    async fn xhttp_dispatch_reaches_session_constructor() {
        // Диспетч ДОШЁЛ до конструктора сессии: несуществующий домен
        // без шва → `ConnectError::Resolve` (прежняя форма —
        // `Unsupported("xhttp (dial path)")` — устранена XHTTP-3).
        let (transport, tls) = inert_transport_and_tls();
        let spec = xhttp_dispatch_spec("aeris-xhttp3-dispatch.invalid");
        let err = match dial_node_stream(&spec, &transport, &tls, None, None).await {
            Ok(_) => panic!("резолв обязан пасть"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err}");
    }

    #[tokio::test]
    async fn xhttp_shadow_tls_v2_refuses_before_network() {
        // shadow-tls V2 + xhttp — честный отказ (фрейминг-поверхность
        // `dial_transport` непренима внутри сессии) ДО резолва.
        let (transport, tls) = inert_transport_and_tls();
        let mut spec = xhttp_dispatch_spec("aeris-xhttp3-v2.invalid");
        spec.shadow_tls = Some(aeris_shadowtls_core::Spec::new(
            aeris_shadowtls_core::Version::V2,
            "test-password",
        ));
        let err = match dial_node_stream(&spec, &transport, &tls, None, None).await {
            Ok(_) => panic!("V2-граница отклоняет"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn xhttp_reality_dispatch_reaches_session_path() {
        // REALITY + персистентная сессия — рекорд-памп ног
        // (`connect_xhttp_session`: паритет-фоллоу-аут 3; граница
        // XHTTP-2 снята): диспетч доходит до сессии, та — до резолва
        // (хост несуществующий → честный Resolve, не Unsupported).
        let (transport, tls) = inert_transport_and_tls();
        let mut spec = xhttp_dispatch_spec("aeris-xhttp3-reality.invalid");
        spec.reality = Some(RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        let err = match dial_node_stream(&spec, &transport, &tls, None, None).await {
            Ok(_) => panic!("резолв обязан пасть"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err}");
    }

    #[tokio::test]
    async fn xhttp_junk_options_refuse_before_network() {
        // Мусорный режим опций — отказ валидации ДО резолва (хост —
        // несуществующий: сеть не долбилась бы).
        let (transport, tls) = inert_transport_and_tls();
        let mut spec = xhttp_dispatch_spec("aeris-xhttp3-junk.invalid");
        spec.xhttp_opts = Some(Box::new(aeris_xhttp::XHttpOptions {
            mode: "bogus".to_owned(),
            ..Default::default()
        }));
        let err = match dial_node_stream(&spec, &transport, &tls, None, None).await {
            Ok(_) => panic!("валидация опций отклоняет"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::XHttp(_)), "{err}");
    }

    // -- 12-49C P5: `encryption` -------------------------------------------

    /// Valid encryption string (native/1rtt + one X25519 public key —
    /// 32×0x07, base64url-no-pad).
    fn encryption_string() -> &'static str {
        "mlkem768x25519plus.native.1rtt.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
    }

    #[test]
    fn from_proxy_json_parses_encryption_zero_forms() {
        // absent / null / "" / "none" → None (диал инертен — паритет
        // нулевой формы эталона: `NewClient` терпим к пустому/`none`).
        let spec = NodeSpec::from_proxy_json(&proxy_json(minimal_vless()), target()).expect("ok");
        assert!(spec.encryption.is_none(), "absent → inert");
        for value in [
            serde_json::Value::Null,
            serde_json::json!(""),
            serde_json::json!("none"),
        ] {
            let mut proxy = minimal_vless();
            proxy["encryption"] = value.clone();
            let spec = NodeSpec::from_proxy_json(&proxy, target()).expect("zero form parses");
            assert!(spec.encryption.is_none(), "{value} must be inert");
        }
    }

    #[test]
    fn from_proxy_json_parses_encryption_valid_string() {
        let mut proxy = minimal_vless();
        proxy["encryption"] = serde_json::json!(encryption_string());
        let spec = NodeSpec::from_proxy_json(&proxy, target()).expect("valid string");
        assert!(spec.encryption.is_some(), "valid string → instance");
    }

    #[test]
    fn encryption_instance_shared_across_spec_clones() {
        // Паритет: эталонный `ClientInstance` один на адаптер — тикет-
        // состояние шарится между копиями спека (Arc).
        let mut proxy = minimal_vless();
        proxy["encryption"] = serde_json::json!(encryption_string());
        let spec = NodeSpec::from_proxy_json(&proxy, target()).expect("ok");
        let clone = spec.clone();
        let a = spec.encryption.as_ref().unwrap();
        let b = clone.encryption.as_ref().unwrap();
        assert!(Arc::ptr_eq(a, b), "the instance Arc must be shared");
    }

    #[test]
    fn from_proxy_json_rejects_malformed_encryption() {
        // Мусор шейпа → InvalidField (fail-closed: эталонный `NewClient`
        // роняет конфиг на мусоре).
        for bad in [
            "mlkem768x25519.1rtt.x",                        // неверный префикс
            "mlkem768x25519plus.bad.1rtt.x",                // неизвестный xor-режим
            "mlkem768x25519plus.native.bad.BwcHBwcHBwc",    // неизвестный rtt-режим
            "mlkem768x25519plus.native.1rtt.!!!not-b64!!!", // пейдинг-сегмент без ключей
        ] {
            let mut proxy = minimal_vless();
            proxy["encryption"] = serde_json::json!(bad);
            let err = NodeSpec::from_proxy_json(&proxy, target())
                .expect_err("malformed string must be rejected");
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].encryption")),
                "{bad} → InvalidField, got {err:?}"
            );
        }
    }

    #[test]
    fn from_proxy_json_rejects_non_string_encryption() {
        for value in [
            serde_json::json!(true),
            serde_json::json!(42),
            serde_json::json!(["mlkem768x25519plus.native.1rtt.x"]),
            serde_json::json!({}),
        ] {
            let mut proxy = minimal_vless();
            proxy["encryption"] = value.clone();
            let err = NodeSpec::from_proxy_json(&proxy, target())
                .expect_err("non-string must be rejected");
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].encryption")),
                "{value} → InvalidField"
            );
        }
    }

    #[test]
    fn xhttp_options_from_proxy_passes_node_opts_through() {
        // Explicit mode + custom path survive verbatim (connect must dial
        // with the node's own transport settings).
        let proxy = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "n.example",
            "port": 443,
            "tls": true,
            "network": "xhttp",
            "xhttp-opts": { "mode": "stream-one", "path": "/custom-path" }
        });
        let opts = super::xhttp_options_from_proxy(&proxy);
        assert_eq!(opts.mode, "stream-one");
        assert_eq!(opts.path, "/custom-path");
        // Absent opts -> reference defaults (mode auto-resolves upstream).
        let bare = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "n.example",
            "port": 443,
            "tls": true,
        });
        let opts = super::xhttp_options_from_proxy(&bare);
        assert_eq!(opts.mode, "");
        assert_eq!(opts.path, "/xhttp");
    }

    #[test]
    fn from_proxy_json_parses_client_fingerprint_fail_closed() {
        // Valid registry name (Xray `GetFingerprint` set) → carried through.
        let mut fp = minimal_vless();
        fp.as_object_mut()
            .unwrap()
            .insert("client-fingerprint".into(), serde_json::json!("firefox"));
        let spec = NodeSpec::from_proxy_json(&fp, target()).expect("fp parse");
        assert_eq!(spec.fingerprint.as_deref(), Some("firefox"));
        // "" / "none" disable emulation (reference semantics) → None.
        for disabled in ["", "none"] {
            let mut v = minimal_vless();
            v.as_object_mut()
                .unwrap()
                .insert("client-fingerprint".into(), serde_json::json!(disabled));
            let spec = NodeSpec::from_proxy_json(&v, target()).expect("disabled fp");
            assert!(spec.fingerprint.is_none());
        }
        // Unknown / deprecated / case-mismatch names → fail closed (Aeris
        // rejects rather than silently downgrading like the references).
        for bad in ["bogus", "chrome_psk", "chrome_pq_psk", "Chrome", "FIREFOX"] {
            let mut v = minimal_vless();
            v.as_object_mut()
                .unwrap()
                .insert("client-fingerprint".into(), serde_json::json!(bad));
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&v, target()),
                    Err(ConnectError::Unsupported(_))
                ),
                "must reject: {bad}"
            );
        }
    }

    #[test]
    fn from_proxy_json_requires_uuid_server_port() {
        let mut no_uuid = minimal_vless();
        no_uuid.as_object_mut().unwrap().remove("uuid");
        assert!(matches!(
            NodeSpec::from_proxy_json(&no_uuid, target()),
            Err(ConnectError::MissingField("proxies[].uuid"))
        ));
        // AUD-T3A-09: `tls` БОЛЬШЕ НЕ обязателен — CONFIGURATION
        // дефолт `false` (absent/null → plaintext).
        let mut no_tls = minimal_vless();
        no_tls.as_object_mut().unwrap().remove("tls");
        let spec = NodeSpec::from_proxy_json(&no_tls, target()).expect("tls defaults false");
        assert!(!spec.tls, "absent `tls` → false (CONFIGURATION дефолт)");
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

    /// AUD-T3A-09: `tls` — строгий bool с CONFIGURATION-дефолтом
    /// `false` (absent/null → `false`); не-bool → InvalidField.
    /// Plaintext-композиции, требующие TLS, отклоняются явно
    /// (security-режимы — mihomo «%s requires TLS»; VLESS
    /// Encryption — документированный разрыв owner-decision).
    #[test]
    fn from_proxy_json_tls_strict_bool_and_plaintext_gates() {
        // Дефолты: absent/null → false; явный bool — как есть.
        let mut absent = minimal_vless();
        absent.as_object_mut().unwrap().remove("tls");
        assert!(
            !NodeSpec::from_proxy_json(&absent, target())
                .expect("absent tls")
                .tls
        );
        let mut null = minimal_vless();
        null["tls"] = serde_json::Value::Null;
        assert!(
            !NodeSpec::from_proxy_json(&null, target())
                .expect("null tls")
                .tls
        );
        let mut off = minimal_vless();
        off["tls"] = serde_json::json!(false);
        assert!(
            !NodeSpec::from_proxy_json(&off, target())
                .expect("plaintext parses")
                .tls
        );
        // Не-bool — fail-closed (дисциплина строгого парсинга).
        for bad in [
            serde_json::json!("yes"),
            serde_json::json!(1),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            let mut proxy = minimal_vless();
            proxy["tls"] = bad.clone();
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&proxy, target()),
                    Err(ConnectError::InvalidField("proxies[].tls"))
                ),
                "tls={bad} → InvalidField"
            );
        }
        // Plaintext + security-режим → Unsupported (mihomo
        // «%s requires TLS» @ vless.go:558-560).
        let reality_plaintext = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "node.example",
            "port": 443,
            "tls": false,
            "reality-opts": {
                "public-key": "QRFJmRDB5q4YqI2XmB4kR4kq4kq4kq4kq4kq4kq4kq4",
                "short-id": "0123456789abcdef"
            }
        });
        assert!(matches!(
            NodeSpec::from_proxy_json(&reality_plaintext, target()),
            Err(ConnectError::Unsupported("reality-opts requires tls"))
        ));
        let shadowtls_plaintext = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "node.example",
            "port": 443,
            "tls": false,
            "shadow-tls-opts": { "password": "pw" }
        });
        assert!(matches!(
            NodeSpec::from_proxy_json(&shadowtls_plaintext, target()),
            Err(ConnectError::Unsupported("shadow-tls-opts requires tls"))
        ));
        let ech_plaintext = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "node.example",
            "port": 443,
            "tls": false,
            "ech-opts": { "enable": true, "query-server-name": "node.example" }
        });
        assert!(matches!(
            NodeSpec::from_proxy_json(&ech_plaintext, target()),
            Err(ConnectError::Unsupported("ech-opts requires tls"))
        ));
        // Plaintext + VLESS Encryption — документированный разрыв
        // (tls_encryption_interop модуль-док): ОТКЛОНЁН (поведение
        // комбинации НЕ изменилось — раньше отклонял неявный `tls`-
        // гейт; ослабление — owner-decision).
        let mut enc_plaintext = minimal_vless();
        enc_plaintext["tls"] = serde_json::json!(false);
        enc_plaintext["encryption"] = serde_json::json!(encryption_string());
        assert!(matches!(
            NodeSpec::from_proxy_json(&enc_plaintext, target()),
            Err(ConnectError::Unsupported("encryption requires tls"))
        ));
        // Plaintext + TLS-trust поля — шейп валиден, диал их не
        // консумирует (пер-нодовая сборка отсечена — `tls_for`).
        let mut trust_plaintext = minimal_vless();
        trust_plaintext["tls"] = serde_json::json!(false);
        trust_plaintext["skip-cert-verify"] = serde_json::json!(true);
        let spec = NodeSpec::from_proxy_json(&trust_plaintext, target())
            .expect("plaintext + trust shape parses");
        assert!(!spec.tls);
    }

    #[test]
    fn from_proxy_json_rejects_unsupported_features_fail_closed() {
        // AUD-T3A-09: plaintext (`tls: false`) БОЛЬШЕ НЕ отклоняется
        // (CONFIGURATION дефолт `false`) — гейты см.
        // `from_proxy_json_tls_strict_bool_and_plaintext_gates`.
        // Сети вне подаваемого набора (P2 срезы H/I/J/K: tcp/ws/http/grpc/
        // h2/mkcp) — fail-closed.
        for net in ["gun", "quic", "mekya"] {
            let mut bad = minimal_vless();
            bad.as_object_mut()
                .unwrap()
                .insert("network".into(), serde_json::json!(net));
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&bad, target()),
                    Err(ConnectError::Unsupported("network"))
                ),
                "network={net}"
            );
        }
        // P2 срез K: mkcp/kcp — носитель только vmess (mihomo vless-
        // адаптер kcp-ветку не имеет); VLESS-разбор отклоняет явно.
        for net in ["mkcp", "kcp"] {
            let mut bad = minimal_vless();
            bad.as_object_mut()
                .unwrap()
                .insert("network".into(), serde_json::json!(net));
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&bad, target()),
                    Err(ConnectError::Unsupported(
                        "network (mkcp): carrier is vmess only"
                    ))
                ),
                "network={net}"
            );
        }
        // P2 срез H: ws/http принимаются.
        let mut ws = minimal_vless();
        ws.as_object_mut()
            .unwrap()
            .insert("network".into(), serde_json::json!("ws"));
        let spec = NodeSpec::from_proxy_json(&ws, target()).expect("ws parse");
        assert_eq!(spec.network, NodeNetwork::Ws);
        let mut http = minimal_vless();
        http.as_object_mut()
            .unwrap()
            .insert("network".into(), serde_json::json!("http"));
        let spec = NodeSpec::from_proxy_json(&http, target()).expect("http parse");
        assert_eq!(spec.network, NodeNetwork::Http);
        // P2 срез I: grpc принимается.
        let mut grpc = minimal_vless();
        grpc.as_object_mut()
            .unwrap()
            .insert("network".into(), serde_json::json!("grpc"));
        let spec = NodeSpec::from_proxy_json(&grpc, target()).expect("grpc parse");
        assert_eq!(spec.network, NodeNetwork::Grpc);
        // P2 срез J: h2 принимается (h2-opts инертны при чужой сети).
        let mut h2 = minimal_vless();
        {
            let map = h2.as_object_mut().unwrap();
            map.insert("network".into(), serde_json::json!("h2"));
            map.insert(
                "h2-opts".into(),
                serde_json::json!({ "host": ["a.example"], "path": "/t" }),
            );
        }
        let spec = NodeSpec::from_proxy_json(&h2, target()).expect("h2 parse");
        assert_eq!(spec.network, NodeNetwork::H2);
        let opts = spec.h2_opts.expect("h2-opts");
        assert_eq!(opts.hosts, vec!["a.example".to_owned()]);
        assert_eq!(opts.path, "/t");
        // reality + ws/http/grpc/h2: mihomo тихо игнорирует reality в этих
        // ветках (или рантайм-путь не воткнут — grpc/h2); Aeris отклоняет
        // комбинацию вместо отката до открытого TLS.
        for net in ["ws", "http", "grpc", "h2"] {
            let mut reality_ws = minimal_vless();
            {
                let map = reality_ws.as_object_mut().unwrap();
                map.insert("network".into(), serde_json::json!(net));
                map.insert(
                    "reality-opts".into(),
                    serde_json::json!({
                        "public-key": "QRFJmRDB5q4YqI2XmB4kR4kq4kq4kq4kq4kq4kq4kq4",
                        "short-id": "0123456789abcdef"
                    }),
                );
            }
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&reality_ws, target()),
                    Err(ConnectError::Unsupported(_))
                ),
                "reality+{net}"
            );
        }
        // Vision flow: xtls-rprx-vision теперь поддерживается (этап 5).
        let mut vision = minimal_vless();
        vision
            .as_object_mut()
            .unwrap()
            .insert("flow".into(), serde_json::json!("xtls-rprx-vision"));
        let spec = NodeSpec::from_proxy_json(&vision, target()).expect("vision flow parse");
        assert!(spec.vision);
        // Неизвестный flow — fail-closed.
        let mut bad_flow = minimal_vless();
        bad_flow
            .as_object_mut()
            .unwrap()
            .insert("flow".into(), serde_json::json!("xtls-rprx-bogus"));
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_flow, target()),
            Err(ConnectError::Unsupported(_))
        ));
        // REALITY-опции теперь поддерживаются: валидный блок парсится.
        let mut reality = minimal_vless();
        reality.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            serde_json::json!({
                "public-key": "QRFJmRDB5q4YqI2XmB4kR4kq4kq4kq4kq4kq4kq4kq4",
                "short-id": "0123456789abcdef"
            }),
        );
        let spec = NodeSpec::from_proxy_json(&reality, target()).expect("reality opts parse");
        assert!(spec.reality.is_some());
    }

    #[test]
    fn from_proxy_json_reality_opts_fail_closed() {
        // Missing public-key.
        let mut missing_key = minimal_vless();
        missing_key.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            serde_json::json!({ "short-id": "0123456789abcdef" }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&missing_key, target()),
            Err(ConnectError::MissingField(
                "proxies[].reality-opts.public-key"
            ))
        ));
        // Malformed public key (wrong length).
        let mut bad_key = minimal_vless();
        bad_key.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            serde_json::json!({ "public-key": "AQID" }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_key, target()),
            Err(ConnectError::InvalidField(
                "proxies[].reality-opts.public-key"
            ))
        ));
        // Malformed short id (non-hex).
        let mut bad_sid = minimal_vless();
        bad_sid.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            serde_json::json!({
                "public-key": "QRFJmRDB5q4YqI2XmB4kR4kq4kq4kq4kq4kq4kq4kq4",
                "short-id": "zz"
            }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_sid, target()),
            Err(ConnectError::InvalidField(
                "proxies[].reality-opts.short-id"
            ))
        ));
        // Diagnostics never carry secret values.
        let err = NodeSpec::from_proxy_json(&bad_key, target()).unwrap_err();
        assert!(!err.to_string().contains("AQID"));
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

    #[test]
    fn grpc_opts_parse_defaults_and_values() {
        // Отсутствующий блок → None (инертен при любой сети).
        let spec = NodeSpec::from_proxy_json(&minimal_vless(), target()).expect("ok");
        assert!(spec.grpc_opts.is_none());
        // Null-блок → None.
        let mut null_opts = minimal_vless();
        null_opts
            .as_object_mut()
            .unwrap()
            .insert("grpc-opts".into(), serde_json::Value::Null);
        let spec = NodeSpec::from_proxy_json(&null_opts, target()).expect("null opts");
        assert!(spec.grpc_opts.is_none());
        // Полный блок — значения проходят как есть.
        let mut full = minimal_vless();
        full.as_object_mut().unwrap().insert(
            "grpc-opts".into(),
            serde_json::json!({
                "grpc-service-name": "MyService",
                "grpc-user-agent": "aeris-test/1.0",
                "ping-interval": 60,
                "max-connections": 4,
                "min-streams": 1,
                "max-streams": 8,
            }),
        );
        let spec = NodeSpec::from_proxy_json(&full, target()).expect("full opts");
        let opts = spec.grpc_opts.expect("opts");
        assert_eq!(opts.service_name, "MyService");
        assert_eq!(opts.user_agent, "aeris-test/1.0");
        assert_eq!(opts.ping_interval, 60);
        assert_eq!(opts.max_connections, 4);
        assert_eq!(opts.min_streams, 1);
        assert_eq!(opts.max_streams, 8);
        // Пустой блок — дефолты (пустые строки / 0).
        let mut empty = minimal_vless();
        empty
            .as_object_mut()
            .unwrap()
            .insert("grpc-opts".into(), serde_json::json!({}));
        let spec = NodeSpec::from_proxy_json(&empty, target()).expect("empty opts");
        let opts = spec.grpc_opts.expect("empty");
        assert!(opts.service_name.is_empty());
        assert!(opts.user_agent.is_empty());
        assert_eq!(opts.ping_interval, 0);
    }

    #[test]
    fn grpc_opts_parse_fail_closed() {
        // Неизвестный ключ (опечатка) — отклоняется.
        let mut typo = minimal_vless();
        typo.as_object_mut().unwrap().insert(
            "grpc-opts".into(),
            serde_json::json!({ "ping_interval": 60 }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&typo, target()),
            Err(ConnectError::InvalidField("proxies[].grpc-opts"))
        ));
        // Не-строка в строковом поле.
        let mut bad_str = minimal_vless();
        bad_str.as_object_mut().unwrap().insert(
            "grpc-opts".into(),
            serde_json::json!({ "grpc-service-name": 42 }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_str, target()),
            Err(ConnectError::InvalidField(
                "proxies[].grpc-opts.grpc-service-name"
            ))
        ));
        // Отрицательный int — отклоняется (Aeris строгее mihomo `int`).
        for field in [
            "ping-interval",
            "max-connections",
            "min-streams",
            "max-streams",
        ] {
            let mut negative = minimal_vless();
            negative
                .as_object_mut()
                .unwrap()
                .insert("grpc-opts".into(), serde_json::json!({ field: -1 }));
            assert!(
                matches!(
                    NodeSpec::from_proxy_json(&negative, target()),
                    Err(ConnectError::InvalidField(_))
                ),
                "field={field}"
            );
        }
        // Не-целое в целочисленном поле.
        let mut bad_int = minimal_vless();
        bad_int.as_object_mut().unwrap().insert(
            "grpc-opts".into(),
            serde_json::json!({ "ping-interval": "60" }),
        );
        assert!(matches!(
            NodeSpec::from_proxy_json(&bad_int, target()),
            Err(ConnectError::InvalidField(
                "proxies[].grpc-opts.ping-interval"
            ))
        ));
        // grpc-opts инертны при чужой сети: блок парсится, сеть — tcp.
        let mut inert = minimal_vless();
        inert.as_object_mut().unwrap().insert(
            "grpc-opts".into(),
            serde_json::json!({ "grpc-service-name": "S" }),
        );
        let spec = NodeSpec::from_proxy_json(&inert, target()).expect("inert parse");
        assert_eq!(spec.network, NodeNetwork::Tcp);
        assert!(spec.grpc_opts.is_some());
    }

    #[test]
    fn xhttp_leg_alpn_offers_strict_h2() {
        // T3B-05: h2-ветка строго офферит ["h2"] (паритет isH2-
        // перекрытия `vless.go:328-330` / `865-867`: `NextProtos:
        // ["h2"]` независимо от значения ALPN ноды/блока). Версии
        // h1/h3 селектор сессии ([`super::xhttp_session::
        // xhttp_transport_version`]) гейтит ДО построения исполнителя.
        let mut card = minimal_vless();
        card.as_object_mut()
            .unwrap()
            .insert("network".into(), serde_json::json!("xhttp"));
        let spec = NodeSpec::from_proxy_json(&card, target()).expect("xhttp спека");
        assert_eq!(
            super::xhttp_upload_http_config(&spec).alpn,
            vec!["h2".to_owned()]
        );
        // Download-сторона: строгий оффер (эффективный ALPN —
        // `ds.alpn ?? spec.alpn` — консумирует гейт сессии).
        let mut dl_card = minimal_vless();
        {
            let obj = dl_card.as_object_mut().unwrap();
            obj.insert("network".into(), serde_json::json!("xhttp"));
            obj.insert(
                "xhttp-opts".into(),
                serde_json::json!({ "download-settings": {} }),
            );
        }
        let dl_spec = NodeSpec::from_proxy_json(&dl_card, target()).expect("xhttp+dl спека");
        let ds = dl_spec.xhttp_download.as_deref().expect("download блок");
        assert_eq!(
            super::xhttp_download_http_config(&dl_spec, ds).alpn,
            vec!["h2".to_owned()]
        );
    }

    #[test]
    fn gun_alpn_and_host_semantics() {
        // ALPN-матрица: grpc → ["h2"] хардкод для всех носителей (нодный
        // alpn игнорируется — оркл NextProtos хардкод; аддон-флаг не влияет).
        let node_alpn = vec!["http/1.1".to_owned()];
        for trojan in [false, true] {
            let alpn = super::transport_alpn(NodeNetwork::Grpc, trojan, false, Some(&node_alpn));
            assert_eq!(alpn, Some(vec![b"h2".to_vec()]), "trojan={trojan}");
        }
        // A7-3 ALPN-дифференциал аддон-флага (ws-ветка):
        // trojan+аддон → ["http/1.1"] хардкод (нодный alpn ПЕРЕКРЫВАЕТСЯ —
        // паритет trojan.go:111-120); trojan без аддона → нодный alpn ??
        // ["http/1.1"]; vless/vmess (аддонов нет) → ["http/1.1"].
        let other_alpn = vec!["h2".to_owned()];
        let alpn = super::transport_alpn(NodeNetwork::Ws, true, true, Some(&node_alpn));
        assert_eq!(alpn, Some(vec![b"http/1.1".to_vec()]), "аддон → h1");
        let alpn = super::transport_alpn(NodeNetwork::Ws, true, true, Some(&other_alpn));
        assert_eq!(
            alpn,
            Some(vec![b"http/1.1".to_vec()]),
            "аддон перекрывает нодный alpn"
        );
        let alpn = super::transport_alpn(NodeNetwork::Ws, true, false, Some(&other_alpn));
        assert_eq!(alpn, Some(vec![b"h2".to_vec()]), "без аддона — нодный alpn");
        let alpn = super::transport_alpn(NodeNetwork::Ws, true, false, None);
        assert_eq!(
            alpn,
            Some(vec![b"http/1.1".to_vec()]),
            "без аддона и без нодного — дефолт"
        );
        let alpn = super::transport_alpn(NodeNetwork::Ws, false, false, Some(&other_alpn));
        assert_eq!(
            alpn,
            Some(vec![b"http/1.1".to_vec()]),
            "vless/vmess ws → h1 хардкод"
        );
        // gun Host vless/vmess: servername ?? host:port (оркл vless.go).
        let cfg = super::gun_config_vless_vmess("node.example", 8443, Some("sni.example"), None);
        assert_eq!(cfg.host, "sni.example");
        let cfg = super::gun_config_vless_vmess("node.example", 8443, None, None);
        assert_eq!(cfg.host, "node.example:8443");
        // Пустой servername → фолбэк на host:port (оркл `== ""`).
        let cfg = super::gun_config_vless_vmess("node.example", 443, Some(""), None);
        assert_eq!(cfg.host, "node.example:443");
        // Сервис/UA/PING — из grpc-opts.
        let opts = GrpcOpts {
            service_name: "S".to_owned(),
            user_agent: "U".to_owned(),
            ping_interval: 30,
            ..Default::default()
        };
        let cfg = super::gun_config_vless_vmess("n.example", 443, None, Some(&opts));
        assert_eq!(cfg.service_name, "S");
        assert_eq!(cfg.user_agent, "U");
        assert_eq!(cfg.ping_interval_secs, 30);
        assert_eq!(cfg.host, "n.example:443");
    }

    // -- Срез 12-43d P3/P4: TLS-переопределения vless-носителя -------------

    /// Ключ верхнего уровня в базовую карточку (тестовый мутатор —
    /// конвенция этого модуля: `minimal_vless` + вставка).
    fn with_key(base: serde_json::Value, key: &str, value: serde_json::Value) -> serde_json::Value {
        let mut v = base;
        v.as_object_mut()
            .expect("object")
            .insert(key.to_owned(), value);
        v
    }

    /// P3: trust-поля верхнего уровня парсятся (расширение C6-скоупа:
    /// паритет mihomo `vless.go:84-88` — те же пять ключей).
    #[test]
    fn vless_tls_trust_fields_parse_and_activate() {
        let card = with_key(
            with_key(minimal_vless(), "skip-cert-verify", serde_json::json!(true)),
            "fingerprint",
            serde_json::json!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        );
        let spec = NodeSpec::from_proxy_json(&card, target()).expect("trust parse");
        assert!(spec.trust.skip_cert_verify);
        assert!(spec.trust.fingerprint.is_some());
        assert!(spec.tls_overrides_active());
        // Пин (mihomo-паритет `fingerprint`) НЕ путается с
        // `client-fingerprint` (uTLS-профиль): разные ключи.
        assert!(spec.fingerprint.is_none());
    }

    /// P4: ECH/shadow-tls парсятся общим парсером; НЕактивный набор —
    /// гейт молчит (нулевое изменение поведения).
    #[test]
    fn vless_ech_and_shadow_tls_parse_and_gate() {
        let inert = NodeSpec::from_proxy_json(&minimal_vless(), target()).expect("ok");
        assert!(!inert.tls_overrides_active());
        assert!(inert.ech.is_none());
        assert!(inert.shadow_tls.is_none());

        let card = with_key(
            with_key(
                minimal_vless(),
                "ech-opts",
                serde_json::json!({ "enable": true }),
            ),
            "shadow-tls-opts",
            serde_json::json!({ "password": "pw", "version": 2 }),
        );
        let spec = NodeSpec::from_proxy_json(&card, target()).expect("addons parse");
        assert!(spec.tls_overrides_active());
        assert!(
            spec.shadow_tls
                .as_ref()
                .is_some_and(|s| s.version == aeris_shadowtls_core::Version::V2)
        );
    }

    /// P4: `restls-opts`/`jls-opts` — UNSUPPORTED при АКТИВНОМ
    /// содержимом; инертная форма (нулевые строки) проходит
    /// (паритет `RestlsOptions.Parse`/`JLSOptions.Parse`).
    #[test]
    fn vless_restls_and_jls_content_gated() {
        for key in ["restls-opts", "jls-opts"] {
            let active = NodeSpec::from_proxy_json(
                &with_key(minimal_vless(), key, serde_json::json!({ "password": "x" })),
                target(),
            )
            .unwrap_err();
            assert!(
                matches!(active, ConnectError::Unsupported(k) if k == key),
                "{key} активный → {active:?}"
            );
            let inert = NodeSpec::from_proxy_json(
                &with_key(minimal_vless(), key, serde_json::json!({ "password": "" })),
                target(),
            )
            .expect("инертная форма проходит");
            assert!(!inert.tls_overrides_active());
        }
    }

    /// P4: гарды securityModes — `reality-opts` + `shadow-tls-opts` /
    /// `ech-opts` → UNSUPPORTED (паритет `vless.go:538-553`;
    /// ECH+REALITY — СТРОЖЕ mihomo, прецедент trojan A1).
    #[test]
    fn vless_security_mode_guards() {
        let reality_key = serde_json::json!({
            "public-key": "0000000000000000000000000000000000000000000000000000000000000000",
            "short-id": "0123456789abcdef"
        });
        let with_shadow = NodeSpec::from_proxy_json(
            &with_key(
                with_key(minimal_vless(), "reality-opts", reality_key.clone()),
                "shadow-tls-opts",
                serde_json::json!({ "password": "pw", "version": 2 }),
            ),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                with_shadow,
                ConnectError::Unsupported("reality-opts with shadow-tls-opts (vless)")
            ),
            "{with_shadow:?}"
        );
        let with_ech = NodeSpec::from_proxy_json(
            &with_key(
                with_key(minimal_vless(), "reality-opts", reality_key),
                "ech-opts",
                serde_json::json!({ "enable": true }),
            ),
            target(),
        )
        .unwrap_err();
        assert!(
            matches!(
                with_ech,
                ConnectError::Unsupported("reality-opts with ech-opts (vless)")
            ),
            "{with_ech:?}"
        );
    }

    /// P3/P4: единый TLS-билдер — shadow-tls v1 пинит TLS 1.2;
    /// trust-поля (skip-cert-verify) не мешают сборке.
    #[tokio::test]
    async fn vless_client_tls_v1_pins_tls12_and_trust_applies() {
        let card = with_key(
            minimal_vless(),
            "shadow-tls-opts",
            serde_json::json!({ "password": "pw", "version": 1 }),
        );
        let mut spec = NodeSpec::from_proxy_json(&card, target()).expect("spec");
        spec.trust.skip_cert_verify = true;
        let tls = super::vless_client_tls(&spec, None, false)
            .await
            .expect("v1 builder");
        // v1: TLS 1.2-пин (паритет `NewShadowTLS` Min/MaxVersion).
        // Публичного аксессора списка версий у форка rustls НЕТ —
        // доказательство пина через `check_quic`: QUIC-гейт требует
        // TLS 1.3, значит его отказ ⇒ 1.3 выключена ⇒ единственная
        // оставшаяся версия (ALL_VERSIONS) — TLS 1.2.
        match tls.check_quic() {
            Ok(_) => panic!("QUIC-гейт должен быть отклонён: v1-пин выключает TLS 1.3"),
            Err(err) => assert!(
                err.to_string().contains("TLS 1.3"),
                "ожидался отказ QUIC-гейта из-за выключенного TLS 1.3: {err}"
            ),
        }
    }
}
