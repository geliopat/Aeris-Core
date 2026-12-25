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
use aeris_vless::client::{VlessRequestConfig, VlessTarget, connect_over};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// WireGuard/AmneziaWG connect slice (PROTO-03, stage 6).
pub mod wireguard;
pub use wireguard::{WireGuardConnectError, WireGuardNodeSpec};

/// VMess node dispatch slice (PROTO-02, stage 6, P1 slice A).
pub mod vmess;
pub use vmess::{
    VmessNodeSpec, VmessPacketAddrSession, VmessStream, VmessTcpSession, VmessTlsStream,
    VmessUdpSession, VmessXudpSession, connect_vmess, connect_vmess_packet_addr, connect_vmess_udp,
    connect_vmess_xudp,
};

/// Trojan node dispatch slice (PROTO-02, P1 slice B).
pub mod trojan;
pub use trojan::{
    TrojanNodeSpec, TrojanStream, TrojanTcpSession, TrojanTlsStream, TrojanUdpSession,
    connect_trojan, connect_trojan_udp,
};

/// Shadowsocks 2022 node dispatch slice (PROTO-02, P1 slice C).
pub mod shadowsocks2022;
pub use shadowsocks2022::{
    Shadowsocks2022NodeSpec, Shadowsocks2022TcpSession, Shadowsocks2022UdpConnection,
    connect_shadowsocks2022, connect_shadowsocks2022_udp,
};

/// Hysteria2 node dispatch slice (PROTO-02, P1 slice D remainder).
pub mod hysteria2;
pub use hysteria2::{
    Hysteria2NodeSpec, Hysteria2TcpTunnel, connect_hysteria2, connect_hysteria2_tcp,
};

/// TUIC v5 node dispatch slice (PROTO-02, P1 slice E remainder).
pub mod tuic;
pub use tuic::{TuicNodeSpec, TuicTcpTunnel, connect_tuic, connect_tuic_tcp};

/// AnyTLS node dispatch slice (PROTO-02, P1 slice F remainder).
pub mod anytls;
pub use anytls::{
    AnytlsNodeSpec, AnytlsTcpTunnel, AnytlsUdpTunnel, connect_anytls, connect_anytls_tcp,
    connect_anytls_udp,
};

/// Plain HTTP transport slice (P2 срез H): Mihomo `StreamHTTPConn`
/// semantics — первый Write = полный HTTP-запрос, первый Read пропускает
/// status line + заголовки ответа ([`plain_http::PlainHttpStream`]).
pub mod plain_http;
pub use plain_http::{PlainHttpStream, ResolvedHttpParams};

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
#[derive(Clone, Debug)]
pub struct RealityOpts {
    /// X25519 static public key of the REALITY server (32 bytes).
    pub public_key: [u8; 32],
    /// Short ID the server expects in the sealed session plaintext.
    pub short_id: [u8; 8],
}

/// Node transport network (the `proxies[].network` field). Fail-closed:
/// only values with a proven connect path are representable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NodeNetwork {
    /// VLESS over TCP (+ optional REALITY / Vision).
    #[default]
    Tcp,
    /// VLESS over XHTTP (splithttp); with `reality-opts` present the
    /// stream-one mode over the REALITY record layer is the connect path
    /// (`connect_xhttp_reality`).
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
/// * [`Self::Http`] — plain HTTP ([`plain_http::PlainHttpStream`]).
///
/// Делегирует [`tokio::io::AsyncRead`] / [`AsyncWrite`] (и `Unpin` при
/// `Unpin` внутреннего стрима), поэтому любая сессия, generic-ная над своим
/// стримом (VLESS / VMess / Trojan), принимает его без изменений.
pub enum TransportStream {
    /// TCP + TLS.
    Tls(tokio_rustls::client::TlsStream<aeris_transport::TcpStreamHandle>),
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
    /// mKCP + TLS (`network: mkcp`/`kcp`; P2 срез K): TLS ложится
    /// **сверх** KCP-соединения (семантика оркл `vmess.go dialContext`:
    /// UDP-dial → `mkcp.Dial` → default-ветка `streamTLSConn`).
    Mkcp(MkcpTlsStream),
}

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

impl AsyncRead for TransportStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Все варианты — Unpin (TcpStreamHandle, Upgraded, PlainHttpStream,
        // GunStream и H2Stream авто-Unpin при Unpin внутреннего стрима).
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Ws(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Http(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Gun(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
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
            Self::Ws(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Http(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Gun(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::H2(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Ws(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Http(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Gun(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Ws(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Http(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Gun(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::H2(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Mkcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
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
    /// TLS SNI / certificate-verification name. `None` defaults to [`Self::server`].
    pub server_name: Option<String>,
    /// REALITY credentials; `None` means plain VLESS-over-TLS.
    pub reality: Option<RealityOpts>,
    /// Transport network (see [`NodeNetwork`]).
    pub network: NodeNetwork,
    /// Vision flow (`xtls-rprx-vision`, PROTO-01 stage 5). Requires outer
    /// TLS 1.3; the framing is applied by the VLESS client layer.
    pub vision: bool,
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
    /// Нодный `alpn` (Mihomo `ALPN []string`): `None` → поле отсутствовало
    /// (протокольный дефолт / профиль вызывающей стороны); `Some(vec![])` →
    /// присутствует, но пусто (ALPN-расширение не отправляется — mihomo
    /// yaml-декод отличает `alpn: []` от отсутствия). Матрица применения —
    /// [`transport_alpn`].
    pub alpn: Option<Vec<String>>,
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
    /// The Shadowsocks 2022 method/PSK parsing, handshake or session I/O
    /// failed (the codec error carries a static detail only — no secret).
    Shadowsocks2022(aeris_shadowsocks2022::Error),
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
    /// Отказ CSPRNG при случайном выборе параметров транспорта
    /// (путь/хост/значения заголовков plain HTTP); fail-closed.
    Random,
    /// The target host could not be represented as a protocol wire address
    /// (VLESS/VMess), or the TLS SNI name is not a valid domain.
    InvalidTarget,
    /// A required config field is absent or not of the expected shape.
    MissingField(&'static str),
    /// A config field is present but of the wrong type or format.
    InvalidField(&'static str),
    /// A config requests a feature not supported by this connect slice
    /// (plaintext TLS, non-TCP transport, Vision flow, REALITY, VMess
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
            Self::Shadowsocks2022(err) => write!(f, "shadowsocks 2022 failed: {err}"),
            Self::Hysteria2(err) => write!(f, "hysteria2 failed: {err}"),
            Self::Tuic(err) => write!(f, "tuic failed: {err}"),
            Self::Anytls(err) => write!(f, "anytls failed: {err}"),
            Self::XHttp(err) => write!(f, "xhttp failed: {err}"),
            Self::Reality(err) => write!(f, "reality failed: {err}"),
            Self::Websocket(err) => write!(f, "websocket transport failed: {err}"),
            Self::Gun(err) => write!(f, "gun transport failed: {err}"),
            Self::H2(err) => write!(f, "h2 transport failed: {err}"),
            Self::Kcp(err) => write!(f, "kcp transport failed: {err}"),
            Self::Random => f.write_str("random selection of transport parameters failed (CSPRNG)"),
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
        let mut reality: Option<RealityOpts> = None;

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
        if obj.get("reality-opts").is_some() {
            // REALITY is supported on this slice: parse the credentials.
            // Fail-closed on shape errors (defence in depth; aeris-config
            // already validated the block structurally).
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
            reality = Some(RealityOpts {
                public_key,
                short_id,
            });
        }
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
        match obj.get("tls").and_then(serde_json::Value::as_bool) {
            Some(true) => {}
            Some(false) => return Err(ConnectError::Unsupported("tls (plaintext)")),
            None => return Err(ConnectError::MissingField("proxies[].tls")),
        }

        let server_name = obj
            .get("servername")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        // `client-fingerprint`: fail-closed on names outside the reference
        // registry (the references warn-and-default; Aeris rejects rather
        // than silently downgrade). The field is carried for the connect
        // layer's profile lookup (aeris_tls::fingerprints).
        let fingerprint = match obj
            .get("client-fingerprint")
            .and_then(serde_json::Value::as_str)
        {
            Some(name) if !name.is_empty() && name != "none" => {
                if aeris_tls::profile_for_fingerprint(name).is_none() {
                    return Err(ConnectError::Unsupported(
                        "client-fingerprint (unknown name)",
                    ));
                }
                Some(name.to_owned())
            }
            _ => None,
        };

        // Transport option blocks (P2 срез H + I + J + K): разбираются
        // fail-closed независимо от `network` — при несоответствующем
        // транспорте блок инертен (семантика mihomo: поле структуры
        // используется только своей веткой dispatch).
        let ws_opts = parse_ws_opts(obj)?;
        let http_opts = parse_http_opts(obj)?;
        let grpc_opts = parse_grpc_opts(obj)?;
        let h2_opts = parse_h2_opts(obj)?;
        let mkcp_opts = parse_mkcp_opts(obj)?;
        let alpn = optional_str_array(obj, "alpn", "proxies[].alpn")?;

        Ok(NodeSpec {
            uuid: uuid.to_owned(),
            server: server.to_owned(),
            port,
            server_name,
            reality,
            network,
            vision,
            fingerprint,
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
        // J (D-54 б4): защитная fail-closed ветка — резолвер (getaddrinfo)
        // для валидного хоста либо возвращает ошибку, либо ≥1 адрес;
        // «успех с пустым списком» недостижим на практике.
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
fn canonical_header_key(key: &str, path: &'static str) -> Result<String, ConnectError> {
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
fn validate_header_value(value: &str, p: &'static str) -> Result<(), ConnectError> {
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
            // J (D-54 б4): защитный маппер — после гейта `n < 0` преобразование
            // `usize::try_from(i64)` не может отказать на x64 (usize = u64
            // перекрывает весь диапазон i64); ветка — fail-closed страховка.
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
/// * `tcp`/`xhttp` → без изменений (профиль вызывающей стороны как есть;
///   скоуп среза H).
///
/// `None` — профиль вызывающей стороны применяется без изменений;
/// `Some(protocols)` — переопределяет `ClientConfig::alpn_protocols`.
pub(crate) fn transport_alpn(
    network: NodeNetwork,
    trojan: bool,
    node_alpn: Option<&[String]>,
) -> Option<Vec<Vec<u8>>> {
    let to_protocols = |alpn: &[String]| {
        alpn.iter()
            .map(|p| p.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    match network {
        NodeNetwork::Ws => {
            if trojan {
                Some(
                    node_alpn
                        .map(to_protocols)
                        .unwrap_or_else(|| vec![b"http/1.1".to_vec()]),
                )
            } else {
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

/// Задиспаться к узлу по его транспортная сеть (dual-stack, адрес за
/// адресом) и вернуть стрим сессии: TCP+TLS, TCP+TLS+WS/HTTPUpgrade-апгрейд
/// или TCP+TLS+plain HTTP. Протокольный отказ на доступном адресе
/// авторитетен (без ретрая по другим семьям) — прецедент `connect_node`.
pub(crate) async fn dial_transport(
    transport: &Transport,
    server: &str,
    port: u16,
    network: NodeNetwork,
    tls_sni: ServerName<'static>,
    tls: &Arc<ClientConfig>,
    upgrade: TransportUpgrade<'_>,
) -> Result<TransportStream, ConnectError> {
    // mKCP — единственный UDP-транспорт поверхности: свой диал-путь
    // (UDP → KCP → TLS сверх; оркл `vmess.go dialContext`), отдельный от
    // TCP-цикла ниже.
    if network == NodeNetwork::Mkcp {
        let cfg = upgrade
            .mkcp
            .as_ref()
            .ok_or(ConnectError::Unsupported("mkcp params (network=mkcp)"))?;
        return dial_mkcp(transport, server, port, cfg, tls_sni, tls).await;
    }
    let addrs = resolve_server(server, port).await?;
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
        let tls_stream = connector
            .connect(tls_sni.clone(), stream)
            .await
            .map_err(ConnectError::Tls)?;
        return match network {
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
            NodeNetwork::XHttp => Err(ConnectError::Unsupported("xhttp (dial path)")),
            // J (D-54 б4): недостижимо — `network == Mkcp` уходит в
            // `dial_mkcp` до цикла (ветка 1775-1781); защитный страж.
            NodeNetwork::Mkcp => Err(ConnectError::Unsupported("mkcp (dial path)")),
        };
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
}

/// mKCP-диал (оркл `vmess.go dialContext` case `"mkcp", "kcp"` @
/// `af0c8cd6`): UDP-dial → `mkcp.Dial` → TLS **сверх** KCP-соединения
/// (default-ветка `StreamConnContext`; SNI/ALPN — общая семантика узла).
/// Dual-stack: адрес за адресом; транспортная ошибка — к следующему
/// адресу, протокольная/конфигурационная — авторитетна (прецедент
/// `dial_transport`).
async fn dial_mkcp(
    transport: &Transport,
    server: &str,
    port: u16,
    cfg: &aeris_kcp::MkcpConfig,
    tls_sni: ServerName<'static>,
    tls: &Arc<ClientConfig>,
) -> Result<TransportStream, ConnectError> {
    let addrs = resolve_server(server, port).await?;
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
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
        let tls_stream = connector
            .connect(tls_sni.clone(), kcp)
            .await
            .map_err(ConnectError::Tls)?;
        return Ok(TransportStream::Mkcp(MkcpTlsStream::new(guard, tls_stream)));
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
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
pub async fn connect_node(
    spec: &NodeSpec,
    transport: &Transport,
    tls: Arc<ClientConfig>,
) -> Result<aeris_vless::client::VlessSession<TransportStream>, ConnectError> {
    let account_id = parse_account_id(&spec.uuid)?;
    let address = target_address(&spec.target.host)?;
    let stream = dial_node_stream(spec, transport, &tls).await?;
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

/// Dial + transport upgrade для VLESS-узла (SNI/ALPN/WS/HTTP-семантика по
/// сети — mihomo vless.go @ `af0c8cd6`).
async fn dial_node_stream(
    spec: &NodeSpec,
    transport: &Transport,
    tls: &Arc<ClientConfig>,
) -> Result<TransportStream, ConnectError> {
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
    let tls_cfg = tls_with_alpn(
        tls,
        transport_alpn(spec.network, false, spec.alpn.as_deref()),
    );
    // WS-опции апгрейда (Host = хост узла; кастомный Host переопределяет в
    // хендшейке — семантика aeris-websocket).
    let ws_options = match spec.network {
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
    dial_transport(
        transport,
        &spec.server,
        spec.port,
        spec.network,
        tls_sni,
        &tls_cfg,
        TransportUpgrade {
            ws: ws_options.as_ref(),
            http,
            gun,
            h2,
            // VLESS kcp-ветку не имеет — `network == Mkcp` отсекается на
            // разборе (`from_proxy_json`); блок инертен.
            mkcp: None,
        },
    )
    .await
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
            // J (D-54 б4): защитный маппер — `chunk_index` из `enumerate()`
            // по `chunks()` заведомо влезает в u64 на x64 (usize = u64);
            // ветка — fail-closed страховка, конструктивно недостижима.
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

    let reality_config = aeris_reality::RealityConfig {
        public_key: reality.public_key,
        short_id: reality.short_id,
        server_name: spec
            .server_name
            .clone()
            .unwrap_or_else(|| spec.server.clone()),
        // Phase B: per-profile ALPN resolved from the card inside handshake.
        fingerprint: spec.fingerprint.clone(),
        max_time_diff_secs: 60,
        cipher_suite: None, // production default: server negotiates
    };

    let addrs = resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(ConnectError::Transport(aeris_transport::Error::Io(
                    aeris_transport::Operation::Connect,
                    err.kind(),
                )));
                continue;
            }
        };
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
        return Ok(acc[offset..].to_vec());
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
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

    let reality_config = aeris_reality::RealityConfig {
        public_key: reality.public_key,
        short_id: reality.short_id,
        server_name: spec
            .server_name
            .clone()
            .unwrap_or_else(|| spec.server.clone()),
        fingerprint: spec.fingerprint.clone(),
        max_time_diff_secs: 60,
        cipher_suite: None, // production default: server negotiates
    };

    // Phase B: per-browser profile drives the h2 SETTINGS set of the inline
    // exchange (Firefox capture 23.12; Chromium otherwise).
    // Phase C: randomized names pick a card from the weighted pool; fixed
    // names resolve deterministically. h2 SETTINGS follow the picked card.
    let profile =
        aeris_tls::fingerprints::resolve_for_connection(spec.fingerprint.as_deref().unwrap_or(""))
            .0;

    // 4. Resolve + dial; protocol failure on a reachable address is
    //    authoritative (no cross-family retry), matching connect_node.
    let addrs = resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(ConnectError::Transport(aeris_transport::Error::Io(
                    aeris_transport::Operation::Connect,
                    err.kind(),
                )));
                continue;
            }
        };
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
        return Ok(body_bytes);
    }
    Err(last_err.unwrap_or(ConnectError::Resolve(std::io::ErrorKind::NotFound)))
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
            // J (D-54 б4): ветка — требование исчерпывающей полноты матча по
            // `Mode`; оба публичных вызова движка (connect_xhttp_reality_
            // stream_up / connect_xhttp_reality_packet_up) фиксируют
            // expected (StreamUp / PacketUp) — StreamOne недостижим.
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

    let reality_config = aeris_reality::RealityConfig {
        public_key: reality.public_key,
        short_id: reality.short_id,
        server_name: spec
            .server_name
            .clone()
            .unwrap_or_else(|| spec.server.clone()),
        fingerprint: spec.fingerprint.clone(),
        max_time_diff_secs: 60,
        cipher_suite: None,
    };

    // Phase B: per-browser profile drives the h2 SETTINGS set of both inline
    // exchanges (Firefox capture 23.12; Chromium otherwise).
    // Phase C: randomized names pick a card from the weighted pool; fixed
    // names resolve deterministically. h2 SETTINGS follow the picked card.
    let profile =
        aeris_tls::fingerprints::resolve_for_connection(spec.fingerprint.as_deref().unwrap_or(""))
            .0;

    let addrs = resolve_server(&spec.server, spec.port).await?;
    let mut last_err: Option<ConnectError> = None;
    for addr in addrs {
        // Requests are built per attempt: the h2 request is single-use.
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

        // Two independent REALITY connections, polled concurrently on this
        // thread (`tokio::join!` — no `spawn`, so the `!Send` inline exchange
        // stays usable). The upload callback deliberately does NOT await the
        // uplink response: the reference notes Xray does not flush it promptly
        // in stream-up mode (failures surface on the downlink stream); the
        // REALITY HMAC verifier stays live on both connections regardless.
        let download = async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(|err| {
                ConnectError::Transport(aeris_transport::Error::Io(
                    aeris_transport::Operation::Connect,
                    err.kind(),
                ))
            })?;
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
            let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(|err| {
                ConnectError::Transport(aeris_transport::Error::Io(
                    aeris_transport::Operation::Connect,
                    err.kind(),
                ))
            })?;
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

        let (down, up) = tokio::join!(download, upload);
        let up_err = up.err();
        match down {
            Ok((_status, raw)) => {
                if let Some(err) = up_err {
                    last_err = Some(err);
                    continue;
                }
                // Contract parity with `connect_xhttp_reality`: return the
                // RAW downlink (the hub prefixes the target response with
                // the 2-byte VLESS response header — empirical split-mode
                // interop 23.12); the caller decodes.
                return Ok(raw);
            }
            Err(err) => {
                last_err = Some(err).or(up_err);
                continue;
            }
        }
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
            reality: None,
            network: NodeNetwork::Tcp,
            vision: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            alpn: None,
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

    /// Спек для xhttp/reality-тестов: сервер-литерал (resolve без DNS), порт 1
    /// (discard — TCP-диал падает мгновенно), валидный target.
    fn xhttp_spec(reality: Option<RealityOpts>, network: NodeNetwork) -> NodeSpec {
        NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 1,
            server_name: None,
            reality,
            network,
            vision: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            alpn: None,
            target: target(),
        }
    }

    /// REALITY-креденшиалы фиксированной формы (для гейт/транспорт-тестов
    /// рукопожатие не выполняется — важны только наличие и тип).
    fn reality_opts() -> RealityOpts {
        RealityOpts {
            public_key: [7u8; 32],
            short_id: [3u8; 8],
        }
    }

    /// `connect_xhttp`: детерминированный префикс (VLESS-payload → settings →
    /// session-id → запросы) проходит с валидным спеком; закрытый порт роняет
    /// обмен (GET-даунлинк / POST-аплинк) в XHttp — loopback-отказ мгновенен.
    #[tokio::test]
    async fn connect_xhttp_closed_port_fails_in_exchange() {
        let spec = xhttp_spec(None, NodeNetwork::XHttp);
        let err = super::connect_xhttp(
            &spec,
            empty_trust_tls(),
            &aeris_xhttp::XHttpOptions::default(),
            b"uplink",
        )
        .await
        .expect_err("closed port");
        assert!(matches!(err, ConnectError::XHttp(_)), "{err:?}");
    }

    /// `connect_reality`: гейт креденшиалов (Unsupported — до всякого I/O) →
    /// невалидный хост (Resolve — резолв до TCP) → закрытый порт (Transport —
    /// отказ на адресе + хвостовой возврат).
    #[tokio::test]
    async fn connect_reality_gates_and_closed_port() {
        let deadline = std::time::Instant::now();
        // REALITY-опции отсутствуют → Unsupported ("reality-opts").
        let spec = xhttp_spec(None, NodeNetwork::Tcp);
        let err = super::connect_reality(&spec, b"", deadline)
            .await
            .expect_err("no creds");
        assert!(
            matches!(err, ConnectError::Unsupported("reality-opts")),
            "{err:?}"
        );
        // Невалидный хост → Resolve (lookup_host отказывает до TCP-диала).
        let mut spec = xhttp_spec(Some(reality_opts()), NodeNetwork::Tcp);
        spec.server = "inv@lid host".to_owned();
        let err = super::connect_reality(&spec, b"", deadline)
            .await
            .expect_err("resolve fails");
        assert!(matches!(err, ConnectError::Resolve(_)), "{err:?}");
        // Закрытый порт → Transport (последний адрес + хвост 2238-класс).
        let spec = xhttp_spec(Some(reality_opts()), NodeNetwork::Tcp);
        let err = super::connect_reality(&spec, b"uplink", deadline)
            .await
            .expect_err("closed port");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
    }

    /// `connect_xhttp_reality`: гейт креденшиалов → гейт режима (только
    /// stream-one) → авто-резолв ("", reality → stream-one) на закрытом
    /// порту (полный детерминированный префикс до TCP-отказа).
    #[tokio::test]
    async fn connect_xhttp_reality_gates_and_closed_port() {
        let deadline = std::time::Instant::now();
        // REALITY-опции отсутствуют → Unsupported.
        let spec = xhttp_spec(None, NodeNetwork::XHttp);
        let err = super::connect_xhttp_reality(
            &spec,
            &aeris_xhttp::XHttpOptions::default(),
            b"",
            deadline,
        )
        .await
        .expect_err("no creds");
        assert!(
            matches!(err, ConnectError::Unsupported("reality-opts")),
            "{err:?}"
        );
        // Режим не stream-one → Unsupported (гейт до построения запроса).
        let opts = aeris_xhttp::XHttpOptions {
            mode: "stream-up".to_owned(),
            ..Default::default()
        };
        let spec = xhttp_spec(Some(reality_opts()), NodeNetwork::XHttp);
        let err = super::connect_xhttp_reality(&spec, &opts, b"", deadline)
            .await
            .expect_err("mode gate");
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("xhttp mode over reality (only stream-one proven)")
            ),
            "{err:?}"
        );
        // Авто-режим ("" + reality → stream-one) + закрытый порт → Transport.
        let err = super::connect_xhttp_reality(
            &spec,
            &aeris_xhttp::XHttpOptions::default(),
            b"uplink",
            deadline,
        )
        .await
        .expect_err("closed port");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
    }

    /// Split-движок (stream-up/packet-up): гейт креденшиалов → гейт режима
    /// (явный mode обязателен; обе ветки reason-матча) — всё до всякого I/O.
    #[tokio::test]
    async fn connect_xhttp_reality_split_mode_gates() {
        let deadline = std::time::Instant::now();
        // REALITY-опции отсутствуют → Unsupported.
        let spec = xhttp_spec(None, NodeNetwork::XHttp);
        let err = super::connect_xhttp_reality_stream_up(
            &spec,
            &aeris_xhttp::XHttpOptions::default(),
            b"",
            deadline,
        )
        .await
        .expect_err("no creds");
        assert!(
            matches!(err, ConnectError::Unsupported("reality-opts")),
            "{err:?}"
        );
        // Stream-up требует явный режим (ветка StreamUp reason-матча).
        let opts = aeris_xhttp::XHttpOptions {
            mode: "stream-one".to_owned(),
            ..Default::default()
        };
        let spec = xhttp_spec(Some(reality_opts()), NodeNetwork::XHttp);
        let err = super::connect_xhttp_reality_stream_up(&spec, &opts, b"", deadline)
            .await
            .expect_err("stream-up mode gate");
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("xhttp stream-up requires explicit mode: stream-up")
            ),
            "{err:?}"
        );
        // Packet-up требует явный режим (ветка PacketUp reason-матча).
        let err = super::connect_xhttp_reality_packet_up(&spec, &opts, b"", deadline)
            .await
            .expect_err("packet-up mode gate");
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("xhttp packet-up requires explicit mode: packet-up")
            ),
            "{err:?}"
        );
    }

    /// Split-движок на закрытом порту: обе REALITY-соединения (даунлоад +
    /// аплоад) падают на TCP-диале (loopback — мгновенно); хвостовой возврат —
    /// Transport. Покрываются обе ветки upload-запроса (stream/packet) и
    /// детерминированный префикс (payload → settings → session → конфиг).
    #[tokio::test]
    async fn connect_xhttp_reality_split_closed_port() {
        let deadline = std::time::Instant::now();
        let spec = xhttp_spec(Some(reality_opts()), NodeNetwork::XHttp);
        // Stream-up: upload-запрос — stream-ветка матча.
        let opts = aeris_xhttp::XHttpOptions {
            mode: "stream-up".to_owned(),
            ..Default::default()
        };
        let err = super::connect_xhttp_reality_stream_up(&spec, &opts, b"uplink", deadline)
            .await
            .expect_err("closed port");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // Packet-up: upload-запрос — packet-ветка матча (seq=0).
        let opts = aeris_xhttp::XHttpOptions {
            mode: "packet-up".to_owned(),
            ..Default::default()
        };
        let err = super::connect_xhttp_reality_packet_up(&spec, &opts, b"uplink", deadline)
            .await
            .expect_err("closed port");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
    }

    /// Loopback-слушатель: каждое соединение принимается и МГНОВЕННО
    /// закрывается. Детерминированный триггер Ok-руки TCP-диала без живого
    /// хаба: обмен падает на закрытом пире (REALITY-hendшейк / HTTP-обмен).
    fn spawn_accept_close_listener() -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        std::thread::spawn(move || {
            // Приём-и-дроп: FIN/RST мгновенно; поток живёт до конца прогона.
            for stream in listener.incoming() {
                drop(stream);
            }
        });
        addr
    }

    /// PAT-закрытие (оркестратор, раунд 2 замер): закрытый порт покрывает
    /// только Err-руку адресного цикла; Ok-рука `TcpStream::connect` +
    /// вызов `reality_exchange` + `map_err` достижимы детерминированно
    /// через accept-and-close пир (обмен падает на REALITY-hendшейке до
    /// замыкания — тела замыканий остаются L-остатком живого хаба).
    #[tokio::test]
    async fn connect_reality_accept_close_fails_at_handshake() {
        let addr = spawn_accept_close_listener();
        let mut spec = xhttp_spec(Some(reality_opts()), NodeNetwork::Tcp);
        spec.port = addr.port();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let err = super::connect_reality(&spec, b"uplink", deadline)
            .await
            .expect_err("closed peer");
        assert!(matches!(err, ConnectError::Reality(_)), "{err:?}");
    }

    /// Тот же приём для `connect_xhttp_reality` (авто-режим stream-one):
    /// Ok-рука диала + вызов обмена + `map_err(Reality)` — детерминированно.
    #[tokio::test]
    async fn connect_xhttp_reality_accept_close_fails_at_handshake() {
        let addr = spawn_accept_close_listener();
        let mut spec = xhttp_spec(Some(reality_opts()), NodeNetwork::XHttp);
        spec.port = addr.port();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let err = super::connect_xhttp_reality(
            &spec,
            &aeris_xhttp::XHttpOptions::default(),
            b"uplink",
            deadline,
        )
        .await
        .expect_err("closed peer");
        assert!(matches!(err, ConnectError::Reality(_)), "{err:?}");
    }

    /// Split-движок (обе upload-ветки): accept-and-close роняет оба
    /// соединения на REALITY-hendшейке; даунлинк-ошибка авторитарна
    /// (последняя строка матча: `Some(err).or(up_err)` — Some побеждает).
    #[tokio::test]
    async fn connect_xhttp_reality_split_accept_close_fails_at_handshake() {
        let addr = spawn_accept_close_listener();
        let mut spec = xhttp_spec(Some(reality_opts()), NodeNetwork::XHttp);
        spec.port = addr.port();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let opts = aeris_xhttp::XHttpOptions {
            mode: "stream-up".to_owned(),
            ..Default::default()
        };
        let err = super::connect_xhttp_reality_stream_up(&spec, &opts, b"uplink", deadline)
            .await
            .expect_err("closed peer");
        assert!(
            matches!(err, ConnectError::Reality(_)),
            "stream-up: {err:?}"
        );
        let opts = aeris_xhttp::XHttpOptions {
            mode: "packet-up".to_owned(),
            ..Default::default()
        };
        let err = super::connect_xhttp_reality_packet_up(&spec, &opts, b"uplink", deadline)
            .await
            .expect_err("closed peer");
        assert!(
            matches!(err, ConnectError::Reality(_)),
            "packet-up: {err:?}"
        );
    }

    /// `connect_xhttp` (packet-up луп): диал внутри HTTP-клиента; на
    /// accept-и-закрой пир обмен (GET-даунлинк / POST-аплинк) падает на
    /// HTTP/TLS-уровне — тот же XHttp-класс, но теперь исполняется полная
    /// рука цикла чанков до первого отказа обмена.
    #[tokio::test]
    async fn connect_xhttp_accept_close_fails_in_exchange() {
        let addr = spawn_accept_close_listener();
        let mut spec = xhttp_spec(None, NodeNetwork::XHttp);
        spec.port = addr.port();
        let err = super::connect_xhttp(
            &spec,
            empty_trust_tls(),
            &aeris_xhttp::XHttpOptions::default(),
            b"uplink",
        )
        .await
        .expect_err("closed peer");
        assert!(matches!(err, ConnectError::XHttp(_)), "{err:?}");
    }

    #[test]
    fn parse_h2_opts_empty_path_string_skips_validation() {
        // Пустая строка path — валидный вариант String-ветки матча:
        // валидация request-target пропускается (гейт `!s.is_empty()`),
        // нормализация в "/" — ниже по треку.
        let mut outer = serde_json::Map::new();
        outer.insert("h2-opts".into(), serde_json::json!({ "path": "" }));
        let opts = super::parse_h2_opts(&outer).unwrap().expect("some");
        assert_eq!(opts.path, "");
        assert!(opts.hosts.is_empty());
    }

    #[test]
    fn resolve_http_params_empty_values_list_is_inert() {
        // Пустой список значений — инертная запись (оркл `if len(list) > 0`):
        // ключ не попадает ни в entries, ни в батч.
        let opts = HttpOpts {
            headers: vec![
                ("X-Empty".to_owned(), vec![]),
                ("X-Ok".to_owned(), vec!["v".to_owned()]),
            ],
            ..Default::default()
        };
        let params = super::resolve_http_params("node.example", &opts).unwrap();
        assert_eq!(params.headers.len(), 1);
        assert_eq!(params.headers[0].0, "X-Ok");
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
    fn gun_alpn_and_host_semantics() {
        // ALPN-матрица: grpc → ["h2"] хардкод для всех носителей (нодный
        // alpn игнорируется — оркл NextProtos хардкод).
        let node_alpn = vec!["http/1.1".to_owned()];
        for trojan in [false, true] {
            let alpn = super::transport_alpn(NodeNetwork::Grpc, trojan, Some(&node_alpn));
            assert_eq!(alpn, Some(vec![b"h2".to_vec()]), "trojan={trojan}");
        }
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

    // --- D-54 б4: юнит-матрица хелперов + ветки dial_transport ---------------
    //
    // Таксономия: все чистые хелперы/парсеры тестируются прямыми вызовами;
    // ветки апгрейда `dial_transport` — локальными TLS-моками (dual-stack
    // ретрай `localhost`, детерминированный остановленный транспорт для
    // отказов). Глубокие XHTTP/REALITY-пути и mKCP-success классифицированы
    // в отчёте (L: env-гейт интероп-зонды / нет серверного API крейта).

    use serde_json::json;
    use tokio::sync::oneshot;

    #[test]
    fn connect_error_display_matrix() {
        // Каждый вариант Display-матрицы форматируется; диагностика несёт
        // только категорию/путь (никогда — секреты).
        assert_eq!(
            ConnectError::InvalidUuid.to_string(),
            "node uuid is not a canonical UUID"
        );
        let text = ConnectError::Resolve(std::io::ErrorKind::NotFound).to_string();
        assert!(text.contains("resolution failed"), "{text}");
        let text = ConnectError::Transport(aeris_transport::Error::Cancelled).to_string();
        assert!(text.contains("transport failed"), "{text}");
        // VLESS: публичный API — декод заголовка ответа с не-протокольной
        // версией (детерминированный отказ без ввода-вывода).
        let vless_err = aeris_vless::decode_response_header(&[0xFFu8], 0).expect_err("bad version");
        let text = ConnectError::Protocol(vless_err).to_string();
        assert!(text.contains("protocol failed"), "{text}");
        let text = ConnectError::Tls(std::io::Error::new(std::io::ErrorKind::InvalidData, "test"))
            .to_string();
        assert!(text.contains("tls handshake failed"), "{text}");
        // VMess: публичный конструктор ошибки крейта.
        let vmess_err =
            aeris_vmess::Error::new(aeris_vmess::ErrorKind::UnsupportedSecurity, "test");
        let text = ConnectError::Vmess(vmess_err).to_string();
        assert!(text.contains("vmess failed"), "{text}");
        let text = ConnectError::Trojan(aeris_trojan::Error::new(
            aeris_trojan::ErrorKind::Eof,
            "test",
        ))
        .to_string();
        assert!(text.contains("trojan failed"), "{text}");
        let text = ConnectError::Shadowsocks2022(aeris_shadowsocks2022::Error::new(
            aeris_shadowsocks2022::ErrorKind::InvalidKey,
            "test",
        ))
        .to_string();
        assert!(text.contains("shadowsocks 2022 failed"), "{text}");
        let text = ConnectError::Hysteria2(aeris_hysteria2::Error::new(
            aeris_hysteria2::ErrorKind::Eof,
            "test",
        ))
        .to_string();
        assert!(text.contains("hysteria2 failed"), "{text}");
        let text = ConnectError::Tuic(aeris_tuic::Error::new(
            aeris_tuic::ErrorKind::Version,
            "test",
        ))
        .to_string();
        assert!(text.contains("tuic failed"), "{text}");
        let text = ConnectError::Anytls(aeris_anytls::Error::new(
            aeris_anytls::ErrorKind::InvalidConfig,
            "test",
        ))
        .to_string();
        assert!(text.contains("anytls failed"), "{text}");
        let text = ConnectError::XHttp(aeris_xhttp::Error::InvalidMode).to_string();
        assert!(text.contains("xhttp failed"), "{text}");
        let text = ConnectError::Reality(aeris_reality::Error::Handshake).to_string();
        assert!(text.contains("reality failed"), "{text}");
        let text = ConnectError::Websocket(aeris_websocket::Error::BadAccept).to_string();
        assert!(text.contains("websocket transport failed"), "{text}");
        let text = ConnectError::Gun(aeris_gun::Error::InvalidConfig("test")).to_string();
        assert!(text.contains("gun transport failed"), "{text}");
        let text = ConnectError::H2(aeris_h2::Error::InvalidConfig("test")).to_string();
        assert!(text.contains("h2 transport failed"), "{text}");
        let text = ConnectError::Kcp(aeris_kcp::Error::Csprng).to_string();
        assert!(text.contains("kcp transport failed"), "{text}");
        let text = ConnectError::Random.to_string();
        assert!(text.contains("random selection"), "{text}");
        let text = ConnectError::InvalidTarget.to_string();
        assert!(text.contains("target host"), "{text}");
        assert_eq!(
            ConnectError::MissingField("proxies[].x").to_string(),
            "config field is required: proxies[].x"
        );
        assert_eq!(
            ConnectError::InvalidField("proxies[].x").to_string(),
            "config field has invalid type/format: proxies[].x"
        );
        assert_eq!(
            ConnectError::Unsupported("feat").to_string(),
            "config requests unsupported feature: feat"
        );
    }

    #[test]
    fn err_field_path_maps_mkcp_errors() {
        // Известные пути → точное отображение; неизвестный путь и не-конфиг
        // ошибки → общий префикс блока.
        assert_eq!(
            err_field_path(&aeris_kcp::Error::InvalidConfig("mkcp-opts.tti")),
            "proxies[].mkcp-opts.tti"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::InvalidConfig("mkcp-opts.mtu")),
            "proxies[].mkcp-opts.mtu"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::InvalidConfig("mkcp-opts.write-buffer")),
            "proxies[].mkcp-opts.write-buffer"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::InvalidConfig("mkcp-opts.read-buffer")),
            "proxies[].mkcp-opts.read-buffer"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::InvalidConfig("other")),
            "proxies[].mkcp-opts"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::Csprng),
            "proxies[].mkcp-opts"
        );
        assert_eq!(
            err_field_path(&aeris_kcp::Error::Auth),
            "proxies[].mkcp-opts"
        );
    }

    #[test]
    fn addon_gate_helpers_matrix() {
        // addon_enabled: пустой/выключенный блок инертен; содержательный или
        // не-bool `enabled` — активен; не-объект — активен (fail-closed).
        assert!(!addon_enabled(&json!(null)));
        assert!(!addon_enabled(&json!({})));
        assert!(addon_enabled(&json!({ "x": 1 })));
        assert!(!addon_enabled(&json!({ "enabled": false })));
        assert!(addon_enabled(&json!({ "enabled": true })));
        assert!(addon_enabled(&json!({ "enabled": "yes" })));
        assert!(addon_enabled(&json!(42)));
        assert!(addon_enabled(&json!("str")));
        // enable_gated: активен ТОЛЬКО при `enable: true`.
        let mut map = serde_json::Map::new();
        map.insert("ech".into(), json!({ "enable": true }));
        assert!(enable_gated(&map, "ech", "p").unwrap());
        map.insert("ech2".into(), json!({ "enable": false }));
        assert!(!enable_gated(&map, "ech2", "p").unwrap());
        map.insert("ech3".into(), json!({}));
        assert!(!enable_gated(&map, "ech3", "p").unwrap());
        map.insert("ech4".into(), json!(null));
        assert!(!enable_gated(&map, "ech4", "p").unwrap());
        map.insert("ech5".into(), json!({ "enable": "yes" }));
        assert!(matches!(
            enable_gated(&map, "ech5", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        map.insert("bad".into(), json!(42));
        assert!(matches!(
            enable_gated(&map, "bad", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        // content_gated: активен при непустой строке / ненулевом целом.
        map.insert("c1".into(), json!({}));
        assert!(!content_gated(&map, "c1", "p").unwrap());
        map.insert("c2".into(), json!({ "a": null, "b": "", "n": 0 }));
        assert!(!content_gated(&map, "c2", "p").unwrap());
        map.insert("c3".into(), json!({ "s": "x" }));
        assert!(content_gated(&map, "c3", "p").unwrap());
        map.insert("c4".into(), json!({ "n": 5 }));
        assert!(content_gated(&map, "c4", "p").unwrap());
        map.insert("c5".into(), json!({ "n": 1.5 }));
        assert!(matches!(
            content_gated(&map, "c5", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        map.insert("c6".into(), json!({ "b": true }));
        assert!(matches!(
            content_gated(&map, "c6", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        map.insert("cbad".into(), json!(42));
        assert!(matches!(
            content_gated(&map, "cbad", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        // optional_nonempty_str: ""/null/отсутствие → None; не-строка → отказ.
        map.insert("s".into(), json!(""));
        assert_eq!(optional_nonempty_str(&map, "s", "p").unwrap(), None);
        map.insert("s".into(), json!("v"));
        assert_eq!(
            optional_nonempty_str(&map, "s", "p").unwrap(),
            Some("v".to_owned())
        );
        map.insert("s".into(), json!(42));
        assert!(matches!(
            optional_nonempty_str(&map, "s", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
    }

    #[test]
    fn header_token_validators_matrix() {
        // is_token_char: tchar-набор RFC 9110 (паритет Go textproto).
        assert!(is_token_char(b'-'));
        assert!(is_token_char(b'!'));
        assert!(is_token_char(b'~'));
        assert!(is_token_char(b'^'));
        assert!(is_token_char(b'`'));
        assert!(is_token_char(b'|'));
        assert!(is_token_char(b'Z'));
        assert!(is_token_char(b'9'));
        assert!(!is_token_char(b' '));
        assert!(!is_token_char(b':'));
        assert!(!is_token_char(0x7f));
        // contains_control
        assert!(contains_control(b"a\r\nb"));
        assert!(!contains_control(b"abc"));
        // canonical_header_key: MIME-канониклизация + tchar-гейт.
        assert_eq!(
            canonical_header_key("content-TYPE", "p").unwrap(),
            "Content-Type"
        );
        assert!(matches!(
            canonical_header_key("", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        assert!(matches!(
            canonical_header_key("bad key", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        assert!(matches!(
            canonical_header_key("bad:key", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        // is_controlled_http_header: управляемые транспортом ключи.
        for controlled in [
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ] {
            assert!(is_controlled_http_header(controlled), "{controlled}");
        }
        assert!(!is_controlled_http_header("X-Custom"));
        // validate_method
        assert!(validate_method("GET", "p").is_ok());
        assert!(validate_method("", "p").is_err());
        assert!(validate_method("GET POST", "p").is_err());
        // validate_request_target
        assert!(validate_request_target("/path", "p").is_ok());
        assert!(validate_request_target("/path?q=1", "p").is_ok());
        assert!(validate_request_target("path", "p").is_err());
        assert!(validate_request_target("/a b", "p").is_err());
        assert!(validate_request_target("/a\r\nb", "p").is_err());
        // validate_host_header
        assert!(validate_host_header("a.example", "p").is_ok());
        assert!(validate_host_header("a b", "p").is_err());
        assert!(validate_host_header("a\nb", "p").is_err());
        // validate_header_value
        assert!(validate_header_value("v", "p").is_ok());
        assert!(validate_header_value("v\r\nX: y", "p").is_err());
    }

    #[test]
    fn opt_field_helpers_matrix() {
        let mut map = serde_json::Map::new();
        // opt_bool
        map.insert("b".into(), json!(true));
        assert!(opt_bool(&map, "b", "p").unwrap());
        map.insert("b2".into(), json!(null));
        assert!(!opt_bool(&map, "b2", "p").unwrap());
        map.insert("b3".into(), json!("yes"));
        assert!(matches!(
            opt_bool(&map, "b3", "p"),
            Err(ConnectError::InvalidField("p"))
        ));
        // opt_u32_at
        map.insert("n".into(), json!(5));
        assert_eq!(opt_u32_at(&map, "n", "p").unwrap(), 5);
        map.insert("n2".into(), json!(null));
        assert_eq!(opt_u32_at(&map, "n2", "p").unwrap(), 0);
        map.insert("n3".into(), json!(-1));
        assert!(opt_u32_at(&map, "n3", "p").is_err());
        map.insert("n4".into(), json!("60"));
        assert!(opt_u32_at(&map, "n4", "p").is_err());
        map.insert("n5".into(), json!(4294967296u64));
        assert!(opt_u32_at(&map, "n5", "p").is_err());
        // random_index: всегда в диапазоне 0..len.
        for len in [1usize, 7, 64] {
            for _ in 0..16 {
                assert!(random_index(len).unwrap() < len);
            }
        }
    }

    #[test]
    fn parse_ws_opts_fail_closed_branches() {
        let mut map = serde_json::Map::new();
        // Неизвестный ключ / не-объект.
        map.insert("ws-opts".into(), json!({ "path-x": "/x" }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts"))
        ));
        map.insert("ws-opts".into(), json!(42));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts"))
        ));
        // Пустой блок: path → "" (оркл-дефолт), остальное — выключено.
        map.insert("ws-opts".into(), json!({}));
        let opts = parse_ws_opts(&map).unwrap().expect("some");
        assert_eq!(opts.path, "");
        assert_eq!(opts.max_early_data, 0);
        // path не-строка.
        map.insert("ws-opts".into(), json!({ "path": 42 }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts.path"))
        ));
        // Дубликаты канонических ключей заголовков.
        map.insert(
            "ws-opts".into(),
            json!({ "headers": { "Host": "a", "host": "b" } }),
        );
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts.headers"))
        ));
        // headers: не-объект / не-строковое значение / управляющие.
        map.insert("ws-opts".into(), json!({ "headers": 42 }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts.headers"))
        ));
        map.insert("ws-opts".into(), json!({ "headers": { "X": 42 } }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts.headers"))
        ));
        map.insert("ws-opts".into(), json!({ "headers": { "X": "a\r\nb" } }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField("proxies[].ws-opts.headers"))
        ));
        // max-early-data: не-целое / отрицательное / успешный путь.
        map.insert("ws-opts".into(), json!({ "max-early-data": "x" }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField(
                "proxies[].ws-opts.max-early-data"
            ))
        ));
        map.insert("ws-opts".into(), json!({ "max-early-data": -1 }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField(
                "proxies[].ws-opts.max-early-data"
            ))
        ));
        map.insert("ws-opts".into(), json!({ "max-early-data": 1024 }));
        let opts = parse_ws_opts(&map).unwrap().expect("some");
        assert_eq!(opts.max_early_data, 1024);
        // v2ray-http-upgrade не-bool.
        map.insert("ws-opts".into(), json!({ "v2ray-http-upgrade": "yes" }));
        assert!(matches!(
            parse_ws_opts(&map),
            Err(ConnectError::InvalidField(
                "proxies[].ws-opts.v2ray-http-upgrade"
            ))
        ));
    }

    #[test]
    fn parse_http_opts_fail_closed_branches() {
        let mut map = serde_json::Map::new();
        // Неизвестный ключ / не-объект.
        map.insert("http-opts".into(), json!({ "method-x": "GET" }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts"))
        ));
        map.insert("http-opts".into(), json!(42));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts"))
        ));
        // method: не-строка / невалидный токен.
        map.insert("http-opts".into(), json!({ "method": 42 }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.method"))
        ));
        map.insert("http-opts".into(), json!({ "method": "GET POST" }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.method"))
        ));
        // path: не-массив / элемент не-строка / элемент без `/`.
        map.insert("http-opts".into(), json!({ "path": "/x" }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.path"))
        ));
        map.insert("http-opts".into(), json!({ "path": ["/ok", "bad"] }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.path"))
        ));
        map.insert("http-opts".into(), json!({ "path": [42] }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.path"))
        ));
        // headers: успешный путь + все отказные ветки блока.
        map.insert(
            "http-opts".into(),
            json!({ "headers": { "X-Test": ["a", "b"] } }),
        );
        let opts = parse_http_opts(&map).unwrap().expect("some");
        assert_eq!(opts.headers.len(), 1);
        assert_eq!(opts.headers[0].1.len(), 2);
        map.insert("http-opts".into(), json!({ "headers": 42 }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
        map.insert(
            "http-opts".into(),
            json!({ "headers": { "X-T": ["a"], "x-t": ["b"] } }),
        );
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
        map.insert("http-opts".into(), json!({ "headers": { "X-T": "a" } }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
        map.insert("http-opts".into(), json!({ "headers": { "X-T": [42] } }));
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
        map.insert(
            "http-opts".into(),
            json!({ "headers": { "X-T": ["a\r\nb"] } }),
        );
        assert!(matches!(
            parse_http_opts(&map),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
    }

    #[test]
    fn parse_grpc_h2_opts_remaining_branches() {
        let mut map = serde_json::Map::new();
        // grpc-user-agent не-строка.
        map.insert("grpc-opts".into(), json!({ "grpc-user-agent": 42 }));
        assert!(matches!(
            parse_grpc_opts(&map),
            Err(ConnectError::InvalidField(
                "proxies[].grpc-opts.grpc-user-agent"
            ))
        ));
        // h2 path: не-строка / пробел в target / успешный путь / пустой.
        map.insert("h2-opts".into(), json!({ "path": 42 }));
        assert!(matches!(
            parse_h2_opts(&map),
            Err(ConnectError::InvalidField("proxies[].h2-opts.path"))
        ));
        map.insert("h2-opts".into(), json!({ "path": "/a b" }));
        assert!(matches!(
            parse_h2_opts(&map),
            Err(ConnectError::InvalidField("proxies[].h2-opts.path"))
        ));
        map.insert(
            "h2-opts".into(),
            json!({ "host": ["a.example"], "path": "/t" }),
        );
        let opts = parse_h2_opts(&map).unwrap().expect("some");
        assert_eq!(opts.path, "/t");
        map.insert("h2-opts".into(), json!({}));
        let opts = parse_h2_opts(&map).unwrap().expect("some");
        assert_eq!(opts.path, "");
        assert!(opts.hosts.is_empty());
    }

    #[test]
    fn resolve_http_params_covers_all_slots() {
        // Пустые опции: GET / + дефолтный UA + хост узла.
        let params = resolve_http_params("node.example", &HttpOpts::default()).unwrap();
        assert_eq!(params.method, "GET");
        assert_eq!(params.path, "/");
        assert_eq!(params.host, "node.example");
        assert_eq!(
            params.user_agent.as_deref(),
            Some(plain_http::DEFAULT_USER_AGENT)
        );
        assert!(params.headers.is_empty());
        // Полная карта слотов: явный метод, список путей, Host/UA/батч.
        let opts = HttpOpts {
            method: "PUT".to_owned(),
            path: vec!["/p1".to_owned(), "/p2".to_owned()],
            headers: vec![
                ("Host".to_owned(), vec!["h.example".to_owned()]),
                ("User-Agent".to_owned(), vec![String::new()]),
                (
                    "X-Custom".to_owned(),
                    vec!["v1".to_owned(), "v2".to_owned()],
                ),
                ("Content-Length".to_owned(), vec!["1".to_owned()]),
            ],
        };
        let params = resolve_http_params("node.example", &opts).unwrap();
        assert_eq!(params.method, "PUT");
        assert!(params.path == "/p1" || params.path == "/p2");
        assert_eq!(params.host, "h.example");
        // Пустое значение UA → заголовок опущен (None).
        assert_eq!(params.user_agent, None);
        // Батч: controlled-ключи исключены, остальные канониклизованы.
        assert_eq!(params.headers.len(), 1);
        assert_eq!(params.headers[0].0, "X-Custom");
        assert!(params.headers[0].1 == "v1" || params.headers[0].1 == "v2");
        // Непустое значение UA → слот занят.
        let opts = HttpOpts {
            headers: vec![("user-agent".to_owned(), vec!["aeris-test/1.0".to_owned()])],
            ..Default::default()
        };
        let params = resolve_http_params("node.example", &opts).unwrap();
        assert_eq!(params.user_agent.as_deref(), Some("aeris-test/1.0"));
        // Невалидный Host → отказ на резолве.
        let opts = HttpOpts {
            headers: vec![("Host".to_owned(), vec!["a b".to_owned()])],
            ..Default::default()
        };
        assert!(matches!(
            resolve_http_params("node.example", &opts),
            Err(ConnectError::InvalidField("proxies[].http-opts.headers"))
        ));
    }

    #[test]
    fn from_proxy_json_xhttp_vision_reality_branches() {
        // xhttp-сеть принимается на разборе (диал-путь — отдельный).
        let mut value = minimal_vless();
        value
            .as_object_mut()
            .unwrap()
            .insert("network".into(), json!("xhttp"));
        let spec = NodeSpec::from_proxy_json(&value, target()).expect("xhttp parse");
        assert_eq!(spec.network, NodeNetwork::XHttp);
        // Vision поверх xhttp — отклоняется (xhttp не несёт рантайм- framing).
        let mut value = minimal_vless();
        {
            let map = value.as_object_mut().unwrap();
            map.insert("network".into(), json!("xhttp"));
            map.insert("flow".into(), json!("xtls-rprx-vision"));
        }
        assert!(matches!(
            NodeSpec::from_proxy_json(&value, target()),
            Err(ConnectError::Unsupported("flow (Vision) over xhttp"))
        ));
        // reality-opts без short-id → дефолт [0; 8].
        let mut value = minimal_vless();
        value.as_object_mut().unwrap().insert(
            "reality-opts".into(),
            json!({ "public-key": "QRFJmRDB5q4YqI2XmB4kR4kq4kq4kq4kq4kq4kq4kq4" }),
        );
        let spec = NodeSpec::from_proxy_json(&value, target()).expect("reality parse");
        let reality = spec.reality.expect("reality");
        assert_eq!(reality.short_id, [0u8; 8]);
    }

    // --- dial_transport: остановленный транспорт + mKCP-страж ----------------

    #[tokio::test]
    async fn dial_transport_stopped_transport_and_mkcp_guard() {
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = empty_trust_tls();
        let sni = ServerName::try_from("127.0.0.1".to_owned()).expect("sni");
        // tcp: resolve (литерал) → connect_tcp отменён → последняя ошибка
        // цикла (dual-stack ретрай исчерпан).
        let err = dial_transport(
            &transport,
            "127.0.0.1",
            9,
            NodeNetwork::Tcp,
            sni.clone(),
            &tls,
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .err()
        .expect("tcp fails");
        assert!(
            matches!(
                err,
                ConnectError::Transport(aeris_transport::Error::Cancelled)
            ),
            "{err:?}"
        );
        // mkcp без параметров → Unsupported до всякого диала.
        let err = dial_transport(
            &transport,
            "127.0.0.1",
            9,
            NodeNetwork::Mkcp,
            sni.clone(),
            &tls,
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .err()
        .expect("mkcp guard fails");
        assert!(
            matches!(err, ConnectError::Unsupported("mkcp params (network=mkcp)")),
            "{err:?}"
        );
        // mkcp с параметрами → `dial_mkcp`: connect_udp отменён.
        let cfg = MkcpOpts::default().to_config().expect("mkcp config");
        let err = dial_transport(
            &transport,
            "127.0.0.1",
            9,
            NodeNetwork::Mkcp,
            sni,
            &tls,
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: Some(cfg),
            },
        )
        .await
        .err()
        .expect("dial_mkcp fails");
        assert!(
            matches!(
                err,
                ConnectError::Transport(aeris_transport::Error::Cancelled)
            ),
            "{err:?}"
        );
    }

    /// Спек VLESS для матрицы `dial_node_stream`: сервер-литерал (resolve без
    /// DNS), порт 9 (диала не будет: транспорт остановлен).
    fn vless_dial_spec(network: &str) -> NodeSpec {
        let mut value = minimal_vless();
        value
            .as_object_mut()
            .unwrap()
            .insert("network".into(), json!(network));
        let mut spec = NodeSpec::from_proxy_json(&value, target()).expect("spec");
        spec.server = "127.0.0.1".to_owned();
        spec.port = 9;
        spec
    }

    #[tokio::test]
    async fn dial_node_stream_setup_matrix_before_transport() {
        // Setup-ветки `dial_node_stream` (SNI/ALPN/WS/HTTP/GUN/h2) выполняются
        // ДО диала; остановленный транспорт роняет `dial_transport`.
        let transport = Transport::new(Settings::default()).expect("transport");
        transport.shutdown();
        let tls = empty_trust_tls();
        for network in ["tcp", "ws", "http", "grpc", "h2"] {
            let err = connect_node(&vless_dial_spec(network), &transport, Arc::clone(&tls))
                .await
                .err()
                .expect("dial fails");
            assert!(
                matches!(err, ConnectError::Transport(_)),
                "net={network}: {err:?}"
            );
        }
        // ws: SNI-перекрытие (ветка ws_tls_sni).
        let mut spec = vless_dial_spec("ws");
        spec.server_name = Some("cdn.example".to_owned());
        let err = connect_node(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("ws/sni fails");
        assert!(matches!(err, ConnectError::Transport(_)), "{err:?}");
        // ws: невалидный SNI → InvalidTarget (до транспорта).
        let mut spec = vless_dial_spec("ws");
        spec.server_name = Some("inv@lid host".to_owned());
        let err = connect_node(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("ws/bad-sni fails");
        assert!(matches!(err, ConnectError::InvalidTarget), "{err:?}");
        // tcp: пустое перекрытие → InvalidTarget (server_name_for).
        let mut spec = vless_dial_spec("tcp");
        spec.server_name = Some(String::new());
        let err = connect_node(&spec, &transport, Arc::clone(&tls))
            .await
            .err()
            .expect("tcp/empty-sni fails");
        assert!(matches!(err, ConnectError::InvalidTarget), "{err:?}");
    }

    // --- Ветки апгрейда `dial_transport` поверх локальных TLS-моков ----------

    fn self_signed() -> rcgen::CertifiedKey<rcgen::KeyPair> {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen test cert")
    }

    /// TLS-конфиг с пустым хранилищем доверия: в setup-тестах хендшейк не
    /// выполняется (транспорт падает раньше) — важен только тип.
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

    /// Клиентский конфиг, доверяющий ровно тестовому сертификату (ALPN
    /// `http/1.1`; серверный мок предлагает `h2` + `http/1.1` — ALPN
    /// согласуется по сети узла через `tls_with_alpn`).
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
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg
    }

    /// Мок: TLS accept → закрыть стрим (EOF для клиента) `conns` раз.
    fn spawn_tls_close_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        conns: usize,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            for _ in 0..conns {
                let (stream, _peer) = listener.accept().await.expect("accept");
                let tls_stream = acceptor.accept(stream).await.expect("tls accept");
                drop(tls_stream);
            }
        })
    }

    /// Мок: TLS accept → эхо-луп до EOF (ветка Tls дeлегирования).
    fn spawn_tls_echo_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut buf = [0u8; 256];
            loop {
                // EOF ИЛИ ошибка стрима (клиентский teardown) — конец эха.
                match tls_stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        tls_stream.write_all(&buf[..n]).await.expect("echo write");
                        tls_stream.flush().await.expect("echo flush");
                    }
                }
            }
        })
    }

    /// Мок: TLS accept → WS 101-апгрейд (+ text-кадр "ECHO") → держать до EOF.
    fn spawn_ws_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            // HTTP-заголовок апгрейда до \r\n\r\n.
            let mut head: Vec<u8> = Vec::with_capacity(512);
            let mut chunk = [0u8; 256];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls_stream.read(&mut chunk).await.expect("ws head read");
                assert!(n > 0, "eof в WS-хендшейке");
                head.extend_from_slice(&chunk[..n]);
                assert!(head.len() <= 8192, "WS-заголовок раздут");
            }
            let head_text = String::from_utf8_lossy(&head).into_owned();
            let key = head_text
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .and_then(|line| {
                    line.split_once(':')
                        .map(|(_, value)| value.trim().to_owned())
                })
                .expect("sec-websocket-key");
            let accept =
                aeris_websocket::frame::compute_accept(key.as_bytes()).expect("accept key");
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            tls_stream
                .write_all(response.as_bytes())
                .await
                .expect("101 write");
            // Text-кадр сервер→клиент (без маски): "ECHO".
            tls_stream
                .write_all(&[0x81, 0x04, b'E', b'C', b'H', b'O'])
                .await
                .expect("frame write");
            tls_stream.flush().await.expect("frame flush");
            // Держим соединение до EOF (клиентский close → EOF).
            let mut sink = [0u8; 64];
            while let Ok(n) = tls_stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
    }

    /// Мок: TLS accept → HTTP-ответ с эхо-телом (ветка Http дeлегирования).
    fn spawn_http_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (stream, _peer) = listener.accept().await.expect("accept");
            let mut tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut head: Vec<u8> = Vec::with_capacity(512);
            let mut chunk = [0u8; 256];
            let head_end = loop {
                let n = tls_stream.read(&mut chunk).await.expect("http head read");
                assert!(n > 0, "eof в HTTP-запросе");
                head.extend_from_slice(&chunk[..n]);
                if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                assert!(head.len() <= 8192, "HTTP-заголовок раздут");
            };
            let head_text = String::from_utf8_lossy(&head[..head_end]).into_owned();
            let body_len: usize = head_text
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|line| {
                    line.split_once(':')
                        .and_then(|(_, value)| value.trim().parse().ok())
                })
                .unwrap_or(0);
            let mut body = head[head_end..].to_vec();
            while body.len() < body_len {
                let n = tls_stream.read(&mut chunk).await.expect("http body read");
                assert!(n > 0, "eof в теле HTTP-запроса");
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(body_len);
            let response_head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            tls_stream
                .write_all(response_head.as_bytes())
                .await
                .expect("resp head");
            tls_stream.write_all(&body).await.expect("resp body");
            tls_stream.flush().await.expect("resp flush");
            let mut sink = [0u8; 64];
            while let Ok(n) = tls_stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
    }

    /// Мок: TLS accept → h2-серверный хендшейк (SETTINGS уходят сразу) →
    /// держать соединение до сигнала. Strимы клиента НЕ обрабатываются
    /// (ленивая фаза — ответа не ждём), но хендлы ПРИНИМАЮТСЯ И УДЕРЖИВАЮТСЯ:
    /// дроп `RecvStream`/`SendResponse` деаллоцирует стрим в реестре h2 —
    /// клиент получил бы RST вместо тихого Pending. Драйв через `accept()`
    /// необходим: серверный preface+SETTINGS отправляются только при прогоне
    /// полла соединения.
    fn spawn_h2_mock(
        listener: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        mut done_rx: oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.expect("accept");
            let tls_stream = acceptor.accept(stream).await.expect("tls accept");
            let mut connection = h2::server::handshake(tls_stream)
                .await
                .expect("h2 handshake");
            // Удерживаем принятые стримы до завершения мока.
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    res = connection.accept() => {
                        match res {
                            // `None` — соединение закрыто; `Err` — сбой
                            // протокола/IO: оба случая — конец мока.
                            None | Some(Err(_)) => break,
                            Some(Ok(item)) => held.push(item),
                        }
                    }
                    _ = &mut done_rx => break,
                }
            }
        })
    }

    #[tokio::test]
    async fn dial_transport_xhttp_and_ws_failure_branches() {
        let certified = self_signed();
        let transport = Transport::new(Settings::default()).expect("transport");
        let sni = ServerName::try_from("localhost".to_owned()).expect("sni");
        let tls = trust_only(&certified.cert);
        let acceptor = || tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified)));

        // XHTTP: TLS проходит, но транспорт на этом пути не обслуживается.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = spawn_tls_close_mock(listener, acceptor(), 1);
        let err = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::XHttp,
            sni.clone(),
            &tls,
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .err()
        .expect("xhttp unsupported");
        assert!(
            matches!(err, ConnectError::Unsupported("xhttp (dial path)")),
            "{err:?}"
        );
        mock.await.expect("xhttp mock");

        // WS: мок закрывает после TLS. (1) без ws-опций → Unsupported;
        // (2) с опциями → EOF-отказ апгрейда.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = spawn_tls_close_mock(listener, acceptor(), 2);
        let err = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Ws,
            sni.clone(),
            &tls,
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .err()
        .expect("ws no-opts fails");
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("ws upgrade options (network=ws)")
            ),
            "{err:?}"
        );
        let err = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Ws,
            sni,
            &tls,
            TransportUpgrade {
                ws: Some(&upgrade_options("localhost".to_owned(), None)),
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .err()
        .expect("ws eof fails");
        assert!(matches!(err, ConnectError::Websocket(_)), "{err:?}");
        mock.await.expect("ws mock");
    }

    #[tokio::test]
    async fn dial_transport_tcp_delegation_over_echo_mock() {
        // Ветка Tls: дeлегирование read/write/flush/shutdown через
        // `TransportStream` (эхо-мок подтверждает раунд-трип).
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = spawn_tls_echo_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
        );
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut stream = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Tcp,
            ServerName::try_from("localhost".to_owned()).expect("sni"),
            &trust_only(&certified.cert),
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .expect("tcp dial");
        stream.write_all(b"HELLO").await.expect("write");
        stream.flush().await.expect("flush");
        // Ровно 5 байт эха: `read_exact` заполняет ВЕСЬ буфер — буфер
        // обязан совпадать с длиной эхо-ответа мока (иначе дедлок
        // ожидания недостающих байт).
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"HELLO");
        stream.shutdown().await.expect("shutdown");
        mock.await.expect("echo mock");
    }

    #[tokio::test]
    async fn dial_transport_ws_branch_over_local_mock() {
        // Ветка Ws (успех): 101-апгрейд + дeлегирование Ws-ветки; серверный
        // text-кадр "ECHO" возвращается сессии.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = spawn_ws_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
        );
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut stream = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Ws,
            ServerName::try_from("localhost".to_owned()).expect("sni"),
            &trust_only(&certified.cert),
            TransportUpgrade {
                ws: Some(&upgrade_options("localhost".to_owned(), None)),
                http: None,
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .expect("ws dial");
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("ws read timeout")
            .expect("ws read");
        assert_eq!(&buf[..n], b"ECHO");
        stream.write_all(b"PING").await.expect("ws write");
        stream.flush().await.expect("ws flush");
        stream.shutdown().await.expect("ws shutdown");
        mock.await.expect("ws mock");
    }

    #[tokio::test]
    async fn dial_transport_http_branch_over_local_mock() {
        // Ветка Http: PlainHttpStream-обёртка + дeлегирование Http-ветки
        // (первый Write = запрос, первый Read = тело ответа мока).
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock = spawn_http_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
        );
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut stream = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Http,
            ServerName::try_from("localhost".to_owned()).expect("sni"),
            &trust_only(&certified.cert),
            TransportUpgrade {
                ws: None,
                http: Some(ResolvedHttpParams {
                    method: "GET".to_owned(),
                    host: "localhost".to_owned(),
                    path: "/".to_owned(),
                    user_agent: None,
                    headers: vec![],
                }),
                gun: None,
                h2: None,
                mkcp: None,
            },
        )
        .await
        .expect("http dial");
        stream.write_all(b"ECHO").await.expect("http write");
        stream.flush().await.expect("http flush");
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("http read timeout")
            .expect("http read");
        assert_eq!(&buf[..n], b"ECHO");
        stream.shutdown().await.expect("http shutdown");
        mock.await.expect("http mock");
    }

    #[tokio::test]
    async fn dial_transport_grpc_branch_over_h2_mock() {
        // Ветка Grpc: GUN-хендшейк (h2 + POST-голова) completes against the
        // h2-мок; дeлегирование Gun-ветки — write/flush/shutdown; ленивая фаза
        // статуса: чтение таймаутится (мок не отвечает).
        use tokio::io::AsyncWriteExt as _;
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = oneshot::channel();
        let mock = spawn_h2_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            done_rx,
        );
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut stream = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::Grpc,
            ServerName::try_from("localhost".to_owned()).expect("sni"),
            &trust_only(&certified.cert),
            TransportUpgrade {
                ws: None,
                http: None,
                gun: Some(gun_config_vless_vmess("localhost", 443, None, None)),
                h2: None,
                mkcp: None,
            },
        )
        .await
        .expect("grpc dial");
        // Ленивая фаза: серверного ответа нет → чтение висит (Pending).
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
        assert!(read.is_err(), "ленивая фаза не должна получить ответ мока");
        stream.write_all(b"data").await.expect("gun write");
        stream.flush().await.expect("gun flush");
        stream.shutdown().await.expect("gun shutdown");
        done_tx.send(()).expect("done signal");
        mock.await.expect("h2 mock");
    }

    #[tokio::test]
    async fn dial_transport_h2_branch_over_h2_mock() {
        // Ветка H2: h2_connect (PUT-голова) completes; дeлегирование H2-ветки;
        // ленивая фаза статуса — чтение таймаутится.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let certified = self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = oneshot::channel();
        let mock = spawn_h2_mock(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config(&certified))),
            done_rx,
        );
        let transport = Transport::new(Settings::default()).expect("transport");
        let mut stream = dial_transport(
            &transport,
            "localhost",
            addr.port(),
            NodeNetwork::H2,
            ServerName::try_from("localhost".to_owned()).expect("sni"),
            &trust_only(&certified.cert),
            TransportUpgrade {
                ws: None,
                http: None,
                gun: None,
                h2: Some(h2_config_vless_vmess(None)),
                mkcp: None,
            },
        )
        .await
        .expect("h2 dial");
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
        assert!(read.is_err(), "ленивая фаза не должна получить ответ мока");
        stream.write_all(b"data").await.expect("h2 write");
        stream.flush().await.expect("h2 flush");
        stream.shutdown().await.expect("h2 shutdown");
        done_tx.send(()).expect("done signal");
        mock.await.expect("h2 mock");
    }
}
