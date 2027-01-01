//! HTTP proxy node dispatch slice (паритет-фоллоу-аут 1б).
//!
//! # Scope
//!
//! Node spec + connect path for HTTP proxy nodes (mihomo `af0c8cd6`:
//! `adapter/outbound/http.go`), served by the [`aeris_http_proxy`] codec
//! crate (clean-room CONNECT grammar). The adapter surface parity:
//!
//! * TCP: dial -> optional TLS -> CONNECT handshake; the stream stays raw
//!   bidirectional after the reply (byte contract: bytes the proxy sent
//!   behind the response remain readable — reference `WarpConnWithBioReader`);
//! * credentials: `Proxy-Authorization: Basic` — the gate is BOTH parts
//!   non-empty (reference `h.user != "" && h.pass != ""`, http.go:109 —
//!   NOTE the asymmetry with the SOCKS5 username-only gate);
//! * custom headers: `HttpOption.Headers` (exact-name override of the
//!   defaults; credential header assigned LAST — parity of the reference
//!   order);
//! * TLS: node-level `tls: true` with the trust fields of the node
//!   (`skip-cert-verify`/`name-cert-verify`/`fingerprint`/`certificate`/
//!   `private-key` — reference `HttpOption` + `ca.GetTLSConfig`); the SNI
//!   name is `sni ?? server` (reference `NewHttp`: `sni := option.Server;
//!   if option.SNI != "" { sni = option.SNI }` — the HTTP adapter HAS an
//!   `sni` field, unlike SOCKS5).
//!
//! # UDP — ОТСУТСТВУЕТ (паритет, фиксация причины)
//!
//! The reference HTTP adapter carries NO UDP semantics: `NewHttp` never
//! sets `Base.udp` (http.go:174-190), so `SupportUDP()` is false and
//! `ListenPacketContext` inherits `ErrNotSupport` (base.go:96-98). The
//! UDP index of the wiring layer declares `(name, false)` for HTTP nodes
//! — parity of the reference `tunnel.go:691-694` gate (a UDP rule for
//! such a node is SKIPPED, the parse continues). There is no UDP connect
//! path in this slice; `HttpTunDialer::dial_udp` is an honest refusal
//! (defence in depth).
//!
//! # Divergences / boundaries (documented)
//!
//! * **Plaintext is legal**: `tls: false` (the reference default —
//!   `TLS bool` omitempty) is served as plaintext HTTP proxy; parity,
//!   not a relaxation (SOCKS5 precedent).
//! * **No `udp` column**: `HttpOption` carries NO UDP field (the YAML key
//!   is silently ignored by the reference structure decoder). Aeris does
//!   not parse it either — parity; the index hardcodes `false`.
//! * **Empty `sni` = absent**: the reference gate is `option.SNI != ""`
//!   (http.go:154-157) — an empty `sni` falls back to the server. The
//!   parse filters empty strings to `None` (equivalent resolution).
//! * **No transport upgrades**: the reference http adapter has no
//!   `network`/transport options (TCP only); `network` values other than
//!   `tcp` (absent = `tcp`) are rejected explicitly (Aeris strictness,
//!   socks5/trojan `network` precedent; the aeris-config shape gate
//!   already refuses `network` on non-tls-transport kinds).
//! * **Add-on blocks**: `reality-opts`/`ws-opts`/`grpc-opts`/`h2-opts`/
//!   `http-opts` are rejected by the aeris-config shape gate for `http`;
//!   the connect layer re-checks them (defence in depth, socks5
//!   precedent).
//! * **Header injection refusal**: custom header names/values ride the
//!   crate validators (token name; SP/HTAB + visible ASCII value) — the
//!   reference concatenates raw bytes (a CRLF value would corrupt the
//!   request; documented crate divergence).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{ConnectError, NodeResolver, TargetSpec};

/// HTTP proxy node identity (mihomo `HttpOption` @ `af0c8cd6` surface:
/// server/port/username/password/tls/sni/headers + TLS trust fields +
/// `BasicOption` dial options). NO `udp` column (parity — модуль-док).
/// Credentials and header values are secret material - `Debug` redacts
/// them (AGENTS §2).
#[derive(Clone)]
pub struct HttpNodeSpec {
    /// Node server host: an IPv4/IPv6 literal or a domain resolved at connect.
    pub server: String,
    /// Node server port.
    pub port: u16,
    /// Proxy username (`None` = empty; the credential gate requires BOTH
    /// parts non-empty - reference http.go:109).
    username: Option<String>,
    /// Proxy password (secret; `None` = empty).
    password: Option<String>,
    /// `tls: true` - wrap the stream in TLS before the CONNECT handshake
    /// (reference default `false` - plaintext is legal).
    pub tls: bool,
    /// `sni` override (empty = absent - parity `option.SNI != ""`);
    /// resolution: `sni ?? server` (reference `NewHttp`).
    pub server_name: Option<String>,
    /// `headers` - кастомные заголовки CONNECT-запроса (паритет
    /// `HttpOption.Headers`; порядок — детерминированный, крейтовая
    /// дисциплина).
    headers: Vec<(String, String)>,
    /// TLS-trust поля верхнего уровня (C6 паритет `ca.GetTLSConfig`):
    /// `skip-cert-verify`/`name-cert-verify`/`fingerprint`/`certificate`/
    /// `private-key` ([`crate::tls_trust`]). Инертны при `tls: false`.
    pub trust: crate::tls_trust::TrustFields,
    /// Нодные диал-опции (C7, срез 12-40c): пять ключей `BasicOption`
    /// (mihomo `adapter/outbound/base.go:193-207`) — парсинг слабых форм
    /// эталона; матрица консумпции — в [`crate::basic_dial`].
    pub dial: crate::basic_dial::DialOptions,
    /// Destination requested through the proxy.
    pub target: TargetSpec,
}

impl std::fmt::Debug for HttpNodeSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: username/password — учётные данные; значения
        // заголовков — произвольные строки профиля (могут нести
        // секреты, напр. кастомный Proxy-Authorization) (§2;
        // прецедент Socks5NodeSpec + RealityOpts).
        f.debug_struct("HttpNodeSpec")
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("server_name", &self.server_name)
            // TrustFields сам печатает наличия (СЕКРЕТ — §2: mTLS-ключ).
            .field("trust", &self.trust)
            .field("dial", &self.dial)
            .field("target", &self.target)
            .finish()
    }
}

impl HttpNodeSpec {
    /// Build a [`HttpNodeSpec`] from one already-decoded `proxies[]` JSON
    /// value. The destination `target` is supplied by the caller — routing
    /// is a separate concern from node identity.
    ///
    /// Fail-closed: `server`/`port` обязательны; `username`/`password` —
    /// строки (пустая строка = отсутствие — паритет гейта
    /// `h.user != "" && h.pass != ""`); `tls` — булев (отсутствие =
    /// `false` — паритет `omitempty`, plaintext легален); `sni` — строка
    /// (пустая = отсутствие — паритет `option.SNI != ""`); `headers` —
    /// отображение строка→строка (валидация грамматик крейта);
    /// `network` не-tcp — отказ; trust-поля и диал-опции — общие парсеры.
    /// Add-on блоки — отказ (защита в глубину).
    pub fn from_proxy_json(
        value: &serde_json::Value,
        target: TargetSpec,
    ) -> Result<Self, ConnectError> {
        let obj = value
            .as_object()
            .ok_or(ConnectError::MissingField("proxies[]"))?;

        // Add-on блоки (защита в глубину; см. модуль-док).
        for blocked in [
            "reality-opts",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "http-opts",
        ] {
            if obj.get(blocked).is_some_and(crate::addon_enabled) {
                return Err(ConnectError::Unsupported(blocked));
            }
        }

        let server = obj
            .get("server")
            .and_then(serde_json::Value::as_str)
            .ok_or(ConnectError::MissingField("proxies[].server"))?;
        let port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or(ConnectError::InvalidField("proxies[].port"))?;

        // Учётные данные: пустая строка = отсутствие ОБЕИХ частей
        // (паритет гейта BOTH-non-empty http.go:109 — `h.user != "" &&
        // h.pass != ""`; диал-слой решает, когда строить авторизацию —
        // `credentials()` даёт `None`, если хоть одна часть пуста).
        let username = optional_nonempty_str(obj, "username", "proxies[].username")?;
        let password = optional_nonempty_str(obj, "password", "proxies[].password")?;

        // `tls`: булев, отсутствие = false (паритет omitempty —
        // plaintext HTTP-прокси легален, в отличие от Trojan-среза).
        let tls = match obj.get("tls") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(value)) => *value,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].tls")),
        };

        // `sni`: пустая строка = отсутствие (паритет `option.SNI != ""`).
        let server_name = optional_nonempty_str(obj, "sni", "proxies[].sni")?;

        // `headers`: отображение строка→строка (паритет
        // `HttpOption.Headers`); грамматика — валидаторы крейта
        // (имя — токен; значение — SP/HTAB + видимый ASCII).
        let headers = match obj.get("headers") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Object(map)) => {
                let mut parsed = Vec::with_capacity(map.len());
                for (name, value) in map {
                    aeris_http_proxy::validate_header_name(name)
                        .map_err(|_| ConnectError::InvalidField("proxies[].headers"))?;
                    let value = value
                        .as_str()
                        .ok_or(ConnectError::InvalidField("proxies[].headers"))?;
                    aeris_http_proxy::validate_header_value(value)
                        .map_err(|_| ConnectError::InvalidField("proxies[].headers"))?;
                    parsed.push((name.clone(), value.to_owned()));
                }
                parsed
            }
            Some(_) => return Err(ConnectError::InvalidField("proxies[].headers")),
        };

        // `network`: у http-адаптера mihomo транспортных опций НЕТ
        // (TCP-only); явный отказ на не-tcp (документированная
        // строгость — прецедент socks5/trojan `network`).
        match obj.get("network").and_then(serde_json::Value::as_str) {
            None | Some("tcp") => {}
            Some(_) => return Err(ConnectError::Unsupported("network")),
        }

        let trust = crate::tls_trust::TrustFields::parse(obj)?;
        let dial = crate::basic_dial::DialOptions::from_proxy(obj)?;

        Ok(Self {
            server: server.to_owned(),
            port,
            username,
            password,
            tls,
            server_name,
            headers,
            trust,
            dial,
            target,
        })
    }

    /// Активны ли TLS-переопределения узла (прецедент
    /// [`crate::socks5::Socks5NodeSpec::tls_overrides_active`] — решение
    /// владельца 31.12): НЕактивный набор = общий TLS-конфиг вызывающей
    /// стороны; активный — пер-нода конфиг [`http_client_tls`].
    #[must_use]
    pub fn tls_overrides_active(&self) -> bool {
        self.trust.is_active()
    }

    /// `Proxy-Authorization` учётные данные (паритет гейта BOTH
    /// non-empty http.go:109: `None` — авторизация НЕ отправляется).
    fn credentials(&self) -> Result<Option<aeris_http_proxy::BasicAuth>, ConnectError> {
        match (self.username.as_deref(), self.password.as_deref()) {
            (Some(username), Some(password)) => Ok(Some(
                aeris_http_proxy::BasicAuth::new(username, password)
                    .map_err(ConnectError::HttpProxy)?,
            )),
            _ => Ok(None),
        }
    }
}

/// Опциональная строка (отсутствие/`null` — `None`; не-строка — отказ).
fn optional_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<String>, ConnectError> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Опциональная НЕПУСТАЯ строка (пустая = отсутствие — паритет гейтов
/// эталона `!= ""`).
fn optional_nonempty_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    path: &'static str,
) -> Result<Option<String>, ConnectError> {
    Ok(optional_str(obj, key, path)?.filter(|text| !text.is_empty()))
}

/// Собрать TLS-конфиг узла (гибрид M-16в: активный trust-гейт →
/// нодный конфиг; инертный — вызывающая сторона). SNI = `sni ?? server`
/// (паритет `NewHttp`: `sni := option.Server; if option.SNI != ""`).
pub async fn http_client_tls(
    spec: &HttpNodeSpec,
    profile: Option<&aeris_tls::BrowserProfile>,
    shuffle: bool,
) -> Result<Arc<ClientConfig>, ConnectError> {
    let fallback = spec.server_name.as_deref().unwrap_or(&spec.server);
    crate::addon_client_tls(None, None, &spec.trust, fallback, profile, shuffle).await
}

// ---------------------------------------------------------------------------
// Стрим хендшейка (после CONNECT — сырые байты)
// ---------------------------------------------------------------------------

/// Внутренний стрим нодного диала (pub(crate) тип — наружу не
/// распространяется; обёртка [`HttpStream`]). TLS-вариант — в `Box`
/// (прецедент `Socks5StreamInner`/`TrojanDataStream::Ss`: выравнивает
/// размер вариантов — clippy `large_enum_variant`).
enum HttpStreamInner {
    Plain(crate::basic_dial::NodeStream),
    Tls(Box<tokio_rustls::client::TlsStream<crate::basic_dial::NodeStream>>),
}

/// Post-handshake HTTP proxy stream: сырые двусторонние байты цели
/// (протокол НЕ имеет ответного заголовка после 200 — паритет
/// SOCKS5/Trojan-модели; байтовый хвост за ответом остаётся читаемым —
/// модуль-док крейта).
pub struct HttpStream {
    inner: HttpStreamInner,
}

impl HttpStream {
    fn plain(stream: crate::basic_dial::NodeStream) -> Self {
        Self {
            inner: HttpStreamInner::Plain(stream),
        }
    }

    fn tls(stream: tokio_rustls::client::TlsStream<crate::basic_dial::NodeStream>) -> Self {
        Self {
            inner: HttpStreamInner::Tls(Box::new(stream)),
        }
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            HttpStreamInner::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            HttpStreamInner::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            HttpStreamInner::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            HttpStreamInner::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            HttpStreamInner::Plain(stream) => Pin::new(stream).poll_flush(cx),
            HttpStreamInner::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            HttpStreamInner::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            HttpStreamInner::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

// Все варианты — Unpin (сокет/ленивая обёртка/TLS-стрим); явный импл
// документирует намерение (прецедент `Socks5Stream`).
impl Unpin for HttpStream {}

/// Нодный TCP-диал (профиль `connect_node`: резолв с швом + гонка/серийный
/// диал адресов — гейт `tcp-concurrent`, 12-43c N2; прецедент
/// `socks5::dial_node_stream`).
async fn dial_node_stream(
    spec: &HttpNodeSpec,
    node_resolver: Option<&NodeResolver>,
) -> Result<crate::basic_dial::NodeStream, ConnectError> {
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    crate::basic_dial::race_dial(addrs, crate::dial_policy::tcp_concurrent(), |addr| {
        let dial = spec.dial.clone();
        async move { crate::basic_dial::connect_node_stream(addr, &dial).await }
    })
    .await
}

/// TLS-апгрейд стрима (паритет `StreamConnContext`: опциональный
/// TLS-хендшейк ДО CONNECT-хендшейка; SNI = `sni ?? server` — паритет
/// `NewHttp`).
async fn upgrade_tls(
    spec: &HttpNodeSpec,
    stream: crate::basic_dial::NodeStream,
    tls: Option<&Arc<ClientConfig>>,
) -> Result<HttpStream, ConnectError> {
    if !spec.tls {
        return Ok(HttpStream::plain(stream));
    }
    let config = tls.ok_or(ConnectError::Unsupported(
        "tls (нодный tls: true требует TLS-конфиг — гибрид node_tls диалера)",
    ))?;
    let sni = crate::server_name_for(&spec.server, spec.server_name.as_deref())?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let tls_stream = connector
        .connect(sni, stream)
        .await
        .map_err(ConnectError::Tls)?;
    Ok(HttpStream::tls(tls_stream))
}

// ---------------------------------------------------------------------------
// Connect path
// ---------------------------------------------------------------------------

/// Установить HTTP proxy TCP-сессию (CONNECT) до `spec`: резолв →
/// TCP-диал → [TLS] → CONNECT-хендшейк. Возвращает пост-хендшейк стрим
/// (сырые байты цели; хвост за ответом остаётся читаемым — байтовый
/// контракт крейта).
///
/// UDP-пути НЕТ (паритет — модуль-док: `SupportUDP()` эталона false).
///
/// AUD-T3A-04: фаза ПОСЛЕ диала (TLS-апгрейд + CONNECT-хендшейк)
/// ограничена бюджетом [`HANDSHAKE_TIMEOUT`](crate::basic_dial::HANDSHAKE_TIMEOUT)
/// — паритет эталонного контекста `DefaultTCPTimeout`
/// (tunnel.go:581-584: диал ЦЕЛИКОМ с хендшейком в 5s); подключившийся,
/// но не завершающий хендшейк прокси отказывает бюджетом, НЕ
/// задерживая синхронный насос TUN.
pub async fn connect_http(
    spec: &HttpNodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
) -> Result<HttpStream, ConnectError> {
    connect_http_with_budget(
        spec,
        tls,
        node_resolver,
        crate::basic_dial::HANDSHAKE_TIMEOUT,
    )
    .await
}

/// [`connect_http`] с ИНЪЕКТИРУЕМЫМ бюджетом фазы после диала
/// (тестируемая серцевина — домашний паттерн инъектируемого
/// дедлайна, прецедент `LazyTfoStream::timeout`).
async fn connect_http_with_budget(
    spec: &HttpNodeSpec,
    tls: Option<Arc<ClientConfig>>,
    node_resolver: Option<&NodeResolver>,
    budget: std::time::Duration,
) -> Result<HttpStream, ConnectError> {
    // Цель: паритет `net.JoinHostPort` (формат — крейт).
    let target = aeris_http_proxy::format_connect_target(&spec.target.host, spec.target.port)
        .map_err(ConnectError::HttpProxy)?;
    let stream = dial_node_stream(spec, node_resolver).await?;
    let auth = spec.credentials()?;
    // AUD-T3A-04: бюджет покрывает ВСЮ фазу после успешного TCP-диала
    // (TLS-апгрейд + обмен CONNECT) — после коннекта дедлайна не
    // было, мёртвый прокси держал бы `block_on` пампа.
    let phase = tokio::time::timeout(budget, async {
        let mut upgraded = upgrade_tls(spec, stream, tls.as_ref()).await?;
        aeris_http_proxy::handshake_connect(&mut upgraded, &target, auth.as_ref(), &spec.headers)
            .await
            .map_err(ConnectError::HttpProxy)?;
        Ok(upgraded)
    })
    .await;
    match phase {
        Ok(inner) => inner,
        Err(_elapsed) => Err(ConnectError::HandshakeTimeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> serde_json::Value {
        serde_json::json!({
            "name": "h1",
            "type": "http",
            "server": "proxy.example",
            "port": 8080,
        })
    }

    fn target() -> TargetSpec {
        TargetSpec {
            host: "198.51.100.7".to_owned(),
            port: 443,
        }
    }

    #[test]
    fn minimal_spec_parses() {
        let spec = HttpNodeSpec::from_proxy_json(&base(), target()).expect("spec");
        assert_eq!(spec.server, "proxy.example");
        assert_eq!(spec.port, 8080);
        assert!(!spec.tls);
        assert!(spec.username.is_none());
        assert!(spec.password.is_none());
        assert!(spec.server_name.is_none());
        assert!(spec.headers.is_empty());
        assert!(!spec.tls_overrides_active());
    }

    #[test]
    fn credentials_gate_requires_both_parts() {
        // Оба непусты → авторизация строится.
        let mut entry = base();
        entry["username"] = serde_json::json!("alice");
        entry["password"] = serde_json::json!("s3cret");
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.credentials().expect("creds").is_some());

        // Пустой username (паритет гейта http.go:109) — авторизации НЕТ.
        let mut entry = base();
        entry["username"] = serde_json::json!("");
        entry["password"] = serde_json::json!("s3cret");
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.credentials().expect("creds").is_none());

        // Пустой password — авторизации НЕТ.
        let mut entry = base();
        entry["username"] = serde_json::json!("alice");
        entry["password"] = serde_json::json!("");
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.credentials().expect("creds").is_none());

        // Debug редуцирует учётные данные (§2).
        let debug = format!("{spec:?}");
        assert!(!debug.contains("s3cret"));
        assert!(!debug.contains("alice"));
    }

    #[test]
    fn sni_empty_is_absent_parity() {
        // Пустой `sni` = отсутствие (паритет `option.SNI != ""`).
        let mut entry = base();
        entry["sni"] = serde_json::json!("");
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.server_name.is_none());
        // Непустой — сохраняется.
        let mut entry = base();
        entry["sni"] = serde_json::json!("cdn.example");
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert_eq!(spec.server_name.as_deref(), Some("cdn.example"));
    }

    #[test]
    fn headers_parse_and_gate() {
        // Валидная карта — парсится (порядок детерминирован).
        let mut entry = base();
        entry["headers"] = serde_json::json!({
            "X-Test": "yes",
            "Proxy-Authorization": "Basic custom",
        });
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert_eq!(spec.headers.len(), 2);

        // Не-строковое значение — отказ.
        let mut entry = base();
        entry["headers"] = serde_json::json!({ "X-Test": 42 });
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].headers"))
        ));
        // Не-отображение — отказ.
        let mut entry = base();
        entry["headers"] = serde_json::json!("nope");
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].headers"))
        ));
        // CRLF-инъекция в значении — отказ (грамматика крейта).
        let mut entry = base();
        entry["headers"] = serde_json::json!({ "X-Test": "v\r\nInjected: yes" });
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].headers"))
        ));
        // Debug редуцирует значения заголовков (но не имена).
        let mut entry = base();
        entry["headers"] = serde_json::json!({ "X-Test": "top-secret" });
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        let debug = format!("{spec:?}");
        assert!(!debug.contains("top-secret"));
        assert!(debug.contains("X-Test"));
    }

    #[test]
    fn wrong_types_rejected() {
        let mut entry = base();
        entry["tls"] = serde_json::json!("yes");
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].tls"))
        ));
        let mut entry = base();
        entry["username"] = serde_json::json!(42);
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::InvalidField("proxies[].username"))
        ));
    }

    #[test]
    fn addon_blocks_rejected() {
        for block in [
            "reality-opts",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "http-opts",
        ] {
            let mut entry = base();
            entry[block] = serde_json::json!({"path": "/x"});
            assert!(
                matches!(
                    HttpNodeSpec::from_proxy_json(&entry, target()),
                    Err(ConnectError::Unsupported(_))
                ),
                "{block}"
            );
        }
    }

    #[test]
    fn non_tcp_network_rejected() {
        let mut entry = base();
        entry["network"] = serde_json::json!("ws");
        assert!(matches!(
            HttpNodeSpec::from_proxy_json(&entry, target()),
            Err(ConnectError::Unsupported("network"))
        ));
        // tcp (и отсутствие) — легальны.
        let mut entry = base();
        entry["network"] = serde_json::json!("tcp");
        assert!(HttpNodeSpec::from_proxy_json(&entry, target()).is_ok());
    }

    #[test]
    fn trust_gate_activation() {
        let mut entry = base();
        entry["skip-cert-verify"] = serde_json::json!(true);
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");
        assert!(spec.tls_overrides_active());
    }

    /// AUD-T3A-04 регрессия: подключившийся, но НЕ завершающий
    /// CONNECT-хендшейк прокси отказывается бюджетом (паритет
    /// `DefaultTCPTimeout` — tunnel.go:581-584: диал ЦЕЛИКОМ с
    /// хендшейком в контексте). ДО фикса: после успешного TCP-
    /// коннекта дедлайна на чтении ответа НЕТ — синхронный насос
    /// TUN (`block_on`) задерживался мёртвым прокси.
    #[tokio::test]
    async fn a_dead_proxy_refuses_the_connect_handshake_by_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Пир ПРИНИМАЕТ соединение, но ответа не даёт (держит его).
        let holder = tokio::spawn(async move {
            if let Ok((_stream, _peer)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });

        let mut entry = base();
        entry["server"] = serde_json::json!(addr.ip().to_string());
        entry["port"] = serde_json::json!(addr.port());
        let spec = HttpNodeSpec::from_proxy_json(&entry, target()).expect("spec");

        // Малый бюджет — важна ПОВЕРХНОСТЬ поведения, не величина
        // продакшен-константы (5s — паритет эталона).
        let start = std::time::Instant::now();
        let result =
            connect_http_with_budget(&spec, None, None, std::time::Duration::from_millis(150))
                .await;
        assert!(result.is_err(), "бюджет обязан отказать");
        if let Err(err) = result {
            assert!(matches!(err, ConnectError::HandshakeTimeout), "{err}");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "отказ в пределах бюджета: {:?}",
            start.elapsed()
        );
        holder.abort();
    }
}
