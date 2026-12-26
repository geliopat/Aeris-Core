//! Hysteria2 Realms (срез A4.3): NAT-traversal подключение через
//! realm-сервер (чистая комната — эталон `sing-quic/hysteria2`
//! realm-поток: `client.go` `offerNewRealm` + `realm/control.go` +
//! `realm/stun.go` + `realm/punch_engine.go`).
//!
//! # Поток (точный паритет `offerNewRealm`)
//!
//! ```text
//! connect_realm
//!   1. гейты: realm × hop взаимоисключаются; IPVersion ∈ {0,4,6}
//!   2. open_families: bind UDP 0.0.0.0:0 / [::]:0 по IPVersion
//!   3. discover_families: STUN-дискавери публичных адресов
//!      (ретраи 500ms/2s/4s; дедуп; только pending)
//!   4. generate_punch_metadata: nonce(16) + obf-key(32), CSPRNG
//!   5. control.Connect: POST /v1/<realmID>/connect (адреса +
//!      hex-метаданные) → адреса пира + метаданные пира
//!   6. race_punch: гонка punch-циклов (10s/100ms) по выжившим
//!      семьям; первый успех — победитель
//!   7. establish: QUIC+TLS+auth НА победившем сокете к peer-адресу
//!      (обфускация — поверх, если задана; хоп взаимоисключён)
//! ```
//!
//! # Разделение слоёв (решение дизайна A4.3)
//!
//! DNS — забота диспетчера (`aeris-connect`): [`RealmOptions::stun_servers`]
//! и [`RealmControlConfig::addresses`] — УЖЕ разрешённые адреса;
//! разбор STUN-записей (порядок `host:port`, дефолт 3478) —
//! [`parse_stun_server`] (паритет `net.SplitHostPort` +
//! `strconv.ParseUint(10, 16)`); TLS-конфиг control-канала
//! (верификатор skip-cert-verify, ALPN, шейп-гейты) собирает
//! диспетчер.
//!
//! # Отклонения (сводно; детали — в доках модулей)
//!
//! * Цепочки причин Go (`E.Cause`/`E.Errors`) плоские: агрегаты
//!   склеиваются «; » в context; многоразовые ошибки отправки —
//!   ПЕРВАЯ.
//! * Порядок итерации `map[netip.Addr]` в Go СЛУЧАЙН (экспансия
//!   symmetric-NAT) — у нас детерминированный (порядок вставки);
//!   множество результатов идентично.
//! * TLS control-канала: h2-транспорт вне скоупа — ALPN
//!   `["http/1.1"]` (или точный pass-through `realm-opts.alpn`);
//!   согласованный ALPN ≠ http/1.1 → fail-closed `Unsupported`.
//! * PEM-валидация `certificate`/`private-key` — физический блокер
//!   (rustls-pemfile не в локе, D-35): шейп-гейты в диспетчере;
//!   при https непустые → `Unsupported`.
//! * Pooling-соединений control-канала нет (каждый запрос — новое);
//!   кап тела ответа 1 MiB (AGENTS §4).
//! * `netip`-зоны адресов не поддерживаются (недостижимы в
//!   realm-контексте).

mod control;
mod discover;
mod engine;
mod families;
mod punch;
mod stun;
mod transport;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::connect::{ConnectOptions, Hysteria2Connection};
use crate::wire::NetSocket;
use crate::{Error, ErrorKind, Result, Rng};

// ---------------------------------------------------------------------------
// Публичные типы конфигурации
// ---------------------------------------------------------------------------

/// Параметры realm (паритет клиентского подмножества
/// `sing-quic/hysteria2/realm.Options`).
pub struct RealmOptions {
    /// URL control-сервера (проверяется на непустоту; «/»-хвост
    /// срезается; путь-база сохраняется).
    pub server_url: String,
    /// Bearer-токен control-канала (СЕКРЕТ — не логируется).
    pub token: String,
    /// ID realm (экранируется `PathEscape` в URL).
    pub realm_id: String,
    /// STUN-серверы — УЖЕ разрешённые диспетчером адреса
    /// ([`parse_stun_server`] + DNS — забота диспетчера).
    pub stun_servers: Vec<SocketAddr>,
    /// Семейства IP (паритет `IPVersion`: 0 — оба, 4, 6).
    pub ip_version: u8,
}

impl std::fmt::Debug for RealmOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Токен — СЕКРЕТ (AGENTS §2).
        f.debug_struct("RealmOptions")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("realm_id", &self.realm_id)
            .field("stun_servers", &self.stun_servers)
            .field("ip_version", &self.ip_version)
            .finish()
    }
}

/// Транспорт control-канала (конструкция — диспетчер из realm-opts).
pub struct RealmControlConfig {
    /// Пред-резолвнутые адреса control-сервера (итерируются).
    pub addresses: Vec<SocketAddr>,
    /// TLS-конфигурация (`None` = plain HTTP).
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// ServerName для TLS (SNI из realm-opts.sni / хоста URL).
    pub server_name: Option<rustls::pki_types::ServerName<'static>>,
    /// Значение заголовка `Host` (host[:port] из serverURL).
    pub host_header: String,
    /// Таймаут TCP+TLS dial на адрес (mihomo `TLSHandshakeTimeout`).
    pub connect_timeout: Duration,
}

impl std::fmt::Debug for RealmControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmControlConfig")
            .field("addresses", &self.addresses)
            .field("tls", &self.tls.is_some())
            .field("server_name", &self.server_name)
            .field("host_header", &self.host_header)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

/// Полная конфигурация realm-подключения.
pub struct RealmConfig {
    /// Транспорт control-канала.
    pub control: RealmControlConfig,
    /// Параметры realm.
    pub realm: RealmOptions,
}

impl std::fmt::Debug for RealmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmConfig")
            .field("control", &self.control)
            .field("realm", &self.realm)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Вход: connect_realm
// ---------------------------------------------------------------------------

/// Realm-подключение Hysteria2 (паритет `offerNewRealm` +
/// `authenticateAndWrap`): NAT-traversal через realm-сервер, затем
/// QUIC+TLS+auth на победившем сокете.
///
/// `tls` — TLS-конфигурация QUIC-ноды (собирает диспетчер, как в
/// [`crate::connect::connect`]); `opts` — общие опции соединения
/// (ХОП ДОЛЖЕН быть `None` — взаимоисключение, гейт ниже).
///
/// # Errors
/// [`ErrorKind::InvalidConfig`] — гейты (realm × hop, IPVersion,
/// пустой serverURL); [`ErrorKind::Io`] — стадии realm-потока
/// (дискавери, punch, control-канал); [`ErrorKind::Unsupported`] —
/// ALPN control-канала ≠ http/1.1.
pub async fn connect_realm(
    config: RealmConfig,
    tls: Arc<rustls::ClientConfig>,
    opts: &ConnectOptions,
    rng: &mut dyn Rng,
) -> Result<Hysteria2Connection> {
    // Паритет client.go:116-118: realm и port hopping
    // взаимоисключаются (диспетчер ALSO проверяет — defense in depth).
    if opts.hop.is_some() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "realm and port hopping are mutually exclusive",
        ));
    }
    // Паритет client.go:119-121: IPVersion ∈ {0, 4, 6}.
    if !matches!(config.realm.ip_version, 0 | 4 | 6) {
        return Err(Error::with_context(
            ErrorKind::InvalidConfig,
            "invalid IP version",
            config.realm.ip_version.to_string(),
        ));
    }
    // Паритет NewControlClient: валидация ServerURL + TrimRight("/")
    // (внутри [`ControlClient::new`]); ошибка — «create control
    // client» (паритет client.go:139).
    let transport = transport::HttpControlTransport::new(
        config.control.addresses,
        config.control.tls,
        config.control.server_name,
        config.control.host_header,
        config.control.connect_timeout,
    );
    let client =
        control::ControlClient::new(&config.realm.server_url, &config.realm.token, transport)
            .map_err(|e| {
                Error::with_context(
                    ErrorKind::InvalidConfig,
                    "create control client",
                    e.to_string(),
                )
            })?;

    // offerNewRealm: стадии 2-6 (паритет; ошибки стадий не
    // оборачиваются повторно — детали стадий самодостаточны).
    let (socket, peer_addr) = realm_connect(&client, &config.realm).await?;

    // authenticateAndWrap паритет: QUIC к peer-адресу на
    // победившем сокете (обфускация — поверх, если задана).
    crate::connect::establish_realm(socket, peer_addr, tls, opts, rng).await
}

/// Стадии realm-потока (паритет `offerNewRealm` без QUIC-хвоста).
async fn realm_connect(
    client: &control::ControlClient,
    realm: &RealmOptions,
) -> Result<(Arc<NetSocket>, SocketAddr)> {
    // Паритет realmOpenFamilies (ошибка: «listen UDP for realm»).
    let families = families::open_families(realm.ip_version)?;
    // Паритет realmDiscoverFamilies («realm STUN discovery»).
    let (surviving, local_addresses) = families::discover_families(
        &families,
        &realm.stun_servers,
        &discover::DiscoverTiming::production(),
    )
    .await?;
    // Паритет GeneratePunchMetadata (ошибка CSPRNG — фаза
    // «generate punch metadata»; выжившие закрываются drop-ом).
    let metadata = punch::generate_punch_metadata(&mut crate::OsRng)?;
    // Паритет controlClient.Connect («realm connect» — детали
    // внутри ControlClient::connect).
    let response = client
        .connect(&realm.realm_id, &local_addresses, &metadata)
        .await?;
    // Паритет realmRacePunch («realm punch»).
    let (winner, _ipv4, result) = families::race_punch(
        &surviving,
        &response.addresses,
        &response.punch_metadata,
        engine::PunchTiming::production(),
    )
    .await?;
    Ok((winner, result.peer_addr))
}

// ---------------------------------------------------------------------------
// Разбор STUN-записи (паритет ResolveSTUNServers split-части)
// ---------------------------------------------------------------------------

/// `net.SplitHostPort` паритет (оракул Go 1.27, ipsock.go):
/// `None` = ЛЮБАЯ ошибка эталона (в `ResolveSTUNServers` все ошибки
/// одинаково обрабатываются: host = вся запись, порт = 3478).
fn split_host_port(host_port: &str) -> Option<(&str, &str)> {
    let bytes = host_port.as_bytes();
    // Порт — после ПОСЛЕДНЕГО ':'.
    let i = bytes.iter().rposition(|&b| b == b':')?;
    if bytes.first() == Some(&b'[') {
        // Ожидаем ПЕРВЫЙ ']' прямо перед ПОСЛЕДНИМ ':'.
        let end = bytes.iter().position(|&b| b == b']')?; // missing ']'
        if end + 1 == bytes.len() {
            return None; // missing port
        }
        if end + 1 != i {
            if bytes[end + 1] == b':' {
                return None; // too many colons
            }
            return None; // missing port
        }
        // host = [1..end]; j = 1; k = end+1.
        if bytes[1..].contains(&b'[') {
            return None; // unexpected '['
        }
        if bytes[end + 1..].contains(&b']') {
            return None; // unexpected ']'
        }
        Some((&host_port[1..end], &host_port[i + 1..]))
    } else {
        let host = &host_port[..i];
        if host.contains(':') {
            return None; // too many colons
        }
        // j = 0; k = 0: проверки '['/']' по ВСЕЙ строке.
        if bytes.contains(&b'[') || bytes.contains(&b']') {
            return None;
        }
        Some((host, &host_port[i + 1..]))
    }
}

/// Разбор записи STUN-сервера (паритет `ResolveSTUNServers`):
/// `SplitHostPort` (при ЛЮБОЙ ошибке: host = запись, порт = «3478»)
/// и строгий `ParseUint(port, 10, 16)` (ТОЛЬКО ASCII-цифры, ≤ 65535;
/// '+' отклоняется — оракул-гейт `parse_go_uint`). DNS-резолв хоста
/// — забота диспетчера.
///
/// # Errors
/// [`ErrorKind::InvalidConfig`] — невалидный порт («resolve STUN
/// port»: значение в context).
pub fn parse_stun_server(entry: &str) -> Result<(String, u16)> {
    let (host, port_str) = split_host_port(entry).unwrap_or((entry, "3478"));
    // ParseUint паритет: не-цифры (включая '+'/'-' Rust-парсера) →
    // ошибка; переполнение u16 → ошибка.
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::with_context(
            ErrorKind::InvalidConfig,
            "resolve STUN port",
            port_str.to_string(),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        Error::with_context(
            ErrorKind::InvalidConfig,
            "resolve STUN port",
            port_str.to_string(),
        )
    })?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- split_host_port (оракул Go 1.27: SPLIT-векторы) --------------------

    #[test]
    fn split_host_port_oracle_vectors() {
        // Векторы оракула (oracle-a43/main.go + граничные).
        assert_eq!(split_host_port("host:3478"), Some(("host", "3478")));
        assert_eq!(split_host_port("host"), None); // missing port
        assert_eq!(split_host_port(":3478"), Some(("", "3478")));
        assert_eq!(split_host_port("host:"), Some(("host", "")));
        assert_eq!(split_host_port("[::1]:3478"), Some(("::1", "3478")));
        assert_eq!(split_host_port("[::1]"), None); // missing port
        assert_eq!(split_host_port("a:b:c"), None); // too many colons
        assert_eq!(split_host_port("[::1]x:80"), None); // missing port
        assert_eq!(split_host_port("[]:80"), Some(("", "80")));
        assert_eq!(split_host_port("[v1]:80"), Some(("v1", "80")));
        // Граничные из алгоритма ipsock.go.
        assert_eq!(split_host_port("[a[b]:80"), None); // unexpected '['
        assert_eq!(split_host_port("host[1]:80"), None); // unexpected '['
        assert_eq!(split_host_port("host]1:80"), None); // unexpected ']'
        assert_eq!(split_host_port("[::1]:3478:9"), None); // too many colons
        assert_eq!(split_host_port("[::1]:"), Some(("::1", "")));
    }

    // -- parse_stun_server ---------------------------------------------------

    #[test]
    fn parse_stun_server_defaults_and_errors() {
        // Без порта → дефолт 3478 (паритет SplitHostPort-ошибки).
        assert_eq!(
            parse_stun_server("stun.example.com").expect("host"),
            ("stun.example.com".to_string(), 3478)
        );
        // Явный порт.
        assert_eq!(
            parse_stun_server("1.2.3.4:3479").expect("addr:port"),
            ("1.2.3.4".to_string(), 3479)
        );
        // v6 в скобках (скобки снимаются — паритет SplitHostPort).
        assert_eq!(
            parse_stun_server("[2001:db8::1]:5343").expect("v6"),
            ("2001:db8::1".to_string(), 5343)
        );
        // Пустой порт после ':' → ошибка «resolve STUN port».
        let err = parse_stun_server("host:").expect_err("пустой порт");
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "resolve STUN port");
        // '+' отклоняется (оракул-гейт parse_go_uint).
        assert!(parse_stun_server("host:+80").is_err());
        // Переполнение u16.
        assert!(parse_stun_server("host:65536").is_err());
        assert!(parse_stun_server("host:99999999999999999999").is_err());
        // Граница 65535 — ОК.
        assert_eq!(
            parse_stun_server("host:65535").expect("граница"),
            ("host".to_string(), 65535)
        );
        // Ведущие нули — ОК (паритет ParseUint).
        assert_eq!(
            parse_stun_server("host:03478").expect("нули"),
            ("host".to_string(), 3478)
        );
        // «a:b:c» → SplitHostPort-ошибка → host = ВСЯ запись,
        // порт 3478 (DNS-резолв такой записи — забота диспетчера).
        assert_eq!(
            parse_stun_server("a:b:c").expect("много двоеточий"),
            ("a:b:c".to_string(), 3478)
        );
    }

    // -- гейты connect_realm (без сети) --------------------------------------

    #[tokio::test]
    async fn connect_realm_gates() {
        let base_opts = || ConnectOptions::new("sni.example", "pass");
        let realm_opts = || RealmOptions {
            server_url: "http://127.0.0.1:1".to_string(),
            token: String::new(),
            realm_id: "r".to_string(),
            stun_servers: vec![],
            ip_version: 0,
        };
        let control = || RealmControlConfig {
            addresses: vec![],
            tls: None,
            server_name: None,
            host_header: "127.0.0.1:1".to_string(),
            connect_timeout: Duration::from_secs(1),
        };

        // Гейт взаимоисключения realm × hop.
        let mut opts = base_opts();
        opts.hop = Some(crate::hop::HopConfig {
            ports: vec![443],
            interval: Duration::from_secs(30),
            interval_max: Duration::from_secs(30),
        });
        let err = connect_realm(
            RealmConfig {
                control: control(),
                realm: realm_opts(),
            },
            Arc::new(crate::test_tls_config()),
            &opts,
            &mut crate::OsRng,
        )
        .await
        .expect_err("гейт хопа");
        assert_eq!(
            err.detail(),
            "realm and port hopping are mutually exclusive"
        );

        // Гейт IPVersion.
        let mut realm = realm_opts();
        realm.ip_version = 5;
        let err = connect_realm(
            RealmConfig {
                control: control(),
                realm,
            },
            Arc::new(crate::test_tls_config()),
            &base_opts(),
            &mut crate::OsRng,
        )
        .await
        .expect_err("гейт IPVersion");
        assert_eq!(err.detail(), "invalid IP version");

        // Гейт пустого serverURL (паритет NewControlClient).
        let mut realm = realm_opts();
        realm.server_url = String::new();
        let err = connect_realm(
            RealmConfig {
                control: control(),
                realm,
            },
            Arc::new(crate::test_tls_config()),
            &base_opts(),
            &mut crate::OsRng,
        )
        .await
        .expect_err("гейт URL");
        assert_eq!(err.detail(), "create control client");
        assert!(
            err.context()
                .is_some_and(|c| c.contains("control server URL is required"))
        );
    }

    #[test]
    fn debug_redacts_token() {
        let realm = RealmOptions {
            server_url: "http://h".to_string(),
            token: "super-secret-token".to_string(),
            realm_id: "r".to_string(),
            stun_servers: vec![],
            ip_version: 0,
        };
        let text = format!("{realm:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("super-secret-token"));
        let config = RealmConfig {
            control: RealmControlConfig {
                addresses: vec![],
                tls: None,
                server_name: None,
                host_header: "h".to_string(),
                connect_timeout: Duration::from_secs(1),
            },
            realm,
        };
        let text = format!("{config:?}");
        assert!(!text.contains("super-secret-token"));
    }
}
