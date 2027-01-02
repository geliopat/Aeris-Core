//! XHTTP `download-settings` — download-стриминг (паритет-фоллоу-аут 2а).
//!
//! Паритет mihomo `adapter/outbound/vless.go` @ `af0c8cd6`:
//! [`XHTTPDownloadSettings`] (:131-154 — схема блока) + download-проводка
//! (:727-921 — дефолты полей от родителя, семантика `lo.FromPtrOr`) +
//! `transport/xhttp/client.go` ветки download-конфига (`DialStreamUp`
//! :442-456, `DialPacketUp` :585): НИСХОДЯЩИЙ GET уходит на
//! download-адрес, аплинк (POST stream-up / POST-цикл packet-up) — на
//! основной адрес ноды; session-id ОДИН на диал (`generateSessionID` —
//! `client.go:461`).
//!
//! Гейт режима: `stream-one` + download-settings → отказ
//! (`vless.go:728-730`); `auto`-разрешение консумирует флаг наличия
//! (`EffectiveMode` @ `transport/xhttp/config.go:77-89`:
//! auto+reality+download → stream-up — reality-граница сессии закрыта
//! XHTTP-2, флаг подключён на диспатче).
//!
//! Границы (честные, задокументированные):
//! - вложенный `reuse-settings` — разобран (паритет-фоллоу-аут 4а —
//!   решение владельца 01.01 «A — полный паритет»): ВТОРОЕ ядро пула
//!   ([`crate::xhttp_pool`], паритет `downloadManager` @
//!   `client.go:288`); отсутствие блока → download-сторона едет на
//!   upload-аренде (`onlyRoundTripper`-семантика @ `client.go:336`);
//!   корневой `reuse-settings` — ПЕРВОЕ ядро (разбор —
//!   [`crate::xhttp_pool::parse_xmux_block`]);
//! - вложенные security-блоки (`ech-opts`/`shadow-tls-opts`/
//!   `restls-opts`/`jls-opts`/`reality-opts`) — парсеров на
//!   download-уровне НЕТ (эталон консумирует их: `vless.go:744-777` —
//!   долг паритета зафиксирован): честный `Unsupported` на разборе;
//! - `tls: false` (plain/h2c) — прод-путь сессии XHTTP TLS-only
//!   (`HttpClient` https-only): `Unsupported` на конструкторе сессии;
//! - `host` / `max-receive-buffer-per-stream` — ДОРМИАНТНЫЕ поля
//!   конструктора сессии (поведение основного блока то же): парсятся +
//!   хранятся, консумпция — вместе с основными полями;
//! - mTLS-пара `certificate`/`private-key` — АТОМАРНА (блок хранит
//!   готовую пара-загрузку; смешение «свой сертификат + родительский
//!   ключ» невозможно: родитель хранит DER без PEM — задокументированное
//!   ужесточение, паритет: обе строки пусты → mTLS не запрошен).
//!
//! Шейп-гейт `aeris-config::check_download_settings` принимает блок
//! (полные списки полей); этот модуль — семантический слой разбора
//! (типы/дефолты/гейты) и резолв для сессии ([`crate::xhttp_session`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::{ConnectError, NodeSpec, XmuxSettings};

/// Путь ошибки полей блока (диагностика — пути, никогда значения —
/// AGENTS §2 / конвенция `aeris-config`). `InvalidField` — `&'static str`
/// (конструкция [`ConnectError`]), поэтому пути — константы.
const PREFIX: &str = "proxies[].xhttp-opts.download-settings";
/// Путь ошибки полей `headers` блока.
const PREFIX_HEADERS: &str = "proxies[].xhttp-opts.download-settings.headers";

/// Блок `xhttp-opts.download-settings` (схема mihomo
/// `XHTTPDownloadSettings` @ `vless.go:131-154`). Все поля —
/// ОПЦИОНАЛЬНЫ: отсутствие/null = не задан → дефолт от родителя при
/// резолве (паритет `lo.FromPtrOr`, `vless.go:732-742`).
///
/// `Debug` редуцирует trust-материал (пин-хеш и mTLS-пара — §2).
#[derive(Clone)]
pub struct XHttpDownloadBlock {
    // --- xhttp-часть: переопределения построения запроса ---
    /// `path` (паритет `vless.go:824`: дефолт — путь родителя).
    pub path: Option<String>,
    /// `host` (паритет `vless.go:804`: дефолт — `servername ?? server`).
    /// ДОРМАНТНО в пути сессии (цель — резолв-адрес; поведение
    /// основного блока `host` то же) — задокументированная граница.
    pub host: Option<String>,
    /// `headers` (паритет `vless.go:825`: дефолт — заголовки родителя;
    /// ЗАМЕНА целиком, не слияние — семантика `lo.FromPtrOr`).
    pub headers: Option<BTreeMap<String, String>>,
    /// `max-receive-buffer-per-stream` (паритет `vless.go:817`:
    /// дефолт — значение родителя). AUD-T3B-06: ПРОВОЖЁН в h2-ноги
    /// download-стороны — переопределение блока ПЕРЕКРЫВАЕТ значение
    /// ноды (`lo.FromPtrOr`); диапазон 0…2147483647 — гейт
    /// `XHttpSettings::try_new` (общий с основным блоком).
    pub max_receive_buffer_per_stream: Option<i64>,
    // --- proxy-часть: download-адрес + TLS-конструкция ---
    /// `server` (паритет `vless.go:732`: дефолт — сервер родителя).
    pub server: Option<String>,
    /// `port` (паритет `vless.go:733`: дефолт — порт родителя).
    pub port: Option<i64>,
    /// `tls` (паритет `vless.go:734`: дефолт — TLS родителя).
    /// `Some(false)` — честный `Unsupported` (сессия TLS-only).
    pub tls: Option<bool>,
    /// `alpn` (паритет `vless.go:735`: дефолт — ALPN родителя).
    pub alpn: Option<Vec<String>>,
    /// `skip-cert-verify` (паритет `vless.go:736`).
    pub skip_cert_verify: Option<bool>,
    /// `name-cert-verify` (паритет `vless.go:737`).
    pub name_cert_verify: Option<String>,
    /// `fingerprint` — SHA-256 пин сертификата (маппинг нодного уровня
    /// `fingerprint` → trust-пин, прецедент 12-43d P3; паритет
    /// `vless.go:738`). Шейп — паритет `NewFingerprintVerifier`
    /// (срезание `:` → трим → hex → ровно 32 байта).
    pub fingerprint: Option<[u8; 32]>,
    /// `certificate` + `private-key` — mTLS-пара, ЗАГРУЖЕННАЯ на разборе
    /// (прецедент [`crate::tls_trust::TrustFields`]: PEM-строки ПЕРВЫЕ →
    /// пути с проверкой безопасной зоны). `None` — обе пусты (mTLS не
    /// запрошен — паритет `GetTLSConfig` `len > 0 || len > 0`).
    pub client_pair: Option<Arc<rustls::sign::CertifiedKey>>,
    /// `servername` (паритет `vless.go:741`: дефолт — servername
    /// родителя; SNI download-стороны).
    pub servername: Option<String>,
    /// `client-fingerprint` (паритет `vless.go:742`: дефолт —
    /// client-fingerprint родителя; профиль формовки ClientHello —
    /// маппинг нодного уровня, прецедент A1). Явный `"none"`/пустая
    /// строка = НЕ задан → дефолт от родителя (конвенция единого
    /// парсера A1 — задокументированное ужесточение
    /// `lo.FromPtrOr`-указателя эталона).
    pub client_fingerprint: Option<String>,
    /// `reuse-settings` (паритет-фоллоу-аут 4а): настройки ВТОРОГО
    /// ядра пула download-стороны (mihomo `DownloadConfig.ReuseConfig`
    /// @ `client.go:288` — `downloadManager`); `None` → вложенного
    /// пула НЕТ: download-сторона едет на upload-аренде
    /// (`onlyRoundTripper`-семантика `getTransport` @ `client.go:336` —
    /// общий транспорт без права закрытия; edge-разрешение эталона —
    /// док [`crate::xhttp_pool`]).
    pub reuse: Option<Box<XmuxSettings>>,
}

impl std::fmt::Debug for XHttpDownloadBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: пин-хеш и mTLS-пара — trust-материал (§2); печатаются
        // только наличия + не-секретные поля (прецедент `TrustFields`).
        f.debug_struct("XHttpDownloadBlock")
            .field("path", &self.path)
            .field("host", &self.host)
            .field("headers_set", &self.headers.is_some())
            .field(
                "max_receive_buffer_per_stream",
                &self.max_receive_buffer_per_stream,
            )
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("alpn", &self.alpn)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("name_cert_verify", &self.name_cert_verify)
            .field("fingerprint_set", &self.fingerprint.is_some())
            .field("client_pair_set", &self.client_pair.is_some())
            .field("servername", &self.servername)
            .field("client_fingerprint", &self.client_fingerprint)
            .field("reuse_set", &self.reuse.is_some())
            .finish()
    }
}

/// Known keys of the block (зеркало `aeris-config`
/// `DOWNLOAD_STRING_FIELDS`/`DOWNLOAD_BOOL_FIELDS`/`DOWNLOAD_INT_FIELDS`/
/// `DOWNLOAD_SPECIAL_FIELDS`/`DOWNLOAD_NESTED_BLOCKS`).
const KNOWN_KEYS: [&str; 21] = [
    "path",
    "host",
    "server",
    "name-cert-verify",
    "fingerprint",
    "certificate",
    "private-key",
    "servername",
    "tls",
    "skip-cert-verify",
    "port",
    "max-receive-buffer-per-stream",
    "headers",
    "reuse-settings",
    "reality-opts",
    "client-fingerprint",
    "alpn",
    "ech-opts",
    "shadow-tls-opts",
    "restls-opts",
    "jls-opts",
];

/// Разобрать `xhttp-opts.download-settings` из декодированного `proxies[]`
/// JSON. Absent/null блока → `None` (нулевая форма терпима — D-66 п.1);
/// присутствующий блок → валидация типов + честные гейты границ
/// (модуль-док). Неизвестные ключи отклоняются (прецедент
/// [`crate::parse_xhttp_opts`]: молчаливый игнор солгал бы о поведении).
///
/// # Errors
/// [`ConnectError::InvalidField`] — неверный тип/шейп поля;
/// [`ConnectError::Unsupported`] — XMUX-развилка (вложенный
/// `reuse-settings`), security-аддоны без парсера на download-уровне
/// или `client-fingerprint` вне реестра (единый парсер A1);
/// [`ConnectError::Tls`] — неразобранная mTLS-пара / путь вне
/// безопасной зоны (прецедент [`crate::tls_trust::TrustFields::parse`]).
pub(crate) fn parse_download_settings(
    obj: &Map<String, Value>,
) -> Result<Option<Box<XHttpDownloadBlock>>, ConnectError> {
    let value = match obj.get("xhttp-opts") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v,
    };
    // Шейп `xhttp-opts` (маппинг) уже проверен `parse_xhttp_opts` —
    // здесь терпимость к не-маппингу не нужна, но и дублировать гейт
    // нечего: инертная ветка.
    let xhttp = match value {
        Value::Object(map) => map,
        _ => return Ok(None),
    };
    let block_value = match xhttp.get("download-settings") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let block = block_value
        .as_object()
        .ok_or(ConnectError::InvalidField(PREFIX))?;

    // Неизвестные ключи отклоняются.
    for key in block.keys() {
        if !KNOWN_KEYS.contains(&key.as_str()) {
            return Err(ConnectError::InvalidField(PREFIX));
        }
    }

    // Границы (честный отказ ДО сети): security-аддоны — без
    // парсера на download-уровне (эталон консумирует — долг паритета
    // зафиксирован). Явный null = НЕ задан (D-66 п.1). Вложенный
    // `reuse-settings` — разобран (паритет-фоллоу-аут 4а — ВТОРОЕ
    // ядро пула, [`crate::xhttp_pool`]).
    for key in [
        "ech-opts",
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "reality-opts",
    ] {
        if !matches!(block.get(key), None | Some(Value::Null)) {
            return Err(ConnectError::Unsupported(
                "xhttp download-settings security add-ons (no parser at the download level)",
            ));
        }
    }

    // Вложенный `reuse-settings` (паритет-фоллоу-аут 4а): настройки
    // ВТОРОГО ядра пула (mihomo `downloadManager` @ `client.go:288`);
    // нулевая форма терпима (D-66 п.1 — `None` → download-сторона на
    // upload-аренде, `onlyRoundTripper`-семантика).
    let reuse = crate::xhttp_pool::parse_xmux_block(
        block.get("reuse-settings"),
        "proxies[].xhttp-opts.download-settings.reuse-settings",
    )?
    .map(Box::new);

    // Строки: `null`/отсутствие/пустая строка → `None` (дефолт от
    // родителя при резолве; паритет `lo.FromPtrOr` — пустая POINTER-
    // строка эталона ведёт себя как дефолт в ветках host/downloadHost;
    // задокументированное ужесточение для path/headers: пустое =
    // отсутствие).
    let string_field = |key: &str| crate::optional_nonempty_str(block, key, PREFIX);
    let path = string_field("path")?;
    let host = string_field("host")?;
    let server = string_field("server")?;
    let name_cert_verify = string_field("name-cert-verify")?;
    let servername = string_field("servername")?;

    // `fingerprint`: шейп-паритет `NewFingerprintVerifier` (прецедент
    // `TrustFields::parse` — срезание ':' → трим → hex → 32 байта).
    let fingerprint = match string_field("fingerprint")? {
        None => None,
        Some(fp) => match crate::tls_trust::parse_fingerprint(&fp) {
            Ok(bytes) => Some(bytes),
            Err(()) => return Err(ConnectError::InvalidField(PREFIX)),
        },
    };

    // `certificate` + `private-key`: mTLS-пара АТОМАРНА (модуль-док) —
    // загрузка на разборе (прецедент `TrustFields::parse`: ошибка
    // пары/пути падает на загрузке конфига).
    let certificate = string_field("certificate")?;
    let private_key = string_field("private-key")?;
    let client_pair =
        crate::tls_trust::load_client_pair(certificate.as_deref(), private_key.as_deref())
            .map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))?;

    // `client-fingerprint`: единый парсер A1 (реестр fail-closed);
    // тип проверяется ЯВНО (парсер молча игнорирует не-строки — здесь
    // не молчим).
    match block.get("client-fingerprint") {
        None | Some(Value::Null | Value::String(_)) => {}
        Some(_) => return Err(ConnectError::InvalidField(PREFIX)),
    }
    let client_fingerprint = crate::parse_client_fingerprint(block)?;

    // Строгий bool в три состояния (отсутствие ≠ `false` — дефолт от
    // родителя): `tls`, `skip-cert-verify`.
    let tri_bool = |key: &str| -> Result<Option<bool>, ConnectError> {
        match block.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(ConnectError::InvalidField(PREFIX)),
        }
    };
    let tls = tri_bool("tls")?;
    let skip_cert_verify = tri_bool("skip-cert-verify")?;

    // Целые (оркл — Go `int`): `port`, `max-receive-buffer-per-stream`.
    let optional_i64 = |key: &str| -> Result<Option<i64>, ConnectError> {
        match block.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_i64()
                .map(Some)
                .ok_or(ConnectError::InvalidField(PREFIX)),
        }
    };
    let port = optional_i64("port")?;
    let max_receive_buffer_per_stream = optional_i64("max-receive-buffer-per-stream")?;

    // `alpn`: последовательность строк (прецедент `optional_str_array`:
    // пустой массив — присутствующее значимое значение).
    let alpn = crate::optional_str_array(block, "alpn", PREFIX)?;

    // `headers`: map[string]string — дедуп канонических ключей +
    // валидация значений (зеркало основного блока `parse_xhttp_opts`).
    let mut headers = None;
    if let Some(headers_value) = block.get("headers").filter(|v| !v.is_null()) {
        let map = headers_value
            .as_object()
            .ok_or(ConnectError::InvalidField(PREFIX_HEADERS))?;
        let mut seen: Vec<String> = Vec::with_capacity(map.len());
        let mut parsed: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in map {
            let canonical = crate::canonical_header_key(key, PREFIX_HEADERS)?;
            if seen.contains(&canonical) {
                return Err(ConnectError::InvalidField(PREFIX_HEADERS));
            }
            seen.push(canonical);
            let value = value
                .as_str()
                .ok_or(ConnectError::InvalidField(PREFIX_HEADERS))?;
            crate::validate_header_value(value, PREFIX_HEADERS)?;
            parsed.insert(key.clone(), value.to_owned());
        }
        // Пустая карта = отсутствие (модуль-док: задокументированное
        // ужесточение семантики `lo.FromPtrOr`-указателя).
        headers = (!parsed.is_empty()).then_some(parsed);
    }

    Ok(Some(Box::new(XHttpDownloadBlock {
        path,
        host,
        headers,
        max_receive_buffer_per_stream,
        server,
        port,
        tls,
        alpn,
        skip_cert_verify,
        name_cert_verify,
        fingerprint,
        client_pair,
        servername,
        client_fingerprint,
        reuse,
    })))
}

/// Download-сервер с дефолтом от родителя (паритет `lo.FromPtrOr`,
/// `vless.go:732`).
pub(crate) fn download_server<'a>(ds: &'a XHttpDownloadBlock, spec: &'a NodeSpec) -> &'a str {
    ds.server.as_deref().unwrap_or(spec.server.as_str())
}

/// Download-порт с дефолтом от родителя (паритет `vless.go:733`);
/// вне диапазона `u16` — отказ (оркл-порт — Go `int`; диал на
/// не-порт немыслим — fail-closed).
///
/// # Errors
/// [`ConnectError::InvalidField`] при port вне 1..=65535.
pub(crate) fn download_port(ds: &XHttpDownloadBlock, spec: &NodeSpec) -> Result<u16, ConnectError> {
    match ds.port {
        None => Ok(spec.port),
        Some(port) => {
            let converted = u16::try_from(port).map_err(|_| {
                ConnectError::InvalidField("proxies[].xhttp-opts.download-settings.port")
            })?;
            if converted == 0 {
                return Err(ConnectError::InvalidField(
                    "proxies[].xhttp-opts.download-settings.port",
                ));
            }
            Ok(converted)
        }
    }
}

/// Download-SNI с дефолтом от родителя (паритет `vless.go:741`
/// `downloadServerName`).
pub(crate) fn download_servername(ds: &XHttpDownloadBlock, spec: &NodeSpec) -> Option<String> {
    ds.servername.clone().or_else(|| spec.server_name.clone())
}

/// Trust-набор download-стороны: КАЖДОЕ поле с дефолтом от родителя
/// (паритет `vless.go:736-740` — независимые `lo.FromPtrOr` на поле;
/// mTLS-пара — атомарна: модуль-док).
pub(crate) fn download_trust(
    ds: &XHttpDownloadBlock,
    spec: &NodeSpec,
) -> crate::tls_trust::TrustFields {
    crate::tls_trust::TrustFields {
        skip_cert_verify: ds.skip_cert_verify.unwrap_or(spec.trust.skip_cert_verify),
        fingerprint: ds.fingerprint.or(spec.trust.fingerprint),
        name_cert_verify: ds
            .name_cert_verify
            .clone()
            .or_else(|| spec.trust.name_cert_verify.clone()),
        client_pair: ds
            .client_pair
            .clone()
            .or_else(|| spec.trust.client_pair.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Минимальная vless-спека с `xhttp-opts` (карта для разбора).
    fn card_with(download: Value) -> Value {
        serde_json::json!({
            "name": "t",
            "type": "vless",
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1",
            "port": 443,
            "tls": true,
            "network": "xhttp",
            "xhttp-opts": { "download-settings": download },
        })
    }

    fn spec_with(download: Value) -> NodeSpec {
        NodeSpec::from_proxy_json(
            &card_with(download),
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека")
    }

    fn target() -> crate::TargetSpec {
        crate::TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        }
    }

    // -- нулевая форма -----------------------------------------------

    #[test]
    fn absent_or_null_block_is_none() {
        // Нет xhttp-opts / нет блока / явный null — всё инертно (D-66 п.1).
        let no_xhttp = serde_json::json!({
            "name": "t", "type": "vless",
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1", "port": 443, "tls": true, "network": "xhttp",
        });
        assert!(
            parse_download_settings(no_xhttp.as_object().expect("объект"))
                .expect("разбор")
                .is_none()
        );
        let null_block = spec_with(Value::Null);
        assert!(null_block.xhttp_download.is_none(), "null-блок инертен");
    }

    #[test]
    fn block_parses_inert_across_networks() {
        // Инертность вне `network: xhttp` (семантика mihomo: поле
        // структуры используется только своей веткой dispatch —
        // прецедент `xhttp_opts_full_block_parses_inert_across_networks`).
        let mut card = card_with(serde_json::json!({ "path": "/dl" }));
        card["network"] = serde_json::json!("tcp");
        let spec = NodeSpec::from_proxy_json(&card, target()).expect("спека");
        assert!(
            spec.xhttp_download.is_some(),
            "блок парсится независимо от сети (консумпция — XHTTP-ветвью)"
        );
    }

    // -- полный блок ---------------------------------------------------

    #[test]
    fn full_block_parses() {
        let spec = spec_with(serde_json::json!({
            "path": "/dl",
            "host": "dl.example",
            "server": "dl.example",
            "port": 8443,
            "tls": true,
            "servername": "dl.sni",
            "client-fingerprint": "chrome",
            "alpn": ["h2"],
            "skip-cert-verify": false,
            "name-cert-verify": "cdn.example",
            "max-receive-buffer-per-stream": 4096,
        }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert_eq!(ds.path.as_deref(), Some("/dl"));
        assert_eq!(ds.host.as_deref(), Some("dl.example"));
        assert_eq!(ds.server.as_deref(), Some("dl.example"));
        assert_eq!(ds.port, Some(8443));
        assert_eq!(ds.tls, Some(true));
        assert_eq!(ds.servername.as_deref(), Some("dl.sni"));
        assert_eq!(ds.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(ds.alpn.as_deref(), Some(&["h2".to_owned()][..]));
        assert_eq!(ds.skip_cert_verify, Some(false));
        assert_eq!(ds.name_cert_verify.as_deref(), Some("cdn.example"));
        assert_eq!(ds.max_receive_buffer_per_stream, Some(4096));
        // Отсутствующие поля — `None` (дефолт от родителя при резолве).
        assert!(ds.fingerprint.is_none());
        assert!(ds.client_pair.is_none());
    }

    #[test]
    fn empty_strings_are_absent() {
        // Пустая строка = отсутствие (домашний паттерн; задокументированное
        // ужесточение `lo.FromPtrOr`-указателя — модуль-док).
        let spec = spec_with(serde_json::json!({
            "path": "", "server": "", "servername": "",
        }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert!(ds.path.is_none() && ds.server.is_none() && ds.servername.is_none());
    }

    // -- гейты границ ----------------------------------------------------

    #[test]
    fn nested_reuse_is_parsed() {
        // Паритет-фоллоу-аут 4а (решение владельца 01.01 «A — полный
        // паритет»): вложенный `reuse-settings` — ВТОРОЕ ядро пула
        // (паритет `downloadManager` @ `client.go:288`): блок
        // разобран в `ds.reuse`.
        let spec = spec_with(serde_json::json!({
            "path": "/dl",
            "reuse-settings": { "max-connections": "4" }
        }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        let reuse = ds.reuse.as_deref().expect("вложенный блок разобран");
        assert_eq!(
            reuse.max_connections,
            aeris_xhttp::range::Range { from: 4, to: 4 }
        );
        // Пустой вложенный блок — все дефолты (`"0"` = не ограничен).
        let spec = spec_with(serde_json::json!({ "reuse-settings": {} }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        let reuse = ds.reuse.as_deref().expect("пустой блок разобран");
        assert_eq!(
            reuse.max_connections,
            aeris_xhttp::range::Range { from: 0, to: 0 }
        );
        // Мусор вложенного блока — отказ (fail-closed).
        let err_card = card_with(serde_json::json!({ "reuse-settings": { "max-conn": "4" } }));
        assert!(NodeSpec::from_proxy_json(&err_card, target()).is_err());
        // Явный null вложенного reuse-settings — НЕ задан (D-66 п.1):
        // download-сторона едет на upload-аренде
        // (`onlyRoundTripper`-семантика @ `client.go:336`).
        let spec = spec_with(serde_json::json!({ "path": "/dl", "reuse-settings": null }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert!(ds.reuse.is_none(), "null-блок инертен");
    }

    #[test]
    fn nested_security_addons_are_unsupported() {
        // Парсеров на download-уровне НЕТ (эталон консумирует — долг
        // паритета зафиксирован): каждый аддон — честный отказ.
        for key in [
            "ech-opts",
            "shadow-tls-opts",
            "restls-opts",
            "jls-opts",
            "reality-opts",
        ] {
            let card = card_with(serde_json::json!({ key: {} }));
            let err = match NodeSpec::from_proxy_json(&card, target()) {
                Err(err) => err,
                Ok(_) => panic!("аддон {key} отклоняется"),
            };
            assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
            // Явный null — НЕ задан.
            let null_card = card_with(serde_json::json!({ key: null }));
            let spec = NodeSpec::from_proxy_json(&null_card, target()).expect("null-аддон инертен");
            assert!(spec.xhttp_download.is_some());
        }
    }

    // -- шейп -------------------------------------------------------------

    #[test]
    fn unknown_keys_refused() {
        let card = card_with(serde_json::json!({ "nope": 1 }));
        let err = NodeSpec::from_proxy_json(&card, target()).expect_err("неизвестный ключ");
        assert!(matches!(err, ConnectError::InvalidField(_)), "{err}");
    }

    #[test]
    fn bad_types_refused() {
        // Строковое поле — не строка.
        let card = card_with(serde_json::json!({ "server": 42 }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // port — не целое.
        let card = card_with(serde_json::json!({ "port": "443" }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // tls — не bool.
        let card = card_with(serde_json::json!({ "tls": "yes" }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // alpn — не последовательность строк.
        let card = card_with(serde_json::json!({ "alpn": [1] }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
    }

    #[test]
    fn headers_dedup_and_value_validation() {
        // Два сырых ключа одной канонической формы — конфликт (прецедент
        // основного блока).
        let card = card_with(serde_json::json!({
            "headers": { "X-Custom": "a", "x-custom": "b" }
        }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // Значение с управляющим байтом — инъекция отклоняется.
        let card = card_with(serde_json::json!({
            "headers": { "X-Custom": "a\r\nInjected: 1" }
        }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // Пустая карта = отсутствие (модуль-док).
        let spec = spec_with(serde_json::json!({ "headers": {} }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert!(ds.headers.is_none());
    }

    #[test]
    fn fingerprint_shape_and_registry() {
        // Валидный SHA-256 пин (32 байта hex).
        let pin = "AA".repeat(32);
        let spec = spec_with(serde_json::json!({ "fingerprint": pin }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert!(ds.fingerprint.is_some());
        // Мусорная форма — отказ (паритет `NewFingerprintVerifier`).
        let card = card_with(serde_json::json!({ "fingerprint": "zzz" }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
        // client-fingerprint вне реестра — отказ (единый парсер A1).
        let card = card_with(serde_json::json!({ "client-fingerprint": "no-such-browser" }));
        let err = NodeSpec::from_proxy_json(&card, target()).expect_err("вне реестра");
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
        // Не-строка client-fingerprint — отказ (явная проверка типа).
        let card = card_with(serde_json::json!({ "client-fingerprint": 42 }));
        assert!(NodeSpec::from_proxy_json(&card, target()).is_err());
    }

    // -- резолв дефолтов ---------------------------------------------------

    #[test]
    fn defaults_come_from_parent() {
        let spec = spec_with(serde_json::json!({}));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        // Пустой блок — ВСЕ дефолты от родителя (паритет `lo.FromPtrOr`).
        assert_eq!(download_server(ds, &spec), "127.0.0.1");
        assert_eq!(download_port(ds, &spec).expect("порт"), 443);
        assert!(download_servername(ds, &spec).is_none());
        let trust = download_trust(ds, &spec);
        assert!(!trust.is_active());
    }

    #[test]
    fn overrides_take_precedence() {
        let spec = spec_with(serde_json::json!({
            "server": "dl.example", "port": 8443, "servername": "dl.sni",
        }));
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        assert_eq!(download_server(ds, &spec), "dl.example");
        assert_eq!(download_port(ds, &spec).expect("порт"), 8443);
        assert_eq!(download_servername(ds, &spec).as_deref(), Some("dl.sni"));
    }

    #[test]
    fn port_out_of_range_refused() {
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(70000),
            serde_json::json!(0),
        ] {
            let spec = spec_with(serde_json::json!({ "port": bad }));
            let ds = spec.xhttp_download.as_deref().expect("блок разобран");
            assert!(download_port(ds, &spec).is_err(), "порт {bad} отклоняется");
        }
    }

    #[test]
    fn trust_defaults_from_parent_per_field() {
        // Родитель: skip-cert-verify + name-cert-verify; блок: только
        // skip-cert-verify=false — остальные поля наследуются.
        let card = serde_json::json!({
            "name": "t", "type": "vless",
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1", "port": 443, "tls": true, "network": "xhttp",
            "skip-cert-verify": true,
            "name-cert-verify": "cdn.example",
            "xhttp-opts": { "download-settings": { "skip-cert-verify": false } },
        });
        let spec = NodeSpec::from_proxy_json(&card, target()).expect("спека");
        let ds = spec.xhttp_download.as_deref().expect("блок разобран");
        let trust = download_trust(ds, &spec);
        assert!(!trust.skip_cert_verify, "переопределение блока побеждает");
        assert_eq!(
            trust.name_cert_verify.as_deref(),
            Some("cdn.example"),
            "дефолт от родителя"
        );
        assert!(trust.is_active());
    }
}
