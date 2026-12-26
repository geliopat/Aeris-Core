//! Shared ECH module (Mihomo `ECHOptions` @ `af0c8cd6`
//! `adapter/outbound/ech.go`): парсинг блока `ech-opts` и резолв
//! ECH-режима для TLS-конструкции.
//!
//! Извлечён из [`crate::hysteria2`] (срез A4.4) в общий модуль
//! диспетчера (срез A5, D-A5-8): обе протокольные плоскости
//! (Hysteria2/TUIC) используют ОДИН и тот же mihomo-структуру
//! `ECHOptions` — семантика идентична (enable-гейт, base64-декод при
//! парсинге, приоритет статика→DNS, имя DNS-вопроса
//! `query-server-name ?? sni ?? server`).
//!
//! # ECH-режим (паритет A4.4)
//!
//! * **Гейт** ([`crate::enable_gated`]): блок активен ТОЛЬКО при
//!   `enable: true`; `enable: false`/отсутствие = инертен (`None` —
//!   поля игнорируются, семантика референса).
//! * **Парсинг** ([`parse_ech`], D-A4.4-1): `config` — строка
//!   (base64 std-декод ПРИ ПАРСИНГЕ, ранняя валидация; невалидный
//!   base64 — включая отсутствие паддинга, паритет Go
//!   `base64.StdEncoding` — проверено эмпирически 26.12 →
//!   [`ConnectError::InvalidField`]); `query-server-name` — строка
//!   (пустая = нет перекрытия, паритет `!= ""` mihomo).
//! * **Инъекция** (D-A4.4-4): [`resolve_ech_mode`] → байты
//!   (статика `config` / динамический DNS HTTPS/SVCB тип 65) →
//!   `EchConfig::new(list, ALL_SUPPORTED_SUITES)` → `EchMode::Enable`;
//!   ECH входит в КОНСТРУКЦИЮ `ClientConfig` (пост-фактум-инъекция
//!   невозможна в rustls-форке). GREASE не экспонируется (механизм
//!   форка; mihomo не использует).
//!
//! # Secret hygiene
//!
//! ECHConfigList — публичные данные DNS-зоны (не секрет), но
//! объёмные: [`EchSpec`] `Debug` печатает только длину (гигиена §2).

use crate::ConnectError;

/// ECH spec (Mihomo `ECHOptions` @ `af0c8cd6` `adapter/outbound/ech.go`;
/// срез A4.4): активен ТОЛЬКО при `enable: true` (гейт —
/// [`crate::enable_gated`]); иначе инертен (`None` — семантика
/// референса: поля игнорируются при выключенном блоке).
///
/// Приоритет источника байтов (D-A4.4-2, паритет mihomo):
/// непустой `config` (декодированный ECHConfigList) → статика;
/// `None` → динамический DNS-путь (HTTPS/SVCB, тип 65).
#[derive(Clone, Default)]
pub struct EchSpec {
    /// Декодированный ECHConfigList (Mihomo `config`, base64 std —
    /// декод при парсинге, D-A4.4-1). `None` (пустая/отсутствующая
    /// строка — паритет `!= ""`-гейта mihomo) → DNS-путь. Публичные
    /// данные DNS-зоны (не секрет), но объёмные — Debug печатает
    /// только длину.
    pub config: Option<Vec<u8>>,
    /// Перекрытие имени DNS-вопроса (Mihomo `query-server-name`);
    /// пустая строка = нет перекрытия (паритет `!= ""` mihomo).
    pub query_server_name: Option<String>,
}

impl std::fmt::Debug for EchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // ECHConfigList — не секрет (публичные данные DNS-зоны), но
        // объёмный: диагностика печатает длину только (гигиена §2).
        f.debug_struct("EchSpec")
            .field(
                "config",
                &self.config.as_ref().map(|c| format!("<{} bytes>", c.len())),
            )
            .field("query_server_name", &self.query_server_name)
            .finish()
    }
}

/// Разбор блока `ech-opts` (mihomo `ECHOptions` @ `af0c8cd6`): активен
/// ТОЛЬКО при `enable: true` (гейт референса — [`crate::enable_gated`]);
/// иначе инертен (`None` — поля игнорируются, семантика референса).
///
/// Base64-декод `config` — ПРИ ПАРСИНГЕ (ранняя валидация, D-A4.4-1):
/// невалидный base64 (включая отсутствие паддинга — паритет Go
/// `base64.StdEncoding`, проверено эмпирически 26.12) →
/// [`ConnectError::InvalidField`]. Пустая строка → `None` (динамический
/// DNS-путь, паритет `!= ""`-гейта mihomo).
///
/// # Errors
/// [`ConnectError::InvalidField`] — шейп/тип полей (`config`,
/// `query-server-name` — строки; не-булев `enable` — гейт).
pub(crate) fn parse_ech(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<EchSpec>, ConnectError> {
    if !crate::enable_gated(obj, "ech-opts", "ech-opts")? {
        return Ok(None);
    }
    // `enable: true` ⇒ блок — объект (иначе enable_gated уже вернул
    // InvalidField).
    let block = obj
        .get("ech-opts")
        .and_then(serde_json::Value::as_object)
        .expect("enable_gated(true) ⇒ объект");

    // config: строка (base64 std-декод; пустая → None = DNS-путь).
    // Невалидный base64 → InvalidField (ранняя валидация).
    let config = match block.get("config") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            use base64::Engine as _;
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map_err(|_| ConnectError::InvalidField("proxies[].ech-opts.config"))?,
            )
        }
        Some(_) => {
            return Err(ConnectError::InvalidField("proxies[].ech-opts.config"));
        }
    };

    // query-server-name: строка (пустая → None — паритет `!= ""`
    // mihomo: перекрытие имени DNS-вопроса).
    let query_server_name = match block.get("query-server-name") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ConnectError::InvalidField(
                "proxies[].ech-opts.query-server-name",
            ));
        }
    };

    Ok(Some(EchSpec {
        config,
        query_server_name,
    }))
}

/// Resolve the ECH mode for a node (D-A4.4-4). `None` — ech-opts инертен
/// (TLS без ECH; семантика референса). Иначе байты (статика `config` /
/// динамический DNS-путь) → `EchConfig::new(list, ALL_SUPPORTED_SUITES)`
/// → `EchMode::Enable`. GREASE НЕ экспонируется (механизм форка; mihomo
/// не использует — задокументировано).
///
/// `server_name` — имя-DNS-вопроса для динамического пути:
/// `ech.query_server_name ?? server_name` (вызывающая сторона передаёт
/// `sni ?? server` — паритет mihomo `tlsConfig.ServerName`).
///
/// Блокирующий DNS-резолв — внутри `spawn_blocking` (aeris-dns —
/// blocking std IO; прецедент transports-дока).
///
/// # Errors
/// [`ConnectError::InvalidField`] (`proxies[].ech-opts.config`) —
/// невалидный/несовместимый ECHConfigList (ошибка конфиг-формы,
/// обнаруженная на коннекте; источник байтов — статика или DNS — на
/// маппинг не влияет); [`ConnectError::Resolve`] — DNS-провал/нет
/// записи (маппинг: NoConfig→NotFound, NoServers→AddrNotAvailable,
/// AllServersFailed/JoinError→Other — по образцу `resolve_server`).
pub async fn resolve_ech_mode(
    ech: Option<&EchSpec>,
    server_name: &str,
) -> Result<Option<rustls::client::EchMode>, ConnectError> {
    let Some(ech) = ech else {
        return Ok(None);
    };
    let bytes: Vec<u8> = match ech.config.as_deref() {
        // Статический путь: готовые байты спеки (паритет mihomo
        // `config != ""` → статика; декод выполнен при парсинге).
        Some(bytes) => bytes.to_vec(),
        // Динамический путь: DNS HTTPS/SVCB (тип 65) по имени
        // query-server-name ?? server_name (D-A4.4-2).
        None => {
            let name = ech
                .query_server_name
                .as_deref()
                .unwrap_or(server_name)
                .to_owned();
            tokio::task::spawn_blocking(move || aeris_dns::resolve_ech_config(&name))
                .await
                // JoinError — паника внутри резолва (баг, не сетевой
                // сбой): fail-closed как провал резолва, никогда — тихий
                // успех.
                .map_err(|_| ConnectError::Resolve(std::io::ErrorKind::Other))?
                .map_err(map_ech_resolve_error)?
        }
    };
    let config = rustls::client::EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(bytes),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|_| ConnectError::InvalidField("proxies[].ech-opts.config"))?;
    Ok(Some(rustls::client::EchMode::Enable(config)))
}

/// [`aeris_dns::EchResolveError`] → [`ConnectError::Resolve`] (образец
/// `resolve_server`: типизированный io::ErrorKind; текст паритета
/// «no ECH config found in DNS records» живёт в DNS-крейте).
fn map_ech_resolve_error(err: aeris_dns::EchResolveError) -> ConnectError {
    match err {
        aeris_dns::EchResolveError::NoConfig => ConnectError::Resolve(std::io::ErrorKind::NotFound),
        aeris_dns::EchResolveError::NoServers => {
            ConnectError::Resolve(std::io::ErrorKind::AddrNotAvailable)
        }
        aeris_dns::EchResolveError::AllServersFailed(_) => {
            ConnectError::Resolve(std::io::ErrorKind::Other)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests (парсинг/резолв ECH — D-54; фикстуры — дублирование тестовое,
// не API; прецедент A4.4)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// JSON-объект с блоком `ech-opts` (прямой вызов [`parse_ech`]).
    fn ech_obj(block: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        map.insert("ech-opts".into(), block);
        map
    }

    /// Валидный рукоделный EchConfigList — тот же лэйаут, что фикстур
    /// в aeris-tls (V18 0xFE0D, kem P256 0x0010, HKDF-SHA256 0x0001,
    /// AES-128-GCM 0x0001, public_name "example.com", без расширений;
    /// конструкция валидирует совместимость юит, не ключи).
    /// Дублирование фикстура между крейтами — тестовое (не API).
    fn ech_fixture() -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(0x00); // config_id
        contents.extend_from_slice(&[0x00, 0x10]); // kem: DHKEM_P256_HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x41]); // public_key length: 65
        contents.push(0x04); // uncompressed P-256 point format
        contents.extend(std::iter::repeat_n(0u8, 64)); // placeholder key bytes
        contents.extend_from_slice(&[0x00, 0x04]); // suites list length: 4
        contents.extend_from_slice(&[0x00, 0x01]); // kdf: HKDF_SHA256
        contents.extend_from_slice(&[0x00, 0x01]); // aead: AES_128_GCM
        contents.push(0x00); // maximum_name_length
        contents.push(0x0B); // public_name length: 11
        contents.extend_from_slice(b"example.com");
        contents.extend_from_slice(&[0x00, 0x00]); // no extensions
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0xFE, 0x0D]); // EchVersion::V18
        payload.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        payload.extend_from_slice(&contents);
        let mut list = Vec::new();
        list.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        list.extend_from_slice(&payload);
        list
    }

    /// X448-вариант фикстура (kem 0x0021 — НЕТ в ALL_SUPPORTED_SUITES
    /// форка) → NoCompatibleConfig при конструкции.
    fn ech_fixture_x448() -> Vec<u8> {
        let mut bytes = ech_fixture();
        // kem_id: байты [2..4] содержимого — сдвиг: list(2) + version(2)
        // + contents_len(2) + config_id(1) = позиция kem.
        bytes[7..9].copy_from_slice(&[0x00, 0x21]);
        bytes
    }

    #[test]
    fn a44_ech_parse_inert_variants() {
        // absent / null / enable:false / пустой блок / контент без
        // enable — всё инертно (None; семантика референса).
        for block in [
            json!(null),
            json!({ "enable": false }),
            json!({}),
            json!({ "config": "YWJjZA==" }),
        ] {
            let map = if block.is_null() {
                serde_json::Map::new() // блок отсутствует
            } else {
                ech_obj(block.clone())
            };
            assert!(parse_ech(&map).expect("inert").is_none(), "{block}");
        }
    }

    #[test]
    fn a44_ech_parse_static_config() {
        // "YWJjZA==" → байты "abcd" (декод при парсинге, D-A4.4-1).
        let ech = parse_ech(&ech_obj(json!({ "enable": true, "config": "YWJjZA==" })))
            .expect("ok")
            .expect("active");
        assert_eq!(ech.config, Some(b"abcd".to_vec()));
        assert_eq!(ech.query_server_name, None);
    }

    #[test]
    fn a44_ech_parse_empty_config_is_dns_path() {
        // Пустая строка → None (динамический путь; паритет != "" mihomo).
        let ech = parse_ech(&ech_obj(json!({ "enable": true, "config": "" })))
            .expect("ok")
            .expect("active");
        assert_eq!(ech.config, None);
        // Отсутствующий config → тоже None.
        let ech = parse_ech(&ech_obj(json!({ "enable": true })))
            .expect("ok")
            .expect("active");
        assert_eq!(ech.config, None);
        // null config → None.
        let ech = parse_ech(&ech_obj(json!({ "enable": true, "config": null })))
            .expect("ok")
            .expect("active");
        assert_eq!(ech.config, None);
    }

    #[test]
    fn a44_ech_parse_query_server_name() {
        // Строка → Some; пустая → None (паритет != ""); не-строка →
        // InvalidField.
        let ech = parse_ech(&ech_obj(
            json!({ "enable": true, "query-server-name": "ech.example" }),
        ))
        .expect("ok")
        .expect("active");
        assert_eq!(ech.query_server_name, Some("ech.example".to_owned()));
        let ech = parse_ech(&ech_obj(json!({ "enable": true, "query-server-name": "" })))
            .expect("ok")
            .expect("active");
        assert_eq!(ech.query_server_name, None);
        // null → None (паритет отсутствующего).
        let ech = parse_ech(&ech_obj(
            json!({ "enable": true, "query-server-name": null }),
        ))
        .expect("ok")
        .expect("active");
        assert_eq!(ech.query_server_name, None);
        let err =
            parse_ech(&ech_obj(json!({ "enable": true, "query-server-name": 42 }))).unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.query-server-name")
        ));
    }

    #[test]
    fn a44_ech_parse_invalid_base64_rejected() {
        // Паритет Go base64.StdEncoding (проверено эмпирически 26.12):
        // "abc" (нет паддинга), "!!!!" (алфавит), "YQ" (длина 2 без
        // паддинга) — ВСЕ невалидны → InvalidField при парсинге.
        for bad in ["abc", "!!!!", "YQ"] {
            let err = parse_ech(&ech_obj(json!({ "enable": true, "config": bad }))).unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].ech-opts.config")),
                "expected InvalidField for {bad:?}, got {err:?}"
            );
        }
        // Валидный с паддингом — ок.
        parse_ech(&ech_obj(json!({ "enable": true, "config": "abc=" }))).expect("padded base64 ok");
        // Не-строка config → InvalidField.
        let err = parse_ech(&ech_obj(json!({ "enable": true, "config": 123 }))).unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[test]
    fn a44_ech_spec_debug_prints_length_only() {
        // ECHConfigList — объёмные публичные данные: Debug печатает
        // длину, не содержимое (гигиена диагностики).
        let ech = EchSpec {
            config: Some(ech_fixture()),
            query_server_name: Some("ech.example".to_owned()),
        };
        let dbg = format!("{ech:?}");
        assert!(dbg.contains(&format!("<{} bytes>", ech_fixture().len())));
        assert!(dbg.contains("ech.example"));
        assert!(!dbg.contains("example.com"));
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_inert() {
        // Инертный спек → None (обычный TLS без ECH).
        assert!(
            resolve_ech_mode(None, "node.example")
                .await
                .expect("inert")
                .is_none()
        );
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_static_valid() {
        // Статические байты (валидный фикстур) → Some(EchMode).
        let ech = EchSpec {
            config: Some(ech_fixture()),
            query_server_name: None,
        };
        let mode = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .expect("valid fixture");
        assert!(mode.is_some());
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_static_invalid() {
        // Мусорные байты → EchConfig::new отклоняет → InvalidField.
        let ech = EchSpec {
            config: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            query_server_name: None,
        };
        let err = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[tokio::test]
    async fn a44_resolve_ech_mode_incompatible_suite() {
        // X448-юита вне ALL_SUPPORTED_SUITES → NoCompatibleConfig →
        // InvalidField (ошибка конфиг-формы).
        let ech = EchSpec {
            config: Some(ech_fixture_x448()),
            query_server_name: None,
        };
        let err = resolve_ech_mode(Some(&ech), "node.example")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].ech-opts.config")
        ));
    }

    #[test]
    fn a44_map_ech_resolve_error_kinds() {
        // DNS-ошибки → Resolve-вариант (образец resolve_server).
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::NoConfig),
            ConnectError::Resolve(std::io::ErrorKind::NotFound)
        ));
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::NoServers),
            ConnectError::Resolve(std::io::ErrorKind::AddrNotAvailable)
        ));
        assert!(matches!(
            map_ech_resolve_error(aeris_dns::EchResolveError::AllServersFailed("x".into())),
            ConnectError::Resolve(std::io::ErrorKind::Other)
        ));
    }
}
