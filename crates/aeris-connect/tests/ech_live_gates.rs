//! Живые ELEVATED-нейтральные гейты ECH-приёмки TUIC/AnyTLS (срез d5)
//! против эталонного mihomo-пира с РЕАЛЬНОЙ ECH-терминацией.
//!
//! Гейт (D-35): `AERIS_ECH_STAND=1` + материал стенда (ниже); без
//! переменных — явный SKIP (NO-OP), тесты НЕ падают.
//!
//! # Стенд (как поднять)
//!
//! Пир — mihomo, собранный из эталонных исходников (`MetaCubeX/mihomo`,
//! проверенный коммит `af0c8cd6`; эталонный `FlClashCore.exe`
//! непригоден как самостоятельный пир: запускается только с IPC-трубой
//! GUI `\\.\pipe\FlClashCore_<guid>` — факт из командной строки
//! процесса-службы)..TreeIsolated: сборка в каталог вне дерева
//! (`go build -o <stand>\mihomo.exe .` из клона).
//!
//! 1. **ECH-ключи**: `mihomo.exe generate ech-keypair <sni>` →
//!    `Config:` (base64 ECHConfigList — клиенту) + `Key:` (PEM —
//!    серверу `ech-key`). PEM-файл писать БЕЗ хвостовых байтов после
//!    END-строки (`loadECHKey` требует `len(rest)==0`; CRLF роняет
//!    загрузку — факт d5).
//! 2. **Сертификат**: self-signed для `<sni>` (EC P-256, SAN=<sni>).
//! 3. **Конфиг** (`listeners:`-система; ВЕРХНЯЯ секция `tuic-server:`
//!    НЕ маппит `ech-key` — `parseTuicServer` факт d5, ECH TUIC-
//!    сервер достижим только через `listeners:`):
//!
//!    ```yaml
//!    listeners:
//!      - type: tuic
//!        name: ECH-TUIC-STAND
//!        listen: 127.0.0.1
//!        port: '61113'
//!        users: { <uuid>: <password> }
//!        certificate: <stand-cert.pem>
//!        private-key: <stand-key.pem>
//!        ech-key: <stand-ech-key.pem>
//!        alpn: [h3]
//!      - type: anytls
//!        name: ECH-ANYTLS-STAND
//!        listen: 127.0.0.1
//!        port: '61114'
//!        users: { <метка>: <password> }   # аутентификация по
//!                                         # sha256(password)
//!        certificate: <stand-cert.pem>
//!        private-key: <stand-key.pem>
//!        ech-key: <stand-ech-key.pem>
//!    ```
//!
//! 4. **Запуск**: `mihomo.exe -d <stand> -f <stand-config.yaml>`
//!    (путь к ech-key — внутри `-d`-каталога: SAFE_PATHS; иначе путь
//!    вне home/SAFE_PATHS отклоняется — факт d5).
//! 5. **Порты**: :61113/udp (TUIC) + :61114/tcp (AnyTLS) — свободные;
//!    постоянные стенды владельца не затрагиваются.
//!
//! # Векторы (честная наблюдаемость)
//!
//! - TUIC-векторы — прод-путь `tuic_client_tls` + `disable-sni`
//!   (skip-верификатор для self-signed; ECH + disable-sni — оба
//!   механизма применены, краевой кейс D-A5-4/D-A5-8 задокументирован).
//! - AnyTLS-векторы — зондная TLS-конструкция (root store + форковый
//!   `with_ech`): AnyTLS без `disable-sni`, системный траст-стек
//!   self-signed не доверяет; ECH-разрешение эквивалентно прод-пути
//!   (общий `crate::ech`).
//! - Валидный конфиг + сервер С ключом: коннект успешен → ECH-wire-
//!   формат валиден для эталонного парсера (`metacubex/tls@v0.1.9`
//!   `parseECHExt`: malformed → алерт `alertIllegalParameter`).
//! - Чужой ключ: коннект успешен = МЯГКИЙ ОТКАТ эталона к внешнему CH
//!   (`processECHClientHello`: провал расшифровки → `return outer,
//!   nil, nil`, БЕЗ алерта) — вектор НЕРАЗЛИЧИМ от приёмки на уровне
//!   рукопожатия; серверный флаг приёмки (`ConnectionState.
//!   ECHAccepted`) — внутреннее состояние, наружу mihomo не
//!   экспонируется. Честная фиксация: внешняя наблюдаемость приёмки
//!   исчерпана возможностями эталона.
//! - Контроль без ECH: коннект успешен.
//!
//! # Переменные окружения
//!
//! - `AERIS_ECH_STAND=1` — гейт;
//! - `ECH_STAND_CONFIG` — валидный base64 ECHConfigList (обязателен);
//! - `ECH_STAND_CONFIG_WRONG` — base64 CONFIG-а с ЧУЖИМ ключом;
//! - `ECH_STAND_UUID` / `ECH_STAND_PASSWORD` — учётка стенда;
//! - `ECH_STAND_HOST` (дефолт 127.0.0.1), `ECH_STAND_TUIC_PORT`
//!   (дефолт 61113), `ECH_STAND_ANYTLS_PORT` (дефолт 61114),
//!   `ECH_STAND_SNI` (дефолт aeris-ech-test.local);
//! - `ECH_STAND_CERT` — путь PEM сертификата стенда (векторы AnyTLS).
//!
//! Секреты — только через env (файл commit-safe; D-35 гигиена).

use std::sync::Arc;
use std::time::Duration;

use aeris_connect::{
    AnytlsNodeSpec, TargetSpec, TuicNodeSpec, connect_anytls, connect_tuic, tuic_client_tls,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;

/// Жёсткий потолок на коннект-вектор (стенд локальный — задержка
/// аномальна).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------
// Стенд-окружение
// ---------------------------------------------------------------------------

fn gated() -> bool {
    if std::env::var("AERIS_ECH_STAND").is_ok() {
        true
    } else {
        eprintln!("SKIPPED: AERIS_ECH_STAND not set");
        false
    }
}

fn stand_host() -> String {
    std::env::var("ECH_STAND_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned())
}

fn tuic_port() -> u16 {
    std::env::var("ECH_STAND_TUIC_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(61113)
}

fn anytls_port() -> u16 {
    std::env::var("ECH_STAND_ANYTLS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(61114)
}

fn stand_sni() -> String {
    std::env::var("ECH_STAND_SNI").unwrap_or_else(|_| "aeris-ech-test.local".to_owned())
}

fn uuid() -> String {
    std::env::var("ECH_STAND_UUID").expect("ECH_STAND_UUID не задан (учётка стенда)")
}

fn password() -> String {
    std::env::var("ECH_STAND_PASSWORD").expect("ECH_STAND_PASSWORD не задан (учётка стенда)")
}

fn valid_config() -> String {
    std::env::var("ECH_STAND_CONFIG").expect("ECH_STAND_CONFIG не задан (валидный ECHConfigList)")
}

fn wrong_config() -> String {
    std::env::var("ECH_STAND_CONFIG_WRONG").expect("ECH_STAND_CONFIG_WRONG не задан")
}

// ---------------------------------------------------------------------------
// TUIC-векторы (прод-путь tuic_client_tls + disable-sni)
// ---------------------------------------------------------------------------

fn tuic_spec(extra: serde_json::Map<String, serde_json::Value>) -> TuicNodeSpec {
    let mut map = serde_json::Map::new();
    map.insert("uuid".into(), json!(uuid()));
    map.insert("password".into(), json!(password()));
    map.insert("server".into(), json!(stand_host()));
    map.insert("port".into(), json!(tuic_port()));
    map.insert("sni".into(), json!(stand_sni()));
    // Self-signed сертификат стенда: доверие через skip-верификатор
    // (продуктовый путь disable-sni; ECH-механизм не затрагивается).
    map.insert("disable-sni".into(), json!(true));
    for (k, v) in extra {
        map.insert(k, v);
    }
    TuicNodeSpec::from_proxy_json(
        &serde_json::Value::Object(map),
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        },
    )
    .expect("TUIC probe spec parses")
}

async fn tuic_connect_vector(extra: serde_json::Map<String, serde_json::Value>) {
    let spec = tuic_spec(extra);
    let tls = tuic_client_tls(&spec, None, false)
        .await
        .expect("tuic_client_tls (ECH-путь)");
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connect_tuic(&spec, tls))
        .await
        .expect("коннект-таймаут стенда")
        .expect("connect_tuic к ECH-стенду");
    drop(conn);
}

#[tokio::test]
async fn tuic_ech_valid_config_accepted() {
    if !gated() {
        return;
    }
    let mut extra = serde_json::Map::new();
    extra.insert("ech-opts".into(), json!({ "config": valid_config() }));
    tuic_connect_vector(extra).await;
    eprintln!("TUIC VECTOR-1 OK: валидный ECH-конфиг принят эталонным сервером");
}

#[tokio::test]
async fn tuic_ech_wrong_key_graceful_fallback() {
    if !gated() {
        return;
    }
    let mut extra = serde_json::Map::new();
    extra.insert("ech-opts".into(), json!({ "config": wrong_config() }));
    tuic_connect_vector(extra).await;
    eprintln!(
        "TUIC VECTOR-2 OK: чужой ключ — мягкий откат эталона к внешнему CH \
         (метакс/tls v0.1.9: провал расшифровки → outer, БЕЗ алерта; \
         неразличимо от приёмки на уровне рукопожатия)"
    );
}

#[tokio::test]
async fn tuic_ech_control_without_ech() {
    if !gated() {
        return;
    }
    tuic_connect_vector(serde_json::Map::new()).await;
    eprintln!("TUIC VECTOR-3 OK: контроль без ECH — коннект успешен");
}

// ---------------------------------------------------------------------------
// AnyTLS-векторы (зондная TLS-конструкция: root store + with_ech)
// ---------------------------------------------------------------------------

fn anytls_spec(extra: serde_json::Map<String, serde_json::Value>) -> AnytlsNodeSpec {
    let mut map = serde_json::Map::new();
    map.insert("password".into(), json!(password()));
    map.insert("server".into(), json!(stand_host()));
    map.insert("port".into(), json!(anytls_port()));
    map.insert("sni".into(), json!(stand_sni()));
    for (k, v) in extra {
        map.insert(k, v);
    }
    AnytlsNodeSpec::from_proxy_json(
        &serde_json::Value::Object(map),
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        },
    )
    .expect("AnyTLS probe spec parses")
}

/// PEM сертификата стенда → DER.
fn stand_cert_der() -> rustls::pki_types::CertificateDer<'static> {
    let pem_path = std::env::var("ECH_STAND_CERT").unwrap_or_else(|_| {
        r"C:\Users\gelio\AppData\Local\Temp\opencode\ech-stand\stand-cert.pem".to_owned()
    });
    let pem = std::fs::read_to_string(&pem_path)
        .unwrap_or_else(|e| panic!("не прочитать сертификат стенда {pem_path}: {e}"));
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with('-') && !l.trim().is_empty())
        .collect();
    let der = STANDARD
        .decode(b64.trim())
        .unwrap_or_else(|e| panic!("base64 сертификата стенда: {e}"));
    rustls::pki_types::CertificateDer::from(der)
}

/// TLS-конструкция зонда: root store (сертификат стенда) + ECH-режим
/// (форковый `with_ech`; TLS 1.3-пин — гарантия форка).
fn anytls_probe_tls(ech_config_b64: Option<&str>) -> Arc<rustls::ClientConfig> {
    let cert = stand_cert_der();
    let mut store = rustls::RootCertStore::empty();
    store
        .add(cert)
        .unwrap_or_else(|e| panic!("добавить root-сертификат стенда: {e}"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = if let Some(b64) = ech_config_b64 {
        let bytes = STANDARD
            .decode(b64)
            .unwrap_or_else(|e| panic!("base64 ECH-конфига: {e}"));
        let ech_config = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(bytes),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("ECH-конфиг валиден");
        rustls::ClientConfig::builder_with_provider(provider)
            .with_ech(rustls::client::EchMode::Enable(ech_config))
            .expect("ECH-режим принят билдером")
            .with_root_certificates(store)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(store)
            .with_no_client_auth()
    };
    Arc::new(tls)
}

async fn anytls_connect_vector(ech_config_b64: Option<String>) {
    let mut extra = serde_json::Map::new();
    if let Some(config) = &ech_config_b64 {
        extra.insert("ech-opts".into(), json!({ "config": config }));
    }
    let spec = anytls_spec(extra);
    let tls = anytls_probe_tls(ech_config_b64.as_deref());
    let client = tokio::time::timeout(CONNECT_TIMEOUT, connect_anytls(&spec, tls))
        .await
        .expect("коннект-таймаут стенда")
        .expect("connect_anytls к ECH-стенду");
    drop(client);
}

#[tokio::test]
async fn anytls_ech_valid_config_accepted() {
    if !gated() {
        return;
    }
    anytls_connect_vector(Some(valid_config())).await;
    eprintln!("ANYTLS VECTOR-1 OK: валидный ECH-конфиг принят эталонным сервером");
}

#[tokio::test]
async fn anytls_ech_wrong_key_graceful_fallback() {
    if !gated() {
        return;
    }
    anytls_connect_vector(Some(wrong_config())).await;
    eprintln!(
        "ANYTLS VECTOR-2 OK: чужой ключ — мягкий откат эталона к внешнему CH \
         (метакс/tls v0.1.9: провал расшифровки → outer, БЕЗ алерта)"
    );
}

#[tokio::test]
async fn anytls_ech_control_without_ech() {
    if !gated() {
        return;
    }
    anytls_connect_vector(None).await;
    eprintln!("ANYTLS VECTOR-3 OK: контроль без ECH — коннект успешен");
}
