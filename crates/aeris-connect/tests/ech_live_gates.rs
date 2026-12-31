//! Живые ELEVATED-нейтральные гейты ECH-приёмки TUIC/AnyTLS/hy2
//! (срезы d5/d6) против эталонного mihomo-пира с РЕАЛЬНОЙ
//! ECH-терминацией.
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
//!      - type: hysteria2
//!        name: ECH-HY2-STAND
//!        listen: 127.0.0.1
//!        port: '61115'
//!        users: { <метка>: <password> }   # аутентификация по
//!                                         # паролю (userMap[Auth])
//!        certificate: <stand-cert.pem>
//!        private-key: <stand-key.pem>
//!        ech-key: <stand-ech-key.pem>
//!    ```
//!
//! 4. **Запуск**: `mihomo.exe -d <stand> -f <stand-config.yaml>`
//!    (путь к ech-key — внутри `-d`-каталога: SAFE_PATHS; иначе путь
//!    вне home/SAFE_PATHS отклоняется — факт d5).
//! 5. **Порты**: :61113/udp (TUIC) + :61114/tcp (AnyTLS) +
//!    :61115/udp (hy2) — свободные; постоянные стенды владельца не
//!    затрагиваются.
//!
//! # Векторы (честная наблюдаемость)
//!
//! - TUIC-векторы — прод-путь `tuic_client_tls` + `disable-sni`
//!   (skip-верификатор для self-signed; ECH + disable-sni — оба
//!   механизма применены, краевой кейс D-A5-4/D-A5-8 задокументирован).
//! - AnyTLS-векторы — зондная TLS-конструкция (root store + форковый
//!   `with_ech`) + РЕАЛЬНЫЙ хендшейк: `connect_anytls_tcp` →
//!   `create_stream` триггерит TCP+TLS+auth (`dial_tls_stream`).
//!   ЛЕНИВЫЙ пул `connect_anytls` хендшейка НЕ делает (срез d5 был
//!   ложноположительным); SYN после хендшейка — fire-and-forget
//!   (`open_stream` не ждёт SYNACK), цель стенда поднимать не нужно.
//!   AnyTLS без `disable-sni`, системный траст-стек self-signed не
//!   доверяет.
//! - hy2-векторы (срез d6) — та же зондная TLS-конструкция (root
//!   store + форковый `with_ech`): у hy2-спеки НЕТ skip-верификатора
//!   (в отличие от TUIC `disable-sni`); ALPN h3 форсируется крейтом
//!   `aeris-hysteria2` сам; `connect_hysteria2` делает ЭАГИ QUIC-
//!   хендшейк (вектор реальный).
//! - ECH для AnyTLS/hy2 инжектится ЗОНДНОЙ конструкцией
//!   (`stand_probe_tls` → `EchConfig::new` + `with_ech(EchMode::
//!   Enable)`), НЕ через `ech-opts` спеки (те избыточны: крейты
//!   используют переданный `tls`).
//! - Валидный конфиг + сервер С ключом: коннект успешен → ECH-wire-
//!   формат валиден для эталонного парсера (`metacubex/tls@v0.1.9`
//!   `parseECHExt`: malformed → алерт `alertIllegalParameter`).
//! - Чужой ключ: СТРОГИЙ ОТКАЗ (ожидание — коннект ПАДАЕТ). Сервер
//!   (метакс/tls) при нерасшифруемом ECH делает мягкий откат к
//!   внешнему CH (провал расшифровки → `return outer, nil, nil`, БЕЗ
//!   подтверждения приёмки). Клиент — И форк rustls, И эталон
//!   metacubex/tls — если ECH предлагался, а подтверждения приёмки
//!   нет, рвёт коннект: форк шлёт фатал-алерт 121
//!   (EncryptedClientHelloRequired) и возвращает
//!   `ServerRejectedEncryptedClientHello` (tls13.rs:1540-1542);
//!   metacubex/tls — `ECHRejectionError` + `alertECHRequired` (=121,
//!   handshake_client_tls13.go:151-153). Вектор ожидает именно этот
//!   отказ — паритет КЛИЕНТСКОЙ строгости с эталоном (мягкий откат —
//!   свойство сервера, строгость — клиента).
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
//!   `ECH_STAND_HY2_PORT` (дефолт 61115),
//!   `ECH_STAND_SNI` (дефолт aeris-ech-test.local);
//! - `ECH_STAND_CERT` — путь PEM сертификата стенда (векторы
//!   AnyTLS/hy2).
//!
//! Секреты — только через env (файл commit-safe; D-35 гигиена).

use std::sync::Arc;
use std::time::Duration;

use aeris_connect::{
    AnytlsNodeSpec, AnytlsTcpTunnel, ConnectError, Hysteria2NodeSpec, TargetSpec, TuicNodeSpec,
    connect_anytls_tcp, connect_hysteria2, connect_tuic, tuic_client_tls,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;

/// Жёсткий потолок на коннект-вектор (стенд локальный — задержка
/// аномальна).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Канонический маркер строгого отказа ECH в диагностике форкового
/// rustls (`PeerIncompatible::ServerRejectedEncryptedClientHello`,
/// error.rs:359; Display — `peer is incompatible: {why:?}`,
/// error.rs:987). Пронизывает все три плоскости: TUIC/hy2 — через
/// quinn-контекст (`the cryptographic handshake failed: error 121:
/// ...`), AnyTLS — через `map_tls_error` (rustls-ошибка в контексте).
const ECH_REJECTION_MARKER: &str = "ServerRejectedEncryptedClientHello";

/// Вектор «чужой ключ» ожидает СТРОГИЙ ОТКАЗ: коннект должен упасть
/// с диагностикой ECH-отказа (алерт 121 /
/// `ServerRejectedEncryptedClientHello`), а НЕ быть успешным.
/// Паритет клиентской строгости с эталоном metacubex/tls
/// (`ECHRejectionError` + `alertECHRequired`).
fn assert_ech_rejection(err: &ConnectError) {
    let msg = format!("{err}");
    assert!(
        msg.contains(ECH_REJECTION_MARKER),
        "чужой ключ: ожидался строгий отказ ECH (алерт 121 / \
         {ECH_REJECTION_MARKER}), получено: {msg}"
    );
}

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

fn hy2_port() -> u16 {
    std::env::var("ECH_STAND_HY2_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(61115)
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
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connect_tuic(&spec, tls, None))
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
    extra.insert(
        "ech-opts".into(),
        json!({ "enable": true, "config": valid_config() }),
    );
    tuic_connect_vector(extra).await;
    eprintln!("TUIC VECTOR-1 OK: валидный ECH-конфиг принят эталонным сервером");
}

#[tokio::test]
async fn tuic_ech_wrong_key_strict_rejection() {
    if !gated() {
        return;
    }
    let mut extra = serde_json::Map::new();
    extra.insert(
        "ech-opts".into(),
        json!({ "enable": true, "config": wrong_config() }),
    );
    let spec = tuic_spec(extra);
    let tls = tuic_client_tls(&spec, None, false)
        .await
        .expect("tuic_client_tls (ECH-путь)");
    let res = tokio::time::timeout(CONNECT_TIMEOUT, connect_tuic(&spec, tls, None))
        .await
        .expect("коннект-таймаут стенда");
    match res {
        Ok(_) => panic!(
            "TUIC VECTOR-2 ПРОВАЛ: чужой ключ ПРИНЯТ (коннект успешен) — \
             строгая ECH-приёмка не сработала"
        ),
        Err(err) => {
            assert_ech_rejection(&err);
            eprintln!(
                "TUIC VECTOR-2 OK: чужой ключ — строгий отказ (алерт 121 / \
                 {ECH_REJECTION_MARKER}); сервер мягко откатился к внешнему CH, \
                 клиент рвёт коннект (паритет с metacubex/tls ECHRejectionError)"
            );
        }
    }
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
// AnyTLS-векторы (зондная TLS-конструкция + РЕАЛЬНЫЙ хендшейк)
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

/// TLS-конструкция зонда (AnyTLS/hy2): root store (сертификат стенда)
/// + ECH-режим (форковый `with_ech`; TLS 1.3-пин — гарантия форка).
fn stand_probe_tls(ech_config_b64: Option<&str>) -> Arc<rustls::ClientConfig> {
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

/// Реальный коннект AnyTLS: `connect_anytls_tcp` (ленивый пул +
/// `create_stream` → TCP+TLS+auth в `dial_tls_stream`). ECH — из
/// зондной TLS-конструкции (`stand_probe_tls`), НЕ из `ech-opts`
/// спеки (она избыточна: крейт использует переданный `tls`).
/// SYN после хендшейка — fire-and-forget (цель поднимать не нужно).
async fn anytls_connect_result(
    ech_config_b64: Option<String>,
) -> Result<AnytlsTcpTunnel, ConnectError> {
    let spec = anytls_spec(serde_json::Map::new());
    let tls = stand_probe_tls(ech_config_b64.as_deref());
    tokio::time::timeout(CONNECT_TIMEOUT, connect_anytls_tcp(&spec, tls, None))
        .await
        .expect("коннект-таймаут стенда")
}

#[tokio::test]
async fn anytls_ech_valid_config_accepted() {
    if !gated() {
        return;
    }
    anytls_connect_result(Some(valid_config()))
        .await
        .expect("валидный ECH-конфиг должен быть принят эталонным сервером");
    eprintln!(
        "ANYTLS VECTOR-1 OK: валидный ECH-конфиг принят эталонным сервером \
         (реальный TLS-хендшейк)"
    );
}

#[tokio::test]
async fn anytls_ech_wrong_key_strict_rejection() {
    if !gated() {
        return;
    }
    match anytls_connect_result(Some(wrong_config())).await {
        Ok(_) => panic!(
            "ANYTLS VECTOR-2 ПРОВАЛ: чужой ключ ПРИНЯТ (коннект успешен) — \
             строгая ECH-приёмка не сработала"
        ),
        Err(err) => {
            assert_ech_rejection(&err);
            eprintln!(
                "ANYTLS VECTOR-2 OK: чужой ключ — строгий отказ (алерт 121 / \
                 {ECH_REJECTION_MARKER}); паритет с metacubex/tls ECHRejectionError"
            );
        }
    }
}

#[tokio::test]
async fn anytls_ech_control_without_ech() {
    if !gated() {
        return;
    }
    anytls_connect_result(None)
        .await
        .expect("контроль без ECH — коннект успешен");
    eprintln!("ANYTLS VECTOR-3 OK: контроль без ECH — коннект успешен");
}

// ---------------------------------------------------------------------------
// hy2-векторы (срез d6; зондная TLS-конструкция, как у AnyTLS)
// ---------------------------------------------------------------------------

fn hy2_spec(extra: serde_json::Map<String, serde_json::Value>) -> Hysteria2NodeSpec {
    let mut map = serde_json::Map::new();
    map.insert("password".into(), json!(password()));
    map.insert("server".into(), json!(stand_host()));
    map.insert("port".into(), json!(hy2_port()));
    map.insert("sni".into(), json!(stand_sni()));
    for (k, v) in extra {
        map.insert(k, v);
    }
    Hysteria2NodeSpec::from_proxy_json(
        &serde_json::Value::Object(map),
        TargetSpec {
            host: "127.0.0.1".to_owned(),
            port: 80,
        },
    )
    .expect("hy2 probe spec parses")
}

/// Реальный коннект hy2: `connect_hysteria2` (ЭАГИ QUIC-хендшейк).
/// ECH — из зондной TLS-конструкции (`stand_probe_tls`), НЕ из
/// `ech-opts` спеки (она избыточна: крейт использует переданный
/// `tls`). Тип соединения не реэкспортирован — хелпер дропает его
/// внутри и возвращает только результат.
async fn hy2_connect_result(ech_config_b64: Option<String>) -> Result<(), ConnectError> {
    let spec = hy2_spec(serde_json::Map::new());
    let tls = stand_probe_tls(ech_config_b64.as_deref());
    // `connect_hysteria2` — !Send-будущее (крейтовый connect принимает
    // &mut dyn Rng): инлайн-авейт на current-thread-рантайме #[tokio::test].
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connect_hysteria2(&spec, tls, None))
        .await
        .expect("коннект-таймаут стенда")?;
    drop(conn);
    Ok(())
}

#[tokio::test]
async fn hy2_ech_valid_config_accepted() {
    if !gated() {
        return;
    }
    hy2_connect_result(Some(valid_config()))
        .await
        .expect("валидный ECH-конфиг должен быть принят эталонным сервером");
    eprintln!(
        "HY2 VECTOR-1 OK: валидный ECH-конфиг принят эталонным сервером \
         (реальный QUIC-хендшейк)"
    );
}

#[tokio::test]
async fn hy2_ech_wrong_key_strict_rejection() {
    if !gated() {
        return;
    }
    match hy2_connect_result(Some(wrong_config())).await {
        Ok(_) => panic!(
            "HY2 VECTOR-2 ПРОВАЛ: чужой ключ ПРИНЯТ (коннект успешен) — \
             строгая ECH-приёмка не сработала"
        ),
        Err(err) => {
            assert_ech_rejection(&err);
            eprintln!(
                "HY2 VECTOR-2 OK: чужой ключ — строгий отказ (алерт 121 / \
                 {ECH_REJECTION_MARKER}); паритет с metacubex/tls ECHRejectionError"
            );
        }
    }
}

#[tokio::test]
async fn hy2_ech_control_without_ech() {
    if !gated() {
        return;
    }
    hy2_connect_result(None)
        .await
        .expect("контроль без ECH — коннект успешен");
    eprintln!("HY2 VECTOR-3 OK: контроль без ECH — коннект успешен");
}
