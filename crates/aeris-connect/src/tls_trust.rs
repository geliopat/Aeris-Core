//! TLS-trust поля верхнего уровня спеки прокси (срез 12-40b, дефект C6):
//! паритет mihomo `component/ca` (`config.go::GetTLSConfig` +
//! `fingerprint.go::NewFingerprintVerifier` + `name_cert_verify.go::
//! NewNameCertVerifier` + `keypair.go::NewTLSKeyPairLoader` +
//! `constant/path.go`).
//!
//! Пять YAML-ключей верхнего уровня карточки `proxies[]` (не
//! вложенные блоки) — trojan/hysteria2/tuic/anytls; срез 12-43d
//! (дефект P3, решение владельца 31.12 — расширение C6-скоупа):
//! также vless/vmess (паритет `vless.go:84-88` / `vmess.go:65-69`:
//! те же пять полей у обоих адаптеров):
//!
//! * `skip-cert-verify` (строгий bool) — цепь/имя НЕ проверяются,
//!   хендшейк-подписи делегированы алгоритмам провайдера (паритет Go
//!   `InsecureSkipVerify`: подписи Go проверяет всегда —
//!   [`crate::skip_verify::SkipVerifyDelegatedSignatures`]);
//! * `fingerprint` (string) — SHA-256 пиннинг: хеш ЛЮБОГО сертификата
//!   из переданной цепи (паритет `fingerprint.go`: перебор `certs`,
//!   сравнение `sha256(cert.Raw)`); шейп — ровно 32 байта после
//!   срезания `:` и трима; браузерные имена (`chrome`/`firefox`/...) —
//!   ОТКЛОНЕНИЕ (паритет: референс возвращает ошибку-подсказку про
//!   `client-fingerprint`; [`ConnectError::InvalidField`] — путь поля,
//!   текст подсказки — в доках/журнале, текст ошибки не часть
//!   поведения); если хеш совпал с НЕ-листом (i > 0) — цепь
//!   верифицируется с совпавшим сертификатом как рут-кандидатом
//!   (паритет `fingerprint.go:34-51`: Roots = {certs[i]},
//!   Intermediates = certs[1..=i], DNSName = имя сверки);
//! * `name-cert-verify` (string) — подмена DNS-имени верификации
//!   (паритет `name_cert_verify.go`: цепь проверяется против
//!   системного траста, но SAN сверяется с явным именем);
//! * `certificate` + `private-key` (string) — клиентская mTLS-пара:
//!   PEM-строки ПЕРВЫЕ (паритет `keypair.go:35` — `X509KeyPair` по
//!   тексту), затем пути с проверкой безопасности (паритет
//!   `keypair.go:42-51` + `constant/path.go::IsSafePath`:
//!   относительный → резолв от home-каталога; подпуть home/`SAFE_PATHS`
//!   — иначе ошибка). Обе строки пусты → клиента НЕТ (ветка
//!   «случайная RSA-пара» эталона `keypair.go:28-34` НЕДОСТИЖИМА
//!   через `GetTLSConfig` — гейт `len > 0 || len > 0`).
//!
//! # Композиция (паритет `GetTLSConfig`, config.go:101-133)
//!
//! * верификатор: `fingerprint` ПРИОРИТЕТЕН над `name-cert-verify`
//!   (имя для пина — `name-cert-verify` ?? фактическое имя соединения;
//!   пустое имя — проверка имени ПРОПУСКАЕТСЯ — паритет x509-пустого
//!   DNSName, tuic `disable-sni`); затем `name-cert-verify`; затем
//!   `skip-cert-verify`; всё пусто — исторический путь (системный
//!   траст, без швов);
//! * mTLS-пара — НЕЗАВИСИМЫЙ шов (паритет: `VerifyConnection` и
//!   `GetClientCertificate` composing независимо);
//! * tuic `disable-sni`: Go-семантика `ServerName = ""` +
//!   `InsecureSkipVerify = true` — вызывающая сторона передаёт ""
//!   именем верификатору, а skip-верификатор disable-sni ставит
//!   ТОЛЬКО при отсутствии явных trust-полей (паритет приоритета:
//!   `VerifyConnection` выполняется даже при `InsecureSkipVerify`).
//!
//! # Граница аудита
//!
//! Механика верификатора/пары — в [`aeris_tls`] (аудированный крейт:
//! [`aeris_tls::Trust`] + `system_client_config_with_trust`); здесь —
//! шейп (fingerprint-валидация — общая [`fingerprint_shape_ok`],
//! переиспользуется realm-гейтом hysteria2), разбор полей спеки,
//! PEM-декод ([`pem`] 4.0.1 — пин через транзитивную зависимость rcgen,
//! ноль новых узлов графа, DEPENDENCY-POLICY) и композирование
//! верификаторов из публичной поверхности форка rustls
//! (`verify_server_cert_signed_by_trust_anchor` + `verify_server_name`).
//! mTLS-пара собирается в `CertifiedKey::from_der` на этапе ПАРСИНГА
//! (соответствие ключа сертификату — паритет Go `X509KeyPair` —
//! падает на загрузке конфига, как у референса).
//!
//! # Расхождения (задокументированы, D-36)
//!
//! * `SKIP_SAFE_PATH_CHECK`/CMFA-обход гейта эталона НЕ переносится
//!   (не-прод-фича — честное ужесточение);
//!   `IsSafePath` — через `canonicalize` (симлинки/существование):
//!   строгее лексического `filepath.Rel` эталона, отказ паритета
//!   сохранён;
//! * hot-reload пары по изменению файлов (эталон `fswatch`,
//!   `keypair.go:57-69`) НЕ переносится: перезагрузка конфига = новая
//!   спека;
//! * шифрованные PEM-ключи (`ENCRYPTED PRIVATE KEY`) не поддерживаются
//!   (отказ — паритет: Go без пароля тоже отказывает);
//! * несколько PEM-блоков ключей — строгий отказ (паритет
//!   `X509KeyPair`: «contained multiple private keys»);
//! * REALITY-ветки (`connect_trojan_reality*`) `ClientConfig` НЕ
//!   принимают (рекорд-слой torajs-tls в aeris-reality) — траст-поля
//!   на них НЕ распространяются;
//! * `realm-opts` TLS-опции (hysteria2, https-гейт `Unsupported`) —
//!   отдельный задокументированный разрыв A4.3, вне C6.
//!
//! # Secret hygiene
//!
//! `private-key` — секретный материал: в диагностику никогда (только
//! наличие пары; [`TrustFields`] `Debug` редуцирует; PEM-текст/пути не
//! логируются).
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;

use crate::ConnectError;

// ---------------------------------------------------------------------------
// Ошибки сборки trust-механизма
// ---------------------------------------------------------------------------

/// Ошибка сборки trust-механизма (шейп/парсинг/загрузка пары).
/// Сообщения — только категории и пути полей (никогда — содержимое
/// PEM/ключа/хеша; AGENTS §2).
#[derive(Debug)]
pub(crate) enum TrustError {
    /// PEM/путь `certificate`/`private-key` не разобраны (формат/
    /// DER/соответствие ключа сертификату).
    KeyPair,
    /// `certificate`/`private-key` — путь вне безопасной зоны
    /// (паритет Go `ErrNotSafePath`).
    UnsafePath,
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyPair => f.write_str(
                "certificate/private-key: parse failed (PEM, path, or key/cert mismatch)",
            ),
            Self::UnsafePath => {
                f.write_str("certificate/private-key: path is outside home directory / SAFE_PATHS")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TrustFields (общие для четырёх протоколов)
// ---------------------------------------------------------------------------

/// TLS-trust поля верхнего уровня спеки прокси (парсинг из одного
/// декодированного `proxies[]` JSON; общий для
/// trojan/hysteria2/tuic/anytls + vless/vmess (срез 12-43d, P3) —
/// паритет mihomo `TrojanOption`/`Hysteria2Option`/`TuicOption`/
/// `AnyTLSOption`/`VlessOption`/`VmessOption` @ `af0c8cd6`: у всех
/// шести адаптеров `ca.GetTLSConfig` получает одни и те же поля).
///
/// `Debug` печатает только наличие полей (СЕКРЕТ — §2: `private-key`
/// и DER-ключ пары никогда).
#[derive(Clone)]
pub struct TrustFields {
    /// `skip-cert-verify` (строгий bool; absent/null → false).
    pub(crate) skip_cert_verify: bool,
    /// `fingerprint` (нормализованный SHA-256 пин — как в эталоне:
    /// срезаны `:` + трим, ровно 32 байта; шейп-гейт на разборе).
    pub(crate) fingerprint: Option<[u8; 32]>,
    /// `name-cert-verify` (явное DNS-имя для верификации).
    pub(crate) name_cert_verify: Option<String>,
    /// `certificate` + `private-key` (готовая [`CertifiedKey`] —
    /// собрана на этапе парсинга: PEM/пути → DER → провайдер-консистент-
    ///ность ключа; `None` = обе строки пусты — mTLS не запрошен).
    pub(crate) client_pair: Option<Arc<CertifiedKey>>,
}

impl Default for TrustFields {
    /// Все поля инертны (паритет: ключи отсутствуют →
    /// исторический путь без швов).
    fn default() -> Self {
        Self {
            skip_cert_verify: false,
            fingerprint: None,
            name_cert_verify: None,
            client_pair: None,
        }
    }
}

impl std::fmt::Debug for TrustFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: `private-key`/DER-ключ — секретный материал
        // (AGENTS §2); печатаются только наличия + не-секретные поля.
        f.debug_struct("TrustFields")
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("fingerprint_set", &self.fingerprint.is_some())
            .field("name_cert_verify", &self.name_cert_verify)
            .field("client_pair_set", &self.client_pair.is_some())
            .finish()
    }
}

impl TrustFields {
    /// Parse the five trust keys from one decoded `proxies[]` object.
    /// Absent/null/empty values are inert (модуль-док); a present but
    /// wrong-typed value fails closed (`InvalidField`); a present
    /// `fingerprint` with a bad shape fails closed (`InvalidField` —
    /// шейп-паритет `NewFingerprintVerifier`: ошибка на загрузке
    /// конфига); a present `certificate`/`private-key` is loaded
    /// NOW (PEM-строки ПЕРВЫЕ → пути с `IsSafePath`-паритетом) —
    /// ошибка пары/пути падает на загрузке конфига (паритет Go).
    ///
    /// # Errors
    /// [`ConnectError::InvalidField`] при неверном типе/шейпе скалярных
    /// ключей; [`ConnectError::Tls`] при неразобранной mTLS-паре или
    /// пути вне безопасной зоны.
    pub(crate) fn parse(
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Self, ConnectError> {
        let skip_cert_verify = match obj.get("skip-cert-verify") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(ConnectError::InvalidField("proxies[].skip-cert-verify")),
        };

        // `fingerprint`: шейп-паритет `NewFingerprintVerifier`
        // (браузерные ключи отклоняются; срезание ':' → трим →
        // hex-декод → ровно 32 байта).
        let fingerprint =
            match crate::optional_nonempty_str(obj, "fingerprint", "proxies[].fingerprint")? {
                None => None,
                Some(fp) => match parse_fingerprint(&fp) {
                    Ok(bytes) => Some(bytes),
                    Err(()) => {
                        return Err(ConnectError::InvalidField("proxies[].fingerprint"));
                    }
                },
            };

        let name_cert_verify =
            crate::optional_nonempty_str(obj, "name-cert-verify", "proxies[].name-cert-verify")?;

        // `certificate` + `private-key`: PEM-строки ПЕРВЫЕ, затем пути
        // с проверкой безопасности (паритет `keypair.go`).
        let certificate =
            crate::optional_nonempty_str(obj, "certificate", "proxies[].certificate")?;
        let private_key =
            crate::optional_nonempty_str(obj, "private-key", "proxies[].private-key")?;
        let client_pair = load_client_pair(certificate.as_deref(), private_key.as_deref())
            .map_err(|e| ConnectError::Tls(std::io::Error::other(e.to_string())))?;

        Ok(Self {
            skip_cert_verify,
            fingerprint,
            name_cert_verify,
            client_pair,
        })
    }

    /// Активна ли хотя бы одна trust-поле (публичный гейт для
    /// вызывающей стороны: НЕактивный набор = общий TLS-конфиг
    /// вызывающей стороны — нулевое изменение поведения; срез
    /// 12-43d P3: пер-нода конфиг в `VlessTunDialer` строится
    /// ТОЛЬКО при активном наборе/аддонах).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.skip_cert_verify
            || self.fingerprint.is_some()
            || self.name_cert_verify.is_some()
            || self.client_pair.is_some()
    }

    /// Механизм верификации: `None` — исторический путь (системный
    /// траст, без швов); `Some` — верификатор по приоритету
    /// `GetTLSConfig` (fingerprint > name-cert-verify >
    /// skip-cert-verify). `default_server_name` — имя сверки для пина
    /// (`name-cert-verify` ?? фактическое имя соединения; пустая
    /// строка — проверка имени пропускается: паритет x509-пустого
    /// DNSName, tuic `disable-sni`).
    ///
    /// # Errors
    /// [`ConnectError::Tls`] при недоступном системном траст-стеке
    /// (нужен для name-верификатора).
    pub(crate) fn build_verifier(
        &self,
        default_server_name: &str,
    ) -> Result<Option<Arc<dyn ServerCertVerifier>>, ConnectError> {
        // D-30: провайдер выбирается явно (aws-lc-rs); алгоритмы
        // подписей — из того же провайдера.
        let algorithms =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        if let Some(fp) = self.fingerprint {
            // Паритет `GetTLSConfig` + `fingerprint.go`: имя сверки —
            // `name-cert-verify` ?? фактическое имя соединения.
            let name = self
                .name_cert_verify
                .clone()
                .unwrap_or_else(|| default_server_name.to_owned());
            return Ok(Some(Arc::new(FingerprintVerifier {
                fp,
                server_name: name,
                algorithms,
            })));
        }
        if let Some(name) = &self.name_cert_verify {
            // Паритет `name_cert_verify.go`: цепь против системного
            // траста + SAN сверка с явным именем.
            let roots = system_root_store()?;
            return Ok(Some(Arc::new(NameCertVerifier {
                dns_name: name.clone(),
                roots,
                algorithms,
            })));
        }
        if self.skip_cert_verify {
            // Паритет `InsecureSkipVerify`: цепь/имя не проверяются,
            // подписи делегированы провайдеру.
            return Ok(Some(Arc::new(
                crate::skip_verify::SkipVerifyDelegatedSignatures { algorithms },
            )));
        }
        Ok(None)
    }
}

/// Собрать [`aeris_tls::Trust`] из полей спеки + фактического имени
/// соединения (для пина/имени). `None` — все поля пусты (исторический
/// путь без швов). mTLS-пара — независимый шов (паритет
/// `GetTLSConfig`: верификатор и клиентский сертификат composing
/// независимо); `Arc`-совладение — одна пара на каждый собранный
/// конфиг.
///
/// # Errors
/// [`ConnectError::Tls`] при недоступном системном траст-стеке.
pub(crate) fn build_trust(
    fields: &TrustFields,
    default_server_name: &str,
) -> Result<Option<aeris_tls::Trust>, ConnectError> {
    let verifier = fields.build_verifier(default_server_name)?;
    match (verifier, fields.client_pair.clone()) {
        (None, None) => Ok(None),
        (Some(v), None) => Ok(Some(aeris_tls::Trust::with_verifier(v))),
        (None, Some(pair)) => Ok(Some(aeris_tls::Trust::with_client_pair(pair))),
        (Some(v), Some(pair)) => Ok(Some(aeris_tls::Trust::with_all(v, pair))),
    }
}

// ---------------------------------------------------------------------------
// Шейп `fingerprint` (общий; паритет `NewFingerprintVerifier`)
// ---------------------------------------------------------------------------

/// Шейп + нормализация `fingerprint` — паритет mihomo
/// `NewFingerprintVerifier` (ошибка на загрузке конфига при ЛЮБОЙ
/// схеме): браузерные ключи отклоняются; порядок операций паритета —
/// `TrimSpace(Replace(s, ":", ""))` (сначала срезание ':', потом
/// трим); далее hex-декод (смешанный регистр, чётная длина) → ровно
/// 32 байта (SHA-256).
///
/// Общая функция: потребление — trust-ключи четырёх протоколов
/// ([`TrustFields::parse`]) И realm-гейт hysteria2
/// (`realm-opts.fingerprint`, A4.3).
pub(crate) fn parse_fingerprint(fp: &str) -> Result<[u8; 32], ()> {
    // Браузерные ключи (паритет: референс отклоняет — сообщение
    // сбивчивое, но отклонение — поведение; подсказка про
    // `client-fingerprint` — в доках/журнале).
    if matches!(
        fp,
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    ) {
        return Err(());
    }
    // Порядок паритета: Replace(':') → TrimSpace.
    let without_colons: String = fp.chars().filter(|&c| c != ':').collect();
    let cleaned = without_colons.trim();
    let bytes = cleaned.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(()); // нечётная длина → ошибка декода.
    }
    if !bytes
        .chunks(2)
        .all(|c| c[0].is_ascii_hexdigit() && c[1].is_ascii_hexdigit())
    {
        return Err(());
    }
    if bytes.len() / 2 != 32 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        out[i] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(out)
}

/// Шейп-гейт без нормализации (паритет: референс валидирует форму на
/// загрузке конфига до применения).
pub(crate) fn fingerprint_shape_ok(fp: &str) -> bool {
    parse_fingerprint(fp).is_ok()
}

/// Hex-цифра → значение (0..=15; вызывается только для валидированных
/// hex-цифр).
fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Загрузка пары (PEM-строки ПЕРВЫЕ → пути с IsSafePath-паритетом)
// ---------------------------------------------------------------------------

/// Загрузка клиентской mTLS-пары (паритет `NewTLSKeyPairLoader`):
/// обе строки пусты → `None` (mTLS не запрошен — ветка «случайная
/// RSA-пара» эталона НЕДОСТИЖИМА через `GetTLSConfig` и не
/// реализуется); PEM-текст (любая из двух строк — PEM) →
/// `X509KeyPair`-эквивалент; иначе — пути с резолвом от home и
/// проверкой безопасности (`IsSafePath`-паритет: подпуть home/
/// `SAFE_PATHS`).
///
/// # Errors
/// [`TrustError::KeyPair`] при неуспешном разборе (включая
/// несовпадение ключа с сертификатом — паритет `X509KeyPair`);
/// [`TrustError::UnsafePath`] при пути вне безопасной зоны.
pub(crate) fn load_client_pair(
    certificate: Option<&str>,
    private_key: Option<&str>,
) -> Result<Option<Arc<CertifiedKey>>, TrustError> {
    let cert_text = certificate.unwrap_or("");
    let key_text = private_key.unwrap_or("");
    if cert_text.is_empty() && key_text.is_empty() {
        // Паритет: обе пусты → mTLS НЕ запрошен (`GetTLSConfig`
        // `len > 0 || len > 0` — ложь).
        return Ok(None);
    }
    // PEM-строки ПЕРВЫЕ (паритет `keypair.go:35`: `X509KeyPair([]byte
    // (certificate), []byte(privateKey))` — если УСПЕШНО, путь не
    // резолвится; иначе — путь).
    if let Ok(pair) = parse_key_pair_text(cert_text, key_text) {
        return Ok(Some(pair));
    }
    // Ветка путей (паритет `keypair.go:42-51`: Resolve → IsSafePath
    // (certificate ПЕРВЫЙ, затем privateKey) → LoadX509KeyPair).
    let cert_path = resolve_path(cert_text);
    let key_path = resolve_path(key_text);
    if !is_safe_path(&cert_path) {
        return Err(TrustError::UnsafePath);
    }
    if !is_safe_path(&key_path) {
        return Err(TrustError::UnsafePath);
    }
    let cert_bytes = std::fs::read(&cert_path).map_err(|_| TrustError::KeyPair)?;
    let key_bytes = std::fs::read(&key_path).map_err(|_| TrustError::KeyPair)?;
    let cert_text = std::str::from_utf8(&cert_bytes).map_err(|_| TrustError::KeyPair)?;
    let key_text = std::str::from_utf8(&key_bytes).map_err(|_| TrustError::KeyPair)?;
    Ok(Some(parse_key_pair_text(cert_text, key_text)?))
}

/// Разбор PEM-пары: секции `CERTIFICATE` (одна или несколько —
/// цепочка; паритет `AppendCertsFromPEM`/`X509KeyPair`) + ровно одна
/// секция приватного ключа (`PRIVATE KEY` / `RSA PRIVATE KEY` /
/// `EC PRIVATE KEY` — парсер ретекстирует через `PrivateKeyDer::try_from`;
/// шифрованные ключи не поддерживаются — паритет отказа Go без пароля).
/// [`CertifiedKey::from_der`] — провайдер-загрузка ключа + проверка
/// соответствия публичному ключу сертификата (паритет Go
/// `X509KeyPair`): на этапе парсинга конфига.
fn parse_key_pair_text(cert_text: &str, key_text: &str) -> Result<Arc<CertifiedKey>, TrustError> {
    let mut cert_chain: Vec<CertificateDer<'static>> = Vec::new();
    for pem in pem::parse_many(cert_text.as_bytes()).map_err(|_| TrustError::KeyPair)? {
        if pem.tag() == "CERTIFICATE" {
            cert_chain.push(CertificateDer::from(pem.into_contents()));
        }
    }
    if cert_chain.is_empty() {
        // Паритет: «failed to find any PEM data in certificate input».
        return Err(TrustError::KeyPair);
    }
    let mut key_der: Option<PrivateKeyDer<'static>> = None;
    for pem in pem::parse_many(key_text.as_bytes()).map_err(|_| TrustError::KeyPair)? {
        if matches!(
            pem.tag(),
            "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
        ) {
            if key_der.is_some() {
                // Паритет: `X509KeyPair` — ровно один ключ (повтор —
                // ошибка «contained multiple private keys»).
                return Err(TrustError::KeyPair);
            }
            key_der = Some(
                PrivateKeyDer::try_from(pem.into_contents()).map_err(|_| TrustError::KeyPair)?,
            );
        }
    }
    let Some(key_der) = key_der else {
        return Err(TrustError::KeyPair);
    };
    // D-30: провайдер явно (aws-lc-rs) — тот же, что у конфиг-сборки
    // aeris-tls; консистентность ключ/сертификат — здесь (парсинг
    // конфига), как у Go.
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Ok(Arc::new(
        CertifiedKey::from_der(cert_chain, key_der, &provider).map_err(|_| TrustError::KeyPair)?,
    ))
}

// ---------------------------------------------------------------------------
// Home-каталог + безопасные пути (паритет `constant/path.go`)
// ---------------------------------------------------------------------------

/// Home-каталог из окружения (зеркало `aeris-core/src/provider_wiring.rs
/// ::home_dir_from` — D-26 path parity, решение владельца 29.12.2026
/// вариант (a)): `XDG_CONFIG_HOME` при установке, иначе `HOME`/
/// `USERPROFILE` + `.config`; `+ mihomo` (имя каталога референса).
/// `None` — не выводим (честный отказ: пути к `certificate`/
/// `private-key` недоступны — `ErrNotSafePath`-паритет).
fn worker_home_dir() -> Option<std::path::PathBuf> {
    let user_home = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok());
    home_dir_from(user_home, std::env::var("XDG_CONFIG_HOME").ok())
}

/// Вывод home-каталога (чистая функция — тесты через инъекцию):
/// пустые значения окружения читаются как отсутствующие (Go: пустая
/// переменная = unset).
fn home_dir_from(
    user_home: Option<String>,
    xdg_config: Option<String>,
) -> Option<std::path::PathBuf> {
    let config_dir = match xdg_config.filter(|value| !value.is_empty()) {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            let home = user_home.filter(|value| !value.is_empty())?;
            std::path::PathBuf::from(home).join(".config")
        }
    };
    Some(config_dir.join("mihomo"))
}

/// Резолв пути (паритет `path.go::Resolve`: относительный → от home;
/// абсолютный — как есть). Home недоступен → исходная строка (дальше
/// `is_safe_path` отклонит — честный отказ).
fn resolve_path(path: &str) -> std::path::PathBuf {
    let p = std::path::PathBuf::from(path);
    if p.is_absolute() {
        return p;
    }
    match worker_home_dir() {
        Some(home) => home.join(p),
        None => p,
    }
}

/// SAFE_PATHS-список (паритет `path.go::SafePaths`: home ПЕРВЫМ, затем
/// значения `SAFE_PATHS` — разделитель платформы `;`/`:` через
/// `std::env::split_paths`; записи тримятся, пустые пропускаются —
/// паритет `strings.TrimSpace` эталона).
fn safe_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = worker_home_dir() {
        paths.push(home);
    }
    for entry in std::env::split_paths(&std::env::var("SAFE_PATHS").unwrap_or_default()) {
        let trimmed = entry.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            paths.push(std::path::PathBuf::from(trimmed));
        }
    }
    paths
}

/// Проверка безопасности пути (паритет `path.go::IsSafePath`: подпуть
/// ЛЮБОГО из `SafePaths`). `SKIP_SAFE_PATH_CHECK`/CMFA-гейт эталона НЕ
/// переносится (не-прод-фича — честное ужесточение, задокументировано
/// в модуль-доке). `canonicalize` (существование + симлинки) строгее
/// лексического `filepath.Rel` эталона — отказ паритета сохранён.
fn is_safe_path(path: &std::path::Path) -> bool {
    let Ok(abs) = path.canonicalize() else {
        // Несуществующий/недоступный путь — не безопасный (дальше
        // чтение всё равно упадёт; честный отказ).
        return false;
    };
    safe_paths().iter().any(|root| {
        let Ok(root) = root.canonicalize() else {
            return false;
        };
        abs.starts_with(root)
    })
}

// ---------------------------------------------------------------------------
// Верификатор пина `fingerprint` (паритет `NewFingerprintVerifier`)
// ---------------------------------------------------------------------------

/// Верификатор SHA-256 пина (паритет `fingerprint.go::
/// NewFingerprintVerifier`): хеш любого сертификата из переданной
/// цепи (перебор `certs`, сравнение `sha256(cert.Raw)`); при
/// совпадении с НЕ-листом (i > 0) — цепь верифицируется с совпавшим
/// сертификатом как рут-кандидатом (`fingerprint.go:34-51`).
/// `server_name` — имя сверки (`name-cert-verify` ?? фактическое имя
/// соединения — паритет `GetTLSConfig`); ПУСТОЕ имя — проверка имени
/// пропускается (паритет x509-пустого DNSName; tuic `disable-sni`).
struct FingerprintVerifier {
    fp: [u8; 32],
    server_name: String,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for FingerprintVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // server_name — не секрет (SNI-имя); пин — публичное значение,
        // но объёмный — печатаем только имя.
        f.debug_struct("FingerprintVerifier")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // Фактическое имя соединения НЕ используется: имя сверки
        // берётся из `server_name` (паритет `GetTLSConfig`:
        // DNSName = name-cert-verify ?? state.ServerName — имя уже
        // зафиксировано на этапе билда верификатора).
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Фактическая цепь: leaf + переданные промежуточные (паритет
        // Go `state.PeerCertificates` — в порядке передачи).
        let mut certs: Vec<&[u8]> = vec![end_entity.as_ref()];
        certs.extend(intermediates.iter().map(|c| c.as_ref()));
        // Перебор (паритет `fingerprint.go:31-54`).
        for (i, cert) in certs.iter().enumerate() {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert);
            if digest.as_ref() != &self.fp[..] {
                continue;
            }
            if i == 0 {
                // Leaf-совпадение → ок (паритет: `return nil` — без
                // проверки имени/цепи).
                return Ok(ServerCertVerified::assertion());
            }
            // Не-лист: цепь с совпавшим сертификатом как рут-кандидатом
            // (паритет `fingerprint.go:34-51`: `Roots = {certs[i]}`,
            // `Intermediates = certs[1..=i]` («stop at i»),
            // leaf = `certs[0]`).
            let leaf = CertificateDer::from(certs[0].to_vec());
            let parsed = rustls::server::ParsedCertificate::try_from(&leaf)?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(cert.to_vec()))?;
            let chain: Vec<CertificateDer<'static>> = certs[1..=i]
                .iter()
                .map(|c| CertificateDer::from(c.to_vec()))
                .collect();
            rustls::client::verify_server_cert_signed_by_trust_anchor(
                &parsed,
                &roots,
                &chain,
                now,
                self.algorithms.all,
            )?;
            // Имя сверки (паритет `GetTLSConfig`: DNSName =
            // `name-cert-verify` ?? `state.ServerName`; ПУСТОЕ имя —
            // проверки имени НЕТ — паритет x509-пустого DNSName).
            if !self.server_name.is_empty() {
                let name = ServerName::try_from(self.server_name.clone()).map_err(|_| {
                    rustls::Error::General("fingerprint: invalid verification name".to_owned())
                })?;
                rustls::client::verify_server_name(&parsed, &name)?;
            }
            return Ok(ServerCertVerified::assertion());
        }
        // Паритет `errNotMatch`.
        Err(rustls::Error::General(
            "certificate fingerprints do not match".to_owned(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Верификатор явного имени (паритет `NewNameCertVerifier`)
// ---------------------------------------------------------------------------

/// Верификатор явного DNS-имени (паритет `name_cert_verify.go::
/// NewNameCertVerifier`): цепь против системного траста + SAN сверка
/// с явным `dns_name` (имя НЕ из соединения — подмена).
struct NameCertVerifier {
    dns_name: String,
    roots: rustls::RootCertStore,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for NameCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameCertVerifier")
            .field("dns_name", &self.dns_name)
            .finish()
    }
}

impl ServerCertVerifier for NameCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Go-гейт `len(certificates) == 0` («tls: no peer certificates»)
        // в контракте форка недостижим: верификатор вызывается только
        // с непустой цепью (пустая — `NoCertificatesPresented` РАНЬШЕ
        // верификатора) — мёртвая ветка не переносится (AGENTS §3).
        let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        // SAN сверка с явным именем (паритет `DNSName: dnsName`).
        let name = ServerName::try_from(self.dns_name.clone())
            .map_err(|_| rustls::Error::General("name-cert-verify: invalid DNS name".to_owned()))?;
        rustls::client::verify_server_name(&parsed, &name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Системный траст-стек (fail-closed: пустой стек → ошибка —
/// дисциплина aeris-tls; паритет `GetTLSConfig`: `RootCAs =
/// GetCertPool()` — системный пул; контроль-плоскость hysteria2
/// использует тот же стек — [`crate::hysteria2::system_root_store`],
/// здесь — дубль для независимости модуля).
fn system_root_store() -> Result<rustls::RootCertStore, ConnectError> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err(ConnectError::Tls(std::io::Error::other(
            "platform trust store yielded no usable root certificates",
        )));
    }
    let mut added = 0usize;
    for cert in loaded.certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(ConnectError::Tls(std::io::Error::other(
            "no platform root certificate could be added to the verifier store",
        )));
    }
    Ok(roots)
}

// ---------------------------------------------------------------------------
// Tests (шейп + парсинг + верификаторы + home/безопасные пути; без сети)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(extra: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        if let serde_json::Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        map
    }

    /// Валидный 32-байтный SHA-256 пин (64 hex-нуля).
    const VALID_FP: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn empty_fields_inert() {
        let fields = TrustFields::parse(&obj(json!({}))).expect("ок");
        assert!(!fields.skip_cert_verify);
        assert!(fields.fingerprint.is_none());
        assert!(fields.name_cert_verify.is_none());
        assert!(fields.client_pair.is_none());
        // Default == пустой разбор (инертность согласована).
        let default = TrustFields::default();
        assert!(!default.skip_cert_verify);
        assert!(default.fingerprint.is_none());
        assert!(default.name_cert_verify.is_none());
        assert!(default.client_pair.is_none());
    }

    #[test]
    fn skip_cert_verify_strict() {
        let fields = TrustFields::parse(&obj(json!({ "skip-cert-verify": true }))).expect("ок");
        assert!(fields.skip_cert_verify);
        let err = TrustFields::parse(&obj(json!({ "skip-cert-verify": "yes" }))).unwrap_err();
        assert!(matches!(
            err,
            ConnectError::InvalidField("proxies[].skip-cert-verify")
        ));
    }

    #[test]
    fn fingerprint_valid_hex_and_colons() {
        let fields = TrustFields::parse(&obj(json!({ "fingerprint": VALID_FP }))).expect("ок");
        assert_eq!(fields.fingerprint, Some([0u8; 32]));
        // Колонки + пробелы (порядок паритета: срезание → трим).
        let coloned = format!("{}:{}:  ", &VALID_FP[..32], &VALID_FP[32..]);
        let fields = TrustFields::parse(&obj(json!({ "fingerprint": coloned }))).expect("ок");
        assert_eq!(fields.fingerprint, Some([0u8; 32]));
    }

    #[test]
    fn fingerprint_browser_names_rejected() {
        for name in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
        ] {
            let err = TrustFields::parse(&obj(json!({ "fingerprint": name }))).unwrap_err();
            assert!(
                matches!(err, ConnectError::InvalidField("proxies[].fingerprint")),
                "браузерный ключ {name} отклонён"
            );
        }
    }

    #[test]
    fn fingerprint_bad_shape_rejected() {
        // Нечётная длина.
        let err = TrustFields::parse(&obj(json!({ "fingerprint": &VALID_FP[..63] }))).unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // 33 байта (66 символов).
        let err = TrustFields::parse(&obj(json!({ "fingerprint": format!("{VALID_FP}ab") })))
            .unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
        // Не-hex.
        let err = TrustFields::parse(&obj(json!({ "fingerprint": "zz".repeat(32) }))).unwrap_err();
        assert!(matches!(err, ConnectError::InvalidField(_)));
    }

    #[test]
    fn name_cert_verify_parses() {
        let fields =
            TrustFields::parse(&obj(json!({ "name-cert-verify": "cdn.example" }))).expect("ок");
        assert_eq!(fields.name_cert_verify.as_deref(), Some("cdn.example"));
    }

    #[test]
    fn key_pair_pem_text() {
        // Валидная самоподписанная пара через rcgen (dev-зависимость
        // крейта — прецедент тестов interop): PEM-строки ПЕРВЫЕ.
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let fields = TrustFields::parse(&obj(json!({
            "certificate": certified.cert.pem(),
            "private-key": certified.signing_key.serialize_pem(),
        })))
        .expect("ок");
        let pair = fields.client_pair.expect("пара загружена");
        assert_eq!(pair.cert.len(), 1);
    }

    #[test]
    fn key_pair_mismatch_rejected() {
        // Сертификат A + ключ B (разные ключевые пары) — паритет Go
        // `X509KeyPair`: несовпадение падает на загрузке конфига.
        let cert_a =
            rcgen::generate_simple_self_signed(vec!["a.example".to_owned()]).expect("rcgen");
        let key_b = rcgen::KeyPair::generate().expect("rcgen key");
        let err = TrustFields::parse(&obj(json!({
            "certificate": cert_a.cert.pem(),
            "private-key": key_b.serialize_pem(),
        })))
        .unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_)));
    }

    #[test]
    fn key_pair_bad_pem_rejected() {
        let err = TrustFields::parse(&obj(json!({
            "certificate": "not a pem",
            "private-key": "also not a pem",
        })))
        .unwrap_err();
        assert!(matches!(err, ConnectError::Tls(_)));
    }

    #[test]
    fn both_empty_no_pair() {
        // Обе строки пусты → mTLS не запрошен (паритет гейта
        // `len > 0 || len > 0`).
        let fields = TrustFields::parse(&obj(json!({
            "certificate": "",
            "private-key": "",
        })))
        .expect("ок");
        assert!(fields.client_pair.is_none());
    }

    #[test]
    fn home_dir_from_injection() {
        // XDG_CONFIG_HOME приоритет (решение владельца 29.12.2026
        // вариант (a) — зеркало provider_wiring::home_dir_from).
        assert_eq!(
            home_dir_from(Some(r"C:\Users\x".to_owned()), Some(r"C:\cfg".to_owned())).unwrap(),
            std::path::PathBuf::from(r"C:\cfg\mihomo")
        );
        // HOME fallback.
        assert_eq!(
            home_dir_from(Some(r"C:\Users\x".to_owned()), None).unwrap(),
            std::path::PathBuf::from(r"C:\Users\x\.config\mihomo")
        );
        // Пустые значения = отсутствующие (Go: пустая переменная = unset).
        assert!(home_dir_from(Some(String::new()), None).is_none());
        assert!(home_dir_from(None, None).is_none());
    }

    #[test]
    fn fingerprint_shape_shared_with_realm_gate() {
        // Колонки между половинами + краевые пробелы (порядок
        // паритета: сначала срезание ':', потом TRIM — краевой;
        // ВНУТРЕННИЕ пробелы между хеш-половинами остаются и делают
        // форму невалидной — паритет Go).
        let spaced = format!("  {}:{}  ", &VALID_FP[..32], &VALID_FP[32..]);
        assert!(fingerprint_shape_ok(&spaced));
        // Браузерный ключ — отклонён; нечётная длина — отклонена.
        assert!(!fingerprint_shape_ok("chrome"));
        assert!(!fingerprint_shape_ok(&VALID_FP[..63]));
        // Внутренний пробел (между половинами, не у краёв) — не-hex.
        assert!(!fingerprint_shape_ok(&format!(
            "{} {}",
            &VALID_FP[..32],
            &VALID_FP[32..]
        )));
        // Нормализация: колонтинуум ':' + регистр.
        let mixed = format!("{}:{}", VALID_FP[..32].to_uppercase(), &VALID_FP[32..]);
        assert_eq!(parse_fingerprint(&mixed).unwrap(), [0u8; 32]);
    }

    /// Пин-верификатор: leaf-совпадение → ок; не-лист → цепь с
    /// рут-кандидатом; несовпадение → ошибка.
    #[test]
    fn fingerprint_verifier_leaf_and_mismatch() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let der: &[u8] = certified.cert.der();
        let fp = {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
            let mut out = [0u8; 32];
            out.copy_from_slice(digest.as_ref());
            out
        };
        let end_entity = CertificateDer::from(der.to_vec());
        let server_name = ServerName::try_from("test.example".to_owned()).expect("валидное имя");
        let now = UnixTime::now();
        let algorithms =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        // Leaf-совпадение → ок (имя НЕ проверяется — паритет `return nil`).
        let verifier = FingerprintVerifier {
            fp,
            server_name: String::new(),
            algorithms,
        };
        assert!(
            verifier
                .verify_server_cert(&end_entity, &[], &server_name, &[], now)
                .is_ok(),
            "leaf-совпадение пина"
        );
        // Несовпадение → ошибка (паритет errNotMatch).
        let wrong = FingerprintVerifier {
            fp: [0xff; 32],
            server_name: String::new(),
            algorithms,
        };
        assert!(
            wrong
                .verify_server_cert(&end_entity, &[], &server_name, &[], now)
                .is_err()
        );
    }

    /// Пин-верификатор: не-leaf совпадение → цепь верифицируется с
    /// совпавшим сертификатом как рут-кандидатом (паритет
    /// `fingerprint.go:34-51`); имя сверки — SAN leaf-сертификата.
    #[test]
    fn fingerprint_verifier_non_leaf_chain() {
        // CA + leaf (подписан CA). KeyPair не Clone — ключ CA
        // ре-гидратируется из PKCS#8 DER (TryFrom авто-детектит алг).
        let mut ca_params = rcgen::CertificateParams::new(vec![]).expect("ca params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let ca_key_der = ca_key.serialize_der();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, ca_key);
        let ca_key2 = rcgen::KeyPair::try_from(ca_key_der).expect("ca key roundtrip");
        let ca_cert = ca_params.self_signed(&ca_key2).expect("ca cert");
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["leaf.example".to_owned()]).expect("leaf params");
        leaf_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_issuer)
            .expect("leaf cert");

        let ca_der: &[u8] = ca_cert.der();
        let leaf_der: &[u8] = leaf_cert.der();
        let ca_fp = {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ca_der);
            let mut out = [0u8; 32];
            out.copy_from_slice(digest.as_ref());
            out
        };
        let chain = [
            CertificateDer::from(leaf_der.to_vec()),
            CertificateDer::from(ca_der.to_vec()),
        ];
        let now = UnixTime::now();
        let algorithms =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let verifier = FingerprintVerifier {
            fp: ca_fp,
            server_name: "leaf.example".to_owned(),
            algorithms,
        };
        // Пин = CA (не-лист, i=1): цепь leaf → root {CA} + SAN сверка.
        let name = ServerName::try_from("leaf.example".to_owned()).expect("валидное имя");
        assert!(
            verifier
                .verify_server_cert(&chain[0], &chain[1..], &name, &[], now)
                .is_ok(),
            "не-leaf пин: цепь с рут-кандидатом"
        );
        // Пустое имя (tuic disable-sni паритет) — проверка имени
        // пропускается, цепь всё равно верифицируется.
        let any_name = ServerName::try_from("whatever.example".to_owned()).expect("валидное имя");
        assert!(
            verifier
                .verify_server_cert(&chain[0], &chain[1..], &any_name, &[], now)
                .is_ok(),
            "пустое имя сверки — цепь верифицируется"
        );
        // Несовпадение SAN → ошибка (имя сверяется на не-leaf ветке).
        let wrong_name_verifier = FingerprintVerifier {
            fp: ca_fp,
            server_name: "other.example".to_owned(),
            algorithms,
        };
        assert!(
            wrong_name_verifier
                .verify_server_cert(&chain[0], &chain[1..], &name, &[], now)
                .is_err()
        );
    }

    /// Name-верификатор: пустой рут-стек → цепь не верифицируется
    /// (wiring без платформенной зависимости).
    #[test]
    fn name_cert_verifier_empty_roots_reject() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let verifier = NameCertVerifier {
            dns_name: "test.example".to_owned(),
            roots: rustls::RootCertStore::empty(),
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        };
        let end_entity = CertificateDer::from(certified.cert.der().to_vec());
        let server_name = ServerName::try_from("test.example".to_owned()).expect("валидное имя");
        assert!(
            verifier
                .verify_server_cert(&end_entity, &[], &server_name, &[], UnixTime::now())
                .is_err()
        );
    }

    /// build_trust: пустые поля → None (исторический путь); пин →
    /// Some(верификатор); пин + пара → Some(оба шва).
    #[test]
    fn build_trust_composition() {
        // Пусто → None.
        let fields = TrustFields::parse(&obj(json!({}))).expect("ок");
        assert!(build_trust(&fields, "server.example").unwrap().is_none());
        // Пин → верификатор.
        let fields = TrustFields::parse(&obj(json!({ "fingerprint": VALID_FP }))).expect("ок");
        assert!(build_trust(&fields, "server.example").unwrap().is_some());
        // skip → верификатор.
        let fields = TrustFields::parse(&obj(json!({ "skip-cert-verify": true }))).expect("ок");
        assert!(build_trust(&fields, "server.example").unwrap().is_some());
        // Пин + mTLS-пара → оба шва.
        let certified =
            rcgen::generate_simple_self_signed(vec!["test.example".to_owned()]).expect("rcgen");
        let fields = TrustFields::parse(&obj(json!({
            "fingerprint": VALID_FP,
            "certificate": certified.cert.pem(),
            "private-key": certified.signing_key.serialize_pem(),
        })))
        .expect("ок");
        assert!(build_trust(&fields, "server.example").unwrap().is_some());
    }
}
