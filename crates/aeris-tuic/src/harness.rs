//! Локальный QUIC-харнес для юнит-тестов крейта (D-54 б3).
//!
//!_PARITY_: харнес поднимает пару quinn-endpoint'ов на loopback (сервер +
//! «сырой» клиент) — без реальной сети и без внешних гонток. TLS-сертификат
//! handmade: в зависимостях крейта нет rcgen (добавление зависимостей вне
//! рамок батча — см. отчёт D-54 б3), поэтому минимальный RFC 5280
//! сертификат собирается DER-энкодингом здесь, ключ — Ed25519 через
//! aws-lc-rs (D-30: единственная крипто-зависимость крейта).
//!
//! Сертификат: v3, self-signed (issuer == subject), SAN dNSName=localhost +
//! iPAddress=127.0.0.1, валидность 2024–2035 (UTCTime), без EKU —
//! rustls-webpki принимает лист без EKU (`KeyUsage::server_auth` =
//! required_if_present), SAN обязателен (CN игнорируется).
//!
//! Секреты харнесса (`TEST_PASSWORD`) — фиктивные; секреты стенда не
//! используются и не логируются.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use quinn::{Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::task::JoinHandle;

use crate::config::ConnectOptions;

/// Тестовый UUID (не секрет — та же строка уже используется в тестах крейта
/// и в конфиг-доках).
pub(crate) const TEST_UUID: &str = "3a738e45-6ca6-4a4e-a9ff-552e7be34be1";

/// Фиктивный пароль харнесса (НЕ секрет стенда).
pub(crate) const TEST_PASSWORD: &str = "harness-password-not-a-secret";

/// SNI/имя сервера харнесса (совпадает с SAN сертификата).
pub(crate) const TEST_SERVER_NAME: &str = "localhost";

// ---------------------------------------------------------------------------
// Минимальный DER-энкодинг (строго DER; только то, что нужно сертификату)
// ---------------------------------------------------------------------------

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let be = n.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).expect("n > 0");
        let mut out = vec![(0x80 | (be.len() - first)) as u8];
        out.extend_from_slice(&be[first..]);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn cat(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&p);
    }
    out
}

/// (cert DER, PKCS#8 v1 private key DER) — генерируются один раз на процесс.
fn test_cert() -> (&'static [u8], &'static [u8]) {
    static CERT: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    let (cert, key) = CERT.get_or_init(|| {
        let kp = Ed25519KeyPair::generate().expect("ed25519 keygen");
        let pubkey: Vec<u8> = kp.public_key().as_ref().to_vec();
        let pkcs8 = kp.to_pkcs8v1().expect("pkcs8 v1").as_ref().to_vec();

        // OID: Ed25519 (1.3.101.112), CN (2.5.4.3), SAN (2.5.29.17).
        let ed25519_alg = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
        let cn = tlv(0x0c, b"Aeris TUIC harness");
        let name = tlv(
            0x30,
            &tlv(0x31, &tlv(0x30, &cat([tlv(0x06, &[0x55, 0x04, 0x03]), cn]))),
        );
        let spki = tlv(
            0x30,
            &cat([
                tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70])),
                tlv(0x03, &cat([vec![0x00], pubkey])),
            ]),
        );
        let validity = tlv(
            0x30,
            &cat([tlv(0x17, b"240101000000Z"), tlv(0x17, b"351231235959Z")]),
        );
        // SAN extension: SEQUENCE { dNSName [2], iPAddress [7] }, critical.
        let san_names = tlv(
            0x30,
            &cat([
                tlv(0x82, TEST_SERVER_NAME.as_bytes()),
                tlv(0x87, &[127, 0, 0, 1]),
            ]),
        );
        let san_ext = tlv(
            0x30,
            &cat([
                tlv(0x06, &[0x55, 0x1d, 0x11]),
                tlv(0x01, &[0xff]),
                tlv(0x04, &san_names),
            ]),
        );
        let extensions = tlv(0xa3, &tlv(0x30, &san_ext));
        let tbs = tlv(
            0x30,
            &cat([
                tlv(0xa0, &tlv(0x02, &[0x02])), // version: v3
                tlv(0x02, &[0x01]),             // serial: 1
                ed25519_alg.clone(),
                name.clone(), // issuer
                validity,
                name, // subject (self-signed)
                spki,
                extensions,
            ]),
        );
        let sig = kp.sign(&tbs);
        let cert = tlv(
            0x30,
            &cat([
                tbs,
                ed25519_alg,
                tlv(0x03, &cat([vec![0x00], sig.as_ref().to_vec()])),
            ]),
        );
        (cert, pkcs8)
    });
    (cert, key)
}

/// Серверный QUIC-эндпоинт на 127.0.0.1:0 (ALPN `h3` — как у клиента по
/// умолчанию); `transport` — кастомный транспорт (например, отключение
/// датаграмм), None — дефолты.
fn server_endpoint(transport: Option<TransportConfig>) -> Endpoint {
    let (cert, key) = test_cert();
    let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.to_vec())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec())),
    )
    .expect("single cert");
    sc.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(sc).expect("quic server config");
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic));
    if let Some(t) = transport {
        cfg.transport_config(Arc::new(t));
    }
    Endpoint::server(cfg, "127.0.0.1:0".parse().expect("bind addr")).expect("server endpoint")
}

/// Клиентский TLS-конфиг, доверяющий тестовому сертификату (X25519-only kx —
/// паттерн стенд-зонда: убираем PQ-фрагментацию как переменную).
pub(crate) fn client_tls() -> Arc<rustls::ClientConfig> {
    let mut store = rustls::RootCertStore::empty();
    store
        .add(CertificateDer::from(test_cert().0.to_vec()))
        .expect("test root cert");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519));
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(store)
            .with_no_client_auth(),
    )
}

/// Сервер харнесса: accept-цикл, на каждое соединение — `on_conn`
/// (boxed future). Drop — abort accept-таска.
pub(crate) struct TestServer {
    pub addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(crate) fn test_server(
    transport: Option<TransportConfig>,
    on_conn: impl Fn(quinn::Connection) -> Pin<Box<dyn Future<Output = ()> + Send>>
    + Send
    + Sync
    + 'static,
) -> TestServer {
    let endpoint = server_endpoint(transport);
    let addr = endpoint.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            // Вызов до `async move`: `on_conn` — `Fn` (заимствование), в
            // таск перемещается только готовое будущее.
            let keepalive = conn.clone();
            let fut = on_conn(conn);
            tokio::spawn(async move {
                // Hold-alive: QUIC-соединение закрывается только по drop
                // ПОСЛЕДНЕЙ ссылки (quinn `ConnectionRef` refcount). Без
                // этого клона drop `conn` внутри обработчика (или после
                // него) послал бы CONNECTION_CLOSE раньше, чем клиент
                // прочитает ответ (датаграммы/данные стримов заменяются
                // закрытием — гонка, воспроизводится детерминированно).
                // Клон живёт до уничтожения рантайма (#[tokio::test]).
                let _keepalive = keepalive;
                fut.await;
                std::future::pending::<()>().await;
            });
        }
    });
    TestServer { addr, handle }
}

/// «Сырое» QUIC-соединение клиента к серверу харнесса — без TUIC-auth и без
/// менеджера сессий крейта (для модульных юнит-тестов `udp`/`tcp`/`auth`).
/// Эндпоинт возвращается вместе с соединением (драйвер I/O жив, пока жив
/// эндпоинт).
pub(crate) struct RawClient {
    // Hold-alive: драйвер QUIC I/O жив, пока жив эндпоинт; поле
    // намеренно не читается (владельцы-тесты держат `RawClient` до конца).
    #[expect(
        dead_code,
        reason = "удержание драйвера QUIC I/O (см. комментарий выше)"
    )]
    pub endpoint: Endpoint,
    pub conn: quinn::Connection,
}

pub(crate) async fn raw_client(addr: SocketAddr) -> RawClient {
    let mut endpoint =
        Endpoint::client("0.0.0.0:0".parse().expect("bind addr")).expect("client endpoint");
    // ALPN `h3` — как дефолт `ConnectOptions::alpn` у крейта (сервер
    // харнесса требует h3; пустой список = без ALPN-расширения = alert 78).
    let mut tls = (*client_tls()).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic client config"),
    ));
    client_config.transport_config(Arc::new(TransportConfig::default()));
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect(addr, TEST_SERVER_NAME)
        .expect("connect setup")
        .await
        .expect("handshake");
    RawClient { endpoint, conn }
}

/// ConnectOptions харнесса (SNI localhost — SAN сертификата; фиктивный
/// пароль).
pub(crate) fn test_opts() -> ConnectOptions {
    ConnectOptions::new(TEST_SERVER_NAME, TEST_UUID, TEST_PASSWORD).expect("harness options")
}
