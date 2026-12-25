//! Локальный TLS-харнес для юнит-тестов крейта (D-54 б3 с2).
//!
//! Зачем: [`crate::session`] (writer/recv-таски) и [`crate::connect`]
//! (dial_tls_stream/start_session) оперируют конкретным типом транспорта
//! `TlsTcpStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>` —
//! подменить его duplex-стримом нельзя. Харнес поднимает ЛОКАЛЬНЫЙ TLS-сервер
//! на 127.0.0.1:0 (без внешних сетей и без стенда 80.87.199.150) и даёт
//! клиенту настоящий `TlsTcpStream` для тестов.
//!
//! # Сертификат (ОДНОРАЗОВЫЙ ТЕСТОВЫЙ, не секрет)
//!
//! SELF-SIGNED сертификат `CN=localhost` (SAN: DNS `localhost`, IP
//! `127.0.0.1`), сгенерированный локально (.NET `CertificateRequest`,
//! RSA-2048/SHA-256), срок действия 2020-01-01..2040-01-01. Форма — как у
//! `rcgen::generate_simple_self_signed` (без EKU/KU/BC-расширений): именно
//! такая форма проверена интероп-тестами aeris-tls как принимаемая rustls
//! при прямом доверии корню. Приватный ключ — тестовый, никогда не
//! используется nigде, кроме этого харнесса; СЕКРЕТОВ стенда/прода не
//! содержит (D-37 не нарушается: это не стенд-файл и не дамп).
//! rcgen в dev-dependencies крейта НЕТ (Cargo.toml менять запрещено) —
//! поэтому сертификат вкомпилен как константа.
//!
//! # Хелперы
//!
//! * [`client_config`] / [`server_config`] — конфиги rustls (aws-lc-rs
//!   провайдер, D-30);
//! * [`spawn_tls_server`] / [`spawn_raw_server`] — локальный сервер
//!   (TLS-приём / голый TCP) с обработчиком на соединение;
//! * [`read_frame`] / [`read_n`] / [`frame_bytes`] — наблюдение кадров
//!   на стороне сервера (склейка через TLS-границы записей — read_exact);
//! * [`parse_auth`] / [`password_sha256`] — проверка AUTH-буфера
//!   (sha256(password) + BE u16 + нули) БЕЗ логирования секрета.

#![allow(dead_code)] // часть хелперов нужна не каждому тест-модулю.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::Rng;
use crate::config::ConnectOptions;
use crate::wire::{Command, Frame, FrameHeader, HEADER_LEN};

/// Throwaway self-signed тестовый сертификат (CN=localhost; SAN DNS
/// localhost + IP 127.0.0.1; 2020..2040). Сгенерирован локально; см. доку
/// модуля. НЕ секрет.
pub const TEST_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIICyTCCAbGgAwIBAgIJAPjn4ByURGDPMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNV
BAMTCWxvY2FsaG9zdDAeFw0yMDAxMDEwMDAwMDBaFw00MDAxMDEwMDAwMDBaMBQx
EjAQBgNVBAMTCWxvY2FsaG9zdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC
ggEBAKF2Mn4WnPYjI+stuzy5WKpdR4i/5SaX5uTSZk4C5ejuNGWGf5UA+SG3FzNX
fFLQggaVQOCIdtGp/rtq606gIwWP4VeTfNh44pcUOcLjhqakAact4y2+hku07pp0
6sclIlV8pOsOXvNzdEK7pGo+C/qBADx5IQ/qMQsjay0dcNwPncPSO/HLpmns7dhZ
Dh3aDgtRKJgMJvASG19UBY1/IG4IvyX8kJEmR45Q75kU12K5ByudfhJiTEN5WPIr
F7pLnEYsmZDk4MFEKmHqBnungTWPaMLmiTnwqaO/Zh5Aiw95McTuSWFi/iCn4uEf
ETlx/v1SEsRr8XN12mcZ34JytpkCAwEAAaMeMBwwGgYDVR0RBBMwEYIJbG9jYWxo
b3N0gQR/AAABMA0GCSqGSIb3DQEBCwUAA4IBAQAy0TXj7KQJhaT5jlpdaTtTA8pa
latpuhXWhbEnNduicNByTS2ZmmnYmzJoYAV3+owx64CQV/pJznrk+tduYpBuls7F
RxaWJIrwgf/OWCZsFMiklCUDxpF2NNLZ8Ff3BkOqaALCB2Z0/nXm4wtNQzQvQWfx
HAlj05I+wlluCCeg36MpW1HUJwRwKhuXXYllEFQ6P9jIY/a9NtW3sOeY6ZqVYUqL
Mm7IVwyHHmwQ9+E0xrrCXr+P2YkX5qSTw+ht3BMYxYJ2eIe0Y/Ugh4gUlqaNAPqE
QH+yBx2B3/GQ0veoUxHDz283j3kuWVCiCjoI40iCzkPlujx/wEQo/Ul4u5WF
-----END CERTIFICATE-----
";

/// Throwaway тестовый ключ (PKCS#8) к [`TEST_CERT_PEM`]. НЕ секрет.
pub const TEST_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQChdjJ+Fpz2IyPr
Lbs8uViqXUeIv+Uml+bk0mZOAuXo7jRlhn+VAPkhtxczV3xS0IIGlUDgiHbRqf67
autOoCMFj+FXk3zYeOKXFDnC44ampAGnLeMtvoZLtO6adOrHJSJVfKTrDl7zc3RC
u6RqPgv6gQA8eSEP6jELI2stHXDcD53D0jvxy6Zp7O3YWQ4d2g4LUSiYDCbwEhtf
VAWNfyBuCL8l/JCRJkeOUO+ZFNdiuQcrnX4SYkxDeVjyKxe6S5xGLJmQ5ODBRCph
6gZ7p4E1j2jC5ok58Kmjv2YeQIsPeTHE7klhYv4gp+LhHxE5cf79UhLEa/Fzddpn
Gd+CcraZAgMBAAECggEAbqLaSHHgTfyYQS9N7HconVxbhwXO1Foj+cl+Fph/x9Np
jePSilxnWcXmnOSmqOx9HFurX+/CUzqD9RJ3eKHcPZRwmZzTYFW9Fj7isXtMqeUZ
yN91msPBrCCnmqjgs2Lrmt5U90gaogELuipvp+kqNhWs/sMVd51Gy9YSO5C/49ms
0WM7vcfl19N7rGrYDQY3uIE5ZPxFXFZfpxoXZRXdsZwSvTN64sh2E4C37etHNL9m
42KNPa19NBzm15WkfMl/sw04KVRtu46567gpartfR+raih6Jbb/nrPvZncHRG9ho
YOnuMf4L8K6Gd5jdybRNLgyqwFmGV/u3vI+V13AxzQKBgQDQS22HWifPRpa1uXsI
amZNVuPo+3Fz0rY+/7/wsMlkOEjDTqFjqwFnYXvk2Fj+qCYA+RRG0AZlJvMF5/nN
wdespxPDzdFDocX/zh7+op9aG/Ydm862Yk1U1FYqnVWj0sbGHDjDeJLsbP9P84gb
xmjIDuJ5lXLk6qhZ8a3M2kaUMwKBgQDGcOWOlIeM018jTtjMO7gt6gNr/Av8s3+3
1cWbKFPrLNF9D/22X/cj16AdUPoF6YQP4NwoM9LmNRDD8cvuPRPfCnDrqS5JbnqM
o0C51a/PMyApwiI9xhy8bRyFUuTDsIx5wUQLf9bY/jnvOhiyubfVHJEOhqc9ikdj
sQbK37seAwKBgQCJp39/9t3eRsks2aJsglyPef/updVpdPSKF9ySRVMiz2uO3zUb
OBUabDtDlpLh4OAUvode8PV4/c+XtKHLD/LnoBcYzLkiWBQRJPgo0fI7y8TP9nsa
30Y57IXxbb7+IDrLDDWbQODgLHxiKxBlQq9WnzeeoFyo2kdeAbEZc5s3LwKBgGi1
Z5udagz394p071aM6HlpspaHL3gO6wSAyz08wVMlmgCIsJJL/uctvvHZKaR2/FU4
jFK2TcFlHMyXyMiT9+lH5B+lbKQYpJeTCPNF+ve0/XKrWlAIOl9+n38GJ2nOvcD9
Jr9+nEpxkvZVTHT6JDNSWIQ2rwZ88YB8B56DAYQrAoGBAIWbAZsGcMaeTzIDXlhe
UVGIE5T0i8YkJrdoS1NYCh8uXs6pUDiDPKAb/7tq+4Q4CSD9F8gcqN4ac+ycBx1E
hNlAU66exnZ+BdgLXIcK0ps/CfZoBdokM9Xlu8gj4O/LDtXoqYX8tU5IJWF1PgVd
F5Mhqn+iI7vEKUJbEL5XLfQ9
-----END PRIVATE KEY-----
";

// ---------------------------------------------------------------------------
// PEM/base64 (свой минимальный декодер: в зависимостях крейта base64-крейта
// нет; PEM-парсинг rustls-pemfile тоже не подключён).
// ---------------------------------------------------------------------------

/// Минимальный base64-декодер (тестовый; пробелы/переносы строк игнорируются,
/// `=`-выравнивание — конец потока).
pub fn b64_decode(input: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc = 0u32;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for &b in input.as_bytes() {
        if b == b'=' {
            break;
        }
        if b == b'\n' || b == b'\r' || b == b' ' {
            continue;
        }
        let idx = T
            .iter()
            .position(|&c| c == b)
            .unwrap_or_else(|| panic!("base64 char {b:#x}"));
        acc = (acc << 6) | idx as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    out
}

/// Тело PEM-блока → DER (заголовки отбрасываются).
fn pem_der(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .unwrap_or_else(|| panic!("PEM begin {label}"))
        + begin.len();
    let stop = pem.find(&end).unwrap_or_else(|| panic!("PEM end {label}"));
    b64_decode(&pem[start..stop])
}

/// Тестовый сертификат (DER).
pub fn test_cert_der() -> CertificateDer<'static> {
    CertificateDer::from(pem_der(TEST_CERT_PEM, "CERTIFICATE"))
}

/// Тестовый ключ (PKCS#8 DER).
pub fn test_key_der() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pem_der(
        TEST_KEY_PEM,
        "PRIVATE KEY",
    )))
}

// ---------------------------------------------------------------------------
// Конфиги rustls (aws-lc-rs провайдер — D-30)
// ---------------------------------------------------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Клиентский конфиг. `trust_test_cert=true` — доверие тестовому
/// сертификату (корень = сам лист); `false` — пустое хранилище (хендшейк
/// обязан упасть проверкой сертификата).
pub fn client_config(trust_test_cert: bool) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    if trust_test_cert {
        roots
            .add(test_cert_der())
            .expect("тестовый сертификат принимается как корень");
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("провайдер поддерживает safe-default версии")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Серверный конфиг с тестовым сертификатом (опционально ALPN).
pub fn server_config(alpn: &[Vec<u8>]) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::server::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("провайдер поддерживает safe-default версии")
        .with_no_client_auth()
        .with_single_cert(vec![test_cert_der()], test_key_der())
        .expect("валидный тестовый серверный конфиг");
    cfg.alpn_protocols = alpn.to_vec();
    Arc::new(cfg)
}

/// Серверный TLS-стрим харнесса.
pub type ServerTls = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// Локальный сервер: адрес + фоновый таск приёма.
pub struct Server {
    pub addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        // Accept-цикл останавливается с дропом харнесс-сервера (таски
        // уже принятых соединений живут до своего завершения).
        self.handle.abort();
    }
}

/// Поднять локальный TLS-сервер на 127.0.0.1:0; на каждое соединение —
/// хендлер (принимает TLS-стрим). Хендлер-будущность обязана быть `'static`
/// (владетель всем нужным; наблюдение — через каналы, БЕЗ паник внутри).
pub async fn spawn_tls_server<F, Fut>(server_cfg: Arc<rustls::ServerConfig>, handler: F) -> Server
where
    F: Fn(ServerTls) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1:0");
    let addr = listener.local_addr().expect("local_addr");
    let acceptor = tokio_rustls::server::TlsAcceptor::from(server_cfg);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                // Ошибка хендшейка — нормальна для тестов отказов:
                // наблюдение ведётся на клиентской стороне.
                if let Ok(tls) = acceptor.accept(tcp).await {
                    handler(tls).await;
                }
            });
        }
    });
    Server { addr, handle }
}

/// Голый TCP-сервер (без TLS): хендлер получает `TcpStream` (тесты
/// отказов хендшейка / удержания соединения до выбора SNI).
pub async fn spawn_raw_server<F, Fut>(handler: F) -> Server
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1:0");
    let addr = listener.local_addr().expect("local_addr");
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _peer)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                handler(tcp).await;
            });
        }
    });
    Server { addr, handle }
}

/// Свободный локальный адрес, на котором НИЧЕГО не слушает (TCP refused).
pub fn dead_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind for dead addr");
    let addr = listener.local_addr().expect("local_addr");
    drop(listener);
    addr
}

// ---------------------------------------------------------------------------
// Наблюдение: кадры, AUTH, ожидание условий
// ---------------------------------------------------------------------------

/// Байты кадра AnyTLS (заголовок + данные) — для серверной эмуляции пира.
pub fn frame_bytes(cmd: Command, sid: u32, data: &[u8]) -> Vec<u8> {
    Frame {
        cmd,
        sid,
        data: data.to_vec(),
    }
    .to_bytes()
    .expect("кадр тестов валиден")
}

/// Прочитать ровно `n` байт; `None` — EOF/ошибка чтения (наблюдение
/// закончено).
pub async fn read_n<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    match s.read_exact(&mut buf).await {
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}

/// Прочитать один кадр (заголовок + данные); `None` — EOF/ошибка/неизвестная
/// команда. Данные читаются ПОСЛЕ заголовка — склейка через границы TLS-записей
/// гарантирована `read_exact`.
pub async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> Option<(Command, u32, Vec<u8>)> {
    let mut hdr = [0u8; HEADER_LEN];
    if s.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let header = FrameHeader::parse(&hdr).ok()?;
    let mut data = vec![0u8; header.len as usize];
    if header.len > 0 && s.read_exact(&mut data).await.is_err() {
        return None;
    }
    Some((header.cmd, header.sid, data))
}

/// sha256(password) — эталон для проверки AUTH-буфера (тестовый
/// независимый расчёт; СЕКРЕТ не логируется).
pub fn password_sha256(password: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(password.as_bytes()).into()
}

/// Разбор AUTH-буфера: `sha256(32) + padding0_len(BE u16) + нули(padding0)`.
/// Возвращает (хэш, padding0, все_ли_нули_заполнитель). `None` — буфер
/// короче минимума.
pub fn parse_auth(buf: &[u8]) -> Option<([u8; 32], u16, bool)> {
    if buf.len() < 34 {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&buf[..32]);
    let padding0 = u16::from_be_bytes([buf[32], buf[33]]);
    let zeros_ok = buf[34..].iter().all(|&b| b == 0);
    Some((hash, padding0, zeros_ok))
}

/// Ожидать условия (поллинг 5 мс) до таймаута; `false` — не наступило.
pub async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Детерминированный Rng для writer-тасков тестов (конвенция
/// padding.rs/oracle_vectors).
pub struct TestRng(u64);

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl Rng for TestRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> crate::Result<()> {
        for b in buf.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

/// Собрать [`crate::client::ClientInner`] для тестов (сервер задаётся
/// адресом; TLS-соединение устанавливается отдельно хендлером
/// харнесс-сервера).
/// Пароль всегда `test-password` (хэш вычислен тем же sha256 — тесты
/// сверяют AUTH-буфер независимо).
pub fn build_client_inner(
    server_addr: SocketAddr,
    opts: ConnectOptions,
    tls: Arc<rustls::ClientConfig>,
    events_tx: tokio::sync::mpsc::UnboundedSender<crate::session::ClientEvent>,
) -> Arc<crate::client::ClientInner> {
    use crate::padding::PaddingScheme;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    Arc::new(crate::client::ClientInner {
        server_addr,
        tls: (*tls).clone(),
        opts,
        password_sha256: password_sha256("test-password"),
        scheme: Arc::new(tokio::sync::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().expect("дефолтная схема валидна"),
        ))),
        seq_counter: AtomicU64::new(0),
        events_tx,
        state: Mutex::new(crate::client::empty_state()),
        die: AtomicBool::new(false),
    })
}

// ---------------------------------------------------------------------------
// Клиентская сторона: TLS-коннект + полная локальная сессия
// ---------------------------------------------------------------------------

/// Клиентский TLS-коннект к харнесс-серверу (SNI — `server_name`;
/// сертификат харнесса доверяется [`client_config`](true)).
pub async fn client_connect(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> crate::session::TlsTcpStream {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect к харнесс-серверу");
    let domain =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("валидное SNI-имя");
    let connector = tokio_rustls::TlsConnector::from(cfg);
    connector
        .connect(domain, tcp)
        .await
        .expect("TLS-хендшейк с харнесс-сервером")
}

/// Сервер со скриптованным поведением: тест шлёт байты (кадры AnyTLS)
/// через [`ScriptedServer::script_tx`], наблюдает кадры клиента через
/// [`ScriptedServer::obs_rx`]. Handler живёт до закрытия соединения.
pub struct ScriptedServer {
    pub server: Server,
    pub script_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub obs_rx: tokio::sync::mpsc::UnboundedReceiver<(Command, u32, Vec<u8>)>,
}

/// Сервер-«двунаправленный»: принимает TLS-соединения; на каждое —
/// цикл скрипт (тест→сервер) / наблюдение (сервер→тест). Split-половины
/// снимают конфликт заимствований `select!` (чтение/запись — разные
/// половины одного стрима).
///
/// Скрипт обслуживает ПЕРВОЕ соединение (приёмник уникален; последующие
/// соединения — инертны): юнит-тесты работают с одним соединением.
pub async fn spawn_scripted_server(server_cfg: Arc<rustls::ServerConfig>) -> ScriptedServer {
    // Turbofish: вывод типов в select! без явного T выбирает UNSIZED [u8]
    // (контекст write_all(&bytes)) — аннотируем канал явно.
    let (script_tx, script_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (obs_tx, obs_rx) = tokio::sync::mpsc::unbounded_channel();
    // Receiver уникален, а handler — Fn: забираем ОДИН раз (первым
    // соединением); обёртка снимает запрет «move out of captured».
    let script_rx = Arc::new(tokio::sync::Mutex::new(Some(script_rx)));
    let server = spawn_tls_server(server_cfg, move |tls| {
        let script_rx = Arc::clone(&script_rx);
        let obs_tx = obs_tx.clone();
        async move {
            let taken = script_rx.lock().await.take();
            let Some(mut script_rx) = taken else {
                return;
            };
            let (mut rd, mut wr) = tokio::io::split(tls);
            loop {
                tokio::select! {
                    cmd = script_rx.recv() => match cmd {
                        Some(bytes) => {
                            if wr.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    frame = read_frame(&mut rd) => match frame {
                        Some((cmd, sid, data)) => {
                            if obs_tx.send((cmd, sid, data)).is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                }
            }
        }
    })
    .await;
    ScriptedServer {
        server,
        script_tx,
        obs_rx,
    }
}

/// Полная локальная клиентская сессия поверх готового харнесс-сервера:
/// TLS-коннект + split + writer/recv-таски (как
/// [`crate::connect::start_session`], но с инжектированным
/// [`TestRng`] — детерминированный padding).
///
/// Возвращает сессию, канал клиентских событий и хендлы тасков
/// (наблюдение завершения после [`crate::session::Session::close`]).
pub async fn client_session(
    server: &Server,
    scheme: crate::padding::PaddingScheme,
    seq: u64,
    control_write_timeout: Duration,
) -> LocalSession {
    use crate::session::{Session, SessionInner};
    let tls = client_connect(server.addr, client_config(true), "localhost").await;
    let (read_half, write_half) = tokio::io::split(tls);
    let (write_tx, write_rx) = tokio::sync::mpsc::unbounded_channel();
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
    let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(scheme)));
    let inner = Arc::new(SessionInner::new(
        seq,
        write_tx,
        events_tx,
        scheme,
        control_write_timeout,
    ));
    let writer = tokio::spawn(crate::session::writer_task(
        write_half,
        write_rx,
        Arc::clone(&inner),
        TestRng::new(42),
    ));
    inner.register_task(writer.abort_handle());
    let recv = tokio::spawn(crate::session::recv_task(read_half, Arc::clone(&inner)));
    inner.register_task(recv.abort_handle());
    LocalSession {
        session: Arc::new(Session::new(inner)),
        events_rx,
        writer,
        recv,
    }
}

/// Полная локальная сессия: харнесс-сервер + клиентский TLS-коннект +
/// writer/recv-таски. Convenience-обёртка [`spawn_scripted_server`] +
/// [`client_session`] со скриптованным сервером.
pub async fn start_local_session(
    server_cfg: Arc<rustls::ServerConfig>,
    scheme: crate::padding::PaddingScheme,
    seq: u64,
    control_write_timeout: Duration,
) -> (ScriptedServer, LocalSession) {
    let scripted = spawn_scripted_server(server_cfg).await;
    let ls = client_session(&scripted.server, scheme, seq, control_write_timeout).await;
    (scripted, ls)
}

/// [`LocalSession`] — клиентская сессия + наблюдение тасков. Сервер
/// владеет вызывающая сторона ([`ScriptedServer`] / [`Server`]).
pub struct LocalSession {
    pub session: Arc<crate::session::Session>,
    pub events_rx: tokio::sync::mpsc::UnboundedReceiver<crate::session::ClientEvent>,
    pub writer: tokio::task::JoinHandle<()>,
    pub recv: tokio::task::JoinHandle<()>,
}

// ---------------------------------------------------------------------------
// Echo-сервер: AUTH-валидация + эхо PSH (интеграционные тесты клиента)
// ---------------------------------------------------------------------------

/// Echo-сервер харнесса: на каждое соединение — валидация AUTH-буфера
/// (дефолтная схема: `sha256(password)` + 30 + нули = 64 байта), затем
/// кадровый цикл: ПЕРВЫЙ PSH каждого sid = адрес назначения (пропуск,
/// семантика mihomo CreateProxy), последующие PSH — эхо стриму; FIN —
/// сброс состояния sid. kadры после AUTH видны тесту через
/// [`EchoServer::observed_rx`].
pub struct EchoServer {
    pub server: Server,
    /// Соединений с валидным AUTH.
    pub authed: Arc<std::sync::atomic::AtomicUsize>,
    /// Соединений с невалидным AUTH / обрывом до него.
    pub auth_failed: Arc<std::sync::atomic::AtomicUsize>,
    pub observed_rx: tokio::sync::mpsc::UnboundedReceiver<(Command, u32, Vec<u8>)>,
}

pub async fn spawn_echo_server(
    server_cfg: Arc<rustls::ServerConfig>,
    password: &str,
) -> EchoServer {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let authed = Arc::new(AtomicUsize::new(0));
    let auth_failed = Arc::new(AtomicUsize::new(0));
    let (obs_tx, observed_rx) = tokio::sync::mpsc::unbounded_channel();
    let password = password.to_string();
    let authed_for_closure = Arc::clone(&authed);
    let auth_failed_for_closure = Arc::clone(&auth_failed);
    let server = spawn_tls_server(server_cfg, move |mut tls| {
        let password = password.clone();
        let authed = Arc::clone(&authed_for_closure);
        let auth_failed = Arc::clone(&auth_failed_for_closure);
        let obs_tx = obs_tx.clone();
        async move {
            // AUTH: дефолтная схема → 34 + padding0(30) = 64 байта.
            let mut auth = vec![0u8; 64];
            if tls.read_exact(&mut auth).await.is_err() {
                auth_failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let expected = password_sha256(&password);
            let ok = parse_auth(&auth)
                .map(|(h, p0, z)| h == expected && p0 == 30 && z)
                .unwrap_or(false);
            if !ok {
                auth_failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            authed.fetch_add(1, Ordering::Relaxed);
            // Кадровый цикл: первый PSH sid'а = назначение (пропуск).
            let mut dest_seen: HashSet<u32> = HashSet::new();
            while let Some((cmd, sid, data)) = read_frame(&mut tls).await {
                let _ = obs_tx.send((cmd, sid, data.clone()));
                match cmd {
                    Command::Push if dest_seen.insert(sid) => {}
                    Command::Push => {
                        let frame = frame_bytes(Command::Push, sid, &data);
                        if tls.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                    Command::Fin => {
                        dest_seen.remove(&sid);
                    }
                    _ => {}
                }
            }
        }
    })
    .await;
    EchoServer {
        server,
        authed,
        auth_failed,
        observed_rx,
    }
}
