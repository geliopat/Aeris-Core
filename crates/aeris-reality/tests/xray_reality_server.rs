//! End-to-end interop: REALITY TLS 1.3 handshake against a REAL Xray server
//! (PROTO-01, этап 5, подпункт «REALITY TLS-интеграция»).
//!
//! Provenance: the server binary is built from the pinned Xray-core baseline
//! (`upstream/sources.json`) by `tools/run-xray-interop.ps1`. Semantics from
//! Xray `reality.go` `UClient` (чистая комната, D-26).
//!
//! Flow under test (mirrors reality.go lines 134–295):
//! 1. `ClientHello::new` (torajs-tls, TLS 1.3, гибридный X25519MLKEM768
//!    key share + компанейный X25519; серверы Xray ≥ 26.9.9 отклоняют
//!    `ClientHello` без гибридной записи).
//! 2. `encode` → `ClientHello` bytes; random at `[6..38]`.
//! 3. `auth_key = HKDF-SHA256(ECDH(client_priv, server_static_pub),
//!    salt=random[0..20], info="REALITY")`; `client_priv` — тот же ключ,
//!    что уходит в расширение `key_share` (геттер форка).
//! 4. `sealed = AES-256-GCM(auth_key, nonce=random[20..32], aad, plaintext)`;
//!    `aad` — `ClientHello` с обнулённым слотом `[39..71]`, `plaintext` —
//!    16 байт.
//! 5. `reality_set_session_id(sealed)` → `encode_record` → отправка.
//! 6. `ServerHello` парсится вручную, транскрипт строится по тем же байтам,
//!    `ServerFlight::new` + `Connection::from_flight` доводят TLS 1.3.
//! 7. Утверждение: рукопожатие завершается без ошибки/алерта.
//!
//! Сертификат сервера принимается «доверяем всему» (Xray REALITY отдаёт
//! self-signed сертификат с HMAC-подписью); HMAC-верификация — отдельный
//! юнит-тест в `verify.rs`, здесь не повторяется.
//!
//! Env-гейт: тест пропускается без `AERIS_XRAY_BIN` (в CI нет Go).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_reality::{RealityConfig, reality_exchange, recv_records, send_record};
use aeris_vless::{
    Addons, Address, Command as VlessCommand, RequestHeader, decode_response_header,
    encode_request_header,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torajs_crypto::x25519::SecretKey as X25519SecretKey;
use torajs_tls::CipherSuite;

/// Synthetic UUID (тот же документированный тестовый аккаунт, что в
/// `xray_server.rs` / `xhttp_h3_server.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

/// Статический ключ сервера REALITY (фиксированный тестовый вектор).
/// Любые 32 байта валидны: RFC 7748 клампит скаляр при использовании.
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];

/// `ShortId`, который клиент кладёт в session plaintext.
const SHORT_ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// Конфиг клиента для обоих интероп-тестов: реальный Xray-сервер, SNI
/// `localhost` (совпадает с `serverNames` конфига), зафиксированная сюита
/// для детерминированного камуфляжного полёта. HMAC-верификация сертификата
/// — живая, через `transport::RealityVerifier`.
fn test_reality_config(server_pub: [u8; 32]) -> RealityConfig {
    RealityConfig {
        public_key: server_pub,
        short_id: SHORT_ID,
        server_name: "localhost".to_string(),
        fingerprint: None,
        max_time_diff_secs: 120,
        cipher_suite: Some(CipherSuite::Aes128GcmSha256),
    }
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-reality-interop-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct XrayServer {
    child: Child,
    dir: PathBuf,
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Статический TLS 1.3 полёт «камуфляжного» dest.
///
/// Xray-сервер REALITY диалит `dest` и сканирует его ответ по типам записей
/// (xtls/reality `tls.go:330-381`): запись 0 — `0x16` c `ServerHello`
/// (версия `0303`, suite из TLS 1.3, `supported_versions=0304`, `key_share`
/// X25519/X25519MLKEM768), запись 1 — CCS (`0x14`, ровно 6 байт), записи
/// 2-5 — `0x17` (`EncryptedExtensions`, `Certificate`, `CertificateVerify`,
/// `Finished`), запись 6 (`NewSessionTicket`) опциональна. Тела `0x17`-записей
/// Xray не расшифровывает — содержимое произвольное.
///
/// После сканирования Xray строит собственный полёт: подменяет слот
/// `key_share` в `ServerHello` на свой эфемерный X25519-ключ
/// (`handshake_server_tls13.go:119-128` — через алиасинг срезов `cryptobyte`
/// в `hs.hello.original`), шлёт свой self-signed сертификат с HMAC-штампом
/// `auth_key` и свой `Finished`. Клиентская сторона (uTLS или torajs-tls)
/// выводит ключи из подменённого `key_share` — транскрипт совпадает.
///
/// Suite жёстко `TLS_AES_128_GCM_SHA256` (`0x1301`): тестовый клиент
/// предлагает только его (Xray проверит `cipherSuiteTLS13ByID`, `tls.go:372`).
/// `session_id` — эхо из `ClientHello` клиента (RFC 8446 §4.1.3: сервер
/// обязан вернуть его без изменений; клиентская проверка —
/// `ClientHello::check_echo`).
fn build_camo_flight(session_id: &[u8]) -> Vec<u8> {
    debug_assert!(session_id.len() <= 32);
    // ServerHello (RFC 8446, §4.3): legacy_version, random,
    // legacy_session_id, cipher_suite, legacy_compression_method,
    // extensions. Go-парсер Xray читает поля строго в этом порядке
    // (handshake_messages.go:877-881).
    let mut sh: Vec<u8> = Vec::new();
    // legacy_version = 0303 (требование tls.go:371)
    sh.extend_from_slice(&[0x03, 0x03]);
    // random: 32 байта (Xray не проверяет)
    sh.extend_from_slice(&[0x42u8; 32]);
    // legacy_session_id: эхо из ClientHello
    sh.push(u8::try_from(session_id.len()).expect("session id fits u8"));
    sh.extend_from_slice(session_id);
    // cipher_suite = TLS_AES_128_GCM_SHA256 (0x1301) — единственный,
    // который предлагает тестовый клиент
    sh.extend_from_slice(&[0x13, 0x01]);
    // compression_method: null
    sh.push(0x00);
    // extensions
    let mut exts: Vec<u8> = Vec::new();
    // supported_versions (0x002B) = 0304
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033): X25519 (0x001D), 32-байтный валидный ключ
    // (u-координата basepoint). Xray его не использует — затирает своим.
    let mut ks_data = vec![0x00, 0x1d, 0x00, 0x20];
    ks_data.push(0x09);
    ks_data.extend_from_slice(&[0x00u8; 31]);
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(
        &u16::try_from(ks_data.len())
            .expect("fits u16")
            .to_be_bytes(),
    );
    exts.extend_from_slice(&ks_data);
    sh.extend_from_slice(&u16::try_from(exts.len()).expect("fits u16").to_be_bytes());
    sh.extend_from_slice(&exts);

    // Заголовок handshake: type(1)=02 + len(3).
    let mut flight: Vec<u8> = vec![0x02];
    let n = u32::try_from(sh.len()).expect("fits u32");
    // младшие три байта длины в прямом порядке
    flight.extend_from_slice(&n.to_be_bytes()[1..]);
    flight.extend_from_slice(&sh);

    // Record 0: 0x16 + версия 0303 + длина.
    let mut out: Vec<u8> = vec![0x16, 0x03, 0x03];
    out.extend_from_slice(&u16::try_from(flight.len()).expect("fits u16").to_be_bytes());
    out.extend_from_slice(&flight);

    // Record 1: CCS (0x14), ровно 6 байт записи (tls.go:352).
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // Records 2-5: app_data (0x17) — EncryptedExtensions, Certificate,
    // CertificateVerify, Finished. Xray не расшифровывает их, но записывает
    // длины записей и подгоняет под них собственные шифрованные записи
    // (conn.go:551-577: padding = handshakeLen[i] - len(record) - overhead;
    // при padding < 0 — ошибка). Поэтому размеры должны покрывать реальный
    // полёт Xray (EE ~35, Cert ~400, CV ~90, Fin ~55 байт на проводе) с
    // запасом; EE ≤ 512 — иначе ранний выход tls.go:355.
    let sizes = [64u16, 1024, 256, 128];
    for &size in &sizes {
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&size.to_be_bytes());
        for j in 0..size {
            // тело произвольное; младший байт счётчика уже помещается в u8
            out.push(u8::try_from(j & 0xff).expect("masked to u8"));
        }
    }
    out
}

/// Поднимает локальный «камуфляжный» dest: Xray диалит его ДО разбора
/// `ClientHello` (xtls/reality `tls.go:169`): диал упал → соединение
/// закрыто. На каждое входящее соединение: читаем `ClientHello`, извлекаем
/// `session_id` (эхо — RFC 8446 §4.1.3) и отвечаем статическим TLS 1.3
/// полётом, после чего держим соединение.
async fn spawn_camo_dest() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("camo listener addr").port();
    let handle = tokio::spawn(async move {
        // Xray диалит dest на каждое входящее соединение (включая короткие
        // подключения от wait_ready) — принимаем несколько.
        loop {
            match listener.accept().await {
                Ok((mut sock, _)) => {
                    tokio::spawn(async move {
                        // readClientHello форвардит байты клиента на dest
                        // через MirrorConn.Read (tls.go:75-77); читаем с
                        // таймаутом — для wait_ready-проб CH не придёт.
                        let mut probe = [0u8; 2048];
                        let n = match timeout(Duration::from_secs(3), sock.read(&mut probe)).await {
                            Ok(Ok(n)) => n,
                            _ => 0,
                        };
                        // ClientHello в записи: record(5) + hs(4) + ver(2)
                        // + random(32) → sid_len на офсете 43.
                        if n < 44 {
                            return; // нет ClientHello — полёт не нужен
                        }
                        let Some(&sid_len) = probe.get(43) else {
                            return;
                        };
                        let Some(sid_end) = 44usize.checked_add(usize::from(sid_len)) else {
                            return;
                        };
                        let Some(sid) = probe.get(44..sid_end) else {
                            return;
                        };
                        let flight = build_camo_flight(sid);
                        let _ = sock.write_all(&flight).await;
                        let _keepalive = sock;
                        std::future::pending::<()>().await;
                    });
                }
                Err(_) => return,
            }
        }
    });
    (port, handle)
}

/// Bind a loopback listener, retrying on address collision. Tests run in
/// parallel and `free_port()` drops its probe before a sibling test can
/// claim the same port, so a plain bind can fail spuriously.
async fn bind_loopback(attempts: u8) -> tokio::net::TcpListener {
    let mut last_err = None;
    for _ in 0..attempts {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(err) => last_err = Some(err),
        }
    }
    panic!("bind loopback failed after {attempts} attempts: {last_err:?}");
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind for port selection");
    let port = listener.local_addr().expect("selected port").port();
    drop(listener);
    port
}

/// Пишет конфиг Xray и запускает сервер. `maxTimeDiff` — в МИЛЛИСЕКУНДАХ
/// (xray reality/config.go: `time.Duration(c.MaxTimeDiff) * time.Millisecond`);
/// 120000 = 120 с с запасом на усечение таймстемпа до целых секунд.
fn spawn_xray(
    bin: &std::path::Path,
    dir: &std::path::Path,
    port: u16,
    dest_port: u16,
    priv_b64: &str,
) -> XrayServer {
    let config_path = dir.join("config.json");
    let config = format!(
        r#"{{
  "log": {{ "loglevel": "debug" }},
  "inbounds": [{{
    "listen": "127.0.0.1",
    "port": {port},
    "protocol": "vless",
    "settings": {{
      "clients": [{{ "id": "{ACCOUNT_UUID}" }}],
      "decryption": "none"
    }},
    "streamSettings": {{
      "network": "raw",
      "security": "reality",
      "realitySettings": {{
        "show": true,
        "dest": "127.0.0.1:{dest_port}",
        "serverNames": ["localhost"],
        "privateKey": "{priv_b64}",
        "shortIds": ["0123456789abcdef"],
        "maxTimeDiff": 120000
      }}
    }}
  }}],
  "outbounds": [{{
    "protocol": "freedom",
    "settings": {{
      "firewall": [{{ "action": "allow", "ip": ["127.0.0.1"] }}]
    }}
  }}]
}}"#
    );
    // Transient fs errors (AV scan / handle contention) must not flake the
    // suite: retry with backoff before giving up.
    let mut write_ok = false;
    for write_try in 0..10 {
        if std::fs::write(&config_path, &config).is_ok() {
            write_ok = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(
            100 * u64::try_from(write_try + 1).unwrap_or(1),
        ));
    }
    assert!(write_ok, "write config failed after 10 attempts");
    let child = Command::new(bin)
        .args(["run", "-c"])
        .arg(&config_path)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn xray");
    XrayServer {
        child,
        dir: dir.to_path_buf(),
    }
}

/// Пытается подключиться к серверу до готовности (до `deadline`).
async fn wait_ready(addr: SocketAddr, deadline: std::time::Instant) -> std::io::Result<()> {
    loop {
        match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => {
                if std::time::Instant::now() < deadline {
                    continue;
                }
                return Err(e);
            }
            Err(_) => {
                if std::time::Instant::now() < deadline {
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "xray server not ready",
                ));
            }
        }
    }
}

/// Spawn Xray with retry: a sibling test process can claim the chosen
/// `free_port()` between probe and bind (xray exits with "Only one usage of
/// each socket address"); retry on fresh ports until the process stays up
/// and answers connects.
async fn spawn_xray_with_retry(
    bin: &std::path::Path,
    dir: &std::path::Path,
    dest_port: u16,
    priv_b64: &str,
) -> (XrayServer, u16) {
    for _ in 0..8 {
        let port = free_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut server = spawn_xray(bin, dir, port, dest_port, priv_b64);
        let ready = wait_ready(addr, std::time::Instant::now() + Duration::from_secs(3)).await;
        if let (Ok(()), Ok(None)) = (ready, server.child.try_wait()) {
            return (server, port);
        }
        let _ = server.child.kill();
        let _ = server.child.wait();
    }
    panic!("xray failed to bind after retries");
}

#[tokio::test]
async fn reality_handshake_against_real_xray_server() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    // Ключевая пара сервера: public = scalar * basepoint (torajs-crypto,
    // тот же RFC 7748, что использует клиент).
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    // Xray парсит privateKey через base64.RawURLEncoding (без '=' и без
    // стандартного алфавита) — infra/conf/transport_security.go.
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (_server, port) = spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64).await;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

    // Полный клиентский поток через модуль `aeris_reality::transport`:
    // запечатанный ClientHello → TLS 1.3 → живая HMAC-верификация
    // сертификата (`RealityVerifier`). Успех означает, что Xray принял
    // подпись сертификата с корректным HMAC-штампом.
    let config = test_reality_config(server_pub);
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to xray reality");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    reality_exchange(&mut stream, &config, deadline, |_conn, _stream| {
        Box::pin(async { Ok::<(), aeris_reality::Error>(()) })
    })
    .await
    .expect("reality handshake with live HMAC verification");

    dest_accept.abort();
}

/// Parse a lowercase hex UUID (dashes ignored) into 16 bytes.
fn parse_uuid_hex(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex UUID");
    }
    out
}

/// Spawn a simple echo server: echoes every received chunk back verbatim.
async fn spawn_echo() -> (u16, JoinHandle<()>) {
    let listener = bind_loopback(10).await;
    let port = listener.local_addr().expect("echo port").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

/// Full data-path interop: REALITY handshake against a real Xray VLESS+REALITY
/// inbound, then a VLESS request/response exchange over the torajs-tls
/// encrypted application-data records (PROTO-01, stage 5). Proves the client
/// encrypt/decrypt path end-to-end: the VLESS request flows to a local echo
/// server through the freedom outbound and the echo returns decrypted.
///
/// Complements `reality_handshake_against_real_xray_server` (handshake only).
/// Env-gated on `AERIS_XRAY_BIN`.
#[tokio::test]
async fn reality_vless_data_path_against_real_xray() {
    let Ok(bin) = std::env::var("AERIS_XRAY_BIN") else {
        eprintln!("SKIPPED: AERIS_XRAY_BIN not set; run tools/run-xray-interop.ps1");
        return;
    };
    let bin = PathBuf::from(bin);

    let dir = temp_dir();
    let server_pub = *X25519SecretKey::from_bytes(SERVER_PRIVATE_KEY)
        .public_key()
        .as_bytes();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SERVER_PRIVATE_KEY);
    let (dest_port, dest_accept) = spawn_camo_dest().await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let (_server, port) = spawn_xray_with_retry(&bin, &dir, dest_port, &priv_b64).await;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

    // --- VLESS-запрос: TCP → 127.0.0.1:echo_port, тело = эхо-данные ---
    let echo_data = b"reality data path ok 12345";
    let account_id = parse_uuid_hex(ACCOUNT_UUID);
    let mut vless_req = Vec::new();
    encode_request_header(
        &account_id,
        echo_port,
        &RequestHeader {
            command: VlessCommand::Tcp,
            address: Some(Address::Ipv4([127, 0, 0, 1])),
            addons: Addons::default(),
        },
        &mut vless_req,
    )
    .expect("encode vless request");
    vless_req.extend_from_slice(echo_data);
    let needed = 2 + echo_data.len(); // response header (2 байта) + эхо

    // Полный путь: `reality_exchange` (живой HMAC-верификатор) + VLESS
    // запрос/ответ через `send_record`/`recv_records` в closure обмена.
    let config = test_reality_config(server_pub);
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to xray reality");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let acc = reality_exchange(&mut stream, &config, deadline, move |conn, stream| {
        Box::pin(async move {
            send_record(conn, stream, &vless_req).await?;
            recv_records(conn, stream, needed, deadline).await
        })
    })
    .await
    .expect("reality data path exchange");

    assert!(
        acc.len() >= needed,
        "response too short: got {} bytes, need {needed}",
        acc.len()
    );
    let (resp, offset) = decode_response_header(&acc, 0).expect("decode response header");
    let _ = resp;
    let trailing = &acc[offset..offset + echo_data.len()];
    assert_eq!(
        trailing, echo_data,
        "echo mismatch: {trailing:02x?} vs {echo_data:02x?}"
    );

    dest_accept.abort();
    echo_handle.abort();
}
