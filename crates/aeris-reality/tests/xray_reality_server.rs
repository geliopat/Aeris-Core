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

use aeris_reality::auth::derive_auth_key;
use aeris_reality::handshake::{REALITY_GROUPS, SystemEntropy};
use aeris_reality::session::seal_session_id;
use aeris_vless::{
    Addons, Address, Command as VlessCommand, RequestHeader, decode_response_header,
    encode_request_header,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torajs_crypto::cpu::CpuFeatures;
use torajs_crypto::sha2::Sha256;
use torajs_crypto::x25519::{PublicKey as X25519PublicKey, SecretKey as X25519SecretKey};
use torajs_tls::CipherSuite;
use torajs_tls::client::{
    ClientConfig, ClientHello, Connection, DnsName, RECOMMENDED_BUFFER_LEN, ServerCertVerifier,
    ServerCheck, ServerFlight, ServerHelloMessage,
};
use torajs_tls::key_schedule::Transcript;
use torajs_tls::torajs_x509::{Cert, ServerName, UnixTime};

/// Synthetic UUID (тот же документированный тестовый аккаунт, что в
/// `xray_server.rs` / `xhttp_h3_server.rs`).
const ACCOUNT_UUID: &str = "11223344-5566-7788-9900-aabbccddeeff";

/// Xray-версия из pinned baseline — шильдик в session plaintext.
/// Сервер его не проверяет (только клиент ставит), но держим паритет.
const XRAY_VERSION: (u8, u8, u8) = (26, 11, 9);

/// Статический ключ сервера REALITY (фиксированный тестовый вектор).
/// Любые 32 байта валидны: RFC 7748 клампит скаляр при использовании.
const SERVER_PRIVATE_KEY: [u8; 32] = [0x5d; 32];

/// `ShortId`, который клиент кладёт в session plaintext.
const SHORT_ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// «Доверяем всему»: REALITY-сервер отдаёт self-signed сертификат.
/// HMAC-верификация (`verify.rs`) покрыта юнит-тестами отдельно.
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert<'a>(
        &self,
        _: &Cert<'a>,
        _: &[&'a [u8]],
        _: &ServerName<'_>,
        _: UnixTime,
    ) -> Result<(), torajs_tls::Rejection> {
        Ok(())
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
async fn spawn_camo_dest(dest_addr: SocketAddr) -> JoinHandle<()> {
    let listener = tokio::net::TcpListener::bind(dest_addr)
        .await
        .expect("bind camo listener");
    tokio::spawn(async move {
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
    })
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
    std::fs::write(&config_path, config).expect("write config");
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

/// Клиентская сторона REALITY до байтов на проводе (зеркало reality.go
/// `UClient`): `ClientHello` с запечатанным слотом сессии, байты ПОСЛЕ
/// патча (источник транскрипта и AAD), саму запись и таймстемп.
struct RealityClient<'a> {
    hello: ClientHello<'a>,
    /// `ClientHello` после патча слота сессии.
    hs: Vec<u8>,
    record: Vec<u8>,
    rec_len: usize,
    ts: u32,
}

fn build_reality_hello(config: ClientConfig<'_>, server_pub: [u8; 32]) -> RealityClient<'_> {
    let mut entropy = SystemEntropy;
    let mut hello = ClientHello::new(config, &mut entropy).expect("client hello");

    // 1. кодируем ClientHello (черновой, до патча сессии), извлекаем
    // random (offset 6, длина 32).
    let mut hs = vec![0u8; 8192];
    let hs_len = hello.encode(&mut hs).expect("encode client hello");
    hs.truncate(hs_len);
    let mut random = [0u8; 32];
    random.copy_from_slice(&hs[6..38]);

    // 2. второй ECDH: приватный ключ из key_share ЭТОГО же ClientHello.
    let shared = hello
        .reality_x25519_private_key()
        .agree(&X25519PublicKey::from_bytes(server_pub))
        .expect("ecdh with server static key");

    // 3. auth_key = HKDF-SHA256(shared, salt=random[0..20], info="REALITY").
    let mut salt = [0u8; 20];
    salt.copy_from_slice(&random[..20]);
    let auth_key = derive_auth_key(shared.as_bytes(), &salt).expect("derive auth key");

    // 4. sealed = AES-256-GCM(auth_key, nonce=random[20..32], aad, plaintext).
    let mut aad = hs.clone();
    aad[39..71].fill(0);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&random[20..32]);
    let ts = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs(),
    )
    .expect("fits u32");
    let sealed =
        seal_session_id(&auth_key, &nonce, XRAY_VERSION, ts, SHORT_ID, &aad).expect("seal session");

    // 5. патчим слот, затем перечитываем байты ПОСЛЕ патча: сервер строит
    // транскрипт по байтам на проводе (с запечатанным слотом), а AAD — по
    // той же версии с обнулённым слотом (она уже посчитана выше).
    hello.reality_set_session_id(&sealed);
    let hs_len = hello.encode(&mut hs).expect("re-encode client hello");
    hs.truncate(hs_len);
    let mut record = vec![0u8; hs_len + 5];
    let rec_len = hello.encode_record(&mut record).expect("encode record");

    RealityClient {
        hello,
        hs,
        record,
        rec_len,
        ts,
    }
}

/// Читает записи, пока не найдёт `ServerHello` (запись `0x16`, handshake
/// тип 2). Возвращает буфер приёма, число заполненных байт и байтовый
/// диапазон сообщения `ServerHello`.
async fn read_server_hello(
    stream: &mut TcpStream,
    deadline: std::time::Instant,
) -> (Vec<u8>, usize, usize, usize) {
    let mut buf = vec![0u8; RECOMMENDED_BUFFER_LEN];
    let mut filled = 0usize;
    let mut sh_start = 0usize;
    let mut sh_end = 0usize;
    loop {
        // сканируем целые записи
        let mut off = 0usize;
        let mut found = false;
        while off + 5 <= filled {
            match buf[off] {
                0x16 => {
                    let rlen = usize::from(u16::from_be_bytes([buf[off + 3], buf[off + 4]]));
                    if off + 5 + rlen > filled {
                        break; // запись ещё не докачана
                    }
                    if buf[off + 5] == 0x02 {
                        sh_start = off + 5;
                        sh_end = off + 5 + rlen;
                        found = true;
                        break;
                    }
                    off += 5 + rlen;
                }
                0x15 => {
                    let alert_len = usize::from(buf[off + 4]);
                    let alert = buf.get(off + 5..off + 5 + alert_len).unwrap_or(&[]);
                    panic!("server sent alert before ServerHello: {alert:02x?}");
                }
                _ => off += 1,
            }
        }
        if found {
            return (buf, filled, sh_start, sh_end);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timeout waiting for ServerHello after {filled} bytes: {:02x?}",
            &buf[..filled.min(256)]
        );
        let space = &mut buf[filled..];
        let k = timeout(Duration::from_secs(8), stream.read(space))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "read timeout; got {filled} bytes: {:02x?}",
                    &buf[..filled.min(256)]
                )
            })
            .expect("read failed");
        assert!(k > 0, "server closed connection without ServerHello");
        filled += k;
    }
}

/// Drives the TLS 1.3 handshake to completion over `stream` using `conn`
/// (shared by the handshake and data-path tests; mirrors reality.go client
/// loop semantics). Panics on alert/error/timeout.
async fn drive_reality_handshake(conn: &mut Connection<'_, '_, AcceptAll>, stream: &mut TcpStream) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    for _ in 0..32 {
        if !conn.is_handshaking() {
            break;
        }
        let out = conn.send_buf();
        if !out.is_empty() {
            let n = out.len();
            stream.write_all(&out[..n]).await.expect("write flight");
            conn.send_ack(n).expect("send ack");
        }
        let space = conn.recv_buf();
        if !space.is_empty() {
            let k = timeout(Duration::from_secs(5), stream.read(space))
                .await
                .unwrap_or_else(|_| panic!("read timeout; deadline {deadline:?}"))
                .expect("read failed");
            if k > 0 {
                conn.recv_ack(k).expect("recv ack");
            }
        }
        if let Some(e) = conn.error() {
            panic!("handshake failed: {e:?}");
        }
    }
    assert!(!conn.is_handshaking(), "handshake did not complete");
    assert!(conn.error().is_none(), "handshake ended with error");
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
    let port = free_port();
    let dest_port = free_port();
    let dest_accept = spawn_camo_dest(SocketAddr::from((Ipv4Addr::LOCALHOST, dest_port))).await;
    let _server = spawn_xray(&bin, &dir, port, dest_port, &priv_b64);

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    wait_ready(addr, std::time::Instant::now() + Duration::from_secs(15))
        .await
        .expect("xray server ready");

    let tls_config = ClientConfig::new()
        .with_server_name(DnsName::new("localhost").expect("valid dns name"))
        .with_groups(REALITY_GROUPS)
        .expect("valid groups")
        .with_cipher_suites(&[CipherSuite::Aes128GcmSha256])
        .expect("valid cipher suites");
    let client = build_reality_hello(tls_config, server_pub);

    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to xray reality");
    stream
        .write_all(&client.record[..client.rec_len])
        .await
        .expect("write client hello");

    // ServerHello → transcript → ServerFlight → Connection.
    let (buf, filled, sh_start, sh_end) = read_server_hello(
        &mut stream,
        std::time::Instant::now() + Duration::from_secs(15),
    )
    .await;
    let sh_message = &buf[sh_start..sh_end];
    let mut transcript = Transcript::<Sha256>::new();
    transcript.update(&client.hs); // байты ClientHello ПОСЛЕ патча слота сессии
    transcript.update(sh_message);

    let ServerHelloMessage::ServerHello(server_hello) = ServerHelloMessage::parse(sh_message)
        .unwrap_or_else(|e| {
            panic!(
                "parse server hello: {e:?}; sh_message ({} bytes): {:02x?}",
                sh_message.len(),
                &sh_message[..sh_message.len().min(200)]
            )
        })
    else {
        panic!("expected ServerHello, got retry request");
    };

    let check = ServerCheck::new(AcceptAll, UnixTime::from_secs(i64::from(client.ts)));
    let flight =
        ServerFlight::new(&client.hello, &server_hello, transcript, check).unwrap_or_else(|e| {
            panic!(
                "server flight: {e:?}; sh_message: {:02x?}",
                &sh_message[..sh_message.len().min(200)]
            )
        });

    // Буферы вне стека: RECOMMENDED_BUFFER_LEN = 16 KiB.
    let mut recv = vec![0u8; RECOMMENDED_BUFFER_LEN].into_boxed_slice();
    let mut send = vec![0u8; torajs_tls::MIN_BUFFER_LEN].into_boxed_slice();
    let mut conn =
        Connection::from_flight(flight, CpuFeatures::compile_time(), &mut recv, &mut send)
            .expect("connection from flight");

    // всё, что пришло после ServerHello — в коннектор.
    let tail = &buf[sh_end..filled];
    if !tail.is_empty() {
        conn.recv_buf()[..tail.len()].copy_from_slice(tail);
        conn.recv_ack(tail.len()).expect("process tail records");
    }

    drive_reality_handshake(&mut conn, &mut stream).await;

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
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind echo");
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
    let port = free_port();
    let dest_port = free_port();
    let dest_accept = spawn_camo_dest(SocketAddr::from((Ipv4Addr::LOCALHOST, dest_port))).await;
    let (echo_port, echo_handle) = spawn_echo().await;
    let _server = spawn_xray(&bin, &dir, port, dest_port, &priv_b64);

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    wait_ready(addr, std::time::Instant::now() + Duration::from_secs(15))
        .await
        .expect("xray server ready");

    let tls_config = ClientConfig::new()
        .with_server_name(DnsName::new("localhost").expect("valid dns name"))
        .with_groups(REALITY_GROUPS)
        .expect("valid groups")
        .with_cipher_suites(&[CipherSuite::Aes128GcmSha256])
        .expect("valid cipher suites");
    let client = build_reality_hello(tls_config, server_pub);

    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to xray reality");
    stream
        .write_all(&client.record[..client.rec_len])
        .await
        .expect("write client hello");

    // --- handshake (mirrors reality_handshake_against_real_xray_server) ---
    let (buf, filled, sh_start, sh_end) = read_server_hello(
        &mut stream,
        std::time::Instant::now() + Duration::from_secs(15),
    )
    .await;
    let sh_message = &buf[sh_start..sh_end];
    let mut transcript = Transcript::<Sha256>::new();
    transcript.update(&client.hs);
    transcript.update(sh_message);
    let ServerHelloMessage::ServerHello(server_hello) =
        ServerHelloMessage::parse(sh_message).expect("parse server hello")
    else {
        panic!("expected ServerHello");
    };
    let check = ServerCheck::new(AcceptAll, UnixTime::from_secs(i64::from(client.ts)));
    let flight =
        ServerFlight::new(&client.hello, &server_hello, transcript, check).expect("server flight");
    let mut recv = vec![0u8; RECOMMENDED_BUFFER_LEN].into_boxed_slice();
    let mut send = vec![0u8; torajs_tls::MIN_BUFFER_LEN].into_boxed_slice();
    let mut conn =
        Connection::from_flight(flight, CpuFeatures::compile_time(), &mut recv, &mut send)
            .expect("connection from flight");
    let tail = &buf[sh_end..filled];
    if !tail.is_empty() {
        conn.recv_buf()[..tail.len()].copy_from_slice(tail);
        conn.recv_ack(tail.len()).expect("process tail records");
    }
    drive_reality_handshake(&mut conn, &mut stream).await;

    // --- application data exchange over the encrypted records ---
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

    // Send the VLESS request as one protected record, then accumulate the
    // decrypted response records (response header + echoed data) until the
    // minimum byte count is present or the deadline passes.
    let needed = 2 + echo_data.len();
    let acc = exchange_reality_payload(&mut conn, &mut stream, &vless_req, needed).await;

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

/// Sends `request` as one protected application-data record, then reads
/// decrypted response records until at least `needed` bytes accumulate (or the
/// deadline passes). Returns the accumulated plaintext bytes.
async fn exchange_reality_payload(
    conn: &mut Connection<'_, '_, AcceptAll>,
    stream: &mut TcpStream,
    request: &[u8],
    needed: usize,
) -> Vec<u8> {
    let space = conn.write_plain().expect("write_plain room");
    assert!(space.len() >= request.len(), "record room too small");
    space[..request.len()].copy_from_slice(request);
    conn.encrypt_in_place(request.len())
        .expect("encrypt request");
    let out = conn.send_buf();
    let n = out.len();
    stream
        .write_all(&out[..n])
        .await
        .expect("write request record");
    conn.send_ack(n).expect("send ack");

    let mut acc: Vec<u8> = Vec::new();
    let read_deadline = std::time::Instant::now() + Duration::from_secs(15);
    while acc.len() < needed && std::time::Instant::now() < read_deadline {
        let space = conn.recv_buf();
        let k = timeout(Duration::from_secs(8), stream.read(space))
            .await
            .unwrap_or_else(|_| panic!("read response timeout; acc {} bytes", acc.len()))
            .expect("read failed");
        if k == 0 {
            break; // peer closed
        }
        conn.recv_ack(k).expect("recv_ack response");
        // Drain every decrypted record now available.
        loop {
            let plain = conn.read_plain();
            if plain.is_empty() {
                break;
            }
            acc.extend_from_slice(plain);
            conn.read_ack(plain.len()).expect("read_ack response");
        }
    }
    acc
}
