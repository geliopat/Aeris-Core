//! AnyTLS протокол: кодек, сессии-мультиплексор и клиент для Aeris
//! (PROTO-02, P1 срез F).
//!
//! AnyTLS — TCP+TLS транспорт с прикладным фреймингом и
//! анти-фингерпринт padding-машиной (спецификация `anytls/anytls-go`
//! `docs/protocol.md` @ `fd6167a`, «参考实现», тег v0.0.13). Wire-семантика
//! кросс-сверена по трём источникам (D-47/D-48): спецификация +
//! mihomo `transport/anytls` @ `af0c8cd6` (тайбрейкер клиентской
//! семантики) + `metacubex/sing@v0.5.9` (`common/uot`, `common/metadata`).
//! License-статус anytls-go: без лицензионного гранта — только
//! clean-room (`docs/protocol.md` + wire-наблюдения; см.
//! `upstream/sources.json`).
//!
//! # Архитектура
//!
//! ```text
//! сессии (пул; TCP-туннели + UoT v2 UDP-ассоциации)
//!   → AnyTLS (кадры: Settings/SYN/PSH/FIN/SYNACK/Alert/Heart/...)
//!     → TLS 1.2/1.3 (форк rustls, D-30) + auth sha256(password)
//!       → TCP (владеет вызывающая сторона: предразрешённый SocketAddr)
//! ```
//!
//! [`connect`] создаёт [`AnytlsClient`] — пул сессий (интервал/таймаут
//! нормализуются mihomo-семантикой `<= 5s → 30s`);
//! [`AnytlsClient::create_stream`] открывает TCP-туннель (стрим + адрес
//! цели первым PSH); [`AnytlsClient::create_udp_stream`] — UoT v2
//! (магический FQDN-адрес стрима + ленивый запрос назначения).
//!
//! # Модули
//!
//! * [`wire`] — кодек кадров (команды v1+v2, заголовок BE, Settings
//!   StringMap).
//! * [`addr`] — два семейства байтов адреса: Socksaddr (адрес стрима,
//!   UoT-запрос) и uot AddrParser (адреса датаграмм); магический FQDN
//!   UoT v2.
//! * [`padding`] — схема записей (парсинг, md5, `stop`, CheckMark) +
//!   машина `writeConn` (буферизация packet 1, waste-заполнение,
//!   односторонний переход `sendPadding=false`).
//! * [`session`] — асинхронная сессия (writer/recv-таски, реестр
//!   стримов, SYN-watcher 3s) + [`AnytlsStream`].
//! * [`client`] — [`AnytlsClient`] (пул сессий, супервайзер, очистка).
//! * [`connect`] — [`connect`] (TCP → TLS → auth → сессия).
//! * [`uot`] — [`UdpStream`] (датаграммы UoT v2, ленивый запрос).
//! * [`config`] — [`ConnectOptions`] (дефолты экосистемы; пароль
//!   redacted).
//!
//! # Особенности протокола
//!
//! * Auth — после TLS-хендшейка: `sha256(password)` 32B + `padding0_len`
//!   BE u16 + нули (34B оверхед при дефолте).
//! * Packet 1: `Settings + SYN + адрес цели` буферизуются и сбрасываются
//!   первым реальным `writeConn` (padding-слот `1=100-400`).
//! * Heartbeat: клиент НЕ инициирует (только отвечает на `HeartRequest` —
//!   семантика mihomo).
//! * Отказ открытия стрима — `cmdSYNACK` с текстом (`remote: <текст>`);
//!   `cmdAlert` — закрытие сессии.
//! * PSH > 0xFFFF фрагментируется (ВСЕ кадры одним `writeConn` —
//!   контiguousность, семантика mihomo `writeDataFrame`).

#![forbid(unsafe_code)]

mod errmap;

pub mod addr;
pub mod client;
pub mod config;
pub mod connect;
pub mod padding;
pub mod session;
pub mod uot;
pub mod wire;

mod error;

pub use client::AnytlsClient;
pub use config::ConnectOptions;
pub use connect::connect;
pub use error::{Error, ErrorKind, Result};
pub use session::{AnytlsStream, AnytlsStreamReadHalf, AnytlsStreamWriteHalf, SYN_WATCHER_TIMEOUT};
pub use uot::{UdpRecvHalf, UdpSendHalf, UdpStream};

// ---------------------------------------------------------------------------
// Случайность (конвенция aeris-hysteria2 / aeris-shadowsocks2022 /
// aeris-tuic: Rng-трейт инжектируется, юнит-тесты детерминированы; прод —
// OsRng через aws-lc-rs, D-30).
// ---------------------------------------------------------------------------

/// Cryptographically secure randomness source (injected so codec tests and
/// oracle vectors stay deterministic; production uses [`OsRng`]).
pub trait Rng {
    /// Fill `buf` with cryptographically secure random bytes.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// Production randomness: the OS CSPRNG via aws-lc-rs (D-30: the same
/// backend as the rest of the workspace crypto stack).
pub struct OsRng;

impl Rng for OsRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        aws_lc_rs::rand::fill(buf).map_err(|_| Error::new(ErrorKind::CsprngFailure, "os rng"))
    }
}
