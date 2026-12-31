//! TUIC v5 protocol codec and sessions for Aeris (PROTO-02, P1 slice E).
//!
//! Срез E (TUIC v5) — «голый» QUIC-транспорт без HTTP/3-стека: команды
//! протокола передаются стримами и датаграммами QUIC напрямую. Wire-
//! формат кросс-валидирован по трём источникам (D-47/D-48): SPEC.md
//! `tuic-protocol/tuic` @ `8e118f2` (авторитет), формальная
//! `.vest`-спецификация + тест-векторы wind/Itsusinn `de1ae6a4`
//! (каноничная серверная реализация), Mihomo `transport/tuic/v5` @
//! `af0c8cd6` (tie-breaker клиентской семантики). Ambos GPL-3.0 —
//! только clean-room (AGENTS §2 / D-26).
//!
//! # Архитектура
//!
//! ```text
//! сессии (TCP-туннель / UDP-сессии)
//!   → TUIC v5 (кадры: Auth/Connect/Packet/Dissociate/Heartbeat)
//!     → QUIC (quinn) + TLS 1.3 (форк rustls, D-30) + RFC 5705 auth
//!       → UDP-сокет (владеет эндпоинт крейта)
//! ```
//!
//! [`connect`] строит эндпоинт и аутентифицирует соединение (auth —
//! uni-стрим, ответа в протоколе нет); [`TuicConnection::dial_tcp`]
//! открывает TCP-туннель (bi-стрим + `Connect`, сервер не отвечает);
//! [`UdpSessionManager`] обслуживает UDP-сессии в двух режимах
//! (native — датаграммы с фрагментацией; quic — один кадр на uni-стрим).
//!
//! # Модули
//!
//! * [`wire`] — кодек кадров TUIC v5 (команды, адреса, Packet) + парсинг
//!   `host:port`/UUID.
//! * [`auth`] — токен аутентификации RFC 5705 (label = сырые байты UUID,
//!   context = пароль; конвенция сверена по SPEC + wind + mihomo).
//! * [`config`] — [`ConnectOptions`] (дефолты экосистемы: native, ALPN
//!   h3, heartbeat 3s).
//! * [`frag`] — фрагментация/реассембли UDP-пакетов (план wind;
//!   дефрагментатор — семантика mihomo `deFragger`).
//! * [`connect`] — [`connect`] → [`TuicConnection`].
//! * [`tcp`] — TCP-туннель [`TcpSession`] над bi-стримом.
//! * [`udp`] — UDP-сессии [`UdpSessionManager`] / [`UdpSession`]
//!   (датаграммы / uni-стримы, heartbeat).
//!
//! # Особенности протокола (SPEC §Error Handling)
//!
//! Ответов на команды НЕТ: поведение при ошибках implementation-defined
//! (сервер может закрыть соединение/стрим или проигнорировать команду).
//! Отказ диала TCP surfacing'ится закрытием стрима до данных; отказ
//! auth — закрытием соединения сервером (подтверждается стенд-пробой).

#![forbid(unsafe_code)]

mod errmap;

pub mod auth;
pub mod config;
pub mod connect;
pub mod frag;
pub mod tcp;
pub mod udp;
pub mod wire;

mod error;

pub use config::{CongestionController, ConnectOptions, TransportTuning, UdpRelayMode};
pub use connect::{TuicConnection, connect};
pub use error::{Error, ErrorKind, Result};
pub use frag::Reassembled;
// M-16е (паритет-программа): половины сплита сессий/ассоциаций — TUN-мост
// консумирует конкурентные пары (прецедент aeris-hysteria2, M-16д).
pub use tcp::{TcpReadHalf, TcpSession, TcpWriteHalf};
pub use udp::{UdpPacket, UdpRecvHalf, UdpSendHalf, UdpSession, UdpSessionManager};

// M-16е: тесты полов сплита над QUIC-петлёй харнесса (внутри крейта —
// серверная часть протокола харнесса опирается на приватные модули).
#[cfg(test)]
mod split_tests;

// ---------------------------------------------------------------------------
// Случайность (конвенция aeris-hysteria2 / aeris-shadowsocks2022: Rng-трейт
// инжектируется, юнит-тесты детерминированы; прод — OsRng через aws-lc-rs,
// D-30).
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
