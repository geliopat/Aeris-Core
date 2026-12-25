//! Hysteria2 protocol codec and sessions for Aeris (PROTO-02, P1 slice D).
//!
//! Срез D (Hysteria2) в разработке. Wire-формат кросс-валидирован по трём
//! источникам (D-48): оффициальный `HyNetworks/hysteria` (апернет-форк
//! quic-go), Mihomo `sing-quic`, Xray `proxy/hysteria`. Архитектура и скоуп —
//! см. `docs/DECISIONS.md` (D-47, D-48) и `docs/PARITY.md` (строка 30).
//!
//! # Архитектура
//!
//! В отличие от протоколов поверх «голого» стрима (ss2022/trojan/vless, где
//! [`aeris_transport`] предоставляет сокет), транспорт Hysteria2 — это сам
//! QUIC-стек: обфускация (salamander/gecko) оборачивает UDP-сокет на уровне
//! пакетов НИЖЕ QUIC, а quinn строит `Endpoint` из сокета при создании.
//! Поэтому крейт владеет полным транспортным стеком:
//!
//! ```text
//! сессии (TCP-туннель / UDP-сессии)
//!   → QUIC (quinn) + TLS (форк rustls, D-30) + auth (h3 POST → 233)
//!     → обфускация-обёртка UDP-сокета (salamander/gecko, опционально)
//!       → UDP-сокет (создаёт крейт)
//! ```
//!
//! `aeris-connect` поставляет конфигурацию узла (адрес, SNI, пароль, TLS-
//! профиль, обфускация, CC) и потребляет сессии; спайк интеропа —
//! `examples/auth_spike.rs` (quinn ↔ оффициальный сервер, статус 233
//! подтверждён).
//!
//! # Модули
//!
//! * [`varint`] — QUIC varint (RFC 9000 §16).
//! * [`frame`] — TCP request/response + UDP message кодеки.
//! * [`padding`] — генерация паддингов (диапазоны + charset референса).
//! * [`frag`] — фрагментация/дефрагментация UDP-сообщений.
//! * [`obfs`] — обфускация wire-уровня (salamander/gecko): конфиг
//!   [`obfs::ObfsConfig`], обёртка UDP-сокета ниже QUIC.
//! * [`cc`] — congestion control (фаза 2b): [`cc::CcConfig`] (bbr/reno +
//!   brutal), выбор CC после auth.
//! * [`connect`] — QUIC+TLS+auth: [`connect::connect`] → [`connect::Hysteria2Connection`].
//! * [`tcp`] — TCP-туннель [`tcp::TcpSession`] над сырым QUIC-стримом.
//! * [`udp`] — UDP-сессии [`udp::UdpSessionManager`] / [`udp::UdpSession`]
//!   над датаграммами (фрагментация — [`frag`]).
//!
//! # Фазы
//!
//! * **Фаза 1 (ядро/интероп)** — QUIC+TLS+auth+TCP+UDP с дефолтным CC quinn.
//! * **Фаза 2a (обфускация)** — salamander/gecko как обёртка
//!   [`obfs`] `AsyncUdpSocket` (реализовано).
//! * **Фаза 2b (CC)** — brutal (токен-бакет + loss-компенсация) и выбор
//!   сконфигурированного CC после auth ([`cc`], реализовано).

#![forbid(unsafe_code)]

mod errmap;

pub mod cc;
pub mod connect;
pub mod frag;
pub mod frame;
pub mod obfs;
pub mod padding;
pub mod tcp;
pub mod udp;
pub mod varint;

mod error;

#[cfg(test)]
mod test_harness;

pub use cc::{CcConfig, CcType};
pub use connect::{AuthInfo, ConnectOptions, Hysteria2Connection, connect};
pub use error::{Error, ErrorKind, Result};
pub use obfs::ObfsConfig;
pub use tcp::TcpSession;
pub use udp::{UdpRecv, UdpSession, UdpSessionManager};

// ---------------------------------------------------------------------------
// Случайность (конвенция aeris-shadowsocks2022: Rng-трейт инжектируется,
// юнит-тесты детерминированы; прод — OsRng через aws-lc-rs, D-30).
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

#[cfg(test)]
mod tests {
    use super::*;

    /// OsRng заполняет буфер через aws-lc-rs CSPRNG (D-30). 64 случайных
    /// байта, совпадающих с заполненными нулями, — вероятность ~2^-512.
    #[test]
    fn os_rng_fills_buffer() {
        let mut rng = OsRng;
        let mut buf = [0u8; 64];
        rng.fill_random(&mut buf).expect("os rng");
        assert!(buf.iter().any(|&b| b != 0), "os rng produced all zeros");
        // Пустой буфер — ок (CSPRNG не требует длины).
        let mut empty: [u8; 0] = [];
        rng.fill_random(&mut empty).expect("os rng empty");
    }
}
