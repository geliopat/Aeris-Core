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
//! * [`realm`] — Hysteria2 Realms (срез A4.3): NAT-traversal через
//!   realm-сервер (STUN-дискавери + punch-гонка + control-канал) →
//!   [`realm::connect_realm`].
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
mod hop;
mod wire;

pub mod cc;
pub mod connect;
pub mod frag;
pub mod frame;
pub mod obfs;
pub mod padding;
pub mod realm;
pub mod tcp;
pub mod udp;
pub mod varint;

mod error;

// M-16д: тесты полов сплита над QUIC-петлёй — ТОЛЬКО внутри крейта
// (`TcpSession::handshake` — pub(crate); харнесс-сервер говорит фреймы).
#[cfg(test)]
mod split_tests;

pub use cc::{CcConfig, CcType};
pub use connect::{AuthInfo, ConnectOptions, Hysteria2Connection, connect};
pub use error::{Error, ErrorKind, Result};
pub use hop::HopConfig;
pub use obfs::ObfsConfig;
pub use realm::{RealmConfig, RealmControlConfig, RealmOptions, connect_realm, parse_stun_server};
// M-16д (паритет-программа отложенных протоколов): половины сплита —
// TUN-мост (aeris-core) консумирует конкурентные направления
// (`TcpSession::split`/`UdpSession::split`; прецедент
// `aeris-anytls::{AnytlsStreamReadHalf, AnytlsStreamWriteHalf,
// UdpSendHalf, UdpRecvHalf}`).
pub use tcp::{TcpReadHalf, TcpSession, TcpWriteHalf};
pub use udp::{UdpRecv, UdpRecvHalf, UdpSendHalf, UdpSession, UdpSessionManager};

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

// ---------------------------------------------------------------------------
// Тестовые хелперы (только #[cfg(test)] — в прод-сборку не попадают).
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) use testutil::test_tls_config;

#[cfg(test)]
pub(crate) mod testutil {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    /// Тестовый верификатор, принимающий ЛЮБОЙ сертификат.
    ///
    /// ВНИМАНИЕ: только для юнит-тестов крейта (гейты конфигурации, где
    /// TLS-ручка не достигается по потоку). НЕ использовать в проде —
    /// паритет skip-cert-verify диспетчера строится отдельно
    /// (aeris-connect), с явным fail-closed-гейтом в realm-опциях.
    #[derive(Debug)]
    pub(crate) struct NoVerifier;

    impl ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Валидный [`rustls::ClientConfig`] без доверенных корней (тестовый
    /// верификатор): для гейт-тестов, где TLS-ручка не достигается.
    pub(crate) fn test_tls_config() -> rustls::ClientConfig {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("дефолтные протоколы доступны")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth()
    }
}
