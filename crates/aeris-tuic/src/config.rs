//! Конфиг-серфейс TUIC v5 клиента.
//!
//! Значения по умолчанию — дефолты экосистемы (задокументированы в полях):
//! режим UDP-ретрансляции Native (датаграммы; дефолт wind/Itsusinn
//! клиента), ALPN `["h3"]` (дефолт wind: пустой список фолбэчит на h3;
//! сервер wind по умолчанию ТРЕБУЕТ h3 — клиент без ALPN-расширения не
//! прошёл бы дефолтный handshake), heartbeat 3s (дефолт Itsusinn
//! клиента), таймауты 10s (прецедент workspace: aeris-hysteria2).

use std::time::Duration;

use crate::{Error, ErrorKind, Result, wire};

/// Режим UDP-ретрансляции (SPEC §UDP relaying).
///
/// Сервер эхо-режимом: отвечает тем же способом, которым получен первый
/// пакет сессии (ASSOC_ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    /// QUIC-датаграммы (дефолт экосистемы: wind/Itsusinn клиент).
    /// Large payload фрагментируется (первый фрагмент — с адресом,
    /// последующие — `Address::None`).
    #[default]
    Native,
    /// Unidirectional-стримы: один Packet-кадр на стрим (mihomo
    /// `UdpRelayMode::QUIC`). Фрагментация не требуется (потолок payload —
    /// u16 SIZE).
    Quic,
}

/// Опции установки и использования TUIC-соединения.
pub struct ConnectOptions {
    /// TLS SNI / имя для проверки сертификата (паритет с
    /// aeris-hysteria2 `server_name`).
    pub server_name: String,
    /// UUID клиента (сырые 16 байт; на wire — поле UUID команды
    /// Authenticate; в RFC 5705-экспорте — label).
    pub uuid: [u8; 16],
    /// Пароль (СЕКРЕТ — redacted в `Debug`, никогда не логируется).
    /// Raw-байты UTF-8 используются как context экспортера.
    pub password: String,
    /// Режим UDP-ретрансляции (дефолт [`UdpRelayMode::Native`]).
    pub udp_relay_mode: UdpRelayMode,
    /// ALPN-протоколы TLS (дефолт `["h3"]` — см. доку модуля; пустой
    /// список = без ALPN-расширения).
    pub alpn: Vec<String>,
    /// Таймаут QUIC-handshake + отправки auth-кадра.
    pub handshake_timeout: Duration,
    /// Таймаут открытия TCP-стрима + записи Connect-заголовка.
    pub dial_timeout: Duration,
    /// Интервал TUIC-heartbeat (дефолт 3s — Itsusinn клиент). Zero —
    /// heartbeat отключён (KEEPALIVE полагается на QUIC idle/keep-alive;
    /// документированное отклонение: дефолт экосистемы — 3s).
    pub heartbeat_interval: Duration,
}

impl ConnectOptions {
    /// Конструктор с дефолтами экосистемы; `uuid` — каноническая строка
    /// `8-4-4-4-12` (fail-closed парсинг). Валидация — при конструировании
    /// (fail-closed: невалидные опции не конструируются).
    pub fn new(
        server_name: impl Into<String>,
        uuid: &str,
        password: impl Into<String>,
    ) -> Result<Self> {
        let opts = Self {
            server_name: server_name.into(),
            uuid: wire::parse_uuid(uuid)?,
            password: password.into(),
            udp_relay_mode: UdpRelayMode::default(),
            alpn: vec!["h3".to_string()],
            handshake_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(10),
            heartbeat_interval: Duration::from_secs(3),
        };
        opts.validate()?;
        Ok(opts)
    }

    /// Builder: режим UDP-ретрансляции.
    #[must_use]
    pub fn with_udp_relay_mode(mut self, mode: UdpRelayMode) -> Self {
        self.udp_relay_mode = mode;
        self
    }

    /// Builder: ALPN-протоколы (пустой список — без ALPN-расширения).
    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// Builder: интервал heartbeat (zero — отключить).
    #[must_use]
    pub fn with_heartbeat(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Валидация (fail-closed): пароль непустой (SPEC пароль не
    /// навязывает, но пустой пароль — почти всегда ошибка конфигурации;
    /// серверы экосистемы его отклоняют); таймауты ненулевые.
    /// Heartbeat-ноль ДОПУСТИМ (отключён — см. поле).
    pub fn validate(&self) -> Result<()> {
        if self.password.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "tuic password is empty",
            ));
        }
        if self.handshake_timeout.is_zero() || self.dial_timeout.is_zero() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "timeouts must be positive",
            ));
        }
        Ok(())
    }
}

impl Default for ConnectOptions {
    /// Дефолты с Nil-UUID и пустыми секретом/SNI — для тестов; прод-код
    /// обязан использовать [`ConnectOptions::new`].
    fn default() -> Self {
        Self {
            server_name: String::new(),
            uuid: [0u8; 16],
            password: String::new(),
            udp_relay_mode: UdpRelayMode::default(),
            alpn: vec!["h3".to_string()],
            handshake_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(10),
            heartbeat_interval: Duration::from_secs(3),
        }
    }
}

/// Manual `Debug`: пароль — СЕКРЕТ и никогда не должен попадать в логи
/// (AGENTS §2) — redacted безусловно.
impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("server_name", &self.server_name)
            .field("uuid", &self.uuid)
            .field("password", &"<redacted>")
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("alpn", &self.alpn)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("dial_timeout", &self.dial_timeout)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_ecosystem() {
        let opts = ConnectOptions::new(
            "sni.example",
            "3a738e45-6ca6-4a4e-a9ff-552e7be34be1",
            "secret",
        )
        .unwrap();
        assert_eq!(opts.udp_relay_mode, UdpRelayMode::Native);
        assert_eq!(opts.alpn, vec!["h3".to_string()]);
        assert_eq!(opts.heartbeat_interval, Duration::from_secs(3));
        assert!(opts.validate().is_ok());
    }

    #[test]
    fn empty_password_rejected() {
        let opts = ConnectOptions::new("sni.example", "00000000-0000-0000-0000-000000000000", "");
        assert!(opts.is_err());
    }

    #[test]
    fn debug_redacts_password() {
        let opts = ConnectOptions::new(
            "sni.example",
            "00000000-0000-0000-0000-000000000000",
            "hunter2",
        )
        .unwrap();
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("hunter2"));
    }
}
