//! Конфиг-серфейс AnyTLS клиента.
//!
//! Значения по умолчанию — дефолты экосистемы (задокументированы в полях):
//! пул сессий (интервал/таймаут 30s — нормализация mihomo `session.NewClient`:
//! `<= 5s → 30s`), таймауты 10s (прецедент workspace: aeris-tuic /
//! aeris-hysteria2), `control_write_timeout` 5s (mihomo
//! `writeControlFrame`: `SetWriteDeadline(now+5s)`).
//!
//! TLS-конфиг (доверие/профиль/сертификаты) — забота вызывающей стороны
//! (прецедент [`aeris_tuic`]/aeris-hysteria2): [`crate::connect`] принимает
//! `Arc<rustls::ClientConfig>`; ALPN перекрывается из [`ConnectOptions::alpn`].

use std::time::Duration;

use crate::{Error, ErrorKind, Result};

/// Дефолт нормализации интервалов mihomo (`<= 5s → 30s`).
const NORMALIZE_THRESHOLD: Duration = Duration::from_secs(5);
/// Нормализованный дефолт интервалов mihomo.
const NORMALIZED_DEFAULT: Duration = Duration::from_secs(30);

/// Опции установки и использования AnyTLS-клиента.
///
/// Паритет mihomo `anytls.ClientConfig` + `adapter/outbound/anytls.go`
/// (`client-metadata`, `idle-session-check-interval`, `idle-session-timeout`,
/// `min-idle-session`, `disable-reuse`, `alpn`, `sni`).
pub struct ConnectOptions {
    /// TLS SNI / имя для проверки сертификата (паритет с aeris-tuic
    /// `server_name`; mihomo: `SNI`, фолбэк на `Server` при пустом).
    pub server_name: String,
    /// Пароль (СЕКРЕТ — redacted в `Debug`, никогда не логируется).
    /// На wire: `sha256(password)` — 32 байта после TLS-хендшейка.
    pub password: String,
    /// Метаданные клиента в Settings-кадре (mihomo `ClientMetadata`;
    /// дефолт — пустая строка: mihomo-адаптер передаёт опцию как есть).
    pub client_metadata: String,
    /// ALPN-протоколы TLS (перекрывают конфиг вызывающей стороны; пустой
    /// список — ALPN-расширение не добавляется). AnyTLS — обычный TLS over
    /// TCP: ALPN-расширение опционально (в отличие от TUIC/h3).
    pub alpn: Vec<String>,
    /// Таймаут TCP-коннекта + TLS-хендшейка + записи auth-буфера.
    pub handshake_timeout: Duration,
    /// Таймаут записи контрольных кадров (mihomo `writeControlFrame`:
    /// `SetWriteDeadline(now+5s)`; дефолт 5s).
    pub control_write_timeout: Duration,
    /// Интервал проверки пула idle-сессий (нормализация mihomo:
    /// `<= 5s → 30s`; дефолт 30s).
    pub idle_session_check_interval: Duration,
    /// Таймаут жизни idle-сессии в пуле (нормализация mihomo:
    /// `<= 5s → 30s`; дефолт 30s).
    pub idle_session_timeout: Duration,
    /// Минимум idle-сессий, сохраняемых при очистке (mihomo
    /// `MinIdleSession`; дефолт 0). Очистка идёт от САМЫХ НОВЫХ к старым:
    /// первыми встречаются `min_idle_session` самых свежих — они
    /// сохраняются (обновляется `idleSince`), остальные с истёкшим
    /// таймаутом закрываются.
    pub min_idle_session: i64,
    /// Отключить переиспользование сессий (mihomo `DisableReuse`):
    /// каждая UDP/TCP-ассоциация — новая сессия; при закрытии ЛЮБОГО
    /// стрима сессия закрывается (семантика mihomo `dieHook`).
    pub disable_reuse: bool,
}

impl ConnectOptions {
    /// Конструктор с дефолтами экосистемы. Валидация + нормализация
    /// интервалов при конструировании (fail-closed: невалидные опции не
    /// конструируются).
    pub fn new(server_name: impl Into<String>, password: impl Into<String>) -> Result<Self> {
        let opts = Self {
            server_name: server_name.into(),
            password: password.into(),
            client_metadata: String::new(),
            alpn: Vec::new(),
            handshake_timeout: Duration::from_secs(10),
            control_write_timeout: Duration::from_secs(5),
            idle_session_check_interval: NORMALIZED_DEFAULT,
            idle_session_timeout: NORMALIZED_DEFAULT,
            min_idle_session: 0,
            disable_reuse: false,
        };
        opts.validate()?;
        Ok(opts)
    }

    /// Builder: метаданные клиента (кадр Settings, ключ `client`).
    #[must_use]
    pub fn with_client_metadata(mut self, md: impl Into<String>) -> Self {
        self.client_metadata = md.into();
        self
    }

    /// Builder: ALPN-протоколы (пустой список — без ALPN-расширения).
    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// Builder: параметры пула сессий (mihomo-семантика: значения
    /// `<= 5s` нормализуются в 30s — [`Self::normalize_pool`]).
    #[must_use]
    pub fn with_pool(
        mut self,
        check_interval: Duration,
        timeout: Duration,
        min_idle: i64,
        disable_reuse: bool,
    ) -> Self {
        self.idle_session_check_interval = check_interval;
        self.idle_session_timeout = timeout;
        self.min_idle_session = min_idle;
        self.disable_reuse = disable_reuse;
        self
    }

    /// Нормализация пул-интервалов (семантика mihomo `session.NewClient`:
    /// `<= 5s → 30s`).
    #[must_use]
    pub fn normalize_pool(&self) -> Self {
        let mut out = self.clone_opts();
        if out.idle_session_check_interval <= NORMALIZE_THRESHOLD {
            out.idle_session_check_interval = NORMALIZED_DEFAULT;
        }
        if out.idle_session_timeout <= NORMALIZE_THRESHOLD {
            out.idle_session_timeout = NORMALIZED_DEFAULT;
        }
        out
    }

    /// Внутреннее клонирование (используется [`Self::normalize_pool`]).
    fn clone_opts(&self) -> Self {
        Self {
            server_name: self.server_name.clone(),
            password: self.password.clone(),
            client_metadata: self.client_metadata.clone(),
            alpn: self.alpn.clone(),
            handshake_timeout: self.handshake_timeout,
            control_write_timeout: self.control_write_timeout,
            idle_session_check_interval: self.idle_session_check_interval,
            idle_session_timeout: self.idle_session_timeout,
            min_idle_session: self.min_idle_session,
            disable_reuse: self.disable_reuse,
        }
    }

    /// Валидация (fail-closed): пароль непустой (SPEC пароль не навязывает,
    /// но пустой пароль — ошибка конфигурации; серверы экосистемы его
    /// отклоняют); таймауты ненулевые; `min_idle_session >= 0`.
    pub fn validate(&self) -> Result<()> {
        if self.password.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "anytls password is empty",
            ));
        }
        if self.handshake_timeout.is_zero() || self.control_write_timeout.is_zero() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "timeouts must be positive",
            ));
        }
        if self.idle_session_check_interval.is_zero() || self.idle_session_timeout.is_zero() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "pool intervals must be positive",
            ));
        }
        if self.min_idle_session < 0 {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "min_idle_session must be non-negative",
            ));
        }
        Ok(())
    }
}

impl Default for ConnectOptions {
    /// Дефолты с пустым секретом/SNI — для тестов; прод-код обязан
    /// использовать [`ConnectOptions::new`].
    fn default() -> Self {
        Self {
            server_name: String::new(),
            password: String::new(),
            client_metadata: String::new(),
            alpn: Vec::new(),
            handshake_timeout: Duration::from_secs(10),
            control_write_timeout: Duration::from_secs(5),
            idle_session_check_interval: NORMALIZED_DEFAULT,
            idle_session_timeout: NORMALIZED_DEFAULT,
            min_idle_session: 0,
            disable_reuse: false,
        }
    }
}

impl Clone for ConnectOptions {
    fn clone(&self) -> Self {
        self.clone_opts()
    }
}

/// Manual `Debug`: пароль — СЕКРЕТ и никогда не должен попадать в логи
/// (AGENTS §2) — redacted безусловно.
impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("server_name", &self.server_name)
            .field("password", &"<redacted>")
            .field("client_metadata", &self.client_metadata)
            .field("alpn", &self.alpn)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("control_write_timeout", &self.control_write_timeout)
            .field(
                "idle_session_check_interval",
                &self.idle_session_check_interval,
            )
            .field("idle_session_timeout", &self.idle_session_timeout)
            .field("min_idle_session", &self.min_idle_session)
            .field("disable_reuse", &self.disable_reuse)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_ecosystem() {
        let opts = ConnectOptions::new("sni.example", "secret").unwrap();
        assert_eq!(opts.client_metadata, "");
        assert!(opts.alpn.is_empty());
        assert_eq!(opts.handshake_timeout, Duration::from_secs(10));
        assert_eq!(opts.control_write_timeout, Duration::from_secs(5));
        assert_eq!(opts.idle_session_check_interval, Duration::from_secs(30));
        assert_eq!(opts.idle_session_timeout, Duration::from_secs(30));
        assert_eq!(opts.min_idle_session, 0);
        assert!(!opts.disable_reuse);
        assert!(opts.validate().is_ok());
    }

    #[test]
    fn empty_password_rejected() {
        assert!(ConnectOptions::new("sni.example", "").is_err());
    }

    #[test]
    fn mihomo_normalization_leq_5s() {
        // mihomo session.NewClient: <= 5s → 30s.
        let opts = ConnectOptions::new("s", "p").unwrap().with_pool(
            Duration::from_secs(3),
            Duration::from_secs(5),
            2,
            false,
        );
        let norm = opts.normalize_pool();
        assert_eq!(norm.idle_session_check_interval, Duration::from_secs(30));
        assert_eq!(norm.idle_session_timeout, Duration::from_secs(30));
        // > 5s — без изменений.
        let opts2 = ConnectOptions::new("s", "p").unwrap().with_pool(
            Duration::from_secs(60),
            Duration::from_secs(45),
            0,
            false,
        );
        let norm2 = opts2.normalize_pool();
        assert_eq!(norm2.idle_session_check_interval, Duration::from_secs(60));
        assert_eq!(norm2.idle_session_timeout, Duration::from_secs(45));
    }

    #[test]
    fn debug_redacts_password() {
        let opts = ConnectOptions::new("sni.example", "hunter2").unwrap();
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("hunter2"));
    }

    #[test]
    fn builders_set_fields() {
        let opts = ConnectOptions::new("s", "p")
            .unwrap()
            .with_client_metadata("aeris-test/1.0")
            .with_alpn(vec!["h2".into(), "http/1.1".into()])
            .with_pool(Duration::from_secs(60), Duration::from_secs(45), 3, true);
        assert_eq!(opts.client_metadata, "aeris-test/1.0");
        assert_eq!(opts.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert_eq!(opts.idle_session_check_interval, Duration::from_secs(60));
        assert_eq!(opts.idle_session_timeout, Duration::from_secs(45));
        assert_eq!(opts.min_idle_session, 3);
        assert!(opts.disable_reuse);
        // Builders сохраняют валидность.
        assert!(opts.validate().is_ok());
    }

    #[test]
    fn validate_rejects_zero_timeouts() {
        // Handshake/control нулевые — ошибка конфигурации.
        let mut opts = ConnectOptions {
            password: "p".into(),
            ..Default::default()
        };
        assert!(opts.validate().is_ok());
        opts.handshake_timeout = Duration::ZERO;
        assert!(opts.validate().is_err());
        opts.handshake_timeout = Duration::from_secs(1);
        opts.control_write_timeout = Duration::ZERO;
        assert!(opts.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_pool_intervals() {
        let mut opts = ConnectOptions {
            password: "p".into(),
            ..Default::default()
        };
        opts.idle_session_check_interval = Duration::ZERO;
        assert!(opts.validate().is_err());
        opts.idle_session_check_interval = Duration::from_secs(30);
        opts.idle_session_timeout = Duration::ZERO;
        assert!(opts.validate().is_err());
    }

    #[test]
    fn validate_rejects_negative_min_idle() {
        let opts = ConnectOptions {
            password: "p".into(),
            min_idle_session: -1,
            ..Default::default()
        };
        let err = opts.validate().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "min_idle_session must be non-negative");
    }

    #[test]
    fn validate_password_checked_first() {
        // Пустой пароль — ошибка даже при валидных остальных полях.
        let opts = ConnectOptions::default();
        let err = opts.validate().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "anytls password is empty");
    }

    #[test]
    fn default_struct_fields() {
        // Default — «для тестов»: пустой секрет/SNI, валидные интервалы.
        let opts = ConnectOptions::default();
        assert!(opts.server_name.is_empty());
        assert!(opts.password.is_empty());
        assert!(opts.client_metadata.is_empty());
        assert!(opts.alpn.is_empty());
        assert_eq!(opts.handshake_timeout, Duration::from_secs(10));
        assert_eq!(opts.control_write_timeout, Duration::from_secs(5));
        assert_eq!(opts.idle_session_check_interval, Duration::from_secs(30));
        assert_eq!(opts.idle_session_timeout, Duration::from_secs(30));
        assert_eq!(opts.min_idle_session, 0);
        assert!(!opts.disable_reuse);
    }

    #[test]
    fn clone_preserves_all_fields() {
        let opts = ConnectOptions::new("sni", "pw")
            .unwrap()
            .with_client_metadata("md")
            .with_alpn(vec!["x".into()])
            .with_pool(Duration::from_secs(11), Duration::from_secs(22), 5, true);
        let cloned = opts.clone();
        assert_eq!(cloned.server_name, "sni");
        assert_eq!(cloned.password, "pw");
        assert_eq!(cloned.client_metadata, "md");
        assert_eq!(cloned.alpn, vec!["x".to_string()]);
        assert_eq!(cloned.handshake_timeout, opts.handshake_timeout);
        assert_eq!(cloned.control_write_timeout, opts.control_write_timeout);
        assert_eq!(
            cloned.idle_session_check_interval,
            opts.idle_session_check_interval
        );
        assert_eq!(cloned.idle_session_timeout, opts.idle_session_timeout);
        assert_eq!(cloned.min_idle_session, 5);
        assert!(cloned.disable_reuse);
    }

    #[test]
    fn normalize_pool_leaves_large_intervals_untouched() {
        // Граница: ровно 5s → нормализуется; 5s+1ns — нет.
        let opts = ConnectOptions::new("s", "p").unwrap().with_pool(
            Duration::from_secs(5),
            Duration::from_millis(5_001),
            0,
            false,
        );
        let norm = opts.normalize_pool();
        assert_eq!(norm.idle_session_check_interval, Duration::from_secs(30));
        assert_eq!(
            norm.idle_session_timeout,
            Duration::from_millis(5_001),
            "> 5s — без изменений"
        );
        // Нормализация НЕ мутирует исходник.
        assert_eq!(opts.idle_session_check_interval, Duration::from_secs(5));
    }
}
