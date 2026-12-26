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

/// Алгоритм congestion control (A5-паритет: карта mihomo
/// `congestion-controller` → quinn-нативные CC через
/// `TransportConfig::congestion_controller_factory`).
///
/// РАСХОЖДЕНИЕ (задокументировано, диспетчер): sender-реализации
/// mihomo (метакюбекс-форк quic-go) ≠ quinn-нативные —
/// «cubic» mihomo = чистый кубик, «new_reno» mihomo = КУБИК С
/// ГИБРИДНЫМ РЕНО-СТАРТОМ (тот же, что дефолт форка), BBR v1/v2 —
/// собственные sender-реализации с профилями; у quinn — чистые
/// Cubic/NewReno/BBR. CC — локальная sender-сторона: на wire
/// (пир/сервер) не влияет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionController {
    /// Чистый Cubic (дефолт quinn; mihomo «cubic»).
    #[default]
    Cubic,
    /// Чистый NewReno (mihomo «new_reno» — расхождение: у mihomo
    /// гибридный cubic+reno-старт).
    NewReno,
    /// BBR (mihomo «bbr»/«bbr_meta_v1»/«bbr_meta_v2»; окна —
    /// [`TransportTuning::bbr_initial_window`]).
    Bbr,
}

/// Тюнинг QUIC-транспорта (срез A5: паритет конфиг-поверхности
/// mihomo `TuicOption` → quinn `TransportConfig`).
///
/// Все поля — ОБЯЗАТЕЛЬНЫЕ переопределения: `None`/`false` = дефолт
/// quinn (историческое поведение крейта). Диспетчер (aeris-connect)
/// вычисляет ЭФФЕКТИВНЫЕ значения mihomo (дефолты/клэмпсы — его
/// семантика) и выставляет ВСЕГДА — паритет: mihomo выставляет эти
/// параметры `quic.Config` всегда (дефолты quinn иначе).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransportTuning {
    /// Congestion controller (`None` → дефолт quinn Cubic — NO-OP
    /// паритет mihomo: неизвестное/пустое значение CC оставляет
    /// дефолт).
    pub congestion_controller: Option<CongestionController>,
    /// Начальное окно BBR (БАЙТЫ; mihomo `cwnd`-производное:
    /// cwnd×1280 — константа InitialMaxDatagramSize mihomo;
    /// `None` → дефолт `BbrConfig`). Ignored вне BBR-ветви (паритет:
    /// mihomo использует cwnd только в BBR-ветках).
    pub bbr_initial_window: Option<u64>,
    /// Стрим-окно приёма (БАЙТЫ; mihomo `recv-window-conn`,
    /// эффективный MAX-дефолт 15728640). РАСХОЖДЕНИЕ: у quic-go пара
    /// initial/max с авто-тюнингом, у quinn ОДИН VarInt (максимум
    /// рекламируемого окна).
    pub stream_receive_window: Option<u64>,
    /// Connection-окно приёма (БАЙТЫ; mihomo `recv-window`,
    /// эффективный MAX-дефолт 67108864; дефолт quinn = VarInt::MAX —
    /// выставлять всегда для паритета). То же расхождение initial/max.
    pub connection_receive_window: Option<u64>,
    /// Лимит ВХОДЯщих стримов (bidi и uni — единый лимит; mihomo
    /// `max-open-streams` 1.1×: n + ceil(n/10); дефолт quinn 100 —
    /// выставлять всегда для паритета: mihomo-эффект 110).
    pub max_concurrent_streams: Option<u32>,
    /// Отключить MTU-дискавери (mihomo `disable-mtu-discovery`;
    /// quinn: дефолт ВКЛЮЧЁН — `true` ⇒ `mtu_discovery_config(None)`).
    pub disable_mtu_discovery: bool,
    /// Потолок размера QUIC-датаграммы-полезной нагрузки для
    /// Native-фрагментации (БАЙТЫ; mihomo `max-datagram-frame-size`
    /// эффективный: дефолт 1279 = 1252+27, клэмп ≤1400). `None` →
    /// ёмкость path-MTU (историческое поведение крейта). Крейт
    /// применяет `min(ёмкость, потолок)`; РАСХОЖДЕНИЕ сайзинга
    /// чанков (mihomo uniform ≤ min(frame−27, 1170) vs крейт
    /// header-aware план) — wire-совместимо (реассембли по
    /// FRAG_ID/FRAG_TOTAL).
    pub max_datagram_frame_size: Option<usize>,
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
    /// heartbeat отключён; QUIC keep-alive при этом — 10s
    /// (`QUIC_KEEP_ALIVE`). ненулевой интервал — QUIC keep-alive =
    /// интервалу heartbeat (паритет mihomo `KeepAlivePeriod`,
    /// tuic.go:213).
    pub heartbeat_interval: Duration,
    /// Тюнинг QUIC-транспорта (срез A5: [`TransportTuning`]; дефолт —
    /// историческое поведение крейта = дефолты quinn).
    pub tuning: TransportTuning,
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
            tuning: TransportTuning::default(),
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

    /// Builder: тюнинг QUIC-транпорта (срез A5; [`TransportTuning`]).
    #[must_use]
    pub fn with_tuning(mut self, tuning: TransportTuning) -> Self {
        self.tuning = tuning;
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
            tuning: TransportTuning::default(),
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
            .field("tuning", &self.tuning)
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

    // ---- A5: TransportTuning ----

    /// Дефолт тюнинга = историческое поведение крейта (все
    /// переопределения выключены — дефолты quinn).
    #[test]
    fn tuning_default_is_inactive() {
        let t = TransportTuning::default();
        assert_eq!(t.congestion_controller, None);
        assert_eq!(t.bbr_initial_window, None);
        assert_eq!(t.stream_receive_window, None);
        assert_eq!(t.connection_receive_window, None);
        assert_eq!(t.max_concurrent_streams, None);
        assert!(!t.disable_mtu_discovery);
        assert_eq!(t.max_datagram_frame_size, None);
        // ConnectOptions::new выставляет дефолтный тюнинг.
        let opts = ConnectOptions::new(
            "sni.example",
            "00000000-0000-0000-0000-000000000000",
            "secret",
        )
        .unwrap();
        assert_eq!(opts.tuning, TransportTuning::default());
    }

    /// CC-дефолт enum = Cubic (паритет дефолта quinn).
    #[test]
    fn congestion_controller_default_is_cubic() {
        assert_eq!(CongestionController::default(), CongestionController::Cubic);
    }

    /// Builder `with_tuning` + Debug печатает тюнинг (без секретов —
    /// тюнинг не содержит секретных полей).
    #[test]
    fn with_tuning_builder_and_debug() {
        let tuning = TransportTuning {
            congestion_controller: Some(CongestionController::Bbr),
            bbr_initial_window: Some(32 * 1280),
            stream_receive_window: Some(15_728_640),
            connection_receive_window: Some(67_108_864),
            max_concurrent_streams: Some(110),
            disable_mtu_discovery: true,
            max_datagram_frame_size: Some(1279),
        };
        let opts = ConnectOptions::new(
            "sni.example",
            "00000000-0000-0000-0000-000000000000",
            "hunter2",
        )
        .unwrap()
        .with_tuning(tuning.clone());
        assert_eq!(opts.tuning, tuning);
        let dbg = format!("{opts:?}");
        // Тюнинг виден в диагностике; пароль — по-прежнему redacted.
        assert!(dbg.contains("Bbr"));
        assert!(dbg.contains("15728640"));
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("hunter2"));
    }
}
