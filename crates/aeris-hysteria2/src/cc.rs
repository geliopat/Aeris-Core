//! Congestion control — срез D, фаза 2b: brutal + выбор сконфигурированного CC.
//!
//! # Референс (D-26: `HyNetworks/hysteria` — wire-авторитет)
//!
//! Выбор после auth — `core/client/client.go` `connect()`:
//!
//! ```text
//! if authResp.RxAuto:                      // сервер: «включи детект полосы»
//!     UseConfigured(type)                  // bbr (дефолт) | reno
//! else:
//!     actualTx = authResp.Rx               // RX-лимит сервера (0 = без лимита)
//!     if actualTx == 0 || actualTx > MaxTx:
//!         actualTx = MaxTx                 // лимита у сервера нет или наш TX меньше
//!     if actualTx > 0:
//!         UseBrutal(actualTx, DisableLossCompensation)
//!     else:
//!         UseConfigured(type)
//! ```
//!
//! Референс меняет CC на **уже установленном** соединении —
//! `SetCongestionControl` есть у форка quic-go (apernet). quinn фиксирует
//! `congestion_controller_factory` в `TransportConfig` до dial, поэтому
//! подмена реализована делегирующей обёрткой ([`SwapController`]) и общим
//! хэндлом ([`SharedCc`]): до auth работает сконфигурированный CC, после
//! auth (если выбран brutal) хэндл заменяется.
//!
//! # brutal (`core/internal/congestion/brutal/brutal.go`)
//!
//! * Pacer — токен-бакет (`internal/congestion/common/pacer.go`), скорость
//!   `bps / ackRate`.
//! * Loss-компенсация: 5 слотов по 1 секунде (`pktInfoSlotCount = 5`),
//!   `minSampleCount = 50`, `minAckRate = 0.8`; `ackRate = ack/(ack+loss)`,
//!   снизу клампится 0.8; сэмплов < 50 → 1.0; при
//!   `DisableLossCompensation` всегда 1.0.
//! * Окно: `cwnd = bps · rtt · 2 / ackRate`; RTT неизвестен (`rtt <= 0`) →
//!   10240; floor — `maxDatagramSize`.
//!
//! # Отклонения от референса (задокументированы, wire-совместимы)
//!
//! 1. **Множитель 2 → 1.** В quic-go скорость задаёт pacer, а cwnd — рыхлый
//!    задний предел (×2 даёт запас). В quinn `Controller::window()` задаёт
//!    скорость напрямую (внутренний pacer производен от окна —
//!    `quinn-proto/src/connection/pacing.rs`), поэтому множитель свёрнут в
//!    ×1: устойчивая скорость `bps / ackRate` сохраняется.
//! 2. **Pacer не портируется.** quinn пейсит внутри себя (токен-бакет из
//!    окна, bursts ~2мс); непрерывный бакет референса замещается внутренним
//!    pacer'ом quinn. Устойчивая скорость та же, сглаживание — ближе.
//! 3. **Сэмплы потерь.** quinn отдаёт потери батчем в байтах
//!    (`on_congestion_event(lost_bytes)`), референс считает номера пакетов.
//!    Оценка: `lost_bytes / mtu` (не меньше 1). ECN-события
//!    (`lost_bytes == 0`) сэмплом не являются — у референса для них пустой
//!    список `lostPackets`.
//! 4. **Сконфигурированный CC** — реализации quinn-proto (`BbrConfig` /
//!    `NewRenoConfig`), а не порт BBR из quic-go: BBR-профили специфичны
//!    для quic-go и на wire не влияют (CC — локальное решение отправителя,
//!    сервер его не видит и не согласовывает). `reno` у референса не вызывает
//!    `SetCongestionControl` (остаётся дефолт форка); явный маппинг
//!    `reno` → `NewRenoConfig` — семантический эквивалент.
//! 5. **CC до auth** — работает сконфигурированный (референс на время
//!    handshake+auth исполняет дефолт форка — пара пакетов, практического
//!    влияния нет).
//! 6. **RTT** — `RttEstimator::get()` (smoothed или latest) ≈ `SmoothedRTT()`
//!    референса; до первого ACK → 10240 (референс: ветка `rtt <= 0`).
//! 7. **Floor окна 2×MTU вместо 1×.** Референс клампит cwnd снизу
//!    `maxDatagramSize`. У quinn врата отправки
//!    `in_flight + segment_size >= window` (`quinn-proto/src/connection/
//!    mod.rs`, строгое `>=`): окно, равное размеру сегмента, блокирует
//!    отправку даже при `in_flight == 0`, а ACK для разблокировки никогда
//!    не придёт — взаимная блокировка на низкортовом пути, где
//!    `bps · rtt < MTU` (loopback/LAN/близкий VPS при малом `bps`).
//!    Floor = `2 · maxDatagramSize` — идиома самого quinn
//!    (`NewReno/Cubic::minimum_window == 2 * current_mtu`):
//!    `0 + MTU < 2·MTU` — прогресс гарантирован.
//! 8. **Ограничение скорости на низкортовых путях деградирует.** У
//!    референса скорость держит токен-бакет-пейсер (пакетный уровень,
//!    `internal/congestion/common/pacer.go`), а cwnd — рыхлый задний
//!    предел. API `Controller` у quinn хука задержки отправки не имеет, а
//!    встроенный pacer производен от `window / RTT`
//!    (`quinn-proto/src/connection/pacing.rs`): при `bps · RTT < 2·MTU`
//!    доминирует floor-окно и устойчивая скорость ≈ `2·MTU / RTT` > bps —
//!    отправка идёт быстрее заданной (без зависаний). Точное ограничение
//!    при любом RTT требует пакетного пейсера, которого API quinn не
//!    даёт — физический блокер паритета; на WAN-путях (`bps · RTT >>
//!    2·MTU`) поведение точно как у референса (интероп-раунд стенда mw).
//!
//! # Зависимость от `quinn-proto`
//!
//! `Controller::on_ack` — единственный источник RTT для контроллера, и его
//! сигнатура именует `RttEstimator`; quinn не реэкспортирует этот тип,
//! поэтому крейт напрямую зависит от `quinn-proto` (узел уже в графе через
//! quinn, точный пин — DEPENDENCY-POLICY).

use std::any::Any;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

use crate::connect::AuthInfo;

// ---------------------------------------------------------------------------
// Конфигурация
// ---------------------------------------------------------------------------

/// Тип сконфигурированного CC (референс `CongestionConfig.Type`:
/// `NormalizeType` — дефолт `bbr`, альтернатива `reno`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CcType {
    /// BBR — дефолт референса (`NormalizeType("") == bbr`).
    #[default]
    Bbr,
    /// NewReno (референс `reno` — см. отклонение 4 в доке модуля).
    Reno,
}

/// Конфигурация CC клиента (референс `CongestionConfig` + `BandwidthConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcConfig {
    /// Тип сконфигурированного CC (используется при `RxAuto` или когда
    /// `actualTx == 0`).
    pub cc_type: CcType,
    /// Лимит отправки клиента в байтах/с (референс `BandwidthConfig.MaxTx`).
    /// `0` = неизвестен. При `RxAuto == false` выбор brutal:
    /// `actualTx = min(serverRx, max_tx)` (нулевые == «нет лимита»).
    pub max_tx: u64,
    /// Отключить loss-компенсацию brutal (референс
    /// `BandwidthConfig.DisableLossCompensation`).
    pub disable_loss_compensation: bool,
}

impl Default for CcConfig {
    fn default() -> Self {
        Self {
            cc_type: CcType::Bbr,
            max_tx: 0,
            disable_loss_compensation: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Выбор CC после auth
// ---------------------------------------------------------------------------

/// Результат выбора CC после auth (референс `client.go` `connect()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CcSelection {
    /// Оставить сконфигурированный CC (`UseConfigured`).
    KeepConfigured,
    /// Brutal с указанной скоростью, байт/с (`UseBrutal`).
    Brutal {
        /// Целевая скорость отправки.
        bps: u64,
    },
}

/// Выбор CC по ответу auth (референс `client.go`: RxAuto → configured;
/// иначе `actualTx = min(serverRx, MaxTx)` → brutal).
pub(crate) fn select_cc(info: &AuthInfo, cc: &CcConfig) -> CcSelection {
    if info.rx_auto {
        // Сервер просит детект полосы — игнорируем локальный лимит TX.
        return CcSelection::KeepConfigured;
    }
    // actualTx = min(serverRx, clientTx); 0 == «нет лимита» с обеих сторон.
    let mut actual_tx = info.rx;
    if actual_tx == 0 || actual_tx > cc.max_tx {
        actual_tx = cc.max_tx;
    }
    if actual_tx > 0 {
        CcSelection::Brutal { bps: actual_tx }
    } else {
        CcSelection::KeepConfigured
    }
}

// ---------------------------------------------------------------------------
// brutal: ядро (чистая машина состояний — слоты + ackRate)
// ---------------------------------------------------------------------------

/// Число слотов — по 1 секунде каждый (референс `pktInfoSlotCount`).
const SLOT_COUNT: u64 = 5;
/// Минимум сэмплов для расчёта ackRate (референс `minSampleCount`).
const MIN_SAMPLE_COUNT: u64 = 50;
/// Нижняя клампа ackRate (референс `minAckRate`).
const MIN_ACK_RATE: f64 = 0.8;
/// Окно при неизвестном RTT (референс `GetCongestionWindow`: `rtt <= 0`).
const RTT_UNKNOWN_WINDOW: u64 = 10_240;
/// Floor-множитель окна brutal (отклонение 7 в доке модуля): врата quinn
/// `in_flight + segment >= window` со строгим `>=` блокируют пакет,
/// равный окну, → окно должно строго превышать сегмент; `2 · MTU` —
/// идиома quinn (`NewReno/Cubic::minimum_window`).
const WINDOW_FLOOR_MULTIPLIER: u64 = 2;

/// Счётчики одного секундного слота (референс `pktInfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PktInfo {
    /// Секунда от origin контроллера; `None` = слот не инициализирован.
    timestamp: Option<u64>,
    /// ACK-сэмплов в слоте.
    ack_count: u64,
    /// Loss-сэмплов (оценка числа пакетов) в слоте.
    loss_count: u64,
}

/// Ядро brutal: слоты ack/loss и производный `ackRate`.
///
/// Чистая машина состояний без таймеров и I/O — вся арифметика детерминирована
/// и покрыта юнит-тестами (секунды подаются снаружи).
#[derive(Debug, Clone)]
struct BrutalCore {
    bps: u64,
    disable_loss_compensation: bool,
    slots: [PktInfo; SLOT_COUNT as usize],
    /// Текущий ackRate: 1.0 (нет данных/компенсация выкл) или
    /// `[MIN_ACK_RATE, 1.0]`.
    ack_rate: f64,
}

impl BrutalCore {
    fn new(bps: u64, disable_loss_compensation: bool) -> Self {
        Self {
            bps,
            disable_loss_compensation,
            slots: [PktInfo {
                timestamp: None,
                ack_count: 0,
                loss_count: 0,
            }; SLOT_COUNT as usize],
            ack_rate: 1.0,
        }
    }

    /// Учёт сэмплов секунды `ts_secs` и пересчёт ackRate (референс:
    /// `OnCongestionEventEx` + `updateAckRate`; у quinn ack-сэмплы приходят
    /// в `on_ack`, loss-батчи — в `on_congestion_event`, оба хука вызывают
    /// этот метод).
    fn record(&mut self, ts_secs: u64, ack_delta: u64, loss_delta: u64) {
        let slot = (ts_secs % SLOT_COUNT) as usize;
        let entry = &mut self.slots[slot];
        if entry.timestamp == Some(ts_secs) {
            // Тот же слот/секунда — накапливаем.
            entry.ack_count += ack_delta;
            entry.loss_count += loss_delta;
        } else {
            // Новая секунда (или слот отстал) — сброс.
            *entry = PktInfo {
                timestamp: Some(ts_secs),
                ack_count: ack_delta,
                loss_count: loss_delta,
            };
        }
        self.update_ack_rate(ts_secs);
    }

    /// Пересчёт ackRate по свежим слотам (референс `updateAckRate`).
    fn update_ack_rate(&mut self, ts_secs: u64) {
        if self.disable_loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        // Слоты старше `ts - SLOT_COUNT` исключаются (референс:
        // `minTimestamp = currentTimestamp - pktInfoSlotCount`).
        let min_ts = ts_secs.saturating_sub(SLOT_COUNT);
        let mut acks = 0u64;
        let mut losses = 0u64;
        for info in self.slots {
            if info.timestamp.is_some_and(|t| t >= min_ts) {
                acks += info.ack_count;
                losses += info.loss_count;
            }
        }
        self.ack_rate = if acks + losses < MIN_SAMPLE_COUNT {
            // Недостаточно данных — компенсация не включается.
            1.0
        } else {
            let rate = acks as f64 / (acks + losses) as f64;
            rate.max(MIN_ACK_RATE)
        };
    }
}

/// Окно brutal (адаптация `GetCongestionWindow` референса; отклонения 1 и 7
/// в доке модуля — множитель свёрнут в ×1, floor удвоен).
///
/// f64-арифметика как в референсе (Go `float64`); усечение к `u64`
/// насыщающее; не-финитные значения → потолок окна.
fn compute_window(bps: u64, rtt: Duration, ack_rate: f64, max_datagram_size: u64) -> u64 {
    if rtt.is_zero() {
        // Референс: `rtt <= 0` → 10240 (без floor).
        return RTT_UNKNOWN_WINDOW;
    }
    let cwnd = bps as f64 * rtt.as_secs_f64() / ack_rate;
    if !cwnd.is_finite() {
        return u64::MAX;
    }
    // Усечение как в референсе (Go float→int truncates); насыщение безопасно.
    let cwnd = cwnd as u64;
    // Референс: `if cwnd < maxDatagramSize { cwnd = maxDatagramSize }`;
    // у нас floor = 2·MTU (отклонение 7): врата quinn `>=` требуют окно,
    // строго большее сегмента, иначе взаимная блокировка на низком RTT.
    cwnd.max(max_datagram_size.saturating_mul(WINDOW_FLOOR_MULTIPLIER))
}

// ---------------------------------------------------------------------------
// brutal: контроллер quinn
// ---------------------------------------------------------------------------

/// Brutal-контроллер как `quinn::congestion::Controller`.
///
/// Тонкая glue-обёртка над [`BrutalCore`]: слоты/ackRate — в ядре, здесь
/// только перевод callback'ов quinn в сэмплы ядра и кэш RTT.
#[derive(Clone)]
struct BrutalController {
    core: BrutalCore,
    /// Origin для секундных слотов (как `monotime` в референсе — разность
    /// берётся от момента создания контроллера).
    origin: Instant,
    /// Последний сэмплированный RTT (`None` до первого ACK).
    smoothed_rtt: Option<Duration>,
    /// Текущий MTU пути (референс `maxDatagramSize` / `SetMaxDatagramSize`).
    max_datagram_size: u64,
}

impl BrutalController {
    fn new(bps: u64, disable_loss_compensation: bool, initial_mtu: u16) -> Self {
        Self {
            core: BrutalCore::new(bps, disable_loss_compensation),
            origin: Instant::now(),
            smoothed_rtt: None,
            max_datagram_size: u64::from(initial_mtu),
        }
    }

    /// Секунды от origin (защитно: `now` раньше origin → 0).
    fn ts_secs(&self, now: Instant) -> u64 {
        now.checked_duration_since(self.origin)
            .unwrap_or(Duration::ZERO)
            .as_secs()
    }
}

impl Controller for BrutalController {
    // `on_sent` не переопределяется: pacer референса не портируется (отклонение
    // 2) — пейсинг выполняет внутренний pacer quinn, производный от окна.

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        // RTT-кэш (единственный источник RTT для window(); отклонение 6).
        self.smoothed_rtt = Some(rtt.get());
        let ts = self.ts_secs(now);
        // ACK-сэмпл на ack-eliciting пакет (quinn зовёт на пакет; референс —
        // на ack-фрейм с батчем: масштаб счётчиков совпадает).
        self.core.record(ts, 1, 0);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let ts = self.ts_secs(now);
        // Оценка числа потерянных пакетов из байтов батча (отклонение 3);
        // ECN-события (lost_bytes == 0) сэмплом не являются.
        let loss_delta = if lost_bytes > 0 {
            (lost_bytes / self.max_datagram_size.max(1)).max(1)
        } else {
            0
        };
        self.core.record(ts, 0, loss_delta);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        // Референс `SetMaxDatagramSize`.
        self.max_datagram_size = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        match self.smoothed_rtt {
            Some(rtt) => compute_window(
                self.core.bps,
                rtt,
                self.core.ack_rate,
                self.max_datagram_size,
            ),
            // RTT ещё не измерен — ветка `rtt <= 0` референса.
            None => RTT_UNKNOWN_WINDOW,
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        // Референс отдельного initial-window не имеет: до первого RTT окно =
        // 10240 (`GetCongestionWindow` при `rtt <= 0`).
        RTT_UNKNOWN_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// ---------------------------------------------------------------------------
// Подмена CC на живом соединении (делегирование)
// ---------------------------------------------------------------------------

/// Общий хэндл состояния CC: внутренний контроллер + последний MTU пути.
///
/// `switch_to_brutal` вызывает `connect()` после auth (референс:
/// `SetCongestionControl` на живом соединении).
pub(crate) struct SharedCc {
    /// Внутренний контроллер; `None` только до первого `build` фабрики.
    inner: Mutex<Option<Box<dyn Controller>>>,
    /// MTU пути из последнего `build`/`on_mtu_update` — для seed'ов
    /// подменённого контроллера.
    last_mtu: AtomicU16,
}

impl SharedCc {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(None),
            // 1200 — минимальный MTU quinn; build() до auth гарантированно
            // обновит значение реальным MTU пути.
            last_mtu: AtomicU16::new(1200),
        })
    }

    /// Заменить внутренний контроллер на brutal (после auth).
    pub(crate) fn switch_to_brutal(&self, bps: u64, disable_loss_compensation: bool) {
        let mtu = self.last_mtu.load(Ordering::Relaxed);
        *self.inner.lock().expect("состояние CC отравлено") = Some(Box::new(
            BrutalController::new(bps, disable_loss_compensation, mtu),
        ));
    }
}

/// Делегирующий контроллер: все вызовы перенаправляются внутреннему
/// контроллеру через общий хэндл (подмена после auth видна соединению).
struct SwapController {
    shared: Arc<SharedCc>,
}

impl SwapController {
    fn with_inner<R>(&self, f: impl FnOnce(&mut dyn Controller) -> R) -> R {
        let mut guard = self.shared.inner.lock().expect("состояние CC отравлено");
        // `None` недостижим: quinn вызывает методы контроллера только после
        // `build`, который инициализирует inner. Паника = громкий отказ.
        match guard.as_deref_mut() {
            Some(inner) => f(inner),
            None => panic!("aeris-hysteria2: CC-контроллер не сконструирован"),
        }
    }
}

impl Controller for SwapController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.with_inner(|c| c.on_sent(now, bytes, last_packet_number))
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.with_inner(|c| c.on_ack(now, sent, bytes, app_limited, rtt))
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.with_inner(|c| c.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked))
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.with_inner(|c| c.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes))
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.with_inner(|c| c.on_mtu_update(new_mtu))
    }

    fn window(&self) -> u64 {
        self.with_inner(|c| c.window())
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        // newState пути (референс отключает path manager) — состояние
        // сохраняется через общий хэндл.
        Box::new(SwapController {
            shared: Arc::clone(&self.shared),
        })
    }

    fn initial_window(&self) -> u64 {
        self.with_inner(|c| c.initial_window())
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Фабрика контроллеров для `TransportConfig`: лениво инициализирует
/// сконфигурированный CC при первом `build` и отдаёт делегирующие обёртки.
pub(crate) struct SwapCcFactory {
    pub(crate) shared: Arc<SharedCc>,
    pub(crate) cc_type: CcType,
}

impl ControllerFactory for SwapCcFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        self.shared.last_mtu.store(current_mtu, Ordering::Relaxed);
        {
            let mut guard = self.shared.inner.lock().expect("состояние CC отравлено");
            if guard.is_none() {
                // Первый build — сконфигурированный CC (до auth). Если подмена
                // уже случилась (недостижимо: auth после dial), текущий
                // контроллер сохраняется.
                *guard = Some(build_configured(self.cc_type, now, current_mtu));
            }
        }
        Box::new(SwapController {
            shared: Arc::clone(&self.shared),
        })
    }
}

/// Сконфигурированный CC из quinn-proto (отклонение 4 — см. доку модуля).
fn build_configured(cc_type: CcType, now: Instant, mtu: u16) -> Box<dyn Controller> {
    match cc_type {
        CcType::Bbr => Arc::new(quinn::congestion::BbrConfig::default()).build(now, mtu),
        CcType::Reno => Arc::new(quinn::congestion::NewRenoConfig::default()).build(now, mtu),
    }
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::TransportConfig;

    /// Тестовый контроллер-маркер для проверки делегирования: `marker`
    /// возвращаются из window/initial_window, `log` — журнал вызовов
    /// делегируемых хуков.
    #[derive(Clone)]
    struct DummyController {
        marker: u64,
        log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl DummyController {
        fn new(marker: u64) -> Self {
            Self {
                marker,
                log: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Controller for DummyController {
        fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {
            self.log.lock().expect("мок").push("on_sent");
        }

        fn on_end_acks(
            &mut self,
            _now: Instant,
            _in_flight: u64,
            _app_limited: bool,
            _largest_packet_num_acked: Option<u64>,
        ) {
            self.log.lock().expect("мок").push("on_end_acks");
        }

        fn on_congestion_event(
            &mut self,
            _now: Instant,
            _sent: Instant,
            _is_persistent_congestion: bool,
            _lost_bytes: u64,
        ) {
            self.log.lock().expect("мок").push("on_congestion_event");
        }

        fn on_mtu_update(&mut self, _new_mtu: u16) {
            self.log.lock().expect("мок").push("on_mtu_update");
        }

        fn window(&self) -> u64 {
            self.marker
        }

        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }

        fn initial_window(&self) -> u64 {
            self.marker
        }

        fn into_any(self: Box<Self>) -> Box<dyn Any> {
            self
        }
    }

    fn auth_info(rx_auto: bool, rx: u64) -> AuthInfo {
        AuthInfo {
            udp_enabled: true,
            rx_auto,
            rx,
        }
    }

    // --- select_cc: ветки референса client.go ---

    #[test]
    fn select_cc_rx_auto_keeps_configured() {
        let cc = CcConfig {
            cc_type: CcType::Bbr,
            max_tx: 1_000_000,
            disable_loss_compensation: false,
        };
        // rx_auto игнорирует и serverRx, и max_tx.
        assert_eq!(
            select_cc(&auth_info(true, 999), &cc),
            CcSelection::KeepConfigured
        );
    }

    #[test]
    fn select_cc_stand_case_rx_zero_max_zero() {
        // Стенд: сервер без лимита (rx=0), клиент без лимита (max_tx=0).
        let cc = CcConfig::default();
        assert_eq!(
            select_cc(&auth_info(false, 0), &cc),
            CcSelection::KeepConfigured
        );
    }

    #[test]
    fn select_cc_server_unlimited_client_limited() {
        // rx=0, max_tx=N → actualTx = N → brutal(N).
        let cc = CcConfig {
            max_tx: 1_000_000,
            ..CcConfig::default()
        };
        assert_eq!(
            select_cc(&auth_info(false, 0), &cc),
            CcSelection::Brutal { bps: 1_000_000 }
        );
    }

    #[test]
    fn select_cc_min_of_server_and_client() {
        // rx > max_tx → берём max_tx.
        let cc = CcConfig {
            max_tx: 1_000_000,
            ..CcConfig::default()
        };
        assert_eq!(
            select_cc(&auth_info(false, 5_000_000), &cc),
            CcSelection::Brutal { bps: 1_000_000 }
        );
        // rx <= max_tx → берём rx.
        assert_eq!(
            select_cc(&auth_info(false, 500_000), &cc),
            CcSelection::Brutal { bps: 500_000 }
        );
    }

    // --- compute_window ---

    #[test]
    fn compute_window_rate_and_clamp() {
        // 1MB/s × 50мс = 50000 при ackRate=1.
        assert_eq!(
            compute_window(1_000_000, Duration::from_millis(50), 1.0, 1200),
            50_000
        );
        // ackRate=0.8 → скорость-компенсация: окно больше.
        assert_eq!(
            compute_window(1_000_000, Duration::from_millis(50), 0.8, 1200),
            62_500
        );
        // Floor: окно не меньше 2·MTU (отклонение 7 — врата quinn `>=`).
        assert_eq!(
            compute_window(1_000, Duration::from_millis(1), 1.0, 1200),
            2400
        );
        // RTT нулевой → ветка референса `rtt <= 0`.
        assert_eq!(
            compute_window(1_000_000, Duration::ZERO, 1.0, 1200),
            RTT_UNKNOWN_WINDOW
        );
        // Насыщение без паники (гигантский bps).
        let huge = compute_window(u64::MAX, Duration::from_secs(1), 1.0, 1200);
        assert!(huge >= 2400, "насыщение: {huge}");
    }

    /// Регрессия взаимной блокировки (отклонение 7): на низкортовом пути
    /// (loopback/LAN, интероп Xray 127.0.0.1) `bps · rtt` мало — floor-
    /// окно должно СТРОГО превышать размер сегмента, иначе врата quinn
    /// `in_flight(0) + segment >= window` блокируют отправку навсегда
    /// (ACK для разблокировки не появляется).
    #[test]
    fn compute_window_low_rtt_strictly_above_segment() {
        for mtu in [1200u64, 1472] {
            for bps in [262_144u64, 1_000_000, 10_000_000, 100_000_000] {
                for rtt_us in [50u64, 200, 1_000] {
                    let window = compute_window(bps, Duration::from_micros(rtt_us), 1.0, mtu);
                    assert!(
                        window > mtu,
                        "окно {window} должно строго превышать сегмент {mtu} \
                         (bps={bps}, rtt={rtt_us}мкс)"
                    );
                    assert!(window >= mtu * WINDOW_FLOOR_MULTIPLIER);
                }
            }
        }
        // ACK-rate < 1 увеличивает cwnd, но floor действует всегда.
        let w = compute_window(262_144, Duration::from_micros(50), 0.8, 1472);
        assert!(w >= 1472 * 2, "floor при ack_rate=0.8: {w}");
    }

    // --- BrutalCore: слоты и ackRate ---

    #[test]
    fn core_min_samples_not_reached() {
        let mut core = BrutalCore::new(1_000_000, false);
        // 49 сэмплов (< 50) → ackRate = 1.0.
        for _ in 0..49 {
            core.record(0, 1, 0);
        }
        assert_eq!(core.ack_rate, 1.0);
    }

    #[test]
    fn core_ack_rate_ratio_and_clamp() {
        // 40 ack + 10 loss = 50 сэмплов → rate = 0.8.
        let mut core = BrutalCore::new(1_000_000, false);
        core.record(0, 40, 0);
        core.record(0, 0, 10);
        assert!(
            (core.ack_rate - 0.8).abs() < f64::EPSILON,
            "{}",
            core.ack_rate
        );

        // 40 ack + 60 loss → rate 0.4 → клампа 0.8.
        let mut core2 = BrutalCore::new(1_000_000, false);
        core2.record(0, 40, 60);
        assert!(
            (core2.ack_rate - 0.8).abs() < f64::EPSILON,
            "{}",
            core2.ack_rate
        );

        // 90 ack + 10 loss → rate 0.9 (в пределах клампы).
        let mut core3 = BrutalCore::new(1_000_000, false);
        core3.record(0, 90, 10);
        assert!((core3.ack_rate - 0.9).abs() < 1e-9, "{}", core3.ack_rate);
    }

    #[test]
    fn core_stale_slots_excluded() {
        let mut core = BrutalCore::new(1_000_000, false);
        // 50 потерь в секунду 0 → rate клампится 0.8.
        core.record(0, 0, 50);
        assert!((core.ack_rate - 0.8).abs() < f64::EPSILON);
        // Секунда 6: слот 1 (6 % 5); слот со следами секунды 0 (0 < 6-5=1)
        // исключается → свежих сэмплов 1 (< 50) → ackRate = 1.0.
        core.record(6, 1, 0);
        assert_eq!(core.ack_rate, 1.0);
    }

    #[test]
    fn core_slot_reset_on_new_second() {
        let mut core = BrutalCore::new(1_000_000, false);
        core.record(0, 5, 0);
        // Та же(slot 0 % 5 == 5 % 5 == 0), новая секунда → сброс, не накопление.
        core.record(5, 2, 0);
        assert_eq!(core.slots[0].timestamp, Some(5));
        assert_eq!(core.slots[0].ack_count, 2);
    }

    #[test]
    fn core_loss_compensation_disabled() {
        let mut core = BrutalCore::new(1_000_000, true);
        core.record(0, 0, 100);
        // 100% потерь, но компенсация выключена → ackRate = 1.0.
        assert_eq!(core.ack_rate, 1.0);
    }

    // --- BrutalController: glue ---

    #[test]
    fn controller_initial_state() {
        let c = BrutalController::new(1_000_000, false, 1200);
        // До первого ACK: окно = fallback (ветка `rtt <= 0`).
        assert_eq!(c.window(), RTT_UNKNOWN_WINDOW);
        assert_eq!(c.initial_window(), RTT_UNKNOWN_WINDOW);
        assert_eq!(c.max_datagram_size, 1200);
    }

    #[test]
    fn controller_loss_estimation_from_bytes() {
        let mut c = BrutalController::new(1_000_000, false, 1200);
        // t0 фиксирован ДО создания контроллера → все события в секунду 0
        // (checked_duration_since → None → 0).
        let t0 = Instant::now();
        // 50 событий × 1200 байт потерь (MTU 1200 → по 1 пакету) = 50 loss-
        // сэмплов, 0 ack → rate 0 → клампа 0.8.
        for _ in 0..50 {
            c.on_congestion_event(t0, t0, false, 1200);
        }
        assert!(
            (c.core.ack_rate - 0.8).abs() < f64::EPSILON,
            "{}",
            c.core.ack_rate
        );
    }

    #[test]
    fn controller_ecn_event_not_a_sample() {
        let mut c = BrutalController::new(1_000_000, false, 1200);
        let t0 = Instant::now();
        // ECN-событие (lost_bytes = 0) ×100 — сэмплов нет, ackRate = 1.0.
        for _ in 0..100 {
            c.on_congestion_event(t0, t0, false, 0);
        }
        assert_eq!(c.core.ack_rate, 1.0);
    }

    #[test]
    fn controller_mtu_update() {
        let mut c = BrutalController::new(100_000, false, 1200);
        c.on_mtu_update(1400);
        assert_eq!(c.max_datagram_size, 1400);
    }

    // --- Делегирование и подмена ---

    #[test]
    fn swap_delegates_and_switches() {
        let shared = SharedCc::new();
        // Ручная инициализация внутренним маркером (build не вызывался).
        *shared.inner.lock().expect("мок") = Some(Box::new(DummyController::new(777)));
        let swap = SwapController {
            shared: Arc::clone(&shared),
        };
        assert_eq!(swap.window(), 777);
        assert_eq!(swap.initial_window(), 777);
        // Подмена на brutal видна через уже выданный хэндл.
        shared.last_mtu.store(1200, Ordering::Relaxed);
        shared.switch_to_brutal(1_000_000, false);
        assert_eq!(swap.window(), RTT_UNKNOWN_WINDOW);
        // clone_box сохраняет общий хэндл (state пути).
        let cloned = swap.clone_box();
        assert_eq!(cloned.window(), RTT_UNKNOWN_WINDOW);
    }

    /// `BrutalController::clone_box` (cc.rs:401-403): quinn клонирует
    /// контроллер при смене пути (quinn-proto `paths.rs`
    /// `prev.congestion.clone_box()`). Для brutal — прямой clone (состояние
    /// копируется). В проде quinn клонирует лишь обёртку `SwapController`,
    /// но метод вызывается напрямую через траит — проверяем контракт.
    #[test]
    fn brutal_controller_clone_box_copies_state() {
        let c = BrutalController::new(1_500_000, false, 1400);
        // До первого ACK окно = 10240 (RTT не измерен).
        assert_eq!(c.window(), RTT_UNKNOWN_WINDOW);
        let cloned = c.clone_box();
        // Клон сохраняет состояние: то же окно, тот же тип.
        assert_eq!(cloned.window(), RTT_UNKNOWN_WINDOW);
        assert!(
            cloned
                .into_any()
                .downcast_ref::<BrutalController>()
                .is_some()
        );
    }

    #[test]
    fn factory_builds_configured_and_shares() {
        let shared = SharedCc::new();
        let factory = Arc::new(SwapCcFactory {
            shared: Arc::clone(&shared),
            cc_type: CcType::Reno,
        });
        let now = Instant::now();
        let c1 = factory.clone().build(now, 1200);
        // Внутренний NewReno сконструирован: окно > 0.
        let w1 = c1.window();
        assert!(w1 > 0, "окно NewReno: {w1}");
        // MTU пути записан в общий хэндл.
        assert_eq!(shared.last_mtu.load(Ordering::Relaxed), 1200);
        // Второй build (пересоздание пути) — тот же внутренний контроллер.
        let c2 = factory.build(now, 1200);
        assert_eq!(c2.window(), w1);
    }

    /// Не-финитный cwnd → потолок окна u64::MAX (защитная ветка):
    /// ackRate = 0.0 даёт inf (x > 0) и NaN (x == 0) — обе дороги.
    #[test]
    fn compute_window_non_finite_saturates() {
        // x / 0.0 = +inf при x > 0.
        assert_eq!(
            compute_window(1_000_000, Duration::from_millis(50), 0.0, 1200),
            u64::MAX
        );
        // 0.0 / 0.0 = NaN.
        assert_eq!(
            compute_window(0, Duration::from_millis(50), 0.0, 1200),
            u64::MAX
        );
    }

    /// Делегирование SwapController: КАЖДЫЙ хук уходит внутреннему
    /// контроллеру (on_ack не юнит-тестируется — требует RttEstimator из
    /// quinn; покрывается харнесс-тестом ниже).
    #[test]
    fn swap_delegates_every_hook() {
        let shared = SharedCc::new();
        let inner = DummyController::new(42);
        let log = Arc::clone(&inner.log);
        *shared.inner.lock().expect("мок") = Some(Box::new(inner));
        let mut swap = SwapController {
            shared: Arc::clone(&shared),
        };
        let now = Instant::now();
        swap.on_sent(now, 100, 7);
        swap.on_end_acks(now, 0, false, Some(3));
        swap.on_congestion_event(now, now, false, 1200);
        swap.on_mtu_update(1400);
        let recorded = log.lock().expect("мок");
        assert_eq!(
            &*recorded,
            &[
                "on_sent",
                "on_end_acks",
                "on_congestion_event",
                "on_mtu_update"
            ],
            "порядок/состав делегирования"
        );
    }

    /// `with_inner` при `None` — громкая паника (недостижимо: quinn зовёт
    /// контроллер только после build; проверяем контракт через catch_unwind).
    #[test]
    fn swap_with_inner_none_panics_loudly() {
        let shared = SharedCc::new();
        // inner = None (build не вызывался).
        let swap = SwapController {
            shared: Arc::clone(&shared),
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| swap.window()));
        assert!(result.is_err(), "None-ветка обязана паниковать");
    }

    /// `into_any`: оба контроллера отдают себя для downcast-контракта трейта.
    #[test]
    fn into_any_downcasts_to_concrete_types() {
        let brutal: Box<dyn Controller> = Box::new(BrutalController::new(1000, false, 1200));
        let any = brutal.into_any();
        assert!(any.downcast_ref::<BrutalController>().is_some());
        let shared = SharedCc::new();
        let swap: Box<dyn Controller> = Box::new(SwapController {
            shared: Arc::clone(&shared),
        });
        let any = swap.into_any();
        assert!(any.downcast_ref::<SwapController>().is_some());
    }

    /// Фабрика: Bbr-ветка `build_configured` (дефолт референса) — внутренний
    /// контроллер сконструирован, окно > 0, MTU записан в общий хэндл.
    #[test]
    fn factory_builds_bbr_by_default() {
        let shared = SharedCc::new();
        let factory = Arc::new(SwapCcFactory {
            shared: Arc::clone(&shared),
            cc_type: CcType::Bbr,
        });
        let c = factory.build(Instant::now(), 1400);
        assert!(c.window() > 0, "окно BBR: {}", c.window());
        assert_eq!(shared.last_mtu.load(Ordering::Relaxed), 1400);
    }

    /// Харнесс: `BrutalController::on_ack` + ветка `window()` Some — на
    /// РЕАЛЬНОМ соединении, где quinn сам зовёт on_ack с живым
    /// RttEstimator (конструктор RttEstimator — pub(crate) в quinn-proto,
    /// юнит-инъекция невозможна).
    ///
    /// Наблюдаемый сигнал: bps = u64::MAX → при Some(smoothed_rtt) окно
    /// `bps·rtt/ackRate` недостижимо велико (> 1 МБ при любом loopback-RTT
    /// ≥ микросекунд), при None — строго 10240 (ветка rtt <= 0).
    #[tokio::test]
    async fn brutal_on_ack_via_real_connection() {
        let shared = SharedCc::new();
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(SwapCcFactory {
            shared: Arc::clone(&shared),
            cc_type: CcType::Bbr,
        }));
        let pair = crate::test_harness::quinn_pair_with(transport).await;
        // Handshake завершён → build() уже вызван: внутренний BBR на месте.
        assert!(shared.inner.lock().expect("мок").is_some());
        // Подмена на brutal с заведомо гигантским bps.
        shared.switch_to_brutal(u64::MAX, false);
        // Передача данных → ACK-eliciting пакеты → quinn зовёт
        // SwapController::on_ack → делегирование → RTT-кэш brutal.
        // Серверное эхо обязательно: без него cr.read_exact висит вечно
        // (ответ никто не шлёт) — ACK-путь при этом работает, но ассерт
        // не достигается.
        let (mut cs, mut cr) = pair.client.open_bi().await.expect("open_bi");
        let server_conn = pair.server.clone();
        let echo = tokio::spawn(async move {
            // accept_bi() → (SendStream, RecvStream).
            let (mut send, mut recv) = server_conn.accept_bi().await.expect("серверный accept_bi");
            let mut buf = [0u8; 4096];
            recv.read_exact(&mut buf).await.expect("серверный read");
            send.write_all(&buf).await.expect("серверное эхо");
            send.finish().expect("серверный finish");
        });
        cs.write_all(&[0xa5u8; 4096]).await.expect("write");
        cs.finish().expect("finish");
        let mut sink = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(10), cr.read_exact(&mut sink))
            .await
            .expect("read timeout")
            .expect("read");
        echo.await.expect("паника эхо-таска");
        // Опрос: окно > 1 МБ ⟺ smoothed_rtt = Some (иначе строго 10240).
        let ok = crate::test_harness::wait_until(Duration::from_secs(10), || {
            shared
                .inner
                .lock()
                .expect("мок")
                .as_ref()
                .is_some_and(|c| c.window() > 1_000_000)
        })
        .await;
        assert!(
            ok,
            "on_ack не обновил RTT-кэш brutal-контроллера (окно осталось 10240)"
        );
    }

    // --- Конфиг ---

    #[test]
    fn cc_config_defaults_match_reference() {
        let cc = CcConfig::default();
        // NormalizeType("") == bbr; MaxTx/DisableLossCompensation по умолчанию.
        assert_eq!(cc.cc_type, CcType::Bbr);
        assert_eq!(cc.max_tx, 0);
        assert!(!cc.disable_loss_compensation);
        assert_eq!(CcType::default(), CcType::Bbr);
    }
}
