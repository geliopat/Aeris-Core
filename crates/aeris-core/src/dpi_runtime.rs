//! Этап 12 (срез 12-10-i) — `dpi_runtime`: the DPI owner machine
//! (the ZAPRET ReCreate lifecycle over the [`DpiModule`] seam).
//!
//! # Shape (12-10 PROJECT — решение оркестратора 29.12.2026)
//!
//! The [`ProviderCycleOwner`](crate::provider_cycle::ProviderCycleOwner)
//! /`NtpOwner` precedent applied to the DPI direction: the machine
//! drives the ZAPRET engine over the [`DpiModule`] lifecycle seam
//! (D-54 — the fake module rides the tests, the production
//! `WindowsDpiModule` rides the stage-4 wiring) from the applied
//! config-document snapshots:
//!
//! 1. **The document → settings binding** rides
//!    [`zapret_start_inputs`](crate::pipeline_composition::
//!    zapret_start_inputs) (the D-55 semantic layer — fail-closed with
//!    the field-path diagnostics; an absent/null `zapret:` section
//!    installs NO module — the kill-switch precedent);
//! 2. **The generation comparison** rides `ZapretSettings: PartialEq`
//!    (equal settings over a running engine → NO-OP — the 12-9b
//!    hash-equal precedent);
//! 3. **The change path is an ENGINE RESTART** (D-g25 — «engine
//!    restart over the winner»; the reference fact 12-10: аргументы
//!    стратегий фиксированы при старте процесса, рантайм-хот-своп
//!    набора стратегий в эталоне НЕ НАЙДЕН — механизм смены =
//!    рестарт): stop→join→start over the new settings. The restart is
//!    NOT atomic (a ДИВЕРГЕНЦИЯ от the атомарного ReCreate
//!    провайдер-цикла): a failed start leaves the PREVIOUS engine
//!    stopped and the machine honestly empty (the applied generation
//!    records ONLY a successful start — the `Failed` state never
//!    records a generation; diagnostics never carry input values,
//!    AGENTS §2);
//! 4. **The removal path stows the engine** (stop→join; an absent
//!    engine leaves the module untouched — the NO-OP class);
//! 5. **The DpiPlane transition surface** (наблюдатель-шов — потребитель
//!    стадии 4): the observer seam pings ONLY on a plane CHANGE (the
//!    event form — решение 2 PROJECT 12-9b: событийно, НЕ поллингом/
//!    таймером; глобальный таймер — дивергенция эталона). The mapping
//!    state→plane stays the existing PURE function
//!    [`dpi_plane_from_states`](crate::pipeline_composition::
//!    dpi_plane_from_states) (ONLY `Running` → `Active` —
//!    CONFIGURATION:81);
//! 6. **Пер-роутинг выбор стратегий — НЕ вводится** (референс-факт 1
//!    и утверждённый D-55/CONFIGURATION §6: правило-цепь не несёт
//!    идентичность стратегии — зарезервированная цель, НЕ носитель
//!    параметров; дифференциация «домен → стратегия» — списками/
//!    фильтрами самого zapret на пакетной плоскости — уже паритет
//!    aeris-dpi).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **The machine НЕ проводится в воркер живьём** (решение 4 PROJECT
//!   12-10): DPI-направление в `service_mode` — стадия 4 (вместе с
//!   WinDivert-доставкой + TUN/DNS-пайплайном: захват без пайплайна —
//!   OS-эффект без потребителя; прецедент отложения 12-8c). 12-10
//!   (стадия 3) доставляет МАШИНУ + композицию + тесты (прецедент
//!   12-9a).
//! - **CoreRoot-интеграция — стадия 4** (решение 5): машина работает
//!   поверх шва [`DpiModule`] (не поверх `CoreRoot`-операций) — в
//!   воркер-скелете нет экземпляра `CoreRoot`.
//! - **The DpiPlane consumer** (живой пайплайн `with_dpi_plane`) —
//!   стадия 4 (привязка устройств); до него наблюдатель — `None`
//!   (честный шов — как `observer` в 12-9a/12-9b).
//! - **Списки горячо перезагружаются** движком сам (ReloadCheck на
//!   каждом `engine_step` — паритет 10g уже реализован); машина
//!   стратегий их НЕ трогает.
//! - No new external dependencies (только существующие швы ядра).

use std::fmt;
use std::sync::Arc;

use aeris_config::ConfigDocument;

use crate::core_root::{DpiModule, DpiStartInputs, DpiStartReport, ModuleState, ModuleStates};
use crate::pipeline_composition::{dpi_plane_from_states, zapret_start_inputs};
use crate::tun_pipeline::DpiPlane;
use crate::zapret_outbound::{ZapretError, ZapretSettings};

// ---------------------------------------------------------------------------
// the observer seam (наблюдатель-шов — потребитель стадии 4)
// ---------------------------------------------------------------------------

/// The DpiPlane observer (наблюдатель-шов — потребителем является
/// стадия 4: живой пайплайн `with_dpi_plane`). The machine pings ONLY
/// on a plane CHANGE (событийная поверхность — решение 2 PROJECT
/// 12-9b); `None` — the honest empty seam (the 12-9a `observer`
/// precedent).
pub type DpiPlaneObserver = Arc<dyn Fn(DpiPlane) + Send + Sync>;

/// AUD-T5-04: аддитивный шов тик-грида — фаза честного статуса
/// плоскости DPI. Живой луп ([`run`](crate::tun_runtime::run))
/// вызывает [`on_tick`](DpiTickPhase::on_tick) на каждом тике
/// (`None` — инертный NO-OP; прецедент аддитивных фаз recovery /
/// health / consume_runtime_seams: фазы/грид/дисциплина остановки
/// д4a целы). Потребитель — сессийный шов плоскости
/// ([`SessionDpiPlane`](crate::tun_direction)): спонтанная
/// смерть цикла движка (bQuit/транспорт) меняет честное состояние
/// модуля ВНЕ apply-циклов — наблюдатель пингует плоскость и
/// ячейку сессии, не дожидаясь следующего конфигурационного цикла.
pub trait DpiTickPhase {
    /// Один тик наблюдения (дешёвый: чтение состояния + сравнение;
    /// работа — только при ИЗМЕНЕНИИ).
    fn on_tick(&mut self);
}

/// AUD-T5-03: шов жизненного цикла плоскости DPI в композиции
/// ЖИВОЙ сессии — контракт порядка `zapret_alignment` §3
/// (WFP-план коммитится ДО запуска захвата DPI; отказ WFP НЕ
/// достигает запуска захвата — fail-closed; DPI останавливается
/// ДО снятия WFP-guard — kill switch в силе, пока DPI работает,
/// окна утечки нет).
///
/// Точки вызова — границы тела лупа ([`drive_live_session`](
/// crate::worker_runtime::drive_live_session) → замыкание лупа
/// [`compose_session`](crate::tun_session::compose_session)):
/// [`dpi_start`](DpiPlaneSeam::dpi_start) — после фазы (б)
/// (WFP), до лупа (тело лупа вызывается только если firewall-
/// фаза не провалилась); [`dpi_stop`](DpiPlaneSeam::dpi_stop) —
/// после лупа, до сброса DrainGuard. Надстройка
/// [`DpiTickPhase`] — тик-фаза честного статуса (AUD-T5-04)
/// живёт в том же шве. `None` — инертный шов (форма прежняя).
pub trait DpiPlaneSeam: DpiTickPhase {
    /// Старт плоскости DPI (после WFP-коммита, до лупа).
    fn dpi_start(&mut self);
    /// Стоп плоскости DPI (после лупа, до сброса WFP-guard).
    fn dpi_stop(&mut self);
}

// ---------------------------------------------------------------------------
// the error surface
// ---------------------------------------------------------------------------

/// The owner-machine error surface (fail-closed; typed — диагностика
/// НИКОГДА не несёт входные значения, AGENTS §2 / house discipline:
/// the `ZapretError` renders the field path only, the lifecycle
/// diagnostics ride as rendered text — the `CoreError` precedent).
#[derive(Debug)]
pub enum DpiOwnerError {
    /// The `zapret:` section failed the D-55 semantic mapping (the
    /// field-path diagnostics ride — [`ZapretError`]).
    Config(ZapretError),
    /// The engine start failed (the rendered module diagnostic).
    Start(String),
    /// The engine stop request failed (the rendered module
    /// diagnostic; the module contract lands `Failed`).
    Stop(String),
    /// The engine join failed (the rendered module diagnostic; the
    /// owning thread did not exit cleanly).
    Join(String),
}

impl fmt::Display for DpiOwnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "the dpi document binding failed: {error}"),
            Self::Start(reason) => write!(f, "the dpi engine failed to start: {reason}"),
            Self::Stop(reason) => write!(f, "the dpi engine failed to stop: {reason}"),
            Self::Join(reason) => write!(f, "the dpi engine failed to join: {reason}"),
        }
    }
}

impl std::error::Error for DpiOwnerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Start(_) | Self::Stop(_) | Self::Join(_) => None,
        }
    }
}

impl From<ZapretError> for DpiOwnerError {
    fn from(error: ZapretError) -> Self {
        Self::Config(error)
    }
}

// ---------------------------------------------------------------------------
// the apply outcome
// ---------------------------------------------------------------------------

/// The apply outcome (the honest attribution of what the cycle did —
/// the `ProviderCycleApplyReport` precedent in ENUM form; the counts
/// never carry input values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DpiApplyOutcome {
    /// Nothing changed: the equal settings over a running engine (the
    /// 12-9b hash-equal precedent) or the absent engine over the
    /// removed section (the NO-OP class).
    NoOp,
    /// The engine started over the new settings (the settings echo —
    /// the `DpiStartReport` surface).
    Started {
        /// The declared strategy count (the settings echo).
        strategies_declared: usize,
    },
    /// The engine stowed (the section removed; stop→join — the
    /// owning thread exited).
    Stopped,
    /// The engine restarted over the changed settings (D-g25 —
    /// «engine restart over the winner»: stop→join→start).
    Restarted {
        /// The declared strategy count of the NEW generation.
        strategies_declared: usize,
    },
}

// ---------------------------------------------------------------------------
// the owner machine
// ---------------------------------------------------------------------------

/// The DPI owner machine (срез 12-10-i): the ReCreate ZAPRET lifecycle
/// over the [`DpiModule`] seam + the DpiPlane transition surface.
///
/// The machine holds NO background tasks of its own (the engine owns
/// its capturing thread; the join is the blocking terminal act — the
/// operations serialization discipline, SPEC §4:43 independent
/// cycles). The driver calls `apply_document` from wherever the
/// snapshot lands (стадия 4 — воркер).
pub struct DpiOwner {
    /// The DPI lifecycle seam (D-54 — the fake module rides the
    /// tests, the production `WindowsDpiModule` rides the stage-4
    /// wiring; the platform-neutral trait — the module docs).
    module: Box<dyn DpiModule>,
    /// The applied settings generation (`None` — never started or
    /// stowed; records ONLY a successful start — the `Failed` state
    /// never records a generation).
    applied: Option<ZapretSettings>,
    /// The observer seam (наблюдатель-шов — `None` до стадии 4; the
    /// honest empty state).
    observer: Option<DpiPlaneObserver>,
    /// The last plane the observer saw (the change-gate — the
    /// пинг ТОЛЬКО при изменении).
    last_plane: DpiPlane,
}

impl DpiOwner {
    /// A fresh owner over the injected seam (Stopped, no generation,
    /// no observer — the honest empty state).
    #[must_use]
    pub fn new(module: Box<dyn DpiModule>) -> Self {
        Self {
            module,
            applied: None,
            observer: None,
            last_plane: DpiPlane::Inactive,
        }
    }

    /// The DpiPlane observer (наблюдатель-шов — потребитель стадии 4;
    /// `None` — the honest empty seam).
    pub fn set_observer(&mut self, observer: Option<DpiPlaneObserver>) {
        self.observer = observer;
    }

    /// The applied settings generation (the honest state: `None` —
    /// never started / stowed / the last start failed).
    #[must_use]
    pub fn applied(&self) -> Option<&ZapretSettings> {
        self.applied.as_ref()
    }

    /// The engine's current lifecycle state (the seam state — the
    /// driver reads it for its own diagnostics).
    ///
    /// AUD-T5-04: состояние ЧЕСТНОЕ — прод-модуль
    /// ([`WindowsDpiModule`](crate::core_root::WindowsDpiModule))
    /// проверяет класс жизни трека цикла: спонтанная смерть движка
    /// читается как `Failed`, а не `Running`.
    #[must_use]
    pub fn state(&self) -> ModuleState {
        self.module.state()
    }

    /// AUD-T5-04: тик-грид-наблюдатель сессии пингует наблюдателя
    /// при ИЗМЕНЕНИИ плоскости вне apply-циклов: спонтанная смерть
    /// цикла движка (bQuit/транспорт) меняет честное состояние
    /// модуля → плоскость → наблюдатель (ячейка сессии). Повтор без
    /// изменения — NO-OP (коалесинг внутри
    /// [`notify_plane_change`](Self::notify_plane_change)).
    pub fn refresh(&mut self) {
        self.notify_plane_change();
    }

    /// The ReCreate document cycle: bind → сравнение поколения →
    /// start / NO-OP / рестарт / стоу. Fail-closed на привязке
    /// (поле-путевая диагностика — НИКОГДА значения); провал жизненного
    /// цикла — честная ошибка (предыдущий ENGINE на пути рестарта уже
    /// остановлен — ДИВЕРГЕНЦИЯ от атомарного ReCreate провайдер-
    /// цикла: рестарт движка не атомарен; applied-поколение пишется
    /// ТОЛЬКО после успешного старта).
    pub fn apply_document(
        &mut self,
        document: &ConfigDocument,
    ) -> Result<DpiApplyOutcome, DpiOwnerError> {
        let inputs = zapret_start_inputs(document)?;
        let outcome = match inputs {
            None => self.stow()?,
            Some(inputs) => match &self.applied {
                // The equal generation over a running engine — NO-OP
                // (the 12-9b hash-equal precedent). AUD-T5-04:
                // `state()` ЧЕСТНЫЙ — спонтанно мёртвый движок
                // читается `Failed`, и равная конфигурация уходит
                // в ветку рестарта (не NO-OP).
                Some(generation)
                    if *generation == inputs.settings
                        && self.module.state() == ModuleState::Running =>
                {
                    DpiApplyOutcome::NoOp
                }
                // A changed generation over a running engine — the
                // ENGINE RESTART (D-g25: не атомарно — честное
                // состояние при провале).
                Some(_) => {
                    self.stow()?;
                    let report = self.start_engine(inputs)?;
                    DpiApplyOutcome::Restarted {
                        strategies_declared: report.strategies_declared,
                    }
                }
                // No generation (никогда не стартовали / стоу /
                // провал прошлого старта) — простой старт (из
                // `Failed` рестарт разрешён — SPEC §4:43).
                None => {
                    let report = self.start_engine(inputs)?;
                    DpiApplyOutcome::Started {
                        strategies_declared: report.strategies_declared,
                    }
                }
            },
        };
        Ok(outcome)
    }

    /// The close discipline: stow the engine if a generation is
    /// applied (воркер-закрытие — стадия 4; идемпотентен).
    pub fn close(&mut self) -> Result<DpiApplyOutcome, DpiOwnerError> {
        self.stow()
    }

    /// The stow path: stop→join (the owning thread exits — RAII
    /// capture teardown, D-g21); `None`-generation — the NO-OP
    /// (модуль не трогается). The stop/join провал — честная ошибка
    /// (контракт модуля лендит `Failed`); applied пишется `None`
    /// ТОЛЬКО после успешного стоу.
    fn stow(&mut self) -> Result<DpiApplyOutcome, DpiOwnerError> {
        if self.applied.is_none() {
            return Ok(DpiApplyOutcome::NoOp);
        }
        self.module.stop().map_err(DpiOwnerError::Stop)?;
        self.module.join().map_err(DpiOwnerError::Join)?;
        self.applied = None;
        self.notify_plane_change();
        Ok(DpiApplyOutcome::Stopped)
    }

    /// The start path: старт над настройками; applied-поколение
    /// пишется ТОЛЬКО после успешного старта (честность: провал не
    /// записывает поколение).
    fn start_engine(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, DpiOwnerError> {
        let settings = inputs.settings.clone();
        let report = self.module.start(inputs).map_err(DpiOwnerError::Start)?;
        self.applied = Some(settings);
        self.notify_plane_change();
        Ok(report)
    }

    /// The observer пинг при ИЗМЕНЕНИИ плоскости (событийная
    /// поверхность; маппинг — существующая чистая функция
    /// [`dpi_plane_from_states`], БЕЗ дублирования логики).
    fn notify_plane_change(&mut self) {
        let plane = dpi_plane_from_states(ModuleStates {
            dpi: Some(self.module.state()),
            ..ModuleStates::default()
        });
        if plane == self.last_plane {
            return;
        }
        self.last_plane = plane;
        if let Some(observer) = &self.observer {
            observer(plane);
        }
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The fake DPI seam (D-54): the operations journal rides a
    /// SHARED log (дисциплина порядка start/stop/join — ассерты
    /// читают журнал после того, как машина отпустила модуль);
    /// синтетический отказ старта — управляемый снаружи
    /// (`Arc<AtomicBool>`: фейк живёт внутри машины); AUD-T5-04 —
    /// рычаг «спонтанной смерти» (`state()` честно читает
    /// `Failed` ВНЕ apply-циклов — семантика прод-модуля).
    #[derive(Clone)]
    struct FakeDpi {
        state: ModuleState,
        log: Arc<Mutex<Vec<String>>>,
        fail_start: Arc<AtomicBool>,
        die: Arc<AtomicBool>,
    }

    impl FakeDpi {
        fn new(log: Arc<Mutex<Vec<String>>>) -> (Self, Arc<AtomicBool>, Arc<AtomicBool>) {
            let fail_start = Arc::new(AtomicBool::new(false));
            let die = Arc::new(AtomicBool::new(false));
            (
                Self {
                    state: ModuleState::default(),
                    log,
                    fail_start: Arc::clone(&fail_start),
                    die: Arc::clone(&die),
                },
                fail_start,
                die,
            )
        }
    }

    impl DpiModule for FakeDpi {
        fn start(&mut self, inputs: DpiStartInputs) -> Result<DpiStartReport, String> {
            self.log.lock().expect("lock").push("start".to_owned());
            if self.fail_start.load(Ordering::SeqCst) {
                self.state = ModuleState::Failed;
                return Err("synthetic start failure".to_owned());
            }
            let declared = inputs.settings.strategies.len();
            self.state = ModuleState::Running;
            Ok(DpiStartReport {
                strategies_declared: declared,
            })
        }

        fn stop(&mut self) -> Result<(), String> {
            self.log.lock().expect("lock").push("stop".to_owned());
            self.state = ModuleState::Stopping;
            Ok(())
        }

        fn join(&mut self) -> Result<(), String> {
            self.log.lock().expect("lock").push("join".to_owned());
            self.state = ModuleState::Stopped;
            Ok(())
        }

        fn state(&self) -> ModuleState {
            // AUD-T5-04: рычаг «спонтанной смерти» — честное
            // `Failed` поверх записанного состояния (прод-модуль
            // читает класс жизни трека цикла).
            if self.die.load(Ordering::SeqCst) {
                return ModuleState::Failed;
            }
            self.state
        }
    }

    /// The operations journal (порядок/количество операций).
    fn op_log() -> Arc<Mutex<Vec<String>>> {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn ops(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        log.lock().expect("lock").clone()
    }

    /// The observer журнал (плоскости — пинги при ИЗМЕНЕНИИ).
    fn plane_log() -> (Arc<Mutex<Vec<DpiPlane>>>, DpiPlaneObserver) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let log = Arc::clone(&log);
            Arc::new(move |plane: DpiPlane| log.lock().expect("lock").push(plane))
                as DpiPlaneObserver
        };
        (log, sink)
    }

    fn observed(log: &Arc<Mutex<Vec<DpiPlane>>>) -> Vec<DpiPlane> {
        log.lock().expect("lock").clone()
    }

    /// The document fixture: `mode: rule` + опциональная `zapret:`
    /// секция (парсится боевым [`ConfigDocument::parse`] — форма
    /// документа как в проде).
    fn document(zapret: Option<&str>) -> ConfigDocument {
        let mut source = String::from("mode: rule\n");
        if let Some(section) = zapret {
            source.push('\n');
            source.push_str(section);
        }
        ConfigDocument::parse(source).expect("parse")
    }

    const ONE_STRATEGY: &str = concat!(
        "zapret:\n",
        "  mode: list-based\n",
        "  strategies:\n",
        "    - id: youtube\n",
        "      args: [\"--filter-tcp=443\"]\n",
    );
    const TWO_STRATEGIES: &str = concat!(
        "zapret:\n",
        "  mode: list-based\n",
        "  strategies:\n",
        "    - id: youtube\n",
        "      args: [\"--filter-tcp=443\"]\n",
        "    - id: custom-1\n",
    );

    #[test]
    fn apply_starts_the_engine_when_the_section_appears() {
        // 12-10-i: секция появилась → старт; плоскость → Active
        // (наблюдатель-шов); applied-поколение записано.
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        let outcome = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        assert_eq!(
            outcome,
            DpiApplyOutcome::Started {
                strategies_declared: 1
            }
        );
        assert_eq!(ops(&ops_log), ["start"]);
        assert_eq!(machine.state(), ModuleState::Running);
        assert!(machine.applied().is_some(), "the generation recorded");
        assert_eq!(observed(&planes), [DpiPlane::Active]);
    }

    #[test]
    fn apply_is_a_noop_over_the_equal_generation() {
        // 12-10-i: равные настройки над работающим движком → NO-OP
        // (прецедент 12-9b hash-equal); операций НЕТ.
        let ops_log = op_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        let outcome = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("noop");
        assert_eq!(outcome, DpiApplyOutcome::NoOp);
        assert_eq!(ops(&ops_log), ["start"], "the second apply adds NOTHING");
    }

    #[test]
    fn apply_restarts_the_engine_over_a_changed_generation() {
        // 12-10-i: изменившаяся секция → РЕСТАРТ движка (D-g25 —
        // stop→join→start); эхо НОВОГО поколения.
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        let outcome = machine
            .apply_document(&document(Some(TWO_STRATEGIES)))
            .expect("restart");
        assert_eq!(
            outcome,
            DpiApplyOutcome::Restarted {
                strategies_declared: 2
            }
        );
        assert_eq!(ops(&ops_log), ["start", "stop", "join", "start"]);
        // The plane dips честно (движок действительно останавливался
        // на пути рестарта — EACH transition пингуется; при провале
        // старта наблюдатель увидит Inactive — см.
        // `failed_restart_leaves_the_machine_honestly_empty`);
        // финальное состояние — Active.
        assert_eq!(
            observed(&planes),
            [DpiPlane::Active, DpiPlane::Inactive, DpiPlane::Active]
        );
    }

    #[test]
    fn apply_stows_the_engine_when_the_section_removed() {
        // 12-10-i: секция исчезла → стоу (stop→join); плоскость →
        // Inactive; applied-поколение очищено.
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        let outcome = machine.apply_document(&document(None)).expect("stow");
        assert_eq!(outcome, DpiApplyOutcome::Stopped);
        assert_eq!(ops(&ops_log), ["start", "stop", "join"]);
        assert!(machine.applied().is_none(), "the generation cleared");
        assert_eq!(observed(&planes), [DpiPlane::Active, DpiPlane::Inactive]);
    }

    #[test]
    fn absent_section_never_touches_the_module() {
        // 12-10-i: секция отсутствует (kill-switch прецедент) →
        // модуль НЕ трогается; NO-OP.
        let ops_log = op_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        let outcome = machine.apply_document(&document(None)).expect("noop");
        assert_eq!(outcome, DpiApplyOutcome::NoOp);
        assert!(ops(&ops_log).is_empty(), "the module stays untouched");
    }

    #[test]
    fn failed_start_is_honest_and_retryable() {
        // 12-10-i: провал старта — честная ошибка; applied НЕ
        // записывается (Failed не пишет поколение); диагностика БЕЗ
        // входных значений; повторный старт разрешён (SPEC §4:43 —
        // рестарт из `Failed`).
        let ops_log = op_log();
        let (fake, fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        fail_start.store(true, Ordering::SeqCst);
        let err = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect_err("the synthetic failure rides");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("youtube") && !rendered.contains("443"),
            "the diagnostics never carry input values: {rendered}"
        );
        assert!(machine.applied().is_none(), "no generation recorded");
        assert_eq!(machine.state(), ModuleState::Failed);

        // The retry over the same settings starts (SPEC §4:43).
        fail_start.store(false, Ordering::SeqCst);
        let outcome = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("the retry starts");
        assert_eq!(
            outcome,
            DpiApplyOutcome::Started {
                strategies_declared: 1
            }
        );
        assert!(machine.applied().is_some());
    }

    #[test]
    fn failed_restart_leaves_the_machine_honestly_empty() {
        // 12-10-i: ДИВЕРГЕНЦИЯ от атомарного ReCreate провайдер-цикла
        // — рестарт НЕ атомарен: провал старта оставляет ПРЕДЫДУЩИЙ
        // движок остановленным (стоп+join состоялись), машина честно
        // пуста (applied=None, плоскость → Inactive — наблюдатель
        // пингует); следующий цикл стартует заново (простой старт, не
        // рестарт — поколения нет).
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        fail_start.store(true, Ordering::SeqCst);
        let err = machine
            .apply_document(&document(Some(TWO_STRATEGIES)))
            .expect_err("the restart fails honestly");
        let _ = err;
        assert_eq!(
            ops(&ops_log),
            ["start", "stop", "join", "start"],
            "the previous engine stowed before the doomed start"
        );
        assert!(machine.applied().is_none(), "the machine is empty");
        assert_eq!(machine.state(), ModuleState::Failed);
        assert_eq!(
            observed(&planes),
            [DpiPlane::Active, DpiPlane::Inactive],
            "the plane dropped when the restart failed"
        );

        // The next cycle starts over the settings as a FRESH start
        // (no generation — не рестарт).
        fail_start.store(false, Ordering::SeqCst);
        let outcome = machine
            .apply_document(&document(Some(TWO_STRATEGIES)))
            .expect("the fresh start");
        assert_eq!(
            outcome,
            DpiApplyOutcome::Started {
                strategies_declared: 2
            }
        );
    }

    #[test]
    fn observer_fires_only_on_plane_change() {
        // 12-10-i: наблюдатель-шов пингует ТОЛЬКО при ИЗМЕНЕНИИ
        // плоскости (событийная поверхность — решение 2 PROJECT
        // 12-9b): старт → Active; NO-OP/стоу-над-пустым — БЕЗ пинга;
        // стоу → Inactive; повторный стоу — БЕЗ пинга.
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("noop");
        machine.apply_document(&document(None)).expect("stow");
        machine.apply_document(&document(None)).expect("noop");
        assert_eq!(observed(&planes), [DpiPlane::Active, DpiPlane::Inactive]);
    }

    #[test]
    fn close_stows_the_running_engine_idempotently() {
        // 12-10-i: закрытие-дисциплина — стоу работающего движка;
        // повторное закрытие над пустой машиной — NO-OP.
        let ops_log = op_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        let outcome = machine.close().expect("stow");
        assert_eq!(outcome, DpiApplyOutcome::Stopped);
        let outcome = machine.close().expect("noop");
        assert_eq!(outcome, DpiApplyOutcome::NoOp);
        assert_eq!(ops(&ops_log), ["start", "stop", "join"]);
    }

    #[test]
    fn bad_section_refuses_with_the_field_path() {
        // 12-10-i: привязка fail-closed (D-55) — битая секция
        // отказывает с путём поля, БЕЗ значения; машина не тронута.
        let ops_log = op_log();
        let (fake, _fail_start, _die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        let bad =
            ConfigDocument::parse("mode: rule\n\nzapret:\n  mode: 42\n".to_owned()).expect("parse");
        let err = machine.apply_document(&bad).expect_err("refuses");
        let rendered = err.to_string();
        assert!(rendered.contains("zapret.mode"), "{rendered}");
        assert!(!rendered.contains("42"), "the value never renders");
        assert!(ops(&ops_log).is_empty());
    }

    // ===== AUD-T5-04: честный статус спонтанной смерти цикла =====

    #[test]
    fn refresh_pings_the_observer_on_spontaneous_death() {
        // Спонтанная смерть ВНЕ apply-циклов: `refresh` (тик-наблюдатель
        // сессии) читает честное состояние и пингует плоскость.
        let ops_log = op_log();
        let (planes, sink) = plane_log();
        let (fake, _fail_start, die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));
        machine.set_observer(Some(sink));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        assert_eq!(observed(&planes), vec![DpiPlane::Active]);

        // Движок умер (класс жизни трека — `Died`): состояние
        // честно `Failed` → плоскость `Inactive`.
        die.store(true, Ordering::SeqCst);
        assert_eq!(machine.state(), ModuleState::Failed);
        machine.refresh();
        assert_eq!(
            observed(&planes),
            vec![DpiPlane::Active, DpiPlane::Inactive]
        );

        // Повтор без изменения — NO-OP (коалесинг пинга).
        machine.refresh();
        assert_eq!(observed(&planes).len(), 2);
    }

    #[test]
    fn equal_generation_over_a_dead_engine_restarts_not_noop() {
        // AUD-T5-04: повтор равной конфигурации над СПОНТАННО МЁРТвым
        // движком — НЕ `NoOp` (мёртвый движок не «живой»): стог +
        // рестарт (честный `Failed` в NO-OP-гейте).
        let ops_log = op_log();
        let (fake, _fail_start, die) = FakeDpi::new(Arc::clone(&ops_log));
        let mut machine = DpiOwner::new(Box::new(fake));

        machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("start");
        die.store(true, Ordering::SeqCst);

        let outcome = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("restart over the dead engine");
        assert!(
            matches!(outcome, DpiApplyOutcome::Restarted { .. }),
            "equal settings over a DEAD engine must restart, got {outcome:?}"
        );
        assert_eq!(ops(&ops_log), ["start", "stop", "join", "start"]);

        // Движок жив снова — равная конфигурация уже NO-OP.
        die.store(false, Ordering::SeqCst);
        let outcome = machine
            .apply_document(&document(Some(ONE_STRATEGY)))
            .expect("noop over the live engine");
        assert_eq!(outcome, DpiApplyOutcome::NoOp);
    }
}
