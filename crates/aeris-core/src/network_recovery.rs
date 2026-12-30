//! 11-5 — `network_recovery`: the sleep/network-switch event seam and
//! the recovery composition (этап 11, план-срез 11-5 «Сон/смена сети +
//! восстановление»).
//!
//! # Shape
//!
//! 1. **the event seam** (D-54, платформенно-нейтральное ядро):
//!    [`NetworkEvent`] — the recovery-triggering vocabulary
//!    (interface-table change; power resume) — and
//!    [`NetworkEventSource`], the injected source trait the runtime
//!    polls. The unit tests ride a recording fake; the production
//!    subscription mechanism is a documented selection (D-26) with a
//!    refusing skeleton — see «Subscription mechanism» below.
//! 2. **the recovery plan** (ARCHITECTURE §8, чистые данные):
//!    [`plan_recovery`] maps one event + the session inputs onto an
//!    ordered [`RecoveryPlan`] — re-probe the host probes (11-1c:
//!    [`resolve_vpn_host_probes`](crate::vpn_session_builder::resolve_vpn_host_probes)
//!    — the `if_index` MAY have changed with the adapter), rebind the
//!    configured resolver/policy (11-2b factory over the configured
//!    mirror — NEVER a system/public fallback), reapply the interface
//!    plan, and reapply the Kill Switch plan when the mode rides the
//!    session.
//! 3. **the bounded executor**: [`execute_recovery`] runs the plan
//!    through an injected step runner with the house retry grammar
//!    ([`RECOVERY_MAX_ATTEMPTS`] × [`RECOVERY_RETRY_DELAY`], injected
//!    scheduler — FACT D6-6 precedent, see «Retry grammar»); exhaustion
//!    fails the step, stops the plan (fail-closed) and records the
//!    boundary diagnostics — the policy is NEVER weakened to survive a
//!    failed recovery (ARCHITECTURE §8).
//! 4. **the retention surfaces**: [`preserved_session_surfaces`] pins
//!    which pipeline/DNS/DPI surfaces a network event does NOT touch
//!    and why (the §8 «Проверять сохранение активных соединений там,
//!    где безопасно» analysis — see «Retention» below).
//! 5. **the persistent Kill Switch startup frame** (STATUS:3746):
//!    [`killswitch_startup_sequence`] + [`execute_killswitch_startup`]
//!    — the start-up apply/cleanup discipline CONFIGURATION §kill-switch
//!    mandates for `persistent` (orphaned blocks — риск-осознанный
//!    opt-in; план-риск #3).
//!
//! # Retry grammar (evidence, FACT D6-6 precedent)
//!
//! The only established retry grammar in the repo is the fixed
//! attempt count × fixed spacing with an INJECTED scheduler
//! (`aeris-tun`: `DEVICE_START_RETRY_ATTEMPTS`/`DEVICE_START_RETRY_DELAY`
//! = 15 × 1 s, device.rs; `INTERFACE_CONFIG_RETRY_ATTEMPTS`/
//! `INTERFACE_CONFIG_RETRY_DELAY` = 15 × 1 s, iface_config.rs — the
//! same transient-host-state class device start and interface
//! configuration face). The network recovery faces the SAME class
//! (the OS interface table converges after the event), so this module
//! MIRRORS that grammar: [`RECOVERY_MAX_ATTEMPTS`] = 15,
//! [`RECOVERY_RETRY_DELAY`] = 1 s, scheduler injected (tests pass a
//! no-op recorder, production the thread sleep — the compose_session
//! discipline). No exponential backoff: the repo carries NO precedent
//! for it, and inventing one without measurements would violate D-26
//! (выбор по доказанной применимости). `aeris-tun::with_retry_policy`
//! is `pub(crate)` — the grammar is mirrored locally, never reached
//! into.
//!
//! # Subscription mechanism (D-26 выбор по доказательствам)
//!
//! Candidates for the production event source, weighed against the
//! repo evidence:
//!
//! - **iphlpapi `NotifyIpInterfaceChange`** (ВЫБРАН для класса
//!   «смена интерфейсов»): `aeris-iphlpapi` — уже закреплённая
//!   граничная crate в графе зависимостей (Cargo.toml aeris-core), API
//!   — документированный механизм Windows именно для таблицы IP-
//!   интерфейсов; НЕ требует COM-инфраструктуры. **РЕАЛИЗОВАН в срезе
//!   12-8a** ([`NotifyIpInterfaceChangeSource`]): регистрация +
//!   RAII-отписка (`CancelMibChangeNotify2`) + мост «колбэк →
//!   ограниченная очередь» живут ВНУТРИ граничной crate
//!   ([`InterfaceChangeNotifier`](aeris_iphlpapi::InterfaceChangeNotifier))
//!   — владельца-окно НЕ нужно (колбэк — сырой `PIPINTERFACE_CHANGE_
//!   CALLBACK` на служебном потоке ОС; SERVICE-BOUNDARY-решение 12-8:
//!   регистрация в ЯДРЕ, журнал 12-8 PROJECT).
//! - **WMI (Win32_NetworkAdapterConfiguration / IPOT)** — ОТВЕРГНУТ:
//!   требует COM-инициализации + event-инфраструктуры; в графе НЕТ
//!   прецедента (windows-sys фичи минимальны — Foundation/Console/
//!   SystemInformation/Threading); тяжелее iphlpapi-колбэка при том же
//!   сигнале. D-26: нет доказанной применимости против более дешёвого
//!   закреплённого канала.
//! - **Класс «питание»** — РЕАЛИЗОВАН в срезе 12-8b
//!   ([`PowerEventSource`]): поправка разведки 12-8 (журнал) —
//!   референс mihomo использует `PowerRegisterSuspendResumeNotification`
//!   (`powrprof.dll`, `component\power\event_windows.go:53-67`) —
//!   колбэк-регистрация БЕЗ HWND-окна и БЕЗ message-лупа
//!   (`WM_POWERBROADCAST`/`CreateWindow` в mihomo-src — ноль
//!   совпадений). прежняя посылка «требует MESSAGE-окна» верна для
//!   `WM_POWERBROADCAST`/`RegisterPowerSettingNotification`, но
//!   референсный механизм окна не требует; [`POWER_EVENT_MECHANISM`]
//!   обновлён на `powrprof PowerRegisterSuspendResumeNotification`;
//!   граница — крейт `aeris-powrprof` (DEPENDENCY-POLICY-учёт 12-8b).
//!
//! Рантайм-проводка (владелец источника + луп поллинга + исполнение
//! [`RecoveryPlan`] над продакшн-поверхностями) — 12-8c (территория
//! привязки пайплайна в воркере: шаги плана требуют ре-пробы хоста/
//! ребинда резолвера/интерфейсного плана/Kill-Switch-поверхности —
//! в воркере-скелете их НЕТ; честная граница, не мёртвая ветвь).
//!
//! # Retention (что безопасно сохранять — §8 анализ поверхностей)
//!
//! SAFE TO PRESERVE across a network event (все — пассивные данные,
//! вытеснение ride СУЩЕСТВУЮЩИМИ дисциплинами, НЕ событием сети):
//!
//! - **Fake-IP соответствия + DNS-кэш ответов** — данные политики;
//!   §8 запрещает удаление активных Fake-IP соответствий при
//!   восстановлении; план восстановления НЕ содержит шага очистки
//!   кэша (пин-тест [`tests::the_plan_carries_no_cache_clearing_step`]).
//! - **Кэши TCP/UDP-сессий пайплайна** (proxy + direct —
//!   [`tun_pipeline`](crate::tun_pipeline): `tcp_sessions`,
//!   `direct_tcp_sessions`, `udp_sessions`, `direct_udp_sessions`):
//!   ключи — flow-key пространства; устаревшие ноги умирают штатно —
//!   EOF-вытеснение UDP-пути и sweep-терминатора с
//!   [`evict_tcp_sessions`](crate::tun_pipeline::TunPipeline::evict_tcp_sessions)
//!   (существующие пин-тесты пайплайна целы). Сетевое событие НЕ
//!   доказывает смерть ноги (короткий WiFi-флэп), поэтому recovery
//!   ничего не вытесняет.
//! - **ZAPRET capture-плоскость** — захватный plane (WinDivert)
//!   независим от физического адаптера; состояние движка host-
//!   независимое → сохраняется.
//!
//! NOT PRESERVED (честная граница): **активные удалённые ноги**
//! (сокеты провайдера, WG-сессии) — владельцы их — dialer/session-
//! слой; recovery их НЕ воскрешает и НЕ переподключает (это
//! рантайм-цикл этапа 12); следующий поток дозванивается заново
//! (штатная дисциплина диалера).
//!
//! # Persistent Kill Switch startup (STATUS:3746 + риск #3)
//!
//! STATUS:3746-3748: «WFP-план на `persistent`-режиме живьём — только
//! off/strict (для persistent нужен перезапуск-переприменение рантайма
//! — P3-E композиционный корень)». CONFIGURATION §kill-switch:
//! `persistent` — «фильтры переживают выход процесса/краш; … сиротские
//! блокировки митигируются применением/очисткой на старте и
//! watchdog».
//!
//! Форма перезапуск-переприменения ([`killswitch_startup_sequence`]):
//! `OpenWfpSession { persistent: true }` → `CleanupOrphanFilters` →
//! `ApplyKillSwitchPlan`. Очистка сирот ОБЯЗАТЕЛЬНА до применения:
//! сиротские permits со СТАРЫМ AppId/исключениями могли бы ослабить
//! инвариант (AGENTS §2: никакого обхода Kill Switch), а накопление
//! сирот — класс дефекта.
//!
//! ## Граница (честная, задокументирована — срез 12-4 ЗАКРЫТ)
//!
//! Поверхность «перечислить/удалить сиротские объекты по display
//! name» в `aeris-wfp` существует срезе 12-4 (`Engine::
//! enumerate_filters`/`enumerate_sublayers` — курсорный drain Fwpm,
//! живой гейт `AERIS_WFP_LIVE` 6/6), и прод-драйвер шва живёт в
//! `crate::killswitch_startup` (`WfpStartupDriver`: open → cleanup →
//! apply; скоуп сканирования — display-name неймспейс
//! `aeris_tun::killswitch`). Fail-closed дисциплина НЕ изменилась:
//! отказ/исчерпание очистки → [`RecoveryError::OrphanCleanup`] — план
//! НИКОГДА не применяется поверх неочищенных сирот (сиротские permits
//! со старым AppId — класс ослабления инварианта, AGENTS §2).
//! Честный отказ теперь случается только при РЕАЛЬНОМ сбое (open без
//! админ-прав — `E_ACCESSDENIED`; перечисление/удаление — HRESULT),
//! а не «до живьём-среза».
//!
//! # MANUAL-протокол (TESTING.md:44 — живые проверки БЕЗ автоматизации)
//!
//! TESTING.md:44 (раздел «Устойчивость»): «Сценарии: потеря сети,
//! смена Wi-Fi/Ethernet, сон/гибернация… Проверять ожидаемое состояние
//! и время восстановления, отсутствие restart loops, backoff/safe
//! mode, сохранение причины, cleanup собственных маршрутов/фильтров
//! без нарушения Kill Switch».
//!
//! Ручная проверка (ELEVATED-хост, без CI-гейта — мандата на live-
//! автоматизацию нет):
//!
//! 1. **Смена Wi-Fi/Ethernet**: запустить сессию TUN (любый режим
//!    Kill Switch); в момент работы переключить физическую сеть
//!    (вынуть кабель / сменить Wi-Fi). Наблюдать:
//!    - [`RecoveryReport`] — все шаги `Ok`, `succeeded() == true`;
//!      время восстановления ≤ бюджет `RECOVERY_MAX_ATTEMPTS ×
//!      RECOVERY_RETRY_DELAY` (15 с) + время сходимости ОС;
//!    - повторные пробы хоста (11-1c) нашли актуальный `if_index`
//!      (счётчик/отчёт маршировки — интерфейс-план применён на новом
//!      индексе);
//!    - трафик через туннель восстановился; прямой (незашедший в
//!      туннель) трафик НЕ утекал — блокировки Kill Switch действовали
//!      всю смену (WFP-план не пересоздавался «ослабленным»);
//!    - нет restart loops (один прогон восстановления на событие).
//! 2. **Сон/гибернация**: усыпить хост на 30+ с, разбудить; повторить
//!    наблюдения п.1 (событие `Resumed` — тот же план восстановления).
//! 3. **Исчерпание повторов**: смоделировать недоступность
//!    (выключить аплинк до проб) — [`RecoveryReport`] зафиксировал
//!    `Failed` с сохранённой причиной; политика НЕ ослаблена
//!    (блокирующие фильтры на месте); явная ошибка, не тихий
//!    fallback.
//! 4. **persistent-режим**: старт с `kill-switch: mode: persistent` —
//!    с живьём-среза 12-4 стартовый прогон выполняет очистку +
//!    применение (`crate::killswitch_startup::WfpStartupDriver`;
//!    скоуп сканирования — display-name неймспейс
//!    `aeris_tun::killswitch`). Наблюдать счётчик удалённых сирот в
//!    отчёте проводки; честный отказ ([`RecoveryError::OrphanCleanup`])
//!    — только при реальном сбое (нет админ-прав, HRESULT).
//!
//! # Failure discipline
//!
//! - Typed, value-free ошибки ([`RecoveryError`]); тексты границ ride
//!   как диагностика шагов (ops-контракт: детерминированные
//!   диагностики без значений ввода — `InterfaceOps` прецедент).
//! - Fail-closed: исчерпание повторов шага ОСТАНАВЛИВАЕТ план
//!   (последующие шаги — `Skipped`); отказ очистки сирот не
//!   применяет WFP-план; никакого скрытого системного/публичного
//!   fallback (публичные резолверы в коде модуля отсутствуют —
//!   пин-тест [`tests::no_hidden_fallback_in_the_vocabulary`]).
//! - Никаких паник на входных данных; детерминизм (D-54): ни I/O, ни
//!   часов, ни случайности в чистом пути — всёhost-зависимое на швах.

use std::fmt;
use std::time::Duration;

use aeris_powrprof::PowerEvent;
use aeris_tun::KillSwitchMode;

#[cfg(windows)]
use aeris_iphlpapi::InterfaceChangeNotifier;
#[cfg(windows)]
use aeris_powrprof::SuspendResumeNotifier;

use crate::tun_session::PhaseOutcome;

/// The recovery retry budget — attempt count (FACT D6-6 house grammar:
/// mirrors `DEVICE_START_RETRY_ATTEMPTS` / `INTERFACE_CONFIG_RETRY_ATTEMPTS`
/// — the same transient-host-state class; the module docs carry the
/// evidence).
pub const RECOVERY_MAX_ATTEMPTS: usize = 15;
/// The recovery retry budget — spacing between attempts (FACT D6-6
/// house grammar: fixed spacing, injected scheduler).
pub const RECOVERY_RETRY_DELAY: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// the event vocabulary + the source seam (D-54)
// ---------------------------------------------------------------------------

/// The recovery-triggering network event (the platform-neutral
/// vocabulary — the source implementations map their host mechanism
/// onto these classes; suspension needs NO action — the process is
/// frozen, recovery rides the resume).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkEvent {
    /// The IP interface table changed (adapter added/removed, address
    /// change, route-table change — the iphlpapi `NotifyIpInterfaceChange`
    /// class).
    InterfaceChange,
    /// The system resumed from sleep/hibernation (the power class —
    /// the interface state after resume is NOT guaranteed, so the
    /// recovery shape equals the interface-change one).
    Resumed,
}

impl NetworkEvent {
    /// The static diagnostic label (never input values).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::InterfaceChange => "interface-change",
            Self::Resumed => "resumed",
        }
    }
}

/// The injected event source seam (D-54): the runtime polls the source
/// and receives events through the sink. The source owns NO queue —
/// the caller owns the bounded queue discipline (the house bounded-
/// queue rule); the sink form keeps the drain allocation-free.
pub trait NetworkEventSource {
    /// Drain the pending events into `sink` (deterministic order — the
    /// source's own arrival order).
    fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent));
}

// ---------------------------------------------------------------------------
// the errors
// ---------------------------------------------------------------------------

/// The recovery error surface — typed; the boundary texts ride as the
/// step diagnostics (the ops contract guarantees value-free
/// deterministic strings — the `InterfaceOps` precedent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    /// The production event subscription refused (the owning host —
    /// service window/thread — rides этап 12; the module docs carry
    /// the D-26 selection).
    EventSourceUnavailable {
        /// The static mechanism identifier.
        mechanism: &'static str,
    },
    /// A recovery step exhausted its attempt budget (fail-closed —
    /// the plan stopped; the policy was NOT weakened).
    StepExhausted {
        /// Which step exhausted (static identification).
        step: RecoveryStep,
        /// The attempts spent.
        attempts: usize,
    },
    /// The Kill Switch startup open failed (the boundary reason rides —
    /// value-free by the ops contract).
    StartupOpen {
        /// The rendered boundary diagnostic.
        reason: String,
    },
    /// The orphan cleanup failed or exhausted (fail-closed — the plan
    /// is NOT applied over uncleaned orphans; the module docs carry
    /// the surface boundary).
    OrphanCleanup {
        /// The attempts spent.
        attempts: usize,
        /// The rendered boundary diagnostic.
        reason: String,
    },
    /// The Kill Switch plan application failed at startup (the
    /// boundary reason rides).
    PlanApply {
        /// The rendered boundary diagnostic.
        reason: String,
    },
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EventSourceUnavailable { mechanism } => {
                write!(
                    f,
                    "network recovery: the event source is unavailable: {mechanism}"
                )
            }
            Self::StepExhausted { step, attempts } => {
                write!(
                    f,
                    "network recovery: the step `{}` exhausted its retry budget ({attempts} attempts)",
                    step.name()
                )
            }
            Self::StartupOpen { reason } => {
                write!(
                    f,
                    "kill-switch startup: the wfp session open failed: {reason}"
                )
            }
            Self::OrphanCleanup { attempts, reason } => {
                write!(
                    f,
                    "kill-switch startup: the orphan cleanup failed ({attempts} attempts): {reason}"
                )
            }
            Self::PlanApply { reason } => {
                write!(
                    f,
                    "kill-switch startup: the plan application failed: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for RecoveryError {}

// ---------------------------------------------------------------------------
// the recovery plan (pure data)
// ---------------------------------------------------------------------------

/// One recovery step (the static vocabulary — exhaustive matching is
/// the pin: a new fallback class would have to be ADDED deliberately,
/// never smuggled in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStep {
    /// Re-resolve the host probes (11-1c: the `if_index` may have
    /// changed with the adapter — [`resolve_vpn_host_probes`](
    /// crate::vpn_session_builder::resolve_vpn_host_probes) shape).
    ReprobeHostProbes,
    /// Rebind the configured resolver/policy through the 11-2b factory
    /// over the CONFIGURED mirror (NEVER a system/public fallback —
    /// ARCHITECTURE §8).
    RebindResolver,
    /// Reapply the interface plan (addresses/routes) on the re-probed
    /// `if_index`.
    ReapplyInterfacePlan,
    /// Reapply the Kill Switch WFP plan (only when the mode rides the
    /// session — `off` skips the phase, the compose_session pairing
    /// discipline).
    ReapplyKillSwitch,
}

impl RecoveryStep {
    /// The static diagnostic name (never input values).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ReprobeHostProbes => "reprobe-host-probes",
            Self::RebindResolver => "rebind-resolver",
            Self::ReapplyInterfacePlan => "reapply-interface-plan",
            Self::ReapplyKillSwitch => "reapply-kill-switch",
        }
    }
}

/// The pure plan inputs (D-54 — every host-dependent value rides as
/// DATA; the device name feeds the probe re-resolution ONLY and never
/// surfaces in diagnostics).
#[derive(Clone, Debug)]
pub struct RecoveryInput<'a> {
    /// The triggering event.
    pub event: NetworkEvent,
    /// The started adapter's device name (the 11-1c probe input).
    pub device_name: &'a str,
    /// The session's Kill Switch mode (`Off` — the WFP phase does not
    /// ride; the pairing discipline of `compose_session`).
    pub kill_switch: KillSwitchMode,
}

/// The composed recovery plan (pure data — the executor consumes it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// The ordered steps (deterministic — the same inputs compose the
    /// same plan).
    pub steps: Vec<RecoveryStep>,
    /// The attempt budget per step (the house retry grammar).
    pub attempts: usize,
    /// The spacing between attempts (the house retry grammar).
    pub delay: Duration,
}

/// Compose the recovery plan for one event (pure, deterministic,
/// infallible — the `plan_recovery` shape of ARCHITECTURE §8:
/// «восстанавливать configured resolver/policy и пулы с ограниченными
/// повторами»).
///
/// The event class does NOT change the step SHAPE (interface change
/// и power resume одинаково меняют состояние интерфейсов — обоснование
/// в module docs «Shape» п.2); он лишь идентификатор диагностики.
/// [`RecoveryInput::device_name`] НЕ входит в план (план — данные
/// политики; имя — вход пробы, рантайм-проводка передаёт его шву).
#[must_use]
pub fn plan_recovery(input: &RecoveryInput) -> RecoveryPlan {
    let mut steps = vec![
        // (1) the host probes first: everything else binds to the
        //     re-probed `if_index` (11-1c — the index may have changed).
        RecoveryStep::ReprobeHostProbes,
        // (2) the configured resolver/policy rebind (11-2b factory;
        //     the pools/caches preservation is the retention discipline
        //     below — NO clearing step exists in the vocabulary).
        RecoveryStep::RebindResolver,
        // (3) the interface plan on the re-probed index.
        RecoveryStep::ReapplyInterfacePlan,
    ];
    // (4) the Kill Switch reapply — only when the phase rides the
    //     session (the `off` mode skips it — compose_session pairing).
    if input.kill_switch != KillSwitchMode::Off {
        steps.push(RecoveryStep::ReapplyKillSwitch);
    }
    RecoveryPlan {
        steps,
        attempts: RECOVERY_MAX_ATTEMPTS,
        delay: RECOVERY_RETRY_DELAY,
    }
}

// ---------------------------------------------------------------------------
// the bounded executor
// ---------------------------------------------------------------------------

/// One step's record inside the [`RecoveryReport`] (every plan step
/// gets an explicit record — the `SessionReport` precedent: the
/// default marks the phases the executor never reached).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepRecord {
    /// The step identity.
    pub step: RecoveryStep,
    /// The phase outcome.
    pub outcome: PhaseOutcome,
    /// The boundary error text (when `Failed` — value-free by the ops
    /// contract).
    pub error: Option<String>,
    /// The attempts spent (0 — never ran).
    pub attempts_used: usize,
}

/// The recovery report: the typed outcome of every plan step plus the
/// boundary diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// One record per plan step (the plan order).
    pub steps: Vec<StepRecord>,
}

impl RecoveryReport {
    /// The recovery succeeded: EVERY plan step ran and ended `Ok`
    /// (the fail-closed executor stops at the first failure — a
    /// `Skipped` tail means the plan did not complete).
    #[must_use]
    pub fn succeeded(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|r| r.outcome == PhaseOutcome::Ok)
    }
}

/// Execute the recovery plan through the injected step runner with the
/// house bounded retry grammar: per step — up to `plan.attempts`
/// attempts, `scheduler(plan.delay)` between them; exhaustion records
/// the step `Failed` with the last boundary diagnostic and STOPS the
/// plan (the remaining steps record `Skipped` — fail-closed, the
/// policy never weakens to survive a failed recovery).
///
/// The runner contract (D-54 seam): deterministic, value-free
/// diagnostics on `Err` (the `InterfaceOps` precedent); no I/O timing
/// inside the runner — the spacing rides the injected scheduler.
pub fn execute_recovery(
    plan: &RecoveryPlan,
    run_step: &mut impl FnMut(RecoveryStep) -> Result<(), String>,
    scheduler: &mut impl FnMut(Duration),
) -> RecoveryReport {
    let mut records: Vec<StepRecord> = Vec::with_capacity(plan.steps.len());

    for (index, &step) in plan.steps.iter().enumerate() {
        let mut attempts_used = 0usize;
        // Definite-assignment discipline: the field is written in the
        // Err arm before any read (the exhaustion path moves it).
        let mut last_error: Option<String>;
        loop {
            attempts_used += 1;
            match run_step(step) {
                Ok(()) => {
                    records.push(StepRecord {
                        step,
                        outcome: PhaseOutcome::Ok,
                        error: None,
                        attempts_used,
                    });
                    break;
                }
                Err(reason) => {
                    last_error = Some(reason);
                    if attempts_used >= plan.attempts {
                        records.push(StepRecord {
                            step,
                            outcome: PhaseOutcome::Failed,
                            error: last_error,
                            attempts_used,
                        });
                        // Fail-closed: the plan stops; the remaining
                        // steps record the never-reached default.
                        for &rest in &plan.steps[index + 1..] {
                            records.push(StepRecord {
                                step: rest,
                                outcome: PhaseOutcome::Skipped,
                                error: None,
                                attempts_used: 0,
                            });
                        }
                        return RecoveryReport { steps: records };
                    }
                    scheduler(plan.delay);
                }
            }
        }
    }

    RecoveryReport { steps: records }
}

// ---------------------------------------------------------------------------
// the retention surfaces (п.3 — честная форма)
// ---------------------------------------------------------------------------

/// A session-policy surface a network event does NOT touch (the §8
/// retention analysis — the module docs «Retention» carry the per-
/// surface evidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionSurface {
    /// The Fake-IP mappings (policy data — §8 forbids their removal).
    FakeIpMappings,
    /// The DNS answer cache (policy data; re-resolution after the
    /// event is the resolver's own discipline, not a clearing step).
    DnsAnswerCache,
    /// The pipeline's cached TCP proxy sessions (passive data; stale
    /// legs die via the EOF/sweep eviction — never the event).
    TcpProxySessions,
    /// The pipeline's cached DIRECT TCP sessions (11-3a — same
    /// discipline).
    TcpDirectSessions,
    /// The pipeline's cached UDP proxy paths (the EOF eviction rides
    /// the existing path discipline).
    UdpProxySessions,
    /// The pipeline's cached DIRECT UDP paths (11-3a — same
    /// discipline).
    UdpDirectSessions,
    /// The ZAPRET capture plane (host-independent capture state).
    ZapretCapturePlane,
}

/// The surfaces a network event preserves — the pinned list (the
/// recovery vocabulary carries NO eviction/clearing step; the eviction
/// discipline stays with the existing surfaces — `evict_tcp_sessions`,
/// the UDP EOF eviction). Active REMOTE legs are NOT in the list (the
/// module docs «Retention» — their owners are the dialer/session
/// layer; the re-dial rides the runtime cycle, этап 12).
#[must_use]
pub fn preserved_session_surfaces() -> &'static [SessionSurface] {
    &[
        SessionSurface::FakeIpMappings,
        SessionSurface::DnsAnswerCache,
        SessionSurface::TcpProxySessions,
        SessionSurface::TcpDirectSessions,
        SessionSurface::UdpProxySessions,
        SessionSurface::UdpDirectSessions,
        SessionSurface::ZapretCapturePlane,
    ]
}

// ---------------------------------------------------------------------------
// the persistent Kill Switch startup frame (STATUS:3746 / риск #3)
// ---------------------------------------------------------------------------

/// One startup step of the Kill Switch phase (pure data — the STATUS
/// 3746 «перезапуск-переприменение» shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitchStartupStep {
    /// Open the WFP engine session (`persistent: true` — the non-
    /// dynamic session model of the `persistent` mode; `false` — the
    /// dynamic session of off/proxy-only/strict).
    OpenWfpSession {
        /// The session model (the plan's `persistent` flag rides).
        persistent: bool,
    },
    /// Clean the orphaned filters/sublayers of previous runs (the
    /// display-name-scoped enumeration — ОБЯЗАТЕЛЬНО до применения:
    /// сиротские permits со старым AppId могли бы ослабить инвариант).
    CleanupOrphanFilters,
    /// Apply the Kill Switch WFP plan (the fresh GUIDs —
    /// `apply_wfp_plan` дисциплина).
    ApplyKillSwitchPlan,
}

/// Compose the startup sequence for the mode (pure data,
/// deterministic): `persistent` rides open(persistent) → cleanup →
/// apply (CONFIGURATION §kill-switch: «сиротские блокировки
/// митигируются применением/очисткой на старте»); the other modes
/// ride open(dynamic) → apply (the cleanup step exists ONLY for
/// persistent — orphaned objects cannot accumulate in a dynamic
/// session: the engine reclaims them on drop).
#[must_use]
pub fn killswitch_startup_sequence(mode: KillSwitchMode) -> Vec<KillSwitchStartupStep> {
    let persistent = mode == KillSwitchMode::Persistent;
    let mut steps = vec![KillSwitchStartupStep::OpenWfpSession { persistent }];
    if persistent {
        steps.push(KillSwitchStartupStep::CleanupOrphanFilters);
    }
    steps.push(KillSwitchStartupStep::ApplyKillSwitchPlan);
    steps
}

/// The startup operations seam (D-54): прод-драйвер живёт в
/// `crate::killswitch_startup` (срез 12-4) — `cleanup_orphan_filters`
/// маппится на поверхность перечисления `aeris-wfp` (курсорный drain,
/// живой гейт `AERIS_WFP_LIVE`); скоуп сканирования — display-name
/// неймспейс `aeris_tun::killswitch` (модуль-док «Persistent …
/// Граница»).
pub trait WfpStartupOps {
    /// Open the WFP engine session with the model flag.
    fn open_wfp_session(&mut self, persistent: bool) -> Result<(), String>;
    /// Clean the orphaned filters/sublayers of previous runs under the
    /// session's display name; `Ok(count)` — the removed objects.
    fn cleanup_orphan_filters(&mut self) -> Result<usize, String>;
    /// Apply the Kill Switch WFP plan (the caller owns the plan — the
    /// seam carries the phase, не данные).
    fn apply_kill_switch_plan(&mut self) -> Result<(), String>;
}

/// Execute the startup sequence through the injected ops with the
/// house bounded retry grammar (the cleanup step — единственная
/// гонка класса «ОС ещё не отпустила объекты предыдущего процесса»).
///
/// Failure discipline (fail-closed):
/// - open/apply failure → typed refusal (the boundary reason rides);
/// - cleanup failure/exhaustion → [`RecoveryError::OrphanCleanup`] —
///   the plan is NEVER applied over uncleaned orphans (сиротские
///   permits со старым AppId — класс ослабления инварианта, AGENTS
///   §2); на текущем хосте до живьём-среза перечисления в `aeris-wfp`
///   `persistent` честно отказывает (модуль-док «Persistent …
///   Граница»).
pub fn execute_killswitch_startup<O>(
    mode: KillSwitchMode,
    ops: &mut O,
    scheduler: &mut impl FnMut(Duration),
) -> Result<(), RecoveryError>
where
    O: WfpStartupOps + ?Sized,
{
    for step in killswitch_startup_sequence(mode) {
        match step {
            KillSwitchStartupStep::OpenWfpSession { persistent } => ops
                .open_wfp_session(persistent)
                .map_err(|reason| RecoveryError::StartupOpen { reason })?,
            KillSwitchStartupStep::CleanupOrphanFilters => {
                let mut attempts_used = 0usize;
                // Definite-assignment discipline (как в execute_recovery).
                let mut last_error: String;
                loop {
                    attempts_used += 1;
                    match ops.cleanup_orphan_filters() {
                        Ok(_count) => break,
                        Err(reason) => {
                            last_error = reason;
                            if attempts_used >= RECOVERY_MAX_ATTEMPTS {
                                return Err(RecoveryError::OrphanCleanup {
                                    attempts: attempts_used,
                                    reason: last_error,
                                });
                            }
                            scheduler(RECOVERY_RETRY_DELAY);
                        }
                    }
                }
            }
            KillSwitchStartupStep::ApplyKillSwitchPlan => ops
                .apply_kill_switch_plan()
                .map_err(|reason| RecoveryError::PlanApply { reason })?,
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// the production subscription skeleton (D-26 выбор — Windows)
// ---------------------------------------------------------------------------

/// The static mechanism identifier of the interface-change class (the
/// D-26 selection evidence — см. модуль-док «Subscription
/// mechanism»).
#[cfg(windows)]
pub const INTERFACE_EVENT_MECHANISM: &str = "iphlpapi NotifyIpInterfaceChange";

/// The static mechanism identifier of the power class (12-8b —
/// РЕАЛИЗОВАН: `powrprof PowerRegisterSuspendResumeNotification` —
/// колбэк-регистрация БЕЗ HWND-окна, паритет референса mihomo
/// `component\power\event_windows.go:53-67`; прежняя посылка
/// «WM_POWERBROADCAST / message-окно» ОПРОВЕРГНУТА разведкой 12-8 —
/// SERVICE-BOUNDARY-решение 12-8).
#[cfg(windows)]
pub const POWER_EVENT_MECHANISM: &str = "powrprof PowerRegisterSuspendResumeNotification";

/// The bounded bridge capacity of the interface-change source (12-8a —
/// the house bounded-queue rule: the events are cheap class markers,
/// the runtime re-probes on EVERY drain — a full queue drops honestly
/// + the counter reports it).
#[cfg(windows)]
pub const RECOVERY_EVENT_QUEUE_CAPACITY: usize = 64;

/// The production interface-change source (12-8a — D-26: `iphlpapi
/// NotifyIpInterfaceChange` — закреплённая граничная crate,
/// документированный механизм, без COM-инфраструктуры).
///
/// Форма: [`InterfaceChangeNotifier`] (граница — регистрация +
/// RAII-отписка + мост «колбэк → ограниченная очередь» со счётчиком
/// переполнений) + [`NetworkEventSource`] — pull-based дрен в sink
/// (дисциплина «источник НЕ владеет очередью»: мост-буфер живёт
/// внутри реализации границы, дрен — за вызывающей стороной).
///
/// Класс «питание» ([`POWER_EVENT_MECHANISM`]) — 12-8b (механизм
/// референса — `PowerRegisterSuspendResumeNotification`, powrprof.dll;
/// структуры-заглушки здесь НЕТ: событие `Resumed` придёт из
/// прод-источника 12-8b в общий словарь [`NetworkEvent`]).
///
/// Рантайм-проводка (кто поллит источник + исполнение [`RecoveryPlan`]
/// над продакшн-поверхностями) — 12-8c (территория привязки
/// пайплайна в воркере; шаги плана требуют ре-пробы хоста/ребинда
/// резолвера/интерфейсного плана/Kill-Switch-поверхности).
#[cfg(windows)]
pub struct NotifyIpInterfaceChangeSource {
    notifier: InterfaceChangeNotifier,
}

#[cfg(windows)]
impl NotifyIpInterfaceChangeSource {
    /// Subscribe to the interface-change notifications: the boundary
    /// registration ([`RECOVERY_EVENT_QUEUE_CAPACITY`] bounded bridge).
    ///
    /// An OS refusal maps onto [`RecoveryError::EventSourceUnavailable`]
    /// (the static mechanism identifier — value-free diagnostics).
    pub fn subscribe() -> Result<Self, RecoveryError> {
        InterfaceChangeNotifier::new(RECOVERY_EVENT_QUEUE_CAPACITY)
            .map_err(|_| RecoveryError::EventSourceUnavailable {
                mechanism: INTERFACE_EVENT_MECHANISM,
            })
            .map(|notifier| Self { notifier })
    }

    /// The honest overflow counter (events dropped on a full bridge
    /// queue — diagnostics; never silent).
    #[must_use]
    pub fn overflowed_events(&self) -> usize {
        self.notifier.overflowed_events()
    }
}

#[cfg(windows)]
impl NetworkEventSource for NotifyIpInterfaceChangeSource {
    fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent)) {
        // Pull-based drain until the bridge queue reports empty (the
        // sink form keeps it allocation-free — the trait discipline).
        while self.notifier.try_recv().is_ok() {
            sink(NetworkEvent::InterfaceChange);
        }
    }
}

/// The vocabulary mapping of the power classes (12-8b — ЧИСТАЯ,
/// тестируется без ОС): `ResumeSuspend`/`ResumeAutomatic` →
/// [`NetworkEvent::Resumed`]; `Suspending` → БЕЗ события (словарь
/// `NetworkEvent`: suspension не требует действия — процесс
/// заморожен; это ЗАДОКУМЕНТИРОВАННОЕ решение словаря, а НЕ скрытый
/// сброс — граница честно докладирует класс, [`SuspendResumeNotifier`]
/// ведёт счётчик переполнений).
fn power_event_to_network(event: PowerEvent) -> Option<NetworkEvent> {
    match event {
        PowerEvent::ResumeSuspend | PowerEvent::ResumeAutomatic => Some(NetworkEvent::Resumed),
        PowerEvent::Suspending => None,
    }
}

/// The production power source (12-8b — SERVICE-BOUNDARY-решение 12-8:
/// колбэк-регистрация БЕЗ HWND-окна; граница `aeris-powrprof`).
///
/// Форма: [`SuspendResumeNotifier`] (граница — регистрация
/// `PowerRegisterSuspendResumeNotification` + RAII-отписка + мост
/// «колбэк → ограниченная очередь» со счётчиком переполнений) +
/// [`NetworkEventSource`] — pull-based дрен в sink (дисциплина
/// 12-8a); маппинг классов в словарь — [`power_event_to_network`].
///
/// Рантайм-проводка (кто поллит источник + исполнение [`RecoveryPlan`]
/// над продакшн-поверхностями) — 12-8c (территория привязки
/// пайплайна в воркере).
#[cfg(windows)]
pub struct PowerEventSource {
    notifier: SuspendResumeNotifier,
}

#[cfg(windows)]
impl PowerEventSource {
    /// Subscribe to the power suspend/resume notifications: the
    /// boundary registration ([`RECOVERY_EVENT_QUEUE_CAPACITY`]
    /// bounded bridge).
    ///
    /// An OS refusal maps onto [`RecoveryError::EventSourceUnavailable`]
    /// (the static mechanism identifier — value-free diagnostics).
    pub fn subscribe() -> Result<Self, RecoveryError> {
        SuspendResumeNotifier::new(RECOVERY_EVENT_QUEUE_CAPACITY)
            .map_err(|_| RecoveryError::EventSourceUnavailable {
                mechanism: POWER_EVENT_MECHANISM,
            })
            .map(|notifier| Self { notifier })
    }

    /// The honest overflow counter (events dropped on a full bridge
    /// queue — diagnostics; never silent).
    #[must_use]
    pub fn overflowed_events(&self) -> usize {
        self.notifier.overflowed_events()
    }
}

#[cfg(windows)]
impl NetworkEventSource for PowerEventSource {
    fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent)) {
        // Pull-based drain until the bridge queue reports empty; the
        // vocabulary mapping decides what rides the sink (suspension —
        // без события, словарь).
        while let Ok(event) = self.notifier.try_recv() {
            if let Some(network_event) = power_event_to_network(event) {
                sink(network_event);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// module tests (юнит, D-54 — без ОС)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_root::{CoreRoot, DnsModule, ModuleState, SkeletonDnsModule};
    use aeris_dns::{BootstrapResolver, DnsCache, RawDnsConfig};
    use aeris_tun::WfpPlan;
    use std::sync::{Arc, Mutex};

    /// The recording fake source (тест 1 — фейковый записывающий
    /// источник): scripted events drained through the trait seam.
    struct RecordingSource {
        scripted: Vec<NetworkEvent>,
        seen: Mutex<Vec<NetworkEvent>>,
    }

    impl RecordingSource {
        fn new(scripted: Vec<NetworkEvent>) -> Self {
            Self {
                scripted,
                seen: Mutex::new(Vec::new()),
            }
        }

        fn seen(&self) -> Vec<NetworkEvent> {
            self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
    }

    impl NetworkEventSource for RecordingSource {
        fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent)) {
            for event in &self.scripted {
                sink(*event);
                self.seen
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(*event);
            }
        }
    }

    /// The no-op scheduler (the compose_session discipline: тесты —
    /// записывающий no-op, прод — thread sleep). The closure owns the
    /// log clone (`'static` — no borrow escapes).
    fn delays() -> (Arc<Mutex<Vec<Duration>>>, impl FnMut(Duration)) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = log.clone();
        (log, move |d: Duration| {
            sink.lock().unwrap_or_else(|p| p.into_inner()).push(d);
        })
    }

    fn input(event: NetworkEvent, mode: KillSwitchMode) -> RecoveryInput<'static> {
        RecoveryInput {
            event,
            device_name: "TEST-ADAPTER",
            kill_switch: mode,
        }
    }

    // ===== (1) источник событий → план восстановления =====

    #[test]
    fn fake_source_drives_the_recovery_plan() {
        let mut source =
            RecordingSource::new(vec![NetworkEvent::InterfaceChange, NetworkEvent::Resumed]);
        let mut events = Vec::new();
        source.poll_events(&mut |event| events.push(event));
        assert_eq!(
            events,
            vec![NetworkEvent::InterfaceChange, NetworkEvent::Resumed]
        );
        assert_eq!(source.seen(), events, "the recording fake saw both");

        // Каждое событие композитирует план: пробы → резолвер →
        // интерфейс-план (+ Kill Switch при режime != off).
        for event in events {
            let plan = plan_recovery(&input(event, KillSwitchMode::Strict));
            assert_eq!(
                plan.steps,
                vec![
                    RecoveryStep::ReprobeHostProbes,
                    RecoveryStep::RebindResolver,
                    RecoveryStep::ReapplyInterfacePlan,
                    RecoveryStep::ReapplyKillSwitch,
                ],
                "the plan shape for `{}`",
                event.label()
            );
            // Бюджет повторов — домашняя грамматика (FACT D6-6).
            assert_eq!(plan.attempts, RECOVERY_MAX_ATTEMPTS);
            assert_eq!(plan.delay, RECOVERY_RETRY_DELAY);
        }
    }

    #[test]
    fn the_off_mode_skips_the_killswitch_phase() {
        // The pairing discipline: `off` — фазы WFP нет.
        let plan = plan_recovery(&input(NetworkEvent::InterfaceChange, KillSwitchMode::Off));
        assert!(!plan.steps.contains(&RecoveryStep::ReapplyKillSwitch));
        // Every riding mode carries the phase.
        for mode in [
            KillSwitchMode::ProxyOnly,
            KillSwitchMode::Strict,
            KillSwitchMode::Persistent,
        ] {
            let plan = plan_recovery(&input(NetworkEvent::Resumed, mode));
            assert!(
                plan.steps.contains(&RecoveryStep::ReapplyKillSwitch),
                "the `{}` mode rides the WFP phase",
                mode.as_str()
            );
        }
    }

    // ===== (2) ограниченные повторы → честный отказ =====

    #[test]
    fn exhausted_retries_fail_honestly_and_stop_the_plan() {
        let plan = plan_recovery(&input(NetworkEvent::InterfaceChange, KillSwitchMode::Off));
        let mut calls = 0usize;
        let (log, mut scheduler) = delays();
        let mut runner = |step: RecoveryStep| {
            calls += 1;
            // Падает только первый шаг — исчерпание видно на нём.
            if step == RecoveryStep::ReprobeHostProbes {
                Err("the boundary diagnostic".to_string())
            } else {
                Ok(())
            }
        };
        let report = execute_recovery(&plan, &mut runner, &mut scheduler);

        assert!(!report.succeeded());
        let first = &report.steps[0];
        assert_eq!(first.step, RecoveryStep::ReprobeHostProbes);
        assert_eq!(first.outcome, PhaseOutcome::Failed);
        assert_eq!(first.attempts_used, RECOVERY_MAX_ATTEMPTS);
        assert_eq!(
            first.error.as_deref(),
            Some("the boundary diagnostic"),
            "the last boundary reason is preserved (TESTING:44 «сохранение причины»)"
        );
        // Ровно бюджет попыток, ни одной лишней (никаких скрытых
        // повторов/fallback-дозвонов).
        assert_eq!(calls, RECOVERY_MAX_ATTEMPTS);
        // Интервалы — между попытками (attempts - 1 вызовов).
        assert_eq!(log.lock().unwrap().len(), RECOVERY_MAX_ATTEMPTS - 1);
        // Fail-closed: последующие шаги НЕ исполнялись.
        assert_eq!(report.steps[1].outcome, PhaseOutcome::Skipped);
        assert_eq!(report.steps[1].attempts_used, 0);
        assert_eq!(report.steps.len(), plan.steps.len());
    }

    #[test]
    fn a_transient_failure_within_the_budget_recovers() {
        let plan = plan_recovery(&input(NetworkEvent::Resumed, KillSwitchMode::ProxyOnly));
        let mut attempts = 0usize;
        let (log, mut scheduler) = delays();
        let mut runner = |step: RecoveryStep| {
            if step == RecoveryStep::RebindResolver {
                attempts += 1;
                if attempts < 3 {
                    return Err("a transient host condition".to_string());
                }
            }
            Ok(())
        };
        let report = execute_recovery(&plan, &mut runner, &mut scheduler);
        assert!(report.succeeded(), "the budget covers transient failures");
        assert_eq!(attempts, 3);
        assert_eq!(log.lock().unwrap().len(), 2, "spacing between attempts");
    }

    // ===== (3) отсутствие скрытых fallback (пины) =====

    #[test]
    fn no_hidden_fallback_in_the_vocabulary() {
        // Compile-пин: словарь шагов ИСЧЕРПЫВАЕТСЯ — добавление
        // fallback-класса потребовало бы явной ветви (никаких
        // «тихих» шагов: системный/публичный резолвер — вне лексики).
        let exhaustive = |step: RecoveryStep| match step {
            RecoveryStep::ReprobeHostProbes => "reprobe",
            RecoveryStep::RebindResolver => "rebind",
            RecoveryStep::ReapplyInterfacePlan => "iface",
            RecoveryStep::ReapplyKillSwitch => "wfp",
        };
        for step in [
            RecoveryStep::ReprobeHostProbes,
            RecoveryStep::RebindResolver,
            RecoveryStep::ReapplyInterfacePlan,
            RecoveryStep::ReapplyKillSwitch,
        ] {
            assert!(!exhaustive(step).is_empty());
        }
        // Пин исчерпания: отказ НЕ порождает дополнительных шагов/
        // вызовов (исчерпание → отказ, политика не ослабляется).
        let plan = plan_recovery(&input(
            NetworkEvent::InterfaceChange,
            KillSwitchMode::Strict,
        ));
        let mut seen_steps: Vec<RecoveryStep> = Vec::new();
        let (_log, mut scheduler) = delays();
        let mut runner = |step: RecoveryStep| {
            seen_steps.push(step);
            Err("a persistent failure".to_string())
        };
        let report = execute_recovery(&plan, &mut runner, &mut scheduler);
        assert!(!report.succeeded());
        // Только ПЕРВЫЙ шаг исполнялся (× бюджет) — дальше план
        // остановлен; никогда публичный/системный обход.
        assert!(
            seen_steps
                .iter()
                .all(|s| *s == RecoveryStep::ReprobeHostProbes)
        );
        assert_eq!(seen_steps.len(), RECOVERY_MAX_ATTEMPTS);
    }

    // ===== (4) сохранение соединений: пины поверхностей =====

    #[test]
    fn retained_surfaces_are_pinned() {
        // Пин списка: вытеснение/очистка — вне лексики восстановления;
        // вытеснение ride существующие поверхности (эти пайн-тесты
        // пайплайна целы: evict_tcp_sessions, UDP EOF eviction).
        assert_eq!(
            preserved_session_surfaces(),
            &[
                SessionSurface::FakeIpMappings,
                SessionSurface::DnsAnswerCache,
                SessionSurface::TcpProxySessions,
                SessionSurface::TcpDirectSessions,
                SessionSurface::UdpProxySessions,
                SessionSurface::UdpDirectSessions,
                SessionSurface::ZapretCapturePlane,
            ]
        );
    }

    #[test]
    fn the_plan_carries_no_cache_clearing_step() {
        // §8: «не удаляя активные соответствия Fake-IP» — в плане нет
        // шага очистки (лексика исчерпывается четырьмя шагами —
        // compile-пин выше; здесь — поведенческий пин на любом режиме).
        for mode in [
            KillSwitchMode::Off,
            KillSwitchMode::ProxyOnly,
            KillSwitchMode::Strict,
            KillSwitchMode::Persistent,
        ] {
            for event in [NetworkEvent::InterfaceChange, NetworkEvent::Resumed] {
                let plan = plan_recovery(&input(event, mode));
                let names: Vec<&str> = plan.steps.iter().map(|s| s.name()).collect();
                assert!(
                    !names
                        .iter()
                        .any(|n| n.contains("clear") || n.contains("evict")),
                    "no clearing/eviction vocabulary in the plan"
                );
            }
        }
    }

    // ===== (5) persistent-переприменение: форма старта-очистки =====

    #[test]
    fn persistent_startup_sequence_shape() {
        assert_eq!(
            killswitch_startup_sequence(KillSwitchMode::Persistent),
            vec![
                KillSwitchStartupStep::OpenWfpSession { persistent: true },
                KillSwitchStartupStep::CleanupOrphanFilters,
                KillSwitchStartupStep::ApplyKillSwitchPlan,
            ]
        );
        // Не-persistent режимы: динамическая сессия, очистки нет
        // (движок возвращает объекты при drop).
        for mode in [
            KillSwitchMode::Off,
            KillSwitchMode::ProxyOnly,
            KillSwitchMode::Strict,
        ] {
            assert_eq!(
                killswitch_startup_sequence(mode),
                vec![
                    KillSwitchStartupStep::OpenWfpSession { persistent: false },
                    KillSwitchStartupStep::ApplyKillSwitchPlan,
                ],
                "the `{}` shape",
                mode.as_str()
            );
        }
    }

    /// The recording startup ops fake (D-54).
    struct StartupOps {
        calls: Mutex<Vec<String>>,
        cleanup_outcome: Result<usize, String>,
    }

    impl StartupOps {
        fn ok() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                cleanup_outcome: Ok(1),
            }
        }

        fn refusing_cleanup() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                cleanup_outcome: Err("the orphan enumeration surface is absent".to_string()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
    }

    impl WfpStartupOps for StartupOps {
        fn open_wfp_session(&mut self, persistent: bool) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(format!("open({persistent})"));
            Ok(())
        }
        fn cleanup_orphan_filters(&mut self) -> Result<usize, String> {
            self.calls
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push("cleanup".to_string());
            self.cleanup_outcome.clone()
        }
        fn apply_kill_switch_plan(&mut self) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push("apply".to_string());
            Ok(())
        }
    }

    #[test]
    fn persistent_startup_applies_only_after_a_clean_cleanup() {
        let mut ops = StartupOps::ok();
        let (_log, mut scheduler) = delays();
        execute_killswitch_startup(KillSwitchMode::Persistent, &mut ops, &mut scheduler)
            .expect("the clean cleanup carries the apply");
        assert_eq!(ops.calls(), vec!["open(true)", "cleanup", "apply"]);
    }

    #[test]
    fn persistent_startup_refuses_over_uncleaned_orphans() {
        // Граница: поверхность перечисления сирот отсутствует →
        // отказ; план НИКОГДА не применяется поверх сирот.
        let mut ops = StartupOps::refusing_cleanup();
        let (_log, mut scheduler) = delays();
        let err = execute_killswitch_startup(KillSwitchMode::Persistent, &mut ops, &mut scheduler)
            .expect_err("the unavailable cleanup refuses");
        assert!(
            matches!(err, RecoveryError::OrphanCleanup { attempts, .. } if attempts == RECOVERY_MAX_ATTEMPTS),
            "the cleanup spent the full budget: {err}"
        );
        // Бюджет попыток очищения израсходован; применения поверх
        // сирот НЕ было.
        assert_eq!(
            ops.calls().iter().filter(|c| *c == "cleanup").count(),
            RECOVERY_MAX_ATTEMPTS
        );
        assert!(
            !ops.calls().contains(&"apply".to_string()),
            "NO apply over orphans"
        );
        assert_eq!(ops.calls().first().map(String::as_str), Some("open(true)"));
    }

    #[test]
    fn non_persistent_modes_never_touch_the_cleanup() {
        let mut ops = StartupOps::refusing_cleanup();
        let (_log, mut scheduler) = delays();
        execute_killswitch_startup(KillSwitchMode::Strict, &mut ops, &mut scheduler)
            .expect("strict rides the dynamic session without cleanup");
        assert_eq!(ops.calls(), vec!["open(false)", "apply"]);
    }

    // ===== (6) диагностика без значений ввода =====

    #[test]
    fn diagnostics_carry_no_input_values() {
        // Имя устройства — вход пробы; в DIAGNOSTICAH быть не должно.
        let secret = "TOPSECRET-ADAPTER-9x3";
        let plan = plan_recovery(&RecoveryInput {
            event: NetworkEvent::InterfaceChange,
            device_name: secret,
            kill_switch: KillSwitchMode::Persistent,
        });
        // План — данные политики: имя туда не попадает.
        let rendered = format!("{plan:?}");
        assert!(!rendered.contains(secret));

        // Ошибки — типизированные, без значений.
        let err = RecoveryError::EventSourceUnavailable {
            mechanism: INTERFACE_EVENT_MECHANISM_TEST,
        };
        let text = err.to_string();
        assert!(!text.contains(secret));
        assert!(text.contains("unavailable"));

        let exhausted = RecoveryError::StepExhausted {
            step: RecoveryStep::RebindResolver,
            attempts: RECOVERY_MAX_ATTEMPTS,
        };
        let text = exhausted.to_string();
        assert!(!text.contains(secret));
        assert!(text.contains("rebind-resolver"));
    }

    /// The test-local mirror of the Windows mechanism constant (the
    /// constant itself gates on Windows; the diagnostics discipline is
    /// platform-neutral).
    #[cfg(not(windows))]
    const INTERFACE_EVENT_MECHANISM_TEST: &str = "iphlpapi NotifyIpInterfaceChange";
    #[cfg(windows)]
    const INTERFACE_EVENT_MECHANISM_TEST: &str = super::INTERFACE_EVENT_MECHANISM;

    // ===== (7) детерминизм =====

    #[test]
    fn the_composition_is_deterministic() {
        // Одинаковые входы → одинаковые планы (два независимых
        // композита + смена порядка обхода не влияет).
        let a = plan_recovery(&input(NetworkEvent::Resumed, KillSwitchMode::Strict));
        let b = plan_recovery(&input(NetworkEvent::Resumed, KillSwitchMode::Strict));
        assert_eq!(a, b);

        // Одинаковый исполнитель → одинаковые отчёты.
        let plan = plan_recovery(&input(NetworkEvent::InterfaceChange, KillSwitchMode::Off));
        let run = || {
            let (log, mut scheduler) = delays();
            let mut runner = |step: RecoveryStep| {
                if step == RecoveryStep::ReapplyInterfacePlan {
                    return Err("a boundary failure".to_string());
                }
                Ok(())
            };
            let report = execute_recovery(&plan, &mut runner, &mut scheduler);
            (
                report,
                log.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            )
        };
        let (report_a, delays_a) = run();
        let (report_b, delays_b) = run();
        assert_eq!(report_a, report_b);
        assert_eq!(delays_a, delays_b);
    }

    // ===== (8) регресс-пины 11-1b / 11-2b / 11-1c целы =====

    #[test]
    fn regression_the_core_root_dns_cycle_is_intact() {
        // 11-1b: корень + скелетный DNS-модуль — цикл жив.
        let mut root = CoreRoot::new(None, None, Some(Box::new(SkeletonDnsModule::new())));
        root.dns_start().expect("the skeleton starts");
        assert_eq!(root.states().dns, Some(ModuleState::Running));
        root.dns_stop().expect("the skeleton stops");
        assert_eq!(root.states().dns, Some(ModuleState::Stopped));
    }

    #[test]
    fn regression_the_dns_factory_is_intact() {
        // 11-2b: фабрика + продовый хендл — сборка из дефолтного
        // зеркала жива (те же фейковые инъекции, что и в дом-тестах
        // dns_runtime — сеть не трогается).
        let injections = crate::dns_runtime::ResolverInjections {
            bootstrap: BootstrapResolver::new(Vec::new()),
            tls: Arc::new(|| {
                Err::<Arc<rustls::ClientConfig>, String>(
                    "the fake TLS provider is never used here".to_string(),
                )
            }),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        };
        let resolver = crate::dns_runtime::build_resolver(&RawDnsConfig::default(), injections)
            .expect("the default mirror builds");
        let mut module = crate::dns_runtime::OrchestratedDnsModule::new(resolver);
        module.start().expect("the handle starts");
        module.stop().expect("the handle stops");
    }

    #[test]
    fn regression_the_vpn_derivation_is_intact() {
        // 11-1c: чистый вывод TUN-плана — жив (минимальный документ).
        use aeris_config::ConfigDocument;
        let document = ConfigDocument::parse(
            "mode: rule\n\ntun:\n  enable: true\n  stack: rips\n".to_string(),
        )
        .expect("the fixture document parses");
        let plan = crate::vpn_session_builder::derive_tun_plan(&document, false)
            .expect("the derivation rides");
        assert_eq!(plan.kill_switch, KillSwitchMode::ProxyOnly);
        // WFP-план persistent-режима строится как чистые данные
        // (поверхность, на которой стоит startup-каркас).
        let wfp = WfpPlan::build(&aeris_tun::WfpPlanInput {
            mode: KillSwitchMode::Persistent,
            tun_if_index: 11,
            has_v6: false,
            transport_app_id: &[0xA5; 8],
            excluded_app_ids: &[],
            strict_wfp: false,
        });
        assert!(wfp.persistent);
    }
}
// ---------------------------------------------------------------------------
// 12-8a: the production source tests (Windows-gated — живая структурная
// регистрация; синтетика моста — юниты границы `aeris-iphlpapi`)
// ---------------------------------------------------------------------------

#[cfg(all(test, windows))]
mod windows_source_tests {
    use super::*;

    #[test]
    fn subscribe_registers_the_production_source() {
        // Live structural registration on the dev host (no admin
        // rights needed — the read-only notification class): the
        // source composes over the boundary notifier; the drain
        // starts honest-empty; `Drop` cancels the registration.
        let mut source = NotifyIpInterfaceChangeSource::subscribe()
            .expect("the registration succeeds on the dev host");
        assert_eq!(source.overflowed_events(), 0);
        let mut events = Vec::new();
        source.poll_events(&mut |event| events.push(event));
        assert!(events.is_empty(), "the queue starts empty");
    }

    #[test]
    fn the_production_source_drains_through_the_trait_seam() {
        // The trait-seam grammar (D-54): `poll_events` drains the
        // bridge queue into the sink (allocation-free sink form) —
        // honest-empty on a fresh subscription; the refusal shape
        // (`EventSourceUnavailable`) stays UNCHANGED from the
        // skeleton (11-5): a real OS failure maps onto the same
        // variant (the refusal path lives at the boundary tests —
        // the dev-host registration succeeds).
        let mut source =
            NotifyIpInterfaceChangeSource::subscribe().expect("the dev-host registration succeeds");
        let mut count = 0usize;
        source.poll_events(&mut |_| count += 1);
        assert_eq!(count, 0);
    }

    #[test]
    fn the_power_source_registers_and_drains() {
        // Live structural registration on the dev host (12-8b — the
        // notification class requires NO admin rights): the source
        // composes over the powrprof boundary notifier; the drain
        // starts honest-empty; `Drop` cancels the registration.
        let mut source = PowerEventSource::subscribe().expect("the registration succeeds");
        assert_eq!(source.overflowed_events(), 0);
        let mut events = Vec::new();
        source.poll_events(&mut |event| events.push(event));
        assert!(events.is_empty(), "the queue starts empty");
    }
}

// ---------------------------------------------------------------------------
// 12-8b: the vocabulary mapping (ЧИСТАЯ — тестируется на ЛЮБОМ таргете)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod power_mapping_tests {
    use super::*;

    #[test]
    fn resume_classes_map_to_the_resumed_event() {
        // Паритет словаря: оба класса возобновления → `Resumed`.
        assert_eq!(
            power_event_to_network(PowerEvent::ResumeSuspend),
            Some(NetworkEvent::Resumed)
        );
        assert_eq!(
            power_event_to_network(PowerEvent::ResumeAutomatic),
            Some(NetworkEvent::Resumed)
        );
    }

    #[test]
    fn suspension_maps_to_no_event_per_the_vocabulary() {
        // Словарь `NetworkEvent`: suspension НЕ требует действия —
        // процесс заморожен (задокументированное решение словаря,
        // НЕ скрытый сброс: граница честно докладирует класс).
        assert_eq!(power_event_to_network(PowerEvent::Suspending), None);
    }
}
