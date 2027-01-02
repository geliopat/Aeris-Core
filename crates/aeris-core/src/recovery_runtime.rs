//! Этап 12 (стадия 4, срез 12-15) — `recovery_runtime`: рантайм-
//! проводка восстановления 12-8c («без проводки события некуда
//! исполнять» — журнал 11-5 закрывается этим срезом).
//!
//! # Shape (PROJECT-план 12-15 — журнал этапа)
//!
//! 1. **владелец источников** ([`RecoveryRuntime`]): подписки 12-8a/
//!    12-8b (`NotifyIpInterfaceChangeSource` + `PowerEventSource` —
//!    реальные Windows-FFI механизмы, регистрация без админ-прав);
//!    прод-сборка — [`build_recovery_runtime`] (отказ ЛЮБОГО
//!    источника — честный `Err`; вызывающая сторона решает скап —
//!    прецедент отказа DPI-движка `tun_direction`);
//! 2. **луп поллинга** ([`RecoveryRuntime::on_tick`]): тик-грид
//!    `tun_runtime` зовёт фазу каждый тик; поллинг — pull-дрен
//!    (контракт [`NetworkEventSource`]: источник очереди НЕ
//!    держит); КОАЛЕСИНГ (последнее событие — победитель, прецедент
//!    пинга 12-9b: форма восстановления обоих событий одинакова —
//!    [`NetworkEvent`] :248-251);
//! 3. **исполнение** ([`execute_recovery`] — грамматика 11-5 НЕ
//!    тронута): план composing — [`plan_recovery`]; шаги исполняет
//!    инъектированный [`RecoveryStepRunner`] (D-54 шов: прод —
//!    [`LiveRecoveryRunner`], тесты — рекордер); планировщик —
//!    инъекция (прод: sleep потока — дом-дисциплина compose_session;
//!    тесты: рекордер/ноль).
//!
//! # Граница ReapplyKillSwitch (одобрена владельцем 30.12)
//!
//! Ин-луп переприменение WFP структурно невозможно (DrainGuard
//! держит `&mut WfpRuntimeSession` на всё время лупа — дисциплина
//! C.7d4c) И НЕ НУЖНО по построению (фильтры зависят от СТАБИЛЬНОГО
//! TUN-индекса собственного адаптера + AppId-пермитов; физическая
//! смена сети/резюме их не инвалидирует; persistent-переприменение
//! — P3-E, STATUS:3746). МЕХАНИЗМ: рантайм-композиция плана
//! ИСКЛЮЧАЕТ шаг `ReapplyKillSwitch` ЯВНО (`steps.retain` +
//! счётчик [`RecoveryCounters::kill_switch_deferred`]) — отсрочка
//! ВИДИМА (счётчик + этот докс), НЕ замаскирована ложным `Ok`
//! (скрытый no-op недопустим — AGENTS §2) и НЕ порождает ложный
//! `Failed` на каждое событие KS-сессии (операционный шум).
//! Грамматика `execute_recovery` НЕ расходится.
//!
//! # Грамматика повторов — ЕДИНАЯ
//!
//! [`LiveRecoveryRunner`] для интерфейсного плана зовёт
//! `apply_interface_config` с `attempts = 1`: вложенная грамматика
//! apply-конфига НЕЙТРАЛИЗОВАНА — бюджет и spacing принадлежат
//! [`execute_recovery`] (иначе 15×15 попыток — расхождение дом-
//! грамматики FACT D6-6).
//!
//! # Retention ребинда (пины 11-5 :573-577)
//!
//! [`rebind_resolver`] переносит ЖИВЫЕ поверхности через пересборку
//! фабрики: клон fake-IP движка (таблица соответствий — ЕДИНАЯ,
//! докс слота 12-14-ii «Why shared») + клон кэша ответов (событие
//! НЕ очищает кэш — ре-резолвинг остаётся TTL-дисциплиной самого
//! резолвера) + ЖИВОЙ роутер-шов (AUD-T2-02: тот же `Arc`-экземпляр,
//! что взведён на шаге (5) сессии и привязан к хот-своп-хуку — без
//! переноса `#группа`/RULES-эндпоинты после события падали бы
//! fail-closed «requires the router seam»). Счётчики реле
//! НЕПРЕРЫВНЫ (`DnsRelay::replace_resolver`) — честная атрибуция
//! драйвера не обнуляется событием.
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - Реальные OS-события (смена интерфейса/сон) в автотестах НЕ
//!   генерируются — граница 12-8a/12-8b (журнал :2371-2379,
//!   :2531-2540); живой сценарий — MANUAL-протокол
//!   (network_recovery «Manual protocol»);
//! - Блокирующий планировщик в гриде: падающий шаг останавливает
//!   data-plane до исчерпания бюджета (предел —
//!   `RECOVERY_MAX_ATTEMPTS × RECOVERY_RETRY_DELAY` на шаг, затем
//!   fail-closed) — одобрено владельцем в скоупе 12-15;
//! - [`LiveRecoveryRunner`] — Windows-территория (пробы хоста +
//!   иффейс-опс); вне Windows рантайм-сборка недоступна (вызывающая
//!   сторона передаёт `None` — инертная фаза грида).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_dns::EndpointRouter;
use aeris_tun::KillSwitchMode;

#[cfg(windows)]
use crate::network_recovery::RecoveryError;
#[cfg(windows)]
use crate::vpn_session_builder::resolve_vpn_host_probes;
#[cfg(windows)]
use aeris_tun::{InterfaceConfigPlan, IphlpapiInterfaceOps, apply_interface_config};

use crate::dns_bundle::compose_resolver_injections;
#[cfg(windows)]
use crate::dns_bundle::probe_lan_addresses;
use crate::dns_config::map_from_document;
use crate::dns_runtime::{DnsRelaySlot, build_relay_resolver};
use crate::network_recovery::{
    NetworkEvent, NetworkEventSource, RecoveryInput, RecoveryStep, execute_recovery, plan_recovery,
};
use crate::tun_session::PhaseOutcome;

// ---------------------------------------------------------------------------
// the step runner seam (D-54)
// ---------------------------------------------------------------------------

/// The recovery step runner (D-54 шов — контракт диагностики
/// [`execute_recovery`]: детерминированный, без значений входа;
/// провал — `Err` с rendered boundary text): прод-драйвер —
/// [`LiveRecoveryRunner`] (три живых шага), юнит-тесты — рекордер.
pub trait RecoveryStepRunner {
    /// One plan step (дом грамматика: `Ok` — шаг исполнен, `Err` —
    /// честный провал с диагностикой; бюджет/spacing — дело
    /// [`execute_recovery`]).
    fn run_step(&mut self, step: RecoveryStep) -> Result<(), String>;
}

// ---------------------------------------------------------------------------
// the honest counters
// ---------------------------------------------------------------------------

/// The recovery runtime counters (честная атрибуция — AGENTS §2:
/// каждое событие/план/отсрочка видимы; скрытых пропусков нет).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryCounters {
    /// Events drained from the sources (до коалесинга).
    pub events_polled: u64,
    /// Events coalesced away (побеждает ПОСЛЕДНЕЕ — прецедент пинга
    /// 12-9b; оба события композят одну форму плана).
    pub coalesced: u64,
    /// Plans composed + executed (одно событие-пакет = один план).
    pub plans_run: u64,
    /// Plans where EVERY executed step ended `Ok`.
    pub plans_ok: u64,
    /// Plans that failed-closed (исчерпание бюджета — хвост `Skipped`).
    pub plans_failed: u64,
    /// Events whose plan WOULD have included the Kill-Switch phase
    /// (видимая отсрочка границы — модуль-док «Граница
    /// ReapplyKillSwitch»).
    pub kill_switch_deferred: u64,
}

// ---------------------------------------------------------------------------
// the runtime owner
// ---------------------------------------------------------------------------

/// The recovery runtime (срез 12-15): владелец источников событий +
/// луп поллинга + композиция/исполнение плана восстановления.
///
/// Потребление — фаза тик-грида `tun_runtime::run` (аддитивный
/// параметр: `None` — инертная фаза, д4a-контракт цел).
/// Блокирующий планировщик — граница скоупа владельца (модуль-док
/// «Boundaries»).
///
/// `'a` — раннер-бокс borrows-форма (прод: [`LiveRecoveryRunner`]
/// заимствует документ сессии); тестовые рекордеры `'static`
/// коэрцируются бесплатно.
pub struct RecoveryRuntime<'a> {
    /// The event sources (12-8a/12-8b — очередь принадлежит
    /// источнику, дрен — pull-контракт трейта).
    sources: Vec<Box<dyn NetworkEventSource>>,
    /// The step runner (прод — [`LiveRecoveryRunner`]; тесты —
    /// рекордер).
    runner: Box<dyn RecoveryStepRunner + 'a>,
    /// The started adapter's device name (вход [`RecoveryInput`] —
    /// проба хоста; НИКОГДА не попадает в диагностику).
    device_name: String,
    /// The session's Kill-Switch mode (форма плана —
    /// [`plan_recovery`]).
    kill_switch: KillSwitchMode,
    /// The retry-delay sink (прод: sleep потока — дом-дисциплина;
    /// тесты: рекордер/ноль).
    scheduler: Box<dyn FnMut(Duration)>,
    /// The honest counters.
    counters: RecoveryCounters,
}

impl<'a> RecoveryRuntime<'a> {
    /// The runtime over the injected pieces (D-54: источники, раннер
    /// и планировщик — швы; тесты собирают фейковые, прод —
    /// [`build_recovery_runtime`]).
    #[must_use]
    pub fn new(
        sources: Vec<Box<dyn NetworkEventSource>>,
        runner: Box<dyn RecoveryStepRunner + 'a>,
        device_name: String,
        kill_switch: KillSwitchMode,
        scheduler: Box<dyn FnMut(Duration)>,
    ) -> Self {
        Self {
            sources,
            runner,
            device_name,
            kill_switch,
            scheduler,
            counters: RecoveryCounters::default(),
        }
    }

    /// The counters snapshot (честная атрибуция — отчёт драйвера).
    #[must_use]
    pub fn counters(&self) -> RecoveryCounters {
        self.counters
    }

    /// One tick-grid phase: poll → coalesce → compose → execute.
    ///
    /// Инертный NO-OP без событий (дешёвая проверка на тик —
    /// дисциплина аддитивных фаз 12-12-i). При событии: план
    /// composing + отсрочка границы KS (модуль-док) + исполнение
    /// дом-грамматикой ([`execute_recovery`]); провал — честная
    /// диагностика (имена шагов — статический словарь; тексты
    /// раннера — rendered boundary text).
    pub fn on_tick(&mut self) {
        // 1. The poll drain (контракт трейта: источник очереди НЕ
        // держит — дрен pull-based).
        let mut events: Vec<NetworkEvent> = Vec::new();
        for source in &mut self.sources {
            source.poll_events(&mut |event| events.push(event));
        }
        self.counters.events_polled += events.len() as u64;
        // 2. The coalescing: the LAST event wins (прецедент пинга
        // 12-9b — форма восстановления обоих событий одинакова).
        let Some(event) = events.last().copied() else {
            return;
        };
        self.counters.coalesced += events.len().saturating_sub(1) as u64;
        // 3. The plan composition (одобренный композер 11-5).
        let input = RecoveryInput {
            event,
            device_name: &self.device_name,
            kill_switch: self.kill_switch,
        };
        let mut plan = plan_recovery(&input);
        // The KS boundary deferral (модуль-док «Граница
        // ReapplyKillSwitch»): ВИДИМАЯ отсрочка — счётчик, НЕ
        // ложный Ok и НЕ ложный Failed.
        let before = plan.steps.len();
        plan.steps
            .retain(|step| *step != RecoveryStep::ReapplyKillSwitch);
        if plan.steps.len() != before {
            self.counters.kill_switch_deferred += 1;
        }
        self.counters.plans_run += 1;
        // 4. The execution (грамматика 11-5 НЕ тронута: инъекция
        // раннера + планировщика; раздельные заимствования полей —
        // однопоточный грид).
        let runner = &mut self.runner;
        let report = execute_recovery(
            &plan,
            &mut |step| runner.run_step(step),
            &mut self.scheduler,
        );
        // 5. The honest outcome recording.
        if report.succeeded() {
            self.counters.plans_ok += 1;
        } else {
            self.counters.plans_failed += 1;
            for record in &report.steps {
                match record.outcome {
                    PhaseOutcome::Ok => {}
                    PhaseOutcome::Failed => {
                        eprintln!(
                            "aeris-core: the recovery step `{}` failed ({} attempts): {}",
                            record.step.name(),
                            record.attempts_used,
                            record.error.as_deref().unwrap_or("no boundary diagnostic"),
                        );
                    }
                    PhaseOutcome::Skipped => {
                        eprintln!(
                            "aeris-core: the recovery step `{}` was skipped (the plan stopped at the failure)",
                            record.step.name(),
                        );
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the pure rebind (стадия 4, срез 12-15)
// ---------------------------------------------------------------------------

/// The pure resolver rebind (шаг [`RecoveryStep::RebindResolver`]):
/// фабрика 11-2b над CONFIGURED-зеркалом (НИКОГДА системный/публичный
/// fallback — ARCHITECTURE §8 / докс [`plan_recovery`]) со СВЕЖИМИ
/// LAN-адресами пробы; retention-пины 11-5 перенесены через
/// пересборку (модуль-док «Retention ребинда»): клон живого fake-IP
/// движка + клон кэша ответов; счётчики реле НЕПРЕРЫВНЫ.
///
/// Чистая (тестируема без OS): инъекции собирает
/// [`compose_resolver_injections`] (прод-бундл), кэш-инъекция
/// ЗАМЕНЯЕТСЯ снимком до пересборки.
///
/// `router` — ЖИВОЙ роутер-шов сессии (AUD-T2-02): прод-проводка
/// передаёт ТОТ ЖЕ `Arc`-экземпляр
/// [`crate::dns_endpoint_router::DnsEndpointRouter`], что
/// взведён на шаге (5) и привязан к хот-своп-хуку пайплайна —
/// `#группа`/RULES-эндпоинты переживают событие. `None` — шов
/// отсутствует (пересобранная пара честна: routed-эндпоинты
/// fail-closed, как и без роутера).
pub fn rebind_resolver(
    document: &ConfigDocument,
    hosts_env: Option<&str>,
    slot: &DnsRelaySlot,
    lan_addresses: &[IpAddr],
    router: Option<Arc<dyn EndpointRouter>>,
) -> Result<(), String> {
    // The retention snapshot (живые поверхности — до пересборки).
    let (engine, cache, host_mapping) = slot.retention_snapshot();
    // Fresh mapping over the fresh LAN probe (hosts `lan`-маркеры —
    // развёртка `lan_ip` решает фильтр).
    let mapping = map_from_document(document, lan_addresses)
        .map_err(|error| format!("the dns mapping: {error}"))?;
    let mut injections = compose_resolver_injections(&mapping.raw, hosts_env)
        .map_err(|error| format!("the resolver bundle: {error}"))?;
    // The cache retention: свежий бундл НЕ владеет старым кэшем —
    // инъекция ЗАМЕНЯЕТСЯ снимком (пин 11-5: событие НЕ очищает
    // кэш; ре-резолвинг — TTL-дисциплина резолвера).
    injections.cache = cache;
    // AUD-T2-02: роутер-шов — ЖИВОЙ экземпляр сессии (тот же Arc:
    // поверхность/взведение переживают пересборку).
    injections.endpoint_router = router;
    let mut adapter =
        build_relay_resolver(&mapping.raw, injections).map_err(|error| error.to_string())?;
    // The engine transplant (таблица ЕДИНАЯ — докс слота 12-14-ii
    // «Why shared»; без транпланта ребинд молча терял бы
    // соответствия — скрытая регрессия AGENTS §2).
    if let Some(engine) = engine {
        adapter.set_fake_ip_engine(engine);
    }
    // AUD-T2-14 (паритет `PatchFrom` enhancer.go:138-141): выученная
    // таблица IP→домен переносится ЧЕРЕЗ пересборку — без неё
    // редирект-хост IP-потоки теряли бы имена после события.
    if let Some(host_mapping) = host_mapping {
        adapter.set_host_mapping(host_mapping);
    }
    slot.replace_adapter(adapter);
    Ok(())
}

// ---------------------------------------------------------------------------
// the production runner (Windows)
// ---------------------------------------------------------------------------

/// The production step runner (три живых шага — PROJECT-план 12-15
/// п.4): ре-проба хоста (реальные пробы 11-1c + LAN 12-14-i), ребинд
/// резолвера (делегат [`rebind_resolver`]), интерфейсный план
/// (идемпотентный ensure — дисциплина `set_unicast_address` /
/// `add_route` слоя `aeris-iphlpapi`).
///
/// [`RecoveryStep::ReapplyKillSwitch`] — ГРАНИЦА (модуль-док):
/// рантайм-композиция шаг исключает; ветвь достижима ТОЛЬКО при
/// прямом вызове раннера — честный `Err` с причиной границы (НЕ
/// мёртвая ветвь: путь типизирован и объяснён).
#[cfg(windows)]
pub struct LiveRecoveryRunner<'a> {
    /// The session document (ребинд — CONFIGURED-зеркало).
    document: &'a ConfigDocument,
    /// The started adapter's device name (проба хоста).
    device_name: String,
    /// The shared relay handle (слот живого объёма — клон ОБЩЕГО
    /// владельца, 12-14-ii).
    slot: DnsRelaySlot,
    /// The session interface plan (применение — дом-грамматика
    /// execute_recovery: attempts=1, вложенная грамматика
    /// нейтрализована).
    iface_plan: InterfaceConfigPlan,
    /// The hosts env decision (ЗАХВАЧЕН на старте сессии — env не
    /// меняется внутри сессии; тот же вход, что первичная сборка).
    hosts_env: Option<String>,
    /// ЖИВОЙ роутер-шов DNS-эндпоинтов сессии (AUD-T2-02): ТОТ ЖЕ
    /// `Arc`-экземпляр, что взведён на шаге (5) и привязан к
    /// хот-своп-хуку — ребинд переносит его в пересобранную пару
    /// (иначе `#группа`/RULES-эндпоинты после события падали бы
    /// fail-closed).
    endpoint_router: Option<Arc<dyn EndpointRouter>>,
    /// Свежий if_index пробы (шаг ре-пробы → шаг применения).
    fresh_if_index: Option<u32>,
    /// Свежие LAN-адреса пробы (шаг ре-пробы → шаг ребинда).
    fresh_lan: Option<Vec<IpAddr>>,
}

#[cfg(windows)]
impl<'a> LiveRecoveryRunner<'a> {
    /// The runner over the session context (входы — данные сессии;
    /// свежие пробы — состояние шагов, старт `None`). `router` —
    /// ЖИВОЙ роутер-шов DNS-эндпоинтов сессии (AUD-T2-02; `None` —
    /// шов отсутствует).
    #[must_use]
    pub fn new(
        document: &'a ConfigDocument,
        device_name: String,
        slot: DnsRelaySlot,
        iface_plan: InterfaceConfigPlan,
        hosts_env: Option<String>,
        router: Option<Arc<dyn EndpointRouter>>,
    ) -> Self {
        Self {
            document,
            device_name,
            slot,
            iface_plan,
            hosts_env,
            endpoint_router: router,
            fresh_if_index: None,
            fresh_lan: None,
        }
    }
}

#[cfg(windows)]
impl<'a> RecoveryStepRunner for LiveRecoveryRunner<'a> {
    fn run_step(&mut self, step: RecoveryStep) -> Result<(), String> {
        match step {
            RecoveryStep::ReprobeHostProbes => {
                // Реальные пробы хоста (11-1c) + LAN (12-14-i):
                // провал — честный Err (ретрай-грамматика — дело
                // execute_recovery).
                let probes = resolve_vpn_host_probes(&self.device_name)
                    .map_err(|error| format!("the host probes: {error}"))?;
                let lan = probe_lan_addresses()?;
                self.fresh_if_index = Some(probes.if_index);
                self.fresh_lan = Some(lan);
                Ok(())
            }
            RecoveryStep::RebindResolver => {
                // Порядок плана гарантирует свежие входы ре-пробы;
                // ветвь — защита, НЕ скрытый fallback (честный Err).
                let lan = self.fresh_lan.as_ref().ok_or(
                    "the rebind requires the fresh lan probe input (the plan order guarantees it)",
                )?;
                rebind_resolver(
                    self.document,
                    self.hosts_env.as_deref(),
                    &self.slot,
                    lan,
                    // AUD-T2-02: ЖИВОЙ роутер-шов сессии (тот же
                    // Arc — поверхность/взведение переживают ребинд).
                    self.endpoint_router.clone(),
                )
            }
            RecoveryStep::ReapplyInterfacePlan => {
                // Расхождение индекса — аномалия сессии: адаптер
                // пересоздан внутри сессии (= рестарт сессии;
                // устройство мертво) — ЧЕСТНЫЙ отказ без значений
                // входа (диагностическая дисциплина шага).
                let fresh = self.fresh_if_index.ok_or(
                    "the reapply requires the fresh host probe input (the plan order guarantees it)",
                )?;
                if fresh != self.iface_plan.if_index {
                    return Err(
                        "the adapter index changed within the session (the plan targets the session-start index)"
                            .to_owned(),
                    );
                }
                // Идемпотентный ensure поверх живой конфигурации
                // (адреса — документированная дисциплина; маршруты —
                // выравнивка 12-15). ЕДИНАЯ грамматика повторов —
                // execute_recovery (вложенная — нейтрализована:
                // attempts=1). AUD-T1-01: recovery — ПОВТОРНОЕ
                // применение поверх уже живой конфигурации (идем-
                //потентный ensure), частичный откат не требуется —
                // нужна только диагностика отказа.
                let mut ops = IphlpapiInterfaceOps;
                apply_interface_config(&mut ops, &self.iface_plan, 1, Duration::ZERO, &mut |_| {})
                    .map_err(|failure| format!("the interface reapply: {}", failure.error))
            }
            RecoveryStep::ReapplyKillSwitch => {
                // Граница (модуль-док «Граница ReapplyKillSwitch»):
                // рантайм-композиция шаг исключает; прямое обращение
                // — честный Err с причиной (НЕ ложный Ok).
                Err(
                    "the kill-switch reapply is an in-loop boundary (the runtime composition defers the step)"
                        .to_owned(),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the production composition (Windows)
// ---------------------------------------------------------------------------

/// The production runtime composition (срез 12-15): подписка ОБЕИХ
/// источников 12-8a/12-8b (регистрация без админ-прав) и
/// блокирующий планировщик (дом-дисциплина sleep потока —
/// контракт `scheduler` compose_session).
///
/// Отказ ЛЮБОГО источника — честный `Err` (вызывающая сторона
/// решает: скап с диагностикой — прецедент отказа DPI-движка
/// `tun_direction` «сессия продолжается»; частичная живучесть — вне
/// словаря среза).
#[cfg(windows)]
pub fn build_recovery_runtime<'a>(
    runner: Box<dyn RecoveryStepRunner + 'a>,
    device_name: String,
    kill_switch: KillSwitchMode,
) -> Result<RecoveryRuntime<'a>, RecoveryError> {
    let sources: Vec<Box<dyn NetworkEventSource>> = vec![
        Box::new(crate::network_recovery::NotifyIpInterfaceChangeSource::subscribe()?),
        Box::new(crate::network_recovery::PowerEventSource::subscribe()?),
    ];
    Ok(RecoveryRuntime::new(
        sources,
        runner,
        device_name,
        kill_switch,
        Box::new(std::thread::sleep),
    ))
}

// ---------------------------------------------------------------------------
// tests (офлайн, D-54: рекордер-раннер с общим логом шагов +
// фейковый источник + рекордер планировщика — ни OS-эффектов, ни
// реальных задержек)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_relay::RelayResolver;
    use crate::dns_runtime::ResolverInjections;
    use aeris_dns::{
        BootstrapResolver, DnsCache, DnsTransport, EndpointRouter, Qtype, RecordData,
        ResolverEndpoint,
    };
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::rc::Rc;
    use std::sync::Arc;

    // ===== The fake source (общая очередь — тест пушит события,
    // рантайм дренирует на тике; счётчик поллинга — наблюдаемый) =====

    struct FakeSource {
        queue: Rc<RefCell<VecDeque<NetworkEvent>>>,
        polls: Rc<Cell<usize>>,
    }

    impl NetworkEventSource for FakeSource {
        fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent)) {
            self.polls.set(self.polls.get() + 1);
            loop {
                let next = self.queue.borrow_mut().pop_front();
                match next {
                    Some(event) => sink(event),
                    None => break,
                }
            }
        }
    }

    /// The source handle: push (тест) + polls-наблюдение + бокс для
    /// рантайма (общее состояние через Rc).
    fn fake_source() -> (
        impl Fn(NetworkEvent),
        impl Fn() -> usize,
        Box<dyn NetworkEventSource>,
    ) {
        let queue: Rc<RefCell<VecDeque<NetworkEvent>>> = Rc::new(RefCell::new(VecDeque::new()));
        let polls: Rc<Cell<usize>> = Rc::new(Cell::new(0));
        let push_queue = Rc::clone(&queue);
        let polls_view = Rc::clone(&polls);
        (
            move |event: NetworkEvent| push_queue.borrow_mut().push_back(event),
            move || polls_view.get(),
            Box::new(FakeSource { queue, polls }),
        )
    }

    // ===== The recorder runner (share-лог шагов + внедрённый
    // провал; лог через Rc — наблюдаем после on_tick) =====

    #[derive(Clone, Default)]
    struct RecorderRunner {
        calls: Rc<RefCell<Vec<RecoveryStep>>>,
        fail_step: Option<RecoveryStep>,
    }

    impl RecorderRunner {
        fn ok() -> Self {
            Self {
                calls: Rc::new(RefCell::new(Vec::new())),
                fail_step: None,
            }
        }

        fn failing(step: RecoveryStep) -> Self {
            Self {
                calls: Rc::new(RefCell::new(Vec::new())),
                fail_step: Some(step),
            }
        }
    }

    /// The shared-log step count (раннер уезжает в бокс — лог
    /// остаётся наблюдаемым через общий Rc).
    fn count_steps(log: &Rc<RefCell<Vec<RecoveryStep>>>, step: RecoveryStep) -> usize {
        log.borrow().iter().filter(|s| **s == step).count()
    }

    impl RecoveryStepRunner for RecorderRunner {
        fn run_step(&mut self, step: RecoveryStep) -> Result<(), String> {
            self.calls.borrow_mut().push(step);
            if self.fail_step == Some(step) {
                Err(format!("the {} operation failed (injected)", step.name()))
            } else {
                Ok(())
            }
        }
    }

    // ===== The runtime fixtures =====

    fn delays_log() -> Rc<RefCell<Vec<Duration>>> {
        Rc::new(RefCell::new(Vec::new()))
    }

    fn scheduler_box(delays: Rc<RefCell<Vec<Duration>>>) -> Box<dyn FnMut(Duration)> {
        Box::new(move |delay: Duration| delays.borrow_mut().push(delay))
    }

    const DEVICE: &str = "AerisTestGate";

    // ===== The plan composition + execution =====

    #[test]
    fn an_event_composes_and_executes_the_plan() {
        let (push, polls, source) = fake_source();
        push(NetworkEvent::InterfaceChange);
        let delays = delays_log();
        let runner = RecorderRunner::ok();
        let log = Rc::clone(&runner.calls);
        let mut runtime = RecoveryRuntime::new(
            vec![source],
            Box::new(runner),
            DEVICE.to_owned(),
            KillSwitchMode::Off,
            scheduler_box(Rc::clone(&delays)),
        );
        runtime.on_tick();
        // The Off-форма: три шага, KS-фазы НЕТ (отсрочка = 0).
        assert_eq!(
            log.borrow().as_slice(),
            &[
                RecoveryStep::ReprobeHostProbes,
                RecoveryStep::RebindResolver,
                RecoveryStep::ReapplyInterfacePlan,
            ]
        );
        let counters = runtime.counters();
        assert_eq!(counters.events_polled, 1);
        assert_eq!(counters.coalesced, 0);
        assert_eq!(counters.plans_run, 1);
        assert_eq!(counters.plans_ok, 1);
        assert_eq!(counters.plans_failed, 0);
        assert_eq!(counters.kill_switch_deferred, 0);
        assert!(delays.borrow().is_empty());
        assert_eq!(polls(), 1);
    }

    #[test]
    fn coalescing_keeps_one_plan_per_tick() {
        let (push, _, source) = fake_source();
        push(NetworkEvent::InterfaceChange);
        push(NetworkEvent::Resumed);
        let delays = delays_log();
        let runner = RecorderRunner::ok();
        let log = Rc::clone(&runner.calls);
        let mut runtime = RecoveryRuntime::new(
            vec![source],
            Box::new(runner),
            DEVICE.to_owned(),
            KillSwitchMode::Off,
            scheduler_box(Rc::clone(&delays)),
        );
        runtime.on_tick();
        // Одно событие-пакет = один план (коалесинг — 1).
        assert_eq!(runtime.counters().plans_run, 1);
        assert_eq!(runtime.counters().coalesced, 1);
        assert_eq!(runtime.counters().events_polled, 2);
        assert_eq!(log.borrow().len(), 3);
    }

    #[test]
    fn the_kill_switch_phase_is_deferred_visibly() {
        let (push, _, source) = fake_source();
        push(NetworkEvent::Resumed);
        let delays = delays_log();
        let runner = RecorderRunner::ok();
        let log = Rc::clone(&runner.calls);
        let mut runtime = RecoveryRuntime::new(
            vec![source],
            Box::new(runner),
            DEVICE.to_owned(),
            KillSwitchMode::ProxyOnly,
            scheduler_box(Rc::clone(&delays)),
        );
        runtime.on_tick();
        // KS-режим: план композит фазу, рантайм ИСКЛЮЧАЕТ её ЯВНО
        // (счётчик отсрочки — видимая граница, НЕ ложный Ok).
        assert_eq!(runtime.counters().kill_switch_deferred, 1);
        assert_eq!(
            log.borrow().as_slice(),
            &[
                RecoveryStep::ReprobeHostProbes,
                RecoveryStep::RebindResolver,
                RecoveryStep::ReapplyInterfacePlan,
            ]
        );
        assert_eq!(runtime.counters().plans_ok, 1);
    }

    #[test]
    fn a_failing_step_records_fail_closed_and_spends_the_budget() {
        let (push, _, source) = fake_source();
        push(NetworkEvent::InterfaceChange);
        let delays = delays_log();
        let runner = RecorderRunner::failing(RecoveryStep::RebindResolver);
        let log = Rc::clone(&runner.calls);
        let mut runtime = RecoveryRuntime::new(
            vec![source],
            Box::new(runner),
            DEVICE.to_owned(),
            KillSwitchMode::Off,
            scheduler_box(Rc::clone(&delays)),
        );
        runtime.on_tick();
        // Fail-closed: Ребинд исчерпал бюджет; Репроба исполнена;
        // Реприменение — Skipped (раннер его НЕ звал).
        assert_eq!(runtime.counters().plans_failed, 1);
        assert_eq!(runtime.counters().plans_ok, 0);
        assert_eq!(count_steps(&log, RecoveryStep::ReprobeHostProbes), 1);
        assert_eq!(count_steps(&log, RecoveryStep::RebindResolver), 15);
        assert_eq!(count_steps(&log, RecoveryStep::ReapplyInterfacePlan), 0);
        assert_eq!(log.borrow().len(), 16);
        // Планировщик: 14 spacing-вызовов (бюджет 15 минус один),
        // домовская пауза FACT D6-6.
        assert_eq!(delays.borrow().len(), 14);
        assert!(delays.borrow().iter().all(|d| *d == Duration::from_secs(1)));
    }

    #[test]
    fn without_events_the_tick_is_inert() {
        let (_push, polls, source) = fake_source();
        let delays = delays_log();
        let runner = RecorderRunner::ok();
        let log = Rc::clone(&runner.calls);
        let mut runtime = RecoveryRuntime::new(
            vec![source],
            Box::new(runner),
            DEVICE.to_owned(),
            KillSwitchMode::Off,
            scheduler_box(Rc::clone(&delays)),
        );
        runtime.on_tick();
        runtime.on_tick();
        // Поллинг случился (дешёвый), планов НЕТ, шагов НЕТ.
        assert_eq!(polls(), 2);
        assert_eq!(runtime.counters().events_polled, 0);
        assert_eq!(runtime.counters().plans_run, 0);
        assert!(log.borrow().is_empty());
        assert!(delays.borrow().is_empty());
    }

    // ===== The pure rebind (retention-пины через реальный слот) =====

    /// The unit-test injection bundle (прецедент
    /// pipeline_composition :253-260 — ни сокетов нигде).
    fn injections() -> ResolverInjections {
        ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: Arc::new(|| Err("no tls in unit test".to_owned())),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        }
    }

    /// The fake-ip документ (форма фикстуры dns_runtime :722-734 —
    /// синтетический nameserver: без сокетов).
    fn fake_ip_document() -> ConfigDocument {
        ConfigDocument::parse(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - rcode://success\n  fake-ip-range: 198.18.0.0/16\n"
                .to_owned(),
        )
        .expect("the fixture parses")
    }

    #[test]
    fn rebind_preserves_the_fake_ip_mappings() {
        let document = fake_ip_document();
        // Первичная сборка сессии (LAN-проба старта).
        let mapping = map_from_document(&document, &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))])
            .expect("maps");
        let mut adapter = build_relay_resolver(&mapping.raw, injections()).expect("builds");
        // Живое соответствие через ПОЛНЫЙ порядок (прецедент
        // pipeline_composition :391-408).
        let answer = adapter
            .resolve("www.example.org", Qtype::A)
            .expect("synthetic answer");
        let ip = match &answer.answers[0].data {
            RecordData::A(v4) => IpAddr::V4(*v4),
            other => panic!("expected an A record: {other:?}"),
        };
        let slot = DnsRelaySlot::new(adapter);
        assert_eq!(slot.fake_reverse(ip).as_deref(), Some("www.example.org"));
        // Ребинд над СВЕЖЕЙ LAN-пробой.
        rebind_resolver(
            &document,
            None,
            &slot,
            &[IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
            None,
        )
        .expect("rebind");
        // RETENTION: таблица соответствий ПЕРЕЖИЛА пересборку
        // (транплант движка — пин 11-5).
        assert_eq!(slot.fake_reverse(ip).as_deref(), Some("www.example.org"));
    }

    #[test]
    fn rebind_without_an_engine_is_honest() {
        // redir-host форма (дефолт — таблицы НЕТ): ребинд честен,
        // reverse остаётся `None` (движок не выдумывается).
        let document =
            ConfigDocument::parse("dns:\n  enable: true\n".to_owned()).expect("the fixture parses");
        let mapping = map_from_document(&document, &[]).expect("maps");
        let adapter = build_relay_resolver(&mapping.raw, injections()).expect("builds");
        let slot = DnsRelaySlot::new(adapter);
        rebind_resolver(&document, None, &slot, &[], None).expect("rebind");
        assert_eq!(
            slot.fake_reverse(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))),
            None
        );
    }

    #[test]
    fn rebind_preserves_the_learned_host_mapping() {
        // AUD-T2-14 (DNS-03 redir-host): выученная таблица IP→домен
        // ПЕРЕЖИВАЕТ пересборку (паритет `PatchFrom` — без неё
        // редирект-хост IP-потоки теряли бы имена после события).
        // Выучка — через hosts-слой (паритет `withHosts`: запись в
        // таблицу, TTL 10 — middleware.go:64-66).
        let document = ConfigDocument::parse(
            "dns:\n  enable: true\nhosts:\n  host.test: 93.184.216.34\n".to_owned(),
        )
        .expect("the fixture parses");
        let mapping = map_from_document(&document, &[]).expect("maps");
        let mut adapter = build_relay_resolver(&mapping.raw, injections()).expect("builds");
        // Живая выучка через полный порядок (hosts-план →
        // синтетический ответ → запись таблицы).
        let answer = adapter
            .resolve("host.test", Qtype::A)
            .expect("hosts answer");
        let ip = match &answer.answers[0].data {
            RecordData::A(v4) => IpAddr::V4(*v4),
            other => panic!("expected an A record: {other:?}"),
        };
        let slot = DnsRelaySlot::new(adapter);
        // Выученное имя читается хост-фидом.
        assert_eq!(slot.host_for(ip).as_deref(), Some("host.test"));
        // Ребинд над СВЕЖЕЙ пробой.
        rebind_resolver(&document, None, &slot, &[], None).expect("rebind");
        // RETENTION: выученное имя ПЕРЕЖИЛО пересборку.
        assert_eq!(slot.host_for(ip).as_deref(), Some("host.test"));
    }

    /// AUD-T2-02 фейк-шов: транспорт честно не строится (наблюдаема
    /// ТОЛЬКО сама факт-переносимость шва — транспорт_for в тесте
    /// не вызывается).
    struct FakeRouter;

    impl EndpointRouter for FakeRouter {
        fn transport_for(
            &self,
            ep: &ResolverEndpoint,
            _target: &str,
        ) -> Result<Arc<dyn DnsTransport>, String> {
            Err(format!("unit-test seam: {:?}", ep.host))
        }
    }

    #[test]
    fn rebind_carries_the_endpoint_router() {
        // AUD-T2-02: первичная сборка БЕЗ шва → ребинд с ЖИВЫМ
        // роутером → шов ПЕРЕЖИЛ пересборку (иначе #группа/RULES-
        // эндпоинты после события падали бы fail-closed); честный
        // ребинд без роутера → шва нет.
        let document =
            ConfigDocument::parse("dns:\n  enable: true\n".to_owned()).expect("the fixture parses");
        let mapping = map_from_document(&document, &[]).expect("maps");
        let adapter = build_relay_resolver(&mapping.raw, injections()).expect("builds");
        let slot = DnsRelaySlot::new(adapter);
        assert!(!slot.has_endpoint_router());
        let router: Arc<dyn EndpointRouter> = Arc::new(FakeRouter);
        rebind_resolver(&document, None, &slot, &[], Some(Arc::clone(&router))).expect("rebind");
        assert!(
            slot.has_endpoint_router(),
            "AUD-T2-02: the router seam survives the rebind"
        );
        rebind_resolver(&document, None, &slot, &[], None).expect("rebind");
        assert!(!slot.has_endpoint_router());
    }

    // ===== The slot surfaces (счётчики непрерывны; снимок живой) =====

    #[test]
    fn replace_adapter_keeps_the_counters() {
        let document = fake_ip_document();
        let mapping = map_from_document(&document, &[]).expect("maps");
        let slot =
            DnsRelaySlot::new(build_relay_resolver(&mapping.raw, injections()).expect("builds"));
        // Неразобранное сообщение — честный дроп со счётчиком.
        assert_eq!(slot.accept_datagram(&[0x00]), None);
        assert_eq!(slot.counters().unparseable, 1);
        // Замена носителя — счётчики НЕПРЕРЫВНЫ.
        slot.replace_adapter(build_relay_resolver(&mapping.raw, injections()).expect("builds"));
        assert_eq!(slot.counters().unparseable, 1);
    }

    #[test]
    fn retention_snapshot_returns_the_live_engine() {
        let document = fake_ip_document();
        let mapping = map_from_document(&document, &[]).expect("maps");
        let mut adapter = build_relay_resolver(&mapping.raw, injections()).expect("builds");
        let answer = adapter
            .resolve("www.example.org", Qtype::A)
            .expect("synthetic answer");
        let ip = match &answer.answers[0].data {
            RecordData::A(v4) => IpAddr::V4(*v4),
            other => panic!("expected an A record: {other:?}"),
        };
        let slot = DnsRelaySlot::new(adapter);
        let (engine, _cache, mapping) = slot.retention_snapshot();
        let engine = engine.expect("the fake-ip engine rides the snapshot");
        // Клон живёт сам: соответствие читается из СНИМКА.
        assert!(engine.reverse(ip).is_some());
        // AUD-T2-14: выученная таблица IP→домен тоже едет в снимке
        // (режим fake-ip ≠ normal — паритет `PatchFrom`).
        assert!(mapping.is_some(), "the mapping table rides the snapshot");
    }
}
