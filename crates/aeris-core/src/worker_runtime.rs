//! Этап 12 (стадия 4, срез 12-12-ii) — `worker_runtime`: драйвер
//! ЖИВОЙ сессии — композия «фаза-луп» поверх [`WorkerSession`].
//!
//! # Shape
//!
//! [`drive_live_session`] — тонкая обвязка над УЖЕ проверенными
//! поверхностями (НИКОГДА не дублирует их дисциплину):
//!
//! 1. [`Forwarder`](aeris_tun::Forwarder) рождается здесь (владелец
//!    устройства — GATE/драйвер-скоуп): порядок слива сохранён
//!    дословно (прецедент `tun_session_live_gates` :16-24 —
//!    FACT D7-2/D8-1): WFP-teardown → разворот интерфейса (flush
//!    внутри `compose_session`) → УДАЛЕНИЕ АДАПТЕРА — ПОСЛЕДНЕЕ
//!    действие (дроп форвардера в конце функции);
//! 2. [`compose_session`](crate::tun_session::compose_session) — фазы
//!    (a)→(б)→(в)→(г) с ДРАЙВЕРОМ-ЛУЧОМ: фаза (в) —
//!    [`run`](crate::tun_runtime::run) над пайплайном ЖИВОЙ сессии
//!    (`WorkerSession::pipeline()`); живой луп сам потребляет швы на
//!    tick-гриде (12-12-i) — оркестратор параллельно их не зовёт;
//! 3. итог — [`LiveSessionOutcome`]: типовой отчёт фаз + снимок
//!    лупа (оба уровня честной атрибуции — AGENTS §2).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **ПОТОК-ВЛАДЕЛЕЦ — вызывающая сторона**: wintun-хендлы `!Send`
//!   (D-g21 owning-thread) — рождение устройства и луп делят ОДИН
//!   поток; этот модуль — композиция БЕЗ спавна (спавн-проводка в
//!   `service_mode` — после прод-композиции диалера (12-12-iii) и
//!   прод-бундла резолвера; честная граница, не мёртвая ветвь);
//! - **прод-диалеры** (`VlessTunDialer` + `SystemDirectDialer`) —
//!   инъекция вызывающей стороны (тот же рецепт, что тесты — D-54);
//!   композиция «документ → ноды + TLS» — 12-12-iii (решение
//!   владельца 30.12);
//! - **часы плоскости сессии** — инъекция вызывающей стороны (единый
//!   источник времени лупа — дисциплина `tun_runtime`; 12-48C:
//!   терминатор (RIPS) или SystemStack (System/Mixed)).
//!
//! No new external dependencies; no new graph edges (aeris-tun /
//! aeris-routing предшествовали).

use std::time::Duration;

use aeris_tun::{
    ForwardPolicy, Forwarder, FrameDispatch, InterfaceConfigPlan, InterfaceOps, TunDevice,
    TunWiring, UdpTerminator, WfpPlan, WfpSessionOps,
};

use crate::direct_leg::DirectDialer;
use crate::tun_pipeline::{ProxyDialer, TcpCarry};
use crate::tun_runtime::{RuntimeConfig, RuntimeStats, StackPlane, StopHandle, run};
use crate::tun_session::{SessionReport, compose_session};
use crate::worker_session::WorkerSession;

/// The live-session outcome: BOTH attribution levels (фаза-луп и
/// луп-статистика) — типовой отчёт фаз + снимок лупа.
#[derive(Clone, Debug)]
pub struct LiveSessionOutcome {
    /// The composition report (фазы (a)→(б)→(в)→(г) —
    /// `tun_session`-форма, без изменений).
    pub report: SessionReport,
    /// The loop snapshot (фазa (в) — `tun_runtime::run`-форма;
    /// дефолт — луп НЕ запускался: провал фазы (a)/(б) или
    /// рассогласованный вход WFP).
    pub stats: RuntimeStats,
}

/// The live-session driver (срез 12-12-ii): фазы (a)→(б)→(в)→(г)
/// над ЖИВОЙ сессией — устройство рождает форвардер ЗДЕСЬ (GATE-
/// скоуп: удаление адаптера ПОСЛЕДНЕЕ, после flush — дисциплина
/// `tun_session_live_gates` :16-24), луп — [`run`] над пайплайном
/// сессии (швы потребляются на tick-гриде — 12-12-i).
///
/// 12-15: аддитивный `recovery`-шов — фаза тик-грида восстановления
/// (делегат [`run`](crate::tun_runtime::run); `None` — инертная
/// фаза, d4a-контракт фаз/грида/стопа цел).
///
/// Every driver injected (D-54): устройство/фазы/часы/пауза —
/// параметры вызывающей стороны; прод-наполнение (устройство
/// Wintun, иффейс-опы, WFP-сессия, диалеры) — территория
/// проводки (границы в доках модуля).
///
/// `too_many_arguments` — вход-инъекционная композиция (шесть
/// дженерик-шей + луп-мебель); прецедент дома —
/// `zapret_lifecycle.rs:238` (тот же профиль: композиционный вход
/// с инъекциями, а не «интерфейс с раздутым списком»).
#[allow(clippy::too_many_arguments)]
pub fn drive_live_session<D, X, DEV, PAUSE, O, W, P>(
    device: DEV,
    wiring: TunWiring,
    iface_ops: &mut O,
    iface_plan: &InterfaceConfigPlan,
    wfp_ops: Option<&mut W>,
    wfp_plan: Option<&WfpPlan>,
    scheduler: &mut impl FnMut(Duration),
    plane: &mut P,
    session: &mut WorkerSession<D, X>,
    pause: &mut PAUSE,
    config: &RuntimeConfig,
    stop: &StopHandle,
    recovery: Option<&mut crate::recovery_runtime::RecoveryRuntime<'_>>,
    // AUD-T5-03/T5-04: шов плоскости DPI живой сессии (делегат
    // [`compose_session`]: старт/стоп на границах тела лупа —
    // контракт `zapret_alignment` §3; тик-фаза честного статуса
    // — AUD-T5-04; `None` — инертный шов — форма прежняя).
    mut dpi_seam: Option<&mut dyn crate::dpi_runtime::DpiPlaneSeam>,
) -> LiveSessionOutcome
where
    D: ProxyDialer,
    X: DirectDialer,
    DEV: TunDevice,
    PAUSE: crate::tun_runtime::IdlePause,
    O: InterfaceOps,
    W: WfpSessionOps + ?Sized,
    // 12-48C: сессийная плоскость — три роли лупа (диспатч/перенос/
    // операции сессии); прод-пути: терминатор (RIPS) и SystemStack
    // (System/Mixed) — вызывающая сторона выбирает (tun_direction).
    P: FrameDispatch + TcpCarry + StackPlane,
{
    // The forwarder OWNS the device — the driver scope (the drain
    // order: the adapter removal is the LAST act — the forwarder
    // drops at the function end, AFTER the flush inside the
    // composition).
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
    // D-71 срез 2: единый путь — UDP-сторона живёт ОТДЕЛЬНЫМ
    // параметром лупа (терминатор поверх rips-транспорта; UDP
    // плоскостнезависим — System/Rips/Mixed одинаково). Часы —
    // системное семейство (прецедент прод-инъекции фикстур драйвера).
    let mut udp = UdpTerminator::new(crate::tun_runtime::SystemClock::new());
    // The loop snapshot escapes the closure (присваивание — финальный
    // снимок, не копирование).
    let mut loop_stats = RuntimeStats::default();
    let report = compose_session(iface_ops, iface_plan, wfp_ops, wfp_plan, scheduler, || {
        // AUD-T5-03: границы тела лупа — точки шва DPI (контракт
        // `zapret_alignment` §3): старт ПОСЛЕ WFP-коммита (тело
        // лупа вызывается только если firewall-фаза не провалилась
        // — отказ WFP не достигает запуска захвата) и стоп ДО
        // сброса DrainGuard (kill switch в силе, пока DPI работает
        // — окна утечки нет). `None` — инертный шов.
        if let Some(seam) = dpi_seam.as_mut() {
            seam.dpi_start();
        }
        // Тик-фаза честного статуса (AUD-T5-04) — тот же шов
        // (надстройка `DpiPlaneSeam: DpiTickPhase`).
        let tick_phase: Option<&mut dyn crate::dpi_runtime::DpiTickPhase> = match dpi_seam.as_mut()
        {
            Some(seam) => Some(&mut **seam),
            None => None,
        };
        loop_stats = run(
            &mut forwarder,
            plane,
            &mut udp,
            session.pipeline(),
            pause,
            config,
            stop,
            recovery,
            tick_phase,
        );
        if let Some(seam) = dpi_seam.as_mut() {
            seam.dpi_stop();
        }
    });
    LiveSessionOutcome {
        report,
        stats: loop_stats,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // 12-48C: терминатор живёт в тест-фикстурах драйвера (прод-код
    // дженеричен над плоскостью — `P: FrameDispatch + TcpCarry +
    // StackPlane`).
    use crate::dns_pipeline::DnsAssembly;
    use crate::dns_runtime::ResolverInjections;
    use crate::provider_runtime::BoundRouting;
    use crate::tun_pipeline::DpiPlane;
    use crate::worker_session::WorkerSessionReport;
    use aeris_dns::{BootstrapResolver, DnsCache};
    use aeris_routing::{ChainRule, GroupSet, RuleProviderSet, RuleSource};
    use aeris_tun::TcpTerminator;
    use aeris_tun::{
        FakeTunDevice, InterfaceAddress, InterfaceRoute, RandomIss, TcpTerminationProfile,
    };
    use std::cell::RefCell;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::rc::Rc;
    use std::sync::mpsc;

    // ===== фейковые швы (D-54 — минимальные поверхности; прецеденты
    // фикстур: tun_session tests (рекордеры фаз), tun_runtime tests
    // (пауза-гейт), worker_session tests (диалеры)) =====

    /// The recording interface seam (tun_session-прецедент): каждый
    /// вызов в общий лог; именованный метод — внедрённый провал.
    struct RecordingIface {
        calls: Vec<String>,
        fail_method: Option<String>,
    }

    impl RecordingIface {
        fn ok(&mut self, name: &str) -> Result<(), String> {
            self.calls.push(name.to_owned());
            if self.fail_method.as_deref() == Some(name) {
                Err(format!("the {name} operation failed (injected)"))
            } else {
                Ok(())
            }
        }
    }

    impl InterfaceOps for RecordingIface {
        fn set_address(
            &mut self,
            _if_index: u32,
            _addr: IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.ok("set_address")
        }
        fn delete_address(
            &mut self,
            _if_index: u32,
            _addr: IpAddr,
            _prefix_len: u8,
        ) -> Result<(), String> {
            self.ok("delete_address")
        }
        fn add_route(
            &mut self,
            _if_index: u32,
            _dest: IpAddr,
            _prefix_len: u8,
            _next_hop: IpAddr,
            _metric: u32,
        ) -> Result<(), String> {
            self.ok("add_route")
        }
        fn delete_route(
            &mut self,
            _if_index: u32,
            _dest: IpAddr,
            _prefix_len: u8,
            _next_hop: IpAddr,
        ) -> Result<(), String> {
            self.ok("delete_route")
        }
        fn set_dns(&mut self, _if_index: u32, _servers: &[IpAddr]) -> Result<(), String> {
            self.ok("set_dns")
        }
        fn set_nlmtu(&mut self, _if_index: u32, _nlmtu: u32) -> Result<(), String> {
            self.ok("set_nlmtu")
        }
    }

    /// The stop-after-first-pause gate (tun_runtime-прецедент:
    /// детерминированный бюджет итераций без реальных задержек).
    struct StopAfterPause {
        stop: StopHandle,
    }

    impl crate::tun_runtime::IdlePause for StopAfterPause {
        fn pause(&mut self) {
            self.stop.stop();
        }
    }

    /// The never-called firewall seam (этот гейт WFP-фазу не
    /// проводит: входа нет — режим off; тип нужен только для
    /// вывода параметра `None`).
    struct NeverWfp;

    impl aeris_tun::WfpSessionOps for NeverWfp {
        fn apply_wfp(&mut self, _plan: &aeris_tun::WfpPlan) -> Result<(), String> {
            Err("the driver gate never applies WFP".to_owned())
        }
        fn teardown_wfp(&mut self) -> Result<(), String> {
            Err("the driver gate never tears down WFP".to_owned())
        }
    }

    /// The minimal wiring (tun_session_live_gates-прецедент — луп
    /// этого гейта решений маршрутизации не проверяет).
    fn minimal_wiring() -> TunWiring {
        TunWiring {
            inet4_address: aeris_tun::Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_addresses: Vec::new(),
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: Vec::new(),
            route_exclude_addresses_v6: Vec::new(),
            route_exclude_action: aeris_tun::RouteExcludeAction::Drop,
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    /// The interface plan fixture (tun_session-прецедент: один
    /// адрес + один маршрут; teardown разворачивает оба).
    fn iface_plan() -> InterfaceConfigPlan {
        InterfaceConfigPlan {
            if_index: 7,
            addresses: vec![InterfaceAddress {
                addr: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
                prefix_len: 24,
            }],
            routes: vec![InterfaceRoute {
                dest: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                prefix_len: 0,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)),
                metric: 25,
            }],
            dns: vec![],
            nlmtu: None,
        }
    }

    /// The DNS assembly fixture (worker_session-прецедент: пустой
    /// bootstrap — сокетов нет; отказывающий TLS-провайдер).
    fn dns_assembly() -> DnsAssembly {
        let injections = ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: std::sync::Arc::new(|| Err("no tls in unit test".to_owned())),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        };
        crate::dns_pipeline::assemble_dns(
            &aeris_config::ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse"),
            injections,
            &[],
        )
        .expect("assemble")
    }

    fn chain_of(rules: &[&str]) -> aeris_routing::RuleChain {
        aeris_routing::RuleChain::compile(
            &rules
                .iter()
                .map(|text| ChainRule::new((*text).to_owned(), RuleSource::User))
                .collect::<Vec<_>>(),
            &std::collections::BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("compile")
    }

    // ===== фейковые диалеры (worker_session-прецедент — этот гейт
    // трафик не гоняет: пустое кольцо) =====

    struct NeverSession;

    impl crate::tun_pipeline::TcpProxySession for NeverSession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    impl crate::tun_pipeline::UdpProxySession for NeverSession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    struct NeverDialer;

    impl ProxyDialer for NeverDialer {
        type Tcp = NeverSession;
        type Udp = NeverSession;
        fn dial_tcp(
            &mut self,
            _proxy: &str,
            _target: &crate::tun_pipeline::ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn dial_udp(
            &mut self,
            _proxy: &str,
            _target: &crate::tun_pipeline::ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Udp> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    impl crate::direct_leg::DirectTcpSession for NeverSession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    impl crate::direct_leg::DirectUdpSession for NeverSession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    struct NeverDirect;

    impl crate::direct_leg::DirectDialer for NeverDirect {
        type Tcp = NeverSession;
        type Udp = NeverSession;
        fn connect_tcp(&mut self, _dst_ip: IpAddr, _dst_port: u16) -> io::Result<Self::Tcp> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
        fn connect_udp(&mut self, _dst_ip: IpAddr, _dst_port: u16) -> io::Result<Self::Udp> {
            Err(io::Error::other("the driver gate never routes payloads"))
        }
    }

    // ===== фикстуры драйвера =====

    struct DriverFixture {
        device: FakeTunDevice,
        terminator: TcpTerminator,
    }

    fn driver_fixture() -> DriverFixture {
        let mut device = FakeTunDevice::new("aeris-driver0", 1500);
        device.start_session().expect("the session starts");
        let terminator = TcpTerminator::new(
            RandomIss,
            TcpTerminationProfile::default(),
            crate::tun_runtime::SystemClock::new(),
            RandomIss,
        );
        DriverFixture { device, terminator }
    }

    fn no_op_scheduler(_: Duration) {}

    // ===== тесты =====

    /// Полный офлайн-цикл (фаза-луп): (a) применён → луп выполнился
    /// → (г) разворот интерфейса; WFP-фазы пропущены (входа нет —
    /// режим off, контрактное решение 4 `tun_session`).
    #[test]
    fn drive_full_offline_cycle() {
        let mut fixture = driver_fixture();
        let dns = dns_assembly();
        let mut session = WorkerSession::compose(
            &dns,
            chain_of(&[]),
            GroupSet::default(),
            NeverDialer,
            NeverDirect,
            None,
        );
        let mut iface = RecordingIface {
            calls: Vec::new(),
            fail_method: None,
        };
        let stop = StopHandle::new();
        let mut pause = StopAfterPause { stop: stop.clone() };
        // Тик-период 0 — вырожденная легальная форма (детерминизм
        // грида без реального времени).
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let outcome = drive_live_session(
            fixture.device,
            minimal_wiring(),
            &mut iface,
            &iface_plan(),
            None::<&mut NeverWfp>,
            None,
            &mut no_op_scheduler,
            &mut fixture.terminator,
            &mut session,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert!(outcome.report.succeeded(), "полный цикл: {outcome:?}");
        assert_eq!(
            outcome.report.iface_apply,
            crate::tun_session::PhaseOutcome::Ok
        );
        assert!(outcome.report.loop_ran);
        assert!(outcome.stats.graceful, "выход — через паузу/стоп");
        // Порядок вызовов фазы (a): адрес → маршрут; flush разворачивает.
        assert_eq!(
            iface.calls,
            vec!["set_address", "add_route", "delete_route", "delete_address"]
        );
    }

    /// Потребление швов ЖИВЫМ лупом (12-12-i внутри драйвера):
    /// снимок, отправленный ДО прогона, применён на тик-гриде.
    #[test]
    fn drive_consumes_the_provider_snapshot_in_the_loop() {
        let mut fixture = driver_fixture();
        let dns = dns_assembly();
        let (tx, rx) = mpsc::channel();
        let mut session = WorkerSession::compose(
            &dns,
            chain_of(&["IP-CIDR,203.0.113.0/24,DIRECT"]),
            GroupSet::default(),
            NeverDialer,
            NeverDirect,
            Some(rx),
        );
        // Снимок (цепь REJECT) — ДО прогона.
        tx.send(std::sync::Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,REJECT"]),
            GroupSet::default(),
        )))
        .expect("send");
        let mut iface = RecordingIface {
            calls: Vec::new(),
            fail_method: None,
        };
        let stop = StopHandle::new();
        let mut pause = StopAfterPause { stop: stop.clone() };
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let outcome = drive_live_session(
            fixture.device,
            minimal_wiring(),
            &mut iface,
            &iface_plan(),
            None::<&mut NeverWfp>,
            None,
            &mut no_op_scheduler,
            &mut fixture.terminator,
            &mut session,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert!(outcome.report.succeeded());
        // Свап снят ЖИВЫМ лупом (накопитель швов пайплайна).
        assert_eq!(session.pipeline().stats().seam_swaps, 1);
        // DpiPlane по умолчанию — INACTIVE (ни наблюдателя, ни
        // ячейки-события: честное состояние, свап плоскости 0).
        assert_eq!(session.dpi_plane(), DpiPlane::Inactive);
        assert_eq!(session.pipeline().stats().seam_plane_swaps, 0);
    }

    /// Провал фазы (a): луп НЕ выполнялся (снимок дефолтный —
    /// итераций 0), отчёт честный (типовая диагностика фазы).
    #[test]
    fn drive_iface_failure_runs_no_loop() {
        let mut fixture = driver_fixture();
        let dns = dns_assembly();
        let mut session = WorkerSession::compose(
            &dns,
            chain_of(&[]),
            GroupSet::default(),
            NeverDialer,
            NeverDirect,
            None,
        );
        let mut iface = RecordingIface {
            calls: Vec::new(),
            fail_method: Some("add_route".to_owned()),
        };
        let stop = StopHandle::new();
        let mut pause = StopAfterPause { stop: stop.clone() };
        let config = RuntimeConfig::default();
        let outcome = drive_live_session(
            fixture.device,
            minimal_wiring(),
            &mut iface,
            &iface_plan(),
            None::<&mut NeverWfp>,
            None,
            &mut no_op_scheduler,
            &mut fixture.terminator,
            &mut session,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert!(!outcome.report.succeeded());
        assert_eq!(
            outcome.report.iface_apply,
            crate::tun_session::PhaseOutcome::Failed
        );
        assert!(!outcome.report.loop_ran, "луп не выполнялся");
        assert_eq!(outcome.stats.iterations, 0, "снимок лупа — дефолтный");
        assert!(!stop.is_stopped(), "пауза не вызывалась");
        // Отчёт сессии (делегат 12-12-i) — инертен (швы не тронуты).
        let report = session.apply_pending();
        assert_eq!(report, WorkerSessionReport::default());
    }

    // ===== AUD-T5-03: границы шва DPI — контракт порядка WFP =====

    /// Recording-шов firewall с ОБЩИМ логом (tun_session-прецедент
    /// — вариант: порядок WFP-вызовов ассертится ВМЕСТЕ с швом
    /// DPI — один лог).
    struct RecordingWfp {
        log: Rc<RefCell<Vec<String>>>,
        fail_apply: bool,
    }

    impl aeris_tun::WfpSessionOps for RecordingWfp {
        fn apply_wfp(&mut self, _plan: &aeris_tun::WfpPlan) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_apply".to_owned());
            if self.fail_apply {
                Err("the firewall apply failed (injected)".to_owned())
            } else {
                Ok(())
            }
        }
        fn teardown_wfp(&mut self) -> Result<(), String> {
            self.log.borrow_mut().push("wfp_teardown".to_owned());
            Ok(())
        }
    }

    /// Recording-шов DPI (фейк [`DpiPlaneSeam`](crate::
    /// dpi_runtime::DpiPlaneSeam) — порядок жизненного цикла
    /// относительно фазы WFP; тик-фаза НЕМАЯ — грид проверяется
    /// фикстурой `tun_runtime`).
    struct RecordingDpiSeam {
        log: Rc<RefCell<Vec<String>>>,
    }

    impl crate::dpi_runtime::DpiPlaneSeam for RecordingDpiSeam {
        fn dpi_start(&mut self) {
            self.log.borrow_mut().push("dpi_start".to_owned());
        }
        fn dpi_stop(&mut self) {
            self.log.borrow_mut().push("dpi_stop".to_owned());
        }
    }

    impl crate::dpi_runtime::DpiTickPhase for RecordingDpiSeam {
        fn on_tick(&mut self) {}
    }

    /// The firewall plan fixture (tun_session-прецедент: чистые
    /// данные — recording-шов их не читает).
    fn wfp_plan() -> WfpPlan {
        WfpPlan {
            persistent: false,
            sublayer: aeris_tun::SublayerDescriptor {
                display_name: "aeris-driver-test".to_string(),
                weight: 1,
            },
            filters: vec![],
        }
    }

    /// AUD-T5-03 (контракт `zapret_alignment` §3): старт DPI —
    /// ПОСЛЕ WFP-коммита, стоп — ДО сброса guard'а (kill switch
    /// в силе, пока DPI работает — окна утечки нет).
    #[test]
    fn drive_dpi_seam_orders_after_wfp_and_before_drain() {
        let mut fixture = driver_fixture();
        let dns = dns_assembly();
        let mut session = WorkerSession::compose(
            &dns,
            chain_of(&[]),
            GroupSet::default(),
            NeverDialer,
            NeverDirect,
            None,
        );
        let mut iface = RecordingIface {
            calls: Vec::new(),
            fail_method: None,
        };
        let log = Rc::new(RefCell::new(Vec::<String>::new()));
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            fail_apply: false,
        };
        let mut seam = RecordingDpiSeam {
            log: Rc::clone(&log),
        };
        let stop = StopHandle::new();
        let mut pause = StopAfterPause { stop: stop.clone() };
        // Тик-период 0 — вырожденная легальная форма (детерминизм
        // грида без реального времени).
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let outcome = drive_live_session(
            fixture.device,
            minimal_wiring(),
            &mut iface,
            &iface_plan(),
            Some(&mut wfp),
            Some(&wfp_plan()),
            &mut no_op_scheduler,
            &mut fixture.terminator,
            &mut session,
            &mut pause,
            &config,
            &stop,
            None,
            Some(&mut seam),
        );
        assert!(outcome.report.succeeded(), "полный цикл: {outcome:?}");
        assert!(outcome.report.loop_ran);
        // Порядок контракта: WFP-коммит → старт DPI → (луп) →
        // стоп DPI → WFP-тир (guard сбрасывается ПОСЛЕ возврата
        // из тела лупа — стоп шва предшествует тиру).
        assert_eq!(
            *log.borrow(),
            vec!["wfp_apply", "dpi_start", "dpi_stop", "wfp_teardown"],
            "порядок WFP↔DPI (контракт zapret_alignment §3)"
        );
    }

    /// AUD-T5-03 (контракт `zapret_alignment` §3 — fail-closed):
    /// отказ WFP НЕ достигает запуска захвата DPI (шов не тронут;
    /// луп не выполнялся).
    #[test]
    fn drive_wfp_failure_never_starts_dpi() {
        let mut fixture = driver_fixture();
        let dns = dns_assembly();
        let mut session = WorkerSession::compose(
            &dns,
            chain_of(&[]),
            GroupSet::default(),
            NeverDialer,
            NeverDirect,
            None,
        );
        let mut iface = RecordingIface {
            calls: Vec::new(),
            fail_method: None,
        };
        let log = Rc::new(RefCell::new(Vec::<String>::new()));
        let mut wfp = RecordingWfp {
            log: Rc::clone(&log),
            fail_apply: true,
        };
        let mut seam = RecordingDpiSeam {
            log: Rc::clone(&log),
        };
        let stop = StopHandle::new();
        let mut pause = StopAfterPause { stop: stop.clone() };
        let outcome = drive_live_session(
            fixture.device,
            minimal_wiring(),
            &mut iface,
            &iface_plan(),
            Some(&mut wfp),
            Some(&wfp_plan()),
            &mut no_op_scheduler,
            &mut fixture.terminator,
            &mut session,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            Some(&mut seam),
        );
        assert!(!outcome.report.succeeded());
        assert_eq!(
            outcome.report.firewall_apply,
            crate::tun_session::PhaseOutcome::Failed
        );
        assert!(!outcome.report.loop_ran, "луп не выполнялся");
        // Шов DPI НЕ тронут: старт не состоялся (отказ WFP не
        // достигает запуска захвата); тиру не было (guard не
        // снимает неприменённый план).
        assert_eq!(*log.borrow(), vec!["wfp_apply"]);
    }
}
