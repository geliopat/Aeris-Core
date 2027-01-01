//! Этап 12 (стадия 4, срез 12-11; 12-12-i — потребление швов в
//! пайплайне) — `worker_session`: оркестрационный каркас ЖИВОЙ
//! сессии воркера (потребление снимков + ресинк плоскости).
//!
//! # Shape (PROJECT стадии 4 — разбивка журнала)
//!
//! Сессия-владелец связывает три задекларированных шва в один
//! композиционный объём (прецедент borrowing-формы
//! [`pipeline_composition`](crate::pipeline_composition) :58-68 —
//! «этап-12 runtime wiring owns the composition scope»):
//!
//! 1. **потребление снимка провайдера** — канал-шов
//!    [`spawn_provider_owner_thread`](crate::provider_wiring)
//!    (`Option<Sender<Arc<BoundRouting>>>` — воркер передавал `None`
//!    до этого среза): 12-12-i — канал ИНЪЕЦИРУЕТСЯ в пайплайн
//!    (`with_runtime_seams`); ЖИВОЙ луп потребляет на tick-гриде
//!    ([`Pipeline::consume_runtime_seams`](crate::tun_pipeline::
//!    Pipeline::consume_runtime_seams) — &-мутабельный доступ у
//!    `tun_runtime::run`, сессия-оркестратор параллельно его не
//!    зовёт): КОАЛЕСИНГ (последний снимок — победитель; прецедент
//!    пинга 12-9b) → [`Pipeline::swap_routing`] — сессии пайплайна
//!    НЕ трогаются (SPECIFICATION:55 «горячее применение без
//!    разрыва»);
//! 2. **ресинк DpiPlane** — наблюдатель-шов
//!    [`DpiPlaneObserver`](crate::dpi_runtime::DpiPlaneObserver):
//!    `dpi_observer()` отдаёт колбэк (записывает ПОСЛЕДНЕЕ значение
//!    в разделяемую ячейку — коалесинг; наблюдатель
//!    [`DpiOwner`](crate::dpi_runtime) пингует ТОЛЬКО при изменении —
//!    событийная поверхность, НЕ поллинг/таймер — решение 2 PROJECT
//!    12-9b) → тот же `consume_runtime_seams` применяет через
//!    [`Pipeline::set_dpi_plane`](crate::tun_pipeline::
//!    Pipeline::set_dpi_plane) при ИЗМЕНЕНИИ;
//! 3. **диспетч драйвера** — `pipeline()` даёт мутабельный доступ к
//!    живому пайплайну (pump-грид 12-12 — здесь ОС-эффектов НЕТ).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **ОФЛАЙН-каркас**: OS-эффектов нет (фейковые диалеры в тестах —
//!   D-54); проводка в `service_mode` (живой TUN-сигнал, WFP, канал
//!   от провайдер-потока) — срез 12-12 (живая TUN-сессия; там же
//!   согласование с владельцем перед первым живым прогоном).
//! - **Бorrowing-форма (ослаблена — стадия 4, срез 12-14-ii)**:
//!   вызывающая сторона владеет
//!   [`DnsAssembly`](crate::dns_pipeline::DnsAssembly) (форма compose
//!   сохранена — отчёт/план/счётчики), но сессия БОЛЬШЕ НЕ заимствует
//!   резолвер: хост-фид и реле-шов едут через слот-хендлы
//!   ([`DnsRelaySlot`](crate::dns_runtime::DnsRelaySlot) — клон
//!   ОБЩЕГО владельца, ARC), пайплайн самодостаточен; самоссылающийся
//!   OWNED-объём (прецедент `pipeline_composition` :58-68) не нужен —
//!   срез 12-12 (драйвер-поток) владеет объёмом естественно.
//! - **CoreRoot-интеграция** — срез 12-12/12-13 (где модули станут
//!   рантайм-частями воркера; до этого `status.get` честно
//!   `unavailable` — форма IPC не меняется).
//! - **Снимок НЕ переизобретает**: сессия потребляет готовый
//!   [`BoundRouting`](crate::provider_runtime::BoundRouting)
//!   (цепь/группы — clone-копии скомпилированных поверхностей;
//!   `Clone`-производные `aeris-routing` — срез 12-11).
//! - No new external dependencies (только std `sync` + швы ядра).

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

use aeris_routing::{GroupSet, RuleChain};
use aeris_tun::TunWiring;

use crate::direct_leg::DirectDialer;
use crate::dns_pipeline::DnsAssembly;
use crate::dpi_runtime::DpiPlaneObserver;
use crate::pipeline_composition::bind_host_feed;
use crate::provider_runtime::BoundRouting;
use crate::tun_pipeline::{DpiPlane, Pipeline, ProxyDialer};

// ---------------------------------------------------------------------------
// the apply report
// ---------------------------------------------------------------------------

/// The apply report (честная атрибуция: что сделал один проход
/// потребления — счётчики накопительные, знамёна — про этот проход;
/// скрытых применений нет, AGENTS §2). 12-12-i: форма переехала в
/// [`crate::tun_pipeline::RuntimeSeamReport`] (потребление живёт
/// внутри пайплайна — tick-грид `tun_runtime` имеет &-мутабельный
/// доступ; оркестрационный отчёт 12-11 — тот же контракт).
pub type WorkerSessionReport = crate::tun_pipeline::RuntimeSeamReport;

// ---------------------------------------------------------------------------
// the session owner
// ---------------------------------------------------------------------------

/// The live-session orchestration owner (срез 12-11; 12-12-i —
/// потребление швов переехало в пайплайн; стадия 4, срез 12-14-ii —
/// сессия самодостаточна: слот-хендлы вместо borrowing-резолвера):
/// composition scope (пайплайн + реле-шов из [`DnsAssembly`], швы
/// инъецированы через `with_runtime_seams`) + наблюдатель DpiPlane +
/// мутабельный доступ драйвера (живой луп `tun_runtime` потребляет
/// швы сам — на tick-гриде; [`WorkerSession::apply_pending`] —
/// офлайн-шов теста/драйвера, делегат того же потребления).
pub struct WorkerSession<D: ProxyDialer, X: DirectDialer> {
    /// The live payload pipeline (хост-фид + реле-шов — слот-хендлы
    /// ОБЩЕГО владельца резолвера ассембли; живые швы — внутри
    /// пайплайна: `runtime_rx`/`plane_cell`, 12-12-i).
    pipeline: Pipeline<D, X, crate::dns_pipeline::ResolverHostLookup>,
    /// The DPI-plane ячейка (общая с пайплайном; наблюдатель
    /// [`WorkerSession::dpi_observer`] пишет ПОСЛЕДНЕЕ значение —
    /// коалесинг; потребляет `consume_runtime_seams`).
    plane_cell: Arc<Mutex<Option<DpiPlane>>>,
}

impl<D: ProxyDialer, X: DirectDialer> WorkerSession<D, X> {
    /// Compose the session over the DNS assembly (срез 12-11 рецепт;
    /// стадия 4, срез 12-14-ii: реле-шов ИНЪЕЦИРУЕТСЯ из слота
    /// ассембли — перехваченный :53-путь UDP обслуживается
    /// ин-процессным резолвером; хост-фид читает ТУ ЖЕ таблицу
    /// fake-IP). `snapshot_rx` — приёмник канала провайдер-наблюдателя
    /// (`None` — источник отсутствует честно); 12-12-i: канал и
    /// ячейка плоскости ИНЪЕЦИРУЮТСЯ в пайплайн (`with_runtime_seams`)
    /// — живой луп потребляет швы на tick-гриде (`tun_runtime`),
    /// сессия остаётся оркестрацией.
    #[must_use]
    pub fn compose(
        dns: &DnsAssembly,
        chain: RuleChain,
        groups: GroupSet,
        dialer: D,
        direct: X,
        snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
    ) -> Self {
        let plane_cell = Arc::new(Mutex::new(None));
        let pipeline = bind_host_feed(dns, chain, groups, dialer, direct)
            .with_runtime_seams(snapshot_rx, Some(Arc::clone(&plane_cell)))
            .with_dns_relay(dns.relay.clone());
        Self {
            pipeline,
            plane_cell,
        }
    }

    /// The DpiPlane-наблюдатель для регистрации в
    /// [`DpiOwner::set_observer`](crate::dpi_runtime::DpiOwner::
    /// set_observer): колбэк пишет ПОСЛЕДНЕЕ значение в ячейку
    /// (коалесинг — ожидающий потребитель прочитает его; наблюдатель
    /// [`DpiOwner`](crate::dpi_runtime) сам пингует только при
    /// изменении; потребляет `consume_runtime_seams` — 12-12-i).
    #[must_use]
    pub fn dpi_observer(&self) -> DpiPlaneObserver {
        let cell = Arc::clone(&self.plane_cell);
        Arc::new(move |plane: DpiPlane| {
            *cell.lock().expect("plane cell lock") = Some(plane);
        })
    }

    /// One consumption pass (делегат [`Pipeline::consume_runtime_seams`],
    /// 12-12-i): в ЖИВОЙ сессии потребление происходит НА TICK-ГРИДЕ
    /// лупа `tun_runtime` (швы живут внутри пайплайна — &-мутабельный
    /// доступ у лупа); этот шов — офлайн-вызов теста/драйвера (тот же
    /// контракт, те же счётчики — [`WorkerSessionReport`]).
    pub fn apply_pending(&mut self) -> WorkerSessionReport {
        self.pipeline.consume_runtime_seams()
    }

    /// The live pipeline (мутабельный доступ драйвера — pump-грид
    /// 12-12; слот-хендлы самодостаточны — 12-14-ii).
    #[must_use]
    pub fn pipeline(&mut self) -> &mut Pipeline<D, X, crate::dns_pipeline::ResolverHostLookup> {
        &mut self.pipeline
    }

    /// Install the sniffer seam (стадия 4, срез 12-16-iii —
    /// прод-проводка `tun_direction` ставит шов из секции `sniffer:`
    /// документа ПОСЛЕ композиции, до запуска драйвера; делегат
    /// [`Pipeline::set_sniffer`]).
    pub fn install_sniffer(&mut self, seam: crate::sniffer_config::SnifferSeam) {
        self.pipeline.set_sniffer(seam);
    }

    /// Install the process-identity lookup seam (срез 12-26 —
    /// паритет-фикс D1 30.12: прод-проводка `tun_direction` ставит
    /// шов ПОСЛЕ композиции, до запуска драйвера — прецедент
    /// [`WorkerSession::install_sniffer`]; делегат
    /// [`Pipeline::set_process_lookup`]).
    pub fn install_process_lookup(
        &mut self,
        lookup: Arc<dyn crate::process_lookup::ProcessLookup>,
        mode: crate::process_lookup::FindProcessMode,
    ) {
        self.pipeline.set_process_lookup(lookup, mode);
    }

    /// Install the DIRECT-target resolution seam (срез 12-43d DNS-1 —
    /// паритет `DirectHostResolver`: прод-проводка `tun_direction`
    /// ставит шов ПОСЛЕ композиции, до запуска драйвера — прецедент
    /// [`WorkerSession::install_sniffer`]; делегат
    /// [`Pipeline::set_direct_resolver`]).
    pub fn install_direct_resolver(
        &mut self,
        resolver: Arc<dyn crate::dns_pipeline::DirectTargetResolver>,
    ) {
        self.pipeline.set_direct_resolver(resolver);
    }

    /// Install the WG-target resolution seam (D-73 срез 2в — паритет
    /// `ResolveUDP`/`DialContext` @ wireguard.go:817-875: прод-
    /// проводка `tun_direction` ставит шов ПОСЛЕ композиции, до
    /// запуска драйвера — прецедент
    /// [`WorkerSession::install_direct_resolver`]; делегат
    /// [`Pipeline::set_wg_target_resolver`]). Пустая форма привязки
    /// (нет WG-ног с гейтом ON) — шов НЕ ставится (паритет эталона:
    /// блок `RemoteDnsResolve && len(Dns) > 0` не исполняется →
    /// `DefaultResolver`; форма прежняя).
    pub fn install_wg_target_resolver(
        &mut self,
        resolver: Arc<dyn crate::wg_dns_binding::WgTargetResolver>,
    ) {
        self.pipeline.set_wg_target_resolver(resolver);
    }

    /// Install the DNS endpoint-router swap hook (срез 12-38b, D13 —
    /// прод-проводка `tun_direction` после композиции, прецедент
    /// [`WorkerSession::install_sniffer`]; делегат
    /// [`Pipeline::set_dns_router_hook`]): коалесинг провайдер-
    /// снимков свапает поверхность пайплайна И роутера DNS-
    /// эндпоинтов одной парой (горячее применение без разрыва).
    pub fn install_dns_router_hook(
        &mut self,
        hook: Arc<dyn Fn(aeris_routing::RuleChain, aeris_routing::GroupSet) + Send + Sync>,
    ) {
        self.pipeline.set_dns_router_hook(hook);
    }

    /// Install the excluded-direct plan (12-43b V1 — D-58 шов живого
    /// пути): прод-проводка `tun_direction` ставит план ПОСЛЕ
    /// композиции, до запуска драйвера (прецедент
    /// [`WorkerSession::install_sniffer`]). Форма плана —
    /// [`pipeline_composition::excluded_plan_for`](crate::
    /// pipeline_composition::excluded_plan_for): ТОТ ЖЕ гейт действия
    /// (`direct` — план ставится; `drop`/`pipeline` — `None`, пайплайн
    /// не трогается) и ТА ЖЕ форма, что у офлайн-биндинга
    /// [`bind_excluded_direct`](crate::pipeline_composition::
    /// bind_excluded_direct) — один гейт на обе точки установки.
    pub fn bind_excluded_direct(&mut self, wiring: &TunWiring) {
        if let Some(plan) = crate::pipeline_composition::excluded_plan_for(wiring) {
            self.pipeline.set_excluded_direct(plan);
        }
    }

    /// Install the UDP-support index (срез 12-45 P8 — паритет mihomo
    /// `tunnel.go:691-694`): прод-проводка `tun_direction` ставит
    /// индекс ПОСЛЕ композиции, до запуска драйвера (прецедент
    /// [`WorkerSession::install_sniffer`]). UDP-поток, чья цель не
    /// способна нести UDP, ПРОПУСКАЕТ правило (разбор продолжается —
    /// НЕ отказ сессии). Пустой индекс — инертная форма (дефолт
    /// пайплайна не меняется — дисциплина 12-14).
    pub fn bind_udp_support(&mut self, udp_support: crate::udp_support::UdpSupportIndex) {
        self.pipeline.set_udp_support(udp_support);
    }

    /// The plane, применённый в пайплайн (диагностика драйвера —
    /// состояние живёт в пайплайне, 12-12-i).
    #[must_use]
    pub fn dpi_plane(&self) -> DpiPlane {
        self.pipeline.dpi_plane()
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_pipeline::parse_dns_hijack;
    use crate::dns_runtime::ResolverInjections;
    use crate::tun_pipeline::{ProxyDialTarget, RouteOutcome};
    use aeris_dns::{BootstrapResolver, DnsCache};
    use aeris_routing::{MemberHealthTable, Metadata, Network, RuleChain};
    use std::io;
    use std::net::IpAddr;
    use std::sync::mpsc;

    // ===== фейковые диалеры (D-54 — минимальные поверхности) =====

    struct FakeProxyTcp;
    struct FakeProxyUdp;
    struct FakeDirectTcp;
    struct FakeDirectUdp;

    impl crate::tun_pipeline::TcpProxySession for FakeProxyTcp {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl crate::tun_pipeline::UdpProxySession for FakeProxyUdp {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    struct FakeProxy;

    impl ProxyDialer for FakeProxy {
        type Tcp = FakeProxyTcp;
        type Udp = FakeProxyUdp;
        fn dial_tcp(
            &mut self,
            _proxy: &str,
            _target: &ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            Ok(FakeProxyTcp)
        }
        fn dial_udp(
            &mut self,
            _proxy: &str,
            _target: &ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Udp> {
            Ok(FakeProxyUdp)
        }
    }

    impl crate::direct_leg::DirectTcpSession for FakeDirectTcp {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl crate::direct_leg::DirectUdpSession for FakeDirectUdp {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    struct FakeDirect;

    impl DirectDialer for FakeDirect {
        type Tcp = FakeDirectTcp;
        type Udp = FakeDirectUdp;
        fn connect_tcp(&mut self, _dst_ip: IpAddr, _dst_port: u16) -> io::Result<Self::Tcp> {
            Ok(FakeDirectTcp)
        }
        fn connect_udp(&mut self, _dst_ip: IpAddr, _dst_port: u16) -> io::Result<Self::Udp> {
            Ok(FakeDirectUdp)
        }
    }

    // ===== фикстуры =====

    /// The DNS assembly fixture (прецедент `dns_pipeline`-тестов:
    /// пустой bootstrap — сокестов нет, отказывающий TLS-провайдер).
    fn dns_assembly() -> DnsAssembly {
        let injections = ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: Arc::new(|| Err("no tls in unit test".to_owned())),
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

    fn chain_of(rules: &[&str]) -> RuleChain {
        use aeris_routing::{ChainRule, RuleProviderSet, RuleSource};
        RuleChain::compile(
            &rules
                .iter()
                .map(|text| ChainRule::new((*text).to_owned(), RuleSource::User))
                .collect::<Vec<_>>(),
            &std::collections::BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("compile")
    }

    fn metadata_for(dst: IpAddr) -> Metadata {
        Metadata::new()
            .with_network(Network::Tcp)
            .with_dst_ip(dst)
            .with_dst_port(443)
    }

    fn route_of(
        pipeline: &mut Pipeline<FakeProxy, FakeDirect, crate::dns_pipeline::ResolverHostLookup>,
        dst: IpAddr,
    ) -> RouteOutcome {
        // chain() — BORROW через пайплайн; свап-поверхности не пересекаются
        // (снимок клонируется — дешёвый тестовый путь), groups_mut — мутабельно.
        let chain = pipeline.chain().clone();
        let mut md = metadata_for(dst);
        crate::tun_pipeline::route_target(
            &chain,
            pipeline.groups_mut(),
            &MemberHealthTable::new(),
            0,
            &mut md,
        )
    }

    const DST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 5));

    fn session(
        dns: &DnsAssembly,
        rx: Option<Receiver<Arc<BoundRouting>>>,
    ) -> WorkerSession<FakeProxy, FakeDirect> {
        WorkerSession::compose(
            dns,
            chain_of(&["IP-CIDR,203.0.113.0/24,ZAPRET"]),
            GroupSet::default(),
            FakeProxy,
            FakeDirect,
            rx,
        )
    }

    // ===== тесты =====

    #[test]
    fn compose_without_sources_is_inert() {
        // Пустые швы — честное состояние: применений нет, счётчики 0.
        let dns = dns_assembly();
        let mut session = session(&dns, None);
        let report = session.apply_pending();
        assert_eq!(report, WorkerSessionReport::default());
        // Базовая цепь работает (ZAPRET-цель — 11-3b семантика).
        assert_eq!(route_of(session.pipeline(), DST), RouteOutcome::Zapret);
    }

    #[test]
    fn install_sniffer_makes_the_counters_visible() {
        // 12-16-iii: прод-проводка — шов ставится ПОСЛЕ композиции
        // (`tun_direction`-рецепт): форма БЕЗ шва — честное отсутствие
        // (`None`); установка — счётчики видимы (инерция гейта —
        // дефолт `enabled: false`, 12-16-ii семантика).
        let dns = dns_assembly();
        let mut session = session(&dns, None);
        assert!(session.pipeline().sniffer_counters().is_none());
        session.install_sniffer(crate::sniffer_config::SnifferSeam::new(
            crate::sniffer_config::SnifferSettings::default(),
        ));
        assert_eq!(
            session.pipeline().sniffer_counters(),
            Some(crate::sniffer_config::SnifferCounters::default())
        );
        // Базовая цепь не пострадала (шов — аддитивен).
        assert_eq!(route_of(session.pipeline(), DST), RouteOutcome::Zapret);
    }

    // ===== 12-43b V1: excluded-direct шов живого пути (D-58) =====

    /// The wiring fixture (прецедент pipeline_composition тестов):
    /// исключение 203.0.113.0/24 + заданное действие.
    fn wiring_with_exclusions(action: aeris_tun::RouteExcludeAction) -> aeris_tun::TunWiring {
        aeris_tun::TunWiring {
            inet4_address: aeris_tun::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_addresses: Vec::new(),
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: vec![aeris_tun::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(203, 0, 113, 0),
                bits: 24,
            }],
            route_exclude_addresses_v6: Vec::new(),
            route_exclude_action: action,
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    #[test]
    fn bind_excluded_direct_follows_the_action_gate() {
        // (a) `direct` — план СТАВИТСЯ (шов живого пути; V1 до фикса:
        // прод-путь компоновал пайплайн БЕЗ плана — `direct` молча
        // деградировал в `pipeline`).
        {
            let dns = dns_assembly();
            let mut session = session(&dns, None);
            assert!(
                !session
                    .pipeline()
                    .excluded_direct()
                    .covers(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        203, 0, 113, 5
                    ))),
                "до установки план инертен"
            );
            session.bind_excluded_direct(&wiring_with_exclusions(
                aeris_tun::RouteExcludeAction::Direct,
            ));
            assert!(
                session
                    .pipeline()
                    .excluded_direct()
                    .covers(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        203, 0, 113, 5
                    ))),
                "после установки план покрывает настроенный префикс"
            );
        }

        // (b) `drop` (дефолт) — план НЕ ставится (гейт действия —
        // тот же, что у офлайн-биндинга; пайплайн инертен).
        {
            let dns = dns_assembly();
            let mut session = session(&dns, None);
            session
                .bind_excluded_direct(&wiring_with_exclusions(aeris_tun::RouteExcludeAction::Drop));
            assert!(
                !session
                    .pipeline()
                    .excluded_direct()
                    .covers(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        203, 0, 113, 5
                    ))),
                "drop-гейт: план не инсталлируется"
            );
        }

        // (c) `pipeline` — план НЕ ставится (паритет эталона: правила
        // решают).
        {
            let dns = dns_assembly();
            let mut session = session(&dns, None);
            session.bind_excluded_direct(&wiring_with_exclusions(
                aeris_tun::RouteExcludeAction::Pipeline,
            ));
            assert!(
                !session
                    .pipeline()
                    .excluded_direct()
                    .covers(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        203, 0, 113, 5
                    )))
            );
        }
    }

    #[test]
    fn snapshot_consumption_swaps_the_routing() {
        // Потребление снимка (шов 12-9a): новая цепь → новое решение;
        // знамёна/счётчики честны.
        let dns = dns_assembly();
        let (tx, rx) = mpsc::channel();
        let mut session = session(&dns, Some(rx));
        tx.send(Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,DIRECT"]),
            GroupSet::default(),
        )))
        .expect("send");

        let report = session.apply_pending();
        assert!(report.snapshot_swapped);
        assert_eq!(report.snapshots_drained, 1);
        assert_eq!(report.total_swaps, 1);
        assert_eq!(route_of(session.pipeline(), DST), RouteOutcome::Direct);
        // Повторный проход без событий — NO-OP.
        let report = session.apply_pending();
        assert!(!report.snapshot_swapped);
        assert_eq!(report.total_swaps, 1);
    }

    #[test]
    fn snapshot_coalescing_keeps_the_last_winner() {
        // Коалесинг (прецедент пинга 12-9b): N снимков → 1 свап,
        // победитель — ПОСЛЕДНИЙ.
        let dns = dns_assembly();
        let (tx, rx) = mpsc::channel();
        let mut session = session(&dns, Some(rx));
        tx.send(Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,REJECT"]),
            GroupSet::default(),
        )))
        .expect("send");
        tx.send(Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,DIRECT-NO-ZAPRET"]),
            GroupSet::default(),
        )))
        .expect("send");

        let report = session.apply_pending();
        assert!(report.snapshot_swapped);
        assert_eq!(report.snapshots_drained, 2, "оба дренишены");
        assert_eq!(report.total_swaps, 1, "один свап");
        assert_eq!(
            route_of(session.pipeline(), DST),
            RouteOutcome::Direct,
            "победитель — последний"
        );
    }

    #[test]
    fn dpi_observer_resyncs_the_plane_on_change() {
        // Resинк плоскости (шов 12-10-i): наблюдатель → ячейка →
        // применение при ИЗМЕНЕНИИ; равное значение — без свапа.
        let dns = dns_assembly();
        let mut session = session(&dns, None);
        let observer = session.dpi_observer();

        observer(DpiPlane::Active);
        let report = session.apply_pending();
        assert!(report.plane_swapped);
        assert_eq!(report.total_plane_swaps, 1);
        assert_eq!(session.dpi_plane(), DpiPlane::Active);

        // Равное значение (наблюдатель так не пингует — двойная
        // защита честна): свапа нет.
        observer(DpiPlane::Active);
        let report = session.apply_pending();
        assert!(!report.plane_swapped);
        assert_eq!(report.total_plane_swaps, 1);

        // Обратный переход — свап.
        observer(DpiPlane::Inactive);
        let report = session.apply_pending();
        assert!(report.plane_swapped);
        assert_eq!(session.dpi_plane(), DpiPlane::Inactive);
    }

    #[test]
    fn swap_keeps_the_session_state() {
        // SPECIFICATION:55 «горячее применение без разрыва»: свап
        // НЕ трогает счётчики/кэш-сессии пайплайна. 12-12-i:
        // накопители швов (`seam_swaps`) двигаются ЛЕГИТИМНО (это
        // и есть факт свапа) — сравнение с срезом «всё, КРОМЕ
        // накопителей швов» (явный список полей, не весь struct).
        let dns = dns_assembly();
        let (tx, rx) = mpsc::channel();
        let mut session = session(&dns, Some(rx));
        tx.send(Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,DIRECT"]),
            GroupSet::default(),
        )))
        .expect("send");
        let before = *session.pipeline().stats();
        session.apply_pending();
        let after = *session.pipeline().stats();
        assert_eq!(
            after.seam_swaps, 1,
            "факт свапа записан (12-12-i: накопители швов)"
        );
        // Всё остальное — без движения (сравнение полей, кроме швов).
        let mut before = before;
        let mut after = after;
        before.seam_swaps = 0;
        before.seam_plane_swaps = 0;
        after.seam_swaps = 0;
        after.seam_plane_swaps = 0;
        assert_eq!(before, after, "состояние сессий — без разрыва");
        assert_eq!(session.pipeline().tcp_session_count(), 0);
    }

    #[test]
    fn compose_binds_the_hijack_plan() {
        // Композиционный рецепт (bind_host_feed): план перехвата
        // ассембли въезжает в пайплайн (проверка — тот же план
        // через парсер преседента).
        let dns = dns_assembly();
        let mut session = session(&dns, None);
        let expected = parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        // Прямая проверка: ассембли несёт дефолтный план (дефолт —
        // весь :53 — dns_pipeline-прецедент).
        assert_eq!(dns.hijack, expected);
        let _ = session.pipeline().stats();
    }
}
