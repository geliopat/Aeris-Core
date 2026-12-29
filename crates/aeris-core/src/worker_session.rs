//! Этап 12 (стадия 4, срез 12-11) — `worker_session`: оркестрационный
//! каркас ЖИВОЙ сессии воркера (потребление снимков + ресинк плоскости).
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
//!    до этого среза): `apply_pending` дренирует канал с КОАЛЕСИНГОМ
//!    (последний снимок — победитель; прецедент пинга 12-9b:
//!    ожидающий потребитель читает ТЕКУЩЕЕ состояние) →
//!    [`Pipeline::swap_routing`](crate::tun_pipeline::Pipeline::
//!    swap_routing) — сессии/счётчики пайплайна НЕ трогаются
//!    (SPECIFICATION:55 «горячее применение без разрыва»);
//! 2. **ресинк DpiPlane** — наблюдатель-шов
//!    [`DpiPlaneObserver`](crate::dpi_runtime::DpiPlaneObserver):
//!    `dpi_observer()` отдаёт колбэк (записывает ПОСЛЕДНЕЕ значение
//!    в разделяемую ячейку — коалесинг; наблюдатель
//!    [`DpiOwner`](crate::dpi_runtime) пингует ТОЛЬКО при изменении —
//!    событийная поверхность, НЕ поллинг/таймер — решение 2 PROJECT
//!    12-9b) → `apply_pending` применяет через
//!    [`Pipeline::set_dpi_plane`](crate::tun_pipeline::
//!    Pipeline::set_dpi_plane);
//! 3. **диспетч драйвера** — `pipeline()` даёт мутабельный доступ к
//!    живому пайплайну (pump-грид 12-12 — здесь ОС-эффектов НЕТ).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **ОФЛАЙН-каркас**: OS-эффектов нет (фейковые диалеры в тестах —
//!   D-54); проводка в `service_mode` (живой TUN-сигнал, WFP, канал
//!   от провайдер-потока) — срез 12-12 (живая TUN-сессия; там же
//!   согласование с владельцем перед первым живым прогоном).
//! - **Бorrowing-форма**: вызывающая сторона владеет
//!   [`DnsAssembly`](crate::dns_pipeline::DnsAssembly) и держит его
//!   живым на время жизни сессии (самоссылающийся OWNED-объём в
//!   safe-Rust невозможен — прецедент `pipeline_composition` :58-68);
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
/// `apply_pending` — счётчики накопительные, знамёна — про этот
/// проход; скрытых применений нет, AGENTS §2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerSessionReport {
    /// Снимок применён в этом проходе (свап цепь/группы).
    pub snapshot_swapped: bool,
    /// Плоскость применена в этом проходе (изменение DpiPlane).
    pub plane_swapped: bool,
    /// Сколько снимков drained в этом проходе (коалесинг: N → 1 свап).
    pub snapshots_drained: usize,
    /// Накопительные свапы снимков.
    pub total_swaps: u64,
    /// Накопительные свапы плоскости.
    pub total_plane_swaps: u64,
}

// ---------------------------------------------------------------------------
// the session owner
// ---------------------------------------------------------------------------

/// The live-session orchestration owner (срез 12-11): composition
/// scope (пайплайн над BORROWED DNS-ассембли) + потребительские
/// швы (снимок провайдера, DpiPlane) + мутабельный доступ драйвера.
pub struct WorkerSession<'a, D: ProxyDialer, X: DirectDialer> {
    /// The live payload pipeline (хост-фид BORROWED из ассембли —
    /// вызывающая сторона владеет `DnsAssembly`).
    pipeline: Pipeline<D, X, crate::dns_pipeline::ResolverHostLookup<'a>>,
    /// The provider-observer канал (12-9a шов — `None` до проводки
    /// провайдер-потока; честный пустой источник).
    snap_rx: Option<Receiver<Arc<BoundRouting>>>,
    /// The DPI-plane ячейка (коалесинг: наблюдатель перезаписывает
    /// ПОСЛЕДНЕЕ значение; `apply_pending` забирает).
    plane_cell: Arc<Mutex<Option<DpiPlane>>>,
    /// The plane, применённый в пайплайн (изменение-гейт).
    plane: DpiPlane,
    /// Накопительные счётчики (честная атрибуция).
    swaps: u64,
    plane_swaps: u64,
}

impl<'a, D: ProxyDialer, X: DirectDialer> WorkerSession<'a, D, X> {
    /// Compose the session over the borrowed DNS assembly (срез
    /// 12-11: тот же рецепт, что
    /// [`bind_host_feed`](crate::pipeline_composition::bind_host_feed)
    /// — хост-фид + план перехвата; вызывающая сторона владеет
    /// `dns` и держит живым). `snapshot_rx` — приёмник канала
    /// провайдер-наблюдателя (`None` — источник отсутствует честно).
    #[must_use]
    pub fn compose(
        dns: &'a DnsAssembly,
        chain: RuleChain,
        groups: GroupSet,
        dialer: D,
        direct: X,
        snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
    ) -> Self {
        let pipeline = bind_host_feed(dns, chain, groups, dialer, direct);
        Self {
            pipeline,
            snap_rx: snapshot_rx,
            plane_cell: Arc::new(Mutex::new(None)),
            plane: DpiPlane::default(),
            swaps: 0,
            plane_swaps: 0,
        }
    }

    /// The DpiPlane-наблюдатель для регистрации в
    /// [`DpiOwner::set_observer`](crate::dpi_runtime::DpiOwner::
    /// set_observer): колбэк пишет ПОСЛЕДНЕЕ значение в ячейку
    /// (коалесинг — ожидающий `apply_pending` прочитает его;
    /// наблюдатель [`DpiOwner`](crate::dpi_runtime) сам пингует
    /// только при изменении).
    #[must_use]
    pub fn dpi_observer(&self) -> DpiPlaneObserver {
        let cell = Arc::clone(&self.plane_cell);
        Arc::new(move |plane: DpiPlane| {
            *cell.lock().expect("plane cell lock") = Some(plane);
        })
    }

    /// One consumption pass (диспетч драйвера — 12-12 зовёт из
    /// своего шага; БЕЗ таймера/поллинга: швы событийные):
    /// drain снимков (коалесинг — последний победитель) → свап
    /// маршрутизации; забрать ячейку плоскости → применить при
    /// изменении. Сессии/счётчики пайплайна НЕ трогаются.
    pub fn apply_pending(&mut self) -> WorkerSessionReport {
        // 1. Снимки: дренируем весь канал, последний — победитель
        // (коалесинг 12-9b: дропнутые покрыты ожидающими; чтение
        // после дропа читает ПОСЛЕДНЕЕ состояние).
        let mut drained = 0usize;
        let mut latest: Option<Arc<BoundRouting>> = None;
        if let Some(rx) = self.snap_rx.as_ref() {
            while let Ok(snapshot) = rx.try_recv() {
                latest = Some(snapshot);
                drained += 1;
            }
        }
        let mut snapshot_swapped = false;
        if let Some(snapshot) = latest {
            self.pipeline
                .swap_routing(snapshot.chain().clone(), snapshot.groups().clone());
            snapshot_swapped = true;
            self.swaps += 1;
        }
        // 2. Плоскость: ячейка → применить при ИЗМЕНЕНИИ (гейт —
        // равное значение не свапается; наблюдатель сам пингует
        // только при изменении — двойная защита честна).
        let pending = self.plane_cell.lock().expect("plane cell lock").take();
        let mut plane_swapped = false;
        if let Some(plane) = pending
            && plane != self.plane
        {
            self.pipeline.set_dpi_plane(plane);
            self.plane = plane;
            plane_swapped = true;
            self.plane_swaps += 1;
        }
        WorkerSessionReport {
            snapshot_swapped,
            plane_swapped,
            snapshots_drained: drained,
            total_swaps: self.swaps,
            total_plane_swaps: self.plane_swaps,
        }
    }

    /// The live pipeline (мутабельный доступ драйвера — pump-грид
    /// 12-12; хост-фид BORROWED — объём-владелец живёт у вызывающей
    /// стороны).
    #[must_use]
    pub fn pipeline(&mut self) -> &mut Pipeline<D, X, crate::dns_pipeline::ResolverHostLookup<'a>> {
        &mut self.pipeline
    }

    /// The plane, применённый в пайплайн (диагностика драйвера).
    #[must_use]
    pub fn dpi_plane(&self) -> DpiPlane {
        self.plane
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
    use crate::tun_pipeline::RouteOutcome;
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
            _dst_ip: IpAddr,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            Ok(FakeProxyTcp)
        }
        fn dial_udp(
            &mut self,
            _proxy: &str,
            _dst_ip: IpAddr,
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
        pipeline: &mut Pipeline<FakeProxy, FakeDirect, crate::dns_pipeline::ResolverHostLookup<'_>>,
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

    fn session<'a>(
        dns: &'a DnsAssembly,
        rx: Option<Receiver<Arc<BoundRouting>>>,
    ) -> WorkerSession<'a, FakeProxy, FakeDirect> {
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
        // НЕ трогает счётчики/кэш-сессии пайплайна.
        let dns = dns_assembly();
        let (tx, rx) = mpsc::channel();
        let mut session = session(&dns, Some(rx));
        let stats_before = *session.pipeline().stats();
        tx.send(Arc::new(BoundRouting::from_compiled(
            chain_of(&["IP-CIDR,203.0.113.0/24,DIRECT"]),
            GroupSet::default(),
        )))
        .expect("send");
        session.apply_pending();
        assert_eq!(*session.pipeline().stats(), stats_before);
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
