//! Этап 12 (стадия 4, срез 12-12-iv) — `tun_direction`: направление
//! ЖИВОЙ TUN-сессии в воркере — третье направление-владелец по
//! рецепту NTP (12-6b) / провайдера (12-9b): канал после
//! УСПЕШНОГО `core.config.sync`, диспетч НЕ ждёт сессию.
//!
//! # Shape
//!
//! [`spawn_tun_direction`] — (десктоп-ручка, поток-директор):
//!
//! 1. **директор-поток**: на каждой полученной генерации —
//!    ReCreate (стоп ПРЕДЫДУЩЕЙ сессии: `stop.stop()` + `join` —
//!    прецедент `NtpOwner::apply` drop-ПЕРЕД-спавном); выход при
//!    закрытии канала (воркер-экзит) → стоп последней сессии →
//!    join. Генерация — [`AppliedSnapshot`] (документ + ОБЩИЙ
//!    реестр пер-нодовых пулов: одна генерация = один реестр для
//!    ВСЕХ потребителей — паритет-фоллоу-аут 5б, решения владельца
//!    01.01 узлы 5/6). Спавнер сессии — ДЖЕНЕРИК-ШОВ (D-54): прод
//!    спавнит поток-владельца, тесты инъецируют фейковую сессию
//!    ([`director_loop`] — порядок последователен и детерминирован
//!    без OS-эффектов);
//! 2. **поток-сессии** (D-g21: устройство и луп делят ОДИН поток —
//!    wintun-хендлы `!Send`): ([`run_session`]) — честные скапы
//!    ДО OS-эффектов (нет tun-секции / `enable: false` — сессии
//!    нет, воркер продолжается; wintun.dll отказала — доставка
//!    инсталлятором, этап 15/GUI-репо — решение владельца 29.12)
//!    → устройство (рецепт `tun wg` CLI: разрешение библиотеки
//!    (TOFU-пины WINTUN-SEC-1 — общий `resolve_wintun_library`),
//!    лог-мост, occupied-энумерация, `resolve_device_name`,
//!    старт) → пробы хоста → `assemble_vpn_session` → DNS-бундл
//!    (`dns_bundle` + `assemble_dns`; LAN-проба — 12-14-i:
//!    `probe_lan_addresses` инжектирует адреса интерфейсов) → прод-диалер
//!    (`compose_nodes` + системный траст TLS + транспорт + свой
//!    рантайм — владелец живёт дольше диалера) → `WorkerSession`
//!    → `drive_live_session` (дисциплина слива — в драйвере:
//!    адаптер ПОСЛЕДНЕЕ);
//! 3. **честный статус**: `Arc<AtomicU8>`-состояние (сессия-поток
//!    ставит `RUNNING` ПРЕД запуском лупа, `IDLE` — на выходе;
//!    грубая честная форма без переходных кодов — опрос службы
//!    грубый); `service_mode::worker_status` читает его (форма
//!    wire НЕ меняется — PROJECT-решение 4);
//! 4. **DPI-планирование (срез 12-13)**: `DpiOwner` живёт ВНУТРИ
//!    потока-сессии (поколение = сессия): наблюдатель —
//!    `WorkerSession::dpi_observer()` (ячейка `plane_cell`,
//!    потребление — tick-грид лупа, 12-12-i); WinDivert-библиотека
//!    — `resolve_windivert_library` (территория композиции
//!    `core_root`); статус DPI — НЕЗАВИСИМЫЙ (`dpi_running` /
//!    `dpi_failed` в ручке; AGENTS §2 «VPN/DPI независимы»):
//!    отказ резолвера/движка — DPI честно `failed`, сессия
//!    продолжается; невалидная форма `zapret:` — честный отказ
//!    сессии (конфиг-ошибка видима); нет секции — модуль НЕ
//!    ставится (kill-switch прецедент), DPI честно `unavailable`.
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - шов наблюдателя провайдера СВЯЗАН (срез 12-23 — B-проводка):
//!   роутер [`ProviderRoutingRouter`] приезжает из `service_mode`;
//!   директор меняет sender-слот ПЕРЕД спавном каждой генерации
//!   (жизненный цикл tx между генерациями решён роутером, не
//!   сессией; устаревший sender дропает честно); `None` —
//!   провайдер-направление отсутствует (честный пропуск: сессия
//!   компонуется без шва снимков);
//! - LAN-проба — 12-14-i (реализовано: `probe_lan_addresses`
//!   инжектирует адреса интерфейсов; фильтр не-loopback/не-link-
//!   local — решение развёртки `lan_ip`);
//! - доставка wintun.dll — этап 15 (до неё разрешение библиотеки
//!   отказывает — честный скап); доставка WinDivert.dll + драйвера
//!   `WinDivert64.sys` — R10-D3 (до неё резолвер отказывает — DPI
//!   честно `failed`, сессия продолжается);
//! - живой прогон с трафиком — ТОЛЬКО после согласования
//!   владельца (FlClashZ): офлайн-тесты этого модуля не создают
//!   адаптеров (конфиг-гейты — до OS-эффектов; спавнер — шов).
//!
//! No new external dependencies; no new graph edges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_dpi::lua_runtime::DlogSink;
use aeris_tun::{
    DEFAULT_TUN_MTU, DeviceStartRequest, FrameDispatch, IphlpapiInterfaceOps, KillSwitchMode,
    RandomIss, TcpTerminationProfile, TcpTerminator, WfpRuntimeSession, WintunTunDevice,
    resolve_device_name,
};

use crate::core_root::{ModuleState, WindowsDpiModule, resolve_windivert_library};
use crate::dns_bundle::compose_resolver_injections;
use crate::dns_config::map_from_document;
use crate::dns_direction::{DnsDirection, DnsMachineRecipe};
use crate::dns_pipeline::assemble_dns;
use crate::dpi_runtime::{DpiOwner, DpiPlaneObserver, DpiPlaneSeam, DpiTickPhase};
use crate::node_composition::compose_nodes;
use crate::node_pools::{AppliedSnapshot, NodePoolRegistry};
use crate::provider_runtime::BoundRouting;
use crate::provider_wiring::ProviderRoutingRouter;
use crate::sniffer_config::{SnifferSeam, SnifferSettings};
use crate::system_stack::{DEFAULT_NAT_TIMEOUT_MS, SystemStack, SystemStackTuning};
use crate::tun_bridge::VlessTunDialer;
use crate::tun_command::map_raw_tun;
use crate::tun_pipeline::TcpCarry;
use crate::tun_runtime::{
    RuntimeConfig, StackPlane, StopHandle, SystemClock, SystemPause, occupied_adapter_names,
    udp_idle_horizon_from_seconds,
};
use crate::tun_wg_command::resolve_wintun_library;
use crate::vpn_session_builder::{assemble_vpn_session, resolve_vpn_host_probes};
use crate::worker_runtime::drive_live_session;
use crate::worker_session::WorkerSession;
use crate::zapret_outbound::{CoreLogSink, ZapretSettings};

/// The coarse honest state codes (переходные коды не вводятся —
/// опрос службы грубый; [`RuntimeModuleState`](aeris_ipc::runtime::
/// RuntimeModuleState)-маппинг читает только этот признак).
const STATE_IDLE: u8 = 0;
const STATE_RUNNING: u8 = 1;

/// The coarse honest DPI state codes (срез 12-13 — НЕЗАВИСИМЫЙ
/// признак: DPI-движок — равный компонент сессии, AGENTS §2;
/// маппинг `service_mode::worker_status` читает этот признак).
const DPI_STATE_ABSENT: u8 = 0;
const DPI_STATE_RUNNING: u8 = 1;
const DPI_STATE_FAILED: u8 = 2;

/// AUD-T5-03/T5-04: шов плоскости DPI ЖИВОЙ сессии — жизненный
/// цикл (старт/стоп) + тик-фаза честного статуса.
///
/// Точки вызова (контракт `zapret_alignment` §3, AUD-T5-03):
/// [`DpiPlaneSeam::dpi_start`] — ПОСЛЕ WFP-коммита, до лупа
/// (отказ WFP не достигает запуска захвата — fail-closed);
/// [`DpiPlaneSeam::dpi_stop`] — ПОСЛЕ лупа, ДО сброса DrainGuard
/// (kill switch в силе, пока DPI работает — окна утечки нет).
/// [`DpiTickPhase::on_tick`] (AUD-T5-04): спонтанная смерть цикла
/// движка (bQuit-щит / закрытие транспорта) меняет честное
/// состояние модуля ВНЕ apply-циклов — фаза пингует (1)
/// наблюдатель плоскости (атрибуция ZAPRET→DIRECT,
/// CONFIGURATION:81) и (2) сессионную ячейку `dpi_state`
/// (признак `TunDirectionHandle` — сервисный статус
/// `worker_status`). NO-OP без изменения — сравнение состояний
/// дешёвое, работа только на переходе.
struct SessionDpiPlane<'a> {
    /// Владелец движка — рождён вызывающей стороной (прод-резолв
    /// DLL + прод-модуль — [`build_dpi_owner`]; тестовый фейк —
    /// шов D-54); `None` — резолв DLL отклонён (ветвь резолва —
    /// на вызывающей стороне: диагностика + ячейка FAILED).
    owner: Option<DpiOwner>,
    /// Документ генерации (настройки движка — на старте).
    document: &'a ConfigDocument,
    /// Сессионная ячейка плоскости (общая с хэндлом направления).
    dpi_state: &'a AtomicU8,
    /// AUD-T5-15: вход K1 диагностики выравнивания — режим
    /// Kill Switch в силе (полная сессия — из ассембли; сессионная-
    /// без-TUN форма — из документа, тот же источник).
    kill_switch_mode: KillSwitchMode,
    /// AUD-T5-15: вход K3 — TUN-нога ZAPRET сконфигурирована
    /// (полная сессия — статический обход поверхности маршрутизации
    /// ДО консюма композицией; сессионная-без-TUN форма — честно
    /// `false`: TUN-пайплайна в форме нет).
    tun_zapret_leg_active: bool,
    /// Последнее НАБЛЮДЕННОЕ состояние (переход-детектор; `None` —
    /// движок не стартовал: фаза инертна).
    last: Option<ModuleState>,
}

impl DpiPlaneSeam for SessionDpiPlane<'_> {
    /// AUD-T5-03: запуск захвата — ПОСЛЕ WFP-коммита (граница
    /// тела лупа [`DpiPlaneSeam`]). Ветви честного статуса — как
    /// в (5b) до AUD-T5-03.
    fn dpi_start(&mut self) {
        let Some(owner) = self.owner.as_mut() else {
            // Резолв DLL отклонён — ветвь резолва уже честно
            // диагностировала (вызывающая сторона).
            return;
        };
        match owner.apply_document(self.document) {
            Ok(_) if owner.state() == ModuleState::Running => {
                self.dpi_state.store(DPI_STATE_RUNNING, Ordering::Release);
                eprintln!("aeris-core: the DPI plane is up");
                // AUD-T5-15: диагностика выравнивания (D-g16 —
                // «тихое пересечение запрещено»): точка встраивания —
                // ЕДИНАЯ для обоих путей запуска, ПОСЛЕ WFP-коммита и
                // ячейки RUNNING (контракт §3: оба плоскостных входа
                // честны на момент вызова). Поведение при обнаружении
                // — VIDIMOST', не отказ: все три класса — выбор
                // оператора (запрет противоречил бы семантике).
                // K2-вход: поверхность захвата — из ТОГО ЖЕ потока
                // токенов, что и движок (`ZapretEngine::build` шаг 1-2):
                // лёгкий грамматический проход (без lua/списков/io —
                // детерминированное равенство). Провал парса здесь
                // — внутренняя несогласованность (движок стартовал
                // тем же набором): честная диагностика, K2 едет
                // пропущенным (видимость вместо молчания).
                let token_stream: Vec<String> = owner
                    .applied()
                    .map(|settings| {
                        settings
                            .strategies
                            .iter()
                            .flat_map(|strategy| strategy.args.iter().cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                let capture_set = match aeris_dpi::args::StrategySet::from_tokens(&token_stream) {
                    Ok(set) => Some(set),
                    Err(err) => {
                        eprintln!(
                            "aeris-core: DPI/kill-switch alignment: the capture-scope re-parse refused ({err}); the K2 check rides skipped"
                        );
                        None
                    }
                };
                let report = crate::zapret_alignment::check_alignment(
                    &crate::zapret_alignment::AlignmentInput {
                        kill_switch_mode: self.kill_switch_mode,
                        dpi_active: true,
                        capture: capture_set.as_ref().map(|set| &set.engine.capture),
                        tun_zapret_leg_active: self.tun_zapret_leg_active,
                    },
                );
                for intersection in report {
                    eprintln!(
                        "aeris-core: DPI/kill-switch alignment: {intersection:?} — \
                         the planes intersect (a visibility report, not a refusal; \
                         zapret_alignment)"
                    );
                }
            }
            Ok(_) => {
                // Теоретическая ветка (свежий владелец +
                // присутствующая секция = `Started`); честный
                // статус читает состояние модуля.
                self.dpi_state.store(DPI_STATE_ABSENT, Ordering::Release);
            }
            Err(error) => {
                self.dpi_state.store(DPI_STATE_FAILED, Ordering::Release);
                eprintln!(
                    "aeris-core: the DPI engine refused: {error}; the session continues without the DPI plane"
                );
            }
        }
        self.last = Some(owner.state());
    }

    /// AUD-T5-03: стоп плоскости — ДО сброса WFP-guard (kill
    /// switch в силе, пока DPI работает). Провал стоу — честная
    /// диагностика (движок мог пережить сессию — видно).
    fn dpi_stop(&mut self) {
        if let Some(mut owner) = self.owner.take()
            && let Err(error) = owner.close()
        {
            eprintln!("aeris-core: the DPI stow failed: {error}");
        }
    }
}

impl DpiTickPhase for SessionDpiPlane<'_> {
    fn on_tick(&mut self) {
        // AUD-T5-04: наблюдение честного статуса — фаза инертна,
        // пока движок не стартовал (резолв отклонён / старт не
        // выполнялся).
        let Some(owner) = self.owner.as_mut() else {
            return;
        };
        let now = owner.state();
        if self.last == Some(now) {
            return;
        }
        self.last = Some(now);
        // (1) наблюдатель плоскости — пингует ТОЛЬКО при изменении
        // плоскости (коалесинг внутри `DpiOwner::refresh`).
        owner.refresh();
        // (2) сессионная ячейка — честный признак для сервиса.
        match now {
            ModuleState::Running => {
                self.dpi_state.store(DPI_STATE_RUNNING, Ordering::Release);
                eprintln!("aeris-core: the DPI plane is up (watchdog resync)");
            }
            ModuleState::Failed => {
                self.dpi_state.store(DPI_STATE_FAILED, Ordering::Release);
                eprintln!(
                    "aeris-core: the DPI plane died on its own (watchdog): the session continues without the DPI plane"
                );
            }
            ModuleState::Stopped | ModuleState::Starting | ModuleState::Stopping => {
                self.dpi_state.store(DPI_STATE_ABSENT, Ordering::Release);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the direction handle
// ---------------------------------------------------------------------------

/// The direction handle (десктоп-ручка): диспетч пушит применённые
/// генерации снимка (документ + ОБЩИЙ реестр пулов — паритет-
/// фоллоу-аут 5б: одна генерация = один реестр для всех потребителей);
/// состояние читает `status.get` (честная атрибуция). AUD-T2-15: ручка
/// несёт и DNS-направление (статус + операции) — DNS-признаки
/// НЕЗАВИСИМЫ от сессии TUN (AGENTS §2 — DNS имеет собственный
/// lifecycle; ARCHITECTURE:61 — Always On).
pub struct TunDirectionHandle {
    sink: Sender<AppliedSnapshot>,
    state: Arc<AtomicU8>,
    dpi: Arc<AtomicU8>,
    /// DNS-направление рабочего режима (AUD-T2-15): ячейка состояния +
    /// публикация машины + канал операций (контрольный владелец живёт
    /// до закрытия канала — воркер-экзит).
    dns: DnsDirection,
}

impl TunDirectionHandle {
    /// Push the applied generation (fire-and-forget — диспетч НЕ ждёт
    /// сессию: канал, не работа; прецедент 12-6b/12-9b). The send
    /// failure is the closed channel (воркер-экзит гонится с
    /// последним пушем) — никогда не отказ диспетча.
    pub fn push(&self, snapshot: AppliedSnapshot) {
        let _ = self.sink.send(snapshot);
    }

    /// The coarse honest state: луп сессии исполняется ПРЯМО СЕЙЧАС
    /// (маппинг статуса читает признак).
    pub fn session_running(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_RUNNING
    }

    /// The coarse honest DPI state (срез 12-13 — НЕЗАВИСИМЫЙ
    /// признак): ZAPRET-движок исполняется ПРЯМО СЕЙЧАС.
    pub fn dpi_running(&self) -> bool {
        self.dpi.load(Ordering::Acquire) == DPI_STATE_RUNNING
    }

    /// The honest DPI failure: секция `zapret:` присутствует, но
    /// plane отказал (доставка/движок) — сессия продолжается
    /// (AGENTS §2 независимость; маппинг статуса — `failed`).
    pub fn dpi_failed(&self) -> bool {
        self.dpi.load(Ordering::Acquire) == DPI_STATE_FAILED
    }

    /// AUD-T2-15: DNS-машина жива (SERVICE-гейт включён) — признак
    /// НЕЗАВИСИМ от сессии TUN (AGENTS §2; ARCHITECTURE:61 — Always
    /// On: DNS работает при отключённом пользовательском VPN).
    pub fn dns_running(&self) -> bool {
        self.dns.dns_running()
    }

    /// AUD-T2-15: DNS-машина собрана, SERVICE-гейт `dns.enable`
    /// выключен (AUD-T2-04 — честный `ServerFailure`-эхо) — маппинг
    /// статуса: `stopped`.
    pub fn dns_stopped(&self) -> bool {
        self.dns.dns_stopped()
    }

    /// AUD-T2-15 (`dns restart` — ARCHITECTURE:27): перезапуск
    /// DNS-машины (ReCreate-паритет `executor.go:283-304`) —
    /// fire-and-forget (прецедент 12-6b: канал, не работа).
    pub fn restart_dns(&self) {
        self.dns.restart();
    }

    /// AUD-T2-15 (`dns flush` — ARCHITECTURE:27; UI-SPECIFICATION:49):
    /// независимая очистка DNS-кэша + таблицы Fake-IP (паритет
    /// `cache.go:11-30`) — fire-and-forget.
    pub fn flush_dns(&self) {
        self.dns.flush();
    }
}

/// Spawn the direction: (ручка, поток-директор, поток DNS-контроля).
/// The owner thread joins при воркер-экзите (после `drop` ручки —
/// директор стопит сессию и завершается; дисциплина `run_on` как у
/// NTP/провайдера). AUD-T2-15: третье звено — контрольный владелец
/// DNS-направления (живёт до закрытия канала операций — воркер-экзит;
/// join — после директора: sender-ы ручки и директора дропнуты).
///
/// `router` — слот наблюдателя провайдера (срез 12-23 — B-проводка):
/// директор меняет sender-слот ПЕРЕД спавном каждой генерации, сессия
/// получает приёмник снимков своей генерации. `None` —
/// провайдер-направление отсутствует честно (шов не инъецируется).
pub fn spawn_tun_direction(
    router: Option<ProviderRoutingRouter>,
) -> (TunDirectionHandle, JoinHandle<()>, JoinHandle<()>) {
    let (tx, rx) = channel::<AppliedSnapshot>();
    let state = Arc::new(AtomicU8::new(STATE_IDLE));
    let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
    // AUD-T2-15: DNS-направление (Always On — lifecycle машины
    // НЕЗАВИСИМ от TUN-сессии: ячейки + контрольный владелец).
    let (dns, dns_owner) = DnsDirection::spawn();
    let thread_state = Arc::clone(&state);
    let thread_dpi = Arc::clone(&dpi_state);
    let thread_dns = dns.clone();
    let owner = std::thread::Builder::new()
        .name("aeris-tun-direction".to_owned())
        .spawn(move || {
            director_loop(
                rx,
                thread_state,
                thread_dpi,
                thread_dns,
                router,
                production_spawner,
            )
        })
        .expect("the direction thread spawns (fail-visible — the tun_runtime::start precedent)");
    (
        TunDirectionHandle {
            sink: tx,
            state,
            dpi: dpi_state,
            dns,
        },
        owner,
        dns_owner,
    )
}

// ---------------------------------------------------------------------------
// the director (генерации + ReCreate + остановка)
// ---------------------------------------------------------------------------

/// The director loop: каждая генерация — ReCreate (стоп
/// ПРЕДЫДУЩЕЙ сессии ПЕРЕД спавном новой — прецедент `NtpOwner`);
/// закрытие канала (воркер-экзит) — стоп последней сессии → join.
///
/// AUD-T2-15: директор несёт DNS-направление (Always On — lifecycle
/// машины поколения НЕЗАВИСИМ от сессии): на выходе (воркер-экзит)
/// состояние честно `ABSENT` (машины поколений более нет).
///
/// `spawn_session` — ДЖЕНЕРИК-ШОВ (D-54): прод спавнит
/// поток-владельца ([`production_spawner`]); тесты инъецируют
/// фейковую сессию (порядок детерминирован без OS-эффектов).
fn director_loop<F>(
    rx: Receiver<AppliedSnapshot>,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    dns_direction: DnsDirection,
    router: Option<ProviderRoutingRouter>,
    mut spawn_session: F,
) where
    F: FnMut(
        AppliedSnapshot,
        StopHandle,
        Arc<AtomicU8>,
        Arc<AtomicU8>,
        DnsDirection,
        Option<Receiver<Arc<BoundRouting>>>,
    ) -> JoinHandle<()>,
{
    let mut current: Option<(StopHandle, JoinHandle<()>)> = None;
    while let Ok(snapshot) = rx.recv() {
        if let Some((stop, join)) = current.take() {
            stop.stop();
            let _ = join.join();
        }
        // Срез 12-23 (B-проводка): sender-слот роутера меняется НА
        // НОВУЮ генерацию ПЕРЕД спавном — приёмник старой генерации
        // умирает вместе с ней (устаревший send дропает честно:
        // коалесинг «последний снимок — победитель» покрывает
        // промежуток до следующей публикации владельца).
        let snapshot_rx = router.as_ref().map(|router| {
            let (gen_tx, gen_rx) = channel::<Arc<BoundRouting>>();
            *router.lock().expect("the routing router lock") = Some(gen_tx);
            gen_rx
        });
        let stop = StopHandle::new();
        let join = spawn_session(
            snapshot,
            stop.clone(),
            Arc::clone(&state),
            Arc::clone(&dpi_state),
            dns_direction.clone(),
            snapshot_rx,
        );
        current = Some((stop, join));
    }
    // The channel closed (воркер-экзит): стоп последней сессии.
    if let Some((stop, join)) = current.take() {
        stop.stop();
        let _ = join.join();
    }
    state.store(STATE_IDLE, Ordering::Release);
    // AUD-T2-15: воркер-экзит — поколений более нет: DNS честно
    // ABSENT (машины умирают с направлением; контрольный владелец
    // завершается закрытием канала — sender-ы ручки/директора
    // дропнуты).
    dns_direction.reset();
}

/// The production session spawner: поток-владелец (D-g21 — устройство
/// и луп делят ОДИН поток). Spawn failure panics with a fixed
/// message — fail-visible (прецедент `tun_runtime::start`).
fn production_spawner(
    snapshot: AppliedSnapshot,
    stop: StopHandle,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    dns_direction: DnsDirection,
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("aeris-tun-session".to_owned())
        .spawn(move || session_thread(snapshot, stop, state, dpi_state, dns_direction, snapshot_rx))
        .expect("the session thread spawns (fail-visible — the tun_runtime::start precedent)")
}

/// The session thread body: результат сессии — структурная
/// диагностика (причины НЕ содержат значений профиля); состояние
/// чествует `IDLE`/DPI `ABSENT` на выходе (нормальный путь;
/// директор дублирует `IDLE` как страховку). AUD-T2-15: DNS-состояние
/// НЕ сбрасывается на выходе сессии — Always On (машина живёт время
/// поколения: ячейку держит направление; следующая генерация её
/// заменяет, воркер-экзит — сбрасывает директор).
fn session_thread(
    snapshot: AppliedSnapshot,
    stop: StopHandle,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    dns_direction: DnsDirection,
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
) {
    match run_session(
        &snapshot.document,
        &stop,
        &state,
        &dpi_state,
        &dns_direction,
        snapshot_rx,
        Arc::clone(&snapshot.pools),
    ) {
        Ok(()) => {}
        Err(reason) => eprintln!("aeris-core: the TUN session refused: {reason}"),
    }
    state.store(STATE_IDLE, Ordering::Release);
    dpi_state.store(DPI_STATE_ABSENT, Ordering::Release);
}

// ---------------------------------------------------------------------------
// the session body (поток-владелец — D-g21)
// ---------------------------------------------------------------------------

/// Прод-пробы доступности стека (срез 12-47B — контракт
/// `aeris-tun::StackAvailability`; политика резолва —
/// `aeris-tun::resolve_stack`). Честные значения с обоснованием —
/// пробы НЕ выдумывают доступность (модуль `resolve`):
///
/// - `system: true` — транспорт System/Mixed РЕАЛИЗОВ срезом
///   12-48C ([`SystemStack`](crate::system_stack::SystemStack):
///   header-релей NAT + TCP-листенер на адресе TUN-интерфейса +
///   accept-мост — механика, установленная 12-47B: «системный
///   стек» = header-only NAT-петля, ядро гоняет настоящую TCP-
///   сессию; исходники эталона — sing-tun `stack_system.go`).
///   IPv6-TCP релей + семейный гейт диспатча — 12-48D (полный
///   паритет `stack_system.go`: обе семьи, два листенера, две
///   NAT-таблицы);
/// - `rips: true` — нативный RIPS-движок (`aeris-rips`) — часть
///   бинария, хост-зависимостей нет;
/// - `rips_stable: false` — DEFAULTS-гейт («RIPS после подтверждения
///   стабильности; до этого не объявлять готовым»): артефакта
///   подтверждения стабильности нет — явный `stack: rips`-запрос
///   исполняется С Warning-диагностикой, AUTO-политика RIPS не
///   выбирает. СЛЕДСТВИЕ (документированная политика
///   `resolve.rs:176-204`): AUTO-политика теперь резолвит System
///   для дефолтного профиля; профиль владельца (явный `rips`) НЕ
///   меняется.
#[must_use]
fn stack_probes() -> aeris_tun::StackAvailability {
    aeris_tun::StackAvailability {
        system: true,
        rips: true,
        rips_stable: false,
    }
}

/// 12-48C (V6): выбор сессийной плоскости по резолву стека —
/// дженерик-шов лупа ([`drive_live_session`] над `P`).
///
/// RIPS-путь едет [`TcpTerminator`] (нативный движок),
/// System/Mixed — [`SystemStack`] (header-релей + kernel-сессии;
/// в Aeris `System` и `Mixed` = ОДНА плоскость: UDP-путь
/// стек-агностичен — registry + пайплайн). Перечисление делегирует
/// ТРИ роли лупа (`FrameDispatch`/`TcpCarry`/`StackPlane`) — луп
/// один, дисциплина одна (фаза-порядок, тик-грид, часы, shutdown —
/// `tun_runtime`).
enum PlaneChoice {
    /// RIPS-резолв: нативный терминатор (boxed — размеры вариантов
    /// объективно разные; одна аллокация на сессию — прайс ничтожен
    /// против старта устройства/диалеров).
    Rips(Box<TcpTerminator>),
    /// System/Mixed-резолв: системный транспорт.
    System(Box<SystemStack>),
}

impl FrameDispatch for PlaneChoice {
    fn on_tcp(&mut self, frame: &[u8]) {
        match self {
            Self::Rips(plane) => plane.on_tcp(frame),
            Self::System(plane) => plane.on_tcp(frame),
        }
    }

    fn on_icmp(&mut self, frame: &[u8]) {
        match self {
            Self::Rips(plane) => plane.on_icmp(frame),
            Self::System(plane) => plane.on_icmp(frame),
        }
    }

    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        match self {
            Self::Rips(plane) => plane.drain_replies(out),
            Self::System(plane) => plane.drain_replies(out),
        }
    }
}

impl TcpCarry for PlaneChoice {
    fn carry_drain_payloads(
        &mut self,
        now_ns: u64,
        out: &mut Vec<(aeris_tun::TcpSessionKey, Vec<u8>)>,
    ) {
        match self {
            Self::Rips(plane) => plane.carry_drain_payloads(now_ns, out),
            Self::System(plane) => plane.carry_drain_payloads(now_ns, out),
        }
    }

    fn carry_flush_replies(&mut self, replies: &mut Vec<Vec<u8>>) {
        match self {
            Self::Rips(plane) => plane.carry_flush_replies(replies),
            Self::System(plane) => plane.carry_flush_replies(replies),
        }
    }

    fn carry_write_to_session(
        &mut self,
        key: &aeris_tun::TcpSessionKey,
        buf: &[u8],
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> bool {
        match self {
            Self::Rips(plane) => plane.carry_write_to_session(key, buf, now_ns, replies),
            Self::System(plane) => plane.carry_write_to_session(key, buf, now_ns, replies),
        }
    }

    fn carry_close_session(
        &mut self,
        key: &aeris_tun::TcpSessionKey,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) {
        match self {
            Self::Rips(plane) => plane.carry_close_session(key, now_ns, replies),
            Self::System(plane) => plane.carry_close_session(key, now_ns, replies),
        }
    }
}

impl StackPlane for PlaneChoice {
    fn plane_clock(&mut self) -> &mut (dyn aeris_tun::TimeSource + Send) {
        match self {
            Self::Rips(plane) => plane.plane_clock(),
            Self::System(plane) => plane.plane_clock(),
        }
    }

    fn plane_tick(&mut self, now_ns: u64) {
        match self {
            Self::Rips(plane) => plane.plane_tick(now_ns),
            Self::System(plane) => plane.plane_tick(now_ns),
        }
    }

    fn plane_sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<aeris_tun::TcpSessionKey> {
        match self {
            Self::Rips(plane) => plane.plane_sweep(now_ns, idle_horizon_ns),
            Self::System(plane) => plane.plane_sweep(now_ns, idle_horizon_ns),
        }
    }

    fn plane_shutdown(&mut self) -> Vec<aeris_tun::TcpSessionKey> {
        match self {
            Self::Rips(plane) => plane.plane_shutdown(),
            Self::System(plane) => plane.plane_shutdown(),
        }
    }

    fn plane_idle_swept(&self) -> u64 {
        match self {
            Self::Rips(plane) => plane.plane_idle_swept(),
            Self::System(plane) => plane.plane_idle_swept(),
        }
    }
}

/// The session composition (рецепт `full_assembled_path_on_real_host`
/// плюс прод-композиции 12-12-iii/прод-бундла): сначала конфиг-гейты,
/// затем устройство, пробы, сборка, DNS, диалер, сессия и луп.
///
/// The result: `Ok(())` — сессия отработала (штатный стоп) ИЛИ
/// честно выключена (конфиг-гейт/отсутствие доставки); `Err(reason)`
/// — структурный отказ (диагностика; воркер жив — прецедент NTP).
fn run_session(
    document: &ConfigDocument,
    stop: &StopHandle,
    state: &AtomicU8,
    dpi_state: &AtomicU8,
    dns_direction: &DnsDirection,
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
    pools: Arc<NodePoolRegistry>,
) -> Result<(), String> {
    // AUD-T2-15: начало поколения — DNS честно ABSENT (текущее
    // поколение машины не несёт, пока ассембль не выполнен;
    // предыдущая сессия к этому моменту уже стопита —
    // ReCreate-порядок директора).
    dns_direction.reset();
    // (0-pre) TUN-D2/D3 (срез 12-42, владелец Q14a/Q14b «все —
    // предупреждения»): честная отчётность инертных ключей —
    // тихих потерь нет (AGENTS §3). PURE-проход, порядок
    // детерминирован (фиксированный словарь `general_config`);
    // рендер — eprintln-сервитут композиции. Срабатывает НА КАЖДУЮ
    // генерацию ДО tun-гейта: верхнеуровневые ключи независимы от
    // tun-секции (эталон консумирует их на загрузке конфига).
    for warning in crate::general_config::report_inert_keys(document) {
        eprintln!("aeris-core: the inert config key: {warning:?}");
    }

    // (0-post) 12-43c N1/N2/F: сет процесс-глобальных политик из
    // аксессоров документа (порядок эталона: `updateGeneral` @
    // `executor.go:394-421` — СЕТ до первого диала; верхнеуровневые
    // ключи независимы от tun-секции — сет КАЖДУЮ генерацию ДО
    // tun-гейта, как и отчёт инертных ключей выше). Дефолты —
    // паритетные нулевые формы эталона (`config.go:450-452/497/504`,
    // RawConfig): ключ отсутствует → `None` → нулевое значение.
    aeris_winsock::set_tcp_keepalive_policy(aeris_winsock::TcpKeepAlivePolicy {
        disable: document.disable_keep_alive().unwrap_or(false),
        idle_secs: document.keep_alive_idle_secs().unwrap_or(0),
        interval_secs: document.keep_alive_interval_secs().unwrap_or(0),
    });
    aeris_connect::dial_policy::set_dial_policy(
        document.tcp_concurrent().unwrap_or(false),
        document.interface_name().unwrap_or(""),
    );

    // (0) The config gates (дешёвые — ДО OS-эффектов).
    // AUD-T5-01: DPI НЕЗАВИСИМ от VPN-сессии (SPEC §4:43 — «VPN и
    // Zapret2 включаются, выключаются и перезапускаются
    // независимо»; D-55 — `standalone` — режим без захвата VPN;
    // ARCHITECTURE:53 «Standalone DPI может работать без захвата
    // VPN»). Без TUN-секции / при `tun.enable: false` VPN-сессия
    // off, но плоскость DPI работает в DPI-only форме, если
    // `zapret:`-секция задана с `standalone: true`; иначе —
    // честно off (`standalone: false` — дефолт: DPI едет с
    // VPN-захватом, без VPN плоскости нет).
    let Some(section) = document.tun_section() else {
        eprintln!("aeris-core: the document carries no tun section; the session stays off");
        return run_sessionless(document, stop, dpi_state, dns_direction);
    };
    let raw = map_raw_tun(section).map_err(|error| format!("the tun section: {error}"))?;
    if !raw.enable {
        eprintln!("aeris-core: tun.enable is off; the session stays off");
        return run_sessionless(document, stop, dpi_state, dns_direction);
    }

    // (0b) V6 (срез 12-47B, транспорт — 12-48C): `tun.stack`
    // КОНСУМИРУЕТСЯ живым путём — РАННИЙ гейт (дешёвый — ДО
    // OS-эффектов старта устройства; прецедент «конфиг-гейты ДО
    // OS-эффектов»). Контракт D-04/TUN-01; политика
    // `aeris-tun::resolve_stack` — явная диагностика, скрытая смена
    // стека запрещена (AGENTS §2). RESOLVED-результат ведёт ВЫБОР
    // ПЛОСКОСТИ (шаг (5b2), [`PlaneChoice`]):
    // - `stack: rips` — RIPS-терминатор + Warning о стабильности
    //   (явный запрос НЕ требует подтверждения — политика резолва);
    // - `stack: system`/`mixed` — [`SystemStack`] (транспорт
    //   реализован 12-48C/12-48D: header-релей NAT + kernel-сессии,
    //   обе семьи — v6-релей и семейный гейт диспатча);
    // - `stack: auto`/отсутствие — AUTO-политика: стабильность
    //   RIPS не подтверждена (DEFAULTS-гейт) → System с явной
    //   Info-диагностикой (документированная политика
    //   `resolve.rs:176-204`).
    // Парсинг — тот же `TunStack::parse`, что и в `TunConfig::from_raw`
    // (шаг (2)): чистая функция, повтор детерминистичен.
    let (requested_stack, stack_note) = aeris_tun::TunStack::parse(&raw.stack)
        .map_err(|error| format!("the tun stack: {error}"))?;
    let stack_resolution = aeris_tun::resolve_stack(requested_stack, stack_note, stack_probes())
        .map_err(|error| format!("the tun stack: {error}"))?;
    for diagnostic in &stack_resolution.diagnostics {
        eprintln!(
            "aeris-core: tun stack ({:?}): {}",
            diagnostic.kind, diagnostic.message
        );
    }

    // (1) The device layer (прецедент `tun wg` CLI: разрешение
    // библиотеки (TOFU-пины WINTUN-SEC-1 — общий
    // `resolve_wintun_library`), лог-мост, occupied-энумерация,
    // имя, старт).
    let (library, source) = match resolve_wintun_library() {
        Ok(resolved) => resolved,
        Err(message) => {
            // Честный скап: доставка отсутствует/отказана — воркер
            // продолжается (прецедент провала фабрики NTP).
            eprintln!("aeris-core: wintun.dll refused: {message}; the session stays off");
            return Ok(());
        }
    };
    eprintln!("aeris-core: wintun.dll: {}", source.label());
    let _wintun_log_bridge = crate::log::install_wintun_bridge(&library);
    let occupied =
        occupied_adapter_names().map_err(|error| format!("the interface enumeration: {error}"))?;
    let device_name = resolve_device_name(&raw.device, &occupied)
        .map_err(|error| format!("the device name: {error}"))?;
    let request = DeviceStartRequest {
        device: device_name.clone(),
        occupied_names: occupied,
        ring_capacity: None,
    };
    let mtu = raw.mtu.unwrap_or(DEFAULT_TUN_MTU);
    let device = WintunTunDevice::start(&library, &request, mtu).map_err(|error| {
        format!("the device start: {error} (elevation and the driver are required)")
    })?;
    eprintln!("aeris-core: the TUN device started: {device_name} (MTU {mtu})");

    // (2) The probes + the pure assembly (live-gate recipe).
    let resolved = resolve_vpn_host_probes(&device_name)
        .map_err(|error| format!("the host probes: {error}"))?;
    let probes = resolved.as_probes();
    let assembly = assemble_vpn_session(document, None, &probes)
        .map_err(|error| format!("the session assembly: {error}"))?;

    // (2a) 12-48C (V6) IPv6-гейт СНЯТ 12-48D: v6-TCP релей
    // реализован (v6-листнер + v6-NAT + accept-поток + семейный
    // гейт диспатча — паритет `stack_system.go`); v6-адреса едут в
    // плоскость напрямую (шаг (5b2): `inet6_addresses.first()`).

    // The composition inputs clone OUT before the routing surfaces
    // are consumed (the borrow-then-consume order — live-gate recipe).
    let iface_plan = assembly.iface_plan().clone();
    let wfp_plan = assembly.wfp_plan().cloned();
    let kill_switch_mode = assembly.kill_switch_mode();
    let wiring = assembly.tun().wiring.clone();
    // 12-48C (V6): `tun.udp-timeout` ЗАХВАТЫВАЕТСЯ до консюма
    // ассембли (`into_routing()` — шаг (5)): сырые секунды
    // (паритет mihomo `server.go:197-200`); консумпция — NAT-
    // горизонт System-плоскости (шаг (5b2)) И единый UDP-горизонт
    // флоу-машины (AUD-T1-03, шаг (5b3) — единый путь D-71):
    // `Some(0)`/отсутствие → дефолт 5 минут (паритет
    // `sing.UDPTimeout`).
    let udp_timeout = assembly.tun().config.udp_timeout;
    // 12-43b V2/V5: типизированный резолв `tun.congestion-controller`
    // едет в TCP-терминатор (единая точка построения профиля ниже);
    // перепарс raw НЕ нужен — fail-closed валидация прошла в ассембле
    // (`TunConfig::from_raw` → `CongestionAlgorithm::parse`).
    let congestion = assembly.tun().config.congestion_algorithm;
    match assembly.tun().config.congestion_parse_note {
        aeris_tun::CongestionParseNote::Exact => {}
        aeris_tun::CongestionParseNote::RenoMappedToCubic => eprintln!(
            "aeris-core: tun.congestion-controller \"reno\" mapped to cubic — \
             the Aeris set is {{cubic, bbr, bbr3}} (PARITY §8)"
        ),
        aeris_tun::CongestionParseNote::AbsentResolvedToCubic => {}
    }

    // (3) The DNS assembly (прод-бундл; LAN-проба — 12-14-i: проба
    // инжектирует адреса интерфейсов для hosts `lan`-маркера —
    // паритет `net.InterfaceAddrs`; фильтр не-loopback/не-link-local
    // живёт в РАЗВЁРТКЕ `lan_ip`; провал энумерации — честный
    // отказ сборки (прецедент occupied-энумерации выше)).
    let lan_addresses = crate::dns_bundle::probe_lan_addresses()
        .map_err(|error| format!("the lan probe: {error}"))?;
    let mapping = map_from_document(document, &lan_addresses)
        .map_err(|error| format!("the dns mapping: {error}"))?;
    let hosts_env = std::env::var("DISABLE_SYSTEM_HOSTS").ok();
    let mut injections = compose_resolver_injections(&mapping.raw, hosts_env.as_deref())
        .map_err(|error| format!("the resolver bundle: {error}"))?;
    // (3a) D13 роутер-слот (срез 12-38b): ИНЪЕЦИРУЕТСЯ в резолвер —
    // сгруппированные/rule-routed эндпоинты диалятся ЧЕРЕЗ него; слот
    // стартует «не взведён» (fail-closed): взведение — шаг (5)
    // (собственный диалер + имена нод + снимок поверхности),
    // хот-своп-хук — после композиции (одна пара chain+groups с
    // пайплайном).
    let dns_router = Arc::new(crate::dns_endpoint_router::DnsEndpointRouter::new(
        injections.bootstrap.clone(),
        Arc::clone(&injections.tls),
    ));
    let router_clone: Arc<crate::dns_endpoint_router::DnsEndpointRouter> = Arc::clone(&dns_router);
    // КЛОН до консюма швом (AUD-T2-15: рецепт DNS-машины несёт ТОТ ЖЕ
    // роутер — хот-своп-хук сессии и пересборка направления видят
    // ОДИН инстанс).
    let router_seam: Arc<dyn aeris_dns::EndpointRouter> = router_clone.clone();
    injections.endpoint_router = Some(router_seam);
    // D-73 срез 2в (п.4(б)): ресурсы DNS-привязки WG-ног — те же
    // инъекции, что у роутера (прецедент (3a): bootstrap Clone,
    // tls Arc-клон). `injections` консумируется `assemble_dns`
    // (шаг (3)) — клон живёт до секции швов (сборка привязки).
    let wg_bind_bootstrap = injections.bootstrap.clone();
    let wg_bind_tls = Arc::clone(&injections.tls);
    // (3a2) DIRECT-target резолвер (срез 12-43d DNS-1 — паритет
    // `DirectHostResolver` @ executor.go:296-300): выделенный
    // `direct-nameserver`, ПУСТОЙ — `nameserver`. Гейт паритета:
    // `dns.enable: false` → эталон обнуляет DirectHostResolver
    // (executor.go:240-246) → шов НЕ ставится (форма прежняя).
    // Ресурсы — КЛОНЫ инъекций (bootstrap Clone; tls Arc; СВОЙ кэш —
    // отдельный резолвер; hosts-слой НЕ attaches: эталонный
    // direct-резолвер — сырой DNS-резолвер без hosts-слоя).
    let direct_resolver = if mapping.enabled {
        Some(
            crate::dns_runtime::build_direct_resolver(
                &mapping.raw,
                crate::dns_runtime::ResolverInjections {
                    bootstrap: injections.bootstrap.clone(),
                    tls: Arc::clone(&injections.tls),
                    cache: aeris_dns::DnsCache::new(),
                    system_hosts: None,
                    endpoint_router: injections.endpoint_router.clone(),
                },
            )
            .map_err(|error| format!("the direct resolver: {error}"))?,
        )
    } else {
        None
    };
    // (3a3) НОДНЫЙ РЕЗОЛВЕР (M-15б-2a, срез 15 — паритет
    // `ProxyServerHostResolver` @ executor.go:290-294): непустой
    // `proxy-server-nameserver` → выделенная цепь (свой кэш + трие
    // `proxy-server-nameserver-policy`); ПУСТОЙ → главная политика
    // (`r.Resolver`-паритет). Гейт паритета: `dns.enable: false` →
    // эталон обнуляет ProxyServerHostResolver (executor.go:240-246) →
    // шов НЕ ставится (системный путь — форма прежняя). Ресурсы —
    // КЛОНЫ инъекций (прецедент (3a2): СВОЙ кэш; hosts-слой НЕ
    // attaches — эталонный ProxyResolver сырой, config hosts едет
    // политикой).
    let node_resolver: Option<Arc<dyn crate::dns_runtime::NodeResolver>> = if mapping.enabled {
        Some(Arc::new(
            crate::dns_runtime::build_proxy_resolver(
                &mapping.raw,
                crate::dns_runtime::ResolverInjections {
                    bootstrap: injections.bootstrap.clone(),
                    tls: Arc::clone(&injections.tls),
                    cache: aeris_dns::DnsCache::new(),
                    system_hosts: None,
                    endpoint_router: injections.endpoint_router.clone(),
                },
            )
            .map_err(|error| format!("the node resolver: {error}"))?,
        ))
    } else {
        None
    };
    // M-15б-2б: closure-шов vless-семейства (поверхность aeris-connect —
    // паритет `ProxyServerHostResolver`): ИЗ ТОГО ЖЕ трейт-объекта
    // (`resolve_node_addrs` — полный список адресов; выбор семейства —
    // на стороне connect). `None` — системный путь (DNS выключен).
    let vless_seam: Option<aeris_connect::NodeResolver> = node_resolver.clone().map(|r| {
        let seam: aeris_connect::NodeResolver =
            Arc::new(move |host: &str, port: u16| r.resolve_node_addrs(host, port));
        seam
    });
    let dns = assemble_dns(document, injections, &lan_addresses)
        .map_err(|error| format!("the dns assembly: {error}"))?;
    // AUD-Q11-a: внешний слушатель `dns.listen` — Always On путь
    // обслуживания ПОКОЛЕНИЯ (гейты: `dns.enable` + Kill
    // Switch-конфликт — доке `dns_listener`; отказ сборки —
    // честный отказ поколения, «гейты до эффектов»: слушатель
    // строится ДО публикации машины).
    let listen_handle = crate::dns_listener::spawn_generation_listener(
        dns.relay.clone(),
        &mapping.listen,
        mapping.enabled,
        resolved_kill_switch_mode(document)?,
    )
    .map_err(|error| format!("the dns listen: {error}"))?;
    // AUD-T2-15 (Always On — AGENTS §2, ARCHITECTURE:61): машина
    // поколения ПУБЛИКУЕТСЯ в ячейку направления — DNS-lifecycle
    // НЕ привязан к TUN-сессии: сессия консумирует слот (пайплайн/
    // ребинд), контрольный владелец направления перезапускает/чистит;
    // выход сессии машину НЕ гасит (время жизни = поколение),
    // воркер-экзит сбрасывает директор. Рецепт — результат маппера
    // (документ не хранится; пересборка детерминирована — D-66 п.2).
    let recipe_router: Arc<dyn aeris_dns::EndpointRouter> = router_clone.clone();
    dns_direction.publish(
        dns.relay.clone(),
        DnsMachineRecipe {
            raw: mapping.raw.clone(),
            enabled: mapping.enabled,
            hosts_env: hosts_env.clone(),
            router: Some(recipe_router),
        },
    );
    // AUD-Q11-a: слушатель живёт в ячейке поколения (сброс
    // поколения его гасит; `Restart` не трогает — своп машины
    // виден через слот).
    if let Some(handle) = listen_handle {
        dns_direction.attach_listener(handle);
    }
    dns_direction.mark_state(dns.enabled);

    // (4) The production dialer (нода-шаблоны 12-12-iii + WG-шаблоны
    // ног 12-17-iv + системный траст TLS + транспорт + свой рантайм —
    // владелец живёт дольше диалера; `block_on` легален из не-воркер-
    // потока). Композитный диалер (12-17-iv): WG-нога подключается
    // ЛЕНИВО при первом диале на её имя — сессия стартует без
    // WG-резолва (честный скап доставки — на диале, не на старте).
    let composition =
        compose_nodes(document).map_err(|error| format!("the node composition: {error}"))?;
    for deferred in composition.deferred() {
        eprintln!(
            "aeris-core: the proxy entry deferred: name={:?} reason={:?}",
            deferred.name, deferred.reason
        );
    }
    // C7 12-40c: честная отчётность консумпции диал-опций нод
    // (routing-mark — решение C7: тихих потерь нет; tfo
    // консумируется срезом 12-40d).
    for warning in composition.warnings() {
        eprintln!("aeris-core: the node dial-option warning: {warning:?}");
    }
    let nodes = composition.nodes().clone();
    let wg_nodes = composition.wg_nodes().clone();
    // M-16а: SS-шаблоны композиции (классика + ss2022 — дискретный
    // реестр; два экземпляра: главный диалер + роутерный шов —
    // владение раздельное, прецедент (4a)).
    let ss_nodes = composition.ss_nodes().clone();
    // M-16б: VMess-шаблоны композиции (дискретный реестр — дисциплина
    // ss_nodes: два экземпляра, владение раздельное).
    let vmess_nodes = composition.vmess_nodes().clone();
    // M-16в: Trojan-шаблоны композиции (дискретный реестр — та же
    // дисциплина: два экземпляра, владение раздельное).
    let trojan_nodes = composition.trojan_nodes().clone();
    // M-16г: AnyTLS-шаблоны композиции (дискретный реестр — та же
    // дисциплина: два экземпляра, владение раздельное).
    let anytls_nodes = composition.anytls_nodes().clone();
    // M-16д: Hysteria2-шаблоны композиции (дискретный реестр — та же
    // дисциплина: два экземпляра, владение раздельное).
    let hysteria2_nodes = composition.hysteria2_nodes().clone();
    // M-16е: TUIC-шаблоны композиции (дискретный реестр — та же
    // дисциплина: два экземпляра, владение раздельное).
    let tuic_nodes = composition.tuic_nodes().clone();
    // Паритет-фоллоу-аут 1а: SOCKS5-шаблоны композиции (дискретный
    // реестр — та же дисциплина: два экземпляра, владение раздельное).
    let socks5_nodes = composition.socks5_nodes().clone();
    // Паритет-фоллоу-аут 1б: HTTP-шаблоны композиции (дискретный
    // реестр — та же дисциплина: два экземпляра, владение раздельное).
    let http_nodes = composition.http_nodes().clone();
    // Каскад `dialer-proxy` для vless-носителя (срез 12-40 C23c):
    // карта несущих — в оба диалера (главный + роутерный).
    let vless_carriers = composition.vless_carriers().clone();
    for name in wg_nodes.keys() {
        eprintln!("aeris-core: the wg leg registered: name={name:?} (lazy connect)");
    }
    for name in ss_nodes.keys() {
        eprintln!("aeris-core: the ss node registered: name={name:?}");
    }
    // M-16б: VMess-ноды — известность-реестр (дисциплина SS-ветки).
    for name in vmess_nodes.keys() {
        eprintln!("aeris-core: the vmess node registered: name={name:?}");
    }
    // M-16в: Trojan-ноды — та же дисциплина известность-реестра.
    for name in trojan_nodes.keys() {
        eprintln!("aeris-core: the trojan node registered: name={name:?}");
    }
    // M-16г: AnyTLS-ноды — та же дисциплина известность-реестра.
    for name in anytls_nodes.keys() {
        eprintln!("aeris-core: the anytls node registered: name={name:?}");
    }
    // M-16д: Hysteria2-ноды — та же дисциплина известность-реестра.
    for name in hysteria2_nodes.keys() {
        eprintln!("aeris-core: the hysteria2 node registered: name={name:?}");
    }
    // M-16е: TUIC-ноды — та же дисциплина известность-реестра.
    for name in tuic_nodes.keys() {
        eprintln!("aeris-core: the tuic node registered: name={name:?}");
    }
    // Паритет-фоллоу-аут 1а: SOCKS5-ноды — та же дисциплина
    // известность-реестра.
    for name in socks5_nodes.keys() {
        eprintln!("aeris-core: the socks5 node registered: name={name:?}");
    }
    // Паритет-фоллоу-аут 1б: HTTP-ноды — та же дисциплина
    // известность-реестра.
    for name in http_nodes.keys() {
        eprintln!("aeris-core: the http node registered: name={name:?}");
    }
    // M-16а: UDP-способность SS-нод — индекс (5a0d) строится ПОСЛЕ
    // сборки диалеров (роутерная ветка консумирует `ss_nodes`),
    // поэтому пары собираются ЗАРАНЕЕ (прецедент дисциплины швов).
    let ss_udp_pairs: Vec<(String, bool)> = ss_nodes
        .iter()
        .map(|(name, template)| (name.clone(), template.udp()))
        .collect();
    // M-16б: UDP-способность VMess-нод — та же дисциплина предсбора.
    let vmess_udp_pairs: Vec<(String, bool)> = vmess_nodes
        .iter()
        .map(|(name, spec)| (name.clone(), spec.udp))
        .collect();
    // M-16в: UDP-способность Trojan-нод — та же дисциплина предсбора
    // (`udp` — публичный столбец спеки; отложенные записи НЕ входят).
    let trojan_udp_pairs: Vec<(String, bool)> = trojan_nodes
        .iter()
        .map(|(name, spec)| (name.clone(), spec.udp))
        .collect();
    // M-16г: UDP-способность AnyTLS-нод — та же дисциплина предсбора
    // (`udp` — публичный столбец спеки; отложенные записи НЕ входят).
    let anytls_udp_pairs: Vec<(String, bool)> = anytls_nodes
        .iter()
        .map(|(name, spec)| (name.clone(), spec.udp))
        .collect();
    // M-16д: UDP Hysteria2-нод — НОДНОГО `udp`-столбца НЕТ (UDP
    // включается СЕРВЕРОМ через auth — `Hysteria-UDP`); индекс
    // объявляет `(name, true)` — паритет хардкода mihomo `UDP: true`
    // (адаптер QUIC-семейства; фактическая способность — серверная,
    // честный отказ на диале — `Hysteria2Connection::udp`).
    let hysteria2_udp_pairs: Vec<(String, bool)> = hysteria2_nodes
        .keys()
        .map(|name| (name.clone(), true))
        .collect();
    // M-16е: UDP TUIC-нод — НОДНОГО `udp`-столбца НЕТ И серверного
    // auth-гейта НЕТ (в отличие от Hysteria2 `Hysteria-UDP`):
    // сессии UDP доступны ВСЕГДА; индекс объявляет `(name, true)` —
    // паритет хардкода mihomo `UDP: true` (tuic.go:254; адаптер
    // QUIC-семейства).
    let tuic_udp_pairs: Vec<(String, bool)> =
        tuic_nodes.keys().map(|name| (name.clone(), true)).collect();
    // Паритет-фоллоу-аут 1а: UDP-способность SOCKS5-нод — та же
    // дисциплина предсбора, что у Trojan/AnyTLS (`udp` — публичный
    // столбец спеки; паритет mihomo `Socks5Option.UDP`; отложенные
    // записи НЕ входят).
    let socks5_udp_pairs: Vec<(String, bool)> = socks5_nodes
        .iter()
        .map(|(name, spec)| (name.clone(), spec.udp))
        .collect();
    // Паритет-фоллоу-аут 1б: UDP-способность HTTP-нод — НОДНОГО
    // `udp`-столбца НЕТ (`HttpOption` не несёт UDP-поля; `NewHttp`
    // не передаёт `Base.udp` — `SupportUDP()` false, `ListenPacket
    // Context` → `ErrNotSupport`, base.go:96-98): индекс объявляет
    // `(name, false)` — паритет гейта mihomo `tunnel.go:691-694`
    // (UDP-правило для такой ноды ПРОПУСКАЕТСЯ); прецедент
    // хардкод-пар носителей — hysteria2/tuic (там `true`, здесь
    // `false`).
    let http_udp_pairs: Vec<(String, bool)> = http_nodes
        .keys()
        .map(|name| (name.clone(), false))
        .collect();
    let tls = aeris_tls::system_client_config()
        .map(Arc::new)
        .map_err(|error| format!("the system TLS config: {error}"))?;
    let transport =
        aeris_connect::default_transport().map_err(|error| format!("the transport: {error}"))?;
    let runtime =
        tokio::runtime::Runtime::new().map_err(|_| "the async runtime unavailable".to_owned())?;
    // M-16а (решение М-16-0(1) — «роутер по типу ноды»): прод-диалер
    // пайплайна — [`CompositionDialer`](crate::composition_dialer::
    // CompositionDialer): имя ноды в SS-реестре → SS-носитель, в
    // VMess-реестре (M-16б) → VMess-носитель, в Trojan-реестре
    // (M-16в) → Trojan-носитель, в AnyTLS-реестре (M-16г) →
    // AnyTLS-носитель, в Hysteria2-реестре (M-16д) → Hysteria2-
    // носитель, в TUIC-реестре (M-16е) → TUIC-носитель, в SOCKS5-
    // реестре (паритет-фоллоу-аут 1а) → SOCKS5-носитель, в HTTP-
    // реестре (паритет-фоллоу-аут 1б) → HTTP-носитель, иначе →
    // несущий композит vless+WG (реестры ДИСКРЕТНЫ — композиция
    // раскладывает запись в один носитель).
    let dialer = crate::composition_dialer::CompositionDialer::new(
        crate::ss_dialer::SsTunDialer::from_templates(
            runtime.handle().clone(),
            ss_nodes.clone(),
            transport.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // M-16б: VMess-носитель (реестр дискретен — композиция).
        crate::vmess_dialer::VmessTunDialer::new(
            runtime.handle().clone(),
            vmess_nodes.clone(),
            transport.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // M-16в: Trojan-носитель (реестр дискретен — композиция).
        crate::trojan_dialer::TrojanTunDialer::new(
            runtime.handle().clone(),
            trojan_nodes.clone(),
            transport.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // M-16г: AnyTLS-носитель (реестр дискретен — композиция;
        // `Transport`-параметра НЕТ — крейт владеет транспортом).
        crate::anytls_dialer::AnytlsTunDialer::new(
            runtime.handle().clone(),
            anytls_nodes.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // M-16д: Hysteria2-носитель (реестр дискретен — композиция;
        // `Transport`-параметра НЕТ — крейт владеет QUIC-транспортом).
        crate::hysteria2_dialer::Hysteria2TunDialer::new(
            runtime.handle().clone(),
            hysteria2_nodes.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // M-16е: TUIC-носитель (реестр дискретен — композиция;
        // `Transport`-параметра НЕТ — крейт владеет QUIC-транспортом).
        crate::tuic_dialer::TuicTunDialer::new(
            runtime.handle().clone(),
            tuic_nodes.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // Паритет-фоллоу-аут 1а: SOCKS5-носитель (реестр дискретен —
        // композиция; `Transport`-параметра НЕТ — plaintext легален,
        // TLS-конфиг вызывающей стороны консумируется `tls: true`-
        // нодами с инертным гейтом).
        crate::socks5_dialer::Socks5TunDialer::new(
            runtime.handle().clone(),
            socks5_nodes.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        // Паритет-фоллоу-аут 1б: HTTP-носитель (реестр дискретен —
        // композиция; `Transport`-параметра НЕТ — та же дисциплина:
        // plaintext легален, TLS-конфиг вызывающей стороны
        // консумируется `tls: true`-нодами с инертным гейтом).
        crate::http_dialer::HttpTunDialer::new(
            runtime.handle().clone(),
            http_nodes.clone(),
            Some(Arc::clone(&tls)),
            vless_seam.clone(),
        ),
        crate::carrier_dialer::CarrierDialer::new(
            runtime.handle().clone(),
            // 5б: ОДИН общий реестр пулов на generations-сессию
            // (main + router — потребители одной ноды-идентичности;
            // решения владельца 01.01 узлы 5/6).
            VlessTunDialer::new(
                runtime.handle().clone(),
                nodes.clone(),
                transport.clone(),
                Arc::clone(&tls),
                vless_seam.clone(),
                Arc::clone(&pools),
            ),
            wg_nodes.clone(),
            vless_carriers.clone(),
            node_resolver.clone(),
        ),
    );
    // D-73 срез 2в (п.4(б)): ресурсы СОБСТВЕННОГО диалера
    // привязки WG-ног (ревью D3 — мутабельный диалер пайплайна и
    // роутера НЕ шарится): КЛОНЫ до консюма роутерной секцией
    // (та же дисциплина клона, что у главного диалера выше);
    // сборка привязки — перед композицией (5a0a), инсталляция —
    // в секции швов (5a0c2).
    let bind_nodes = nodes.clone();
    let bind_transport = transport.clone();
    let bind_tls = Arc::clone(&tls);
    let bind_vless_seam = vless_seam.clone();
    let bind_pools = Arc::clone(&pools);
    let bind_vless_carriers = vless_carriers.clone();
    let bind_node_resolver = node_resolver.clone();
    // (4a) СОБСТВЕННЫЙ диалер роутера (срез 12-38b — владение:
    // мутабельный диалер пайплайна НЕ шарится; роутер диалится из
    // pump-потока DNS-запросов). M-16а: та же роутерная форма
    // (SS-носитель + несущий); M-16б: + VMess-носитель; M-16в: +
    // Trojan-носитель; M-16г: + AnyTLS-носитель; M-16д: +
    // Hysteria2-носитель; M-16е: + TUIC-носитель; паритет-
    // фоллоу-аут 1а: + SOCKS5-носитель; паритет-фоллоу-аут 1б: +
    // HTTP-носитель — DoH-сервер, привязанный к
    // SS/Vmess/Trojan/AnyTLS/Hysteria2/TUIC/SOCKS5/HTTP-ноде,
    // консумирует путь роутерного шва.
    let router_dialer = Arc::new(crate::dns_endpoint_router::CarrierRoutedDialer::new(
        crate::composition_dialer::CompositionDialer::new(
            crate::ss_dialer::SsTunDialer::from_templates(
                runtime.handle().clone(),
                // Клон: индекс UDP-способности + известность-проверка
                // роутера консумируют `ss_nodes` ПОСЛЕ сборки (швы —
                // дисциплина «после композиции»).
                ss_nodes.clone(),
                transport.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // M-16б: VMess-носитель роутера (клон — известность-
            // проверка консумирует `vmess_nodes` ПОСЛЕ сборки).
            crate::vmess_dialer::VmessTunDialer::new(
                runtime.handle().clone(),
                vmess_nodes.clone(),
                transport.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // M-16в: Trojan-носитель роутера (та же дисциплина клона).
            crate::trojan_dialer::TrojanTunDialer::new(
                runtime.handle().clone(),
                trojan_nodes.clone(),
                transport.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // M-16г: AnyTLS-носитель роутера (та же дисциплина клона;
            // `Transport`-параметра НЕТ — крейт владеет транспортом).
            crate::anytls_dialer::AnytlsTunDialer::new(
                runtime.handle().clone(),
                anytls_nodes.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // M-16д: Hysteria2-носитель роутера (та же дисциплина
            // клона; `Transport`-параметра НЕТ — крейт владеет
            // QUIC-транспортом).
            crate::hysteria2_dialer::Hysteria2TunDialer::new(
                runtime.handle().clone(),
                hysteria2_nodes.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // M-16е: TUIC-носитель роутера (та же дисциплина клона;
            // `Transport`-параметра НЕТ — крейт владеет
            // QUIC-транспортом).
            crate::tuic_dialer::TuicTunDialer::new(
                runtime.handle().clone(),
                tuic_nodes.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // Паритет-фоллоу-аут 1а: SOCKS5-носитель роутера (та же
            // дисциплина клона; `Transport`-параметра НЕТ).
            crate::socks5_dialer::Socks5TunDialer::new(
                runtime.handle().clone(),
                socks5_nodes.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            // Паритет-фоллоу-аут 1б: HTTP-носитель роутера (та же
            // дисциплина клона; `Transport`-параметра НЕТ).
            crate::http_dialer::HttpTunDialer::new(
                runtime.handle().clone(),
                http_nodes.clone(),
                Some(Arc::clone(&tls)),
                vless_seam.clone(),
            ),
            crate::carrier_dialer::CarrierDialer::new(
                runtime.handle().clone(),
                // 5б: тот же общий реестр пулов (main + router —
                // одна generations-сессия).
                VlessTunDialer::new(
                    runtime.handle().clone(),
                    nodes,
                    transport,
                    tls,
                    vless_seam,
                    pools,
                ),
                // Клон: индекс UDP-способности (5a0d, 12-47A P7-A1)
                // консумирует `spec.udp` WG-шаблонов ПОСЛЕ сборки диалера.
                wg_nodes.clone(),
                vless_carriers,
                node_resolver,
            ),
        ),
    ));
    // The DIRECT leg rides the BOUND dialer (12-12a-i — mihomo
    // parity: the physical-interface bind + the non-blocking
    // connect); the lookback guard excludes the TUN device name.
    // 12-43b V3: `tun.auto-detect-interface` гейт — `false` выключает
    // физический бинд (паритет: finder не инсталлируется, ОС
    // маршрутизирует сама).
    let direct = crate::direct_leg::BoundDirectDialer::new(
        crate::direct_leg::SystemSourceProbe,
        device_name.clone(),
    )
    .with_auto_detect_interface(raw.auto_detect_interface);

    // (5) The session + the drive (драйвер 12-12-ii — дисциплина
    // слива в нём: адаптер ПОСЛЕДНЕЕ).
    let routing = assembly.into_routing().into_parts();
    for warning in &routing.warnings {
        eprintln!("aeris-core: the assembly warning: {warning:?}");
    }
    // (5a0d) P8 UDP-гейт (срез 12-45 — паритет mihomo
    // `tunnel.go:691-694`): индекс UDP-способности — формы нод
    // (успешно сложенные ноды) + WG-ноги (12-47A P7-A1: нодный
    // `udp`-ключ WG-шаблона КОНСУМИРУЕТСЯ — паритет
    // `wireguard.go:361` `UDP: option.UDP`; отложенные записи НЕ
    // входят — документированная аппроксимация `udp_support`) +
    // групповые спецификации ассембли (тип/`disable-udp`/члены/пин).
    // Шов ставится ПОСЛЕ композиции (прецедент швов (5a)).
    let udp_support = crate::udp_support::UdpSupportIndex::build(
        &routing.group_specs,
        composition
            .nodes()
            .iter()
            .map(|(name, spec)| (name.clone(), spec.udp))
            .chain(
                wg_nodes
                    .iter()
                    .map(|(name, template)| (name.clone(), template.spec.udp)),
            )
            // M-16а: SS-семейство (классика + ss2022) — формы нод
            // входят в индекс наравне с vless/WG (отложенные записи
            // НЕ входят — документированная аппроксимация).
            .chain(ss_udp_pairs)
            // M-16б: VMess-ноды — та же дисциплина индекса.
            .chain(vmess_udp_pairs)
            // M-16в: Trojan-ноды — та же дисциплина индекса.
            .chain(trojan_udp_pairs)
            // M-16г: AnyTLS-ноды — та же дисциплина индекса.
            .chain(anytls_udp_pairs)
            // M-16д: Hysteria2-ноды — та же дисциплина индекса
            // (нодного `udp`-столбца нет; индекс — паритет хардкода
            // mihomo `UDP: true`, модуль-док `hysteria2_dialer`).
            .chain(hysteria2_udp_pairs)
            // M-16е: TUIC-ноды — та же дисциплина индекса (нодного
            // `udp`-столбца нет И серверного auth-гейта нет; индекс —
            // паритет хардкода mihomo `UDP: true` (tuic.go:254),
            // модуль-док `tuic_dialer`).
            .chain(tuic_udp_pairs)
            // Паритет-фоллоу-аут 1а: SOCKS5-ноды — та же дисциплина
            // индекса (`udp` — публичный столбец спеки; паритет
            // mihomo `Socks5Option.UDP`).
            .chain(socks5_udp_pairs)
            // Паритет-фоллоу-аут 1б: HTTP-ноды — та же дисциплина
            // индекса, НО `(name, false)` (нодного `udp`-столбца
            // нет; паритет `SupportUDP()=false` — модуль-док
            // `http_dialer`); UDP-правило для такой ноды
            // ПРОПУСКАЕТСЯ (гейт mihomo `tunnel.go:691-694`).
            .chain(http_udp_pairs),
    );
    // (5a0) D13 роутер (срез 12-38b): снимок поверхности ДО консюма
    // цепей/групп композицией (клон — пайплайн получает свою пару);
    // взведение диалера (шаг (4a)) + имена нод известность-проверки.
    dns_router.seed(routing.chain.clone(), routing.groups.clone());
    // M-16а: известность-проверка роутера — имена ноды vless + SS-
    // носителя (диал-форма роутера консумирует оба реестра).
    // M-16б: + VMess-носитель; M-16в: + Trojan-носитель; M-16г: +
    // AnyTLS-носитель; M-16д: + Hysteria2-носитель; M-16е: +
    // TUIC-носитель; паритет-фоллоу-аут 1а: + SOCKS5-носитель;
    // паритет-фоллоу-аут 1б: + HTTP-носитель (та же диспетч-форма
    // роутера). D-73 срез 2а (п.4(б)): + WG-имена — WG-ноги в
    // диал-поверхности обоих диалеров (главный + роутерный);
    // именованная WG-цель DNS-эндпоинта обязана быть известна
    // (дисциплина всех семейств — латентная несогласованность
    // закрыта: WG-нога диалится → обязана быть известна).
    let mut known_nodes: std::collections::HashSet<String> =
        composition.nodes().keys().cloned().collect();
    known_nodes.extend(ss_nodes.keys().cloned());
    known_nodes.extend(vmess_nodes.keys().cloned());
    known_nodes.extend(trojan_nodes.keys().cloned());
    known_nodes.extend(anytls_nodes.keys().cloned());
    known_nodes.extend(hysteria2_nodes.keys().cloned());
    known_nodes.extend(tuic_nodes.keys().cloned());
    known_nodes.extend(socks5_nodes.keys().cloned());
    known_nodes.extend(http_nodes.keys().cloned());
    known_nodes.extend(wg_nodes.keys().cloned());
    dns_router.arm(router_dialer, known_nodes);

    // (5a0a) D-73 срез 2в (п.4(б)) — DNS-привязка WG-ног: сборка
    // слоя привязки ПЕРЕД композицией (поверхность — клон
    // chain/groups, дисциплина шага (5a0): снимок ДО консюма
    // композицией); инсталляция шва — после композиции (5a0c2).
    // Гейт — ПЕРОННЫЙ (`remote-dns-resolve` + непустой `dns`):
    // паритет эталона wireguard.go:481-493 (глобальный
    // `dns.enable` гейт НЕ имеет — резолвер адаптера строится из
    // нодных опций). Пустая форма — шов НЕ ставится (5a0c2).
    let wg_binding = crate::wg_dns_binding::WgDnsBinding::build(
        &wg_nodes,
        bind_nodes,
        bind_vless_carriers,
        bind_node_resolver,
        runtime.handle().clone(),
        bind_transport,
        bind_tls,
        bind_vless_seam,
        bind_pools,
        wg_bind_bootstrap,
        wg_bind_tls,
        routing.chain.clone(),
        routing.groups.clone(),
    );

    // AUD-T5-15: K3-вход диагностики выравнивания — СТАТИЧЕСКИЙ
    // обход поверхности маршрутизации ДО консюма композицией (1410 —
    // дисциплина «снимок до консюма», шаг (5a0)): нога ZAPRET
    // считается сконфигурированной, если любая цель цепи — ZAPRET
    // или группа, транзитивно содержащая его.
    let tun_zapret_leg_active =
        crate::zapret_alignment::tun_zapret_leg_configured(&routing.chain, &routing.groups);

    let mut session = WorkerSession::compose(
        &dns,
        routing.chain,
        routing.groups,
        dialer,
        direct,
        // The observer seam (срез 12-23 — B-проводка): приёмник
        // снимков ТЕКУЩЕЙ генерации (роутер `service_mode` меняет
        // sender-слот перед спавном; `None` — провайдер-направление
        // отсутствует: сессия компонуется без шва снимков).
        // Потребление — tick-грид лупа (12-12-i): коалесинг →
        // `swap_routing` (горячее применение без разрыва).
        snapshot_rx,
    );

    // (5a0b) The excluded-direct plan (12-43b V1 — D-58 шов живого
    // пути): `tun.route-exclude-action` консумируется ПОСЛЕ
    // композиции (прецедент швов (5a)-(5a3)); форма/гейт — общий
    // `pipeline_composition::excluded_plan_for` (один гейт с
    // офлайн-биндингом; `drop`/`pipeline` — план НЕ ставится, пайплайн
    // инертен).
    session.bind_excluded_direct(&wiring);

    // (5a0b2) P8 UDP-гейт (срез 12-45): шов индекса UDP-способности
    // ставится ПОСЛЕ композиции, до запуска драйвера (прецедент швов
    // (5a); формы — (5a0d)).
    session.bind_udp_support(udp_support);

    // (5a0c) DIRECT-target резолвер (срез 12-43d DNS-1): шов ставится
    // ПОСЛЕ композиции, до запуска драйвера (прецедент швов (5a));
    // `dns.enable: false` → шва НЕТ (гейт паритета — (3a2), паритет
    // executor.go:240-246).
    if let Some(resolver) = direct_resolver {
        session.install_direct_resolver(Arc::new(resolver));
    }

    // (5a0c2) D-73 срез 2в (п.4(б)) — шов WG-цели: ставится
    // ПОСЛЕ композиции, до запуска драйвера (прецедент шва
    // (5a0c)); ПУСТАЯ форма привязки (нет WG-ног с гейтом ON) —
    // шва НЕТ (паритет эталона: блок `RemoteDnsResolve &&
    // len(Dns) > 0` не исполняется → `DefaultResolver`; форма
    // прежняя — регрессионная дисциплина 12-14).
    if !wg_binding.is_empty() {
        session.install_wg_target_resolver(Arc::new(wg_binding));
    }

    // (5a) The sniffer seam (стадия 4, срез 12-16-iii): секция
    // `sniffer:` документа — честные ветви (прецедент DPI-блока
    // 12-13): нет секции — шов НЕ инъецирован (форма пайплайна не
    // меняется — регрессионная дисциплина 12-14/12-16-ii);
    // маппер отказал — честный отказ сессии (конфиг-ошибка видна,
    // fail-closed — дисциплина `ZapretSettings::from_document`);
    // отложения/REPORTED-предупреждения — видимы через eprintln
    // (AGENTS §2: скрытых пропусков нет).
    match SnifferSettings::from_document(document) {
        Err(error) => return Err(format!("the sniffer section: {error}")),
        Ok(None) => {}
        Ok(Some(settings)) => {
            for warning in &settings.warnings {
                eprintln!("aeris-core: the sniffer warning: {warning:?}");
            }
            session.install_sniffer(SnifferSeam::new(settings));
        }
    }

    // (5a2) The process-lookup seam (срез 12-26 — паритет-фикс D1
    // 30.12): `find-process-mode` документа (дефолт эталона —
    // `strict`, tunnel.go:65; маппер — честный: незнакомое написание
    // НЕ встречается, `check` документа валидирует набор). Прод-лупап
    // — Windows-таблицы сокетов → PID → image
    // (process_windows.go-паритет); на прочих платформах шов НЕ
    // инъецируется (честная инертность процесс-правил — форма
    // пайплайна прежняя, дисциплина 12-14/12-16).
    #[cfg(windows)]
    {
        let mode = document
            .find_process_mode()
            .and_then(crate::process_lookup::FindProcessMode::from_spelling)
            .unwrap_or(crate::process_lookup::FindProcessMode::Strict);
        session.install_process_lookup(
            Arc::new(crate::process_lookup::WindowsProcessLookup::new())
                as Arc<dyn crate::process_lookup::ProcessLookup>,
            mode,
        );
    }

    // (5a3) D13 хот-своп-хук роутера (срез 12-38b): коалесинг
    // провайдер-снимков свапает поверхность пайплайна И роутер
    // DNS-эндпоинтов ОДНОЙ парой chain+groups (tick-грид —
    // `Pipeline::consume_runtime_seams`; горячее применение без
    // разрыва — паритет `swap_routing`).
    let router_hook = Arc::clone(&dns_router);
    session.install_dns_router_hook(Arc::new(move |chain, groups| {
        router_hook.update(chain, groups);
    }));

    // (5b) The DPI plane (срез 12-13 — НЕЗАВИСИМЫЙ компонент
    // сессии, AGENTS §2; AUD-T5-03 — ЗАПУСК захвата (apply)
    // перенесён НА старт шва [`SessionDpiPlane`]: ПОСЛЕ
    // WFP-коммита, граница тела лупа — контракт `zapret_alignment`
    // §3). Здесь — только конфиг-гейт секции + инертная
    // подготовка (резолв DLL + построение владельца; наблюдатель
    // — ячейка плоскости сессии, потребление — tick-грид лупа,
    // 12-12-i). Честные ветви (PROJECT-решение 3): нет секции —
    // шва нет (kill-switch прецедент); невалидная форма — честный
    // отказ сессии (конфиг-ошибка видима, fail-closed —
    // конфиг-гейт ДО OS-эффектов); отказ резолва DLL — DPI
    // `failed`, сессия продолжается; отказ движка — на старте
    // шва (после WFP-коммита).
    let zapret_declared = match ZapretSettings::from_document(document) {
        Err(error) => return Err(format!("the zapret section: {error}")),
        Ok(None) => false,
        Ok(Some(_)) => true,
    };
    let dpi_owner = if zapret_declared {
        build_dpi_owner(Some(session.dpi_observer()), dpi_state)
    } else {
        None
    };
    // (5b2) 12-48C (V6): сессийная плоскость — ВЫБОР по резолву
    // стека (шаг (0b)); обе формы делят ОДИН луп (`drive_live_session`
    // над [`PlaneChoice`]).
    let mut plane = match stack_resolution.resolved {
        aeris_tun::TunStack::Rips => PlaneChoice::Rips(Box::new(TcpTerminator::new(
            RandomIss,
            // 12-43b V2/V5: профиль несёт НАСТРОЕННЫЙ MTU (MSS-деривация
            // `mss_for` и ICMP-граница фрагментации едут по MTU устройства
            // — паритет: устройство стартует с тем же значением) и
            // резолвнутый CC (`tun.congestion-controller`).
            TcpTerminationProfile {
                mtu,
                congestion,
                ..Default::default()
            },
            SystemClock::new(),
            RandomIss,
        ))),
        // `System` и `Mixed` — ОДНА плоскость в Aeris: UDP-путь
        // стек-агностичен (registry + пайплайн — существующий
        // пакетный путь; дивергенция задокументирована в модуле
        // `system_stack`).
        aeris_tun::TunStack::System | aeris_tun::TunStack::Mixed => {
            // Loopback-ветвь диспатча: `tun.loopback-address` делится
            // по семействам (паритет mihomo `Filter(Is4)` /
            // `Filter(Is6)`, `listener/sing_tun/server.go:407-408`;
            // v6-срез — 12-48D).
            let loopback_v4: Vec<Ipv4Addr> = wiring
                .loopback_addresses
                .iter()
                .filter_map(|address| match address {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                })
                .collect();
            let loopback_v6: Vec<Ipv6Addr> = wiring
                .loopback_addresses
                .iter()
                .filter_map(|address| match address {
                    IpAddr::V6(v6) => Some(*v6),
                    IpAddr::V4(_) => None,
                })
                .collect();
            // 12-48D (V6): v6-сторона плоскости — ПЕРВЫЙ префикс
            // (`inet6_addresses` гейтнут `from_raw`: opts.ipv6 &&
            // ipv6_capable; пустой список = v6-плоскость не
            // запрошена — паритет: эталонная `NewSystem` берёт
            // первый v6-префикс).
            let inet6_prefix = wiring.inet6_addresses.first().copied();
            // NAT-горизонт: сырые секунды → миллисекунды; `Some(0)`/
            // отсутствие/переполнение → дефолт 5 минут (паритет
            // `sing.UDPTimeout`; отрицательное отказало в
            // `from_raw` — ассембль выше).
            let nat_timeout_ms = udp_timeout
                .filter(|value| *value > 0)
                .and_then(|value| u64::try_from(value).ok())
                .map(|value| value.saturating_mul(1000))
                .unwrap_or(DEFAULT_NAT_TIMEOUT_MS);
            PlaneChoice::System(Box::new(
                SystemStack::new(
                    wiring.inet4_address,
                    inet6_prefix,
                    loopback_v4,
                    loopback_v6,
                    nat_timeout_ms,
                    mtu,
                    SystemClock::new(),
                    SystemStackTuning::default(),
                )
                .map_err(|error| format!("the system stack plane: {error}"))?,
            ))
        }
        // Резолв НЕ возвращает Auto (политика `resolve_stack`
        // разрешает каждый запрос в System/RIPS/Mixed) — ветвь
        // недостижима; честный отказ вместо тихой подмены.
        aeris_tun::TunStack::Auto => {
            return Err("the stack resolution yielded the unresolved Auto mode".to_owned());
        }
    };
    // AUD-T1-03: единый горизонт UDP-машины ИЗ СХЕМЫ (единый путь
    // D-71 — значение не теряется по пути к флоу-машине): сырые
    // секунды → нс; `Some(0)`/отсутствие/переполнение → дефолт
    // 5 минут (та же дисциплина, что и NAT-горизонт — шаг (5b2)).
    let config = RuntimeConfig {
        udp_idle_horizon_ns: udp_idle_horizon_from_seconds(udp_timeout),
        ..RuntimeConfig::default()
    };
    let mut pause = SystemPause::new(config.idle_sleep_ms);
    let mut wfp_session = WfpRuntimeSession::new(&format!("{device_name}-wfp"));
    // The wfp-вход парен (контрактное решение 4 `tun_session`).
    let wfp_ops: Option<&mut WfpRuntimeSession> = wfp_plan.as_ref().map(|_| &mut wfp_session);
    // (5c) The recovery wiring (стадия 4, срез 12-15 — 12-8c):
    // владелец источников (12-8a/12-8b) + луп поллинга на tick-гриде
    // + раннер трёх живых шагов (ре-проба хоста, ребинд резолвера с
    // retention-транплантом 11-5, интерфейсный план идемпотентным
    // ensure). Отказ ЛЮБОГО источника — честный скап с диагностикой
    // (прецедент отказа DPI-движка выше: сессия продолжается).
    let mut recovery = match crate::recovery_runtime::build_recovery_runtime(
        Box::new(crate::recovery_runtime::LiveRecoveryRunner::new(
            document,
            device_name.clone(),
            dns.relay.clone(),
            iface_plan.clone(),
            hosts_env.clone(),
            // AUD-T2-02: ЖИВОЙ роутер-шов сессии (тот же Arc, что
            // взведён выше и привязан к хот-своп-хуку) — ребинд
            // переносит его в пересобранную пару.
            Some(Arc::clone(&dns_router) as Arc<dyn aeris_dns::EndpointRouter>),
        )),
        device_name.clone(),
        kill_switch_mode,
    ) {
        Ok(runtime) => Some(runtime),
        Err(error) => {
            eprintln!(
                "aeris-core: the recovery source refused: {error}; the session continues without the recovery loop"
            );
            None
        }
    };
    // The coarse honest state: RUNNING rides the loop start.
    state.store(STATE_RUNNING, Ordering::Release);
    // AUD-T5-03: шов DPI живой сессии — старт/стоп на границах
    // тела лупа (после WFP-коммита / до сброса WFP-guard —
    // контракт `zapret_alignment` §3), тик-фаза честного статуса
    // — в лупе (AUD-T5-04). `None` — секции нет (инертная форма).
    let mut dpi_seam = dpi_owner.map(|owner| SessionDpiPlane {
        owner: Some(owner),
        document,
        dpi_state,
        kill_switch_mode,
        tun_zapret_leg_active,
        last: None,
    });
    let dpi_seam_arg: Option<&mut dyn crate::dpi_runtime::DpiPlaneSeam> = match dpi_seam.as_mut() {
        Some(seam) => Some(seam),
        None => None,
    };
    let outcome = drive_live_session(
        device,
        wiring,
        &mut IphlpapiInterfaceOps,
        &iface_plan,
        wfp_ops,
        wfp_plan.as_ref(),
        &mut |delay: Duration| std::thread::sleep(delay),
        &mut plane,
        &mut session,
        &mut pause,
        &config,
        stop,
        recovery.as_mut(),
        dpi_seam_arg,
    );
    // 12-48C (V6): снимок системной статистики плоскости ПОСЛЕ лупа
    // (AGENTS §2 — счётчики дропов/закрытий видимы; RIPS-путь
    // системной плоскости не имеет).
    if let PlaneChoice::System(system_plane) = &plane {
        let stats = system_plane.stats();
        eprintln!(
            "aeris-core: the system stack plane: accepted={} unknown_session_drops={} \
             gate_drops={} grammar_drops={} v6_plane_absent_drops={} reverse_miss_drops={} \
             nat_exhausted_rst={} rst_build_drops={} payloads_drained={} responses_written={} \
             responses_failed={} write_cap_closes={} closed_eof={} closed_idle={} nat_swept={} \
             icmp_echo_replies={} icmp_reply_drops={} bridge_drops_at_shutdown={}",
            stats.accepted,
            stats.unknown_session_drops,
            stats.gate_drops,
            stats.grammar_drops,
            stats.v6_plane_absent_drops,
            stats.reverse_miss_drops,
            stats.nat_exhausted_rst,
            stats.rst_build_drops,
            stats.payloads_drained,
            stats.responses_written,
            stats.responses_failed,
            stats.write_cap_closes,
            stats.closed_eof,
            stats.closed_idle,
            stats.nat_swept,
            stats.icmp_echo_replies,
            stats.icmp_reply_drops,
            stats.bridge_drops_at_shutdown,
        );
    }
    // The honest report (структурный — классы фаз и снимок лупа;
    // НИКОГДА значения профиля).
    if outcome.report.succeeded() {
        eprintln!(
            "aeris-core: the TUN session ended: iterations={} frames_read={} replies_written={}",
            outcome.stats.iterations, outcome.stats.frames_read, outcome.stats.replies_written
        );
    } else {
        eprintln!(
            "aeris-core: the TUN session phases: iface={:?} firewall={:?} loop_ran={}",
            outcome.report.iface_apply, outcome.report.firewall_apply, outcome.report.loop_ran
        );
    }

    // AUD-T5-03: стоп DPI выполнен швом ДО сброса WFP-guard
    // (граница тела лупа — kill switch в силе, пока DPI работает;
    // PROJECT-решение 1: WinDivert-фильтры НЕЗАВИСИМЫ от адаптера
    // — стоп шва предшествует и WFP-тиру, и откату интерфейса,
    // и дропу форвардера («адаптер ПОСЛЕДНЕЕ»)).
    // AUD-T5-03: отказ WFP — запуск захвата DPI НЕ достигнут
    // (контракт `zapret_alignment` §3: fail-closed — шов стартует
    // только в теле лупа). Честная диагностика (ячейка статуса
    // остаётся ABSENT — плоскость не поднималась).
    if zapret_declared && outcome.report.firewall_apply == crate::tun_session::PhaseOutcome::Failed
    {
        eprintln!(
            "aeris-core: the firewall plan failed; the DPI plane stays down (no leak window — zapret_alignment §3)"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AUD-T5-01: DPI-only форма без VPN-сессии + прод-конструктор
// владельца DPI (резолв — общее для полного и DPI-only путей)
// ---------------------------------------------------------------------------

/// AUD-T5-01: интервал опроса честного статуса DPI-only формы —
/// статусный поллинг без пайплайна (движок живёт на своём треке;
/// сессия только наблюдает переходы — дисциплина тик-наблюдателя
/// AUD-T5-04).
const SESSIONLESS_DPI_POLL_MS: u64 = 50;

/// AUD-T5-01 + AUD-T2-15: сессионная-без-VPN форма — DNS-машина
/// (Always On) + плоскость DPI (своя ветвь). Вызывается с ветвей
/// гейта (0): нет TUN-секции / `tun.enable: false`.
///
/// AUD-T2-15 (ARCHITECTURE:61 — DNS Always On, D-07/DNS-05):
/// DNS-машина строится НЕЗАВИСИМО от VPN-сессии (независимая работа
/// при отключённом пользовательском VPN); время жизни машины =
/// время поколения (ячейку держит направление: следующая генерация
/// заменяет машину, воркер-экзит сбрасывает директор). Сессионные
/// поверхности (роутер-шов, direct/node-резолверы, WG-привязка)
/// едут С СЕССИЕЙ — здесь их нет (групповой эндпоинт без роутера
/// FAIL-CLOSED — D-66 п.5).
///
/// Честные ветви DPI (AUD-T5-01): секции нет / `standalone: false`
/// (дефолт) — DPI едет с VPN-захватом: без VPN-сессии плоскости нет
/// (честно off); невалидная форма — отказ сессии (конфиг-гейт
/// fail-closed — та же дисциплина, что и у полного пути; гейт
/// СРАБАТЫВАЕТ ДО машины — «гейты до эффектов»); резолв DLL
/// отклонён / движок отказал — диагностика на месте, DPI-only
/// сессии нечего наблюдать (статус-ячейка видима сервису).
fn run_sessionless(
    document: &ConfigDocument,
    stop: &StopHandle,
    dpi_state: &AtomicU8,
    dns_direction: &DnsDirection,
) -> Result<(), String> {
    // (a) DPI-конфиг-гейт — ПЕРВЫЙ (дешёвый и чистый; отказ
    //     предшествует машине — дисциплина «гейты до эффектов»).
    let settings = match ZapretSettings::from_document(document) {
        Err(error) => return Err(format!("the zapret section: {error}")),
        Ok(other) => other,
    };
    // (b) DNS-машина (Always On — строится в ЛЮБОЙ сессионной-без-TUN
    //     форме; публикация + честное состояние; провал ассембли —
    //     честный отказ поколения).
    build_sessionless_dns(document, dns_direction)?;
    // (c) DPI-only форма (как прежде — AUD-T5-01).
    match settings {
        // Секции нет — DPI-планирования нет (честно off).
        None => Ok(()),
        // `standalone: false` (дефолт) — DPI едет с VPN-захватом:
        // без VPN-сессии плоскости нет (D-55 — честная ветвь).
        Some(settings) if !settings.standalone => Ok(()),
        // DPI-only сессия: движок живёт до стопа сессии; честный
        // статус — опрос перехода на интервале опроса (тот же
        // переход-детектор шва — без пайплайна и наблюдателя
        // плоскости: наблюдатель шва `None`).
        Some(_) => {
            // AUD-T5-15: входы диагностики выравнивания для
            // сессионной-без-TUN формы — режим Kill Switch из ТОГО ЖЕ
            // источника документа (отсутствующий ключ = дефолт
            // DEFAULTS `proxy-only`; неизвестное написание —
            // fail-closed, честный отказ — дисциплина «гейты до
            // эффектов»); K3 — честно `false`: TUN-пайплайна в этой
            // форме нет (нога ZAPRET не существует).
            // AUD-Q11-a: резолв вынесен в `resolved_kill_switch_mode`
            // (общий хелпер — дублей нет).
            let kill_switch_mode = resolved_kill_switch_mode(document)?;
            let mut seam = SessionDpiPlane {
                owner: build_dpi_owner(None, dpi_state),
                document,
                dpi_state,
                kill_switch_mode,
                tun_zapret_leg_active: false,
                last: None,
            };
            if seam.owner.is_none() {
                // Резолв DLL отклонён — ветвь резолва уже честно
                // диагностировала; DPI-only сессии нечего
                // наблюдать.
                return Ok(());
            }
            seam.dpi_start();
            if seam.dpi_state.load(Ordering::Acquire) != DPI_STATE_RUNNING {
                // Движок не поднялся (отказ — диагностика на
                // старте): DPI-only сессии нечего наблюдать —
                // честно заверняем (статус-ячейка видима
                // сервису).
                return Ok(());
            }
            while !stop.is_stopped() {
                std::thread::sleep(Duration::from_millis(SESSIONLESS_DPI_POLL_MS));
                seam.on_tick();
            }
            seam.dpi_stop();
            Ok(())
        }
    }
}

/// AUD-T2-15 (Always On — DNS-05): DNS-машина БЕЗ VPN-сессии.
/// Ядро сборки — как у сессионного пути (LAN-проба + маппинг +
/// инъекции + `assemble_dns`); сессионные поверхности едут с
/// сессией (доке [`run_sessionless`]). LAN-проба: провал
/// энумерации деградирует в пустой список (прецедент T2-16 —
/// `lan`-маркер при пустом списке честно отказывает маппингом;
/// доступность Always On важнее отказа поколения).
fn build_sessionless_dns(
    document: &ConfigDocument,
    dns_direction: &DnsDirection,
) -> Result<(), String> {
    let lan_addresses = match crate::dns_bundle::probe_lan_addresses() {
        Ok(addresses) => addresses,
        Err(_) => {
            eprintln!(
                "aeris-core: the lan probe refused; the sessionless dns takes an empty address list"
            );
            Vec::new()
        }
    };
    let mapping = map_from_document(document, &lan_addresses)
        .map_err(|error| format!("the dns mapping: {error}"))?;
    let hosts_env = std::env::var("DISABLE_SYSTEM_HOSTS").ok();
    let injections = compose_resolver_injections(&mapping.raw, hosts_env.as_deref())
        .map_err(|error| format!("the resolver bundle: {error}"))?;
    let dns = assemble_dns(document, injections, &lan_addresses)
        .map_err(|error| format!("the dns assembly: {error}"))?;
    // AUD-Q11-a: внешний слушатель `dns.listen` — Always On путь
    // обслуживания (сессионная-без-TUN форма — слушатель ЖИВ БЕЗ
    // VPN-сессии; гейты те же, что у сессионного пути).
    let listen_handle = crate::dns_listener::spawn_generation_listener(
        dns.relay.clone(),
        &mapping.listen,
        mapping.enabled,
        resolved_kill_switch_mode(document)?,
    )
    .map_err(|error| format!("the dns listen: {error}"))?;
    // Публикация + честное состояние (рецепт БЕЗ роутер-шва —
    // сессионная форма нод не имеет: групповой эндпоинт
    // FAIL-CLOSED, D-66 п.5).
    dns_direction.publish(
        dns.relay.clone(),
        DnsMachineRecipe {
            raw: mapping.raw.clone(),
            enabled: mapping.enabled,
            hosts_env,
            router: None,
        },
    );
    if let Some(handle) = listen_handle {
        dns_direction.attach_listener(handle);
    }
    dns_direction.mark_state(dns.enabled);
    Ok(())
}

/// AUD-Q11-a: резолв режима Kill Switch ИЗ ТОГО ЖЕ ИСТОЧНИКА
/// документа (отсутствующий ключ = дефолт DEFAULTS `proxy-only`;
/// неизвестное написание — fail-closed — дисциплина «гейты до
/// эффектов»; прецедент инлайн-резолва AUD-T5-15 — вынесен в
/// хелпер, дублей нет).
fn resolved_kill_switch_mode(document: &ConfigDocument) -> Result<KillSwitchMode, String> {
    match document.kill_switch_mode() {
        Some(value) => match KillSwitchMode::parse(value) {
            Ok((mode, _note)) => Ok(mode),
            Err(error) => Err(format!("the kill-switch mode: {error}")),
        },
        None => Ok(KillSwitchMode::ProxyOnly),
    }
}

/// AUD-T5-01/T5-03: прод-конструктор владельца DPI — резолв DLL +
/// прод-модуль + наблюдатель (`None` — DPI-only форма без
/// сессии/пайплайна). Ветви честной диагностики — как в (5b) до
/// AUD-T5-03. DLL-резолв — OS-эффект, но НЕ захват: контракт
/// `zapret_alignment` §3 требует WFP-коммита ДО запуска захвата
/// (резолв — инертная подготовка).
fn build_dpi_owner(observer: Option<DpiPlaneObserver>, dpi_state: &AtomicU8) -> Option<DpiOwner> {
    match resolve_windivert_library() {
        Err(message) => {
            eprintln!("aeris-core: WinDivert.dll refused: {message}; the DPI plane stays down");
            dpi_state.store(DPI_STATE_FAILED, Ordering::Release);
            None
        }
        Ok((library, source)) => {
            eprintln!("aeris-core: WinDivert.dll: {}", source.label());
            let module =
                WindowsDpiModule::new(library, Arc::new(CoreLogSink::new()) as Arc<dyn DlogSink>);
            let mut owner = DpiOwner::new(Box::new(module));
            owner.set_observer(observer);
            Some(owner)
        }
    }
}

// ---------------------------------------------------------------------------
// tests (офлайн, D-54: спавнер — шов; конфиг-гейты — до OS-эффектов)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    /// The fake session spawner: каждая сессия — тред, который пишет
    /// старт/стоп в лог (детерминированный порядок через join
    /// директора) и уведомляет тест-канал.
    struct FakeSpawner {
        log: Arc<Mutex<Vec<String>>>,
        notify: Sender<String>,
        counter: Arc<AtomicU64>,
    }

    impl FakeSpawner {
        fn body(
            &self,
            _snapshot: AppliedSnapshot,
            stop: StopHandle,
            _state: Arc<AtomicU8>,
            dpi_state: Arc<AtomicU8>,
            _dns_direction: DnsDirection,
            snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
        ) -> JoinHandle<()> {
            let log = Arc::clone(&self.log);
            let notify = self.notify.clone();
            let index = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            std::thread::spawn(move || {
                dpi_state.store(DPI_STATE_RUNNING, Ordering::Release);
                let _ = notify.send(format!("start:{index}"));
                // Срез 12-23: генерация с приёмником снимков —
                // каждый полученный снимок уведомляет тест-канал
                // («snap:<генерация>») до стопа.
                while !stop.is_stopped() {
                    match snapshot_rx.as_ref().map(|rx| rx.try_recv()) {
                        Some(Ok(_)) => {
                            let _ = notify.send(format!("snap:{index}"));
                        }
                        _ => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
                log.lock()
                    .expect("the log lock")
                    .push(format!("stop:{index}"));
                dpi_state.store(DPI_STATE_ABSENT, Ordering::Release);
            })
        }
    }

    fn document(yaml: &str) -> Arc<ConfigDocument> {
        Arc::new(ConfigDocument::parse(yaml.to_owned()).expect("parse"))
    }

    /// 5б: тестовый снимок-генерация (документ + ОДИН реестр —
    /// дисциплина `RuntimeHost::snapshot`).
    fn gen_snapshot(yaml: &str) -> AppliedSnapshot {
        AppliedSnapshot {
            document: document(yaml),
            pools: Arc::new(NodePoolRegistry::new()),
        }
    }

    /// 12-48C: прод-пробы + резолв `tun.stack` — формы профиля
    /// (транспорт System реализован 12-48C): явный `rips`
    /// исполняется С Warning стабильности (DEFAULTS-гейт);
    /// `system` — исполняется чисто; `mixed` — исполняется С
    /// Warning стабильности (UDP-половина); `auto`/отсутствие —
    /// резолвится в System с явной Info-диагностикой
    /// (документированная политика `resolve.rs:176-204`: RIPS-
    /// стабильность не подтверждена; профиль владельца с явным
    /// `rips` НЕ меняется).
    #[test]
    fn stack_probes_resolve_profile_shapes() {
        // Явный `rips` — рантайм + Warning о стабильности.
        let resolution = aeris_tun::resolve_stack(
            aeris_tun::TunStack::Rips,
            aeris_tun::ParseNote::Exact,
            stack_probes(),
        )
        .expect("явный rips исполняется");
        assert_eq!(resolution.resolved, aeris_tun::TunStack::Rips);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(
            resolution.diagnostics[0].kind,
            aeris_tun::DiagnosticKind::Warning
        );
        // `system` — исполняется (транспорт реализован); чисто.
        let resolution = aeris_tun::resolve_stack(
            aeris_tun::TunStack::System,
            aeris_tun::ParseNote::Exact,
            stack_probes(),
        )
        .expect("явный system исполняется");
        assert_eq!(resolution.resolved, aeris_tun::TunStack::System);
        assert!(resolution.diagnostics.is_empty());
        // `mixed` — исполняется + Warning стабильности.
        let resolution = aeris_tun::resolve_stack(
            aeris_tun::TunStack::Mixed,
            aeris_tun::ParseNote::Exact,
            stack_probes(),
        )
        .expect("явный mixed исполняется");
        assert_eq!(resolution.resolved, aeris_tun::TunStack::Mixed);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(
            resolution.diagnostics[0].kind,
            aeris_tun::DiagnosticKind::Warning
        );
        // `auto` (в т.ч. отсутствие ключа) — System (AUTO-политика:
        // стабильность RIPS не подтверждена — DEFAULTS-гейт).
        let resolution = aeris_tun::resolve_stack(
            aeris_tun::TunStack::Auto,
            aeris_tun::ParseNote::AbsentResolvedToAuto,
            stack_probes(),
        )
        .expect("авто-политика резолвит System");
        assert_eq!(resolution.resolved, aeris_tun::TunStack::System);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(
            resolution.diagnostics[0].kind,
            aeris_tun::DiagnosticKind::Info
        );
    }

    /// ReCreate-порядок: предыдущая сессия стопит и JOIN'ится ПЕРЕД
    /// спавном новой (прецедент NtpOwner); завершение канала —
    /// стоп последней.
    #[test]
    fn director_recreates_in_order() {
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let (notify_tx, notify_rx) = channel::<String>();
        let spawner = FakeSpawner {
            log: Arc::clone(&log),
            notify: notify_tx,
            counter: Arc::new(AtomicU64::new(0)),
        };
        // Замыкание-перенос: FakeSpawner владеет полями; спавнер —
        // обёртка над телом.
        let state = Arc::new(AtomicU8::new(STATE_IDLE));
        let thread_state = Arc::clone(&state);
        let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        let thread_dpi = Arc::clone(&dpi_state);
        let dns_direction = DnsDirection::detached();
        let (tx, rx) = channel::<AppliedSnapshot>();
        let owner = {
            let spawner = spawner;
            std::thread::spawn(move || {
                director_loop(
                    rx,
                    thread_state,
                    thread_dpi,
                    dns_direction,
                    None,
                    |generation, stop, state, dpi, dns, snap| {
                        spawner.body(generation, stop, state, dpi, dns, snap)
                    },
                )
            })
        };

        tx.send(gen_snapshot("mode: rule\n")).expect("send");
        assert_eq!(notify_rx.recv().expect("notify"), "start:1");
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_RUNNING,
            "the DPI-атомик проходит сквозь генерации"
        );
        // К моменту `start:2` директор уже JOIN'нул первую сессию
        // (её `stop:1` гарантированно в логе — дедерминизм через
        // join, не через сон).
        tx.send(gen_snapshot("mode: rule\n")).expect("send");
        assert_eq!(notify_rx.recv().expect("notify"), "start:2");
        assert_eq!(
            *log.lock().expect("the log lock"),
            vec!["stop:1".to_owned()]
        );

        // Закрытие канала (воркер-экзит): стоп последней сессии.
        drop(tx);
        let _ = owner.join();
        assert_eq!(
            *log.lock().expect("the log lock"),
            vec!["stop:1".to_owned(), "stop:2".to_owned()]
        );
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_ABSENT,
            "после стопа последней сессии DPI честно ABSENT"
        );
    }

    /// Срез 12-23 (B-проводка): роутер доставляет снимки ТЕКУЩЕЙ
    /// генерации; ReCreate меняет sender-слот ПЕРЕД спавном; каждая
    /// генерация получает свои публикации (коалесинг-дисциплина
    /// «последний снимок — победитель» — на стороне потребителя).
    #[test]
    fn the_router_delivers_snapshots_to_the_current_generation() {
        use crate::provider_runtime::{RuntimeWiring, bind_and_load};
        use crate::provider_wiring::new_provider_routing_router;
        use aeris_reload::{HttpWiring, PathLayout};
        use aeris_routing::GeoData;

        // Минимальный живой BoundRouting (inline-провайдер — БЕЗ сети
        // и диска): тот же документ-рецепт, что в тестах владельца
        // цикла (provider_wiring).
        let doc = ConfigDocument::parse(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\nrules:\n  - RULE-SET,myset,FINAL\n"
                .to_owned(),
        )
        .expect("parse");
        let wiring = RuntimeWiring::new(
            PathLayout::new(
                std::env::temp_dir()
                    .join(format!("aeris-tun-direction-router-{}", std::process::id()))
                    .to_string_lossy()
                    .into_owned(),
            ),
            HttpWiring::defaults(),
        );
        let rt = tokio::runtime::Runtime::new().expect("the test runtime");
        let snapshot = Arc::new(
            rt.block_on(bind_and_load(&doc, None, &GeoData::new(), &wiring))
                .expect("bind_and_load"),
        );

        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let (notify_tx, notify_rx) = channel::<String>();
        let spawner = FakeSpawner {
            log: Arc::clone(&log),
            notify: notify_tx,
            counter: Arc::new(AtomicU64::new(0)),
        };
        let router = new_provider_routing_router();
        // Тест-хендл роутера (симуляция владельца цикла: публикация в
        // слот ТЕКУЩЕЙ генерации) — клон Arc, слот общий.
        let test_router = Arc::clone(&router);
        let state = Arc::new(AtomicU8::new(STATE_IDLE));
        let thread_state = Arc::clone(&state);
        let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        let thread_dpi = Arc::clone(&dpi_state);
        let dns_direction = DnsDirection::detached();
        let (tx, rx) = channel::<AppliedSnapshot>();
        let owner = {
            let spawner = spawner;
            std::thread::spawn(move || {
                director_loop(
                    rx,
                    thread_state,
                    thread_dpi,
                    dns_direction,
                    Some(router),
                    |generation, stop, state, dpi, dns, snap| {
                        spawner.body(generation, stop, state, dpi, dns, snap)
                    },
                )
            })
        };

        // Генерация 1: старт → публикация владельца доходит до НЕЁ.
        tx.send(gen_snapshot("mode: rule\n")).expect("send");
        assert_eq!(notify_rx.recv().expect("notify"), "start:1");
        {
            let slot = test_router.lock().expect("the router lock");
            slot.as_ref()
                .expect("the gen1 sender")
                .send(Arc::clone(&snapshot))
                .expect("the gen1 send");
        }
        assert_eq!(notify_rx.recv().expect("notify"), "snap:1");

        // ReCreate: директор JOIN'нул генерацию 1 и поменял слот на
        // генерацию 2 — публикация уходит ЕЙ (не мёртвой генерации).
        tx.send(gen_snapshot("mode: rule\n")).expect("send");
        assert_eq!(notify_rx.recv().expect("notify"), "start:2");
        {
            let slot = test_router.lock().expect("the router lock");
            slot.as_ref()
                .expect("the gen2 sender")
                .send(Arc::clone(&snapshot))
                .expect("the gen2 send");
        }
        assert_eq!(notify_rx.recv().expect("notify"), "snap:2");

        drop(tx);
        let _ = owner.join();
    }

    /// Директор без снимков: закрытие канала — выход; состояние
    /// честно `IDLE`.
    #[test]
    fn dropping_the_sink_ends_the_director() {
        let state = Arc::new(AtomicU8::new(STATE_IDLE));
        let thread_state = Arc::clone(&state);
        let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        let thread_dpi = Arc::clone(&dpi_state);
        let dns_direction = DnsDirection::detached();
        let (tx, rx) = channel::<AppliedSnapshot>();
        let owner = std::thread::spawn(move || {
            director_loop(
                rx,
                thread_state,
                thread_dpi,
                dns_direction,
                None,
                |_generation, _stop, _state, _dpi, _dns, _snap| -> JoinHandle<()> {
                    panic!("no generations — the spawner stays idle")
                },
            )
        });
        drop(tx);
        let _ = owner.join();
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
    }

    /// Конфиг-гейт: документ БЕЗ tun-секции — честный скап (ДО
    /// OS-эффектов: библиотека/устройство не трогаются).
    #[test]
    fn a_document_without_tun_stays_off() {
        let doc = document("mode: rule\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(
            &doc,
            &stop,
            &state,
            &dpi_state,
            &DnsDirection::detached(),
            None,
            pools,
        )
        .expect("skip is ok");
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_ABSENT,
            "DPI-модуль не ставится вне сессии"
        );
    }

    /// Конфиг-гейт: `tun.enable: false` — честный скап.
    #[test]
    fn a_disabled_tun_stays_off() {
        let doc = document("mode: rule\ntun:\n  enable: false\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(
            &doc,
            &stop,
            &state,
            &dpi_state,
            &DnsDirection::detached(),
            None,
            pools,
        )
        .expect("skip is ok");
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
    }

    /// DPI-порядок гейтов (срез 12-13; AUD-T5-01 — семантика D-55):
    /// документ С `zapret:`-секцией но БЕЗ tun-секции / при
    /// выключенном tun и `standalone: false` (дефолт) — DPI-движок
    /// НЕ ставится (DPI едет с VPN-захватом: без VPN плоскости
    /// нет — честно off), статус честно ABSENT. Детерминированно:
    /// конфиг-гейты СРАБАТЫВАЮТ до резолвера WinDivert (ДО
    /// OS-эффектов).
    #[test]
    fn a_zapret_section_without_a_session_installs_no_engine() {
        let doc = document("mode: rule\n\nzapret: {}\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(
            &doc,
            &stop,
            &state,
            &dpi_state,
            &DnsDirection::detached(),
            None,
            pools,
        )
        .expect("skip is ok");
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_ABSENT,
            "вне VPN-сессии DPI-планирования нет (standalone: false — D-55)"
        );
    }

    /// AUD-T5-01: sessionless-ветка — конфиг-гейт `zapret:`-секции
    /// fail-closed: невалидная форма — честный отказ сессии (та же
    /// дисциплина, что и у полного пути; гейт СРАБАТЫВАЕТ до
    /// OS-эффектов — детерминированно: парсер отказывает до
    /// резолвера WinDivert).
    #[test]
    fn a_sessionless_document_with_a_bad_zapret_section_refuses() {
        let doc = document("mode: rule\n\nzapret:\n  standalone: \"yes\"\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let pools = Arc::new(NodePoolRegistry::new());
        let error = run_session(
            &doc,
            &stop,
            &state,
            &dpi_state,
            &DnsDirection::detached(),
            None,
            pools,
        )
        .expect_err("невалидная форма — честный отказ");
        assert!(
            error.contains("the zapret section"),
            "честная конфиг-ошибка: {error}"
        );
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_ABSENT,
            "плоскость не планировалась (конфиг-гейт до OS-эффектов)"
        );
    }

    // ===== AUD-T2-15: DNS-направление в сессионных формах =====

    /// AUD-T2-15 (Always On — ARCHITECTURE:61): документ БЕЗ TUN-
    /// секции — DNS-машина ВСЁ РАВНО строится и публикуется (ячейка
    /// направления); `dns.enable` по умолчанию ВЫКЛ (дефолты D-66
    /// п.2) → честно `stopped` (машина собрана — НЕ `unavailable`).
    #[test]
    fn a_document_without_tun_still_builds_the_dns_machine() {
        let doc = document("mode: rule\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let dns = DnsDirection::detached();
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(&doc, &stop, &state, &dpi_state, &dns, None, pools)
            .expect("сессионная-без-TUN форма — Ok");
        assert!(dns.has_machine(), "машина опубликована (Always On)");
        assert!(
            dns.dns_stopped(),
            "дефолт `dns.enable: false` — честно stopped (AUD-T2-04)"
        );
        assert!(!dns.dns_running());
    }

    /// AUD-T2-15: `dns.enable: true` в сессионной-без-TUN форме —
    /// SERVICE-гейт ВКЛ → честно `running` НЕЗАВИСИМО от сессии.
    #[test]
    fn an_enabled_dns_section_marks_the_sessionless_machine_running() {
        let doc = document("mode: rule\ndns:\n  enable: true\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let dns = DnsDirection::detached();
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(&doc, &stop, &state, &dpi_state, &dns, None, pools)
            .expect("сессионная-без-TUN форма — Ok");
        assert!(dns.has_machine());
        assert!(dns.dns_running(), "SERVICE-гейт ВКЛ — running");
        assert!(!dns.dns_stopped());
    }

    /// AUD-T2-15: `tun.enable: false` — TUN-сессии нет, но DNS-
    /// машина живёт (независимый lifecycle — AGENTS §2).
    #[test]
    fn a_disabled_tun_keeps_the_dns_machine_alive() {
        let doc = document("mode: rule\ntun:\n  enable: false\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        let dns = DnsDirection::detached();
        let pools = Arc::new(NodePoolRegistry::new());
        run_session(&doc, &stop, &state, &dpi_state, &dns, None, pools)
            .expect("tun выключен — сессионная-без-TUN форма — Ok");
        assert!(dns.has_machine(), "DNS живёт при выключенном TUN");
    }

    /// AUD-T2-15: конец директора (воркер-экзит) — DNS-ячейки честно
    /// ABSENT (машины поколений более нет).
    #[test]
    fn the_director_exit_resets_the_dns_cells() {
        let dns = DnsDirection::detached();
        // Seeding: машина опубликована (рецепт — через маппер: как в
        // проде, дефолты D-66 п.2).
        let doc = document("mode: rule\ndns:\n  enable: true\n");
        let mapping = map_from_document(&doc, &[]).expect("маппинг");
        let injections =
            crate::dns_bundle::compose_resolver_injections(&mapping.raw, None).expect("инъекции");
        let recipe = crate::dns_direction::DnsMachineRecipe {
            raw: mapping.raw.clone(),
            enabled: mapping.enabled,
            hosts_env: None,
            router: None,
        };
        dns.publish(
            crate::dns_runtime::DnsRelaySlot::new_with_service(
                crate::dns_runtime::build_relay_resolver(&mapping.raw, injections)
                    .expect("сборка чистая (D-54 — фабрика PURE)"),
                mapping.enabled,
            ),
            recipe,
        );
        dns.mark_state(mapping.enabled);
        assert!(dns.has_machine() && dns.dns_running());
        // Директор без снимков: закрытие канала — выход + сброс.
        let thread_dns = dns.clone();
        let state = Arc::new(AtomicU8::new(STATE_IDLE));
        let thread_state = Arc::clone(&state);
        let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        let thread_dpi = Arc::clone(&dpi_state);
        let (tx, rx) = channel::<AppliedSnapshot>();
        let owner = std::thread::spawn(move || {
            director_loop(
                rx,
                thread_state,
                thread_dpi,
                thread_dns,
                None,
                |_generation, _stop, _state, _dpi, _dns, _snap| -> JoinHandle<()> {
                    panic!("no generations — the spawner stays idle")
                },
            )
        });
        drop(tx);
        let _ = owner.join();
        assert!(
            !dns.has_machine(),
            "воркер-экзит — машин поколений более нет (честный ABSENT)"
        );
        assert!(!dns.dns_running() && !dns.dns_stopped());
    }

    // ===== AUD-T5-03/T5-04: шов плоскости DPI — старт + тик-фаза =====

    /// Рычаг состояния (внешняя переключалка честного состояния —
    /// семантика прод-модуля [`WindowsDpiModule::state`]: спонтанная
    /// смерть цикла движка читается ВНЕ apply-циклов).
    #[derive(Clone)]
    struct StateKnob(Arc<Mutex<ModuleState>>);

    /// Фейк-модуль наблюдателя: жизненные методы пишут рычаг,
    /// `state()` читает его (внешняя переключалка эмулирует
    /// спонтанную смерть цикла — класс жизни прод-модуля).
    struct FakeStateModule(StateKnob);

    impl crate::core_root::DpiModule for FakeStateModule {
        fn start(
            &mut self,
            inputs: crate::core_root::DpiStartInputs,
        ) -> Result<crate::core_root::DpiStartReport, String> {
            *self.0.0.lock().expect("the knob lock") = ModuleState::Running;
            Ok(crate::core_root::DpiStartReport {
                strategies_declared: inputs.settings.strategies.len(),
            })
        }

        fn stop(&mut self) -> Result<(), String> {
            *self.0.0.lock().expect("the knob lock") = ModuleState::Stopping;
            Ok(())
        }

        fn join(&mut self) -> Result<(), String> {
            *self.0.0.lock().expect("the knob lock") = ModuleState::Stopped;
            Ok(())
        }

        fn state(&self) -> ModuleState {
            *self.0.0.lock().expect("the knob lock")
        }
    }

    /// AUD-T5-03/T5-04: ветви старта шва + тик-фаза честного
    /// статуса. Границы порядка (WFP до старта / стоп до сброса
    /// guard'а) фиксируются на уровне КОМПОЗИЦИИ (тесты
    /// `worker_runtime` — контракт `zapret_alignment` §3); здесь —
    /// старт-ветви и обе точки перехода наблюдателя.
    #[test]
    fn session_dpi_seam_pings_the_planes_on_spontaneous_death() {
        let knob = StateKnob(Arc::new(Mutex::new(ModuleState::Stopped)));
        let mut owner = DpiOwner::new(Box::new(FakeStateModule(knob.clone())));
        // Журнал наблюдателя (семантика plane_cell — коалесинг
        // «последнее значение» живёт в ячейке пайплайна; журнал
        // фиксирует КАЖДЫЙ пинг).
        let planes = Arc::new(Mutex::new(Vec::<crate::tun_pipeline::DpiPlane>::new()));
        let sink = {
            let planes = Arc::clone(&planes);
            Arc::new(move |plane: crate::tun_pipeline::DpiPlane| {
                planes.lock().expect("the planes lock").push(plane);
            }) as crate::dpi_runtime::DpiPlaneObserver
        };
        owner.set_observer(Some(sink));
        let doc = document(
            "mode: rule\n\nzapret:\n  mode: list-based\n  strategies:\n    - id: youtube\n      args: [\"--filter-tcp=443\"]\n",
        );
        let cell = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        // AUD-T5-03: старт — через шов (в композиции — после
        // WFP-коммита); здесь фиксируются ветви честного статуса.
        let mut seam = SessionDpiPlane {
            owner: Some(owner),
            document: &doc,
            dpi_state: &cell,
            // AUD-T5-15: входы выравнивания — в тесте нет ни
            // сессии, ни TUN-пайплайна: дефолт DEFAULTS + K3=false.
            kill_switch_mode: KillSwitchMode::ProxyOnly,
            tun_zapret_leg_active: false,
            last: None,
        };
        // Реальный поток старта: apply → start → пинг Active +
        // ячейка RUNNING.
        seam.dpi_start();
        assert_eq!(cell.load(Ordering::Acquire), DPI_STATE_RUNNING);
        assert_eq!(
            *planes.lock().expect("the planes lock"),
            vec![crate::tun_pipeline::DpiPlane::Active],
            "старт пингует плоскость"
        );

        // Без изменения — NO-OP (ни пинга, ни записи ячейки).
        seam.on_tick();
        assert_eq!(planes.lock().expect("the planes lock").len(), 1);

        // Спонтанная смерть (bQuit-щит / транспорт) — честный
        // статус → пинг наблюдателя (Inactive — атрибуция
        // ZAPRET→DIRECT, CONFIGURATION:81) + ячейка FAILED
        // (сервисный признак `failed`).
        *knob.0.lock().expect("the knob lock") = ModuleState::Failed;
        seam.on_tick();
        assert_eq!(cell.load(Ordering::Acquire), DPI_STATE_FAILED);
        assert_eq!(
            *planes.lock().expect("the planes lock"),
            vec![
                crate::tun_pipeline::DpiPlane::Active,
                crate::tun_pipeline::DpiPlane::Inactive
            ]
        );

        // Возрождение после рестарта — RUNNING (ячейка + пинг
        // Active): наблюдатель следит за ОБЕИМИ направлениями
        // перехода.
        *knob.0.lock().expect("the knob lock") = ModuleState::Running;
        seam.on_tick();
        assert_eq!(cell.load(Ordering::Acquire), DPI_STATE_RUNNING);
        assert_eq!(
            *planes.lock().expect("the planes lock"),
            vec![
                crate::tun_pipeline::DpiPlane::Active,
                crate::tun_pipeline::DpiPlane::Inactive,
                crate::tun_pipeline::DpiPlane::Active
            ]
        );
    }
}
