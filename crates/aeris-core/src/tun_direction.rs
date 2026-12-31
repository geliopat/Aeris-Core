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
//!    join. Спавнер сессии — ДЖЕНЕРИК-ШОВ (D-54): прод спавнит
//!    поток-владельца, тесты инъецируют фейковую сессию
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

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_dpi::lua_runtime::DlogSink;
use aeris_tun::{
    DEFAULT_TUN_MTU, DeviceStartRequest, IphlpapiInterfaceOps, RandomIss, TcpTerminationProfile,
    TcpTerminator, WfpRuntimeSession, WintunTunDevice, resolve_device_name,
};

use crate::core_root::{ModuleState, WindowsDpiModule, resolve_windivert_library};
use crate::dns_bundle::compose_resolver_injections;
use crate::dns_config::map_from_document;
use crate::dns_pipeline::assemble_dns;
use crate::dpi_runtime::DpiOwner;
use crate::node_composition::compose_nodes;
use crate::provider_runtime::BoundRouting;
use crate::provider_wiring::ProviderRoutingRouter;
use crate::sniffer_config::{SnifferSeam, SnifferSettings};
use crate::tun_bridge::VlessTunDialer;
use crate::tun_command::map_raw_tun;
use crate::tun_runtime::{
    RuntimeConfig, StopHandle, SystemClock, SystemPause, occupied_adapter_names,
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

// ---------------------------------------------------------------------------
// the direction handle
// ---------------------------------------------------------------------------

/// The direction handle (десктоп-ручка): диспетч пушит применённые
/// документы; состояние читает `status.get` (честная атрибуция).
pub struct TunDirectionHandle {
    sink: Sender<Arc<ConfigDocument>>,
    state: Arc<AtomicU8>,
    dpi: Arc<AtomicU8>,
}

impl TunDirectionHandle {
    /// Push the applied document (fire-and-forget — диспетч НЕ ждёт
    /// сессию: канал, не работа; прецедент 12-6b/12-9b). The send
    /// failure is the closed channel (воркер-экзит гонится с
    /// последним пушем) — никогда не отказ диспетча.
    pub fn push(&self, document: Arc<ConfigDocument>) {
        let _ = self.sink.send(document);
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
}

/// Spawn the direction: (ручка, поток-директор). The owner thread
/// joins при воркер-экзите (после `drop` ручки — директор стопит
/// сессию и завершается; дисциплина `run_on` как у NTP/провайдера).
///
/// `router` — слот наблюдателя провайдера (срез 12-23 — B-проводка):
/// директор меняет sender-слот ПЕРЕД спавном каждой генерации, сессия
/// получает приёмник снимков своей генерации. `None` —
/// провайдер-направление отсутствует честно (шов не инъецируется).
pub fn spawn_tun_direction(
    router: Option<ProviderRoutingRouter>,
) -> (TunDirectionHandle, JoinHandle<()>) {
    let (tx, rx) = channel::<Arc<ConfigDocument>>();
    let state = Arc::new(AtomicU8::new(STATE_IDLE));
    let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
    let thread_state = Arc::clone(&state);
    let thread_dpi = Arc::clone(&dpi_state);
    let owner = std::thread::Builder::new()
        .name("aeris-tun-direction".to_owned())
        .spawn(move || director_loop(rx, thread_state, thread_dpi, router, production_spawner))
        .expect("the direction thread spawns (fail-visible — the tun_runtime::start precedent)");
    (
        TunDirectionHandle {
            sink: tx,
            state,
            dpi: dpi_state,
        },
        owner,
    )
}

// ---------------------------------------------------------------------------
// the director (генерации + ReCreate + остановка)
// ---------------------------------------------------------------------------

/// The director loop: каждая генерация — ReCreate (стоп
/// ПРЕДЫДУЩЕЙ сессии ПЕРЕД спавном новой — прецедент `NtpOwner`);
/// закрытие канала (воркер-экзит) — стоп последней сессии → join.
///
/// `spawn_session` — ДЖЕНЕРИК-ШОВ (D-54): прод спавнит
/// поток-владельца ([`production_spawner`]); тесты инъецируют
/// фейковую сессию (порядок детерминирован без OS-эффектов).
fn director_loop<F>(
    rx: Receiver<Arc<ConfigDocument>>,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    router: Option<ProviderRoutingRouter>,
    mut spawn_session: F,
) where
    F: FnMut(
        Arc<ConfigDocument>,
        StopHandle,
        Arc<AtomicU8>,
        Arc<AtomicU8>,
        Option<Receiver<Arc<BoundRouting>>>,
    ) -> JoinHandle<()>,
{
    let mut current: Option<(StopHandle, JoinHandle<()>)> = None;
    while let Ok(document) = rx.recv() {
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
            document,
            stop.clone(),
            Arc::clone(&state),
            Arc::clone(&dpi_state),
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
}

/// The production session spawner: поток-владелец (D-g21 — устройство
/// и луп делят ОДИН поток). Spawn failure panics with a fixed
/// message — fail-visible (прецедент `tun_runtime::start`).
fn production_spawner(
    document: Arc<ConfigDocument>,
    stop: StopHandle,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("aeris-tun-session".to_owned())
        .spawn(move || session_thread(document, stop, state, dpi_state, snapshot_rx))
        .expect("the session thread spawns (fail-visible — the tun_runtime::start precedent)")
}

/// The session thread body: результат сессии — структурная
/// диагностика (причины НЕ содержат значений профиля); состояние
/// чествует `IDLE`/DPI `ABSENT` на выходе (нормальный путь;
/// директор дублирует `IDLE` как страховку).
fn session_thread(
    document: Arc<ConfigDocument>,
    stop: StopHandle,
    state: Arc<AtomicU8>,
    dpi_state: Arc<AtomicU8>,
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
) {
    match run_session(&document, &stop, &state, &dpi_state, snapshot_rx) {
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
/// - `system: false` — транспорт System/Mixed в срезе НЕ реализован
///   (механика «TCP через системный стек» — TBD владельцу); ре-
///   инъекция пакетов Wintun-адаптера в ядро физически невозможна
///   (пакеты читает приложение; факт зафиксирован этапа 11 —
///   `plan_stage11_integration`);
/// - `rips: true` — нативный RIPS-движок (`aeris-rips`) — часть
///   бинария, хост-зависимостей нет;
/// - `rips_stable: false` — DEFAULTS-гейт («RIPS после подтверждения
///   стабильности; до этого не объявлять готовым»): артефакта
///   подтверждения стабильности нет — явный `stack: rips`-запрос
///   исполняется С Warning-диагностикой, AUTO-политика RIPS не
///   выбирает.
#[must_use]
fn stack_probes() -> aeris_tun::StackAvailability {
    aeris_tun::StackAvailability {
        system: false,
        rips: true,
        rips_stable: false,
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
    snapshot_rx: Option<Receiver<Arc<BoundRouting>>>,
) -> Result<(), String> {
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
    let Some(section) = document.tun_section() else {
        eprintln!("aeris-core: the document carries no tun section; the session stays off");
        return Ok(());
    };
    let raw = map_raw_tun(section).map_err(|error| format!("the tun section: {error}"))?;
    if !raw.enable {
        eprintln!("aeris-core: tun.enable is off; the session stays off");
        return Ok(());
    }

    // (0b) V6 (срез 12-47B): `tun.stack` КОНСУМИРУЕТСЯ живым путём —
    // РАННИЙ гейт (дешёвый — ДО OS-эффектов старта устройства;
    // прецедент «конфиг-гейты ДО OS-эффектов»). Контракт D-04/
    // TUN-01; политика `aeris-tun::resolve_stack` — явная
    // диагностика, скрытая смена стека запрещена (AGENTS §2). До
    // 12-47B рантайм-путь стек НЕ читал (всегда Wintun+RIPS) —
    // тихая подмена запрошенного режима; теперь якорь честен:
    // - `stack: rips` — рантайм RIPS + Warning о стабильности
    //   (явный запрос НЕ требует подтверждения — политика резолва);
    // - `stack: system`/`mixed` — FAIL-CLOSED (типизированный отказ
    //   сессии): транспорт System/Mixed в срезе НЕ реализован
    //   (механика — TBD владельцу; ре-инъекция пакетов в системный
    //   стек физически невозможна в Wintun-модели — факт этапа 11);
    //   тихий ран RIPS на таком запросе = скрытый фолбэк (запрет);
    // - `stack: auto`/отсутствие — резолв AUTO-политикой: при
    //   неподтверждённой стабильности и недоступном System —
    //   fail-closed (DEFAULTS-гейт).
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
    // Рантайм-путь исполняет только RIPS-резолв (иное — либо отказ
    // выше, либо недостижимо при текущих пробах `stack_probes`).
    debug_assert!(stack_resolution.resolved == aeris_tun::TunStack::Rips);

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

    // The composition inputs clone OUT before the routing surfaces
    // are consumed (the borrow-then-consume order — live-gate recipe).
    let iface_plan = assembly.iface_plan().clone();
    let wfp_plan = assembly.wfp_plan().cloned();
    let kill_switch_mode = assembly.kill_switch_mode();
    let wiring = assembly.tun().wiring.clone();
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
    let router_seam: Arc<dyn aeris_dns::EndpointRouter> = router_clone;
    injections.endpoint_router = Some(router_seam);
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
    let dns = assemble_dns(document, injections, &lan_addresses)
        .map_err(|error| format!("the dns assembly: {error}"))?;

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
    // Каскад `dialer-proxy` для vless-носителя (срез 12-40 C23c):
    // карта несущих — в оба диалера (главный + роутерный).
    let vless_carriers = composition.vless_carriers().clone();
    for name in wg_nodes.keys() {
        eprintln!("aeris-core: the wg leg registered: name={name:?} (lazy connect)");
    }
    let tls = aeris_tls::system_client_config()
        .map(Arc::new)
        .map_err(|error| format!("the system TLS config: {error}"))?;
    let transport =
        aeris_connect::default_transport().map_err(|error| format!("the transport: {error}"))?;
    let runtime =
        tokio::runtime::Runtime::new().map_err(|_| "the async runtime unavailable".to_owned())?;
    let vless = VlessTunDialer::new(
        runtime.handle().clone(),
        nodes.clone(),
        transport.clone(),
        Arc::clone(&tls),
    );
    let dialer = crate::carrier_dialer::CarrierDialer::new(
        runtime.handle().clone(),
        vless,
        wg_nodes.clone(),
        vless_carriers.clone(),
    );
    // (4a) СОБСТВЕННЫЙ диалер роутера (срез 12-38b — владение:
    // мутабельный диалер пайплайна НЕ шарится; роутер диалится из
    // pump-потока DNS-запросов).
    let router_dialer = Arc::new(crate::dns_endpoint_router::CarrierRoutedDialer::new(
        crate::carrier_dialer::CarrierDialer::new(
            runtime.handle().clone(),
            VlessTunDialer::new(runtime.handle().clone(), nodes, transport, tls),
            // Клон: индекс UDP-способности (5a0d, 12-47A P7-A1)
            // консумирует `spec.udp` WG-шаблонов ПОСЛЕ сборки диалера.
            wg_nodes.clone(),
            vless_carriers,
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
            ),
    );
    // (5a0) D13 роутер (срез 12-38b): снимок поверхности ДО консюма
    // цепей/групп композицией (клон — пайплайн получает свою пару);
    // взведение диалера (шаг (4a)) + имена нод известность-проверки.
    dns_router.seed(routing.chain.clone(), routing.groups.clone());
    dns_router.arm(router_dialer, composition.nodes().keys().cloned().collect());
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
    // сессии, AGENTS §2): владелец `DpiOwner` над прод-модулем;
    // наблюдатель — ячейка плоскости сессии (потребление —
    // tick-грид лупа, 12-12-i). Честные ветви (PROJECT-решение 3):
    // нет секции — модуль НЕ ставится (kill-switch прецедент);
    // отказ доставки/движка — DPI `failed`, сессия продолжается;
    // невалидная форма — честный отказ сессии (конфиг-ошибка
    // видима, fail-closed).
    let dpi_owner = match ZapretSettings::from_document(document) {
        Err(error) => return Err(format!("the zapret section: {error}")),
        Ok(None) => None,
        Ok(Some(_)) => {
            match resolve_windivert_library() {
                Err(message) => {
                    eprintln!(
                        "aeris-core: WinDivert.dll refused: {message}; the DPI plane stays down"
                    );
                    dpi_state.store(DPI_STATE_FAILED, Ordering::Release);
                    None
                }
                Ok((library, source)) => {
                    eprintln!("aeris-core: WinDivert.dll: {}", source.label());
                    let module = WindowsDpiModule::new(
                        library,
                        Arc::new(CoreLogSink::new()) as Arc<dyn DlogSink>,
                    );
                    let mut owner = DpiOwner::new(Box::new(module));
                    owner.set_observer(Some(session.dpi_observer()));
                    match owner.apply_document(document) {
                        Ok(_) if owner.state() == ModuleState::Running => {
                            dpi_state.store(DPI_STATE_RUNNING, Ordering::Release);
                            eprintln!("aeris-core: the DPI plane is up");
                        }
                        Ok(_) => {
                            // Теоретическая ветка (свежий владелец +
                            // присутствующая секция = `Started`);
                            // честный статус читает состояние модуля.
                            dpi_state.store(DPI_STATE_ABSENT, Ordering::Release);
                        }
                        Err(error) => {
                            dpi_state.store(DPI_STATE_FAILED, Ordering::Release);
                            eprintln!(
                                "aeris-core: the DPI engine refused: {error}; the session continues without the DPI plane"
                            );
                        }
                    }
                    Some(owner)
                }
            }
        }
    };
    let mut terminator = TcpTerminator::new(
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
    );
    let config = RuntimeConfig::default();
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
    let outcome = drive_live_session(
        device,
        wiring,
        &mut IphlpapiInterfaceOps,
        &iface_plan,
        wfp_ops,
        wfp_plan.as_ref(),
        &mut |delay: Duration| std::thread::sleep(delay),
        &mut terminator,
        &mut session,
        &mut pause,
        &config,
        stop,
        recovery.as_mut(),
    );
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

    // The DPI stow (после лупа — PROJECT-решение 1: WinDivert-
    // фильтры НЕЗАВИСИМЫ от адаптера; «адаптер ПОСЛЕДНЕЕ» —
    // дисциплина ресурсов `drive_live_session`). Провал стоу —
    // честная диагностика (движок мог пережить сессию — видно).
    if let Some(mut owner) = dpi_owner
        && let Err(error) = owner.close()
    {
        eprintln!("aeris-core: the DPI stow failed: {error}");
    }
    Ok(())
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
            _document: Arc<ConfigDocument>,
            stop: StopHandle,
            _state: Arc<AtomicU8>,
            dpi_state: Arc<AtomicU8>,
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

    /// 12-47B: прод-пробы + резолв `tun.stack` — формы профиля:
    /// явный `rips` исполняется С Warning стабильности (DEFAULTS-
    /// гейт); `system`/`mixed` — честный fail-closed (транспорт
    /// не реализован — тихий ран RIPS был бы скрытым фолбэком);
    /// `auto`/отсутствие — fail-closed (стабильность не
    /// подтверждена + System недоступен).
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
        // `system`/`mixed` — fail-closed (типизированный отказ).
        for requested in [aeris_tun::TunStack::System, aeris_tun::TunStack::Mixed] {
            let err =
                aeris_tun::resolve_stack(requested, aeris_tun::ParseNote::Exact, stack_probes())
                    .expect_err("транспорт не реализован");
            assert!(
                matches!(err, aeris_tun::TunError::DeviceUnavailable(_)),
                "{requested:?}: {err:?}"
            );
        }
        // `auto` (в т.ч. отсутствие ключа) — fail-closed.
        let err = aeris_tun::resolve_stack(
            aeris_tun::TunStack::Auto,
            aeris_tun::ParseNote::AbsentResolvedToAuto,
            stack_probes(),
        )
        .expect_err("авто-политика не выбирает неподтверждённый RIPS");
        assert!(matches!(err, aeris_tun::TunError::DeviceUnavailable(_)));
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
        let (tx, rx) = channel::<Arc<ConfigDocument>>();
        let owner = {
            let spawner = spawner;
            std::thread::spawn(move || {
                director_loop(
                    rx,
                    thread_state,
                    thread_dpi,
                    None,
                    |document, stop, state, dpi, snap| {
                        spawner.body(document, stop, state, dpi, snap)
                    },
                )
            })
        };

        tx.send(document("mode: rule\n")).expect("send");
        assert_eq!(notify_rx.recv().expect("notify"), "start:1");
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_RUNNING,
            "the DPI-атомик проходит сквозь генерации"
        );
        // К моменту `start:2` директор уже JOIN'нул первую сессию
        // (её `stop:1` гарантированно в логе — дедерминизм через
        // join, не через сон).
        tx.send(document("mode: rule\n")).expect("send");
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
        let (tx, rx) = channel::<Arc<ConfigDocument>>();
        let owner = {
            let spawner = spawner;
            std::thread::spawn(move || {
                director_loop(
                    rx,
                    thread_state,
                    thread_dpi,
                    Some(router),
                    |document, stop, state, dpi, snap| {
                        spawner.body(document, stop, state, dpi, snap)
                    },
                )
            })
        };

        // Генерация 1: старт → публикация владельца доходит до НЕЁ.
        tx.send(document("mode: rule\n")).expect("send");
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
        tx.send(document("mode: rule\n")).expect("send");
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

    /// Директор без документов: закрытие канала — выход; состояние
    /// честно `IDLE`.
    #[test]
    fn dropping_the_sink_ends_the_director() {
        let state = Arc::new(AtomicU8::new(STATE_IDLE));
        let thread_state = Arc::clone(&state);
        let dpi_state = Arc::new(AtomicU8::new(DPI_STATE_ABSENT));
        let thread_dpi = Arc::clone(&dpi_state);
        let (tx, rx) = channel::<Arc<ConfigDocument>>();
        let owner = std::thread::spawn(move || {
            director_loop(
                rx,
                thread_state,
                thread_dpi,
                None,
                |_document, _stop, _state, _dpi, _snap| -> JoinHandle<()> {
                    panic!("no documents — the spawner stays idle")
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
        run_session(&doc, &stop, &state, &dpi_state, None).expect("skip is ok");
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
        run_session(&doc, &stop, &state, &dpi_state, None).expect("skip is ok");
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
    }

    /// DPI-порядок гейтов (срез 12-13): документ С `zapret:`-секцией
    /// но БЕЗ tun-секции / при выключенном tun — DPI-движок НЕ
    /// ставится (DPI — компонент СЕССИИ; сессии нет — планирования
    /// нет), статус честно ABSENT. Детерминированно: конфиг-гейты
    /// СРАБАТЫВАЮТ до резолвера WinDivert (ДО OS-эффектов).
    #[test]
    fn a_zapret_section_without_a_session_installs_no_engine() {
        let doc = document("mode: rule\n\nzapret: {}\n");
        let stop = StopHandle::new();
        let state = AtomicU8::new(STATE_IDLE);
        let dpi_state = AtomicU8::new(DPI_STATE_ABSENT);
        run_session(&doc, &stop, &state, &dpi_state, None).expect("skip is ok");
        assert_eq!(state.load(Ordering::Acquire), STATE_IDLE);
        assert_eq!(
            dpi_state.load(Ordering::Acquire),
            DPI_STATE_ABSENT,
            "вне сессии DPI-планирования нет (даже с zapret-секцией)"
        );
    }
}
