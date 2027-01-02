//! Этап 12 (срез 12-9b) — `provider_wiring`: the live wiring of the
//! provider update cycle into the endpoint-B worker.
//!
//! # Shape
//!
//! The 12-6b `spawn_owner_thread` precedent applied to the
//! [`ProviderCycleOwner`](crate::provider_cycle) machine:
//!
//! 1. **The detached owner thread** owns a tokio current-thread runtime
//!    and the machine; the worker feeds applied snapshots over the
//!    unbounded channel after a SUCCESSFUL `core.config.sync` (the
//!    dispatch never waits on the cycle — the channel, not the work);
//! 2. **The п.4 onUpdate ping** rides the [`RuntimeWiring::on_update`]
//!    seam: every strategy/mappings swap pings the owner (bounded
//!    capacity — coalescing: a pending ping's republish reads the
//!    CURRENT binding state and covers the dropped changes; the swap
//!    happens-before the ping, consumption after the drop reads
//!    post-change state — eventually consistent); the owner consumes
//!    through [`ProviderCycleOwner::republish`](crate::provider_cycle::ProviderCycleOwner::republish)
//!    (rebuild WITHOUT the п.4 `update()` — the pull loops own
//!    freshness; parity: the reference consumes the swapped strategy
//!    at the next dial);
//! 3. **The geo consumption driver:** when the document enables
//!    `geo-auto-update`, the generation ReCreate spawns the п.4
//!    scheduler ([`spawn_geo_auto_update`](crate::provider_cycle::spawn_geo_auto_update)
//!    — the `auto_update` gate rides this integration layer) and arms
//!    the tick at the configured interval; each tick runs
//!    [`ProviderCycleOwner::refresh_geo`](crate::provider_cycle::ProviderCycleOwner::refresh_geo)
//!    (the п.4 file refresh → bundle reload → rebuild → publish; the
//!    `UpdateSkip` outcome tolerates the in-flight scheduler). The
//!    FIRST tick lands one interval after the generation (the п.4
//!    scheduler owns the immediate file phase; consumption follows).
//! 4. **The fabrics** (the `NtpSettings::from_document` precedent):
//!    [`geo_settings_from_document`] / [`http_wiring_from_document`]
//!    read the document accessors; absent values keep the п.4
//!    reference defaults.
//! 5. **The home directory** (owner decision 29.12.2026, variant (a) —
//!    parity `constant/path.go` init): [`worker_home_dir`] derives it
//!    from the environment (`XDG_CONFIG_HOME` when set, else
//!    `os.UserHomeDir()` parity — `HOME`, then `USERPROFILE` — plus
//!    `.config`; + `mihomo` — the reference directory name). Under
//!    LocalSystem the derivation reads the SYSTEM profile — ровно так
//!    mihomo-служба находит свой каталог. NOT derivable → the honest
//!    skip (the worker continues — the NTP factory-failure precedent).
//!
//! # Boundaries
//!
//! - The worker exit closes the direction: the sink drops → the owner
//!   loop ends → the п.4 loops close with the await (п.4 `Close()`
//!   parity) + the geo scheduler aborts (the 12-6b join discipline).
//! - The status surface stays OUT of the IPC contract: structural
//!   eprintln diagnostics of the outcomes (the 12-6 precedent — the
//!   `status.get` wire shape never changes).
//! - `user_rules` stays `None` (решение 2 PROJECT 12-9b): the contract
//!   `core.config.sync` carries the ORIGINAL YAML only; pushing user
//!   rules is an IPC-form change (owner approval — явный остаток).
//! - The geo runtime enable flags stay FALSE (паритет «set during
//!   geodata init»): the geodata-init surface does not exist yet —
//!   до него гео-цикл честно инертен (`update_databases` не обновляет
//!   ничего; шаг всё равно потребляет файлы на диске).
//! - The stage-4 consumer (the live pipeline hot-swap) rides the
//!   observer ROUTER (срез 12-23 — B-проводка): the owner thread
//!   publishes to the CURRENT session generation's sender slot
//!   ([`ProviderRoutingRouter`] — директор `tun_direction` меняет
//!   слот ПЕРЕД спавном каждой генерации); устаревший генерации
//!   (sender мёртвой сессии) дропает честно — коалесинг
//!   «последний снимок — победитель» (прецедент пинга 12-9b) покрывает
//!   промежуток, следующая публикация/репаблиш довозит состояние.
//! - No new external dependencies (tokio `sync`/`time`/`rt` — уже в
//!   графе ядра).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_reload::{FetchDialer, GeoSettings, HttpWiring, PathLayout};
use tokio::sync::mpsc::UnboundedSender;

use crate::dns_runtime::NodeResolver as _;
use crate::fetch_dialer::CompositionFetchDialer;
use crate::node_composition::compose_nodes;
use crate::node_pools::{AppliedSnapshot, NodePoolRegistry};
use crate::provider_cycle::{ProviderCycleOwner, spawn_geo_auto_update};
use crate::provider_runtime::{BoundRouting, ProviderUpdateSink, RuntimeWiring};

/// The worker→owner generation channel (the apply direction; the
/// worker exit drops the sender — the owner loop ends honestly).
/// 5б (паритет-фоллоу-аут): канал несёт [`AppliedSnapshot`] —
/// документ + ОБЩИЙ реестр пулов генерации (фетч-шов консумирует
/// пул ноды из ТОГО ЖЕ реестра, что TUN-направление — решения
/// владельца 01.01 узлы 5/6: «НЕ раздельные реестры»).
pub type ProviderApplySink = UnboundedSender<AppliedSnapshot>;

/// The п.4 onUpdate ping capacity — 1 (coalescing: see the module
/// docs; the п.4 event-queue precedent keeps bounded queues, the
/// rebuild consumes the CURRENT state — a dropped ping is covered by
/// the pending one).
const PING_CAPACITY: usize = 1;

// ---------------------------------------------------------------------------
// the routing router (срез 12-23 — B-проводка: наблюдатель → живая сессия)
// ---------------------------------------------------------------------------

/// The provider-observation router (срез 12-23): the слот текущего
///sender-а живой сессии. Владелец цикла публикует снимки в ТЕКУЩУЮ
///генерацию (директор `tun_direction` меняет слот ПЕРЕД спавном);
///устаревший sender (мёртвая сессия) дропает send честно —
///коалесинг «последний снимок — победитель» (прецедент 12-9b)
///покрывает промежуток. `None` — слот не заполнен (публикации
///дропает честно: сессии ещё нет).
pub type ProviderRoutingRouter =
    Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<Arc<BoundRouting>>>>>;

/// New empty router slot (None — публикаций ещё не было).
#[must_use]
pub fn new_provider_routing_router() -> ProviderRoutingRouter {
    Arc::new(std::sync::Mutex::new(None))
}

// ---------------------------------------------------------------------------
// the home directory (owner decision 29.12.2026, variant (a))
// ---------------------------------------------------------------------------

/// The worker home directory from the environment (the production
/// entry): `XDG_CONFIG_HOME` when set, else `os.UserHomeDir()` parity
/// (`HOME`, then `USERPROFILE`) + `.config`; + `mihomo` (the reference
/// directory name — D-26 path parity). `None` — NOT derivable (the
/// honest skip — the caller decides).
#[must_use]
pub fn worker_home_dir() -> Option<PathBuf> {
    let user_home = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::var("USERPROFILE").ok());
    home_dir_from(user_home, std::env::var("XDG_CONFIG_HOME").ok())
}

/// The reference derivation (parity `constant/path.go` init — pure,
/// the injectable values for the tests): empty environment values read
/// as absent (Go: an empty env var is unset).
#[must_use]
pub fn home_dir_from(user_home: Option<String>, xdg_config: Option<String>) -> Option<PathBuf> {
    let config_dir = match xdg_config.filter(|value| !value.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => {
            let home = user_home.filter(|value| !value.is_empty())?;
            PathBuf::from(home).join(".config")
        }
    };
    Some(config_dir.join("mihomo"))
}

// ---------------------------------------------------------------------------
// the fabrics (документ → настройки; NtpSettings::from_document precedent)
// ---------------------------------------------------------------------------

/// The geo settings fabric: the document accessors over the п.4
/// reference defaults (`GeoSettings::default`). The runtime enable
/// flags stay FALSE (паритет «set during geodata init» — the init
/// surface does not exist yet — явный остаток, see the module
/// Boundaries).
#[must_use]
pub fn geo_settings_from_document(doc: &ConfigDocument) -> GeoSettings {
    let mut settings = GeoSettings::default();
    if let Some(urls) = doc.geox_url() {
        if let Some(url) = urls.get("geoip").and_then(serde_json::Value::as_str) {
            settings.geo_ip_url = url.to_owned();
        }
        if let Some(url) = urls.get("mmdb").and_then(serde_json::Value::as_str) {
            settings.mmdb_url = url.to_owned();
        }
        if let Some(url) = urls.get("asn").and_then(serde_json::Value::as_str) {
            settings.asn_url = url.to_owned();
        }
        if let Some(url) = urls.get("geosite").and_then(serde_json::Value::as_str) {
            settings.geo_site_url = url.to_owned();
        }
    }
    if let Some(auto) = doc.geo_auto_update() {
        settings.auto_update = auto;
    }
    if let Some(interval) = doc.geo_update_interval() {
        settings.update_interval_hours = interval;
    }
    if let Some(mode) = doc.geodata_mode() {
        settings.geodata_mode = mode;
    }
    settings
}

/// The HTTP wiring fabric: the document accessors over the п.4
/// reference defaults (ETag on). The UA slot carries the T-a fix
/// (срез 12-23): `global-ua` ABSENT → [`default_global_ua`]
/// (PROVIDER-HEADERS §1 — эталон в этом слоте шлёт
/// `clash.meta/<версия>`); present → как написан (включая пустую
/// строку — «заголовок выключен»-семантика [`HttpWiring::defaults`]
/// сохраняется для ЯВНОГО пустого значения). The cache bucket stays
/// `None` (ETag gating off — хранилище службы — территория
/// D-27/D-28/стадия 4).
#[must_use]
pub fn http_wiring_from_document(doc: &ConfigDocument) -> HttpWiring {
    HttpWiring {
        etag_support: doc.etag_support().unwrap_or(true),
        user_agent: doc
            .global_ua()
            .map(str::to_owned)
            .unwrap_or_else(default_global_ua),
        etag_cache: None,
    }
}

/// The default `global-ua` идентификация (T-a фикс, срез 12-23):
/// формат PROVIDER-HEADERS §1 — `Aeris/v<версия> core/v<версия>`.
/// Workspace-версия ЕДИНА для клиента и ядра (все крейты
/// `version.workspace = true` — единый источник для обеих частей);
/// при расхождении версий GUI/ядра клиентская часть должна ехать
/// через IPC — явный остаток (TBD), до тех пор Workspace-синхронность
/// задокументирована здесь.
fn default_global_ua() -> String {
    format!(
        "Aeris/v{} core/v{}",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_VERSION")
    )
}

/// The fetch dial seam fabric (срез 12-46 P12): документная композиция
/// нод + транспорт + системный TLS → [`CompositionFetchDialer`] на
/// поколение. Отказ сборки (композиция/транспорт/TLS) — ЧЕСТНЫЙ ПРОПУСК
/// (`None`: именованные прокси-фетчи падают типизированно на чтении —
/// шов не собран; дисциплина «a disconnected observer never fails the
/// cycle» — цикл живёт, фетч честен).
///
/// Фетч-шов нодного резолвера (находка-фикс M-15б-2в): DNS-политика
/// документа → [`build_fetch_node_seam`] (паритет
/// `ProxyServerHostResolver`); сбой сборки шва — ЧЕСТНЫЙ ПРОПУСК
/// шва (None — системный путь; ДИАЛЕР ЖИВ — наблюдательный путь не
/// роняет цикл).
///
/// Граница носителя: WG-ноги и отложенные протоколы в состав нод НЕ
/// входят (`compose_nodes` носители — vless) — имя резолвится только в
/// vless-нодах, остальные дают «неизвестное имя» на диале (журнал 12-46).
/// AUD-T3A-02: каскад `dialer-proxy` консумируется ТОЖЕ (карта
/// `vless_carriers` — в фетч-диалер наравне с TUN-диалерами); несущее
/// вне vless-состава (WG-нога) — честный отказ по имени на диале.
///
/// 5б: `pools` — ОБЩИЙ реестр XMUX-пулов генерации (решения владельца
/// 01.01 узлы 5/6 — фетч консумирует пул ноды из ТОГО ЖЕ реестра,
/// что TUN-направление; владение — [`RuntimeHost::snapshot`]).
#[must_use]
pub fn fetch_dialer_from_document(
    doc: &ConfigDocument,
    pools: Arc<NodePoolRegistry>,
) -> Option<Arc<dyn FetchDialer>> {
    let composition = match compose_nodes(doc) {
        Ok(composition) => composition,
        Err(error) => {
            eprintln!(
                "aeris-core: provider cycle: fetch dial seam skipped: composition rejected: {error}"
            );
            return None;
        }
    };
    let nodes = composition.nodes().clone();
    let tls = match aeris_tls::system_client_config() {
        Ok(config) => Arc::new(config),
        Err(error) => {
            eprintln!("aeris-core: provider cycle: fetch dial seam skipped: system TLS: {error}");
            return None;
        }
    };
    let transport = match aeris_connect::default_transport() {
        Ok(transport) => transport,
        Err(error) => {
            eprintln!("aeris-core: provider cycle: fetch dial seam skipped: transport: {error}");
            return None;
        }
    };
    // Фетч-шов нодного резолвера (находка-фикс M-15б-2в): сбой
    // сборки = ЧЕСТНЫЙ ПРОПУСК шва (системный путь — форма прежняя).
    let node_seam = build_fetch_node_seam(doc);
    // AUD-T3A-02: карта несущих `dialer-proxy` — фетч консумирует
    // каскад распознанной ноды наравне с TUN-диалерами генерации
    // (`tun_direction` → `CarrierDialer`; та же карта композиции —
    // паритет mihomo base.go:212-215: `DialerProxy` консумируется
    // ВСЕМИ адаптерами, включая провайдерские vehicles).
    let vless_carriers = composition.vless_carriers().clone();
    Some(Arc::new(CompositionFetchDialer::new(
        nodes,
        transport,
        tls,
        node_seam,
        pools,
        vless_carriers,
    )))
}

/// Фетч-шов нодного резолвера (находка-фикс M-15б-2в — паритет
/// `ProxyServerHostResolver` @ executor.go:290-294 +
/// `adapter/outbound/util.go:54` — ВСЕ диалы адаптеров резолвят
/// сервер через хук): хост СЕРВЕРА прокси-ноды фетч-пути резолвит
/// политика-цепью документа (та же, что TUN-путь — `tun_direction`
/// 3a3: `PolicyProxyResolver`).
///
/// Гейт паритета: `dns.enable: false` → эталон обнуляет
/// ProxyServerHostResolver (executor.go:240-246) → шва НЕТ
/// (системный путь — форма прежняя).
///
/// Дисциплина отказа (наблюдательный путь): ЛЮБОЙ сбой сборки (LAN-
/// проба → пустой список; маппинг/бундл/фабрика — отказ) — ЧЕСТНЫЙ
/// ПРОПУСК шва (`None` — системный путь; фетч-диалер ЖИВ: «a
/// disconnected observer never fails the cycle»).
///
/// Граница (задокументирована): `endpoint_router` — из бундла
/// (`None`): групповой эндпоинт БЕЗ роутера FAIL-CLOSED (D13 —
/// тихий прямой диал = дефект); роутер TUN-пути (шаг (5)
/// `tun_direction`) во фетч-контекст НЕ конвейируется — честный
/// отказ группы на резолве.
fn build_fetch_node_seam(doc: &ConfigDocument) -> Option<aeris_connect::NodeResolver> {
    // LAN-проба (D-54 — hosts `lan`-маркер): сбой → ПУСТОЙ список
    // (маркер честно отвалится на маппинге/резолве — тихих потерь
    // нет; наблюдательный путь не роняется пробой).
    let lan_addresses = crate::dns_bundle::probe_lan_addresses().unwrap_or_default();
    let mapping = match crate::dns_config::map_from_document(doc, &lan_addresses) {
        Ok(mapping) => mapping,
        Err(error) => {
            eprintln!("aeris-core: provider cycle: fetch node seam skipped: dns mapping: {error}");
            return None;
        }
    };
    if !mapping.enabled {
        // Паритет executor.go:240-246: DNS выключен → резолвер НЕ
        // ставится (системный путь).
        return None;
    }
    let hosts_env = std::env::var("DISABLE_SYSTEM_HOSTS").ok();
    let injections =
        match crate::dns_bundle::compose_resolver_injections(&mapping.raw, hosts_env.as_deref()) {
            Ok(injections) => injections,
            Err(error) => {
                eprintln!(
                    "aeris-core: provider cycle: fetch node seam skipped: resolver bundle: {error}"
                );
                return None;
            }
        };
    // СВОЙ кэш (прецедент 3a3 — отдельный резолвер); hosts-слой НЕ
    // attaches (эталонный ProxyResolver сырой — config hosts едет
    // политикой); ресурсы — КЛОНЫ инъекций.
    let resolver = match crate::dns_runtime::build_proxy_resolver(
        &mapping.raw,
        crate::dns_runtime::ResolverInjections {
            bootstrap: injections.bootstrap.clone(),
            tls: Arc::clone(&injections.tls),
            cache: aeris_dns::DnsCache::new(),
            system_hosts: None,
            endpoint_router: injections.endpoint_router.clone(),
        },
    ) {
        Ok(resolver) => resolver,
        Err(error) => {
            eprintln!(
                "aeris-core: provider cycle: fetch node seam skipped: proxy resolver: {error}"
            );
            return None;
        }
    };
    // Closure-шов (поверхность aeris-connect — паритет M-15б-2б):
    // полный список адресов; выбор семейства — на стороне connect.
    Some(Arc::new(move |host: &str, port: u16| {
        resolver.resolve_node_addrs(host, port)
    }))
}

// ---------------------------------------------------------------------------
// the owner thread (12-6b spawn_owner_thread precedent)
// ---------------------------------------------------------------------------

/// The detached owner thread: owns the tokio current-thread runtime
/// and the [`ProviderCycleOwner`]. The applied snapshots arrive over
/// the channel; the thread drains until the sender drops (the worker
/// exit): the п.4 loops close with the await, the geo scheduler
/// aborts, the runtime ends.
///
/// `observer` — the stage-4 consumer seam (срез 12-23: the routing
/// router — публикации уходят в sender-слот ТЕКУЩЕЙ сессии;
/// `None` — потребитель отсутствует честно).
#[must_use = "the sink owns the provider direction; dropping it ends the thread"]
pub fn spawn_provider_owner_thread(
    home_dir: String,
    observer: Option<ProviderRoutingRouter>,
) -> (ProviderApplySink, std::thread::JoinHandle<()>) {
    let (apply_tx, apply_rx) = tokio::sync::mpsc::unbounded_channel::<AppliedSnapshot>();
    let worker = std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                eprintln!("aeris-core: provider owner runtime failed to build: {error}");
                return;
            }
        };
        runtime.block_on(owner_loop(home_dir, apply_rx, observer));
    });
    (apply_tx, worker)
}

/// The geo generation state of the owner loop (ReCreate per applied
/// snapshot — AUD-T4-01: состояние собрано в структуру для
/// тестируемого шва обработчика поколения): планировщик + тик
/// потребления.
struct GeoGeneration {
    /// The spawned scheduler task (предыдущее поколение abort +
    /// дожидание выхода ПЕРЕД следующей композицией — the 12-6b join
    /// discipline).
    scheduler: Option<tokio::task::JoinHandle<()>>,
    /// The first consumption tick deadline (один интервал после
    /// поколения; `None` — тик в пенса: планировщика нет / состояние
    /// прежнего поколения сохранено).
    tick_at: Option<tokio::time::Instant>,
    /// The consumption tick interval (период re-arm; `None` —
    /// планировщика нет).
    tick_interval: Option<Duration>,
}

impl GeoGeneration {
    fn new() -> Self {
        Self {
            scheduler: None,
            tick_at: None,
            tick_interval: None,
        }
    }
}

/// The applied-snapshot generation handler (AUD-T4-01 — вынесен из
/// owner_loop для тестируемого шва): транзакционная последовательность
/// паритета `provider_cycle.rs:408-434` — подмена wiring (механическая
/// необходимость: `apply_document` биндится по ней) → FALLIBLE apply →
/// ТОЛЬКО при успехе geo ReCreate (abort старого планировщика +
/// дожидание выхода + новая композиция + re-arm тика). Отвергнутый
/// кандидат оставляет ПРЕЖНЕЕ поколение нетронутым (снимок + гео-
/// расписание + тик): кандидат, выключающий `geo-auto-update`, более
/// не останавливает молча периодическое обновление прежнего снимка.
async fn handle_applied_snapshot(
    owner: &mut ProviderCycleOwner,
    geo: &mut GeoGeneration,
    doc: Arc<ConfigDocument>,
    pools: Arc<NodePoolRegistry>,
    home_dir: &str,
    ping_sink: &ProviderUpdateSink,
    observer: &Option<ProviderRoutingRouter>,
) {
    // The composition inputs ReCreate (12-9b): the wiring
    // (http — документные фабрики; layout — сессионно-фикс)
    // + the geo composition (планировщик на поколение).
    let http = http_wiring_from_document(&doc);
    // Срез 12-46 P12: шов именованного фетч-диала —
    // фабрика на каждое поколение (отказ — честный пропуск).
    let fetch_dialer = fetch_dialer_from_document(&doc, pools);
    // AUD-T4-01: wiring меняется ДО apply — `apply_document` биндится
    // по нему (механическая необходимость). Документно-производные
    // поля (http/fetch_dialer) консумируются ТОЛЬКО следующим биндом
    // (переподмена); layout — сессионно-фикс — прежний снимок подменой
    // не затронут.
    owner.set_wiring(production_wiring(
        home_dir,
        http.clone(),
        Arc::clone(ping_sink),
        fetch_dialer,
    ));
    let settings = geo_settings_from_document(&doc);
    let interval_hours = settings.update_interval_hours;
    // AUD-T4-01: транзакционный порядок (паритет
    // `provider_cycle.rs:408-434`: fallible apply ПЕРВЫМ — при
    // отказе прежнее состояние остаётся нетронутым): geo ReCreate
    // следует за УСПЕХОМ apply.
    // ReCreate-цикл документа (пользовательские правила —
    // None: явный остаток PROJECT 12-9b решение 2).
    match owner.apply_document(doc, None).await {
        Ok(report) => {
            // Структурная диагностика: исход БЕЗ значений
            // (отчёты — счётчики; DIAGNOSTICS-дисциплина).
            eprintln!("aeris-core: provider cycle: applied {report:?}");
            notify_observer(observer, owner);
            // The geo scheduler generation ReCreate: abort the
            // previous task + await its exit (the 12-6b join
            // discipline — a half-stopped fetcher never outlives
            // its generation), then the new composition spawns.
            // AUD-T4-01: ТОЛЬКО после того, как новое поколение
            // доказано (apply успешен) — прежнее расписание живёт
            // до этого шага.
            if let Some(handle) = geo.scheduler.take() {
                handle.abort();
                let _ = handle.await;
            }
            owner.set_geo_updater(None);
            geo.tick_at = None;
            geo.tick_interval = None;
            let layout = PathLayout::new(home_dir.to_owned());
            match spawn_geo_auto_update(settings, &layout, &http) {
                Ok(mut composition) => {
                    owner.set_geo_updater(Some(composition.updater()));
                    if let Some(handle) = composition.take_scheduler() {
                        geo.scheduler = Some(handle);
                        // The first consumption tick — один интервал
                        // после поколения (п.4 планировщик владеет
                        // немедленной фазой файлов; потребление
                        // следует за ней).
                        let interval = Duration::from_secs(
                            (interval_hours.max(1) as u64).saturating_mul(3600),
                        );
                        geo.tick_interval = Some(interval);
                        geo.tick_at = Some(tokio::time::Instant::now() + interval);
                    }
                }
                Err(error) => {
                    eprintln!("aeris-core: provider cycle: geo composition rejected: {error}");
                }
            }
            // Первичное гео-потребление (срез C): бундл
            // поверх п.4-файлов УЖЕ на диске (фаза
            // скачивания — за планировщиком; первый тик
            // потребителя = интервал ПОСЛЕ поколения — до
            // этого шага гео-правила инертны за
            // `RequiresResource` на весь интервал).
            // Absent-файлы → честный пустой бундл; битый
            // файл → диагностика, состояние нетронуто
            // (дисциплина refresh_geo).
            match owner.load_initial_geo().await {
                Ok(geo_report) => {
                    if geo_report.published() {
                        notify_observer(observer, owner);
                    }
                }
                Err(error) => {
                    eprintln!("aeris-core: provider cycle: initial geo load failed: {error}");
                }
            }
        }
        Err(error) => {
            eprintln!("aeris-core: provider cycle: apply failed: {error}");
            // AUD-T4-01: ПРЕЖНЕЕ поколение остаётся нетронутым —
            // снимок + гео-расписание + тик (честный путь отказа;
            // паритет `provider_cycle.rs:408-434`).
        }
    }
}

/// The owner thread body (the spawn seam splits for the test
/// injection — the machine itself is the production one).
async fn owner_loop(
    home_dir: String,
    mut apply_rx: tokio::sync::mpsc::UnboundedReceiver<AppliedSnapshot>,
    observer: Option<ProviderRoutingRouter>,
) {
    // The п.4 onUpdate ping channel (bounded — coalescing): every
    // generation wiring carries a clone of the sink.
    let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<()>(PING_CAPACITY);
    let ping_sink: ProviderUpdateSink = Arc::new(move || {
        // try_send: a full queue means a ping is pending — its
        // republish reads the CURRENT binding state and covers the
        // dropped change (swap happens-before ping; consumption after
        // the drop reads post-change state — eventually consistent).
        let _ = ping_tx.try_send(());
    });
    let mut owner = ProviderCycleOwner::new(
        production_wiring(
            &home_dir,
            HttpWiring::defaults(),
            Arc::clone(&ping_sink),
            None,
        ),
        None,
    );
    let mut geo = GeoGeneration::new();
    loop {
        // The tick future rebuilds per iteration (the deadline copies —
        // no borrow conflict with the handler re-arm).
        let deadline = geo.tick_at;
        let tick = async move {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            apply = apply_rx.recv() => {
                let Some(snapshot) = apply else {
                    // The worker exit closed the channel — the honest
                    // end (the 12-6b drain discipline).
                    break;
                };
                // 5б: генерация-пейлоад — документ + ОБЩИЙ реестр
                // пулов (фетч-шов консумирует пул ноды из реестра
                // генерации — решения владельца узлы 5/6).
                let AppliedSnapshot { document: doc, pools } = snapshot;
                // AUD-T4-01: транзакционный порядок генерации — шов
                // обработчика вынесен для тестируемости.
                handle_applied_snapshot(
                    &mut owner,
                    &mut geo,
                    doc,
                    pools,
                    &home_dir,
                    &ping_sink,
                    &observer,
                )
                .await;
            }
            ping = ping_rx.recv() => {
                if ping.is_none() {
                    // Defensive shutdown: каждый пинг-сентдер живёт
                    // ВНУТРИ владельца по конструкции (wiring + привязки
                    // рантайма) — закрытие здесь ломает инвариант;
                    // fail-safe в честный выход.
                    break;
                }
                // Событийное потребление: репаблиш БЕЗ принудительного
                // п.4 update (свежесть — лупы п.4; строгия паритета —
                // эталон потребляет свопнутую стратегию на диале).
                match owner.republish().await {
                    Ok(_) => notify_observer(&observer, &owner),
                    Err(error) => {
                        eprintln!("aeris-core: provider cycle: republish failed: {error}");
                    }
                }
            }
            _ = tick => {
                // Гео-шаг цикла: п.4-фаилы → бундл → rebuild →
                // публикация (UpdateSkip толеруется — планировщик
                // владеящий инлайн-обновление).
                match owner.refresh_geo().await {
                    Ok(report) => {
                        if report.published() {
                            notify_observer(&observer, &owner);
                        }
                    }
                    Err(error) => {
                        eprintln!("aeris-core: provider cycle: geo step failed: {error}");
                    }
                }
                // Re-arm (фаза-сохраняющий такт — паритет
                // п.4 periodic_loop).
                if let Some(interval) = geo.tick_interval {
                    geo.tick_at = Some(tokio::time::Instant::now() + interval);
                }
            }
        }
    }
    // Закрытие (выход воркера): п.4-лупы закрываются с дожиданием
    // (п.4 Close-паритет), планировщик гео — abort + дожидание выхода
    // (задача живёт внутри рантайма владельца).
    owner.close().await;
    if let Some(handle) = geo.scheduler {
        handle.abort();
        let _ = handle.await;
    }
}

/// The production wiring composition (D-54 seams — production
/// defaults; the п.4 onUpdate ping rides the sink; `fetch_dialer` —
/// срез 12-46 P12 шов именованного фетч-диала на поколение).
fn production_wiring(
    home_dir: &str,
    http: HttpWiring,
    ping: ProviderUpdateSink,
    fetch_dialer: Option<Arc<dyn FetchDialer>>,
) -> RuntimeWiring {
    let mut wiring = RuntimeWiring::new(PathLayout::new(home_dir), http);
    wiring.on_update = Some(ping);
    wiring.fetch_dialer = fetch_dialer;
    wiring
}

/// The observer notification (срез 12-23 — B-проводка): публикация в
/// sender-слот ТЕКУЩЕЙ сессии через роутер. Устаревший/пустой слот
/// никогда не валит цикл (дисциплина 12-9a сохранена: «a disconnected
/// observer never fails the cycle» — send-ошибка дропается честно,
/// коалесинг покрывает промежуток до следующей публикации).
fn notify_observer(observer: &Option<ProviderRoutingRouter>, owner: &ProviderCycleOwner) {
    if let Some(router) = observer
        && let Some(snapshot) = owner.snapshot()
        && let Ok(slot) = router.lock()
        && let Some(sender) = slot.as_ref()
    {
        let _ = sender.send(snapshot);
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_config::ConfigDocument;
    use aeris_routing::Metadata;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    fn document(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("fixture document parses")
    }

    /// Unique temp root (house pattern: pid + counter); removed on drop
    /// of the test.
    fn temp_root(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aeris-core-provider-wiring-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn cleanup(root: &Path) {
        let _ = std::fs::remove_dir_all(root);
    }

    /// The router slot filled with the test sender (срез 12-23 —
    /// наблюдатель-шов через роутер текущей «генерации»).
    fn router_with(sender: std::sync::mpsc::Sender<Arc<BoundRouting>>) -> ProviderRoutingRouter {
        let router = new_provider_routing_router();
        *router.lock().expect("the router lock") = Some(sender);
        router
    }

    // -- (1) the home derivation (owner decision (a)) ------------------------

    #[test]
    fn home_dir_from_follows_the_reference_derivation() {
        // XDG set → XDG/mihomo (паритет XDG_CONFIG_HOME fallback).
        let expected = PathBuf::from("/xdg").join("mihomo");
        assert_eq!(
            home_dir_from(None, Some("/xdg".to_string())),
            Some(expected)
        );
        // XDG absent → home/.config/mihomo (os.UserHomeDir parity).
        let expected = PathBuf::from(r"C:\home").join(".config").join("mihomo");
        assert_eq!(
            home_dir_from(Some(r"C:\home".to_string()), None),
            Some(expected)
        );
        // No home → честный None.
        assert_eq!(home_dir_from(None, None), None);
        // Empty values read as absent (Go: пустая переменная = unset):
        // пустой XDG → fallback на home; пустой home → None.
        assert_eq!(
            home_dir_from(Some(r"C:\home".to_string()), Some(String::new())),
            Some(PathBuf::from(r"C:\home").join(".config").join("mihomo"))
        );
        assert_eq!(home_dir_from(None, Some(String::new())), None);
    }

    // -- (2) the fabrics ------------------------------------------------------

    #[test]
    fn geo_settings_fabric_reads_the_document() {
        let doc = document(
            "geox-url:\n  geoip: https://example.invalid/geoip.dat\n\
             geo-auto-update: true\n\
             geo-update-interval: 12\n\
             geodata-mode: true\n",
        );
        let settings = geo_settings_from_document(&doc);
        assert_eq!(settings.geo_ip_url, "https://example.invalid/geoip.dat");
        // Absent keys keep the п.4 reference defaults.
        assert!(settings.mmdb_url.contains("geoip.metadb"));
        assert!(settings.auto_update);
        assert_eq!(settings.update_interval_hours, 12);
        assert!(settings.geodata_mode);
        // The runtime enable flags stay false (явный остаток —
        // geodata-init surface).
        assert!(!settings.geo_ip_enable);
        assert!(!settings.asn_enable);
        assert!(!settings.geo_site_enable);
    }

    #[test]
    fn geo_settings_fabric_defaults_without_the_section() {
        let doc = document("mode: rule\n");
        let settings = geo_settings_from_document(&doc);
        // GeoSettings не несёт PartialEq (данные — п.4 паритет); сверяем
        // поля с п.4 дефолтами (URL-база, интервал, флаги).
        let defaults = GeoSettings::default();
        assert_eq!(settings.geo_ip_url, defaults.geo_ip_url);
        assert_eq!(settings.mmdb_url, defaults.mmdb_url);
        assert_eq!(settings.asn_url, defaults.asn_url);
        assert_eq!(settings.geo_site_url, defaults.geo_site_url);
        assert_eq!(settings.auto_update, defaults.auto_update);
        assert_eq!(
            settings.update_interval_hours,
            defaults.update_interval_hours
        );
        assert_eq!(settings.geodata_mode, defaults.geodata_mode);
        assert!(!settings.geo_ip_enable);
        assert!(!settings.asn_enable);
        assert!(!settings.geo_site_enable);
    }

    #[test]
    fn http_wiring_fabric_reads_the_document() {
        let doc = document("etag-support: false\nglobal-ua: test-agent\n");
        let wiring = http_wiring_from_document(&doc);
        assert!(!wiring.etag_support);
        assert_eq!(wiring.user_agent, "test-agent");
        assert!(wiring.etag_cache.is_none());
        // Absent values: ETag keeps the п.4 default; the UA slot
        // carries the T-a fix (срез 12-23) — Aeris-идентификация
        // PROVIDER-HEADERS §1 (эталон в этом слоте шлёт
        // `clash.meta/<версия>`; Aeris — СВОЮ строку, НЕ пустоту).
        let doc = document("mode: rule\n");
        let wiring = http_wiring_from_document(&doc);
        assert!(wiring.etag_support);
        assert_eq!(
            wiring.user_agent,
            format!(
                "Aeris/v{} core/v{}",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_VERSION")
            )
        );
        // ЯВНОЕ пустое значение сохраняет «заголовок выключен»-
        // семантику (дивергенция Absent/Empty намеренная).
        let doc = document("mode: rule\nglobal-ua: \"\"\n");
        let wiring = http_wiring_from_document(&doc);
        assert!(wiring.user_agent.is_empty());
    }

    // -- (3) the owner thread transport --------------------------------------

    #[tokio::test]
    async fn owner_thread_applies_the_document_and_notifies() {
        let root = temp_root("apply");
        let doc = Arc::new(document(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        ));
        let (observer_tx, observer_rx) = std::sync::mpsc::channel();
        let (sink, worker) = spawn_provider_owner_thread(
            root.to_string_lossy().to_string(),
            Some(router_with(observer_tx)),
        );
        sink.send(AppliedSnapshot {
            document: Arc::clone(&doc),
            pools: Arc::new(NodePoolRegistry::new()),
        })
        .expect("send");
        let snapshot = observer_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the observer receives the snapshot");
        let mut md = Metadata::new().with_domain("sub.set.example");
        assert!(snapshot.chain().first_match(&mut md, None).is_some());
        drop(sink);
        worker.join().expect("join");
        cleanup(&root);
    }

    #[tokio::test]
    async fn owner_thread_republishes_on_the_initial_ping() {
        // File-vehicle документ: initial-каскад грузит файл → своп +
        // ПИНГ → владелец репаблишит после применения — наблюдатель
        // видит ДВА снимка (применение + событийный репаблиш).
        let root = temp_root("ping");
        std::fs::write(root.join("rules.yaml"), b"example.com\n").unwrap();
        let doc = Arc::new(document(
            "rule-providers:\n  local:\n    type: file\n    behavior: domain\n    format: text\n    path: rules.yaml\n\
             rules:\n  - RULE-SET,local,FINAL\n",
        ));
        let (observer_tx, observer_rx) = std::sync::mpsc::channel();
        let (sink, worker) = spawn_provider_owner_thread(
            root.to_string_lossy().to_string(),
            Some(router_with(observer_tx)),
        );
        sink.send(AppliedSnapshot {
            document: Arc::clone(&doc),
            pools: Arc::new(NodePoolRegistry::new()),
        })
        .expect("send");
        let first = observer_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("apply snapshot");
        let mut md = Metadata::new().with_domain("example.com");
        assert!(first.chain().first_match(&mut md, None).is_some());
        let second = observer_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("republish snapshot");
        let mut md = Metadata::new().with_domain("example.com");
        assert!(second.chain().first_match(&mut md, None).is_some());
        drop(sink);
        worker.join().expect("join");
        cleanup(&root);
    }

    #[tokio::test]
    async fn owner_thread_exits_on_channel_close_without_apply() {
        let root = temp_root("close");
        let (sink, worker) = spawn_provider_owner_thread(root.to_string_lossy().to_string(), None);
        drop(sink);
        worker.join().expect("join");
        cleanup(&root);
    }

    // -- (N) AUD-T4-01: транзакционный порядок генерации ----------------------

    /// Sentinel-задача с Drop-флагом: abort → future дропается →
    /// флаг растёт (детерминированно после `handle.await` обработчика).
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// «Планировщик прежнего поколения»-сентинел: НАСТОЯЩАЯ задача
    /// гео-планировщика сетевозависима (ошибка немедленной фазы её
    /// завершает — `spawn_scheduler` паритет «error → return»), так
    /// что наблюдателем порядка abort служит независимый сентинел.
    fn spawn_sentinel() -> (tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn({
            let flag = Arc::clone(&flag);
            async move {
                let _guard = DropFlag(Arc::clone(&flag));
                std::future::pending::<()>().await;
            }
        });
        (handle, flag)
    }

    /// Owner с производственной проводкой (та же сборка, что у
    /// owner_loop — шов обработчика поколения).
    fn owner_for(root: &Path) -> ProviderCycleOwner {
        ProviderCycleOwner::new(
            production_wiring(
                &root.to_string_lossy(),
                HttpWiring::defaults(),
                Arc::new(|| {}),
                None,
            ),
            None,
        )
    }

    #[tokio::test]
    async fn rejected_candidate_keeps_the_previous_geo_schedule() {
        // AUD-T4-01 регрессия: кандидат ВЫКЛЮЧАЕТ geo-auto-update и
        // отвергается (недопустимый behavior — пример отказа находки
        // @ `provider_runtime.rs:884`). Прежнее поколение (снимок +
        // гео-расписание + тик) остаётся нетронутым — периодическое
        // обновление прежнего снимка НЕ прекращается.
        let root = temp_root("t4-reject");
        let doc = Arc::new(document(
            "geox-url:\n  geoip: https://example.invalid/geoip.dat\n\
             geo-auto-update: false\n\
             rule-providers:\n  bad:\n    type: inline\n    behavior: bogus\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n",
        ));
        let mut owner = owner_for(&root);
        let (sentinel, flag) = spawn_sentinel();
        // Сентинел ДОЛЖЕН запуститься (паркется на `pending`) —
        // abort parked-задачи детерминированно дропает future.
        tokio::task::yield_now().await;
        let mut geo = GeoGeneration::new();
        geo.scheduler = Some(sentinel);
        let tick_at = tokio::time::Instant::now() + Duration::from_secs(3600);
        geo.tick_at = Some(tick_at);
        geo.tick_interval = Some(Duration::from_secs(3600));
        let ping_sink: ProviderUpdateSink = Arc::new(|| {});
        handle_applied_snapshot(
            &mut owner,
            &mut geo,
            doc,
            Arc::new(NodePoolRegistry::new()),
            &root.to_string_lossy(),
            &ping_sink,
            &None,
        )
        .await;
        // Прежнее поколение нетронуто: сентинел жив (НЕ aborted),
        // тик сохранён, ничего не опубликовано.
        assert!(
            !flag.load(Ordering::SeqCst),
            "планировщик прежнего поколения не должен abort-иться"
        );
        assert!(geo.scheduler.is_some(), "расписание сохранено");
        assert_eq!(geo.tick_at, Some(tick_at), "тик сохранён");
        assert_eq!(
            geo.tick_interval,
            Some(Duration::from_secs(3600)),
            "интервал сохранён"
        );
        assert!(!owner.published(), "при отказе ничего не публикуется");
        cleanup(&root);
    }

    #[tokio::test]
    async fn successful_generation_recreates_the_geo_schedule() {
        // AUD-T4-01: apply успешен — старое поколение abort-ится,
        // новая композиция ставится (auto-update ВЫКЛ → планировщика
        // нет, тик очищен — прежнее расписание больше не живёт).
        let root = temp_root("t4-success");
        let doc = Arc::new(document(
            "geox-url:\n  geoip: https://example.invalid/geoip.dat\n\
             geo-auto-update: false\n\
             rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        ));
        let mut owner = owner_for(&root);
        let (sentinel, flag) = spawn_sentinel();
        // Сентинел ДОЛЖЕН запуститься (паркется на `pending`) —
        // abort parked-задачи детерминированно дропает future.
        tokio::task::yield_now().await;
        let mut geo = GeoGeneration::new();
        geo.scheduler = Some(sentinel);
        geo.tick_at = Some(tokio::time::Instant::now() + Duration::from_secs(3600));
        geo.tick_interval = Some(Duration::from_secs(3600));
        let ping_sink: ProviderUpdateSink = Arc::new(|| {});
        handle_applied_snapshot(
            &mut owner,
            &mut geo,
            doc,
            Arc::new(NodePoolRegistry::new()),
            &root.to_string_lossy(),
            &ping_sink,
            &None,
        )
        .await;
        assert!(flag.load(Ordering::SeqCst), "старый планировщик abort-ился");
        assert!(
            geo.scheduler.is_none(),
            "auto-update выключен — планировщика нет"
        );
        assert_eq!(geo.tick_at, None, "тик очищен");
        assert_eq!(geo.tick_interval, None, "интервал очищен");
        assert!(owner.published(), "документ применён");
        cleanup(&root);
    }

    #[tokio::test]
    async fn successful_generation_rearms_the_consumption_tick() {
        // AUD-T4-01: auto-update ВКЛ → новый планировщик заспавнен,
        // тик re-arm-нут (один интервал после поколения).
        let root = temp_root("t4-tick");
        let doc = Arc::new(document(
            "geox-url:\n  geoip: https://example.invalid/geoip.dat\n\
             geo-auto-update: true\n\
             geo-update-interval: 24\n\
             rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        ));
        let mut owner = owner_for(&root);
        let mut geo = GeoGeneration::new();
        let ping_sink: ProviderUpdateSink = Arc::new(|| {});
        handle_applied_snapshot(
            &mut owner,
            &mut geo,
            doc,
            Arc::new(NodePoolRegistry::new()),
            &root.to_string_lossy(),
            &ping_sink,
            &None,
        )
        .await;
        assert!(geo.scheduler.is_some(), "новый планировщик заспавнен");
        assert_eq!(
            geo.tick_interval,
            Some(Duration::from_secs(24 * 3600)),
            "интервал поколения"
        );
        assert!(geo.tick_at.is_some(), "тик re-arm-нут");
        assert!(owner.published(), "документ применён");
        cleanup(&root);
    }

    // -- (N) срез 12-46 P12: fetch dial seam fabric -------------------------

    /// The vless entry fixture (минимальная валидная форма —
    /// node_composition precedent).
    fn vless_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vless",
            "server": format!("{name}.example"),
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": true,
        })
    }

    #[test]
    fn fetch_dialer_from_document_builds_for_vless_nodes() {
        let doc = document(&format!(
            "mode: rule\nproxies: {}\n",
            serde_json::json!([vless_entry("node-a")])
        ));
        let pools = Arc::new(NodePoolRegistry::new());
        assert!(
            fetch_dialer_from_document(&doc, pools).is_some(),
            "валидная vless-композиция собирает шов"
        );
    }

    #[test]
    fn fetch_dialer_from_document_builds_for_absent_proxies() {
        // Секция proxies отсутствует → пустая композиция → шов жив
        // (инвентарь пуст: каждое имя — «неизвестное» на диале —
        // честный исход, журнал 12-46).
        let doc = document("mode: rule\n");
        let pools = Arc::new(NodePoolRegistry::new());
        assert!(fetch_dialer_from_document(&doc, pools).is_some());
    }

    #[test]
    fn fetch_dialer_from_document_rejects_duplicate_names() {
        // Дубликат имени → отказ композиции → ЧЕСТНЫЙ ПРОПУСК (None:
        // именованные прокси-фетчи падают типизированно — цикл живёт).
        let doc = document(&format!(
            "mode: rule\nproxies: {}\n",
            serde_json::json!([vless_entry("dup"), vless_entry("dup")])
        ));
        let pools = Arc::new(NodePoolRegistry::new());
        assert!(fetch_dialer_from_document(&doc, pools).is_none());
    }

    // -- находка-фикс M-15б-2в: фетч-шов нодного резолвера --------------

    /// DNS-фикстура документа: hosts-запись (резолв БЕЗ сети —
    /// hosts-слой ПЕРВЫМ, паритет resolver.go:156-158).
    fn dns_hosts_document() -> ConfigDocument {
        document(
            r#"mode: rule
dns:
  enable: true
  nameserver: [223.5.5.5]
hosts:
  fetch-seam.test: 192.0.2.10
"#,
        )
    }

    #[test]
    fn fetch_node_seam_resolves_hosts_entry_without_network() {
        // Находка-фикс M-15б-2в: шов фетч-пути резолвит хост СЕРВЕРА
        // ноды политика-цепью документа (паритет
        // `ProxyServerHostResolver` @ adapter/outbound/util.go:54 —
        // ВСЕ диалы адаптеров); hosts-слой ПЕРВЫМ — ответ БЕЗ сети.
        let seam = build_fetch_node_seam(&dns_hosts_document()).expect("шов ставится");
        let addrs = seam("fetch-seam.test", 443).expect("hosts-ответ");
        assert_eq!(
            addrs,
            vec![std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(192, 0, 2, 10),
                443
            ))]
        );
    }

    #[test]
    fn fetch_node_seam_absent_when_dns_disabled() {
        // Паритет executor.go:240-246: `dns.enable: false` → эталон
        // обнуляет ProxyServerHostResolver → шва НЕТ (системный
        // путь — форма прежняя).
        let doc = document("mode: rule\ndns:\n  enable: false\n");
        assert!(build_fetch_node_seam(&doc).is_none());
    }

    #[test]
    fn fetch_node_seam_best_effort_on_junk_dns() {
        // Дисциплина наблюдателя: мусор DNS-секции (кросс-гейт
        // :1460-1462 — политика без `proxy-server-nameserver`) →
        // маппинг отказывает → ЧЕСТНЫЙ ПРОПУСК шва (None —
        // системный путь); фетч-диалер ЖИВ («a disconnected
        // observer never fails the cycle»).
        let yaml = format!(
            "mode: rule\nproxies: {}\ndns:\n  enable: true\n  nameserver: [223.5.5.5]\n  proxy-server-nameserver-policy:\n    a.example: 1.1.1.1\n",
            serde_json::json!([vless_entry("node-a")])
        );
        let doc = document(&yaml);
        assert!(build_fetch_node_seam(&doc).is_none());
        // Диалер собирается (шов отсутствует — форма прежняя).
        let pools = Arc::new(NodePoolRegistry::new());
        assert!(fetch_dialer_from_document(&doc, pools).is_some());
    }
}
