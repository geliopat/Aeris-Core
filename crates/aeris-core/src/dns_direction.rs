//! AUD-T2-15 (DNS-05/D-07 — lifecycle DNS-машины в рабочем режиме):
//! DNS-направление воркера — НЕЗАВИСИМЫЙ lifecycle машины +
//! управляющие операции (перезапуск/очистка).
//!
//! # Границы требования (что закрывает модуль)
//!
//! - AGENTS §2: «VPN/DPI независимы, DNS имеет собственный lifecycle»
//!   — lifecycle машины НЕ привязан к TUN-сессии: время жизни машины =
//!   время жизни ПОКОЛЕНИЯ (направления), сессия лишь консумирует слот;
//! - ARCHITECTURE:61 (D-07, DNS-05): «DNS Always On ... — независимая
//!   работа DNS ... при отключённом пользовательском VPN» — машина
//!   строится на КАЖДУЮ генерацию НЕЗАВИСИМО от tun-секции/`enable`;
//!   стоп сессии машину НЕ гасит (Always On — статус честно виден
//!   сервису);
//! - ARCHITECTURE:27 (`dns restart|flush`) + UI-SPECIFICATION:49
//!   (restart, независимая очистка DNS и Fake-IP) — формы операций
//!   [`DnsControlOp`]; IPC-командная поверхность — ОТДЕЛЬНАЯ граница
//!   (T7-05 — модуль команд НЕ добавляет).
//!
//! # Пути обслуживания — отдельные границы (честно, не скрытно)
//!
//! Машина — синхронная услуга (потока/OS-объектов не держит — доке
//! `OrchestratedDnsModule`); пути, которые доставляют запросы к машине,
//! — отдельные модули: TUN-hijack (сессия), `dns.listen` (AUD-Q11-a —
//! РЕАЛИЗОВАН: [`crate::dns_listener`], слушатель живёт в ячейке
//! поколения — [`DnsDirection::attach_listener`], сброс поколения его
//! гасит), IPC/CLI-команды (T7-05 — ожидает решения владельца).
//! Направление даёт DNS собственный lifecycle, статус и операции —
//! пути обслуживания подключаются своими срезами.
//!
//! # Состояние (честные ячейки — `status.get` читает их НЕЗАВИСИМО
//! от сессии TUN)
//!
//! - [`DNS_STATE_ABSENT`] — машины в текущем поколении нет (воркер
//!   дрейфует / поколение отказано);
//! - [`DNS_STATE_RUNNING`] — машина собрана, SERVICE-гейт `dns.enable`
//!   ВКЛЮЧЕН;
//! - [`DNS_STATE_STOPPED`] — машина собрана, гейт ВЫКЛЮЧЕН (паритет
//!   `executor.go:238-246` — сервис обнулён, запросы получают честный
//!   `ServerFailure`-эхо — AUD-T2-04).
//!
//! # Операции
//!
//! - [`DnsControlOp::Flush`] — раздельная очистка (DNS-04 + паритет
//!   `hub/route/cache.go:11-30` — `/dns/flush` + `/fakeip/flush`;
//!   поверхности — T2-22). Выученная таблица IP→домен НЕ флешится —
//!   скоуп паритета; таблица TTL-ограничена (AUD-T2-14);
//! - [`DnsControlOp::Restart`] — ReCreate-паритет (`executor.go:283-
//!   304`): реле-машина пересобирается ИЗ РЕЦЕПТА поколения (свежие
//!   кэш/таблицы/счётчики); своп — под замком слота (ВСЕ клоны слота
//!   видят новую машину — ЕДИНСТВЕННЫЙ владелец сохранён, 12-14-ii).
//!
//! # Concurrency-дисциплина
//!
//! Контрольный владелец действует через ОБЩИЙ слот `Arc<Mutex>`
//! (дисциплина слота 12-14-ii: замок — инструмент заимствования,
//! последовательный «взял-отпустил»; живой объём однопоточен);
//! ПЕРЕСБОРКА — ВНЕ замка слота (pump-грид сессии не блокируется),
//! СВОП — под замком.Generation публикует машину ПОСЛЕ ассембли;
//! директор стопит/заменяет предыдущую сессию ПЕРЕД новой генерацией
//! (ReCreate-порядок `director_loop`) — публикации не гонок с pump
//! старой сессии.
//!
//! # Диагностика
//!
//! Каждая операция оставляет беззначную диагностику (счётчики/причины
//! — дисциплина DIAGNOSTICS: безопасно для IPC-конверта).

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use aeris_dns::{EndpointRouter, RawDnsConfig};

use crate::dns_bundle::compose_resolver_injections;
use crate::dns_listener::DnsListenerHandle;
use crate::dns_relay::DnsRelay;
use crate::dns_runtime::{DnsRelaySlot, PolicyRelayResolver, build_relay_resolver};

// ---------------------------------------------------------------------------
// состояние (честные ячейки)
// ---------------------------------------------------------------------------

/// Машины в текущем поколении нет (воркер дрейфует / поколение
/// отказано) — `status.get`: `unavailable`.
pub(crate) const DNS_STATE_ABSENT: u8 = 0;
/// Машина собрана, SERVICE-гейт `dns.enable` ВКЛЮЧЕН — `running`.
pub(crate) const DNS_STATE_RUNNING: u8 = 1;
/// Машина собрана, гейт ВЫКЛЮЧЕН (AUD-T2-04 — честный
/// `ServerFailure`-эхо) — `stopped`.
pub(crate) const DNS_STATE_STOPPED: u8 = 2;

// ---------------------------------------------------------------------------
// операции
// ---------------------------------------------------------------------------

/// Управляющая операция DNS-машины (ARCHITECTURE:27 `dns restart|flush`;
/// UI-SPECIFICATION:49). IPC-командная поверхность — отдельная граница
/// (T7-05): этот enum — ВНУТРЕННЯЯ форма операций рабочего режима.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsControlOp {
    /// Пересборка реле-машины (ReCreate-паритет `executor.go:283-304` —
    /// свежие кэш/таблицы/счётчики); своп — под замком слота.
    Restart,
    /// Раздельная очистка: кэш ответов + таблица fake-IP (паритет
    /// `hub/route/cache.go:11-30` — `/dns/flush` + `/fakeip/flush`).
    Flush,
}

// ---------------------------------------------------------------------------
// рецепт поколения + опубликованная машина
// ---------------------------------------------------------------------------

/// Рецепт DNS-машины поколения (источник пересборки — ДОКУМЕНТ НЕ
/// хранится: результата маппера достаточно; сессионный шов роутера едет
/// в рецепте).
#[derive(Clone)]
pub struct DnsMachineRecipe {
    /// Результат маппера (D-66 п.2 — дефолты инъектированы; пересборка
    /// детерминирована: тот же сырец → та же машина).
    pub raw: RawDnsConfig,
    /// SERVICE-гейт `dns.enable` (в генерации неизменен).
    pub enabled: bool,
    /// Значение env-гейта `DISABLE_SYSTEM_HOSTS`.
    pub hosts_env: Option<String>,
    /// Шов роутера эндпоинтов (сессионный путь — ТОТ ЖЕ `Arc`, что
    /// хот-своп-хук; сессионная-без-TUN форма — `None`: групповой
    /// эндпоинт без роутера FAIL-CLOSED — D-66 п.5).
    pub router: Option<Arc<dyn EndpointRouter>>,
}

// Manual Debug — closure/provider-поверхность НЕ попадает в рендер
// (прецедент `ResolverInjections`).
impl std::fmt::Debug for DnsMachineRecipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsMachineRecipe")
            .field("enabled", &self.enabled)
            .field("hosts_env", &self.hosts_env)
            .field("router", &"<the endpoint router seam>")
            .finish()
    }
}

/// Опубликованная машина поколения (владелец ячейки — время жизни =
/// ПОКОЛЕНИЕ, не сессия: Always On — ARCHITECTURE:61).
#[derive(Clone)]
pub struct DnsLiveMachine {
    /// Общий слот (клоны пайплайна/сессии видят Т ОТ ЖЕ инстанс —
    /// дисциплина ЕДИНСТВЕННОГО владельца 12-14-ii).
    slot: DnsRelaySlot,
    /// Рецепт пересборки.
    recipe: DnsMachineRecipe,
}

impl std::fmt::Debug for DnsLiveMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsLiveMachine")
            .field("slot", &"<the dns relay slot>")
            .field("recipe", &self.recipe)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// направление (ячейки + контрольный владелец)
// ---------------------------------------------------------------------------

/// DNS-направление воркера (AUD-T2-15): ячейка состояния + ячейка
/// публикации машины + канал управляющих операций. Generation публикует
/// машину (lifecycle), контрольный владелец консумирует операции,
/// `status.get` читает состояние НЕЗАВИСИМО от TUN-сессии (AGENTS §2 —
/// DNS имеет собственный lifecycle).
#[derive(Clone)]
pub struct DnsDirection {
    state: Arc<AtomicU8>,
    machine: Arc<Mutex<Option<DnsLiveMachine>>>,
    /// AUD-Q11-a: слушатель `dns.listen` поколения (жизнь =
    /// поколение — `reset` гасит; `Restart` его НЕ трогает:
    /// слушатель консумирует слот, своп машины виден через слот).
    listener: Arc<Mutex<Option<DnsListenerHandle>>>,
    ctl_tx: Sender<DnsControlOp>,
}

impl DnsDirection {
    /// Направление с контрольным владельцем (прод-форма): поток живёт
    /// до закрытия канала (воркер-экзит — все sender-ы дропнуты).
    pub fn spawn() -> (Self, JoinHandle<()>) {
        let state = Arc::new(AtomicU8::new(DNS_STATE_ABSENT));
        let machine = Arc::new(Mutex::new(None));
        let listener = Arc::new(Mutex::new(None));
        let (ctl_tx, ctl_rx) = channel::<DnsControlOp>();
        let thread_machine = Arc::clone(&machine);
        let owner = std::thread::Builder::new()
            .name("aeris-dns-control".to_owned())
            .spawn(move || dns_control_loop(ctl_rx, thread_machine))
            .expect("the dns control thread spawns (fail-visible — the direction precedent)");
        (
            Self {
                state,
                machine,
                listener,
                ctl_tx,
            },
            owner,
        )
    }

    /// Ячейки БЕЗ владельца (тестовая форма — операции консумируются
    /// [`apply_dns_control`] напрямую; отправка через канал честно
    /// отказывает — приёмника нет).
    #[must_use]
    pub fn detached() -> Self {
        let (ctl_tx, ctl_rx) = channel::<DnsControlOp>();
        drop(ctl_rx);
        Self {
            state: Arc::new(AtomicU8::new(DNS_STATE_ABSENT)),
            machine: Arc::new(Mutex::new(None)),
            listener: Arc::new(Mutex::new(None)),
            ctl_tx,
        }
    }

    /// Начало поколения: честно ABSENT (текущее поколение машины не
    /// несёт, пока ассембль не выполнен; предыдущая сессия к этому
    /// моменту уже стопита — ReCreate-порядок директора).
    pub fn reset(&self) {
        self.state.store(DNS_STATE_ABSENT, Ordering::Release);
        *self.machine.lock().expect("the dns machine lock") = None;
        // AUD-Q11-a: конец поколения гасит слушатель `dns.listen`
        // (жизнь слушателя = жизнь поколения — доке модуля).
        if let Some(handle) = self.listener.lock().expect("the dns listener lock").take() {
            handle.stop();
        }
    }

    /// AUD-Q11-a: прикрепить слушатель `dns.listen` поколения
    /// (вызов — после публикации машины; [`Self::reset`] гасит).
    pub fn attach_listener(&self, handle: DnsListenerHandle) {
        *self.listener.lock().expect("the dns listener lock") = Some(handle);
    }

    /// AUD-Q11-a: слушатель поколения прикреплён (наблюдаемая
    /// честность ячейки).
    #[must_use]
    pub fn has_listener(&self) -> bool {
        self.listener
            .lock()
            .expect("the dns listener lock")
            .is_some()
    }

    /// Публикация машины поколения (сессионный и сессионный-без-TUN
    /// пути — после ассембли; замена — новая генерация).
    pub fn publish(&self, slot: DnsRelaySlot, recipe: DnsMachineRecipe) {
        *self.machine.lock().expect("the dns machine lock") = Some(DnsLiveMachine { slot, recipe });
    }

    /// Честное состояние: SERVICE-гейт включён → RUNNING, выключен →
    /// STOPPED (AUD-T2-04 — паритет `executor.go:238-246`).
    pub fn mark_state(&self, enabled: bool) {
        self.state.store(
            if enabled {
                DNS_STATE_RUNNING
            } else {
                DNS_STATE_STOPPED
            },
            Ordering::Release,
        );
    }

    /// Машина жива (сервис включён) — `status.get` читает признак
    /// НЕЗАВИСИМО от сессии TUN (Always On — ARCHITECTURE:61).
    #[must_use]
    pub fn dns_running(&self) -> bool {
        self.state.load(Ordering::Acquire) == DNS_STATE_RUNNING
    }

    /// Машина собрана, гейт выключен — честно `stopped`.
    #[must_use]
    pub fn dns_stopped(&self) -> bool {
        self.state.load(Ordering::Acquire) == DNS_STATE_STOPPED
    }

    /// Машина опубликована (наблюдаемая честность ячейки публикации).
    #[must_use]
    pub fn has_machine(&self) -> bool {
        self.machine.lock().expect("the dns machine lock").is_some()
    }

    /// `dns restart` — ReCreate-паритет (fire-and-forget — закрытый
    /// канал никогда не отказывает вызывающему (прецедент 12-6b)).
    pub fn restart(&self) {
        let _ = self.ctl_tx.send(DnsControlOp::Restart);
    }

    /// `dns flush` — раздельная очистка (fire-and-forget).
    pub fn flush(&self) {
        let _ = self.ctl_tx.send(DnsControlOp::Flush);
    }
}

// ---------------------------------------------------------------------------
// контрольный владелец
// ---------------------------------------------------------------------------

/// Контрольный луп: живёт до закрытия канала (воркер-экзит — все
/// sender-ы дропнуты; владелец направления — после директора).
fn dns_control_loop(rx: Receiver<DnsControlOp>, machine: Arc<Mutex<Option<DnsLiveMachine>>>) {
    while let Ok(op) = rx.recv() {
        apply_dns_control(&op, &machine);
    }
}

/// Применить одну операцию (тестируемая серцевина — контрольный поток
/// и тесты вызывают ОДНУ функцию).
fn apply_dns_control(op: &DnsControlOp, machine: &Mutex<Option<DnsLiveMachine>>) {
    // Снимок машины (замок НЕ удерживается во время операции —
    // пересборка едет ВНЕ замка слота).
    let published = machine.lock().expect("the dns machine lock").clone();
    let Some(published) = published else {
        // Честно: машины в текущем поколении нет (ничего не
        // выдумываем — владелец направления завершает операцию).
        eprintln!("aeris-core: the dns {op:?} found no machine (the generation carries none)");
        return;
    };
    match op {
        DnsControlOp::Flush => {
            // Раздельная очистка (DNS-04 + UI-SPECIFICATION:49):
            // раздельные хранилища — раздельные флэши (паритет
            // `cache.go:11-30`; поверхности — T2-22).
            let cache = published.slot.flush_cache();
            let fake_ips = published.slot.flush_fake_ips();
            eprintln!(
                "aeris-core: the dns flush dropped {cache} cache + {fake_ips} fake-ip entries"
            );
        }
        DnsControlOp::Restart => {
            // ReCreate-паритет (`executor.go:283-304`): пересборка
            // ВНЕ замка слота (pump-грид не блокируется), своп — под
            // замком (ВСЕ клоны слота видят новую машину).
            match rebuild_dns_machine(&published.recipe) {
                Ok(relay) => {
                    published.slot.replace_machine(relay);
                    eprintln!("aeris-core: the dns machine restarted (fresh cache and tables)");
                }
                Err(reason) => {
                    // Честный отказ: машина остаётся (старая
                    // продолжает обслуживать — ничего не рвём).
                    eprintln!("aeris-core: the dns restart refused: {reason}; the machine stays");
                }
            }
        }
    }
}

/// Пересборка реле-машины из рецепта (PURE — фабрика чистая: сокетов/
/// OS-эффектов нет, транспорты ленивые — доке `build_resolver`).
/// Ошибка — честный отказ (машина остаётся: старая продолжает
/// обслуживать).
fn rebuild_dns_machine(recipe: &DnsMachineRecipe) -> Result<DnsRelay<PolicyRelayResolver>, String> {
    let mut injections = compose_resolver_injections(&recipe.raw, recipe.hosts_env.as_deref())
        .map_err(|error| format!("the resolver bundle: {error}"))?;
    injections.endpoint_router = recipe.router.clone();
    let adapter = build_relay_resolver(&recipe.raw, injections)
        .map_err(|error| format!("the relay build: {error}"))?;
    Ok(if recipe.enabled {
        DnsRelay::new(adapter)
    } else {
        DnsRelay::new_disabled(adapter)
    })
}

// ---------------------------------------------------------------------------
// tests (офлайн, D-54: фабрика чистая — сокетов/сети нет; disabled-
// машина эхоит БЕЗ консумации резолвера — AUD-T2-04)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_config::map_from_document;
    use crate::dns_relay::DnsRelayCounters;
    use aeris_config::ConfigDocument;
    use std::time::{Duration, Instant};

    ///Recipe из документа (маппер — как в проде; LAN-список пуст —
    /// тест-документы `lan`-маркера не несут).
    fn recipe_of(yaml: &str) -> DnsMachineRecipe {
        let doc = ConfigDocument::parse(yaml.to_owned()).expect("parse");
        let mapping = map_from_document(&doc, &[]).expect("маппинг");
        DnsMachineRecipe {
            raw: mapping.raw,
            enabled: mapping.enabled,
            hosts_env: None,
            router: None,
        }
    }

    /// Слот вокруг машины рецепта (та же цепочка, что в проде —
    /// [`rebuild_dns_machine`] минус обёртка реле).
    fn slot_of(recipe: &DnsMachineRecipe) -> DnsRelaySlot {
        let mut injections = compose_resolver_injections(&recipe.raw, recipe.hosts_env.as_deref())
            .expect("инъекции");
        injections.endpoint_router = recipe.router.clone();
        let adapter = build_relay_resolver(&recipe.raw, injections).expect("сборка");
        DnsRelaySlot::new_with_service(adapter, recipe.enabled)
    }

    /// Неразобратый даттограмм — ЧЕСТНЫЙ ДРОП со счётчиком (заголовок
    /// короче 12 байт — эхоить нечего); СЕТИ нет (машина не
    /// консумирует резолвер до разбора).
    const GARBAGE: [u8; 4] = [0xFF; 4];

    #[test]
    fn the_rebuild_is_pure_and_fresh() {
        let recipe = recipe_of("dns:\n  enable: true\n");
        // Дефолты D-66 п.2 (nameserver/default-nameserver) — форма
        // валидна; фабрика чистая (сокеты ленивы).
        let relay = rebuild_dns_machine(&recipe).expect("сборка чистая");
        assert_eq!(relay.counters(), &DnsRelayCounters::default());
        // Повтор детерминирован (тот же рецепт — свежая машина).
        let again = rebuild_dns_machine(&recipe).expect("повтор");
        assert_eq!(again.counters(), &DnsRelayCounters::default());
    }

    #[test]
    fn restart_swaps_the_machine_under_the_slot() {
        let recipe = recipe_of("dns:\n  enable: false\n");
        let slot = slot_of(&recipe);
        let cell = Arc::new(Mutex::new(Some(DnsLiveMachine {
            slot: slot.clone(),
            recipe,
        })));
        // Seeding: честный дроп на СТАРОЙ машине.
        slot.accept_datagram(&GARBAGE);
        assert_eq!(slot.counters().unparseable, 1);
        // Restart: своп под замком слота — свежие счётчики.
        apply_dns_control(&DnsControlOp::Restart, &cell);
        assert_eq!(
            slot.counters().unparseable,
            0,
            "новая машина — свежие счётчики"
        );
        // КЛОН старого слота видит НОВУЮ машину (ЕДИНСТВЕННЫЙ
        // владелец — 12-14-ii: клон — Arc, не вторая машина).
        slot.accept_datagram(&GARBAGE);
        assert_eq!(slot.counters().unparseable, 1);
    }

    #[test]
    fn flush_drops_the_separate_stores_and_keeps_the_machine() {
        let recipe = recipe_of("dns:\n  enable: false\n");
        let slot = slot_of(&recipe);
        let cell = Arc::new(Mutex::new(Some(DnsLiveMachine {
            slot: slot.clone(),
            recipe,
        })));
        apply_dns_control(&DnsControlOp::Flush, &cell);
        // Поверхности на месте (T2-22): свежие хранилища — ноль
        // дропов; машина ЖИВЁТ (очистка её не рвёт).
        assert_eq!(slot.flush_cache(), 0);
        assert_eq!(slot.flush_fake_ips(), 0);
        assert!(cell.lock().expect("замок").is_some(), "машина живёт");
    }

    #[test]
    fn the_operations_without_a_machine_are_honest_noops() {
        let cell = Arc::new(Mutex::new(None));
        apply_dns_control(&DnsControlOp::Restart, &cell);
        apply_dns_control(&DnsControlOp::Flush, &cell);
        // Ячейка остаётся пустой (честно — ничего не выдумано).
        assert!(cell.lock().expect("замок").is_none());
    }

    #[test]
    fn the_state_cells_are_honest() {
        let direction = DnsDirection::detached();
        assert!(
            !direction.dns_running() && !direction.dns_stopped(),
            "ABSENT — машина не опубликована"
        );
        direction.mark_state(true);
        assert!(direction.dns_running());
        assert!(!direction.dns_stopped());
        direction.mark_state(false);
        assert!(direction.dns_stopped());
        // Публикация + сброс (начало поколения).
        let recipe = recipe_of("dns:\n  enable: false\n");
        direction.publish(slot_of(&recipe), recipe);
        assert!(direction.has_machine());
        direction.reset();
        assert!(!direction.has_machine());
        assert!(!direction.dns_running() && !direction.dns_stopped());
    }

    /// AUD-Q11-a: слушатель `dns.listen` живёт В ЯЧЕЙКЕ ПОКОЛЕНИЯ —
    /// attach после публикации, сброс поколения гасит (жизнь =
    /// поколение; `Restart` слушатель НЕ трогает — своп машины
    /// виден через слот).
    #[test]
    fn the_generation_listener_is_attached_and_reset_stops_it() {
        let direction = DnsDirection::detached();
        assert!(!direction.has_listener(), "до attach — слушателя нет");
        let recipe = recipe_of("dns:\n  enable: true\n");
        let slot = slot_of(&recipe);
        // Реальный слушатель на эфемерном loopback-порту (фабрика
        // чистая — сокетов машины не требует; сокет слушателя —
        // тестовый эффект).
        let handle =
            crate::dns_listener::DnsListener::start(slot, "127.0.0.1:0").expect("слушатель");
        direction.attach_listener(handle);
        assert!(direction.has_listener());
        direction.reset();
        assert!(
            !direction.has_listener(),
            "сброс поколения погасил слушатель"
        );
    }

    #[test]
    fn the_direction_operations_reach_the_control_owner() {
        let (direction, owner) = DnsDirection::spawn();
        let recipe = recipe_of("dns:\n  enable: false\n");
        let slot = slot_of(&recipe);
        direction.publish(slot.clone(), recipe);
        direction.mark_state(false);
        // Seeding счётчика (честный дроп — сети нет).
        slot.accept_datagram(&GARBAGE);
        assert_eq!(slot.counters().unparseable, 1);
        // Fire-and-forget — эффект через поллинг с дедлайном
        // (контрольный поток асинхронен).
        direction.restart();
        let deadline = Instant::now() + Duration::from_secs(5);
        while slot.counters().unparseable != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            slot.counters().unparseable,
            0,
            "операция потреблена владельцем"
        );
        // Воркер-экзит: sender дропнут — владелец завершается.
        drop(direction);
        let _ = owner.join();
    }
}
