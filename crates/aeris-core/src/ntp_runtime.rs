//! Stage 12 (slice 12-6b) — the NTP runtime wiring: the applied
//! snapshot's `ntp:` section → the SYSTEM name resolution → the
//! service handle ownership cycle (the ReCreate parity
//! `updateNTP`, hub/executor/executor.go:224-235).
//!
//! # Shape
//!
//! - [`NtpOwner`] — the pure handle owner: `apply(settings, resolve,
//!   spawn)` runs the ReCreate cycle (no change → [`NtpOutcome::Noop`];
//!   disabled → the handle drops, the service stops; a non-empty
//!   `dialer-proxy` → [`NtpOutcome::DialerProxyDeferred`] — the honest
//!   refusal while the chained dial stack composition (P3-E) has not
//!   landed, 12-6c; enabled + changed → resolve, drop the previous
//!   handle BEFORE spawning the new one);
//! - [`resolve_system`] — the SYSTEM resolution (getaddrinfo — the OS
//!   name path, NOT DoH: the chicken-and-egg discipline — NTP must
//!   work BEFORE the DNS runtime lands; 12-6 PROJECT decision 2);
//! - [`spawn_owner_thread`] — the detached owner thread: owns the
//!   tokio current-thread runtime (the 11-6 spawn seam requires a
//!   runtime context — «the caller owns it») and the [`NtpOwner`]; the
//!   settings arrive over the channel, the worker exit (the sender
//!   drop) ends it.
//!
//! # Boundaries
//!
//! - The owner machine is I/O-free (D-54 seam): the tests inject the
//!   fake handle + resolver/spawner closures — zero production hooks.
//!   The LIVE spawn lives in the thread only (the 11-6 discipline: no
//!   live spawn in unit tests — the exchange deadlines would make
//!   them slow and environment-dependent).
//! - The repeat resolution is ONLY on an effective apply (12-6b
//!   decision 6): a failed resolve does NOT retry until the next
//!   config change (the same discipline as `ConfigSyncWatch` — the
//!   snapshot already landed, the direction drifts).
//! - The handle ownership rides the channel: the dispatch loop never
//!   waits on the resolution (single-threaded blocking loop + the
//!   5-second `issue_command` deadline on the service side).
//!
//! # Failure discipline
//!
//! - A failed resolve KEEPS the previous handle (the `RuntimeHost`
//!   fail-safe precedent: the owner keeps the last known-good state).
//! - Diagnostics are structural (the outcome enum — no values: the
//!   server name IS a config value; the DIAGNOSTICS discipline).
//! - Determinism (D-54): no clock in the machine; the only I/O is the
//!   injected resolve/spawn closures and the system resolution.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use aeris_ntp::NtpHandle;

use crate::ntp_hub::{NtpSettings, spawn_ntp};

/// The outcome of one owner apply — the structural diagnostics of the
/// direction (the server name never travels: it IS a config value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpOutcome {
    /// The settings match the applied ones — nothing happened (the
    /// resolver was never called).
    Noop,
    /// The settings are disabled — the handle dropped (the service
    /// stopped; the parity `updateNTP` else-branch).
    Stopped,
    /// Enabled + changed: resolved, the previous handle dropped
    /// BEFORE the spawn, the new handle spawned.
    Spawned,
    /// Enabled + changed: the resolution failed — the PREVIOUS handle
    /// stays (the fail-safe precedent), the settings are recorded (no
    /// retry until the next change).
    ResolveFailed,
    /// Enabled + changed: resolved, the previous handle dropped, the
    /// spawn guard returned `None` (the interval guard — the parity
    /// `ReCreateNTPService`).
    SpawnSkipped,
    /// The settings carry a `dialer-proxy` name — the chained dial
    /// stack (the «document → node templates + TLS» composition,
    /// P3-E territory) has not landed: HONEST REFUSAL (the service
    /// does NOT spawn instead of a silent direct fallback — the leak
    /// discipline; the offset stays 0 = the system clock). The
    /// previous handle stays (the fail-safe precedent), the settings
    /// are recorded (no retry until the next change). The chained
    /// binding completes with the composition (the documented
    /// injection point — the `path` module docs).
    DialerProxyDeferred,
}

/// The handle owner (D-54 seam: generic over `H` — the tests inject
/// the fake handle; production holds [`NtpHandle`]).
pub struct NtpOwner<H> {
    handle: Option<H>,
    applied: Option<NtpSettings>,
}

impl<H> Default for NtpOwner<H> {
    fn default() -> Self {
        Self {
            handle: None,
            applied: None,
        }
    }
}

impl<H> NtpOwner<H> {
    /// An empty owner: no handle, no applied settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The ReCreate cycle over the injected resolve/spawn closures
    /// (the 11-6 boundary: «the caller (этап-12) owns the resolution
    /// and the handle» — this module IS that caller).
    ///
    /// Order discipline: the settings are recorded BEFORE the work
    /// (a failed resolve does not retry until the next CHANGE — the
    /// `ConfigSyncWatch` discipline), the previous handle drops
    /// BEFORE the new spawn (the parity `ReCreateNTPService`).
    pub fn apply(
        &mut self,
        settings: NtpSettings,
        resolve: impl FnOnce(&str, u16) -> Option<SocketAddr>,
        spawn: impl FnOnce(NtpSettings, SocketAddr) -> Option<H>,
    ) -> NtpOutcome {
        // (1) без изменений — ничего: резолв НЕ вызывается.
        if self.applied.as_ref() == Some(&settings) {
            return NtpOutcome::Noop;
        }
        // (2) настройки записываются ДО работы (см. док-стринг).
        self.applied = Some(settings.clone());
        // (3) выключено → служба останавливается (паритет
        //     updateNTP else-branch).
        if !settings.enable {
            self.handle = None;
            return NtpOutcome::Stopped;
        }
        // (3.5) dialer-proxy: ЧЕСТНЫЙ ОТКАЗ до резолва (дайлить не
        //      через что — композиция цепочного стека дайлера (P3-E)
        //      не пришла; тихий прямой фолбэк НЕ делается —
        //      дисциплина утечек). PREДЫДУЩИЙ хендл сохраняется
        //      (fail-safe — дисциплина ResolveFailed), настройки
        //      записаны (без ретрая до следующего изменения).
        if !settings.dialer_proxy.is_empty() {
            return NtpOutcome::DialerProxyDeferred;
        }
        // (4) включено + изменилось → резолв; провал → ПРЕДЫДУЩИЙ
        //     хендл сохраняется (fail-safe — дисциплина RuntimeHost).
        let address = match resolve(&settings.server, settings.port) {
            Some(address) => address,
            None => return NtpOutcome::ResolveFailed,
        };
        // (5) ReCreate-порядок: ПРЕДЫДУЩИЙ хендл дропается ПЕРЕД
        //     спавном (паритет ReCreateNTPService).
        self.handle = None;
        match spawn(settings, address) {
            Some(handle) => {
                self.handle = Some(handle);
                NtpOutcome::Spawned
            }
            None => NtpOutcome::SpawnSkipped,
        }
    }

    /// The service handle state (diagnostics).
    #[must_use]
    pub fn running(&self) -> bool {
        self.handle.is_some()
    }

    /// Gives up the handle for the shutdown path (the caller stops
    /// the service with the offset reset awaited inside the runtime —
    /// the parity deferred `SetOffset(0)`).
    #[must_use]
    pub fn into_handle(self) -> Option<H> {
        self.handle
    }
}

/// The SYSTEM resolution (12-6 PROJECT decision 2): getaddrinfo — the
/// OS name path, NOT DoH (the chicken-and-egg: NTP must work BEFORE
/// the DNS runtime lands). The first address wins (the parity
/// `updateNTP` dial path); any failure → `None`.
///
/// Blocking BY DESIGN — the owner thread owns the call (the dispatch
/// loop never waits on it: the settings travel over the channel).
pub fn resolve_system(server: &str, port: u16) -> Option<SocketAddr> {
    (server, port).to_socket_addrs().ok()?.next()
}

/// Waits for the next settings WITHOUT starving the runtime
/// (AUD-T6-05): the blocking `recv` rides `spawn_blocking` (a
/// blocking-pool thread) while `block_on` keeps driving the
/// runtime's tasks — the spawned NTP service task (exchanges,
/// timers) stays ALIVE during the idle wait. A bare
/// `receiver.recv()` between `block_on` calls would freeze every
/// task until the next settings message arrives (the offset would
/// never update between config changes).
///
/// The receiver rides behind a mutex: the blocking task borrows it
/// for the duration of the wait (a single waiter by construction —
/// the owner thread is the only consumer). `None` — the channel
/// disconnected (the worker exit: the sender dropped).
fn recv_settings_driven(
    runtime: &tokio::runtime::Runtime,
    receiver: &Arc<Mutex<Receiver<NtpSettings>>>,
) -> Option<NtpSettings> {
    let receiver = Arc::clone(receiver);
    // `spawn_blocking` — свободная функция рантайм-контекста: вызов
    // внутри async-блока происходит при poll-е `block_on` (контекст
    // установлен), а не до входа в него.
    let received = runtime
        .block_on(async {
            tokio::task::spawn_blocking(move || {
                receiver.lock().expect("receiver not poisoned").recv()
            })
            .await
        })
        .expect("the settings wait task panicked");
    received.ok()
}

/// The detached owner thread (12-6b): owns the tokio current-thread
/// runtime (the 11-6 spawn seam requires a runtime context — «the
/// caller owns it») and the [`NtpOwner`]. The settings arrive over
/// the channel; the thread drains until the sender drops (the worker
/// exit): the handle is stopped with the offset reset awaited, then
/// the runtime ends.
///
/// ALWAYS-ON (12-6b decision 4): the thread drifts on the settings
/// wait — the wait itself rides the runtime
/// ([`recv_settings_driven`], AUD-T6-05), so a spawned task keeps
/// being driven between settings; while NTP is disabled there are
/// simply no tasks (simplicity over laziness, documented).
#[must_use = "the sender owns the NTP direction; dropping it ends the thread"]
pub fn spawn_owner_thread() -> (Sender<NtpSettings>, JoinHandle<()>) {
    let (sender, receiver) = channel::<NtpSettings>();
    let worker = std::thread::spawn(move || owner_thread(receiver));
    (sender, worker)
}

/// The owner thread body (the spawn seam splits for the test
/// injection — the machine itself is the production one).
fn owner_thread(receiver: Receiver<NtpSettings>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("aeris-core: ntp owner runtime failed to build: {error}");
            return;
        }
    };
    // AUD-T6-05: ожидание настроек ДРАЙВИТ рантайм — запущенная
    // задача службы NTP (обмены/таймеры) не голодает между
    // настройками (см. `recv_settings_driven`).
    let receiver = Arc::new(Mutex::new(receiver));
    let mut owner = NtpOwner::<NtpHandle>::new();
    while let Some(settings) = recv_settings_driven(&runtime, &receiver) {
        // Реальный резолв/спавн: продакшн-путь (тесты не зовут его —
        // дисциплина границы 11-6; см. док-стринг модуля).
        let outcome = runtime.block_on(async {
            owner.apply(settings, resolve_system, |settings, address| {
                spawn_ntp(&settings, address)
            })
        });
        // Структурная диагностика: исход БЕЗ значений (имя сервера —
        // значение конфига; DIAGNOSTICS-дисциплина).
        eprintln!("aeris-core: ntp owner: {outcome:?}");
    }
    // Закрытие (выход воркера): хендл извлекается, служба
    // останавливается с дожиданием сброса офсета (паритет отложенного
    // SetOffset(0)), затем рантайм завершается.
    if let Some(handle) = owner.into_handle() {
        runtime.block_on(handle.stop());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// The event journal (the D-54 seam): the fake handle logs its
    /// drop, the resolver/spawner log their calls — the ORDER
    /// assertions prove the ReCreate discipline.
    type Journal = Arc<Mutex<Vec<String>>>;

    fn journal() -> Journal {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn journal_of(journal: &Journal) -> Vec<String> {
        journal.lock().expect("journal not poisoned").clone()
    }

    /// The injected handle: logs the drop event (the order proof).
    #[derive(Debug)]
    struct FakeHandle {
        journal: Journal,
    }

    impl Drop for FakeHandle {
        fn drop(&mut self) {
            self.journal
                .lock()
                .expect("journal not poisoned")
                .push("drop".to_owned());
        }
    }

    fn settings(enable: bool, server: &str, interval_minutes: u64) -> NtpSettings {
        NtpSettings {
            enable,
            server: server.to_owned(),
            port: 123,
            interval_minutes,
            dialer_proxy: String::new(),
            write_to_system: false,
        }
    }

    /// The settings variant WITH a `dialer-proxy` name (12-6c — the
    /// refusal branch input).
    fn settings_with_proxy(
        enable: bool,
        server: &str,
        interval_minutes: u64,
        proxy: &str,
    ) -> NtpSettings {
        NtpSettings {
            dialer_proxy: proxy.to_owned(),
            ..settings(enable, server, interval_minutes)
        }
    }

    /// The injected resolver: logs the call; `succeed` gates the
    /// answer (a failure proves the keep-previous discipline).
    fn resolver(journal: &Journal, succeed: bool) -> impl FnOnce(&str, u16) -> Option<SocketAddr> {
        let journal = Arc::clone(journal);
        move |server, _port| {
            journal
                .lock()
                .expect("journal not poisoned")
                .push(format!("resolve:{server}"));
            succeed.then(|| "192.0.2.1:123".parse().expect("address"))
        }
    }

    /// The injected spawner: logs the call; the interval equal to
    /// `skip_at` yields `None` (the spawn-guard path).
    fn spawner(
        journal: &Journal,
        skip_at: u64,
    ) -> impl FnOnce(NtpSettings, SocketAddr) -> Option<FakeHandle> {
        let journal = Arc::clone(journal);
        move |settings, _address| {
            journal
                .lock()
                .expect("journal not poisoned")
                .push("spawn".to_owned());
            (settings.interval_minutes != skip_at).then(|| FakeHandle {
                journal: Arc::clone(&journal),
            })
        }
    }

    #[test]
    fn fresh_owner_runs_nothing() {
        let owner = NtpOwner::<FakeHandle>::new();
        assert!(!owner.running());
    }

    #[test]
    fn unchanged_settings_are_a_noop_without_resolution() {
        // Паритет дисциплины: повторный apply ТОЖЕ настроек — Noop,
        // резолв НЕ вызывается (журнал это доказывает).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        let settings = settings(true, "time.example", 30);
        assert_eq!(
            owner.apply(
                settings.clone(),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Spawned
        );
        assert_eq!(
            owner.apply(settings, resolver(&journal, true), spawner(&journal, 0)),
            NtpOutcome::Noop
        );
        assert_eq!(journal_of(&journal), vec!["resolve:time.example", "spawn"]);
    }

    #[test]
    fn disabled_stops_the_service() {
        // Паритет updateNTP else-branch: выключено → хендл дропается.
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        assert_eq!(
            owner.apply(
                settings(true, "time.example", 30),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Spawned
        );
        assert!(owner.running());
        // Отключение (те же настройки, но выключенные) → Stopped.
        let disabled = settings(false, "time.example", 30);
        assert_eq!(
            owner.apply(disabled, resolver(&journal, true), spawner(&journal, 0)),
            NtpOutcome::Stopped
        );
        assert!(!owner.running());
        // Дроп при отключении — штатная остановка службы; резолв
        // после выключения НЕ вызывался (журнал: только первый
        // цикл + «drop»).
        assert_eq!(
            journal_of(&journal),
            vec!["resolve:time.example", "spawn", "drop"]
        );
    }

    #[test]
    fn recreate_drops_the_previous_handle_before_spawning() {
        // Паритет ReCreateNTPService: дроп ПРЕД спавном — порядок в
        // журнале доказывает его.
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        owner.apply(
            settings(true, "time.example", 30),
            resolver(&journal, true),
            spawner(&journal, 0),
        );
        // Изменение настроек → полный цикл заново.
        owner.apply(
            settings(true, "time.other", 30),
            resolver(&journal, true),
            spawner(&journal, 0),
        );
        assert_eq!(
            journal_of(&journal),
            vec![
                "resolve:time.example",
                "spawn",
                "resolve:time.other",
                "drop",
                "spawn",
            ]
        );
    }

    #[test]
    fn resolve_failure_keeps_the_previous_handle_without_retry() {
        // Fail-safe (дисциплина RuntimeHost): провал резолва —
        // ПРЕДЫДУЩИЙ хендл сохраняется; повторный тот же → Noop
        // (настройки записаны, без ретрая до следующего изменения).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        assert_eq!(
            owner.apply(
                settings(true, "time.example", 30),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Spawned
        );
        // Изменение + провальный резолв → ResolveFailed.
        assert_eq!(
            owner.apply(
                settings(true, "time.broken", 30),
                resolver(&journal, false),
                spawner(&journal, 0)
            ),
            NtpOutcome::ResolveFailed
        );
        // Хендл СОХРАНЁН (предыдущий, рабочий).
        assert!(owner.running());
        // Повторный тот же → Noop (без ретрая резолва).
        assert_eq!(
            owner.apply(
                settings(true, "time.broken", 30),
                resolver(&journal, false),
                spawner(&journal, 0)
            ),
            NtpOutcome::Noop
        );
        // Резолв вызывался один раз на «broken» (журнал).
        assert_eq!(
            journal_of(&journal),
            vec!["resolve:time.example", "spawn", "resolve:time.broken",]
        );
    }

    #[test]
    fn spawn_guard_skips_and_records() {
        // Спавн-гард вернул None (интервал-гард) → SpawnSkipped;
        // повторный тот же → Noop (настройки записаны).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        assert_eq!(
            owner.apply(
                settings(true, "time.example", 0),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::SpawnSkipped
        );
        // Гард не спавнил — хендла нет.
        assert!(!owner.running());
        // Повторный тот же → Noop.
        assert_eq!(
            owner.apply(
                settings(true, "time.example", 0),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Noop
        );
        // Резолв был один (журнал: resolve + spawn-вызов).
        assert_eq!(journal_of(&journal), vec!["resolve:time.example", "spawn"]);
    }

    #[test]
    fn system_resolves_the_loopback_name() {
        // Герметично (hosts-файл): localhost резолвится всегда —
        // системный путь доверяется, DoH НЕ используется (решение 2).
        assert!(resolve_system("localhost", 123).is_some());
    }

    #[test]
    fn dialer_proxy_refuses_honestly_without_a_direct_fallback() {
        // 12-6c: непустой dialer-proxy → DialerProxyDeferred (честный
        // отказ): служба НЕ спавнит (тихий прямой фолбэк — дисциплина
        // утечек); ПРЕДЫДУЩИЙ хендл сохраняется (fail-safe); настройки
        // записаны (повторный тот же → Noop, без ретрая).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        // Сначала: прямые настройки (без прокси) → спавн.
        assert_eq!(
            owner.apply(
                settings(true, "time.example", 30),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Spawned
        );
        // Изменение: появился dialer-proxy → честный отказ (хендл
        // сохранён).
        assert_eq!(
            owner.apply(
                settings_with_proxy(true, "time.example", 30, "proxy1"),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::DialerProxyDeferred
        );
        assert!(owner.running(), "the previous handle stays (fail-safe)");
        // Резолв после отказа НЕ вызывался (журнал — только первый
        // цикл).
        assert_eq!(journal_of(&journal), vec!["resolve:time.example", "spawn"]);
        // Повторный тот же → Noop (настройки записаны, без ретрая).
        assert_eq!(
            owner.apply(
                settings_with_proxy(true, "time.example", 30, "proxy1"),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Noop
        );
    }

    #[test]
    fn dialer_proxy_refusal_precedes_resolution() {
        // Отказ происходит ДО резолва (дайлить не через что): свежий
        // владелец + прокси-настройки → DialerProxyDeferred, журнал
        // пуст (резолвер не вызывался).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        assert_eq!(
            owner.apply(
                settings_with_proxy(true, "time.example", 30, "proxy1"),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::DialerProxyDeferred
        );
        assert!(!owner.running());
        assert!(
            journal_of(&journal).is_empty(),
            "the resolver was never called"
        );
    }

    #[test]
    fn disabled_with_dialer_proxy_stops_without_refusal() {
        // disabled + dialer-proxy → Stopped (ветка disabled
        // приоритетна: служба выключена — прокси не при чём).
        let journal = journal();
        let mut owner = NtpOwner::<FakeHandle>::new();
        assert_eq!(
            owner.apply(
                settings_with_proxy(false, "time.example", 30, "proxy1"),
                resolver(&journal, true),
                spawner(&journal, 0)
            ),
            NtpOutcome::Stopped
        );
    }

    #[test]
    fn owner_thread_drains_and_joins_on_channel_close() {
        // Герметичный прогон потока: только disabled-настройки
        // (резолв/спавн НЕ вызываются — включённая ветка не
        // выполняется); закрытие канала → поток завершается.
        let (sender, worker) = spawn_owner_thread();
        sender
            .send(settings(false, "time.example", 30))
            .expect("the owner thread is alive");
        drop(sender);
        worker.join().expect("the owner thread joins");
    }

    /// AUD-T6-05 — паттерн-тест ожидания: пока владелец ждёт
    /// следующую настройку, рантайм ПРОДОЛЖАЕТ драйвить запущенные
    /// задачи (паритет задачи службы NTP: обмены/таймеры). Голый
    /// блокирующий `recv()` между `block_on`-вызовами заморозил бы
    /// их все до следующего сообщения — счётчик тиков остался бы на
    /// нуле. (`owner_thread` тестами не зовётся с живым спавном —
    /// дисциплина границы 11-6; тестируется вынесенный шов
    /// ожидания + существующий `owner_thread_drains_and_joins_on_channel_close`
    /// с disabled-настройками покрывает жизненный цикл потока.)
    #[test]
    fn the_settings_wait_drives_the_runtime() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds");
        let (sender, receiver) = channel::<NtpSettings>();
        let receiver = Arc::new(Mutex::new(receiver));

        // Задача-«служба»: тики во время ожидания (как обмены/
        // таймеры запущенной NTP-службы).
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticking = Arc::clone(&ticks);
        runtime.block_on(async {
            tokio::spawn(async move {
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ticking.fetch_add(1, Ordering::Relaxed);
                }
            });
        });

        // Отправитель через 80 мс: пока владелец ждёт, задача
        // тикает. Sender дропается концом потока — канал
        // отсоединяется (проверка обрыва ниже).
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            sender
                .send(settings(true, "time.example", 30))
                .expect("receiver alive");
        });
        let received = recv_settings_driven(&runtime, &receiver);
        assert!(received.is_some(), "the settings arrive over the wait");
        assert!(
            ticks.load(Ordering::Relaxed) >= 3,
            "the runtime must drive the spawned task during the wait"
        );

        // Обрыв канала (выход воркера — sender дропнут потоком):
        // ожидание завершается честно (None).
        assert!(recv_settings_driven(&runtime, &receiver).is_none());
    }
}
