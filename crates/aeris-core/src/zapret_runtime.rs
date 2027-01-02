//! DPI runtime composition (10g-3б-1, D-g21): [`ZapretRuntime`] — the
//! thread that OWNS the engine and drives the step grid.
//!
//! Architecture (ARCHITECTURE:53; D-g8; D-g21):
//! - ZAPRET-outbound runs on its OWN thread: the engine carries the
//!   `Rc`-bound clocks/transport (the bridge discipline — !Send), so
//!   the thread is BORN owning them (the composition body constructs
//!   every !Send object inside the thread — nothing !Send crosses the
//!   spawn boundary);
//! - the loop drives [`ZapretEngine::engine_step`] until the engine
//!   quits (the bQuit shield), the transport quiesces, or the stop
//!   flag flips — the stop check rides the loop top, and the slice
//!   cadence (D-g19: the wait never exceeds 50 ms) bounds the stop
//!   latency;
//! - the teardown is RAII ON THE OWNING THREAD (shutdown_recv + close
//!   after the loop — no cross-thread handle, D-g21);
//! - the diagnostics publish per step into a poison-safe snapshot
//!   (Copy POD — `into_inner` rides a poisoned lock);
//! - the clocks ride the `boot_clock` module (D-g20 — ONE source: the
//!   TimerClock ms + the ConntrackClock s derived from the same tick);
//! - the filter composition rides the domain builder
//!   (`aeris_dpi::windivert_filter::build_filter` — the engine's
//!   capture params + the server/intercept args), the capture opens
//!   over [`DivertAdapter::open_system`] machinery (the port boundary
//!   D-g10).
//!
//! Standalone (D-g15): [`ZapretRuntime::start`] does NOT depend on
//! the TUN stack — the composition point (CLI/service) is stage
//! 11/12 (DECISIONS:115); this module is the API the composition
//! consumes.
//!
//! The startup phase is SYNCHRONOUS: the thread reports the build/
//! open outcome through the startup channel before the loop runs —
//! [`ZapretRuntime::start`] surfaces those failures directly (the
//! loop-phase failures ride the diagnostics — AGENTS §2 no silent
//! drops).

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::SystemTime;

use aeris_dpi::conntrack::ConntrackClock;
use aeris_dpi::lua_runtime::{DlogLevel, DlogSink};
use aeris_dpi::timer::TimerClock;
use aeris_dpi::windivert_filter::{DedupKey, build_filter};
use aeris_windivert::{WinDivertError, WinDivertLibrary};

use crate::boot_clock;
use crate::tun_runtime::StopHandle;
use crate::zapret_divert::{DivertAdapter, DivertAdapterStats, DivertPort, WinDivertPort};
// 10g-6а (D-g28..D-g32): the singleton-guard primitives the
// composition rides around the capture open.
use crate::zapret_outbound::{
    EngineStats, EngineStepOutcome, PacketTransport, ProfileAttribution, ZapretEngine,
    ZapretSettings,
};
use crate::zapret_singleton::{self, DedupError, DedupGuard};

// ---------------------------------------------------------------------------
// the error surface
// ---------------------------------------------------------------------------

/// The composition error surface (the runtime-local classes — the
/// bridge enum [`crate::zapret_outbound::ZapretError`] stays
/// platform-neutral, so the Windows-only types ride HERE): the engine
/// build passes through, the filter/open/spawn/startup failures are
/// the runtime's own.
#[derive(Debug)]
pub enum ZapretRuntimeError {
    /// The engine build failed (the bridge surface — the diagnostic
    /// TEXT rides: the typed `ZapretError` carries thread-bound mlua
    /// state (`DpiError::LuaScript`), !Send — the startup channel
    /// carries the rendered text only; the typed surface stays on
    /// the build caller's thread. The text is safe diagnostics —
    /// field paths / strategy ids / token text, never a secret).
    Engine(String),
    /// The filter construction failed (the domain builder — the same
    /// thread-bound discipline as [`ZapretRuntimeError::Engine`]: the
    /// rendered text rides).
    Filter(String),
    /// The capture open failed (the boundary's typed WinDivert
    /// error — Send-safe plain data; the driver/admin/library
    /// failures ride explicit, never panic/hang).
    Capture(WinDivertError),
    /// The runtime thread could not spawn (the OS refused).
    Thread(std::io::Error),
    /// The startup phase ended without reporting (the thread died —
    /// a panic class; the honest surface).
    Startup(String),
    /// The duplicate-instance guard refused (10g-6а D-g30 — parity
    /// the «a copy is already running with the same filter» class,
    /// nfqws.c:3550; the key number rides for the diagnostics).
    Duplicate(u32),
    /// The `--wf-save` write failed (10g-6а D-g32 — parity the
    /// `exit_clean(1)` class, nfqws.c:3536-3537; the io error is
    /// the honest fopen/ferror/short-write surface).
    FilterSave {
        /// The target path (the diagnostics).
        path: String,
        /// The io failure.
        err: std::io::Error,
    },
}

impl fmt::Display for ZapretRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(text) => write!(f, "zapret engine build: {text}"),
            Self::Filter(text) => write!(f, "zapret filter construction: {text}"),
            Self::Capture(err) => write!(f, "zapret capture open: {err}"),
            Self::Thread(err) => write!(f, "zapret runtime thread spawn: {err}"),
            Self::Startup(text) => write!(f, "zapret runtime startup: {text}"),
            Self::Duplicate(key) => write!(
                f,
                "zapret singleton guard: a copy is already running with the same filter (key {key})"
            ),
            Self::FilterSave { path, err } => {
                write!(f, "zapret --wf-save write to {path}: {err}")
            }
        }
    }
}

impl std::error::Error for ZapretRuntimeError {}

// ---------------------------------------------------------------------------
// the start outcome (10g-6а D-g32)
// ---------------------------------------------------------------------------

/// The outcome of [`ZapretRuntime::start`] (D-g32): the runtime
/// usually runs the capture loop; the `--wf-save` diagnostic mode
/// saves the finished filter and exits WITHOUT opening (parity
/// nfqws.c:3527-3539 — `exit_clean(0)`).
pub enum ZapretStart {
    /// The capture is open and the step loop runs on its thread.
    Running(ZapretRuntime),
    /// The finished filter was written to the path; nothing opened
    /// (the parity early-exit class — the caller decides the process
    /// outcome, stage 11/12 composition).
    FilterSaved {
        /// The written target path.
        path: String,
    },
    /// AUD-T5-11: `--dry-run` — the validation phases rode (engine
    /// build + filter construction), NO startup side effect (wf-save/
    /// dedup guard/capture open) and no loop (the parity
    /// validate-and-exit class — lib.rs divergence 6 defers the
    /// effect to the runtime; the composition owns it).
    DryRun,
}

// The manual Debug keeps the runtime internals out of the rendered
// form (the runtime is not Debug by construction — the handles/stats
// ride their own surfaces).
impl std::fmt::Debug for ZapretStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Running(_) => f.write_str("Running(<the dpi runtime>)"),
            Self::FilterSaved { path } => {
                f.debug_struct("FilterSaved").field("path", path).finish()
            }
            Self::DryRun => f.write_str("DryRun"),
        }
    }
}

/// The startup-phase outcome the composition thread reports (the
/// channel payload — D-g32).
enum ZapretStartup {
    /// The capture opened; the thread keeps driving the loop.
    Opened,
    /// The filter was saved; the thread exits (no capture).
    Saved(String),
    /// AUD-T5-11: `--dry-run` validated and exited; the thread ends
    /// (no side effect, no capture).
    DryRun,
}

// ---------------------------------------------------------------------------
// the liveness surface (AUD-T5-04)
// ---------------------------------------------------------------------------

/// The honest liveness class of the runtime thread (AUD-T5-04):
/// после выхода цикла движка классификация PUBLIC — «покоился по
/// запросу» ([`RuntimeLiveness::Stopped`]) vs «умер спонтанно»
/// ([`RuntimeLiveness::Died`]: bQuit-щит движка / закрытие
/// транспорта — `step_loop` вышел БЕЗ флага стопа). Потребитель
/// честного статуса ([`WindowsDpiModule`](crate::core_root::
/// WindowsDpiModule)) читает класс вместо доверия записанному
/// `ModuleState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeLiveness {
    /// The thread drives the loop (или ещё не стартовала — до
    /// первого цикла).
    Running,
    /// The loop exited on the stop request (graceful).
    Stopped,
    /// The loop exited WITHOUT the stop request (спонтанный выход:
    /// движок запросил quit / транспорт закрылся) — или тред-паник,
    /// зафиксированный [`ZapretRuntime::join`].
    Died,
}

impl RuntimeLiveness {
    const RUNNING_U8: u8 = 0;
    const STOPPED_U8: u8 = 1;
    const DIED_U8: u8 = 2;

    fn as_u8(self) -> u8 {
        match self {
            Self::Running => Self::RUNNING_U8,
            Self::Stopped => Self::STOPPED_U8,
            Self::Died => Self::DIED_U8,
        }
    }

    /// Чтение класса из ячейки. Коды пишутся ТОЛЬКО этим модулем
    /// (инициализация — `Running`); неизвестный код недостижим —
    /// дефолт консервативен (`Died`: статус «жив» без доказательств
    /// был бы ровно той нечестностью, что чинит AUD-T5-04).
    fn from_u8(code: u8) -> Self {
        match code {
            Self::STOPPED_U8 => Self::Stopped,
            Self::RUNNING_U8 => Self::Running,
            _ => Self::Died,
        }
    }
}

// ---------------------------------------------------------------------------
// the diagnostics snapshot
// ---------------------------------------------------------------------------

/// The runtime diagnostics snapshot (the thread publishes each step;
/// the readers lock — poison-safe via `into_inner`). 10g-14б.1:
/// Copy → Clone — the attribution surface rides a `Vec` (the names);
/// the counters themselves stay Copy POD.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    /// The engine counters (the bridge surface).
    pub engine: EngineStats,
    /// The adapter counters (the transport surface).
    pub adapter: DivertAdapterStats,
    /// 10g-14б/14б.1: the per-profile attribution counters (the
    /// engine's `profile_attribution()` surface — «какая стратегия
    /// сработала» for the live runs; the live harness reads this).
    pub profiles: Vec<ProfileAttribution>,
}

/// Publish one snapshot (poison-safe: a poisoned lock still carries
/// consistent values; the snapshot never blocks the loop on a foreign
/// panic). 10g-14б.1: the attribution rides the same publication.
fn publish(
    stats: &Mutex<RuntimeStats>,
    engine: &EngineStats,
    adapter: &DivertAdapterStats,
    profiles: &[ProfileAttribution],
) {
    let snapshot = RuntimeStats {
        engine: *engine,
        adapter: *adapter,
        profiles: profiles.to_vec(),
    };
    match stats.lock() {
        Ok(mut guard) => *guard = snapshot,
        Err(poisoned) => *poisoned.into_inner() = snapshot,
    }
}

/// Read the snapshot (the same poison discipline as [`publish`]).
fn read(stats: &Mutex<RuntimeStats>) -> RuntimeStats {
    match stats.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

// ---------------------------------------------------------------------------
// the runtime
// ---------------------------------------------------------------------------

/// The DPI runtime (D-g21): the thread that owns the engine and
/// drives the step grid on the slice cadence (D-g19). The stop is a
/// [`StopHandle`] (the tun_runtime precedent); the diagnostics ride
/// the per-step snapshot.
pub struct ZapretRuntime {
    stop: StopHandle,
    handle: Option<JoinHandle<()>>,
    stats: Arc<Mutex<RuntimeStats>>,
    /// AUD-T5-04: честный класс жизни трека цикла (пишет тред
    /// после `step_loop`; паник-класс — [`ZapretRuntime::join`]).
    liveness: Arc<AtomicU8>,
}

impl ZapretRuntime {
    /// Start the runtime (the composition chain — D-g21: настройки →
    /// движок + `build_filter` + capture open; the `zapret:`
    /// DOCUMENT mapping is the caller's [`ZapretSettings::from_section`]).
    ///
    /// The startup phase is SYNCHRONOUS: the spawned thread builds
    /// the clocks/adapter/engine, constructs the filter, runs the
    /// `--dry-run` validation exit (AUD-T5-11 — the validation
    /// phases rode, no side effect), the `--wf-save` early-exit
    /// phase (D-g32), takes the singleton guard (D-g30) and opens
    /// the capture under the open serialization (D-g31), then
    /// reports through the startup channel — those failures surface
    /// HERE. On success the thread keeps driving the step loop (the
    /// caller stops via [`ZapretRuntime::stop`] and reaps via
    /// [`ZapretRuntime::join`]).
    ///
    /// The `library` is the loaded WinDivert boundary (the path
    /// resolution is the stage-11/12 composition concern — R10-D3).
    pub fn start(
        library: WinDivertLibrary,
        settings: ZapretSettings,
        dlog: Arc<dyn DlogSink>,
    ) -> Result<ZapretStart, ZapretRuntimeError> {
        let stop = StopHandle::new();
        let stats = Arc::new(Mutex::new(RuntimeStats::default()));
        // AUD-T5-04: ячейка класса жизни — тред пишет класс после
        // цикла, рантайм/потребитель читают.
        let liveness = Arc::new(AtomicU8::new(RuntimeLiveness::RUNNING_U8));
        let (tx, rx) = channel();
        // The thread owns its clones (StopHandle / the Arc snapshot);
        // the runtime keeps its own handles (stop / stats readers).
        let stop_thread = stop.clone();
        let stats_thread = Arc::clone(&stats);
        let liveness_thread = Arc::clone(&liveness);
        let handle = std::thread::Builder::new()
            .name("aeris-dpi".to_owned())
            .spawn(move || {
                composition(
                    library,
                    settings,
                    dlog,
                    stop_thread,
                    stats_thread,
                    tx,
                    liveness_thread,
                )
            })
            .map_err(ZapretRuntimeError::Thread)?;
        // The startup phase reports synchronously (build/save/guard/
        // open failures surface here; the thread keeps the loop after
        // an Opened report; the Saved report exits — D-g32).
        match rx.recv() {
            Ok(Ok(ZapretStartup::Opened)) => {}
            Ok(Ok(ZapretStartup::Saved(path))) => {
                // The wf-save diagnostic mode: the filter is written,
                // nothing opened, the thread already exited (the
                // parity early-exit class — nfqws.c:3531-3532).
                return Ok(ZapretStart::FilterSaved { path });
            }
            Ok(Ok(ZapretStartup::DryRun)) => {
                // AUD-T5-11: the validation short-cycle — the settings
                // validated, nothing opened, the thread already exited
                // (the parity validate-and-exit class).
                return Ok(ZapretStart::DryRun);
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(ZapretRuntimeError::Startup(
                    "the startup phase ended without reporting (thread death class)".to_owned(),
                ));
            }
        }
        Ok(ZapretStart::Running(Self {
            stop,
            handle: Some(handle),
            stats,
            liveness,
        }))
    }

    /// Request the stop (idempotent — the loop checks the flag at
    /// every step top; the slice cadence (D-g19) bounds the latency:
    /// ≤50 ms per wait + the packet processing).
    pub fn stop(&self) {
        self.stop.stop();
    }

    /// AUD-T5-04: честный класс жизни трека цикла — потребитель
    /// статуса читает его, чтобы НЕ доверять записанному `Running`
    /// после спонтанного выхода цикла (bQuit/транспорт).
    #[must_use]
    pub fn liveness(&self) -> RuntimeLiveness {
        RuntimeLiveness::from_u8(self.liveness.load(Ordering::Acquire))
    }

    /// Wait for the loop thread (the graceful teardown: the thread
    /// closes the capture on its OWN thread after the loop — RAII,
    /// D-g21). Consumes the runtime (the join is the terminal act).
    ///
    /// AUD-T5-04: паник-класс трека фиксируется в ячейке жизни как
    /// [`RuntimeLiveness::Died`] — спонтанная смерть по панике не
    /// может остаться незамеченной для честного статуса.
    pub fn join(mut self) {
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            self.liveness
                .store(RuntimeLiveness::DIED_U8, Ordering::Release);
        }
    }

    /// The diagnostics snapshot (poison-safe — Copy POD).
    #[must_use]
    pub fn stats(&self) -> RuntimeStats {
        read(&self.stats)
    }
}

impl Drop for ZapretRuntime {
    fn drop(&mut self) {
        // A dropped runtime must NOT capture forever: request the
        // stop (the thread exits within the slice cadence + the
        // teardown). `join` stays explicit — the caller decides when
        // to wait (the Drop must not block).
        self.stop.stop();
    }
}

// ---------------------------------------------------------------------------
// the composition body (runs ENTIRELY on the runtime thread)
// ---------------------------------------------------------------------------

/// The composition body (D-g21): clocks → adapter → engine build →
/// filter → the startup phases (D-g30..D-g32: wf-save early exit →
/// singleton guard → serialized open) → startup report → step loop →
/// owning-thread teardown. EVERY !Send object (the Rc clocks, the
/// adapter, the engine) is born on THIS thread — nothing !Send
/// crosses the spawn boundary.
fn composition(
    library: WinDivertLibrary,
    settings: ZapretSettings,
    dlog: Arc<dyn DlogSink>,
    stop: StopHandle,
    stats: Arc<Mutex<RuntimeStats>>,
    report: Sender<Result<ZapretStartup, ZapretRuntimeError>>,
    // AUD-T5-04: ячейка класса жизни — класс ЗАПИСЫВАЕТСЯ здесь
    // после цикла (покой по стопу vs спонтанный выход/паник-класс —
    // паник пишет join).
    liveness: Arc<AtomicU8>,
) {
    // The teardown diagnostics need the sink after the build moves
    // it (AGENTS §2 — the teardown failures stay honest).
    let teardown_dlog = dlog.clone();
    // 1. the clocks (Rc — born on THIS thread; D-g20: ONE source —
    // the TimerClock ms + the ConntrackClock s from the same tick).
    let timer_clock: TimerClock = Rc::new(boot_clock::boot_ms);
    let conntrack_clock: ConntrackClock = Rc::new(boot_clock::boot_secs);
    // 2. the adapter (not opened yet — the filter needs the parsed
    // capture params, which the engine build produces). The unsize
    // coercion to the trait-object Rc rides the let binding (the
    // bridge test-helper precedent — `Rc::clone` propagates the
    // expected type into inference and misses the coercion site).
    let adapter = Rc::new(RefCell::new(DivertAdapter::new(WinDivertPort::new(
        library,
    ))));
    let transport: Rc<RefCell<dyn PacketTransport>> = {
        let widened: Rc<RefCell<DivertAdapter<WinDivertPort>>> = Rc::clone(&adapter);
        widened
    };
    // 3. the engine build (the bridge surface passes through).
    let mut engine = match ZapretEngine::build(
        &settings,
        dlog,
        timer_clock,
        conntrack_clock,
        SystemTime::now(),
        transport,
    ) {
        Ok(engine) => engine,
        Err(err) => {
            let _ = report.send(Err(ZapretRuntimeError::Engine(err.to_string())));
            return;
        }
    };
    // 4. the filter + the startup phases (the composition point —
    // D-g21: the domain builder consumes the engine's capture params;
    // the server/intercept args ride the parsed engine args). The
    // phase order is parity nfqws.c:3527-3553: save → dedup guard →
    // serialized open (10g-6а, D-g30..D-g32).
    let capture = engine.capture_params();
    let filter = match build_filter(capture, engine.args().server, engine.args().intercept) {
        Ok(filter) => filter,
        Err(err) => {
            let _ = report.send(Err(ZapretRuntimeError::Filter(err.to_string())));
            return;
        }
    };
    // AUD-T5-11: честная диагностика ssid/nlm-фильтров — в эталоне
    // они влияют на идентификатор экземпляра (dedup-ключ), НЕ на
    // решение захвата; эффект решения захвата требует SSID/NLM-
    // контекста, источника которого в Aeris нет. Dedup-эффект
    // СОХРАНЯЕТСЯ (windivert_filter: DEDUP_SLOT_SSID/NLM); здесь —
    // видимость частичности эффекта вместо молчания (ARCHITECTURE:77
    // «явно диагностировать неподдерживаемые возможности»).
    // Значения списков НЕ раскрываются (SSID/NLM-имена — контекст
    // оператора); уровень — Error (дефолт логов warn: Debug не
    // видим, «явная» диагностика обязана проходить).
    if !capture.ssid_filter.is_empty() || !capture.nlm_filter.is_empty() {
        teardown_dlog.log(
            DlogLevel::Error,
            false,
            "zapret runtime: --ssid-filter/--nlm-filter declared — Aeris has no SSID/NLM context source, so the capture-decision effect is not available; the declared lists ride the instance identity (the dedup key) only (a visibility report, not a refusal)\n",
        );
    }
    // AUD-T5-11: the `--dry-run` effect — the validation
    // short-cycle: the validation phases rode (the engine build +
    // the filter construction above — grammar/lists/blobs/lua all
    // resolved), the startup side effects (wf-save write, dedup
    // guard, capture open) and the loop do NOT ride — the parity
    // validate-and-exit class (lib.rs divergence note 6 defers the
    // effect to the runtime — the composition owns it). Precedence:
    // `--dry-run` wins over `--wf-save` (the file write IS a side
    // effect; the validation-only request outranks it).
    if engine.args().dry_run {
        let _ = report.send(Ok(ZapretStartup::DryRun));
        return;
    }
    // 4a. the `--wf-save` phase (D-g32; parity nfqws.c:3527-3539):
    // the finished filter rides to the path (EXACT bytes, no NUL) and
    // the startup exits WITHOUT the open (the early-exit class — the
    // parity exit_clean(0)/exit_clean(1) pair).
    if let Some(path) = capture.save.as_deref() {
        match zapret_singleton::save_filter(std::path::Path::new(path), &filter) {
            Ok(()) => {
                let _ = report.send(Ok(ZapretStartup::Saved(path.to_owned())));
                return;
            }
            Err(err) => {
                let _ = report.send(Err(ZapretRuntimeError::FilterSave {
                    path: path.to_owned(),
                    err,
                }));
                return;
            }
        }
    }
    // 4b. the singleton guard (D-g30; parity nfqws.c:3540-3553 —
    // the condition `bDupCheck && params.intercept`, the key number
    // rides [`DedupKey::final_hash`]). The guard HOLDS until the
    // composition ends (parity: the reference holds the handle until
    // process exit — the RAII drop is the transcription); the
    // binding is intentionally unread.
    let _dedup_guard: Option<DedupGuard> = if capture.dup_check && engine.args().intercept {
        let key = match DedupKey::from_capture(capture) {
            Ok(key) => key,
            Err(err) => {
                // The derivation rides the filter class (the same raw
                // sources build_filter resolved moments ago — an
                // honest failure surface, never silent).
                let _ = report.send(Err(ZapretRuntimeError::Filter(format!(
                    "dedup key derivation: {err}"
                ))));
                return;
            }
        };
        match zapret_singleton::acquire_dedup(key.final_hash()) {
            Ok(guard) => Some(guard),
            Err(DedupError::Duplicate(dup_key)) => {
                let _ = report.send(Err(ZapretRuntimeError::Duplicate(dup_key)));
                return;
            }
            Err(DedupError::Create(code)) => {
                let _ = report.send(Err(ZapretRuntimeError::Startup(format!(
                    "dedup mutex creation failed (Win32 code {code})"
                ))));
                return;
            }
        }
    } else {
        None
    };
    // 4c. the open under the serialization (D-g31; parity
    // darkmagic.c:1570-1588 — the driver-start race guard). The
    // outer io error = the serialization failure (the singleton
    // module divergence 3); the inner typed error rides the capture
    // class (D-g10 parity).
    match zapret_singleton::with_open_serialization(|| {
        adapter.borrow_mut().open(&filter, capture.priority)
    }) {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let _ = report.send(Err(ZapretRuntimeError::Capture(err)));
            return;
        }
        Err(err) => {
            let _ = report.send(Err(ZapretRuntimeError::Startup(format!(
                "open serialization: {err}"
            ))));
            return;
        }
    }
    // The startup phase succeeded — report, then drive the loop.
    let _ = report.send(Ok(ZapretStartup::Opened));
    // 5. the step loop + the owning-thread teardown (RAII — the
    // handle closes HERE, no cross-thread handle, D-g21).
    step_loop(&mut engine, &adapter, &stop, &stats);
    // AUD-T5-04: класс жизни цикла — ПОСЛЕ цикла, ДО teardown:
    // флаг стопа не поднят → спонтанный выход (bQuit-щит движка /
    // закрытие транспорта) — честный `Died` для потребителя статуса.
    liveness.store(exit_class(&stop).as_u8(), Ordering::Release);
    let mut guard = adapter.borrow_mut();
    if let Err(err) = guard.shutdown_recv() {
        teardown_dlog.log(
            DlogLevel::Error,
            false,
            &format!("zapret runtime teardown: shutdown_recv failed: {err}\n"),
        );
    }
    if let Err(err) = guard.close() {
        teardown_dlog.log(
            DlogLevel::Error,
            false,
            &format!("zapret runtime teardown: close failed: {err}\n"),
        );
    }
}

/// AUD-T5-04: классификация выхода цикла — флаг стопа НЕ поднят
/// означает спонтанный выход (bQuit-щит движка / закрытие
/// транспорта); поднят — покой по запросу.
fn exit_class(stop: &StopHandle) -> RuntimeLiveness {
    if stop.is_stopped() {
        RuntimeLiveness::Stopped
    } else {
        RuntimeLiveness::Died
    }
}

/// The step-loop discipline (D-g21): drive [`ZapretEngine::engine_step`]
/// until the engine quits (the bQuit shield), the transport quiesces,
/// or the stop flag flips. The stop check rides the loop top (parity
/// the tick-grid discipline — tun_runtime run()); the slice cadence
/// (D-g19) bounds the stop latency. The diagnostics publish per step
/// (short borrows — `engine_step` returned; no overlap with the
/// engine's internal transport borrows).
fn step_loop<P: DivertPort>(
    engine: &mut ZapretEngine,
    adapter: &Rc<RefCell<DivertAdapter<P>>>,
    stop: &StopHandle,
    stats: &Mutex<RuntimeStats>,
) {
    loop {
        if stop.is_stopped() {
            break;
        }
        let outcome: EngineStepOutcome = engine.engine_step();
        publish(
            stats,
            engine.stats(),
            adapter.borrow().stats(),
            &engine.profile_attribution(),
        );
        if outcome.quit_requested || outcome.transport_closed {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: the fake port drives the loop discipline; the live
// composition rides the env gate — tests/zapret_runtime_live_gates.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zapret_outbound::ZapretStrategy;
    use aeris_dpi::lua_runtime::RecordingDlogSink;
    use aeris_windivert::{Address, SliceOutcome};
    use std::collections::VecDeque;
    use std::time::Duration;

    /// The port's observable log (shared with the tests via Rc — the
    /// single-threaded discipline; the adapter stays encapsulated).
    #[derive(Default)]
    struct PortLog {
        recv_calls: u32,
        sends: Vec<(Vec<u8>, Address)>,
        opens: Vec<(String, i16)>,
    }

    /// The test port: scripted slice outcomes (D-54 — the
    /// zapret_divert fake-port discipline, module-local copy: the
    /// modules stay independent).
    struct TestPort {
        log: Rc<RefCell<PortLog>>,
        rx: VecDeque<Result<SliceOutcome, WinDivertError>>,
        /// The packet bytes the scripted receives fill the buffer
        /// with (the dissection needs valid content).
        packet: Vec<u8>,
        /// The stop handle the port flips after `stop_after` receives
        /// (the stop-cadence discipline test).
        stop: Option<StopHandle>,
        stop_after: u32,
    }

    /// A fresh port over a fresh log (the tests hold the log clone).
    fn test_port() -> (Rc<RefCell<PortLog>>, TestPort) {
        let log = Rc::new(RefCell::new(PortLog::default()));
        let port = TestPort {
            log: Rc::clone(&log),
            rx: VecDeque::new(),
            packet: Vec::new(),
            stop: None,
            stop_after: 0,
        };
        (log, port)
    }

    impl TestPort {
        fn with_stop(mut self, stop: &StopHandle, after: u32) -> Self {
            self.stop = Some(stop.clone());
            self.stop_after = after;
            self
        }

        fn push_packet(&mut self, data: Vec<u8>, if_idx: u32) {
            let mut addr = Address::zeroed();
            addr.set_network_if_idx(if_idx);
            self.packet = data.clone();
            self.rx.push_back(Ok(SliceOutcome::Packet {
                len: data.len(),
                address: addr,
            }));
        }
    }

    impl DivertPort for TestPort {
        fn open(&mut self, filter: &str, priority: i16) -> Result<(), WinDivertError> {
            self.log
                .borrow_mut()
                .opens
                .push((filter.to_owned(), priority));
            Ok(())
        }

        fn recv(
            &mut self,
            buf: &mut [u8],
            _slice: Duration,
        ) -> Result<SliceOutcome, WinDivertError> {
            self.log.borrow_mut().recv_calls += 1;
            if let Some(stop) = &self.stop
                && self.log.borrow().recv_calls >= self.stop_after
            {
                stop.stop();
            }
            match self.rx.pop_front() {
                Some(Ok(outcome)) => {
                    if let SliceOutcome::Packet { len, .. } = outcome {
                        let len = len.min(buf.len()).min(self.packet.len());
                        buf[..len].copy_from_slice(&self.packet[..len]);
                    }
                    Ok(outcome)
                }
                Some(Err(err)) => Err(err),
                // An empty queue = the slice keeps expiring (the idle
                // cadence class — quiescence stays an explicit event).
                None => Ok(SliceOutcome::Expired),
            }
        }

        fn send(&mut self, packet: &[u8], addr: &Address) -> Result<usize, WinDivertError> {
            self.log.borrow_mut().sends.push((packet.to_vec(), *addr));
            Ok(packet.len())
        }

        fn shutdown_recv(&mut self) -> Result<(), WinDivertError> {
            Ok(())
        }

        fn close(&mut self) -> Result<(), WinDivertError> {
            Ok(())
        }
    }

    /// A minimal valid IPv4/TCP packet (the zapret_outbound test
    /// discipline — the default-settings verdict rides PASS).
    fn v4_tcp_packet() -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 2]);
        pkt[20..22].copy_from_slice(&1111u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt
    }

    /// The engine over the test port (the fixed clocks — the bridge
    /// discipline; the settings parameterised).
    fn test_engine(
        port: TestPort,
        settings: &ZapretSettings,
    ) -> (Rc<RefCell<DivertAdapter<TestPort>>>, ZapretEngine) {
        let adapter = Rc::new(RefCell::new(DivertAdapter::new(port)));
        let transport: Rc<RefCell<dyn PacketTransport>> = {
            let widened: Rc<RefCell<DivertAdapter<TestPort>>> = Rc::clone(&adapter);
            widened
        };
        let engine = ZapretEngine::build(
            settings,
            Arc::new(RecordingDlogSink::new()),
            Rc::new(|| 1000u64),
            Rc::new(|| 50u64),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
            transport,
        )
        .expect("build");
        (adapter, engine)
    }

    #[test]
    fn step_loop_exits_on_quiescence_and_publishes_stats() {
        let stop = StopHandle::new();
        let stats = Arc::new(Mutex::new(RuntimeStats::default()));
        let (log, mut port) = test_port();
        // One valid packet, then the shutdown class (quiescence —
        // the HandleClosed parity mapping).
        port.push_packet(v4_tcp_packet(), 7);
        port.rx.push_back(Err(WinDivertError::HandleClosed));
        let (adapter, mut engine) = test_engine(port, &ZapretSettings::default());
        step_loop(&mut engine, &adapter, &stop, &stats);
        // The loop exited on quiescence; the snapshot published the
        // processed packet (PASS → the re-injection rode the port).
        let snapshot = read(&stats);
        assert_eq!(snapshot.engine.packets_received, 1);
        assert_eq!(snapshot.engine.packets_passed, 1);
        assert_eq!(log.borrow().sends.len(), 1, "the PASS re-injection");
        // AUD-T5-04: выход на кваесценции БЕЗ флага стопа —
        // спонтанная смерть класса `Died` (честный статус).
        assert_eq!(exit_class(&stop), RuntimeLiveness::Died);
    }

    #[test]
    fn step_loop_stop_rides_the_slice_cadence() {
        let stop = StopHandle::new();
        let stats = Arc::new(Mutex::new(RuntimeStats::default()));
        // The port flips the stop AFTER the third receive (the slice
        // expiry class — the idle cadence): the loop top catches it
        // at the fourth iteration (the wait never exceeds the slice).
        let (log, port) = test_port();
        let port = port.with_stop(&stop, 3);
        let (adapter, mut engine) = test_engine(port, &ZapretSettings::default());
        step_loop(&mut engine, &adapter, &stop, &stats);
        // Three steps ran (each: the expired slice → re-step); the
        // fourth never ran — the stop check caught the flag.
        assert_eq!(log.borrow().recv_calls, 3);
        // The snapshot published (the idle steps — zero packets).
        let snapshot = read(&stats);
        assert_eq!(snapshot.engine.packets_received, 0);
        // AUD-T5-04: выход по флагу стопа — класс покоя `Stopped`.
        assert_eq!(exit_class(&stop), RuntimeLiveness::Stopped);
    }

    // ===== AUD-T5-04: коды класса жизни =====

    #[test]
    fn liveness_codes_round_trip_and_unknown_is_conservative() {
        // Round-trip всех классов (ячейка — единственный писатель).
        for class in [
            RuntimeLiveness::Running,
            RuntimeLiveness::Stopped,
            RuntimeLiveness::Died,
        ] {
            assert_eq!(RuntimeLiveness::from_u8(class.as_u8()), class);
        }
        // Неизвестный код недостижим (писатель — только модуль), но
        // дефолт консервативен: «жив» без доказательств был бы той
        // самой нечестностью, что чинит AUD-T5-04.
        assert_eq!(RuntimeLiveness::from_u8(7), RuntimeLiveness::Died);
    }

    #[test]
    fn composition_inputs_build_a_live_filter() {
        // The live-gate settings ride a port token: the filter builds
        // over the engine's capture params (the composition inputs
        // stay valid WITHOUT the DLL/driver — the deterministic
        // half of the composition check).
        let settings = ZapretSettings {
            strategies: vec![ZapretStrategy {
                id: "test".to_owned(),
                source: None,
                args: vec!["--wf-tcp-in=443".to_owned()],
            }],
            ..Default::default()
        };
        let (log, port) = test_port();
        let (adapter, engine) = test_engine(port, &settings);
        let capture = engine.capture_params();
        assert!(!capture.tcp_in.is_empty(), "the token parsed");
        let filter = build_filter(capture, engine.args().server, engine.args().intercept)
            .expect("the filter builds");
        assert!(
            filter.contains("443"),
            "the port rides the filter: {filter}"
        );
        // The adapter opens over the filter + the capture priority.
        adapter
            .borrow_mut()
            .open(&filter, capture.priority)
            .expect("open");
        assert_eq!(log.borrow().opens, vec![(filter, 0i16)]);
    }
}
