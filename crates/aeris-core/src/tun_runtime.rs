//! C.7d4: the TUN runtime loop — the event loop driving the
//! forwarder, the session layer and the payload pipeline.
//!
//! 12-48C (V6): the session layer rides the [`StackPlane`] seam —
//! ONE object bridging the loop's three session-side roles (the
//! inbound [`FrameDispatch`], the client [`TcpCarry`] 12-48B, the
//! clock/tick/sweep/shutdown operations). The RIPS path passes the
//! [`TcpTerminator`] (all three roles — the discipline below is
//! UNCHANGED); the System path passes the [`SystemStack`](
//! crate::system_stack::SystemStack) plane (header relay + kernel
//! sessions). The phase order, the tick grid, the clock discipline
//! and the shutdown order are SHARED — the two paths differ only in
//! the plane implementations (one loop, one discipline).
//!
//! D-71 срез 2 (01.01): the UDP side left the forwarder — the loop
//! carries the [`UdpTerminator`] as a SEPARATE parameter (единый
//! путь: EVERY UDP frame — System/Rips/Mixed — rides the rips
//! transport regardless of the plane; решение владельца 01.01 (a) —
//! UDP плоскостнезависим, роли лупа [`StackPlane`]/[`TcpCarry`] не
//! меняются). The loop composition ([`LoopDispatch`]) routes the
//! inbound frames: TCP/ICMP to the plane, UDP to the terminator.
//!
//! # Shape (contract decision 4)
//!
//! [`run`] is a BLOCKING function: the production composition puts it
//! on a dedicated `std::thread` (the domain stays synchronous; the
//! tokio-task shape is the d4b async bridge's concern). One iteration
//! runs the phases in order (the sequential borrows resolve the layer
//! ownership conflicts — journal FACT D4-1):
//!
//! 1. `forwarder.pump_step` — frames in (the dispatch composition
//!    routes TCP/ICMP to the plane and UDP to the terminator; dispatch
//!    replies written back);
//! 2. `pipeline.pump_tcp` — the payload shelf through the bridge;
//! 3. `pipeline.pump_udp` — the terminator transport drains through
//!    the bridge (the dequeue refreshes the flow activity);
//! 4. `forwarder.write_back_replies` — the pipeline replicas out
//!    (the fragmentation discipline rides the shared writer);
//! 5. the TICK GRID (every `tick_interval_ms`): `plane_tick`
//!    (RIPS: the engine tick; System: the NAT sweep — 12-48A docs)
//!    then `plane_sweep` (the idle horizon — keepalive-disabled
//!    profiles; System: the EOF closures + the idle kernel sessions),
//!    the pipeline cache eviction with the swept keys,
//!    `transport.sweep_idle` (the UDP idle horizon — the terminator
//!    transport) and the owed reply flush; the live seams consumption
//!    (12-12-i) and the recovery phase (12-15 — аддитивный `Option`-
//!    шов: поллинг источников восстановления + исполнение плана;
//!    `None` — инертная фаза, д4a-контракт цел);
//! 6. empty ring → the injected pause (the device contract leaves
//!    the wait to the caller) + the cancellation check.
//!
//! # Clock discipline
//!
//! The plane OWNS the loop clock (the d1 legacy: the session
//! layer writes its activity stamps from the plane's internal
//! [`TimeSource`]); the loop borrows it through
//! [`StackPlane::plane_clock`] and drives EVERY phase timestamp from
//! that single source. The composition injects one clock at plane
//! construction — divergent clocks would make the idle comparisons
//! meaningless.
//!
//! The UDP side injects its own clock with the terminator (D-71 срез
//! 2 — the `UdpTerminator` mirror): the production composition injects
//! the system clock family (both bases share the real-time reference;
//! the construction gap stays bounded and far below any idle
//! horizon); the tests inject stepping grids (their assertions ride
//! the counters, not the grid alignment).
//!
//! # Shutdown discipline (contract decision 5)
//!
//! Cancellation ([`StopHandle`]) or a device error exits the loop
//! into the drain path: the terminator transport closes (new work
//! refuses, drains finish into EOF) → one residual pass each (complete
//! by construction: `drain_payloads` takes the whole shelf, `pump_udp`
//! loops every flow until Empty/EOF) → the owed frames flush → the
//! final write-back → the plane shutdown (12-48C: the
//! plane-internal threads stop + the remaining sessions close —
//! System; the RIPS default no-op leaves the discipline UNCHANGED)
//! → the plane sweep (the cache evicts with the keys) → the device
//! closes (idempotent; the close result has no consumer on the
//! ending path — the device RAII drops anyway).
//! [`RuntimeStats::graceful`] records WHICH exit fired.
//!
//! # Boundaries (documented, not silently missing)
//!
//! - Response pumping without local traffic: the synchronous bridge
//!   ties the proxy response reads to the forwarded payloads (the d3
//!   contract decision 7 discipline); the async bridge (d4b) replaces
//!   it with task-driven reads.
//! - Watchdog/health monitoring: d4b/d4c.
//! - The production dialer over the async VLESS sessions: d4b.
//! - The interface configuration (iphlpapi writes) and the full WFP
//!   plan: d4c (ELEVATED live gates); the enumeration surface ships
//!   with d4a ([`occupied_adapter_names`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_rips::udp_transport::UDP_FLOW_IDLE_HORIZON_NS;
use aeris_tun::{
    Forwarder, FrameDispatch, TCP_SESSION_IDLE_HORIZON_NS, TcpSessionKey, TcpTerminator,
    TimeSource, TunDevice, UdpTerminator,
};

use crate::direct_leg::DirectDialer;
use crate::tun_pipeline::{Pipeline, ProxyDialer, TcpCarry};

/// The session-layer role of the pump grid (срез 12-48C — V6): ONE
/// object bridging the loop's three session-side obligations:
///
/// - [`FrameDispatch`] (aeris-tun): the inbound frames;
/// - [`TcpCarry`] (12-48B seam): the client payload plane;
/// - the session operations below: the loop clock, the tick-grid
///   advance, the idle sweep, the shutdown, the reclaimed counter.
///
/// The RIPS path rides [`TcpTerminator`] (all three roles on one
/// object — the inherent methods delegate); the System path rides
/// [`SystemStack`](crate::system_stack::SystemStack) (the dispatcher
/// and the carry on one plane object — the reference keeps both on
/// the `System` stack). The method names ride the `plane_` prefix
/// deliberately (the 12-48B `carry_` precedent: method resolution
/// never rides to the wrong role by accident).
pub trait StackPlane {
    /// The loop clock (the module docs' clock discipline: EVERY
    /// phase timestamp rides this single source).
    fn plane_clock(&mut self) -> &mut (dyn TimeSource + Send);
    /// The tick-grid advance (RIPS: the engine tick; System: the NAT
    /// sweep — the documented grid placement, 12-48A module docs).
    fn plane_tick(&mut self, now_ns: u64);
    /// The idle/terminal sweep → the reclaimed keys (the pipeline
    /// cache evicts with them).
    fn plane_sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<TcpSessionKey>;
    /// The plane shutdown: stop the plane-internal threads and close
    /// the remaining sessions; returns the force-closed keys (the
    /// cache evicts with them). Default: no keys (the RIPS
    /// terminator owns no threads — the registry close rides the
    /// shutdown discipline).
    fn plane_shutdown(&mut self) -> Vec<TcpSessionKey> {
        Vec::new()
    }
    /// Sessions reclaimed by the sweeps (the `RuntimeStats` idle
    /// counter).
    fn plane_idle_swept(&self) -> u64;
}

impl StackPlane for TcpTerminator {
    fn plane_clock(&mut self) -> &mut (dyn TimeSource + Send) {
        // The inherent method resolves first (no recursion).
        self.clock_mut()
    }
    fn plane_tick(&mut self, now_ns: u64) {
        self.tick_all(now_ns);
    }
    fn plane_sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<TcpSessionKey> {
        self.sweep(now_ns, idle_horizon_ns)
    }
    fn plane_idle_swept(&self) -> u64 {
        self.stats().idle_swept
    }
}

/// The health phase configuration (C.7d4c.3b — minimal form: the
/// cumulative error counters ride the tick grid; reaching the
/// threshold requests the graceful stop through the shared stop
/// handle, with the typed trigger diagnostic).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthConfig {
    /// The cumulative error threshold (TCP dial errors + UDP dial
    /// errors + reply-write drops): reaching it on the tick grid
    /// fires the health stop. Zero is the legal degenerate shape (a
    /// stop request on the first tick — parallel to the zero-budget
    /// pause).
    pub error_threshold: u64,
}

/// The health-phase trigger diagnostic (C.7d4c.3b): the cumulative
/// error snapshot at the trigger tick — the graceful stop carries the
/// reason, not just the flag (typed diagnostics, the d4c.3 journal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthStopDiagnostic {
    /// The cumulative errors at the trigger tick.
    pub errors: u64,
    /// The configured threshold.
    pub threshold: u64,
}

/// The runtime configuration (contract decision 10: every timing
/// knob injectable — the tests run on fake clocks/pauses without
/// real delays).
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// The tick grid period in milliseconds (the sweep/horizon phase
    /// runs on the grid; the default 100).
    pub tick_interval_ms: u64,
    /// The empty-ring pause in milliseconds (the default 1 — the
    /// ring-empty discipline is the device contract's; the wait
    /// belongs to the caller).
    pub idle_sleep_ms: u64,
    /// The TCP idle-reclamation horizon (the default: the reference
    /// parity value — [`TCP_SESSION_IDLE_HORIZON_NS`]).
    pub tcp_idle_horizon_ns: u64,
    /// The UDP idle-reclamation horizon (the default: the reference
    /// parity value — [`UDP_FLOW_IDLE_HORIZON_NS`]).
    pub udp_idle_horizon_ns: u64,
    /// The health phase configuration (`None` — OFF: the d4a default
    /// keeps the loop free of self-stopping; additive field, the
    /// contract stays intact — C.7d4c.3b).
    pub health: Option<HealthConfig>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            tick_interval_ms: 100,
            idle_sleep_ms: 1,
            tcp_idle_horizon_ns: TCP_SESSION_IDLE_HORIZON_NS,
            udp_idle_horizon_ns: UDP_FLOW_IDLE_HORIZON_NS,
            health: None,
        }
    }
}

/// Derivation of the schema horizon (AUD-T1-03): the raw seconds of
/// `tun.udp-timeout` → the UDP flow machine idle horizon (ns). The
/// discipline mirrors the System-plane NAT horizon: `Some(0)` /
/// absent / overflow → the reference default (five minutes — parity
/// `sing.UDPTimeout`). Parity mihomo `server.go:197-200,502`: the
/// value reaches BOTH the NAT table AND the unified UDP path (D-71 —
/// the schema value must not be lost on the way to the flow machine;
/// a bare `RuntimeConfig::default()` kept the 300 s default there).
/// Negatives are rejected upstream by `from_raw`.
#[must_use]
pub(crate) fn udp_idle_horizon_from_seconds(udp_timeout: Option<i64>) -> u64 {
    udp_timeout
        .filter(|value| *value > 0)
        .and_then(|value| u64::try_from(value).ok())
        .map(|value| value.saturating_mul(1_000_000_000))
        .unwrap_or(UDP_FLOW_IDLE_HORIZON_NS)
}

/// The cancellation handle (contract decision 5): cloneable, shared
/// through the atomic — the loop checks it at every iteration top.
#[derive(Clone, Debug)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    /// A fresh handle (not stopped).
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Request the loop exit (idempotent).
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether the stop was requested.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for StopHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// The empty-ring pause strategy (contract decision 10: injected —
/// the tests gate the iteration count without real delays).
pub trait IdlePause {
    /// Pause while the receive ring is empty (one tick budget).
    fn pause(&mut self);
}

/// The production pause: sleep the injected budget in milliseconds
/// (zero sleeps — the degenerate config stays legal).
pub struct SystemPause {
    idle_sleep_ms: u64,
}

impl SystemPause {
    /// Build over the sleep budget in milliseconds.
    #[must_use]
    pub fn new(idle_sleep_ms: u64) -> Self {
        Self { idle_sleep_ms }
    }
}

impl IdlePause for SystemPause {
    fn pause(&mut self) {
        if self.idle_sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.idle_sleep_ms));
        }
    }
}

/// The production clock (the composition injects it at terminator
/// construction — [`TcpTerminator::clock_mut`](aeris_tun::TcpTerminator::clock_mut)
/// is the loop's single time source afterwards). Monotonic base: the
/// elapsed nanoseconds since construction (the engine-scale clock the
/// domain consumes; a wall-clock jump could not distort the idle
/// comparisons).
pub struct SystemClock {
    base: std::time::Instant,
}

impl SystemClock {
    /// Build over the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeSource for SystemClock {
    fn now_ns(&mut self) -> u64 {
        // The elapsed nanoseconds fit the u64 domain for ~584 years;
        // the saturation direction is documented fail-safe (a clock
        // older than the universe reads as "very old" — the sweeps
        // fire, never silently skip).
        u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// The final loop snapshot (contract decision 5: the aggregate of
/// the layer counters — every drop rides a counter, AGENTS §2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    /// Loop iterations completed (cancellation counts the exit, not
    /// an iteration).
    pub iterations: u64,
    /// Which exit fired: `true` = the stop handle, `false` = a device
    /// error (the shutdown discipline ran either way).
    pub graceful: bool,
    /// Frames read from the device (the forwarder counter).
    pub frames_read: u64,
    /// Replies written back to the device (dispatch + pipeline).
    pub replies_written: u64,
    /// Reply write-back drops (ring full / device error).
    pub reply_write_drops: u64,
    /// TCP payloads routed through the bridge.
    pub tcp_payloads_routed: u64,
    /// UDP datagrams routed through the bridge.
    pub udp_datagrams_routed: u64,
    /// TCP proxy sessions dialled and cached.
    pub tcp_sessions_opened: u64,
    /// UDP proxy paths dialled and cached.
    pub udp_sessions_opened: u64,
    /// TCP dial failures (the payload drops).
    pub tcp_dial_errors: u64,
    /// UDP dial failures (the datagram drops).
    pub udp_dial_errors: u64,
    /// TCP sessions reclaimed idle (keepalive-disabled profiles).
    pub idle_swept_tcp: u64,
    /// UDP flows closed idle (drain-first: pending still dequeues).
    pub idle_closed_udp: u64,
    /// UDP flows removed closed-and-drained (the leak fix).
    pub idle_removed_udp: u64,
    /// The health-phase trigger diagnostic (`None` — the health phase
    /// did not fire; additive field, the d4a snapshot contract stays
    /// intact — C.7d4c.3b).
    pub health_stop: Option<HealthStopDiagnostic>,
}

/// The loop dispatch composition (D-71 срез 2): the plane carries the
/// TCP/ICMP dispatch; the UDP side rides the terminator (единый путь —
/// EVERY UDP frame reaches the rips transport regardless of the
/// plane; решение владельца 01.01 (a)). The composition lives INSIDE
/// the iteration scope (the sequential borrows — FACT D4-1): the
/// plane and the terminator stay independently usable in the phases
/// that follow the pump.
struct LoopDispatch<'a, P> {
    plane: &'a mut P,
    udp: &'a mut UdpTerminator,
}

impl<P: FrameDispatch> FrameDispatch for LoopDispatch<'_, P> {
    fn on_tcp(&mut self, frame: &[u8]) {
        self.plane.on_tcp(frame);
    }
    fn on_icmp(&mut self, frame: &[u8]) {
        self.plane.on_icmp(frame);
    }
    fn on_udp(&mut self, frame: &[u8]) {
        self.udp.on_udp(frame);
    }
    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        self.plane.drain_replies(out);
        self.udp.drain_replies(out);
    }
}

/// The blocking loop (contract decision 4). Returns the final
/// snapshot after the shutdown discipline.
///
/// The caller keeps every ownership handle (the forwarder/plane/
/// terminator/pipeline ride as mutable borrows): the device stays
/// inspectable after the loop (the tests assert the write-back
/// through it).
///
/// D-71 срез 2: `udp` — отдельный параметр лупа (единый путь: UDP
/// плоскостнезависим — весь UDP, включая System, идёт через
/// rips-транспорт терминатора; роли плоскости [`StackPlane`] не
/// меняются).
///
/// 12-12-ii: аддитивная генерализация `H: DnsHostLookup` — пайплайн
/// с хост-фидом (`ResolverHostLookup` живой сессии — шов 11-2c)
/// теперь ALSO драйвится этим лупом (дефолт `NoHostLookup` — поведение
/// всех существующих вызовов не изменилось; d4a-контракт цел — фазы/
/// грид/дисциплина остановки те же).
///
/// 12-15: аддитивный `recovery`-шов — фаза тик-грида восстановления
/// (`None` — инертный NO-OP; прецедент аддитивных фаз health/
/// consume_runtime_seams: фазы/грид/дисциплина остановки д4a целы).
///
/// AUD-T5-04: аддитивный `dpi_watchdog`-шов — фаза тик-грида
/// честного статуса DPI (`None` — инертный NO-OP; тот же прецедент
/// аддитивных фаз): наблюдатель пингует наблюдателя плоскости при
/// спонтанной смерти цикла движка ВНЕ apply-циклов.
// 8 аргументов: аддитивный `udp`-шов D-71 срез 2 (единый путь —
// UDP-сторона отдельным параметром лупа); прецедент точечных
// allow-обоснований в кодовой базе (tcp_session/dnssec и др.).
#[allow(clippy::too_many_arguments)]
pub fn run<D, X, H, DEV, PAUSE, P>(
    forwarder: &mut Forwarder<DEV>,
    plane: &mut P,
    udp: &mut UdpTerminator,
    pipeline: &mut Pipeline<D, X, H>,
    pause: &mut PAUSE,
    config: &RuntimeConfig,
    stop: &StopHandle,
    mut recovery: Option<&mut crate::recovery_runtime::RecoveryRuntime<'_>>,
    mut dpi_watchdog: Option<&mut dyn crate::dpi_runtime::DpiTickPhase>,
) -> RuntimeStats
where
    D: ProxyDialer,
    X: DirectDialer,
    H: crate::dns_pipeline::DnsHostLookup,
    DEV: TunDevice,
    PAUSE: IdlePause,
    // 12-48C: the session plane rides the THREE roles (the inbound
    // dispatch + the client carry + the session operations) — the
    // RIPS path passes the terminator (all three inherent shapes),
    // the System path passes the SystemStack plane.
    P: FrameDispatch + TcpCarry + StackPlane,
{
    let mut stats = RuntimeStats::default();
    let mut replies: Vec<Vec<u8>> = Vec::new();
    // The single clock discipline: every timestamp rides the
    // plane's clock (the module docs).
    let mut last_tick_ns = plane.plane_clock().now_ns();
    let tick_interval_ns = config.tick_interval_ms.saturating_mul(1_000_000);

    loop {
        if stop.is_stopped() {
            stats.graceful = true;
            break;
        }
        stats.iterations += 1;
        let now_ns = plane.plane_clock().now_ns();
        let now_ms = now_ns / 1_000_000;
        // Phase 1: the pump step (frames in). A device error (closed/
        // inactive) exits to the shutdown discipline — the error
        // itself has no consumer beyond the graceful flag (the loop
        // is ending; the device RAII closes anyway). The dispatch
        // composition lives inside the iteration scope (the
        // sequential borrows — FACT D4-1): the plane and the
        // terminator stay independently usable in the phases below.
        let pumped = {
            let mut dispatch = LoopDispatch {
                plane: &mut *plane,
                udp: &mut *udp,
            };
            match forwarder.pump_step(&mut dispatch, now_ms) {
                Ok(outcome) => outcome,
                Err(_) => break,
            }
        };
        if pumped.is_some() {
            // Phases 2-4: the pipeline bridge + the write-back (the
            // sequential borrows — no aliasing).
            pipeline.pump_tcp(plane, now_ns, &mut replies);
            pipeline.pump_udp(udp.transport_mut(), now_ns, &mut replies);
            forwarder.write_back_replies(&mut replies);
        }
        // Phase 5: the tick grid — time passes regardless of ring
        // activity (the C.7d2 reassembler-expiry precedent); the
        // ORDERING invariant of `sweep_idle` holds: the consumer
        // drain (phase 3) ran before the sweep within the iteration.
        if now_ns.saturating_sub(last_tick_ns) >= tick_interval_ns {
            last_tick_ns = now_ns;
            plane.plane_tick(now_ns);
            let swept = plane.plane_sweep(now_ns, config.tcp_idle_horizon_ns);
            pipeline.evict_tcp_sessions(&swept);
            udp.transport_mut()
                .sweep_idle(now_ns, config.udp_idle_horizon_ns);
            // The owed frames flush (the discipline keeps the buffer
            // empty across phases — a cheap no-op when empty). Both
            // dispatch sides ride the flush (D-71 срез 2).
            FrameDispatch::drain_replies(plane, &mut replies);
            FrameDispatch::drain_replies(udp, &mut replies);
            forwarder.write_back_replies(&mut replies);
            // The DPI watchdog phase (AUD-T5-04 — аддитивный шов,
            // `None` — инертный NO-OP): честный статус цикла
            // движка — пинг наблюдателя плоскости при спонтанной
            // смерти ВНЕ apply-циклов. ДО consume_runtime_seams:
            // пинг тика потребляется ТЕМ ЖЕ тиком.
            if let Some(watchdog) = &mut dpi_watchdog {
                watchdog.on_tick();
            }
            // The live seams consumption (12-12-i — аддитивный вызов,
            // d4a-контракт цел): коалесцирующий drain снимков
            // провайдера + DpiPlane-ресинк (швы 12-9a/12-10-i). Без
            // установленных швов — инертный NO-OP (две дешёвые
            // None-проверки на тик; накопители — статистика
            // пайплайна).
            pipeline.consume_runtime_seams();
            // The recovery phase (стадия 4, срез 12-15 — аддитивный
            // шов, `None` — инертный NO-OP): поллинг источников
            // восстановления + коалесинг + исполнение плана 11-5
            // (блокирующий планировщик — граница скоупа владельца;
            // счётчики пайплайна фаза НЕ меняет — health ниже читает
            // их целыми).
            if let Some(recovery) = &mut recovery {
                recovery.on_tick();
            }
            // The health phase (C.7d4c.3b: additive, default OFF —
            // the d4a contract stays intact): the cumulative error
            // counters ride the tick grid; reaching the threshold
            // requests the graceful stop through the shared handle
            // (the typed diagnostic records the FIRST trigger
            // snapshot; the loop exits through the existing top-of-
            // iteration check — the shutdown discipline is untouched).
            if let Some(health) = &config.health {
                let errors = pipeline.stats().tcp_dial_errors
                    + pipeline.stats().udp_dial_errors
                    + forwarder.stats().reply_write_drops;
                if errors >= health.error_threshold && stats.health_stop.is_none() {
                    stats.health_stop = Some(HealthStopDiagnostic {
                        errors,
                        threshold: health.error_threshold,
                    });
                    stop.stop();
                }
            }
        }
        // Phase 6: the empty-ring pause (the device contract leaves
        // the wait to the caller).
        if pumped.is_none() {
            pause.pause();
        }
    }

    // ===== The shutdown discipline (contract decision 5) =====
    // 1. The transport closes: new work refuses, drains finish into
    //    EOF (the closeAll discipline — D-71 срез 2: the terminator
    //    owns the machine).
    udp.transport_mut().close_all();
    // 2. The residual drain: ONE pass each is complete by
    //    construction — drain_payloads takes the whole shelf, and
    //    pump_udp loops every flow until Empty/EOF. The UDP pass may
    //    observe EOF evictions (the proxy-path cache drains).
    let now_ns = plane.plane_clock().now_ns();
    pipeline.pump_tcp(plane, now_ns, &mut replies);
    pipeline.pump_udp(udp.transport_mut(), now_ns, &mut replies);
    // 3. The owed frames flush (the close emissions ride the
    //    plane buffer; both dispatch sides — D-71 срез 2).
    FrameDispatch::drain_replies(plane, &mut replies);
    FrameDispatch::drain_replies(udp, &mut replies);
    // 4. The final write-back (the fragmentation discipline applies).
    forwarder.write_back_replies(&mut replies);
    // 4b. The plane shutdown (срез 12-48C): the plane-internal
    //    threads stop and the remaining sessions close (System: the
    //    accept thread + the kernel sessions; RIPS: the default
    //    no-op — the discipline is UNCHANGED for the terminator).
    //    BEFORE the final sweep so the force-closed keys evict the
    //    cache with the sessions.
    let forced = plane.plane_shutdown();
    pipeline.evict_tcp_sessions(&forced);
    // 5. The plane sweep (the terminal sessions; the cache
    //    evicts with the keys).
    let swept = plane.plane_sweep(now_ns, config.tcp_idle_horizon_ns);
    pipeline.evict_tcp_sessions(&swept);
    // 6. The device closes (idempotent; ends the session exactly
    //    once). The result has no consumer on the ending path —
    //    documented discard (the device RAII drops anyway).
    let _ = forwarder.device_mut().close();

    // The aggregate snapshot (the layer counters).
    let forward_stats = forwarder.stats();
    let pipeline_stats = pipeline.stats();
    stats.frames_read = forward_stats.frames_read;
    stats.replies_written = forward_stats.replies_written;
    stats.reply_write_drops = forward_stats.reply_write_drops;
    stats.tcp_payloads_routed = pipeline_stats.tcp_payloads_routed;
    stats.udp_datagrams_routed = pipeline_stats.udp_datagrams_routed;
    stats.tcp_sessions_opened = pipeline_stats.tcp_sessions_opened;
    stats.udp_sessions_opened = pipeline_stats.udp_sessions_opened;
    stats.tcp_dial_errors = pipeline_stats.tcp_dial_errors;
    stats.udp_dial_errors = pipeline_stats.udp_dial_errors;
    stats.idle_swept_tcp = plane.plane_idle_swept();
    stats.idle_closed_udp = udp.transport().stats().idle_closed;
    stats.idle_removed_udp = udp.transport().stats().idle_removed;
    stats
}

/// The threaded entry (contract decision 4): the production
/// composition spawns the loop on a dedicated thread. Returns the
/// join handle (the final snapshot rides it) and the cancellation
/// handle.
///
/// Spawn failure (resource exhaustion) panics with a fixed message —
/// the fail-visible discipline (no hidden error path on the startup).
pub fn start<DEV, D, X, H>(
    mut forwarder: Forwarder<DEV>,
    mut terminator: TcpTerminator,
    mut udp: UdpTerminator,
    mut pipeline: Pipeline<D, X, H>,
    config: RuntimeConfig,
) -> (JoinHandle<RuntimeStats>, StopHandle)
where
    DEV: TunDevice + Send + 'static,
    D: ProxyDialer + Send + 'static,
    X: DirectDialer + Send + 'static,
    // 12-12-ii: хост-фид пересекает границы потока вместе с
    // пайплайном (тот же рецепт, что продукты сессий диалеров).
    H: crate::dns_pipeline::DnsHostLookup + Send + 'static,
    // The dialled session products cross the thread boundary with
    // the pipeline (the threaded-runtime amendment).
    D::Tcp: Send,
    D::Udp: Send,
    X::Tcp: Send,
    X::Udp: Send,
{
    let stop = StopHandle::new();
    let stop_for_loop = stop.clone();
    let handle = std::thread::Builder::new()
        .name("aeris-tun-runtime".to_owned())
        .spawn(move || {
            let mut pause = SystemPause::new(config.idle_sleep_ms);
            run(
                &mut forwarder,
                &mut terminator,
                &mut udp,
                &mut pipeline,
                &mut pause,
                &config,
                &stop_for_loop,
                // 12-15: рантайм-шов восстановления НЕ пересекает
                // границу потока (раннер borrows-форма сессии);
                // ЖИВОЙ TUN-направление-путь носит фазу через
                // `drive_live_session` — здесь инертный `None`.
                None,
                // AUD-T5-04: тик-наблюдатель DPI — тот же класс
                // (живой путь носит фазу через `drive_live_session`;
                // здесь инертный `None`).
                None,
            )
        })
        .expect("the runtime thread spawns (resource exhaustion)");
    (handle, stop)
}

/// The runtime-level watchdog (C.7d4c.3b — minimal form): a dedicated
/// thread requests the stop after the wall duration (the `--duration`
/// precedent of `tun_wg_command`). The stop is idempotent — the loop
/// exits through the existing top-of-iteration check (graceful); the
/// shutdown discipline stays untouched.
///
/// Spawn failure panics with a fixed message — the fail-visible
/// discipline (the `start` precedent: no hidden error path on the
/// control plane).
pub fn spawn_watchdog(stop: &StopHandle, duration: Duration) -> JoinHandle<()> {
    let stop = stop.clone();
    std::thread::Builder::new()
        .name("aeris-tun-watchdog".to_owned())
        .spawn(move || {
            std::thread::sleep(duration);
            stop.stop();
        })
        .expect("the watchdog thread spawns (resource exhaustion)")
}

/// The occupied interface names for the AVTO scan (contract decision
/// 9): the host enumeration through the `aeris-iphlpapi` boundary —
/// every adapter's friendly name (the boundary falls back to the
/// device name when the friendly name is empty). Fail-closed: an
/// enumeration failure refuses (an empty list would let the AVTO
/// scan pick a name that is actually occupied — the device start
/// would then fail through the retry cycle).
///
/// The composition feeds the result into
/// [`DeviceStartRequest::occupied_names`](aeris_tun::DeviceStartRequest::occupied_names);
/// the tests exercise the enumeration live (readable without admin
/// rights).
pub fn occupied_adapter_names() -> Result<Vec<String>, aeris_iphlpapi::IphlpapiError> {
    let adapters = aeris_iphlpapi::adapters()?;
    Ok(adapters.into_iter().map(|a| a.name).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::udp_transport::{UdpAddr, UdpDatagram};
    use aeris_routing::{ChainRule, GroupKind, GroupSet, GroupSpec, RuleProviderSet, RuleSource};
    use aeris_tun::{
        FakeTunDevice, ForwardPolicy, IssError, IssSource, TcpTerminationProfile, TunWiring,
        UdpTerminator,
    };
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::io;
    use std::rc::Rc;
    use std::sync::Mutex;

    // ===== Test doubles (D-54 determinism) =====

    const LOCAL: [u8; 4] = [198, 51, 100, 1];
    const REMOTE: [u8; 4] = [203, 0, 113, 2];
    const ISS: u32 = 1234;
    const PEER_SEQ: u32 = 1000;
    const FRAG_ID_SEED: u32 = 0x5100_0000;

    /// The deterministic ISS source.
    struct FixedIss(u32);

    impl IssSource for FixedIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            let value = self.0;
            self.0 = self.0.wrapping_add(0x9e37_79b9);
            Ok(value)
        }
    }

    /// The stepping clock: every `now_ns` call returns the current
    /// value and advances by the step (the loop timestamps and the
    /// terminator activity stamps ride the SAME instance — the
    /// single clock discipline).
    struct StepClock {
        value: u64,
        step: u64,
    }

    impl TimeSource for StepClock {
        fn now_ns(&mut self) -> u64 {
            let current = self.value;
            self.value = self.value.saturating_add(self.step);
            current
        }
    }

    /// The pause gate: counts the pauses and sets the stop handle at
    /// the limit (the iteration count stays deterministic).
    struct PauseGate {
        limit: usize,
        pauses: usize,
        stop: StopHandle,
    }

    impl IdlePause for PauseGate {
        fn pause(&mut self) {
            self.pauses += 1;
            if self.pauses >= self.limit {
                self.stop.stop();
            }
        }
    }

    // ===== Frame builders (test-local grammars — the tun_pipeline
    // precedent: the inbound posture does not verify the checksums) =====

    /// RFC 1071 one's complement sum over the 20-byte v4 header.
    fn ipv4_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        for pair in header.chunks(2) {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !sum as u16
    }

    /// A v4 frame carrying the payload (the protocol byte rides).
    fn v4_frame(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(protocol);
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(payload);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = ipv4_checksum(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// A raw TCP segment (the wire grammar one-to-one).
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = 20 + options.len();
        let mut seg = vec![0u8; doff + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = u8::try_from((doff / 4) << 4).unwrap();
        seg[13] = flags;
        seg[14..16].copy_from_slice(&window.to_be_bytes());
        seg[20..doff].copy_from_slice(options);
        seg[doff..].copy_from_slice(payload);
        seg
    }

    /// The bare SYN frame (with the MSS option).
    fn syn_frame(src_port: u16) -> Vec<u8> {
        let mut opts = [0u8; 4];
        opts[0] = 2; // MSS
        opts[1] = 4;
        opts[2..4].copy_from_slice(&1460u16.to_be_bytes());
        v4_frame(
            6,
            LOCAL,
            REMOTE,
            &tcp_segment(src_port, 80, PEER_SEQ, 0, 0x02, 64240, &opts, b""),
        )
    }

    /// The handshake's final ACK frame.
    fn final_ack_frame(src_port: u16) -> Vec<u8> {
        v4_frame(
            6,
            LOCAL,
            REMOTE,
            &tcp_segment(src_port, 80, PEER_SEQ + 1, ISS + 1, 0x10, 64240, &[], b""),
        )
    }

    /// The data frame (PSH|ACK).
    fn data_frame(src_port: u16, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        v4_frame(
            6,
            LOCAL,
            REMOTE,
            &tcp_segment(src_port, 80, seq, ack, 0x18, 64240, &[], payload),
        )
    }

    /// A UDP frame carrying the payload (protocol 17).
    fn udp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        let udp_len = (8 + payload.len()) as u16;
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]); // checksum placeholder (the inbound posture does not verify)
        udp.extend_from_slice(payload);
        v4_frame(17, LOCAL, REMOTE, &udp)
    }

    // ===== Routing fixtures =====

    /// An empty chain (nothing matches → Direct).
    fn empty_chain() -> aeris_routing::RuleChain {
        aeris_routing::RuleChain::compile(&[], &BTreeMap::new(), &RuleProviderSet::new())
            .expect("empty chain compiles")
    }

    /// A chain matching the test remote with the plain proxy target.
    fn proxy_chain(target: &str) -> aeris_routing::RuleChain {
        aeris_routing::RuleChain::compile(
            &[ChainRule::new(
                format!("IP-CIDR,203.0.113.0/24,{target}"),
                RuleSource::Provider,
            )],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    /// The minimal wiring snapshot (no exception lists).
    fn minimal_wiring() -> TunWiring {
        TunWiring {
            inet4_address: aeris_tun::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(198, 18, 0, 1),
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

    // ===== Scripted dialer (Send: the threaded-entry test) =====

    /// The shared script state (sends log + scripted responses).
    #[derive(Default)]
    struct ScriptState {
        sends: Vec<Vec<u8>>,
        responses: VecDeque<Vec<u8>>,
    }

    /// The scripted proxy session (TCP + UDP products alike: both
    /// sides record the sends and serve the scripted responses).
    struct ScriptSession {
        state: Arc<Mutex<ScriptState>>,
    }

    impl ScriptSession {
        /// Pop one scripted response into `buf`; past the script
        /// nothing is pending (C.7d4b decision 3: `Ok(0)` is the
        /// pending-none signal on BOTH the TCP and the UDP side).
        fn pop_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let response = self
                .state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .responses
                .pop_front();
            match response {
                Some(response) => {
                    let n = response.len().min(buf.len());
                    buf[..n].copy_from_slice(&response[..n]);
                    Ok(n)
                }
                None => Ok(0),
            }
        }
    }

    impl crate::tun_pipeline::TcpProxySession for ScriptSession {
        fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            self.state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends
                .push(buf.to_vec());
            Ok(())
        }
        fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.pop_response(buf)
        }
    }

    impl crate::tun_pipeline::UdpProxySession for ScriptSession {
        fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            self.state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends
                .push(buf.to_vec());
            Ok(())
        }
        fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.pop_response(buf)
        }
    }

    // ===== 11-3a: the DIRECT leg doubles (the runtime tests inject
    // their own shape — the production one rides
    // `direct_leg::SystemDirectDialer`) =====

    impl crate::direct_leg::DirectTcpSession for ScriptSession {
        fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            self.state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends
                .push(buf.to_vec());
            Ok(())
        }
        fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.pop_response(buf)
        }
    }

    impl crate::direct_leg::DirectUdpSession for ScriptSession {
        fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            self.state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends
                .push(buf.to_vec());
            Ok(())
        }
        fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.pop_response(buf)
        }
    }

    /// The scripted DIRECT leg dialer: the same shared script state
    /// serves both legs (the products reuse [`ScriptSession`]).
    #[derive(Default)]
    struct ScriptDirectDialer {
        state: Arc<Mutex<ScriptState>>,
    }

    impl DirectDialer for ScriptDirectDialer {
        type Tcp = ScriptSession;
        type Udp = ScriptSession;

        fn connect_tcp(
            &mut self,
            _dst_ip: std::net::IpAddr,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            Ok(ScriptSession {
                state: Arc::clone(&self.state),
            })
        }

        fn connect_udp(
            &mut self,
            _dst_ip: std::net::IpAddr,
            _dst_port: u16,
        ) -> io::Result<Self::Udp> {
            Ok(ScriptSession {
                state: Arc::clone(&self.state),
            })
        }
    }

    /// The scripted dialer (both products share the session type).
    #[derive(Default)]
    struct ScriptDialer {
        state: Arc<Mutex<ScriptState>>,
        /// The injected dial failure (C.7d4c.3b health tests: every
        /// dial refuses — the error counters accumulate; the session
        /// cache never fills, so every frame retries the dial).
        fail_dials: bool,
    }

    impl ScriptDialer {
        fn with_responses(responses: Vec<Vec<u8>>) -> (Self, Arc<Mutex<ScriptState>>) {
            let state = Arc::new(Mutex::new(ScriptState {
                sends: Vec::new(),
                responses: responses.into(),
            }));
            (
                Self {
                    state: Arc::clone(&state),
                    fail_dials: false,
                },
                state,
            )
        }

        /// The failing dialer (empty script — every dial refuses).
        fn failing() -> Self {
            Self {
                state: Arc::new(Mutex::new(ScriptState::default())),
                fail_dials: true,
            }
        }
    }

    impl ProxyDialer for ScriptDialer {
        type Tcp = ScriptSession;
        type Udp = ScriptSession;

        fn dial_tcp(
            &mut self,
            _proxy: &str,
            _target: &crate::tun_pipeline::ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            if self.fail_dials {
                return Err(io::Error::other("the dial failed (injected)"));
            }
            Ok(ScriptSession {
                state: Arc::clone(&self.state),
            })
        }

        fn dial_udp(
            &mut self,
            _proxy: &str,
            _target: &crate::tun_pipeline::ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Udp> {
            if self.fail_dials {
                return Err(io::Error::other("the dial failed (injected)"));
            }
            Ok(ScriptSession {
                state: Arc::clone(&self.state),
            })
        }
    }

    // ===== Fixture bundles =====

    /// The runtime fixture: the forwarder over an ACTIVE fake device,
    /// the TCP terminator over the stepping clock, the UDP terminator
    /// over its OWN stepping grid (D-71 срез 2 — единый путь: the
    /// loop carries the terminator as a separate parameter; the two
    /// grids stay independent — both monotonic, the assertions ride
    /// the counters), the pipeline over the given chain.
    struct RtFixture {
        forwarder: Forwarder<FakeTunDevice>,
        terminator: TcpTerminator,
        udp: UdpTerminator,
    }

    impl RtFixture {
        fn new(clock_step_ns: u64, keepalive_off: bool) -> Self {
            let mut device = FakeTunDevice::new("aeris0", 1500);
            device.start_session().expect("the session starts");
            let mut profile = TcpTerminationProfile::default();
            if keepalive_off {
                profile.keepalive = None;
            }
            let terminator = TcpTerminator::new(
                FixedIss(ISS),
                profile,
                StepClock {
                    value: 0,
                    step: clock_step_ns,
                },
                FixedIss(FRAG_ID_SEED),
            );
            let udp = UdpTerminator::new(StepClock {
                value: 0,
                step: clock_step_ns,
            });
            Self {
                forwarder: Forwarder::new(device, ForwardPolicy::default(), minimal_wiring()),
                terminator,
                udp,
            }
        }

        fn device(&mut self) -> &mut FakeTunDevice {
            self.forwarder.device_mut()
        }
    }

    fn pipeline_with(
        chain: aeris_routing::RuleChain,
        dialer: ScriptDialer,
    ) -> Pipeline<ScriptDialer, ScriptDirectDialer> {
        Pipeline::new(
            chain,
            GroupSet::compile(&[GroupSpec::new(
                "unused-group",
                GroupKind::Select,
                vec!["member-a".to_owned()],
            )])
            .expect("groups compile"),
            dialer,
            ScriptDirectDialer::default(),
        )
    }

    // ===== The loop tests =====

    #[test]
    fn run_pumps_frames_and_stops_gracefully() {
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.device().push_rx_frame(syn_frame(4000));
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 3,
            pauses: 0,
            stop: stop.clone(),
        };
        let config = RuntimeConfig::default();
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        // Iteration 1 pumps the SYN; iterations 2-4 find the ring
        // empty (the third pause arms the stop; the top check exits).
        assert_eq!(stats.iterations, 4);
        assert_eq!(stats.frames_read, 1);
        assert!(stats.graceful);
        // The SYN-ACK rode the write-back (the owed frame flushed
        // through phase 4): one frame out, the TCP flags at the
        // fixed-header end carry SYN|ACK.
        let tx = fixture.device().tx_log();
        assert_eq!(tx.len(), 1, "tx: {tx:?}");
        assert!(tx[0].len() > 40);
        assert_eq!(tx[0][33] & 0x12, 0x12, "SYN|ACK flags");
        // The session opened in the terminator registry.
        assert_eq!(fixture.terminator.registry().len(), 1);
    }

    #[test]
    fn run_routes_tcp_payload_through_the_proxy_and_writes_back() {
        // The full TCP product through the loop: handshake frames +
        // one data frame ride the ring; the payload routes through
        // the proxy cache and the scripted response writes back.
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.device().push_rx_frame(syn_frame(4000));
        fixture.device().push_rx_frame(final_ack_frame(4000));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 1, ISS + 1, b"hello"));
        let (dialer, state) = ScriptDialer::with_responses(vec![b"world".to_vec()]);
        let mut pipeline = pipeline_with(proxy_chain("testproxy"), dialer);
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        // Three frames rode (SYN, final ACK, data); the empty-ring
        // pause armed the stop once, the top check exited.
        assert_eq!(stats.frames_read, 3);
        assert_eq!(stats.tcp_payloads_routed, 1);
        assert_eq!(stats.tcp_sessions_opened, 1);
        assert!(stats.graceful);
        // The payload reached the proxy session.
        assert_eq!(
            state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends,
            vec![b"hello".to_vec()]
        );
        // The wire carried the SYN-ACK and the response segment (the
        // response payload rides behind the fixed headers: v4 20 +
        // TCP 20).
        let tx = fixture.device().tx_log();
        assert!(tx.len() >= 2, "tx: {tx:?}");
        let last = tx.last().expect("last reply");
        assert!(last.len() > 40);
        assert_eq!(&last[40..45], b"world");
    }

    #[test]
    fn run_stop_before_first_iteration_drains_nothing() {
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.device().push_rx_frame(syn_frame(4000));
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        stop.stop();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        // The stop fired before any iteration: the frame never rode.
        assert_eq!(stats.iterations, 0);
        assert_eq!(stats.frames_read, 0);
        assert!(stats.graceful);
        assert!(fixture.device().tx_log().is_empty());
        // The shutdown discipline still ran: the transport closed and
        // the device closed.
        assert!(fixture.udp.transport().is_closed());
        assert!(!fixture.device().session_active());
        assert_eq!(pause.pauses, 0);
    }

    #[test]
    fn run_device_error_exits_to_the_shutdown_discipline() {
        // The device WITHOUT an active session: read_frame refuses
        // (SessionInactive) — the error-driven exit (graceful=false),
        // the shutdown discipline runs anyway.
        let device = FakeTunDevice::new("aeris0", 1500);
        // NO start_session: the session stays inactive.
        let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), minimal_wiring());
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            StepClock {
                value: 0,
                step: 1_000_000,
            },
            FixedIss(FRAG_ID_SEED),
        );
        let mut udp = UdpTerminator::new(StepClock {
            value: 0,
            step: 1_000_000,
        });
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut forwarder,
            &mut terminator,
            &mut udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        assert_eq!(stats.iterations, 1);
        assert!(!stats.graceful, "the error-driven exit");
        // The shutdown closed the transport and the device.
        assert!(udp.transport().is_closed());
        assert!(!forwarder.device().session_active());
    }

    #[test]
    fn run_shutdown_drains_udp_residual_with_write_back() {
        // A residual UDP datagram enqueued BEFORE the loop: the stop
        // fires immediately, the shutdown drain forwards it through
        // the scripted proxy path and writes the response back.
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.udp.transport_mut().enqueue(
            UdpDatagram {
                src: UdpAddr::V4(LOCAL),
                src_port: 4000,
                dst: UdpAddr::V4(REMOTE),
                dst_port: 53,
                payload: b"query".to_vec(),
            },
            0,
        );
        let (dialer, state) = ScriptDialer::with_responses(vec![b"resp".to_vec()]);
        let mut pipeline = pipeline_with(proxy_chain("testproxy"), dialer);
        let stop = StopHandle::new();
        stop.stop();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        // The shutdown drain routed the datagram and wrote the reply.
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.udp_sessions_opened, 1);
        assert!(stats.graceful);
        assert_eq!(fixture.device().tx_log().len(), 1, "the reply frame rode");
        // The proxy path carried the residual payload.
        assert_eq!(
            state
                .lock()
                .expect("the mutex is uncontended in the synchronous loop")
                .sends,
            vec![b"query".to_vec()]
        );
        // The idle counters stayed zero (no tick ran).
        assert_eq!(stats.idle_closed_udp, 0);
        assert_eq!(stats.idle_removed_udp, 0);
    }

    #[test]
    fn run_tick_grid_reclaims_idle_tcp_session() {
        // Keepalive OFF: the session silent past the tiny horizon is
        // reclaimed on the tick grid (the documented Aeris extension).
        let mut fixture = RtFixture::new(1_000_000, true);
        // Feed the handshake directly (the activity stamp rides the
        // terminator clock — the single clock discipline).
        FrameDispatch::on_tcp(&mut fixture.terminator, &syn_frame(4000));
        assert_eq!(fixture.terminator.registry().len(), 1);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 3,
            pauses: 0,
            stop: stop.clone(),
        };
        let config = RuntimeConfig {
            tick_interval_ms: 1,
            tcp_idle_horizon_ns: 10,
            ..RuntimeConfig::default()
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        // The tick fired (the clock steps 1ms per call; the interval
        // is 1ms): the idle sweep reclaimed the session ONCE (the
        // later ticks find nothing).
        assert_eq!(stats.idle_swept_tcp, 1);
        assert_eq!(fixture.terminator.registry().len(), 0);
        assert!(stats.graceful);
    }

    #[test]
    fn run_tick_grid_reclaims_idle_udp_flows() {
        // A UDP frame rides the ring: iteration 1 enqueues + drains
        // it (Direct drop); the ticks then close the idle flow and
        // remove it once drained.
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture
            .device()
            .push_rx_frame(udp_frame(4000, 53, b"query"));
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 3,
            pauses: 0,
            stop: stop.clone(),
        };
        let config = RuntimeConfig {
            tick_interval_ms: 1,
            udp_idle_horizon_ns: 10,
            ..RuntimeConfig::default()
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert_eq!(stats.udp_datagrams_routed, 1);
        assert_eq!(stats.idle_closed_udp, 1);
        assert_eq!(stats.idle_removed_udp, 1);
        assert_eq!(fixture.udp.transport().flow_count(), 0);
        assert!(stats.graceful);
    }

    /// AUD-T1-03 — горизонт ИЗ СХЕМЫ: сырые секунды → нс; дефолтная
    /// дисциплина как у NAT-горизонта (`Some(0)`/отсутствие/
    /// переполнение → 5 минут). Сторона консумпции доказана
    /// `run_tick_grid_reclaims_idle_udp_flows` выше (луп потребляет
    /// `config.udp_idle_horizon_ns`); сторона проводки — прод-
    /// конструкция в `tun_direction` (композиция → шов).
    #[test]
    fn the_schema_udp_timeout_sets_the_flow_horizon() {
        assert_eq!(udp_idle_horizon_from_seconds(Some(60)), 60 * 1_000_000_000);
        assert_eq!(udp_idle_horizon_from_seconds(Some(1)), 1_000_000_000);
        assert_eq!(
            udp_idle_horizon_from_seconds(Some(0)),
            UDP_FLOW_IDLE_HORIZON_NS
        );
        assert_eq!(
            udp_idle_horizon_from_seconds(None),
            UDP_FLOW_IDLE_HORIZON_NS
        );
        // Переполнение (секунды × 1e9 вне u64) — насыщение, а не
        // паника/заворот.
        assert_eq!(udp_idle_horizon_from_seconds(Some(i64::MAX)), u64::MAX);
    }

    #[test]
    fn run_pause_gates_the_empty_ring_iterations() {
        // The empty ring: every iteration pauses; the gate stops at
        // the limit (the iteration count stays deterministic).
        let mut fixture = RtFixture::new(1_000_000, false);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 2,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        // Iterations 1-2 find the ring empty (pauses 1-2; the second
        // arms the stop); iteration 3 never runs.
        assert_eq!(pause.pauses, 2);
        assert_eq!(stats.iterations, 2);
        assert_eq!(stats.frames_read, 0);
        assert!(stats.graceful);
    }

    // ===== The health/watchdog phase (C.7d4c.3b) =====

    /// The health threshold fires: the failing dialer accumulates the
    /// TCP dial errors (a failed dial caches nothing — every data
    /// frame retries), the tick grid sees the cumulative count reach
    /// the threshold, the graceful stop rides the shared handle and
    /// the typed diagnostic records the trigger snapshot. The tick
    /// interval shrinks to the clock step (the tick fires every
    /// iteration — the deterministic fixture shape).
    #[test]
    fn health_threshold_stops_gracefully() {
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.device().push_rx_frame(syn_frame(4000));
        fixture.device().push_rx_frame(final_ack_frame(4000));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 1, ISS + 1, b"one"));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 2, ISS + 1, b"two"));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 3, ISS + 1, b"three"));
        let mut pipeline = pipeline_with(proxy_chain("testproxy"), ScriptDialer::failing());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 20,
            pauses: 0,
            stop: stop.clone(),
        };
        let config = RuntimeConfig {
            tick_interval_ms: 1,
            health: Some(HealthConfig { error_threshold: 2 }),
            ..RuntimeConfig::default()
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        // The handshake frames ride first, then the data frames dial
        // (every dial fails — the cache never fills). The second dial
        // error reaches the threshold; the top check exits the NEXT
        // iteration (the shutdown discipline ran either way).
        assert!(stats.graceful, "the health stop is graceful");
        assert_eq!(
            stats.health_stop,
            Some(HealthStopDiagnostic {
                errors: 2,
                threshold: 2,
            }),
            "the typed trigger snapshot"
        );
        assert_eq!(stats.tcp_dial_errors, 2);
        // The gate never armed (the health fired first): the bound
        // keeps the assertion robust to the pump granularity.
        assert!(stats.iterations <= 6, "iterations: {}", stats.iterations);
    }

    /// The health OFF contract: the default config keeps the loop
    /// free of self-stopping — the failing dialer accumulates the
    /// errors (past any sane threshold), yet the exit rides the pause
    /// gate and the diagnostic stays None (the d4a contract intact).
    #[test]
    fn health_off_keeps_the_d4a_contract() {
        let mut fixture = RtFixture::new(1_000_000, false);
        fixture.device().push_rx_frame(syn_frame(4000));
        fixture.device().push_rx_frame(final_ack_frame(4000));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 1, ISS + 1, b"one"));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 2, ISS + 1, b"two"));
        fixture
            .device()
            .push_rx_frame(data_frame(4000, PEER_SEQ + 3, ISS + 1, b"three"));
        let mut pipeline = pipeline_with(proxy_chain("testproxy"), ScriptDialer::failing());
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 3,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &RuntimeConfig::default(),
            &stop,
            None,
            None,
        );
        // The errors accumulated (three data frames, three dial
        // failures) — yet the health diagnostic never fired: the
        // exit rode the pause gate (the default config).
        assert_eq!(stats.tcp_dial_errors, 3);
        assert_eq!(stats.health_stop, None, "the health phase stays off");
        assert!(stats.graceful);
    }

    /// The watchdog shape: the detached thread requests the stop
    /// through the shared handle after the wall duration (the
    /// `--duration` precedent). The join makes the assertion
    /// deterministic (no timing race).
    #[test]
    fn watchdog_requests_the_stop_after_the_duration() {
        let stop = StopHandle::new();
        let handle = spawn_watchdog(&stop, Duration::from_millis(20));
        handle
            .join()
            .expect("the watchdog thread completes (fail-visible spawn)");
        assert!(
            stop.is_stopped(),
            "the watchdog fired through the shared handle"
        );
        // The stop grammar stays idempotent (a second request clean).
        stop.stop();
        assert!(stop.is_stopped());
    }

    // ===== The live seams consumption (12-12-i) =====

    /// 12-12-i: живой луп потребляет швы НА TICK-ГРИДЕ — снимок
    /// провайдера (коалесцирующий свап) + DpiPlane-ресинк. Тик-период
    /// 0 (легальная вырожденная форма) делает тик каждого прохода
    /// детерминированным; остановка — через pause-gate (пустое кольцо).
    #[test]
    fn run_tick_grid_consumes_the_live_seams() {
        use crate::provider_runtime::BoundRouting;
        use crate::tun_pipeline::{DpiPlane, route_target};
        use aeris_routing::{MemberHealthTable, Metadata, Network};
        use std::sync::Arc;

        let mut fixture = RtFixture::new(1_000_000, false);
        let (tx, rx) = std::sync::mpsc::channel();
        let cell = Arc::new(Mutex::new(Some(DpiPlane::Active)));
        // Снимок отправлен ДО лупа: первый (и каждый) тик дренирует.
        tx.send(Arc::new(BoundRouting::from_compiled(
            proxy_chain("REJECT"),
            GroupSet::default(),
        )))
        .expect("the snapshot sends");
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default())
            .with_runtime_seams(Some(rx), Some(Arc::clone(&cell)));
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert!(stats.graceful);
        // Снимок применён (накопитель 12-12-i) — маршрутизация
        // переключена: REMOTE (203.0.113.0/24) теперь REJECT.
        assert_eq!(pipeline.stats().seam_swaps, 1);
        let chain = pipeline.chain().clone();
        let mut md = Metadata::new()
            .with_network(Network::Udp)
            .with_dst_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(REMOTE)))
            .with_dst_port(53);
        assert_eq!(
            route_target(
                &chain,
                pipeline.groups_mut(),
                &MemberHealthTable::new(),
                0,
                &mut md,
            ),
            crate::tun_pipeline::RouteOutcome::Reject
        );
        // Плоскость применена (ресинк — событие коалесинг-ячейки).
        assert_eq!(pipeline.stats().seam_plane_swaps, 1);
        assert_eq!(pipeline.dpi_plane(), DpiPlane::Active);
        // Ячейка опорознена потребителем (жест коалесинга).
        assert_eq!(*cell.lock().expect("the cell"), None);
    }

    /// 12-12-i: БЕЗ установленных швов тик-грид — инертный NO-OP
    /// (счётчики швов нулевые; поведение d4a не изменилось).
    #[test]
    fn run_tick_grid_without_seams_is_inert() {
        let mut fixture = RtFixture::new(1_000_000, false);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            None,
        );
        assert!(stats.graceful);
        assert_eq!(pipeline.stats().seam_swaps, 0);
        assert_eq!(pipeline.stats().seam_plane_swaps, 0);
    }

    // ===== AUD-T5-04: the DPI watchdog phase on the tick grid =====

    /// AUD-T5-04: тик-наблюдатель честного статуса DPI — `run`
    /// вызывает фазу на КАЖДОМ тике грида (аддитивный шов — тот же
    /// прецедент recovery/health: фазы/грид/дисциплина остановки
    /// д4a целы); `None` — инертный NO-OP (существующие вызовы не
    /// изменились — фикстуры выше с парой `None`).
    #[test]
    fn run_tick_grid_drives_the_dpi_watchdog() {
        /// Фаза-счётчик наблюдения.
        struct CountingPhase(u32);

        impl crate::dpi_runtime::DpiTickPhase for CountingPhase {
            fn on_tick(&mut self) {
                self.0 += 1;
            }
        }

        let mut fixture = RtFixture::new(1_000_000, false);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        // Тик-период 0 — тик каждого прохода детерминирован
        // (прецедент 12-12-i фикстур).
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let mut phase = CountingPhase(0);
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            None,
            Some(&mut phase),
        );
        assert!(stats.graceful);
        // Фаза вызвана (тик грида дошёл до фазы; pause-gate
        // остановил луп — вызов ровно на тиках проходов).
        assert!(phase.0 > 0, "the watchdog phase ran");
    }

    // ===== 12-15: the recovery phase on the tick grid =====

    /// The one-shot fake source (очередь событий — прецедент
    /// recovery_runtime тестов; событие синтетическое — реальные
    /// OS-события в тестах не генерируются, граница 12-8a/12-8b).
    struct OneShotRecoverySource {
        queue: std::collections::VecDeque<crate::network_recovery::NetworkEvent>,
    }

    impl crate::network_recovery::NetworkEventSource for OneShotRecoverySource {
        fn poll_events(&mut self, sink: &mut dyn FnMut(crate::network_recovery::NetworkEvent)) {
            while let Some(event) = self.queue.pop_front() {
                sink(event);
            }
        }
    }

    /// The recorder runner (лог шагов через общий Rc — раннер уезжает
    /// в бокс рантайма, лог остаётся наблюдаемым).
    struct RecordingRecoveryRunner {
        log: Rc<RefCell<Vec<crate::network_recovery::RecoveryStep>>>,
    }

    impl crate::recovery_runtime::RecoveryStepRunner for RecordingRecoveryRunner {
        fn run_step(&mut self, step: crate::network_recovery::RecoveryStep) -> Result<(), String> {
            self.log.borrow_mut().push(step);
            Ok(())
        }
    }

    /// 12-15: фаза восстановления на тик-гриде — событие
    /// композит и исполняет план (аддитивный шов: d4a-контракт цел —
    /// фазы/грид/дисциплина остановки те же).
    #[test]
    fn run_tick_grid_drives_the_recovery_phase() {
        let log: Rc<RefCell<Vec<crate::network_recovery::RecoveryStep>>> =
            Rc::new(RefCell::new(Vec::new()));
        let mut recovery = crate::recovery_runtime::RecoveryRuntime::new(
            vec![Box::new(OneShotRecoverySource {
                queue: std::collections::VecDeque::from([
                    crate::network_recovery::NetworkEvent::InterfaceChange,
                ]),
            })],
            Box::new(RecordingRecoveryRunner {
                log: Rc::clone(&log),
            }),
            "AerisRtGate".to_owned(),
            aeris_tun::KillSwitchMode::Off,
            Box::new(|_| {}),
        );
        let mut fixture = RtFixture::new(1_000_000, false);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            Some(&mut recovery),
            None,
        );
        assert!(stats.graceful);
        // План исполнен на гриде (Off-форма — три шага, без KS-фазы).
        assert_eq!(log.borrow().len(), 3);
        assert_eq!(recovery.counters().plans_ok, 1);
        assert_eq!(recovery.counters().kill_switch_deferred, 0);
    }

    /// 12-15: рантайм БЕЗ событий на гриде — инертен (планов НЕТ —
    /// фаза не выдумывает работу; прецедент безшвового NO-OP).
    #[test]
    fn run_tick_grid_with_a_quiet_recovery_runtime_is_inert() {
        let log: Rc<RefCell<Vec<crate::network_recovery::RecoveryStep>>> =
            Rc::new(RefCell::new(Vec::new()));
        let mut recovery = crate::recovery_runtime::RecoveryRuntime::new(
            vec![],
            Box::new(RecordingRecoveryRunner {
                log: Rc::clone(&log),
            }),
            "AerisRtGate".to_owned(),
            aeris_tun::KillSwitchMode::Off,
            Box::new(|_| {}),
        );
        let mut fixture = RtFixture::new(1_000_000, false);
        let mut pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let config = RuntimeConfig {
            tick_interval_ms: 0,
            ..RuntimeConfig::default()
        };
        let stop = StopHandle::new();
        let mut pause = PauseGate {
            limit: 1,
            pauses: 0,
            stop: stop.clone(),
        };
        let stats = run(
            &mut fixture.forwarder,
            &mut fixture.terminator,
            &mut fixture.udp,
            &mut pipeline,
            &mut pause,
            &config,
            &stop,
            Some(&mut recovery),
            None,
        );
        assert!(stats.graceful);
        assert!(log.borrow().is_empty());
        assert_eq!(
            recovery.counters(),
            crate::recovery_runtime::RecoveryCounters::default()
        );
    }

    // ===== The composition surfaces =====

    #[test]
    fn start_runs_the_loop_on_a_dedicated_thread() {
        // The error-driven exit keeps the thread test deterministic:
        // the device WITHOUT an active session refuses the first
        // read; the loop exits to the shutdown discipline.
        let device = FakeTunDevice::new("aeris0", 1500);
        // NO start_session.
        let forwarder = Forwarder::new(device, ForwardPolicy::default(), minimal_wiring());
        let terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            SystemClock::new(),
            FixedIss(FRAG_ID_SEED),
        );
        let pipeline = pipeline_with(empty_chain(), ScriptDialer::default());
        let udp = UdpTerminator::new(SystemClock::new());
        let (handle, stop) = start(
            forwarder,
            terminator,
            udp,
            pipeline,
            RuntimeConfig::default(),
        );
        // The stop handle stays usable after the join (the clone
        // shares the state — no assertion needed beyond the shape).
        assert!(!stop.is_stopped());
        let stats = handle.join().expect("the runtime thread joins");
        assert_eq!(stats.iterations, 1);
        assert!(!stats.graceful, "the error-driven exit");
        stop.stop();
        assert!(stop.is_stopped());
    }

    #[test]
    fn system_clock_is_monotonic() {
        let mut clock = SystemClock::new();
        let first = clock.now_ns();
        let second = clock.now_ns();
        assert!(second >= first, "the monotonic base never rewinds");
    }

    #[test]
    fn default_impls_produce_usable_surfaces() {
        // The derived convenience defaults build the same usable
        // surfaces as the explicit constructors (the composition may
        // inject either shape).
        let stop = StopHandle::default();
        assert!(!stop.is_stopped());
        let mut clock = SystemClock::default();
        let first = clock.now_ns();
        assert!(clock.now_ns() >= first);
    }

    #[test]
    fn system_pause_respects_the_injected_budget() {
        // Zero budget: the degenerate config returns without a sleep.
        let mut pause = SystemPause::new(0);
        pause.pause();
        // Positive budget: the sleep fires (the platform guarantee is
        // a LOWER bound — one millisecond measured, never less).
        let start = std::time::Instant::now();
        let mut pause = SystemPause::new(1);
        pause.pause();
        assert!(start.elapsed() >= std::time::Duration::from_millis(1));
    }

    #[test]
    fn stop_handle_clones_share_the_state() {
        let handle = StopHandle::new();
        assert!(!handle.is_stopped());
        let clone = handle.clone();
        handle.stop();
        assert!(clone.is_stopped());
        assert!(handle.is_stopped());
    }

    #[test]
    fn runtime_config_defaults_pin_the_reference_horizons() {
        let config = RuntimeConfig::default();
        assert_eq!(config.tick_interval_ms, 100);
        assert_eq!(config.idle_sleep_ms, 1);
        // The parity defaults (journal FACT D4-5).
        assert_eq!(config.tcp_idle_horizon_ns, TCP_SESSION_IDLE_HORIZON_NS);
        assert_eq!(config.udp_idle_horizon_ns, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(TCP_SESSION_IDLE_HORIZON_NS, 5 * 60 * 1_000_000_000);
        assert_eq!(UDP_FLOW_IDLE_HORIZON_NS, 5 * 60 * 1_000_000_000);
    }

    #[cfg(windows)]
    #[test]
    fn occupied_adapter_names_enumerate_the_host() {
        // Live enumeration (readable without admin rights — the d4a
        // live gate): every name rides the boundary shape rule (the
        // friendly name or the device-name fallback — never empty
        // for a real adapter).
        let names = occupied_adapter_names().expect("the enumeration succeeds");
        for name in &names {
            assert!(!name.is_empty(), "adapter without a name");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn occupied_adapter_names_refuse_fail_closed() {
        // The non-Windows stub refuses (Aeris ships Windows only).
        assert!(occupied_adapter_names().is_err());
    }
}
