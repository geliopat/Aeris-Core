//! Supervisor run loop: lifecycle around the `aeris-core.exe` child
//! process (SYS-01). The loop is generic over an injectable launcher so it
//! is unit-testable WITHOUT spawning real processes; the Windows/SCM glue
//! (`scm.rs`, `main.rs`) wires the real launcher and the stop signal.
//!
//! Threading discipline: the loop is single-threaded — the child is waited
//! with a bounded poll (`CoreProcess::wait_timeout`), so the stop flag is
//! checked between polls and `kill` never races a blocking `wait` (no
//! shared `&mut Child`, no `unsafe`).

use crate::policy::{self, PolicyState, RestartPolicy, SupervisorAction};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// One running core child process (the surface the loop needs).
pub trait CoreProcess {
    /// Waits up to `timeout` for the child to exit. `Ok(true)` = exited;
    /// `Ok(false)` = still running (the loop polls `stop` between calls).
    fn wait_timeout(&mut self, timeout: Duration) -> io::Result<bool>;
    /// Best-effort termination of a stuck child.
    fn kill(&mut self) -> io::Result<()>;
}

/// Spawns the core child process. Injectable for tests.
pub trait CoreLauncher {
    fn launch(&mut self) -> io::Result<Box<dyn CoreProcess>>;
}

/// Real launcher: `aeris-core.exe` next to the service binary (service and
/// core are different processes — D-62).
#[cfg(windows)]
pub struct RealLauncher {
    exe: std::path::PathBuf,
    args: Vec<std::ffi::OsString>,
}

#[cfg(windows)]
impl RealLauncher {
    /// Default child path: `aeris-core.exe` beside the current executable.
    pub fn beside_self() -> io::Result<Self> {
        let exe = std::env::current_exe().and_then(|p| {
            p.parent()
                .map(|dir| dir.join("aeris-core.exe"))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "executable has no parent directory",
                    )
                })
        })?;
        Ok(Self {
            exe,
            args: Vec::new(),
        })
    }

    /// Extra arguments for the core child (service mode lands in 12-3b).
    #[must_use]
    pub fn with_args(mut self, args: Vec<std::ffi::OsString>) -> Self {
        self.args = args;
        self
    }
}

#[cfg(windows)]
impl CoreLauncher for RealLauncher {
    fn launch(&mut self) -> io::Result<Box<dyn CoreProcess>> {
        let mut cmd = std::process::Command::new(&self.exe);
        cmd.args(&self.args);
        let child = cmd.spawn()?;
        Ok(Box::new(RealChild(child)))
    }
}

/// Poll cadence inside [`RealChild::wait_timeout`].
#[cfg(windows)]
const REAL_CHILD_POLL: Duration = Duration::from_millis(50);

#[cfg(windows)]
struct RealChild(std::process::Child);

#[cfg(windows)]
impl CoreProcess for RealChild {
    fn wait_timeout(&mut self, timeout: Duration) -> io::Result<bool> {
        // `std::process::Child` exposes no exit-wait handle; a bounded
        // `try_wait` poll is the portable skeleton shape (one cheap syscall
        // per 50 ms — negligible for a supervision loop). A handle-based
        // `WaitForSingleObject` variant belongs to the 12-3c hardening pass
        // if profiling ever asks for it.
        let start = Instant::now();
        loop {
            if self.0.try_wait()?.is_some() {
                return Ok(true);
            }
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            std::thread::sleep(REAL_CHILD_POLL);
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        self.0.kill()
    }
}

/// Poll interval for the stop flag while the child is alive (the SCM
/// control handler only sets the flag; the loop terminates the child).
const STOP_POLL: Duration = Duration::from_millis(250);

/// How the run loop ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorOutcome {
    /// Graceful stop (SCM STOP/PRESHUTDOWN or foreground signal).
    Stopped,
    /// Restart budget exhausted (ARCHITECTURE §8 safe mode); `reason`
    /// must be logged by the caller.
    SafeMode { reason: String },
}

/// Observability + fatal-signal hooks. The skeleton logs to stderr in
/// foreground mode; the SCM path wires the Event Log channel (slice
/// 12-3c-i) and the endpoint-B version-incompatibility signal.
pub trait SupervisorHooks {
    fn on_action(&mut self, action: &SupervisorAction);
    fn on_safe_mode(&mut self, reason: &str);
    /// One child-process exit was observed (the measured uptime; zero
    /// for wait errors and launcher failures — the state machine pins
    /// those as zero-uptime crashes). Default: no-op.
    fn on_core_exited(&mut self, _uptime: Duration) {}
    /// A fatal condition the restart loop CANNOT fix (slice 12-3c-i,
    /// IPC-CONTRACT §7: endpoint-B version incompatibility is
    /// deterministic — relaunching cannot heal it, so the safe cycle
    /// halts immediately instead of spending the restart budget).
    /// When `Some`, the loop enters safe mode with the carried reason.
    /// Default: no fatal condition.
    fn fatal_reason(&mut self) -> Option<String> {
        None
    }
}

/// No-op hooks for tests.
#[derive(Debug, Default)]
pub struct NullHooks;

impl SupervisorHooks for NullHooks {
    fn on_action(&mut self, _action: &SupervisorAction) {}
    fn on_safe_mode(&mut self, _reason: &str) {}
}

/// The supervision run loop.
///
/// `stop` is set by the SCM control handler (or a foreground signal); the
/// loop polls it every [`STOP_POLL`] while the child is alive and between
/// backoff slices.
pub fn run<L: CoreLauncher>(
    launcher: &mut L,
    policy: &RestartPolicy,
    stop: &AtomicBool,
    hooks: &mut dyn SupervisorHooks,
) -> SupervisorOutcome {
    let mut state = PolicyState::default();
    loop {
        if stop.load(Ordering::Relaxed) {
            hooks.on_action(&policy::on_stop_requested());
            return SupervisorOutcome::Stopped;
        }
        // Fatal check between child lifetimes (slice 12-3c-i): no child
        // is live here, so a fatal condition halts WITHOUT a kill.
        if let Some(reason) = hooks.fatal_reason() {
            hooks.on_safe_mode(&reason);
            return SupervisorOutcome::SafeMode { reason };
        }
        match launcher.launch() {
            Ok(mut child) => {
                hooks.on_action(&SupervisorAction::StartCore);
                let start = Instant::now();
                let outcome = wait_child(child.as_mut(), stop, start, hooks);
                match outcome {
                    ChildOutcome::Exited(uptime) => {
                        hooks.on_core_exited(uptime);
                        match follow_exit(&mut state, policy, uptime, stop, hooks) {
                            Follow::Continue => {}
                            Follow::SafeMode(reason) => {
                                return SupervisorOutcome::SafeMode { reason };
                            }
                            Follow::Stopped => {
                                hooks.on_action(&policy::on_stop_requested());
                                return SupervisorOutcome::Stopped;
                            }
                        }
                    }
                    ChildOutcome::WaitError => {
                        // A failed wait is treated as an unexpected exit
                        // with zero uptime (the state machine pins this).
                        hooks.on_core_exited(Duration::ZERO);
                        match follow_exit(&mut state, policy, Duration::ZERO, stop, hooks) {
                            Follow::Continue => {}
                            Follow::SafeMode(reason) => {
                                return SupervisorOutcome::SafeMode { reason };
                            }
                            Follow::Stopped => {
                                hooks.on_action(&policy::on_stop_requested());
                                return SupervisorOutcome::Stopped;
                            }
                        }
                    }
                    ChildOutcome::StopRequested => {
                        let _ = child.kill();
                        hooks.on_action(&policy::on_stop_requested());
                        return SupervisorOutcome::Stopped;
                    }
                    ChildOutcome::Fatal(reason) => {
                        // Fatal while the child was live: the kill is
                        // defensive (the mismatched worker exits by
                        // itself — §7 rejection ends its session).
                        let _ = child.kill();
                        hooks.on_safe_mode(&reason);
                        return SupervisorOutcome::SafeMode { reason };
                    }
                }
            }
            Err(_) => {
                // Launcher failure counts like a zero-uptime crash.
                hooks.on_action(&SupervisorAction::None);
                hooks.on_core_exited(Duration::ZERO);
                match follow_exit(&mut state, policy, Duration::ZERO, stop, hooks) {
                    Follow::Continue => {}
                    Follow::SafeMode(reason) => {
                        return SupervisorOutcome::SafeMode { reason };
                    }
                    Follow::Stopped => {
                        hooks.on_action(&policy::on_stop_requested());
                        return SupervisorOutcome::Stopped;
                    }
                }
            }
        }
    }
}

enum ChildOutcome {
    Exited(Duration),
    WaitError,
    StopRequested,
    /// [`SupervisorHooks::fatal_reason`] reported a condition during
    /// the child's lifetime (slice 12-3c-i).
    Fatal(String),
}

/// Waits for the child exit while polling `stop` and the fatal signal.
fn wait_child(
    child: &mut dyn CoreProcess,
    stop: &AtomicBool,
    start: Instant,
    hooks: &mut dyn SupervisorHooks,
) -> ChildOutcome {
    loop {
        match child.wait_timeout(STOP_POLL) {
            Ok(true) => return ChildOutcome::Exited(start.elapsed()),
            Ok(false) => {
                if stop.load(Ordering::Relaxed) {
                    return ChildOutcome::StopRequested;
                }
                if let Some(reason) = hooks.fatal_reason() {
                    return ChildOutcome::Fatal(reason);
                }
            }
            Err(_) => return ChildOutcome::WaitError,
        }
    }
}

/// Result of applying [`policy::on_core_exited`] and acting on it.
enum Follow {
    /// Backoff elapsed (or nothing pending) — launch the core again.
    Continue,
    /// Restart budget exhausted — the loop ends with this reason.
    SafeMode(String),
    /// Stop requested during the backoff window — the loop ends.
    Stopped,
}

/// Applies [`policy::on_core_exited`] for an exited/failed child and acts
/// on the result.
fn follow_exit(
    state: &mut PolicyState,
    policy: &RestartPolicy,
    uptime: Duration,
    stop: &AtomicBool,
    hooks: &mut dyn SupervisorHooks,
) -> Follow {
    match policy::on_core_exited(state, policy, uptime) {
        SupervisorAction::EnterSafeMode { reason } => {
            hooks.on_safe_mode(&reason);
            Follow::SafeMode(reason)
        }
        SupervisorAction::WaitBackoff { delay, .. } => {
            match sleep_interruptible(delay, stop, hooks) {
                BackoffOutcome::Elapsed => Follow::Continue,
                BackoffOutcome::Stopped => Follow::Stopped,
                BackoffOutcome::Fatal(reason) => {
                    hooks.on_safe_mode(&reason);
                    Follow::SafeMode(reason)
                }
            }
        }
        // Safe mode is terminal in the state machine; reaching here means
        // the caller must not relaunch.
        _ => Follow::Stopped,
    }
}

/// How an interruptible backoff window ended.
enum BackoffOutcome {
    /// The full delay elapsed — relaunch the core.
    Elapsed,
    /// `stop` was set during the window — the loop ends gracefully.
    Stopped,
    /// A fatal condition landed during the window (slice 12-3c-i) —
    /// the safe cycle halts WITHOUT relaunching (a deterministic
    /// incompatibility cannot be healed by a restart).
    Fatal(String),
}

/// Sleeps in [`STOP_POLL`] slices until `delay` elapsed or `stop`/the
/// fatal signal set.
fn sleep_interruptible(
    delay: Duration,
    stop: &AtomicBool,
    hooks: &mut dyn SupervisorHooks,
) -> BackoffOutcome {
    let mut remaining = delay;
    while !remaining.is_zero() {
        if stop.load(Ordering::Relaxed) {
            return BackoffOutcome::Stopped;
        }
        if let Some(reason) = hooks.fatal_reason() {
            return BackoffOutcome::Fatal(reason);
        }
        let slice = STOP_POLL.min(remaining);
        std::thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
    }
    if stop.load(Ordering::Relaxed) {
        BackoffOutcome::Stopped
    } else {
        BackoffOutcome::Elapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    /// Mock child: reports exited after `exits_after` polls.
    struct MockChild {
        polls: u32,
        exits_after: u32,
    }

    impl CoreProcess for MockChild {
        fn wait_timeout(&mut self, timeout: Duration) -> io::Result<bool> {
            std::thread::sleep(timeout.min(Duration::from_millis(10)));
            self.polls += 1;
            Ok(self.polls >= self.exits_after)
        }
        fn kill(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct MockLauncher {
        exits_after: u32,
        launches: Arc<AtomicUsize>,
        fail_first: bool,
    }

    impl CoreLauncher for MockLauncher {
        fn launch(&mut self) -> io::Result<Box<dyn CoreProcess>> {
            let n = self.launches.fetch_add(1, Ordering::Relaxed);
            if self.fail_first && n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "mock: core missing",
                ));
            }
            Ok(Box::new(MockChild {
                polls: 0,
                exits_after: self.exits_after,
            }))
        }
    }

    fn fast_policy() -> RestartPolicy {
        RestartPolicy {
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(40),
            max_restarts: 3,
            healthy_uptime: Duration::from_secs(3600), // everything is a "failure"
        }
    }

    #[test]
    fn loop_restarts_then_enters_safe_mode() {
        let mut launcher = MockLauncher {
            exits_after: 1,
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = run(&mut launcher, &fast_policy(), &stop, &mut NullHooks);
        match outcome {
            SupervisorOutcome::SafeMode { reason } => {
                assert!(reason.contains("4 consecutive"), "{reason}");
            }
            other => panic!("expected safe mode, got {other:?}"),
        }
        // initial launch + 3 restarts, then safe mode halted the 4th.
        assert_eq!(launcher.launches.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn launcher_failure_counts_toward_the_budget() {
        let mut launcher = MockLauncher {
            exits_after: 1,
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: true,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = run(&mut launcher, &fast_policy(), &stop, &mut NullHooks);
        assert!(matches!(outcome, SupervisorOutcome::SafeMode { .. }));
        // First launch failed (counted), then 3 restarts, then safe mode.
        assert_eq!(launcher.launches.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn stop_flag_terminates_the_loop() {
        let mut launcher = MockLauncher {
            exits_after: u32::MAX, // child never exits on its own
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            stop_clone.store(true, Ordering::Relaxed);
        });
        let outcome = run(&mut launcher, &fast_policy(), &stop, &mut NullHooks);
        killer.join().expect("killer thread");
        assert_eq!(outcome, SupervisorOutcome::Stopped);
    }

    #[test]
    fn stop_before_first_launch_is_immediate() {
        let mut launcher = MockLauncher {
            exits_after: 1,
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        stop.store(true, Ordering::Relaxed);
        let outcome = run(&mut launcher, &fast_policy(), &stop, &mut NullHooks);
        assert_eq!(outcome, SupervisorOutcome::Stopped);
        assert_eq!(launcher.launches.load(Ordering::Relaxed), 0);
    }

    /// Hooks whose fatal check trips once `trips_after` polls happened
    /// (deterministic — counter-based, no wall-clock races).
    struct FatalHooks {
        trips_after: u32,
        calls: u32,
        reason: String,
    }

    impl FatalHooks {
        fn new(trips_after: u32) -> Self {
            Self {
                trips_after,
                calls: 0,
                reason: "mock fatal".to_owned(),
            }
        }
    }

    impl SupervisorHooks for FatalHooks {
        fn on_action(&mut self, _action: &SupervisorAction) {}
        fn on_safe_mode(&mut self, _reason: &str) {}
        fn fatal_reason(&mut self) -> Option<String> {
            self.calls += 1;
            if self.calls >= self.trips_after {
                Some(self.reason.clone())
            } else {
                None
            }
        }
    }

    #[test]
    fn fatal_while_child_alive_halts_with_the_carried_reason() {
        // Slice 12-3c-i (§7 wiring): a deterministic incompatibility
        // halts the safe cycle WITHOUT spending the restart budget —
        // the reason is the hook's, not the budget text.
        let mut launcher = MockLauncher {
            exits_after: u32::MAX, // the child never exits on its own
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        // Call 1: the top-of-iteration check (before the launch);
        // calls 2-3: the wait_child polls → trips inside the poll.
        let mut hooks = FatalHooks::new(3);
        let outcome = run(&mut launcher, &fast_policy(), &stop, &mut hooks);
        match outcome {
            SupervisorOutcome::SafeMode { reason } => {
                assert_eq!(reason, "mock fatal", "{reason}");
            }
            other => panic!("expected the fatal safe mode, got {other:?}"),
        }
        // One launch only — the budget was NOT spent.
        assert_eq!(launcher.launches.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn fatal_during_backoff_halts_without_relaunching() {
        // The child exits immediately; the backoff window is long
        // enough that a NON-fatal run would observably relaunch and
        // burn the budget (a different reason text) — the fatal hook
        // trips inside the backoff polls instead.
        let mut launcher = MockLauncher {
            exits_after: 1,
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: false,
        };
        let policy = RestartPolicy {
            initial_delay: Duration::from_millis(400),
            ..fast_policy()
        };
        let stop = Arc::new(AtomicBool::new(false));
        // Call 1: top of the iteration; call 2: the first backoff poll.
        let mut hooks = FatalHooks::new(2);
        let outcome = run(&mut launcher, &policy, &stop, &mut hooks);
        match outcome {
            SupervisorOutcome::SafeMode { reason } => {
                assert_eq!(reason, "mock fatal", "{reason}");
                assert!(
                    !reason.contains("consecutive"),
                    "the budget path must NOT fire: {reason}"
                );
            }
            other => panic!("expected the fatal safe mode, got {other:?}"),
        }
        assert_eq!(launcher.launches.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn on_core_exited_observes_every_crash_path() {
        // Recording hooks see the exits: the immediate crash, and the
        // launcher failure counted as a zero-uptime crash.
        #[derive(Default)]
        struct RecordingHooks {
            exits: Vec<Duration>,
        }
        impl SupervisorHooks for RecordingHooks {
            fn on_action(&mut self, _action: &SupervisorAction) {}
            fn on_safe_mode(&mut self, _reason: &str) {}
            fn on_core_exited(&mut self, uptime: Duration) {
                self.exits.push(uptime);
            }
        }
        let mut launcher = MockLauncher {
            exits_after: 1,
            launches: Arc::new(AtomicUsize::new(0)),
            fail_first: true, // launch 0 fails, then crashes follow
        };
        let stop = Arc::new(AtomicBool::new(false));
        let mut hooks = RecordingHooks::default();
        let _ = run(&mut launcher, &fast_policy(), &stop, &mut hooks);
        // First entry: the launcher failure (zero uptime); then the
        // child crashes (each < 10 ms of mock polling).
        assert!(!hooks.exits.is_empty());
        assert_eq!(hooks.exits[0], Duration::ZERO);
        assert!(hooks.exits.len() >= 4, "{:?}", hooks.exits);
    }
}
