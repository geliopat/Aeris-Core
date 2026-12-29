//! Pure DACL re-derivation state machine (slice 12-3c-ii; contract §2:
//! «при смене консольной сессии (логон/логаут) служба перевычисляет DACL
//! и пересоздаёт pipe»).
//!
//! Design decision (журнал 12-3c-ii): POLLING, not a WTS message window.
//! The service runs in session 0; cross-session delivery of
//! `WM_WTSSESSION_CHANGE` to a session-0 window is not reliably
//! documented, while the console-session observation
//! (`aeris_ipc::winpipe::console_user_sid`) is the SAME source the
//! initial DACL is built from — polling it keeps the watcher honest
//! and deterministic (no new Win32 features; the machine below is
//! unit-testable without Win32).
//!
//! The machine answers ONE question: has the observed endpoint-A SDDL
//! changed AND stabilized? A single transient observation (a logoff/
//! logon transition, a WTS query hiccup) must NOT trigger a
//! re-derivation — it closes every client session; a change that
//! persists across [`STABLE_OBSERVATIONS`] consecutive polls does.

/// Consecutive identical observations required before a changed SDDL
/// is applied. The service watcher polls at 1 s, so a transient
/// single-poll flap never fires and a real session change fires within
/// ~2 s (the contract pins no latency).
pub const STABLE_OBSERVATIONS: u32 = 2;

/// The pure watcher state (one instance per service run; the service
/// watcher thread in `scm.rs` feeds it observations and applies what it
/// returns through [`aeris_ipc::server::IpcServer::rederive_dacl`]).
#[derive(Debug)]
pub struct DaclWatcher {
    /// The SDDL currently applied by the server. The watcher MUST start
    /// from the same value the server started with, or the first poll
    /// would fire a spurious re-derivation.
    applied: String,
    /// The candidate differing SDDL awaiting stabilization.
    pending: Option<String>,
    /// How many consecutive polls observed `pending`.
    stable: u32,
}

impl DaclWatcher {
    /// `applied` — the SDDL the server currently hosts.
    #[must_use]
    pub fn new(applied: String) -> Self {
        Self {
            applied,
            pending: None,
            stable: 0,
        }
    }

    /// Feeds one observation of the current endpoint-A SDDL.
    /// `Some(sddl)` = re-derive the server with this SDDL (the machine
    /// records it as applied; the caller performs the re-derivation).
    pub fn observe(&mut self, current: &str) -> Option<String> {
        if current == self.applied {
            // Back to the applied value (or never left it): the
            // candidate is void.
            self.pending = None;
            self.stable = 0;
            return None;
        }
        if self.pending.as_deref() == Some(current) {
            self.stable += 1;
            if self.stable >= STABLE_OBSERVATIONS {
                self.applied = current.to_owned();
                self.pending = None;
                self.stable = 0;
                return Some(current.to_owned());
            }
            return None;
        }
        // A new candidate replaces the old one; the counter restarts
        // (a flapping pair A/B/A/B never fires).
        self.pending = Some(current.to_owned());
        self.stable = 1;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-100)";
    const B: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-200)";
    const HEADLESS: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

    #[test]
    fn unchanged_observations_stay_quiet() {
        let mut watch = DaclWatcher::new(A.to_owned());
        // The applied value observed repeatedly: never fires.
        for _ in 0..5 {
            assert!(watch.observe(A).is_none());
        }
    }

    #[test]
    fn transient_single_poll_flap_does_not_fire() {
        let mut watch = DaclWatcher::new(A.to_owned());
        // One differing observation: pending, but below the stability
        // threshold — no re-derivation (a logoff/logon transition or a
        // WTS hiccup must not close every client session).
        assert!(watch.observe(B).is_none());
        // Back to the applied value: the candidate is void.
        assert!(watch.observe(A).is_none());
        // A differs from applied again: the counter restarts from 1.
        assert!(watch.observe(B).is_none());
        assert!(watch.observe(A).is_none());
    }

    #[test]
    fn stable_change_fires_once_then_stays_quiet() {
        let mut watch = DaclWatcher::new(A.to_owned());
        // First differing observation: pending at stability 1.
        assert!(watch.observe(B).is_none());
        // Second consecutive identical observation: fires ONCE.
        assert_eq!(watch.observe(B).as_deref(), Some(B));
        // The machine recorded the new applied value: quiet again.
        assert!(watch.observe(B).is_none());
        // A change BACK fires after stability too.
        assert!(watch.observe(A).is_none());
        assert_eq!(watch.observe(A).as_deref(), Some(A));
    }

    #[test]
    fn candidate_switch_restarts_the_counter() {
        let mut watch = DaclWatcher::new(A.to_owned());
        const C: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-300)";
        // B pending at stability 1, then the observation switches to C:
        // the counter restarts (B never reached stability).
        assert!(watch.observe(B).is_none());
        assert!(watch.observe(C).is_none());
        // C fires only after its own stability run (two consecutive).
        assert_eq!(watch.observe(C).as_deref(), Some(C));
    }

    #[test]
    fn headless_transition_fires_after_stability() {
        // Console user logs off and stays off: the applied DACL carries
        // the user grant, the observation is headless — after stability
        // the service re-derives to SYSTEM + Administrators only
        // (contract §2 п.3).
        let mut watch = DaclWatcher::new(A.to_owned());
        assert!(watch.observe(HEADLESS).is_none());
        assert_eq!(watch.observe(HEADLESS).as_deref(), Some(HEADLESS));
        // And back when a console session appears again.
        assert!(watch.observe(A).is_none());
        assert_eq!(watch.observe(A).as_deref(), Some(A));
    }

    #[test]
    fn flapping_pair_never_fires() {
        // A pathological A/B/A/B alternation (a console session
        // churning): the stability threshold keeps the surface quiet —
        // no re-derivation storm.
        let mut watch = DaclWatcher::new(A.to_owned());
        for _ in 0..10 {
            assert!(watch.observe(B).is_none());
            assert!(watch.observe(A).is_none());
        }
    }
}
