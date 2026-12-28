//! Auto-hostlist runtime model — parity with the fail-counter half
//! of `desync.c` (`HostFailPool`/`HostFailPoolAdd`/
//! `HostFailPoolPurge`/`auto_hostlist_failed` @ desync.c:491-530)
//! and the UDP counter shape of `process_udp_fail` @ `b2be05b5b98`.
//!
//! Slice 10b (DPI-03): the DATA MODEL and PURE decision functions
//! only. The packet-path wiring (ctrack retrans counters, RST
//! emission, the retrans seq window, the UDP pcounter plumbing)
//! belongs to slice 10e per the stage-10 CONTRACT decomposition —
//! the CONTRACT puts «авто-пороги» into 10b as model + defaults +
//! threshold plumbing, with the packet-driven adds landing with the
//! pipeline.
//!
//! ## Reference facts modelled here
//!
//! - `HostFailPool`: per-host `{counter, expire = boottime +
//!   fail_time}`; `HostFailPoolPurge` drops expired entries;
//! - `auto_hostlist_failed`: find-or-add the counter, `counter++`,
//!   and when `counter >= fail_threshold` the counter is REMOVED
//!   and the caller re-checks the hostlists (an already-matched or
//!   already-excluded host is NOT added again — anti-duplicate) and
//!   appends the host to the auto list file;
//! - defaults (params.h, already materialised in `profile.rs`
//!   `hostlist_auto_defaults`): FAIL_THRESHOLD=3, FAIL_TIME=60.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sources::expire_after;

/// One per-host fail counter (parity `struct hostfail_elem`'s
/// payload: counter + expire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailCounter {
    pub counter: u32,
    pub expire: SystemTime,
}

/// Decision of [`HostFailPool::note_fail`] — parity the observable
/// effects of `auto_hostlist_failed` around the threshold. Both
/// variants carry the POST-INCREMENT counter value: the reference
/// logs it on EVERY note (desync.c:506 «fail counter %d/%d» — the
/// threshold-reaching note included), so the outcome channel to the
/// engine must carry it too (10g-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailNote {
    /// Counter incremented below the threshold: no action yet.
    Counted { counter: u32 },
    /// Threshold reached: the counter was REMOVED and the caller
    /// must re-check the hostlists before appending (parity:
    /// RECHECK `HostlistCheck` — already matched/excluded hosts are
    /// not added) and, if still unmatched, append the host to the
    /// auto list.
    ThresholdReached { counter: u32 },
}

/// Per-host fail counters with expiry (parity `HostFailPool`).
#[derive(Clone, Debug, Default)]
pub struct HostFailPool {
    entries: HashMap<String, FailCounter>,
}

impl HostFailPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parity `auto_hostlist_failed` counter half: find-or-add
    /// (expire = `now + fail_time`, parity `HostFailPoolAdd` with
    /// `dp->hostlist_auto_fail_time`), increment, and on threshold
    /// REMOVE the counter and report [`FailNote::ThresholdReached`].
    ///
    /// `now` is injected for testability (the reference uses
    /// `boottime + fail_time * 1'000'000` timespec arithmetic).
    pub fn note_fail(
        &mut self,
        host: &str,
        now: SystemTime,
        fail_time_secs: i64,
        fail_threshold: i32,
    ) -> FailNote {
        let expire = expire_after(now, fail_time_secs);
        let entry = self
            .entries
            .entry(host.to_owned())
            .or_insert(FailCounter { counter: 0, expire });
        entry.counter = entry.counter.saturating_add(1);
        let counter = entry.counter;
        if fail_threshold > 0 && (counter as i32) >= fail_threshold {
            self.entries.remove(host);
            return FailNote::ThresholdReached { counter };
        }
        FailNote::Counted { counter }
    }

    /// Parity `HostFailPoolPurge`: drop entries whose expire moment
    /// has passed (parity comparison `now >= expire` — retention
    /// requires `expire > now`).
    pub fn purge_expired(&mut self, now: SystemTime) {
        self.entries.retain(|_, c| c.expire > now);
    }

    /// Parity `auto_hostlist_reset_fail_counter` (desync.c:395):
    /// the site is working — drop the host's counter entirely.
    pub fn reset(&mut self, host: &str) -> bool {
        self.entries.remove(host).is_some()
    }

    /// Number of tracked hosts (diagnostics).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Current counter for diagnostics (parity the DLOG line).
    pub fn counter_of(&self, host: &str) -> Option<u32> {
        self.entries.get(host).map(|c| c.counter)
    }
}

/// Convert a [`SystemTime`] to whole seconds since the Unix epoch
/// for injectable-clock tests (the reference mixes `gettime`-style
/// boottime; the arithmetic is equivalent for expiry comparisons).
pub fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: u64) -> SystemTime {
        UNIX_EPOCH + std::time::Duration::from_secs(secs)
    }

    #[test]
    fn threshold_triggers_and_removes_counter() {
        let mut pool = HostFailPool::new();
        // parity default threshold = 3 (FAIL_THRESHOLD)
        assert_eq!(
            pool.note_fail("bad.com", t(100), 60, 3),
            FailNote::Counted { counter: 1 }
        );
        assert_eq!(pool.counter_of("bad.com"), Some(1));
        assert_eq!(
            pool.note_fail("bad.com", t(101), 60, 3),
            FailNote::Counted { counter: 2 }
        );
        assert_eq!(
            pool.note_fail("bad.com", t(102), 60, 3),
            FailNote::ThresholdReached { counter: 3 }
        );
        // counter REMOVED at the threshold (parity: the caller may
        // re-add after a fresh fail sequence)
        assert_eq!(pool.counter_of("bad.com"), None);
        assert!(pool.is_empty());
    }

    #[test]
    fn expire_and_purge_parity() {
        let mut pool = HostFailPool::new();
        // fail_time = 60 -> expire = now + 60
        pool.note_fail("a.com", t(100), 60, 5);
        pool.note_fail("b.com", t(200), 60, 5);
        // at t=159 both alive (a expires at 160: parity purge fires
        // on `now >= expire`), b expires at 260
        pool.purge_expired(t(159));
        assert_eq!(pool.len(), 2);
        pool.purge_expired(t(160));
        // a.com: expire == now -> purged (parity `now >= expire`)
        assert_eq!(pool.counter_of("a.com"), None);
        assert_eq!(pool.counter_of("b.com"), Some(1));
        pool.purge_expired(t(260));
        assert!(pool.is_empty());
    }

    #[test]
    fn reset_counter_parity() {
        let mut pool = HostFailPool::new();
        pool.note_fail("ok.com", t(0), 60, 5);
        // auto_hostlist_reset_fail_counter: website working -> drop
        assert!(pool.reset("ok.com"));
        assert_eq!(pool.counter_of("ok.com"), None);
        assert!(!pool.reset("ok.com")); // second reset: nothing to drop
    }

    #[test]
    fn per_host_counters_are_independent() {
        let mut pool = HostFailPool::new();
        pool.note_fail("a.com", t(0), 60, 2);
        pool.note_fail("b.com", t(0), 60, 2);
        assert_eq!(pool.counter_of("a.com"), Some(1));
        assert_eq!(pool.counter_of("b.com"), Some(1));
    }
}
