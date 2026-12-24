//! Member health model and health-check policy (stage 8, sub-item 2).
//!
//! Clean-room port of the reference health semantics:
//! - per-member alive/delay state with a per-test-URL axis
//!   (reference `adapter.Proxy`: base `alive`/history plus an `extra` map
//!   keyed by test URL),
//! - the `expected-status` range grammar (reference `common/utils/ranges.go`
//!   and `range.go`),
//! - the dial-failure counter that escalates to a health check
//!   (reference `GroupBase.onDialFailed`),
//! - the interval/lazy auto-check schedule and check deduplication
//!   (reference `provider.HealthCheck` and its 1s `singledo`).
//!
//! # Design notes
//!
//! - Pure logic: no I/O, no async, no threads. Probe execution goes through
//!   the injected [`UrlProber`] trait; the integration layer bridges it to
//!   the real outbound stack (same pattern as [`HostResolver`] in
//!   [`crate::engine`]). [`run_health_round`] is a sequential model of the
//!   reference round; the reference runs probes concurrently (limit 10) —
//!   concurrency is the integration layer's concern.
//! - Delays are stored as `u16` milliseconds exactly like the reference
//!   (`uint16`): the reference truncates `time.Since(start)/time.Millisecond`
//!   to `uint16` and normalizes a zero delay to 1. Parity includes the
//!   wrap-around quirks of `uint16` arithmetic (documented at use sites).
//! - `NO_DELAY` is the reference's `0xffff` sentinel returned for members
//!   with no usable measurement.
//! - The reference salts nothing with wall-clock time here; clocks are
//!   injected by the caller as epoch milliseconds.

use std::collections::{BTreeMap, VecDeque};

/// Reference sentinel (`0xffff`, `uint16` max): "no usable delay".
pub const NO_DELAY: u16 = u16::MAX;

/// Reference `defaultHistoriesNum`: per-axis delay history cap.
pub const HISTORY_CAP: usize = 10;

/// Reference health-check deduplication window (`singledo` TTL, 1s).
pub const HEALTH_DEDUP_TTL_MS: u64 = 1_000;

/// Maximum number of `expected-status` segments (reference: 28).
pub const MAX_STATUS_RANGES: usize = 28;

/// Rule targets whose dial failures never count toward the health-check
/// escalation (reference `GroupBase.onDialFailed` skips Direct, Compatible,
/// Reject, Pass and RejectDrop adapter types). The caller must not invoke
/// [`HealthState::on_dial_failed`] for these targets.
pub const NON_COUNTED_TARGETS: [&str; 5] =
    ["DIRECT", "COMPATIBLE", "REJECT", "PASS", "REJECT-DROP"];

/// One parsed `expected-status` segment: an inclusive `start..=end` range
/// (reference `Range[T]`; `NewRange` swaps the bounds when `start > end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusRange {
    start: u16,
    end: u16,
}

impl StatusRange {
    fn contains(&self, status: u16) -> bool {
        status >= self.start && status <= self.end
    }
}

/// Parsed `expected-status` specification. An empty range list (the spec was
/// `*`, empty, or produced no segments) matches every status — reference
/// `IntRanges.Check` returns true for `len(ranges) == 0`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusRanges(Vec<StatusRange>);

impl StatusRanges {
    /// Reference `Check`: no segments match everything; otherwise any segment.
    pub fn check(&self, status: u16) -> bool {
        if self.0.is_empty() {
            return true;
        }
        self.0.iter().any(|range| range.contains(status))
    }

    /// The parsed segments (read-only view for diagnostics/tests).
    pub fn segments(&self) -> &[StatusRange] {
        &self.0
    }
}

/// Errors from [`parse_status_spec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusRangeError {
    /// More than [`MAX_STATUS_RANGES`] segments.
    TooManyRanges,
    /// A segment had an invalid shape or unparseable bound.
    InvalidRange(String),
}

impl std::fmt::Display for StatusRangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyRanges => write!(f, "too many ranges (maximum {MAX_STATUS_RANGES})"),
            Self::InvalidRange(segment) => write!(f, "invalid range: {segment}"),
        }
    }
}

impl std::error::Error for StatusRangeError {}

/// Parses one segment exactly like the reference `newIntRange`:
/// trim spaces; empty segment becomes `0..=0`; split on `-` (at most two
/// parts); each bound is trimmed of `[`, `]` and spaces, parsed as an
/// unsigned 64-bit integer and truncated to `u16` (reference `parseUnsigned`
/// parses into 64 bits and converts to `T`, so an out-of-range value wraps —
/// reference parity quirk).
fn parse_status_segment(segment: &str) -> Result<StatusRange, StatusRangeError> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return Ok(StatusRange { start: 0, end: 0 });
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() > 2 {
        return Err(StatusRangeError::InvalidRange(segment.to_owned()));
    }
    let parse_bound = |bound: &str| -> Result<u16, StatusRangeError> {
        let cleaned = bound.trim_matches(['[', ' ', ']']);
        cleaned
            .parse::<u64>()
            .map(|value| value as u16)
            .map_err(|_| StatusRangeError::InvalidRange(segment.to_owned()))
    };
    let start = parse_bound(parts[0])?;
    if parts.len() == 1 {
        return Ok(StatusRange { start, end: start });
    }
    let end = parse_bound(parts[1])?;
    // Reference NewRange swaps reversed bounds.
    if start <= end {
        Ok(StatusRange { start, end })
    } else {
        Ok(StatusRange {
            start: end,
            end: start,
        })
    }
}

/// Parses an `expected-status` spec exactly like the reference
/// `NewUnsignedRanges`: trim; `*` or empty means "no restriction"; commas are
/// treated as `/`; empty segments are skipped; more than 28 segments is an
/// error.
pub fn parse_status_spec(spec: &str) -> Result<Option<StatusRanges>, StatusRangeError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(None);
    }
    let normalized = trimmed.replace(',', "/");
    let list: Vec<&str> = normalized.split('/').collect();
    if list.len() > MAX_STATUS_RANGES {
        return Err(StatusRangeError::TooManyRanges);
    }
    let mut ranges = Vec::new();
    for segment in list {
        if segment.is_empty() {
            continue;
        }
        ranges.push(parse_status_segment(segment)?);
    }
    Ok(Some(StatusRanges(ranges)))
}

/// Result of one probe attempt, as reported by the injected prober.
///
/// `delay_ms` is the raw measured delay in milliseconds; the recording layer
/// applies the reference truncation to `u16` and the zero-to-one
/// normalization. `status` is the HTTP status when the probe reached the
/// response stage; `None` when the response status is unknown (the
/// `expected-status` check then treats the attempt as unsatisfied only if a
/// restriction exists — reference parity: `resp != nil` guards the check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The probe completed; `status` is `Some` when a response was seen.
    Alive { delay_ms: u32, status: Option<u16> },
    /// The probe failed (dial error, timeout, or no response).
    Failed,
}

/// Injection point for health-check probe execution (reference
/// `C.Proxy.URLTest`). The integration layer implements this over the real
/// outbound stack; the pure engine stays synchronous.
pub trait UrlProber {
    /// Probe one member through its outbound path against `url`.
    /// `timeout_ms` is the group's health-check timeout in milliseconds.
    fn probe(&mut self, member: &str, url: &str, timeout_ms: u64) -> ProbeOutcome;
}

/// One alive/delay axis: the reference keeps a base `alive` flag plus a
/// bounded delay history, and an optional per-test-URL override axis.
#[derive(Debug, Clone)]
struct UrlHealth {
    alive: bool,
    history: VecDeque<u16>,
}

impl Default for UrlHealth {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlHealth {
    fn new() -> Self {
        // Reference NewProxy starts members optimistic: alive, no history.
        Self {
            alive: true,
            history: VecDeque::new(),
        }
    }

    fn push(&mut self, delay: u16) {
        self.history.push_back(delay);
        if self.history.len() > HISTORY_CAP {
            self.history.pop_front();
        }
    }

    /// Reference `history.Last()`: zero value on an empty queue.
    fn last_delay(&self) -> u16 {
        self.history.back().copied().unwrap_or(0)
    }
}

/// Health state of one group member (reference `adapter.Proxy`).
#[derive(Debug, Clone, Default)]
pub struct MemberHealth {
    base: UrlHealth,
    per_url: BTreeMap<String, UrlHealth>,
}

impl MemberHealth {
    /// Reference `AliveForTestUrl`: per-URL axis when present, else base.
    pub fn alive_for_test_url(&self, url: &str) -> bool {
        match self.per_url.get(url) {
            Some(state) => state.alive,
            None => self.base.alive,
        }
    }

    /// Reference `LastDelayForTestUrl`: the per-URL axis only — no state for
    /// the URL means the sentinel even when the base axis is alive. A dead
    /// axis or a zero delay also yields the sentinel.
    pub fn last_delay_for_test_url(&self, url: &str) -> u16 {
        let Some(state) = self.per_url.get(url) else {
            return NO_DELAY;
        };
        if !state.alive || state.last_delay() == 0 {
            return NO_DELAY;
        }
        state.last_delay()
    }

    /// Records one probe result exactly like the reference `URLTest` defer
    /// block:
    /// - base axis: `alive = transport ok`, history gets the (normalized)
    ///   delay or 0;
    /// - per-URL axis: created on first use, then `alive`/delay adjusted by
    ///   the `expected-status` outcome. Reference quirk mirrored: a transport
    ///   success with an unsatisfied status leaves the base axis alive with
    ///   the measured delay while the per-URL axis goes dead with delay 0.
    pub fn record(&mut self, url: &str, outcome: ProbeOutcome, ranges: Option<&StatusRanges>) {
        let transport_ok = matches!(outcome, ProbeOutcome::Alive { .. });
        let mut delay = match outcome {
            ProbeOutcome::Alive { delay_ms, .. } => {
                // Reference: t = uint16(ms); if t == 0 { t = 1 }.
                let t = delay_ms as u16;
                if t == 0 { 1 } else { t }
            }
            ProbeOutcome::Failed => 0,
        };
        let mut alive = transport_ok;

        // Base axis stores the pre-status-adjustment record (Go value
        // semantics: the later `record.Delay = 0` does not touch it).
        self.base.alive = transport_ok;
        self.base.push(delay);

        // Per-URL axis.
        let satisfied = match (&outcome, ranges) {
            (ProbeOutcome::Alive { status, .. }, Some(ranges)) => {
                status.is_some_and(|status| ranges.check(status))
            }
            (ProbeOutcome::Alive { .. }, None) => true,
            _ => false,
        };
        if !satisfied {
            delay = 0;
            alive = false;
        }
        let state = self.per_url.entry(url.to_owned()).or_default();
        state.alive = alive;
        state.push(delay);
    }
}

/// Health state of all members of one scope, keyed by member name.
#[derive(Debug, Clone, Default)]
pub struct MemberHealthTable {
    members: BTreeMap<String, MemberHealth>,
}

impl MemberHealthTable {
    /// Empty table; members default to the optimistic reference state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Health of one member, or `None` when never recorded (callers treat
    /// absence as [`MemberHealth::default`]: alive, no delay).
    pub fn get(&self, member: &str) -> Option<&MemberHealth> {
        self.members.get(member)
    }

    /// Records one probe result for a member.
    pub fn record(
        &mut self,
        member: &str,
        url: &str,
        outcome: ProbeOutcome,
        ranges: Option<&StatusRanges>,
    ) {
        self.members
            .entry(member.to_owned())
            .or_default()
            .record(url, outcome, ranges);
    }

    /// Member names with recorded health, in deterministic order.
    pub fn members(&self) -> impl Iterator<Item = &str> {
        self.members.keys().map(String::as_str)
    }
}

/// Alive lookup mirroring [`MemberHealthTable::get`] + default semantics.
pub(crate) fn member_alive(table: &MemberHealthTable, member: &str, url: &str) -> bool {
    table
        .get(member)
        .is_none_or(|health| health.alive_for_test_url(url))
}

/// Last-delay lookup mirroring [`MemberHealthTable::get`] + default
/// semantics.
pub(crate) fn member_delay(table: &MemberHealthTable, member: &str, url: &str) -> u16 {
    table
        .get(member)
        .map_or(NO_DELAY, |health| health.last_delay_for_test_url(url))
}

/// Outcome classification of a failed dial, as consumed by
/// [`HealthState::on_dial_failed`] (reference `GroupBase.onDialFailed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailureKind {
    /// `C.ErrNotSupport`: never counted, never triggers.
    NotSupported,
    /// The error text contains `connection refused`: triggers a health
    /// check immediately (reference shortcut).
    ConnectionRefused,
    /// Any other failure: counted inside the escalation window.
    Transport,
}

/// Health-check configuration of one group (reference `GroupBase` options
/// and `provider.HealthCheck` options). Defaults mirror the reference:
/// `interval_secs` 300 for automatic types (0 for `select`: the reference
/// gives select groups no auto health check), `fail_window_ms` 5000
/// (`testTimeout`), `max_failed_times` 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthPolicy {
    /// Auto-check interval in seconds; 0 disables automatic checks.
    pub interval_secs: u64,
    /// Reference `lazy`: skip a tick when the group was untouched for at
    /// least one interval.
    pub lazy: bool,
    /// Escalation window for the dial-failure counter (milliseconds).
    pub fail_window_ms: u64,
    /// Dial failures inside the window that escalate to a health check.
    pub max_failed_times: usize,
}

impl Default for HealthPolicy {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            lazy: true,
            fail_window_ms: 5_000,
            max_failed_times: 5,
        }
    }
}

/// Mutable health-check policy state of one group (reference `GroupBase`
/// failure fields plus `provider.HealthCheck` scheduling fields).
#[derive(Debug, Clone, Default)]
pub struct HealthState {
    failed_times: usize,
    failed_at_ms: u64,
    testing: bool,
    last_touch_ms: u64,
    last_start_ms: u64,
}

impl HealthState {
    /// Empty state; timestamps start at 0 ("never").
    pub fn new() -> Self {
        Self::default()
    }

    /// Reference `onDialFailed`. Returns whether a health check should run.
    ///
    /// - `NotSupported` never counts (reference `ErrNotSupport` skip).
    /// - `ConnectionRefused` triggers immediately (reference checks the
    ///   error text for `connection refused` before counting).
    /// - `Transport` counts inside the window: the first failure starts the
    ///   window; failures after the window elapsed reset the count; reaching
    ///   `max_failed_times` triggers. The reference does not reset the count
    ///   at trigger time — [`Self::end_health_check`] does (reference
    ///   `healthCheck` resets after the provider sweep).
    pub fn on_dial_failed(
        &mut self,
        kind: DialFailureKind,
        policy: &HealthPolicy,
        now_ms: u64,
    ) -> bool {
        match kind {
            DialFailureKind::NotSupported => return false,
            DialFailureKind::ConnectionRefused => return true,
            DialFailureKind::Transport => {}
        }
        self.failed_times += 1;
        if self.failed_times == 1 {
            self.failed_at_ms = now_ms;
            return false;
        }
        if now_ms.saturating_sub(self.failed_at_ms) > policy.fail_window_ms {
            self.failed_times = 0;
            return false;
        }
        self.failed_times >= policy.max_failed_times
    }

    /// Reference `onDialSuccess`: reset the failure count unless a health
    /// check is currently running.
    pub fn on_dial_success(&mut self) {
        if !self.testing {
            self.failed_times = 0;
        }
    }

    /// Reference `HealthCheck.process` lazy rule: when `lazy` is set and the
    /// group has not been touched for at least one interval, the tick is
    /// skipped. `last_touch_ms == 0` ("never touched") counts as untouched.
    pub fn should_auto_check(&self, policy: &HealthPolicy, now_ms: u64) -> bool {
        if !policy.lazy {
            return true;
        }
        let interval_ms = policy.interval_secs.saturating_mul(1_000);
        now_ms.saturating_sub(self.last_touch_ms) < interval_ms
    }

    /// Starts a health check unless one is running or the reference 1s
    /// deduplication window (`singledo` TTL) has not elapsed.
    pub fn begin_health_check(&mut self, now_ms: u64) -> bool {
        if self.testing {
            return false;
        }
        if self.last_start_ms != 0
            && now_ms.saturating_sub(self.last_start_ms) < HEALTH_DEDUP_TTL_MS
        {
            return false;
        }
        self.testing = true;
        self.last_start_ms = now_ms;
        true
    }

    /// Reference `healthCheck` tail: clear the testing guard and reset the
    /// failure count.
    pub fn end_health_check(&mut self) {
        self.testing = false;
        self.failed_times = 0;
    }

    /// Reference `HealthCheck.touch`: record group usage for the lazy rule.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_touch_ms = now_ms;
    }

    /// Whether a health check is currently running (reference `failedTesting`).
    pub fn testing(&self) -> bool {
        self.testing
    }
}

/// One sequential health-check round over the given members (reference
/// `HealthCheck.check` minus concurrency: the reference fans out with limit
/// 10, the integration layer owns concurrency). Each member is probed
/// through the injected prober and recorded against `url` with the group's
/// `expected-status` ranges.
pub fn run_health_round(
    table: &mut MemberHealthTable,
    prober: &mut dyn UrlProber,
    members: &[String],
    url: &str,
    ranges: Option<&StatusRanges>,
    timeout_ms: u64,
) {
    for member in members {
        let outcome = prober.probe(member, url, timeout_ms);
        table.record(member, url, outcome, ranges);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges_of(spec: &str) -> Option<StatusRanges> {
        parse_status_spec(spec).unwrap()
    }

    #[test]
    fn status_spec_parity_with_reference_vectors() {
        // Vectors generated from the reference Go code (see tests report).
        assert!(parse_status_spec("").unwrap().is_none());
        assert!(parse_status_spec("*").unwrap().is_none());
        assert!(parse_status_spec("  ").unwrap().is_none());

        let single = ranges_of("200").unwrap();
        assert!(single.check(200));
        assert!(!single.check(201));

        let pair = ranges_of("200/302").unwrap();
        assert!(pair.check(200));
        assert!(pair.check(302));
        assert!(!pair.check(201));
        assert!(!pair.check(404));

        let mixed = ranges_of("200,204,401-429,501-503").unwrap();
        for status in [200, 204, 401, 429, 501, 503] {
            assert!(mixed.check(status), "{status} should match");
        }
        for status in [199, 201, 400, 430, 500, 504] {
            assert!(!mixed.check(status), "{status} should not match");
        }

        // Trimming and comma normalization.
        assert!(ranges_of(" 204 ").unwrap().check(204));
        assert!(ranges_of("200-204/301").unwrap().check(202));

        // Reversed bounds swap (reference NewRange).
        let reversed = ranges_of("429-401").unwrap();
        assert!(reversed.check(410));

        // Empty range list matches everything (reference Check len==0).
        assert!(ranges_of("/").unwrap().check(999));

        // Whitespace-only segment becomes 0..=0 (reference newIntRange("")).
        let zero = ranges_of("0").unwrap();
        assert!(zero.check(0));
        assert!(!zero.check(1));

        // Out-of-range bound wraps through u64->u16 truncation (reference
        // parseUnsigned parity quirk): 70000 -> 4464.
        let wrapped = ranges_of("70000").unwrap();
        assert!(wrapped.check(4464));
        assert!(!wrapped.check(4465));

        // Too many segments fails (29 segments).
        let many = format!("{}/201", "200/".repeat(28));
        assert_eq!(
            parse_status_spec(&many),
            Err(StatusRangeError::TooManyRanges)
        );
        // Exactly 28 segments is fine.
        let ok28 = (0..28).map(|_| "200").collect::<Vec<_>>().join("/");
        assert!(parse_status_spec(&ok28).is_ok());

        // Invalid shapes fail.
        assert!(parse_status_spec("abc").is_err());
        assert!(parse_status_spec("200-302-404").is_err());
        assert!(parse_status_spec("-").is_err());
    }

    #[test]
    fn bracket_and_space_trimming_in_bounds() {
        // Reference trims '[', ' ' and ']' characters from bounds.
        let ranges = ranges_of("[200] / 302 ").unwrap();
        assert!(ranges.check(200));
        assert!(ranges.check(302));
    }

    #[test]
    fn record_parity_base_and_per_url_axes() {
        let mut health = MemberHealth::default();
        // Fresh member: optimistic base alive, no per-URL state.
        assert!(health.alive_for_test_url("http://x"));
        assert_eq!(health.last_delay_for_test_url("http://x"), NO_DELAY);

        // Success on one URL: base and per-URL axes agree.
        health.record(
            "http://a",
            ProbeOutcome::Alive {
                delay_ms: 42,
                status: Some(204),
            },
            None,
        );
        assert!(health.alive_for_test_url("http://a"));
        assert_eq!(health.last_delay_for_test_url("http://a"), 42);

        // Failure on another URL: that axis dies; the other axis is
        // unaffected (per-URL lookup wins over base).
        health.record("http://b", ProbeOutcome::Failed, None);
        assert!(!health.alive_for_test_url("http://b"));
        assert!(health.alive_for_test_url("http://a"));
        assert_eq!(health.last_delay_for_test_url("http://b"), NO_DELAY);

        // Base axis now dead (last record was the failure), but the per-URL
        // axis for http://a still reports alive via AliveForTestUrl.
        assert!(!health.alive_for_test_url("http://never-tested"));
    }

    #[test]
    fn record_status_mismatch_quirk() {
        let ranges = ranges_of("200/302").unwrap();
        let mut health = MemberHealth::default();
        // Transport success but status outside the expected ranges:
        // reference quirk — base axis stays alive with the delay, per-URL
        // axis goes dead with delay 0.
        health.record(
            "http://a",
            ProbeOutcome::Alive {
                delay_ms: 30,
                status: Some(404),
            },
            Some(&ranges),
        );
        // Per-URL axis: dead, sentinel delay.
        assert!(!health.alive_for_test_url("http://a"));
        assert_eq!(health.last_delay_for_test_url("http://a"), NO_DELAY);
        // Base axis: still alive (observable through a URL with no per-URL
        // state, which falls back to the base axis).
        assert!(health.alive_for_test_url("http://never-tested"));
    }

    #[test]
    fn record_delay_truncation_and_zero_normalization() {
        let mut health = MemberHealth::default();
        // Zero delay normalizes to 1 (reference: sub-millisecond tests
        // report 1 ms because 0 means "failed" to callers).
        health.record(
            "u",
            ProbeOutcome::Alive {
                delay_ms: 0,
                status: None,
            },
            None,
        );
        assert_eq!(health.last_delay_for_test_url("u"), 1);
        // u16 truncation parity.
        health.record(
            "u",
            ProbeOutcome::Alive {
                delay_ms: 65537,
                status: None,
            },
            None,
        );
        assert_eq!(health.last_delay_for_test_url("u"), 65537u32 as u16);
        // Unknown status with a restriction present: unsatisfied.
        let ranges = ranges_of("200").unwrap();
        health.record(
            "u",
            ProbeOutcome::Alive {
                delay_ms: 5,
                status: None,
            },
            Some(&ranges),
        );
        assert!(!health.alive_for_test_url("u"));
        // Unknown status without restriction: satisfied.
        health.record(
            "u",
            ProbeOutcome::Alive {
                delay_ms: 5,
                status: None,
            },
            None,
        );
        assert!(health.alive_for_test_url("u"));
    }

    #[test]
    fn history_cap_is_ten() {
        let mut health = MemberHealth::default();
        for delay in 1..=15u32 {
            health.record(
                "u",
                ProbeOutcome::Alive {
                    delay_ms: delay,
                    status: None,
                },
                None,
            );
        }
        // Last recorded delay wins; the cap only bounds memory.
        assert_eq!(health.last_delay_for_test_url("u"), 15);
        assert_eq!(health.base.history.len(), HISTORY_CAP);
    }

    #[test]
    fn dial_failure_escalation_window() {
        let policy = HealthPolicy::default();
        let mut state = HealthState::new();

        // NotSupported never counts.
        assert!(!state.on_dial_failed(DialFailureKind::NotSupported, &policy, 100));
        assert_eq!(state.failed_times, 0);

        // ConnectionRefused triggers immediately without counting.
        assert!(state.on_dial_failed(DialFailureKind::ConnectionRefused, &policy, 200));

        // First transport failure starts the window, no trigger.
        assert!(!state.on_dial_failed(DialFailureKind::Transport, &policy, 1_000));
        // Failures 2..4 inside the window: no trigger before 5.
        for now in [1_100, 1_200, 1_300] {
            assert!(!state.on_dial_failed(DialFailureKind::Transport, &policy, now));
        }
        // Fifth failure inside the window triggers.
        assert!(state.on_dial_failed(DialFailureKind::Transport, &policy, 1_400));
        // The reference does not reset at trigger; end_health_check does.
        assert_eq!(state.failed_times, 5);
        state.end_health_check();
        assert_eq!(state.failed_times, 0);

        // A fresh first failure starts a new window at the failure time.
        assert!(!state.on_dial_failed(DialFailureKind::Transport, &policy, 10_000));
        assert_eq!(state.failed_times, 1);
        // A failure more than the window after the window start resets the
        // count without triggering.
        assert!(!state.on_dial_failed(DialFailureKind::Transport, &policy, 20_000));
        assert_eq!(state.failed_times, 0);
    }

    #[test]
    fn dial_success_resets_only_when_not_testing() {
        let policy = HealthPolicy::default();
        let mut state = HealthState::new();
        state.on_dial_failed(DialFailureKind::Transport, &policy, 100);
        state.on_dial_success();
        assert_eq!(state.failed_times, 0);

        state.on_dial_failed(DialFailureKind::Transport, &policy, 200);
        assert!(state.begin_health_check(300));
        state.on_dial_success(); // testing guard: no reset
        assert_eq!(state.failed_times, 1);
        state.end_health_check();
        assert_eq!(state.failed_times, 0);
    }

    #[test]
    fn lazy_auto_check_skips_when_untouched() {
        let policy = HealthPolicy {
            interval_secs: 300,
            lazy: true,
            ..HealthPolicy::default()
        };
        let mut state = HealthState::new();
        // Never touched: untouched for >= interval -> skip.
        assert!(!state.should_auto_check(&policy, 1_000_000));
        // Touched recently: run.
        state.touch(999_000);
        assert!(state.should_auto_check(&policy, 1_000_000));
        // Touched exactly one interval ago: skip (strict <).
        assert!(!state.should_auto_check(&policy, 1_299_000));
        // Non-lazy always runs.
        let strict = HealthPolicy {
            lazy: false,
            ..policy
        };
        assert!(state.should_auto_check(&strict, 5_000_000));
    }

    #[test]
    fn health_check_dedup_ttl() {
        let mut state = HealthState::new();
        assert!(state.begin_health_check(1_000));
        // Running guard: a second begin while testing fails.
        assert!(!state.begin_health_check(5_000));
        state.end_health_check();
        // Dedup window: within 1s of the last start, no new check.
        assert!(!state.begin_health_check(1_500));
        // After the window: allowed.
        assert!(state.begin_health_check(2_001));
        state.end_health_check();
    }

    /// Scripted prober returning canned outcomes per member.
    struct ScriptedProber {
        outcomes: Vec<(&'static str, ProbeOutcome)>,
        calls: Vec<String>,
    }

    impl UrlProber for ScriptedProber {
        fn probe(&mut self, member: &str, _url: &str, _timeout_ms: u64) -> ProbeOutcome {
            self.calls.push(member.to_owned());
            self.outcomes
                .iter()
                .find(|(name, _)| *name == member)
                .map(|(_, outcome)| *outcome)
                .unwrap_or(ProbeOutcome::Failed)
        }
    }

    #[test]
    fn health_round_records_every_member() {
        let members: Vec<String> = ["a", "b", "c"].into_iter().map(str::to_owned).collect();
        let mut prober = ScriptedProber {
            outcomes: vec![
                (
                    "a",
                    ProbeOutcome::Alive {
                        delay_ms: 10,
                        status: Some(204),
                    },
                ),
                ("b", ProbeOutcome::Failed),
            ],
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        run_health_round(&mut table, &mut prober, &members, "http://t", None, 5_000);
        assert_eq!(prober.calls, vec!["a", "b", "c"]);
        assert!(member_alive(&table, "a", "http://t"));
        assert_eq!(member_delay(&table, "a", "http://t"), 10);
        assert!(!member_alive(&table, "b", "http://t"));
        // Unknown member defaults: alive, no delay.
        assert!(member_alive(&table, "zzz", "http://t"));
        assert_eq!(member_delay(&table, "zzz", "http://t"), NO_DELAY);
    }

    #[test]
    fn segments_view_error_display_and_blank_segment() {
        // The `segments()` read-only view mirrors the parsed list exactly.
        let ranges = parse_status_spec("200/400-499,500")
            .expect("parse")
            .expect("non-empty spec");
        assert_eq!(
            ranges.segments(),
            &[
                StatusRange {
                    start: 200,
                    end: 200
                },
                StatusRange {
                    start: 400,
                    end: 499
                },
                StatusRange {
                    start: 500,
                    end: 500
                },
            ]
        );
        assert!(ranges.check(404));
        assert!(!ranges.check(302));

        // Both Display arms (reference error texts).
        let too_many = parse_status_spec(
            &(1..=MAX_STATUS_RANGES + 1)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("/"),
        )
        .expect_err("29 segments must exceed the cap");
        assert_eq!(too_many, StatusRangeError::TooManyRanges);
        assert_eq!(
            too_many.to_string(),
            format!("too many ranges (maximum {MAX_STATUS_RANGES})")
        );
        let invalid = parse_status_spec("200/abc").expect_err("abc is not a bound");
        assert_eq!(invalid, StatusRangeError::InvalidRange("abc".into()));
        assert_eq!(invalid.to_string(), "invalid range: abc");

        // A whitespace-only segment passes the outer empty-string skip but
        // hits the blank guard inside `parse_status_segment`: reference
        // `newIntRange("")` maps to 0..=0, matching here.
        let blank = parse_status_spec("200/ /404")
            .expect("parse")
            .expect("non-empty spec");
        assert_eq!(
            blank.segments(),
            &[
                StatusRange {
                    start: 200,
                    end: 200
                },
                StatusRange { start: 0, end: 0 },
                StatusRange {
                    start: 404,
                    end: 404
                },
            ]
        );
        assert!(blank.check(0));
    }

    #[test]
    fn members_iterator_is_deterministic_and_testing_flag_tracks_rounds() {
        // `members()` iterates the BTreeMap keys (deterministic order).
        let mut table = MemberHealthTable::new();
        let url = "http://health.test";
        table.record(
            "c",
            url,
            ProbeOutcome::Alive {
                delay_ms: 30,
                status: Some(200),
            },
            None,
        );
        table.record(
            "a",
            url,
            ProbeOutcome::Alive {
                delay_ms: 10,
                status: Some(200),
            },
            None,
        );
        table.record("b", url, ProbeOutcome::Failed, None);
        assert_eq!(table.members().collect::<Vec<_>>(), vec!["a", "b", "c"]);

        // `testing()` mirrors the begin/end guard: a running round blocks
        // re-entry, dial success keeps the failure count during a round,
        // and the round tail clears both.
        let mut state = HealthState::new();
        assert!(!state.testing());
        assert!(state.begin_health_check(1_000));
        assert!(state.testing());
        assert!(!state.begin_health_check(2_000), "dedup: round running");
        for _ in 0..4 {
            state.on_dial_failed(DialFailureKind::Transport, &HealthPolicy::default(), 3_000);
        }
        state.on_dial_success();
        // on_dial_success during a round must not reset the count: one more
        // failure still reaches the trigger at max_failed_times (5).
        assert!(state.on_dial_failed(DialFailureKind::Transport, &HealthPolicy::default(), 3_100,));
        state.end_health_check();
        assert!(!state.testing());
    }
}
