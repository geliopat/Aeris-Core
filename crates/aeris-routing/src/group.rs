//! Proxy group model and selection engine (stage 8, sub-item 2).
//!
//! Clean-room port of the reference group semantics
//! (`adapter/outboundgroup` at the pinned baseline):
//!
//! - `select` — pinned member, first member as fallback
//!   (reference `Selector`),
//! - `url-test` — lowest-delay alive member with tolerance stickiness and a
//!   10s selection cache (reference `URLTest` + `singledo`),
//! - `fallback` — first alive member in order, fixed pin with dead-pin
//!   clearing (reference `Fallback.findAliveProxy`),
//! - `load-balance` — `consistent-hashing` (default), `round-robin` and
//!   `sticky-sessions` strategies with jump consistent hashing
//!   (reference `LoadBalance`).
//!
//! # Design notes
//!
//! - Pure logic: no I/O, no async, no threads. Health state arrives through
//!   [`MemberHealthTable`]; the clock is injected via
//!   [`SelectionContext::now_ms`]. Probe execution and concurrency live in
//!   the integration layer (see [`crate::health`]).
//! - Reference quirks mirrored deliberately (each covered by tests):
//!   - delays are `u16` milliseconds with the `0xffff` no-delay sentinel,
//!     and the url-test tolerance comparison wraps like the reference
//!     `uint16` arithmetic;
//!   - the url-test min-delay scan starts from the first member regardless
//!     of its alive state, and the sticky node is only detected among
//!     members after the first;
//!   - round-robin advances its index only on the dial path (`touch`);
//!   - a fixed pin naming an absent member is tolerated at runtime (the
//!     selection falls back to the first member);
//!   - `default-selected` is ignored by non-select kinds (reference decoder
//!     drops unknown per-type options).
//! - Documented divergences from the reference:
//!   - the reference hashes load-balance keys with `hash/maphash` using a
//!     per-process random seed (bucket assignment is not reproducible even
//!     across runs of the reference); Aeris uses a fixed-seed FNV-1a —
//!     equivalent distribution semantics, reproducible routing. Jump
//!     hashing itself is bit-exact (vectors generated from the reference);
//!   - the reference salts sticky re-jumps with wall-clock nanoseconds
//!     (unpredictable per attempt); Aeris salts with the injected
//!     millisecond clock plus the attempt index — distinct per attempt,
//!     deterministic;
//!   - Go prints an invalid `netip.Addr` as `invalid`; Aeris uses the empty
//!     string for an absent source address in sticky keys (a formatting
//!     artifact, not semantics).

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use crate::health::{
    HealthPolicy, MemberHealthTable, StatusRanges, member_alive, member_delay, parse_status_spec,
};

/// Reference `C.DefaultTestURL`.
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
/// Reference `GroupBase` test timeout default (milliseconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// Reference parser interval default for auto-checking kinds (seconds).
/// `select` groups get no automatic health check (interval stays 0).
pub const DEFAULT_INTERVAL_SECS: u64 = 300;
/// Reference `GroupBase` max failed dial times default.
pub const DEFAULT_MAX_FAILED_TIMES: usize = 5;
/// Reference url-test selection cache TTL (`singledo` 10s, milliseconds).
pub const PICK_CACHE_TTL_MS: u64 = 10_000;
/// Reference sticky-sessions LRU size cap.
pub const STICKY_MAX_SIZE: usize = 1_000;
/// Reference sticky-sessions LRU max age (seconds).
pub const STICKY_MAX_AGE_SECS: u64 = 600;

/// Proxy group type (the reference approves `select`, `url-test`,
/// `fallback`, `load-balance`; `relay` was removed upstream; the
/// FlClash-ecosystem extensions `smart`/`adaptive` are excluded from
/// the Aeris scope by owner decision D-39 — they fail closed as
/// unsupported).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Pinned member (reference `Selector`).
    Select,
    /// Lowest-delay alive member (reference `URLTest`).
    UrlTest,
    /// First alive member in order (reference `Fallback`).
    Fallback,
    /// Strategy-based distribution (reference `LoadBalance`).
    LoadBalance,
}

impl GroupKind {
    /// Parses the reference type name. `relay` is a removed type;
    /// `smart`/`adaptive` are excluded from the Aeris scope (owner
    /// decision D-39); anything else unknown fails closed (reference
    /// `errType`).
    pub fn parse(name: &str) -> Result<Self, GroupKindError> {
        match name {
            "select" => Ok(Self::Select),
            "url-test" => Ok(Self::UrlTest),
            "fallback" => Ok(Self::Fallback),
            "load-balance" => Ok(Self::LoadBalance),
            "relay" => Err(GroupKindError::Removed),
            other => Err(GroupKindError::Unsupported(other.to_owned())),
        }
    }

    /// The reference type name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
        }
    }
}

/// Errors from [`GroupKind::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupKindError {
    /// The removed `relay` type.
    Removed,
    /// A type unknown to the reference.
    Unsupported(String),
}

impl fmt::Display for GroupKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Removed => f.write_str("group type relay was removed; use dialer-proxy chains"),
            Self::Unsupported(kind) => write!(f, "unsupported group type: {kind}"),
        }
    }
}

impl std::error::Error for GroupKindError {}

/// Load-balance strategy (reference `LoadBalance` options).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoadBalanceStrategy {
    /// Jump consistent hashing over the member list (reference default).
    #[default]
    ConsistentHashing,
    /// Round-robin over alive members.
    RoundRobin,
    /// LRU-pinned sessions keyed on source+destination.
    StickySessions,
}

impl LoadBalanceStrategy {
    /// Parses the reference strategy name; empty means the default.
    pub fn parse(name: &str) -> Result<Self, LoadBalanceStrategyError> {
        match name {
            "" | "consistent-hashing" => Ok(Self::ConsistentHashing),
            "round-robin" => Ok(Self::RoundRobin),
            "sticky-sessions" => Ok(Self::StickySessions),
            other => Err(LoadBalanceStrategyError(other.to_owned())),
        }
    }
}

/// Error from [`LoadBalanceStrategy::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadBalanceStrategyError(pub String);

impl fmt::Display for LoadBalanceStrategyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported load-balance strategy: {}", self.0)
    }
}

impl std::error::Error for LoadBalanceStrategyError {}

/// Load-balance hash-key mode (reference `hash-key` option).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashKeyMode {
    /// The strategy's own key (host/DIP derived).
    #[default]
    StrategyDefault,
    /// Pin on the authenticated inbound user when present.
    InUser,
}

impl HashKeyMode {
    /// Parses the reference hash-key name; empty means the default.
    pub fn parse(name: &str) -> Result<Self, HashKeyModeError> {
        match name {
            "" => Ok(Self::StrategyDefault),
            "in-user" => Ok(Self::InUser),
            other => Err(HashKeyModeError(other.to_owned())),
        }
    }
}

/// Error from [`HashKeyMode::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashKeyModeError(pub String);

impl fmt::Display for HashKeyModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported hash-key: {}", self.0)
    }
}

impl std::error::Error for HashKeyModeError {}

/// Declarative description of one proxy group (the caller builds it from
/// validated config; the engine re-checks semantics — defence in depth,
/// same pattern as the rule parser).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSpec {
    /// Group name (must be non-empty and unique within the compiled set).
    pub name: String,
    /// Group type.
    pub kind: GroupKind,
    /// Ordered member names. Must be non-empty (reference: `use` or
    /// `proxies` missing is an error). Duplicates are tolerated exactly as
    /// the reference keeps them (name lookups resolve to the first match).
    pub members: Vec<String>,
    /// Health-check URL; empty resolves to [`DEFAULT_TEST_URL`].
    pub url: String,
    /// Health-check timeout in milliseconds; 0 resolves to
    /// [`DEFAULT_TIMEOUT_MS`]. Also the dial-failure escalation window.
    pub timeout_ms: u64,
    /// Automatic health-check interval in seconds; 0 resolves to
    /// [`DEFAULT_INTERVAL_SECS`] for every kind except `select` (select
    /// groups never auto-check).
    pub interval_secs: u64,
    /// Reference `lazy` skip rule; defaults to true (reference parser
    /// default).
    pub lazy: bool,
    /// Dial failures that escalate to a health check; 0 resolves to
    /// [`DEFAULT_MAX_FAILED_TIMES`].
    pub max_failed_times: usize,
    /// url-test tolerance in milliseconds (ignored by other kinds).
    pub tolerance: u16,
    /// load-balance strategy (ignored by other kinds).
    pub strategy: LoadBalanceStrategy,
    /// load-balance hash-key mode (ignored by other kinds).
    pub hash_key: HashKeyMode,
    /// `expected-status` spec; empty or `*` means no restriction.
    pub expected_status: String,
    /// `default-selected` pin. Only `select` honours it at compile time;
    /// other kinds ignore it (reference decoder drops unknown options).
    /// url-test/fallback pins are set at runtime via
    /// [`Group::set_selected`].
    pub fixed: Option<String>,
}

impl GroupSpec {
    /// Spec with reference defaults; fill the fields you need.
    pub fn new(name: impl Into<String>, kind: GroupKind, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind,
            members,
            url: String::new(),
            timeout_ms: 0,
            interval_secs: 0,
            lazy: true,
            max_failed_times: 0,
            tolerance: 0,
            strategy: LoadBalanceStrategy::default(),
            hash_key: HashKeyMode::default(),
            expected_status: String::new(),
            fixed: None,
        }
    }

    /// Builder-style setter.
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    /// Builder-style setter.
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Builder-style setter.
    pub fn with_interval_secs(mut self, interval_secs: u64) -> Self {
        self.interval_secs = interval_secs;
        self
    }

    /// Builder-style setter.
    pub fn with_lazy(mut self, lazy: bool) -> Self {
        self.lazy = lazy;
        self
    }

    /// Builder-style setter.
    pub fn with_max_failed_times(mut self, max_failed_times: usize) -> Self {
        self.max_failed_times = max_failed_times;
        self
    }

    /// Builder-style setter.
    pub fn with_tolerance(mut self, tolerance: u16) -> Self {
        self.tolerance = tolerance;
        self
    }

    /// Builder-style setter.
    pub fn with_strategy(mut self, strategy: LoadBalanceStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Builder-style setter.
    pub fn with_hash_key(mut self, hash_key: HashKeyMode) -> Self {
        self.hash_key = hash_key;
        self
    }

    /// Builder-style setter.
    pub fn with_expected_status(mut self, expected_status: impl Into<String>) -> Self {
        self.expected_status = expected_status.into();
        self
    }

    /// Builder-style setter.
    pub fn with_fixed(mut self, fixed: impl Into<String>) -> Self {
        self.fixed = Some(fixed.into());
        self
    }
}

/// Errors from [`GroupSet::compile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCompileError {
    /// A group name is empty.
    EmptyName,
    /// Two groups share a name.
    DuplicateName(String),
    /// A group has no members (reference: `use` or `proxies` missing).
    EmptyMembers(String),
    /// The group's `expected-status` spec is invalid.
    BadExpectedStatus {
        /// Group name.
        group: String,
        /// Underlying parse error.
        source: crate::health::StatusRangeError,
    },
    /// `hash-key` combined with `round-robin` (reference rejects: the
    /// strategy hashes nothing, so the config would expect stickiness it
    /// will not get).
    HashKeyWithRoundRobin(String),
}

impl fmt::Display for GroupCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("group name is required"),
            Self::DuplicateName(name) => write!(f, "duplicate group name: {name}"),
            Self::EmptyMembers(name) => write!(f, "group '{name}': `use` or `proxies` missing"),
            Self::BadExpectedStatus { group, source } => {
                write!(f, "group '{group}': {source}")
            }
            Self::HashKeyWithRoundRobin(name) => {
                write!(f, "group '{name}': round-robin does not hash")
            }
        }
    }
}

impl std::error::Error for GroupCompileError {}

/// Per-call context for group selection (reference metadata fields needed
/// by the strategies, plus the injected clock).
#[derive(Debug, Clone, Copy, Default)]
pub struct SelectionContext<'a> {
    /// Epoch milliseconds (injected by the caller; the engine has no clock
    /// of its own).
    pub now_ms: u64,
    /// Connection host (domain or IP literal), reference `Host`.
    pub host: Option<&'a str>,
    /// Destination address, reference `DstIP`.
    pub dst_ip: Option<IpAddr>,
    /// Source address, reference `SrcIP`.
    pub src_ip: Option<IpAddr>,
    /// Authenticated inbound user, reference `InUser`.
    pub in_user: Option<&'a str>,
}

impl<'a> SelectionContext<'a> {
    /// Context with only the clock set.
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms,
            host: None,
            dst_ip: None,
            src_ip: None,
            in_user: None,
        }
    }

    /// Builder-style setter.
    pub fn with_host(mut self, host: &'a str) -> Self {
        self.host = Some(host);
        self
    }

    /// Builder-style setter.
    pub fn with_dst_ip(mut self, ip: IpAddr) -> Self {
        self.dst_ip = Some(ip);
        self
    }

    /// Builder-style setter.
    pub fn with_src_ip(mut self, ip: IpAddr) -> Self {
        self.src_ip = Some(ip);
        self
    }

    /// Builder-style setter.
    pub fn with_in_user(mut self, user: &'a str) -> Self {
        self.in_user = Some(user);
        self
    }
}

/// Result of one group selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// Index of the chosen member in the group's member list.
    pub index: usize,
    /// Name of the chosen member.
    pub name: String,
}

/// Errors from [`Group::set_selected`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// The named member does not exist in the group.
    MemberNotFound(String),
    /// The group kind does not support pinning (reference: only select,
    /// url-test and fallback implement `SelectAble`).
    NotSelectable(GroupKind),
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberNotFound(name) => write!(f, "proxy not exist: {name}"),
            Self::NotSelectable(kind) => write!(f, "group type {} cannot be pinned", kind.as_str()),
        }
    }
}

impl std::error::Error for SetError {}

/// Bit-exact port of the reference `jumpHash` (jump consistent hashing),
/// including its float64 arithmetic and wrapping u64 key updates.
/// Test vectors were generated from the reference Go implementation.
pub(crate) fn jump_hash(mut key: u64, buckets: i32) -> i32 {
    let mut b: i64 = 0;
    let mut j: i64 = 0;
    let limit = buckets as i64;
    while j < limit {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        let denominator = ((key >> 33).wrapping_add(1)) as f64;
        j = ((b as f64 + 1.0) * (2_147_483_648.0 / denominator)) as i64;
    }
    b as i32
}

/// FNV-1a 64-bit hash over the key material (see the module docs: the
/// reference uses a randomly seeded `hash/maphash`, so exact bucket values
/// are not part of the parity contract).
pub(crate) fn fnv1a64(material: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in material.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// One sticky-sessions entry.
#[derive(Debug, Clone, Copy)]
struct StickyEntry {
    idx: usize,
    expires_s: u64,
    seq: u64,
}

/// Pure model of the reference sticky-sessions LRU
/// (`lru.New(WithAge(600s), WithSize(1000))`): entries expire 600 seconds
/// after their last `set` (gets do not refresh the age — reference
/// `updateAgeOnGet` stays false), a get moves an entry to the most-recent
/// end, size eviction drops the least-recent entry on insert only, and
/// expired entries are swept from the oldest end.
#[derive(Debug)]
struct StickyCache {
    entries: BTreeMap<u64, StickyEntry>,
    /// seq -> key, oldest seq first.
    recency: BTreeMap<u64, u64>,
    next_seq: u64,
}

impl StickyCache {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            recency: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn get(&mut self, key: u64, now_s: u64) -> Option<usize> {
        let entry = self.entries.get(&key)?;
        if entry.expires_s <= now_s {
            self.remove(&key);
            self.sweep_expired(now_s);
            return None;
        }
        // Move to the most-recent end; the age is unchanged.
        let seq = entry.seq;
        self.recency.remove(&seq);
        let new_seq = self.next_seq;
        self.next_seq += 1;
        let entry = self.entries.get_mut(&key).expect("entry read above");
        entry.seq = new_seq;
        self.recency.insert(new_seq, key);
        Some(entry.idx)
    }

    fn set(&mut self, key: u64, idx: usize, now_s: u64) {
        let expires_s = now_s.saturating_add(STICKY_MAX_AGE_SECS);
        if self.entries.contains_key(&key) {
            // J (defensive, unreachable): the contains_key guard above
            // guarantees the entry exists and no mutation intervenes, so
            // the get_mut cannot fail; the None path cannot be taken.
            if let Some(entry) = self.entries.get_mut(&key) {
                self.recency.remove(&entry.seq);
                let seq = self.next_seq;
                self.next_seq += 1;
                entry.idx = idx;
                entry.expires_s = expires_s;
                entry.seq = seq;
                self.recency.insert(seq, key);
            }
        } else {
            let seq = self.next_seq;
            self.next_seq += 1;
            self.entries.insert(
                key,
                StickyEntry {
                    idx,
                    expires_s,
                    seq,
                },
            );
            self.recency.insert(seq, key);
            // Reference size check applies on insert only. `entries` and
            // `recency` stay in lockstep across set/remove/sweep, so the
            // empty-recency case below is defensive only.
            while self.entries.len() > STICKY_MAX_SIZE {
                let Some((_, oldest_key)) = self.recency.pop_first() else {
                    break;
                };
                self.entries.remove(&oldest_key);
            }
        }
        self.sweep_expired(now_s);
    }

    fn remove(&mut self, key: &u64) {
        // J (defensive, unreachable): the only caller (the get-path
        // expiry branch) has just read the entry via `entries.get`, so
        // the key is always present; the None path cannot be taken.
        if let Some(entry) = self.entries.remove(key) {
            self.recency.remove(&entry.seq);
        }
    }

    /// Reference `maybeDeleteOldest`: drop expired entries from the oldest
    /// end while the oldest is expired.
    fn sweep_expired(&mut self, now_s: u64) {
        while let Some((_, &oldest_key)) = self.recency.iter().next() {
            let expired = self
                .entries
                .get(&oldest_key)
                .is_some_and(|entry| entry.expires_s <= now_s);
            if !expired {
                break;
            }
            self.recency.pop_first();
            self.entries.remove(&oldest_key);
        }
    }
}

/// A compiled proxy group with its runtime selection state.
#[derive(Debug)]
pub struct Group {
    name: String,
    kind: GroupKind,
    members: Vec<String>,
    url: String,
    timeout_ms: u64,
    interval_secs: u64,
    lazy: bool,
    max_failed_times: usize,
    tolerance: u16,
    strategy: LoadBalanceStrategy,
    hash_key: HashKeyMode,
    ranges: Option<StatusRanges>,
    // Runtime selection state.
    selected: Option<String>,
    fast_node: Option<String>,
    pick_cache: Option<(u64, String)>,
    rr_index: usize,
    sticky: StickyCache,
}

impl Group {
    /// Group name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Group type.
    pub fn kind(&self) -> GroupKind {
        self.kind
    }

    /// Ordered member names.
    pub fn members(&self) -> &[String] {
        &self.members
    }

    /// Resolved health-check URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Resolved health-check timeout (milliseconds).
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// Resolved auto-check interval (seconds; 0 disables auto checks).
    pub fn interval_secs(&self) -> u64 {
        self.interval_secs
    }

    /// url-test tolerance (milliseconds).
    pub fn tolerance(&self) -> u16 {
        self.tolerance
    }

    /// Parsed `expected-status` restriction, if any.
    pub fn expected_ranges(&self) -> Option<&StatusRanges> {
        self.ranges.as_ref()
    }

    /// The group's health-check policy (interval/lazy from the spec; the
    /// escalation window is the group timeout, matching the reference
    /// `GroupBase.testTimeout` reuse).
    pub fn policy(&self) -> HealthPolicy {
        HealthPolicy {
            interval_secs: self.interval_secs,
            lazy: self.lazy,
            fail_window_ms: self.timeout_ms,
            max_failed_times: self.max_failed_times,
        }
    }

    /// Current pin, if any (reference `selected`).
    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    /// Selects the member for this call.
    ///
    /// `touch` marks the dial path: the reference advances the
    /// round-robin index only when the selection serves a real dial
    /// (`Unwrap(metadata, touch=true)`); capability queries pass `false`.
    pub fn select(
        &mut self,
        health: &MemberHealthTable,
        ctx: &SelectionContext,
        touch: bool,
    ) -> Selected {
        match self.kind {
            GroupKind::Select => self.select_pinned(),
            GroupKind::UrlTest => self.select_url_test(health, ctx),
            GroupKind::Fallback => self.select_fallback(health),
            GroupKind::LoadBalance => self.select_load_balance(health, ctx, touch),
        }
    }

    /// Reference `Set`: pin a member by name; unknown members fail.
    /// url-test also resets its selection cache (reference `ForceSet`).
    /// The reference `Fallback.Set` additionally re-probes a dead pin —
    /// probe execution is the integration layer's concern (it has the
    /// outbound stack); the engine records the pin.
    pub fn set_selected(&mut self, name: &str) -> Result<(), SetError> {
        if !self.members.iter().any(|member| member == name) {
            return Err(SetError::MemberNotFound(name.to_owned()));
        }
        match self.kind {
            GroupKind::Select | GroupKind::Fallback => {
                self.selected = Some(name.to_owned());
                Ok(())
            }
            GroupKind::UrlTest => {
                self.force_set(name);
                Ok(())
            }
            GroupKind::LoadBalance => Err(SetError::NotSelectable(self.kind)),
        }
    }

    /// Reference `ForceSet`: pin without membership validation.
    pub fn force_set(&mut self, name: impl Into<String>) {
        self.selected = Some(name.into());
        if self.kind == GroupKind::UrlTest {
            // Reference ForceSet resets the singledo pick cache
            // (`fastSingle.Reset()`); the tolerance node (`fastNode`)
            // survives, matching the reference.
            self.pick_cache = None;
        }
    }

    /// Reference url-test health-check tail: the pick cache is reset
    /// around the provider health sweep (idempotent here — no providers
    /// in this sub-item).
    pub fn on_health_check_done(&mut self) {
        if self.kind == GroupKind::UrlTest {
            self.pick_cache = None;
        }
    }

    /// select: pinned member when present, else the first member
    /// (reference `Selector.selectedProxy`).
    fn select_pinned(&self) -> Selected {
        let index = self
            .selected
            .as_deref()
            .and_then(|sel| self.members.iter().position(|member| member == sel))
            .unwrap_or(0);
        Selected {
            index,
            name: self.members[index].clone(),
        }
    }

    /// url-test: reference `URLTest.fast` behind the reference 10s
    /// singledo pick cache.
    fn select_url_test(&mut self, health: &MemberHealthTable, ctx: &SelectionContext) -> Selected {
        if let Some((cached_at, cached_name)) = &self.pick_cache
            && ctx.now_ms.saturating_sub(*cached_at) < PICK_CACHE_TTL_MS
            && let Some(index) = self.members.iter().position(|m| m == cached_name)
        {
            return Selected {
                index,
                name: cached_name.clone(),
            };
        }
        let index = self.fast(health);
        let name = self.members[index].clone();
        self.pick_cache = Some((ctx.now_ms, name.clone()));
        Selected { index, name }
    }

    /// Reference `fast`: fixed-pin shortcut, min-delay scan, tolerance
    /// stickiness. Reference quirks mirrored — see the module docs.
    fn fast(&mut self, health: &MemberHealthTable) -> usize {
        let url = &self.url;
        // Fixed pin: an alive pinned member wins outright (the reference
        // sets fastNode and returns, bypassing the tolerance block).
        if let Some(sel) = self.selected.as_deref()
            && let Some(index) = self.members.iter().position(|m| m == sel)
            && member_alive(health, sel, url)
        {
            self.fast_node = Some(sel.to_owned());
            return index;
        }

        // Min-delay scan starting from the first member regardless of its
        // alive state; the sticky node is only detected among the members
        // after the first (reference loop range).
        let mut fast = 0usize;
        let mut min_delay = member_delay(health, &self.members[0], url);
        let mut fast_not_exist = true;
        for (index, member) in self.members.iter().enumerate().skip(1) {
            if self.fast_node.as_deref().is_some_and(|node| node == member) {
                fast_not_exist = false;
            }
            if !member_alive(health, member, url) {
                continue;
            }
            let delay = member_delay(health, member, url);
            if delay < min_delay {
                fast = index;
                min_delay = delay;
            }
        }

        // Tolerance stickiness. The delay side wraps like the reference
        // uint16 arithmetic (a sentinel-scale comparison cannot overflow
        // u32, so wrapping_add on u16 is the faithful mirror).
        let keep = self.fast_node.as_deref().is_some_and(|node| {
            !fast_not_exist
                && member_alive(health, node, url)
                && member_delay(health, node, url)
                    <= member_delay(health, &self.members[fast], url).wrapping_add(self.tolerance)
        });
        if !keep {
            let name = self.members[fast].clone();
            self.fast_node = Some(name);
        }
        let node = self.fast_node.clone().expect("assigned above");
        self.members
            .iter()
            .position(|member| *member == node)
            .unwrap_or(0)
    }

    /// fallback: reference `Fallback.findAliveProxy`.
    fn select_fallback(&mut self, health: &MemberHealthTable) -> Selected {
        let url = &self.url;
        // The reference re-checks `len(selected) == 0` per iteration: a pin
        // cleared mid-scan (dead pinned member) switches the rest of the
        // scan to first-alive mode. The cleared pin persists on every exit.
        let mut selected = self.selected.clone();
        for (index, member) in self.members.iter().enumerate() {
            match selected.as_deref() {
                None | Some("") => {
                    if member_alive(health, member, url) {
                        self.selected = selected;
                        return Selected {
                            index,
                            name: member.clone(),
                        };
                    }
                }
                Some(pin) if pin == member.as_str() => {
                    if member_alive(health, member, url) {
                        self.selected = selected;
                        return Selected {
                            index,
                            name: member.clone(),
                        };
                    }
                    // Reference: f.selected = "" — the scan continues in
                    // first-alive mode from the next member.
                    selected = None;
                }
                Some(_) => {}
            }
        }
        // Nothing matched: first member; the pin is kept unless it was
        // cleared mid-scan (reference semantics).
        self.selected = selected;
        Selected {
            index: 0,
            name: self.members[0].clone(),
        }
    }

    /// load-balance: dispatch on the strategy.
    fn select_load_balance(
        &mut self,
        health: &MemberHealthTable,
        ctx: &SelectionContext,
        touch: bool,
    ) -> Selected {
        match self.strategy {
            LoadBalanceStrategy::RoundRobin => self.select_round_robin(health, touch),
            LoadBalanceStrategy::ConsistentHashing => self.select_consistent_hashing(health, ctx),
            LoadBalanceStrategy::StickySessions => self.select_sticky_sessions(health, ctx),
        }
    }

    /// Reference `strategyRoundRobin`: scan from the stored index for the
    /// first alive member; on a match the index advances past it, but only
    /// on the dial path (`touch`). With no alive member the first member is
    /// returned and the index does not move.
    fn select_round_robin(&mut self, health: &MemberHealthTable, touch: bool) -> Selected {
        let length = self.members.len();
        let url = &self.url;
        let mut offset = 0usize;
        let mut found = None;
        while offset < length {
            let index = (self.rr_index + offset) % length;
            if member_alive(health, &self.members[index], url) {
                offset += 1;
                found = Some(index);
                break;
            }
            offset += 1;
        }
        if touch {
            // Reference defer: idx = (idx + i) % length, where i includes
            // the post-match increment; on no match i == length leaves the
            // index unchanged.
            self.rr_index = (self.rr_index + offset) % length;
        }
        let index = found.unwrap_or(0);
        Selected {
            index,
            name: self.members[index].clone(),
        }
    }

    /// Reference `strategyConsistentHashing`: jump-hash over the member
    /// list with up to five consecutive keys, then a full scan, then the
    /// first member.
    fn select_consistent_hashing(
        &mut self,
        health: &MemberHealthTable,
        ctx: &SelectionContext,
    ) -> Selected {
        let key = self.hash_key_value(ctx);
        let buckets = self.members.len() as i32;
        let url = &self.url;
        for attempt in 0..5u64 {
            let index = jump_index(jump_hash(key.wrapping_add(attempt), buckets));
            let member = &self.members[index];
            if member_alive(health, member, url) {
                return Selected {
                    index,
                    name: member.clone(),
                };
            }
        }
        for (index, member) in self.members.iter().enumerate() {
            if member_alive(health, member, url) {
                return Selected {
                    index,
                    name: member.clone(),
                };
            }
        }
        Selected {
            index: 0,
            name: self.members[0].clone(),
        }
    }

    /// Reference `strategyStickySessions`: LRU-pinned anchor with
    /// salted re-jumps while the anchor is dead. The reference loop runs
    /// `i = 1..5` (four attempts); each dead attempt re-jumps with a fresh
    /// salt.
    fn select_sticky_sessions(
        &mut self,
        health: &MemberHealthTable,
        ctx: &SelectionContext,
    ) -> Selected {
        let key = self.hash_key_value(ctx);
        let length = self.members.len();
        let url = &self.url;
        let now_s = ctx.now_ms / 1_000;
        let cached = self.sticky.get(key, now_s);
        let has = cached.is_some();
        let anchor_initial = match cached {
            Some(anchor) if anchor < length => anchor,
            _ => jump_index(jump_hash(key.wrapping_add(ctx.now_ms), length as i32)),
        };
        let mut anchor = anchor_initial;
        for attempt in 1..5u64 {
            let member = &self.members[anchor];
            if member_alive(health, member, url) {
                // Reference caches when the entry was missing or the found
                // member differs from the initially computed anchor.
                if !has || anchor != anchor_initial {
                    self.sticky.set(key, anchor, now_s);
                }
                return Selected {
                    index: anchor,
                    name: member.clone(),
                };
            }
            anchor = jump_index(jump_hash(
                key.wrapping_add(ctx.now_ms + attempt),
                length as i32,
            ));
        }
        self.sticky.set(key, 0, now_s);
        Selected {
            index: 0,
            name: self.members[0].clone(),
        }
    }

    /// Strategy hash key (reference `getKey` / `getKeyWithSrcAndDst` plus
    /// the `hash-key` decorator).
    fn hash_key_value(&self, ctx: &SelectionContext) -> u64 {
        let base = match self.strategy {
            LoadBalanceStrategy::StickySessions => self.key_with_src_and_dst(ctx),
            _ => self.key_of(ctx),
        };
        let material = match self.hash_key {
            HashKeyMode::InUser if ctx.in_user.is_some_and(|user| !user.is_empty()) => {
                ctx.in_user.unwrap().to_owned()
            }
            _ => base,
        };
        fnv1a64(&material)
    }

    /// Reference `getKey`: an IP-literal host pins verbatim; a domain
    /// host pins on its eTLD+1 via the embedded public suffix list
    /// (reference parity, [`crate::psl`]); a reference extractor error
    /// (empty label, bare public suffix) or an absent host falls through
    /// to the destination address, else the empty key.
    fn key_of(&self, ctx: &SelectionContext) -> String {
        if let Some(host) = ctx.host.filter(|host| !host.is_empty()) {
            // Reference: `net.ParseIP(host) != nil` pins the host itself.
            if host.parse::<IpAddr>().is_ok() {
                return host.to_owned();
            }
            // Reference: `EffectiveTLDPlusOne(host)`; its error paths
            // (empty label, bare public suffix) fall through to DstIP.
            if let Some(etld1) = crate::psl::effective_tld_plus_one(host) {
                return etld1.to_owned();
            }
        }
        ctx.dst_ip.map_or_else(String::new, |ip| ip.to_string())
    }

    /// Reference `getKeyWithSrcAndDst`: source address string prefixed to
    /// the destination key (absent source: empty string, not Go's
    /// `invalid` artifact).
    fn key_with_src_and_dst(&self, ctx: &SelectionContext) -> String {
        let src = ctx.src_ip.map_or_else(String::new, |ip| ip.to_string());
        format!("{src}{}", self.key_of(ctx))
    }
}

/// Clamps a jump-hash result to a valid member index. The reference
/// algorithm cannot produce a negative bucket (its loop only assigns `b`
/// from `j < buckets`), so the clamp is defensive only.
fn jump_index(value: i32) -> usize {
    usize::try_from(value).unwrap_or(0)
}

/// Compiled group set: the routing target namespace for group names.
#[derive(Debug, Default)]
pub struct GroupSet {
    groups: BTreeMap<String, Group>,
}

impl GroupSet {
    /// Compiles group specs, applying reference defaults and rejecting
    /// invalid semantics (fail-closed).
    pub fn compile(specs: &[GroupSpec]) -> Result<Self, GroupCompileError> {
        let mut groups = BTreeMap::new();
        for spec in specs {
            if spec.name.is_empty() {
                return Err(GroupCompileError::EmptyName);
            }
            if groups.contains_key(&spec.name) {
                return Err(GroupCompileError::DuplicateName(spec.name.clone()));
            }
            if spec.members.is_empty() {
                return Err(GroupCompileError::EmptyMembers(spec.name.clone()));
            }
            if spec.strategy == LoadBalanceStrategy::RoundRobin
                && spec.hash_key != HashKeyMode::StrategyDefault
            {
                return Err(GroupCompileError::HashKeyWithRoundRobin(spec.name.clone()));
            }
            let ranges = parse_status_spec(&spec.expected_status).map_err(|source| {
                GroupCompileError::BadExpectedStatus {
                    group: spec.name.clone(),
                    source,
                }
            })?;
            // Reference parser defaults.
            let url = if spec.url.is_empty() {
                DEFAULT_TEST_URL.to_owned()
            } else {
                spec.url.clone()
            };
            let timeout_ms = if spec.timeout_ms == 0 {
                DEFAULT_TIMEOUT_MS
            } else {
                spec.timeout_ms
            };
            let interval_secs = if spec.kind != GroupKind::Select && spec.interval_secs == 0 {
                DEFAULT_INTERVAL_SECS
            } else {
                spec.interval_secs
            };
            let max_failed_times = if spec.max_failed_times == 0 {
                DEFAULT_MAX_FAILED_TIMES
            } else {
                spec.max_failed_times
            };
            // default-selected only applies to select (reference decoder
            // drops the option for other types).
            let selected = match spec.kind {
                GroupKind::Select => spec.fixed.clone(),
                _ => None,
            };
            groups.insert(
                spec.name.clone(),
                Group {
                    name: spec.name.clone(),
                    kind: spec.kind,
                    members: spec.members.clone(),
                    url,
                    timeout_ms,
                    interval_secs,
                    lazy: spec.lazy,
                    max_failed_times,
                    tolerance: spec.tolerance,
                    strategy: spec.strategy,
                    hash_key: spec.hash_key,
                    ranges,
                    selected,
                    fast_node: None,
                    pick_cache: None,
                    rr_index: 0,
                    sticky: StickyCache::new(),
                },
            );
        }
        Ok(Self { groups })
    }

    /// Group by name.
    pub fn get(&self, name: &str) -> Option<&Group> {
        self.groups.get(name)
    }

    /// Mutable group by name (selection mutates runtime state).
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Group> {
        self.groups.get_mut(name)
    }

    /// Group names in deterministic order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.groups.keys().map(String::as_str)
    }

    /// Number of compiled groups.
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    /// Whether no groups are compiled.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{ProbeOutcome, StatusRanges};

    fn members(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn compile_one(spec: GroupSpec) -> Group {
        GroupSet::compile(std::slice::from_ref(&spec))
            .expect("compiles")
            .groups
            .into_values()
            .next()
            .expect("one group")
    }

    fn table_with(entries: &[(&str, bool, u16)]) -> MemberHealthTable {
        let mut table = MemberHealthTable::new();
        for (member, alive, delay) in entries {
            let outcome = if *alive {
                ProbeOutcome::Alive {
                    delay_ms: u32::from(*delay),
                    status: Some(204),
                }
            } else {
                ProbeOutcome::Failed
            };
            table.record(member, DEFAULT_TEST_URL, outcome, None);
        }
        table
    }

    // ---- jump_hash vectors (generated from the reference Go code) ----

    #[test]
    fn jump_hash_matches_reference_vectors() {
        // Vectors from the reference implementation run under Go 1.27
        // (adapter/outboundgroup/loadbalance.go jumpHash, baseline af0c8cd6).
        let vectors: &[(u64, i32, i32)] = &[
            (0, 1, 0),
            (0, 256, 0),
            (1, 1, 0),
            (1, 7, 6),
            (1, 10, 6),
            (1, 28, 17),
            (1, 64, 55),
            (1, 256, 192),
            (2, 4, 3),
            (2, 28, 15),
            (2, 256, 62),
            (42, 2, 1),
            (42, 4, 2),
            (42, 28, 22),
            (42, 256, 43),
            (123_456_789, 10, 7),
            (123_456_789, 64, 34),
            (123_456_789, 256, 118),
            (4_294_967_296, 28, 27),
            (4_294_967_296, 256, 209),
            (8_589_934_591, 10, 8),
            (8_589_934_591, 256, 209),
            (9_223_372_036_854_775_808, 5, 4),
            (9_223_372_036_854_775_808, 256, 107),
            (18_446_744_073_709_551_614, 28, 10),
            (18_446_744_073_709_551_614, 256, 150),
            (18_446_744_073_709_551_615, 10, 9),
            (18_446_744_073_709_551_615, 256, 248),
        ];
        for &(key, buckets, expected) in vectors {
            assert_eq!(
                jump_hash(key, buckets),
                expected,
                "jump_hash({key}, {buckets})"
            );
        }
    }

    #[test]
    fn consistent_hash_retry_walk_matches_reference() {
        // Reference walk: keys key0+i for i in 0..5 over 4 buckets
        // (vectors from the reference Go run).
        let key0: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let expected = [1, 2, 0, 0, 2];
        for (attempt, &want) in expected.iter().enumerate() {
            let index = jump_index(jump_hash(key0.wrapping_add(attempt as u64), 4));
            assert_eq!(index as i32, want, "attempt {attempt}");
        }
    }

    #[test]
    fn jump_hash_stays_in_range() {
        for buckets in 1..=64 {
            for key in [0, 1, 7, u64::MAX / 3, u64::MAX] {
                let index = jump_index(jump_hash(key, buckets));
                assert!(index < buckets as usize, "key {key} buckets {buckets}");
            }
        }
    }

    // ---- compile validation ----

    #[test]
    fn compile_applies_reference_defaults() {
        let group = compile_one(GroupSpec::new("g", GroupKind::UrlTest, members(&["a"])));
        assert_eq!(group.url(), DEFAULT_TEST_URL);
        assert_eq!(group.timeout_ms(), DEFAULT_TIMEOUT_MS);
        assert_eq!(group.interval_secs(), DEFAULT_INTERVAL_SECS);
        assert_eq!(group.policy().max_failed_times, DEFAULT_MAX_FAILED_TIMES);
        assert!(group.policy().lazy);
        // select groups never auto-check.
        let select = compile_one(GroupSpec::new("s", GroupKind::Select, members(&["a"])));
        assert_eq!(select.interval_secs(), 0);
    }

    #[test]
    fn compile_rejects_invalid_specs() {
        assert_eq!(
            GroupSet::compile(&[GroupSpec::new("", GroupKind::Select, members(&["a"]))])
                .unwrap_err(),
            GroupCompileError::EmptyName
        );
        assert_eq!(
            GroupSet::compile(&[GroupSpec::new("g", GroupKind::Select, vec![])]).unwrap_err(),
            GroupCompileError::EmptyMembers("g".into())
        );
        let two = vec![
            GroupSpec::new("g", GroupKind::Select, members(&["a"])),
            GroupSpec::new("g", GroupKind::Fallback, members(&["b"])),
        ];
        assert_eq!(
            GroupSet::compile(&two).unwrap_err(),
            GroupCompileError::DuplicateName("g".into())
        );
        let bad_status =
            GroupSpec::new("g", GroupKind::UrlTest, members(&["a"])).with_expected_status("abc");
        assert!(matches!(
            GroupSet::compile(&[bad_status]),
            Err(GroupCompileError::BadExpectedStatus { .. })
        ));
        let rr_hash = GroupSpec::new("g", GroupKind::LoadBalance, members(&["a"]))
            .with_strategy(LoadBalanceStrategy::RoundRobin)
            .with_hash_key(HashKeyMode::InUser);
        assert_eq!(
            GroupSet::compile(&[rr_hash]).unwrap_err(),
            GroupCompileError::HashKeyWithRoundRobin("g".into())
        );
    }

    #[test]
    fn kind_and_option_parsing() {
        assert_eq!(GroupKind::parse("select").unwrap(), GroupKind::Select);
        assert_eq!(GroupKind::parse("url-test").unwrap(), GroupKind::UrlTest);
        assert_eq!(GroupKind::parse("fallback").unwrap(), GroupKind::Fallback);
        assert_eq!(
            GroupKind::parse("load-balance").unwrap(),
            GroupKind::LoadBalance
        );
        assert_eq!(GroupKind::parse("relay"), Err(GroupKindError::Removed));
        assert_eq!(
            GroupKind::parse("smart"),
            Err(GroupKindError::Unsupported("smart".into()))
        );
        assert_eq!(
            LoadBalanceStrategy::parse("").unwrap(),
            LoadBalanceStrategy::ConsistentHashing
        );
        assert_eq!(
            LoadBalanceStrategy::parse("round-robin").unwrap(),
            LoadBalanceStrategy::RoundRobin
        );
        assert_eq!(
            LoadBalanceStrategy::parse("sticky-sessions").unwrap(),
            LoadBalanceStrategy::StickySessions
        );
        assert!(LoadBalanceStrategy::parse("least-connections").is_err());
        assert_eq!(
            HashKeyMode::parse("").unwrap(),
            HashKeyMode::StrategyDefault
        );
        assert_eq!(HashKeyMode::parse("in-user").unwrap(), HashKeyMode::InUser);
        assert!(HashKeyMode::parse("session").is_err());
    }

    #[test]
    fn fixed_pin_only_applies_to_select() {
        let select = compile_one(
            GroupSpec::new("s", GroupKind::Select, members(&["a", "b"])).with_fixed("b"),
        );
        assert_eq!(select.selected(), Some("b"));
        // Reference decoder drops default-selected for other types.
        let url_test = compile_one(
            GroupSpec::new("u", GroupKind::UrlTest, members(&["a", "b"])).with_fixed("b"),
        );
        assert_eq!(url_test.selected(), None);
    }

    // ---- select ----

    #[test]
    fn select_picks_pin_then_first_member() {
        let mut group = compile_one(GroupSpec::new(
            "s",
            GroupKind::Select,
            members(&["a", "b", "c"]),
        ));
        let health = MemberHealthTable::new();
        let ctx = SelectionContext::new(0);
        // No pin: first member (reference selectedProxy fallback).
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        // Pin honored even when the member is dead (select never checks
        // health — reference parity).
        let dead = table_with(&[("b", false, 0)]);
        group.set_selected("b").unwrap();
        assert_eq!(group.select(&dead, &ctx, true).name, "b");
        // Pin naming an absent member: falls back to the first member but
        // keeps the pin (reference quirk).
        let mut group2 = compile_one(GroupSpec::new("s", GroupKind::Select, members(&["a", "b"])));
        group2.force_set("ghost");
        assert_eq!(group2.select(&health, &ctx, true).name, "a");
        assert_eq!(group2.selected(), Some("ghost"));
    }

    // ---- url-test ----

    #[test]
    fn url_test_picks_min_delay_alive_member() {
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b", "c"]),
        ));
        let health = table_with(&[("a", true, 100), ("b", true, 50), ("c", true, 75)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
    }

    #[test]
    fn url_test_skips_dead_members() {
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b", "c"]),
        ));
        let health = table_with(&[("a", false, 0), ("b", true, 50), ("c", false, 0)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
    }

    #[test]
    fn url_test_no_health_data_picks_first_member() {
        // Fresh members: alive, sentinel delay — nothing beats the first.
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b", "c"]),
        ));
        let health = MemberHealthTable::new();
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "a");
    }

    #[test]
    fn url_test_tolerance_stickiness() {
        // The sticky node must survive a faster competitor while within
        // tolerance. The sticky node is placed after the first member:
        // the reference detects it only among members[1..] (see the quirk
        // test below).
        let mut group = compile_one(
            GroupSpec::new("u", GroupKind::UrlTest, members(&["a", "b", "c"])).with_tolerance(30),
        );
        let ctx = SelectionContext::new(0);
        // First pick: c is the fastest (50) -> sticky node becomes c.
        let health1 = table_with(&[("a", true, 100), ("b", true, 100), ("c", true, 50)]);
        assert_eq!(group.select(&health1, &ctx, true).name, "c");
        // a becomes fastest (60) but c (70) is within tolerance 30 of it:
        // the sticky node c survives.
        let health2 = table_with(&[("a", true, 60), ("b", true, 100), ("c", true, 70)]);
        group.on_health_check_done(); // clear the 10s pick cache
        let ctx2 = SelectionContext::new(PICK_CACHE_TTL_MS + 1);
        assert_eq!(group.select(&health2, &ctx2, true).name, "c");
        // c drifts out of tolerance (100 > 60 + 30): the fastest a wins.
        let health3 = table_with(&[("a", true, 60), ("b", true, 100), ("c", true, 100)]);
        group.on_health_check_done();
        let ctx3 = SelectionContext::new(2 * PICK_CACHE_TTL_MS + 2);
        assert_eq!(group.select(&health3, &ctx3, true).name, "a");
    }

    #[test]
    fn url_test_sticky_first_member_does_not_survive() {
        // Reference quirk mirrored: the sticky-node existence scan runs
        // over members[1..], so a sticky node equal to members[0] is
        // treated as "not existing" and replaced by the computed fastest.
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b"]),
        ));
        let ctx = SelectionContext::new(0);
        // a (50) is fastest -> sticky node a (== members[0]).
        let health1 = table_with(&[("a", true, 50), ("b", true, 60)]);
        assert_eq!(group.select(&health1, &ctx, true).name, "a");
        // b becomes fastest (60 < 70): the quirk replaces the sticky node.
        let health2 = table_with(&[("a", true, 70), ("b", true, 60)]);
        group.on_health_check_done();
        let ctx2 = SelectionContext::new(PICK_CACHE_TTL_MS + 1);
        assert_eq!(group.select(&health2, &ctx2, true).name, "b");
    }

    #[test]
    fn url_test_pick_cache_ttl() {
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b"]),
        ));
        let health = table_with(&[("a", true, 100), ("b", true, 50)]);
        let ctx = SelectionContext::new(1_000);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
        // Health changes; within the 10s cache the old pick is reused.
        let health2 = table_with(&[("a", true, 10), ("b", false, 0)]);
        let ctx2 = SelectionContext::new(1_000 + PICK_CACHE_TTL_MS - 1);
        assert_eq!(group.select(&health2, &ctx2, true).name, "b");
        // After the TTL: recompute picks the alive fastest.
        let ctx3 = SelectionContext::new(1_000 + PICK_CACHE_TTL_MS);
        assert_eq!(group.select(&health2, &ctx3, true).name, "a");
    }

    #[test]
    fn url_test_fixed_pin_alive_wins() {
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b"]),
        ));
        let health = table_with(&[("a", true, 500), ("b", true, 10)]);
        group.set_selected("a").unwrap();
        let ctx = SelectionContext::new(0);
        // Fixed alive pin beats the faster member (reference shortcut).
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        // Dead pin: falls through to the min-delay scan.
        let health2 = table_with(&[("a", false, 0), ("b", true, 10)]);
        group.on_health_check_done();
        let ctx2 = SelectionContext::new(PICK_CACHE_TTL_MS + 1);
        assert_eq!(group.select(&health2, &ctx2, true).name, "b");
    }

    // ---- fallback ----

    #[test]
    fn fallback_picks_first_alive_in_order() {
        let mut group = compile_one(GroupSpec::new(
            "f",
            GroupKind::Fallback,
            members(&["a", "b", "c"]),
        ));
        let health = table_with(&[("a", false, 0), ("b", true, 0), ("c", true, 0)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
    }

    #[test]
    fn fallback_all_dead_returns_first_member() {
        let mut group = compile_one(GroupSpec::new(
            "f",
            GroupKind::Fallback,
            members(&["a", "b"]),
        ));
        let health = table_with(&[("a", false, 0), ("b", false, 0)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "a");
    }

    #[test]
    fn fallback_dead_pin_clears_and_continues() {
        let mut group = compile_one(GroupSpec::new(
            "f",
            GroupKind::Fallback,
            members(&["a", "b", "c"]),
        ));
        group.set_selected("a").unwrap();
        // a dead -> pin cleared mid-scan, b alive wins; the pin stays cleared.
        let health = table_with(&[("a", false, 0), ("b", true, 0), ("c", true, 0)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
        assert_eq!(group.selected(), None);
        // The cleared pin does not resurrect: with a alive again, the
        // first-alive scan returns a (reference parity).
        let health2 = table_with(&[("a", true, 0), ("b", true, 0)]);
        assert_eq!(group.select(&health2, &ctx, true).name, "a");
    }

    #[test]
    fn fallback_alive_pin_holds() {
        let mut group = compile_one(GroupSpec::new(
            "f",
            GroupKind::Fallback,
            members(&["a", "b"]),
        ));
        group.set_selected("b").unwrap();
        let health = table_with(&[("a", true, 0), ("b", true, 0)]);
        let ctx = SelectionContext::new(0);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
    }

    #[test]
    fn fallback_pin_absent_from_members_kept_and_falls_back() {
        let mut group = compile_one(GroupSpec::new(
            "f",
            GroupKind::Fallback,
            members(&["a", "b"]),
        ));
        group.force_set("ghost");
        let health = table_with(&[("a", true, 0), ("b", true, 0)]);
        let ctx = SelectionContext::new(0);
        // Reference: the loop never matches the pin -> first member, pin kept.
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        assert_eq!(group.selected(), Some("ghost"));
    }

    // ---- load-balance: round-robin ----

    #[test]
    fn round_robin_advances_on_touch_only() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c"]))
                .with_strategy(LoadBalanceStrategy::RoundRobin),
        );
        let health = table_with(&[("a", true, 0), ("b", true, 0), ("c", true, 0)]);
        let ctx = SelectionContext::new(0);
        // touch=false: capability queries never advance the index.
        assert_eq!(group.select(&health, &ctx, false).name, "a");
        assert_eq!(group.select(&health, &ctx, false).name, "a");
        // touch=true: the dial path advances past the picked member.
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        assert_eq!(group.select(&health, &ctx, true).name, "b");
        assert_eq!(group.select(&health, &ctx, true).name, "c");
        // Wraps around.
        assert_eq!(group.select(&health, &ctx, true).name, "a");
    }

    #[test]
    fn round_robin_skips_dead_and_stalls_when_all_dead() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c"]))
                .with_strategy(LoadBalanceStrategy::RoundRobin),
        );
        let ctx = SelectionContext::new(0);
        // From index 0: a is alive and picked (index advances to 1).
        let health = table_with(&[("a", true, 0), ("b", false, 0), ("c", true, 0)]);
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        // From index 1: b is dead, the scan skips it and picks c.
        assert_eq!(group.select(&health, &ctx, true).name, "c");
        // All dead: the first member is returned and the index does not
        // move (reference: (idx + length) % length == idx).
        let dead = table_with(&[("a", false, 0), ("b", false, 0), ("c", false, 0)]);
        let before = group.rr_index;
        assert_eq!(group.select(&dead, &ctx, true).name, "a");
        assert_eq!(group.rr_index, before);
    }

    // ---- load-balance: consistent hashing ----

    #[test]
    fn consistent_hashing_is_deterministic_per_key() {
        let group_spec = |strategy| {
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c", "d"]))
                .with_strategy(strategy)
        };
        let mut group = compile_one(group_spec(LoadBalanceStrategy::ConsistentHashing));
        let health = table_with(&[
            ("a", true, 0),
            ("b", true, 0),
            ("c", true, 0),
            ("d", true, 0),
        ]);
        let ctx = SelectionContext::new(0).with_host("example.com");
        let first = group.select(&health, &ctx, true);
        // Same key -> same member (repeated calls, cache-free strategy).
        for _ in 0..5 {
            let again = group.select(&health, &ctx, true);
            assert_eq!(again.name, first.name);
        }
        // Different sites distribute across members over a sample. Subdomains
        // of one site share the eTLD+1 key by design (reference parity), so
        // the sample uses distinct registrable domains.
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..50 {
            let host = format!("host{i}.site{i}.example{i}.com");
            let ctx = SelectionContext::new(0).with_host(&host);
            seen.insert(group.select(&health, &ctx, true).name);
        }
        assert!(seen.len() >= 2, "distribution too flat: {seen:?}");
    }

    #[test]
    fn consistent_hashing_falls_back_through_dead_members() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c"]))
                .with_strategy(LoadBalanceStrategy::ConsistentHashing),
        );
        // Only b alive: whatever anchor the jump hash produces, the retry
        // walk or the full scan must land on b.
        let ctx = SelectionContext::new(0).with_host("anchor.example");
        let health = table_with(&[("a", false, 0), ("b", true, 0), ("c", false, 0)]);
        assert_eq!(group.select(&health, &ctx, true).name, "b");
    }

    #[test]
    fn consistent_hashing_all_dead_returns_first_member() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b"]))
                .with_strategy(LoadBalanceStrategy::ConsistentHashing),
        );
        let health = table_with(&[("a", false, 0), ("b", false, 0)]);
        let ctx = SelectionContext::new(0).with_host("x.example");
        assert_eq!(group.select(&health, &ctx, true).name, "a");
    }

    #[test]
    fn consistent_hashing_hash_key_in_user() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c"]))
                .with_strategy(LoadBalanceStrategy::ConsistentHashing)
                .with_hash_key(HashKeyMode::InUser),
        );
        let health = table_with(&[("a", true, 0), ("b", true, 0), ("c", true, 0)]);
        // Same user pins the same member regardless of host.
        let ctx1 = SelectionContext::new(0)
            .with_host("one.example")
            .with_in_user("alice");
        let ctx2 = SelectionContext::new(0)
            .with_host("two.example")
            .with_in_user("alice");
        assert_eq!(
            group.select(&health, &ctx1, true).name,
            group.select(&health, &ctx2, true).name
        );
        // Empty in-user falls back to the strategy key.
        let ctx3 = SelectionContext::new(0)
            .with_host("one.example")
            .with_in_user("");
        let ctx4 = SelectionContext::new(0).with_host("one.example");
        assert_eq!(
            group.select(&health, &ctx3, true).name,
            group.select(&health, &ctx4, true).name
        );
    }

    #[test]
    fn hash_key_extraction_parity() {
        let group = compile_one(GroupSpec::new(
            "lb",
            GroupKind::LoadBalance,
            members(&["a"]),
        ));
        // IP-literal host pins on the host itself.
        let ctx_ip = SelectionContext::new(0).with_host("203.0.113.7");
        assert_eq!(group.key_of(&ctx_ip), "203.0.113.7");
        // Domain host: eTLD+1 via the embedded PSL (reference parity).
        let ctx_host = SelectionContext::new(0).with_host("cdn.example.org");
        assert_eq!(group.key_of(&ctx_host), "example.org");
        // Host that is exactly its public suffix: reference extractor
        // error -> destination address.
        let ctx_bare = SelectionContext::new(0)
            .with_host("co.uk")
            .with_dst_ip("198.51.100.2".parse().unwrap());
        assert_eq!(group.key_of(&ctx_bare), "198.51.100.2");
        // Empty-label host: the same fallthrough.
        let ctx_empty_label = SelectionContext::new(0)
            .with_host("a..b")
            .with_dst_ip("198.51.100.3".parse().unwrap());
        assert_eq!(group.key_of(&ctx_empty_label), "198.51.100.3");
        // No host: destination address.
        let ctx_dst = SelectionContext::new(0).with_dst_ip("198.51.100.3".parse().unwrap());
        assert_eq!(group.key_of(&ctx_dst), "198.51.100.3");
        // Nothing: empty key.
        let ctx_empty = SelectionContext::new(0);
        assert_eq!(group.key_of(&ctx_empty), "");
        // Sticky key: src + eTLD+1 key; absent src is empty (not Go's
        // "invalid" artifact).
        let ctx_sticky = SelectionContext::new(0)
            .with_src_ip("192.0.2.1".parse().unwrap())
            .with_host("www.example.org");
        assert_eq!(
            group.key_with_src_and_dst(&ctx_sticky),
            "192.0.2.1example.org"
        );
        let ctx_no_src = SelectionContext::new(0).with_host("example.org");
        assert_eq!(group.key_with_src_and_dst(&ctx_no_src), "example.org");
    }

    #[test]
    fn consistent_hashing_pins_per_etld1_site() {
        let mut group = compile_one(GroupSpec::new(
            "lb",
            GroupKind::LoadBalance,
            members(&["a", "b", "c", "d"]),
        ));
        let health = table_with(&[
            ("a", true, 0),
            ("b", true, 0),
            ("c", true, 0),
            ("d", true, 0),
        ]);
        // Every subdomain of one registrable domain shares the eTLD+1 key
        // (reference parity) and pins the same member; distinct sites key
        // independently (sampled in consistent_hashing_is_deterministic_per_key).
        let anchor = group
            .select(
                &health,
                &SelectionContext::new(0).with_host("a.example.org"),
                true,
            )
            .name;
        for host in ["b.example.org", "deep.sub.example.org", "example.org"] {
            assert_eq!(
                group
                    .select(&health, &SelectionContext::new(0).with_host(host), true)
                    .name,
                anchor,
                "{host} must pin like the site anchor"
            );
        }
    }

    // ---- load-balance: sticky sessions ----

    #[test]
    fn sticky_sessions_pins_and_survives_dead_anchor() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b", "c", "d"]))
                .with_strategy(LoadBalanceStrategy::StickySessions),
        );
        let ctx = SelectionContext::new(0)
            .with_src_ip("192.0.2.55".parse().unwrap())
            .with_host("session.example");
        let health_all = table_with(&[
            ("a", true, 0),
            ("b", true, 0),
            ("c", true, 0),
            ("d", true, 0),
        ]);
        let first = group.select(&health_all, &ctx, true);
        // Same session key -> same member (LRU hit).
        for _ in 0..5 {
            assert_eq!(group.select(&health_all, &ctx, true).name, first.name);
        }
        // Dead anchor: the salted re-jump walk finds an alive member and
        // re-pins it (the reference caches the moved anchor).
        let health = table_with(&[
            ("a", false, 0),
            ("b", false, 0),
            ("c", true, 0),
            ("d", true, 0),
        ]);
        let moved = group.select(&health, &ctx, true);
        assert!(moved.name == "c" || moved.name == "d");
        // The new anchor is cached: subsequent calls keep it.
        for _ in 0..3 {
            assert_eq!(group.select(&health, &ctx, true).name, moved.name);
        }
    }

    #[test]
    fn sticky_sessions_all_dead_returns_first_and_pins_zero() {
        let mut group = compile_one(
            GroupSpec::new("lb", GroupKind::LoadBalance, members(&["a", "b"]))
                .with_strategy(LoadBalanceStrategy::StickySessions),
        );
        let health = table_with(&[("a", false, 0), ("b", false, 0)]);
        let ctx = SelectionContext::new(0).with_host("x.example");
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        // Reference caches index 0 on total failure.
        let cached = group.sticky.get(fnv1a64("x.example"), 0);
        assert_eq!(cached, Some(0));
    }

    #[test]
    fn sticky_cache_expiry_and_eviction() {
        let mut cache = StickyCache::new();
        // Age expiry: 600s after set.
        cache.set(1, 0, 1_000);
        assert_eq!(cache.get(1, 1_000 + 599), Some(0));
        assert_eq!(cache.get(1, 1_000 + 600), None); // expires <= now
        // Get does not refresh the age (reference updateAgeOnGet=false).
        cache.set(2, 1, 0);
        assert_eq!(cache.get(2, 599), Some(1));
        assert_eq!(cache.get(2, 601), None);
        // Size eviction on insert beyond the cap.
        let mut big = StickyCache::new();
        for key in 0..STICKY_MAX_SIZE as u64 {
            big.set(key, 0, 0);
        }
        assert_eq!(big.entries.len(), STICKY_MAX_SIZE);
        big.set(u64::MAX, 0, 0);
        assert_eq!(big.entries.len(), STICKY_MAX_SIZE);
        // The oldest entry (key 0) was evicted; the newest survives.
        assert!(big.get(0, 0).is_none());
        assert!(big.get(u64::MAX, 0).is_some());
        // Recency: a get moves the entry to the most-recent end, so the
        // next insert evicts the previously oldest live entry.
        let mut recent = StickyCache::new();
        for key in 0..STICKY_MAX_SIZE as u64 {
            recent.set(key, 0, 0);
        }
        assert!(recent.get(0, 0).is_some()); // refresh recency of key 0
        recent.set(u64::MAX, 0, 0); // evicts key 1 now
        assert!(recent.get(0, 0).is_some());
        assert!(recent.get(1, 0).is_none());
    }

    // ---- set_selected ----

    #[test]
    fn set_selected_validation() {
        let mut select = compile_one(GroupSpec::new("s", GroupKind::Select, members(&["a", "b"])));
        assert_eq!(
            select.set_selected("ghost"),
            Err(SetError::MemberNotFound("ghost".into()))
        );
        select.set_selected("b").unwrap();
        assert_eq!(select.selected(), Some("b"));

        let mut lb = compile_one(GroupSpec::new(
            "lb",
            GroupKind::LoadBalance,
            members(&["a"]),
        ));
        assert_eq!(
            lb.set_selected("a"),
            Err(SetError::NotSelectable(GroupKind::LoadBalance))
        );
    }

    #[test]
    fn fnv1a64_known_vectors() {
        // FNV-1a 64 test vectors; the "foobar" value is the well-known
        // published one, the others computed from the algorithm definition.
        assert_eq!(fnv1a64(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64("foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn expected_ranges_exposed_from_spec() {
        let group = compile_one(
            GroupSpec::new("u", GroupKind::UrlTest, members(&["a"]))
                .with_expected_status("200/302"),
        );
        let ranges: &StatusRanges = group.expected_ranges().expect("ranges");
        assert!(ranges.check(200));
        assert!(!ranges.check(404));
    }

    #[test]
    fn error_display_parity() {
        // Group kind vocabulary errors.
        assert_eq!(
            GroupKindError::Removed.to_string(),
            "group type relay was removed; use dialer-proxy chains"
        );
        assert_eq!(
            GroupKindError::Unsupported("smart".to_owned()).to_string(),
            "unsupported group type: smart"
        );
        // Strategy / hash-key vocabulary errors.
        assert_eq!(
            LoadBalanceStrategyError("random".to_owned()).to_string(),
            "unsupported load-balance strategy: random"
        );
        assert_eq!(
            HashKeyModeError("chat".to_owned()).to_string(),
            "unsupported hash-key: chat"
        );
        // Group compilation errors (every arm).
        assert_eq!(
            GroupCompileError::EmptyName.to_string(),
            "group name is required"
        );
        assert_eq!(
            GroupCompileError::DuplicateName("g".to_owned()).to_string(),
            "duplicate group name: g"
        );
        assert_eq!(
            GroupCompileError::EmptyMembers("g".to_owned()).to_string(),
            "group 'g': `use` or `proxies` missing"
        );
        assert_eq!(
            GroupCompileError::BadExpectedStatus {
                group: "g".to_owned(),
                source: crate::health::StatusRangeError::InvalidRange("abc".to_owned()),
            }
            .to_string(),
            "group 'g': invalid range: abc"
        );
        assert_eq!(
            GroupCompileError::HashKeyWithRoundRobin("g".to_owned()).to_string(),
            "group 'g': round-robin does not hash"
        );
        // Selection errors.
        assert_eq!(
            SetError::MemberNotFound("z".to_owned()).to_string(),
            "proxy not exist: z"
        );
        assert_eq!(
            SetError::NotSelectable(GroupKind::LoadBalance).to_string(),
            format!(
                "group type {} cannot be pinned",
                GroupKind::LoadBalance.as_str()
            )
        );
    }

    #[test]
    fn builder_setters_and_explicit_values_survive_compile() {
        // Every non-default setter value survives compilation (zero means
        // "use the reference default"); the accessors expose the result.
        let group = compile_one(
            GroupSpec::new("sel", GroupKind::Select, members(&["a", "b"]))
                .with_url("http://custom.test/probe")
                .with_timeout_ms(1_234)
                .with_interval_secs(77)
                .with_lazy(false)
                .with_max_failed_times(9)
                .with_tolerance(42),
        );
        assert_eq!(group.name(), "sel");
        assert_eq!(group.members(), members(&["a", "b"]).as_slice());
        assert_eq!(group.url(), "http://custom.test/probe");
        assert_eq!(group.timeout_ms(), 1_234);
        assert_eq!(group.interval_secs(), 77);
        assert_eq!(group.tolerance(), 42);
    }

    #[test]
    fn url_test_pick_cache_reset_after_health_check_done() {
        let mut group = compile_one(GroupSpec::new(
            "u",
            GroupKind::UrlTest,
            members(&["a", "b"]),
        ));
        let ctx = SelectionContext::new(0);
        // `a` is fastest: the pick lands in the cache.
        let health = table_with(&[("a", true, 10), ("b", true, 20)]);
        assert_eq!(group.select(&health, &ctx, true).name, "a");
        // Health flips within the pick-cache TTL: the cached choice wins.
        let flipped = table_with(&[("a", true, 50), ("b", true, 5)]);
        assert_eq!(group.select(&flipped, &ctx, true).name, "a");
        // The health-check tail drops the cache; the next pick re-evaluates.
        group.on_health_check_done();
        assert_eq!(group.select(&flipped, &ctx, true).name, "b");
    }

    #[test]
    fn consistent_hashing_full_scan_after_five_dead_attempts() {
        // Members: `a`-`e` dead, `f` alive. Consecutive jump attempts are
        // strongly correlated (the LCG state), so the search uses enough
        // dead members that "all five attempts miss the live one" is
        // common; the selection then falls through to the full scan.
        let mut group = compile_one(
            GroupSpec::new(
                "lb",
                GroupKind::LoadBalance,
                members(&["a", "b", "c", "d", "e", "f"]),
            )
            .with_strategy(LoadBalanceStrategy::ConsistentHashing),
        );
        let health = table_with(&[
            ("a", false, 0),
            ("b", false, 0),
            ("c", false, 0),
            ("d", false, 0),
            ("e", false, 0),
            ("f", true, 0),
        ]);
        let host = (0..1_000_000u32)
            .map(|i| format!("h{i}.example"))
            .find(|host| {
                let key = fnv1a64(host);
                (0..5u64).all(|attempt| {
                    let index = jump_index(jump_hash(key.wrapping_add(attempt), 6));
                    index != 5
                })
            })
            .expect("a host whose five attempts all miss member f exists");
        let ctx = SelectionContext::new(0).with_host(&host);
        assert_eq!(group.select(&health, &ctx, true).name, "f");
    }

    #[test]
    fn sticky_cache_existing_key_expiry_and_sweep() {
        // Direct cache mechanics (the strategy-level tests drive the same
        // paths through selection).
        let mut cache = StickyCache::new();
        // Existing-key branch: a second write refreshes idx and expiry.
        cache.set(7, 1, 0);
        cache.set(7, 2, 10);
        assert_eq!(cache.get(7, 10), Some(2));

        // Get-path expiry: the entry drops itself and triggers a sweep.
        cache.set(30, 0, 0); // expires at 600
        assert_eq!(cache.get(30, 601), None);

        // Set-path sweep walk: key 7 (expires 610) is older than key 20
        // and still live at 601, so the sweep stops at it without reaping
        // anything; key 20 then drops through its own get (get-path
        // expiry). The reap body itself is covered by the dedicated
        // sweep test below.
        cache.set(20, 0, 0); // expires 600
        cache.set(21, 1, 599); // expires 1199
        cache.set(22, 2, 601); // sweep at 601 stops at key 7
        assert_eq!(cache.get(20, 601), None); // drops via its own get
        assert_eq!(cache.get(21, 601), Some(1));
    }

    #[test]
    fn sticky_cache_sweep_drops_expired_oldest() {
        // Set-path sweep reap body: the oldest entry is expired while the
        // next one is not, so exactly the oldest is reaped and the walk
        // stops at the first live entry (maybeDeleteOldest parity).
        let mut cache = StickyCache::new();
        cache.set(1, 0, 0); // expires 600 (oldest)
        cache.set(2, 1, 599); // expires 1199
        cache.set(3, 2, 601); // sweep at 601 reaps key 1, stops at key 2
        assert_eq!(cache.get(1, 601), None);
        assert_eq!(cache.get(2, 601), Some(1));
        assert_eq!(cache.get(3, 601), Some(2));
    }

    #[test]
    fn on_health_check_done_non_url_test_is_noop() {
        // The health-check tail only resets the url-test pick cache;
        // other kinds keep their selection untouched.
        let mut select = compile_one(GroupSpec::new("s", GroupKind::Select, members(&["a", "b"])));
        select.set_selected("b").unwrap();
        select.on_health_check_done();
        assert_eq!(select.selected(), Some("b"));
    }
}
