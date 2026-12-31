//! 11-4b — `deferred_apply`: the deferred group-field runtime
//! application + the health-check execution composition (этап 11, закрывает
//! 11-4; D-45 п.3/п.6 рантайм-применение).
//!
//! # Shape
//!
//! 11-1a ([`assemble`](crate::assembly)) parses and stores the deferred
//! group fields ([`DeferredGroupField`](crate::assembly::DeferredGroupField)
//! — `dialer-proxy`, `age-secret-key`; the D-45 п.3 parse+store discipline),
//! 11-4a carries them through the provider rebuild
//! ([`BoundRouting::deferred_group_fields`](crate::provider_runtime::
//! BoundRouting::deferred_group_fields)). This slice is the RUNTIME
//! APPLICATION side, four surfaces:
//!
//! 1. **dialer-proxy — the chain plan.** [`resolve_dialer_chains`] /
//!    [`apply`] resolve the stored `dialer-proxy` values into a
//!    [`DialerChainPlan`]: the group→group chain (intermediate hops +
//!    terminal) with cycle rejection (fail-closed, payload-free errors).
//!    The reference consumption shape (`component/proxydialer/byname.go`):
//!    the chain dialer resolves its target NAME through the tunnel proxy
//!    map (proxies AND groups share the map) and dials through it — a
//!    group target selects its own member (the recursion IS the chain);
//!    an unknown name fails at dial time (`proxyName[%s] not found`).
//!    The Aeris composition owns the NAME resolution (the plan); the
//!    connected dial stays the runtime boundary (Boundaries below).
//! 2. **The chain dial seam (D-54).** [`ChainDialSink`] + [`dial_group`]:
//!    the composition decides the dial SHAPE exactly like the reference
//!    `adapter/outbound/base.go:212-215` — `if DialerProxy != "" →
//!    proxydialer.NewByName(...) else → dialer.NewDialer(...)`: the
//!    resolved chain rides `Some`, the plain path rides `None`. The
//!    этап-12 runtime implements the sink over the production dial stack
//!    (`tun_bridge::VlessTunDialer` + the connect layer); the tests ride
//!    fakes.
//! 3. **age-secret-key — the documented boundary.** The reference
//!    semantics (`component/age/age.go` `DecryptBytes`): the key decrypts
//!    age-armored PAYLOAD FILES (the provider subscription bytes before
//!    `yaml.Unmarshal` — `adapter/provider/provider.go`), validated at
//!    construction (`VeritySecretKeys`, `adapter/provider/provider.go:369-372`
//!    — «invalid age-secret-key»). The GLOBAL keys ride the CLI/env
//!    surface (`main.go:64` — `--age-secret-key` / `CLASH_AGE_SECRET_KEY`).
//!    A GROUP-level `age-secret-key` does NOT exist in the reference (the
//!    `outboundgroup` parser never reads it — Aeris stores it structurally,
//!    D-45 п.3). The runtime application needs the `age` crate — OUT of
//!    the lock graph (DEPENDENCY-POLICY) — and AGENTS §2 forbids
//!    self-written cryptography: the field rides as opaque DATA + the
//!    [`DeferredApplyReport`] count (the boundary is the deliverable).
//! 4. **health-check execution.** [`health_check_due`] / [`check_group`] /
//!    [`check_groups`] / [`finish_health_check`]: the compiled [`Group`]
//!    surfaces (the resolved url / expected-status ranges / timeout /
//!    policy — `GroupSet::compile` already ran `parse_status_spec`, the
//!    D-45 п.6 parsing side) drive the engine round
//!    ([`run_health_round`](aeris_routing::run_health_round)) through the
//!    [`UrlProber`](aeris_routing::UrlProber) seam (D-54 — the integration
//!    layer bridges the prober to the real outbound stack; the engine
//!    stays synchronous). [`health_check_due`] mirrors the reference
//!    `HealthCheck.process` gate (the lazy rule + the running guard + the
//!    1s `singledo` dedup — the engine `HealthState` owns the state);
//!    [`finish_health_check`] mirrors the reference `healthCheck` tail
//!    (the guard/failure-count reset + the url-test pick-cache clear).
//!
//! The п.4 [`HealthCheckSettings`](aeris_reload::HealthCheckSettings) is
//! the PROXY-PROVIDER construction surface — built at parse time from the
//! provider `health-check:` schema block
//! (`aeris-reload/src/provider.rs:617-630`); the GROUP-side health
//! settings are resolved into the compiled [`Group`] by `GroupSet::compile`
//! — this composition consumes the resolved surfaces (a second settings
//! value would duplicate the resolution, AGENTS §3). The provider-side
//! health EXECUTION needs the connection mapping (node parsing — the 11-4a
//! boundary: «Proxy providers stay structural»), so it rides этап 12.
//!
//! # Module choice (связность)
//!
//! A separate module, NOT a `provider_runtime` extension: the п.4
//! provider binding (vehicles/fetcher/geo — D-45 п.4) and the group-field
//! application (D-45 п.3/п.6) are different decision points over
//! different surfaces; `provider_runtime` stays the vehicle-binding
//! owner. The composition recipe (этап-12 caller):
//!
//! ```text
//! let routing = assemble(&doc, user)?;                    // 11-1a
//! let parts = routing.into_parts();                        // 11-1c
//! let applied = apply(&parts.deferred_group_fields, &parts.groups)?; // 11-4b
//! // per dial: dial_group(applied.plan(), group, dst_ip, dst_port, sink)?;
//! // per health tick: health_check_due(group, state, now) →
//! //   check_group(group, table, prober) → finish_health_check(group, state)
//! ```
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **Group-level `dialer-proxy`**: the pinned reference only LOGS
//!   the key (`adapter/outboundgroup/parser.go:68-70` — «The group
//!   [%s] with dialer-proxy configuration is not allowed, please set
//!   it directly on the proxy instead»; the value is ignored, no
//!   error returned). Aeris 11-1a diverges deliberately (deferral
//!   warning + stored value, documented at
//!   [`DeferredField::DialerProxy`](crate::assembly::DeferredField));
//!   12-39 C23a (owner decision — stricter than the reference): the
//!   aeris-config gate REFUSES the key on gated documents, so the
//!   deferral path only reaches ungated adapter usage. This slice
//!   applies the stored value as the chain plan above.
//! - **The runtime dial cycle is этап 12**: the production dialer
//!   (`tun_bridge::VlessTunDialer`) dials NODE names through the connect
//!   layer, and the pipeline resolves groups to members BEFORE the dial —
//!   a chained connection (group selection at dial time + the connect
//!   layer resolving the terminal) is the runtime sink implementation
//!   ([`ChainDialSink`]), not this composition.
//! - **NTP `DialerProxy`**: the reference form is
//!   `ntp/ntp/service.go:40-43` — `var cDialer C.Dialer =
//!   dialer.NewDialer(); if dialerProxy != "" { cDialer =
//!   proxydialer.NewByName(dialerProxy, tunnel) }`. The Aeris
//!   `aeris-ntp` crate owns the socket for the service lifetime (NO
//!   dialer seam — the `aeris-ntp` lib.rs divergence note already defers
//!   the proxy routing); this slice delivers the consumption FORM (the
//!   [`ChainDialSink`] shape + the plan lookup) for the этап-12 NTP
//!   wiring. NO NTP stack is invented here.
//! - **`age-secret-key` runtime application** (see Shape п.3): the age
//!   decryption integration rides the slice that introduces the `age`
//!   dependency (DEPENDENCY-POLICY); until then the field rides as
//!   opaque DATA + the report count.
//! - **The health timer loop is этап 12**: the schedule state rides the
//!   engine [`HealthState`](aeris_routing::HealthState); the loop
//!   (timer → [`health_check_due`] → round →
//!   [`finish_health_check`]) and the probe concurrency (the reference
//!   fans out with limit 10 — the engine round is sequential, the
//!   integration layer owns concurrency) are the runtime owner's job.
//!   The provider-level round ([`check_provider`] — M-11, срез 13)
//!   shares the boundary: the composition exists, the timer loop +
//!   the lazy tick rule + the fan-out (`singledo`) are the этап-12
//!   runtime owner's job.
//! - **Provider-level `proxy`/`dialer-proxy`/`age-secret-key`** (D-45
//!   п.3): the п.4 schema passthrough (11-4a rides `proxy` into the
//!   vehicle request); the connection-mapping application rides этап 12.
//! - **The terminal name resolution**: a terminal that is not a compiled
//!   group is an OPAQUE name (the connect layer owns the proxy node
//!   table — a dial-time failure there is the runtime's, mirroring the
//!   reference `proxyName[%s] not found`).
//!
//! # Failure discipline
//!
//! - Typed, VALUE-FREE errors: [`DeferredApplyError`] variants carry no
//!   payloads — the group names and the field values are DATA (the
//!   [`DeferredGroupField`](crate::assembly::DeferredGroupField)
//!   discipline: warnings/errors carry field identities only).
//! - Determinism (D-54): BTreeMap order everywhere (the plan iteration +
//!   the [`check_groups`] round order — sorted group names); no
//!   randomness; the health clock is injected by the caller (`now_ms` —
//!   the engine discipline).
//! - No panics on input data: every failure path is typed. The single
//!   `expect` in [`check_groups`] is the same-set invariant (the name
//!   iteration and the lookup ride one immutable set — the
//!   `tun_pipeline` precedent).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::IpAddr;

use aeris_routing::{
    Group, GroupSet, HealthState, MemberHealthTable, ProviderHealth, UrlProber, run_health_round,
};

use crate::assembly::{DeferredField, DeferredGroupField};

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Deferred-application failure — typed and VALUE-FREE: the variants
/// carry no payloads at all (the group names and the `dialer-proxy`
/// values are DATA — the [`DeferredGroupField`] discipline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredApplyError {
    /// A `dialer-proxy` chain revisited a group (the cycle — including
    /// the self-chain). The reference has NO cycle detection (the chain
    /// recursion overflows); Aeris fails closed at resolution time.
    DialerChainCycle,
    /// Two `dialer-proxy` entries for one group (the document shape
    /// carries at most one — a duplicate is a caller inconsistency).
    DuplicateDialerProxy,
}

impl fmt::Display for DeferredApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DialerChainCycle => f.write_str("dialer-proxy chain cycle"),
            Self::DuplicateDialerProxy => f.write_str("duplicate dialer-proxy field"),
        }
    }
}

impl std::error::Error for DeferredApplyError {}

// ---------------------------------------------------------------------------
// the dialer-proxy chain plan
// ---------------------------------------------------------------------------

/// One resolved `dialer-proxy` chain: the group the field was written on,
/// the INTERMEDIATE group hops (exclusive of the start, exclusive of the
/// terminal — document names ride as DATA, never diagnostics) and the
/// TERMINAL target name (a compiled group — the dial-time member
/// selection is the runtime's — or an opaque name the connect layer owns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialChain {
    group: String,
    hops: Vec<String>,
    terminal: String,
}

impl DialChain {
    /// The group the `dialer-proxy` field was written on.
    pub fn group(&self) -> &str {
        &self.group
    }

    /// The intermediate group hops, in dial order.
    pub fn hops(&self) -> &[String] {
        &self.hops
    }

    /// The terminal target name (a group name or an opaque connect-layer
    /// name).
    pub fn terminal(&self) -> &str {
        &self.terminal
    }
}

/// The resolved `dialer-proxy` chains, keyed by group name (BTreeMap —
/// deterministic iteration, independent of the document order the
/// deferred list carries).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DialerChainPlan {
    chains: BTreeMap<String, DialChain>,
}

impl DialerChainPlan {
    /// The resolved chain for `group`, or `None` (the plain-dial shape —
    /// the reference `else` branch, base.go:212-215).
    pub fn chain_for(&self, group: &str) -> Option<&DialChain> {
        self.chains.get(group)
    }

    /// The group names with a resolved chain, in deterministic (sorted)
    /// order.
    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.chains.keys().map(String::as_str)
    }

    /// The number of resolved chains.
    pub fn len(&self) -> usize {
        self.chains.len()
    }

    /// Whether no chain resolved.
    pub fn is_empty(&self) -> bool {
        self.chains.is_empty()
    }
}

/// Resolves the stored `dialer-proxy` values into the chain plan over the
/// compiled group set. The walk: the target of a chain is a compiled
/// group WITH its own `dialer-proxy` field → an intermediate hop (follow
/// it); otherwise → the terminal (a group without a field terminates —
/// the dial-time member selection is the runtime's; a non-group name is
/// opaque — the connect layer owns it). A revisit fails closed
/// ([`DeferredApplyError::DialerChainCycle`] — the termination rides the
/// visited set: every iteration either breaks, errors, or consumes a
/// distinct group). A deferred group absent from the compiled set still
/// resolves (the field data is the document's; the plan entry stays inert
/// for the runtime — compiled groups only).
pub fn resolve_dialer_chains(
    deferred: &[DeferredGroupField],
    groups: &GroupSet,
) -> Result<DialerChainPlan, DeferredApplyError> {
    // (1) The targets by group (the duplicate check rides the insert —
    //     the document shape carries at most one dialer-proxy per group).
    let mut targets: BTreeMap<&str, &str> = BTreeMap::new();
    for entry in deferred {
        if entry.field != DeferredField::DialerProxy {
            continue;
        }
        if targets
            .insert(entry.group.as_str(), entry.value.as_str())
            .is_some()
        {
            return Err(DeferredApplyError::DuplicateDialerProxy);
        }
    }
    // (2) The walk per chain (sorted group order — deterministic).
    let mut chains = BTreeMap::new();
    for (group, target) in &targets {
        let mut hops: Vec<String> = Vec::new();
        // The starting group: the self-chain cycles on the first hop.
        let mut visited: Vec<&str> = vec![group];
        let mut current = *target;
        loop {
            if visited.contains(&current) {
                return Err(DeferredApplyError::DialerChainCycle);
            }
            match (groups.get(current), targets.get(current)) {
                (Some(_), Some(next)) => {
                    visited.push(current);
                    hops.push((*current).to_owned());
                    current = *next;
                }
                _ => break,
            }
        }
        chains.insert(
            (*group).to_owned(),
            DialChain {
                group: (*group).to_owned(),
                hops,
                terminal: current.to_owned(),
            },
        );
    }
    Ok(DialerChainPlan { chains })
}

// ---------------------------------------------------------------------------
// the chain dial seam (D-54)
// ---------------------------------------------------------------------------

/// The chain dial sink (D-54): the runtime dial surface that consumes the
/// resolved plan. The seam models the dial DECISION (the reference
/// `NewDialer` if/else — base.go:212-215): `Some(chain)` rides the
/// chained path (the hops in dial order, then the terminal — the sink
/// implementation owns the connection mechanics: the group selection at
/// dial time + the connect-layer terminal resolution), `None` rides the
/// plain path. Fail-closed on any error (`io::Result` — the dialer
/// surface discipline, [`ProxyDialer`](crate::tun_pipeline::ProxyDialer)).
pub trait ChainDialSink {
    /// Dial `dst` through the resolved chain shape (or the plain path).
    fn dial(&mut self, chain: Option<&DialChain>, dst_ip: IpAddr, dst_port: u16) -> io::Result<()>;
}

/// The composition entry of the chain dial: resolves the plan lookup for
/// `group` and hands the shape to the sink. An unknown group resolves to
/// NO chain — the plain path (the reference shape: no `dialer-proxy` →
/// the plain dialer).
pub fn dial_group<S: ChainDialSink>(
    plan: &DialerChainPlan,
    group: &str,
    dst_ip: IpAddr,
    dst_port: u16,
    sink: &mut S,
) -> io::Result<()> {
    sink.dial(plan.chain_for(group), dst_ip, dst_port)
}

// ---------------------------------------------------------------------------
// the application entry + report
// ---------------------------------------------------------------------------

/// The application report (COUNTS only — the values never ride; the
/// [`DeferredGroupField`] discipline): the resolved chain groups + the
/// `age-secret-key` fields carried as the documented boundary
/// (Shape п.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeferredApplyReport {
    dialer_chain_groups: usize,
    age_secret_key_fields: usize,
}

impl DeferredApplyReport {
    /// The groups with a resolved `dialer-proxy` chain.
    pub fn dialer_chain_groups(&self) -> usize {
        self.dialer_chain_groups
    }

    /// The deferred `age-secret-key` fields (the boundary count — the
    /// values ride as opaque DATA, never diagnostics).
    pub fn age_secret_key_fields(&self) -> usize {
        self.age_secret_key_fields
    }
}

/// The applied deferred fields: the chain plan + the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredApply {
    plan: DialerChainPlan,
    report: DeferredApplyReport,
}

impl DeferredApply {
    /// The resolved `dialer-proxy` chain plan.
    pub fn plan(&self) -> &DialerChainPlan {
        &self.plan
    }

    /// The application report (counts only).
    pub fn report(&self) -> &DeferredApplyReport {
        &self.report
    }
}

/// The application entry (11-4b): resolves the `dialer-proxy` chains +
/// counts the boundary-carried `age-secret-key` fields. The deferred
/// list rides the assembly order discipline (document order — 11-1a); the
/// plan is order-independent (BTreeMap).
pub fn apply(
    deferred: &[DeferredGroupField],
    groups: &GroupSet,
) -> Result<DeferredApply, DeferredApplyError> {
    let plan = resolve_dialer_chains(deferred, groups)?;
    let report = DeferredApplyReport {
        dialer_chain_groups: plan.len(),
        age_secret_key_fields: deferred
            .iter()
            .filter(|entry| entry.field == DeferredField::AgeSecretKey)
            .count(),
    };
    Ok(DeferredApply { plan, report })
}

// ---------------------------------------------------------------------------
// the health-check execution composition
// ---------------------------------------------------------------------------

/// One scheduled health-check opportunity for a group (the reference
/// `HealthCheck.process` gate composed from the engine state): the lazy
/// rule + the running guard + the 1s `singledo` dedup
/// ([`HealthState`](aeris_routing::HealthState) owns the state; the timer
/// loop is the этап-12 boundary). `true` engages the round guard — the
/// caller runs [`check_group`] and closes with [`finish_health_check`].
///
/// The gate is the AUTOMATIC schedule only: a `select` group keeps the
/// interval 0 and never auto-checks (the reference semantics); a MANUAL
/// round (API/UI-triggered) rides [`check_group`] directly.
pub fn health_check_due(group: &Group, state: &mut HealthState, now_ms: u64) -> bool {
    state.should_auto_check(&group.policy(), now_ms) && state.begin_health_check(now_ms)
}

/// One health round for one compiled group over the injected prober seam
/// (D-54): the resolved group surfaces drive the engine round
/// ([`run_health_round`](aeris_routing::run_health_round)) — the members
/// in document order, the resolved url (empty resolves to
/// [`DEFAULT_TEST_URL`](aeris_routing::DEFAULT_TEST_URL)), the parsed
/// `expected-status` ranges (the compile-time parse — D-45 п.6) and the
/// resolved timeout.
pub fn check_group(group: &Group, table: &mut MemberHealthTable, prober: &mut dyn UrlProber) {
    run_health_round(
        table,
        prober,
        group.members(),
        group.url(),
        group.expected_ranges(),
        group.timeout_ms(),
    );
}

/// The health round counts (COUNTS only — the values never ride).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthCheckReport {
    groups_checked: usize,
    members_probed: usize,
}

impl HealthCheckReport {
    /// The groups checked.
    pub fn groups_checked(&self) -> usize {
        self.groups_checked
    }

    /// The members probed (the duplicate members count per probe — the
    /// round probes the member list as compiled).
    pub fn members_probed(&self) -> usize {
        self.members_probed
    }
}

/// The health rounds over the whole compiled group set: deterministic
/// order (the sorted group names — the [`GroupSet::names`] discipline),
/// document order within each group.
pub fn check_groups(
    groups: &GroupSet,
    table: &mut MemberHealthTable,
    prober: &mut dyn UrlProber,
) -> HealthCheckReport {
    let mut members_probed = 0;
    for name in groups.names() {
        // The name iteration and the lookup ride one immutable set.
        let group = groups
            .get(name)
            .expect("the name iteration holds the same set");
        members_probed += group.members().len();
        check_group(group, table, prober);
    }
    HealthCheckReport {
        groups_checked: groups.len(),
        members_probed,
    }
}

/// The round tail (the reference `healthCheck` tail composed from the
/// engine surfaces): clears the testing guard + resets the dial-failure
/// count ([`HealthState::end_health_check`]) and clears the url-test pick
/// cache ([`Group::on_health_check_done`]).
pub fn finish_health_check(group: &mut Group, state: &mut HealthState) {
    state.end_health_check();
    group.on_health_check_done();
}

// ---------------------------------------------------------------------------
// provider health-check execution (M-11, срез 13)
// ---------------------------------------------------------------------------

/// One provider health round over the plan axes (M-11 — паритет
/// `HealthCheck.check`/`execute` @ adapter/provider/healthcheck.go:
/// 123-189). Composition discipline — the SAME as the group rounds:
/// one synchronous round over the injected prober seam
/// ([`UrlProber`], D-54); the timer loop + the lazy tick rule + the
/// fan-out (the reference limit 10 + `singledo` 1s) are the этап-12
/// boundary — [`ProviderHealth::auto`]/[`ProviderHealth::lazy`] ride
/// the future loop's schedule.
///
/// Axes (паритет):
///
/// - базовая — собственный URL провайдера (пустой → пропуск,
///   healthcheck.go:151-155), свои ranges, БЕЗ фильтра (:135-136);
/// - оси задач — протакированные группы (M-11): URL + ranges задачи,
///   фильтр ВКЛЮЧЕНИЯ (член зондируется, только если имя матчит
///   хотя бы одно выражение, :157-177), таймаут — собственный
///   (:181 — задачи его не переопределяют).
///
/// Порядок осей: сортировка по URL (D-54; эталонная карта
/// недетерминирована, оси независимы).
pub fn check_provider(
    members: &[String],
    plan: &ProviderHealth,
    table: &mut MemberHealthTable,
    prober: &mut dyn UrlProber,
) -> ProviderHealthReport {
    // Паритет check():124-126 — нет членов, нет раунда.
    if members.is_empty() {
        return ProviderHealthReport::default();
    }
    let mut report = ProviderHealthReport::default();
    // Базовая ось (паритет :135-136).
    if !plan.url().is_empty() {
        run_health_round(
            table,
            prober,
            members,
            plan.url(),
            plan.ranges(),
            plan.timeout_ms(),
        );
        report.axes_probed += 1;
        report.members_probed += members.len();
    }
    // Оси задач (паритет :139-143).
    for task in plan.tasks().values() {
        let probed = task_inclusion(members, &task.filters);
        if probed.is_empty() {
            continue;
        }
        run_health_round(
            table,
            prober,
            &probed,
            &task.url,
            task.ranges.as_ref(),
            plan.timeout_ms(),
        );
        report.axes_probed += 1;
        report.members_probed += probed.len();
    }
    report
}

/// The inclusion filter of one task axis (паритет execute:157-177 —
/// член зондируется, только если имя матчит ХОТЯ БЫ ОДНО выражение;
/// без выражений — все члены). RE2-подмножество + ведущий `(?i)`
/// (прецедент [`group_filter`], D-40); сегмент, не прошедший
/// компиляцию, НЕВОЗМОЖЕН (build_groups скомпилировал ту же строку
/// фильтра fail-closed) — защитный пропуск (прецедент
/// [`expand_use_members`](crate::assembly)); все сегменты невалидны →
/// фильтр отсутствует (зондируются все члены).
fn task_inclusion(members: &[String], filters: &[String]) -> Vec<String> {
    if filters.is_empty() {
        return members.to_vec();
    }
    let compiled: Vec<crate::group_filter::GroupFilter> = filters
        .iter()
        .filter_map(|segment| {
            crate::group_filter::parse(segment, "proxy-groups[].filter")
                .ok()
                .flatten()
        })
        .collect();
    if compiled.is_empty() {
        return members.to_vec();
    }
    members
        .iter()
        .filter(|member| compiled.iter().any(|filter| filter.matches(member)))
        .cloned()
        .collect()
}

/// The provider health round counts (COUNTS only — the values never
/// ride; the [`HealthCheckReport`] discipline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderHealthReport {
    axes_probed: usize,
    members_probed: usize,
}

impl ProviderHealthReport {
    /// The axes probed (the base axis + the task axes with a non-empty
    /// member set).
    pub fn axes_probed(&self) -> usize {
        self.axes_probed
    }

    /// The members probed (a member shared by axes counts per probe).
    pub fn members_probed(&self) -> usize {
        self.members_probed
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: every branch, fakes only — no network/OS)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_routing::{
        DEFAULT_TEST_URL, DEFAULT_TIMEOUT_MS, DialFailureKind, GroupKind, GroupSpec, HealthPolicy,
        ProbeOutcome, SelectionContext, StatusRanges, parse_status_spec,
    };

    // -- fixtures -----------------------------------------------------------

    fn dialer(group: &str, target: &str) -> DeferredGroupField {
        DeferredGroupField {
            group: group.to_owned(),
            field: DeferredField::DialerProxy,
            value: target.to_owned(),
        }
    }

    fn age(group: &str, key: &str) -> DeferredGroupField {
        DeferredGroupField {
            group: group.to_owned(),
            field: DeferredField::AgeSecretKey,
            value: key.to_owned(),
        }
    }

    fn compiled(specs: &[GroupSpec]) -> GroupSet {
        GroupSet::compile(specs).expect("fixture compiles")
    }

    fn select_group(name: &str, members: &[&str]) -> GroupSpec {
        GroupSpec::new(
            name,
            GroupKind::Select,
            members.iter().map(|member| (*member).to_owned()).collect(),
        )
    }

    /// The recording chain dialer (D-54 fake): records the dial shape.
    #[derive(Default)]
    struct RecordingSink {
        dials: Vec<RecordedDial>,
        fail: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct RecordedDial {
        chain: Option<(String, Vec<String>, String)>,
        dst: String,
        port: u16,
    }

    impl ChainDialSink for RecordingSink {
        fn dial(
            &mut self,
            chain: Option<&DialChain>,
            dst_ip: IpAddr,
            dst_port: u16,
        ) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("fixture failure"));
            }
            self.dials.push(RecordedDial {
                chain: chain.map(|chain| {
                    (
                        chain.group().to_owned(),
                        chain.hops().to_vec(),
                        chain.terminal().to_owned(),
                    )
                }),
                dst: dst_ip.to_string(),
                port: dst_port,
            });
            Ok(())
        }
    }

    /// The scripted prober (D-54 fake): canned outcomes per member +
    /// recorded inputs.
    struct ScriptedProber {
        outcomes: Vec<(&'static str, ProbeOutcome)>,
        calls: Vec<(String, String, u64)>,
    }

    impl UrlProber for ScriptedProber {
        fn probe(&mut self, member: &str, url: &str, timeout_ms: u64) -> ProbeOutcome {
            self.calls
                .push((member.to_owned(), url.to_owned(), timeout_ms));
            self.outcomes
                .iter()
                .find(|(name, _)| *name == member)
                .map(|(_, outcome)| *outcome)
                .unwrap_or(ProbeOutcome::Failed)
        }
    }

    fn dst() -> (IpAddr, u16) {
        (IpAddr::from([192, 0, 2, 7]), 443)
    }

    // -- (1) dialer-proxy: chain resolution + cycles (fail-closed) -----------

    #[test]
    fn resolves_a_two_hop_chain() {
        // Alpha → Beta → Gamma (Gamma has no field: the terminal).
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
            select_group("Gamma", &["node-c"]),
        ]);
        let deferred = [dialer("Alpha", "Beta"), dialer("Beta", "Gamma")];
        let plan = resolve_dialer_chains(&deferred, &groups).expect("resolves");
        let alpha = plan.chain_for("Alpha").expect("Alpha chain");
        assert_eq!(alpha.group(), "Alpha");
        assert_eq!(alpha.hops(), ["Beta"]);
        assert_eq!(alpha.terminal(), "Gamma");
        // The intermediate group carries its own (shorter) chain too.
        let beta = plan.chain_for("Beta").expect("Beta chain");
        assert_eq!(beta.hops(), Vec::<String>::new());
        assert_eq!(beta.terminal(), "Gamma");
        assert_eq!(plan.len(), 2);
    }

    #[test]
    fn a_group_terminal_without_a_field_terminates() {
        // Alpha → Beta (a compiled group WITHOUT its own field): the
        // terminal is Beta (the dial-time member selection is the
        // runtime's — the reference group recursion).
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
        ]);
        let plan = resolve_dialer_chains(&[dialer("Alpha", "Beta")], &groups).expect("resolves");
        let alpha = plan.chain_for("Alpha").expect("Alpha chain");
        assert_eq!(alpha.hops(), Vec::<String>::new());
        assert_eq!(alpha.terminal(), "Beta");
    }

    #[test]
    fn a_non_group_target_is_an_opaque_terminal() {
        // The connect layer owns proxy node names: the terminal rides
        // verbatim (the dial-time resolution failure is the runtime's —
        // the reference `proxyName[%s] not found`).
        let groups = compiled(&[select_group("Alpha", &["node-a"])]);
        let plan = resolve_dialer_chains(&[dialer("Alpha", "node-x")], &groups).expect("resolves");
        let alpha = plan.chain_for("Alpha").expect("Alpha chain");
        assert_eq!(alpha.hops(), Vec::<String>::new());
        assert_eq!(alpha.terminal(), "node-x");
    }

    #[test]
    fn rejects_the_self_chain() {
        let groups = compiled(&[select_group("Alpha", &["node-a"])]);
        let err = resolve_dialer_chains(&[dialer("Alpha", "Alpha")], &groups)
            .expect_err("the self-chain cycles");
        assert_eq!(err, DeferredApplyError::DialerChainCycle);
    }

    #[test]
    fn rejects_a_two_group_cycle() {
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
        ]);
        let deferred = [dialer("Alpha", "Beta"), dialer("Beta", "Alpha")];
        let err = resolve_dialer_chains(&deferred, &groups).expect_err("the cycle fails");
        assert_eq!(err, DeferredApplyError::DialerChainCycle);
    }

    #[test]
    fn rejects_a_longer_cycle() {
        // Alpha → Beta → Gamma → Alpha.
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
            select_group("Gamma", &["node-c"]),
        ]);
        let deferred = [
            dialer("Alpha", "Beta"),
            dialer("Beta", "Gamma"),
            dialer("Gamma", "Alpha"),
        ];
        let err = resolve_dialer_chains(&deferred, &groups).expect_err("the cycle fails");
        assert_eq!(err, DeferredApplyError::DialerChainCycle);
    }

    #[test]
    fn rejects_a_duplicate_dialer_proxy_field() {
        let groups = compiled(&[select_group("Alpha", &["node-a"])]);
        let deferred = [dialer("Alpha", "one"), dialer("Alpha", "two")];
        let err = resolve_dialer_chains(&deferred, &groups).expect_err("fails closed");
        assert_eq!(err, DeferredApplyError::DuplicateDialerProxy);
    }

    #[test]
    fn a_deferred_group_absent_from_the_set_still_resolves() {
        // The field data is the document's: the plan entry stays inert
        // for the runtime (compiled groups only), the walk never fails.
        let groups = compiled(&[select_group("Beta", &["node-b"])]);
        let plan = resolve_dialer_chains(&[dialer("Ghost", "Beta")], &groups).expect("resolves");
        let ghost = plan.chain_for("Ghost").expect("Ghost chain");
        assert_eq!(ghost.hops(), Vec::<String>::new());
        assert_eq!(ghost.terminal(), "Beta");
    }

    #[test]
    fn error_diagnostics_carry_no_values() {
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
        ]);
        // The cycle: no group name, no target value.
        let err = resolve_dialer_chains(&[dialer("Alpha", "Alpha")], &groups)
            .expect_err("the self-chain cycles");
        let text = err.to_string();
        assert!(!text.contains("Alpha"));
        assert!(!text.contains("Beta"));
        // The duplicate: no group name, no target values.
        let err = resolve_dialer_chains(
            &[
                dialer("Alpha", "SECRET-TARGET-1"),
                dialer("Alpha", "SECRET-TARGET-2"),
            ],
            &groups,
        )
        .expect_err("the duplicate fails");
        let text = err.to_string();
        assert!(!text.contains("Alpha"));
        assert!(!text.contains("SECRET-TARGET"));
    }

    // -- (2) the chain dial application (composition path + fake dialer) ----

    #[test]
    fn dial_group_rides_the_resolved_chain() {
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
            select_group("Gamma", &["node-c"]),
        ]);
        let plan =
            resolve_dialer_chains(&[dialer("Alpha", "Beta"), dialer("Beta", "Gamma")], &groups)
                .expect("resolves");
        let (dst_ip, dst_port) = dst();
        let mut sink = RecordingSink::default();
        dial_group(&plan, "Alpha", dst_ip, dst_port, &mut sink).expect("dials");
        assert_eq!(
            sink.dials,
            vec![RecordedDial {
                chain: Some((
                    "Alpha".to_owned(),
                    vec!["Beta".to_owned()],
                    "Gamma".to_owned()
                )),
                dst: "192.0.2.7".to_owned(),
                port: 443,
            }]
        );
    }

    #[test]
    fn dial_group_without_a_chain_rides_the_plain_path() {
        // The reference else-branch shape (base.go:212-215): no resolved
        // chain → the plain dial.
        let groups = compiled(&[select_group("Alpha", &["node-a"])]);
        let plan = resolve_dialer_chains(&[dialer("Alpha", "node-x")], &groups).expect("resolves");
        let (dst_ip, dst_port) = dst();
        let mut sink = RecordingSink::default();
        // An UNKEYED group (no chain) rides the plain path.
        dial_group(&plan, "Zulu", dst_ip, dst_port, &mut sink).expect("dials");
        assert_eq!(
            sink.dials,
            vec![RecordedDial {
                chain: None,
                dst: "192.0.2.7".to_owned(),
                port: 443,
            }]
        );
    }

    #[test]
    fn the_sink_failure_propagates() {
        let plan = DialerChainPlan::default();
        let (dst_ip, dst_port) = dst();
        let mut sink = RecordingSink {
            fail: true,
            dials: Vec::new(),
        };
        let err = dial_group(&plan, "Alpha", dst_ip, dst_port, &mut sink).expect_err("fail-closed");
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    // -- (3) age-secret-key: the documented boundary -------------------------

    #[test]
    fn age_secret_key_rides_as_the_boundary_count() {
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
        ]);
        let deferred = [
            dialer("Alpha", "Beta"),
            age("Alpha", "AGE-SECRET-KEY-1"),
            age("Beta", "AGE-SECRET-KEY-2"),
        ];
        let applied = apply(&deferred, &groups).expect("applies");
        // The age fields do NOT affect the chain plan...
        assert_eq!(applied.plan().len(), 1);
        // ...they ride the boundary count (the values never surface).
        assert_eq!(applied.report().age_secret_key_fields(), 2);
        assert_eq!(applied.report().dialer_chain_groups(), 1);
        // The boundary discipline: the report carries counts only — the
        // key values are absent from every diagnostic surface.
        let debug = format!("{:?}", applied.report());
        assert!(!debug.contains("AGE-SECRET-KEY"));
    }

    #[test]
    fn empty_deferred_yields_an_empty_plan_and_zero_report() {
        let groups = compiled(&[select_group("Alpha", &["node-a"])]);
        let applied = apply(&[], &groups).expect("applies");
        assert!(applied.plan().is_empty());
        assert_eq!(applied.plan().groups().count(), 0);
        assert_eq!(applied.report().dialer_chain_groups(), 0);
        assert_eq!(applied.report().age_secret_key_fields(), 0);
    }

    // -- (4) health-check execution (ranges → round, fake prober) -----------

    #[test]
    fn the_round_applies_the_expected_status_ranges() {
        let groups = compiled(&[select_group("Alpha", &["a", "b", "c"])
            .with_url("http://t")
            .with_timeout_ms(3_000)
            .with_expected_status("200/204")]);
        let group = groups.get("Alpha").expect("fixture");
        let mut prober = ScriptedProber {
            outcomes: vec![
                (
                    "a",
                    ProbeOutcome::Alive {
                        delay_ms: 10,
                        status: Some(204),
                    },
                ),
                (
                    "b",
                    ProbeOutcome::Alive {
                        delay_ms: 20,
                        status: Some(404),
                    },
                ),
                ("c", ProbeOutcome::Failed),
            ],
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        check_group(group, &mut table, &mut prober);
        // The resolved url + timeout ride every probe.
        assert_eq!(
            prober.calls,
            vec![
                ("a".to_owned(), "http://t".to_owned(), 3_000),
                ("b".to_owned(), "http://t".to_owned(), 3_000),
                ("c".to_owned(), "http://t".to_owned(), 3_000),
            ]
        );
        // a: 204 inside the ranges → alive with the delay;
        // b: transport ok but 404 outside → the per-URL axis dies (the
        //    reference status-mismatch quirk — health.rs record parity);
        // c: failed.
        assert!(
            table
                .get("a")
                .expect("recorded")
                .alive_for_test_url("http://t")
        );
        assert_eq!(
            table
                .get("a")
                .expect("recorded")
                .last_delay_for_test_url("http://t"),
            10
        );
        assert!(
            !table
                .get("b")
                .expect("recorded")
                .alive_for_test_url("http://t")
        );
        assert!(
            !table
                .get("c")
                .expect("recorded")
                .alive_for_test_url("http://t")
        );
    }

    #[test]
    fn the_round_uses_the_resolved_defaults() {
        // Empty url + zero timeout resolve at compile time.
        let groups = compiled(&[select_group("Alpha", &["a"])]);
        let group = groups.get("Alpha").expect("fixture");
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        check_group(group, &mut table, &mut prober);
        assert_eq!(
            prober.calls,
            vec![(
                "a".to_owned(),
                DEFAULT_TEST_URL.to_owned(),
                DEFAULT_TIMEOUT_MS
            )]
        );
    }

    #[test]
    fn check_groups_orders_deterministically_and_reports_counts() {
        // The document order (Zulu, Alpha, Beta) never leaks: the round
        // order is the sorted group names (BTreeMap discipline).
        let groups = compiled(&[
            select_group("Zulu", &["z1", "z2"]),
            select_group("Alpha", &["a1"]),
            select_group("Beta", &["b1", "b2", "b3"]),
        ]);
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_groups(&groups, &mut table, &mut prober);
        assert_eq!(report.groups_checked(), 3);
        assert_eq!(report.members_probed(), 6);
        let members: Vec<&str> = prober
            .calls
            .iter()
            .map(|(member, _, _)| member.as_str())
            .collect();
        assert_eq!(members, vec!["a1", "b1", "b2", "b3", "z1", "z2"]);
    }

    #[test]
    fn health_check_due_gates_like_the_reference_process() {
        // url-test kinds (the default 300 s interval resolves — a
        // `select` group keeps interval 0 and NEVER auto-checks: the
        // reference semantics the gate mirrors).
        let groups = compiled(&[
            GroupSpec::new("Alpha", GroupKind::UrlTest, vec!["a".to_owned()]),
            GroupSpec::new("Beta", GroupKind::UrlTest, vec!["b".to_owned()]).with_lazy(false),
        ]);
        // Lazy group (the default): untouched → skip.
        let alpha = groups.get("Alpha").expect("fixture");
        let mut state = HealthState::new();
        assert!(!health_check_due(alpha, &mut state, 1_000_000));
        // Touched recently: due + the running guard engages.
        state.touch(999_000);
        assert!(health_check_due(alpha, &mut state, 1_000_000));
        // Running guard: a second begin while testing fails.
        assert!(!health_check_due(alpha, &mut state, 1_000_500));
        state.end_health_check();
        // Dedup window: within 1s of the last start, no new check.
        assert!(!health_check_due(alpha, &mut state, 1_000_800));
        // After the window: allowed (touched recently).
        assert!(health_check_due(alpha, &mut state, 1_002_100));
        // Non-lazy: the schedule gate always passes (untouched).
        let beta = groups.get("Beta").expect("fixture");
        let mut state = HealthState::new();
        assert!(health_check_due(beta, &mut state, 1));
        // Select groups: interval 0 → the lazy gate never passes (the
        // reference gives select groups no automatic health check).
        let select_groups = compiled(&[select_group("Gamma", &["c"])]);
        let gamma = select_groups.get("Gamma").expect("fixture");
        let mut state = HealthState::new();
        state.touch(1_000_000);
        assert!(!health_check_due(gamma, &mut state, 1_000_000));
    }

    #[test]
    fn finish_health_check_clears_the_round_state() {
        // url-test kind (the default 300 s interval — the lazy gate of
        // the round start needs a schedulable group).
        let mut groups = compiled(&[GroupSpec::new(
            "Alpha",
            GroupKind::UrlTest,
            vec!["a".to_owned()],
        )]);
        let mut state = HealthState::new();
        // Four failures inside the window (max 5 — no trigger).
        for now in [100, 200, 300, 400] {
            assert!(!state.on_dial_failed(
                DialFailureKind::Transport,
                &HealthPolicy::default(),
                now
            ));
        }
        // Start a round (touch first for the lazy gate).
        let group = groups.get_mut("Alpha").expect("fixture");
        state.touch(400);
        assert!(health_check_due(group, &mut state, 500));
        // The success reset is suppressed while testing (reference guard).
        state.on_dial_success();
        // The tail clears the guard + resets the failure count.
        finish_health_check(group, &mut state);
        assert!(!state.testing());
        // Post-tail: a stale count would trigger on the FIRST failure
        // (4 + 1 >= 5); the no-trigger proves the reset ran.
        assert!(!state.on_dial_failed(DialFailureKind::Transport, &HealthPolicy::default(), 600));
    }

    #[test]
    fn finish_health_check_clears_the_url_test_pick_cache() {
        // The first selection caches the pick (10s TTL); the health tail
        // clears it so the next selection re-scans (the reference
        // `healthCheck` tail + `ForceSet` reset parity).
        let spec = GroupSpec::new(
            "Alpha",
            GroupKind::UrlTest,
            vec!["a".to_owned(), "b".to_owned()],
        )
        .with_url("http://t");
        let mut groups = compiled(&[spec]);
        let mut table = MemberHealthTable::new();
        table.record(
            "a",
            "http://t",
            ProbeOutcome::Alive {
                delay_ms: 10,
                status: None,
            },
            None,
        );
        table.record(
            "b",
            "http://t",
            ProbeOutcome::Alive {
                delay_ms: 50,
                status: None,
            },
            None,
        );
        let ctx = SelectionContext::new(1_000);
        let group = groups.get_mut("Alpha").expect("fixture");
        assert_eq!(group.select(&table, &ctx, false).name, "a");
        // Health changes: a dies, b becomes the best.
        table.record("a", "http://t", ProbeOutcome::Failed, None);
        // The cached pick survives within the TTL...
        assert_eq!(group.select(&table, &ctx, false).name, "a");
        // ...until the health tail clears it.
        let mut state = HealthState::new();
        finish_health_check(group, &mut state);
        assert_eq!(group.select(&table, &ctx, false).name, "b");
    }

    // -- (4b) provider health rounds (M-11, срез 13) -------------------------

    fn provider_ranges(spec: &str) -> Option<StatusRanges> {
        parse_status_spec(spec).ok().flatten()
    }

    #[test]
    fn empty_members_yield_an_empty_provider_report() {
        // Паритет check():124-126 — нет членов, нет раунда.
        let plan = ProviderHealth::new("http://own", provider_ranges("200"), false, 0, 0, true);
        let members: Vec<String> = Vec::new();
        let mut table = MemberHealthTable::new();
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(report.axes_probed(), 0);
        assert_eq!(report.members_probed(), 0);
        assert!(prober.calls.is_empty());
    }

    #[test]
    fn base_axis_probes_every_member_unfiltered() {
        // Базовая ось (паритет :135-136): свой URL, свои ranges, свой
        // таймаут (дефолт 5000 мс), БЕЗ фильтра — все члены.
        let plan = ProviderHealth::new("http://own", provider_ranges("200/204"), false, 0, 0, true);
        let members = vec!["a1".to_owned(), "b2".to_owned(), "c3".to_owned()];
        let mut prober = ScriptedProber {
            outcomes: vec![
                (
                    "a1",
                    ProbeOutcome::Alive {
                        delay_ms: 10,
                        status: Some(204),
                    },
                ),
                (
                    "b2",
                    ProbeOutcome::Alive {
                        delay_ms: 20,
                        status: Some(404),
                    },
                ),
                ("c3", ProbeOutcome::Failed),
            ],
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(report.axes_probed(), 1);
        assert_eq!(report.members_probed(), 3);
        assert_eq!(
            prober.calls,
            vec![
                ("a1".to_owned(), "http://own".to_owned(), 5_000),
                ("b2".to_owned(), "http://own".to_owned(), 5_000),
                ("c3".to_owned(), "http://own".to_owned(), 5_000),
            ]
        );
        // Ranges базовой оси: a1 (204) жив; b2 (404 вне) мёртв; c3 упал.
        assert!(
            table
                .get("a1")
                .expect("recorded")
                .alive_for_test_url("http://own")
        );
        assert!(
            !table
                .get("b2")
                .expect("recorded")
                .alive_for_test_url("http://own")
        );
        assert!(
            !table
                .get("c3")
                .expect("recorded")
                .alive_for_test_url("http://own")
        );
    }

    #[test]
    fn empty_own_url_skips_the_base_axis() {
        // healthcheck.go:151-155 — пустой свой URL: базовой оси нет.
        let plan = ProviderHealth::new("", None, false, 0, 0, true);
        let members = vec!["a1".to_owned()];
        let mut table = MemberHealthTable::new();
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(report.axes_probed(), 0);
        assert!(prober.calls.is_empty());
    }

    #[test]
    fn task_axes_apply_inclusion_filters_and_the_own_timeout() {
        // Паритет execute:157-181 — фильтр ВКЛЮЧЕНИЯ (член зондируется,
        // только если имя матчит ХОТЯ БЫ ОДНО выражение; частичный
        // RE2-матчинг — паритет `regexp2.MatchString`); таймаут —
        // собственный провайдер (задачи его не переопределяют, :181).
        let mut plan = ProviderHealth::new("", None, false, 0, 7, true);
        plan.register_task("http://task", provider_ranges("204"), "a`c", 60);
        let members = vec![
            "a1".to_owned(),
            "b2".to_owned(),
            "c3".to_owned(),
            "d4".to_owned(),
        ];
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        // Only a1 + c3 (частичный RE2-матч «a»/«c» в именах).
        assert_eq!(
            prober.calls,
            vec![
                ("a1".to_owned(), "http://task".to_owned(), 7_000),
                ("c3".to_owned(), "http://task".to_owned(), 7_000),
            ]
        );
        assert_eq!(report.axes_probed(), 1);
        assert_eq!(report.members_probed(), 2);
    }

    #[test]
    fn task_axes_probe_in_sorted_url_order() {
        // D-54: оси — сортировка по URL (эталонная карта `extra`
        // недетерминирована; оси независимы — итог тот же).
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        plan.register_task("http://z", None, "", 60);
        plan.register_task("http://a", None, "", 60);
        let members = vec!["m".to_owned()];
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(
            prober.calls,
            vec![
                ("m".to_owned(), "http://a".to_owned(), 5_000),
                ("m".to_owned(), "http://z".to_owned(), 5_000),
            ]
        );
        assert_eq!(report.axes_probed(), 2);
        assert_eq!(report.members_probed(), 2);
    }

    #[test]
    fn task_ranges_stay_per_axis() {
        // Per-URL оси независимы: 204 вне базовых «200» (базовая ось
        // мертва), но внутри диапазонов задачи «204» (ось задачи
        // жива) — паритет записи per-URL (health.rs record).
        let mut plan =
            ProviderHealth::new("http://base", provider_ranges("200"), false, 0, 0, true);
        plan.register_task("http://task", provider_ranges("204"), "", 60);
        let members = vec!["m".to_owned()];
        let mut prober = ScriptedProber {
            outcomes: vec![(
                "m",
                ProbeOutcome::Alive {
                    delay_ms: 10,
                    status: Some(204),
                },
            )],
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(report.axes_probed(), 2);
        assert!(
            !table
                .get("m")
                .expect("recorded")
                .alive_for_test_url("http://base")
        );
        assert!(
            table
                .get("m")
                .expect("recorded")
                .alive_for_test_url("http://task")
        );
    }

    #[test]
    fn task_with_uncompilable_filter_probes_every_member() {
        // Защитный путь: сегмент вне RE2-подмножества не компилируется
        // → фильтр отсутствует → зондируются все члены. В реальном
        // потоке невозможно — build_groups компилирует ту же строку
        // фильтра fail-closed (прецедент [`expand_use_members`]).
        let mut plan = ProviderHealth::new("", None, false, 0, 0, true);
        plan.register_task("http://task", None, "(?im)x", 60);
        let members = vec!["a1".to_owned(), "b2".to_owned()];
        let mut prober = ScriptedProber {
            outcomes: Vec::new(),
            calls: Vec::new(),
        };
        let mut table = MemberHealthTable::new();
        let report = check_provider(&members, &plan, &mut table, &mut prober);
        assert_eq!(prober.calls.len(), 2);
        assert_eq!(report.axes_probed(), 1);
        assert_eq!(report.members_probed(), 2);
    }

    // -- (5) determinism (D-54) ----------------------------------------------

    #[test]
    fn resolution_and_report_are_deterministic() {
        let groups = compiled(&[
            select_group("Alpha", &["node-a"]),
            select_group("Beta", &["node-b"]),
            select_group("Gamma", &["node-c"]),
        ]);
        let deferred = [
            dialer("Alpha", "Beta"),
            dialer("Gamma", "Alpha"),
            age("Beta", "KEY"),
        ];
        // Gamma → Alpha → Beta: Alpha is an intermediate hop (its own
        // field rides), Beta terminates (no field of its own).
        let first = apply(&deferred, &groups).expect("applies");
        let second = apply(&deferred, &groups).expect("applies");
        assert_eq!(first.plan(), second.plan());
        assert_eq!(first.report(), second.report());
        // The plan iteration is sorted (BTreeMap discipline) — the
        // document order (Alpha, Gamma) never leaks.
        let names: Vec<&str> = first.plan().groups().collect();
        assert_eq!(names, vec!["Alpha", "Gamma"]);
    }

    // -- (6) regression pins: 11-1a storage + 11-4a surfaces -----------------

    #[test]
    fn assembled_document_deferred_fields_apply_end_to_end() {
        // The 11-1a pin: the document defers BOTH group fields (stored +
        // reported, document order — dialer-proxy before age-secret-key
        // within one group); the 11-4b application consumes the stored
        // surfaces unchanged.
        let doc = aeris_config::ConfigDocument::parse(
            "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
             proxy-groups:\n  - {name: Chain, type: select, proxies: [node-a], dialer-proxy: Via, age-secret-key: AGE-SECRET-KEY-1}\n"
                .to_owned(),
        )
        .expect("fixture document parses");
        let routing = crate::assembly::assemble(&doc, None).expect("assembles");
        // 11-1a pin: the deferred fields ride the assembled surfaces.
        assert_eq!(routing.deferred_group_fields().len(), 2);
        assert_eq!(
            routing.deferred_group_fields()[0].field,
            DeferredField::DialerProxy
        );
        assert_eq!(
            routing.deferred_group_fields()[1].field,
            DeferredField::AgeSecretKey
        );
        // 11-4b application over the assembled group set: the Chain
        // group's dialer-proxy targets the Via group...
        let applied = apply(routing.deferred_group_fields(), routing.groups()).expect("applies");
        // ...which this fixture lacks (no Via group compiled): the
        // terminal rides the opaque name (the connect layer boundary).
        let chain = applied.plan().chain_for("Chain").expect("Chain chain");
        assert_eq!(chain.hops(), Vec::<String>::new());
        assert_eq!(chain.terminal(), "Via");
        assert_eq!(applied.report().dialer_chain_groups(), 1);
        assert_eq!(applied.report().age_secret_key_fields(), 1);
    }

    #[test]
    fn assembled_document_chain_applies_over_compiled_groups() {
        // The same fixture WITH the target group compiled: the hop
        // resolution rides the assembled surfaces end to end.
        // One `proxy-groups` list with both groups (the duplicate
        // top-level key fails the parser — the serde_saphyr guard).
        let doc = aeris_config::ConfigDocument::parse(
            "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
             proxy-groups:\n  - {name: Chain, type: select, proxies: [node-a], dialer-proxy: Via}\n  \
             - {name: Via, type: select, proxies: [node-a]}\n"
                .to_owned(),
        )
        .expect("fixture document parses");
        let routing = crate::assembly::assemble(&doc, None).expect("assembles");
        let applied = apply(routing.deferred_group_fields(), routing.groups()).expect("applies");
        let chain = applied.plan().chain_for("Chain").expect("Chain chain");
        assert_eq!(chain.hops(), Vec::<String>::new());
        assert_eq!(chain.terminal(), "Via");
        // The 11-1a warning discipline stays intact: the deferral
        // warnings ride the assembly report.
        assert_eq!(
            routing
                .warnings()
                .iter()
                .filter(|warning| matches!(
                    warning,
                    crate::assembly::AssemblyWarning::GroupFieldDeferred(_)
                ))
                .count(),
            1
        );
    }
}
