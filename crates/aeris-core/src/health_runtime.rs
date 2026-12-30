//! 12-7 — `health_runtime`: the health-check decision machine (этап 12,
//! стадия 3, направление 2).
//!
//! # Shape
//!
//! The module owns the health-check DECISION machine over the approved
//! composition surfaces — NO gate duplication:
//!
//! - [`extract_groups`] — the snapshot extraction from the applied
//!   document: the group section through the assembly extraction
//!   ([`build_groups`](crate::assembly::build_groups) — the fail-closed
//!   parse, NO duplication) + the reference-default compile;
//! - [`HealthOwner`] — the ReCreate machine (the [`NtpOwner`](
//!   crate::ntp_runtime::NtpOwner) precedent): `apply(GroupSet)` replaces
//!   the snapshot (the provider-rebuild parity — the reference recreates
//!   the health-check entities on every rebuild: `setProxies` →
//!   `Initial()`, `adapter/provider/provider.go:64-111`);
//!   `tick(now_ms, prober)` runs the scheduled rounds over the injected
//!   D-54 prober seam through the EXISTING primitives
//!   ([`health_check_due`] → [`check_group`] → [`finish_health_check`](
//!   crate::deferred_apply::finish_health_check) — the lazy rule + the
//!   running guard + the 1s `singledo` dedup + the round tail).
//!
//! The clock is INJECTED by the caller (the engine discipline: «the
//! health clock is injected by the caller — `now_ms`»).
//!
//! # The AUTO gate (reference parity)
//!
//! The reference starts a ticker ONLY for `auto()` health-check entities
//! (`interval > 0` — `adapter/provider/healthcheck.go:115-117`): `select`
//! groups without an explicit interval have NO ticker at all. The machine
//! mirrors that: `tick` considers ONLY the groups with
//! `policy().interval_secs > 0` (the same predicate the apply report
//! counts). The interval CADENCE itself is the live loop's job (the
//! reference `time.NewTicker(hc.interval)`) — the machine does not
//! duplicate the ticker schedule (the approved gate composition owns the
//! engage decision).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **The production [`UrlProber`] rides the P3-E composition**: a
//!   member probe is a dial through the member's OWN dialer + the HTTP
//!   HEAD (reference `adapter/adapter.go:210-232`); the members are
//!   OPAQUE names (the connect layer owns the proxy table) and the
//!   «document → node templates + TLS» composition does not exist yet.
//!   The injection point: `prober` is a `tick` argument (per-call
//!   injection — the seam stays object-safe).
//! - **`unified-delay` консумпция — вместе с прод-пробером (12-43c
//!   N2, граница-док + решение владельца 31.12 «заранее как
//!   провод»**): точка консумпции эталона — ВТОРАЯ тёплая проба
//!   прод-хелс-замера (`mihomo adapter/adapter.go:259-274` — после
//!   первого успешного диала проба «прогревает» задержку и берёт
//!   UNIFIED (минимальную) из двух замеров). Прод-пайна
//!   [`UrlProber`] в Aeris ОТСУТСТВУЕТ (граница выше — P3-E
//!   композиция), поэтому в 12-43c ключ гейтнут + аксессорен
//!   (`ConfigDocument::unified_delay`) + заранее заведён в
//!   REPORTED-словарь aeris-core (`general_config::
//!   INERT_TOP_LEVEL_KEYS`) как «провод» под фичу (прецедент N6 —
//!   семейство контроллера): честная видимость до появления
//!   прод-пробера (AGENTS §3 — тихих потерь нет). Консумпция
//!   приедет с прод-пробером (P-очередь: «консумпция
//!   unified-delay в P3-E»).
//! - **The fan-out limit 10 is the production prober's internal concern**
//!   (the reference `errgroup.SetLimit(10)` lives INSIDE `check()` —
//!   `adapter/provider/healthcheck.go:131-132`, not in the ticker): the
//!   machine is sequential over the D-54 seam; the integration layer owns
//!   concurrency (the `deferred_apply` Boundaries precedent).
//! - **The live owner thread + the `service_mode` wiring ride the
//!   production prober composition** (logically 12-9 — the reference HC
//!   belongs to the baseProvider, the ticker starts on `Initial()`): a
//!   ticker without a prober is noise, not behaviour (the 12-6c honest-
//!   deferral precedent). The owner-thread shape is the `NtpOwner`
//!   precedent (detached thread + current-thread tokio runtime + channel
//!   snapshot feed).
//! - **The dial-failure escalation** (`onDialFailed` → the immediate
//!   check — `adapter/outboundgroup/groupbase.go:265-300`) rides the
//!   dial composition (the dial path owns the failure reports; the
//!   [`HealthState`](aeris_routing::HealthState) surface is tested at the
//!   engine).
//!
//! # Failure discipline
//!
//! - Typed, VALUE-FREE reports: [`HealthApplyReport`]/[`HealthTickReport`]
//!   carry COUNTS only — the group names, urls and member names are DATA
//!   (the DIAGNOSTICS discipline); the extraction warnings carry field
//!   identities only (the `assembly` precedent).
//! - Determinism (D-54): the group iteration rides the sorted `GroupSet`
//!   name order; the clock is injected; no randomness, no I/O.
//!
//! # The caller's recipe (этап-12 live wiring — the future slice)
//!
//! ```text
//! // per applied snapshot (the service_mode dispatch precedent):
//! let (groups, warnings) = extract_groups(document)?;   // fail-closed
//! owner.apply(groups);                                   // ReCreate
//! // per live tick (the owner thread — ticker cadence parity):
//! owner.tick(now_ms, prober);   // prober — the P3-E composition
//! ```

use std::collections::BTreeMap;

use aeris_config::ConfigDocument;
use aeris_routing::{GroupSet, HealthState, MemberHealth, MemberHealthTable, UrlProber};

use crate::assembly::{AssemblyError, AssemblyWarning, build_groups};
use crate::deferred_apply::{check_group, finish_health_check, health_check_due};

// ---------------------------------------------------------------------------
// the snapshot extraction
// ---------------------------------------------------------------------------

/// Extract the health snapshot from the applied document: the group
/// section through the assembly extraction ([`build_groups`](
/// crate::assembly::build_groups) — the fail-closed parse of the group
/// surfaces, NO duplication) + the reference-default compile
/// ([`GroupSet::compile`]).
///
/// The deferred group fields (`dialer-proxy`/`age-secret-key`) do NOT
/// ride the health snapshot — they belong to the dial composition (the
/// [`deferred_apply`](crate::deferred_apply) surfaces). The warnings
/// carry field identities only (DIAGNOSTICS discipline — never profile
/// values).
///
/// The caller passes a GATED document (the [`RuntimeHost`](
/// crate::runtime_host::RuntimeHost) precedent — parse + structural gate
/// landed before the host stores it); the extraction itself is
/// fail-closed on the group section.
///
/// # Errors
///
/// [`AssemblyError`] when the group section fails the fail-closed parse
/// or the compile rejects a group (field paths only — never profile
/// values).
pub fn extract_groups(
    document: &ConfigDocument,
) -> Result<(GroupSet, Vec<AssemblyWarning>), AssemblyError> {
    let mut warnings = Vec::new();
    let (specs, _deferred) = build_groups(document, &mut warnings)?;
    let groups = GroupSet::compile(&specs).map_err(AssemblyError::GroupCompile)?;
    Ok((groups, warnings))
}

// ---------------------------------------------------------------------------
// the reports (COUNTS only — the DIAGNOSTICS discipline)
// ---------------------------------------------------------------------------

/// The apply report: what the ReCreate replaced (the group names and the
/// urls never ride — they are DATA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthApplyReport {
    groups: usize,
    auto_check_groups: usize,
}

impl HealthApplyReport {
    /// The compiled groups applied.
    #[must_use]
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// The groups with the auto-check schedule engaged (`interval > 0` —
    /// the reference `auto()` predicate; `select` groups without an
    /// explicit interval never engage).
    #[must_use]
    pub fn auto_check_groups(&self) -> usize {
        self.auto_check_groups
    }
}

/// The tick report: what one scheduled tick ran (COUNTS only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HealthTickReport {
    groups_checked: usize,
    members_probed: usize,
}

impl HealthTickReport {
    /// The groups whose round engaged (the due gate passed).
    #[must_use]
    pub fn groups_checked(&self) -> usize {
        self.groups_checked
    }

    /// The member probes the engaged rounds ran (the round probes the
    /// member list as compiled — duplicates count per probe).
    #[must_use]
    pub fn members_probed(&self) -> usize {
        self.members_probed
    }
}

// ---------------------------------------------------------------------------
// the owner machine
// ---------------------------------------------------------------------------

/// The health-check owner (D-54 seam: the prober injects per `tick`
/// call — the production implementation rides the P3-E composition).
///
/// The ReCreate semantics (the provider-rebuild parity): `apply`
/// replaces the snapshot TOGETHER with the per-group schedule states and
/// the member table — the reference recreates the health-check entities
/// on every rebuild, so no history rides a rebuilt snapshot. The
/// change-detection is deliberately ABSENT: the `GroupSet` carries
/// runtime state (`rr_index`/`sticky`/`pick_cache`) — a comparison would
/// be meaningless, and the reference rebuilds on every push anyway.
pub struct HealthOwner {
    groups: Option<GroupSet>,
    states: BTreeMap<String, HealthState>,
    table: MemberHealthTable,
}

impl Default for HealthOwner {
    fn default() -> Self {
        Self {
            groups: None,
            states: BTreeMap::new(),
            table: MemberHealthTable::new(),
        }
    }
}

impl HealthOwner {
    /// An empty owner: no snapshot applied (the honest `None` state —
    /// the `RuntimeHost` precedent).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one compiled snapshot (the ReCreate cycle — the module
    /// docs): the previous groups, schedule states and member table
    /// drop; the new snapshot starts FRESH.
    pub fn apply(&mut self, groups: GroupSet) -> HealthApplyReport {
        // The AUTO predicate (the reference `auto()`: interval > 0) —
        // the same predicate `tick` gates on (one source).
        let auto_check_groups = groups
            .names()
            .filter(|name| {
                groups
                    .get(name)
                    .is_some_and(|group| group.policy().interval_secs > 0)
            })
            .count();
        let applied_groups = groups.len();
        // One schedule state per compiled group (the invariant `tick`
        // relies on); the member table starts fresh (the rebuild parity).
        self.states = groups
            .names()
            .map(|name| ((*name).to_owned(), HealthState::new()))
            .collect();
        self.table = MemberHealthTable::new();
        self.groups = Some(groups);
        HealthApplyReport {
            groups: applied_groups,
            auto_check_groups,
        }
    }

    /// One scheduled tick over the injected prober seam: the AUTO groups
    /// in the sorted name order (D-54 determinism), each through the
    /// approved gate composition ([`health_check_due`] — the lazy rule +
    /// the running guard + the 1s dedup → [`check_group`] →
    /// [`finish_health_check`](crate::deferred_apply::finish_health_check)
    /// — the round tail).
    ///
    /// `None` when no snapshot is applied (the honest empty state);
    /// `Some` otherwise (the engaged counts — zero when no group is due).
    pub fn tick(&mut self, now_ms: u64, prober: &mut dyn UrlProber) -> Option<HealthTickReport> {
        // The AUTO names (sorted — the GroupSet is BTreeMap-backed):
        // collected OWNED before the mutable passes (the borrow split);
        // no snapshot — the honest None.
        let groups = self.groups.as_ref()?;
        let auto_names: Vec<String> = groups
            .names()
            .filter(|name| {
                groups
                    .get(name)
                    .is_some_and(|group| group.policy().interval_secs > 0)
            })
            .map(|name| (*name).to_owned())
            .collect();
        let mut groups_checked = 0;
        let mut members_probed = 0;
        for name in auto_names {
            // The disjoint-field borrows (groups/states/table — the
            // borrow-split discipline of the machine).
            let Some(groups) = self.groups.as_mut() else {
                break;
            };
            // Invariant: `apply` created one state per compiled group.
            let Some(state) = self.states.get_mut(&name) else {
                continue;
            };
            let group = groups
                .get_mut(&name)
                .expect("the name iteration holds the same set");
            if health_check_due(group, state, now_ms) {
                members_probed += group.members().len();
                check_group(group, &mut self.table, prober);
                finish_health_check(group, state);
                groups_checked += 1;
            }
        }
        Some(HealthTickReport {
            groups_checked,
            members_probed,
        })
    }

    /// Whether a snapshot is applied (diagnostics).
    #[must_use]
    pub fn applied(&self) -> bool {
        self.groups.is_some()
    }

    /// The applied group set (the runtime cycles compose over it;
    /// `None` until the first apply).
    #[must_use]
    pub fn groups(&self) -> Option<&GroupSet> {
        self.groups.as_ref()
    }

    /// The recorded member health (diagnostics; `None` — never recorded
    /// in the current snapshot's table).
    #[must_use]
    pub fn member_health(&self, member: &str) -> Option<&MemberHealth> {
        self.table.get(member)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_config::ConfigDocument;
    use aeris_routing::{DEFAULT_TEST_URL, GroupKind, GroupSpec, ProbeOutcome};

    // -- fixtures (D-54: fakes only — no network/OS) -----------------------

    /// The recording fake prober: every probe lands in the journal
    /// (`probe:<member>@<url>`); the outcome rides a per-member script
    /// (absent — alive, 10 ms, status 204).
    struct FakeProber {
        journal: Vec<String>,
        outcomes: BTreeMap<String, ProbeOutcome>,
    }

    impl FakeProber {
        fn new() -> Self {
            Self {
                journal: Vec::new(),
                outcomes: BTreeMap::new(),
            }
        }

        fn with_outcome(mut self, member: &str, outcome: ProbeOutcome) -> Self {
            self.outcomes.insert(member.to_owned(), outcome);
            self
        }

        fn journal(&self) -> &[String] {
            &self.journal
        }
    }

    impl UrlProber for FakeProber {
        fn probe(&mut self, member: &str, url: &str, _timeout_ms: u64) -> ProbeOutcome {
            self.journal.push(format!("probe:{member}@{url}"));
            self.outcomes
                .get(member)
                .copied()
                .unwrap_or(ProbeOutcome::Alive {
                    delay_ms: 10,
                    status: Some(204),
                })
        }
    }

    fn url_test_spec(name: &str, members: &[&str], interval_secs: u64, lazy: bool) -> GroupSpec {
        let mut spec = GroupSpec::new(
            name,
            GroupKind::UrlTest,
            members.iter().map(|member| (*member).to_owned()).collect(),
        );
        spec.interval_secs = interval_secs;
        spec.lazy = lazy;
        spec
    }

    fn select_spec(name: &str, members: &[&str]) -> GroupSpec {
        GroupSpec::new(
            name,
            GroupKind::Select,
            members.iter().map(|member| (*member).to_owned()).collect(),
        )
    }

    fn compiled(specs: &[GroupSpec]) -> GroupSet {
        GroupSet::compile(specs).expect("fixture compiles")
    }

    /// The extraction fixture document (the `proxy-groups` section over
    /// the minimal valid skeleton — the `runtime_host` precedent).
    const DOC: &str = "\
mode: rule
mixed-port: 7890
proxy-groups:
  - name: Auto
    type: url-test
    proxies:
      - alpha
      - beta
    interval: 60
    lazy: false
    dialer-proxy: chain-a
  - name: Manual
    type: select
    proxies:
      - alpha
";

    fn parse_document(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("document parses")
    }

    // -- extraction ---------------------------------------------------------

    #[test]
    fn extract_groups_compiles_the_document_groups() {
        let document = parse_document(DOC);
        let (groups, warnings) = extract_groups(&document).expect("extraction succeeds");
        assert_eq!(groups.len(), 2);
        // The deferred group field (`dialer-proxy` — the reference
        // parse-time error, Aeris defers with a warning): the warning
        // rides the extraction report (field identities only — the
        // value never travels).
        assert_eq!(warnings.len(), 1, "the deferred field reports");
        // The common health options ride the extraction (the interval +
        // the lazy flag — build_groups decodes them).
        let auto = groups.get("Auto").expect("Auto compiled");
        assert_eq!(auto.policy().interval_secs, 60);
        assert!(!auto.policy().lazy);
        // The select default: interval 0 (the compile keeps it — the
        // reference gives select groups no auto health check).
        let manual = groups.get("Manual").expect("Manual compiled");
        assert_eq!(manual.policy().interval_secs, 0);
    }

    #[test]
    fn extract_groups_without_sections_is_empty() {
        let document = parse_document("mode: rule\n");
        let (groups, _warnings) = extract_groups(&document).expect("extraction succeeds");
        assert!(groups.is_empty());
    }

    #[test]
    fn extract_groups_fails_closed_on_a_broken_group() {
        // The group without a name — the fail-closed parse (field paths
        // only — never values).
        let document = parse_document(
            "mode: rule\nproxy-groups:\n  - type: select\n    proxies:\n      - alpha\n",
        );
        assert!(extract_groups(&document).is_err());
    }

    // -- the owner machine ---------------------------------------------------

    #[test]
    fn apply_reports_and_replaces_fresh() {
        let mut owner = HealthOwner::new();
        assert!(!owner.applied());
        let report = owner.apply(compiled(&[
            url_test_spec("Auto", &["alpha", "beta"], 300, false),
            select_spec("Manual", &["alpha"]),
        ]));
        assert_eq!(report.groups(), 2);
        assert_eq!(report.auto_check_groups(), 1, "select never engages");
        assert!(owner.applied());
        assert!(owner.member_health("alpha").is_none(), "fresh table");
    }

    #[test]
    fn tick_before_apply_is_honest_none() {
        let mut owner = HealthOwner::new();
        let mut prober = FakeProber::new();
        assert_eq!(owner.tick(1_000, &mut prober), None);
        assert!(prober.journal().is_empty());
    }

    #[test]
    fn tick_runs_the_due_auto_groups_only() {
        let mut owner = HealthOwner::new();
        owner.apply(compiled(&[
            url_test_spec("Auto", &["alpha", "beta"], 300, false),
            select_spec("Manual", &["alpha"]),
        ]));
        let mut prober = FakeProber::new();
        let report = owner.tick(1_000, &mut prober).expect("snapshot applied");
        assert_eq!(report.groups_checked(), 1, "select never engages");
        assert_eq!(report.members_probed(), 2);
        // The document-order member probes over the resolved url (the
        // empty spec url — the compile default).
        assert_eq!(
            prober.journal(),
            &[
                format!("probe:alpha@{DEFAULT_TEST_URL}"),
                format!("probe:beta@{DEFAULT_TEST_URL}"),
            ]
        );
        // The round tail recorded the member health (the optimistic
        // reference state — alive after a successful probe).
        assert!(
            owner
                .member_health("alpha")
                .is_some_and(|health| health.alive_for_test_url(DEFAULT_TEST_URL))
        );
    }

    #[test]
    fn lazy_untouched_groups_skip_the_tick() {
        // The reference lazy rule (HealthState::should_auto_check):
        // untouched for >= interval → skip.
        let mut owner = HealthOwner::new();
        owner.apply(compiled(&[url_test_spec("Auto", &["alpha"], 300, true)]));
        let mut prober = FakeProber::new();
        // now = 400 s > interval 300 s, last touch = 0 (never): skip.
        let report = owner.tick(400_000, &mut prober).expect("applied");
        assert_eq!(report.groups_checked(), 0);
        // now < interval since the epoch zero touch: the gate passes.
        let report = owner.tick(1_000, &mut prober).expect("applied");
        assert_eq!(report.groups_checked(), 1);
    }

    #[test]
    fn dedup_window_blocks_the_second_tick() {
        // The reference 1s singledo dedup (HealthState::begin_health_check).
        let mut owner = HealthOwner::new();
        owner.apply(compiled(&[url_test_spec("Auto", &["alpha"], 300, false)]));
        let mut prober = FakeProber::new();
        assert_eq!(
            owner
                .tick(1_000, &mut prober)
                .expect("applied")
                .groups_checked(),
            1
        );
        // Within the dedup window: the round does NOT re-engage.
        assert_eq!(
            owner
                .tick(1_500, &mut prober)
                .expect("applied")
                .groups_checked(),
            0
        );
        // After the window: engages again (the finish tail cleared the
        // testing guard — the dedup was the only blocker).
        assert_eq!(
            owner
                .tick(2_001, &mut prober)
                .expect("applied")
                .groups_checked(),
            1
        );
        assert_eq!(prober.journal().len(), 2, "two rounds only");
    }

    #[test]
    fn recreate_resets_the_schedule_state() {
        // The ReCreate parity: a rebuilt snapshot starts FRESH (the
        // dedup window and the lazy touch history do not ride).
        let mut owner = HealthOwner::new();
        owner.apply(compiled(&[url_test_spec("Auto", &["alpha"], 300, false)]));
        let mut prober = FakeProber::new();
        assert_eq!(
            owner
                .tick(1_000, &mut prober)
                .expect("applied")
                .groups_checked(),
            1
        );
        // Rebuild within the dedup window: the state is fresh — the
        // round engages immediately (last_start reset to 0).
        owner.apply(compiled(&[url_test_spec("Auto", &["alpha"], 300, false)]));
        assert_eq!(
            owner
                .tick(1_500, &mut prober)
                .expect("applied")
                .groups_checked(),
            1
        );
        // The member table rebuilt too (the health history does not ride).
        // (The previous round recorded alpha — the fresh table starts
        // empty; after this round it records again.)
        assert!(owner.member_health("alpha").is_some());
    }

    #[test]
    fn failed_probes_record_dead_members() {
        let mut owner = HealthOwner::new();
        owner.apply(compiled(&[url_test_spec(
            "Auto",
            &["alpha", "beta"],
            300,
            false,
        )]));
        let mut prober = FakeProber::new().with_outcome("beta", ProbeOutcome::Failed);
        owner.tick(1_000, &mut prober).expect("applied");
        assert!(
            owner
                .member_health("alpha")
                .is_some_and(|health| health.alive_for_test_url(DEFAULT_TEST_URL))
        );
        assert!(
            !owner
                .member_health("beta")
                .is_some_and(|health| health.alive_for_test_url(DEFAULT_TEST_URL))
        );
    }
}
