//! DPI / kill-switch alignment diagnostic (10g-3б-3, D-g16 AMENDED).
//!
//! The alignment model (journal 10g-3б-3 DESIGN, evidence-based):
//!
//! 1. Aeris's OWN legs live at the WFP/AppId layer (TUN-02): the
//!    kill-switch plan carries the invariant transport permit
//!    (`transport_app_id`, highest weight) and the exclusion apps
//!    (`excluded_app_ids`). The DPI packet path knows NOTHING about
//!    them — parity: the reference has NO self-exclusion on Windows
//!    (its only self-protection is the Linux/BSD fwmark bypass +
//!    the impostor pass-through).
//! 2. The capture scope is bounded by the WinDivert filter
//!    (structural clauses: LAN/loopback/impostor/iface) + the
//!    operator exclude lists (matched per packet at the list level,
//!    NEVER compiled into the filter — D-g14 AMENDED).
//! 3. Composition order contract (WFP plan → DPI capture): the
//!    kill-switch plan commits BEFORE the DPI capture starts — the
//!    kill switch must be in force before DPI modifies/re-injects
//!    traffic (no leak window), and the WFP apply is transactional
//!    (fail-closed: a failed plan never reaches the DPI start). The
//!    composition point (stage 11/12 — CLI/service) honours the
//!    contract; this module prepares the diagnostic primitive.
//!
//! «Тихое пересечение запрещено» (D-g16): when both planes are
//! active, their overlap MUST be reported honestly — never silently
//! handled. [`check_alignment`] is the pure, deterministic primitive
//! the composition point feeds and surfaces (the house diagnostics
//! shape: a structured report, no hidden state, no runtime needed —
//! the tests ride without one).
//!
//! Platform-neutral by design: every input is platform-neutral
//! data ([`aeris_tun::KillSwitchMode`], [`CaptureParams`], bools —
//! the `tun_pipeline`/`zapret_outbound` precedent).

use aeris_dpi::capture::CaptureParams;
use aeris_routing::{GroupSet, RuleChain};
use aeris_tun::KillSwitchMode;

/// One honest overlap class between the active planes. A report's
/// order is deterministic: K1, K2, K3 — the declaration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlignmentIntersection {
    /// K1 — the kill switch is OFF while the DPI plane is active:
    /// DPI modifies/re-injects traffic WITHOUT kill-switch
    /// protection. Not an error (an operator choice — the journal
    /// 10g-3б-3 DESIGN); a visibility report instead of silence.
    KillSwitchOffWithDpi,
    /// K2 — a raw capture filter (`--wf-raw`) replaces the auto
    /// filter entirely (parity: the reference skips `wf_make_filter`
    /// — nfqws.c:3481), so the structural LAN/loopback clauses do
    /// NOT apply to the raw filter. An operator may believe the
    /// exclusions still hold — the silent-overlap trap. Report.
    RawFilterBypassesStructural,
    /// K3 — the TUN pipeline carries ZAPRET routing (11-3b: the
    /// payload leg rides the DIRECT-leg dial — the dialer half of the
    /// ZAPRET-outbound) while the DPI capture plane is active: both
    /// planes process the same flow (the packet plane desynchronizes
    /// the connection's packets independently — D-g15). Documented
    /// behaviour + report.
    TunPacketLegWithDpi,
}

/// The plane descriptors the diagnostic reads. All inputs exist at
/// the composition point (stage 11/12); the primitive stays pure
/// and deterministic so the tests ride without a runtime (the
/// `ZapretRuntime`-as-API precedent, D-g21).
#[derive(Clone, Copy, Debug)]
pub struct AlignmentInput<'a> {
    /// The kill-switch mode in force.
    pub kill_switch_mode: KillSwitchMode,
    /// Whether the DPI runtime plane is active (started).
    pub dpi_active: bool,
    /// The DPI capture scope to check (None = the DPI plane carries
    /// no capture of its own).
    pub capture: Option<&'a CaptureParams>,
    /// Whether the TUN pipeline carries ZAPRET routing (the 11-3b
    /// payload leg active — the DIRECT-leg dial attribution).
    pub tun_zapret_leg_active: bool,
}

/// The honest overlap report (deterministic order: K1, K2, K3; an
/// empty report = the planes do not silently intersect).
#[must_use]
pub fn check_alignment(input: &AlignmentInput<'_>) -> Vec<AlignmentIntersection> {
    let mut report = Vec::new();
    // K1 — kill-switch Off + DPI active: DPI traffic runs without
    // kill-switch protection (a visibility report, not an error).
    if input.kill_switch_mode == KillSwitchMode::Off && input.dpi_active {
        report.push(AlignmentIntersection::KillSwitchOffWithDpi);
    }
    // K2 — raw filter + structural clauses expected: the raw
    // filter bypasses the auto-filter build, so the LAN/loopback
    // expectations silently lapse.
    if let Some(capture) = input.capture
        && capture.raw.is_some()
        && (capture.filter_lan || capture.filter_loopback)
    {
        report.push(AlignmentIntersection::RawFilterBypassesStructural);
    }
    // K3 — TUN packet leg + DPI capture: both planes process the
    // same flow (the packet leg is a documented placeholder).
    if input.tun_zapret_leg_active && input.dpi_active {
        report.push(AlignmentIntersection::TunPacketLegWithDpi);
    }
    report
}

/// AUD-T5-15: the K3 CONFIG-LEVEL input — whether the routing
/// surface CAN route flows to the ZAPRET leg: a rule targeting the
/// reserved `ZAPRET` spelling directly, or naming a group whose
/// transitive membership contains it (the runtime expansion
/// discipline 12-22 A1 — nested groups resolve through to the
/// member level; membership cycles fail closed at runtime, so the
/// scan treats a revisit as exhausted). The report errs on the
/// conservative side (visibility, never silence — D-g16);
/// flow-level certainty stays with the pipeline counters
/// (`tcp/udp_zapret_leg_relayed`).
#[must_use]
pub fn tun_zapret_leg_configured(chain: &RuleChain, groups: &GroupSet) -> bool {
    chain
        .rule_targets()
        .iter()
        .any(|target| reaches_zapret(groups, target, &mut Vec::new()))
}

/// The recursive reachability core: the reserved `ZAPRET` spelling
/// ends the walk; a group name descends into its members; anything
/// else (a proxy name, an unknown spelling) never reaches the leg.
fn reaches_zapret(groups: &GroupSet, name: &str, visited: &mut Vec<String>) -> bool {
    if name == "ZAPRET" {
        return true;
    }
    // cycle guard (12-22 A1: a membership cycle fails closed at
    // runtime — a revisit never adds reachability here either)
    if visited.iter().any(|seen| seen == name) {
        return false;
    }
    let Some(group) = groups.get(name) else {
        return false;
    };
    visited.push(name.to_owned());
    group
        .members()
        .iter()
        .any(|member| reaches_zapret(groups, member, visited))
}

// ---------------------------------------------------------------------------
// tests (D-g16: every class fires on its own input; the combined
// input reports all three in the deterministic order; the clean
// input reports nothing)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A capture scope over the structural-clause flags + the raw
    /// filter (the other fields stay at the parity defaults).
    fn capture(raw: Option<&str>, lan: bool, loopback: bool) -> CaptureParams {
        CaptureParams {
            raw: raw.map(str::to_owned),
            filter_lan: lan,
            filter_loopback: loopback,
            ..Default::default()
        }
    }

    fn input<'a>(
        mode: KillSwitchMode,
        dpi_active: bool,
        capture: Option<&'a CaptureParams>,
        tun_leg: bool,
    ) -> AlignmentInput<'a> {
        AlignmentInput {
            kill_switch_mode: mode,
            dpi_active,
            capture,
            tun_zapret_leg_active: tun_leg,
        }
    }

    #[test]
    fn clean_input_reports_nothing() {
        // Kill switch on + DPI without the traps + no TUN leg.
        let cap = capture(None, true, true);
        let report = check_alignment(&input(KillSwitchMode::ProxyOnly, true, Some(&cap), false));
        assert!(report.is_empty(), "чистый вход: {report:?}");
    }

    #[test]
    fn k1_kill_switch_off_with_dpi_is_reported() {
        // Off + DPI активен → K1 (видимость вместо молчания).
        let report = check_alignment(&input(KillSwitchMode::Off, true, None, false));
        assert_eq!(report, vec![AlignmentIntersection::KillSwitchOffWithDpi]);
        // Off + DPI НЕ активен → чисто (защита не нужна — DPI нет).
        let report = check_alignment(&input(KillSwitchMode::Off, false, None, false));
        assert!(report.is_empty());
    }

    #[test]
    fn k2_raw_filter_with_structural_clauses_is_reported() {
        // raw + filter_lan → K2 (ловушка тихого пересечения).
        let cap = capture(Some("ip.Version == 4"), true, false);
        let report = check_alignment(&input(KillSwitchMode::Strict, true, Some(&cap), false));
        assert_eq!(
            report,
            vec![AlignmentIntersection::RawFilterBypassesStructural]
        );
        // loopback-клауза тоже ловится.
        let cap = capture(Some("true"), false, true);
        let report = check_alignment(&input(KillSwitchMode::Strict, true, Some(&cap), false));
        assert_eq!(
            report,
            vec![AlignmentIntersection::RawFilterBypassesStructural]
        );
        // raw + обе клаузы ЛОЖНЫ → чисто (ожиданий нет).
        let cap = capture(Some("true"), false, false);
        let report = check_alignment(&input(KillSwitchMode::Strict, true, Some(&cap), false));
        assert!(report.is_empty());
        // БЕЗ raw (авто-фильтр) → структурные клаузы действуют →
        // чисто.
        let cap = capture(None, true, true);
        let report = check_alignment(&input(KillSwitchMode::Strict, true, Some(&cap), false));
        assert!(report.is_empty());
    }

    #[test]
    fn k3_tun_packet_leg_with_dpi_is_reported() {
        // TUN-нога ZAPRET + DPI активен → K3.
        let report = check_alignment(&input(KillSwitchMode::ProxyOnly, true, None, true));
        assert_eq!(report, vec![AlignmentIntersection::TunPacketLegWithDpi]);
        // TUN-нога + DPI НЕ активен → чисто (обработки нет).
        let report = check_alignment(&input(KillSwitchMode::ProxyOnly, false, None, true));
        assert!(report.is_empty());
    }

    #[test]
    fn combined_input_reports_all_three_in_order() {
        // Комбинированный вход: все три класса — детерминированный
        // порядок K1, K2, K3.
        let cap = capture(Some("true"), true, true);
        let report = check_alignment(&input(KillSwitchMode::Off, true, Some(&cap), true));
        assert_eq!(
            report,
            vec![
                AlignmentIntersection::KillSwitchOffWithDpi,
                AlignmentIntersection::RawFilterBypassesStructural,
                AlignmentIntersection::TunPacketLegWithDpi,
            ]
        );
    }

    // -- AUD-T5-15: K3 конфигурационный вход (`tun_zapret_leg_configured`) --

    use aeris_routing::{ChainRule, GroupKind, GroupSet, GroupSpec, RuleProviderSet, RuleSource};
    use std::collections::BTreeMap;

    /// Цепь из ONE правила `IP-CIDR,203.0.113.0/24,<target>`.
    fn chain_with(target: &str) -> RuleChain {
        RuleChain::compile(
            &[ChainRule::new(
                format!("IP-CIDR,203.0.113.0/24,{target}"),
                RuleSource::Provider,
            )],
            &BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("chain compiles")
    }

    /// Набор групп: `name -> members` (select).
    fn groups_of(specs: &[(&str, Vec<&str>)]) -> GroupSet {
        GroupSet::compile(
            &specs
                .iter()
                .map(|(name, members)| {
                    GroupSpec::new(
                        *name,
                        GroupKind::Select,
                        members.iter().map(|m| m.to_string()).collect(),
                    )
                })
                .collect::<Vec<_>>(),
        )
        .expect("groups compile")
    }

    #[test]
    fn k3_config_input_direct_target() {
        // Прямая цель ZAPRET → нога сконфигурирована.
        let chain = chain_with("ZAPRET");
        let groups = groups_of(&[]);
        assert!(tun_zapret_leg_configured(&chain, &groups));
        // Чистая цель (прокси) → нет.
        let chain = chain_with("proxy-a");
        assert!(!tun_zapret_leg_configured(&chain, &groups));
    }

    #[test]
    fn k3_config_input_group_mediated() {
        let groups = groups_of(&[("g1", vec!["ZAPRET"]), ("g2", vec!["node-a", "node-b"])]);
        // Правило → группа g1 (содержит ZAPRET) → нога есть.
        let chain = chain_with("g1");
        assert!(tun_zapret_leg_configured(&chain, &groups));
        // Правило → группа g2 (без ZAPRET) → ноги нет.
        let chain = chain_with("g2");
        assert!(!tun_zapret_leg_configured(&chain, &groups));
    }

    #[test]
    fn k3_config_input_nested_group_and_cycle_safety() {
        // Вложенная Reachability: g-outer → g-inner → ZAPRET.
        let groups = groups_of(&[("g-outer", vec!["g-inner"]), ("g-inner", vec!["ZAPRET"])]);
        let chain = chain_with("g-outer");
        assert!(tun_zapret_leg_configured(&chain, &groups));

        // Цикл членства (g-a → g-b → g-a, без ZAPRET) — обход
        // завершается (не зацикливается), reachability нет.
        let cyclic = groups_of(&[("g-a", vec!["g-b"]), ("g-b", vec!["g-a"])]);
        let chain = chain_with("g-a");
        assert!(!tun_zapret_leg_configured(&chain, &cyclic));
    }

    #[test]
    fn k3_config_input_subrule_payload_target() {
        // SUB-RULE: вкладная цель ZAPRET ловится рекурсией
        // `rule_targets` (имя набора — метка, не цель).
        let mut sub_rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
        sub_rules.insert(
            "set-a".to_owned(),
            vec!["DOMAIN-SUFFIX,example,ZAPRET".to_owned()],
        );
        let chain = RuleChain::compile(
            &[ChainRule::new(
                "SUB-RULE,(DOMAIN-SUFFIX,example),set-a".to_owned(),
                RuleSource::Provider,
            )],
            &sub_rules,
            &RuleProviderSet::new(),
        )
        .expect("chain with sub-rule compiles");
        let groups = groups_of(&[]);
        assert!(tun_zapret_leg_configured(&chain, &groups));
    }
}
