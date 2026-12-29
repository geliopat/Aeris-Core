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
}
