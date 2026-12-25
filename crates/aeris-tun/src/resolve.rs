//! Deterministic stack resolution with explicit diagnostics (C.1 slice).
//!
//! Policy basis (no silent policy changes — SPECIFICATION §4):
//! - SPECIFICATION: "RIPS по умолчанию после подтверждения стабильности;
//!   при недоступности режимов — явная диагностика, без скрытой смены
//!   политики безопасности".
//! - DEFAULTS: "RIPS после подтверждения стабильности; до этого не
//!   объявлять готовым" — `auto` may prefer RIPS only while stability is
//!   confirmed; before that it resolves to System WITH an explicit
//!   diagnostic naming the reason.
//! - D-04 (as amended): the gvisor/mips lineage is replaced by the own
//!   native RIPS stack; the `mips` spelling maps to RIPS with a note,
//!   and the obligatory MIPS comparison stays a stage-9 activity (C.6),
//!   not a runtime fallback.
//!
//! Resolution never fabricates availability: every input comes through
//! [`StackAvailability`], injected by the runtime/device layer (C.2)
//! with real probes. An unresolvable request fails closed with
//! [`TunError::DeviceUnavailable`] — never a silent downgrade.

use crate::congestion::CongestionParseNote;
use crate::error::TunError;
use crate::stack::{ParseNote, TunStack};

/// Host capability inputs for stack resolution (injected; filled with
/// real probes by the device layer C.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackAvailability {
    /// The System stack can run (TUN device creatable / kernel handoff
    /// ready on this host).
    pub system: bool,
    /// The native RIPS stack is technically usable on this host.
    pub rips: bool,
    /// RIPS stability confirmed (DEFAULTS gate: `auto` may prefer RIPS
    /// only after confirmation; an explicit `rips` request does NOT
    /// require it).
    pub rips_stable: bool,
}

impl Default for StackAvailability {
    /// Fail-closed default: nothing available. The runtime layer must
    /// fill real probe results; an all-false default resolves `auto`
    /// and every explicit request to [`TunError::DeviceUnavailable`].
    fn default() -> Self {
        Self {
            system: false,
            rips: false,
            rips_stable: false,
        }
    }
}

/// Severity of a resolution diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticKind {
    /// Informational note (mapping, selection reason).
    Info,
    /// Warning (a requested mode runs with a documented caveat).
    Warning,
}

/// One explicit diagnostic emitted during stack resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackDiagnostic {
    /// Severity.
    pub kind: DiagnosticKind,
    /// Deterministic human-readable message (English, codebase
    /// convention; never carries secrets — D-35 logging posture).
    pub message: String,
}

/// Outcome of stack resolution: the requested mode, the effective mode
/// and the explicit diagnostics accompanying any non-obvious decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackResolution {
    /// The mode after stack parsing (before availability resolution);
    /// `mips` already mapped to [`TunStack::Rips`].
    pub requested: TunStack,
    /// The effective mode the device layer must run.
    pub resolved: TunStack,
    /// Explicit diagnostics (mapping notes, selection reasons, caveats).
    pub diagnostics: Vec<StackDiagnostic>,
}

fn info(message: impl Into<String>) -> StackDiagnostic {
    StackDiagnostic {
        kind: DiagnosticKind::Info,
        message: message.into(),
    }
}

fn warning(message: impl Into<String>) -> StackDiagnostic {
    StackDiagnostic {
        kind: DiagnosticKind::Warning,
        message: message.into(),
    }
}

/// Resolve a parsed stack request against host availability.
///
/// Deterministic rules:
/// - `system` / `rips` / `mixed` run as requested when their
///   availability holds; a missing half fails closed with an explicit
///   [`TunError::DeviceUnavailable`] (no silent downgrade).
/// - `mixed` additionally warns while RIPS stability is unconfirmed.
/// - `auto` prefers RIPS only when available AND stability-confirmed;
///   otherwise System with a diagnostic naming the reason; with nothing
///   available it fails closed.
/// - The `mips`-mapping note always surfaces as an Info diagnostic.
pub fn resolve_stack(
    requested: TunStack,
    note: ParseNote,
    availability: StackAvailability,
) -> Result<StackResolution, TunError> {
    let mut diagnostics = Vec::new();
    if note == ParseNote::MipsMappedToRips {
        diagnostics.push(info(
            "tun.stack \"mips\" mapped to the native RIPS stack (D-04); \
             the reference MIPS stack is not ported — the obligatory \
             MIPS comparison is a stage-9 activity (C.6)",
        ));
    }

    let resolved = match requested {
        TunStack::System => {
            if !availability.system {
                return Err(TunError::DeviceUnavailable(
                    "system stack requested but unavailable on this host \
                     (TUN device/driver check failed; no silent fallback)"
                        .to_owned(),
                ));
            }
            TunStack::System
        }
        TunStack::Rips => {
            if !availability.rips {
                return Err(TunError::DeviceUnavailable(
                    "rips stack requested but unavailable on this host \
                     (native stack readiness check failed; no silent fallback)"
                        .to_owned(),
                ));
            }
            if !availability.rips_stable {
                diagnostics.push(warning(
                    "RIPS stability is not confirmed (DEFAULTS gate); \
                     proceeding on explicit user request",
                ));
            }
            TunStack::Rips
        }
        TunStack::Mixed => {
            // Mixed = TCP via System + UDP via RIPS: BOTH halves must be
            // available; a partial run would be a silent policy change.
            if !availability.system || !availability.rips {
                let mut reasons = Vec::new();
                if !availability.system {
                    reasons.push("system");
                }
                if !availability.rips {
                    reasons.push("rips");
                }
                return Err(TunError::DeviceUnavailable(format!(
                    "mixed stack requires both halves but {} unavailable \
                     (no silent partial run)",
                    reasons.join(" and ")
                )));
            }
            if !availability.rips_stable {
                diagnostics.push(warning(
                    "RIPS stability is not confirmed (DEFAULTS gate); \
                     the UDP half of mixed runs on explicit user request",
                ));
            }
            TunStack::Mixed
        }
        TunStack::Auto => {
            if availability.rips && availability.rips_stable {
                diagnostics.push(info(
                    "auto resolution: native RIPS stack selected \
                     (available and stability-confirmed)",
                ));
                TunStack::Rips
            } else if availability.system {
                let reason = if availability.rips {
                    "RIPS stability is not confirmed (DEFAULTS gate)"
                } else {
                    "RIPS is unavailable on this host"
                };
                diagnostics.push(info(format!(
                    "auto resolution: System stack selected; {reason} — \
                     explicit diagnostic, no silent policy change \
                     (SPECIFICATION §4)",
                )));
                TunStack::System
            } else {
                return Err(TunError::DeviceUnavailable(
                    "auto resolution failed closed: System stack \
                     unavailable and RIPS unavailable; create a TUN \
                     device or configure an available stack explicitly"
                        .to_owned(),
                ));
            }
        }
    };

    Ok(StackResolution {
        requested,
        resolved,
        diagnostics,
    })
}

/// Diagnostic for a non-obvious congestion-controller resolution (C.4b).
///
/// The `reno` mapping surfaces as an explicit Info diagnostic (the Aeris
/// algorithm set is {cubic, bbr, bbr3} per the owner decision 25.12; the
/// divergence is recorded in PARITY §8). Exact spellings and the
/// documented default carry no diagnostic.
pub fn congestion_note_diagnostic(note: CongestionParseNote) -> Option<StackDiagnostic> {
    match note {
        CongestionParseNote::RenoMappedToCubic => Some(info(
            "tun.congestion-controller \"reno\" mapped to cubic — the Aeris \
             algorithm set is {cubic, bbr, bbr3} (owner decision 25.12); \
             reno is not ported (divergence recorded in PARITY §8)",
        )),
        CongestionParseNote::Exact | CongestionParseNote::AbsentResolvedToCubic => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn avail(system: bool, rips: bool, stable: bool) -> StackAvailability {
        StackAvailability {
            system,
            rips,
            rips_stable: stable,
        }
    }

    fn exact() -> ParseNote {
        ParseNote::Exact
    }

    #[test]
    fn default_availability_is_fail_closed() {
        let availability = StackAvailability::default();
        assert!(!availability.system);
        assert!(!availability.rips);
        assert!(!availability.rips_stable);
        for requested in [
            TunStack::System,
            TunStack::Rips,
            TunStack::Mixed,
            TunStack::Auto,
        ] {
            let err = resolve_stack(requested, exact(), availability)
                .expect_err("nothing available fails closed");
            assert!(
                matches!(err, TunError::DeviceUnavailable(_)),
                "{requested:?}: {err:?}"
            );
        }
    }

    #[test]
    fn explicit_system_runs_when_available() {
        let resolution = resolve_stack(TunStack::System, exact(), avail(true, false, false))
            .expect("system available");
        assert_eq!(resolution.requested, TunStack::System);
        assert_eq!(resolution.resolved, TunStack::System);
        assert!(resolution.diagnostics.is_empty());
    }

    #[test]
    fn explicit_system_fails_closed_when_unavailable() {
        let err = resolve_stack(TunStack::System, exact(), avail(false, true, true))
            .expect_err("system unavailable fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("system stack requested")),
            "{err:?}"
        );
    }

    #[test]
    fn explicit_rips_warns_while_unstable_but_runs() {
        let resolution = resolve_stack(TunStack::Rips, exact(), avail(false, true, false))
            .expect("rips available");
        assert_eq!(resolution.resolved, TunStack::Rips);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(resolution.diagnostics[0].kind, DiagnosticKind::Warning);
        assert!(resolution.diagnostics[0].message.contains("stability"));

        // Confirmed stability: no warning.
        let resolution = resolve_stack(TunStack::Rips, exact(), avail(false, true, true))
            .expect("rips available and stable");
        assert!(resolution.diagnostics.is_empty());
    }

    #[test]
    fn explicit_rips_fails_closed_when_unavailable() {
        let err = resolve_stack(TunStack::Rips, exact(), avail(true, false, false))
            .expect_err("rips unavailable fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("rips stack requested")),
            "{err:?}"
        );
    }

    #[test]
    fn mixed_requires_both_halves() {
        // Both halves available: runs (unstable rips warns).
        let resolution = resolve_stack(TunStack::Mixed, exact(), avail(true, true, true))
            .expect("mixed available");
        assert_eq!(resolution.resolved, TunStack::Mixed);
        assert!(resolution.diagnostics.is_empty());

        let resolution = resolve_stack(TunStack::Mixed, exact(), avail(true, true, false))
            .expect("mixed available, rips unstable");
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(resolution.diagnostics[0].kind, DiagnosticKind::Warning);

        // Missing system half: fails closed naming the missing half.
        let err = resolve_stack(TunStack::Mixed, exact(), avail(false, true, true))
            .expect_err("missing system half fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("system") && msg.contains("mixed stack requires both")),
            "{err:?}"
        );
        // Missing rips half.
        let err = resolve_stack(TunStack::Mixed, exact(), avail(true, false, false))
            .expect_err("missing rips half fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("rips")),
            "{err:?}"
        );
        // Both missing: both named.
        let err = resolve_stack(TunStack::Mixed, exact(), avail(false, false, false))
            .expect_err("nothing fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("system and rips")),
            "{err:?}"
        );
    }

    #[test]
    fn auto_prefers_stable_rips() {
        let resolution =
            resolve_stack(TunStack::Auto, exact(), avail(true, true, true)).expect("auto resolves");
        assert_eq!(resolution.resolved, TunStack::Rips);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(resolution.diagnostics[0].kind, DiagnosticKind::Info);
        assert!(resolution.diagnostics[0].message.contains("RIPS"));
        // RIPS preference does NOT require the System half.
        let resolution = resolve_stack(TunStack::Auto, exact(), avail(false, true, true))
            .expect("auto resolves to rips without system");
        assert_eq!(resolution.resolved, TunStack::Rips);
    }

    #[test]
    fn auto_falls_back_to_system_with_explicit_reason() {
        // RIPS available but unstable -> System + stability reason.
        let resolution = resolve_stack(TunStack::Auto, exact(), avail(true, true, false))
            .expect("auto resolves to system");
        assert_eq!(resolution.resolved, TunStack::System);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("stability is not confirmed")
        );
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("no silent policy change")
        );

        // RIPS unavailable -> System + unavailability reason.
        let resolution = resolve_stack(TunStack::Auto, exact(), avail(true, false, false))
            .expect("auto resolves to system");
        assert_eq!(resolution.resolved, TunStack::System);
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("unavailable on this host")
        );

        // Unstable flag without availability must not matter: rips
        // unavailable wins the reason slot.
        let resolution = resolve_stack(TunStack::Auto, exact(), avail(true, false, true))
            .expect("auto resolves to system");
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("unavailable on this host")
        );
    }

    #[test]
    fn auto_fails_closed_with_nothing_available() {
        let err = resolve_stack(TunStack::Auto, exact(), StackAvailability::default())
            .expect_err("auto fails closed");
        assert!(
            matches!(err, TunError::DeviceUnavailable(ref msg) if msg.contains("auto resolution failed closed")),
            "{err:?}"
        );
    }

    #[test]
    fn mips_note_surfaces_as_info_diagnostic() {
        let resolution = resolve_stack(
            TunStack::Rips,
            ParseNote::MipsMappedToRips,
            avail(false, true, true),
        )
        .expect("rips available");
        assert_eq!(resolution.requested, TunStack::Rips);
        assert_eq!(resolution.diagnostics.len(), 1);
        assert_eq!(resolution.diagnostics[0].kind, DiagnosticKind::Info);
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("\"mips\" mapped")
        );
        assert!(resolution.diagnostics[0].message.contains("D-04"));
    }

    #[test]
    fn mips_note_combines_with_stability_warning() {
        let resolution = resolve_stack(
            TunStack::Rips,
            ParseNote::MipsMappedToRips,
            avail(false, true, false),
        )
        .expect("rips available");
        // Deterministic order: mapping note first, caveat second.
        assert_eq!(resolution.diagnostics.len(), 2);
        assert_eq!(resolution.diagnostics[0].kind, DiagnosticKind::Info);
        assert_eq!(resolution.diagnostics[1].kind, DiagnosticKind::Warning);
    }

    #[test]
    fn auto_with_absent_note_carries_no_mapping_diagnostic() {
        let resolution = resolve_stack(
            TunStack::Auto,
            ParseNote::AbsentResolvedToAuto,
            avail(true, true, true),
        )
        .expect("auto resolves");
        assert_eq!(resolution.resolved, TunStack::Rips);
        // Only the selection note, no mapping note.
        assert_eq!(resolution.diagnostics.len(), 1);
        assert!(
            resolution.diagnostics[0]
                .message
                .contains("auto resolution")
        );
    }

    #[test]
    fn reno_congestion_note_surfaces_as_info_diagnostic() {
        let diagnostic = congestion_note_diagnostic(CongestionParseNote::RenoMappedToCubic)
            .expect("reno mapping carries a diagnostic");
        assert_eq!(diagnostic.kind, DiagnosticKind::Info);
        assert!(diagnostic.message.contains("\"reno\" mapped"));
        assert!(diagnostic.message.contains("PARITY"));
    }

    #[test]
    fn exact_and_absent_congestion_notes_carry_no_diagnostic() {
        assert!(congestion_note_diagnostic(CongestionParseNote::Exact).is_none());
        assert!(congestion_note_diagnostic(CongestionParseNote::AbsentResolvedToCubic).is_none());
    }
}
