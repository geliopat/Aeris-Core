//! TUN stack enum and the reference value mapping (D-04 as amended).
//!
//! Value set parity: the aeris-config schema check (`enum_field_ci`)
//! accepts `system`/`rips`/`mixed`/`auto`/`mips` case-insensitively,
//! because the pinned reference lowercases stack values before matching
//! (`constant/tun.go` `TUNStack.UnmarshalText` resolves through
//! `StackTypeMapping`, whose keys are lowercased names); this parser
//! mirrors the same case-insensitive set plus the two documented
//! absent-spelling resolutions below. `gvisor` is NOT in the accepted
//! set: D-04 replaces the gvisor/mips lineage with the native RIPS stack.

use crate::error::TunError;

/// Approved Aeris TUN stack modes (SPECIFICATION §4, D-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunStack {
    /// Kernel handoff path (reference `system` stack).
    System,
    /// Own native user-space Rust stack (D-04 replacement for the
    /// gvisor/mips lineage; stability-gated as default — DEFAULTS).
    Rips,
    /// TCP via System, UDP via RIPS (reference `mixed`).
    Mixed,
    /// Deterministic resolution with explicit diagnostics
    /// (SPECIFICATION §4; Aeris mode — the reference has no `auto`,
    /// unknown stacks error there).
    Auto,
}

/// How a raw `tun.stack` spelling resolved to a [`TunStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseNote {
    /// Approved spelling (`system`/`rips`/`mixed`/`auto`), any case —
    /// the reference matches case-insensitively (`UnmarshalText`).
    Exact,
    /// `mips` mapped to [`TunStack::Rips`] per D-04 (the FlClashX
    /// reference core emits `mips`; the schema must not reject it, and
    /// the own native stack is its sanctioned replacement).
    MipsMappedToRips,
    /// Absent/empty spelling resolved to [`TunStack::Auto`]. Documented
    /// divergence from the reference default (sing-tun maps `""` to the
    /// MIPS stack): DEFAULTS forbids RIPS-as-default before stability
    /// confirmation, and Auto resolves deterministically with explicit
    /// diagnostics instead of defaulting to an unproven stack.
    AbsentResolvedToAuto,
}

impl TunStack {
    /// Parse the approved value set, case-insensitively (parity with the
    /// reference `TUNStack.UnmarshalText`, which lowercases before
    /// matching, and with the aeris-config `enum_field_ci` shape check);
    /// fail-closed on anything else.
    ///
    /// The empty string is the builder convention for an absent key
    /// (the shape layer rejects an explicit `""` earlier, so only the
    /// absent spelling arrives here) and resolves to [`TunStack::Auto`].
    pub fn parse(value: &str) -> Result<(Self, ParseNote), TunError> {
        match value.to_ascii_lowercase().as_str() {
            "system" => Ok((Self::System, ParseNote::Exact)),
            "rips" => Ok((Self::Rips, ParseNote::Exact)),
            "mixed" => Ok((Self::Mixed, ParseNote::Exact)),
            "auto" => Ok((Self::Auto, ParseNote::Exact)),
            "mips" => Ok((Self::Rips, ParseNote::MipsMappedToRips)),
            "" => Ok((Self::Auto, ParseNote::AbsentResolvedToAuto)),
            _ => Err(TunError::UnknownStack(value.to_owned())),
        }
    }

    /// Canonical YAML spelling (round-trip of [`TunStack::parse`]).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Rips => "rips",
            Self::Mixed => "mixed",
            Self::Auto => "auto",
        }
    }
}

impl std::fmt::Display for TunStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{ParseNote, TunStack};
    use crate::error::TunError;

    #[test]
    fn parse_exact_set() {
        for (value, expected) in [
            ("system", TunStack::System),
            ("rips", TunStack::Rips),
            ("mixed", TunStack::Mixed),
            ("auto", TunStack::Auto),
        ] {
            let (stack, note) = TunStack::parse(value).expect("exact value parses");
            assert_eq!(stack, expected, "{value}");
            assert_eq!(note, ParseNote::Exact, "{value}");
        }
    }

    #[test]
    fn parse_mips_maps_to_rips_with_note() {
        let (stack, note) = TunStack::parse("mips").expect("mips parses");
        assert_eq!(stack, TunStack::Rips);
        assert_eq!(note, ParseNote::MipsMappedToRips);
    }

    #[test]
    fn parse_empty_resolves_to_auto_with_note() {
        let (stack, note) = TunStack::parse("").expect("empty parses");
        assert_eq!(stack, TunStack::Auto);
        assert_eq!(note, ParseNote::AbsentResolvedToAuto);
    }

    #[test]
    fn parse_accepts_case_variants_per_reference_unmarshal() {
        // The pinned reference lowercases stack values before matching
        // (constant/tun.go `TUNStack.UnmarshalText`); a config passing
        // the aeris-config shape check (`enum_field_ci`) must parse
        // identically here.
        for (value, expected, note) in [
            ("System", TunStack::System, ParseNote::Exact),
            ("SyStEm", TunStack::System, ParseNote::Exact),
            ("RIPS", TunStack::Rips, ParseNote::Exact),
            ("MiXeD", TunStack::Mixed, ParseNote::Exact),
            ("AUTO", TunStack::Auto, ParseNote::Exact),
            ("Mips", TunStack::Rips, ParseNote::MipsMappedToRips),
            ("MIPS", TunStack::Rips, ParseNote::MipsMappedToRips),
        ] {
            let (stack, got) = TunStack::parse(value).expect("case variant parses");
            assert_eq!(stack, expected, "{value}");
            assert_eq!(got, note, "{value}");
        }
    }

    #[test]
    fn parse_unknown_fails_closed() {
        // Leading/trailing whitespace is NOT trimmed (the reference does
        // not trim either); only pure value spellings match.
        for value in [
            "gvisor",
            "system2",
            "auto-resolve",
            "0",
            "system system",
            " system",
            "system ",
            "r ips",
        ] {
            let err = TunStack::parse(value).expect_err("unknown rejected");
            assert!(
                matches!(err, TunError::UnknownStack(ref v) if v == value),
                "{value}: {err:?}"
            );
        }
    }

    #[test]
    fn display_round_trips_through_parse() {
        for stack in [
            TunStack::System,
            TunStack::Rips,
            TunStack::Mixed,
            TunStack::Auto,
        ] {
            let text = stack.to_string();
            assert_eq!(text, stack.as_str());
            let (parsed, note) = TunStack::parse(&text).expect("canonical parses");
            assert_eq!(parsed, stack, "{text}");
            assert_eq!(note, ParseNote::Exact, "{text}");
        }
    }
}
