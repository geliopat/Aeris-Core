//! TUN congestion-controller enum and the reference value mapping (C.4b).
//!
//! Value set parity: the pinned reference validates the value against the
//! registered mipstack names after lowercasing (sing-tun `NewMipstack` in
//! `stack_mipstack.go`: an empty value passes validation untouched, any
//! other value outside `mipstack.AvailableCongestionControls()` fails with
//! "invalid TCP congestion control"); the registered reference set is
//! {cubic, reno, bbr, bbr3} (mipstack `congestion_api.go` constants). An
//! unregistered name falls back to CUBIC inside mipstack
//! (`newTCPCongestionController`: "invalid internal input retains CUBIC's
//! historical fallback"), so the reference default is cubic.
//!
//! Aeris set per the owner decision (25.12): {cubic, bbr, bbr3}. `reno`
//! exists in the reference but is NOT ported (clean-room scope, D-39/D-40);
//! it maps to [`CongestionAlgorithm::Cubic`] with an explicit diagnostic at
//! the resolve layer — the divergence is recorded in PARITY §8. The Aeris
//! CUBIC implementation carries the HyStart++ startup modifier (RFC 9406)
//! internally; BBR v1 is the internal base of the BBR v3 implementation.

use crate::error::TunError;

/// Aeris TCP congestion-control algorithms (owner decision 25.12: the set
/// is {cubic, bbr, bbr3}).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CongestionAlgorithm {
    /// RFC 9438 CUBIC with the internal HyStart++ startup modifier.
    Cubic,
    /// Model-based BBR v1 (the internal base of the v3 implementation).
    Bbr,
    /// Loss-bounded BBR v3 (draft-cardwell-ccwg-bbr lineage).
    Bbr3,
}

/// How a raw `tun.congestion-controller` spelling resolved to a
/// [`CongestionAlgorithm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CongestionParseNote {
    /// Approved spelling (`cubic`/`bbr`/`bbr3`), any case — the reference
    /// lowercases before matching (sing-tun `NewMipstack`).
    Exact,
    /// `reno` mapped to [`CongestionAlgorithm::Cubic`]: the Aeris set is
    /// {cubic, bbr, bbr3} (owner decision 25.12); reno exists in the
    /// reference (mipstack `CongestionControlReno`) but is not ported —
    /// the divergence is recorded in PARITY §8 and surfaces as an Info
    /// diagnostic at the resolve layer.
    RenoMappedToCubic,
    /// Absent/empty spelling resolved to the documented default
    /// [`CongestionAlgorithm::Cubic`], matching the mipstack historical
    /// CUBIC fallback for unregistered names.
    AbsentResolvedToCubic,
}

impl CongestionAlgorithm {
    /// Parse the approved value set, case-insensitively (parity with the
    /// reference lowercasing in sing-tun `NewMipstack`); fail-closed on
    /// anything else.
    ///
    /// The empty string is the builder convention for an absent key (the
    /// aeris-config shape layer rejects an explicit `""` earlier, so only
    /// the absent spelling arrives here) and resolves to
    /// [`CongestionAlgorithm::Cubic`], matching the mipstack fallback.
    pub fn parse(value: &str) -> Result<(Self, CongestionParseNote), TunError> {
        match value.to_ascii_lowercase().as_str() {
            "cubic" => Ok((Self::Cubic, CongestionParseNote::Exact)),
            "bbr" => Ok((Self::Bbr, CongestionParseNote::Exact)),
            "bbr3" => Ok((Self::Bbr3, CongestionParseNote::Exact)),
            "reno" => Ok((Self::Cubic, CongestionParseNote::RenoMappedToCubic)),
            "" => Ok((Self::Cubic, CongestionParseNote::AbsentResolvedToCubic)),
            _ => Err(TunError::UnknownCongestionController(value.to_owned())),
        }
    }

    /// Canonical YAML spelling (round-trip of [`CongestionAlgorithm::parse`]).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Bbr3 => "bbr3",
        }
    }
}

impl std::fmt::Display for CongestionAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The config→engine mapping (12-43b V5): the YAML-резолвнутый
/// алгоритм едет в `EngineConfig::with_congestion` живой TCP-сессии
/// (`TcpTerminationProfile.congestion` → `admit_new`). Наборы
/// {cubic, bbr, bbr3} ИДЕНТИЧНЫ в обоих слоях (owner decision 25.12 —
/// `aeris-rips` определяет THEIR enum тем же решением), маппинг —
/// тотальный и детерминированный (D-54).
impl From<CongestionAlgorithm> for aeris_rips::congestion::CongestionAlgorithm {
    fn from(value: CongestionAlgorithm) -> Self {
        match value {
            CongestionAlgorithm::Cubic => Self::Cubic,
            CongestionAlgorithm::Bbr => Self::Bbr,
            CongestionAlgorithm::Bbr3 => Self::Bbr3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CongestionAlgorithm, CongestionParseNote};
    use crate::error::TunError;

    #[test]
    fn parse_exact_set() {
        for (value, expected) in [
            ("cubic", CongestionAlgorithm::Cubic),
            ("bbr", CongestionAlgorithm::Bbr),
            ("bbr3", CongestionAlgorithm::Bbr3),
        ] {
            let (algorithm, note) = CongestionAlgorithm::parse(value).expect("exact value parses");
            assert_eq!(algorithm, expected, "{value}");
            assert_eq!(note, CongestionParseNote::Exact, "{value}");
        }
    }

    #[test]
    fn parse_reno_maps_to_cubic_with_note() {
        let (algorithm, note) = CongestionAlgorithm::parse("reno").expect("reno parses");
        assert_eq!(algorithm, CongestionAlgorithm::Cubic);
        assert_eq!(note, CongestionParseNote::RenoMappedToCubic);
    }

    #[test]
    fn parse_empty_resolves_to_default_cubic_with_note() {
        let (algorithm, note) = CongestionAlgorithm::parse("").expect("empty parses");
        assert_eq!(algorithm, CongestionAlgorithm::Cubic);
        assert_eq!(note, CongestionParseNote::AbsentResolvedToCubic);
    }

    #[test]
    fn parse_accepts_case_variants_per_reference_lowercase() {
        // The pinned reference lowercases the value before matching
        // (sing-tun `NewMipstack`); a config passing the aeris-config
        // shape check (`enum_field_ci`) must parse identically here.
        for (value, expected, note) in [
            (
                "Cubic",
                CongestionAlgorithm::Cubic,
                CongestionParseNote::Exact,
            ),
            (
                "CUBIC",
                CongestionAlgorithm::Cubic,
                CongestionParseNote::Exact,
            ),
            ("BBR", CongestionAlgorithm::Bbr, CongestionParseNote::Exact),
            (
                "Bbr3",
                CongestionAlgorithm::Bbr3,
                CongestionParseNote::Exact,
            ),
            (
                "BBR3",
                CongestionAlgorithm::Bbr3,
                CongestionParseNote::Exact,
            ),
            (
                "Reno",
                CongestionAlgorithm::Cubic,
                CongestionParseNote::RenoMappedToCubic,
            ),
            (
                "RENO",
                CongestionAlgorithm::Cubic,
                CongestionParseNote::RenoMappedToCubic,
            ),
        ] {
            let (algorithm, got) = CongestionAlgorithm::parse(value).expect("case variant parses");
            assert_eq!(algorithm, expected, "{value}");
            assert_eq!(got, note, "{value}");
        }
    }

    #[test]
    fn parse_unknown_fails_closed() {
        // Leading/trailing whitespace is NOT trimmed (the reference does
        // not trim either); only pure value spellings match.
        for value in [
            "westwood",
            "bbr2",
            "cubic cubic",
            "0",
            " cubic",
            "cubic ",
            "b-br",
        ] {
            let err = CongestionAlgorithm::parse(value).expect_err("unknown rejected");
            assert!(
                matches!(err, TunError::UnknownCongestionController(ref v) if v == value),
                "{value}: {err:?}"
            );
        }
    }

    #[test]
    fn display_round_trips_through_parse() {
        for algorithm in [
            CongestionAlgorithm::Cubic,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Bbr3,
        ] {
            let text = algorithm.to_string();
            assert_eq!(text, algorithm.as_str());
            let (parsed, note) = CongestionAlgorithm::parse(&text).expect("canonical parses");
            assert_eq!(parsed, algorithm, "{text}");
            assert_eq!(note, CongestionParseNote::Exact, "{text}");
        }
    }

    // 12-43b V5: конфиг→движок маппинг тотальный (наборы {cubic, bbr,
    // bbr3} идентичны — owner decision 25.12).
    #[test]
    fn config_to_engine_mapping_is_total_and_identity() {
        for value in ["cubic", "bbr", "bbr3"] {
            let (config_cc, _) = CongestionAlgorithm::parse(value).expect("approved parses");
            let engine_cc: aeris_rips::congestion::CongestionAlgorithm = config_cc.into();
            assert_eq!(
                engine_cc.as_str(),
                value,
                "{value}: the engine spelling round-trips"
            );
        }
        // reno резолвнут в Cubic на СЛОЕЕ конфига — движок видит
        // именно Cubic (маппинг не потерял ветку).
        let (config_cc, _) = CongestionAlgorithm::parse("reno").expect("reno parses");
        let engine_cc: aeris_rips::congestion::CongestionAlgorithm = config_cc.into();
        assert_eq!(
            engine_cc,
            aeris_rips::congestion::CongestionAlgorithm::Cubic
        );
    }
}
