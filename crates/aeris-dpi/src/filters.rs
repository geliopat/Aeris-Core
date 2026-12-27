//! Port/ICMP/IP-proto filter grammar — parity with `filter.c` /
//! `filter.h` @ `b2be05b5b98` (`pf_parse`/`pf_match`,
//! `icf_parse`/`icf_match`, `ipp_parse`/`ipp_match`).

use crate::error::DpiError;

/// Port filter (parity `port_filter`). Grammar: `*` (all ports),
/// optional `~` negation prefix, `port` or `port1-port2`
/// (0..=65535, `port1 <= port2`); trailing junk rejected (parity
/// `sscanf("%u%c") == 1`). Special case (parity): literal port `0`
/// (`from == 0 && to == 0`) becomes a deny-all filter (`neg = true`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortFilter {
    pub from: u16,
    pub to: u16,
    pub neg: bool,
}

impl PortFilter {
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        let invalid = |v: &str| DpiError::InvalidValue {
            option: "--filter-tcp/--filter-udp/--wf-*",
            value: v.to_owned(),
            reason: "port filter grammar: [*][~]port[-port]",
        };
        if s == "*" {
            // parity: "*" -> from=1, to=0xFFFF, neg=false
            return Ok(Self {
                from: 1,
                to: 0xFFFF,
                neg: false,
            });
        }
        let (mut neg, rest) = match s.strip_prefix('~') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (from, to) = if let Some(range) = rest.split_once('-') {
            let (a, b) = (range.0, range.1);
            // parity: sscanf "%u-%u%c" == 2 — both numbers, no junk
            let a = parse_uint_exact(a)?;
            let b = parse_uint_exact(b)?;
            if a > 65535 || b > 65535 || a > b {
                return Err(invalid(s));
            }
            (a as u16, b as u16)
        } else {
            // parity: sscanf "%u%c" == 1 — single number, no junk
            let v = parse_uint_exact(rest)?;
            if v > 65535 {
                return Err(invalid(s));
            }
            (v as u16, v as u16)
        };
        // parity: deny-all case — literal port 0
        if from == 0 && to == 0 {
            neg = true;
        }
        Ok(Self { from, to, neg })
    }

    /// Parity `parse_pf_list`: comma-separated elements; every
    /// element must parse (empty element — including a trailing
    /// comma — is an error).
    pub fn parse_list(s: &str) -> Result<Vec<Self>, DpiError> {
        s.split(',')
            .map(PortFilter::parse)
            .collect::<Result<Vec<Self>, _>>()
    }

    /// Parity `pf_match`: `port && (((!from && !to) || (port>=from &&
    /// port<=to)) ^ neg)`.
    pub fn matches(self, port: u16) -> bool {
        port != 0
            && (((self.from == 0 && self.to == 0) || (port >= self.from && port <= self.to))
                ^ self.neg)
    }
}

/// Strict unsigned integer: digits only, no junk, no sign, no empty
/// (tighter than `sscanf("%u")` which accepts signs — divergence
/// recorded; reference strategies never feed signs here).
fn parse_uint_exact(s: &str) -> Result<u64, DpiError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DpiError::InvalidValue {
            option: "--filter-tcp/--filter-udp/--wf-*",
            value: s.to_owned(),
            reason: "expected unsigned integer",
        });
    }
    s.parse::<u64>().map_err(|_| DpiError::InvalidValue {
        option: "--filter-tcp/--filter-udp/--wf-*",
        value: s.to_owned(),
        reason: "integer out of range",
    })
}

/// Filter mode for ICMP/IP-proto lists (parity `FLTMODE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterMode {
    /// `*` — any (parity `FLTMODE_ANY`).
    Any,
    /// `-` — skip (parity `FLTMODE_SKIP`).
    Skip,
    /// Explicit value filter (parity `FLTMODE_FILTER`).
    Filter,
}

/// ICMP filter (parity `icmp_filter`): `*`, `-`, `type` or
/// `type:code` (0..=255).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpFilter {
    pub mode: FilterMode,
    pub type_: u8,
    pub code: u8,
    pub code_valid: bool,
}

impl IcmpFilter {
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        let invalid = || DpiError::InvalidValue {
            option: "--filter-icmp/--wf-icmp-*",
            value: s.to_owned(),
            reason: "icmp filter grammar: [*|-|type[:code]]",
        };
        // parity fltmode_parse
        if s == "*" {
            return Ok(Self {
                mode: FilterMode::Any,
                type_: 0,
                code: 0,
                code_valid: false,
            });
        }
        if s == "-" {
            return Ok(Self {
                mode: FilterMode::Skip,
                type_: 0,
                code: 0,
                code_valid: false,
            });
        }
        // parity sscanf "%u%c%u%c": case 1 = type; case 3 = type:code
        match s.split_once(':') {
            None => {
                let t = parse_uint_exact(s)?;
                if t > 255 {
                    return Err(invalid());
                }
                Ok(Self {
                    mode: FilterMode::Filter,
                    type_: t as u8,
                    code: 0,
                    code_valid: false,
                })
            }
            Some((a, b)) => {
                // parity: case 4 (`type:code:junk`) falls to default
                // -> false; only exactly `type:code` is valid.
                if b.contains(':') {
                    return Err(invalid());
                }
                let t = parse_uint_exact(a)?;
                let c = parse_uint_exact(b)?;
                if t > 255 || c > 255 {
                    return Err(invalid());
                }
                Ok(Self {
                    mode: FilterMode::Filter,
                    type_: t as u8,
                    code: c as u8,
                    code_valid: true,
                })
            }
        }
    }

    /// Parity `parse_icf_list`: comma-separated elements.
    pub fn parse_list(s: &str) -> Result<Vec<Self>, DpiError> {
        s.split(',')
            .map(IcmpFilter::parse)
            .collect::<Result<Vec<Self>, _>>()
    }

    /// Parity `icf_match`.
    pub fn matches(self, type_: u8, code: u8) -> bool {
        match self.mode {
            FilterMode::Any => true,
            FilterMode::Skip => false,
            FilterMode::Filter => self.type_ == type_ && (!self.code_valid || self.code == code),
        }
    }
}

/// IP-proto filter (parity `ipp_filter`): `*`, `-`, or proto number
/// (0..=255).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IppFilter {
    pub mode: FilterMode,
    pub proto: u8,
}

impl IppFilter {
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        let invalid = || DpiError::InvalidValue {
            option: "--filter-ipp/--wf-ipp-*",
            value: s.to_owned(),
            reason: "ip proto filter grammar: [*|-|proto]",
        };
        // parity fltmode_parse
        if s == "*" {
            return Ok(Self {
                mode: FilterMode::Any,
                proto: 0xFF,
            });
        }
        if s == "-" {
            return Ok(Self {
                mode: FilterMode::Skip,
                proto: 0xFF,
            });
        }
        let p = parse_uint_exact(s)?;
        if p > 255 {
            return Err(invalid());
        }
        Ok(Self {
            mode: FilterMode::Filter,
            proto: p as u8,
        })
    }

    /// Parity `parse_ipp_list`: comma-separated elements.
    pub fn parse_list(s: &str) -> Result<Vec<Self>, DpiError> {
        s.split(',')
            .map(IppFilter::parse)
            .collect::<Result<Vec<Self>, _>>()
    }

    /// Parity `ipp_match`.
    pub fn matches(self, proto: u8) -> bool {
        match self.mode {
            FilterMode::Any => true,
            FilterMode::Skip => false,
            FilterMode::Filter => self.proto == proto,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_filter_grammar() {
        let all = PortFilter::parse("*").unwrap();
        assert!((all.from, all.to, all.neg) == (1, 0xFFFF, false));
        assert!(all.matches(443));
        let single = PortFilter::parse("443").unwrap();
        assert!((single.from, single.to) == (443, 443));
        assert!(single.matches(443));
        assert!(!single.matches(80));
        let range = PortFilter::parse("19294-19344").unwrap();
        assert!(range.matches(19300));
        assert!(!range.matches(19345));
        let neg = PortFilter::parse("~443").unwrap();
        assert!(neg.neg);
        assert!(!neg.matches(443));
        assert!(neg.matches(80));
        // parity deny-all case: literal port 0
        let zero = PortFilter::parse("0").unwrap();
        assert!(zero.neg);
        assert!(!zero.matches(0));
        assert!(!zero.matches(443));
        // port 0 in a range does NOT trigger deny-all (from==0 only)
        let r0 = PortFilter::parse("0-100").unwrap();
        assert!(!r0.neg);
        assert!(r0.matches(50));
        // port gate: pf_match requires port != 0
        assert!(!PortFilter::parse("*").unwrap().matches(0));
    }

    #[test]
    fn port_filter_rejects_junk_and_bounds() {
        assert!(PortFilter::parse("").is_err());
        assert!(PortFilter::parse("443x").is_err());
        assert!(PortFilter::parse("443-").is_err());
        assert!(PortFilter::parse("-443").is_err());
        assert!(PortFilter::parse("500-100").is_err()); // v1 > v2
        assert!(PortFilter::parse("70000").is_err());
        assert!(PortFilter::parse("~").is_err());
        assert!(PortFilter::parse_list("80,443").unwrap().len() == 2);
        assert!(PortFilter::parse_list("80,").is_err()); // trailing comma
        assert!(PortFilter::parse_list("").is_err());
    }

    #[test]
    fn icmp_filter_grammar() {
        assert_eq!(IcmpFilter::parse("*").unwrap().mode, FilterMode::Any);
        assert_eq!(IcmpFilter::parse("-").unwrap().mode, FilterMode::Skip);
        let t = IcmpFilter::parse("3").unwrap();
        assert_eq!((t.type_, t.code_valid), (3, false));
        assert!(t.matches(3, 0));
        assert!(t.matches(3, 7));
        let tc = IcmpFilter::parse("3:4").unwrap();
        assert_eq!((tc.type_, tc.code, tc.code_valid), (3, 4, true));
        assert!(tc.matches(3, 4));
        assert!(!tc.matches(3, 5));
        assert!(IcmpFilter::parse("3:4:5").is_err());
        assert!(IcmpFilter::parse("256").is_err());
        assert!(IcmpFilter::parse("").is_err());
        assert_eq!(IcmpFilter::parse_list("3,4:5").unwrap().len(), 2);
    }

    #[test]
    fn ipp_filter_grammar() {
        assert_eq!(IppFilter::parse("*").unwrap().mode, FilterMode::Any);
        assert_eq!(IppFilter::parse("-").unwrap().mode, FilterMode::Skip);
        let f = IppFilter::parse("6").unwrap();
        assert_eq!((f.mode, f.proto), (FilterMode::Filter, 6));
        assert!(f.matches(6));
        assert!(!f.matches(17));
        assert!(IppFilter::parse("256").is_err());
        assert!(IppFilter::parse("6x").is_err());
    }
}
