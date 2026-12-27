//! Packet position/range grammar — parity with `filter.c` /
//! `filter.h` @ `b2be05b5b98` (`packet_pos_parse`,
//! `packet_range_parse`; `--in-range`/`--out-range` options).
//!
//! Range syntax (reference help):
//! `<mode>[<int>][(-|<)<mode>[<int>]]` where mode is one of
//! `n` (packet number), `d` (data packet number), `s` (relative
//! sequence), `p` (data position relative sequence), `b` (byte
//! count), `x` (never), `a` (always); `-` includes the upper bound,
//! `<` excludes it.

use crate::error::DpiError;

/// Position mode (parity `packet_pos.mode` characters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosMode {
    /// `n` — packet number.
    N,
    /// `d` — data packet number.
    D,
    /// `s` — relative sequence.
    S,
    /// `p` — data position relative sequence.
    P,
    /// `b` — byte count.
    B,
    /// `x` — never.
    X,
    /// `a` — always.
    A,
}

/// Single position (parity `packet_pos`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketPos {
    pub mode: PosMode,
    pub pos: u32,
}

impl PacketPos {
    /// Parity `PACKET_POS_NEVER` (`{'x', 0}`).
    pub const NEVER: Self = Self {
        mode: PosMode::X,
        pos: 0,
    };
    /// Parity `PACKET_POS_ALWAYS` (`{'a', 0}`).
    pub const ALWAYS: Self = Self {
        mode: PosMode::A,
        pos: 0,
    };

    /// Parity `packet_pos_parse`: mode character required; `x`/`a`
    /// take no argument; other modes require a leading unsigned
    /// integer (trailing junk ignored — parity `sscanf("%u")`).
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        let invalid = || DpiError::InvalidValue {
            option: "--in-range/--out-range",
            value: s.to_owned(),
            reason: "packet position grammar: [ndspbxa][<int>]",
        };
        let mut chars = s.chars();
        let mode = match chars.next() {
            Some('n') => PosMode::N,
            Some('d') => PosMode::D,
            Some('s') => PosMode::S,
            Some('p') => PosMode::P,
            Some('b') => PosMode::B,
            Some('x') => PosMode::X,
            Some('a') => PosMode::A,
            _ => return Err(invalid()),
        };
        if matches!(mode, PosMode::X | PosMode::A) {
            return Ok(Self { mode, pos: 0 });
        }
        // parity: sscanf(s+1, "%u") == 1 — leading unsigned integer
        let rest: String = chars.collect();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return Err(invalid());
        }
        let pos = digits
            .parse::<u64>()
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        Ok(Self { mode, pos })
    }
}

/// Packet range (parity `packet_range`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRange {
    pub from: PacketPos,
    pub to: PacketPos,
    /// `true` — upper limit excluded (`<`), `false` — included (`-`).
    pub upper_cutoff: bool,
}

/// Parity `PACKET_RANGE_NEVER` (`{x, x}`, cutoff false).
pub const RANGE_NEVER: PacketRange = PacketRange {
    from: PacketPos::NEVER,
    to: PacketPos::NEVER,
    upper_cutoff: false,
};
/// Parity `PACKET_RANGE_ALWAYS` (`{a, a}`, cutoff false).
pub const RANGE_ALWAYS: PacketRange = PacketRange {
    from: PacketPos::ALWAYS,
    to: PacketPos::ALWAYS,
    upper_cutoff: false,
};

impl PacketRange {
    /// Parity `packet_range_parse`:
    /// - leading `-`/`<`: from = always, cutoff per `<`, then the
    ///   rest (if non-empty) parses as the upper bound;
    /// - otherwise from parses; `x` short-circuits (to = from);
    ///   `-`/`<` searched (first `-` anywhere, else first `<`);
    ///   bound absent and from is `a` → to = from; else error.
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        let invalid = || DpiError::InvalidValue {
            option: "--in-range/--out-range",
            value: s.to_owned(),
            reason: "packet range grammar: [-|<][pos][-|<pos]|pos|a|x]",
        };
        // leading cutoff-marker form: `-n3`, `<n5`, bare `-`/`<`
        if let Some(first) = s.as_bytes().first()
            && (*first == b'-' || *first == b'<')
        {
            let upper_cutoff = *first == b'<';
            let rest = &s[1..];
            let to = if rest.is_empty() {
                PacketPos::ALWAYS
            } else {
                PacketPos::parse(rest)?
            };
            return Ok(Self {
                from: PacketPos::ALWAYS,
                to,
                upper_cutoff,
            });
        }
        let from = PacketPos::parse(s)?;
        if from.mode == PosMode::X {
            // parity: x short-circuits
            return Ok(Self {
                from,
                to: from,
                upper_cutoff: false,
            });
        }
        // parity: strchr(s, '-') first, fallback strchr(s, '<')
        let p = s.find('-').or_else(|| s.find('<'));
        match p {
            Some(idx) => {
                let cutoff = s.as_bytes()[idx] == b'<';
                let tail = &s[idx + 1..];
                let to = if tail.is_empty() {
                    PacketPos::ALWAYS
                } else {
                    PacketPos::parse(tail)?
                };
                Ok(Self {
                    from,
                    to,
                    upper_cutoff: cutoff,
                })
            }
            None => {
                if from.mode == PosMode::A {
                    Ok(Self {
                        from,
                        to: from,
                        upper_cutoff: false,
                    })
                } else {
                    Err(invalid())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_grammar() {
        assert_eq!(
            PacketPos::parse("n3").unwrap(),
            PacketPos {
                mode: PosMode::N,
                pos: 3
            }
        );
        assert_eq!(PacketPos::parse("d10").unwrap().pos, 10);
        assert_eq!(PacketPos::parse("s0").unwrap().pos, 0);
        // x/a take no argument (parity)
        assert_eq!(PacketPos::parse("x").unwrap(), PacketPos::NEVER);
        assert_eq!(PacketPos::parse("a").unwrap(), PacketPos::ALWAYS);
        // trailing junk ignored (parity sscanf("%u"))
        assert_eq!(PacketPos::parse("n12x").unwrap().pos, 12);
        // bare mode without number is invalid (parity sscanf == 1 fails)
        assert!(PacketPos::parse("n").is_err());
        assert!(PacketPos::parse("").is_err());
        assert!(PacketPos::parse("q3").is_err());
    }

    #[test]
    fn range_grammar_flowseal_forms() {
        // Flowseal general.bat forms
        let r = PacketRange::parse("-n3").unwrap();
        assert_eq!(r.from, PacketPos::ALWAYS);
        assert_eq!(
            r.to,
            PacketPos {
                mode: PosMode::N,
                pos: 3
            }
        );
        assert!(!r.upper_cutoff);
        let r = PacketRange::parse("-n2").unwrap();
        assert_eq!(r.to.pos, 2);
        // always/never shorthands
        assert_eq!(PacketRange::parse("a").unwrap(), RANGE_ALWAYS);
        assert_eq!(PacketRange::parse("x").unwrap(), RANGE_NEVER);
    }

    #[test]
    fn range_grammar_bounded() {
        let r = PacketRange::parse("n1-n5").unwrap();
        assert_eq!(
            r.from,
            PacketPos {
                mode: PosMode::N,
                pos: 1
            }
        );
        assert_eq!(
            r.to,
            PacketPos {
                mode: PosMode::N,
                pos: 5
            }
        );
        assert!(!r.upper_cutoff);
        let r = PacketRange::parse("n1<n5").unwrap();
        assert!(r.upper_cutoff);
        // open upper bound
        let r = PacketRange::parse("d10-").unwrap();
        assert_eq!(r.to, PacketPos::ALWAYS);
        assert!(!r.upper_cutoff);
        // leading - with cutoff marker
        let r = PacketRange::parse("<n5").unwrap();
        assert_eq!(r.from, PacketPos::ALWAYS);
        assert!(r.upper_cutoff);
        // invalid forms
        assert!(PacketRange::parse("n1").is_err()); // non-a/boundless
        assert!(PacketRange::parse("n1-n").is_err());
        assert!(PacketRange::parse("").is_err());
        assert!(PacketRange::parse("-").unwrap().to == PacketPos::ALWAYS);
    }
}
