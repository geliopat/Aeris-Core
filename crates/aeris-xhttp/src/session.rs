//! Session ID generation (Mihomo client semantics).
//!
//! Reference: Mihomo `transport/xhttp/config.go` `GetGenerateSessionID`
//! (the client-side authority for session ID format) with the predefined
//! table shared with Xray `splithttp/config.go` `PredefinedTable`/
//! `GenerateSessionID`. The Xray server treats the session ID as an opaque
//! string, so any client format interoperates; the Mihomo behaviour is the
//! one users configure against:
//!
//! - table `""` (default): 16 random bytes, lower-case hex (32 chars);
//! - table `"uuid"`: UUIDv4 (RFC 4122 §4.4: 122 OS-random bits with the
//!   version/variant markers set — the same construction every UUIDv4
//!   implementation uses; built here from the injected RNG so generation is
//!   fail-closed and deterministic under test);
//! - otherwise: a predefined table name or a custom ASCII table, with the
//!   length drawn from the `session-length` range (default `"16-32"`).
//!
//! Validation (fail-closed, mirrors both references): the table must be ASCII
//! (< 0x80), the length minimum must be > 0, and the total ID space
//! (sum of `table_len^k` for k in the length range) must admit at least 2^31
//! IDs ("2.1B possibilities" in the reference comment).

use crate::{Error, Range, Result, Rng};

/// Predefined session ID tables (exact, case-sensitive names; identical in
/// Mihomo and Xray).
const PREDEFINED_TABLES: [(&str, &str); 9] = [
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// Minimum number of distinct session IDs the table/length must admit
/// (Go `2<<30` = 2^31).
const ROOM_MIN: u128 = 1u128 << 31;

const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone)]
enum Kind {
    Hex32,
    Uuid,
    Table { table: Vec<u8>, length: Range },
}

/// Generates XHTTP session IDs.
#[derive(Debug, Clone)]
pub struct SessionIdGenerator {
    kind: Kind,
}

impl SessionIdGenerator {
    /// Builds a generator from the `session-table`/`session-length` config
    /// strings, validating the table/length combination (fail-closed).
    pub fn new(table: &str, length_spec: &str) -> Result<Self> {
        match table {
            "" => Ok(Self { kind: Kind::Hex32 }),
            "uuid" => Ok(Self { kind: Kind::Uuid }),
            _ => {
                let resolved: Vec<u8> =
                    match PREDEFINED_TABLES.iter().find(|(name, _)| *name == table) {
                        Some((_, chars)) => chars.as_bytes().to_vec(),
                        None => table.as_bytes().to_vec(),
                    };
                if resolved.iter().any(|&b| b >= 0x80) {
                    return Err(Error::SessionTableNonAscii);
                }
                let length = Range::parse("session-length", length_spec, "16-32")?;
                if length.from == 0 {
                    return Err(Error::SessionLengthTooSmall);
                }
                if !room_is_sufficient(resolved.len(), length.from, length.to) {
                    return Err(Error::SessionSpaceTooSmall);
                }
                Ok(Self {
                    kind: Kind::Table {
                        table: resolved,
                        length,
                    },
                })
            }
        }
    }

    /// Generates one session ID.
    pub fn generate(&self, rng: &mut impl Rng) -> Result<String> {
        match &self.kind {
            Kind::Hex32 => {
                let mut bytes = [0u8; 16];
                rng.fill_bytes(&mut bytes)?;
                let mut out = String::with_capacity(32);
                for b in bytes {
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
                Ok(out)
            }
            Kind::Uuid => {
                let mut bytes = [0u8; 16];
                rng.fill_bytes(&mut bytes)?;
                // RFC 4122 §4.4: version 4 (bits 48-51), variant 10xx
                // (bits 64-65). Same layout as the `uuid` crate / Go uuid.
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                let mut out = String::with_capacity(36);
                for (i, b) in bytes.iter().enumerate() {
                    // Dashes before bytes 4, 6, 8, 10 (8-4-4-4-12 groups).
                    if matches!(i, 4 | 6 | 8 | 10) {
                        out.push('-');
                    }
                    out.push(HEX[(b >> 4) as usize] as char);
                    out.push(HEX[(b & 0x0f) as usize] as char);
                }
                Ok(out)
            }
            Kind::Table { table, length } => {
                let count = length.rand(rng)? as usize;
                let index_range = Range {
                    from: 0,
                    to: (table.len() - 1) as u32,
                };
                let mut out = String::with_capacity(count);
                for _ in 0..count {
                    let idx = index_range.rand(rng)? as usize;
                    out.push(table[idx] as char);
                }
                Ok(out)
            }
        }
    }
}

/// Whether `sum_{k=from}^{to} base^k >= 2^31`. Mirrors Mihomo `roomSize`
/// with early exit: for `base >= 2` the sum reaches 2^31 within 31 terms, so
/// the loop is bounded regardless of the range bounds.
fn room_is_sufficient(base: usize, from: u32, to: u32) -> bool {
    let base = base as u128;
    if base == 1 {
        return u128::from(to) - u128::from(from) + 1 >= ROOM_MIN;
    }
    // base >= 2: if the first exponent is already >= 31, the term alone
    // reaches 2^31.
    if from >= 31 {
        return true;
    }
    let mut power: u128 = 1;
    for _ in 0..from {
        power = match power.checked_mul(base) {
            Some(p) => p,
            // Overflow means an astronomically large term: sufficient.
            // J (D-54 б3): unreachable on 64-bit — base <= 2^64-1 and power <
            // 2^31 here (the >= ROOM_MIN check below exits earlier), so the
            // product stays below 2^95 and cannot overflow u128.
            None => return true,
        };
        if power >= ROOM_MIN {
            return true;
        }
    }
    let mut sum: u128 = 0;
    for _ in from..=to {
        if power >= ROOM_MIN || sum >= ROOM_MIN {
            return true;
        }
        sum += power;
        if sum >= ROOM_MIN {
            return true;
        }
        power = match power.checked_mul(base) {
            Some(p) => p,
            // J (D-54 б3): unreachable on 64-bit — the checks at the top of
            // this loop body keep power < 2^31 and base <= 2^64-1, so the
            // product stays below 2^95 and cannot overflow u128.
            None => return true,
        };
    }
    sum >= ROOM_MIN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    #[test]
    fn default_table_is_hex32() {
        let generator = SessionIdGenerator::new("", "").unwrap();
        let mut rng = TestRng::new(42);
        let id = generator.generate(&mut rng).unwrap();
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[test]
    fn uuid_table_is_uuid_v4_layout() {
        let generator = SessionIdGenerator::new("uuid", "").unwrap();
        let mut rng = TestRng::new(42);
        let id = generator.generate(&mut rng).unwrap();
        assert_eq!(id.len(), 36);
        assert!(id.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        }));
        // Version nibble (position 14) is '4'; variant nibble (position 19)
        // is 8/9/a/b.
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'8'..=b'9' | b'a' | b'b'));
    }

    #[test]
    fn uuid_generation_is_deterministic_under_rng() {
        let generator = SessionIdGenerator::new("uuid", "").unwrap();
        let a = generator.generate(&mut TestRng::new(9)).unwrap();
        let b = generator.generate(&mut TestRng::new(9)).unwrap();
        assert_eq!(a, b);
        let c = generator.generate(&mut TestRng::new(10)).unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn predefined_and_custom_tables() {
        let cases = [
            (
                "Base62",
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ),
            ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            ("number", "0123456789"),
            ("custom!@#", "custom!@#"),
        ];
        // Length 11 is the smallest value where every table above (including
        // the 8-char custom one: 8^11 = 2^33) clears the 2^31 room minimum.
        for (table_name, expected_chars) in cases {
            let generator = SessionIdGenerator::new(table_name, "11-11").unwrap();
            let mut rng = TestRng::new(7);
            let id = generator.generate(&mut rng).unwrap();
            assert_eq!(id.len(), 11, "table {table_name}");
            assert!(
                id.bytes().all(|b| expected_chars.contains(b as char)),
                "table {table_name}: id {id}"
            );
        }
    }

    #[test]
    fn length_range_is_respected() {
        let generator = SessionIdGenerator::new("Base62", "5-9").unwrap();
        let mut rng = TestRng::new(3);
        for _ in 0..200 {
            let id = generator.generate(&mut rng).unwrap();
            assert!((5..=9).contains(&id.len()));
        }
    }

    #[test]
    fn rejects_small_id_space() {
        // 2-char table, fixed length 10: 2^10 << 2^31.
        assert_eq!(
            SessionIdGenerator::new("ab", "10-10").unwrap_err(),
            Error::SessionSpaceTooSmall
        );
        // Single-char table can never reach 2^31 for a bounded range.
        assert!(SessionIdGenerator::new("a", "1-100").is_err());
    }

    #[test]
    fn rejects_non_ascii_table() {
        assert_eq!(
            SessionIdGenerator::new("таблица", "16-16").unwrap_err(),
            Error::SessionTableNonAscii
        );
    }

    #[test]
    fn rejects_zero_length_min() {
        assert_eq!(
            SessionIdGenerator::new("Base62", "0-16").unwrap_err(),
            Error::SessionLengthTooSmall
        );
        assert!(SessionIdGenerator::new("Base62", "0").is_err());
    }

    #[test]
    fn large_table_and_length_pass() {
        // Base62 with length 16..=32 is the Mihomo default space: far above 2^31.
        assert!(SessionIdGenerator::new("Base62", "16-32").is_ok());
        // 127-char table: sum(127^k, k=1..4) = 262_209_280 < 2^31 (insufficient),
        // adding 127^5 = 33_038_369_407 crosses the threshold.
        assert!(SessionIdGenerator::new(&"q".repeat(127), "1-5").is_ok());
        assert!(SessionIdGenerator::new(&"q".repeat(127), "1-4").is_err());
    }

    #[test]
    fn room_calculation_bounded_for_huge_ranges() {
        // Huge `to` must not loop: base 2 reaches 2^31 by exponent 31.
        assert!(room_is_sufficient(2, 1, u32::MAX));
        assert!(room_is_sufficient(62, 16, u32::MAX));
        // Base 1: room == number of distinct lengths == to - from + 1.
        assert!(room_is_sufficient(1, 0, u32::MAX - 1)); // 2^32 - 1 >= 2^31
        assert!(room_is_sufficient(1, 0, u32::MAX));
        assert!(!room_is_sufficient(1, 0, 100)); // 101 distinct IDs only
    }

    #[test]
    fn room_sufficient_branch_coverage() {
        // Early exit: the first exponent alone reaches 2^31.
        assert!(room_is_sufficient(62, 31, 31));
        assert!(room_is_sufficient(2, 31, u32::MAX));
        // Sum crossing: base 7, lengths 1..=11 — the running sum reaches
        // 2^31 only after adding the final term 7^11 (the top-of-loop power
        // stays below 2^31 the whole way).
        assert!(room_is_sufficient(7, 1, 11));
        // One length short: the sum stays below 2^31 (final-exit false).
        assert!(!room_is_sufficient(7, 1, 10));
        // Base 2 with a partial sum just below the threshold: sum(2^1..2^30)
        // = 2^31 - 2 < 2^31, while the loop-top power check fires only at
        // exponent 31 — excluded here by `to`.
        assert!(!room_is_sufficient(2, 1, 30));
    }

    #[test]
    fn all_predefined_tables_resolve() {
        // Every predefined name resolves to its exact charset (names are
        // case-sensitive; a wrong-case name is treated as a custom table).
        let cases = [
            ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            (
                "Alphabet",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ),
            ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            (
                "Base62",
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ),
            ("HEX", "0123456789ABCDEF"),
            ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
            ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
            ("hex", "0123456789abcdef"),
            ("number", "0123456789"),
        ];
        for (name, chars) in cases {
            let generator = SessionIdGenerator::new(name, "11-11").unwrap();
            let mut rng = TestRng::new(17);
            let id = generator.generate(&mut rng).unwrap();
            assert_eq!(id.len(), 11, "table {name}");
            assert!(
                id.bytes().all(|b| chars.as_bytes().contains(&b)),
                "table {name}: id {id}"
            );
        }
        // Wrong-case name resolves as a custom table and must still pass the
        // room check on its own (8 chars, length 11: 8^11 = 2^33).
        let generator = SessionIdGenerator::new("AlPhAbEt", "11-11").unwrap();
        let mut rng = TestRng::new(18);
        let id = generator.generate(&mut rng).unwrap();
        assert!(id.bytes().all(|b| b"AlPhAbEt".contains(&b)), "id {id}");
    }

    #[test]
    fn table_generation_beyond_default_length_range() {
        // Length specs outside the 16-32 default are honored.
        let generator = SessionIdGenerator::new("Base62", "40-50").unwrap();
        let mut rng = TestRng::new(19);
        for _ in 0..50 {
            let id = generator.generate(&mut rng).unwrap();
            assert!((40..=50).contains(&id.len()), "id {id}");
        }
        // Room check with from >= 31 passes on the early exit alone
        // (2^31 IDs guaranteed regardless of table size).
        assert!(SessionIdGenerator::new("ab", "31-31").is_ok());
        // Malformed length spec fails closed.
        assert!(SessionIdGenerator::new("Base62", "abc").is_err());
    }
}
