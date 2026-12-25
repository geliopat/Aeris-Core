//! The `.bench` workload grammar parser (C.6a contract, fail-closed).
//!
//! # Grammar (pinned by the C.6 contract, journal 25.12)
//!
//! - One `key = value` pair per line; the separator is the FIRST `=`;
//! - whole-line comments start with `#` (after trimming); blank lines
//!   are skipped;
//! - keys and values are trimmed; keys and values are CASE-SENSITIVE
//!   (lowercase spellings only);
//! - the key set is closed: an unknown key is a parse error, as is a
//!   duplicate;
//! - required keys: `name`, `protocol`, `cc`, `segments`, `mss`,
//!   `direction` (a missing one is a parse error naming the key);
//! - numbers are decimal ASCII digits only (no sign, no prefix, no
//!   internal whitespace); overflow is an error.
//!
//! # Domain (C.6a boundary)
//!
//! - `protocol = tcp` only (`udp`/`icmp` are an explicit refusal: the
//!   driver lands in C.6b);
//! - `cc` is the owner set `{cubic, bbr, bbr3}`; `reno` is refused
//!   (reference line only, owner decision: not part of the
//!   measurements);
//! - `direction = send` only (`recv` is an explicit refusal: C.6b);
//! - guardrails (documented strictness, D-35 allows stricter):
//!   `1 <= mss <= 1460` (one unfragmented datagram per segment, MTU
//!   1500 parity), `segments >= 1`, and `segments * mss <= 64 MiB`
//!   (harness memory bound); `name` is 1..=128 characters.
//!
//! The text is expected to be valid UTF-8; reading a file with
//! invalid UTF-8 is a caller error (the parser takes `&str`).

use aeris_rips::congestion::CongestionAlgorithm;

/// The payload guardrail: `segments * mss` may not exceed this (the
/// harness materialises the whole payload in memory).
pub const MAX_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// The MSS ceiling: one unfragmented IPv4 datagram per segment keeps
/// the wire workload at MTU-1500 scale (no fragmentation in C.6a).
pub const MAX_WORKLOAD_MSS: u32 = 1460;

/// The name length ceiling.
pub const MAX_NAME_LEN: usize = 128;

/// The transport the C.6a driver implements. `udp`/`icmp` join in
/// C.6b (the parser refuses them explicitly, never silently).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// TCP (the C.6a driver).
    Tcp,
}

/// The traffic direction the C.6a driver implements. `recv` joins in
/// C.6b (the parser refuses it explicitly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The stack sends the workload payload.
    Send,
}

/// One parsed workload scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    /// The scenario identifier (free-form, 1..=128 characters).
    pub name: String,
    /// The transport (C.6a: TCP only).
    pub protocol: Protocol,
    /// The congestion controller for the CC axis.
    pub cc: CongestionAlgorithm,
    /// The number of data segments the scenario pushes.
    pub segments: u32,
    /// The send MSS in bytes (bounds every data segment).
    pub mss: u32,
    /// The direction (C.6a: send only).
    pub direction: Direction,
}

impl Workload {
    /// The payload volume in bytes (`segments * mss`, guarded by the
    /// parser to fit [`MAX_PAYLOAD_BYTES`]).
    pub fn payload_bytes(&self) -> u64 {
        u64::from(self.segments) * u64::from(self.mss)
    }
}

/// The payload pattern byte at a positional offset (the C.6a
/// contract: `i % 251`; the peer verifies integrity by offset).
pub fn pattern_byte(offset: u64) -> u8 {
    (offset % 251) as u8
}

/// One workload grammar violation (fail-closed, D-35).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadError {
    /// The text carried no key-value line at all.
    Empty,
    /// A required key is absent (named).
    MissingKey(&'static str),
    /// A key outside the closed set appeared.
    UnknownKey(String),
    /// The same key appeared twice.
    DuplicateKey(String),
    /// A line is not a `key = value` pair (line number, 1-based).
    BadSyntax { line_no: usize, line: String },
    /// A value violates its domain (key, value, reason).
    BadValue {
        /// The offending key.
        key: String,
        /// The offending value (trimmed).
        value: String,
        /// Why the value is rejected.
        reason: String,
    },
    /// A known spelling the C.6a driver does not implement yet
    /// (key, value, reason - the refusal names the landing slice).
    Unsupported {
        /// The offending key.
        key: String,
        /// The offending value (trimmed).
        value: String,
        /// Why it is refused.
        reason: String,
    },
}

impl std::fmt::Display for WorkloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "empty workload: no key-value line"),
            Self::MissingKey(key) => write!(f, "missing required key: {key}"),
            Self::UnknownKey(key) => write!(f, "unknown key: {key}"),
            Self::DuplicateKey(key) => write!(f, "duplicate key: {key}"),
            Self::BadSyntax { line_no, line } => {
                write!(f, "line {line_no}: not a `key = value` pair: {line:?}")
            }
            Self::BadValue { key, value, reason } => {
                write!(f, "key {key}: bad value {value:?} ({reason})")
            }
            Self::Unsupported { key, value, reason } => {
                write!(f, "key {key}: unsupported value {value:?} ({reason})")
            }
        }
    }
}

impl std::error::Error for WorkloadError {}

/// The closed key set, in report order.
const KEYS: [&str; 6] = ["name", "protocol", "cc", "segments", "mss", "direction"];

fn key_index(key: &str) -> Option<usize> {
    KEYS.iter().position(|k| *k == key)
}

/// Parses one workload text (the grammar and domain rules above).
pub fn parse(text: &str) -> Result<Workload, WorkloadError> {
    let mut fields: [Option<String>; 6] = std::array::from_fn(|_| None);
    let mut seen = [false; 6];
    let mut any_line = false;

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        any_line = true;
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(WorkloadError::BadSyntax {
                line_no: idx + 1,
                line: line.to_string(),
            });
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() {
            return Err(WorkloadError::BadSyntax {
                line_no: idx + 1,
                line: line.to_string(),
            });
        }
        let Some(pos) = key_index(key) else {
            return Err(WorkloadError::UnknownKey(key.to_string()));
        };
        if seen[pos] {
            return Err(WorkloadError::DuplicateKey(key.to_string()));
        }
        seen[pos] = true;
        fields[pos] = Some(value.to_string());
    }

    if !any_line {
        return Err(WorkloadError::Empty);
    }

    let name = required(fields[0].as_deref(), "name")?;
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(bad("name", name, "1..=128 characters required"));
    }
    let protocol = match required(fields[1].as_deref(), "protocol")? {
        "tcp" => Protocol::Tcp,
        "udp" | "icmp" => {
            return Err(unsupported(
                "protocol",
                fields[1].as_deref().unwrap(),
                "the driver lands in C.6b",
            ));
        }
        other => return Err(bad("protocol", other, "C.6a implements tcp only")),
    };
    let cc_value = required(fields[2].as_deref(), "cc")?;
    let cc = match cc_value {
        "cubic" => CongestionAlgorithm::Cubic,
        "bbr" => CongestionAlgorithm::Bbr,
        "bbr3" => CongestionAlgorithm::Bbr3,
        "reno" => {
            return Err(unsupported(
                "cc",
                cc_value,
                "reference line only, owner decision: not part of the measurements",
            ));
        }
        other => return Err(bad("cc", other, "the owner set is {cubic, bbr, bbr3}")),
    };
    let segments = parse_count(fields[3].as_deref(), "segments")?;
    if segments == 0 {
        return Err(bad("segments", "0", "segments must be >= 1"));
    }
    let mss = parse_count(fields[4].as_deref(), "mss")?;
    if mss == 0 {
        return Err(bad("mss", "0", "mss must be >= 1"));
    }
    if mss > MAX_WORKLOAD_MSS {
        return Err(bad(
            "mss",
            &fields[4].clone().unwrap_or_default(),
            "mss exceeds the 1460 unfragmented-datagram guardrail",
        ));
    }
    let payload = u64::from(segments) * u64::from(mss);
    if payload > MAX_PAYLOAD_BYTES {
        return Err(bad(
            "segments",
            &fields[3].clone().unwrap_or_default(),
            "segments * mss exceeds the 64 MiB harness guardrail",
        ));
    }
    let direction_value = required(fields[5].as_deref(), "direction")?;
    let direction = match direction_value {
        "send" => Direction::Send,
        "recv" => {
            return Err(unsupported(
                "direction",
                direction_value,
                "the driver lands in C.6b",
            ));
        }
        other => return Err(bad("direction", other, "C.6a implements send only")),
    };

    Ok(Workload {
        name: name.to_string(),
        protocol,
        cc,
        segments,
        mss,
        direction,
    })
}

fn required<'a>(value: Option<&'a str>, key: &'static str) -> Result<&'a str, WorkloadError> {
    value.ok_or(WorkloadError::MissingKey(key))
}

fn bad(key: &str, value: &str, reason: &str) -> WorkloadError {
    WorkloadError::BadValue {
        key: key.to_string(),
        value: value.to_string(),
        reason: reason.to_string(),
    }
}

fn unsupported(key: &str, value: &str, reason: &str) -> WorkloadError {
    WorkloadError::Unsupported {
        key: key.to_string(),
        value: value.to_string(),
        reason: reason.to_string(),
    }
}

/// Strict decimal u32: ASCII digits only, no sign/prefix/whitespace,
/// overflow rejected.
fn parse_count(value: Option<&str>, key: &'static str) -> Result<u32, WorkloadError> {
    let value = required(value, key)?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(key, value, "a decimal u32 is required"));
    }
    match value.parse::<u32>() {
        Ok(n) => Ok(n),
        Err(_) => Err(bad(key, value, "the value overflows u32")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL: &str = "\
name = tcp_cubic_send
protocol = tcp
cc = cubic
segments = 1000
mss = 1460
direction = send
";

    #[test]
    fn canonical_parses() {
        let w = parse(CANONICAL).expect("canonical workload");
        assert_eq!(w.name, "tcp_cubic_send");
        assert_eq!(w.protocol, Protocol::Tcp);
        assert_eq!(w.cc, CongestionAlgorithm::Cubic);
        assert_eq!(w.segments, 1000);
        assert_eq!(w.mss, 1460);
        assert_eq!(w.direction, Direction::Send);
        assert_eq!(w.payload_bytes(), 1_460_000);
    }

    #[test]
    fn comments_blank_lines_and_crlf_are_skipped() {
        let text = "# leading comment\r\n\r\nname = x\r\n   \r\n# trailing\r\nprotocol = tcp\r\ncc = bbr\r\nsegments = 2\r\nmss = 100\r\ndirection = send\r\n";
        let w = parse(text).expect("mixed grammar");
        assert_eq!(w.name, "x");
        assert_eq!(w.cc, CongestionAlgorithm::Bbr);
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        let text = "  name   =   spaced   \nprotocol= tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        let w = parse(text).expect("trimmed");
        assert_eq!(w.name, "spaced");
    }

    #[test]
    fn empty_text_is_empty_error() {
        assert_eq!(parse(""), Err(WorkloadError::Empty));
        assert_eq!(parse("# only a comment\n\n"), Err(WorkloadError::Empty));
    }

    #[test]
    fn missing_each_required_key_is_named() {
        let cases = [
            (
                "protocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n",
                "name",
            ),
            (
                "name = x\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n",
                "protocol",
            ),
            (
                "name = x\nprotocol = tcp\nsegments = 1\nmss = 1\ndirection = send\n",
                "cc",
            ),
            (
                "name = x\nprotocol = tcp\ncc = cubic\nmss = 1\ndirection = send\n",
                "segments",
            ),
            (
                "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\ndirection = send\n",
                "mss",
            ),
            (
                "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\n",
                "direction",
            ),
        ];
        for (text, key) in cases {
            assert_eq!(
                parse(text),
                Err(WorkloadError::MissingKey(key)),
                "missing {key}"
            );
        }
    }

    #[test]
    fn unknown_key_is_rejected() {
        let text = "name = x\nextra = 1\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert_eq!(parse(text), Err(WorkloadError::UnknownKey("extra".into())));
    }

    #[test]
    fn duplicate_key_is_rejected() {
        let text = "name = x\nname = y\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert_eq!(parse(text), Err(WorkloadError::DuplicateKey("name".into())));
    }

    #[test]
    fn bad_syntax_without_equals_or_empty_key() {
        let text = "name = x\nprotocol tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert!(matches!(
            parse(text),
            Err(WorkloadError::BadSyntax { line_no: 2, .. })
        ));
        let text =
            "name = x\n = y\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert!(matches!(parse(text), Err(WorkloadError::BadSyntax { .. })));
    }

    #[test]
    fn protocol_domain() {
        let base =
            "name = x\nprotocol = {v}\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert_eq!(
            parse(&base.replace("{v}", "udp")),
            Err(WorkloadError::Unsupported {
                key: "protocol".into(),
                value: "udp".into(),
                reason: "the driver lands in C.6b".into(),
            })
        );
        assert!(matches!(
            parse(&base.replace("{v}", "icmp")),
            Err(WorkloadError::Unsupported { .. })
        ));
        // Case-sensitive: uppercase is a bad value, not a refusal.
        assert!(matches!(
            parse(&base.replace("{v}", "TCP")),
            Err(WorkloadError::BadValue { .. })
        ));
        assert!(matches!(
            parse(&base.replace("{v}", "sctp")),
            Err(WorkloadError::BadValue { .. })
        ));
    }

    #[test]
    fn cc_domain() {
        let base = "name = x\nprotocol = tcp\ncc = {v}\nsegments = 1\nmss = 1\ndirection = send\n";
        assert_eq!(
            parse(&base.replace("{v}", "bbr")).expect("bbr").cc,
            CongestionAlgorithm::Bbr
        );
        assert_eq!(
            parse(&base.replace("{v}", "bbr3")).expect("bbr3").cc,
            CongestionAlgorithm::Bbr3
        );
        // Reno: the owner excluded it from the measurements.
        assert!(matches!(
            parse(&base.replace("{v}", "reno")),
            Err(WorkloadError::Unsupported { .. })
        ));
        assert!(matches!(
            parse(&base.replace("{v}", "Cubic")),
            Err(WorkloadError::BadValue { .. })
        ));
        assert!(matches!(
            parse(&base.replace("{v}", "hyStart")),
            Err(WorkloadError::BadValue { .. })
        ));
    }

    #[test]
    fn direction_domain() {
        let base = "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = {v}\n";
        assert!(matches!(
            parse(&base.replace("{v}", "recv")),
            Err(WorkloadError::Unsupported { .. })
        ));
        assert!(matches!(
            parse(&base.replace("{v}", "SEND")),
            Err(WorkloadError::BadValue { .. })
        ));
    }

    #[test]
    fn count_grammar_is_strict_decimal() {
        let base =
            "name = x\nprotocol = tcp\ncc = cubic\nsegments = {s}\nmss = {m}\ndirection = send\n";
        for bad_value in [
            "0",
            "-1",
            "+1",
            "0x10",
            "1 0",
            "1.0",
            "",
            "4294967296",
            "1e3",
        ] {
            let text = base.replace("{s}", bad_value).replace("{m}", "1");
            assert!(
                matches!(parse(&text), Err(WorkloadError::BadValue { .. })),
                "segments={bad_value:?}"
            );
        }
        // Boundaries that must pass: 1 and u32::MAX-ish within guardrail.
        let text = base.replace("{s}", "1").replace("{m}", "1");
        assert_eq!(parse(&text).expect("min").segments, 1);
    }

    #[test]
    fn mss_boundaries() {
        let base =
            "name = x\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = {m}\ndirection = send\n";
        assert!(matches!(
            parse(&base.replace("{m}", "0")),
            Err(WorkloadError::BadValue { .. })
        ));
        assert!(matches!(
            parse(&base.replace("{m}", "1461")),
            Err(WorkloadError::BadValue { .. })
        ));
        assert_eq!(
            parse(&base.replace("{m}", "1460")).expect("max mss").mss,
            1460
        );
        assert_eq!(parse(&base.replace("{m}", "1")).expect("min mss").mss, 1);
    }

    #[test]
    fn payload_guardrail_boundary() {
        let base =
            "name = x\nprotocol = tcp\ncc = cubic\nsegments = {s}\nmss = 1024\ndirection = send\n";
        // 65536 * 1024 = exactly 64 MiB: allowed (<=).
        assert!(parse(&base.replace("{s}", "65536")).is_ok());
        // One segment more: refused.
        assert!(matches!(
            parse(&base.replace("{s}", "65537")),
            Err(WorkloadError::BadValue { key, .. }) if key == "segments"
        ));
    }

    #[test]
    fn name_boundaries() {
        let base =
            "name = {n}\nprotocol = tcp\ncc = cubic\nsegments = 1\nmss = 1\ndirection = send\n";
        assert!(matches!(
            parse(&base.replace("{n}", "")),
            Err(WorkloadError::BadValue { .. })
        ));
        let long = "x".repeat(MAX_NAME_LEN + 1);
        assert!(matches!(
            parse(&base.replace("{n}", &long)),
            Err(WorkloadError::BadValue { .. })
        ));
        let exact = "x".repeat(MAX_NAME_LEN);
        assert!(parse(&base.replace("{n}", &exact)).is_ok());
    }

    #[test]
    fn pattern_byte_wraps_at_251() {
        assert_eq!(pattern_byte(0), 0);
        assert_eq!(pattern_byte(250), 250);
        assert_eq!(pattern_byte(251), 0);
        assert_eq!(pattern_byte(1_000_000), ((1_000_000 % 251) as u8));
    }

    #[test]
    fn display_renders_every_variant() {
        assert_eq!(
            WorkloadError::Empty.to_string(),
            "empty workload: no key-value line"
        );
        assert_eq!(
            WorkloadError::MissingKey("cc").to_string(),
            "missing required key: cc"
        );
        assert_eq!(
            WorkloadError::UnknownKey("z".into()).to_string(),
            "unknown key: z"
        );
        assert_eq!(
            WorkloadError::DuplicateKey("z".into()).to_string(),
            "duplicate key: z"
        );
        let syntax = WorkloadError::BadSyntax {
            line_no: 3,
            line: "oops".into(),
        };
        assert!(syntax.to_string().contains("line 3"));
        let bad = WorkloadError::BadValue {
            key: "mss".into(),
            value: "0".into(),
            reason: "positive".into(),
        };
        assert!(bad.to_string().contains("mss"));
        let unsup = WorkloadError::Unsupported {
            key: "cc".into(),
            value: "reno".into(),
            reason: "owner".into(),
        };
        assert!(unsup.to_string().contains("reno"));
    }
}
