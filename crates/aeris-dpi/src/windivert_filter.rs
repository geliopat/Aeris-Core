//! WinDivert filter-string construction — parity with the `__CYGWIN__`
//! filter builders of `nfqws.c` @ `b2be05b5b98` (`wf_make_pf` /
//! `wf_make_icf` / `wf_make_ipf` / `wf_make_filter`, the `DIVERT_*`
//! macros, the call site of the intercept path and the Jenks-based
//! duplicate-instance hash). Slice 10d, domain layer: the FFI boundary
//! (`aeris-windivert`) consumes the finished string; this module stays
//! free of FFI (crate discipline: `#![forbid(unsafe_code)]`).
//!
//! Clean room (D-26/D-40): the filter language strings are the factual
//! WinDivert filter syntax of the pinned reference (the same category
//! as protocol constants); no reference code structure is ported. The
//! Jenks hash is a published algorithm (the `HASH_JEN` definition of
//! `uthash.h` pinned at the reference revision is its de facto spec);
//! the Rust implementation below is an independent transcription
//! (cross-checked against a second transcription before pinning the
//! regression vectors — see tests).
//!
//! # Parity surface
//!
//! - [`make_pf`]/[`make_icf`]/[`make_ipf`]: per-option substring
//!   builders (each port option expands to BOTH `SrcPort` and
//!   `DstPort` terms — parity `nfqws.c:3114-3145`);
//! - [`build_filter`]: the full filter (parity the call site
//!   `nfqws.c:3478-3523` + `wf_make_filter`): the `false` mode for
//!   `intercept=0`, the `--wf-raw` pass-through, the server-mode
//!   src/dst argument swap, the empty-set refusal, the LAN/loopback
//!   gates and the HTTP-redirect term;
//! - [`DedupKey`]/[`hash_jen`]: the 16-slot duplicate-instance hash
//!   (parity `hash_wf[WF_COUNT]` + `hash_jen(hash_wf, sizeof(hash_wf))`
//!   for the `Global\winws2_arg_%u` mutex name). The mutex itself
//!   (creation, `ERROR_ALREADY_EXISTS` check) is slice 10g — a
//!   core-service singleton concern; Aeris guards its OWN instances
//!   (it never substitutes winws2, CONTRACT), so parity with the
//!   winws2 process mutex NAME is not a goal — internal consistency
//!   (same configuration → same key) is.
//!
//! # Deliberate divergences (documented, D-36 discipline)
//!
//! 1. **Overflow is an explicit error, never silent truncation**: the
//!    reference builds through `snprintf` into `WINDIVERT_MAX` (16384)
//!    /`WINDIVERT_PORTFILTER_MAX` (4096) buffers and truncates; Aeris
//!    raises [`DpiError::FilterTooLarge`] (lib.rs divergence note 22).
//! 2. **`@file` raw sources are resolved lazily** (lib.rs divergence
//!    note 6 — no parse-time side effects): the reference loads them
//!    during parsing (`load_file_or_exit`); Aeris resolves them inside
//!    [`build_filter`]/[`DedupKey::from_capture`]. The `+ofs@file` and
//!    hex-string forms of `load_file_or_exit` are NOT replicated for
//!    these options — the reference `IDX_WF_*` branches test
//!    `optarg[0] == '@'` only, so those forms are unreachable here
//!    (parity by dead code).
//! 3. **Raw file content must be valid UTF-8** (the reference keeps
//!    raw bytes; the WinDivert filter grammar is ASCII — a tightening,
//!    consistent with the list-file decoding posture).
//! 4. **The dedup key hashes the canonical typed values, not the raw
//!    option text**: the reference hashes `optarg` verbatim; Aeris
//!    hashes the canonical serialization of the parsed lists. List
//!    order is preserved (reordering changes the key, like the
//!    reference), but equivalent spellings of the same parsed value
//!    collide (`80-80` vs `80`) where the reference raw-text hashes
//!    would differ. Two reference quirks are kept exactly: the NEG
//!    slots hold the raw bool value (not a hash — `nfqws.c:3266`/
//!    `:3277` double assignment) and the `WF_RAW` slot is dead (never
//!    filled). The reference's `WF_RAWF` slot is last-write-wins over
//!    `--wf-raw`/`--wf-raw-filter` (argv order, with a dead
//!    intermediate assignment at `:3227`); Aeris uses the
//!    deterministic precedence raw > raw_filter (an empty resolved raw
//!    still fills the slot — parity `:3189` hashes the buffer
//!    unconditionally).
//! 5. **`--wf-save` is not handled here**: the reference saves the
//!    finished filter and exits 0 (`nfqws.c:3527-3539`) — a runtime
//!    concern (slices 10e/10g); [`build_filter`] only returns the
//!    string.
//!
//! # Deferred surface
//!
//! - The duplicate-filter mutex and the concurrent-open serialization
//!   (darkmagic.c process mutex) — slice 10g;
//! - `--wf-save` file output — slice 10e/10g runtime.

use crate::capture::CaptureParams;
use crate::error::DpiError;
use crate::filters::{FilterMode, IcmpFilter, IppFilter, PortFilter};

/// `WINDIVERT_MAX` (pinned windivert.h @ basil00/WinDivert`479a87f`):
/// the maximum WinDivert filter string length. Divergence note 1:
/// overflow is an explicit error, never silent truncation.
pub const MAX_FILTER_LEN: usize = 16384;

/// `WINDIVERT_PORTFILTER_MAX` (pinned reference usage): the per-option
/// substring budget of the port/icmp/ipp builders.
pub const PORTFILTER_MAX: usize = 4096;

// ---------------------------------------------------------------------------
// DIVERT_* term constants (factual filter syntax, parity nfqws.c:1700-1731)
// ---------------------------------------------------------------------------

/// `DIVERT_NO_LOCALNETSv4_DST` (parity nfqws.c:1700).
pub const DIVERT_NO_LOCALNETS_V4_DST: &str = concat!(
    "((ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and ",
    "(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and ",
    "(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and ",
    "(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255))"
);

/// `DIVERT_NO_LOCALNETSv4_SRC` (parity nfqws.c:1705).
pub const DIVERT_NO_LOCALNETS_V4_SRC: &str = concat!(
    "((ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and ",
    "(ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and ",
    "(ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and ",
    "(ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255))"
);

/// `DIVERT_NO_LOCALNETSv6_DST` (parity nfqws.c:1711).
pub const DIVERT_NO_LOCALNETS_V6_DST: &str = concat!(
    "((ipv6.DstAddr < 2001::0 or ipv6.DstAddr >= 2001:1::0) and ",
    "(ipv6.DstAddr < fc00::0 or ipv6.DstAddr >= fe00::0) and ",
    "(ipv6.DstAddr < fe80::0 or ipv6.DstAddr >= fec0::0) and ",
    "(ipv6.DstAddr < ff00::0 or ipv6.DstAddr >= ffff::0))"
);

/// `DIVERT_NO_LOCALNETSv6_SRC` (parity nfqws.c:1716).
pub const DIVERT_NO_LOCALNETS_V6_SRC: &str = concat!(
    "((ipv6.SrcAddr < 2001::0 or ipv6.SrcAddr >= 2001:1::0) and ",
    "(ipv6.SrcAddr < fc00::0 or ipv6.SrcAddr >= fe00::0) and ",
    "(ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr >= fec0::0) and ",
    "(ipv6.SrcAddr < ff00::0 or ipv6.SrcAddr >= ffff::0))"
);

/// `DIVERT_NO_LOCALNETS_SRC` (parity nfqws.c:1722: v4 OR v6 wrapped).
/// Written out in full because `concat!` accepts literals only — the
/// reference preprocessor composes it from the v4/v6 macros; a unit
/// test asserts the composition equality (transcription guard).
pub const DIVERT_NO_LOCALNETS_SRC: &str = concat!(
    "(((ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and ",
    "(ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and ",
    "(ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and ",
    "(ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255)) or ",
    "((ipv6.SrcAddr < 2001::0 or ipv6.SrcAddr >= 2001:1::0) and ",
    "(ipv6.SrcAddr < fc00::0 or ipv6.SrcAddr >= fe00::0) and ",
    "(ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr >= fec0::0) and ",
    "(ipv6.SrcAddr < ff00::0 or ipv6.SrcAddr >= ffff::0)))"
);

/// `DIVERT_NO_LOCALNETS_DST` (parity nfqws.c:1723).
pub const DIVERT_NO_LOCALNETS_DST: &str = concat!(
    "(((ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and ",
    "(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and ",
    "(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and ",
    "(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)) or ",
    "((ipv6.DstAddr < 2001::0 or ipv6.DstAddr >= 2001:1::0) and ",
    "(ipv6.DstAddr < fc00::0 or ipv6.DstAddr >= fe00::0) and ",
    "(ipv6.DstAddr < fe80::0 or ipv6.DstAddr >= fec0::0) and ",
    "(ipv6.DstAddr < ff00::0 or ipv6.DstAddr >= ffff::0)))"
);

/// `DIVERT_TCP_NOT_EMPTY` (parity nfqws.c:1725).
pub const DIVERT_TCP_NOT_EMPTY: &str =
    "(!tcp or tcp.Syn or tcp.Rst or tcp.Fin or tcp.PayloadLength>0)";

/// `DIVERT_TCP_ALWAYS` (parity nfqws.c:1726).
pub const DIVERT_TCP_ALWAYS: &str = "(tcp.Syn or tcp.Rst or tcp.Fin)";

/// `DIVERT_HTTP_REDIRECT` — HTTP/1.x 302/307 match (parity nfqws.c:1729;
/// the comment "HTTP/1.? 30(2|7)" is the reference's own).
pub const DIVERT_HTTP_REDIRECT: &str = concat!(
    "tcp.PayloadLength>=12 and tcp.Payload32[0]==0x48545450 and ",
    "tcp.Payload16[2]==0x2F31 and tcp.Payload[6]==0x2E and ",
    "tcp.Payload16[4]==0x2033 and tcp.Payload[10]==0x30 and ",
    "(tcp.Payload[11]==0x32 or tcp.Payload[11]==0x37)"
);

/// `DIVERT_PROLOG` (parity nfqws.c:1731).
pub const DIVERT_PROLOG: &str = "!impostor";

// ---------------------------------------------------------------------------
// per-option substring builders
// ---------------------------------------------------------------------------

/// `wf_make_pf` parity (nfqws.c:1593): one port-filter list into a
/// parenthesized `or`-joined term group for the given L4 protocol name
/// and port field. Single port — `(l4.field ==|!= port)`; range —
/// `(l4.field >=|< from and|or l4.field <=|> to)`. Empty list — typed
/// error (parity: `pf_parse("")` fails the reference build).
pub fn make_pf(filters: &[PortFilter], l4: &str, port_name: &str) -> Result<String, DpiError> {
    let invalid = |v: &str| DpiError::InvalidValue {
        option: "--wf-tcp-*/--wf-udp-*",
        value: v.to_owned(),
        reason: "port filter list is empty",
    };
    if filters.is_empty() {
        return Err(invalid(""));
    }
    let mut out = String::from("(");
    for (n, pf) in filters.iter().enumerate() {
        if n > 0 {
            out.push_str(" or ");
        }
        if pf.from == pf.to {
            let op = if pf.neg { "!=" } else { "==" };
            out.push_str(&format!("({l4}.{port_name} {op} {})", pf.from));
        } else {
            // parity: negation inverts both comparison directions and
            // the conjunction word ("< from or field > to" /
            // ">= from and field <= to").
            let (low_op, conj, high_op) = if pf.neg {
                ("<", "or", ">")
            } else {
                (">=", "and", "<=")
            };
            out.push_str(&format!(
                "({l4}.{port_name} {low_op} {} {conj} {l4}.{port_name} {high_op} {})",
                pf.from, pf.to
            ));
        }
        if out.len() > PORTFILTER_MAX {
            return Err(DpiError::FilterTooLarge {
                len: out.len(),
                max: PORTFILTER_MAX,
            });
        }
    }
    out.push(')');
    Ok(out)
}

/// `wf_make_icf` parity (nfqws.c:1623): ICMP filter list into a
/// parenthesized `or`-joined term group. `FilterMode::Filter` — the
/// v4/v6 type+code pair (code omitted when invalid — parity
/// `code_valid`); [`FilterMode::Any`] — `icmp or icmpv6`;
/// [`FilterMode::Skip`] contributes nothing. Nothing added — typed
/// error (parity `if (!buf[1]) return false`).
pub fn make_icf(filters: &[IcmpFilter]) -> Result<String, DpiError> {
    let mut out = String::from("(");
    let mut added = false;
    for icf in filters {
        let term = match icf.mode {
            FilterMode::Filter if icf.code_valid => Some(format!(
                "icmp.Type=={} and icmp.Code=={} or icmpv6.Type=={} and icmpv6.Code=={}",
                icf.type_, icf.code, icf.type_, icf.code
            )),
            FilterMode::Filter => Some(format!(
                "icmp.Type=={} or icmpv6.Type=={}",
                icf.type_, icf.type_
            )),
            FilterMode::Any => Some("icmp or icmpv6".to_owned()),
            FilterMode::Skip => None, // parity: goto dont_add
        };
        let Some(term) = term else { continue };
        if added {
            out.push_str(" or ");
        }
        out.push_str(&term);
        added = true;
        if out.len() > PORTFILTER_MAX {
            return Err(DpiError::FilterTooLarge {
                len: out.len(),
                max: PORTFILTER_MAX,
            });
        }
    }
    if !added {
        return Err(DpiError::InvalidValue {
            option: "--wf-icmp-*",
            value: String::new(),
            reason: "no ICMP filter term added (all elements skipped)",
        });
    }
    out.push(')');
    Ok(out)
}

/// `wf_make_ipf` parity (nfqws.c:1662): IP-proto filter list. NOTE
/// (parity comment): WinDivert cannot walk IPv6 extension headers —
/// the first extension header type is matched instead of the real
/// protocol; the term covers both families.
pub fn make_ipf(filters: &[IppFilter]) -> Result<String, DpiError> {
    let mut out = String::from("(");
    let mut added = false;
    for ipf in filters {
        let term = match ipf.mode {
            FilterMode::Filter => Some(format!(
                "ip.Protocol=={} or ipv6.NextHdr=={}",
                ipf.proto, ipf.proto
            )),
            FilterMode::Any => Some("ip or ipv6".to_owned()),
            FilterMode::Skip => None,
        };
        let Some(term) = term else { continue };
        if added {
            out.push_str(" or ");
        }
        out.push_str(&term);
        added = true;
        if out.len() > PORTFILTER_MAX {
            return Err(DpiError::FilterTooLarge {
                len: out.len(),
                max: PORTFILTER_MAX,
            });
        }
    }
    if !added {
        return Err(DpiError::InvalidValue {
            option: "--wf-ipp-*",
            value: String::new(),
            reason: "no IP-proto filter term added (all elements skipped)",
        });
    }
    out.push(')');
    Ok(out)
}

// ---------------------------------------------------------------------------
// full filter construction (parity the intercept call site)
// ---------------------------------------------------------------------------

/// Resolve one raw filter source (divergence note 2: lazy resolution;
/// `@path` form only — the `+ofs`/hex forms are unreachable through
/// these options in the reference). Plain values pass through
/// byte-exact. File sources: read budget `MAX_FILTER_LEN - 1` (parity
/// `sz = WINDIVERT_MAX - 1`), explicit overflow error (divergence
/// note 1), UTF-8 required (divergence note 3).
fn resolve_raw_field(value: &str, option: &'static str) -> Result<String, DpiError> {
    let Some(path) = value.strip_prefix('@') else {
        return Ok(value.to_owned());
    };
    let bytes = std::fs::read(path).map_err(|e| DpiError::WindivertFilterFile {
        path: path.to_owned(),
        source: e,
    })?;
    if bytes.len() > MAX_FILTER_LEN - 1 {
        return Err(DpiError::FilterTooLarge {
            len: bytes.len(),
            max: MAX_FILTER_LEN - 1,
        });
    }
    String::from_utf8(bytes).map_err(|_| DpiError::InvalidValue {
        option,
        value: path.to_owned(),
        reason: "raw filter file is not valid UTF-8",
    })
}

/// Build the effective filter string. Parity the intercept path
/// (nfqws.c:3478-3523) + `wf_make_filter` (nfqws.c:1733-1809):
///
/// - `intercept = false` → the inert `"false"` filter (parity
///   `snprintf(..., "false")`, nfqws.c:3522);
/// - `--wf-raw` set (non-empty after resolution) → used as-is (parity
///   the `!*params.windivert_filter` guard — construction skipped;
///   an EMPTY resolved raw falls through to construction, parity: the
///   reference buffer stays `'\0'`);
/// - otherwise the full construction; the empty set (no port/icmp/ipp
///   lists AND no raw parts — parity nfqws.c:3483, note that
///   `--wf-raw-filter` alone does NOT satisfy the check) → typed
///   [`DpiError::FilterEmpty`];
/// - `server = true` swaps the src/dst argument pairs feeding the
///   formal parameters (parity nfqws.c:3489-3498).
pub fn build_filter(
    capture: &CaptureParams,
    server: bool,
    intercept: bool,
) -> Result<String, DpiError> {
    if !intercept {
        return Ok("false".to_owned());
    }

    // --wf-raw pass-through (parity 3481).
    if let Some(raw) = &capture.raw {
        let resolved = resolve_raw_field(raw, "--wf-raw")?;
        if !resolved.is_empty() {
            if resolved.len() > MAX_FILTER_LEN {
                return Err(DpiError::FilterTooLarge {
                    len: resolved.len(),
                    max: MAX_FILTER_LEN,
                });
            }
            return Ok(resolved);
        }
    }

    // Empty-set refusal (parity 3483): the eight typed lists + the
    // raw-part list. The reference checks the BUILT strings — each
    // option builds SrcPort+DstPort terms together, so the list-level
    // check is equivalent (a non-empty list always builds non-empty
    // terms).
    if capture.tcp_in.is_empty()
        && capture.tcp_out.is_empty()
        && capture.udp_in.is_empty()
        && capture.udp_out.is_empty()
        && capture.icmp_in.is_empty()
        && capture.icmp_out.is_empty()
        && capture.ipp_in.is_empty()
        && capture.ipp_out.is_empty()
        && capture.raw_part.is_empty()
    {
        return Err(DpiError::FilterEmpty);
    }

    // Per-option substring builders: every port option expands to
    // BOTH SrcPort and DstPort terms (parity 3114-3145); an empty
    // list builds the empty string (= "unset" in the C buffer
    // semantics).
    let tcp_in_src = make_pf_opt(&capture.tcp_in, "tcp", "SrcPort")?;
    let tcp_in_dst = make_pf_opt(&capture.tcp_in, "tcp", "DstPort")?;
    let tcp_out_src = make_pf_opt(&capture.tcp_out, "tcp", "SrcPort")?;
    let tcp_out_dst = make_pf_opt(&capture.tcp_out, "tcp", "DstPort")?;
    let udp_in_src = make_pf_opt(&capture.udp_in, "udp", "SrcPort")?;
    let udp_in_dst = make_pf_opt(&capture.udp_in, "udp", "DstPort")?;
    let udp_out_src = make_pf_opt(&capture.udp_out, "udp", "SrcPort")?;
    let udp_out_dst = make_pf_opt(&capture.udp_out, "udp", "DstPort")?;
    let icf_in = make_icf_opt(&capture.icmp_in)?;
    let icf_out = make_icf_opt(&capture.icmp_out)?;
    let ipf_in = make_ipf_opt(&capture.ipp_in)?;
    let ipf_out = make_ipf_opt(&capture.ipp_out)?;

    // Server-mode argument swap (parity 3489-3498): the formal
    // parameters of wf_make_filter receive the swapped pairs. The
    // reference builds all eight UDP strings but normally uses only
    // src_in/dst_out — server mode uses dst_in/src_out instead, so
    // all eight are built (parity) and selected here.
    let (tcp_src_out, tcp_dst_out, tcp_src_in, tcp_dst_in, udp_src_in, udp_dst_out) = if server {
        (
            tcp_out_dst,
            tcp_out_src,
            tcp_in_dst,
            tcp_in_src,
            udp_in_dst,
            udp_out_src,
        )
    } else {
        (
            tcp_out_src,
            tcp_out_dst,
            tcp_in_src,
            tcp_in_dst,
            udp_in_src,
            udp_out_dst,
        )
    };

    // bHaveTCP gate (parity 1748).
    let b_have_tcp = !tcp_src_in.is_empty() || !tcp_dst_out.is_empty();

    let mut wf = String::from(DIVERT_PROLOG);
    if capture.filter_loopback {
        wf.push_str("\nand !loopback");
    }
    // parity `if (IfIdx)` — the term appears only for a NON-ZERO
    // interface index (SubIfIdx alone does not trigger it).
    if let Some(iface) = capture.iface
        && iface.idx != 0
    {
        wf.push_str(&format!(
            "\nand ifIdx={} and subIfIdx={}",
            iface.idx, iface.sub_idx
        ));
    }
    // parity `if (ipv4 ^ ipv6)` — both or neither: no L3 term.
    if capture.ipv4 ^ capture.ipv6 {
        wf.push_str(if capture.ipv4 {
            "\nand ip"
        } else {
            "\nand ipv6"
        });
    }
    if b_have_tcp && !capture.tcp_empty {
        wf.push_str("\nand ");
        wf.push_str(DIVERT_TCP_NOT_EMPTY);
    }
    // --wf-raw-filter: AND-ed before the OR-block (parity 1760-1761).
    let raw_filter = match &capture.raw_filter {
        Some(v) => resolve_raw_field(v, "--wf-raw-filter")?,
        None => String::new(),
    };
    if !raw_filter.is_empty() {
        wf.push_str("\nand\n(\n");
        wf.push_str(&raw_filter);
        wf.push_str("\n)");
    }
    // The OR-block opener (parity 1763): "false" + optional terms —
    // with no terms the block stays inert (the empty-set refusal
    // above is the only guard).
    wf.push_str("\nand\n(\n false");
    if b_have_tcp {
        // parity 1770: " or\n " + HTTP redirect (orchestrator may
        // always redirect TCP matches).
        wf.push_str(" or\n ");
        wf.push_str(DIVERT_HTTP_REDIRECT);
    }
    for part in &capture.raw_part {
        // parity 1777: " or\n (\n<part>\n )" — appended unconditionally
        // for every list element (an empty resolved part still
        // appends; parity strlist semantics).
        let resolved = resolve_raw_field(part, "--wf-raw-part")?;
        wf.push_str(" or\n (\n");
        wf.push_str(&resolved);
        wf.push_str("\n )");
    }
    // Directional terms (parity 1781-1799). TCP pairs: each non-empty
    // direction ALSO carries the opposite-direction SYN/RST/FIN term
    // (conntrack parity comments 1784/1790).
    if !tcp_dst_out.is_empty() {
        wf.push_str(" or\n outbound and ");
        wf.push_str(&tcp_dst_out);
        wf.push_str(" or\n inbound and ");
        wf.push_str(DIVERT_TCP_ALWAYS);
        wf.push_str(" and ");
        wf.push_str(&tcp_src_out);
    }
    if !tcp_src_in.is_empty() {
        wf.push_str(" or\n inbound and ");
        wf.push_str(&tcp_src_in);
        wf.push_str(" or\n outbound and ");
        wf.push_str(DIVERT_TCP_ALWAYS);
        wf.push_str(" and ");
        wf.push_str(&tcp_dst_in);
    }
    if !udp_dst_out.is_empty() {
        wf.push_str(" or\n outbound and ");
        wf.push_str(&udp_dst_out);
    }
    if !udp_src_in.is_empty() {
        wf.push_str(" or\n inbound and ");
        wf.push_str(&udp_src_in);
    }
    if !icf_in.is_empty() {
        wf.push_str(" or\n inbound and ");
        wf.push_str(&icf_in);
    }
    if !icf_out.is_empty() {
        wf.push_str(" or\n outbound and ");
        wf.push_str(&icf_out);
    }
    if !ipf_in.is_empty() {
        wf.push_str(" or\n inbound and ");
        wf.push_str(&ipf_in);
    }
    if !ipf_out.is_empty() {
        wf.push_str(" or\n outbound and ");
        wf.push_str(&ipf_out);
    }
    wf.push_str("\n)");

    // LAN exclusion gate (parity 1803-1806): the family selection is
    // `ipv4 ? ipv6 ? both : v4 : v6` — neither family selected takes
    // the v6 branch (parity quirk, kept).
    if capture.filter_lan {
        let dst = if capture.ipv4 && capture.ipv6 {
            DIVERT_NO_LOCALNETS_DST
        } else if capture.ipv4 {
            DIVERT_NO_LOCALNETS_V4_DST
        } else {
            DIVERT_NO_LOCALNETS_V6_DST
        };
        let src = if capture.ipv4 && capture.ipv6 {
            DIVERT_NO_LOCALNETS_SRC
        } else if capture.ipv4 {
            DIVERT_NO_LOCALNETS_V4_SRC
        } else {
            DIVERT_NO_LOCALNETS_V6_SRC
        };
        wf.push_str("\nand\n(\n outbound and ");
        wf.push_str(dst);
        wf.push_str("\n or\n inbound and ");
        wf.push_str(src);
        wf.push_str("\n)\n");
    }

    // Divergence note 1: explicit overflow error instead of the
    // reference's silent snprintf truncation.
    if wf.len() > MAX_FILTER_LEN {
        return Err(DpiError::FilterTooLarge {
            len: wf.len(),
            max: MAX_FILTER_LEN,
        });
    }
    Ok(wf)
}

/// Empty list → empty string (= "unset"); non-empty delegates to
/// [`make_pf`] (which errors on an empty list — unreachable here).
fn make_pf_opt(list: &[PortFilter], l4: &str, port_name: &str) -> Result<String, DpiError> {
    if list.is_empty() {
        Ok(String::new())
    } else {
        make_pf(list, l4, port_name)
    }
}

/// Empty list → empty string; otherwise [`make_icf`].
fn make_icf_opt(list: &[IcmpFilter]) -> Result<String, DpiError> {
    if list.is_empty() {
        Ok(String::new())
    } else {
        make_icf(list)
    }
}

/// Empty list → empty string; otherwise [`make_ipf`].
fn make_ipf_opt(list: &[IppFilter]) -> Result<String, DpiError> {
    if list.is_empty() {
        Ok(String::new())
    } else {
        make_ipf(list)
    }
}

// ---------------------------------------------------------------------------
// Jenks hash (published algorithm — independent transcription; see the
// module header and tests for the cross-check provenance)
// ---------------------------------------------------------------------------

/// The Jenks mix step (`HASH_JEN_MIX`, uthash definition pinned at the
/// reference revision): three wrapping u32 lanes, nine rounds. The C
/// macro mutates all three lanes in place (the loop carries them into
/// the next chunk); the final mix consumes only the `c` lane.
fn jenks_mix(mut a: u32, mut b: u32, mut c: u32) -> (u32, u32, u32) {
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 13;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 8;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 13;
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 12;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 16;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 5;
    a = a.wrapping_sub(b);
    a = a.wrapping_sub(c);
    a ^= c >> 3;
    b = b.wrapping_sub(c);
    b = b.wrapping_sub(a);
    b ^= a << 10;
    c = c.wrapping_sub(a);
    c = c.wrapping_sub(b);
    c ^= b >> 15;
    (a, b, c)
}

/// Bob Jenks' hash — the variant pinned by the reference (`HASH_JEN`
/// in `uthash.h` @ zapret2 `b2be05b5b98`, used through `hash_jen`):
/// 12-byte little-endian lanes mixed through `jenks_mix`, the original
/// length folded in, the tail distributed over the three lanes by the
/// reference's switch fallthrough (statement N runs iff `k >= N`),
/// final mix. Published algorithm; this is an independent transcription
/// cross-checked against a second transcription before the regression
/// vectors were pinned (see tests).
pub fn hash_jen(data: &[u8]) -> u32 {
    let mut hash: u32 = 0xfeed_beef;
    let mut i: u32 = 0x9e37_79b9;
    let mut j: u32 = 0x9e37_79b9;
    // `as_chunks::<12>()` splits into 12-byte arrays + remainder in one
    // step (clippy prefers it over `chunks_exact` with a constant size;
    // stabilized Rust 1.87, within the 1.89 MSRV).
    let (chunks, tail) = data.as_chunks::<12>();
    for c in chunks {
        i = i.wrapping_add(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        j = j.wrapping_add(u32::from_le_bytes([c[4], c[5], c[6], c[7]]));
        hash = hash.wrapping_add(u32::from_le_bytes([c[8], c[9], c[10], c[11]]));
        (i, j, hash) = jenks_mix(i, j, hash);
    }
    // parity: `hashv += (unsigned)(keylen)` — the ORIGINAL length.
    hash = hash.wrapping_add(data.len() as u32);
    let k = tail.len();
    // parity: the switch fallthrough — case N's statement runs iff
    // k >= N. Cases 11..9 feed `hash`, cases 8..5 feed `j`, cases
    // 4..1 feed `i` (uthash variant — NOT the classic all-into-hash
    // tail).
    if k >= 11 {
        hash = hash.wrapping_add((tail[10] as u32) << 24);
    }
    if k >= 10 {
        hash = hash.wrapping_add((tail[9] as u32) << 16);
    }
    if k >= 9 {
        hash = hash.wrapping_add((tail[8] as u32) << 8);
    }
    if k >= 8 {
        j = j.wrapping_add((tail[7] as u32) << 24);
    }
    if k >= 7 {
        j = j.wrapping_add((tail[6] as u32) << 16);
    }
    if k >= 6 {
        j = j.wrapping_add((tail[5] as u32) << 8);
    }
    if k >= 5 {
        j = j.wrapping_add(tail[4] as u32);
    }
    if k >= 4 {
        i = i.wrapping_add((tail[3] as u32) << 24);
    }
    if k >= 3 {
        i = i.wrapping_add((tail[2] as u32) << 16);
    }
    if k >= 2 {
        i = i.wrapping_add((tail[1] as u32) << 8);
    }
    if k >= 1 {
        i = i.wrapping_add(tail[0] as u32);
    }
    // parity: after the final mix only the `c` lane (hashv) is the
    // result; the mixed `a`/`b` lanes are discarded.
    jenks_mix(i, j, hash).2
}

// ---------------------------------------------------------------------------
// duplicate-instance key (parity hash_wf[WF_COUNT])
// ---------------------------------------------------------------------------

/// `WF_COUNT` slot count (parity `t_wf_index` enum, nfqws.c:2309).
pub const DEDUP_SLOTS: usize = 16;

/// Slot indices (parity enum member order is NOT the fill order — the
/// constants below mirror the enum values).
pub const DEDUP_SLOT_TCP_IN: usize = 0;
pub const DEDUP_SLOT_UDP_IN: usize = 1;
pub const DEDUP_SLOT_TCP_OUT: usize = 2;
pub const DEDUP_SLOT_UDP_OUT: usize = 3;
pub const DEDUP_SLOT_ICMP_IN: usize = 4;
pub const DEDUP_SLOT_ICMP_OUT: usize = 5;
pub const DEDUP_SLOT_IPP_IN: usize = 6;
pub const DEDUP_SLOT_IPP_OUT: usize = 7;
/// Dead slot (parity: never filled — nfqws.c has no `hash_wf[WF_RAW]`
/// write).
pub const DEDUP_SLOT_RAW: usize = 8;
pub const DEDUP_SLOT_RAWF_PART: usize = 9;
pub const DEDUP_SLOT_RAWF_FILTER: usize = 10;
pub const DEDUP_SLOT_SSID_FILTER: usize = 11;
/// Parity quirk kept: holds the raw bool value, NOT a hash
/// (nfqws.c:3266 double assignment).
pub const DEDUP_SLOT_SSID_FILTER_NEG: usize = 12;
pub const DEDUP_SLOT_NLM_FILTER: usize = 13;
/// Parity quirk kept: raw bool value (nfqws.c:3277).
pub const DEDUP_SLOT_NLM_FILTER_NEG: usize = 14;
/// Effective raw filter hash (last-write-wins over --wf-raw /
/// --wf-raw-filter in the reference; divergence note 4: deterministic
/// precedence raw > raw_filter in Aeris).
pub const DEDUP_SLOT_RAWF: usize = 15;

/// The 16-slot duplicate-instance key (parity `hash_wf[WF_COUNT]`).
/// Same configuration → same key (the singleton guard of slice 10g);
/// parity with the winws2 process mutex name is NOT a goal (divergence
/// note 4 — canonical typed values, not raw option text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DedupKey([u32; DEDUP_SLOTS]);

impl DedupKey {
    /// Build the key from the capture parameters. Raw sources
    /// (`--wf-raw`, `--wf-raw-part`, `--wf-raw-filter`) are resolved
    /// here (divergence note 2 — lazy resolution); unreadable file
    /// sources fail typed.
    pub fn from_capture(capture: &CaptureParams) -> Result<Self, DpiError> {
        let mut slots = [0u32; DEDUP_SLOTS];
        slots[DEDUP_SLOT_TCP_IN] = hash_list(canonical_pf(&capture.tcp_in));
        slots[DEDUP_SLOT_UDP_IN] = hash_list(canonical_pf(&capture.udp_in));
        slots[DEDUP_SLOT_TCP_OUT] = hash_list(canonical_pf(&capture.tcp_out));
        slots[DEDUP_SLOT_UDP_OUT] = hash_list(canonical_pf(&capture.udp_out));
        slots[DEDUP_SLOT_ICMP_IN] = hash_list(canonical_icf(&capture.icmp_in));
        slots[DEDUP_SLOT_ICMP_OUT] = hash_list(canonical_icf(&capture.icmp_out));
        slots[DEDUP_SLOT_IPP_IN] = hash_list(canonical_ipp(&capture.ipp_in));
        slots[DEDUP_SLOT_IPP_OUT] = hash_list(canonical_ipp(&capture.ipp_out));
        // DEDUP_SLOT_RAW: dead (parity).
        slots[DEDUP_SLOT_RAWF_PART] = {
            let mut acc = 0u32;
            for part in &capture.raw_part {
                // parity `^=` accumulation over resolved parts.
                acc ^= hash_jen(resolve_raw_field(part, "--wf-raw-part")?.as_bytes());
            }
            acc
        };
        slots[DEDUP_SLOT_RAWF_FILTER] = match &capture.raw_filter {
            Some(v) => hash_jen(resolve_raw_field(v, "--wf-raw-filter")?.as_bytes()),
            None => 0,
        };
        slots[DEDUP_SLOT_SSID_FILTER] = hash_list(capture.ssid_filter.join(","));
        slots[DEDUP_SLOT_SSID_FILTER_NEG] = capture.ssid_filter_neg as u32;
        slots[DEDUP_SLOT_NLM_FILTER] = hash_list(capture.nlm_filter.join(","));
        slots[DEDUP_SLOT_NLM_FILTER_NEG] = capture.nlm_filter_neg as u32;
        // Effective raw filter (divergence note 4 precedence): the
        // reference fills WF_RAWF from --wf-raw (nfqws.c:3189, hash of
        // the resolved buffer even when empty) and from --wf-raw-filter
        // (:3231), last-write-wins over argv order; Aeris uses the
        // deterministic precedence raw > raw_filter.
        if let Some(raw) = &capture.raw {
            let resolved = resolve_raw_field(raw, "--wf-raw")?;
            slots[DEDUP_SLOT_RAWF] = hash_jen(resolved.as_bytes());
        } else if let Some(rf) = &capture.raw_filter {
            let resolved = resolve_raw_field(rf, "--wf-raw-filter")?;
            slots[DEDUP_SLOT_RAWF] = hash_jen(resolved.as_bytes());
        }
        Ok(Self(slots))
    }

    /// The raw slots (parity `hash_wf` contents).
    pub fn slots(&self) -> &[u32; DEDUP_SLOTS] {
        &self.0
    }

    /// The final mutex-name number (parity `hash_jen(hash_wf,
    /// sizeof(hash_wf))` — the array hashed as its raw little-endian
    /// byte image, x86 memory order).
    pub fn final_hash(&self) -> u32 {
        let mut bytes = Vec::with_capacity(DEDUP_SLOTS * 4);
        for slot in self.0 {
            bytes.extend_from_slice(&slot.to_le_bytes());
        }
        hash_jen(&bytes)
    }
}

/// Hash of a canonical list serialization; an EMPTY serialization
/// leaves the slot at 0 (parity: an absent option keeps the
/// zero-initialized slot).
fn hash_list(canonical: String) -> u32 {
    if canonical.is_empty() {
        0
    } else {
        hash_jen(canonical.as_bytes())
    }
}

/// Canonical port-list serialization (divergence note 4): elements
/// joined with `,`; `~` negation prefix; single port or `from-to`
/// range. Round-trip stable through [`PortFilter::parse`] (the deny-all
/// literal `0` canonicalizes to `~0` — parse re-applies the negation).
fn canonical_pf(list: &[PortFilter]) -> String {
    list.iter()
        .map(|pf| {
            let neg = if pf.neg { "~" } else { "" };
            if pf.from == pf.to {
                format!("{neg}{}", pf.from)
            } else {
                format!("{neg}{}-{}", pf.from, pf.to)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Canonical ICMP-list serialization: `*` / `-` / `type` / `type:code`.
fn canonical_icf(list: &[IcmpFilter]) -> String {
    list.iter()
        .map(|icf| match icf.mode {
            FilterMode::Any => "*".to_owned(),
            FilterMode::Skip => "-".to_owned(),
            FilterMode::Filter if icf.code_valid => format!("{}:{}", icf.type_, icf.code),
            FilterMode::Filter => format!("{}", icf.type_),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Canonical IP-proto-list serialization: `*` / `-` / `proto`.
fn canonical_ipp(list: &[IppFilter]) -> String {
    list.iter()
        .map(|ipf| match ipf.mode {
            FilterMode::Any => "*".to_owned(),
            FilterMode::Skip => "-".to_owned(),
            FilterMode::Filter => format!("{}", ipf.proto),
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::WfIface;
    use crate::filters::PortFilter;

    // -- Jenks vectors ------------------------------------------------------
    // Derived by cross-checking TWO independent transcriptions of the
    // pinned HASH_JEN definition (uthash.h @ zapret2 b2be05b5b98)
    // before pinning: a Python transcription (development-time check,
    // not committed) and this Rust implementation. Regression pin —
    // parity with the winws2 process mutex name is NOT a goal
    // (divergence note 4).

    #[test]
    fn jenks_regression_vectors() {
        assert_eq!(hash_jen(b""), 0x0ee1_c8aa);
        assert_eq!(hash_jen(b"a"), 0xfb48_d8c3);
        assert_eq!(hash_jen(b"ab"), 0x521a_0963);
        assert_eq!(hash_jen(b"80,443"), 0xd49d_469c);
        assert_eq!(hash_jen(b"80-90"), 0xc1f5_ee96);
        assert_eq!(hash_jen(b"~80"), 0xbb78_c589);
        // boundary lengths: 11 (max tail), 12 (one full chunk), 13
        assert_eq!(hash_jen(b"0123456789a"), 0x6cdccb5f);
        assert_eq!(hash_jen(b"0123456789ab"), 0xea85fc7c);
        assert_eq!(hash_jen(b"0123456789abc"), 0x2bc93519);
        assert_eq!(hash_jen(b"tcp.SrcPort==80 or tcp.DstPort==80"), 0x90d7de3d);
        assert_eq!(hash_jen(&bytes_range(40)), 0xd4bc82e2);
    }

    fn bytes_range(n: usize) -> Vec<u8> {
        (0..n as u8).collect()
    }

    #[test]
    fn jenks_determinism_and_length_sensitivity() {
        // determinism
        assert_eq!(hash_jen(b"same"), hash_jen(b"same"));
        // single-bit avalanche sanity: flipping one bit changes the hash
        assert_ne!(
            hash_jen(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
            hash_jen(b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        );
        // length fold: 12-byte input vs the same 12 bytes + length
        // effect is inside the hash (no dedicated vector needed — the
        // regression pin above covers the boundary lengths).
        assert_ne!(hash_jen(b"0123456789ab"), hash_jen(b"0123456789ac"));
    }

    #[test]
    fn localnets_constants_composition_guard() {
        // transcription guard: the written-out SRC/DST constants equal
        // the reference macro composition "( v4 or v6 )" (concat! takes
        // literals only, so the composition is written out — this test
        // catches a typo).
        let src_expected =
            format!("({DIVERT_NO_LOCALNETS_V4_SRC} or {DIVERT_NO_LOCALNETS_V6_SRC})");
        assert_eq!(DIVERT_NO_LOCALNETS_SRC, src_expected);
        let dst_expected =
            format!("({DIVERT_NO_LOCALNETS_V4_DST} or {DIVERT_NO_LOCALNETS_V6_DST})");
        assert_eq!(DIVERT_NO_LOCALNETS_DST, dst_expected);
    }

    // -- per-option builders -------------------------------------------------

    #[test]
    fn make_pf_golden_strings() {
        let single = PortFilter {
            from: 80,
            to: 80,
            neg: false,
        };
        assert_eq!(
            make_pf(&[single], "tcp", "SrcPort").unwrap(),
            "((tcp.SrcPort == 80))"
        );
        let neg = PortFilter {
            from: 80,
            to: 80,
            neg: true,
        };
        assert_eq!(
            make_pf(&[neg], "tcp", "DstPort").unwrap(),
            "((tcp.DstPort != 80))"
        );
        let range = PortFilter {
            from: 80,
            to: 90,
            neg: false,
        };
        assert_eq!(
            make_pf(&[range], "udp", "SrcPort").unwrap(),
            "((udp.SrcPort >= 80 and udp.SrcPort <= 90))"
        );
        let neg_range = PortFilter {
            from: 80,
            to: 90,
            neg: true,
        };
        assert_eq!(
            make_pf(&[neg_range], "udp", "SrcPort").unwrap(),
            "((udp.SrcPort < 80 or udp.SrcPort > 90))"
        );
        // multi-element: or-joined inside one paren pair
        let multi = [
            PortFilter {
                from: 80,
                to: 80,
                neg: false,
            },
            PortFilter {
                from: 443,
                to: 443,
                neg: false,
            },
        ];
        assert_eq!(
            make_pf(&multi, "tcp", "SrcPort").unwrap(),
            "((tcp.SrcPort == 80) or (tcp.SrcPort == 443))"
        );
        // deny-all literal port 0 parses to neg=true, from==to
        let deny = PortFilter::parse("0").unwrap();
        assert_eq!(
            make_pf(&[deny], "tcp", "SrcPort").unwrap(),
            "((tcp.SrcPort != 0))"
        );
    }

    #[test]
    fn make_pf_empty_list_is_error() {
        // parity: pf_parse("") fails the reference build
        assert!(make_pf(&[], "tcp", "SrcPort").is_err());
    }

    #[test]
    fn make_icf_golden_strings() {
        // parity: the icmp/ip-proto term strings carry NO inner parens
        // (s1 is appended bare), so the whole group is a single paren
        // pair — unlike make_pf whose s1 already has parens.
        let type_only = IcmpFilter {
            mode: FilterMode::Filter,
            type_: 8,
            code: 0,
            code_valid: false,
        };
        assert_eq!(
            make_icf(&[type_only]).unwrap(),
            "(icmp.Type==8 or icmpv6.Type==8)"
        );
        let with_code = IcmpFilter {
            mode: FilterMode::Filter,
            type_: 3,
            code: 4,
            code_valid: true,
        };
        assert_eq!(
            make_icf(&[with_code]).unwrap(),
            "(icmp.Type==3 and icmp.Code==4 or icmpv6.Type==3 and icmpv6.Code==4)"
        );
        let any = IcmpFilter {
            mode: FilterMode::Any,
            type_: 0,
            code: 0,
            code_valid: false,
        };
        assert_eq!(make_icf(&[any]).unwrap(), "(icmp or icmpv6)");
        // skip contributes nothing; skip-only list is an error
        let skip = IcmpFilter {
            mode: FilterMode::Skip,
            type_: 0,
            code: 0,
            code_valid: false,
        };
        assert!(make_icf(&[skip]).is_err());
        // mixed: skip dropped, filter kept
        assert_eq!(
            make_icf(&[skip, type_only]).unwrap(),
            "(icmp.Type==8 or icmpv6.Type==8)"
        );
    }

    #[test]
    fn make_ipf_golden_strings() {
        let proto = IppFilter {
            mode: FilterMode::Filter,
            proto: 6,
        };
        assert_eq!(
            make_ipf(&[proto]).unwrap(),
            "(ip.Protocol==6 or ipv6.NextHdr==6)"
        );
        let any = IppFilter {
            mode: FilterMode::Any,
            proto: 0xFF,
        };
        assert_eq!(make_ipf(&[any]).unwrap(), "(ip or ipv6)");
        let skip = IppFilter {
            mode: FilterMode::Skip,
            proto: 0xFF,
        };
        assert!(make_ipf(&[skip]).is_err());
    }

    // -- full filter construction -------------------------------------------

    fn capture_with_tcp_in(port: u16) -> CaptureParams {
        CaptureParams {
            tcp_in: vec![PortFilter {
                from: port,
                to: port,
                neg: false,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn intercept_zero_is_false_mode() {
        // parity nfqws.c:3522 — no construction at all
        let c = CaptureParams::default();
        assert_eq!(build_filter(&c, false, false).unwrap(), "false");
    }

    #[test]
    fn empty_set_is_refused() {
        // parity nfqws.c:3483 — no ports, no raw parts
        let c = CaptureParams::default();
        assert!(matches!(
            build_filter(&c, false, true),
            Err(DpiError::FilterEmpty)
        ));
        // --wf-raw-filter alone does NOT satisfy the check (parity:
        // the reference check list excludes wf_raw_filter)
        let c2 = CaptureParams {
            raw_filter: Some("tcp.DstPort==443".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            build_filter(&c2, false, true),
            Err(DpiError::FilterEmpty)
        ));
        // a raw PART satisfies it
        let c3 = CaptureParams {
            raw_part: vec!["tcp.DstPort==443".to_owned()],
            ..Default::default()
        };
        assert!(build_filter(&c3, false, true).is_ok());
    }

    #[test]
    fn golden_filter_tcp_in_only() {
        let c = capture_with_tcp_in(80);
        let got = build_filter(&c, false, true).unwrap();
        // parity whitespace: " false" + " or\n " + redirect (no newline
        // between "false" and "or"); the directional terms each start
        // with " or\n".
        let expected = format!(
            "{DIVERT_PROLOG}\nand !loopback\nand {DIVERT_TCP_NOT_EMPTY}\nand\n(\n false or\n {DIVERT_HTTP_REDIRECT} or\n inbound and ((tcp.SrcPort == 80)) or\n outbound and {DIVERT_TCP_ALWAYS} and ((tcp.DstPort == 80))\n)\nand\n(\n outbound and {DIVERT_NO_LOCALNETS_DST}\n or\n inbound and {DIVERT_NO_LOCALNETS_SRC}\n)\n"
        );
        assert_eq!(got, expected);
    }

    #[test]
    fn server_mode_swaps_src_dst_pairs() {
        // parity nfqws.c:3489-3498: server mode feeds the formal
        // parameters swapped pairs. tcp-out only: formal tcp_dst_out
        // receives the tcp_out SrcPort string, formal tcp_src_out the
        // DstPort string.
        let c = CaptureParams {
            tcp_out: vec![PortFilter {
                from: 443,
                to: 443,
                neg: false,
            }],
            ..Default::default()
        };
        let normal = build_filter(&c, false, true).unwrap();
        let server = build_filter(&c, true, true).unwrap();
        assert_ne!(normal, server);
        // normal: tcp_dst_out = DstPort string -> outbound block first
        assert!(normal.contains("outbound and ((tcp.DstPort == 443))"));
        assert!(
            normal
                .contains("inbound and (tcp.Syn or tcp.Rst or tcp.Fin) and ((tcp.SrcPort == 443))")
        );
        // server: swapped — outbound carries the SrcPort string
        assert!(server.contains("outbound and ((tcp.SrcPort == 443))"));
        assert!(
            server
                .contains("inbound and (tcp.Syn or tcp.Rst or tcp.Fin) and ((tcp.DstPort == 443))")
        );
        // bHaveTCP differs: normal tcp_src_in empty + tcp_dst_out set;
        // server tcp_src_in (in DstPort of tcp_in) empty + tcp_dst_out
        // (SrcPort of tcp_out) set — both true here via dst_out.
        // HTTP-redirect term present in both (bHaveTCP true).
        assert!(server.contains(DIVERT_HTTP_REDIRECT));
    }

    #[test]
    fn udp_only_uses_src_in_and_dst_out() {
        // parity: the reference builds all four UDP strings but uses
        // only src_in (inbound) and dst_out (outbound) in normal mode.
        // Ports chosen non-colliding as substrings (53 vs 1234).
        let c = CaptureParams {
            udp_in: vec![PortFilter {
                from: 53,
                to: 53,
                neg: false,
            }],
            udp_out: vec![PortFilter {
                from: 1234,
                to: 1234,
                neg: false,
            }],
            ..Default::default()
        };
        let got = build_filter(&c, false, true).unwrap();
        // bHaveTCP false (no tcp strings) -> no TCP terms, no HTTP redirect
        assert!(!got.contains(DIVERT_TCP_NOT_EMPTY));
        assert!(!got.contains(DIVERT_HTTP_REDIRECT));
        assert!(got.contains("outbound and ((udp.DstPort == 1234))"));
        assert!(got.contains("inbound and ((udp.SrcPort == 53))"));
        // the unused udp_out SrcPort / udp_in DstPort strings never appear
        assert!(!got.contains("udp.SrcPort == 1234"));
        assert!(!got.contains("udp.DstPort == 53"));
    }

    #[test]
    fn raw_filter_passthrough_and_empty_fallthrough() {
        let mut c = capture_with_tcp_in(80);
        c.raw = Some("tcp.DstPort==443".to_owned());
        // raw wins: returned as-is, construction skipped
        assert_eq!(build_filter(&c, false, true).unwrap(), "tcp.DstPort==443");
        // empty resolved raw falls through to construction (parity:
        // the reference buffer stays '\0')
        let mut c2 = capture_with_tcp_in(80);
        c2.raw = Some(String::new());
        let built = build_filter(&c2, false, true).unwrap();
        assert!(built.starts_with(DIVERT_PROLOG));
    }

    #[test]
    fn raw_filter_term_anded_before_or_block() {
        let mut c = capture_with_tcp_in(80);
        c.raw_filter = Some("tcp.PayloadLength>100".to_owned());
        let got = build_filter(&c, false, true).unwrap();
        // parity 1760-1763: "and\n(\n<raw>\n)" then "and\n(\n false"
        // (no space between "(\n" and the raw term — the reference
        // format string is "\nand\n(\n%s\n)").
        let expected_mid = "\nand\n(\ntcp.PayloadLength>100\n)\nand\n(\n false";
        assert!(got.contains(expected_mid), "got: {got}");
    }

    #[test]
    fn iface_term_only_for_nonzero_idx() {
        // parity `if (IfIdx)`: idx=0 (even with sub_idx) -> no term
        let mut c = capture_with_tcp_in(80);
        c.iface = Some(WfIface { idx: 0, sub_idx: 3 });
        let got = build_filter(&c, false, true).unwrap();
        assert!(!got.contains("ifIdx"));
        // idx=5, sub=0 -> term with subIfIdx=0
        let mut c2 = capture_with_tcp_in(80);
        c2.iface = Some(WfIface { idx: 5, sub_idx: 0 });
        let got2 = build_filter(&c2, false, true).unwrap();
        assert!(got2.contains("\nand ifIdx=5 and subIfIdx=0"));
    }

    #[test]
    fn l3_single_family_terms() {
        let mut c = capture_with_tcp_in(80);
        c.ipv6 = false;
        let got = build_filter(&c, false, true).unwrap();
        assert!(got.contains("\nand ip\n"));
        let mut c2 = capture_with_tcp_in(80);
        c2.ipv4 = false;
        let got2 = build_filter(&c2, false, true).unwrap();
        assert!(got2.contains("\nand ipv6\n"));
        // LAN gate with ipv4-only: v4 terms only (parity quirk: neither
        // family also takes the v6 branch)
        assert!(!got2.contains("ip.SrcAddr"));
        assert!(got2.contains("ipv6.SrcAddr"));
        let mut c3 = capture_with_tcp_in(80);
        c3.ipv4 = false;
        c3.ipv6 = false;
        let got3 = build_filter(&c3, false, true).unwrap();
        assert!(got3.contains("ipv6.SrcAddr")); // neither -> v6 branch
    }

    #[test]
    fn tcp_empty_suppresses_not_empty_term() {
        let mut c = capture_with_tcp_in(80);
        c.tcp_empty = true;
        let got = build_filter(&c, false, true).unwrap();
        // parity 1757: bHaveTCP && !bTcpEmpty — suppressed here
        assert!(!got.contains(DIVERT_TCP_NOT_EMPTY));
        // HTTP-redirect term still present (bHaveTCP true)
        assert!(got.contains(DIVERT_HTTP_REDIRECT));
    }

    #[test]
    fn loopback_and_lan_gates() {
        let mut c = capture_with_tcp_in(80);
        c.filter_loopback = false;
        let got = build_filter(&c, false, true).unwrap();
        assert!(!got.contains("!loopback"));
        let mut c2 = capture_with_tcp_in(80);
        c2.filter_lan = false;
        let got2 = build_filter(&c2, false, true).unwrap();
        assert!(!got2.contains(DIVERT_NO_LOCALNETS_DST));
        // LAN block ends with a trailing newline (parity 1806 "\n)\n")
        let got3 = build_filter(&capture_with_tcp_in(80), false, true).unwrap();
        assert!(got3.ends_with(")\n"));
    }

    #[test]
    fn icmp_ipp_terms_directions() {
        let c = CaptureParams {
            icmp_in: vec![IcmpFilter {
                mode: FilterMode::Filter,
                type_: 8,
                code: 0,
                code_valid: false,
            }],
            ipp_out: vec![IppFilter {
                mode: FilterMode::Filter,
                proto: 6,
            }],
            ..Default::default()
        };
        let got = build_filter(&c, false, true).unwrap();
        // icmp/ip-proto terms carry no inner parens (single-paren group)
        assert!(got.contains("inbound and (icmp.Type==8 or icmpv6.Type==8)"));
        assert!(got.contains("outbound and (ip.Protocol==6 or ipv6.NextHdr==6)"));
    }

    // -- @file resolution and limits -----------------------------------------

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aeris-wf-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn raw_file_sources_resolve() {
        let dir = temp_dir("rawfile");
        let file = dir.join("filter.txt");
        std::fs::write(&file, b"tcp.DstPort==443").unwrap();
        let spec = format!("@{}", file.display());
        let mut c = capture_with_tcp_in(80);
        c.raw = Some(spec);
        assert_eq!(build_filter(&c, false, true).unwrap(), "tcp.DstPort==443");
        // missing file: typed error (parity "could not read")
        let c2 = CaptureParams {
            raw: Some(format!("@{}", dir.join("missing.txt").display())),
            ..Default::default()
        };
        let err = build_filter(&c2, false, true).unwrap_err();
        assert!(
            matches!(err, DpiError::WindivertFilterFile { .. }),
            "got {err:?}"
        );
        // invalid UTF-8: rejected (divergence note 3)
        let bin = dir.join("bin.txt");
        std::fs::write(&bin, [0xFF, 0xFE]).unwrap();
        let c3 = CaptureParams {
            tcp_in: vec![PortFilter {
                from: 80,
                to: 80,
                neg: false,
            }],
            raw_filter: Some(format!("@{}", bin.display())),
            ..Default::default()
        };
        let err = build_filter(&c3, false, true).unwrap_err();
        assert!(matches!(err, DpiError::InvalidValue { .. }), "got {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_part_list_appends_in_order() {
        let c = CaptureParams {
            raw_part: vec!["alpha".to_owned(), "beta".to_owned()],
            ..Default::default()
        };
        let got = build_filter(&c, false, true).unwrap();
        let ia = got.find("alpha").unwrap();
        let ib = got.find("beta").unwrap();
        assert!(ia < ib);
        // parity 1777: " or\n (\n%s\n )" — no space after "(\n".
        assert!(got.contains(" or\n (\nalpha\n )"), "got: {got}");
        assert!(got.contains(" or\n (\nbeta\n )"), "got: {got}");
    }

    #[test]
    fn overflow_is_explicit_error() {
        // divergence note 1: the reference truncates via snprintf;
        // Aeris fails. A raw-part list beyond WINDIVERT_MAX triggers.
        let part = "x".repeat(1000);
        let c = CaptureParams {
            raw_part: vec![part; 20], // ~20k+ bytes > 16384
            ..Default::default()
        };
        let err = build_filter(&c, false, true).unwrap_err();
        assert!(
            matches!(err, DpiError::FilterTooLarge { .. }),
            "got {err:?}"
        );
        // file source beyond the budget: explicit error
        let dir = temp_dir("overflow");
        let file = dir.join("big.txt");
        std::fs::write(&file, vec![b'a'; MAX_FILTER_LEN]).unwrap();
        let c2 = CaptureParams {
            raw: Some(format!("@{}", file.display())),
            ..Default::default()
        };
        let err = build_filter(&c2, false, true).unwrap_err();
        assert!(
            matches!(err, DpiError::FilterTooLarge { .. }),
            "got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- dedup key -----------------------------------------------------------

    #[test]
    fn dedup_key_same_config_same_key() {
        let a = capture_with_tcp_in(80);
        let b = capture_with_tcp_in(80);
        let ka = DedupKey::from_capture(&a).unwrap();
        let kb = DedupKey::from_capture(&b).unwrap();
        assert_eq!(ka, kb);
        assert_eq!(ka.final_hash(), kb.final_hash());
        // canonical collapse (divergence note 4): equivalent spellings
        // of the same parsed value ("80-80" vs "80") collide in Aeris
        // although the reference hashes the raw text verbatim.
        let mut c = capture_with_tcp_in(80);
        c.tcp_in = PortFilter::parse_list("80-80").unwrap();
        assert_eq!(
            DedupKey::from_capture(&c).unwrap(),
            DedupKey::from_capture(&b).unwrap()
        );
    }

    #[test]
    fn dedup_key_different_config_different_key() {
        let a = capture_with_tcp_in(80);
        let b = capture_with_tcp_in(443);
        assert_ne!(
            DedupKey::from_capture(&a).unwrap(),
            DedupKey::from_capture(&b).unwrap()
        );
        // the canonical serialization preserves list order — reordering
        // changes the key exactly like the reference raw-text hash.
        let c = CaptureParams {
            tcp_in: PortFilter::parse_list("80,443").unwrap(),
            ..Default::default()
        };
        let d = CaptureParams {
            tcp_in: PortFilter::parse_list("443,80").unwrap(),
            ..Default::default()
        };
        assert_ne!(
            DedupKey::from_capture(&c).unwrap(),
            DedupKey::from_capture(&d).unwrap()
        );
    }

    #[test]
    fn dedup_slots_parity_quirks() {
        // NEG slots hold the raw bool value (parity double assignment)
        let mut c = capture_with_tcp_in(80);
        c.ssid_filter_neg = true;
        c.nlm_filter_neg = true;
        let key = DedupKey::from_capture(&c).unwrap();
        assert_eq!(key.slots()[DEDUP_SLOT_SSID_FILTER_NEG], 1);
        assert_eq!(key.slots()[DEDUP_SLOT_NLM_FILTER_NEG], 1);
        // WF_RAW slot is dead (parity: never filled)
        assert_eq!(key.slots()[DEDUP_SLOT_RAW], 0);
        // absent lists keep zero slots
        let plain = DedupKey::from_capture(&capture_with_tcp_in(80)).unwrap();
        assert_eq!(plain.slots()[DEDUP_SLOT_ICMP_IN], 0);
        assert_eq!(plain.slots()[DEDUP_SLOT_RAWF], 0);
        assert_eq!(plain.slots()[DEDUP_SLOT_TCP_IN], hash_jen(b"80"));
    }

    #[test]
    fn dedup_raw_precedence_raw_over_raw_filter() {
        let mut c = capture_with_tcp_in(80);
        c.raw = Some("RAWWIN".to_owned());
        c.raw_filter = Some("FILTERWIN".to_owned());
        let key = DedupKey::from_capture(&c).unwrap();
        assert_eq!(key.slots()[DEDUP_SLOT_RAWF], hash_jen(b"RAWWIN"));
        // without raw: raw_filter fills the slot
        let mut c2 = capture_with_tcp_in(80);
        c2.raw_filter = Some("FILTERWIN".to_owned());
        let key2 = DedupKey::from_capture(&c2).unwrap();
        assert_eq!(key2.slots()[DEDUP_SLOT_RAWF], hash_jen(b"FILTERWIN"));
        // empty resolved raw still fills the slot (parity :3189 hashes
        // the buffer unconditionally)
        let mut c3 = capture_with_tcp_in(80);
        c3.raw = Some(String::new());
        let key3 = DedupKey::from_capture(&c3).unwrap();
        assert_eq!(key3.slots()[DEDUP_SLOT_RAWF], hash_jen(b""));
    }

    #[test]
    fn dedup_raw_part_xor_accumulation() {
        let c = CaptureParams {
            raw_part: vec!["a".to_owned(), "b".to_owned()],
            ..Default::default()
        };
        let key = DedupKey::from_capture(&c).unwrap();
        assert_eq!(
            key.slots()[DEDUP_SLOT_RAWF_PART],
            hash_jen(b"a") ^ hash_jen(b"b")
        );
    }

    #[test]
    fn dedup_final_hash_is_slots_byte_image() {
        let key = DedupKey::from_capture(&capture_with_tcp_in(80)).unwrap();
        let mut bytes = Vec::new();
        for slot in key.slots() {
            bytes.extend_from_slice(&slot.to_le_bytes());
        }
        assert_eq!(key.final_hash(), hash_jen(&bytes));
    }
}
