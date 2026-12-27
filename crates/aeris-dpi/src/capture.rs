//! WinDivert capture parameter model — parity with the `__CYGWIN__`
//! fields of `struct params_s` and the `wf-*` option handlers of
//! `nfqws.c` @ `b2be05b5b98`.
//!
//! Slice 10a models the TYPED capture parameters only. The WinDivert
//! FFI itself (restricted load, SHA-256 TOFU pin, RAII — decision
//! R10-D2) and the filter-string construction (`wf_make_pf` /
//! `wf_make_icf` / `wf_make_ipf` plus the hash-based duplicate
//! detection) are slice 10d.

use crate::error::DpiError;
use crate::filters::{IcmpFilter, IppFilter, PortFilter};
use crate::lists::split_list_items;

/// Parsed `--wf-iface` value (parity `sscanf("%u.%u")` into
/// `IfIdx`/`SubIfIdx`; tightened to exactly two dot-separated
/// unsigned integers — lib.rs divergence note 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WfIface {
    pub idx: u32,
    pub sub_idx: u32,
}

/// Capture parameters (parity `__CYGWIN__` subset of `params_s` plus
/// the parse-time locals feeding the WinDivert filter construction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureParams {
    /// `--wf-iface=IfIdx.SubIfIdx` (parity `IfIdx`/`SubIfIdx`).
    pub iface: Option<WfIface>,
    /// `--wf-l3` OR-merged families (parity `wf_ipv4`/`wf_ipv6`,
    /// default both true — `init_params` leaves them at the main()
    /// initializers).
    pub ipv4: bool,
    pub ipv6: bool,
    /// `--wf-tcp-in`/`--wf-tcp-out`/`--wf-udp-in`/`--wf-udp-out`
    /// port filter lists. The reference expands each list into both
    /// `SrcPort` and `DstPort` WinDivert terms (`wf_make_pf` called
    /// twice per option); the model keeps one list per option.
    pub tcp_in: Vec<PortFilter>,
    pub tcp_out: Vec<PortFilter>,
    pub udp_in: Vec<PortFilter>,
    pub udp_out: Vec<PortFilter>,
    /// `--wf-icmp-in`/`--wf-icmp-out`.
    pub icmp_in: Vec<IcmpFilter>,
    pub icmp_out: Vec<IcmpFilter>,
    /// `--wf-ipp-in`/`--wf-ipp-out`.
    pub ipp_in: Vec<IppFilter>,
    pub ipp_out: Vec<IppFilter>,
    /// `--wf-raw` (raw WinDivert filter string; the `@file` form is
    /// kept as given — file loading is slice 10d).
    pub raw: Option<String>,
    /// `--wf-raw-part` (multiple allowed; the reference XOR-hashes
    /// them into the dedup hash — slice 10d).
    pub raw_part: Vec<String>,
    /// `--wf-raw-filter`.
    pub raw_filter: Option<String>,
    /// `--wf-tcp-empty` (parity `wf_tcp_empty`, default false).
    pub tcp_empty: bool,
    /// `--wf-filter-lan` (parity `wf_filter_lan`, default true).
    pub filter_lan: bool,
    /// `--wf-filter-loopback` (parity `wf_filter_loopback`, default
    /// true).
    pub filter_loopback: bool,
    /// `--wf-priority` (parity `wf_priority`, default 0, range
    /// -30000..30000 enforced at parse time).
    pub priority: i16,
    /// `--wf-save` (parity `wf_save_file`, default empty).
    pub save: Option<String>,
    /// `--wf-dup-check` (parity `bDupCheck`, default true).
    pub dup_check: bool,
    /// `--ssid-filter` (parity `ssid_filter` strlist).
    pub ssid_filter: Vec<String>,
    /// `--ssid-filter-neg` (parity `ssid_filter_neg`).
    pub ssid_filter_neg: bool,
    /// `--nlm-filter` (parity `nlm_filter` strlist).
    pub nlm_filter: Vec<String>,
    /// `--nlm-filter-neg` (parity `nlm_filter_neg`).
    pub nlm_filter_neg: bool,
}

impl Default for CaptureParams {
    fn default() -> Self {
        Self {
            iface: None,
            ipv4: true,
            ipv6: true,
            tcp_in: Vec::new(),
            tcp_out: Vec::new(),
            udp_in: Vec::new(),
            udp_out: Vec::new(),
            icmp_in: Vec::new(),
            icmp_out: Vec::new(),
            ipp_in: Vec::new(),
            ipp_out: Vec::new(),
            raw: None,
            raw_part: Vec::new(),
            raw_filter: None,
            tcp_empty: false,
            filter_lan: true,
            filter_loopback: true,
            priority: 0,
            save: None,
            dup_check: true,
            ssid_filter: Vec::new(),
            ssid_filter_neg: false,
            nlm_filter: Vec::new(),
            nlm_filter_neg: false,
        }
    }
}

/// Parity `wf_make_l3` into a pair of flags: comma-separated
/// `ipv4`/`ipv6` names, OR-merge (never resets), empty element is an
/// error (parity `strcmp` against the two names).
pub fn merge_l3(names: &str, ipv4: &mut bool, ipv6: &mut bool) -> Result<(), DpiError> {
    for item in names.split(',') {
        match item {
            "ipv4" => *ipv4 = true,
            "ipv6" => *ipv6 = true,
            _ => {
                return Err(DpiError::InvalidValue {
                    option: "--filter-l3/--wf-l3",
                    value: names.to_owned(),
                    reason: "expected comma-separated `ipv4`/`ipv6`",
                });
            }
        }
    }
    Ok(())
}

/// Parity `--wf-iface` value: exactly `uint.uint`.
pub fn parse_iface(s: &str) -> Result<WfIface, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option: "--wf-iface",
        value: s.to_owned(),
        reason: "expected IfIdx.SubIfIdx",
    };
    let (a, b) = s.split_once('.').ok_or_else(invalid)?;
    let parse_one = |v: &str| -> Option<u32> {
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        v.parse().ok()
    };
    Ok(WfIface {
        idx: parse_one(a).ok_or_else(invalid)?,
        sub_idx: parse_one(b).ok_or_else(invalid)?,
    })
}

/// Parity `--wf-priority`: signed integer in -30000..30000 (the
/// reference checks the range after `atoi`; an optional sign is
/// accepted — parity, unlike the unsigned parsers).
pub fn parse_priority(s: &str) -> Result<i16, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option: "--wf-priority",
        value: s.to_owned(),
        reason: "expected integer in -30000..30000",
    };
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    let v: i32 = digits.parse().map_err(|_| invalid())?;
    let v = if neg { -v } else { v };
    if !(-30000..=30000).contains(&v) {
        return Err(invalid());
    }
    Ok(v as i16)
}

/// `--hostlist`-style list options accept comma-separated elements;
/// this helper is shared by the wf port/icmp/ipp parsers in `args`
/// (kept here so the capture model owns its grammars).
pub(crate) fn wf_list<T, F>(s: &str, parse: F) -> Result<Vec<T>, DpiError>
where
    F: Fn(&str) -> Result<T, DpiError>,
{
    // parity wf_make_pf/wf_make_icf/wf_make_ipf: every comma element
    // must parse; an empty element fails the element parser.
    s.split(',').map(parse).collect()
}

/// Convenience for the strlist-based options (`--ssid-filter`,
/// `--nlm-filter`): parity `parse_strlist` — empty elements skipped.
pub fn parse_strlist(s: &str) -> Vec<String> {
    split_list_items(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_parity() {
        let c = CaptureParams::default();
        assert!(c.ipv4 && c.ipv6);
        assert!(c.filter_lan && c.filter_loopback);
        assert!(!c.tcp_empty);
        assert!(c.dup_check);
        assert_eq!(c.priority, 0);
        assert!(!c.ssid_filter_neg && !c.nlm_filter_neg);
    }

    #[test]
    fn l3_merge_or_semantics() {
        let (mut v4, mut v6) = (true, true);
        merge_l3("ipv4", &mut v4, &mut v6).unwrap();
        assert!(v4 && v6); // OR-merge never resets
        let (mut v4, mut v6) = (false, false);
        merge_l3("ipv6,ipv4", &mut v4, &mut v6).unwrap();
        assert!(v4 && v6);
        // empty element is an error (parity strcmp)
        let (mut v4, mut v6) = (true, true);
        assert!(merge_l3("ipv4,", &mut v4, &mut v6).is_err());
        assert!(merge_l3("tcp", &mut v4, &mut v6).is_err());
    }

    #[test]
    fn iface_grammar() {
        assert_eq!(parse_iface("5.2").unwrap(), WfIface { idx: 5, sub_idx: 2 });
        assert_eq!(parse_iface("0.0").unwrap(), WfIface { idx: 0, sub_idx: 0 });
        assert!(parse_iface("5").is_err());
        assert!(parse_iface("5.2.3").is_err());
        assert!(parse_iface("a.2").is_err());
        assert!(parse_iface("5.").is_err());
    }

    #[test]
    fn priority_grammar() {
        assert_eq!(parse_priority("30000").unwrap(), 30000);
        assert_eq!(parse_priority("-30000").unwrap(), -30000);
        assert_eq!(parse_priority("0").unwrap(), 0);
        assert!(parse_priority("30001").is_err());
        assert!(parse_priority("-30001").is_err());
        assert!(parse_priority("abc").is_err());
        assert!(parse_priority("").is_err());
        assert!(parse_priority("12x").is_err());
    }

    #[test]
    fn wf_port_lists_parity() {
        // parity wf_make_pf: comma elements each pf_parse'd
        let v = wf_list("80,443,19294-19344", PortFilter::parse).unwrap();
        assert_eq!(v.len(), 3);
        assert!(wf_list("80,", PortFilter::parse).is_err()); // empty element
        let v = wf_list("*", PortFilter::parse).unwrap();
        assert_eq!(v.len(), 1);
    }
}
