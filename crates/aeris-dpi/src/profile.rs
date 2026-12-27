//! Desync profile model — parity with `struct desync_profile`
//! (`params.h`), `dp_init`/`dp_empty_filter`/`dp_copy` (`params.c`)
//! and the copy helpers in `pools.c` @ `b2be05b5b98`.
//!
//! Windows (`__CYGWIN__`) variant of the struct: Linux-only fields
//! (`filter_mark`, `filter_mark_mask`) and `HAS_FILTER_SSID`-only
//! fields (`filter_ssid`, `filter_ssid_neg`) are absent — parity
//! with the reference Windows build (lib.rs divergence note 1).
//!
//! ## Representation of the `b_*` "was set" flags
//!
//! The reference keeps a value plus a `b_*` flag per option;
//! `DP_COPY_SIMPLE` copies a field into a template target only when
//! the SOURCE flag is set. Here every settable field is an `Option`
//! (`None` = never set = the reference default), which is exactly
//! equivalent: `if from.field.is_some() { to.field = from.field; }`
//! copies value-and-flag in one step. Accessors with defaults mirror
//! `dp_init` materialisation.

use crate::capture::merge_l3;
use crate::error::DpiError;
use crate::filters::{IcmpFilter, IppFilter, PortFilter};
use crate::l7::L7Mask;
use crate::lists::ListSource;
use crate::lua::LuaDesyncCall;

/// `--hostlist-auto` reference defaults (parity `dp_init` +
/// `HOSTLIST_AUTO_*` defines in `params.h`).
pub mod hostlist_auto_defaults {
    pub const FAIL_THRESHOLD: i32 = 3;
    pub const FAIL_TIME: i32 = 60;
    pub const RETRANS_THRESHOLD: i32 = 3;
    pub const RETRANS_MAXSEQ: u32 = 32768;
    pub const RETRANS_RESET: bool = true;
    pub const INCOMING_MAXSEQ: u32 = 4096;
    pub const UDP_OUT: i32 = 4;
    pub const UDP_IN: i32 = 1;
}

/// `--filter-app-status` values (parity `enum app_known_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AppStatus {
    #[default]
    Any,
    Known,
    Unknown,
}

impl AppStatus {
    /// Parity `IDX_FILTER_APP_STATUS`: only `known`/`unknown` are
    /// accepted (anything else — including `any` — is an error).
    pub fn parse(s: &str) -> Result<Self, DpiError> {
        match s {
            "known" => Ok(Self::Known),
            "unknown" => Ok(Self::Unknown),
            _ => Err(DpiError::InvalidValue {
                option: "--filter-app-status",
                value: s.to_owned(),
                reason: "expected `known` or `unknown`",
            }),
        }
    }
}

/// A desync profile (parity `struct desync_profile`, Windows build).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesyncProfile {
    /// Profile number (parity `n`; 0 = the `no_action` default).
    pub n: u32,
    /// Optional name (parity `name`; `PROFILE_NAME` fallback
    /// "noname" is a runtime display concern).
    pub name: Option<String>,
    /// Optional cookie (parity `cookie`).
    pub cookie: Option<String>,

    // -- filters --
    /// `--filter-l3` OR-merged flags (parity `filter_ipv4`/
    /// `filter_ipv6`/`b_filter_l3`).
    pub filter_ipv4: bool,
    pub filter_ipv6: bool,
    pub b_filter_l3: bool,
    /// `--filter-tcp`/`--filter-udp` (parity `pf_tcp`/`pf_udp`;
    /// repeated options append — parity `parse_pf_list`).
    pub pf_tcp: Vec<PortFilter>,
    pub pf_udp: Vec<PortFilter>,
    /// `--filter-icmp`/`--filter-ipp` (parity `icf`/`ipf`).
    pub icf: Vec<IcmpFilter>,
    pub ipf: Vec<IppFilter>,
    /// `--filter-l7` mask + set flag (parity `filter_l7`/
    /// `b_filter_l7`; each option resets the mask — parity
    /// `parse_l7_list` zeroes `*l7` first).
    pub filter_l7: L7Mask,
    pub b_filter_l7: bool,
    /// `--filter-applist` names (resolved against the declared
    /// `--applist` collections — parity `filter_applist`; repeated
    /// options append).
    pub filter_applist: Vec<String>,
    /// `--filter-applist-neg` (parity `filter_applist_neg` +
    /// `b_filter_applist_neg`).
    pub filter_applist_neg: Option<bool>,
    /// `--filter-app-status` (parity `filter_app_status`; default
    /// `APP_ANY`).
    pub filter_app_status: AppStatus,

    // -- list collections (include first, then exclude — parity
    // field order; both append on template import) --
    pub hl_collection: Vec<ListSource>,
    pub hl_collection_exclude: Vec<ListSource>,
    pub ips_collection: Vec<ListSource>,
    pub ips_collection_exclude: Vec<ListSource>,

    /// `--hostlist-auto` source (parity `hostlist_auto`; at most one
    /// per profile — parity `IDX_HOSTLIST_AUTO` error).
    pub hostlist_auto: Option<ListSource>,
    /// autohostlist tuning (parity fields + `b_*` flags; `None` =
    /// default — see [`hostlist_auto_defaults`]).
    pub hostlist_auto_fail_threshold: Option<i32>,
    pub hostlist_auto_fail_time: Option<i32>,
    pub hostlist_auto_retrans_threshold: Option<i32>,
    pub hostlist_auto_retrans_maxseq: Option<u32>,
    pub hostlist_auto_retrans_reset: Option<bool>,
    pub hostlist_auto_incoming_maxseq: Option<u32>,
    pub hostlist_auto_udp_out: Option<i32>,
    pub hostlist_auto_udp_in: Option<i32>,

    /// `--lua-desync` calls (parity `lua_desync` funclist; template
    /// import APPENDS — parity `funclist_copy`).
    pub lua_desync: Vec<LuaDesyncCall>,
}

impl Default for DesyncProfile {
    /// Parity `dp_init` (zeroed struct + materialised auto
    /// defaults; `b_*` flags stay unset).
    fn default() -> Self {
        Self {
            n: 0,
            name: None,
            cookie: None,
            filter_ipv4: false,
            filter_ipv6: false,
            b_filter_l3: false,
            pf_tcp: Vec::new(),
            pf_udp: Vec::new(),
            icf: Vec::new(),
            ipf: Vec::new(),
            filter_l7: L7Mask::ALL,
            b_filter_l7: false,
            filter_applist: Vec::new(),
            filter_applist_neg: None,
            filter_app_status: AppStatus::Any,
            hl_collection: Vec::new(),
            hl_collection_exclude: Vec::new(),
            ips_collection: Vec::new(),
            ips_collection_exclude: Vec::new(),
            hostlist_auto: None,
            hostlist_auto_fail_threshold: None,
            hostlist_auto_fail_time: None,
            hostlist_auto_retrans_threshold: None,
            hostlist_auto_retrans_maxseq: None,
            hostlist_auto_retrans_reset: None,
            hostlist_auto_incoming_maxseq: None,
            hostlist_auto_udp_out: None,
            hostlist_auto_udp_in: None,
            lua_desync: Vec::new(),
        }
    }
}

impl DesyncProfile {
    /// Auto-parameter accessors with `dp_init` defaults.
    pub fn hostlist_auto_fail_threshold_or_default(&self) -> i32 {
        self.hostlist_auto_fail_threshold
            .unwrap_or(hostlist_auto_defaults::FAIL_THRESHOLD)
    }
    pub fn hostlist_auto_fail_time_or_default(&self) -> i32 {
        self.hostlist_auto_fail_time
            .unwrap_or(hostlist_auto_defaults::FAIL_TIME)
    }
    pub fn hostlist_auto_retrans_threshold_or_default(&self) -> i32 {
        self.hostlist_auto_retrans_threshold
            .unwrap_or(hostlist_auto_defaults::RETRANS_THRESHOLD)
    }
    pub fn hostlist_auto_retrans_maxseq_or_default(&self) -> u32 {
        self.hostlist_auto_retrans_maxseq
            .unwrap_or(hostlist_auto_defaults::RETRANS_MAXSEQ)
    }
    pub fn hostlist_auto_retrans_reset_or_default(&self) -> bool {
        self.hostlist_auto_retrans_reset
            .unwrap_or(hostlist_auto_defaults::RETRANS_RESET)
    }
    pub fn hostlist_auto_incoming_maxseq_or_default(&self) -> u32 {
        self.hostlist_auto_incoming_maxseq
            .unwrap_or(hostlist_auto_defaults::INCOMING_MAXSEQ)
    }
    pub fn hostlist_auto_udp_out_or_default(&self) -> i32 {
        self.hostlist_auto_udp_out
            .unwrap_or(hostlist_auto_defaults::UDP_OUT)
    }
    pub fn hostlist_auto_udp_in_or_default(&self) -> i32 {
        self.hostlist_auto_udp_in
            .unwrap_or(hostlist_auto_defaults::UDP_IN)
    }

    /// Parity `dp_empty_filter` (Windows build): no l3/l7/applist
    /// filter flags, no port/icmp/ipp filters, no hostlists, no
    /// ipsets. A profile with an empty filter is unreachable except
    /// as profile 0 or the last profile (warning — parity main()).
    pub fn is_empty_filter(&self) -> bool {
        !self.b_filter_l3
            && !self.b_filter_l7
            && self.filter_applist.is_empty()
            && self.filter_app_status == AppStatus::Any
            && self.pf_tcp.is_empty()
            && self.pf_udp.is_empty()
            && self.icf.is_empty()
            && self.ipf.is_empty()
            && self.hl_collection.is_empty()
            && self.hl_collection_exclude.is_empty()
            && self.ips_collection.is_empty()
            && self.ips_collection_exclude.is_empty()
    }

    /// Parity `dp_copy` (template import into `self`):
    /// - `DP_COPY_SIMPLE` fields: copied only when the source has
    ///   them set (`Option::is_some`);
    /// - l3: OR-merge when both set, else replace;
    /// - cookie: replaced;
    /// - hostlist_auto: error when replacing an existing, different
    ///   one (parity "autohostlist replacement is not supported");
    /// - all collections/funclists: APPEND (parity `*_copy` helpers
    ///   in `pools.c` — verified `LIST_INSERT_TAIL`).
    pub fn copy_from(&mut self, from: &DesyncProfile) -> Result<(), DpiError> {
        // DP_COPY_SIMPLE equivalents (auto params + filter_l7)
        if from.hostlist_auto_fail_threshold.is_some() {
            self.hostlist_auto_fail_threshold = from.hostlist_auto_fail_threshold;
        }
        if from.hostlist_auto_fail_time.is_some() {
            self.hostlist_auto_fail_time = from.hostlist_auto_fail_time;
        }
        if from.hostlist_auto_retrans_threshold.is_some() {
            self.hostlist_auto_retrans_threshold = from.hostlist_auto_retrans_threshold;
        }
        if from.hostlist_auto_retrans_maxseq.is_some() {
            self.hostlist_auto_retrans_maxseq = from.hostlist_auto_retrans_maxseq;
        }
        if from.hostlist_auto_incoming_maxseq.is_some() {
            self.hostlist_auto_incoming_maxseq = from.hostlist_auto_incoming_maxseq;
        }
        if from.hostlist_auto_retrans_reset.is_some() {
            self.hostlist_auto_retrans_reset = from.hostlist_auto_retrans_reset;
        }
        if from.hostlist_auto_udp_out.is_some() {
            self.hostlist_auto_udp_out = from.hostlist_auto_udp_out;
        }
        if from.hostlist_auto_udp_in.is_some() {
            self.hostlist_auto_udp_in = from.hostlist_auto_udp_in;
        }
        if from.b_filter_l7 {
            self.filter_l7 = from.filter_l7;
            self.b_filter_l7 = true;
        }
        // HAS_APPLIST block
        if from.filter_applist_neg.is_some() {
            self.filter_applist_neg = from.filter_applist_neg;
        }
        if from.filter_app_status != AppStatus::Any {
            self.filter_app_status = from.filter_app_status;
        }
        // l3 OR-merge / replace
        if from.b_filter_l3 {
            if self.b_filter_l3 {
                self.filter_ipv4 |= from.filter_ipv4;
                self.filter_ipv6 |= from.filter_ipv6;
            } else {
                self.filter_ipv4 = from.filter_ipv4;
                self.filter_ipv6 = from.filter_ipv6;
                self.b_filter_l3 = true;
            }
        }
        // cookie: replace
        if from.cookie.is_some() {
            self.cookie = from.cookie.clone();
        }
        // hostlist_auto: no replacement of a different one
        if let Some(from_auto) = &from.hostlist_auto
            && self.hostlist_auto.as_ref() != Some(from_auto)
        {
            if self.hostlist_auto.is_some() {
                return Err(DpiError::AutoHostlistReplacement);
            }
            self.hostlist_auto = Some(from_auto.clone());
        }
        // dynamic structures: APPEND semantics
        self.filter_applist
            .extend(from.filter_applist.iter().cloned());
        self.lua_desync.extend(from.lua_desync.iter().cloned());
        self.ips_collection
            .extend(from.ips_collection.iter().cloned());
        self.ips_collection_exclude
            .extend(from.ips_collection_exclude.iter().cloned());
        self.hl_collection
            .extend(from.hl_collection.iter().cloned());
        self.hl_collection_exclude
            .extend(from.hl_collection_exclude.iter().cloned());
        self.pf_tcp.extend(from.pf_tcp.iter().copied());
        self.pf_udp.extend(from.pf_udp.iter().copied());
        self.icf.extend(from.icf.iter().copied());
        self.ipf.extend(from.ipf.iter().copied());
        Ok(())
    }

    /// Parity `--filter-l3` handling (`wf_make_l3` + `b_filter_l3`).
    pub fn set_filter_l3(&mut self, names: &str) -> Result<(), DpiError> {
        merge_l3(names, &mut self.filter_ipv4, &mut self.filter_ipv6)?;
        self.b_filter_l3 = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::L7Mask;

    #[test]
    fn defaults_match_dp_init() {
        let dp = DesyncProfile::default();
        assert_eq!(dp.hostlist_auto_fail_threshold_or_default(), 3);
        assert_eq!(dp.hostlist_auto_fail_time_or_default(), 60);
        assert_eq!(dp.hostlist_auto_retrans_threshold_or_default(), 3);
        assert_eq!(dp.hostlist_auto_retrans_maxseq_or_default(), 32768);
        assert!(dp.hostlist_auto_retrans_reset_or_default());
        assert_eq!(dp.hostlist_auto_incoming_maxseq_or_default(), 4096);
        assert_eq!(dp.hostlist_auto_udp_out_or_default(), 4);
        assert_eq!(dp.hostlist_auto_udp_in_or_default(), 1);
        assert!(dp.is_empty_filter());
        assert_eq!(dp.filter_app_status, AppStatus::Any);
    }

    #[test]
    fn empty_filter_parity() {
        let mut dp = DesyncProfile::default();
        assert!(dp.is_empty_filter());
        dp.pf_tcp.push(PortFilter::parse("443").unwrap());
        assert!(!dp.is_empty_filter());
        let mut dp = DesyncProfile::default();
        dp.set_filter_l3("ipv4").unwrap();
        assert!(!dp.is_empty_filter()); // b_filter_l3 counts
        let mut dp = DesyncProfile {
            filter_l7: L7Mask::parse_list("--filter-l7", "tls").unwrap(),
            ..DesyncProfile::default()
        };
        // parity: the mask alone does not clear emptiness — the b_
        // flag does (set by IDX_FILTER_L7 only)
        assert!(dp.is_empty_filter());
        dp.b_filter_l7 = true;
        assert!(!dp.is_empty_filter());
    }

    #[test]
    fn copy_from_simple_fields() {
        let tpl = DesyncProfile {
            hostlist_auto_fail_threshold: Some(7),
            b_filter_l7: true,
            filter_l7: L7Mask::parse_list("--filter-l7", "discord").unwrap(),
            cookie: Some("c1".into()),
            ..DesyncProfile::default()
        };

        let mut target = DesyncProfile::default();
        target.copy_from(&tpl).unwrap();
        assert_eq!(target.hostlist_auto_fail_threshold, Some(7));
        assert_eq!(target.filter_l7, tpl.filter_l7);
        assert!(target.b_filter_l7);
        assert_eq!(target.cookie.as_deref(), Some("c1"));
        // unset source fields do not clobber the target
        assert_eq!(target.hostlist_auto_fail_time, None);
    }

    #[test]
    fn copy_from_l3_or_merge() {
        let mut tpl = DesyncProfile::default();
        tpl.set_filter_l3("ipv6").unwrap();
        let mut target = DesyncProfile::default();
        target.set_filter_l3("ipv4").unwrap();
        target.copy_from(&tpl).unwrap();
        // both were set -> OR-merge
        assert!(target.filter_ipv4 && target.filter_ipv6);
        // target had no l3 -> replace
        let mut target2 = DesyncProfile::default();
        target2.copy_from(&tpl).unwrap();
        assert!(!target2.filter_ipv4 && target2.filter_ipv6 && target2.b_filter_l3);
    }

    #[test]
    fn copy_from_appends_collections() {
        let mut tpl = DesyncProfile::default();
        tpl.pf_tcp.push(PortFilter::parse("443").unwrap());
        tpl.lua_desync.push(
            crate::lua::parse_lua_call(
                "fake",
                crate::l7::L7PMask::ALL,
                crate::ranges::RANGE_NEVER,
                crate::ranges::RANGE_ALWAYS,
            )
            .unwrap(),
        );
        tpl.hl_collection
            .push(crate::lists::ListSource::File("a.txt".into()));

        let mut target = DesyncProfile::default();
        target.pf_tcp.push(PortFilter::parse("80").unwrap());
        target.copy_from(&tpl).unwrap();
        // APPEND parity: target keeps its own entries first
        assert_eq!(target.pf_tcp.len(), 2);
        assert_eq!(target.lua_desync.len(), 1);
        assert_eq!(target.hl_collection.len(), 1);
    }

    #[test]
    fn copy_from_autohostlist_replacement_error() {
        let tpl = DesyncProfile {
            hostlist_auto: Some(crate::lists::ListSource::File("auto.txt".into())),
            ..DesyncProfile::default()
        };
        let mut target = DesyncProfile {
            hostlist_auto: Some(crate::lists::ListSource::File("other.txt".into())),
            ..DesyncProfile::default()
        };
        assert_eq!(
            target.copy_from(&tpl),
            Err(DpiError::AutoHostlistReplacement)
        );
        // same source -> no error (parity pointer identity ~ string
        // identity in the no-fs model)
        let mut target2 = DesyncProfile {
            hostlist_auto: Some(crate::lists::ListSource::File("auto.txt".into())),
            ..DesyncProfile::default()
        };
        target2.copy_from(&tpl).unwrap();
        // empty target -> takes the template's
        let mut target3 = DesyncProfile::default();
        target3.copy_from(&tpl).unwrap();
        assert_eq!(
            target3.hostlist_auto,
            Some(crate::lists::ListSource::File("auto.txt".into()))
        );
    }

    #[test]
    fn app_status_parse() {
        assert_eq!(AppStatus::parse("known"), Ok(AppStatus::Known));
        assert_eq!(AppStatus::parse("unknown"), Ok(AppStatus::Unknown));
        assert!(AppStatus::parse("any").is_err()); // parity: only known/unknown
        assert!(AppStatus::parse("").is_err());
    }
}
