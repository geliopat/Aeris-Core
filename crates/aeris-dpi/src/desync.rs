//! Desync decision mechanics — parity `desync.c` (zapret2 @
//! `b2be05b5b98`): position predicates (:716-775), verdict
//! aggregation (:921-934), Lua result validation (:884-919), the
//! instance naming (`lua.c:52-55`) and the profile matching
//! (`dp_match_data`/`dp_match`/`dp_find`, :206-386).
//!
//! Clean room (D-26/D-40): an independent transcription of the pure
//! C-side mechanics that the `desync()` machine (:935) drives AROUND
//! the Lua technique functions. The Lua orchestration itself (arg
//! table, pcall, per-instance cutoff tables) is the runtime binding
//! unit (10e-единца 6); the technique bodies are the Lua fixtures
//! (10c model / 10f-10g).
//!
//! Parity notes:
//!
//! 1. **u32 seq arithmetic kept**: `pos_get` modes `s`/`p` compute
//!    `seq_last - seq0` / `pos - seq0` with u32 WRAPPING in C, then
//!    widen to u64 — transcribed literally (`wrapping_sub`).
//! 2. **`pos == NULL` semantics kept exactly**: `check_pos_from`/
//!    `check_pos_to` return false for a missing position in every
//!    mode except `a` (always); `check_pos_cutoff` has the reference's
//!    asymmetric null handling (:767-771) — for a missing position
//!    the cutoff is `!to || !from`, which for the common `x`/bounded
//!    modes degenerates to «cutoff».
//! 3. **Overflow modes**: `s`/`p` positions are unusable once
//!    `rseq_over_2g` is set (`pos_overflow`, :716-719) — both bounds
//!    then evaluate false (never in range, cutoff true).
//! 4. **Verdict bits** (darkmagic.h:101-108): PASS=0 / MODIFY=1 /
//!    DROP=2 / MASK=3 / PRESERVE_NEXT=4 / NOCSUM=8 /
//!    MASK_VALID=15 / MASK_VALID_LUA=7. A Lua technique may only
//!    return values within `MASK_VALID_LUA` (validation parity
//!    :905-909); aggregation (:921-934) keeps v1's flag bits, takes
//!    the stronger action (DROP > MODIFY > PASS), and OR-s in
//!    v2's PRESERVE_NEXT.
//! 5. **Profile matching is the Windows build**: `HAS_APPLIST`=1
//!    (nfqws.h:9-10) so the applist checks ARE transcribed;
//!    `HAS_FILTER_SSID` is Linux-only (nfqws.h:5-6) and the fwmark
//!    check is `#ifdef __linux__` (desync.c:232-235) — both compiled
//!    out, matching the reference Windows build (lib.rs divergence
//!    note 1 drops the Linux-only option surface).

use std::time::SystemTime;

use crate::auto::{FailNote, HostFailPool};
use crate::checksum::{ip4_fix_checksum, tcp4_fix_checksum, tcp6_fix_checksum};
use crate::conntrack::{
    ConnState, ConntrackPool, Position, Positions, RETRANS_COUNTER_STOP, Track,
};
use crate::dissect::{Dissect, Family, IpAddrView};
use crate::ipcache::IpCache;
use crate::l7::{L7PMask, L7Payload, L7Proto};
use crate::packet_queue::{RawPacketQueue, RawSink, rawsend_rp, send_delayed};
use crate::profile::{AppStatus, DesyncProfile};
use crate::ranges::{PacketRange, PosMode};
use crate::reasm::Reassemble;
use crate::sources::hostlist_check;

/// TCP reassembly budget (parity `TCP_MAX_REASM`, desync.c:19).
pub const TCP_MAX_REASM: usize = 16384;
/// UDP reassembly budget (parity `UDP_MAX_REASM`, desync.c:20).
pub const UDP_MAX_REASM: usize = 16384;

/// TCP RST flag bit inside the packed flags byte (parity `TH_RST`,
/// conntrack.h family / netinet tcp.h).
const TH_RST: u8 = 0x04;

/// VERDICT_PASS (darkmagic.h:101).
pub const VERDICT_PASS: u8 = 0;
/// VERDICT_MODIFY (darkmagic.h:102).
pub const VERDICT_MODIFY: u8 = 1;
/// VERDICT_DROP (darkmagic.h:103).
pub const VERDICT_DROP: u8 = 2;
/// Action bits (darkmagic.h:104).
pub const VERDICT_MASK: u8 = 3;
/// PRESERVE_NEXT flag (darkmagic.h:105).
pub const VERDICT_PRESERVE_NEXT: u8 = 4;
/// Valid Lua return mask (darkmagic.h:106).
pub const VERDICT_MASK_VALID_LUA: u8 = VERDICT_MASK | VERDICT_PRESERVE_NEXT;
/// NOCSUM flag (darkmagic.h:107).
pub const VERDICT_NOCSUM: u8 = 8;
/// Valid overall mask (darkmagic.h:108).
pub const VERDICT_MASK_VALID: u8 = 15;

/// Position overflow flag — parity `pos_overflow` (desync.c:716).
/// Only the seq-relative modes (`s`/`p`) can overflow.
#[inline]
pub fn pos_overflow(pos: Option<&Position>, mode: PosMode) -> bool {
    matches!(mode, PosMode::S | PosMode::P) && pos.is_some_and(|p| p.rseq_over_2g)
}

/// Position value by mode — parity `pos_get` (desync.c:720).
///
/// Missing position → 0 (parity). Modes `s`/`p` use u32 WRAPPING
/// subtraction then widen (parity note 1).
#[inline]
pub fn pos_get(pos: Option<&Position>, mode: PosMode) -> u64 {
    match pos {
        None => 0,
        Some(p) => match mode {
            PosMode::N => p.pcounter,
            PosMode::D => p.pdcounter,
            PosMode::S => u64::from(p.seq_last.wrapping_sub(p.seq0)),
            PosMode::P => u64::from(p.pos.wrapping_sub(p.seq0)),
            PosMode::B => p.pbcounter,
            PosMode::X | PosMode::A => 0,
        },
    }
}

/// Lower bound check — parity `check_pos_from` (desync.c:735).
pub fn check_pos_from(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.from.mode == PosMode::X || pos_overflow(pos, range.from.mode) {
        return false;
    }
    if range.from.mode != PosMode::A {
        return pos.is_some_and(|p| pos_get(Some(p), range.from.mode) >= u64::from(range.from.pos));
    }
    true
}

/// Upper bound check — parity `check_pos_to` (desync.c:751).
///
/// The bound is EXCLUSIVE unless `upper_cutoff` is false, in which
/// case equality also passes (parity :760).
pub fn check_pos_to(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.to.mode == PosMode::X || pos_overflow(pos, range.to.mode) {
        return false;
    }
    if range.to.mode != PosMode::A {
        return pos.is_some_and(|p| {
            let ps = pos_get(Some(p), range.to.mode);
            ps < u64::from(range.to.pos) || (!range.upper_cutoff && ps == u64::from(range.to.pos))
        });
    }
    true
}

/// Cutoff condition — parity `check_pos_cutoff` (desync.c:767).
///
/// With a position: cutoff ⇔ the upper bound is missed. Without one
/// (parity note 2): `!to || !from`.
pub fn check_pos_cutoff(pos: Option<&Position>, range: &PacketRange) -> bool {
    let bto = check_pos_to(pos, range);
    match pos {
        Some(_) => !bto,
        None => !bto || !check_pos_from(pos, range),
    }
}

/// In-range condition — parity `check_pos_range` (desync.c:772).
pub fn check_pos_range(pos: Option<&Position>, range: &PacketRange) -> bool {
    check_pos_from(pos, range) && check_pos_to(pos, range)
}

/// Payload filter check — parity `l7_payload_match` call sites
/// (:1001/:1095): `wanted` is the technique's `payload_type` filter
/// ([`L7PMask`], the 10a surface); `payload` is the packet's payload
/// type discovered by the pipeline.
#[inline]
pub fn l7_payload_match(payload: L7Payload, wanted: L7PMask) -> bool {
    wanted.matches_payload(payload)
}

/// Whether a raw Lua-returned verdict value is valid — parity
/// `desync_get_result`'s integer gate (desync.c:905-909): only bits
/// within [`VERDICT_MASK_VALID_LUA`] are allowed.
#[inline]
pub fn is_valid_lua_verdict(v: u8) -> bool {
    (v & !VERDICT_MASK_VALID_LUA) == 0
}

/// Verdict aggregation — parity `verdict_aggregate`
/// (desync.c:921-934): keep v1's flag bits; the stronger action wins
/// (DROP beats MODIFY beats PASS); v2's PRESERVE_NEXT is OR-ed in.
pub fn verdict_aggregate(v1: u8, v2: u8) -> u8 {
    let mut action = v1 & VERDICT_MASK;
    match v2 & VERDICT_MASK {
        VERDICT_MODIFY => {
            if action == VERDICT_PASS {
                action = VERDICT_MODIFY;
            }
        }
        VERDICT_DROP => {
            action = VERDICT_DROP;
        }
        _ => {}
    }
    (v1 & !VERDICT_MASK) | action | (v2 & VERDICT_PRESERVE_NEXT)
}

/// Instance name — parity `desync_instance` (lua.c:52-55):
/// `"{func}_{dp_n}_{func_n}"` (the reference snprintf into 256 bytes;
/// Aeris builds a `String`, no truncation surface).
pub fn desync_instance(func: &str, dp_n: u32, func_n: u32) -> String {
    format!("{func}_{dp_n}_{func_n}")
}

// ---------------------------------------------------------------------------
// Play-prolog primitives — parity `setup_direction` (desync.c:1206-1240),
// `ttl46` (darkmagic.c:662-665) and the IP-cache hostname/TTL helpers
// (desync.c:780-880). 10e-единца 4b-ii.
// ---------------------------------------------------------------------------

/// Parity `setup_direction` (desync.c:1206-1240): select the target
/// (server-side) address and port used for the profile / ipcache
/// search. `b_reverse_fixed` is the fixed reverse-direction flag,
/// `server` the engine server mode (parity `params.server`).
///
/// Returns `(target_ip, target_port)`. The reference routes through
/// `extract_endpoints` + `saport` over a `sockaddr_storage` pair; Aeris
/// reads the [`Dissect`] accessors directly — structural divergence,
/// semantics equal:
/// - target IP: reverse → source address, forward → destination;
/// - target port: the endpoint selected by `b_reverse_fixed ^ server`
///   (its source port, else the destination endpoint's port); L4-less
///   packets (ICMP/raw) yield port 0 (parity `extract_endpoints`).
pub fn setup_direction(
    dis: &Dissect<'_>,
    b_reverse_fixed: bool,
    server: bool,
) -> (Option<IpAddrView>, u16) {
    let target_ip = if b_reverse_fixed {
        dis.src_addr()
    } else {
        dis.dst_addr()
    };
    let (sport, dport) = dis
        .tcp_ports()
        .or_else(|| dis.udp_ports())
        .unwrap_or((0, 0));
    let target_port = if b_reverse_fixed ^ server {
        sport
    } else {
        dport
    };
    (target_ip, target_port)
}

/// Parity `ttl46` (darkmagic.c:662-665): IPv4 TTL or IPv6 hop limit
/// (0 when neither — unreachable through a parsed [`Dissect`]).
#[inline]
pub fn ttl46(dis: &Dissect<'_>) -> u8 {
    dis.ttl().unwrap_or(0)
}

/// Parity `ipcache_put_hostname` (desync.c:780-802): cache the
/// hostname for an address. `cache_hostname` is `params.cache_hostname`
/// (disabled → no-op, parity `return true`). iface is always NULL
/// (parity). Divergence: the reference strdup-s into a fixed item
/// field; Aeris stores an owned `String` (no OOM path).
pub fn ipcache_put_hostname(
    cache: &mut IpCache,
    addr: IpAddrView,
    hostname: &str,
    hostname_is_ip: bool,
    cache_hostname: bool,
    now: u64,
) {
    if !cache_hostname {
        return;
    }
    let item = cache.touch(addr, None, now);
    // parity: update when NULL or differing (`!ipc->hostname ||
    // strcmp(...)`).
    if item.hostname.as_deref() != Some(hostname) {
        item.hostname = Some(hostname.to_owned());
        item.hostname_is_ip = hostname_is_ip;
    }
}

/// Parity `ipcache_get_hostname` (desync.c:803-836): look up a cached
/// hostname. Returns `Some((hostname, hostname_is_ip))` or `None`
/// (parity: disabled cache, or no/empty cached hostname → the
/// reference returns `*hostname == 0` false). iface is always NULL
/// (parity). Divergence: the reference copies into a caller buffer
/// (truncating at `hostname_buf_len - 1`); Aeris borrows the cached
/// `String` (no fixed-buffer truncation surface).
pub fn ipcache_get_hostname(
    cache: &IpCache,
    addr: IpAddrView,
    cache_hostname: bool,
) -> Option<(&str, bool)> {
    if !cache_hostname {
        return None;
    }
    cache.find(addr, None).and_then(|item| {
        item.hostname
            .as_deref()
            // parity: the reference returns `*hostname` — an
            // empty cached hostname reads as false (not found).
            .filter(|h| !h.is_empty())
            .map(|h| (h, item.hostname_is_ip))
    })
}

/// Parity `ipcache_update_ttl` (desync.c:837-867): push the track's
/// incoming TTL into the cache, or pull a cached TTL back when the
/// track has none. No-op in server mode (parity: the first packet is
/// incoming there). `now` is the boot clock for the cache touch.
pub fn ipcache_update_ttl(
    cache: &mut IpCache,
    track: &mut Track,
    addr: IpAddrView,
    iface: Option<&str>,
    server: bool,
    now: u64,
) {
    if server {
        return;
    }
    if track.incoming_ttl != 0 {
        let item = cache.touch(addr, iface, now);
        item.ttl = track.incoming_ttl;
    } else if let Some(item) = cache.find(addr, iface).filter(|item| item.ttl != 0) {
        track.incoming_ttl = item.ttl;
    }
}

/// Parity `ipcache_get_ttl` (desync.c:868-880): pull a cached TTL into
/// the track when it has none. No-op in server mode or when the track
/// already carries an incoming TTL.
pub fn ipcache_get_ttl(
    cache: &IpCache,
    track: &mut Track,
    addr: IpAddrView,
    iface: Option<&str>,
    server: bool,
) {
    if track.incoming_ttl != 0 || server {
        return;
    }
    if let Some(item) = cache.find(addr, iface).filter(|item| item.ttl != 0) {
        track.incoming_ttl = item.ttl;
    }
}

// ---------------------------------------------------------------------------
// Profile matching — parity `dp_match_data`/`dp_match`/`dp_find`
// (desync.c:206-386). 10e-единца 4b(i).
// ---------------------------------------------------------------------------

/// L3 protocol numbers used by the match dispatch (parity `IPPROTO_*`;
/// the dissect module keeps its own private copies).
/// TCP protocol number (parity `IPPROTO_TCP`).
pub const L3PROTO_TCP: u8 = 6;
/// UDP protocol number (parity `IPPROTO_UDP`).
pub const L3PROTO_UDP: u8 = 17;
/// ICMP protocol number (parity `IPPROTO_ICMP`).
pub const L3PROTO_ICMP: u8 = 1;
/// ICMPv6 protocol number (parity `IPPROTO_ICMPV6`).
pub const L3PROTO_ICMPV6: u8 = 58;

/// Match input — parity `struct dp_match_data` (desync.c:206-222).
///
/// Divergences (structural, D-36):
/// - the reference keeps `ip`/`ip6` (and `ipr`/`ipr6`) as separate
///   pointers; [`IpAddrView`] is family-typed, so ONE slot carries
///   either family. The reference never has both families at once
///   (`setup_direction` NULLs the other), so the semantics are equal.
/// - `ssid` is NOT a field: `HAS_FILTER_SSID` is Linux-only
///   (nfqws.h:5-6) — the Windows build compiles the check out, and
///   lib.rs divergence note 1 already drops the Linux-only
///   `--filter-ssid*` options.
/// - `fwmark` is kept for struct parity but the check itself is
///   `#ifdef __linux__` (desync.c:232-235) — compiled out here like
///   in the reference Windows build.
#[derive(Clone, Copy, Debug)]
pub struct DpMatchData<'a> {
    /// L3 protocol number (parity `l3proto`).
    pub l3proto: u8,
    /// Target (server-side) address (parity `ip`/`ip6`).
    pub ip: Option<IpAddrView>,
    /// Reversed (client-side) address (parity `ipr`/`ipr6`).
    pub ipr: Option<IpAddrView>,
    /// Hostname (parity `hostname`; NULL = unknown).
    pub hostname: Option<&'a str>,
    /// `--filter-hostlist-nosubdom` semantics (parity `bNoSubdom`).
    pub b_no_subdom: bool,
    /// L7 protocol of the packet (parity `l7proto`).
    pub l7proto: L7Proto,
    /// Firewall mark (parity `fwmark`; unchecked — Linux-only).
    pub fwmark: u32,
    /// L4 port (parity `port`).
    pub port: u16,
    /// ICMP type (parity `icmp_type`).
    pub icmp_type: u8,
    /// ICMP code (parity `icmp_code`).
    pub icmp_code: u8,
    /// Process name (parity `process_name`; NULL = unknown).
    pub process_name: Option<&'a str>,
}

/// Resolved list collections of ONE profile — parity the registered
/// `hl_collection`/`hl_collection_exclude`/`ips_collection`/
/// `ips_collection_exclude` items (hostlist.c:313-336,
/// ipset.c:287-309 register each source as one item).
///
/// The reference walks the collections WITH a reload check first
/// (`HostlistsReloadCheckForProfile`, desync.c:299; `IpsetCheck_`
/// reloads too, ipset.c:241). Reload is a registry concern in Aeris
/// ([`crate::sources::ListRegistry::reload_all`]) — the CALLER must
/// have refreshed the lists before matching (parity: a failed reload
/// makes the check return false; wire in the engine unit).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfileLists<'a> {
    /// Resolved include hostlists.
    pub hl_include: &'a [crate::sources::RegisteredList],
    /// Resolved exclude hostlists.
    pub hl_exclude: &'a [crate::sources::RegisteredList],
    /// Resolved include ipsets.
    pub ips_include: &'a [crate::sources::RegisteredList],
    /// Resolved exclude ipsets.
    pub ips_exclude: &'a [crate::sources::RegisteredList],
    /// Resolved applist contents, in `dp.filter_applist` NAME order
    /// (parity: the reference profile holds resolved applist POINTERS
    /// — nfqws.c:2949 «resolve names once»). A missing name resolves
    /// to an empty list (the reference `strpool_search` on an absent
    /// pool never matches).
    pub applists: &'a [&'a [String]],
}

/// Parity `dp_match` (desync.c:224-326), Windows build (`HAS_APPLIST`
/// = 1 — nfqws.h:9-10; `HAS_FILTER_SSID`/fwmark compiled out).
///
/// Check order is the reference's: L3 family → applist fast path →
/// L7 → L4 dispatch → applist full → hostlist/ipset gates →
/// autohostlist win → hostlist check.
///
/// **`filter_defaults` normalization is applied inline** (parity
/// nfqws.c:1575-1589, run once per profile at startup in the
/// reference): the reference materialises the normalized state
/// (`!b_filter_l3` → both families allowed; any non-empty L4 list →
/// empty sibling categories get a never-matching deny filter). Aeris
/// keeps profiles immutable, so the SAME decisions are computed here
/// without mutation — an equivalence transformation, behaviourally
/// identical (the deny filters never match, so an empty category with
/// a configured sibling rejects; with NO L4 filter at all an empty
/// category matches everything — pools.c:771/829/887).
pub fn dp_match(dp: &DesyncProfile, m: &DpMatchData<'_>, lists: &ProfileLists<'_>) -> bool {
    // L3 filter (parity :237-239 + filter_defaults :1578): an address
    // of a family the profile does not accept kills the match. With
    // no `--filter-l3` both families are allowed.
    let v4_ok = !dp.b_filter_l3 || dp.filter_ipv4;
    let v6_ok = !dp.b_filter_l3 || dp.filter_ipv6;
    match m.ip {
        Some(IpAddrView::V4(_)) if !v4_ok => return false,
        Some(IpAddrView::V6(_)) if !v6_ok => return false,
        _ => {}
    }

    // applist fast-path pre-check (parity :243-247).
    let has_applist_filter =
        dp.filter_app_status == AppStatus::Known || !dp.filter_applist.is_empty();
    if (has_applist_filter && m.process_name.is_none())
        || (dp.filter_app_status == AppStatus::Unknown && m.process_name.is_some())
    {
        return false;
    }

    // L7 filter (parity :251-253).
    if !dp.filter_l7.matches_proto(m.l7proto) {
        return false;
    }

    // L4 dispatch (parity :255-269) with the filter_defaults
    // deny-if-empty normalization inline: an EMPTY category matches
    // everything ONLY when no L4 filter is configured at all; with a
    // configured sibling the reference's deny filter rejects.
    let any_l4 =
        !dp.pf_tcp.is_empty() || !dp.pf_udp.is_empty() || !dp.icf.is_empty() || !dp.ipf.is_empty();
    let l4_ok = match m.l3proto {
        L3PROTO_TCP => !any_l4 || dp.pf_tcp.iter().any(|f| f.matches(m.port)),
        L3PROTO_UDP => !any_l4 || dp.pf_udp.iter().any(|f| f.matches(m.port)),
        L3PROTO_ICMP | L3PROTO_ICMPV6 => {
            !any_l4 || dp.icf.iter().any(|f| f.matches(m.icmp_type, m.icmp_code))
        }
        _ => !any_l4 || dp.ipf.iter().any(|f| f.matches(m.l3proto)),
    };
    if !l4_ok {
        return false;
    }

    // applist full check (parity :276-297): walk the profile's applist
    // NAMES (LIST_FOREACH over `filter_applist`); each name carries its
    // resolved contents in `lists.applists` (same order — a missing
    // resolution is an empty pool, never matches). First hit wins,
    // then `in_list == neg` rejects.
    if !dp.filter_applist.is_empty() {
        let proc = m.process_name.unwrap_or("");
        let mut in_list = false;
        for (idx, _name) in dp.filter_applist.iter().enumerate() {
            let items = lists.applists.get(idx).copied().unwrap_or(&[] as &[String]);
            if items.iter().any(|p| p == proc) {
                in_list = true;
                break;
            }
        }
        let neg = dp.filter_applist_neg.unwrap_or(false);
        if in_list == neg {
            return false;
        }
    }

    // hostlists (parity :299-324).
    //
    // `hostlists_empty` mirrors `PROFILE_HOSTLISTS_EMPTY` (params.h:
    // 124: hl_collection + hl_collection_exclude both empty). The
    // reference registers the auto hostlist INTO hl_collection
    // (RegisterHostlist bExclude=false, nfqws.c:2732), so an auto
    // hostlist makes the collection non-empty; Aeris stores it in the
    // separate `hostlist_auto` field, so it is counted here explicitly
    // (independent of how the caller resolves the slices).
    let hostlists_empty =
        lists.hl_include.is_empty() && lists.hl_exclude.is_empty() && dp.hostlist_auto.is_none();
    if dp.hostlist_auto.is_none() && m.hostname.is_none() && !hostlists_empty {
        // avoid cpu-consuming ipset check: profile cannot win without
        // a hostname while regular hostlists are present.
        return false;
    }
    // IpsetCheck (parity :305-307; ipset.c:276-284): absent
    // collections pass; otherwise excludes first (original AND
    // reversed), then old-compat empty-include pass, then includes.
    if !ipset_profile_check(dp, lists, m) {
        return false;
    }

    // autohostlist profiles always win with a known hostname
    // (parity :309-314).
    if dp.hostlist_auto.is_some() && m.hostname.is_some() {
        return true;
    }
    if hostlists_empty {
        // profile without hostlist filter wins (parity :316-318).
        return true;
    }
    // hostlists present: match only with a hostname satisfying them
    // (parity :319-324; `HostlistCheck(..., bSkipReloadCheck=true)`).
    if let Some(host) = m.hostname {
        return crate::sources::hostlist_check(
            lists.hl_include,
            lists.hl_exclude,
            host,
            m.b_no_subdom,
        )
        .matched;
    }
    false
}

/// Parity `IpsetCheck` (ipset.c:276-284) + `IpsetCheck_`
/// (:233-274): both the original and the reversed address are
/// checked inside every collection walk.
fn ipset_profile_check(dp: &DesyncProfile, lists: &ProfileLists<'_>, m: &DpMatchData<'_>) -> bool {
    // PROFILE_IPSETS_ABSENT (params.h:122): both collections empty
    // → pass. The resolved slices mirror the sources 1:1.
    if dp.ips_collection.is_empty() && dp.ips_collection_exclude.is_empty() {
        return true;
    }
    let addr = match m.ip {
        Some(a) => match view_to_ipaddr(a) {
            Some(a) => a,
            None => return false,
        },
        // No L3 address: the reference `SearchIpset` with both NULLs
        // never matches (ipset.c:212-215), so excludes never fire and
        // a non-empty include collection rejects. `dp_find` callers
        // (play_prolog `setup_direction`) always supply an address, so
        // this is a defensive branch; conservative reject.
        None => return false,
    };
    match m.ipr.and_then(view_to_ipaddr) {
        Some(rev) => {
            crate::sources::ipset_check_dual(lists.ips_include, lists.ips_exclude, addr, rev)
        }
        None => crate::sources::ipset_check(lists.ips_include, lists.ips_exclude, addr),
    }
}

/// [`IpAddrView`] (network byte order) → [`std::net::IpAddr`] for the
/// ipset membership surface.
fn view_to_ipaddr(a: IpAddrView) -> Option<std::net::IpAddr> {
    match a {
        IpAddrView::V4(b) => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(b))),
        IpAddrView::V6(b) => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))),
    }
}

/// One profile together with its resolved lists — the unit `dp_find`
/// walks (parity `LIST_FOREACH` over `desync_profiles`).
#[derive(Clone, Copy, Debug)]
pub struct ProfileEntry<'a> {
    /// The profile.
    pub profile: &'a DesyncProfile,
    /// Its resolved list collections.
    pub lists: ProfileLists<'a>,
}

/// Parity `dp_find` (desync.c:327-386): first matching profile in
/// list order wins; `None` = no profile matches (the reference logs
/// «desync profile not found» — DLOG is the runtime's concern).
pub fn dp_find<'a>(
    entries: &'a [ProfileEntry<'a>],
    m: &DpMatchData<'_>,
) -> Option<&'a DesyncProfile> {
    dp_find_with_index(entries, m).map(|(_, dp)| dp)
}

/// [`dp_find`] returning the LIST INDEX alongside the profile — the
/// track's profile cache stores an index (`Track::dp_index`, a safe
/// equivalent of the reference's `desync_profile *dp` pointer).
pub fn dp_find_with_index<'a>(
    entries: &'a [ProfileEntry<'a>],
    m: &DpMatchData<'_>,
) -> Option<(usize, &'a DesyncProfile)> {
    entries
        .iter()
        .enumerate()
        .find(|(_, e)| dp_match(e.profile, m, &e.lists))
        .map(|(i, e)| (i, e.profile))
}

// ---------------------------------------------------------------------------
// Play prolog — parity `play_state`/`play_prolog` (desync.c:1261-1396)
// and the `pass:` verdict shield (:1715-1719, :681-714). 10e-единца
// 4b-ii-b.
// ---------------------------------------------------------------------------

/// Engine parameters the prolog reads (parity the `params` globals:
/// `server`, `ctrack_disable`, `cache_hostname` + the injected boot
/// clock; `debug` logging is the runtime unit's concern).
#[derive(Debug, Clone, Copy, Default)]
pub struct PrologParams {
    /// Engine server mode (parity `params.server`).
    pub server: bool,
    /// Conntrack disabled (parity `params.ctrack_disable`).
    pub ctrack_disable: bool,
    /// Hostname caching enabled (parity `params.cache_hostname`).
    pub cache_hostname: bool,
    /// Boot clock for the pool purge/feed and the cache touches.
    pub now_boot: u64,
}

/// Play state — parity `struct play_state` (desync.c:1261-1278),
/// Windows build surface.
///
/// Divergences (structural, D-36):
/// - `src`/`dst` (the `sockaddr_storage` pair filled by
///   `setup_direction`) are NOT stored: the endpoints are readable
///   from the [`Dissect`] at any time (`src_addr`/`dst_addr`).
/// - `ssid` is absent (`HAS_FILTER_SSID` is Linux-only, nfqws.h:5-6).
/// - `ctrack`/`ctrack_replay` collapse into ONE [`Track`] slot: real
///   mode feeds ctrack (= ctrack_replay), replay mode holds the
///   double-searched ctrack_replay with ctrack NULL — the pipeline
///   distinguishes the modes by its own replay input.
pub struct PlayState<'a> {
    /// Current verdict (parity `verdict`; PASS until the desync
    /// machine decides — the prolog never changes it).
    pub verdict: u8,
    /// Track direction flag (parity `bReverse`).
    pub b_reverse: bool,
    /// Fixed direction flag (parity `bReverseFixed`).
    pub b_reverse_fixed: bool,
    /// Target (server-side) address (parity `sdip4`/`sdip6`).
    pub sdip: Option<IpAddrView>,
    /// Target port (parity `sdport`).
    pub sdport: u16,
    /// Extracted hostname (parity `host[256]`; empty until the
    /// extraction stages fill it — 10e-единца 4c; the prolog fills it
    /// only from the IP-cache path, parity :1362).
    pub host: String,
    /// L7 protocol (parity `l7proto`).
    pub l7proto: L7Proto,
    /// L7 payload type (parity `l7payload`).
    pub l7payload: L7Payload,
    /// Firewall mark (parity `fwmark`; unchecked — Linux-only).
    pub fwmark: u32,
    /// Resolved desync profile (parity `dp`; ALWAYS present after a
    /// successful prolog — every failure path returns `None`, parity
    /// :1326/:1375 «should never happen»).
    pub dp: &'a DesyncProfile,
    /// Position block for the desync machine (parity `tpos`).
    pub tpos: Option<Positions>,
    /// The tracked connection (parity `ctrack`/`ctrack_replay`;
    /// `None` = untracked packet or conntrack disabled).
    pub track: Option<&'a mut Track>,
}

/// Parity `ct_new_postnat_fix` (desync.c:681-714) — Windows build
/// surface.
///
/// The reference's Linux branch (NOT transcribed, D-36): dropping the
/// FIRST packet of a conntracked connection in the postnat chain
/// tears the conntrack entry down, so the workaround rewrites the
/// packet into `MODIFY | NOCSUM` (invalid L3 protocol 255 +
/// TTL/hop-limit 1) instead of dropping. The condition: the tracked
/// first packet (`pcounter == 1`, server-side in server mode) or an
/// untracked SYN/SYN-ACK, and the packet fits the modified buffer.
///
/// The Windows build compiles the branch out: the function always
/// returns `VERDICT_DROP`. Aeris targets Windows (lib.rs divergence
/// note 1) — kept explicit so the pipeline shape stays parity-visible.
pub fn ct_new_postnat_fix() -> u8 {
    VERDICT_DROP
}

/// Parity `pass:` shield (desync.c:1715-1719): a FORWARD
/// (non-reverse-fixed) DROP verdict is routed through
/// [`ct_new_postnat_fix`]; on the Windows surface that degenerates to
/// the identity (see the function docs).
pub fn pass_verdict(b_reverse_fixed: bool, verdict: u8) -> u8 {
    if !b_reverse_fixed && (verdict & VERDICT_MASK) == VERDICT_DROP {
        ct_new_postnat_fix()
    } else {
        verdict
    }
}

/// Parity `play_prolog` (desync.c:1279-1396), Windows build surface.
///
/// Resolves direction, target endpoints, the tracked connection and
/// the desync profile for ONE packet. `None` = the prolog failed and
/// the packet passes with `VERDICT_PASS` (the :1540-1541 shield — the
/// verdict is initialised to PASS at :1287 before every failure
/// path).
///
/// Parity notes:
///
/// 1. The :1290 safety check (`!!dis->ip == !!dis->ip6`) is the
///    family validity gate: the typed view makes the both-set case
///    impossible, `Family::None` = both pointers NULL (parse
///    failure).
/// 2. `dp_find`'s `bNoSubdom` parameter receives `hostname_is_ip` at
///    ALL THREE reference call sites (:1325, :1371, :1455) — the
///    reference's own semantics (an IP-literal hostname is checked
///    without subdomain matching); transcribed as-is.
/// 3. The `HostFailPoolPurgeRateLimited` call (:1377) is DEFERRED:
///    the auto-hostlist fail-counter pool belongs to the
///    reverse-direction orchestration unit (the profile carries only
///    the threshold/time options so far).
/// 4. [`ipcache_update_ttl`]/[`ipcache_get_ttl`] run only with a
///    track present: the reference guards `ctrack &&` INSIDE the
///    helpers (:840, :871), so a NULL track is a no-op either way.
/// 5. Hostname caching: the reference keeps `char *` pointers into
///    the track; Aeris stores owned [`String`]s (divergence — no
///    OOM surface, one clone per cached hostname per packet).
#[allow(clippy::too_many_arguments)]
pub fn play_prolog<'a>(
    pool: &'a mut ConntrackPool,
    entries: &'a [ProfileEntry<'a>],
    ipcache: &'a mut IpCache,
    params: &PrologParams,
    dis: &Dissect<'_>,
    tpos: Option<Positions>,
    b_replay: bool,
    ifin: Option<&str>,
    ifout: Option<&str>,
    fwmark: u32,
) -> Option<PlayState<'a>> {
    // parity :1290: exactly one family present.
    if !matches!(dis.family(), Family::V4 | Family::V6) {
        return None;
    }

    // parity :1296-1301: initial state.
    let mut host = String::new();
    let mut l7proto = L7Proto::Unknown;
    let l7payload = if dis.payload().is_empty() {
        L7Payload::Empty
    } else {
        L7Payload::Unknown
    };
    let mut b_reverse = false;
    let b_reverse_fixed: bool;
    let mut track: Option<&mut Track> = None;
    let mut dp: Option<&DesyncProfile> = None;

    // -- direction resolution (parity :1305-1344) -------------------
    if b_replay {
        // parity :1305-1312: replay mode — the queued FORWARD packet
        // is found by double search; a reverse hit never replays.
        let (tr, reverse) = pool.double_search_mut(dis)?;
        if reverse {
            return None;
        }
        b_reverse = reverse;
        b_reverse_fixed = b_reverse ^ params.server;
        track = Some(tr);
    } else {
        // parity :1332-1340: purge + feed (unless conntrack is
        // disabled).
        if !params.ctrack_disable {
            pool.purge(params.now_boot);
            if let Some((tr, reverse)) = pool.feed(dis, params.now_boot) {
                b_reverse = reverse;
                track = Some(tr);
            }
        }
        // parity :1342: with no track, guess the direction by the
        // interface names (won't work on BSD — noted upstream).
        b_reverse_fixed = if track.is_some() {
            b_reverse ^ params.server
        } else {
            b_reverse = ifin.is_some_and(|s| !s.is_empty()) && ifout.is_none_or(|s| s.is_empty());
            b_reverse
        };
    }

    // parity :1313/:1343: target endpoints.
    let (sdip, sdport) = setup_direction(dis, b_reverse_fixed, params.server);

    // -- profile resolution (parity :1319-1327 replay /
    // :1337+:1349-1390 real) ----------------------------------------
    if b_replay {
        // `track` is always set in replay mode (the double search
        // above bailed otherwise) — the if-let is the reborrow.
        if let Some(tr) = track.as_deref_mut() {
            l7proto = tr.l7proto; // parity :1319
            dp = tr.dp_index.and_then(|i| entries.get(i).map(|e| e.profile)); // :1320
            if dp.is_none() {
                // parity :1325-1326: dp_find fallback + write-back
                // («should never happen» upstream).
                let m = DpMatchData {
                    l3proto: dis.proto(),
                    ip: sdip,
                    ipr: None,
                    hostname: tr.hostname.as_deref(),
                    b_no_subdom: tr.hostname_is_ip, // parity quirk (note 2)
                    l7proto,
                    fwmark,
                    port: sdport,
                    icmp_type: 0xFF,
                    icmp_code: 0xFF,
                    process_name: tr.process_name.as_deref(),
                };
                let (idx, found) = dp_find_with_index(entries, &m)?;
                dp = Some(found);
                tr.dp_index = Some(idx); // parity :1325 write-back
            }
        }
    } else {
        // parity :1337/:1349: cached profile + l7proto from the track.
        if let Some(tr) = track.as_ref() {
            l7proto = tr.l7proto;
            dp = tr.dp_index.and_then(|i| entries.get(i).map(|e| e.profile));
        }
        // parity :1352-1375: cache miss — hostname sourcing + search.
        if dp.is_none() {
            let mut hostname: Option<String> = None;
            let mut hostname_is_ip = false;
            if let Some(tr) = track.as_deref_mut() {
                hostname = tr.hostname.clone();
                hostname_is_ip = tr.hostname_is_ip;
                // parity :1360-1369: forward direction only — pull
                // the hostname from the IP cache. A NULL target (the
                // reference's both-NULL ipcacheFind) skips the pull:
                // the cache never matches.
                if hostname.is_none()
                    && !b_reverse
                    && let Some((h, is_ip)) = sdip
                        .and_then(|sdip| ipcache_get_hostname(ipcache, sdip, params.cache_hostname))
                {
                    host = h.to_owned();
                    hostname = Some(host.clone());
                    hostname_is_ip = is_ip;
                    tr.hostname = Some(host.clone());
                    tr.hostname_is_ip = is_ip;
                }
            }
            let process_name = track.as_ref().and_then(|tr| tr.process_name.as_deref());
            let m = DpMatchData {
                l3proto: dis.proto(),
                ip: sdip,
                ipr: None,
                hostname: hostname.as_deref(),
                b_no_subdom: hostname_is_ip, // parity quirk (note 2)
                l7proto,
                fwmark,
                port: sdport,
                icmp_type: 0xFF,
                icmp_code: 0xFF,
                process_name,
            };
            let (idx, found) = dp_find_with_index(entries, &m)?; // parity :1371/:1375
            dp = Some(found);
            if let Some(tr) = track.as_deref_mut() {
                tr.dp_index = Some(idx); // parity :1372-1373
            }
        }

        // parity :1377: HostFailPoolPurgeRateLimited — DEFERRED
        // (note 3).

        // parity :1380-1390: TTL flow (server mode no-ops inside the
        // helpers; a NULL track skips them — note 4).
        if let Some(sdip) = sdip {
            if b_reverse_fixed {
                if let Some(tr) = track.as_deref_mut() {
                    if tr.incoming_ttl == 0 {
                        tr.incoming_ttl = ttl46(dis); // parity :1384
                    }
                    ipcache_update_ttl(ipcache, tr, sdip, ifin, params.server, params.now_boot);
                }
            } else if let Some(tr) = track.as_deref_mut() {
                ipcache_get_ttl(ipcache, tr, sdip, ifout, params.server);
            }
        }
    }

    // parity :1393: fall back to the track's positions.
    let mut tpos = tpos;
    tpos = tpos.or_else(|| track.as_ref().map(|tr| tr.positions));

    // parity :1326/:1375: a successful prolog always resolves the
    // profile (every failure path above returns None).
    let dp = dp?;

    Some(PlayState {
        verdict: VERDICT_PASS, // parity :1287
        b_reverse,
        b_reverse_fixed,
        sdip,
        sdport,
        host,
        l7proto,
        l7payload,
        fwmark,
        dp,
        tpos,
        track,
    })
}

// ---------------------------------------------------------------------------
// Reasm/delayed orchestration primitives — parity desync.c:389-678 and
// the `rawsend` family (darkmagic.c:2066-2085), the auto-hostlist
// retrans group (desync.c:395-557) and `replay_queue` (desync.c:
// 2330-2375). 10e-единца 4c(i).
//
// Injection surface (`rawsend`/RST emission/replay re-injection) is
// the runtime unit's concern (10e-единца 6): 4c models the control
// flow against the injectable [`RawSink`] (journal 4c decision 1).
// DLOG/HOSTLIST_DEBUGLOG_APPEND lines are runtime logging — dropped
// (decision 4). The fail pools are caller-owned per profile (decision
// 2: Aeris profiles are immutable — the pools live beside the
// profile list, indexed like `dp_index`).
// ---------------------------------------------------------------------------

/// Parity `ctrack_stop_retrans_counter` (desync.c:389-393): halt the
/// retransmission tracking — but ONLY while the autohostlist check is
/// active (the reference gate `ctrack->hostname_ah_check`).
pub fn ctrack_stop_retrans_counter(ctrack: &mut Track) {
    if ctrack.hostname_ah_check {
        ctrack.req_retrans_counter = RETRANS_COUNTER_STOP;
    }
}

/// Parity `auto_hostlist_reset_fail_counter` (desync.c:395-409): the
/// site is working — drop the host's fail counter. `None` hostname =
/// no-op (parity `if (hostname)`). Returns whether a counter existed
/// (the reference only logs then).
pub fn auto_hostlist_reset_fail_counter(
    fail_pool: &mut HostFailPool,
    hostname: Option<&str>,
) -> bool {
    match hostname {
        Some(h) => fail_pool.reset(h),
        None => false,
    }
}

/// Parity `seq_within` (helpers.c:307-310): wrap-aware inclusive
/// range — transcribed literally (plain u32 compares, the two interval
/// shapes).
pub fn seq_within(s: u32, s1: u32, s2: u32) -> bool {
    (s2 >= s1 && s >= s1 && s <= s2) || (s2 < s1 && (s <= s2 || s >= s1))
}

/// Parity `is_retransmission` (desync.c:411-414): true when
/// `uppos_prev - pos` has bit 31 CLEAR (u32 wrapping subtract — the
/// reference tests `!((uppos_prev - pos) & 0x80000000)`).
pub fn is_retransmission(pos: &Position) -> bool {
    (pos.uppos_prev.wrapping_sub(pos.pos) & 0x8000_0000) == 0
}

/// Parity `reasm_start` (desync.c:601-618).
///
/// The reference `proto` parameter is unused in the body — dropped.
/// `ReasmInit` fails only on OOM (parity :606-613; Aeris `new` cannot
/// fail — reasm.rs divergence); the `ReasmFeed` result is IGNORED
/// (parity :608). A too-large `sz` returns false WITHOUT touching the
/// session (parity: ReasmClear ran first, then the size gate fails —
/// the session stays empty).
pub fn reasm_start(
    reasm: &mut Reassemble,
    seq: u32,
    sz: usize,
    sz_max: usize,
    payload: &[u8],
) -> bool {
    reasm.clear();
    if sz <= sz_max {
        *reasm = Reassemble::new(sz, seq);
        let _ = reasm.feed(seq, payload); // parity :608: result ignored
        true
    } else {
        false
    }
}

/// Parity `reasm_client_start` (desync.c:619-634): the server-window
/// gate (:621-631 — `pcounter != 0` means the server window is known;
/// a window smaller than the expected reasm size cancels the session
/// BEFORE the payload type is recorded), then the payload-type
/// recording (:632) and the TCP seq choice (:633 — UDP feeds with
/// `size_present`, handled by [`reasm_client_feed`]).
pub fn reasm_client_start(
    ctrack: &mut Track,
    proto: u8,
    pl: L7Payload,
    sz: usize,
    sz_max: usize,
    payload: &[u8],
) -> bool {
    // parity :623: `winsize_calc < sz` — the reference compares a
    // uint32 against a size_t (widening); same on 64-bit.
    if proto == L3PROTO_TCP
        && ctrack.positions.server.pcounter != 0
        && (ctrack.positions.server.winsize_calc as usize) < sz
    {
        return false;
    }
    ctrack.reasm_client_payload = pl;
    let seq = if proto == L3PROTO_TCP {
        ctrack.positions.client.seq_last
    } else {
        0
    };
    reasm_start(&mut ctrack.reasm_client, seq, sz, sz_max, payload)
}

/// Parity `reasm_feed` (desync.c:635-652).
///
/// Divergence (structural): the reference takes `ctrack` (for
/// `send_delayed`) plus a separate `reasm` pointer; Aeris takes the
/// two DISJOINT borrows explicitly so callers can pass
/// `&mut ctrack.reasm_client` and `&mut ctrack.delayed` at once. The
/// reference `proto` parameter is unused — dropped. A failed feed
/// clears the session and flushes the delayed queue (parity :646-648);
/// the `send_delayed` result is ignored (parity).
pub fn reasm_feed<S: RawSink + ?Sized>(
    reasm: &mut Reassemble,
    delayed: &mut RawPacketQueue,
    seq: u32,
    payload: &[u8],
    sink: &mut S,
) -> bool {
    if !reasm.is_empty() {
        if reasm.feed(seq, payload) {
            true
        } else {
            reasm.clear();
            let _ = send_delayed(sink, delayed); // parity :648
            false
        }
    } else {
        false
    }
}

/// Parity `reasm_client_feed` (desync.c:653-657): TCP feeds with
/// `seq_last`, UDP with the session's `size_present` (parity cast).
pub fn reasm_client_feed<S: RawSink + ?Sized>(
    ctrack: &mut Track,
    proto: u8,
    payload: &[u8],
    sink: &mut S,
) -> bool {
    let seq = if proto == L3PROTO_TCP {
        ctrack.positions.client.seq_last
    } else {
        ctrack.reasm_client.size_present() as u32
    };
    // parity: ctrack->reasm_client + ctrack->delayed are disjoint
    let (reasm, delayed) = (&mut ctrack.reasm_client, &mut ctrack.delayed);
    reasm_feed(reasm, delayed, seq, payload, sink)
}

/// Parity `reasm_client_stop` (desync.c:658-670): a non-empty session
/// is cleared with the payload type reset to L7P_UNKNOWN; the delayed
/// queue flushes ALWAYS (parity :668 — outside the emptiness check).
/// The reference `dlog_msg` parameter is logging — dropped (decision
/// 4); [`reasm_client_cancel`] / [`reasm_client_fin`] differ in the
/// message only (parity :671-678).
pub fn reasm_client_stop<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    if !ctrack.reasm_client.is_empty() {
        ctrack.reasm_client.clear();
        ctrack.reasm_client_payload = L7Payload::Unknown;
    }
    let _ = send_delayed(sink, &mut ctrack.delayed);
}

/// Parity `reasm_client_cancel` (desync.c:671-674).
pub fn reasm_client_cancel<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    reasm_client_stop(ctrack, sink);
}

/// Parity `reasm_client_fin` (desync.c:675-678).
pub fn reasm_client_fin<S: RawSink + ?Sized>(ctrack: &mut Track, sink: &mut S) {
    reasm_client_stop(ctrack, sink);
}

/// Parity `reverse_ip` (darkmagic.c:634-649): swap the L3
/// source/destination; the IPv4 lane also fixes the header checksum
/// (parity :641 — `ip4_fix_checksum` inside). Operates on the FIXED
/// header bytes (20 = IPv4 / 40 = IPv6); any other length is a caller
/// bug (the RST builder passes dissect-guaranteed sizes).
pub fn reverse_ip(l3: &mut [u8]) {
    match l3.len() {
        20 => {
            let (head, tail) = l3.split_at_mut(16);
            let mut src: [u8; 4] = head[12..16].try_into().unwrap();
            let mut dst: [u8; 4] = tail[0..4].try_into().unwrap();
            std::mem::swap(&mut src, &mut dst);
            head[12..16].copy_from_slice(&src);
            tail[0..4].copy_from_slice(&dst);
            // parity :641: the v4 lane fixes the checksum
            ip4_fix_checksum(l3).expect("reverse_ip: 20-byte header covers the checksum field");
        }
        40 => {
            let (head, tail) = l3.split_at_mut(24);
            let mut src: [u8; 16] = head[8..24].try_into().unwrap();
            let mut dst: [u8; 16] = tail[0..16].try_into().unwrap();
            std::mem::swap(&mut src, &mut dst);
            head[8..24].copy_from_slice(&src);
            tail[0..16].copy_from_slice(&dst);
        }
        n => unreachable!("reverse_ip: fixed header must be 20 or 40 bytes, got {n}"),
    }
}

/// Parity `reverse_tcp` (darkmagic.c:650-659): swap the ports and the
/// seq/ack pair in a 20-byte TCP header.
pub fn reverse_tcp(tcp: &mut [u8]) {
    // ports
    let sport = [tcp[0], tcp[1]];
    let dport = [tcp[2], tcp[3]];
    tcp[0..2].copy_from_slice(&dport);
    tcp[2..4].copy_from_slice(&sport);
    // seq <-> ack
    let mut seq = [0u8; 4];
    let mut ack = [0u8; 4];
    seq.copy_from_slice(&tcp[4..8]);
    ack.copy_from_slice(&tcp[8..12]);
    tcp[4..8].copy_from_slice(&ack);
    tcp[8..12].copy_from_slice(&seq);
}

/// RST packet assembly for the retrans reset (parity desync.c:442-484,
/// decision 8): the fixed headers copied from the dissected packet
/// (options/extension headers dropped), reversed, RST-flagged with
/// the tracked server window, checksummed.
///
/// Buffer invariants (no bounds surface): the family gate guarantees
/// `packet().len() >= 20/40` (dissect lanes) and the TCP gate
/// `l4().len() >= 20` (`check_tcp` — `th_off << 2 >= 20`).
fn build_rst_packet(ctrack: &Track, dis: &Dissect<'_>) -> Vec<u8> {
    // parity :459/:470: *tcp = *dis->tcp (fixed 20 bytes)
    let mut tcp = dis.l4()[..20].to_vec();
    let mut l3: Vec<u8> = match dis.family() {
        Family::V4 => {
            // parity :450-459: *ip = *dis->ip; ip_hl=5; ip_len=40; ip_id=0
            let mut ip = dis.packet()[..20].to_vec();
            ip[0] = (ip[0] & 0xF0) | 5;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes()); // htons(20+20)
            ip[4..6].copy_from_slice(&0u16.to_be_bytes()); // ip_id = 0
            ip
        }
        Family::V6 => {
            // parity :461-470: *ip6 = *dis->ip6; plen=20; nxt=TCP;
            // flow = server pos ip6flow or 0x60000000 (htonl)
            let mut ip6 = dis.packet()[..40].to_vec();
            ip6[4..6].copy_from_slice(&20u16.to_be_bytes());
            ip6[6] = L3PROTO_TCP;
            let flow = ctrack.positions.server.ip6flow;
            ip6[0..4].copy_from_slice(&(if flow != 0 { flow } else { 0x6000_0000 }).to_be_bytes());
            ip6
        }
        // parity :472-473 `else return true` (should never happen) —
        // the caller gates on family validity; unreachable here.
        Family::None => unreachable!("build_rst_packet: caller gates on family"),
    };

    // parity :475-480: reverse + RST fields + checksum
    reverse_ip(&mut l3);
    reverse_tcp(&mut tcp);
    tcp[12] = (tcp[12] & 0xF0) | 5; // th_off = 5 (options removed)
    tcp[13] = TH_RST; // th_flags = RST
    tcp[14..16].copy_from_slice(&ctrack.positions.server.winsize.to_be_bytes());
    match dis.family() {
        Family::V4 => {
            let src: &[u8; 4] = l3[12..16].try_into().unwrap();
            let dst: &[u8; 4] = l3[16..20].try_into().unwrap();
            tcp4_fix_checksum(&mut tcp, src, dst).expect("build_rst_packet: 20-byte TCP header");
        }
        Family::V6 => {
            let src: &[u8; 16] = l3[8..24].try_into().unwrap();
            let dst: &[u8; 16] = l3[24..40].try_into().unwrap();
            tcp6_fix_checksum(&mut tcp, src, dst).expect("build_rst_packet: 20-byte TCP header");
        }
        Family::None => unreachable!("build_rst_packet: caller gates on family"),
    }

    let mut pkt = l3;
    pkt.extend_from_slice(&tcp);
    pkt
}

/// Parity `auto_hostlist_retrans` (desync.c:417-490) — returns true
/// when the retrans trigger fires.
///
/// The reference `client_ip_port`/`l7proto` parameters feed
/// DLOG/HOSTLIST_DEBUGLOG only — dropped (decision 4). The
/// `ctrack->dp` presence gate is the caller's contract (the profile
/// is resolved from `dp_index` before the call); the fail pool is
/// caller-owned per profile (decision 2). The RST injection sends
/// through the sink with `fwmark = 0` (parity :483 — the result is
/// NOT aggregated there).
#[allow(clippy::too_many_arguments)]
pub fn auto_hostlist_retrans<S: RawSink + ?Sized>(
    ctrack: &mut Track,
    dp: &DesyncProfile,
    dis: &Dissect<'_>,
    threshold: i32,
    client: IpAddrView,
    ifclient: Option<&str>,
    fail_pool: &mut HostFailPool,
    sink: &mut S,
) -> bool {
    // parity :421: the active-check gate
    if !ctrack.hostname_ah_check
        || ctrack.failure_detect_finalized
        || ctrack.req_retrans_counter == RETRANS_COUNTER_STOP
    {
        return false;
    }
    // parity :423-435: the TCP retransmission window
    if dis.proto() == L3PROTO_TCP && ctrack.positions.state != ConnState::Syn {
        let maxseq = dp.hostlist_auto_retrans_maxseq_or_default();
        if !seq_within(
            ctrack.positions.client.seq_last,
            ctrack.positions.client.seq0,
            ctrack.positions.client.seq0.wrapping_add(maxseq),
        ) {
            // parity :427-431: outside the window — stop tracking and
            // reset the fail counter (the site works).
            ctrack.failure_detect_finalized = true;
            ctrack_stop_retrans_counter(ctrack);
            auto_hostlist_reset_fail_counter(fail_pool, ctrack.hostname.as_deref());
            return false;
        }
        if !is_retransmission(&ctrack.positions.client) {
            return false;
        }
    }
    // parity :436-437: u8 counter increment (the STOP gate above
    // keeps the wrap unreachable in practice — transcribed literally)
    ctrack.req_retrans_counter = ctrack.req_retrans_counter.wrapping_add(1);
    if (ctrack.req_retrans_counter as i32) >= threshold {
        // parity :439-441
        ctrack_stop_retrans_counter(ctrack);
        ctrack.failure_detect_finalized = true;
        // parity :442-484: RST injection at the threshold. The
        // `dis.l4().len() >= 20` term parity `dis->tcp` (the L4
        // header pointer is set only when the TCP header parsed — a
        // malformed TCP packet keeps proto==TCP with an empty l4()).
        if dis.proto() == L3PROTO_TCP
            && dis.l4().len() >= 20
            && dp.hostlist_auto_retrans_reset_or_default()
            && matches!(dis.family(), Family::V4 | Family::V6)
        {
            let pkt = build_rst_packet(ctrack, dis);
            // parity :483: rawsend result ignored here
            let _ = sink.rawsend(client, 0, ifclient, &pkt);
        }
        return true;
    }
    false
}

/// Structured outcome of parity `auto_hostlist_failed`
/// (desync.c:491-538) — decision 3: the registry-side effects (auto
/// list append + mod-signature refresh) are REPORTED to the caller
/// instead of performed (Aeris profiles are immutable; the registry
/// owns list mutation — the «reload = вызывающая сторона» pattern).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoHostlistOutcome {
    /// Counter incremented below the threshold — nothing to do.
    Counted,
    /// Threshold reached but the host already matches / is excluded —
    /// NOT added (parity anti-duplicate recheck :515).
    Duplicate,
    /// Threshold reached and the host is unmatched — the caller must
    /// append it to the auto hostlist (parity `HostlistPoolAddStr` +
    /// `append_to_list_file` + `file_mod_signature`, :519-530).
    Add { host: String },
}

/// Parity `auto_hostlist_failed` (desync.c:491-538) — the pure half:
/// the counter via [`HostFailPool::note_fail`] (find-or-add with
/// `fail_time` expiry, increment, threshold removal) and the
/// anti-duplicate recheck.
///
/// The recheck parity is `HostlistCheck(dp, ...)` = the profile's
/// INCLUDE collection (which REGISTERS the auto list itself —
/// nfqws.c:2732 `RegisterHostlist(dp, false, filename, true)`) plus
/// the exclude collection; the caller composes [`ProfileLists`]
/// accordingly. `now` is the injected clock (parity `HostFailPoolAdd`
/// boottime arithmetic — auto.rs divergence discipline).
pub fn auto_hostlist_failed(
    fail_pool: &mut HostFailPool,
    dp: &DesyncProfile,
    hostname: &str,
    no_match_subdomains: bool,
    lists: &ProfileLists<'_>,
    now: SystemTime,
) -> AutoHostlistOutcome {
    let note = fail_pool.note_fail(
        hostname,
        now,
        dp.hostlist_auto_fail_time_or_default() as i64,
        dp.hostlist_auto_fail_threshold_or_default(),
    );
    if note == FailNote::Counted {
        return AutoHostlistOutcome::Counted;
    }
    // parity :515: `!HostlistCheck(...) && !bExcluded` — a matched or
    // excluded host is NOT added again.
    let res = hostlist_check(
        lists.hl_include,
        lists.hl_exclude,
        hostname,
        no_match_subdomains,
    );
    if res.matched || res.excluded {
        AutoHostlistOutcome::Duplicate
    } else {
        AutoHostlistOutcome::Add {
            host: hostname.to_owned(),
        }
    }
}

/// Parity `process_retrans_fail` (desync.c:546-557).
///
/// Divergences: the reference `client_ip_port` buffer feeds logging
/// only — dropped; the reference returns void because it performs the
/// auto-list append itself — Aeris surfaces the structured
/// [`AutoHostlistOutcome`] (decision 3). `hostname` is cloned before
/// the mutable retrans call (the reference keeps a `char *` into the
/// track — divergence class documented with the prolog hostnames).
#[allow(clippy::too_many_arguments)]
pub fn process_retrans_fail<S: RawSink + ?Sized>(
    server_mode: bool,
    ctrack: &mut Track,
    dp: Option<&DesyncProfile>,
    fail_pool: &mut HostFailPool,
    lists: &ProfileLists<'_>,
    dis: &Dissect<'_>,
    client: IpAddrView,
    ifclient: Option<&str>,
    sink: &mut S,
    now: SystemTime,
) -> Option<AutoHostlistOutcome> {
    if server_mode {
        return None; // parity :548: no autohostlists in server mode
    }
    // parity :552: `ctrack && ctrack->dp && ctrack->hostname`
    let dp = dp?;
    let hostname = ctrack.hostname.clone()?;
    let threshold = dp.hostlist_auto_retrans_threshold_or_default();
    if auto_hostlist_retrans(
        ctrack, dp, dis, threshold, client, ifclient, fail_pool, sink,
    ) {
        // parity :554-555: the trigger fired — count the failure
        // (`bNoSubdom` receives `hostname_is_ip` — the reference
        // quirk, desync.c:555).
        Some(auto_hostlist_failed(
            fail_pool,
            dp,
            &hostname,
            ctrack.hostname_is_ip,
            lists,
            now,
        ))
    } else {
        None
    }
}

/// Parity `replay_queue` (desync.c:2330-2375): drain a delayed queue,
/// re-injecting every packet through the play pipeline.
///
/// `play` parity `dpi_desync_packet_play(i, count, offset,
/// fwmark_orig, ifin, ifout, tpos, packet, len, mod_buf, &modlen)`:
/// receives the replay offset accounting and writes the modified
/// packet into `mod_buf`, returning `(verdict, modlen)`. The pipeline
/// itself (the recursive `dpi_desync_packet_play` re-injection) is
/// the runtime unit's concern (10e-единца 6) — 4c models the
/// queue/verdict/offset control flow.
///
/// Divergences: the reference stacks a fixed `RECONSTRUCT_MAX_SIZE`
/// buffer (params.h:49 — 65536); Aeris takes the scratch slice from
/// the caller (same budget discipline — the callback contract:
/// `modlen <= mod_buf.len()`). The `send_delayed`-style aggregation
/// keeps the reference `b &=` shape: EVERY packet is attempted even
/// after a failure (no short-circuit).
pub fn replay_queue<S, F>(
    sink: &mut S,
    q: &mut RawPacketQueue,
    mut play: F,
    mod_buf: &mut [u8],
) -> bool
where
    S: RawSink + ?Sized,
    F: FnMut(
        usize,              // parity index i
        usize,              // parity count
        usize,              // parity offset
        u32,                // parity fwmark_orig
        Option<&str>,       // parity ifin
        Option<&str>,       // parity ifout
        Option<&Positions>, // parity tpos snapshot
        &[u8],              // parity packet
        &mut [u8],          // parity mod buffer
    ) -> (u8, usize), // parity (verdict, modlen)
{
    let count = q.count();
    let mut offset = 0usize;
    let mut seq0 = 0u32;
    let mut b = true;
    for i in 0..count {
        let Some(rp) = q.dequeue() else { break };
        // parity :2344-2351: TCP offset tracking from the queue's
        // tpos snapshots (the first packet seeds seq0, later ones
        // measure `seq_last - seq0`).
        let bseq = rp.tpos.as_ref().is_some_and(|t| t.ipproto == L3PROTO_TCP);
        if bseq && let Some(tpos) = rp.tpos.as_ref() {
            let pos = if rp.server_side {
                &tpos.server
            } else {
                &tpos.client
            };
            if i != 0 {
                offset = pos.seq_last.wrapping_sub(seq0) as usize;
            } else {
                seq0 = pos.seq_last;
            }
        }
        let (verdict, modlen) = play(
            i,
            count,
            offset,
            rp.fwmark_orig,
            rp.ifin.as_deref(),
            rp.ifout.as_deref(),
            rp.tpos.as_ref(),
            &rp.packet,
            mod_buf,
        );
        // parity :2356-2369: the verdict switch (other values — no
        // action, parity has no default arm).
        match verdict & VERDICT_MASK {
            VERDICT_MODIFY => {
                let ok = sink.rawsend(rp.dst, rp.fwmark, rp.ifout.as_deref(), &mod_buf[..modlen]);
                b = b && ok;
            }
            VERDICT_PASS => {
                let ok = rawsend_rp(sink, &rp);
                b = b && ok;
            }
            VERDICT_DROP => {}
            _ => {}
        }
        // parity :2371-2372: non-seq packets advance the offset by
        // the payload length.
        if !bseq {
            offset = offset.wrapping_add(rp.len_payload);
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ranges::{PacketPos, PosMode};

    fn pos(
        pcounter: u64,
        pdcounter: u64,
        pbcounter: u64,
        seq_last: u32,
        seq0: u32,
        pos_v: u32,
    ) -> Position {
        Position {
            pcounter,
            pdcounter,
            pbcounter,
            seq_last,
            seq0,
            pos: pos_v,
            ..Default::default()
        }
    }

    fn range(from: PacketPos, to: PacketPos, upper_cutoff: bool) -> PacketRange {
        PacketRange {
            from,
            to,
            upper_cutoff,
        }
    }

    fn p(mode: PosMode, v: u32) -> PacketPos {
        PacketPos { mode, pos: v }
    }

    #[test]
    fn pos_get_modes_and_wrapping() {
        let t = pos(7, 3, 100, 5000, 1000, 5003);
        assert_eq!(pos_get(Some(&t), PosMode::N), 7);
        assert_eq!(pos_get(Some(&t), PosMode::D), 3);
        assert_eq!(pos_get(Some(&t), PosMode::B), 100);
        assert_eq!(pos_get(Some(&t), PosMode::S), 4000); // 5000-1000
        assert_eq!(pos_get(Some(&t), PosMode::P), 4003); // 5003-1000
        assert_eq!(pos_get(None, PosMode::N), 0);
        // u32 wrapping parity: seq_last < seq0 wraps, then widens.
        let wrapped = pos(0, 0, 0, 10, 0xFFFF_FFF0, 10);
        assert_eq!(pos_get(Some(&wrapped), PosMode::S), 26); // 10 - (-16)
    }

    #[test]
    fn pos_overflow_only_s_p_modes() {
        let mut t = pos(0, 0, 0, 0, 0, 0);
        t.rseq_over_2g = true;
        assert!(pos_overflow(Some(&t), PosMode::S));
        assert!(pos_overflow(Some(&t), PosMode::P));
        assert!(!pos_overflow(Some(&t), PosMode::N));
        assert!(!pos_overflow(None, PosMode::S));
        let t2 = pos(0, 0, 0, 0, 0, 0);
        assert!(!pos_overflow(Some(&t2), PosMode::S));
    }

    #[test]
    fn from_bound_semantics() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // x → false even with a position.
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::X, 0), p(PosMode::A, 0), false)
        ));
        // a → true always.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        assert!(check_pos_from(
            None,
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        // n10: pcounter 10 >= 10 → true; n11 → false.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 10), p(PosMode::A, 0), false)
        ));
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 11), p(PosMode::A, 0), false)
        ));
        // missing position with a bounded mode → false.
        assert!(!check_pos_from(
            None,
            &range(p(PosMode::N, 1), p(PosMode::A, 0), false)
        ));
        // overflow mode → false despite a position.
        let mut over = pos(100, 0, 0, 0, 0, 0);
        over.rseq_over_2g = true;
        assert!(!check_pos_from(
            Some(&over),
            &range(p(PosMode::S, 1), p(PosMode::A, 0), false)
        ));
    }

    #[test]
    fn to_bound_exclusive_vs_inclusive() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // '<' cutoff marker: upper_cutoff=true → equality EXCLUDED.
        let excl = range(p(PosMode::A, 0), p(PosMode::N, 10), true);
        assert!(!check_pos_to(Some(&t), &excl));
        // '-' marker: upper_cutoff=false → equality included.
        let incl = range(p(PosMode::A, 0), p(PosMode::N, 10), false);
        assert!(check_pos_to(Some(&t), &incl));
        // below the bound → true in both.
        assert!(check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::N, 11), true)
        ));
        // x bound → false.
        assert!(!check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::X, 0), false)
        ));
    }

    #[test]
    fn cutoff_asymmetry_with_missing_position() {
        let bounded = range(p(PosMode::N, 1), p(PosMode::N, 5), false);
        // pos present and in range → no cutoff.
        let t = pos(3, 0, 0, 0, 0, 0);
        assert!(!check_pos_cutoff(Some(&t), &bounded));
        // pos present beyond the upper bound → cutoff.
        let t2 = pos(9, 0, 0, 0, 0, 0);
        assert!(check_pos_cutoff(Some(&t2), &bounded));
        // missing position with an 'a' upper bound: to=true, so
        // cutoff = !to || !from = false || !false... from 'a' →
        // check_pos_from(None,'a')=true → cutoff false.
        let always_to = range(p(PosMode::A, 0), p(PosMode::A, 0), false);
        assert!(!check_pos_cutoff(None, &always_to));
        // missing position with 'x' to-bound: to=false → cutoff.
        let never_to = range(p(PosMode::A, 0), p(PosMode::X, 0), false);
        assert!(check_pos_cutoff(None, &never_to));
    }

    #[test]
    fn range_check_combines_bounds() {
        let t = pos(3, 0, 0, 0, 0, 0);
        let r = range(p(PosMode::N, 1), p(PosMode::N, 5), true);
        assert!(check_pos_range(Some(&t), &r));
        let r2 = range(p(PosMode::N, 4), p(PosMode::N, 5), true);
        assert!(!check_pos_range(Some(&t), &r2));
    }

    #[test]
    fn verdict_aggregate_table() {
        // PASS + nothing → PASS (flags kept).
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_PASS), VERDICT_PASS);
        // PASS + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_PASS, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // MODIFY + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // DROP wins over everything.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_DROP),
            VERDICT_DROP
        );
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_DROP), VERDICT_DROP);
        // DROP + MODIFY → DROP (v2 action only upgrades PASS).
        assert_eq!(
            verdict_aggregate(VERDICT_DROP, VERDICT_MODIFY),
            VERDICT_DROP
        );
        // v1 flags survive (NOCSUM), v2 PRESERVE_NEXT is OR-ed in.
        assert_eq!(
            verdict_aggregate(
                VERDICT_MODIFY | VERDICT_NOCSUM,
                VERDICT_PASS | VERDICT_PRESERVE_NEXT
            ),
            VERDICT_MODIFY | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
        // v2 without action change keeps v1's action.
        assert_eq!(
            verdict_aggregate(VERDICT_DROP | VERDICT_NOCSUM, VERDICT_PRESERVE_NEXT),
            VERDICT_DROP | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
    }

    #[test]
    fn lua_verdict_validation() {
        assert!(is_valid_lua_verdict(VERDICT_PASS));
        assert!(is_valid_lua_verdict(VERDICT_MODIFY | VERDICT_PRESERVE_NEXT)); // 5 ≤ 7
        assert!(!is_valid_lua_verdict(VERDICT_NOCSUM)); // 8 > 7
        assert!(!is_valid_lua_verdict(VERDICT_DROP | VERDICT_NOCSUM)); // 10
    }

    #[test]
    fn instance_naming_parity() {
        assert_eq!(desync_instance("tcpseg", 2, 1), "tcpseg_2_1");
        assert_eq!(desync_instance("fake", 0, 12), "fake_0_12");
    }

    #[test]
    fn payload_match_delegates_to_l7() {
        // The delegation is the 10a surface (L7PMask::matches_payload);
        // a smoke check that the helper routes through it.
        assert!(l7_payload_match(L7Payload::Unknown, L7PMask::ALL));
        assert!(!l7_payload_match(
            L7Payload::Unknown,
            L7PMask(1 << (L7Payload::TlsClientHello as u8))
        ));
    }

    // -- profile matching (10e-единца 4b(i)) -------------------------------

    use crate::dissect::IpAddrView;
    use crate::filters::PortFilter;
    use crate::l7::{L7Mask, L7Proto};
    use crate::lists::ListSource;
    use crate::sources::ListRegistry;

    fn v4(octets: [u8; 4]) -> IpAddrView {
        IpAddrView::V4(octets)
    }

    fn md(l3proto: u8) -> DpMatchData<'static> {
        DpMatchData {
            l3proto,
            ip: Some(v4([10, 0, 0, 1])),
            ipr: None,
            hostname: None,
            b_no_subdom: false,
            l7proto: L7Proto::Unknown,
            fwmark: 0,
            port: 443,
            icmp_type: 0,
            icmp_code: 0,
            process_name: None,
        }
    }

    #[test]
    fn dp_match_default_profile_matches() {
        // No filters at all: L3 both families (filter_defaults), L4 no
        // filter → match, no hostlists/ipsets → win.
        let dp = DesyncProfile::default();
        let m = md(L3PROTO_TCP);
        assert!(dp_match(&dp, &m, &ProfileLists::default()));
    }

    #[test]
    fn dp_match_l3_family_filter() {
        let dp = DesyncProfile {
            b_filter_l3: true,
            filter_ipv4: true,
            filter_ipv6: false,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut m4 = md(L3PROTO_TCP);
        m4.ip = Some(v4([10, 0, 0, 1]));
        assert!(dp_match(&dp, &m4, &lists));
        let mut m6 = md(L3PROTO_TCP);
        m6.ip = Some(IpAddrView::V6([0u8; 16]));
        assert!(!dp_match(&dp, &m6, &lists));
    }

    #[test]
    fn dp_match_l4_deny_if_empty_parity() {
        // filter_defaults: a configured TCP filter makes the empty UDP
        // category deny (and a non-matching TCP port rejects).
        let dp = DesyncProfile {
            pf_tcp: vec![PortFilter::parse("443").unwrap()],
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut t443 = md(L3PROTO_TCP);
        t443.port = 443;
        assert!(dp_match(&dp, &t443, &lists));
        let mut t80 = md(L3PROTO_TCP);
        t80.port = 80;
        assert!(!dp_match(&dp, &t80, &lists));
        let mut u53 = md(L3PROTO_UDP);
        u53.port = 53;
        assert!(!dp_match(&dp, &u53, &lists));
    }

    #[test]
    fn dp_match_l4_no_filter_matches_all_categories() {
        // No L4 filter at all → every empty category matches.
        let dp = DesyncProfile::default();
        let lists = ProfileLists::default();
        let mut u = md(L3PROTO_UDP);
        u.port = 5353;
        assert!(dp_match(&dp, &u, &lists));
        let mut i = md(L3PROTO_ICMP);
        i.icmp_type = 8;
        assert!(dp_match(&dp, &i, &lists));
        let mut g = md(47); // GRE → ipp category
        g.l3proto = 47;
        assert!(dp_match(&dp, &g, &lists));
    }

    #[test]
    fn dp_match_l7_filter() {
        let dp = DesyncProfile {
            filter_l7: L7Mask::parse_list("--filter-l7", "tls").unwrap(),
            b_filter_l7: true,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let mut tls = md(L3PROTO_TCP);
        tls.l7proto = L7Proto::Tls;
        assert!(dp_match(&dp, &tls, &lists));
        let mut http = md(L3PROTO_TCP);
        http.l7proto = L7Proto::Http;
        assert!(!dp_match(&dp, &http, &lists));
    }

    #[test]
    fn dp_match_applist_filter() {
        let chrome = vec!["chrome.exe".to_owned(), "firefox.exe".to_owned()];
        // fast path: filter_applist non-empty + no process_name → reject.
        let lists = ProfileLists {
            applists: &[chrome.as_slice()],
            ..Default::default()
        };
        let dp = DesyncProfile {
            filter_applist: vec!["browsers".to_owned()],
            ..Default::default()
        };
        assert!(!dp_match(&dp, &md(L3PROTO_TCP), &lists));
        // process in list, neg=false → match.
        let mut m = md(L3PROTO_TCP);
        m.process_name = Some("chrome.exe");
        assert!(dp_match(&dp, &m, &lists));
        // process not in list, neg=false → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.process_name = Some("calc.exe");
        assert!(!dp_match(&dp, &m2, &lists));
        // neg=true flips: in list → reject, not in list → match.
        let dp_neg = DesyncProfile {
            filter_applist: vec!["browsers".to_owned()],
            filter_applist_neg: Some(true),
            ..Default::default()
        };
        assert!(!dp_match(&dp_neg, &m, &lists));
        assert!(dp_match(&dp_neg, &m2, &lists));
    }

    #[test]
    fn dp_match_app_status_filter() {
        // filter_app_status=known requires a process name.
        let dp = DesyncProfile {
            filter_app_status: crate::profile::AppStatus::Known,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        assert!(!dp_match(&dp, &md(L3PROTO_TCP), &lists)); // no process
        let mut m = md(L3PROTO_TCP);
        m.process_name = Some("chrome.exe");
        assert!(dp_match(&dp, &m, &lists));
        // filter_app_status=unknown rejects a known process.
        let dp2 = DesyncProfile {
            filter_app_status: crate::profile::AppStatus::Unknown,
            ..Default::default()
        };
        assert!(!dp_match(&dp2, &m, &lists));
        assert!(dp_match(&dp2, &md(L3PROTO_TCP), &lists)); // no process ok
    }

    #[test]
    fn dp_match_hostlist_auto_win_and_gate() {
        let dp = DesyncProfile {
            hostlist_auto: Some(ListSource::File("auto.txt".to_owned())),
            ..Default::default()
        };
        let lists = ProfileLists::default();
        // auto + known hostname → wins (gate 2).
        let mut m = md(L3PROTO_TCP);
        m.hostname = Some("example.com");
        assert!(dp_match(&dp, &m, &lists));
        // auto + no hostname → the auto hostlist counts as a filter
        // (hostlists_empty=false) and the hostname gate fails → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.hostname = None;
        assert!(!dp_match(&dp, &m2, &lists));
    }

    #[test]
    fn dp_match_hostlist_check() {
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["example.com".to_owned()]);
        let dp = DesyncProfile {
            hl_collection: vec![ListSource::File("hl.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            hl_include: &[include],
            ..Default::default()
        };
        // suffix match against the include list.
        let mut m = md(L3PROTO_TCP);
        m.hostname = Some("www.example.com");
        assert!(dp_match(&dp, &m, &lists));
        // not in the list → reject.
        let mut m2 = md(L3PROTO_TCP);
        m2.hostname = Some("other.org");
        assert!(!dp_match(&dp, &m2, &lists));
        // no hostname + hostlists present → reject (gate 1).
        let mut m3 = md(L3PROTO_TCP);
        m3.hostname = None;
        assert!(!dp_match(&dp, &m3, &lists));
    }

    #[test]
    fn dp_match_ipset_check() {
        let reg = ListRegistry::new();
        let (set, bad) = reg.register_inline_ipset(&["10.0.0.0/24".to_owned()]);
        assert!(bad.is_empty());
        let dp = DesyncProfile {
            ips_collection: vec![ListSource::File("ips.txt".to_owned())],
            ..Default::default()
        };
        let lists = ProfileLists {
            ips_include: &[set],
            ..Default::default()
        };
        let mut m = md(L3PROTO_TCP);
        m.ip = Some(v4([10, 0, 0, 5]));
        assert!(dp_match(&dp, &m, &lists));
        let mut m2 = md(L3PROTO_TCP);
        m2.ip = Some(v4([192, 168, 1, 1]));
        assert!(!dp_match(&dp, &m2, &lists));
    }

    #[test]
    fn dp_find_first_match_wins() {
        let dp0 = DesyncProfile {
            n: 0,
            pf_tcp: vec![PortFilter::parse("443").unwrap()],
            ..Default::default()
        };
        let dp1 = DesyncProfile {
            n: 1,
            ..Default::default()
        };
        let lists = ProfileLists::default();
        let entries = [
            ProfileEntry {
                profile: &dp0,
                lists,
            },
            ProfileEntry {
                profile: &dp1,
                lists,
            },
        ];
        // TCP 443 → profile 0 (first match in list order).
        let mut m = md(L3PROTO_TCP);
        m.port = 443;
        assert_eq!(dp_find(&entries, &m).unwrap().n, 0);
        // TCP 80 → profile 0 rejects (pf_tcp), profile 1 matches.
        let mut m80 = md(L3PROTO_TCP);
        m80.port = 80;
        assert_eq!(dp_find(&entries, &m80).unwrap().n, 1);
    }

    // -- play-prolog primitives (10e-единца 4b-ii) -------------------------

    /// Minimal valid IPv4/TCP packet (20+20 bytes, no payload) with the
    /// given endpoints/ports.
    fn v4_tcp_pkt(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // version 4, ihl 5
        p[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        p[8] = 64; // ttl
        p[9] = 6; // IPPROTO_TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 5 << 4; // data offset
        p
    }

    #[test]
    fn setup_direction_target_selection() {
        let pkt = v4_tcp_pkt(1111, 443, [10, 0, 0, 1], [10, 0, 0, 2]);
        let dis = Dissect::parse(&pkt, false);
        // forward (client→server), client mode: target = dst:443.
        assert_eq!(
            setup_direction(&dis, false, false),
            (Some(v4([10, 0, 0, 2])), 443)
        );
        // reverse (server→client), client mode: target = src:1111.
        assert_eq!(
            setup_direction(&dis, true, false),
            (Some(v4([10, 0, 0, 1])), 1111)
        );
        // server mode flips ONLY the port selection (`^ server`):
        // forward → dst ip but src port.
        assert_eq!(
            setup_direction(&dis, false, true),
            (Some(v4([10, 0, 0, 2])), 1111)
        );
        // reverse + server → src ip, dst port.
        assert_eq!(
            setup_direction(&dis, true, true),
            (Some(v4([10, 0, 0, 1])), 443)
        );
    }

    #[test]
    fn ttl46_reads_ttl() {
        let pkt = v4_tcp_pkt(1, 2, [10, 0, 0, 1], [10, 0, 0, 2]);
        let dis = Dissect::parse(&pkt, false);
        assert_eq!(ttl46(&dis), 64);
    }

    #[test]
    fn ipcache_hostname_roundtrip() {
        let mut cache = IpCache::new();
        let addr = v4([10, 0, 0, 1]);
        // disabled cache → get returns None, put is a complete no-op
        // (parity: the reference returns before touching the cache).
        assert_eq!(ipcache_get_hostname(&cache, addr, false), None);
        ipcache_put_hostname(&mut cache, addr, "example.com", false, false, 100);
        assert!(cache.find(addr, None).is_none());
        // enabled: put then get.
        ipcache_put_hostname(&mut cache, addr, "example.com", false, true, 100);
        assert_eq!(
            ipcache_get_hostname(&cache, addr, true),
            Some(("example.com", false))
        );
        // differing hostname overwrites; identical is a no-op (last
        // touch still refreshes).
        ipcache_put_hostname(&mut cache, addr, "other.org", true, true, 200);
        assert_eq!(
            ipcache_get_hostname(&cache, addr, true),
            Some(("other.org", true))
        );
        let item = cache.find(addr, None).unwrap();
        assert_eq!(item.last, 200);
    }

    #[test]
    fn ipcache_ttl_push_pull() {
        let mut cache = IpCache::new();
        let addr = v4([10, 0, 0, 1]);
        let mut track = Track::fresh();
        // push: track has incoming_ttl → cache item ttl updated.
        track.incoming_ttl = 55;
        ipcache_update_ttl(&mut cache, &mut track, addr, None, false, 100);
        assert_eq!(cache.find(addr, None).unwrap().ttl, 55);
        // pull: a fresh track with no ttl pulls the cached value.
        let mut track2 = Track::fresh();
        ipcache_update_ttl(&mut cache, &mut track2, addr, None, false, 100);
        assert_eq!(track2.incoming_ttl, 55);
        // server mode → no-op both ways.
        let mut track3 = Track::fresh();
        ipcache_update_ttl(&mut cache, &mut track3, addr, None, true, 100);
        assert_eq!(track3.incoming_ttl, 0);
        // get_ttl: only when the track has none.
        let mut track4 = Track::fresh();
        track4.incoming_ttl = 7; // already set → get_ttl is a no-op
        ipcache_get_ttl(&cache, &mut track4, addr, None, false);
        assert_eq!(track4.incoming_ttl, 7);
        let mut track5 = Track::fresh();
        ipcache_get_ttl(&cache, &mut track5, addr, None, false);
        assert_eq!(track5.incoming_ttl, 55);
    }

    // -- play prolog (10e-единца 4b-ii-b) ------------------------------

    /// IPv4/TCP packet with explicit flags and payload.
    fn v4_tcp_pkt2(
        sport: u16,
        dport: u16,
        src: [u8; 4],
        dst: [u8; 4],
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        p[0] = 0x45; // version 4, ihl 5
        let total = (40 + payload.len()) as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = 64; // ttl
        p[9] = 6; // IPPROTO_TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 5 << 4; // data offset
        p[33] = flags;
        p[40..].copy_from_slice(payload);
        p
    }

    const TH_SYN: u8 = 0x02;
    const TH_ACK: u8 = 0x10;
    const TH_PSH: u8 = 0x08;

    /// Client/server endpoints shared by the prolog tests.
    const C_SRC: [u8; 4] = [10, 0, 0, 1];
    const C_DST: [u8; 4] = [10, 0, 0, 2];

    fn prolog_params() -> PrologParams {
        PrologParams {
            cache_hostname: true,
            now_boot: 100,
            ..Default::default()
        }
    }

    #[test]
    fn play_prolog_invalid_family_bails() {
        // parity :1290: no family (parse failure) → the prolog fails.
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let pkt = vec![0xFFu8; 40];
        let dis = Dissect::parse(&pkt, false);
        assert!(
            play_prolog(
                &mut pool,
                &entries,
                &mut cache,
                &prolog_params(),
                &dis,
                None,
                false,
                None,
                None,
                0
            )
            .is_none()
        );
    }

    #[test]
    fn play_prolog_real_mode_syn() {
        // Forward SYN: feed creates the track, direction forward,
        // default profile resolves, verdict PASS, dp cache written.
        let dp0 = DesyncProfile {
            n: 7,
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp0,
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert_eq!(ps.verdict, VERDICT_PASS); // parity :1287
        assert!(!ps.b_reverse);
        assert!(!ps.b_reverse_fixed);
        assert_eq!(ps.sdip, Some(v4(C_DST)));
        assert_eq!(ps.sdport, 443);
        assert_eq!(ps.l7payload, L7Payload::Empty); // SYN: no payload
        assert_eq!(ps.l7proto, L7Proto::All); // fresh track default
        assert_eq!(ps.dp.n, 7);
        assert!(ps.tpos.is_some()); // parity :1393 fallback
        assert_eq!(ps.tpos.unwrap().t_last, 100);
        assert!(ps.host.is_empty());
        // track state written through the slot.
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.dp_index, Some(0)); // parity :1372-1373
            assert_eq!(tr.incoming_ttl, 0); // forward → get_ttl, cache empty
        }
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn play_prolog_reverse_data_ttl_flow() {
        // SYN (forward) then a reverse data packet: feed hits the
        // swapped key → bReverse → bReverseFixed → incoming_ttl from
        // ttl46 + update_ttl into the cache keyed by ifin.
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        // reverse data packet (server→client).
        let data = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK | TH_PSH, b"reply");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(ps.b_reverse);
        assert!(ps.b_reverse_fixed); // true ^ false (server)
        assert_eq!(ps.sdip, Some(v4(C_DST))); // reverse target = packet src (server)
        assert_eq!(ps.sdport, 443); // sport of the reverse packet
        assert_eq!(ps.l7payload, L7Payload::Unknown); // payload present
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.incoming_ttl, 64); // parity :1384
        }
        // update_ttl pushed the TTL under the ifin key.
        assert_eq!(cache.find(v4(C_DST), Some("eth0")).unwrap().ttl, 64);
    }

    #[test]
    fn play_prolog_replay_forward_uses_track_cache() {
        // Real-mode forward data first (fills the dp cache), then the
        // SAME packet in replay mode: double search hits forward, the
        // cached profile/l7proto are reused, host stays empty.
        let dp0 = DesyncProfile {
            n: 7,
            ..Default::default()
        };
        let entries = [ProfileEntry {
            profile: &dp0,
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        let data = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"req");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            true, // replay
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(!ps.b_reverse);
        assert!(!ps.b_reverse_fixed);
        assert_eq!(ps.dp.n, 7); // cache hit (parity :1320-1322)
        assert_eq!(ps.l7proto, L7Proto::All); // parity :1319
        assert!(ps.host.is_empty());
    }

    #[test]
    fn play_prolog_replay_reverse_bails() {
        // parity :1310-1311: a reverse hit never replays.
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        // anchor a track via a forward SYN.
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            None,
            None,
            0,
        )
        .unwrap();
        // replay a REVERSE packet → double search hits the swapped key.
        let data = v4_tcp_pkt2(443, 1111, C_DST, C_SRC, TH_ACK, b"x");
        let dis = Dissect::parse(&data, false);
        assert!(
            play_prolog(
                &mut pool,
                &entries,
                &mut cache,
                &prolog_params(),
                &dis,
                None,
                true,
                None,
                None,
                0
            )
            .is_none()
        );
    }

    #[test]
    fn play_prolog_ctrack_disable_direction_guess() {
        // parity :1342: no track → direction guessed by interface
        // names (ifin set, ifout empty → reverse).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let params = PrologParams {
            ctrack_disable: true,
            ..prolog_params()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &params,
            &dis,
            None,
            false,
            Some("eth0"),
            None,
            0,
        )
        .unwrap();
        assert!(ps.b_reverse);
        assert!(ps.b_reverse_fixed);
        assert!(ps.track.is_none());
        assert!(ps.tpos.is_none()); // no track, no caller tpos
        assert_eq!(pool.len(), 0); // feed never ran
        // no interfaces at all → forward.
        let pkt2 = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis2 = Dissect::parse(&pkt2, false);
        let ps2 = play_prolog(
            &mut pool, &entries, &mut cache, &params, &dis2, None, false, None, None, 0,
        )
        .unwrap();
        assert!(!ps2.b_reverse);
        assert!(!ps2.b_reverse_fixed);
    }

    #[test]
    fn play_prolog_server_mode_ttl() {
        // server=true: bReverseFixed flips for forward packets; the
        // ttl46 capture still runs, but update_ttl no-ops in server
        // mode (parity :839-840).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        let params = PrologParams {
            server: true,
            ..prolog_params()
        };
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis = Dissect::parse(&pkt, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &params,
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(!ps.b_reverse);
        assert!(ps.b_reverse_fixed); // false ^ true
        {
            let tr = ps.track.as_ref().unwrap();
            assert_eq!(tr.incoming_ttl, 64); // parity :1384 (not server-gated)
        }
        assert_eq!(cache.len(), 0); // update_ttl no-op in server mode
    }

    #[test]
    fn play_prolog_ipcache_hostname_pull() {
        // parity :1360-1369: forward direction, track without a
        // hostname → pull from the IP cache (target = dst) into both
        // the play state and the track. The SYN prolog does the pull;
        // the follow-up data packet must NOT re-pull (the track
        // already carries the hostname).
        let entries = [ProfileEntry {
            profile: &DesyncProfile::default(),
            lists: ProfileLists::default(),
        }];
        let mut pool = ConntrackPool::new();
        let mut cache = IpCache::new();
        ipcache_put_hostname(&mut cache, v4(C_DST), "cached.example", false, true, 50);
        // SYN prolog: forward, no track hostname → pull.
        let syn = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_SYN, &[]);
        let dis_syn = Dissect::parse(&syn, false);
        let ps_syn = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis_syn,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert_eq!(ps_syn.host, "cached.example");
        {
            let tr = ps_syn.track.as_ref().unwrap();
            assert_eq!(tr.hostname.as_deref(), Some("cached.example"));
            assert!(!tr.hostname_is_ip);
        }
        // data prolog: the track has the hostname → no re-pull, host
        // stays empty (parity: the buffer is filled only on pull).
        let data = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"req");
        let dis = Dissect::parse(&data, false);
        let ps = play_prolog(
            &mut pool,
            &entries,
            &mut cache,
            &prolog_params(),
            &dis,
            None,
            false,
            Some("eth0"),
            Some("eth1"),
            0,
        )
        .unwrap();
        assert!(ps.host.is_empty());
        assert_eq!(
            ps.track.as_ref().unwrap().hostname.as_deref(),
            Some("cached.example")
        );
    }

    #[test]
    fn pass_verdict_shield_windows_surface() {
        // Windows build: ct_new_postnat_fix always DROPs → the shield
        // is the identity (the Linux workaround is not transcribed).
        assert_eq!(ct_new_postnat_fix(), VERDICT_DROP);
        assert_eq!(pass_verdict(false, VERDICT_DROP), VERDICT_DROP);
        assert_eq!(pass_verdict(true, VERDICT_DROP), VERDICT_DROP);
        assert_eq!(pass_verdict(false, VERDICT_MODIFY), VERDICT_MODIFY);
        assert_eq!(pass_verdict(false, VERDICT_PASS), VERDICT_PASS);
        assert_eq!(pass_verdict(true, VERDICT_MASK), VERDICT_MASK);
    }

    // -- reasm/delayed orchestration primitives (10e-единца 4c(i)) --------

    use crate::checksum::{csum_partial, from64to16};
    use crate::packet_queue::RawPacket;

    /// Mock injection sink (parity `rawsend` capture).
    #[derive(Default)]
    struct MockSink {
        sent: Vec<(IpAddrView, u32, Option<String>, Vec<u8>)>,
        fail: bool,
    }

    impl RawSink for MockSink {
        fn rawsend(
            &mut self,
            dst: IpAddrView,
            fwmark: u32,
            ifout: Option<&str>,
            data: &[u8],
        ) -> bool {
            self.sent
                .push((dst, fwmark, ifout.map(str::to_owned), data.to_vec()));
            !self.fail
        }
    }

    fn now_t() -> SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000)
    }

    /// Minimal valid IPv4/UDP packet (20+8 bytes).
    fn v4_udp_pkt(sport: u16, dport: u16, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes()); // udp len
        p
    }

    /// A track inside the retransmission tracking (parity the
    /// `hostname_ah_check` gate + an in-window established client
    /// position; `is_retransmission` true: `uppos_prev - pos == 0`).
    fn retrans_track() -> Track {
        Track {
            hostname_ah_check: true,
            hostname: Some("bad.example".to_owned()),
            positions: Positions {
                state: ConnState::Established,
                client: Position {
                    seq0: 1000,
                    seq_last: 1000,
                    uppos_prev: 1000,
                    pos: 1000,
                    ..Default::default()
                },
                server: Position {
                    winsize: 8192,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Verification identity for the injected RST: pseudo-header
    /// (reversed addresses) + segment fold to all-ones.
    fn tcp_rst_validates(pkt: &[u8]) -> bool {
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        let mut acc: u64 = 0;
        for w in src.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        for w in dst.chunks(2) {
            acc += u16::from_be_bytes([w[0], w[1]]) as u64;
        }
        acc += 6 + 20;
        acc += csum_partial(&pkt[20..40]) as u64;
        from64to16(acc) == 0xFFFF
    }

    #[test]
    fn seq_within_parity_ranges() {
        // plain interval (helpers.c:309 first shape)
        assert!(seq_within(1050, 1000, 1100));
        assert!(seq_within(1000, 1000, 1100));
        assert!(seq_within(1100, 1000, 1100));
        assert!(!seq_within(1101, 1000, 1100));
        assert!(!seq_within(999, 1000, 1100));
        // wrapping interval (second shape: s2 < s1)
        assert!(seq_within(0xFFFF_FFF5, 0xFFFF_FFF0, 0x0000_0010));
        assert!(seq_within(0x0000_0005, 0xFFFF_FFF0, 0x0000_0010));
        assert!(!seq_within(0x8000_0000, 0xFFFF_FFF0, 0x0000_0010));
        // degenerate s1 == s2
        assert!(seq_within(5, 5, 5));
        assert!(!seq_within(6, 5, 5));
    }

    #[test]
    fn is_retransmission_bit31_parity() {
        let mk = |uppos_prev: u32| Position {
            pos: 1000,
            uppos_prev,
            ..Default::default()
        };
        // diff 0 -> bit31 clear -> retransmission
        assert!(is_retransmission(&mk(1000)));
        // diff < 2^31 -> clear
        assert!(is_retransmission(&mk(1000u32.wrapping_add(0x7FFF_FFFF))));
        // diff == 2^31 -> bit set -> NOT a retransmission
        assert!(!is_retransmission(&mk(1000u32.wrapping_add(0x8000_0000))));
        // backward seq -> wrapping diff has bit31 set
        assert!(!is_retransmission(&mk(999)));
    }

    #[test]
    fn ctrack_stop_retrans_counter_gate() {
        // parity desync.c:389-393: the STOP write happens ONLY while
        // the autohostlist check is active.
        let mut ctrack = Track::fresh();
        ctrack.req_retrans_counter = 5;
        ctrack_stop_retrans_counter(&mut ctrack);
        assert_eq!(ctrack.req_retrans_counter, 5); // gate closed
        ctrack.hostname_ah_check = true;
        ctrack_stop_retrans_counter(&mut ctrack);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
    }

    #[test]
    fn reverse_ip_tcp_swap_parity() {
        // v4: swap + checksum fix (parity darkmagic.c:634-649)
        let mut l3 = vec![0u8; 20];
        l3[0] = 0x45;
        l3[12..16].copy_from_slice(&[1, 2, 3, 4]);
        l3[16..20].copy_from_slice(&[5, 6, 7, 8]);
        reverse_ip(&mut l3);
        assert_eq!(&l3[12..16], &[5, 6, 7, 8]);
        assert_eq!(&l3[16..20], &[1, 2, 3, 4]);
        assert_eq!(csum_partial(&l3), 0xFFFF); // fixed checksum validates
        // v6: swap only (parity :643-648)
        let mut l3_6 = vec![0u8; 40];
        l3_6[8..24].copy_from_slice(&[9u8; 16]);
        l3_6[24..40].copy_from_slice(&[8u8; 16]);
        reverse_ip(&mut l3_6);
        assert_eq!(&l3_6[8..24], &[8u8; 16]);
        assert_eq!(&l3_6[24..40], &[9u8; 16]);
        // tcp: ports + seq/ack swap (parity :650-659)
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1111u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x1111_2222u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x3333_4444u32.to_be_bytes());
        reverse_tcp(&mut tcp);
        assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), 443);
        assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), 1111);
        assert_eq!(
            u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            0x3333_4444
        );
        assert_eq!(
            u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            0x1111_2222
        );
    }

    #[test]
    fn reasm_start_size_gate() {
        let mut reasm = Reassemble::default();
        // parity :604: sz > szMax -> false, the session stays cleared
        assert!(!reasm_start(
            &mut reasm,
            100,
            100_000,
            TCP_MAX_REASM,
            b"data"
        ));
        assert!(reasm.is_empty());
        // fits -> true, the payload fed (parity :606-610)
        assert!(reasm_start(
            &mut reasm,
            100,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        assert_eq!(reasm.size(), 10);
        assert_eq!(reasm.size_present(), 10);
        assert!(reasm.is_full());
        // a fresh start clears the previous session (parity :603);
        // the fed payload advances the session seq (reasm.rs parity)
        assert!(reasm_start(&mut reasm, 200, 4, TCP_MAX_REASM, b"abcd"));
        assert_eq!(reasm.seq(), 204);
        assert_eq!(reasm.bytes(), b"abcd");
    }

    #[test]
    fn reasm_client_start_window_gate() {
        let mut ctrack = Track::fresh();
        // parity :623: known server window (pcounter != 0) smaller
        // than the expected reasm size -> cancel BEFORE recording.
        ctrack.positions.server.pcounter = 1;
        ctrack.positions.server.winsize_calc = 100;
        assert!(!reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            200,
            TCP_MAX_REASM,
            b"x"
        ));
        assert_eq!(ctrack.reasm_client_payload, L7Payload::Unknown);
        // pcounter == 0 (window unknown) -> the gate is skipped.
        ctrack.positions.server.pcounter = 0;
        ctrack.positions.client.seq_last = 500;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            200,
            TCP_MAX_REASM,
            b"x"
        ));
        assert_eq!(ctrack.reasm_client_payload, L7Payload::TlsClientHello);
        // parity :633 TCP seq choice — the fed byte advanced seq to
        // 501 (reasm.rs parity).
        assert_eq!(ctrack.reasm_client.seq(), 501);
    }

    #[test]
    fn reasm_client_feed_gap_clears_and_flushes() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        // session: sz=100 @ seq=100, 50 bytes fed by the start — the
        // session advances to seq=150 / present=50.
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::HttpReq,
            100,
            TCP_MAX_REASM,
            &[0u8; 50]
        ));
        // something delayed — the failed feed must flush it (parity :648)
        assert!(ctrack.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            Some("eth1"),
            &[7u8; 4],
            0,
            None,
            false
        )));
        // parity :635-652: a forward jump opens a gap -> the session
        // FAILS -> clear + send_delayed.
        ctrack.positions.client.seq_last = 200; // dseq = 50 < REASM_MAX_NEG
        assert!(!reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            b"data",
            &mut sink
        ));
        assert!(ctrack.reasm_client.is_empty());
        assert!(ctrack.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1);
        // an EMPTY session feeds nothing (parity :637 emptiness gate)
        ctrack.positions.client.seq_last = 300;
        assert!(!reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            b"data",
            &mut sink
        ));
        assert_eq!(sink.sent.len(), 1); // nothing new flushed
    }

    #[test]
    fn reasm_client_feed_in_order_advances() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::HttpReq,
            100,
            TCP_MAX_REASM,
            &[0u8; 50]
        ));
        // in-order continuation at the advanced session seq.
        ctrack.positions.client.seq_last = 150;
        assert!(reasm_client_feed(
            &mut ctrack,
            L3PROTO_TCP,
            &[1u8; 50],
            &mut sink
        ));
        assert_eq!(ctrack.reasm_client.size_present(), 100);
        assert!(ctrack.reasm_client.is_full());
        assert!(sink.sent.is_empty()); // no flush on success
    }

    #[test]
    fn reasm_client_stop_resets_and_flushes() {
        let mut sink = MockSink::default();
        let mut ctrack = Track::fresh();
        ctrack.positions.client.seq_last = 100;
        assert!(reasm_client_start(
            &mut ctrack,
            L3PROTO_TCP,
            L7Payload::TlsClientHello,
            10,
            TCP_MAX_REASM,
            b"0123456789"
        ));
        ctrack.delayed.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[3u8; 2],
            0,
            None,
            false,
        ));
        // parity :658-670: clear + payload reset + ALWAYS flush
        reasm_client_fin(&mut ctrack, &mut sink);
        assert!(ctrack.reasm_client.is_empty());
        assert_eq!(ctrack.reasm_client_payload, L7Payload::Unknown);
        assert!(ctrack.delayed.is_empty());
        assert_eq!(sink.sent.len(), 1);
        // an empty session still flushes (parity :668 placement)
        reasm_client_cancel(&mut ctrack, &mut sink);
        assert_eq!(sink.sent.len(), 1);
    }

    #[test]
    fn auto_hostlist_retrans_gates() {
        let dp = DesyncProfile::default();
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST); // proto != TCP
        let dis = Dissect::parse(&pkt, false);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        // parity :421: the check inactive -> no tracking
        let mut ctrack = retrans_track();
        ctrack.hostname_ah_check = false;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // finalized -> no tracking
        let mut ctrack = retrans_track();
        ctrack.failure_detect_finalized = true;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // STOP sentinel -> no tracking
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = RETRANS_COUNTER_STOP;
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        // an armed track counts (UDP: no window branch, parity :423)
        let mut ctrack = retrans_track();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert_eq!(ctrack.req_retrans_counter, 1);
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_retrans_window_exit() {
        // parity :425-431: a TCP seq outside the retrans window stops
        // the tracking and RESETS the fail counter.
        let dp = DesyncProfile::default(); // maxseq default 32768
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.positions.client.seq0 = 0xFFFF_FFF0;
        ctrack.positions.client.seq_last = 0x8000_0000; // outside
        let mut pool = HostFailPool::new();
        pool.note_fail("bad.example", now_t(), 60, 5);
        let mut sink = MockSink::default();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert!(ctrack.failure_detect_finalized);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
        assert_eq!(pool.counter_of("bad.example"), None); // reset
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_retrans_not_retransmission() {
        // parity :433-434: in-window but NOT a retransmission -> the
        // counter stays untouched.
        let dp = DesyncProfile::default();
        let pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK, b"x");
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        // bit31 of (uppos_prev - pos) set -> not a retransmission
        ctrack.positions.client.uppos_prev = 1000u32.wrapping_add(0x8000_0000);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(!auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert_eq!(ctrack.req_retrans_counter, 0);
        assert!(!ctrack.failure_detect_finalized);
    }

    #[test]
    fn auto_hostlist_retrans_threshold_rst_v4() {
        // parity :436-485: the threshold fires — stop + finalize +
        // the RST injection (retrans_reset default true).
        let dp = DesyncProfile::default();
        let mut pkt = v4_tcp_pkt2(1111, 443, C_SRC, C_DST, TH_ACK | TH_PSH, b"hello");
        // observable seq/ack for the swap check
        pkt[24..28].copy_from_slice(&0x1111_2222u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&0x3333_4444u32.to_be_bytes());
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = 1; // threshold 2 -> fires now
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            2,
            v4(C_DST),
            Some("eth1"),
            &mut pool,
            &mut sink
        ));
        assert!(ctrack.failure_detect_finalized);
        assert_eq!(ctrack.req_retrans_counter, RETRANS_COUNTER_STOP);
        // the RST went out (parity :483: fwmark 0, result ignored)
        assert_eq!(sink.sent.len(), 1);
        let (dst, fwmark, ifout, rp) = &sink.sent[0];
        assert_eq!(*dst, v4(C_DST));
        assert_eq!(*fwmark, 0);
        assert_eq!(ifout.as_deref(), Some("eth1"));
        assert_eq!(rp.len(), 40); // 20 ip + 20 tcp
        // IP: hl=5, len=40, id=0, addresses reversed
        assert_eq!(rp[0] & 0x0F, 5);
        assert_eq!(u16::from_be_bytes([rp[2], rp[3]]), 40);
        assert_eq!(u16::from_be_bytes([rp[4], rp[5]]), 0);
        assert_eq!(&rp[12..16], &C_DST);
        assert_eq!(&rp[16..20], &C_SRC);
        assert_eq!(csum_partial(&rp[..20]), 0xFFFF); // checksum fixed
        // TCP: ports/seq/ack swapped, off=5, RST, win=8192
        assert_eq!(u16::from_be_bytes([rp[20], rp[21]]), 443);
        assert_eq!(u16::from_be_bytes([rp[22], rp[23]]), 1111);
        assert_eq!(
            u32::from_be_bytes([rp[24], rp[25], rp[26], rp[27]]),
            0x3333_4444
        );
        assert_eq!(
            u32::from_be_bytes([rp[28], rp[29], rp[30], rp[31]]),
            0x1111_2222
        );
        assert_eq!(rp[32] & 0x0F, 5);
        assert_eq!(rp[33], 0x04); // TH_RST
        assert_eq!(u16::from_be_bytes([rp[34], rp[35]]), 8192);
        assert!(tcp_rst_validates(rp));
    }

    #[test]
    fn auto_hostlist_retrans_no_rst_when_reset_disabled() {
        // parity :442: hostlist_auto_retrans_reset=false -> the
        // threshold fires WITHOUT the RST.
        let dp = DesyncProfile {
            hostlist_auto_retrans_reset: Some(false),
            ..Default::default()
        };
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST); // non-TCP: no RST anyway
        let dis = Dissect::parse(&pkt, false);
        let mut ctrack = retrans_track();
        ctrack.req_retrans_counter = 2;
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        assert!(auto_hostlist_retrans(
            &mut ctrack,
            &dp,
            &dis,
            3,
            v4(C_DST),
            None,
            &mut pool,
            &mut sink
        ));
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn auto_hostlist_failed_outcomes() {
        use crate::sources::ListRegistry;
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["other.org".to_owned()]);
        let exclude = reg.register_inline_hostlist(&["excluded.org".to_owned()]);
        let dp = DesyncProfile::default(); // fail_threshold default 3
        let lists_add = ProfileLists {
            hl_include: std::slice::from_ref(&include),
            ..Default::default()
        };
        // below the threshold -> Counted
        let mut pool = HostFailPool::new();
        assert_eq!(
            auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t()),
            AutoHostlistOutcome::Counted
        );
        assert_eq!(pool.counter_of("bad.example"), Some(1));
        // threshold reached, host unmatched -> Add
        auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t());
        assert_eq!(
            auto_hostlist_failed(&mut pool, &dp, "bad.example", false, &lists_add, now_t()),
            AutoHostlistOutcome::Add {
                host: "bad.example".to_owned()
            }
        );
        // the counter was REMOVED at the threshold (parity :511)
        assert_eq!(pool.counter_of("bad.example"), None);
        // threshold reached, host already matched -> Duplicate
        let include2 = reg.register_inline_hostlist(&["bad.example".to_owned()]);
        let lists_dup = ProfileLists {
            hl_include: &[include2],
            ..Default::default()
        };
        let mut pool2 = HostFailPool::new();
        for _ in 0..2 {
            assert_eq!(
                auto_hostlist_failed(&mut pool2, &dp, "bad.example", false, &lists_dup, now_t()),
                AutoHostlistOutcome::Counted
            );
        }
        assert_eq!(
            auto_hostlist_failed(&mut pool2, &dp, "bad.example", false, &lists_dup, now_t()),
            AutoHostlistOutcome::Duplicate
        );
        // threshold reached, host excluded -> Duplicate
        let lists_exc = ProfileLists {
            hl_exclude: &[exclude],
            ..Default::default()
        };
        let mut pool3 = HostFailPool::new();
        for _ in 0..2 {
            auto_hostlist_failed(&mut pool3, &dp, "excluded.org", false, &lists_exc, now_t());
        }
        assert_eq!(
            auto_hostlist_failed(&mut pool3, &dp, "excluded.org", false, &lists_exc, now_t()),
            AutoHostlistOutcome::Duplicate
        );
    }

    #[test]
    fn process_retrans_fail_gates_and_chain() {
        use crate::sources::ListRegistry;
        let reg = ListRegistry::new();
        let include = reg.register_inline_hostlist(&["other.org".to_owned()]);
        let lists = ProfileLists {
            hl_include: &[include],
            ..Default::default()
        };
        let dp = DesyncProfile::default();
        let pkt = v4_udp_pkt(1111, 443, C_SRC, C_DST);
        let dis = Dissect::parse(&pkt, false);
        let mut pool = HostFailPool::new();
        let mut sink = MockSink::default();
        // parity :548: server mode -> no autohostlists
        let mut ctrack = retrans_track();
        assert!(
            process_retrans_fail(
                true,
                &mut ctrack,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t()
            )
            .is_none()
        );
        // parity :552: no dp -> no-op
        assert!(
            process_retrans_fail(
                false,
                &mut ctrack,
                None,
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t()
            )
            .is_none()
        );
        // parity :552: no hostname -> no-op
        let mut ctrack2 = retrans_track();
        ctrack2.hostname = None;
        assert!(
            process_retrans_fail(
                false,
                &mut ctrack2,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t()
            )
            .is_none()
        );
        // full chain: threshold fires -> the fail pool counts (the
        // first failure is below the fail threshold -> Counted)
        let mut ctrack3 = retrans_track();
        ctrack3.req_retrans_counter = 2; // retrans threshold default 3
        assert_eq!(
            process_retrans_fail(
                false,
                &mut ctrack3,
                Some(&dp),
                &mut pool,
                &lists,
                &dis,
                v4(C_DST),
                None,
                &mut sink,
                now_t()
            ),
            Some(AutoHostlistOutcome::Counted)
        );
        assert_eq!(pool.counter_of("bad.example"), Some(1));
    }

    #[test]
    fn replay_queue_offsets_and_verdicts() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        // two TCP packets with tpos snapshots: seq_last 1000, 1500
        let tpos1 = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq_last: 1000,
                ..Default::default()
            },
            ..Default::default()
        };
        let tpos2 = Positions {
            ipproto: L3PROTO_TCP,
            client: Position {
                seq_last: 1500,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            7,
            8,
            Some("eth0"),
            Some("eth1"),
            &[1u8; 10],
            4,
            Some(tpos1),
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            7,
            8,
            Some("eth0"),
            Some("eth1"),
            &[2u8; 10],
            4,
            Some(tpos2),
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut seen_offsets = Vec::new();
        let mut vi = 0usize;
        let verdicts = [VERDICT_MODIFY, VERDICT_PASS];
        let b = replay_queue(
            &mut sink,
            &mut q,
            |i, _count, offset, _fwmark_orig, _ifin, _ifout, _tpos, _packet, mb| {
                seen_offsets.push((i, offset));
                let v = verdicts[vi];
                vi += 1;
                if v == VERDICT_MODIFY {
                    mb[..5].copy_from_slice(b"MOD55");
                    (v, 5)
                } else {
                    (v, 0)
                }
            },
            &mut mod_buf,
        );
        assert!(b);
        // parity :2344-2351: i=0 seeds seq0 (offset stays 0);
        // i=1 measures `seq_last - seq0` = 500.
        assert_eq!(seen_offsets, vec![(0, 0), (1, 500)]);
        // MODIFY sends the mod bytes with rp.fwmark (parity :2360);
        // PASS replays the original (parity :2364).
        assert_eq!(sink.sent.len(), 2);
        assert_eq!(&sink.sent[0].3[..5], b"MOD55");
        assert_eq!(sink.sent[0].1, 8); // fwmark, NOT fwmark_orig
        assert_eq!(sink.sent[1].3, vec![2u8; 10]);
        assert!(q.is_empty());
    }

    #[test]
    fn replay_queue_non_seq_offsets_and_drop() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        // no tpos -> the offset accumulates len_payload (parity :2371)
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[1u8; 6],
            4,
            None,
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[2u8; 8],
            6,
            None,
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut seen_offsets = Vec::new();
        let b = replay_queue(
            &mut sink,
            &mut q,
            |_i, _count, offset, _fo, _fi, _fo2, _tpos, _packet, _mb| {
                seen_offsets.push(offset);
                // first packet DROPs, second PASSes
                if seen_offsets.len() == 1 {
                    (VERDICT_DROP, 0)
                } else {
                    (VERDICT_PASS, 0)
                }
            },
            &mut mod_buf,
        );
        assert!(b);
        // i=0: offset 0 (then += 4); i=1: offset 4
        assert_eq!(seen_offsets, vec![0, 4]);
        // DROP sends nothing; PASS replays the original
        assert_eq!(sink.sent.len(), 1);
        assert_eq!(sink.sent[0].3, vec![2u8; 8]);
    }

    #[test]
    fn replay_queue_aggregates_failures_without_short_circuit() {
        // parity :2341 `b &= rawsend_rp(rp)` — every packet is
        // attempted even after a failure.
        let mut sink = MockSink {
            fail: true,
            ..Default::default()
        };
        let mut q = RawPacketQueue::new(64);
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[1u8; 4],
            0,
            None,
            false
        )));
        assert!(q.push(RawPacket::new(
            v4(C_DST),
            0,
            0,
            None,
            None,
            &[2u8; 4],
            0,
            None,
            false
        )));
        let mut mod_buf = [0u8; 64];
        let mut attempts = 0usize;
        let b = replay_queue(
            &mut sink,
            &mut q,
            |_i, _count, _offset, _fo, _fi, _fo2, _tpos, _packet, _mb| {
                attempts += 1;
                (VERDICT_PASS, 0)
            },
            &mut mod_buf,
        );
        assert!(!b);
        assert_eq!(attempts, 2); // both attempted
        assert_eq!(sink.sent.len(), 2);
        assert!(q.is_empty());
    }
}
