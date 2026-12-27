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

use crate::conntrack::{ConntrackPool, Position, Positions, Track};
use crate::dissect::{Dissect, Family, IpAddrView};
use crate::ipcache::IpCache;
use crate::l7::{L7PMask, L7Payload, L7Proto};
use crate::profile::{AppStatus, DesyncProfile};
use crate::ranges::{PacketRange, PosMode};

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
}
