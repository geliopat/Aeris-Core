//! 10g-6б: live applist resolution — parity with `applist.c` @
//! `b2be05b5b98` (the `__CYGWIN__` branch): the connection-table
//! matching (TCP/UDP × v4/v6) + the PID→image-name shaping + the
//! local-IP predicate cache. The platform facts (raw table rows,
//! raw wide image paths) ride the `aeris-iphlpapi` boundary (D-g7
//! pattern: the boundary stays domain-agnostic, the shaping lives
//! HERE); the injection seam is the [`ApplistResolver`] trait the
//! conntrack pool calls at track creation / re-init (D-g33/D-g35).
//!
//! ## Parity map
//!
//! - Matching grammars: `app_process_for_conn_tcp4` (applist.c:422-
//!   478 — THREE passes: non-LISTEN full 4-tuple (either side local)
//!   → LISTEN specific-IP binds → LISTEN zero binds), `_udp4` (:479-
//!   520 — TWO passes: specific-IP binds → zero binds, NO state),
//!   `_tcp6` (:521-578) / `_udp6` (:579-622) — the same grammar with
//!   16-byte addresses and the `::` (in6addr_any) fallback.
//! - Dispatch: `app_process_for_conn` (:666-695) — family × L4;
//!   `Pid ? process_name_for_pid(Pid) : NULL` (:694).
//! - Local-IP predicates: `IsLocalIpv4` (:392-403 — the 127.0.0.0/8
//!   short-circuit `(ip & 0xFF) == 0x7F`, then the cache),
//!   `IsLocalIpv6` (:404-418 — the loopback short-circuit, then the
//!   cache); the cache itself: `UpdateLocalIpCache` (:323-383 — the
//!   1000ms TTL, the first call ALWAYS refreshes via `&& last`, the
//!   v4 zero address excluded (:372), v6 kept verbatim (:377)).
//! - Name normalization: `process_name_from_wide` (:163-195 —
//!   basename after the last `\` or `/`, Unicode lowercase, UTF-8;
//!   an empty basename fails) — reused from the 10c registry module
//!   after the UTF-16 decode (`String::from_utf16` ≡
//!   WC_ERR_INVALID_CHARS).
//! - The PID→wide-path query itself lives platform-side
//!   (`aeris_iphlpapi::process_image_path` — applist.c:624-663
//!   grammar: stack 512 wchar + the mismatch retry).
//!
//! ## Byte order (D-g34)
//!
//! The MIB rows ride the API byte order: v4 addresses/ports and v6
//! address bytes are NETWORK order (applist.c:665 «network byte
//! order !»). [`ConnKey`] ports are HOST-ordered (conntrack.rs:130)
//! — the lookup converts with `to_be()` at the boundary (parity: the
//! reference passes `htons(sport)`, conntrack.c:127). The v4 u32
//! comparisons round-trip through `from_ne_bytes`/`to_ne_bytes`: on
//! the shipped x64 LE targets the host u32 representation of a
//! network-order address equals the MIB bit pattern (the assumption
//! is documented, Aeris ships Windows x64 only).
//!
//! ## TTL units divergence (D-g34)
//!
//! The reference cache TTL is 1000 MILLISECONDS (`boottime_ms`,
//! applist.c:325-327); the Aeris pool clock is SECONDS (the
//! feed/purge unit contract — parity note 1). The window is
//! transcribed at the pool unit: `now - last < 1` (≡ 1000ms at
//! second granularity), first call always refreshes.

use crate::applist::normalize_process_name;
use crate::conntrack::{ApplistResolver, ConnKey, L4};
use crate::dissect::{Family, IpAddrView};
use aeris_iphlpapi::{AdapterFullInfo, TcpRowV4, TcpRowV6, UdpRowV4, UdpRowV6};

/// `MIB_TCP_STATE_LISTEN` — the factual MIB constant (winnt.h); the
/// reference matches against it (applist.c:442/:455/:467 and the v6
/// counterparts).
const MIB_TCP_STATE_LISTEN: u32 = 2;

/// The `sa_family` values of the enumeration records (the
/// [`aeris_iphlpapi::UnicastAddrInfo`] doc carries the factual
/// constants: AF_INET=2 / AF_INET6=23).
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// The local-IP address set — parity `LocalIpCache` (applist.c:312-
/// 383): the interface addresses the reference collects from
/// `getifaddrs`; Aeris reuses the [`aeris_iphlpapi::adapters_full`]
/// unicast chain (the 10g-5б boundary — D-g34).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalIpSet {
    /// The v4 addresses as host-representation u32 of the network-
    /// order bit pattern (x64 LE assumption — module doc); the zero
    /// address excluded (parity :372).
    v4: Vec<u32>,
    /// The v6 addresses — network-order bytes (parity :377 keeps
    /// every address, zero included).
    v6: Vec<[u8; 16]>,
}

impl LocalIpSet {
    /// Build from the adapter enumeration (parity the `getifaddrs`
    /// walk, applist.c:363-380): the v4 zero address is skipped, the
    /// v6 addresses ride verbatim; foreign families pass through
    /// (the reference counts only AF_INET/AF_INET6).
    pub fn from_adapters(adapters: &[AdapterFullInfo]) -> Self {
        let mut v4: Vec<u32> = Vec::new();
        let mut v6: Vec<[u8; 16]> = Vec::new();
        for adapter in adapters {
            for record in &adapter.unicast {
                match record.family {
                    AF_INET => {
                        if record.addr.len() >= 4 {
                            let value = u32::from_ne_bytes([
                                record.addr[0],
                                record.addr[1],
                                record.addr[2],
                                record.addr[3],
                            ]);
                            if value != 0 {
                                // parity :372 (the zero address is
                                // not a local bind candidate)
                                v4.push(value);
                            }
                        }
                    }
                    AF_INET6 if record.addr.len() >= 16 => {
                        let mut bytes = [0u8; 16];
                        bytes.copy_from_slice(&record.addr[..16]);
                        v6.push(bytes);
                    }
                    _ => {}
                }
            }
        }
        Self { v4, v6 }
    }

    /// Parity `IsLocalIpv4` (applist.c:392-403): the 127.0.0.0/8
    /// short-circuit first (network-order byte 0 of the u32 is the
    /// MOST significant octet on the LE representation — the
    /// reference masks `& 0xFF` for the same reason), then the set.
    pub fn is_v4(&self, ip_net_order: u32) -> bool {
        if (ip_net_order & 0x0000_00FF) == 0x7F {
            return true; // 127.0.0.0/8 (parity :394-395)
        }
        self.v4.contains(&ip_net_order)
    }

    /// Parity `IsLocalIpv6` (applist.c:404-418): the loopback
    /// short-circuit (`IN6_IS_ADDR_LOOPBACK` = ::1), then the set.
    pub fn is_v6(&self, ip: &[u8; 16]) -> bool {
        if ip[..15].iter().all(|&byte| byte == 0) && ip[15] == 1 {
            return true; // ::1 (parity :409-410)
        }
        self.v6.contains(ip)
    }
}

/// The TTL refresh predicate — parity `UpdateLocalIpCache`'s guard
/// (applist.c:326: `now - last < 1000 && last` → skip): refresh when
/// the cache was never filled OR the window elapsed (the units
/// divergence ms→s — module doc). Pure (no FFI) — testable directly.
pub fn cache_stale(cache_valid: bool, last_boot: u64, now_boot: u64) -> bool {
    !cache_valid || now_boot.wrapping_sub(last_boot) >= 1
}

/// Parity `app_process_for_conn_tcp4` (applist.c:422-478): the THREE
/// passes — non-LISTEN full 4-tuple (either side local) → LISTEN
/// specific-IP binds → LISTEN zero binds. Addresses/ports NETWORK
/// order (the ports ride the MIB `DWORD` representation — u32); the
/// caller converts from the host-ordered key (`to_be() as u32`).
/// Returns the owning PID (0 = unknown — parity the `Pid` initial
/// value).
pub fn pid_tcp4(
    rows: &[TcpRowV4],
    src_addr: u32,
    src_port: u32,
    dst_addr: u32,
    dst_port: u32,
    local: &LocalIpSet,
) -> u32 {
    let b_src_local = local.is_v4(src_addr);
    let b_dst_local = local.is_v4(dst_addr);
    // pass 1: non-LISTEN states with the filled 4-tuple (parity
    // :440-449 — both directions: src-local anchors on the client
    // side, dst-local on the server side).
    for row in rows {
        if row.state != MIB_TCP_STATE_LISTEN
            && ((b_src_local
                && row.local_addr == src_addr
                && row.local_port == src_port
                && row.remote_addr == dst_addr
                && row.remote_port == dst_port)
                || (b_dst_local
                    && row.local_addr == dst_addr
                    && row.local_port == dst_port
                    && row.remote_addr == src_addr
                    && row.remote_port == src_port))
        {
            return row.pid;
        }
    }
    // pass 2: specific IP binds in LISTEN (parity :452-461).
    for row in rows {
        if row.state == MIB_TCP_STATE_LISTEN
            && ((b_src_local && row.local_addr == src_addr && row.local_port == src_port)
                || (b_dst_local && row.local_addr == dst_addr && row.local_port == dst_port))
        {
            return row.pid;
        }
    }
    // pass 3: zero (0.0.0.0) binds in LISTEN (parity :464-473).
    for row in rows {
        if row.state == MIB_TCP_STATE_LISTEN
            && row.local_addr == 0
            && ((b_src_local && row.local_port == src_port)
                || (b_dst_local && row.local_port == dst_port))
        {
            return row.pid;
        }
    }
    0
}

/// Parity `app_process_for_conn_tcp6` (applist.c:521-578): the same
/// THREE passes with 16-byte addresses; the zero-bind fallback is
/// `::` (in6addr_any — parity :564-572).
pub fn pid_tcp6(
    rows: &[TcpRowV6],
    src_addr: &[u8; 16],
    src_port: u32,
    dst_addr: &[u8; 16],
    dst_port: u32,
    local: &LocalIpSet,
) -> u32 {
    let b_src_local = local.is_v6(src_addr);
    let b_dst_local = local.is_v6(dst_addr);
    let zero = [0u8; 16];
    // pass 1: non-LISTEN, filled 4-tuple (parity :540-549).
    for row in rows {
        if row.state != MIB_TCP_STATE_LISTEN
            && ((b_src_local
                && row.local_port == src_port
                && row.remote_port == dst_port
                && row.local_addr == *src_addr
                && row.remote_addr == *dst_addr)
                || (b_dst_local
                    && row.local_port == dst_port
                    && row.remote_port == src_port
                    && row.local_addr == *dst_addr
                    && row.remote_addr == *src_addr))
        {
            return row.pid;
        }
    }
    // pass 2: specific IP binds in LISTEN (parity :552-561).
    for row in rows {
        if row.state == MIB_TCP_STATE_LISTEN
            && ((b_src_local && row.local_port == src_port && row.local_addr == *src_addr)
                || (b_dst_local && row.local_port == dst_port && row.local_addr == *dst_addr))
        {
            return row.pid;
        }
    }
    // pass 3: `::` binds in LISTEN (parity :564-572).
    for row in rows {
        if row.state == MIB_TCP_STATE_LISTEN
            && row.local_addr == zero
            && ((b_src_local && row.local_port == src_port)
                || (b_dst_local && row.local_port == dst_port))
        {
            return row.pid;
        }
    }
    0
}

/// Parity `app_process_for_conn_udp4` (applist.c:479-520): the TWO
/// passes — specific IP binds → zero binds (NO state on UDP rows).
pub fn pid_udp4(
    rows: &[UdpRowV4],
    src_addr: u32,
    src_port: u32,
    dst_addr: u32,
    dst_port: u32,
    local: &LocalIpSet,
) -> u32 {
    let b_src_local = local.is_v4(src_addr);
    let b_dst_local = local.is_v4(dst_addr);
    // pass 1: specific IP binds (parity :496-504).
    for row in rows {
        if (b_src_local && row.local_addr == src_addr && row.local_port == src_port)
            || (b_dst_local && row.local_addr == dst_addr && row.local_port == dst_port)
        {
            return row.pid;
        }
    }
    // pass 2: zero (0.0.0.0) binds (parity :507-515).
    for row in rows {
        if row.local_addr == 0
            && ((b_src_local && row.local_port == src_port)
                || (b_dst_local && row.local_port == dst_port))
        {
            return row.pid;
        }
    }
    0
}

/// Parity `app_process_for_conn_udp6` (applist.c:579-622): the TWO
/// passes with 16-byte addresses; the zero-bind fallback is `::`.
pub fn pid_udp6(
    rows: &[UdpRowV6],
    src_addr: &[u8; 16],
    src_port: u32,
    dst_addr: &[u8; 16],
    dst_port: u32,
    local: &LocalIpSet,
) -> u32 {
    let b_src_local = local.is_v6(src_addr);
    let b_dst_local = local.is_v6(dst_addr);
    let zero = [0u8; 16];
    // pass 1: specific IP binds (parity :597-605).
    for row in rows {
        if (b_src_local && row.local_port == src_port && row.local_addr == *src_addr)
            || (b_dst_local && row.local_port == dst_port && row.local_addr == *dst_addr)
        {
            return row.pid;
        }
    }
    // pass 2: `::` binds (parity :608-617).
    for row in rows {
        if row.local_addr == zero
            && ((b_src_local && row.local_port == src_port)
                || (b_dst_local && row.local_port == dst_port))
        {
            return row.pid;
        }
    }
    0
}

/// Parity `process_name_from_wide` (applist.c:163-195): the basename
/// after the last `\` or `/`, Unicode lowercase, UTF-8. The wide
/// decode substitutes the reference `WC_ERR_INVALID_CHARS` validation
/// with `String::from_utf16` (unpaired surrogates → None); the
/// basename grammar reuses the 10c registry normalizer (the SAME
/// reference lines — applist.c:170-174/:180).
fn process_name_from_wide(wide: &[u16]) -> Option<String> {
    let path = String::from_utf16(wide).ok()?;
    normalize_process_name(&path)
}

/// The live resolver (10g-6б — D-g33/D-g35): the platform tables +
/// the PID→name query shaped into the track's `process_name`. The
/// resolver's PRESENCE in the pool IS the `applist_present` gate
/// (parity conntrack.c:123-129 «do not waste cpu if not» — the
/// engine wires it from the args, D-g36).
#[derive(Clone, Debug, Default)]
pub struct ApplistLive {
    /// The local-IP set (TTL-cached — parity `LocalIpCache`).
    local: LocalIpSet,
    /// The pool-time second of the last refresh (0 = never).
    local_boot: u64,
    /// Whether the cache holds a (possibly empty) set.
    local_valid: bool,
}

impl ApplistLive {
    /// A fresh resolver (the cache fills lazily on the first lookup —
    /// parity: the reference fills on the first `IsLocal*` call).
    pub fn new() -> Self {
        Self::default()
    }

    /// The TTL refresh (parity `UpdateLocalIpCache`, applist.c:323-
    /// 383): a failed enumeration keeps the previous set BUT updates
    /// the TTL stamp (parity :328 — `last_update_ms` is set BEFORE
    /// the `getifaddrs` call, so the failure window still suppresses
    /// the retry).
    fn refresh_local(&mut self, now_boot: u64) {
        if !cache_stale(self.local_valid, self.local_boot, now_boot) {
            return;
        }
        if let Ok(adapters) = aeris_iphlpapi::adapters_full() {
            self.local = LocalIpSet::from_adapters(&adapters);
        }
        self.local_boot = now_boot;
        self.local_valid = true;
    }
}

impl ApplistResolver for ApplistLive {
    /// Parity the `ConntrackInitTrack` gate call (conntrack.c:127):
    /// `app_process_for_conn(l3, l4, &src, &dst, htons(sport),
    /// htons(dport))` — the normalized process name for the
    /// connection or None (parity the `Pid ? ... : NULL` dispatch,
    /// applist.c:694; ANY platform failure maps onto None — the
    /// reference returns NULL for a failed table/query, applist.c:
    /// 432/:487/:647/:654).
    fn process_for_conn(&mut self, key: &ConnKey, now_boot: u64) -> Option<String> {
        self.refresh_local(now_boot);
        // The port conversion (module doc): ConnKey ports are HOST
        // ordered — the tables ride the MIB NETWORK-order `DWORD`
        // representation (parity: the reference passes `htons(sport)`,
        // conntrack.c:127 — `to_be()` byte-swaps into the network
        // representation, widened to the MIB u32).
        let src_port = u32::from(key.sport().to_be());
        let dst_port = u32::from(key.dport().to_be());
        let pid = match (key.family(), key.l4()) {
            (Family::V4, L4::Tcp) => match (key.src(), key.dst()) {
                (IpAddrView::V4(src), IpAddrView::V4(dst)) => pid_tcp4(
                    &aeris_iphlpapi::tcp_table_v4().ok()?,
                    u32::from_ne_bytes(src),
                    src_port,
                    u32::from_ne_bytes(dst),
                    dst_port,
                    &self.local,
                ),
                _ => return None,
            },
            (Family::V4, L4::Udp) => match (key.src(), key.dst()) {
                (IpAddrView::V4(src), IpAddrView::V4(dst)) => pid_udp4(
                    &aeris_iphlpapi::udp_table_v4().ok()?,
                    u32::from_ne_bytes(src),
                    src_port,
                    u32::from_ne_bytes(dst),
                    dst_port,
                    &self.local,
                ),
                _ => return None,
            },
            (Family::V6, L4::Tcp) => match (key.src(), key.dst()) {
                (IpAddrView::V6(src), IpAddrView::V6(dst)) => pid_tcp6(
                    &aeris_iphlpapi::tcp_table_v6().ok()?,
                    &src,
                    src_port,
                    &dst,
                    dst_port,
                    &self.local,
                ),
                _ => return None,
            },
            (Family::V6, L4::Udp) => match (key.src(), key.dst()) {
                (IpAddrView::V6(src), IpAddrView::V6(dst)) => pid_udp6(
                    &aeris_iphlpapi::udp_table_v6().ok()?,
                    &src,
                    src_port,
                    &dst,
                    dst_port,
                    &self.local,
                ),
                _ => return None,
            },
            // A family/L4 combination the tables do not carry (the
            // reference dispatch simply leaves Pid = 0 — applist.c:
            // 669-693).
            _ => 0,
        };
        if pid == 0 {
            return None;
        }
        // Parity :694 + process_name_for_pid (:624-663 — the query
        // itself rides the platform boundary): a failed/protected
        // query reports None («name unknown», never a platform
        // error).
        let wide = match aeris_iphlpapi::process_image_path(pid) {
            Ok(Some(wide)) => wide,
            _ => return None,
        };
        process_name_from_wide(&wide)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The network-order u32 of 127.0.0.1 (the x64 LE host
    /// representation — module doc).
    fn v4_127_0_0_1() -> u32 {
        u32::from_ne_bytes([127, 0, 0, 1])
    }

    fn tcp_row(state: u32, local: u32, lport: u32, remote: u32, rport: u32, pid: u32) -> TcpRowV4 {
        TcpRowV4 {
            state,
            local_addr: local,
            local_port: lport,
            remote_addr: remote,
            remote_port: rport,
            pid,
        }
    }

    fn udp_row(local: u32, lport: u32, pid: u32) -> UdpRowV4 {
        UdpRowV4 {
            local_addr: local,
            local_port: lport,
            pid,
        }
    }

    fn tcp6_row(
        state: u32,
        local: [u8; 16],
        lport: u32,
        remote: [u8; 16],
        rport: u32,
        pid: u32,
    ) -> TcpRowV6 {
        TcpRowV6 {
            state,
            local_addr: local,
            local_scope: 0,
            local_port: lport,
            remote_addr: remote,
            remote_scope: 0,
            remote_port: rport,
            pid,
        }
    }

    fn udp6_row(local: [u8; 16], lport: u32, pid: u32) -> UdpRowV6 {
        UdpRowV6 {
            local_addr: local,
            local_scope: 0,
            local_port: lport,
            pid,
        }
    }

    /// A local set holding TWO v4 (10.0.0.5 + 10.0.0.9 — both sides
    /// local for the direction-anchor tests) + TWO v6 (2001:db8::1 +
    /// 2001:db8::9 — the same for the v6 dst-anchor test).
    fn sample_local() -> LocalIpSet {
        let mut v6_addr = [0u8; 16];
        v6_addr[0] = 0x20;
        v6_addr[1] = 0x01;
        v6_addr[2] = 0x0d;
        v6_addr[3] = 0xb8;
        v6_addr[15] = 1;
        let mut v6_addr2 = v6_addr;
        v6_addr2[15] = 9;
        LocalIpSet {
            v4: vec![
                u32::from_ne_bytes([10, 0, 0, 5]),
                u32::from_ne_bytes([10, 0, 0, 9]),
            ],
            v6: vec![v6_addr, v6_addr2],
        }
    }

    // ===== matching grammars (D-54: synthetic rows) =====

    #[test]
    fn pid_tcp4_pass_order_and_directions() {
        let local = sample_local();
        let src = u32::from_ne_bytes([10, 0, 0, 5]); // local side
        let dst = u32::from_ne_bytes([10, 0, 0, 9]); // foreign
        let established = 5u32; // ESTABLISHED (any non-LISTEN)

        // pass 1 (src-local anchor): the client-side row matches;
        // the LISTEN-zero decoy would match pass 3 — pass ORDER wins.
        let rows = vec![
            tcp_row(2, 0, 1234, 0, 0, 99), // LISTEN-zero decoy (pass 3)
            tcp_row(established, src, 1234, dst, 80, 111),
        ];
        assert_eq!(pid_tcp4(&rows, src, 1234, dst, 80, &local), 111);

        // pass 1 (dst-local anchor): the server-side row matches the
        // SWAPPED 4-tuple (parity :444).
        let rows = vec![tcp_row(established, dst, 80, src, 1234, 222)];
        assert_eq!(pid_tcp4(&rows, src, 1234, dst, 80, &local), 222);

        // pass 1 wins over passes 2/3 (the reference breaks at the
        // FIRST matching pass — order matters).
        let rows = vec![
            tcp_row(established, src, 1234, dst, 80, 111),
            tcp_row(2, src, 1234, 0, 0, 333), // LISTEN specific (pass 2)
        ];
        assert_eq!(pid_tcp4(&rows, src, 1234, dst, 80, &local), 111);

        // pass 2 (LISTEN, specific IP): no pass-1 candidate.
        let rows = vec![tcp_row(2, src, 443, 0, 0, 444)];
        assert_eq!(pid_tcp4(&rows, src, 443, dst, 80, &local), 444);

        // pass 3 (LISTEN, zero bind): port-only match.
        let rows = vec![tcp_row(2, 0, 443, 0, 0, 555)];
        assert_eq!(pid_tcp4(&rows, src, 443, dst, 80, &local), 555);

        // no match anywhere: pid 0 (parity the initial value).
        let rows = vec![tcp_row(established, dst, 8080, src, 9999, 666)];
        assert_eq!(pid_tcp4(&rows, src, 1234, dst, 80, &local), 0);
    }

    #[test]
    fn pid_tcp4_zero_bind_requires_listen_state() {
        // A non-LISTEN zero-address row must NOT match pass 3 (the
        // state check gates it — parity :467).
        let local = sample_local();
        let src = u32::from_ne_bytes([10, 0, 0, 5]);
        let dst = u32::from_ne_bytes([10, 0, 0, 9]);
        let rows = vec![tcp_row(0, 0, 1234, 0, 0, 777)];
        assert_eq!(pid_tcp4(&rows, src, 1234, dst, 80, &local), 0);
    }

    #[test]
    fn pid_udp4_two_passes() {
        let local = sample_local();
        let src = u32::from_ne_bytes([10, 0, 0, 5]);
        let dst = u32::from_ne_bytes([10, 0, 0, 9]);

        // pass 1: specific IP bind.
        let rows = vec![udp_row(src, 5353, 111)];
        assert_eq!(pid_udp4(&rows, src, 5353, dst, 53, &local), 111);

        // pass 1 (dst-local anchor).
        let rows = vec![udp_row(dst, 53, 222)];
        assert_eq!(pid_udp4(&rows, src, 5353, dst, 53, &local), 222);

        // pass 2: zero bind, port-only.
        let rows = vec![udp_row(0, 5353, 333)];
        assert_eq!(pid_udp4(&rows, src, 5353, dst, 53, &local), 333);

        // no match: pid 0.
        let rows = vec![udp_row(dst, 9999, 444)];
        assert_eq!(pid_udp4(&rows, src, 5353, dst, 53, &local), 0);
    }

    #[test]
    fn pid_tcp6_passes_and_any_bind() {
        let mut local_addr = [0u8; 16];
        local_addr[0] = 0x20;
        local_addr[1] = 0x01;
        local_addr[2] = 0x0d;
        local_addr[3] = 0xb8;
        local_addr[15] = 1;
        let mut foreign = [0u8; 16];
        foreign[15] = 9;
        let local = sample_local(); // holds 2001:db8::1

        // pass 1 (src-local anchor).
        let rows = vec![tcp6_row(5, local_addr, 1234, foreign, 443, 111)];
        assert_eq!(
            pid_tcp6(&rows, &local_addr, 1234, &foreign, 443, &local),
            111
        );

        // pass 2 (LISTEN, specific IP).
        let rows = vec![tcp6_row(2, local_addr, 443, [0; 16], 0, 222)];
        assert_eq!(pid_tcp6(&rows, &local_addr, 443, &foreign, 80, &local), 222);

        // pass 3 (`::` bind).
        let rows = vec![tcp6_row(2, [0; 16], 443, [0; 16], 0, 333)];
        assert_eq!(pid_tcp6(&rows, &local_addr, 443, &foreign, 80, &local), 333);

        // pass 1 (dst-local anchor): the server side owns the local
        // 2001:db8::9 (parity :544 — the swapped 4-tuple).
        let mut local2 = [0u8; 16];
        local2[0] = 0x20;
        local2[1] = 0x01;
        local2[2] = 0x0d;
        local2[3] = 0xb8;
        local2[15] = 9;
        let rows = vec![tcp6_row(5, local2, 443, local_addr, 1234, 666)];
        assert_eq!(
            pid_tcp6(&rows, &local_addr, 1234, &local2, 443, &local),
            666
        );

        // no match anywhere: pid 0 (the row anchors on the FOREIGN
        // address — neither side branch of pass 1 fires).
        let rows = vec![tcp6_row(5, foreign, 443, local_addr, 1234, 444)];
        assert_eq!(pid_tcp6(&rows, &local_addr, 1234, &foreign, 443, &local), 0);
    }

    #[test]
    fn pid_udp6_two_passes() {
        let mut local_addr = [0u8; 16];
        local_addr[15] = 1;
        let mut foreign = [0u8; 16];
        foreign[15] = 9;
        // ::1 is NOT in the sample set — the loopback short-circuit
        // (parity :409-410) makes b_src_local true without the cache.
        let local = sample_local();
        let rows = vec![udp6_row(local_addr, 5353, 111)];
        assert_eq!(
            pid_udp6(&rows, &local_addr, 5353, &foreign, 53, &local),
            111
        );

        // pass 2: `::` bind.
        let rows = vec![udp6_row([0; 16], 5353, 222)];
        assert_eq!(
            pid_udp6(&rows, &local_addr, 5353, &foreign, 53, &local),
            222
        );

        // no match: pid 0.
        let rows = vec![udp6_row(foreign, 9999, 333)];
        assert_eq!(pid_udp6(&rows, &local_addr, 5353, &foreign, 53, &local), 0);
    }

    // ===== local-IP predicates + cache =====

    #[test]
    fn local_ip_set_predicates_parity() {
        let local = LocalIpSet::default();
        // 127.0.0.0/8 short-circuit (parity :394-395).
        assert!(local.is_v4(v4_127_0_0_1()));
        assert!(local.is_v4(u32::from_ne_bytes([127, 0, 0, 99])));
        // foreign address, empty cache: false.
        assert!(!local.is_v4(u32::from_ne_bytes([10, 0, 0, 5])));
        // ::1 short-circuit (parity :409-410).
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        assert!(local.is_v6(&loopback));
        // all-zero (::) is NOT the loopback short-circuit.
        assert!(!local.is_v6(&[0u8; 16]));
        // the cache membership.
        let filled = sample_local();
        assert!(filled.is_v4(u32::from_ne_bytes([10, 0, 0, 5])));
        assert!(!filled.is_v4(u32::from_ne_bytes([10, 0, 0, 6])));
        let mut v6_addr = [0u8; 16];
        v6_addr[0] = 0x20;
        v6_addr[1] = 0x01;
        v6_addr[2] = 0x0d;
        v6_addr[3] = 0xb8;
        v6_addr[15] = 1;
        assert!(filled.is_v6(&v6_addr));
    }

    #[test]
    fn local_ip_set_from_adapters_skips_zero_v4() {
        // parity :372 (the v4 zero address is excluded) / :377 (v6
        // kept verbatim).
        let adapter = AdapterFullInfo {
            guid: String::new(),
            phys: Vec::new(),
            if_index: 1,
            ipv6_if_index: 1,
            flags: 0,
            oper_up: true,
            mtu: 1500,
            if_type: 0,
            speed_xmit: 0,
            speed_recv: 0,
            metric4: 0,
            metric6: 0,
            connection_type: 0,
            tunnel_type: 0,
            unicast: vec![
                aeris_iphlpapi::UnicastAddrInfo {
                    family: AF_INET,
                    addr: vec![0, 0, 0, 0], // zero — skipped
                    prefix_len: 0,
                },
                aeris_iphlpapi::UnicastAddrInfo {
                    family: AF_INET,
                    addr: vec![10, 0, 0, 5],
                    prefix_len: 24,
                },
                aeris_iphlpapi::UnicastAddrInfo {
                    family: AF_INET6,
                    addr: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    prefix_len: 64,
                },
                aeris_iphlpapi::UnicastAddrInfo {
                    family: 0, // null sockaddr shape — passes through
                    addr: Vec::new(),
                    prefix_len: 0,
                },
            ],
        };
        let set = LocalIpSet::from_adapters(&[adapter]);
        assert_eq!(set.v4.len(), 1);
        assert_eq!(set.v6.len(), 1);
        assert!(set.is_v4(u32::from_ne_bytes([10, 0, 0, 5])));
    }

    #[test]
    fn cache_stale_ttl_parity() {
        // parity applist.c:326 (`now - last < 1000 && last` → skip):
        // the first call ALWAYS refreshes; the same second skips;
        // the next second refreshes (units divergence ms→s — module
        // doc).
        assert!(cache_stale(false, 0, 0), "first call refreshes");
        assert!(!cache_stale(true, 100, 100), "same second skips");
        assert!(!cache_stale(true, 100, 100), "same second skips");
        assert!(cache_stale(true, 100, 101), "one second elapses");
        // wrapping safety: a naive subtraction would panic in debug
        // builds on `now < last`; the wrapping grammar stays honest.
        assert!(cache_stale(true, 5, 3), "the wrapped gap refreshes");
    }

    // ===== name normalization =====

    #[test]
    fn process_name_from_wide_parity() {
        // parity applist.c:163-195: basename after the LAST
        // separator, Unicode lowercase, UTF-8.
        let wide: Vec<u16> = "C:\\Program Files\\Game.EXE".encode_utf16().collect();
        assert_eq!(process_name_from_wide(&wide).as_deref(), Some("game.exe"));
        // forward slashes count too (:171).
        let wide: Vec<u16> = "/usr/bin/Firefox".encode_utf16().collect();
        assert_eq!(process_name_from_wide(&wide).as_deref(), Some("firefox"));
        // an empty basename fails (:173-174 — trailing separator).
        let wide: Vec<u16> = "C:\\dir\\".encode_utf16().collect();
        assert_eq!(process_name_from_wide(&wide), None);
        // empty input fails.
        assert_eq!(process_name_from_wide(&[]), None);
        // unpaired surrogates fail the decode (≡ WC_ERR_INVALID_
        // CHARS, :181-192).
        let bad = vec![0x0041, 0xD800];
        assert_eq!(process_name_from_wide(&bad), None);
    }

    // ===== live structural gates (Windows; the reads need NO admin
    // — the C.7d4a precedent) =====

    /// The minimal v4/UDP packet builder (the conntrack test module
    /// shape — self-contained here): 20-byte IP header + 8-byte UDP
    /// header; the addresses NETWORK order.
    fn udp_pkt(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17; // IPPROTO_UDP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes()); // UDP length
        p
    }

    /// The minimal v4/TCP packet builder (any flags — the lookup
    /// consumes the key only): 20-byte IP header + 20-byte TCP
    /// header.
    fn tcp_pkt(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6; // IPPROTO_TCP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        p[32] = 5 << 4; // data offset
        p[33] = 0x02; // SYN
        p
    }

    /// The own executable name through the SAME normalization
    /// grammar (the live gates compare against it).
    fn own_process_name() -> String {
        let exe = std::env::current_exe().expect("the test binary path");
        normalize_process_name(&exe.to_string_lossy()).expect("the exe basename normalizes")
    }

    #[cfg(windows)]
    #[test]
    fn live_udp_self_endpoint_resolves() {
        // Bind an ephemeral UDP endpoint on the loopback, then look
        // up OUR OWN endpoint through the full pipeline (packet →
        // ConnKey → resolver): the table row owns OUR pid, so the
        // resolution must yield OUR process name (parity the whole
        // applist.c chain, clean-room).
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the UDP bind");
        let port = socket.local_addr().expect("the local addr").port();
        let src = [127u8, 0, 0, 1];
        let dst = [127u8, 0, 0, 1];
        let pkt = udp_pkt(src, port, dst, 5353);
        let dis = crate::dissect::Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("the key extracts");
        let mut resolver = ApplistLive::new();
        let name = resolver
            .process_for_conn(&key, 0)
            .expect("the own UDP endpoint resolves");
        assert_eq!(name, own_process_name());
    }

    #[cfg(windows)]
    #[test]
    fn live_tcp_listen_self_endpoint_resolves() {
        // Bind an ephemeral TCP LISTENER on the loopback; the lookup
        // anchors on the LISTEN row (pass 2 — specific IP bind): the
        // resolution must yield OUR process name.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the TCP bind");
        let port = listener.local_addr().expect("the local addr").port();
        let src = [127u8, 0, 0, 1];
        let dst = [127u8, 0, 0, 1];
        let pkt = tcp_pkt(src, port, dst, 54321);
        let dis = crate::dissect::Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("the key extracts");
        let mut resolver = ApplistLive::new();
        let name = resolver
            .process_for_conn(&key, 0)
            .expect("the own TCP LISTEN endpoint resolves");
        assert_eq!(name, own_process_name());
    }
}
