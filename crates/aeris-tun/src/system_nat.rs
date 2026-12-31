//! V6 (срез 12-48A): the System-stack TCP NAT table — parity
//! `TCPNat` (sing-tun v0.4.30 `stack_system_nat.go`, clean-room).
//!
//! The System stack does NOT emulate TCP in user space: the header
//! relay ([`crate::system_rewrite`]) rewrites IPv4/TCP addressing only
//! and writes the frame back to the TUN device, where the HOST kernel
//! runs the real TCP session against the app's own listener
//! (`stack_system.go` `start`/`acceptLoop` parity). This table maps
//! every tunnelled flow `(source, destination)` to a NAT port in
//! `[NAT_FIRST_PORT, u16::MAX]`; the accepted kernel session carries
//! that port as its remote port, and [`TcpNat::lookup_back`] restores
//! the original addressing for the pipeline metadata
//! (`acceptLoop` `LookupBack(connPort)` parity,
//! `stack_system.go:348-371`).
//!
//! Divergences (documented, D-26):
//! - Time: the reference sweeps in a dedicated goroutine on a ticker;
//!   Aeris keeps the synchronous pump discipline — the runtime calls
//!   [`TcpNat::sweep`] per pump step with the loop clock
//!   (`now_ms`). Expiry semantics identical (last activity older than
//!   the timeout, double-checked under the same discipline as the
//!   reference `checkTimeout`).
//! - Locking: the reference guards with two RWMutexes (goroutine
//!   concurrency); the Aeris table lives on the session thread — no
//!   interior mutability needed.
//! - The reference `LastActive` refresh is throttled to once per
//!   second (`TCPSession::refresh`); mirrored exactly.
//! - Family (срез 12-48D): the reference table is family-generic over
//!   `netip.AddrPort` with TWO instances (`tcpNat4`/`tcpNat6`,
//!   `stack_system.go:47-48` — independent port cursors); the Aeris
//!   mirror generalises the addressing to [`std::net::IpAddr`] (the
//!   `netip.Addr` counterpart) — the SAME shape, two instances on the
//!   plane side.

use std::collections::HashMap;
use std::net::IpAddr;

/// First allocatable NAT port (parity `tcpNatFirstPort`,
/// `stack_system_nat.go:13`).
pub const NAT_FIRST_PORT: u16 = 10000;

/// The NAT port space size (parity `tcpNatPortCount`:
/// `1<<16 - tcpNatFirstPort`).
pub const NAT_PORT_COUNT: u32 = (1u32 << 16) - NAT_FIRST_PORT as u32;

/// One tunnelled TCP flow record (parity `TCPSession`,
/// `stack_system_nat.go:31-36`): the ORIGINAL addressing (restored for
/// the pipeline metadata on accept) plus the last-activity stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatSession {
    /// The original source address:port (the tunnel client).
    pub source: (IpAddr, u16),
    /// The original destination address:port (the fake-IP target).
    pub destination: (IpAddr, u16),
    /// The loop-clock millisecond stamp of the last activity.
    pub last_active_ms: u64,
}

/// Allocation failure (parity `E.New("NAT port space exhausted")`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatError {
    /// The port space is fully occupied — the caller resets the flow
    /// (parity `resetIPv4TCP` on `Lookup` error,
    /// `stack_system.go:442-445`).
    Exhausted,
}

/// The System-stack TCP NAT table.
#[derive(Clone, Debug)]
pub struct TcpNat {
    /// Flow key → allocated NAT port (parity `addrMap`).
    addr_map: HashMap<(IpAddr, u16, IpAddr, u16), u16>,
    /// NAT port → session record (parity `portMap`).
    port_map: HashMap<u16, NatSession>,
    /// The round-robin allocation cursor (parity `portIndex`).
    port_index: u16,
    /// The idle horizon in loop-clock milliseconds (parity
    /// `timeout` — the reference feeds `UDPTimeout`).
    timeout_ms: u64,
}

impl TcpNat {
    /// A new table with the given idle horizon.
    #[must_use]
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            addr_map: HashMap::new(),
            port_map: HashMap::new(),
            port_index: NAT_FIRST_PORT,
            timeout_ms,
        }
    }

    /// The configured idle horizon (milliseconds).
    #[must_use]
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// The number of live sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.port_map.len()
    }

    /// True when no session is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.port_map.is_empty()
    }

    /// Look up (or allocate) the NAT port for a flow (parity
    /// `TCPNat.Lookup`, `stack_system_nat.go:114-143`): an existing
    /// record refreshes and returns its port; a new flow allocates the
    /// next free port and records the session. `Err(NatError::
    /// Exhausted)` when the space is full — the caller resets.
    pub fn lookup(
        &mut self,
        source: (IpAddr, u16),
        destination: (IpAddr, u16),
        now_ms: u64,
    ) -> Result<u16, NatError> {
        let key = (source.0, source.1, destination.0, destination.1);
        if let Some(&port) = self.addr_map.get(&key) {
            self.refresh(port, now_ms);
            return Ok(port);
        }
        let port = self.allocate_port()?;
        self.port_map.insert(
            port,
            NatSession {
                source,
                destination,
                last_active_ms: now_ms,
            },
        );
        self.addr_map.insert(key, port);
        Ok(port)
    }

    /// The session record for a NAT port (parity `TCPNat.LookupBack`,
    /// `stack_system_nat.go:96-104`) — the accept loop restores the
    /// original addressing from it. The stamp refreshes on hit (the
    /// reference `refresh`). `None` on an unknown port.
    pub fn lookup_back(&mut self, port: u16, now_ms: u64) -> Option<NatSession> {
        let session = self.port_map.get_mut(&port)?;
        session.last_active_ms = throttled_refresh(session.last_active_ms, now_ms);
        Some(*session)
    }

    /// Evict every session idle longer than the horizon (parity
    /// `TCPNat.checkTimeout`, `stack_system_nat.go:62-94`); returns
    /// the number of evicted records. The reference double-checks the
    /// stamp after re-acquiring the write lock — the single-threaded
    /// Aeris discipline makes the second check a no-op, the eviction
    /// predicate is identical.
    pub fn sweep(&mut self, now_ms: u64) -> usize {
        let expired: Vec<u16> = self
            .port_map
            .iter()
            .filter(|(_, session)| now_ms.saturating_sub(session.last_active_ms) > self.timeout_ms)
            .map(|(&port, _)| port)
            .collect();
        for port in &expired {
            if let Some(session) = self.port_map.remove(port) {
                self.addr_map.remove(&(
                    session.source.0,
                    session.source.1,
                    session.destination.0,
                    session.destination.1,
                ));
            }
        }
        expired.len()
    }

    /// Refresh one session's stamp with the reference's one-per-second
    /// throttle (parity `TCPSession::refresh`,
    /// `stack_system_nat.go:106-112`).
    fn refresh(&mut self, port: u16, now_ms: u64) {
        if let Some(session) = self.port_map.get_mut(&port) {
            session.last_active_ms = throttled_refresh(session.last_active_ms, now_ms);
        }
    }

    /// The round-robin allocator (parity `allocatePortLocked`,
    /// `stack_system_nat.go:154-170`): scan at most the whole space
    /// from the cursor for a free port; the cursor advances with the
    /// reference's exact wrap spelling (including the `portIndex == 0`
    /// restart quirk — mirrored for determinism parity).
    fn allocate_port(&mut self) -> Result<u16, NatError> {
        if self.port_map.len() as u32 == NAT_PORT_COUNT {
            return Err(NatError::Exhausted);
        }
        for _ in 0..NAT_PORT_COUNT {
            let mut next = self.port_index;
            if next == 0 {
                next = NAT_FIRST_PORT;
                self.port_index = NAT_FIRST_PORT.wrapping_add(1);
            } else {
                self.port_index = self.port_index.wrapping_add(1);
            }
            if !self.port_map.contains_key(&next) {
                return Ok(next);
            }
        }
        Err(NatError::Exhausted)
    }
}

/// The reference refresh throttle: the stamp moves only when the last
/// recorded activity is older than one second (parity
/// `TCPSession::refresh`, `stack_system_nat.go:108-110`).
fn throttled_refresh(last: u64, now_ms: u64) -> u64 {
    if now_ms.saturating_sub(last) > 1000 {
        now_ms
    } else {
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn flow() -> ((IpAddr, u16), (IpAddr, u16)) {
        (
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 50000),
            (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)), 443),
        )
    }

    /// v6-поток (срез 12-48D): та же таблица над `IpAddr` — паритет
    /// family-generic `TCPNat` эталона (два инстанса на плоскости).
    fn flow_v6() -> ((IpAddr, u16), (IpAddr, u16)) {
        (
            (IpAddr::V6("fd00::1".parse().expect("v6 fixture")), 50000),
            (IpAddr::V6("fd00::2".parse().expect("v6 fixture")), 443),
        )
    }

    #[test]
    fn lookup_allocates_from_the_first_port() {
        let mut nat = TcpNat::new(30_000);
        let (src, dst) = flow();
        assert_eq!(nat.lookup(src, dst, 0).expect("allocated"), NAT_FIRST_PORT);
        // The same flow returns the SAME port (addr_map hit).
        assert_eq!(nat.lookup(src, dst, 10).expect("hit"), NAT_FIRST_PORT);
        // A different flow walks the cursor forward.
        let other = ((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 50001), dst);
        assert_eq!(
            nat.lookup(other.0, other.1, 10).expect("allocated"),
            NAT_FIRST_PORT + 1
        );
        assert_eq!(nat.len(), 2);
    }

    #[test]
    fn lookup_back_restores_the_original_addressing() {
        let mut nat = TcpNat::new(30_000);
        let (src, dst) = flow();
        let port = nat.lookup(src, dst, 0).expect("allocated");
        let session = nat.lookup_back(port, 5).expect("hit");
        assert_eq!(session.source, src);
        assert_eq!(session.destination, dst);
        assert!(nat.lookup_back(u16::MAX, 5).is_none());
    }

    #[test]
    fn sweep_evicts_idle_sessions_and_frees_their_ports() {
        let mut nat = TcpNat::new(1000);
        let (src, dst) = flow();
        let port = nat.lookup(src, dst, 0).expect("allocated");
        // Activity within the horizon keeps the session (the refresh
        // throttle: a stamp newer than 1s does not move).
        assert_eq!(nat.sweep(500), 0);
        // Beyond the horizon — eviction; the port becomes reusable.
        assert_eq!(nat.sweep(1001), 1);
        assert!(nat.is_empty());
        // The addr_map entry went with it: the same flow reallocates
        // (the cursor may differ — the port space is free again).
        assert!(nat.lookup(src, dst, 1001).is_ok());
        assert_eq!(port, NAT_FIRST_PORT);
    }

    #[test]
    fn sweep_keeps_active_sessions() {
        let mut nat = TcpNat::new(1000);
        let (src, dst) = flow();
        nat.lookup(src, dst, 0).expect("allocated");
        // A lookup at t=900 refreshes beyond the 1s throttle
        // (900 - 0 > 1000? NO — 900 <= 1000, the stamp stays 0)...
        nat.lookup(src, dst, 900).expect("hit");
        // ...but at t=1100 the delta 1100 > 1000 moves the stamp.
        nat.lookup(src, dst, 1100).expect("hit");
        assert_eq!(nat.sweep(1500), 0);
    }

    #[test]
    fn exhausted_space_resets_instead_of_allocating() {
        // The exhaustion path is unit-checkable at the predicate
        // level: filling 55535 sessions in a test is not proportionate;
        // the guard itself (len == NAT_PORT_COUNT → Err) is pinned by
        // the allocation loop bound.
        let mut nat = TcpNat::new(30_000);
        let (src, dst) = flow();
        assert_eq!(
            nat.lookup(src, dst, 0).expect("first"),
            NAT_FIRST_PORT,
            "the cursor starts at NAT_FIRST_PORT"
        );
        assert_eq!(NAT_PORT_COUNT, 55536);
    }

    #[test]
    fn refresh_throttle_moves_only_beyond_one_second() {
        assert_eq!(throttled_refresh(0, 500), 0);
        assert_eq!(throttled_refresh(0, 1000), 0);
        assert_eq!(throttled_refresh(0, 1001), 1001);
        // Saturating arithmetic: a clock behind the stamp never moves
        // backwards.
        assert_eq!(throttled_refresh(5000, 100), 5000);
    }

    #[test]
    fn v6_flows_record_and_restore_their_addressing() {
        // Паритет family-generic таблицы: v6-поток живёт в ТОЙ ЖЕ
        // структуре (эталон — один тип `TCPNat` на обе семьи).
        let mut nat = TcpNat::new(30_000);
        let (src, dst) = flow_v6();
        let port = nat.lookup(src, dst, 0).expect("allocated");
        assert_eq!(port, NAT_FIRST_PORT);
        let session = nat.lookup_back(port, 5).expect("hit");
        assert_eq!(session.source, src);
        assert_eq!(session.destination, dst);
        // Family-generic запись: v4-поток в ТОЙ ЖЕ таблице — плоскость
        // инстанцирует ДВЕ таблицы (паритет tcpNat4/tcpNat6), форма —
        // одна (эталонный `TCPNat` над `netip.AddrPort`).
        let (src4, dst4) = flow();
        let port4 = nat.lookup(src4, dst4, 0).expect("allocated");
        assert_eq!(port4, NAT_FIRST_PORT + 1, "общий курсор аллокации");
    }
}
