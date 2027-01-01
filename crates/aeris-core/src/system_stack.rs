//! V6 (срез 12-48C; v6-релей + семейный гейт — 12-48D): the
//! System-stack transport — the header-relay runtime. Parity: the
//! `System` stack (sing-tun v0.4.30 `stack_system.go`, clean-room; the
//! NAT/relay primitives landed with 12-48A: [`aeris_tun::TcpNat`],
//! [`aeris_tun::rewrite_tcp`], [`aeris_tun::build_tcp_rst`]; the v6
//! mirror with 12-48D: [`aeris_tun::rewrite_tcp_v6`],
//! [`aeris_tun::build_tcp_rst_v6`], [`aeris_tun::is_global_unicast`]).
//!
//! # The mechanism (established 12-47B — the source evidence)
//!
//! The System stack does NOT emulate TCP in user space: the app
//! listens on the TUN interface address (`inet4Address:0` — an
//! ephemeral port, parity `start`), the dispatcher relays every
//! tunnelled IPv4/TCP frame with ADDRESSING ONLY rewritten
//! ([`aeris_tun::rewrite_tcp`] — seq/ack/flags/payload untouched) and
//! writes it back to the TUN device, where the HOST KERNEL runs the
//! real TCP session against the app's own listener. The accept side
//! restores the original addressing from the NAT table
//! ([`aeris_tun::TcpNat::lookup_back`] — parity `acceptLoop`) and
//! hands the kernel session to the pipeline through the
//! [`TcpCarry`](crate::tun_pipeline::TcpCarry) seam: the pipeline
//! carries the BYTE STREAM (the kernel owns the segment generation —
//! no frame obligations from the carry).
//!
//! # Parity map (sing-tun `stack_system.go`)
//!
//! - `NewSystem:65-103` — the addressing gate: the first prefix must
//!   hold a next address (`HasNextAddress` →
//!   [`aeris_tun::has_next_address_v4`] /
//!   [`aeris_tun::has_next_address_v6`]); `inet4Address` = the prefix
//!   address verbatim, `inet4NextAddress` = +1 (the v6 mirror with
//!   12-48D — the whole v6 side rides the prefix's validity);
//!   `broadcastAddr` = [`aeris_tun::broadcast_addr_v4`] (the
//!   reference XOR quirk mirrored exactly);
//! - `start:121-180` — the listener on `inet4Address:0` with the
//!   3-attempt/1s retry discipline (the v6 listener mirror rides
//!   12-48D — `start:158-177`: the same discipline on
//!   `inet6Address:0`); the NAT table on the `udpTimeout` horizon
//!   (default 5 minutes — mihomo `listener/sing/sing.go:32`; the
//!   explicit `tun.udp-timeout` overrides, seconds —
//!   `server.go:197-200`); the accept loop (ONE per listener —
//!   12-48D rides the second thread for v6);
//! - `acceptLoop:348-371` — `LookupBack(connPort)`; unknown port →
//!   drop (trace); the session metadata = the NAT record's
//!   source/destination; post-handler `SetLinger(0)+Close`. The
//!   reference loops carry their OWN nat (`tcpNat4`/`tcpNat6` —
//!   `start:156`/`:176`); the Aeris bridge is shared, so the accept
//!   conn rides a family tag routing the lookup to the allocating
//!   table;
//! - `processIPv4:373-377` / `processIPv6:394-397` — the FAMILY GATE
//!   before the protocol switch (12-48D): v4 drops
//!   `dst == broadcastAddr || !dst.IsGlobalUnicast()`, v6 drops
//!   `!dst.IsGlobalUnicast()` (no broadcast in v6); the reference
//!   drops silently — the Aeris discipline counts (`gate_drops`,
//!   AGENTS §2). The inner destination re-check of
//!   `processIPv4TCP:420`/`processIPv6TCP:505` is SUBSUMED by the
//!   dispatch gate (the same address — no dead branch mirrored);
//! - `processIPv4TCP:414-452` — the three branches: reverse
//!   (`source == (inet4Address, tcpPort)` → `LookupBack(dest port)` →
//!   rewrite to the original addressing), loopback (destination in
//!   `tun.loopback-address` → ADDRESSES-only rewrite, ports
//!   untouched), forward (NAT `Lookup`/allocate → rewrite to
//!   `(inet4NextAddress, natPort) → (inet4Address, tcpPort)`); the
//!   allocation failure rides the honest RST (`resetIPv4TCP`). The
//!   v6 mirror rides 12-48D (`processIPv6TCP:499-537` — the same
//!   three branches over the v6 addressing; the loopback entries ride
//!   the mihomo `Filter(Is6)` cut of `tun.loopback-address`,
//!   `listener/sing_tun/server.go:407-408`);
//! - `resetIPv6TCP:539-581` — the v6 RST spelling (12-48D): the
//!   rebuilt fixed header carries the reference zero-value TC/flow/
//!   hop-limit and NO IP checksum (IPv6 carries none);
//! - `processIPv4ICMP:723-755` — the Aeris C.7d2 discipline: the
//!   [`IcmpHandler`] delegation (echo replies; PMTUD feeds the
//!   empty registry — no-op, documented below). The family gate
//!   precedes the delegation (the reference gate rides the dispatch
//!   entry — 12-48D).
//!
//! # Divergences (documented, D-26)
//!
//! - **UDP path**: the reference routes System-stack UDP through
//!   `handler.NewPacket` + the rewrite-back writer; the Aeris UDP
//!   path is STACK-AGNOSTIC (D-71 срез 2: the runtime loop carries
//!   the `UdpTerminator` over the rips transport — единый путь,
//!   every plane's UDP — System/Rips/Mixed — rides the SAME machine).
//!   `System` and `Mixed` therefore build the IDENTICAL plane here
//!   (the reference `mixed` = the System TCP loop + UDP through the
//!   session layer — Aeris UDP already rides the session layer).
//! - **Accept thread**: the reference blocks on `Accept()` (a
//!   goroutine per stack); Aeris polls a non-blocking listener
//!   (`accept_poll_ms`) so the shutdown joins deterministically —
//!   Windows blocking accept does not wake on listener drop. The
//!   kernel buffers the connection data either way — no loss, the
//!   registration latency rides the poll budget.
//! - **Write path**: the reference handler goroutine blocks on a full
//!   send buffer; the Aeris session loop must NEVER block — responses
//!   ride a bounded per-session queue (AGENTS §4) with a best-effort
//!   non-blocking flush; over the cap the session closes honestly.
//! - **NAT sweep**: the reference sweeps on a dedicated goroutine
//!   ticker; Aeris rides the runtime tick grid (the 12-48A module
//!   docs — the synchronous pump discipline).
//! - **ICMP**: the reference routes a non-local echo through the
//!   direct-NAT table (`handler.PrepareConnection` — a routing
//!   decision per ping); the Aeris C.7d2 handler answers echo
//!   unconditionally and feeds PMTUD into the session registry — on
//!   this plane the registry stays EMPTY (no engine sessions: the
//!   kernel owns TCP), so a PMTUD report finds nothing and no-ops
//!   (honest). `tun.icmp-timeout` / the direct-NAT table are NOT
//!   mirrored (the routing-decision parity for ICMP needs the
//!   handler-side session plumbing — a separate decision).
//! - **IPv6-TCP** (12-48D): the v6 header relay rides the SAME
//!   discipline as v4 (the family-generic NAT table, the second
//!   listener + accept thread, the v6 rewrite/RST mirror). A v6 TCP
//!   frame reaching a plane WITHOUT the v6 side rides
//!   `v6_plane_absent_drops` (the reference `processIPv6TCP` returns
//!   silently on `tcpNat6 == nil` — `stack_system.go:500-502`; the
//!   Aeris discipline counts — AGENTS §2). The v6 listener bind on
//!   Windows may come up dual-stack (std does not pin `IPV6_V6ONLY`
//!   the way Go's `tcp6` network does): the impact is bounded — a
//!   v4-mapped peer carries no v6 NAT record and drops honestly on
//!   the family-tagged lookup-back.
//! - **`enforceBind`/`bindInterface` listener control**: not in the
//!   approved config field set — not mirrored.
//! - **`txChecksumOffload`**: not mirrored (the 12-48A relay docs —
//!   a correct on-wire checksum is accepted by every receiver).

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::TcpListener;
use std::net::TcpStream;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_tun::{
    FrameDispatch, IcmpHandler, IcmpOutcome, Ipv4Cidr, Ipv6Cidr, NatError, RandomIss, TcpAddr,
    TcpFrameView, TcpNat, TcpSessionKey, TcpSessionRegistry, TcpTerminationProfile, TimeSource,
    broadcast_addr_v4, build_tcp_rst, build_tcp_rst_v6, frame_destination, has_next_address_v4,
    has_next_address_v6, is_global_unicast, rewrite_tcp, rewrite_tcp_addresses_only,
    rewrite_tcp_addresses_only_v6, rewrite_tcp_v6, view_tcp_frame,
};

use crate::tun_pipeline::TcpCarry;
use crate::tun_runtime::StackPlane;

/// The default NAT idle horizon in loop-clock milliseconds (parity
/// `sing.UDPTimeout` = 5 minutes, mihomo
/// `listener/sing/sing.go:32`; the explicit `tun.udp-timeout`
/// overrides — seconds, parity `server.go:197-200`, where `0` reads
/// as absent).
pub const DEFAULT_NAT_TIMEOUT_MS: u64 = 300_000;

/// The accept-thread poll budget in milliseconds (documented
/// divergence — the non-blocking accept posture).
pub const DEFAULT_ACCEPT_POLL_MS: u64 = 5;

/// The listen retry discipline (parity `start`: three attempts, one
/// second between — `stack_system.go:143-149`).
pub const LISTEN_ATTEMPTS: u32 = 3;
pub const LISTEN_RETRY_DELAY_MS: u64 = 1000;

/// The per-session write-queue cap in bytes (documented divergence —
/// the bounded queue; over the cap the session closes honestly).
pub const WRITE_QUEUE_CAP_BYTES: usize = 4 * 1024 * 1024;

/// The read budget per session per drain (the pipeline read
/// discipline — the `TCP_READ_BUF` parity, tun_pipeline).
const READ_BUF: usize = 64 * 1024;

/// Construction failures (typed, fail-closed — D-35). The
/// `io::Error` variants ride the OS diagnostics — Clone/PartialEq/
/// Eq are NOT derivable (the `std::io::Error` shapes); the callers
/// render the error through [`std::fmt::Display`] (the composition
/// maps it to the structural session refusal).
#[derive(Debug)]
pub enum SystemStackError {
    /// The first prefix holds no address after the written one
    /// (parity `NewSystem` "need one more IPv4 address in first
    /// prefix for system stack", `stack_system.go:86-88`).
    PrefixNeedsNextAddress,
    /// The v6 first prefix holds no address after the written one
    /// (parity `NewSystem` "need one more IPv6 address in first
    /// prefix for system stack", `stack_system.go:92-95`; срез
    /// 12-48D).
    PrefixNeedsNextAddressV6,
    /// The next address overflows the v4 space (defensive; parity
    /// `NewSystem` "missing interface address", `stack_system.go:
    /// 99-101`).
    NextAddressOverflow,
    /// The next v6 address overflows the v6 space (defensive — the
    /// `has_next_address_v6` gate refuses the overflow shape first;
    /// the typed spelling mirrors [`SystemStackError::NextAddressOverflow`]).
    NextAddressV6Overflow,
    /// The listener bind refused after the retry discipline.
    Listener(io::Error),
    /// The accept thread spawn refused.
    ThreadSpawn(io::Error),
}

impl std::fmt::Display for SystemStackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PrefixNeedsNextAddress => write!(
                f,
                "need one more IPv4 address in first prefix for system stack"
            ),
            Self::PrefixNeedsNextAddressV6 => write!(
                f,
                "need one more IPv6 address in first prefix for system stack"
            ),
            Self::NextAddressOverflow => {
                write!(
                    f,
                    "missing interface address (the next v4 address overflows)"
                )
            }
            Self::NextAddressV6Overflow => {
                write!(
                    f,
                    "missing interface address (the next v6 address overflows)"
                )
            }
            Self::Listener(error) => write!(f, "the listener bind refused: {error}"),
            Self::ThreadSpawn(error) => write!(f, "the accept thread spawn refused: {error}"),
        }
    }
}

/// The construction tunings (the defaults ride the parity constants;
/// the tests inject the fast shapes — D-54).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemStackTuning {
    /// The accept-thread poll budget (milliseconds).
    pub accept_poll_ms: u64,
    /// The listen attempts before the honest refusal.
    pub listen_attempts: u32,
    /// The sleep between listen attempts (milliseconds).
    pub listen_retry_delay_ms: u64,
    /// The per-session write-queue cap (bytes).
    pub write_queue_cap_bytes: usize,
}

impl Default for SystemStackTuning {
    fn default() -> Self {
        Self {
            accept_poll_ms: DEFAULT_ACCEPT_POLL_MS,
            listen_attempts: LISTEN_ATTEMPTS,
            listen_retry_delay_ms: LISTEN_RETRY_DELAY_MS,
            write_queue_cap_bytes: WRITE_QUEUE_CAP_BYTES,
        }
    }
}

/// The cumulative plane diagnostics (every drop rides a counter —
/// AGENTS §2 no silent drops; the composition reports the snapshot
/// at the session end).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemStackStats {
    /// Kernel sessions registered from the accept bridge.
    pub accepted: u64,
    /// Accepted connections whose peer port carries no NAT record
    /// (parity `acceptLoop` "unknown session with port" + drop).
    pub unknown_session_drops: u64,
    /// Frames refused by the FAMILY GATE (12-48D — parity
    /// `processIPv4:375` broadcast/non-global-unicast destination +
    /// `processIPv6:395` non-global-unicast destination; the reference
    /// drops silently — the Aeris discipline counts, AGENTS §2).
    pub gate_drops: u64,
    /// TCP frames whose grammar refused the relay view (12-48D: the
    /// v6 family rides its own relay path — this counter is the
    /// shared grammar failure only).
    pub grammar_drops: u64,
    /// v6 TCP frames reaching a plane WITHOUT the v6 side (parity
    /// `processIPv6TCP`'s silent `tcpNat6 == nil` return,
    /// `stack_system.go:500-502`; the Aeris discipline counts —
    /// AGENTS §2; срез 12-48D).
    pub v6_plane_absent_drops: u64,
    /// Reverse-branch frames whose NAT port carries no record
    /// (parity `session not found` error → drop).
    pub reverse_miss_drops: u64,
    /// Forward-branch allocations refused (the port space exhausted)
    /// — the honest RST rode the wire (parity `resetIPv4TCP`).
    pub nat_exhausted_rst: u64,
    /// RST builds that refused (grammar) — the flow drops without a
    /// reset.
    pub rst_build_drops: u64,
    /// Client payloads drained from the kernel sessions.
    pub payloads_drained: u64,
    /// Responses written toward the kernel sessions (queue-accepted).
    pub responses_written: u64,
    /// Response writes that failed (session gone / socket error).
    pub responses_failed: u64,
    /// Sessions closed over the write-queue cap (the bounded-queue
    /// discipline — documented divergence).
    pub write_cap_closes: u64,
    /// Kernel sessions closed on EOF/read error.
    pub closed_eof: u64,
    /// Kernel sessions reclaimed idle (the sweep horizon).
    pub closed_idle: u64,
    /// NAT records expired on the tick grid.
    pub nat_swept: u64,
    /// ICMP echo replies emitted.
    pub icmp_echo_replies: u64,
    /// ICMP reply drops (ISS/fragment).
    pub icmp_reply_drops: u64,
    /// Bridge connections dropped at the shutdown (accepted but
    /// never registered — the session ends with them).
    pub bridge_drops_at_shutdown: u64,
}

/// One accepted kernel session: the stream plus the bounded write
/// queue (the documented divergence — the session loop never blocks
/// on a full send buffer).
struct AcceptedSession {
    stream: TcpStream,
    /// The queued response bytes (front = next out; the partial
    /// writes drain the prefix).
    pending: Vec<u8>,
    /// The loop-clock stamp of the last activity (the idle horizon).
    last_activity_ns: u64,
}

/// The listener family of an accepted connection (12-48D): the
/// reference accept loops carry their OWN NAT table (`go
/// s.acceptLoop(tcpListener, s.tcpNat4)` / `s.tcpNat6` —
/// `stack_system.go:156`/`:176`); the Aeris bridge is shared between
/// the two threads, so the family tag routes the lookup-back to the
/// allocating table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptFamily {
    /// The v4 listener.
    V4,
    /// The v6 listener.
    V6,
}

/// One connection off the accept thread (the peer port is the NAT
/// key — parity `acceptLoop` `SocksaddrFromNet(conn.RemoteAddr()).
/// Port`; the family tag rides 12-48D).
struct AcceptedConn {
    peer_port: u16,
    family: AcceptFamily,
    stream: TcpStream,
}

/// The v6 side of the plane (12-48D): the listener cluster is ATOMIC
/// with the v6 addressing (parity `inet6NextAddress.IsValid()` gating
/// the whole v6 listener + NAT + accept loop cluster,
/// `stack_system.go:158-177`): all fields or none.
struct V6Side {
    /// The v6 TUN interface address (the listener binds it; the
    /// reverse branch recognises it — parity `inet6Address`).
    tun_address: Ipv6Addr,
    /// The next v6 address in the prefix (the forward-branch source —
    /// parity `inet6NextAddress`).
    next_address: Ipv6Addr,
    /// The v6 listener port (the ephemeral bind result — parity
    /// `tcpPort6`).
    listener_port: u16,
    /// The v6 NAT table (parity `tcpNat6` — the family-generic shape,
    /// an independent instance with its own port cursor).
    nat: TcpNat,
}

/// The derived addressing pair (гейты построения — общая форма
/// [`SystemStack::new`] / [`SystemStack::new_for_test`]).
struct DerivedAddressing {
    tun_address: Ipv4Addr,
    next_address: Ipv4Addr,
    broadcast_addr: Ipv4Addr,
    v6: Option<(Ipv6Addr, Ipv6Addr)>,
}

/// The System-stack plane (срез 12-48C): ONE object bridging the
/// three loop roles — [`FrameDispatch`] (the inbound frames: the
/// header relay + the RST discipline + the ICMP delegation),
/// [`TcpCarry`] (the client payload plane: the accepted kernel
/// sessions) and [`StackPlane`] (the loop clock / tick / sweep /
/// shutdown). The RIPS path rides [`TcpTerminator`](aeris_tun::
/// TcpTerminator) on the same three roles (the 12-48B seam carries
/// both).
pub struct SystemStack {
    /// The TUN interface address (the listener binds it; the reverse
    /// branch recognises it — parity `inet4Address`).
    tun_address: Ipv4Addr,
    /// The next address in the prefix (the forward-branch source —
    /// parity `inet4NextAddress`).
    next_address: Ipv4Addr,
    /// The reference broadcast address of the first v4 prefix (parity
    /// `broadcastAddr` — `NewSystem:79`; the XOR quirk mirrored in
    /// [`aeris_tun::broadcast_addr_v4`]; the family gate reads it).
    broadcast_addr: Ipv4Addr,
    /// The listener port (the ephemeral bind result — parity
    /// `tcpPort`).
    listener_port: u16,
    /// The v4 `tun.loopback-address` entries (the loopback branch —
    /// parity `inet4LoopbackAddress`, the mihomo `Filter(Is4)` cut).
    loopback_v4: Vec<Ipv4Addr>,
    /// The v6 `tun.loopback-address` entries (12-48D — parity
    /// `inet6LoopbackAddress`, the mihomo `Filter(Is6)` cut,
    /// `listener/sing_tun/server.go:407-408`).
    loopback_v6: Vec<Ipv6Addr>,
    /// The NAT table (parity `tcpNat4`).
    nat: TcpNat,
    /// The v6 side (12-48D — parity `inet6Address`/`inet6NextAddress`/
    /// `tcpPort6`/`tcpListener6`/`tcpNat6`; atomic: the v6 cluster
    /// exists only with the v6 addressing).
    v6_side: Option<V6Side>,
    /// The C.7d2 ICMP handler (the echo replies + the PMTUD feed).
    icmp: IcmpHandler,
    /// The handler-API registry: the System plane owns NO engine
    /// sessions (the kernel owns TCP) — the registry stays EMPTY and
    /// a PMTUD report finds nothing (honest no-op, documented
    /// divergence).
    icmp_registry: TcpSessionRegistry,
    /// The loop clock (the module docs' clock discipline).
    clock: Box<dyn TimeSource + Send>,
    /// The accept-bridge receiver.
    accept_rx: Receiver<AcceptedConn>,
    /// The accept-thread stop flag.
    accept_stop: Arc<AtomicBool>,
    /// The accept-thread handles (12-48D: ONE per listener — parity
    /// the two `go s.acceptLoop(...)` spawns; the shutdown joins all).
    accept_joins: Vec<JoinHandle<()>>,
    /// The registered kernel sessions (the carry plane).
    sessions: HashMap<TcpSessionKey, AcceptedSession>,
    /// The closed keys awaiting the sweep eviction (EOF/read error).
    closed: Vec<TcpSessionKey>,
    /// The owed frames (the dispatcher replies: the rewrites + the
    /// RSTs).
    replies: Vec<Vec<u8>>,
    /// The construction tunings.
    tuning: SystemStackTuning,
    /// The diagnostics.
    stats: SystemStackStats,
}

impl SystemStack {
    /// Build the plane over the derived addressing and the injected
    /// sources (parity `NewSystem` + `start`).
    ///
    /// # Errors
    ///
    /// - [`SystemStackError::PrefixNeedsNextAddress`] — the first
    ///   prefix holds no next address (the `HasNextAddress` gate);
    /// - [`SystemStackError::PrefixNeedsNextAddressV6`] — the first
    ///   v6 prefix holds no next address (срез 12-48D);
    /// - [`SystemStackError::NextAddressOverflow`] — the +1 overflows
    ///   the v4 space (defensive);
    /// - [`SystemStackError::NextAddressV6Overflow`] — the +1
    ///   overflows the v6 space (defensive);
    /// - [`SystemStackError::Listener`] — the bind refused after the
    ///   retry discipline;
    /// - [`SystemStackError::ThreadSpawn`] — the accept thread
    ///   refused.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inet4_prefix: Ipv4Cidr,
        inet6_prefix: Option<Ipv6Cidr>,
        loopback_v4: Vec<Ipv4Addr>,
        loopback_v6: Vec<Ipv6Addr>,
        udp_timeout_ms: u64,
        mtu: u32,
        clock: impl TimeSource + Send + 'static,
        tuning: SystemStackTuning,
    ) -> Result<Self, SystemStackError> {
        // The addressing gates (parity `NewSystem:85-95`: BOTH
        // families — общая форма с тестовым швом).
        let addressing = Self::derive_addressing(inet4_prefix, inet6_prefix)?;
        // The prod path binds the plane's OWN addresses (parity
        // `start`: `inet4Address:0` / `inet6Address:0` — the reference
        // binds its own interface addresses); the test seam overrides
        // the bind addresses (D-54 — [`SystemStack::new_for_test`]).
        Self::build(
            addressing.tun_address,
            addressing.next_address,
            addressing.broadcast_addr,
            addressing.tun_address,
            addressing.v6,
            addressing.v6.map(|(tun, _)| tun),
            loopback_v4,
            loopback_v6,
            udp_timeout_ms,
            mtu,
            clock,
            tuning,
        )
    }

    /// Тестовый шов (D-54): построение плоскости над РЕАЛЬНОЙ
    /// адресацией (гейт-материал — плоскость 198.18.0.1/30 и т.п.) с
    /// ПЕРЕОПРЕДЕЛЕНИЕМ bind-адресов листенеров на единственные
    /// герметично биндящиеся (127.0.0.1 / ::1): офлайн-тесты не могут
    /// occupying-бить TUN-адрес. Прод-путь — [`SystemStack::new`]
    /// (бинд на адресах плоскости, как эталон).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new_for_test(
        inet4_prefix: Ipv4Cidr,
        inet6_prefix: Option<Ipv6Cidr>,
        loopback_v4: Vec<Ipv4Addr>,
        loopback_v6: Vec<Ipv6Addr>,
        udp_timeout_ms: u64,
        mtu: u32,
        clock: impl TimeSource + Send + 'static,
        tuning: SystemStackTuning,
    ) -> Result<Self, SystemStackError> {
        // Адресация считается ТОЙ ЖЕ функцией-предком (гейты — те
        // же); дублировать их здесь — дублирующий код (AGENTS §3).
        let addressing = Self::derive_addressing(inet4_prefix, inet6_prefix)?;
        Self::build(
            addressing.tun_address,
            addressing.next_address,
            addressing.broadcast_addr,
            Ipv4Addr::LOCALHOST,
            addressing.v6,
            // Bind-переопределение — ТОЛЬКО вместе с v6-адресацией
            // (иначе build отказывает честно — расхождение формы).
            addressing.v6.is_some().then_some(Ipv6Addr::LOCALHOST),
            loopback_v4,
            loopback_v6,
            udp_timeout_ms,
            mtu,
            clock,
            tuning,
        )
    }

    /// The derived addressing pair (гейты построения — общая форма
    /// [`SystemStack::new`] / [`SystemStack::new_for_test`]).
    fn derive_addressing(
        inet4_prefix: Ipv4Cidr,
        inet6_prefix: Option<Ipv6Cidr>,
    ) -> Result<DerivedAddressing, SystemStackError> {
        if !has_next_address_v4(inet4_prefix) {
            return Err(SystemStackError::PrefixNeedsNextAddress);
        }
        let tun_address = inet4_prefix.addr;
        let next_address = u32::from(tun_address)
            .checked_add(1)
            .map(Ipv4Addr::from)
            .ok_or(SystemStackError::NextAddressOverflow)?;
        let broadcast_addr = broadcast_addr_v4(inet4_prefix);
        let v6 = match inet6_prefix {
            None => None,
            Some(prefix) => {
                if !has_next_address_v6(prefix) {
                    return Err(SystemStackError::PrefixNeedsNextAddressV6);
                }
                let tun = prefix.addr;
                let next = u128::from(tun)
                    .checked_add(1)
                    .map(Ipv6Addr::from)
                    .ok_or(SystemStackError::NextAddressV6Overflow)?;
                Some((tun, next))
            }
        };
        Ok(DerivedAddressing {
            tun_address,
            next_address,
            broadcast_addr,
            v6,
        })
    }

    /// The shared build body (паритет `start`: листенеры + accept-
    /// потоки + таблицы): явные bind-адреса (прод — адреса плоскости,
    /// шов D-54 — 127.0.0.1/::1).
    #[allow(clippy::too_many_arguments)]
    fn build(
        tun_address: Ipv4Addr,
        next_address: Ipv4Addr,
        broadcast_addr: Ipv4Addr,
        bind_v4: Ipv4Addr,
        v6_addressing: Option<(Ipv6Addr, Ipv6Addr)>,
        bind_v6: Option<Ipv6Addr>,
        loopback_v4: Vec<Ipv4Addr>,
        loopback_v6: Vec<Ipv6Addr>,
        udp_timeout_ms: u64,
        mtu: u32,
        clock: impl TimeSource + Send + 'static,
        tuning: SystemStackTuning,
    ) -> Result<Self, SystemStackError> {
        // The v4 listener (parity `start:138-157`: `inet4Address:0`,
        // the 3-attempt/1s retry discipline — the attempt count and
        // the delay injectable for the tests, D-54).
        let listener = bind_with_retry(
            (bind_v4, 0),
            tuning.listen_attempts,
            tuning.listen_retry_delay_ms,
        )?;
        let listener_port = listener
            .local_addr()
            .map_err(SystemStackError::Listener)?
            .port();

        // The v6 side (12-48D — parity `start:158-177`: the SAME
        // retry discipline on `inet6Address:0`, the whole cluster
        // atomic with the v6 addressing).
        let mut v6_listener = None;
        let mut v6_side = None;
        if let Some((tun, next)) = v6_addressing {
            let bind = bind_v6.ok_or_else(|| {
                SystemStackError::Listener(io::Error::other(
                    "the v6 addressing and the v6 bind address diverge",
                ))
            })?;
            let bound = bind_with_retry(
                (bind, 0),
                tuning.listen_attempts,
                tuning.listen_retry_delay_ms,
            )?;
            let port = bound
                .local_addr()
                .map_err(SystemStackError::Listener)?
                .port();
            v6_listener = Some(bound);
            v6_side = Some(V6Side {
                tun_address: tun,
                next_address: next,
                listener_port: port,
                // The NAT horizon (parity `NewNat(s.ctx,
                // s.udpTimeout)` — v6 таблица — НЕЗАВИСИМЫЙ инстанс,
                // паритет tcpNat6).
                nat: TcpNat::new(udp_timeout_ms),
            });
        } else if bind_v6.is_some() {
            return Err(SystemStackError::Listener(io::Error::other(
                "the v6 addressing and the v6 bind address diverge",
            )));
        }

        // The accept threads + the shared bridge (parity `start:156`
        // `go s.acceptLoop(tcpListener, s.tcpNat4)` + `start:176` —
        // ОДИН поток на листенер; общий мост с family-тегом
        // роутит lookup-back в аллоцировавшую таблицу).
        let (sender, accept_rx) = channel::<AcceptedConn>();
        let accept_stop = Arc::new(AtomicBool::new(false));
        let mut accept_joins = Vec::new();
        {
            let thread_stop = Arc::clone(&accept_stop);
            let sender = sender.clone();
            let join = std::thread::Builder::new()
                .name("aeris-system-accept4".to_owned())
                .spawn(move || {
                    accept_loop(
                        listener,
                        sender,
                        thread_stop,
                        tuning.accept_poll_ms,
                        AcceptFamily::V4,
                    );
                })
                .map_err(SystemStackError::ThreadSpawn)?;
            accept_joins.push(join);
        }
        if let Some(listener) = v6_listener {
            let thread_stop = Arc::clone(&accept_stop);
            let join = std::thread::Builder::new()
                .name("aeris-system-accept6".to_owned())
                .spawn(move || {
                    accept_loop(
                        listener,
                        sender,
                        thread_stop,
                        tuning.accept_poll_ms,
                        AcceptFamily::V6,
                    );
                })
                .map_err(SystemStackError::ThreadSpawn)?;
            accept_joins.push(join);
        }

        Ok(Self {
            tun_address,
            next_address,
            broadcast_addr,
            listener_port,
            loopback_v4,
            loopback_v6,
            nat: TcpNat::new(udp_timeout_ms),
            v6_side,
            // The ICMP handler rides the device MTU (the terminator
            // precedent) + one injected identification sequence.
            icmp: IcmpHandler::new(mtu, RandomIss),
            icmp_registry: TcpSessionRegistry::new(
                RandomIss,
                TcpTerminationProfile {
                    mtu,
                    ..Default::default()
                },
            ),
            clock: Box::new(clock),
            accept_rx,
            accept_stop,
            accept_joins,
            sessions: HashMap::new(),
            closed: Vec::new(),
            replies: Vec::new(),
            tuning,
            stats: SystemStackStats::default(),
        })
    }

    /// The TUN interface address the listener binds (diagnostics).
    #[must_use]
    pub fn tun_address(&self) -> Ipv4Addr {
        self.tun_address
    }

    /// The forward-branch source address (the prefix next).
    #[must_use]
    pub fn next_address(&self) -> Ipv4Addr {
        self.next_address
    }

    /// The listener port (the ephemeral bind result).
    #[must_use]
    pub fn listener_port(&self) -> u16 {
        self.listener_port
    }

    /// The v6 listener port (12-48D — паритет `tcpPort6`; `None` =
    /// v6-сторона плоскости отсутствует).
    #[must_use]
    pub fn v6_listener_port(&self) -> Option<u16> {
        self.v6_side.as_ref().map(|side| side.listener_port)
    }

    /// The cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &SystemStackStats {
        &self.stats
    }

    /// The registered kernel session count (diagnostics/tests).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The RST-posture close of one session (parity acceptLoop
    /// post-handler `SetLinger(0)+Close`): the socket drops with the
    /// linger zeroed — the kernel kills the session without a FIN
    /// goodbye. The linger mechanics ride the winsock boundary
    /// (`aeris_winsock::set_tcp_linger_zero` — the std
    /// `set_linger` is UNSTABLE on the pinned toolchain; the house
    /// boundary precedent `apply_tcp_keepalive`).
    fn close_session_rst(&mut self, key: &TcpSessionKey) {
        if let Some(session) = self.sessions.remove(key) {
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawSocket;
                aeris_winsock::set_tcp_linger_zero(session.stream.as_raw_socket() as usize);
            }
            // The drop rides the map removal.
        }
    }

    /// Best-effort flush of one session's write queue (the
    /// non-blocking posture: `WouldBlock` keeps the remainder
    /// queued; a socket error closes the session honestly).
    /// `false` = the session is gone.
    fn flush_session(&mut self, key: TcpSessionKey) -> bool {
        let mut gone = false;
        if let Some(session) = self.sessions.get_mut(&key) {
            while !session.pending.is_empty() {
                match session.stream.write(&session.pending) {
                    Ok(0) => break,
                    Ok(n) => {
                        session.pending.drain(..n);
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        gone = true;
                        break;
                    }
                }
            }
        }
        if gone {
            self.sessions.remove(&key);
            self.closed.push(key);
            self.stats.responses_failed += 1;
            false
        } else {
            true
        }
    }

    /// Flush every session's queue (the drain head — the kernel send
    /// buffer gets the chance to drain before new reads).
    fn flush_all_pending(&mut self) {
        let keys: Vec<TcpSessionKey> = self.sessions.keys().copied().collect();
        for key in keys {
            // The failure path counts + closes inside flush_session.
            let _ = self.flush_session(key);
        }
    }

    /// The bridge registration (parity `acceptLoop` — the NAT
    /// lookup-back by the peer port; unknown port → drop + count
    /// «unknown session with port»; the session key = the NAT
    /// record's quadruple — the RIPS key semantics: the incoming
    /// frame's source → destination). The family tag routes the
    /// lookup to the ALLOCATING table (12-48D — паритет: accept-
    /// потоки несут собственные `tcpNat4`/`tcpNat6`).
    fn register_accepted(&mut self, conn: AcceptedConn, now_ns: u64) {
        let now_ms = now_ns / 1_000_000;
        let session = match conn.family {
            AcceptFamily::V4 => self.nat.lookup_back(conn.peer_port, now_ms),
            AcceptFamily::V6 => self
                .v6_side
                .as_mut()
                .and_then(|side| side.nat.lookup_back(conn.peer_port, now_ms)),
        };
        match session {
            Some(session) => {
                let key = TcpSessionKey {
                    src: tcp_addr_of(session.source.0),
                    src_port: session.source.1,
                    dst: tcp_addr_of(session.destination.0),
                    dst_port: session.destination.1,
                };
                self.sessions.insert(
                    key,
                    AcceptedSession {
                        stream: conn.stream,
                        pending: Vec::new(),
                        last_activity_ns: now_ns,
                    },
                );
                self.stats.accepted += 1;
            }
            None => {
                self.stats.unknown_session_drops += 1;
            }
        }
    }

    /// Тестовый шов (D-54): прямая регистрация принятого соединения
    /// с ЯВНЫМ peer-портом и СЕМЕЙСТВОМ листенера — офлайн-тесты не
    /// могут привязать клиентский сокет к NAT-порту стабильно
    /// (эфемерный диапазон выбирает ОС); прод-путь едет через
    /// реальный accept-поток. Форма сокета — та же, что у моста
    /// (non-blocking + nodelay).
    #[cfg(test)]
    fn register_accepted_for_test(
        &mut self,
        stream: TcpStream,
        peer_port: u16,
        family: AcceptFamily,
        now_ns: u64,
    ) {
        assert!(
            stream.set_nonblocking(true).is_ok() && stream.set_nodelay(true).is_ok(),
            "the loopback socket shape"
        );
        self.register_accepted(
            AcceptedConn {
                peer_port,
                family,
                stream,
            },
            now_ns,
        );
    }
}

/// The listener bind with the retry discipline (parity `start`:
/// `inet4Address:0` / `inet6Address:0`, 3 attempts / 1s — the attempt
/// count and the delay injectable for the tests, D-54).
fn bind_with_retry<A: ToSocketAddrs>(
    address: A,
    attempts: u32,
    retry_delay_ms: u64,
) -> Result<TcpListener, SystemStackError> {
    let attempts = attempts.max(1);
    let mut listener = None;
    let mut last_error = None;
    for attempt in 0..attempts {
        match TcpListener::bind(&address) {
            Ok(bound) => {
                listener = Some(bound);
                break;
            }
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < attempts {
                    std::thread::sleep(Duration::from_millis(retry_delay_ms));
                }
            }
        }
    }
    listener.ok_or_else(|| {
        SystemStackError::Listener(
            last_error.unwrap_or_else(|| io::Error::other("the listen attempts exhausted")),
        )
    })
}

/// The accept thread body (the documented non-blocking posture):
/// poll budget sleeps between accepts; the stop flag joins
/// deterministically; the sender drop ends the bridge. The family tag
/// rides the connection (12-48D — паритет: каждый accept-поток
/// принадлежит СВОЕМУ листенеру/таблице).
fn accept_loop(
    listener: TcpListener,
    sender: Sender<AcceptedConn>,
    stop: Arc<AtomicBool>,
    poll_ms: u64,
    family: AcceptFamily,
) {
    // A non-blocking listener the stop flag can interrupt (the
    // blocking accept on Windows does not wake on listener drop —
    // the documented divergence).
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                let peer_port = peer.port();
                // The session thread owns the stream after the
                // bridge: the non-blocking posture + the reference's
                // nodelay default (Go `net.TCPConn` sets TCP_NODELAY).
                let ready =
                    stream.set_nonblocking(true).is_ok() && stream.set_nodelay(true).is_ok();
                if !ready {
                    // The connection drops honestly (the kernel RSTs
                    // on drop).
                    continue;
                }
                if sender
                    .send(AcceptedConn {
                        peer_port,
                        family,
                        stream,
                    })
                    .is_err()
                {
                    // The session thread went away.
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if poll_ms > 0 {
                    std::thread::sleep(Duration::from_millis(poll_ms));
                }
            }
            Err(_) => break,
        }
    }
    // The drop closes the listener + the sender end.
}

/// NAT-сессийный адрес → компонент ключа направленного потока
/// (12-48D — family-generic [`NatSession`] над `IpAddr`, паритет
/// `netip.AddrPort`).
fn tcp_addr_of(address: IpAddr) -> TcpAddr {
    match address {
        IpAddr::V4(v4) => TcpAddr::V4(v4.octets()),
        IpAddr::V6(v6) => TcpAddr::V6(v6.octets()),
    }
}

impl FrameDispatch for SystemStack {
    fn on_tcp(&mut self, frame: &[u8]) {
        // The NAT sweep rides the tick grid (StackPlane::plane_tick —
        // the documented divergence), NOT per frame.
        let Some(view) = view_tcp_frame(frame) else {
            // The trusted-local posture (the terminator precedent):
            // the grammar failure drops — counted (AGENTS §2).
            self.stats.grammar_drops += 1;
            return;
        };
        // The FAMILY GATE (12-48D — parity `processIPv4:373-377` /
        // `processIPv6:394-397`: the gate rides the dispatch entry,
        // BEFORE the protocol switch; в4: `dst == broadcastAddr ||
        // !dst.IsGlobalUnicast()`, в6: только `!IsGlobalUnicast` —
        // в v6 широковещания нет). Внутренние перепроверки назначения
        // `processIPv4TCP:420`/`processIPv6TCP:505` ПОГЛОЩЕНЫ этим
        // гейтом (тот же адрес — мёртвую ветку не дублируем,
        // AGENTS §3). Эталон дропит тихо — дисциплина Aeris считает
        // (AGENTS §2).
        let gated = match view.destination {
            IpAddr::V4(destination) => {
                destination != self.broadcast_addr && is_global_unicast(view.destination)
            }
            IpAddr::V6(_) => is_global_unicast(view.destination),
        };
        if !gated {
            self.stats.gate_drops += 1;
            return;
        }
        let now_ms = self.clock.now_ns() / 1_000_000;
        match view.destination {
            IpAddr::V4(_) => self.on_tcp_v4(frame, view, now_ms),
            IpAddr::V6(_) => self.on_tcp_v6(frame, view, now_ms),
        }
    }

    fn on_icmp(&mut self, frame: &[u8]) {
        // The FAMILY GATE перед делегированием (12-48D — паритет:
        // гейт живёт на входе диспатча, ДО протокольного switch
        // `stack_system.go:373-397`); парс назначения не удался →
        // grammar-дроп (честный счёт — AGENTS §2).
        let Some(destination) = frame_destination(frame) else {
            self.stats.grammar_drops += 1;
            return;
        };
        let gated = match destination {
            IpAddr::V4(destination) => {
                destination != self.broadcast_addr && is_global_unicast(destination.into())
            }
            IpAddr::V6(destination) => is_global_unicast(destination.into()),
        };
        if !gated {
            self.stats.gate_drops += 1;
            return;
        }
        // The C.7d2 delegation (the terminator precedent): the echo
        // replies + the PMTUD feed into the EMPTY registry (the
        // documented no-op divergence).
        let now_ns = self.clock.now_ns();
        match self
            .icmp
            .handle(frame, &mut self.icmp_registry, &mut self.replies, now_ns)
        {
            IcmpOutcome::EchoReply => self.stats.icmp_echo_replies += 1,
            IcmpOutcome::ReplyDroppedIss | IcmpOutcome::ReplyDroppedFragment => {
                self.stats.icmp_reply_drops += 1;
            }
            _ => {}
        }
    }

    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        out.append(&mut self.replies);
    }
}

impl SystemStack {
    /// The v4 relay branches (parity `processIPv4TCP:414-452`):
    /// reverse / loopback / forward.
    fn on_tcp_v4(&mut self, frame: &[u8], view: TcpFrameView, now_ms: u64) {
        // The addresses the branches read (the view validated the
        // family — the v4 dispatch arm holds).
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (view.source, view.destination) else {
            // недостижимо: диспатч-арм v4 (защитная форма —
            // честный grammar-дроп вместо паники).
            self.stats.grammar_drops += 1;
            return;
        };
        if source == self.tun_address && view.source_port == self.listener_port {
            // The REVERSE branch (parity `stack_system.go:422-429`):
            // the kernel packet toward the listener session — restore
            // the original addressing from the NAT record.
            match self.nat.lookup_back(view.destination_port, now_ms) {
                Some(session) => {
                    // v4-таблица аллоцирует ТОЛЬКО из v4-диспатч-
                    // арма — записи семейно-гарантированы; защитная
                    // форма вместо паники (честный дроп).
                    let (IpAddr::V4(restored_source), IpAddr::V4(restored_destination)) =
                        (session.source.0, session.destination.0)
                    else {
                        self.stats.grammar_drops += 1;
                        return;
                    };
                    let mut rewritten = frame.to_vec();
                    if rewrite_tcp(
                        &mut rewritten,
                        restored_destination,
                        session.destination.1,
                        restored_source,
                        session.source.1,
                    )
                    .is_ok()
                    {
                        self.replies.push(rewritten);
                    } else {
                        // Defensive: the view validated the grammar.
                        self.stats.grammar_drops += 1;
                    }
                }
                None => {
                    // Parity `session not found` error → drop.
                    self.stats.reverse_miss_drops += 1;
                }
            }
            return;
        }
        // The LOOPBACK branch (parity `stack_system.go:431-440`):
        // the destination matched a `tun.loopback-address` entry —
        // ADDRESSES only (the ports untouched).
        if let Some(loopback) = self
            .loopback_v4
            .iter()
            .find(|candidate| **candidate == destination)
            .copied()
        {
            let mut rewritten = frame.to_vec();
            if rewrite_tcp_addresses_only(&mut rewritten, loopback, source).is_ok() {
                self.replies.push(rewritten);
            } else {
                self.stats.grammar_drops += 1;
            }
            return;
        }
        // The FORWARD branch (parity `stack_system.go:441-449`):
        // NAT lookup/allocate + the rewrite toward the listener.
        match self.nat.lookup(
            (source.into(), view.source_port),
            (destination.into(), view.destination_port),
            now_ms,
        ) {
            Ok(nat_port) => {
                let mut rewritten = frame.to_vec();
                if rewrite_tcp(
                    &mut rewritten,
                    self.next_address,
                    nat_port,
                    self.tun_address,
                    self.listener_port,
                )
                .is_ok()
                {
                    self.replies.push(rewritten);
                } else {
                    self.stats.grammar_drops += 1;
                }
            }
            Err(NatError::Exhausted) => {
                // Parity `resetIPv4TCP` on the Lookup error: the
                // honest RST rides the wire.
                self.stats.nat_exhausted_rst += 1;
                match build_tcp_rst(frame) {
                    Some(rst) => self.replies.push(rst),
                    None => self.stats.rst_build_drops += 1,
                }
            }
        }
    }

    /// The v6 relay branches (12-48D — parity `processIPv6TCP:499-537`):
    /// те же три ветви над v6-адресацией; листенер/NAT-кластер
    /// АТОМАРЕН с v6-адресацией — отсутствие плоскости честный
    /// счётчик (эталон тих: `tcpNat6 == nil` → return,
    /// `stack_system.go:500-502`).
    fn on_tcp_v6(&mut self, frame: &[u8], view: TcpFrameView, now_ms: u64) {
        let (IpAddr::V6(source), IpAddr::V6(destination)) = (view.source, view.destination) else {
            // недостижимо: диспатч-арм v6 (защитная форма).
            self.stats.grammar_drops += 1;
            return;
        };
        let Some(side) = self.v6_side.as_ref() else {
            self.stats.v6_plane_absent_drops += 1;
            return;
        };
        // Адресация листенера — копия (борроу таблицы завершается до
        // мутационных вызовов ниже).
        let (tun_address, next_address, listener_port) =
            (side.tun_address, side.next_address, side.listener_port);
        if source == tun_address && view.source_port == listener_port {
            // The REVERSE branch (v6-паритет `stack_system.go:505-515`).
            let session = self
                .v6_side
                .as_mut()
                .and_then(|side| side.nat.lookup_back(view.destination_port, now_ms));
            match session {
                Some(session) => {
                    // v6-таблица аллоцирует ТОЛЬКО из v6-диспатч-
                    // арма — записи семейно-гарантированы; защитная
                    // форма вместо паники (честный дроп).
                    let (IpAddr::V6(restored_source), IpAddr::V6(restored_destination)) =
                        (session.source.0, session.destination.0)
                    else {
                        self.stats.grammar_drops += 1;
                        return;
                    };
                    let mut rewritten = frame.to_vec();
                    if rewrite_tcp_v6(
                        &mut rewritten,
                        restored_destination,
                        session.destination.1,
                        restored_source,
                        session.source.1,
                    )
                    .is_ok()
                    {
                        self.replies.push(rewritten);
                    } else {
                        // Defensive: the view validated the grammar.
                        self.stats.grammar_drops += 1;
                    }
                }
                None => {
                    self.stats.reverse_miss_drops += 1;
                }
            }
            return;
        }
        // The LOOPBACK branch (v6 — mihomo `Filter(Is6)` срез
        // `tun.loopback-address`, `server.go:407-408`).
        if let Some(loopback) = self
            .loopback_v6
            .iter()
            .find(|candidate| **candidate == destination)
            .copied()
        {
            let mut rewritten = frame.to_vec();
            if rewrite_tcp_addresses_only_v6(&mut rewritten, loopback, source).is_ok() {
                self.replies.push(rewritten);
            } else {
                self.stats.grammar_drops += 1;
            }
            return;
        }
        // The FORWARD branch (v6 — паритет `stack_system.go:526-536`).
        let lookup = self.v6_side.as_mut().map(|side| {
            side.nat.lookup(
                (source.into(), view.source_port),
                (destination.into(), view.destination_port),
                now_ms,
            )
        });
        match lookup {
            Some(Ok(nat_port)) => {
                let mut rewritten = frame.to_vec();
                if rewrite_tcp_v6(
                    &mut rewritten,
                    next_address,
                    nat_port,
                    tun_address,
                    listener_port,
                )
                .is_ok()
                {
                    self.replies.push(rewritten);
                } else {
                    self.stats.grammar_drops += 1;
                }
            }
            Some(Err(NatError::Exhausted)) => {
                // Parity `resetIPv6TCP` on the Lookup error.
                self.stats.nat_exhausted_rst += 1;
                match build_tcp_rst_v6(frame) {
                    Some(rst) => self.replies.push(rst),
                    None => self.stats.rst_build_drops += 1,
                }
            }
            // v6_side проверен выше — недостижимо (защитная форма).
            None => self.stats.v6_plane_absent_drops += 1,
        }
    }
}

impl TcpCarry for SystemStack {
    fn carry_drain_payloads(&mut self, now_ns: u64, out: &mut Vec<(TcpSessionKey, Vec<u8>)>) {
        // 1. The queued responses flush first (the kernel send
        //    buffer gets the chance to drain).
        self.flush_all_pending();
        // 2. The accept bridge (parity `acceptLoop`: LookupBack by
        //    the peer port; unknown → drop + count).
        while let Ok(conn) = self.accept_rx.try_recv() {
            self.register_accepted(conn, now_ns);
        }
        // 3. The non-blocking reads (ONE budget per session per
        //    drain — the bounded discipline; WouldBlock = nothing
        //    pending, C.7d4b decision 3 semantics).
        let mut read_buf = vec![0u8; READ_BUF];
        let keys: Vec<TcpSessionKey> = self.sessions.keys().copied().collect();
        for key in keys {
            let Some(session) = self.sessions.get_mut(&key) else {
                continue;
            };
            match session.stream.read(&mut read_buf) {
                Ok(0) => {
                    // EOF: the kernel session closed (the handler
                    // goroutine would simply finish — parity).
                    self.sessions.remove(&key);
                    self.closed.push(key);
                    self.stats.closed_eof += 1;
                }
                Ok(n) => {
                    session.last_activity_ns = now_ns;
                    out.push((key, read_buf[..n].to_vec()));
                    self.stats.payloads_drained += 1;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    // A socket error closes the session honestly
                    // (the EOF discipline carries the counter).
                    self.sessions.remove(&key);
                    self.closed.push(key);
                    self.stats.closed_eof += 1;
                }
            }
        }
    }

    fn carry_flush_replies(&mut self, _replies: &mut Vec<Vec<u8>>) {
        // The carry owns NO frame obligations (the kernel owns the
        // segment generation — the dispatcher replies ride
        // `FrameDispatch::drain_replies`).
    }

    fn carry_write_to_session(
        &mut self,
        key: &TcpSessionKey,
        buf: &[u8],
        now_ns: u64,
        _replies: &mut Vec<Vec<u8>>,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(key) else {
            // The session is gone — the honest drop (the call sites
            // attribute the counters).
            self.stats.responses_failed += 1;
            return false;
        };
        session.last_activity_ns = now_ns;
        // The bounded queue (documented divergence): the bytes join
        // the queue, then a best-effort flush rides the non-blocking
        // posture.
        session.pending.extend_from_slice(buf);
        if session.pending.len() > self.tuning.write_queue_cap_bytes {
            self.close_session_rst(key);
            self.stats.write_cap_closes += 1;
            return false;
        }
        if self.flush_session(*key) {
            self.stats.responses_written += 1;
            true
        } else {
            false
        }
    }

    fn carry_close_session(
        &mut self,
        key: &TcpSessionKey,
        _now_ns: u64,
        _replies: &mut Vec<Vec<u8>>,
    ) {
        // The RST posture (parity acceptLoop post-handler
        // `SetLinger(0)+Close`).
        self.close_session_rst(key);
    }
}

impl StackPlane for SystemStack {
    fn plane_clock(&mut self) -> &mut (dyn TimeSource + Send) {
        &mut *self.clock
    }

    fn plane_tick(&mut self, now_ns: u64) {
        // The NAT sweep on the tick grid (the documented divergence
        // — the reference goroutine ticker; expiry semantics parity
        // `checkTimeout`). ОБЕ таблицы (12-48D — паритет: у эталона
        // свой тикер-цикл на `tcpNat4`/`tcpNat6`).
        let now_ms = now_ns / 1_000_000;
        self.stats.nat_swept += self.nat.sweep(now_ms) as u64;
        if let Some(side) = self.v6_side.as_mut() {
            self.stats.nat_swept += side.nat.sweep(now_ms) as u64;
        }
    }

    fn plane_sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<TcpSessionKey> {
        // The EOF/read-error closures ride first (the drain side
        // parked them).
        let mut swept = std::mem::take(&mut self.closed);
        // The idle horizon (the RIPS idle-sweep parity): a stale
        // kernel session closes with the RST posture.
        let idle: Vec<TcpSessionKey> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                now_ns.saturating_sub(session.last_activity_ns) > idle_horizon_ns
            })
            .map(|(key, _)| *key)
            .collect();
        for key in &idle {
            self.close_session_rst(key);
            self.stats.closed_idle += 1;
        }
        swept.extend(idle);
        swept
    }

    fn plane_shutdown(&mut self) -> Vec<TcpSessionKey> {
        // 1. The accept threads stop (flag + join ALL — 12-48D: один
        //    поток на листенер; документированная non-blocking
        //    форма делает джойн детерминированным).
        self.accept_stop.store(true, Ordering::Release);
        for join in self.accept_joins.drain(..) {
            let _ = join.join();
        }
        // 2. The bridge remainder drops (accepted but never
        //    registered — counted).
        let mut bridge_drops = 0u64;
        while let Ok(conn) = self.accept_rx.try_recv() {
            drop(conn.stream);
            bridge_drops += 1;
        }
        self.stats.bridge_drops_at_shutdown += bridge_drops;
        // 3. Every remaining session closes (the RST posture —
        //    parity the reference post-handler SetLinger(0)+Close);
        //    the keys ride the cache eviction.
        let keys: Vec<TcpSessionKey> = self.sessions.keys().copied().collect();
        for key in &keys {
            self.close_session_rst(key);
        }
        keys
    }

    fn plane_idle_swept(&self) -> u64 {
        self.stats.closed_eof + self.stats.closed_idle
    }
}

impl std::fmt::Debug for SystemStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The streams/threads/clock are opaque handles (the
        // TcpTerminator precedent).
        f.debug_struct("SystemStack")
            .field("tun_address", &self.tun_address)
            .field("next_address", &self.next_address)
            .field("broadcast_addr", &self.broadcast_addr)
            .field("listener_port", &self.listener_port)
            .field(
                "v6_tun_address",
                &self.v6_side.as_ref().map(|side| side.tun_address),
            )
            .field(
                "v6_listener_port",
                &self.v6_side.as_ref().map(|side| side.listener_port),
            )
            .field("nat_len", &self.nat.len())
            .field(
                "nat6_len",
                &self.v6_side.as_ref().map(|side| side.nat.len()),
            )
            .field("sessions", &self.sessions.len())
            .field("stats", &self.stats)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_tun::NAT_FIRST_PORT;
    use std::cell::Cell;

    // ----- фикс-часы (D-54: детерминированные sweep/idle) -----

    struct FixedClock(Cell<u64>);

    impl TimeSource for FixedClock {
        fn now_ns(&mut self) -> u64 {
            self.0.get()
        }
    }

    fn tuning() -> SystemStackTuning {
        SystemStackTuning {
            accept_poll_ms: 1,
            listen_attempts: 1,
            listen_retry_delay_ms: 1,
            write_queue_cap_bytes: 64 * 1024,
        }
    }

    /// Плоскость над РЕАЛЬНОЙ гейт-совместимой адресацией:
    /// 198.18.0.1/30 (v4: следующий 198.18.0.2 — весь диапазон
    /// проходит семейный гейт как global unicast; 127/8 и ::1 —
    /// НЕТ) + v6 fd00::1/126; bind-адреса листенеров переопределены
    /// швом D-54 на единственные герметично биндящиеся (127.0.0.1 /
    /// ::1).
    fn plane(clock: FixedClock, tuning: SystemStackTuning) -> SystemStack {
        plane_with(Some("fd00::1"), Vec::new(), Vec::new(), clock, tuning)
    }

    /// Плоскость шва с ЯВНЫМИ префиксами/лупбэками (тест-грамматика).
    fn plane_with(
        inet6_prefix: Option<&str>,
        loopback_v4: Vec<Ipv4Addr>,
        loopback_v6: Vec<Ipv6Addr>,
        clock: FixedClock,
        tuning: SystemStackTuning,
    ) -> SystemStack {
        SystemStack::new_for_test(
            Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            inet6_prefix.map(|prefix| Ipv6Cidr {
                addr: prefix.parse().expect("v6 fixture"),
                bits: 126,
            }),
            loopback_v4,
            loopback_v6,
            DEFAULT_NAT_TIMEOUT_MS,
            1500,
            clock,
            tuning,
        )
        .expect("the plane builds over the test seam")
    }

    /// Адресация тест-плоскости (константы гейт-материала).
    fn tun_v4() -> Ipv4Addr {
        Ipv4Addr::new(198, 18, 0, 1)
    }

    fn next_v4() -> Ipv4Addr {
        Ipv4Addr::new(198, 18, 0, 2)
    }

    fn broadcast_v4() -> Ipv4Addr {
        // 198.18.0.0 ^ 255.255.255.252 (XOR-кверк эталона).
        Ipv4Addr::new(57, 237, 255, 252)
    }

    fn tun_v6() -> Ipv6Addr {
        v6("fd00::1")
    }

    fn next_v6() -> Ipv6Addr {
        v6("fd00::2")
    }

    fn v6(value: &str) -> Ipv6Addr {
        value.parse().expect("v6 fixture")
    }

    // ----- тест-грамматика фреймов -----

    /// Свёрнутая арифметика дополнения (без инверсии — проверка:
    /// валидный фрейм даёт 0xffff).
    fn sum16(bytes: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        let mut index = 0;
        while index + 1 < bytes.len() {
            acc += u16::from_be_bytes([bytes[index], bytes[index + 1]]) as u32;
            index += 2;
        }
        if index < bytes.len() {
            acc += (bytes[index] as u32) << 8;
        }
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }

    /// IPv4/TCP фрейм (тест-билдер — форма aeris-tun тестов:
    /// IPv4-заголовок 20 + TCP-заголовок 20 + payload; обе чексуммы
    /// вычислены).
    // Тест-билдер: параметры = адресация + сегмент (прецедент
    // aeris-tun тест-грамматик — меньше 7 аргументов без потери
    // читаемости не выходит).
    #[allow(clippy::too_many_arguments)]
    fn frame(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 40 + payload.len();
        let mut frame = vec![0u8; total_len];
        // IPv4-заголовок.
        frame[0] = 0x45; // v4 / IHL 5
        frame[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        frame[8] = 64; // TTL
        frame[9] = 6; // TCP
        frame[12..16].copy_from_slice(&src.octets());
        frame[16..20].copy_from_slice(&dst.octets());
        // TCP-заголовок (абсолютная база 20).
        frame[20..22].copy_from_slice(&sport.to_be_bytes());
        frame[22..24].copy_from_slice(&dport.to_be_bytes());
        frame[24..28].copy_from_slice(&seq.to_be_bytes());
        frame[28..32].copy_from_slice(&ack.to_be_bytes());
        frame[32] = 5 << 4; // data offset 5
        frame[33] = flags;
        frame[34..36].copy_from_slice(&8192u16.to_be_bytes()); // window
        frame[40..].copy_from_slice(payload);
        // IPv4-чексумма.
        let ip_sum = !sum16(&frame[..20]);
        frame[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        // TCP-чексумма: псевдозаголовок + сегмент (поле = 0).
        let mut pseudo = Vec::with_capacity(total_len + 12);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6); // протокол
        pseudo.extend_from_slice(&(total_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&frame[20..]);
        let tcp_sum = !sum16(&pseudo);
        frame[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        frame
    }

    /// Проверка ОБЕИХ чексумм после рерайта (инкрементальная
    /// дисциплина: заголовок + сегмент с псевдозаголовком; stored-
    /// поле ВКЛЮЧЕНО — свёртка должна дать 0xffff).
    fn verify_checksums(frame: &[u8]) -> bool {
        if sum16(&frame[..20]) != 0xffff {
            return false;
        }
        let src = Ipv4Addr::new(frame[12], frame[13], frame[14], frame[15]);
        let dst = Ipv4Addr::new(frame[16], frame[17], frame[18], frame[19]);
        let total_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        let mut pseudo = Vec::with_capacity(total_len + 12);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(total_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&frame[20..total_len.min(frame.len())]);
        sum16(&pseudo) == 0xffff
    }

    fn drain(plane: &mut SystemStack) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        FrameDispatch::drain_replies(plane, &mut replies);
        replies
    }

    /// IPv6/TCP фрейм (тест-билдер — зеркало v4-формы: фикс-
    /// заголовок 40 + TCP 20 + payload; TCP-чексумма по v6-
    /// псевдозаголовку; IP-чексуммы у v6 НЕТ).
    #[allow(clippy::too_many_arguments)]
    fn frame_v6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = 20 + payload.len();
        let mut frame = vec![0u8; 40 + payload_len];
        frame[0] = 0x60; // версия 6 / TC / flow = 0
        frame[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        frame[6] = 6; // следующий заголовок TCP
        frame[7] = 64; // hop limit
        frame[8..24].copy_from_slice(&src.octets());
        frame[24..40].copy_from_slice(&dst.octets());
        // TCP-заголовок (абсолютная база 40).
        frame[40..42].copy_from_slice(&sport.to_be_bytes());
        frame[42..44].copy_from_slice(&dport.to_be_bytes());
        frame[44..48].copy_from_slice(&seq.to_be_bytes());
        frame[48..52].copy_from_slice(&ack.to_be_bytes());
        frame[52] = 5 << 4; // data offset 5
        frame[53] = flags;
        frame[54..56].copy_from_slice(&8192u16.to_be_bytes()); // window
        frame[60..].copy_from_slice(payload);
        // TCP-чексумма: псевдозаголовок RFC 2460 (16+16+4 длины+3
        // нуля+1 протокол = 40 байт — ЧЁТНОЕ слово-выравнивание) +
        // сегмент.
        let mut pseudo = Vec::with_capacity(payload_len + 40);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(payload_len as u32).to_be_bytes());
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(6); // следующий заголовок TCP
        pseudo.extend_from_slice(&frame[40..]);
        let tcp_sum = !sum16(&pseudo);
        frame[56..58].copy_from_slice(&tcp_sum.to_be_bytes());
        frame
    }

    /// Проверка TCP-чексуммы v6-фрейма (stored-поле ВКЛЮЧЕНО; IP-
    /// чексуммы у v6 нет — проверять нечего).
    fn verify_checksums_v6(frame: &[u8]) -> bool {
        let payload_len = (frame.len() - 40) as u32;
        let mut pseudo = Vec::with_capacity(frame.len() + 40);
        pseudo.extend_from_slice(&frame[8..24]);
        pseudo.extend_from_slice(&frame[24..40]);
        pseudo.extend_from_slice(&payload_len.to_be_bytes());
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&frame[40..]);
        sum16(&pseudo) == 0xffff
    }

    // ----- гейты построения -----

    #[test]
    fn prefix_gate_refuses_a_single_address() {
        // Паритет `NewSystem` «need one more IPv4 address».
        let error = SystemStack::new(
            Ipv4Cidr {
                addr: Ipv4Addr::new(1, 2, 3, 4),
                bits: 32,
            },
            None,
            Vec::new(),
            Vec::new(),
            DEFAULT_NAT_TIMEOUT_MS,
            1500,
            FixedClock(Cell::new(0)),
            tuning(),
        )
        .expect_err("/32 не держит следующий адрес");
        assert!(matches!(error, SystemStackError::PrefixNeedsNextAddress));
        // Display — паритетное сообщение эталона.
        assert!(error.to_string().contains("need one more IPv4 address"));
    }

    #[test]
    fn v6_prefix_gate_refuses_a_single_address() {
        // Паритет `NewSystem` «need one more IPv6 address»
        // (`stack_system.go:92-95`; срез 12-48D).
        let error = SystemStack::new(
            Ipv4Cidr {
                addr: Ipv4Addr::new(198, 18, 0, 1),
                bits: 30,
            },
            Some(Ipv6Cidr {
                addr: v6("fd00::1"),
                bits: 128,
            }),
            Vec::new(),
            Vec::new(),
            DEFAULT_NAT_TIMEOUT_MS,
            1500,
            FixedClock(Cell::new(0)),
            tuning(),
        )
        .expect_err("/128 не держит следующий адрес");
        assert!(matches!(error, SystemStackError::PrefixNeedsNextAddressV6));
        assert!(error.to_string().contains("need one more IPv6 address"));
    }

    // ----- ветви диспатча -----

    #[test]
    fn forward_branch_rewrites_toward_the_listener() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        let original = frame(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(93, 184, 216, 34),
            50000,
            443,
            0x02,
            1000,
            0,
            b"",
        );
        FrameDispatch::on_tcp(&mut plane, &original);
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1, "одна рерайнутая копия");
        let view = view_tcp_frame(&replies[0]).expect("грамматика цела");
        // Source → (next_address, NAT-порт); destination →
        // (tun_address, listener_port) — паритет forward-ветви.
        assert_eq!(view.source, IpAddr::V4(next_v4()));
        assert_eq!(view.destination, IpAddr::V4(tun_v4()));
        assert_eq!(view.destination_port, plane.listener_port());
        assert!(
            view.source_port >= NAT_FIRST_PORT,
            "NAT-порт аллоцирован: {}",
            view.source_port
        );
        // Seq/ack/флаги НЕ тронуты (релей адресации — байты
        // 24..34 оригинала).
        assert_eq!(replies[0][24..34], original[24..34]);
        assert!(verify_checksums(&replies[0]), "чексуммы целы");
    }

    #[test]
    fn reverse_branch_restores_the_original_addressing() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Forward: NAT-запись + известный NAT-порт.
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;

        // Kernel-ответ листенер-сессии: (tun, listener_port) →
        // (next, NAT-порт) — reverse-ветка эталона.
        let listener_port = plane.listener_port();
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                tun_v4(),
                next_v4(),
                listener_port,
                nat_port,
                0x10,
                2000,
                1001,
                b"x",
            ),
        );
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1);
        let restored = view_tcp_frame(&replies[0]).expect("грамматика");
        // ORIGINAL addressing восстановлен из NAT-записи.
        assert_eq!(restored.source, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(restored.source_port, 443);
        assert_eq!(
            restored.destination,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))
        );
        assert_eq!(restored.destination_port, 50000);
        assert!(verify_checksums(&replies[0]));
    }

    #[test]
    fn reverse_miss_counts_the_honest_drop() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Reverse-кадр с NAT-портом без записи — паритет «session
        // not found» → дроп + счётчик.
        let listener_port = plane.listener_port();
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(tun_v4(), next_v4(), listener_port, 61000, 0x10, 1, 1, b""),
        );
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().reverse_miss_drops, 1);
    }

    #[test]
    fn loopback_branch_rewrites_addresses_only() {
        // Лупбэк-запись — гейт-совместимый адрес (эталонный гейт
        // стоит ДО ветвей: 127/8-запись дропнулась бы на гейте).
        let mut plane = plane_with(
            None,
            vec![Ipv4Addr::new(198, 18, 0, 5)],
            Vec::new(),
            FixedClock(Cell::new(0)),
            tuning(),
        );
        let original = frame(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(198, 18, 0, 5),
            50000,
            443,
            0x10,
            1000,
            2000,
            b"probe",
        );
        FrameDispatch::on_tcp(&mut plane, &original);
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1);
        let view = view_tcp_frame(&replies[0]).expect("грамматика");
        // Адреса: src → loopback, dst → оригинальный source;
        // ПОРТЫ НЕ ТРОНУТЫ (паритет port-flags-false пути).
        assert_eq!(view.source, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)));
        assert_eq!(view.destination, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)));
        assert_eq!(view.source_port, 50000);
        assert_eq!(view.destination_port, 443);
        assert!(verify_checksums(&replies[0]));
    }

    #[test]
    fn bad_grammar_counts_the_drop() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Короткий кадр + v6-кадр с враньём в grammar-дропы ( BOTH
        // семьи: грамматика отказывает ДО ветвей).
        FrameDispatch::on_tcp(&mut plane, &[1, 2, 3]);
        FrameDispatch::on_tcp(&mut plane, &[0x60; 60]);
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().grammar_drops, 2);
    }

    // ----- accept-мост -----

    #[test]
    fn accept_thread_drops_the_unknown_peer_port() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        let listener_port = plane.listener_port();
        let _client = TcpStream::connect(("127.0.0.1", listener_port)).expect("клиент коннектится");
        // Реальный accept-поток доставляет соединение в мост;
        // пил-порт эфемерный (NAT-записи нет) — честный дроп.
        let mut payloads = Vec::new();
        for _ in 0..200 {
            TcpCarry::carry_drain_payloads(&mut plane, 0, &mut payloads);
            if plane.stats().unknown_session_drops == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            plane.stats().unknown_session_drops,
            1,
            "неизвестный пил-порт → дроп (паритет acceptLoop)"
        );
        assert_eq!(plane.stats().accepted, 0);
        assert!(payloads.is_empty());
    }

    /// Пара «клиент ↔ тест-листенер» для регистрации через шов
    /// (прод-листенер плоскости занят accept-потоком).
    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (client, server)
    }

    #[test]
    fn carry_plane_moves_the_byte_stream_both_ways() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Forward-кадр создаёт NAT-запись; NAT-порт виден из
        // рерайнутого кадра.
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;

        // Регистрация принятой сессии с ЯВНЫМ NAT-портом (шов).
        let (mut client, server) = loopback_pair();
        let now = 1_000_000_000u64;
        plane.register_accepted_for_test(server, nat_port, AcceptFamily::V4, now);
        assert_eq!(plane.stats().accepted, 1);
        assert_eq!(plane.session_count(), 1);
        let key = TcpSessionKey {
            src: TcpAddr::V4([192, 168, 1, 5]),
            src_port: 50000,
            dst: TcpAddr::V4([93, 184, 216, 34]),
            dst_port: 443,
        };

        // Payload клиента → пайплайн (неблокирующее чтение).
        client.write_all(b"hello").expect("запись клиента");
        let mut payloads = Vec::new();
        // Дренаж-цикл: сокет неблокирующий — первый проход может
        // не успеть за записью (WouldBlock = пусто).
        for _ in 0..100 {
            TcpCarry::carry_drain_payloads(&mut plane, now, &mut payloads);
            if !payloads.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(payloads, vec![(key, b"hello".to_vec())]);

        // Ответ пайплайна → клиент (очередь записи + флеш).
        let mut replies = Vec::new();
        assert!(TcpCarry::carry_write_to_session(
            &mut plane,
            &key,
            b"world",
            now,
            &mut replies
        ));
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("чтение клиента");
        assert_eq!(&buf, b"world");

        // EOF клиента → честное закрытие.
        drop(client);
        let mut payloads = Vec::new();
        for _ in 0..100 {
            TcpCarry::carry_drain_payloads(&mut plane, now + 1_000_000, &mut payloads);
            if plane.stats().closed_eof == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(plane.stats().closed_eof, 1);
        assert_eq!(plane.session_count(), 0);
    }

    #[test]
    fn write_cap_closes_the_session_over_the_cap() {
        let tight = SystemStackTuning {
            write_queue_cap_bytes: 16,
            ..tuning()
        };
        let mut plane = plane(FixedClock(Cell::new(0)), tight);
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;
        let (_client, server) = loopback_pair();
        plane.register_accepted_for_test(server, nat_port, AcceptFamily::V4, 0);
        let key = TcpSessionKey {
            src: TcpAddr::V4([192, 168, 1, 5]),
            src_port: 50000,
            dst: TcpAddr::V4([93, 184, 216, 34]),
            dst_port: 443,
        };
        // 32 байта при пределе 16 — сессия закрывается честно.
        let mut replies = Vec::new();
        assert!(!TcpCarry::carry_write_to_session(
            &mut plane,
            &key,
            &[7u8; 32],
            0,
            &mut replies
        ));
        assert_eq!(plane.stats().write_cap_closes, 1);
        assert_eq!(plane.session_count(), 0);
    }

    // ----- грид тиков / sweep / shutdown -----

    #[test]
    fn nat_sweep_rides_the_tick_grid() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;
        // Тик в пределах горизонта — запись живёт.
        StackPlane::plane_tick(&mut plane, 0);
        assert_eq!(plane.stats().nat_swept, 0);
        // Тик за горизонтом (5 минут) — NAT-запись истекла.
        StackPlane::plane_tick(&mut plane, 400_000 * 1_000_000);
        assert_eq!(plane.stats().nat_swept, 1);
        // Reverse-ветка на истекший порт — промах.
        let listener_port = plane.listener_port();
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                tun_v4(),
                next_v4(),
                listener_port,
                nat_port,
                0x10,
                1,
                1,
                b"",
            ),
        );
        assert_eq!(plane.stats().reverse_miss_drops, 1);
    }

    #[test]
    fn idle_sweep_closes_stale_kernel_sessions() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;
        let (_client, server) = loopback_pair();
        plane.register_accepted_for_test(server, nat_port, AcceptFamily::V4, 0);
        // Idle-горизонт пройден — сессия закрывается (RST-постура).
        let swept = StackPlane::plane_sweep(&mut plane, 700_000_000_000, 600_000_000_000);
        assert_eq!(swept.len(), 1);
        assert_eq!(plane.stats().closed_idle, 1);
        assert_eq!(plane.session_count(), 0);
    }

    #[test]
    fn shutdown_joins_the_thread_and_closes_sessions() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(93, 184, 216, 34),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;
        let (_client, server) = loopback_pair();
        plane.register_accepted_for_test(server, nat_port, AcceptFamily::V4, 0);
        // Shutdown: ключи принудительно закрытых сессий — в
        // вытеснение кэша пайплайна.
        let keys = StackPlane::plane_shutdown(&mut plane);
        assert_eq!(keys.len(), 1);
        assert_eq!(plane.session_count(), 0);
        // Повторный shutdown идемпотентен (поток уже join'нут).
        let keys = StackPlane::plane_shutdown(&mut plane);
        assert!(keys.is_empty());
    }

    #[test]
    fn icmp_delegation_is_honest_on_grammar_failures() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Мусорный ICMP-кадр — гейт-парс отказывает (12-48D: гейт
        // ДО протокольного switch) — честный grammar-дроп; паники
        // нет, ответов нет.
        FrameDispatch::on_icmp(&mut plane, &[0u8; 28]);
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().icmp_echo_replies, 0);
        assert_eq!(plane.stats().icmp_reply_drops, 0);
        assert_eq!(plane.stats().grammar_drops, 1);
    }

    // ----- семейный гейт (12-48D) -----

    #[test]
    fn gate_refuses_broadcast_and_non_global_destinations() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Эталонный набор (процедурный паритет `processIPv4:375`):
        // broadcast-адрес префикса, loopback, multicast — дроп.
        for destination in [
            broadcast_v4(),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
        ] {
            FrameDispatch::on_tcp(
                &mut plane,
                &frame(
                    Ipv4Addr::new(192, 168, 1, 5),
                    destination,
                    50000,
                    443,
                    0x02,
                    1000,
                    0,
                    b"",
                ),
            );
        }
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().gate_drops, 4);
        // 0.0.0.1 — кверк эталона (исключается ТОЧНЫЙ 0.0.0.0):
        // проходит гейт → forward-ветка.
        FrameDispatch::on_tcp(
            &mut plane,
            &frame(
                Ipv4Addr::new(192, 168, 1, 5),
                Ipv4Addr::new(0, 0, 0, 1),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        assert_eq!(drain(&mut plane).len(), 1);
        assert_eq!(plane.stats().gate_drops, 4);
    }

    #[test]
    fn gate_refuses_v6_special_destinations() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // v6-гейт: только `!IsGlobalUnicast` (широковещания в v6
        // нет — паритет `processIPv6:394-397`).
        for destination in [v6("::1"), v6("ff02::1"), v6("fe80::1"), v6("::")] {
            FrameDispatch::on_tcp(
                &mut plane,
                &frame_v6(v6("fd00::64"), destination, 50000, 443, 0x02, 1000, 0, b""),
            );
        }
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().gate_drops, 4);
    }

    #[test]
    fn gate_icmp_counts_the_drop_before_delegation() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // ICMP-кадр с loopback-назначением — гейт ДО делегирования.
        let mut frame = vec![0u8; 28];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&28u16.to_be_bytes());
        frame[8] = 64;
        frame[9] = 1; // ICMP
        frame[12..16].copy_from_slice(&[192, 168, 1, 5]);
        frame[16..20].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        FrameDispatch::on_icmp(&mut plane, &frame);
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().gate_drops, 1);
        assert_eq!(plane.stats().icmp_echo_replies, 0);
    }

    // ----- v6-ветви диспатча (12-48D) -----

    #[test]
    fn v6_forward_branch_rewrites_toward_the_v6_listener() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        let original = frame_v6(
            v6("fd00::64"),
            v6("2001:db8::1"),
            50000,
            443,
            0x02,
            1000,
            0,
            b"",
        );
        FrameDispatch::on_tcp(&mut plane, &original);
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1, "одна рерайнутая копия");
        let view = view_tcp_frame(&replies[0]).expect("грамматика цела");
        // Source → (v6 next, NAT-порт); destination → (v6 tun,
        // v6 listener_port) — паритет v6-forward-ветви.
        assert_eq!(view.source, IpAddr::V6(next_v6()));
        assert_eq!(view.destination, IpAddr::V6(tun_v6()));
        assert_eq!(
            view.destination_port,
            plane.v6_listener_port().expect("v6 сторона")
        );
        assert!(view.source_port >= NAT_FIRST_PORT);
        // Seq/ack/флаги НЕ тронуты (релей адресации).
        assert_eq!(replies[0][44..54], original[44..54]);
        assert!(verify_checksums_v6(&replies[0]), "чексумма цела");
    }

    #[test]
    fn v6_reverse_branch_restores_the_original_addressing() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Forward: NAT-запись + известный NAT-порт.
        FrameDispatch::on_tcp(
            &mut plane,
            &frame_v6(
                v6("fd00::64"),
                v6("2001:db8::1"),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;

        // Kernel-ответ v6-листенер-сессии.
        let v6_listener_port = plane.v6_listener_port().expect("v6 сторона");
        FrameDispatch::on_tcp(
            &mut plane,
            &frame_v6(
                tun_v6(),
                next_v6(),
                v6_listener_port,
                nat_port,
                0x10,
                2000,
                1001,
                b"x",
            ),
        );
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1);
        let restored = view_tcp_frame(&replies[0]).expect("грамматика");
        // ORIGINAL v6 addressing восстановлен из NAT-записи.
        assert_eq!(restored.source, IpAddr::V6(v6("2001:db8::1")));
        assert_eq!(restored.source_port, 443);
        assert_eq!(restored.destination, IpAddr::V6(v6("fd00::64")));
        assert_eq!(restored.destination_port, 50000);
        assert!(verify_checksums_v6(&replies[0]));
    }

    #[test]
    fn v6_loopback_branch_rewrites_addresses_only() {
        // Лупбэк-запись v6 — гейт-совместимый ULA-адрес.
        let mut plane = plane_with(
            Some("fd00::1"),
            Vec::new(),
            vec![v6("fd00::5")],
            FixedClock(Cell::new(0)),
            tuning(),
        );
        let original = frame_v6(
            v6("fd00::64"),
            v6("fd00::5"),
            50000,
            443,
            0x10,
            1000,
            2000,
            b"probe",
        );
        FrameDispatch::on_tcp(&mut plane, &original);
        let replies = drain(&mut plane);
        assert_eq!(replies.len(), 1);
        let view = view_tcp_frame(&replies[0]).expect("грамматика");
        // Адреса: src → loopback, dst → оригинальный source;
        // ПОРТЫ НЕ ТРОНУТЫ.
        assert_eq!(view.source, IpAddr::V6(v6("fd00::5")));
        assert_eq!(view.destination, IpAddr::V6(v6("fd00::64")));
        assert_eq!(view.source_port, 50000);
        assert_eq!(view.destination_port, 443);
        assert!(verify_checksums_v6(&replies[0]));
    }

    #[test]
    fn v6_plane_absent_counts_the_honest_drop() {
        // Плоскость БЕЗ v6-стороны (паритет тихого `tcpNat6 == nil`
        // → дроп; дисциплина Aeris считает).
        let mut plane = plane_with(
            None,
            Vec::new(),
            Vec::new(),
            FixedClock(Cell::new(0)),
            tuning(),
        );
        FrameDispatch::on_tcp(
            &mut plane,
            &frame_v6(
                v6("fd00::64"),
                v6("2001:db8::1"),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().v6_plane_absent_drops, 1);
        assert_eq!(plane.stats().gate_drops, 0);
    }

    #[test]
    fn v6_accept_bridge_registers_through_the_v6_table() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // v6-запись в таблицу v6 (forward-ветка).
        FrameDispatch::on_tcp(
            &mut plane,
            &frame_v6(
                v6("fd00::64"),
                v6("2001:db8::1"),
                50000,
                443,
                0x02,
                1000,
                0,
                b"",
            ),
        );
        let replies = drain(&mut plane);
        let nat_port = view_tcp_frame(&replies[0]).expect("грамматика").source_port;

        // Пара «клиент ↔ тест-листенер» над ::1 (шов-бинд v6).
        let listener = std::net::TcpListener::bind("::1:0").expect("v6 bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = TcpStream::connect(addr).expect("v6 connect");
        let (server, _) = listener.accept().expect("accept");
        let now = 1_000_000_000u64;
        plane.register_accepted_for_test(server, nat_port, AcceptFamily::V6, now);
        assert_eq!(plane.stats().accepted, 1);
        let key = TcpSessionKey {
            src: TcpAddr::V6(v6("fd00::64").octets()),
            src_port: 50000,
            dst: TcpAddr::V6(v6("2001:db8::1").octets()),
            dst_port: 443,
        };
        client.write_all(b"v6-hello").expect("запись клиента");
        let mut payloads = Vec::new();
        for _ in 0..100 {
            TcpCarry::carry_drain_payloads(&mut plane, now, &mut payloads);
            if !payloads.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(payloads, vec![(key, b"v6-hello".to_vec())]);
        // v4-таблица НЕ видит v6-порт (независимость таблиц —
        // паритет tcpNat4/tcpNat6): регистрация тем же портом с
        // v4-тегом — честный дроп.
        let (_client2, server2) = loopback_pair();
        plane.register_accepted_for_test(server2, nat_port, AcceptFamily::V4, now);
        assert_eq!(plane.stats().unknown_session_drops, 1);
    }
}
