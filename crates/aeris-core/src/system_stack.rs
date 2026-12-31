//! V6 (срез 12-48C): the System-stack transport — the header-relay
//! runtime. Parity: the `System` stack (sing-tun v0.4.30
//! `stack_system.go`, clean-room; the NAT/relay primitives landed
//! with 12-48A: [`aeris_tun::TcpNat`], [`aeris_tun::rewrite_tcp`],
//! [`aeris_tun::build_tcp_rst`]).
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
//!   [`aeris_tun::has_next_address_v4`]); `inet4Address` = the prefix
//!   address verbatim, `inet4NextAddress` = +1;
//! - `start:121-180` — the listener on `inet4Address:0` with the
//!   3-attempt/1s retry discipline; the NAT table on the
//!   `udpTimeout` horizon (default 5 minutes — mihomo
//!   `listener/sing/sing.go:32`; the explicit `tun.udp-timeout`
//!   overrides, seconds — `server.go:197-200`); the accept loop;
//! - `acceptLoop:348-371` — `LookupBack(connPort)`; unknown port →
//!   drop (trace); the session metadata = the NAT record's
//!   source/destination; post-handler `SetLinger(0)+Close`;
//! - `processIPv4TCP:414-452` — the three branches: reverse
//!   (`source == (inet4Address, tcpPort)` → `LookupBack(dest port)` →
//!   rewrite to the original addressing), loopback (destination in
//!   `tun.loopback-address` → ADDRESSES-only rewrite, ports
//!   untouched), forward (NAT `Lookup`/allocate → rewrite to
//!   `(inet4NextAddress, natPort) → (inet4Address, tcpPort)`); the
//!   allocation failure rides the honest RST (`resetIPv4TCP`);
//! - `processIPv4ICMP:723-755` — the Aeris C.7d2 discipline: the
//!   [`IcmpHandler`] delegation (echo replies; PMTUD feeds the
//!   empty registry — no-op, documented below).
//!
//! # Divergences (documented, D-26)
//!
//! - **UDP path**: the reference routes System-stack UDP through
//!   `handler.NewPacket` + the rewrite-back writer; the Aeris UDP
//!   path is STACK-AGNOSTIC (the forwarder registry + the pipeline —
//!   the existing packet path). `System` and `Mixed` therefore build
//!   the IDENTICAL plane here (the reference `mixed` = the System TCP
//!   loop + UDP through the session layer — Aeris UDP already rides
//!   the session layer).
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
//! - **IPv6-TCP**: the v6 header relay lands with slice 12-48D.
//!   Until then the composition refuses a System/Mixed request with
//!   resolved IPv6 addressing (typed refusal — no silent v4-only
//!   run); a v6 TCP frame reaching this plane counts as a grammar
//!   drop (the forwarder routes v6 frames to the dispatcher too).
//! - **`enforceBind`/`bindInterface` listener control**: not in the
//!   approved config field set — not mirrored.
//! - **`txChecksumOffload`**: not mirrored (the 12-48A relay docs —
//!   a correct on-wire checksum is accepted by every receiver).

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_tun::{
    FrameDispatch, IcmpHandler, IcmpOutcome, Ipv4Cidr, NatError, RandomIss, TcpAddr, TcpNat,
    TcpSessionKey, TcpSessionRegistry, TcpTerminationProfile, TimeSource, build_tcp_rst,
    has_next_address_v4, rewrite_tcp, rewrite_tcp_addresses_only, view_tcp_frame,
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
    /// The next address overflows the v4 space (defensive; parity
    /// `NewSystem` "missing interface address", `stack_system.go:
    /// 99-101`).
    NextAddressOverflow,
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
            Self::NextAddressOverflow => {
                write!(
                    f,
                    "missing interface address (the next v4 address overflows)"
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
    /// TCP frames whose grammar refused the relay view (the IPv6
    /// family rides this counter until 12-48D).
    pub grammar_drops: u64,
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

/// One connection off the accept thread (the peer port is the NAT
/// key — parity `acceptLoop` `SocksaddrFromNet(conn.RemoteAddr()).
/// Port`).
struct AcceptedConn {
    peer_port: u16,
    stream: TcpStream,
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
    /// The listener port (the ephemeral bind result — parity
    /// `tcpPort`).
    listener_port: u16,
    /// The v4 `tun.loopback-address` entries (the loopback branch).
    loopback_v4: Vec<Ipv4Addr>,
    /// The NAT table (parity `tcpNat4`).
    nat: TcpNat,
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
    /// The accept-thread handle (the shutdown joins it).
    accept_join: Option<JoinHandle<()>>,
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
    /// - [`SystemStackError::NextAddressOverflow`] — the +1 overflows
    ///   the v4 space (defensive);
    /// - [`SystemStackError::Listener`] — the bind refused after the
    ///   retry discipline;
    /// - [`SystemStackError::ThreadSpawn`] — the accept thread
    ///   refused.
    pub fn new(
        inet4_prefix: Ipv4Cidr,
        loopback_v4: Vec<Ipv4Addr>,
        udp_timeout_ms: u64,
        mtu: u32,
        clock: impl TimeSource + Send + 'static,
        tuning: SystemStackTuning,
    ) -> Result<Self, SystemStackError> {
        // The addressing gate (parity `NewSystem:85-91`).
        if !has_next_address_v4(inet4_prefix) {
            return Err(SystemStackError::PrefixNeedsNextAddress);
        }
        let tun_address = inet4_prefix.addr;
        let next_address = u32::from(tun_address)
            .checked_add(1)
            .map(Ipv4Addr::from)
            .ok_or(SystemStackError::NextAddressOverflow)?;

        // The listener (parity `start:138-157`: `inet4Address:0`,
        // the 3-attempt/1s retry discipline — the attempt count and
        // the delay injectable for the tests, D-54).
        let attempts = tuning.listen_attempts.max(1);
        let mut listener = None;
        let mut last_error = None;
        for attempt in 0..attempts {
            match TcpListener::bind((tun_address, 0)) {
                Ok(bound) => {
                    listener = Some(bound);
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                    if attempt + 1 < attempts {
                        std::thread::sleep(Duration::from_millis(tuning.listen_retry_delay_ms));
                    }
                }
            }
        }
        let listener = listener.ok_or_else(|| {
            SystemStackError::Listener(
                last_error.unwrap_or_else(|| io::Error::other("the listen attempts exhausted")),
            )
        })?;
        let listener_port = listener
            .local_addr()
            .map_err(SystemStackError::Listener)?
            .port();

        // The accept thread + the bridge (parity `start:156`
        // `go s.acceptLoop(...)` — the Aeris thread shape with the
        // documented non-blocking posture).
        let (sender, accept_rx) = channel::<AcceptedConn>();
        let accept_stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&accept_stop);
        let accept_join = std::thread::Builder::new()
            .name("aeris-system-accept".to_owned())
            .spawn(move || {
                accept_loop(listener, sender, thread_stop, tuning.accept_poll_ms);
            })
            .map_err(SystemStackError::ThreadSpawn)?;

        Ok(Self {
            tun_address,
            next_address,
            listener_port,
            loopback_v4,
            // The NAT horizon (parity `NewNat(s.ctx, s.udpTimeout)`).
            nat: TcpNat::new(udp_timeout_ms),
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
            accept_join: Some(accept_join),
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
    /// frame's source → destination).
    fn register_accepted(&mut self, conn: AcceptedConn, now_ns: u64) {
        let now_ms = now_ns / 1_000_000;
        match self.nat.lookup_back(conn.peer_port, now_ms) {
            Some(session) => {
                let key = TcpSessionKey {
                    src: TcpAddr::V4(session.source.0.octets()),
                    src_port: session.source.1,
                    dst: TcpAddr::V4(session.destination.0.octets()),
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
    /// с ЯВНЫМ peer-портом — офлайн-тесты не могут привязать
    /// клиентский сокет к NAT-порту стабильно (эфемерный диапазон
    /// выбирает ОС); прод-путь едет через реальный accept-поток.
    /// Форма сокета — та же, что у моста (non-blocking + nodelay).
    #[cfg(test)]
    fn register_accepted_for_test(&mut self, stream: TcpStream, peer_port: u16, now_ns: u64) {
        assert!(
            stream.set_nonblocking(true).is_ok() && stream.set_nodelay(true).is_ok(),
            "the loopback socket shape"
        );
        self.register_accepted(AcceptedConn { peer_port, stream }, now_ns);
    }
}

/// The accept thread body (the documented non-blocking posture):
/// poll budget sleeps between accepts; the stop flag joins
/// deterministically; the sender drop ends the bridge.
fn accept_loop(
    listener: TcpListener,
    sender: Sender<AcceptedConn>,
    stop: Arc<AtomicBool>,
    poll_ms: u64,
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
                if sender.send(AcceptedConn { peer_port, stream }).is_err() {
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

impl FrameDispatch for SystemStack {
    fn on_tcp(&mut self, frame: &[u8]) {
        // The NAT sweep rides the tick grid (StackPlane::plane_tick —
        // the documented divergence), NOT per frame.
        let Some(view) = view_tcp_frame(frame) else {
            // The trusted-local posture (the terminator precedent):
            // the grammar failure drops — counted (AGENTS §2). The
            // IPv6 family rides this counter until 12-48D.
            self.stats.grammar_drops += 1;
            return;
        };
        let now_ms = self.clock.now_ns() / 1_000_000;
        if view.source == self.tun_address && view.source_port == self.listener_port {
            // The REVERSE branch (parity `stack_system.go:422-429`):
            // the kernel packet toward the listener session — restore
            // the original addressing from the NAT record.
            match self.nat.lookup_back(view.destination_port, now_ms) {
                Some(session) => {
                    let mut rewritten = frame.to_vec();
                    if rewrite_tcp(
                        &mut rewritten,
                        session.destination.0,
                        session.destination.1,
                        session.source.0,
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
            .find(|candidate| **candidate == view.destination)
            .copied()
        {
            let mut rewritten = frame.to_vec();
            if rewrite_tcp_addresses_only(&mut rewritten, loopback, view.source).is_ok() {
                self.replies.push(rewritten);
            } else {
                self.stats.grammar_drops += 1;
            }
            return;
        }
        // The FORWARD branch (parity `stack_system.go:441-449`):
        // NAT lookup/allocate + the rewrite toward the listener.
        match self.nat.lookup(
            (view.source, view.source_port),
            (view.destination, view.destination_port),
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

    fn on_icmp(&mut self, frame: &[u8]) {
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
        // `checkTimeout`).
        self.stats.nat_swept += self.nat.sweep(now_ns / 1_000_000) as u64;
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
        // 1. The accept thread stops (flag + join — the documented
        //    non-blocking posture makes the join deterministic).
        self.accept_stop.store(true, Ordering::Release);
        if let Some(join) = self.accept_join.take() {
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
            .field("listener_port", &self.listener_port)
            .field("nat_len", &self.nat.len())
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

    /// Плоскость над loopback-адресацией: 127.0.0.1/30 (листенер
    /// биндится локально; следующий адрес 127.0.0.2 — весь 127/8
    /// loopback на Windows).
    fn plane(clock: FixedClock, tuning: SystemStackTuning) -> SystemStack {
        SystemStack::new(
            Ipv4Cidr {
                addr: Ipv4Addr::LOCALHOST,
                bits: 30,
            },
            Vec::new(),
            DEFAULT_NAT_TIMEOUT_MS,
            1500,
            clock,
            tuning,
        )
        .expect("the plane builds over loopback addressing")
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

    // ----- гейты построения -----

    #[test]
    fn prefix_gate_refuses_a_single_address() {
        // Паритет `NewSystem` «need one more IPv4 address».
        let error = SystemStack::new(
            Ipv4Cidr {
                addr: Ipv4Addr::new(1, 2, 3, 4),
                bits: 32,
            },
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
        assert_eq!(view.source, Ipv4Addr::new(127, 0, 0, 2));
        assert_eq!(view.destination, Ipv4Addr::LOCALHOST);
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
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(127, 0, 0, 2),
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
        // ORIGIN AL addressing восстановлен из NAT-записи.
        assert_eq!(restored.source, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(restored.source_port, 443);
        assert_eq!(restored.destination, Ipv4Addr::new(192, 168, 1, 5));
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
            &frame(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(127, 0, 0, 2),
                listener_port,
                61000,
                0x10,
                1,
                1,
                b"",
            ),
        );
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().reverse_miss_drops, 1);
    }

    #[test]
    fn loopback_branch_rewrites_addresses_only() {
        let mut plane = SystemStack::new(
            Ipv4Cidr {
                addr: Ipv4Addr::LOCALHOST,
                bits: 30,
            },
            vec![Ipv4Addr::new(127, 0, 0, 5)],
            DEFAULT_NAT_TIMEOUT_MS,
            1500,
            FixedClock(Cell::new(0)),
            tuning(),
        )
        .expect("построение");
        let original = frame(
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(127, 0, 0, 5),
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
        assert_eq!(view.source, Ipv4Addr::new(127, 0, 0, 5));
        assert_eq!(view.destination, Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(view.source_port, 50000);
        assert_eq!(view.destination_port, 443);
        assert!(verify_checksums(&replies[0]));
    }

    #[test]
    fn bad_grammar_counts_the_drop() {
        let mut plane = plane(FixedClock(Cell::new(0)), tuning());
        // Короткий кадр + v6-семейство (до 12-48D) — grammar-дропы.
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
        plane.register_accepted_for_test(server, nat_port, now);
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
        plane.register_accepted_for_test(server, nat_port, 0);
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
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(127, 0, 0, 2),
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
        plane.register_accepted_for_test(server, nat_port, 0);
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
        plane.register_accepted_for_test(server, nat_port, 0);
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
        // Мусорный ICMP-кадр — игнор (паразит-драйв C.7d2-обработчика);
        // паники нет, ответов нет.
        FrameDispatch::on_icmp(&mut plane, &[0u8; 28]);
        assert!(drain(&mut plane).is_empty());
        assert_eq!(plane.stats().icmp_echo_replies, 0);
        assert_eq!(plane.stats().icmp_reply_drops, 0);
    }
}
