//! 11-3a — `direct_leg`: the DIRECT outbound leg of the payload pipeline
//! (этап 11; closes the C.7d3 contract decision 6 — the tunnel no longer
//! drops DIRECT flows with a counter, it dials them through the system
//! stack).
//!
//! # Shape
//!
//! Three surfaces — each a closed puzzle wired, not rebuilt:
//!
//! 1. **The injectable seam (D-54)** — [`DirectDialer`] mirrors the
//!    [`ProxyDialer`](crate::tun_pipeline::ProxyDialer) shape MINUS the
//!    proxy name: [`connect_tcp`](DirectDialer::connect_tcp) /
//!    [`connect_udp`](DirectDialer::connect_udp) produce the own
//!    outbound connections through the system stack (NEVER through the
//!    tunnel). The session products ride the SAME read/write discipline
//!    as the bridge sessions (C.7d4b decision 3: `Ok(0)` = nothing
//!    pending right now, `Err` = the path closed). The tests use
//!    recording fakes; the production implementation is
//!    [`SystemDirectDialer`].
//! 2. **The production implementation** — [`SystemDirectDialer`]:
//!    synchronous `std::net` sockets. The stack choice rides the
//!    evidence: the pipeline traits are SYNCHRONOUS (the pump grid is a
//!    synchronous step — the `tun_pipeline` module docs), the direct leg
//!    dials the RAW flow destination (no VLESS/async transport needed —
//!    the `tun_bridge` async bridge exists because the VLESS sessions
//!    are async, not because the pipeline demands it), and the house
//!    synchronous socket class is exactly this shape (the aeris-dns
//!    wire primitives, the `zapret_probe` std-socket precedent). The
//!    non-blocking discipline after connect: the reads map
//!    `WouldBlock` to `Ok(0)` ("nothing pending right now" — the
//!    C.7d4b decision 3 semantics), EOF maps to `Err` (the path
//!    closed), and a full send buffer maps to `Err` (backpressure —
//!    the pipeline closes the session / evicts the path; the
//!    `tun_bridge` mapping precedent).
//! 3. **The stateless UDP relay** — the direct UDP leg is stateless at
//!    the FRAME level: every response datagram rides the reply grammar
//!    [`aeris_tun::build_udp_reply_frame`] with the RECEIVED
//!    datagram's addressing reversed (the pipeline owns the direction
//!    reversal); the socket facade connects to the flow's FIRST
//!    destination (the d3 first-destination binding discipline the
//!    proxy side rides).
//!
//! # Kill Switch priority (ARCHITECTURE §5, CONFIGURATION §85)
//!
//! The leg NEVER bypasses the blocks — two disciplines, both structural:
//!
//! - **System-stack discipline**: the sockets are ordinary process
//!   sockets — the WFP strict/persistent filters (the DNS-leak blocks
//!   53/853, the transport permits) apply to them exactly as to any
//!   other process traffic. The leg has NO raw-packet capability
//!   (plain `std::net` sockets only), so it cannot bypass the filters;
//!   the filter set never weakens (the CONFIGURATION:85 invariant).
//! - **Classification ordering (payload plane)**: the dns-hijack
//!   classification PRECEDES the routing (11-2c — `tun_pipeline`): a
//!   hijacked destination never reaches ANY dialer, this leg included
//!   (the pipeline pins it). The leg itself never resolves names — it
//!   dials the raw flow destination, never the system resolver and
//!   never a metadata domain (D-36/D-38).
//!
//! The `route-exclude-action: direct` option (11-3c) rides this leg;
//! the priority contract holds by construction (the two disciplines
//! above — no third mechanism is needed).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **Synchronous connect**: the TCP connect blocks the pump step
//!   within [`DIRECT_TCP_CONNECT_TIMEOUT`] (the house transport-layer
//!   default parity) — the worst-case stall is bounded; the
//!   non-blocking connect upgrade is the runtime boundary (этап 12 /
//!   the d4 async-bridge discipline).
//! - **The health phase does not read the leg counters yet**: the leg
//!   error counters are observability only (the C.7d4c.3b health
//!   minimal form stays untouched — the extension rides a later slice).
//! - **No source binding**: the sockets bind ephemeral ports (the OS
//!   routes and picks the source address); the device-address binding
//!   is the device-layer concern (этап 12).
//! - **The ZAPRET leg rides this leg** (11-3b closed): `RouteOutcome::
//!   Zapret` resolves to the DIRECT-leg carry with the DPI-state
//!   attribution (the injected `DpiPlane` snapshot — `Active`: the
//!   ZAPRET-leg counters; `Inactive`: the CONFIGURATION:81 fallback
//!   counters). The desync half of the ZAPRET-outbound rides the
//!   INDEPENDENT DPI packet plane (D-g15 — the `zapret_outbound`
//!   bridge owns the packet plane); the payload plane carries the
//!   dialer half («the ZAPRET target dials directly») and invents NO
//!   desync mechanism.
//!
//! # Failure discipline
//!
//! - No panics on input data: every socket failure surfaces as a typed
//!   `io::Error` from the trait methods; the pipeline counts the drop
//!   (AGENTS §2 — no silent drops).
//! - Determinism (D-54): the dialer holds no clock/randomness of its
//!   own; the tests ride loopback fixtures (the workspace interop
//!   precedent) and the pipeline tests ride recording fakes.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

/// The bounded TCP connect budget of the synchronous pump step (the
/// house transport-layer default parity — `aeris_transport` settings:
/// 10 s; the synchronous form blocks the step within it — the Boundaries
/// section documents the upgrade path).
pub const DIRECT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// the injectable seam (D-54)
// ---------------------------------------------------------------------------

/// The session product of the DIRECT TCP leg: an own outbound connection
/// through the system stack (NEVER through the tunnel). The read/write
/// discipline mirrors the bridge sessions (C.7d4b decision 3).
pub trait DirectTcpSession {
    /// Write payload bytes toward the remote side through the direct
    /// connection. A full send buffer surfaces as `Err` (backpressure —
    /// the pipeline closes the session / evicts the cache entry; the
    /// `tun_bridge` mapping precedent).
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Read response bytes from the remote side; `Ok(0)` signals
    /// nothing pending right now (the session stays cached — the poll
    /// phase drives idle responses), `Err` signals the path closed
    /// (EOF or failure — the local session closes and the cache entry
    /// evicts).
    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// The session product of the DIRECT UDP leg: the connected socket
/// facade of the stateless relay (the frame grammar rides
/// [`aeris_tun::build_udp_reply_frame`] — the pipeline owns the
/// reversal). The read/write discipline mirrors the proxy side
/// (C.7d4b decision 3).
pub trait DirectUdpSession {
    /// Send one datagram toward the remote side through the direct
    /// path; a full send buffer surfaces as `Err` (backpressure — the
    /// pipeline evicts the path).
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Read one response datagram; `Ok(0)` signals nothing pending,
    /// `Err` signals the path closed (the cache entry evicts).
    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// The injectable direct dialer boundary (D-54, 11-3a): the own
/// outbound connections through the system stack. The shape mirrors
/// [`ProxyDialer`](crate::tun_pipeline::ProxyDialer) minus the proxy
/// name — the direct leg carries NO proxy identity, only the raw flow
/// destination. The runtime slice and the tests inject their own
/// implementations (the production one: [`SystemDirectDialer`]).
pub trait DirectDialer {
    /// The connected TCP session product.
    type Tcp: DirectTcpSession;
    /// The connected UDP path product.
    type Udp: DirectUdpSession;
    /// Connect the own outbound TCP session to the raw destination
    /// through the system stack (fail-closed on any error — the payload
    /// drops with the dedicated counter; AGENTS §2 no silent drops).
    fn connect_tcp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Tcp>;
    /// Connect the direct UDP path to the raw destination (the same
    /// fail-closed discipline).
    fn connect_udp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Udp>;
}

// ---------------------------------------------------------------------------
// the production implementation (synchronous std::net over the system stack)
// ---------------------------------------------------------------------------

/// The production direct dialer: synchronous `std::net` sockets over
/// the system stack (the stack-choice evidence rides the module docs).
/// Every connected socket switches to the non-blocking mode — the pump
/// grid keeps its bounded-step discipline.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDirectDialer;

impl SystemDirectDialer {
    /// A fresh dialer (the bounded connect budget:
    /// [`DIRECT_TCP_CONNECT_TIMEOUT`]).
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DirectDialer for SystemDirectDialer {
    type Tcp = SystemDirectTcpSession;
    type Udp = SystemDirectUdpSession;

    fn connect_tcp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Tcp> {
        let addr = SocketAddr::new(dst_ip, dst_port);
        let stream = TcpStream::connect_timeout(&addr, DIRECT_TCP_CONNECT_TIMEOUT)?;
        // The non-blocking discipline after connect: the reads map
        // WouldBlock to "nothing pending right now" (the C.7d4b
        // decision 3 semantics the pipeline owns).
        stream.set_nonblocking(true)?;
        Ok(SystemDirectTcpSession { stream })
    }

    fn connect_udp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Udp> {
        // The family-matched ephemeral bind: the OS routes and picks
        // the source address (the device binding — этап 12).
        let socket = match dst_ip {
            IpAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?,
            IpAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?,
        };
        // The connected-socket form: the kernel filters the incoming
        // datagrams to the connected peer (the first-destination
        // binding discipline the proxy side rides — d3).
        socket.connect((dst_ip, dst_port))?;
        socket.set_nonblocking(true)?;
        Ok(SystemDirectUdpSession { socket })
    }
}

/// The production DIRECT TCP session: a connected non-blocking stream.
#[derive(Debug)]
pub struct SystemDirectTcpSession {
    stream: TcpStream,
}

impl DirectTcpSession for SystemDirectTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        // The write loop accumulates partial writes; a full send buffer
        // (WouldBlock) surfaces as Err — backpressure closes the
        // session (the tun_bridge precedent). A partial write dirties
        // the stream, but the error path closes it anyway (the peer
        // never sees a cached half-written session).
        let mut rest = buf;
        while !rest.is_empty() {
            match self.stream.write(rest) {
                Ok(0) => {
                    // A zero-length write on a non-empty buffer: the
                    // peer half-closed its write side — fail closed.
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the direct peer stopped accepting writes",
                    ));
                }
                Ok(n) => rest = &rest[n..],
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "the direct send buffer is full (backpressure)",
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.stream.read(buf) {
            // EOF on a connected stream: the path closed (the C.7d4b
            // decision 3 mapping — EOF rides Err, never Ok(0)).
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the direct peer closed the connection",
            )),
            Ok(n) => Ok(n),
            // Nothing pending right now (the C.7d4b decision 3 mapping).
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(err),
        }
    }
}

/// The production DIRECT UDP session: the connected non-blocking socket
/// facade of the stateless relay.
#[derive(Debug)]
pub struct SystemDirectUdpSession {
    socket: UdpSocket,
}

impl DirectUdpSession for SystemDirectUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        // A datagram send is atomic (one payload); the full send buffer
        // surfaces as Err (backpressure — the pipeline evicts the path).
        match self.socket.send(buf) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the direct send buffer is full (backpressure)",
            )),
            Err(err) => Err(err),
        }
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.socket.recv(buf) {
            Ok(n) => Ok(n),
            // Nothing pending right now (the C.7d4b decision 3 mapping;
            // the connected socket answers from the bound peer only).
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    /// The bounded wait budget of the loopback fixtures (the interop
    /// precedent: the localhost sockets are deterministic in practice;
    /// the budget bounds the worst-case scheduling delay — a fixture
    /// failure is a fixture failure, never a silent pass).
    const LOOPBACK_BUDGET: Duration = Duration::from_secs(5);
    /// The polling step of the bounded waits.
    const LOOPBACK_STEP: Duration = Duration::from_millis(10);

    /// Read until the session yields data or the budget expires; returns
    /// the byte count (the non-blocking discipline drives the wait —
    /// `Ok(0)` polls again, `Err` fails closed).
    fn read_until_data(session: &mut SystemDirectTcpSession, buf: &mut [u8]) -> usize {
        let deadline = Instant::now() + LOOPBACK_BUDGET;
        loop {
            match session.read_response(buf) {
                Ok(0) => {
                    assert!(
                        Instant::now() < deadline,
                        "the loopback fixture stayed silent past the budget"
                    );
                    std::thread::sleep(LOOPBACK_STEP);
                }
                Ok(n) => return n,
                Err(err) => panic!("the direct read failed: {err}"),
            }
        }
    }

    /// The UDP mirror of the bounded wait.
    fn recv_until_data(session: &mut SystemDirectUdpSession, buf: &mut [u8]) -> usize {
        let deadline = Instant::now() + LOOPBACK_BUDGET;
        loop {
            match session.recv_response(buf) {
                Ok(0) => {
                    assert!(
                        Instant::now() < deadline,
                        "the loopback fixture stayed silent past the budget"
                    );
                    std::thread::sleep(LOOPBACK_STEP);
                }
                Ok(n) => return n,
                Err(err) => panic!("the direct recv failed: {err}"),
            }
        }
    }

    #[test]
    fn the_system_tcp_session_relays_through_the_system_stack() {
        // The loopback echo server (the workspace interop precedent:
        // localhost sockets, no elevation, no external network).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut dialer = SystemDirectDialer::new();
        let mut session = dialer
            .connect_tcp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds");
        session.write_payload(b"ping").expect("the write succeeds");
        let mut buf = [0u8; 1024];
        let n = read_until_data(&mut session, &mut buf);
        assert_eq!(&buf[..n], b"ping", "the echo rode the direct leg");
        drop(server);
    }

    #[test]
    fn the_system_tcp_session_reads_eof_as_a_closed_path() {
        // The C.7d4b decision 3 mapping on the production side: the
        // peer close surfaces as Err (UnexpectedEof) — never Ok(0).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (stream, _peer) = listener.accept().expect("accept");
            // The immediate close: the stream drops right after accept.
            drop(stream);
        });
        let mut dialer = SystemDirectDialer::new();
        let mut session = dialer
            .connect_tcp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds");
        let mut buf = [0u8; 64];
        let deadline = Instant::now() + LOOPBACK_BUDGET;
        loop {
            match session.read_response(&mut buf) {
                Ok(0) => {
                    assert!(
                        Instant::now() < deadline,
                        "the close never surfaced past the budget"
                    );
                    std::thread::sleep(LOOPBACK_STEP);
                }
                Ok(_) => panic!("the closed peer must not serve data"),
                Err(err) => {
                    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
                    break;
                }
            }
        }
        server.join().expect("the server thread joined");
    }

    #[test]
    fn the_nonblocking_read_maps_no_data_to_zero() {
        // The production side of the C.7d4b decision 3 mapping: a
        // connected-but-silent peer reads as "nothing pending right
        // now" (Ok(0)) — the session stays cached.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (_stream, _peer) = listener.accept().expect("accept");
            // The silent peer: the connection stays open, nothing rides.
            std::thread::sleep(LOOPBACK_BUDGET);
        });
        let mut dialer = SystemDirectDialer::new();
        let mut session = dialer
            .connect_tcp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds");
        let mut buf = [0u8; 64];
        assert_eq!(
            session.read_response(&mut buf).expect("nothing pending"),
            0,
            "WouldBlock maps to Ok(0)"
        );
        drop(server);
    }

    #[test]
    fn the_system_tcp_connect_refuses_a_closed_port() {
        // The fail-closed connect discipline: the refused connect
        // surfaces as a typed io::Error (the pipeline counts the drop —
        // no panic, no silent fallback). The bind-then-release fixture
        // leaves the port closed (the documented race window: another
        // local bind within the window would flip the kind — the
        // refusal itself never flips).
        let port = {
            let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            probe.local_addr().expect("local addr").port()
        };
        let mut dialer = SystemDirectDialer::new();
        let err = dialer
            .connect_tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
            .expect_err("the closed port refuses");
        // The rendered form never carries fixture values beyond the
        // stack's own diagnostics (the io::Error discipline).
        let _ = err.to_string();
    }

    #[test]
    fn the_system_udp_session_replies_from_the_connected_peer() {
        // The stateless relay shape on the production side: the
        // connected socket answers from the bound peer (the
        // first-destination binding discipline — d3).
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = echo.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = echo.recv_from(&mut buf) {
                let _ = echo.send_to(&buf[..n], peer);
            }
        });
        let mut dialer = SystemDirectDialer::new();
        let mut session = dialer
            .connect_udp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds");
        session.send_payload(b"query").expect("the send succeeds");
        let mut buf = [0u8; 1024];
        let n = recv_until_data(&mut session, &mut buf);
        assert_eq!(&buf[..n], b"query", "the echo rode the direct leg");
        server.join().expect("the server thread joined");
    }

    #[test]
    fn the_system_udp_read_maps_no_data_to_zero() {
        // The production side of the UDP pending-none mapping: the
        // connected socket with a silent peer reads Ok(0).
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = echo.local_addr().expect("local addr");
        let mut dialer = SystemDirectDialer::new();
        let mut session = dialer
            .connect_udp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds");
        let mut buf = [0u8; 64];
        assert_eq!(
            session.recv_response(&mut buf).expect("nothing pending"),
            0,
            "WouldBlock maps to Ok(0)"
        );
    }

    #[test]
    fn the_dialer_is_constructible_and_default() {
        // The construction surface (D-54 depth): the dialer is a unit
        // struct — new() and Default ride the same value (no
        // configuration to drift); the budget constant rides the house
        // transport-layer default.
        let dialer = SystemDirectDialer::new();
        let defaulted = <SystemDirectDialer as Default>::default();
        assert_eq!(DIRECT_TCP_CONNECT_TIMEOUT, Duration::from_secs(10));
        let _ = (dialer, defaulted);
    }
}
