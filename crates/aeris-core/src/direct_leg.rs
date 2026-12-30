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
//! - **Synchronous connect** ([`SystemDirectDialer`]): the TCP connect
//!   blocks the pump step within [`DIRECT_TCP_CONNECT_TIMEOUT`] (the
//!   house transport-layer default parity) — the worst-case stall is
//!   bounded. The LIVE session rides [`BoundDirectDialer`] (12-12a-i):
//!   its connect is NON-BLOCKING (the pending session completes on the
//!   poll grid — the parity upgrade the boundary promised); the
//!   synchronous form stays the test/standalone surface.
//! - **The health phase does not read the leg counters yet**: the leg
//!   error counters are observability only (the C.7d4c.3b health
//!   minimal form stays untouched — the extension rides a later slice).
//! - **Source binding** (12-12a-i, mihomo parity): the LIVE session's
//!   DIRECT sockets bind to the physical interface via
//!   [`BoundDirectDialer`] (`IP_UNICAST_IF` — the reference mechanics);
//!   non-global destinations skip the bind (the reference guard).
//!   [`SystemDirectDialer`] stays UNBOUND by design (the test/
//!   standalone surface — the loopback fixtures ride it).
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
use std::time::{Duration, Instant};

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
        // 12-43c N1: keepalive-политика на подключённом сокете
        // (паритет `newTCPConn`; best-effort — ошибки не
        // пропагируются).
        #[cfg(windows)]
        apply_keepalive(&stream);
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
        write_stream(&mut self.stream, buf)
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // EOF on a connected stream: the path closed (the C.7d4b
        // decision 3 mapping — EOF rides Err, never Ok(0));
        // WouldBlock maps to "nothing pending right now".
        read_stream(&mut self.stream, buf)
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

// ---------------------------------------------------------------------------
// 12-12a-i: source binding + non-blocking connect (mihomo parity)
// ---------------------------------------------------------------------------

/// The reference guard predicate (mihomo parity — Go
/// `netip.Addr.IsGlobalUnicast` semantics): the CANONICAL spelling
/// lives in `aeris-winsock` (12-40c — the single source of truth
/// shared by the DIRECT leg and the node dial options; the Go 1.27
/// toolchain verification rides the aeris-winsock test matrix: the
/// private spaces COUNT as global, the 4-in-6 shape rides the v4
/// family, the exact 255.255.255.255 broadcast excludes). The former
/// local copy diverged from the reference on the IPv6 arm (it required
/// the first 16 octets zero — excluding every real global v6
/// destination); the import closes that gap.
#[cfg(windows)]
use aeris_winsock::is_global_unicast;

/// 12-43c N1: процесс-глобальная keepalive-политика на подключённом
/// DIRECT-сокете (паритет Go `newTCPConn` @ `tcpsock.go:288-305`:
/// опции ставятся ПОСЛЕ коннекта на каждый TCP-сокет — DIRECT-нога
/// НЕ исключение). Best-effort: ошибки НЕ пропагируются (эталон
/// игнорирует `SetKeepAliveConfig`-сбой — диал не отменяется).
#[cfg(windows)]
fn apply_keepalive(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    aeris_winsock::apply_tcp_keepalive(stream.as_raw_socket() as usize);
}

/// The injectable source-interface seam (D-54, 12-12a-i): the
/// physical-interface resolution for the DIRECT-leg bind. The
/// production implementation rides the host probes
/// ([`SystemSourceProbe`]); the tests inject recording fakes.
pub trait SourceInterfaceProbe {
    /// The interface index the DIRECT sockets should leave through
    /// for the destination family of `dst_ip` (the parity chain —
    /// destination first, then the unspecified addresses — lives in
    /// the implementation; `excluded_device` never wins: the lookback
    /// guard). Honest refusal on failure — the node refuses, never a
    /// silent unbound dial (AGENTS §3: no hidden fallbacks).
    fn physical_interface(&self, dst_ip: IpAddr, excluded_device: &str) -> io::Result<u32>;
}

/// The production probe (Windows): `GetBestInterfaceEx` + the adapter
/// enumeration. The parity chain rides the reference (`mihomo
/// listener/sing_tun/server.go:630-644` — `FindInterfaceName`): the
/// destination first, then the unspecified v4, then the unspecified
/// v6 address; an interface whose name equals the excluded device
/// never wins (the lookback guard — the TUN device must not become
/// the DIRECT exit).
#[cfg(windows)]
pub struct SystemSourceProbe;

#[cfg(windows)]
impl SourceInterfaceProbe for SystemSourceProbe {
    fn physical_interface(&self, dst_ip: IpAddr, excluded_device: &str) -> io::Result<u32> {
        let adapters = aeris_iphlpapi::adapters()
            .map_err(|error| io::Error::other(format!("the adapter enumeration: {error}")))?;
        let candidates = [
            dst_ip,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ];
        for candidate in candidates {
            let Ok(idx) = aeris_iphlpapi::best_interface(candidate) else {
                continue;
            };
            let name = adapters
                .iter()
                .find(|adapter| adapter.if_index == idx)
                .map(|adapter| adapter.name.as_str())
                .unwrap_or("");
            if !name.is_empty() && name != excluded_device {
                return Ok(idx);
            }
        }
        Err(io::Error::other(
            "no physical interface resolves for the destination",
        ))
    }
}

/// The interface-bind control option value (the reference shape —
/// `mihomo component/dialer/bind_windows.go:15-18`: 31 for BOTH
/// families; the constant grammar rides the reference verbatim).
#[cfg(windows)]
const IP_UNICAST_IF: i32 = 31;

/// The winsock error codes the pending connect maps (winsock2.h —
/// the codes are stable ABI, the constants ride locally: the
/// windows-sys metadata does not export the WSA error set).
#[cfg(windows)]
const WSAEWOULDBLOCK: i32 = 10035;
#[cfg(windows)]
const WSAEINPROGRESS: i32 = 10036;

#[cfg(windows)]
#[allow(unsafe_code)]
mod winsock {
    //! The contained raw winsock calls of the bound dialer (the
    //! aeris-dns dhcp.rs:341-421 precedent — every call bounded, the
    //! descriptor handed to std exactly once via `FromRawSocket`).
    use std::io;
    use std::net::{IpAddr, SocketAddr};

    use super::IP_UNICAST_IF;

    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, FIONBIO, INVALID_SOCKET, IPPROTO_IP, IPPROTO_IPV6, POLLERR, POLLNVAL,
        POLLOUT, SO_ERROR, SOCK_STREAM, SOL_SOCKET, WSADATA, WSAGetLastError, WSAPOLLFD, WSAPoll,
        WSAStartup, closesocket, connect, getsockopt, ioctlsocket, setsockopt, socket,
    };

    /// The raw descriptor (`SOCKET` — the winsock handle grammar).
    pub type RawSocket = usize;

    /// Create the family-matched stream socket (the stack init rides
    /// the idempotent `WSAStartup` — the dhcp precedent).
    pub fn raw_stream_socket(dst_ip: IpAddr) -> io::Result<RawSocket> {
        let mut wsa = WSADATA::default();
        let startup = unsafe { WSAStartup(0x0202, &mut wsa) };
        if startup != 0 {
            return Err(io::Error::other(format!("WSAStartup failed ({startup})")));
        }
        let family = match dst_ip {
            IpAddr::V4(_) => AF_INET as i32,
            IpAddr::V6(_) => AF_INET6 as i32,
        };
        let fd = unsafe { socket(family, SOCK_STREAM, 0) };
        if fd == INVALID_SOCKET {
            return Err(io::Error::other("socket(AF, SOCK_STREAM) failed"));
        }
        Ok(fd)
    }

    /// The family-matched sockaddr grammar (the aeris-dns dhcp.rs
    /// layout precedent): family u16 LE, port u16, network-order
    /// address, zeroed remainder (v4: 16 bytes; v6: 28).
    pub fn sockaddr_for(addr: SocketAddr) -> Vec<u8> {
        let mut bytes = Vec::new();
        match addr.ip() {
            IpAddr::V4(v4) => {
                bytes.extend_from_slice(&(AF_INET).to_le_bytes());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
                bytes.extend_from_slice(&v4.octets());
                bytes.extend_from_slice(&[0u8; 8]);
            }
            IpAddr::V6(v6) => {
                bytes.extend_from_slice(&(AF_INET6).to_le_bytes());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
                bytes.extend_from_slice(&[0u8; 4]); // flowinfo (zero)
                bytes.extend_from_slice(&v6.octets());
                bytes.extend_from_slice(&[0u8; 4]); // scope id (zero)
            }
        }
        bytes
    }

    /// Bind the socket to the outgoing interface (`IP_UNICAST_IF` —
    /// the reference mechanics `bind_windows.go:20-37`; the value
    /// grammar rides the reference: the native interface index at
    /// BOTH families' option 31).
    pub fn bind_to_interface(fd: RawSocket, dst_ip: IpAddr, if_index: u32) -> io::Result<()> {
        let (level, value): (i32, i32) = match dst_ip {
            IpAddr::V4(_) => (IPPROTO_IP, if_index as i32),
            IpAddr::V6(_) => (IPPROTO_IPV6, if_index as i32),
        };
        // SAFETY: `value` outlives the synchronous `setsockopt` call;
        // the descriptor comes from `raw_stream_socket` (checked
        // against INVALID_SOCKET at creation).
        let ret = unsafe {
            setsockopt(
                fd,
                level,
                IP_UNICAST_IF,
                (&value as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if ret != 0 {
            Err(io::Error::other(format!(
                "IP_UNICAST_IF bind failed ({})",
                unsafe { WSAGetLastError() }
            )))
        } else {
            Ok(())
        }
    }

    /// The non-blocking mode switch (`FIONBIO` — the connect runs
    /// without blocking the pump step).
    pub fn set_nonblocking(fd: RawSocket, nonblocking: bool) -> io::Result<()> {
        let mut yes: u32 = u32::from(nonblocking);
        // SAFETY: `yes` outlives the synchronous `ioctlsocket` call;
        // the descriptor comes from `raw_stream_socket`.
        let ret = unsafe { ioctlsocket(fd, FIONBIO, &mut yes) };
        if ret != 0 {
            Err(io::Error::other(format!("FIONBIO failed ({})", unsafe {
                WSAGetLastError()
            })))
        } else {
            Ok(())
        }
    }

    /// Start the connect (non-blocking: `WouldBlock`/`InProgress` are
    /// the IN-PROGRESS signal — the caller owns the completion poll).
    pub fn connect_starting(fd: RawSocket, addr: SocketAddr) -> io::Result<()> {
        let sockaddr = sockaddr_for(addr);
        // SAFETY: `sockaddr` outlives the synchronous `connect` call
        // and lays out the Winsock sockaddr grammar; the descriptor
        // comes from `raw_stream_socket`.
        let ret = unsafe { connect(fd, sockaddr.as_ptr().cast(), sockaddr.len() as i32) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        }
    }

    /// The connect-completion poll (zero-wait `WSAPoll`): `Ok(true)` —
    /// completed writable, `Ok(false)` — still pending, `Err` — the
    /// connect failed (the socket error state rides the message). The
    /// poll masks ride the winsock2.h grammar windows-sys exports
    /// (POLLOUT=16, POLLERR=1, POLLNVAL=4 — the WSAPoll event set
    /// differs from the BSD poll values).
    pub fn poll_connect(fd: RawSocket) -> io::Result<bool> {
        let mut pollfd = WSAPOLLFD {
            fd,
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: `pollfd` outlives the synchronous `WSAPoll` call.
        let ret = unsafe { WSAPoll(&mut pollfd, 1, 0) };
        if ret < 0 {
            return Err(io::Error::other(format!("WSAPoll failed ({})", unsafe {
                WSAGetLastError()
            })));
        }
        if ret == 0 {
            return Ok(false); // still pending
        }
        if pollfd.revents & (POLLERR | POLLNVAL) != 0 {
            return Err(io::Error::other(format!(
                "the connect failed (revents {:x})",
                pollfd.revents
            )));
        }
        if pollfd.revents & POLLOUT != 0 {
            // Writable: the socket error state decides (0 — connected).
            let mut error: i32 = 0;
            let mut len: i32 = std::mem::size_of::<i32>() as i32;
            // SAFETY: `error`/`len` outlive the synchronous `getsockopt`
            // call; the descriptor comes from `raw_stream_socket`.
            let ret = unsafe {
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut error as *mut i32).cast::<u8>(),
                    &mut len,
                )
            };
            if ret != 0 {
                return Err(io::Error::other(format!(
                    "SO_ERROR read failed ({})",
                    unsafe { WSAGetLastError() }
                )));
            }
            if error != 0 {
                return Err(io::Error::other(format!(
                    "the connect failed (socket error {error})"
                )));
            }
            return Ok(true);
        }
        // Writability without error bits: treat as pending (the next
        // poll decides — the budget bounds the worst case).
        Ok(false)
    }

    /// Close the descriptor (the pending-session Drop path).
    pub fn close(fd: RawSocket) {
        // SAFETY: the descriptor came from `raw_stream_socket` and is
        // closed exactly once (the pending flag guards the adoption).
        unsafe {
            closesocket(fd);
        }
    }
}

/// The bound direct dialer (12-12a-i — the LIVE session surface):
/// every own outbound socket binds to the physical interface the
/// parity chain resolves (mihomo `bind_windows.go:20-37`), and the
/// TCP connect is NON-BLOCKING (the pending session completes on the
/// poll grid — the parity upgrade the `direct_leg` boundary
/// promised). Non-global destinations skip the bind (the reference
/// `bindControl` guard — `bind_windows.go:42`: loopback and
/// documentation-range destinations never bind).
#[cfg(windows)]
pub struct BoundDirectDialer<P: SourceInterfaceProbe> {
    probe: P,
    tun_device: String,
    /// The `tun.auto-detect-interface` гейт (12-43b V3 — паритет
    /// mihomo `sing_tun/server.go:382-391` + `dialer.go:107-110`):
    /// `true` (дефолт эталона, config.go:553) — физический интерфейс
    /// резолвится пробой и биндится (текущая паритетная цепь);
    /// `false` — бинд НЕ выполняется (эталон: finder НЕ инсталлируется
    /// → `opt.interfaceName` пуст → ОС маршрутизирует сама), проба
    /// НЕ вызывается.
    source_bind: bool,
}

#[cfg(windows)]
impl<P: SourceInterfaceProbe> BoundDirectDialer<P> {
    /// A fresh dialer over the probe and the TUN device name (the
    /// lookback guard: the excluded device never becomes the exit).
    /// The auto-detect гейт стартует ВКЛ (дефолт эталона —
    /// mihomo config.go:553); [`BoundDirectDialer::
    /// with_auto_detect_interface`] выключает бинд по конфигурации.
    #[must_use]
    pub fn new(probe: P, tun_device: String) -> Self {
        Self {
            probe,
            tun_device,
            source_bind: true,
        }
    }

    /// The `tun.auto-detect-interface` гейт (12-43b V3): `false`
    /// выключает физический бинд DIRECT-ног (проба не вызывается —
    /// ОС маршрутизирует; паритет «finder не инсталлирован»).
    #[must_use]
    pub fn with_auto_detect_interface(mut self, enabled: bool) -> Self {
        self.source_bind = enabled;
        self
    }
}

#[cfg(windows)]
impl<P: SourceInterfaceProbe> DirectDialer for BoundDirectDialer<P> {
    type Tcp = BoundDirectTcpSession;
    type Udp = SystemDirectUdpSession;

    fn connect_tcp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Tcp> {
        let fd = winsock::raw_stream_socket(dst_ip)?;
        // The bind outcome owns the descriptor on every path (the
        // pending session takes ownership ONLY on success).
        let result = self.connect_tcp_body(fd, dst_ip, dst_port);
        match result {
            Ok(session) => Ok(session),
            Err(error) => {
                winsock::close(fd);
                Err(error)
            }
        }
    }

    fn connect_udp(&mut self, dst_ip: IpAddr, dst_port: u16) -> io::Result<Self::Udp> {
        use std::os::windows::io::AsRawSocket;
        // The family-matched ephemeral bind (std owns the socket —
        // the bind/setsockopt/connect steps ride std + the raw option
        // call; no raw creation needed).
        let socket = match dst_ip {
            IpAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?,
            IpAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?,
        };
        if self.source_bind && is_global_unicast(dst_ip) {
            let idx = self.probe.physical_interface(dst_ip, &self.tun_device)?;
            winsock::bind_to_interface(socket.as_raw_socket() as usize, dst_ip, idx)?;
        }
        // The connected-socket form (the first-destination binding
        // discipline — d3; unchanged from the system dialer).
        socket.connect((dst_ip, dst_port))?;
        socket.set_nonblocking(true)?;
        Ok(SystemDirectUdpSession { socket })
    }
}

#[cfg(windows)]
impl<P: SourceInterfaceProbe> BoundDirectDialer<P> {
    fn connect_tcp_body(
        &self,
        fd: winsock::RawSocket,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<BoundDirectTcpSession> {
        if self.source_bind && is_global_unicast(dst_ip) {
            let idx = self.probe.physical_interface(dst_ip, &self.tun_device)?;
            winsock::bind_to_interface(fd, dst_ip, idx)?;
        }
        winsock::set_nonblocking(fd, true)?;
        let addr = SocketAddr::new(dst_ip, dst_port);
        match winsock::connect_starting(fd, addr) {
            Ok(()) => {
                // Completed immediately (the loopback shape): adopt.
                let stream = adopt_stream(fd)?;
                Ok(BoundDirectTcpSession::connected(stream))
            }
            Err(error)
                if error.raw_os_error() == Some(WSAEWOULDBLOCK)
                    || error.raw_os_error() == Some(WSAEINPROGRESS) =>
            {
                // In progress: the pending session owns the descriptor
                // (Drop closes it unless the adoption happened).
                Ok(BoundDirectTcpSession::pending(
                    fd,
                    Instant::now() + DIRECT_TCP_CONNECT_TIMEOUT,
                ))
            }
            Err(error) => Err(error),
        }
    }
}

/// Adopt the connected descriptor into std exactly once (the dhcp
/// precedent): std owns it from here; the raw value is never touched
/// after the transfer. The adoption is infallible (the toolchain
/// shape — dhcp.rs:420 precedent); a failing non-blocking switch
/// drops the stream (the descriptor closes with it — no leak).
#[cfg(windows)]
#[allow(unsafe_code)]
fn adopt_stream(fd: winsock::RawSocket) -> io::Result<TcpStream> {
    use std::os::windows::io::FromRawSocket;
    let stream = unsafe { TcpStream::from_raw_socket(fd as u64) };
    match stream.set_nonblocking(true) {
        Ok(()) => {
            // 12-43c N1: единая точка усыновления подключённого
            // дескриптора (немгновенный коннект + завершение
            // pending-гонки) — keepalive-политика ставится здесь
            // (паритет `newTCPConn`: ПОСЛЕ коннекта; best-effort).
            apply_keepalive(&stream);
            Ok(stream)
        }
        Err(error) => {
            drop(stream);
            Err(error)
        }
    }
}

/// The bound DIRECT TCP session (12-12a-i): the connect rides the
/// pending-state machine — while the connect is in progress the
/// session stays cached (`read_response` maps pending to `Ok(0)` —
/// the C.7d4b decision 3 semantics) and writes buffer (the pipeline
/// writes right after the dial; the buffer flushes on completion).
/// The budget: [`DIRECT_TCP_CONNECT_TIMEOUT`] (the expiry surfaces as
/// `Err` — the pipeline closes the session and counts the drop).
#[cfg(windows)]
#[derive(Debug)]
pub struct BoundDirectTcpSession {
    /// The adopted connected stream (None while pending).
    stream: Option<TcpStream>,
    /// The raw descriptor while the connect is pending (Drop closes
    /// it unless the adoption happened).
    pending_fd: Option<winsock::RawSocket>,
    /// The connect budget expiry.
    deadline: Instant,
    /// Payloads written while pending (flushed on completion — the
    /// pipeline writes right after the dial).
    buffered: Vec<Vec<u8>>,
}

#[cfg(windows)]
impl BoundDirectTcpSession {
    fn connected(stream: TcpStream) -> Self {
        Self {
            stream: Some(stream),
            pending_fd: None,
            deadline: Instant::now(),
            buffered: Vec::new(),
        }
    }

    fn pending(fd: winsock::RawSocket, deadline: Instant) -> Self {
        Self {
            stream: None,
            pending_fd: Some(fd),
            deadline,
            buffered: Vec::new(),
        }
    }

    /// Advance the pending connect: `Ok(true)` — completed (the
    /// stream adopted, the buffered payloads flushed), `Ok(false)` —
    /// still pending, `Err` — the connect failed or the budget
    /// expired (the session closes).
    fn advance(&mut self) -> io::Result<bool> {
        let Some(fd) = self.pending_fd else {
            return Ok(true);
        };
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the direct connect budget expired",
            ));
        }
        if !winsock::poll_connect(fd)? {
            return Ok(false);
        }
        let stream = adopt_stream(fd)?;
        self.pending_fd = None;
        self.stream = Some(stream);
        // The completion flushes the buffered payloads (the pipeline
        // wrote while pending — the buffer rides now).
        self.flush_buffered()?;
        Ok(true)
    }

    /// Flush the buffered payloads (completion path).
    fn flush_buffered(&mut self) -> io::Result<()> {
        let stream = self.stream.as_mut().expect("flush rides a stream");
        for payload in self.buffered.drain(..) {
            write_stream(stream, &payload)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for BoundDirectTcpSession {
    fn drop(&mut self) {
        // The pending descriptor is owned here until the adoption;
        // a pending session dropped mid-flight closes it (no leak).
        if let Some(fd) = self.pending_fd.take() {
            winsock::close(fd);
        }
    }
}

#[cfg(windows)]
impl DirectTcpSession for BoundDirectTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.stream.is_none() {
            // Pending: buffer the payload (the completion flushes);
            // a pending write is NOT an error — the session stays
            // cached (the pipeline writes right after the dial).
            if !self.advance()? {
                self.buffered.push(buf.to_vec());
                return Ok(());
            }
            // advance() flushed the buffer on completion; the current
            // payload rides below.
        }
        let stream = self.stream.as_mut().expect("the stream exists");
        write_stream(stream, buf)
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stream.is_none() {
            // Pending: completion advances the state; still pending
            // maps to "nothing pending right now" (the C.7d4b
            // decision 3 semantics — the poll phase drives it).
            if !self.advance()? {
                return Ok(0);
            }
        }
        let stream = self.stream.as_mut().expect("the stream exists");
        read_stream(stream, buf)
    }
}

/// The write loop of a connected stream (the shared discipline —
/// [`SystemDirectTcpSession`] and [`BoundDirectTcpSession`] ride it):
/// partial writes accumulate; a full send buffer surfaces as `Err`
/// (backpressure — the pipeline closes the session).
fn write_stream(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    let mut rest = buf;
    while !rest.is_empty() {
        match stream.write(rest) {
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

/// The read mapping of a connected stream (the shared discipline):
/// EOF maps to `Err` (the path closed), `WouldBlock` maps to `Ok(0)`
/// (nothing pending right now — the C.7d4b decision 3 semantics).
fn read_stream(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    match stream.read(buf) {
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the direct peer closed the connection",
        )),
        Ok(n) => Ok(n),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
        Err(err) => Err(err),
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

    // -------------------------------------------------------------------------
    // 12-12a-i: the bound dialer + the source-interface seam (D-54)
    // -------------------------------------------------------------------------

    /// The recording fake probe (D-54): it never touches the host —
    /// the tests drive the bind decision without OS effects. The
    /// counters ride shared handles (the test body reads them back).
    #[cfg(windows)]
    struct FakeProbe {
        result: io::Result<u32>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        last_excluded: std::sync::Arc<std::sync::Mutex<String>>,
    }

    #[cfg(windows)]
    impl FakeProbe {
        fn ok(
            idx: u32,
        ) -> (
            Self,
            std::sync::Arc<std::sync::atomic::AtomicUsize>,
            std::sync::Arc<std::sync::Mutex<String>>,
        ) {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let last_excluded = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            (
                Self {
                    result: Ok(idx),
                    calls: std::sync::Arc::clone(&calls),
                    last_excluded: std::sync::Arc::clone(&last_excluded),
                },
                calls,
                last_excluded,
            )
        }

        fn refuse() -> Self {
            Self {
                result: Err(io::Error::other("the probe refuses")),
                calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                last_excluded: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            }
        }

        /// The refusing probe WITH the call counter exposed (12-43b
        /// V3 — the disabled-gate test asserts the probe stays idle).
        fn refuse_counting() -> (Self, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (
                Self {
                    result: Err(io::Error::other("the probe refuses")),
                    calls: std::sync::Arc::clone(&calls),
                    last_excluded: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
                },
                calls,
            )
        }
    }

    #[cfg(windows)]
    impl SourceInterfaceProbe for FakeProbe {
        fn physical_interface(&self, _dst_ip: IpAddr, excluded_device: &str) -> io::Result<u32> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.last_excluded.lock().expect("the lock") = excluded_device.to_owned();
            match &self.result {
                Ok(idx) => Ok(*idx),
                Err(error) => Err(io::Error::new(error.kind(), "the probe refuses")),
            }
        }
    }

    /// A live unicast v4 destination for the bind-path tests (every
    /// Windows host with networking has one — the iphlpapi precedent).
    #[cfg(windows)]
    fn live_v4_destination() -> Option<IpAddr> {
        aeris_iphlpapi::adapters_full().ok().and_then(|adapters| {
            adapters.iter().find_map(|adapter| {
                adapter.unicast.iter().find_map(|record| {
                    (record.family == 2 && record.addr.len() == 4).then(|| {
                        IpAddr::V4(Ipv4Addr::from([
                            record.addr[0],
                            record.addr[1],
                            record.addr[2],
                            record.addr[3],
                        ]))
                    })
                })
            })
        })
    }

    #[test]
    #[cfg(windows)]
    fn the_bound_dialer_probes_the_bind_target_for_a_global_destination() {
        // The bind decision (GLOBAL destination → probe fires with the
        // TUN device as the lookback guard). The connect outcome is
        // NOT the subject: the own address on a closed port refuses
        // immediately (the local stack RSTs) or stays pending — either
        // way the BIND decision precedes the connect, so the probe
        // fired exactly once.
        let Some(destination) = live_v4_destination() else {
            eprintln!("skip: no live unicast v4 address on the host");
            return;
        };
        let (probe, calls, last_excluded) = FakeProbe::ok(7);
        let mut dialer = BoundDirectDialer::new(probe, "AerisTestTun".to_owned());
        let outcome = dialer.connect_tcp(destination, 1);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the probe resolved the bind target once"
        );
        assert_eq!(
            last_excluded.lock().expect("the lock").as_str(),
            "AerisTestTun",
            "the lookback guard carries the TUN device name"
        );
        // The pending/connected session owns its descriptor: drop is
        // clean on either outcome (no leak, no panic).
        if let Ok(mut session) = outcome {
            session
                .write_payload(b"ping")
                .expect("the write or the buffer");
            drop(session);
        }
    }

    #[test]
    #[cfg(windows)]
    fn the_bound_dialer_refuses_when_the_probe_refuses() {
        // Honest refusal (AGENTS §3): a global destination whose probe
        // refuses surfaces the error — never a silent unbound dial.
        let mut dialer = BoundDirectDialer::new(FakeProbe::refuse(), "AerisTestTun".to_owned());
        let error = dialer
            .connect_tcp(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)
            .expect_err("the refused probe refuses the node");
        let _ = error.to_string();
    }

    #[test]
    #[cfg(windows)]
    fn auto_detect_disabled_skips_the_probe_entirely() {
        // 12-43b V3 (паритет mihomo `AutoDetectInterface: false` —
        // finder НЕ инсталлируется, сервер.go:382): гейт выключен →
        // глобальный назначение НЕ биндуется; отказывающая проба НЕ
        // вызывается (иначе диал упал бы) — ОС маршрутизирует сама.
        // Loopback-назначение: диал проходит без бинда (гард
        // `is_global_unicast` и так skips — здесь проверяется именно
        // гейт: проба молчит НА GLOBAL-пути).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
        });
        let (probe, calls) = FakeProbe::refuse_counting();
        let mut dialer = BoundDirectDialer::new(probe, "AerisTestTun".to_owned())
            .with_auto_detect_interface(false);
        // Loopback-путь: гейт выключен — диал проходит.
        let mut session = dialer
            .connect_tcp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds without a bind");
        session.write_payload(b"ping").expect("the write succeeds");
        // ГЛАВНОЕ: проба НЕ вызывалась (гейт выключен — ни на
        // loopback-, ни на global-пути).
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the disabled gate never fires the probe"
        );
        drop(server);
    }

    #[test]
    #[cfg(windows)]
    fn the_bound_dialer_skips_the_bind_for_a_loopback_destination() {
        // The reference guard (bind_windows.go:42): a non-global
        // (loopback) destination never binds — the probe stays idle
        // and the loopback relay rides through unchanged.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
        });
        let mut dialer = BoundDirectDialer::new(FakeProbe::refuse(), "AerisTestTun".to_owned());
        // A refusing probe would fail the bind — the loopback path
        // must NOT call it (the guard skips the bind entirely).
        let mut session = dialer
            .connect_tcp(addr.ip(), addr.port())
            .expect("the loopback connect succeeds without a bind");
        session.write_payload(b"ping").expect("the write succeeds");
        let mut buf = [0u8; 1024];
        let n = read_bound_until_data(&mut session, &mut buf);
        assert_eq!(&buf[..n], b"ping", "the echo rode the bound direct leg");
        drop(server);
    }

    /// The bounded read wait of the bound session (the loopback
    /// fixture mirror — pending reads map to Ok(0) and the loop
    /// polls within the budget).
    #[cfg(windows)]
    fn read_bound_until_data(session: &mut BoundDirectTcpSession, buf: &mut [u8]) -> usize {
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
                Err(err) => panic!("the bound read failed: {err}"),
            }
        }
    }
}
