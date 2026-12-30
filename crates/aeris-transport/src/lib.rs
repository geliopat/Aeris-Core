#![forbid(unsafe_code)]

//! Explicit-address socket primitives. Routing and DNS policy are intentionally
//! outside this crate. No socket is opened by constructing a Transport.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, watch};

mod tfo_lazy;
pub use tfo_lazy::LazyTfoStream;

pub const MAX_UDP_PAYLOAD: usize = 65_507;
pub const UDP_RECEIVE_BUFFER: usize = 65_535;

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub max_sockets: usize,
    /// Maximum number of connect or bind requests waiting for a socket slot.
    /// Zero requires requests to obtain a slot immediately.
    pub max_pending_sockets: usize,
    pub capacity_timeout: Duration,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub tcp_nodelay: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_sockets: 256,
            max_pending_sockets: 256,
            capacity_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            tcp_nodelay: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Capacity,
    Connect,
    Bind,
    Read,
    Write,
    HalfClose,
    Receive,
    Send,
    Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSettings,
    Cancelled,
    CapacityQueueFull,
    Timeout(Operation),
    Io(Operation, io::ErrorKind),
    DatagramTooLarge,
    ReceiveBufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSettings => f.write_str("invalid transport settings"),
            Self::Cancelled => f.write_str("transport stopped"),
            Self::CapacityQueueFull => f.write_str("transport socket wait queue is full"),
            Self::Timeout(op) => write!(f, "transport {op:?} timed out"),
            Self::Io(op, kind) => write!(f, "transport {op:?} failed: {kind:?}"),
            Self::DatagramTooLarge => f.write_str("datagram exceeds transport payload limit"),
            Self::ReceiveBufferTooSmall => f.write_str("UDP receive buffer too small"),
        }
    }
}

impl std::error::Error for Error {}

struct Control {
    settings: Settings,
    capacity: Arc<Semaphore>,
    pending: Semaphore,
    stop: watch::Sender<bool>,
}

async fn cancelled(mut stop: watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

impl Control {
    async fn run<T>(
        &self,
        operation: Operation,
        timeout: Duration,
        future: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::select! {
            biased;
            () = cancelled(self.stop.subscribe()) => Err(Error::Cancelled),
            result = tokio::time::timeout(timeout, future) => {
                result.map_err(|_| Error::Timeout(operation))?
            }
        }
    }

    async fn io<T>(
        &self,
        operation: Operation,
        timeout: Duration,
        future: impl Future<Output = io::Result<T>>,
    ) -> Result<T, Error> {
        self.run(operation, timeout, async {
            future.await.map_err(|err| Error::Io(operation, err.kind()))
        })
        .await
    }

    async fn reserve(&self) -> Result<OwnedSemaphorePermit, Error> {
        self.run(Operation::Capacity, self.settings.capacity_timeout, async {
            match Arc::clone(&self.capacity).try_acquire_owned() {
                Ok(permit) => return Ok(permit),
                Err(TryAcquireError::Closed) => return Err(Error::Cancelled),
                Err(TryAcquireError::NoPermits) => {}
            }
            let _waiting = self.pending.try_acquire().map_err(|err| match err {
                TryAcquireError::Closed => Error::Cancelled,
                TryAcquireError::NoPermits => Error::CapacityQueueFull,
            })?;
            Arc::clone(&self.capacity)
                .acquire_owned()
                .await
                .map_err(|_| Error::Cancelled)
        })
        .await
    }

    async fn read_tcp(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        self.io(
            Operation::Read,
            self.settings.io_timeout,
            stream.read(buffer),
        )
        .await
    }

    async fn write_tcp(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        buffer: &[u8],
    ) -> Result<usize, Error> {
        self.io(
            Operation::Write,
            self.settings.io_timeout,
            stream.write(buffer),
        )
        .await
    }

    async fn shutdown_tcp(&self, stream: &mut (impl AsyncWrite + Unpin)) -> Result<(), Error> {
        self.io(
            Operation::HalfClose,
            self.settings.io_timeout,
            stream.shutdown(),
        )
        .await
    }
}

/// A shared transport lifecycle. The session limit counts open TCP streams,
/// bound UDP sockets and in-progress connection/bind attempts. Waiting
/// attempts share a separate bounded queue across all clones.
#[derive(Clone)]
pub struct Transport {
    control: Arc<Control>,
}

/// The bound-dial body (C7 12-40c — [`Transport::connect_tcp_bound`]):
/// the winsock boundary sequence on a dedicated blocking thread (the
/// completion poll grid is blocking), adopted into the tokio stream.
/// The adopted std stream rides the non-blocking mode (the
/// `aeris_winsock` adoption discipline — `from_std` registers it as-is).
#[cfg(windows)]
async fn bound_connect(
    address: SocketAddr,
    if_index: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let std_stream = tokio::task::spawn_blocking(move || {
        aeris_winsock::dial_bound(address, if_index, std::time::Instant::now() + timeout)
    })
    .await
    .map_err(|_| io::Error::other("the bound dial task failed"))?;
    TcpStream::from_std(std_stream?)
}

/// The non-Windows refusal shape (the facade stays uniform; the bind
/// mechanics are Windows-only — Aeris ships Windows).
#[cfg(not(windows))]
async fn bound_connect(
    _address: SocketAddr,
    _if_index: u32,
    _timeout: Duration,
) -> io::Result<TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the outgoing-interface bind requires Windows",
    ))
}

impl Transport {
    pub fn new(settings: Settings) -> Result<Self, Error> {
        let valid_timeout = |d: Duration| !d.is_zero() && d <= Duration::from_secs(86_400);
        if !(1..=65_536).contains(&settings.max_sockets)
            || settings.max_pending_sockets > 65_536
            || !valid_timeout(settings.capacity_timeout)
            || !valid_timeout(settings.connect_timeout)
            || !valid_timeout(settings.io_timeout)
        {
            return Err(Error::InvalidSettings);
        }
        let (stop, _) = watch::channel(false);
        Ok(Self {
            control: Arc::new(Control {
                settings,
                capacity: Arc::new(Semaphore::new(settings.max_sockets)),
                pending: Semaphore::new(settings.max_pending_sockets),
                stop,
            }),
        })
    }

    /// Stops new and pending operations on all clones. Owners must drop their
    /// idle socket handles to release OS resources. This is not a Kill Switch.
    pub fn shutdown(&self) {
        self.control.stop.send_replace(true);
        self.control.capacity.close();
        self.control.pending.close();
    }

    /// Whether the transport is stopped. Used to fail closed when a resource
    /// was acquired just before shutdown completed.
    fn stopped(&self) -> bool {
        *self.control.stop.borrow()
    }

    pub async fn connect_tcp(&self, address: SocketAddr) -> Result<TcpConnection, Error> {
        let permit = self.control.reserve().await?;
        let stream = self
            .control
            .io(
                Operation::Connect,
                self.control.settings.connect_timeout,
                TcpStream::connect(address),
            )
            .await?;
        // Fail closed: a transport that stopped while the socket was being
        // established must not hand out a handle that can never do I/O. The
        // stream and its capacity permit are released on this path.
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        stream
            .set_nodelay(self.control.settings.tcp_nodelay)
            .map_err(|err| Error::Io(Operation::Connect, err.kind()))?;
        // 12-43c N1: процесс-глобальная keepalive-политика на plain-пути
        // (паритет Go `newTCPConn` @ `tcpsock.go:288-305` — опции
        // после коннекта; best-effort: ошибки НЕ PROPAGATE; токио-стрим
        // несёт `AsRawSocket` нативно — дескриптор заимствуется, владение
        // остаётся у стрима). Bound/TFO пути покрыты внутри
        // `aeris_winsock::dial_bound`/`dial_tfo`.
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            aeris_winsock::apply_tcp_keepalive(stream.as_raw_socket() as usize);
        }
        Ok(TcpConnection {
            stream,
            control: Arc::clone(&self.control),
            _permit: permit,
        })
    }

    /// Connect with the outgoing-interface bind (C7 12-40c — parity mihomo
    /// `component/dialer` control callback `dialer.go:206-210` +
    /// `bind_windows.go:15-37`): the SAME capacity/timeout/lifecycle
    /// accounting as [`Self::connect_tcp`], but the socket is created and
    /// bound (`IP_UNICAST_IF`) BEFORE the connect via the winsock boundary
    /// ([`aeris_winsock::dial_bound`]).
    ///
    /// The bound dial runs on a dedicated blocking thread (the completion
    /// poll grid is blocking — the `direct_leg` discipline) with the budget
    /// equal to `connect_timeout`; shutdown/cancellation does NOT interrupt
    /// the in-flight blocking dial — the budget bounds it, and the capacity
    /// permit releases with the awaiting future.
    ///
    /// # Errors
    /// Non-Windows hosts: [`Error::Io`] with [`io::ErrorKind::Unsupported`]
    /// (the bind mechanics are Windows-only — Aeris ships Windows).
    pub async fn connect_tcp_bound(
        &self,
        address: SocketAddr,
        if_index: u32,
    ) -> Result<TcpConnection, Error> {
        let permit = self.control.reserve().await?;
        let timeout = self.control.settings.connect_timeout;
        let stream = self
            .control
            .io(
                Operation::Connect,
                timeout,
                bound_connect(address, if_index, timeout),
            )
            .await?;
        // The stopped-check discipline mirrors connect_tcp: a transport
        // that stopped while the socket was being established must not
        // hand out a handle that can never do I/O.
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        stream
            .set_nodelay(self.control.settings.tcp_nodelay)
            .map_err(|err| Error::Io(Operation::Connect, err.kind()))?;
        Ok(TcpConnection {
            stream,
            control: Arc::clone(&self.control),
            _permit: permit,
        })
    }

    /// The lazy TCP Fast Open connect (C7 tfo consumption — срез 12-40d;
    /// parity mihomo `component/dialer/tfo.go`): the dial is DEFERRED to
    /// the first non-empty write — the written bytes ride the
    /// `ConnectEx` early-data slot ([`LazyTfoStream`] parity matrix).
    /// The handle TYPE stays [`TcpStreamHandle`] (the lazy variant is
    /// internal — zero cascade above the transport boundary).
    ///
    /// The capacity permit is acquired AT CREATION (the socket budget
    /// is committed upfront; it releases with the handle). The
    /// deferred dial itself is NOT wired to the stop signal — the
    /// documented boundary: shutdown drops the session → the handle
    /// drops → the blocking dial task ends within its reference budget
    /// (5s — [`LazyTfoStream::timeout`], the `DefaultTCPTimeout`
    /// parity) and the socket closes with it.
    ///
    /// TCP_NODELAY is unconditional on the TFO path (the reference
    /// `tfo_windows.go:76-79` sets it regardless of settings — parity
    /// over the house `tcp_nodelay` knob; the documented deviation).
    ///
    /// # Errors
    /// [`Error::Cancelled`] when the transport stopped at creation;
    /// the dial failures themselves surface lazily on the first write
    /// (the `Fallback=false` propagation parity).
    pub async fn connect_tcp_tfo(
        &self,
        address: SocketAddr,
        if_index: Option<u32>,
    ) -> Result<TcpStreamHandle, Error> {
        let permit = self.control.reserve().await?;
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        // The deadline от создания обёртки (паритет tfo.go:129 —
        // свежий контекст с DefaultTCPTimeout).
        let deadline = std::time::Instant::now() + LazyTfoStream::timeout();
        Ok(TcpStreamHandle {
            inner: HandleInner::Tfo(LazyTfoStream::new(address, if_index, deadline)),
            _permit: permit,
        })
    }

    /// Connects a UDP socket to `address` (`connect(2)` semantics: every
    /// datagram is exchanged only with that peer). Used by the KCP transport
    /// family (mihomo `transport/mkcp` dial path), which needs a connected
    /// socket rather than the bound socket of [`Self::bind_udp`].
    pub async fn connect_udp(&self, address: SocketAddr) -> Result<UdpConnection, Error> {
        let permit = self.control.reserve().await?;
        let socket = self
            .control
            .io(
                Operation::Connect,
                self.control.settings.connect_timeout,
                async {
                    // Bind a wildcard socket of the target family (IPv4 and
                    // IPv6 peers both supported), then connect it.
                    let wildcard = if address.is_ipv6() {
                        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0u16))
                    } else {
                        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0u16))
                    };
                    let socket = UdpSocket::bind(wildcard).await?;
                    socket.connect(address).await?;
                    Ok::<_, std::io::Error>(socket)
                },
            )
            .await?;
        // Fail closed, as in `connect_tcp`.
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        Ok(UdpConnection {
            socket,
            control: Arc::clone(&self.control),
            _permit: permit,
        })
    }

    pub async fn bind_udp(&self, address: SocketAddr) -> Result<UdpConnection, Error> {
        let permit = self.control.reserve().await?;
        let socket = self
            .control
            .io(
                Operation::Bind,
                self.control.settings.connect_timeout,
                UdpSocket::bind(address),
            )
            .await?;
        // Fail closed, as in `connect_tcp`.
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        Ok(UdpConnection {
            socket,
            control: Arc::clone(&self.control),
            _permit: permit,
        })
    }
}

/// A streaming view of a connected transport UDP socket, produced by
/// [`UdpConnection::into_stream`]. Used by datagram-oriented transport
/// families (KCP/mKCP) that need the raw socket for their own reader/flush
/// loops instead of the per-operation datagram API of [`UdpConnection`].
///
/// It retains the connection's capacity permit, mirroring
/// [`TcpStreamHandle`]: the permit is released when the handle is dropped.
/// The per-operation transport I/O deadline is intentionally **not** applied
/// (a KCP connection is long-lived and legitimately idle); the transport's
/// shutdown contract is unchanged.
pub struct UdpStreamHandle {
    socket: Arc<UdpSocket>,
    _permit: OwnedSemaphorePermit,
}

impl UdpStreamHandle {
    /// A shared clone of the underlying connected socket.
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// Local address of the underlying socket.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.socket
            .local_addr()
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    /// Peer address of the underlying socket.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        self.socket
            .peer_addr()
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }
}

pub struct TcpConnection {
    stream: TcpStream,
    control: Arc<Control>,
    _permit: OwnedSemaphorePermit,
}

impl TcpConnection {
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.stream
            .local_addr()
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        self.stream
            .peer_addr()
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    /// May return fewer bytes than requested. A nonempty buffer and zero bytes
    /// read means EOF. No automatic replay, reconnection or fallback occurs.
    pub async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        self.control.read_tcp(&mut self.stream, buffer).await
    }

    /// One partial write; caller advances by the returned byte count.
    pub async fn write(&mut self, buffer: &[u8]) -> Result<usize, Error> {
        self.control.write_tcp(&mut self.stream, buffer).await
    }

    pub async fn shutdown_write(&mut self) -> Result<(), Error> {
        self.control.shutdown_tcp(&mut self.stream).await
    }

    /// Borrow independent read and write halves for full-duplex I/O. Both
    /// halves use the connection's existing capacity slot and stop signal.
    pub fn split(&mut self) -> (TcpReader<'_>, TcpWriter<'_>) {
        let (reader, writer) = self.stream.split();
        (
            TcpReader {
                reader,
                control: &self.control,
            },
            TcpWriter {
                writer,
                control: &self.control,
            },
        )
    }

    /// Consume the connection and return a streaming [`AsyncRead`] +
    /// [`AsyncWrite`] handle for long-lived use (for example a TLS upgrade by a
    /// protocol layer).
    ///
    /// The capacity permit is retained, so the session still counts against the
    /// transport's socket limit and is released when the handle is dropped.
    ///
    /// The per-operation transport I/O deadline is intentionally **not** applied
    /// to this handle: it is meant for streaming connections, where a fixed
    /// per-read deadline would wrongly terminate idle-but-valid sessions. The
    /// transport's shutdown contract is unchanged — shutdown stops new and
    /// pending operations and owners drop idle handles; an already-active
    /// streaming handle is released by its owner dropping it, exactly as with
    /// [`TcpConnection`].
    #[must_use]
    pub fn into_stream(self) -> TcpStreamHandle {
        TcpStreamHandle {
            inner: HandleInner::Established(self.stream),
            _permit: self._permit,
        }
    }
}

/// The inner stream of [`TcpStreamHandle`]: an established socket or
/// the lazy TFO dial (C7 tfo — срез 12-40d). The lazy variant keeps
/// the handle TYPE unchanged (zero cascade into the `TransportStream`
/// variants above the transport boundary).
enum HandleInner {
    Established(TcpStream),
    /// The deferred ConnectEx dial (the [`LazyTfoStream`] parity
    /// matrix: the dial happens on the first non-empty write; the
    /// written bytes ride the early-data slot).
    Tfo(LazyTfoStream),
}

/// A streaming [`AsyncRead`] + [`AsyncWrite`] view of a transport TCP socket,
/// produced by [`TcpConnection::into_stream`] or by
/// [`Transport::connect_tcp_tfo`] (the lazy TFO dial — C7 tfo, срез
/// 12-40d; the handle TYPE is unchanged by the lazy variant).
///
/// It retains the connection's capacity permit. I/O delegates to the underlying
/// socket without the transport's per-operation deadline, which is appropriate
/// for long-lived streaming (TLS, proxy tunnels). See `into_stream` for the
/// shutdown/lifecycle contract.
pub struct TcpStreamHandle {
    inner: HandleInner,
    _permit: OwnedSemaphorePermit,
}

impl TcpStreamHandle {
    /// Local address of the underlying socket. The lazy TFO variant
    /// answers `None` until the deferred dial completes (the
    /// reference empty-addr shape — `tfo.go:70-75`).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        match &self.inner {
            HandleInner::Established(stream) => stream
                .local_addr()
                .map_err(|err| Error::Io(Operation::Address, err.kind())),
            HandleInner::Tfo(lazy) => lazy
                .local_addr()
                .ok_or(Error::Io(Operation::Address, io::ErrorKind::NotConnected)),
        }
    }

    /// Peer address of the underlying socket. The lazy TFO variant
    /// answers the dial target upfront (strictly more honest than the
    /// reference empty `TCPAddr` — `tfo.go:77-82`).
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        match &self.inner {
            HandleInner::Established(stream) => stream
                .peer_addr()
                .map_err(|err| Error::Io(Operation::Address, err.kind())),
            HandleInner::Tfo(lazy) => Ok(lazy.peer_addr()),
        }
    }
}

impl AsyncRead for TcpStreamHandle {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // `TcpStreamHandle` is Unpin (the inner variants and the permit
        // are Unpin), so the pinned projection is trivial.
        let this = self.get_mut();
        match &mut this.inner {
            HandleInner::Established(stream) => Pin::new(stream).poll_read(cx, buf),
            HandleInner::Tfo(lazy) => Pin::new(lazy).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TcpStreamHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match &mut this.inner {
            HandleInner::Established(stream) => Pin::new(stream).poll_write(cx, buf),
            HandleInner::Tfo(lazy) => Pin::new(lazy).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            HandleInner::Established(stream) => Pin::new(stream).poll_flush(cx),
            HandleInner::Tfo(lazy) => Pin::new(lazy).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.inner {
            HandleInner::Established(stream) => Pin::new(stream).poll_shutdown(cx),
            HandleInner::Tfo(lazy) => Pin::new(lazy).poll_shutdown(cx),
        }
    }
}

/// Read side of a borrowed TCP connection.
pub struct TcpReader<'a> {
    reader: ReadHalf<'a>,
    control: &'a Control,
}

impl TcpReader<'_> {
    /// Reads up to the buffer length. Zero with a nonempty buffer means EOF.
    pub async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        self.control.read_tcp(&mut self.reader, buffer).await
    }
}

/// Write side of a borrowed TCP connection.
pub struct TcpWriter<'a> {
    writer: WriteHalf<'a>,
    control: &'a Control,
}

impl TcpWriter<'_> {
    /// One partial write; caller advances by the returned byte count.
    pub async fn write(&mut self, buffer: &[u8]) -> Result<usize, Error> {
        self.control.write_tcp(&mut self.writer, buffer).await
    }

    /// Closes the write side while leaving the read side available.
    pub async fn shutdown_write(&mut self) -> Result<(), Error> {
        self.control.shutdown_tcp(&mut self.writer).await
    }
}

pub struct UdpConnection {
    socket: UdpSocket,
    control: Arc<Control>,
    _permit: OwnedSemaphorePermit,
}

impl UdpConnection {
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.socket
            .local_addr()
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    pub async fn send_to(&self, buffer: &[u8], address: SocketAddr) -> Result<usize, Error> {
        if buffer.len() > MAX_UDP_PAYLOAD {
            return Err(Error::DatagramTooLarge);
        }
        self.control
            .io(
                Operation::Send,
                self.control.settings.io_timeout,
                self.socket.send_to(buffer, address),
            )
            .await
    }

    /// Caller-provided full-size buffer avoids silent truncation of normal UDP
    /// datagrams. IPv6 jumbograms are not supported by this initial interface.
    pub async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), Error> {
        if buffer.len() < UDP_RECEIVE_BUFFER {
            return Err(Error::ReceiveBufferTooSmall);
        }
        self.control
            .io(
                Operation::Receive,
                self.control.settings.io_timeout,
                self.socket.recv_from(buffer),
            )
            .await
    }

    /// Consume the connection and return a [`UdpStreamHandle`] for
    /// long-lived streaming over the socket (datagram transport families).
    ///
    /// The capacity permit is retained, so the socket still counts against
    /// the transport's socket limit and is released when the handle is
    /// dropped. The per-operation transport I/O deadline is intentionally
    /// **not** applied to the handle (mirrors [`TcpConnection::into_stream`]).
    #[must_use]
    pub fn into_stream(self) -> UdpStreamHandle {
        UdpStreamHandle {
            socket: Arc::new(self.socket),
            _permit: self._permit,
        }
    }
}
