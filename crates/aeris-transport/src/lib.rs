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
        // Defensive channel-closed exit (J-class): the sender lives inside
        // `Control`, which outlives every `run()` borrow, so the watch can
        // never close while this future is polled. Kept so the future can
        // only ever terminate, never panic on a closed channel.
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
        //
        // J-class race-window double check: `run()` already cancels on the
        // stop signal, so this fires only when shutdown lands between the
        // connect completing and this check - a few-instruction window the
        // biased-select cancelled branch wins whenever shutdown precedes
        // completion, hence no deterministic test can target it.
        if self.stopped() {
            return Err(Error::Cancelled);
        }
        // J-class defensive mapping: a freshly connected socket is valid, so
        // `set_nodelay` cannot fail here.
        stream
            .set_nodelay(self.control.settings.tcp_nodelay)
            .map_err(|err| Error::Io(Operation::Connect, err.kind()))?;
        Ok(TcpConnection {
            stream,
            control: Arc::clone(&self.control),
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
                    // J (D-54): обе `?`-ветки ниже защитные — bind
                    // wildcard-адреса (UNSPECIFIED, порт 0) и UDP-connect
                    // на валидный unicast OS-ошибок не отбрасывают;
                    // ошибки прокидываются через io(), но детерминированно
                    // недостижимы.
                    let socket = UdpSocket::bind(wildcard).await?;
                    socket.connect(address).await?;
                    Ok::<_, std::io::Error>(socket)
                },
            )
            // J (D-54): ветка ошибки io() — защитная (внутренние отказы
            // bind/connect выше недостижимы).
            .await?;
        // Fail closed, as in `connect_tcp` (same J-class race-window double
        // check; the biased-select cancelled branch is the primary path).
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
        // Fail closed, as in `connect_tcp` (same J-class race-window double
        // check; the biased-select cancelled branch is the primary path).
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
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    /// Peer address of the underlying socket.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        self.socket
            .peer_addr()
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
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
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        self.stream
            .peer_addr()
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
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
            stream: self.stream,
            _permit: self._permit,
        }
    }
}

/// A streaming [`AsyncRead`] + [`AsyncWrite`] view of a transport TCP socket,
/// produced by [`TcpConnection::into_stream`].
///
/// It retains the connection's capacity permit. I/O delegates to the underlying
/// socket without the transport's per-operation deadline, which is appropriate
/// for long-lived streaming (TLS, proxy tunnels). See `into_stream` for the
/// shutdown/lifecycle contract.
pub struct TcpStreamHandle {
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
}

impl TcpStreamHandle {
    /// Local address of the underlying socket.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.stream
            .local_addr()
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }

    /// Peer address of the underlying socket.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        self.stream
            .peer_addr()
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
            .map_err(|err| Error::Io(Operation::Address, err.kind()))
    }
}

impl AsyncRead for TcpStreamHandle {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // `TcpStreamHandle` is Unpin (socket and permit are Unpin), so the
        // pinned projection is trivial.
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpStreamHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_shutdown(cx)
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
            // Defensive (J-class): the owned socket stays live for the
            // handle's lifetime, so the address query cannot fail here.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Display contract for every error variant (D-54 batch 3 slice 1).
    #[test]
    fn error_display_covers_every_variant() {
        assert_eq!(
            Error::InvalidSettings.to_string(),
            "invalid transport settings"
        );
        assert_eq!(Error::Cancelled.to_string(), "transport stopped");
        assert_eq!(
            Error::CapacityQueueFull.to_string(),
            "transport socket wait queue is full"
        );
        assert_eq!(
            Error::Timeout(Operation::Capacity).to_string(),
            "transport Capacity timed out"
        );
        assert_eq!(
            Error::Timeout(Operation::Receive).to_string(),
            "transport Receive timed out"
        );
        assert_eq!(
            Error::Io(Operation::Read, io::ErrorKind::UnexpectedEof).to_string(),
            "transport Read failed: UnexpectedEof"
        );
        assert_eq!(
            Error::Io(Operation::Send, io::ErrorKind::TimedOut).to_string(),
            "transport Send failed: TimedOut"
        );
        assert_eq!(
            Error::DatagramTooLarge.to_string(),
            "datagram exceeds transport payload limit"
        );
        assert_eq!(
            Error::ReceiveBufferTooSmall.to_string(),
            "UDP receive buffer too small"
        );
    }

    /// `reserve` fails closed with `Cancelled` when the capacity semaphore is
    /// closed underneath it (the shutdown race the public API cannot target
    /// deterministically - the biased-select cancelled branch wins there - so
    /// the contract is pinned at the `Control` level with a hand-built
    /// control plane).
    #[tokio::test]
    async fn reserve_reports_cancelled_when_capacity_is_closed() {
        let capacity = Arc::new(Semaphore::new(1));
        capacity.close();
        let control = Control {
            settings: Settings::default(),
            capacity,
            pending: Semaphore::new(1),
            stop: watch::channel(false).0,
        };
        assert!(
            matches!(control.reserve().await, Err(Error::Cancelled)),
            "closed capacity must surface as Cancelled, not a hang"
        );
    }

    /// Same fail-closed contract for the pending queue: capacity exhausted
    /// (so the fast path declines) and the pending semaphore closed underneath.
    #[tokio::test]
    async fn reserve_reports_cancelled_when_pending_queue_is_closed() {
        let capacity = Arc::new(Semaphore::new(1));
        let _held = capacity.acquire().await.expect("hold the only permit");
        let pending = Semaphore::new(1);
        pending.close();
        let control = Control {
            settings: Settings::default(),
            // Clone, not move: `_held` borrows the binding until drop.
            capacity: Arc::clone(&capacity),
            pending,
            stop: watch::channel(false).0,
        };
        assert!(
            matches!(control.reserve().await, Err(Error::Cancelled)),
            "closed pending queue must surface as Cancelled, not a hang"
        );
    }

    /// The waiting path converts pending exhaustion into `CapacityQueueFull`
    /// while the capacity wait stays bounded by `capacity_timeout`.
    #[tokio::test]
    async fn reserve_reports_queue_full_when_pending_is_exhausted() {
        let capacity = Arc::new(Semaphore::new(1));
        let _held = capacity.acquire().await.expect("hold the only permit");
        let control = Control {
            settings: Settings::default(),
            // Clone, not move: `_held` borrows the binding until drop.
            capacity: Arc::clone(&capacity),
            pending: Semaphore::new(0),
            stop: watch::channel(false).0,
        };
        assert!(matches!(
            control.reserve().await,
            Err(Error::CapacityQueueFull)
        ));
    }
}
