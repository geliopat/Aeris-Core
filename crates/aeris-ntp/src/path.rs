//! 12-6c — the exchange path seam: the service consumes an injected
//! path instead of binding its own socket (the slice boundary: «принять
//! чужой UDP-сокет/дайлер вместо собственного bind»).
//!
//! # Shape
//!
//! - [`NtpPath`] — the trait over the exchange mechanics (send one
//!   request datagram, receive one response datagram); async methods
//!   with an EXPLICIT `+ Send` future bound (RPIT — toolchain 1.100;
//!   `dyn` is NOT the form: the future chain implementation rides the
//!   documented injection point below);
//! - [`UdpPath`] — the plain implementation: a bound UDP socket
//!   (`send_to`/`recv` — the semantics identical to the pre-12-6c
//!   service bind).
//!
//! # Boundaries
//!
//! - The CHAINED path (the `dialer-proxy` setting) needs the
//!   production dial stack (the «document → node templates + TLS»
//!   composition — P3-E territory, stages 4-5). Until that
//!   composition lands, [`crate::service::spawn_with_path`] is the
//!   documented INJECTION POINT: the chain implementation of
//!   [`NtpPath`] over the production stack (`VlessTunDialer` /
//!   `connect_node_udp`) rides the composition slice — NO NTP stack
//!   is invented here (the `deferred_apply` discipline).
//! - The machine-side decision (refuse when `dialer-proxy` is set
//!   but the stack has not landed) rides the core owner
//!   (`aeris-core::ntp_runtime`) — this crate stays mechanics-only.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// The exchange path seam (12-6c): one request out, one response in.
///
/// The methods return `impl Future + Send` EXPLICITLY (RPIT): the
/// service task is generic over the path and must stay `Send` for
/// `tokio::spawn`. The plain path blocks until a datagram or error —
/// the exchange deadline rides the caller's timeout (`exchange_with`).
pub trait NtpPath: Send {
    /// Send one request datagram toward `server`.
    fn send_request(
        &mut self,
        server: SocketAddr,
        request: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Receive one response datagram.
    fn recv_response(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

/// The plain exchange path: a bound UDP socket (the pre-12-6c service
/// bind — `0.0.0.0:0`, ephemeral port; `send_to`/`recv` semantics).
pub struct UdpPath {
    socket: UdpSocket,
}

impl UdpPath {
    /// Bind the plain path (the service-side bind — identical to the
    /// pre-12-6c `spawn` bind semantics).
    ///
    /// # Errors
    ///
    /// [`io::Error`] when the OS rejects the bind (the service task
    /// exits cleanly on this path — the pre-12-6c semantics).
    pub async fn bind() -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind("0.0.0.0:0").await?,
        })
    }

    /// Wrap an existing bound socket (the caller owns the bind —
    /// test-friendly; the `exchange` docstring precedent).
    #[must_use]
    pub fn from_socket(socket: UdpSocket) -> Self {
        Self { socket }
    }
}

impl NtpPath for UdpPath {
    async fn send_request(&mut self, server: SocketAddr, request: &[u8]) -> io::Result<()> {
        // The send count is not part of the seam contract (the plain
        // path always sends the whole datagram or fails) — the body
        // discards it (the trait Output is `()`).
        self.socket.send_to(request, server).await?;
        Ok(())
    }

    async fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_path_binds_an_ephemeral_port() {
        // The plain path binds like the pre-12-6c service (hermetic:
        // loopback bind, no I/O beyond the bind itself).
        let path = UdpPath::bind().await.expect("bind");
        let addr = path.socket.local_addr().expect("local addr");
        assert!(
            addr.ip().is_loopback() || addr.ip().is_unspecified(),
            "{addr}"
        );
    }

    #[tokio::test]
    async fn udp_path_round_trips_a_datagram_over_loopback() {
        // The path mechanics over loopback: send one datagram,
        // receive it back (the peer echoes — hermetic, no NTP
        // semantics here; the exchange semantics ride the tests of
        // the crates above).
        let mut path = UdpPath::bind().await.expect("bind");
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");

        path.send_request(peer_addr, b"ping").await.expect("send");
        let (n, from) = peer.recv_from(&mut [0u8; 16]).await.expect("peer recv");
        assert_eq!(n, 4);
        // The source address: the path bound `0.0.0.0:0` — the OS picks
        // the loopback source for the 127.0.0.1 destination, so the
        // PORT is the stable identity (the full-address compare would
        // race the source-selection).
        let path_addr = path.socket.local_addr().expect("path addr");
        assert_eq!(from.port(), path_addr.port());

        // The reverse direction: the peer answers, the path receives.
        peer.send_to(b"pong", from).await.expect("answer");
        let mut buf = [0u8; 16];
        let n = path.recv_response(&mut buf).await.expect("recv");
        assert_eq!(&buf[..n], b"pong");
    }
}
