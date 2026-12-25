//! D-54 batch 3 slice 1: the connected-datagram surface (`connect_udp`), the
//! streaming UDP handle (`bind_udp`/`connect_udp` -> `UdpStreamHandle`,
//! `socket`/`local_addr`/`peer_addr` accessors, permit retention), and the
//! IPv6 loopback environment gate mirroring tests/loopback.rs.

use aeris_transport::{Error, Operation, Settings, Transport, UDP_RECEIVE_BUFFER};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn loopback_v6() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

fn settings() -> Settings {
    Settings {
        max_sockets: 4,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    }
}

/// Loopback echo peer: reflects every datagram back to its sender. The task
/// ends when its socket errors (owner dropped at test end).
async fn spawn_udp_echo(bind_address: SocketAddr) -> SocketAddr {
    let socket = UdpSocket::bind(bind_address).await.expect("echo bind");
    let address = socket.local_addr().expect("echo address");
    tokio::spawn(async move {
        let mut buffer = [0u8; UDP_RECEIVE_BUFFER];
        while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
            if socket.send_to(&buffer[..size], peer).await.is_err() {
                break;
            }
        }
    });
    address
}

/// UDP loopback delivery probe (D-54 environment gate). Some hosts carry a
/// degraded IPv6 stack (leftover third-party TUN/filter drivers): v6
/// sockets and connects succeed, but loopback datagrams never arrive
/// (observed on the development host, 2026-12-25 - bind/connect/send all
/// OK, self-receive times out). The probe exchanges one datagram with the
/// socket itself so the round-trip phase skips with an explicit note on
/// such hosts and runs unchanged on healthy environments (CI). The probe
/// isolates OS availability from the transport code under test.
async fn udp6_loopback_delivers() -> bool {
    let socket = match UdpSocket::bind(loopback_v6()).await {
        Ok(socket) => socket,
        Err(_) => return false,
    };
    let address = match socket.local_addr() {
        Ok(address) => address,
        Err(_) => return false,
    };
    if socket.send_to(b"probe", address).await.is_err() {
        return false;
    }
    let mut buffer = [0u8; 8];
    matches!(
        tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buffer)).await,
        Ok(Ok(_))
    )
}

/// `connect_udp` hands out a connected socket: sends reach the peer, receives
/// only answer that peer (IPv4 path of the wildcard-family selection).
#[tokio::test]
async fn connect_udp_round_trip_v4() {
    let echo = spawn_udp_echo(loopback()).await;
    let transport = Transport::new(settings()).expect("transport");
    let connection = transport.connect_udp(echo).await.expect("connect udp");
    assert!(connection.local_addr().expect("local").is_ipv4());
    // Connected socket: send_to targets the connected peer.
    assert_eq!(connection.send_to(b"ping", echo).await.expect("send"), 4);
    let mut buffer = vec![0; UDP_RECEIVE_BUFFER];
    let (size, from) =
        tokio::time::timeout(Duration::from_secs(3), connection.recv_from(&mut buffer))
            .await
            .expect("recv deadline")
            .expect("recv");
    assert_eq!(&buffer[..size], b"ping");
    assert_eq!(from, echo);
}

/// IPv6 path of the wildcard-family selection in `connect_udp`. Two phases
/// with separate environment gates: phase 1 (wildcard branch + connected
/// semantics setup) runs wherever the stack accepts IPv6 sockets; the round
/// trip additionally needs loopback datagram delivery, which degraded
/// stacks can drop even when sockets and connects succeed.
#[tokio::test]
async fn connect_udp_round_trip_v6() {
    if UdpSocket::bind(loopback_v6()).await.is_err() {
        eprintln!("SKIP: IPv6 sockets unavailable in this environment");
        return;
    }
    let echo = spawn_udp_echo(loopback_v6()).await;
    let transport = Transport::new(settings()).expect("transport");
    let connection = transport.connect_udp(echo).await.expect("connect udp v6");
    assert!(connection.local_addr().expect("local").is_ipv6());
    if !udp6_loopback_delivers().await {
        eprintln!("SKIP: IPv6 loopback delivery broken (connect path still covered)");
        return;
    }
    assert_eq!(connection.send_to(b"ping6", echo).await.expect("send"), 5);
    let mut buffer = vec![0; UDP_RECEIVE_BUFFER];
    let (size, from) =
        tokio::time::timeout(Duration::from_secs(3), connection.recv_from(&mut buffer))
            .await
            .expect("recv deadline")
            .expect("recv");
    assert_eq!(&buffer[..size], b"ping6");
    assert_eq!(from, echo);
}

/// A bound socket's streaming handle shares the one OS socket through
/// `socket()`, and `local_addr` reports the bound endpoint.
#[tokio::test]
async fn bound_udp_into_stream_shares_the_socket() {
    let transport = Transport::new(settings()).expect("transport");
    let connection = transport.bind_udp(loopback()).await.expect("bind udp");
    let address = connection.local_addr().expect("bound address");
    let handle = connection.into_stream();
    // socket() hands out a usable shared clone of the same endpoint.
    let socket = handle.socket();
    assert_eq!(socket.local_addr().expect("clone local"), address);
    assert_eq!(handle.local_addr().expect("handle local"), address);
    // Exchange through the clone proves the Arc shares the one OS socket.
    let peer = UdpSocket::bind(loopback()).await.expect("peer bind");
    let peer_address = peer.local_addr().expect("peer address");
    socket
        .send_to(b"via-clone", peer_address)
        .await
        .expect("send via clone");
    let mut buffer = [0u8; 64];
    let (size, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
        .await
        .expect("recv deadline")
        .expect("recv");
    assert_eq!(&buffer[..size], b"via-clone");
    assert_eq!(from, address);
}

/// A connected socket's streaming handle exposes the peer address, and the
/// shared clone keeps the connected semantics (send to the peer, receive its
/// answers).
#[tokio::test]
async fn connected_udp_into_stream_exposes_the_peer() {
    let echo = spawn_udp_echo(loopback()).await;
    let transport = Transport::new(settings()).expect("transport");
    let connection = transport.connect_udp(echo).await.expect("connect udp");
    let handle = connection.into_stream();
    assert_eq!(handle.peer_addr().expect("peer"), echo);
    assert!(handle.local_addr().expect("local").is_ipv4());
    let socket = handle.socket();
    socket.send_to(b"stream", echo).await.expect("send");
    let mut buffer = [0u8; 64];
    let (size, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .expect("recv deadline")
        .expect("recv");
    assert_eq!(&buffer[..size], b"stream");
}

/// The streaming handle retains the connection's capacity permit, mirroring
/// the TCP contract: a second bind is bounded by the short capacity timeout
/// instead of succeeding.
#[tokio::test]
async fn udp_stream_handle_retains_capacity_permit() {
    let transport = Transport::new(Settings {
        max_sockets: 1,
        capacity_timeout: Duration::from_millis(100),
        ..settings()
    })
    .expect("transport");
    let connection = transport.bind_udp(loopback()).await.expect("bind udp");
    let _handle = connection.into_stream();
    let second =
        tokio::time::timeout(Duration::from_millis(500), transport.bind_udp(loopback())).await;
    match second {
        Err(_elapsed) => panic!("second bind should have been bounded, not hung"),
        Ok(result) => assert!(
            matches!(result, Err(Error::Timeout(Operation::Capacity))),
            "expected Capacity timeout while the streaming handle holds the permit"
        ),
    }
}
