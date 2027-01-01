//! Loopback harness: a fake SOCKS5 server speaks the reference grammar
//! over real TCP/UDP sockets; the client side is the crate handshake.
//! No external network - everything is 127.0.0.1 loopback.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use aeris_socks5::{
    ErrorKind, Socks5Address, Socks5User, decode_udp_packet, encode_udp_packet, handshake_connect,
    handshake_udp_associate, relay_destination,
};

/// Server-side greeting + method selection mirroring the reference:
/// reads the FULL greeting `{VER, NMETHODS, METHODS...}` (the reference
/// `ServerHandshake` consumes all three fields - partial reads desync the
/// stream), selects the method, and runs the RFC 1929 sub-negotiation
/// (version byte FIRST, then `{ULEN, USER, PLEN, PASS}`).
async fn server_greet<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    allow_password: bool,
) -> aeris_socks5::Result<()> {
    let mut ver = [0u8; 1];
    stream.read_exact(&mut ver).await.map_err(io_err)?;
    if ver[0] != 5 {
        return Err(aeris_socks5::Error::new(
            ErrorKind::BadVersion,
            "client version",
        ));
    }
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await.map_err(io_err)?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await.map_err(io_err)?;

    let method = if allow_password { 0x02 } else { 0x00 };
    stream
        .write_all(&[5, method])
        .await
        .map_err(|_| aeris_socks5::Error::new(ErrorKind::Io, "write"))?;
    if method == 0x02 {
        // RFC 1929: {1, ULEN, USER, PLEN, PASS} -> {1, STATUS=0}.
        let mut auth_ver = [0u8; 1];
        stream.read_exact(&mut auth_ver).await.map_err(io_err)?;
        if auth_ver[0] != 1 {
            return Err(aeris_socks5::Error::new(
                ErrorKind::AuthFailed,
                "client auth version",
            ));
        }
        let mut ulen = [0u8; 1];
        stream.read_exact(&mut ulen).await.map_err(io_err)?;
        let mut user = vec![0u8; ulen[0] as usize];
        stream.read_exact(&mut user).await.map_err(io_err)?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await.map_err(io_err)?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await.map_err(io_err)?;
        stream.write_all(&[1, 0]).await.map_err(io_err)?;
    }
    Ok(())
}

/// Server-side reply frame: {VER, REP=0, RSV, BND.ADDR}.
async fn server_reply_ok<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    bind: &Socks5Address,
) -> aeris_socks5::Result<()> {
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await.map_err(io_err)?;
    // head = {VER, CMD, RSV}; the address bytes follow (drain them).
    let atyp = {
        let mut a = [0u8; 1];
        stream.read_exact(&mut a).await.map_err(io_err)?;
        a[0]
    };
    let body_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            // The length byte is consumed HERE, so the body holds exactly
            // `len` domain bytes + port (double-counting desyncs by 1).
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(io_err)?;
            len[0] as usize
        }
        _ => {
            return Err(aeris_socks5::Error::new(
                ErrorKind::AddressTypeNotSupported,
                "client atyp",
            ));
        }
    };
    let mut body = vec![0u8; body_len + 2];
    stream.read_exact(&mut body).await.map_err(io_err)?;

    let mut reply = vec![5, 0, 0];
    reply.extend_from_slice(&bind.encode());
    stream.write_all(&reply).await.map_err(io_err)?;
    Ok(())
}

fn io_err<E: std::fmt::Debug>(e: E) -> aeris_socks5::Error {
    let _ = e;
    aeris_socks5::Error::new(ErrorKind::Io, "server stream error")
}

/// Spawn a server that accepts one connection, greets, replies OK to the
/// request, then echoes payload bytes back (TCP relay simulation).
async fn spawn_echo_server(
    allow_password: bool,
    bind: Socks5Address,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<aeris_socks5::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.map_err(io_err)?;
        server_greet(&mut stream, allow_password).await?;
        server_reply_ok(&mut stream, &bind).await?;
        // Raw relay: echo everything back until EOF.
        let mut buf = [0u8; 1024];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    });
    (addr, handle)
}

#[tokio::test]
async fn connect_no_auth_domain_target() {
    let bind = Socks5Address::parse("127.0.0.1:8080").unwrap();
    let (server_addr, server) = spawn_echo_server(false, bind.clone()).await;

    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    let target = Socks5Address::parse("example.com:443").unwrap();
    let reply = handshake_connect(&mut stream, &target, None).await.unwrap();
    assert_eq!(reply, bind);

    // Post-handshake the stream is raw bytes: echo check.
    stream.write_all(b"relay-payload").await.unwrap();
    let mut echoed = [0u8; 13];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"relay-payload");

    drop(stream);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn connect_with_password_auth() {
    let bind = Socks5Address::parse("127.0.0.1:9090").unwrap();
    let (server_addr, server) = spawn_echo_server(true, bind).await;

    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    let user = Socks5User::new("alice", "s3cret").unwrap();
    let target = Socks5Address::parse("198.51.100.7:80").unwrap();
    let reply = handshake_connect(&mut stream, &target, Some(&user))
        .await
        .unwrap();
    assert_eq!(reply.port, 9090);
    drop(stream);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn server_rejects_auth_when_client_has_no_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Server demands password auth; client offers none. Full greeting
        // read (VER + NMETHODS + METHODS) - partial reads desync.
        let mut ver = [0u8; 1];
        stream.read_exact(&mut ver).await.unwrap();
        let mut nmethods = [0u8; 1];
        stream.read_exact(&mut nmethods).await.unwrap();
        let mut methods = vec![0u8; nmethods[0] as usize];
        stream.read_exact(&mut methods).await.unwrap();
        stream.write_all(&[5, 0x02]).await.unwrap();
        // Client will error out and drop; read will fail - ignore.
        let _ = stream.read(&mut [0u8; 16]).await;
    });

    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    let target = Socks5Address::parse("example.com:80").unwrap();
    let err = handshake_connect(&mut stream, &target, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn server_reply_nonzero_rep_is_typed_error() {
    // Divergence test (documented): the reference ignores REP; Aeris
    // rejects it with ErrorKind::ServerReply carrying the code.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        server_greet(&mut stream, false).await.unwrap();
        // Drain the FULL request frame (head + address) - partial reads
        // desync the stream.
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await.unwrap();
        let _target = aeris_socks5::Socks5Address::decode_async(&mut stream)
            .await
            .unwrap();
        // Reply REP=5 (connection refused) + dummy bind.
        let bind = aeris_socks5::Socks5Address::parse("0.0.0.0:0").unwrap();
        let mut reply = vec![5, 5, 0];
        reply.extend_from_slice(&bind.encode());
        stream.write_all(&reply).await.unwrap();
        // Keep the stream alive until the client is done (close with
        // unread data would RST the reply away).
        let mut drain = [0u8; 64];
        while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
    });

    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    let target = aeris_socks5::Socks5Address::parse("example.com:80").unwrap();
    let err = handshake_connect(&mut stream, &target, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ServerReply(5));
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn connect_reply_domain_bind_is_decoded() {
    // Regression: a DOMAIN-hosted BND.ADDR in the reply used to
    // double-count the length byte in `decode_async` (the byte is consumed
    // by its OWN read) - the handshake then ate one byte too many and hung
    // waiting for the port bytes.
    let bind = Socks5Address::parse("relay.example:1080").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let bind_for_server = bind.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        server_greet(&mut stream, false).await.unwrap();
        // Drain the request frame (head + domain address).
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await.unwrap();
        let _target = aeris_socks5::Socks5Address::decode_async(&mut stream)
            .await
            .unwrap();
        // Reply REP=0 with the DOMAIN bind.
        let mut reply = vec![5, 0, 0];
        reply.extend_from_slice(&bind_for_server.encode());
        stream.write_all(&reply).await.unwrap();
        // Keep the stream alive until the client drops it.
        let mut drain = [0u8; 64];
        while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
    });

    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    let target = aeris_socks5::Socks5Address::parse("example.com:80").unwrap();
    let reply = handshake_connect(&mut stream, &target, None).await.unwrap();
    assert_eq!(reply, bind);
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn udp_associate_unspecified_reply_substitution() {
    // Server replies 0.0.0.0:<port> -> relay destination substitutes the
    // server IP (reference `bindUDPAddr.IP.IsUnspecified()` branch).
    let server_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        server_greet(&mut stream, false).await.unwrap();
        let bind = Socks5Address::parse("0.0.0.0:39000").unwrap();
        server_reply_ok(&mut stream, &bind).await.unwrap();
        // Keep the control channel open briefly, then close (association
        // liveness: the wiring layer closes UDP on TCP EOF).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });

    let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
    let reply = handshake_udp_associate(&mut stream, None).await.unwrap();
    let dest = relay_destination(&reply, server_ip).unwrap();
    assert_eq!(dest.to_string(), "127.0.0.1:39000");
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn udp_relay_echo_with_framing() {
    // Full loop: TCP control channel (ASSOCIATE) + UDP relay socket that
    // echoes datagrams with proper SOCKS5 UDP framing.
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();

    // UDP echo server: decode framed packet, re-encode to sender.
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = relay.recv_from(&mut buf).await else {
                break;
            };
            let Ok((addr, payload)) = decode_udp_packet(&buf[..n]) else {
                continue;
            };
            let Ok(packet) = encode_udp_packet(&addr, payload) else {
                continue;
            };
            let _ = relay.send_to(&packet, peer).await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let relay_for_server = relay_addr;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        server_greet(&mut stream, false).await.unwrap();
        let bind = Socks5Address::from_ip(relay_for_server.ip(), relay_for_server.port());
        server_reply_ok(&mut stream, &bind).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    });

    let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
    let reply = handshake_udp_associate(&mut stream, None).await.unwrap();
    let dest = relay_destination(&reply, IpAddr::from([127, 0, 0, 1])).unwrap();
    assert_eq!(dest, relay_addr);

    // Local association socket (reference binds "" - any address, ephemeral
    // port) + datagram roundtrip to the relay destination.
    let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = Socks5Address::parse("127.0.0.1:53").unwrap();
    let packet = encode_udp_packet(&dest, b"probe").unwrap();
    local.send_to(&packet, relay_addr).await.unwrap();

    let mut rx = [0u8; 2048];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), local.recv(&mut rx))
        .await
        .expect("echo timed out")
        .unwrap();
    let (addr, payload) = decode_udp_packet(&rx[..n]).unwrap();
    assert_eq!(addr, dest);
    assert_eq!(payload, b"probe");

    drop(stream);
    server.await.unwrap();
}
