//! End-to-end VLESS-over-TLS client test (PROTO-01, stage 5).
//!
//! Demonstrates the full linkage of the three crates:
//! - `aeris-transport`: bounded-capacity TCP connect + `into_stream()` streaming
//!   handle.
//! - `aeris-vless::client`: TLS upgrade + VLESS request/response header exchange
//!   + data proxying.
//! - a local VLESS server fixture speaking the Xray wire format (validated
//!   byte-for-byte against Xray-core in `xray_vectors.rs`).
//!
//! The server uses a self-signed certificate; the client is configured to trust
//! exactly that certificate. In production the client config comes from
//! `aeris-tls::system_client_config()` (system trust store).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aeris_transport::{Settings, Transport};
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect, connect_udp};
use aeris_vless::{
    Addons, Address, Command, ResponseHeader, decode_request_header, encode_response_header,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Generate a self-signed certificate for `localhost` and return the DER cert
/// plus the PKCS#8 key.
fn self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen test cert");
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    (vec![cert_der], key_der)
}

fn server_config(cert: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports safe default protocol versions")
        .with_no_client_auth()
        .with_single_cert(cert, key)
        .expect("valid self-signed server config")
}

/// Read a complete VLESS request header from the TLS stream by accumulating
/// bytes until the codec can decode them. The lazy client may send the first
/// application data in the same segment as the request header, so any bytes
/// beyond the header are returned as `leftover` for the caller to consume.
async fn read_request_header<S>(
    tls: &mut tokio_rustls::server::TlsStream<S>,
) -> aeris_vless::Result<(aeris_vless::RequestHeader, u16, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match decode_request_header(&buf, 0) {
            Ok((header, port, consumed)) => {
                let leftover = buf[consumed..].to_vec();
                return Ok((header, port, leftover));
            }
            Err(err) if err.kind() == "unexpected-eof" => {
                let n = tls.read(&mut tmp).await.map_err(aeris_vless::Error::from)?;
                if n == 0 {
                    return Err(aeris_vless::Error::from(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "connection closed before request header",
                    )));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Encode an empty-addons VLESS response header (version + zero length).
fn encode_empty_response() -> Vec<u8> {
    let response = ResponseHeader {
        addons: Addons::default(),
    };
    let mut header = Vec::new();
    encode_response_header(&response, &mut header).expect("encode response");
    header
}

#[tokio::test]
async fn vless_over_tls_handshake_and_echo() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key)));

    // Local VLESS server: accept TLS, read the request header, send a response
    // header, then echo application data.
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind");
    let server_addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");

        let (request, port, mut leftover) =
            read_request_header(&mut tls).await.expect("request header");
        assert_eq!(request.command, Command::Tcp);
        assert_eq!(
            request.address,
            Some(Address::Domain("target.example".to_string()))
        );
        assert_eq!(port, 443);

        // Send the VLESS response header (version + zero-length addons).
        tls.write_all(&encode_empty_response())
            .await
            .expect("write response");

        // Echo application data. The lazy client may have sent the payload in
        // the same segment as the request header, so consume whatever is
        // already buffered first.
        let mut buf = [0u8; 64];
        if leftover.is_empty() {
            let n = tls.read(&mut buf).await.expect("read payload");
            assert!(n > 0, "unexpected EOF before payload");
            leftover.extend_from_slice(&buf[..n]);
        }
        tls.write_all(&leftover).await.expect("echo payload");
        tls.shutdown().await.expect("shutdown");
    });

    // Client: bounded-capacity transport connect, streaming handle, then the
    // VLESS-over-TLS client.
    let transport = Transport::new(Settings {
        max_sockets: 2,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    })
    .expect("transport");
    let connection = transport.connect_tcp(server_addr).await.expect("connect");
    let stream = connection.into_stream();

    // Client trusts exactly the self-signed test certificate.
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let config = VlessClientConfig {
        account_id: [0x22; 16],
        target: VlessTarget {
            address: Address::Domain("target.example".to_string()),
            port: 443,
        },
        tls: tls_config,
        server_name: ServerName::try_from("localhost").unwrap(),
        vision: false,
    };

    // Timeouts keep a client regression (e.g. eager response parsing would
    // deadlock here) failing cleanly instead of hanging CI.
    let mut session = tokio::time::timeout(Duration::from_secs(10), connect(stream, config))
        .await
        .expect("connect within timeout")
        .expect("vless connect");

    // Proxy application data and verify the echo (read until the full reply is
    // received; the session exposes a plain read).
    session.write(b"hello vless").await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"hello vless".len() {
        let n = tokio::time::timeout(Duration::from_secs(10), session.read(&mut tmp))
            .await
            .expect("read within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"hello vless");

    server.await.expect("server task");
}

/// Regression test for the interop finding against the real Xray server
/// (`xray_server.rs`): Xray buffers the VLESS response header
/// (`BufferedWriter` + `SetFlushNext` in `proxy/vless/inbound/inbound.go`)
/// and flushes it only together with the first body data, so the server sends
/// nothing until the client's first payload arrives. The client must
/// therefore parse the response header lazily on first read, like the
/// reference client's `responseReader` (Xray
/// `proxy/vless/multiplex/connection.go`). An eager client deadlocks here.
#[tokio::test]
async fn vless_over_tls_response_batched_with_first_data() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key)));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind");
    let server_addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");

        let (request, port, mut leftover) =
            read_request_header(&mut tls).await.expect("request header");
        assert_eq!(request.command, Command::Tcp);
        assert_eq!(port, 443);

        // Xray-style batching: the response header is NOT sent yet. Wait for
        // the first client payload (which may already be buffered as leftover
        // if it shared the request segment).
        if leftover.is_empty() {
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.expect("read payload");
            assert!(n > 0, "unexpected EOF before payload");
            leftover.extend_from_slice(&buf[..n]);
        }

        // Flush the response header together with the echoed payload in one
        // write, exactly like the reference server does.
        let mut out = encode_empty_response();
        out.extend_from_slice(&leftover);
        tls.write_all(&out).await.expect("write batched response");
        tls.shutdown().await.expect("shutdown");
    });

    let transport = Transport::new(Settings {
        max_sockets: 2,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    })
    .expect("transport");
    let connection = transport.connect_tcp(server_addr).await.expect("connect");
    let stream = connection.into_stream();

    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let config = VlessClientConfig {
        account_id: [0x33; 16],
        target: VlessTarget {
            address: Address::Domain("target.example".to_string()),
            port: 443,
        },
        tls: tls_config,
        server_name: ServerName::try_from("localhost").unwrap(),
        vision: false,
    };

    // connect() must return without any response: the server is still waiting
    // for the first payload.
    let mut session = tokio::time::timeout(Duration::from_secs(10), connect(stream, config))
        .await
        .expect("connect within timeout (eager response parsing would deadlock here)")
        .expect("vless connect");

    session
        .write(b"batched vless")
        .await
        .expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"batched vless".len() {
        let n = tokio::time::timeout(Duration::from_secs(10), session.read(&mut tmp))
            .await
            .expect("read within timeout")
            .expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"batched vless");

    server.await.expect("server task");
}

/// Accumulate bytes from `tls` until one length-prefixed UDP datagram parses
/// out of `buf`. Returns the payload and leaves any trailing bytes in `buf`
/// (the lazy client may share the request-header segment with the datagram).
async fn read_udp_datagram<S>(
    tls: &mut tokio_rustls::server::TlsStream<S>,
    buf: &mut Vec<u8>,
) -> aeris_vless::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tmp = [0u8; 512];
    loop {
        match aeris_vless::parse_udp_datagram(buf, 0) {
            Ok((payload, consumed)) => {
                let owned = payload.to_vec();
                buf.drain(..consumed);
                return Ok(owned);
            }
            Err(err) if err.kind() == "unexpected-eof" => {
                let n = tls.read(&mut tmp).await.map_err(aeris_vless::Error::from)?;
                if n == 0 {
                    return Err(aeris_vless::Error::from(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "connection closed before datagram",
                    )));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => return Err(err),
        }
    }
}

/// VLESS UDP session over TLS: `Command::Udp` request, datagrams framed with
/// the 2-byte big-endian length prefix. Mirrors the real-Xray interop
/// (`xray_udp_server.rs`) and the reference `MultiLengthPacketWriter` /
/// `LengthPacketReader` framing: the server batches the response header with
/// the echoed datagram, and the client consumes it lazily on first recv.
#[tokio::test]
async fn vless_udp_session_datagram_roundtrip() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key)));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind");
    let server_addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("tls accept");

        let (request, port, mut leftover) =
            read_request_header(&mut tls).await.expect("request header");
        assert_eq!(request.command, Command::Udp);
        assert_eq!(request.address, Some(Address::Ipv4([127, 0, 0, 1])));
        assert_eq!(port, 5353);

        // Xray-style batching: do not send the response header yet. Wait for
        // the first client datagram (which may already be buffered as leftover).
        let payload = read_udp_datagram(&mut tls, &mut leftover)
            .await
            .expect("read client datagram");
        assert_eq!(payload, b"udp probe");

        // Flush the response header together with the framed echo datagram.
        let mut out = encode_empty_response();
        aeris_vless::frame_udp_datagram(&payload, &mut out).expect("frame echo");
        tls.write_all(&out).await.expect("write batched response");
        tls.shutdown().await.expect("shutdown");
    });

    let transport = Transport::new(Settings {
        max_sockets: 2,
        capacity_timeout: Duration::from_millis(100),
        connect_timeout: Duration::from_secs(3),
        io_timeout: Duration::from_secs(3),
        ..Settings::default()
    })
    .expect("transport");
    let connection = transport.connect_tcp(server_addr).await.expect("connect");
    let stream = connection.into_stream();

    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let config = VlessClientConfig {
        account_id: [0x44; 16],
        target: VlessTarget {
            address: Address::Ipv4([127, 0, 0, 1]),
            port: 5353,
        },
        tls: tls_config,
        server_name: ServerName::try_from("localhost").unwrap(),
        vision: false,
    };

    // connect_udp must return without any response: the server is still
    // waiting for the first datagram (eager response parsing would deadlock).
    let mut session = tokio::time::timeout(Duration::from_secs(10), connect_udp(stream, config))
        .await
        .expect("connect_udp within timeout")
        .expect("vless udp connect");

    session
        .send_datagram(b"udp probe")
        .await
        .expect("send datagram");
    let mut echo_buf = [0u8; 64];
    let n = tokio::time::timeout(
        Duration::from_secs(10),
        session.recv_datagram(&mut echo_buf),
    )
    .await
    .expect("recv datagram within timeout")
    .expect("recv echo datagram");
    assert_eq!(&echo_buf[..n], b"udp probe");

    server.await.expect("server task");
}
