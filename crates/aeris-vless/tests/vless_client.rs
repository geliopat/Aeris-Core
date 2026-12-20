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
use aeris_vless::client::{VlessClientConfig, VlessTarget, connect};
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
/// bytes until the codec can decode them. The client sends only the header
/// before waiting for the response, so no payload is consumed here.
async fn read_request_header<S>(
    tls: &mut tokio_rustls::server::TlsStream<S>,
) -> aeris_vless::Result<(aeris_vless::RequestHeader, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match decode_request_header(&buf, 0) {
            Ok((header, port, _consumed)) => return Ok((header, port)),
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

        let (request, port) = read_request_header(&mut tls).await.expect("request header");
        assert_eq!(request.command, Command::Tcp);
        assert_eq!(
            request.address,
            Some(Address::Domain("target.example".to_string()))
        );
        assert_eq!(port, 443);

        // Send the VLESS response header (version + zero-length addons).
        let response = ResponseHeader {
            addons: Addons::default(),
        };
        let mut header = Vec::new();
        encode_response_header(&response, &mut header).expect("encode response");
        tls.write_all(&header).await.expect("write response");

        // Echo application data.
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.expect("read payload");
        tls.write_all(&buf[..n]).await.expect("echo payload");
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
    };

    let mut session = connect(stream, config).await.expect("vless connect");

    // Proxy application data and verify the echo (read until the full reply is
    // received; the session exposes a plain read).
    session.write(b"hello vless").await.expect("write payload");
    let mut echoed = Vec::new();
    let mut tmp = [0u8; 32];
    while echoed.len() < b"hello vless".len() {
        let n = session.read(&mut tmp).await.expect("read echo");
        assert!(n > 0, "unexpected EOF before full echo");
        echoed.extend_from_slice(&tmp[..n]);
    }
    assert_eq!(&echoed, b"hello vless");

    server.await.expect("server task");
}
