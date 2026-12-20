//! Local interop test for the stage-4 TLS foundation (CORE-04).
//!
//! Proves two properties without any external network:
//! 1. A rustls client that trusts a self-signed server certificate completes a
//!    full TLS handshake over a tokio duplex stream and exchanges data.
//! 2. A client that trusts only the system store REJECTS the same self-signed
//!    server (fail-closed certificate verification), so verification cannot be
//!    silently bypassed.
//!
//! This is the "interop/resource test" evidence required for CORE-04 at the TLS
//! layer. Full Xray REALITY interop lands in stage 5 (PROTO-01).

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_rustls::TlsConnector;
use tokio_rustls::server::TlsAcceptor;

/// Generate a self-signed certificate + key for `localhost`, valid for testing.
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

#[tokio::test]
async fn handshake_succeeds_when_server_cert_is_trusted() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key)));

    // Client trusts exactly the self-signed cert under test.
    let mut client_roots = rustls::RootCertStore::empty();
    for c in certs {
        client_roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(client_roots)
            .with_no_client_auth(),
    );

    let (client_stream, server_stream) = duplex(8 * 1024);
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    // Server: accept, read "ping", echo it back.
    let server_task = async {
        let mut tls = acceptor
            .accept(server_stream)
            .await
            .expect("server accepts handshake");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf)
            .await
            .expect("server reads request");
        tls.write_all(&buf).await.expect("server echoes");
    };

    // Client: connect, send "ping", read the echo.
    let client_task = async {
        let connector = TlsConnector::from(client_config);
        let mut tls = connector
            .connect(server_name, client_stream)
            .await
            .expect("client connects");
        tls.write_all(b"ping").await.expect("client writes");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("client reads echo");
        buf
    };

    let (_, echo) = tokio::join!(server_task, client_task);
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn system_store_rejects_self_signed_server() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs, key)));

    // Client trusts ONLY the Windows system store. The self-signed test cert is
    // not a system root, so verification must fail (fail-closed).
    let client_config = Arc::new(
        aeris_tls::system_client_config().expect("system trust store must load on Windows"),
    );

    let (client_stream, server_stream) = duplex(8 * 1024);
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    // The client must reject the untrusted certificate. The server's accept will
    // also fail because the client aborts; both futures must be driven to avoid
    // a dangling join.
    let client_task = async {
        let connector = TlsConnector::from(client_config);
        connector
            .connect(server_name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };

    let (server_result, client_result) = tokio::join!(server_task, client_task);

    assert!(
        client_result.is_err(),
        "client must reject a non-system-root certificate"
    );
    // The server abort is expected when the client rejects; not the focus.
    assert!(
        server_result.is_err(),
        "server handshake aborts when client rejects"
    );
}
