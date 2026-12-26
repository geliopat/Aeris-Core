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

// ---- A7-3: protocol-version pin differential (shadow-tls v1 parity) ----
//
// The fork keeps the negotiated-version accessor `pub(crate)` (D-33: no
// fork-surface additions), so the TLS 1.2 pin of
// `aeris_tls::system_client_config_tls12` is proven FUNCTIONALLY as a
// client×server matrix:
//   1. TLS 1.2-only client  × TLS 1.2-only server  → success + data echo;
//   2. TLS 1.2-only client  × TLS 1.3-only server  → failure (no overlap);
//   3. default client (1.2+1.3) × TLS 1.3-only server → success (CONTROL:
//      proves case 2's failure is version-driven, not incidental).

/// Client config pinned to TLS 1.2 exclusively, mirroring the internal
/// builder of `aeris_tls::system_client_config_tls12` but with the test
/// root store instead of the platform store (the version pin is the test
/// subject; the trust-store surface is covered by the tests above).
fn tls12_pinned_client_config(certs: Vec<CertificateDer<'static>>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Same cipher-order surface as the production builder (Chromium order).
    aeris_tls::apply_chromium_cipher_order(&mut provider);
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("TLS 1.2 pin must be accepted (aws-lc-rs tls12 feature)")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Server config pinned to an explicit version list.
fn server_config_pinned(
    cert: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("version pin must be accepted")
        .with_no_client_auth()
        .with_single_cert(cert, key)
        .expect("valid self-signed server config")
}

/// Case 1: TLS 1.2-only client completes a full handshake + data echo
/// against a TLS 1.2-only server (v1 camouflage path parity).
#[tokio::test]
async fn tls12_pinned_client_handshakes_with_tls12_server() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config_pinned(
        certs.clone(),
        key,
        &[&rustls::version::TLS12],
    )));
    let client_config = tls12_pinned_client_config(certs);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let server_task = async {
        let mut tls = acceptor
            .accept(server_stream)
            .await
            .expect("server accepts TLS 1.2 handshake");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf)
            .await
            .expect("server reads request");
        tls.write_all(&buf).await.expect("server echoes");
    };
    let client_task = async {
        let connector = TlsConnector::from(client_config);
        let mut tls = connector
            .connect(server_name, client_stream)
            .await
            .expect("client connects over TLS 1.2");
        tls.write_all(b"ping").await.expect("client writes");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("client reads echo");
        buf
    };

    let (_, echo) = tokio::join!(server_task, client_task);
    assert_eq!(&echo, b"ping");
}

/// Case 2: TLS 1.2-only client REJECTS a TLS 1.3-only server (no version
/// overlap — fail-closed, the pin cannot be silently ignored). The client
/// trusts the server certificate, so the ONLY possible failure cause is
/// the version mismatch (the client never reaches certificate
/// verification — it fails at version negotiation before any
/// ServerHello).
#[tokio::test]
async fn tls12_pinned_client_fails_against_tls13_server() {
    let (certs, key) = self_signed();
    let client_certs = certs.clone();
    let acceptor = TlsAcceptor::from(Arc::new(server_config_pinned(
        certs,
        key,
        &[&rustls::version::TLS13],
    )));
    let client_config = tls12_pinned_client_config(client_certs);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let client_task = async {
        let connector = TlsConnector::from(client_config);
        connector
            .connect(server_name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };

    let (_server_result, client_result) = tokio::join!(server_task, client_task);
    assert!(
        client_result.is_err(),
        "TLS 1.2-only client must not handshake with a TLS 1.3-only server"
    );
    // The failure text must be version-negotiation driven, not
    // certificate-driven (the client trusts the cert; D-54: фиксируем
    // ПРИЧИНУ, не только факт). The fork maps a no-overlap rejection to
    // `AlertReceived` → "received fatal alert: HandshakeFailure"
    // (third_party/rustls/src/error.rs:989).
    let err_text = client_result
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
        .to_lowercase();
    assert!(
        err_text.contains("alert") || err_text.contains("version") || err_text.contains("protocol"),
        "failure must be version-negotiation driven (alert), not certificate-driven: {err_text}"
    );
    assert!(
        !err_text.contains("certificate") && !err_text.contains("certified"),
        "failure must NOT be certificate-driven: {err_text}"
    );
}

/// Case 3 (CONTROL): the default client (safe range 1.2+1.3) succeeds
/// against a TLS 1.3-only server — proves case 2's failure is driven by
/// the client's TLS 1.2 pin, not by the server pin or the fixtures.
#[tokio::test]
async fn default_client_succeeds_against_tls13_server() {
    let (certs, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config_pinned(
        certs.clone(),
        key,
        &[&rustls::version::TLS13],
    )));

    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe default versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let (client_stream, server_stream) = duplex(8 * 1024);
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();

    let server_task = async {
        let mut tls = acceptor
            .accept(server_stream)
            .await
            .expect("server accepts TLS 1.3 handshake");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf)
            .await
            .expect("server reads request");
        tls.write_all(&buf).await.expect("server echoes");
    };
    let client_task = async {
        let connector = TlsConnector::from(client_config);
        let mut tls = connector
            .connect(server_name, client_stream)
            .await
            .expect("client connects over TLS 1.3");
        tls.write_all(b"ping").await.expect("client writes");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("client reads echo");
        buf
    };

    let (_, echo) = tokio::join!(server_task, client_task);
    assert_eq!(&echo, b"ping");
}
