//! Wave-1 hardening tests for the TLS foundation (D-52/D-53):
//! expired and not-for-host certificates must be rejected fail-closed even
//! when trusted as roots; protocol-version and ALPN negotiation must behave
//! as documented; the extension shuffle must preserve the multiset; and the
//! cipher-order partition must survive unknown suites. No external network:
//! every handshake runs over a tokio duplex stream.

use std::error::Error as _;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerConfig;
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_rustls::TlsConnector;
use tokio_rustls::server::TlsAcceptor;

/// Generates a self-signed certificate + key for `localhost` whose validity
/// window is shaped by `shape`. Returns (cert DER chain, PKCS#8 key DER).
fn self_signed_localhost(
    shape: impl FnOnce(&mut rcgen::CertificateParams),
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().expect("test key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("test params");
    shape(&mut params);
    let cert = params.self_signed(&key).expect("self-signed cert");
    (
        vec![CertificateDer::from(cert)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// Generates a self-signed certificate + key for the given DNS names.
fn self_signed_for(names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().expect("test key");
    let params =
        rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .expect("test params");
    let cert = params.self_signed(&key).expect("self-signed cert");
    (
        vec![CertificateDer::from(cert)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn server_config(
    cert: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    versions: Option<&[&'static SupportedProtocolVersion]>,
    alpn: Vec<Vec<u8>>,
) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = match versions {
        Some(versions) => builder
            .with_protocol_versions(versions)
            .expect("aws-lc-rs supports the requested versions"),
        None => builder
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions"),
    };
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(cert, key)
        .expect("valid server config");
    if !alpn.is_empty() {
        config.alpn_protocols = alpn;
    }
    config
}

/// Client config that trusts exactly the given certificates as roots.
fn client_trusting(certs: &[CertificateDer<'static>]) -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.clone()).expect("test root adds");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs provider supports safe default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Concatenated Display text of an error and its whole source chain (the
/// tokio-rustls layer wraps the rustls error into an io::Error).
fn error_chain_text(err: &std::io::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(next) = source {
        text.push_str(" | ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

// ---------------------------------------------------------------------------
// Certificate rejection paths (fail-closed, D-35).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn expired_certificate_is_rejected_even_when_trusted() {
    // Validity window 2000-01-01 .. 2020-01-01: expired long before any
    // plausible test run. The client trusts the cert as a root, so the ONLY
    // possible rejection reason is the validity window.
    let (certs, key) = self_signed_localhost(|params| {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    });
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key, None, vec![])));
    let client_config = client_trusting(&certs);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    let client_task = async {
        TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };
    let (_, client_result) = tokio::join!(server_task, client_task);

    let error = client_result.expect_err("expired certificate must be rejected");
    let text = error_chain_text(&error).to_lowercase();
    assert!(
        text.contains("expired"),
        "rejection must name the expiry reason, got: {text}"
    );
}

#[tokio::test]
async fn certificate_for_other_host_is_rejected_even_when_trusted() {
    // The cert is valid for `other.example` only; the client connects as
    // `localhost` and trusts the cert as a root — the only possible failure
    // is the name mismatch.
    let (certs, key) = self_signed_for(&["other.example"]);
    let acceptor = TlsAcceptor::from(Arc::new(server_config(certs.clone(), key, None, vec![])));
    let client_config = client_trusting(&certs);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    let client_task = async {
        TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };
    let (_, client_result) = tokio::join!(server_task, client_task);

    let error = client_result.expect_err("name-mismatch certificate must be rejected");
    let text = error_chain_text(&error).to_lowercase();
    assert!(
        text.contains("not valid for name"),
        "rejection must name the mismatch reason, got: {text}"
    );
}

// ---------------------------------------------------------------------------
// Protocol-version and ALPN negotiation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tls12_only_server_negotiates_down_for_default_client() {
    let (certs, key) = self_signed_for(&["localhost"]);
    let acceptor = TlsAcceptor::from(Arc::new(server_config(
        certs.clone(),
        key,
        Some(&[&TLS12]),
        vec![],
    )));
    let client_config = client_trusting(&certs);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    let server_task = async {
        let mut tls = acceptor
            .accept(server_stream)
            .await
            .expect("server accepts");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("server reads");
        tls.write_all(&buf).await.expect("server echoes");
        tls.get_ref().1.protocol_version()
    };
    let client_task = async {
        let mut tls = TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .expect("client connects");
        tls.write_all(b"ping").await.expect("client writes");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("client reads");
        (buf, tls.get_ref().1.protocol_version())
    };
    let (server_version, (echo, client_version)) = tokio::join!(server_task, client_task);
    assert_eq!(&echo, b"ping");
    // Both sides must agree on TLS 1.2 — the server only speaks 1.2.
    assert_eq!(server_version, Some(TLS12.version));
    assert_eq!(client_version, Some(TLS12.version));
}

#[tokio::test]
async fn tls12_only_client_fails_against_tls13_only_server() {
    let (certs, key) = self_signed_for(&["localhost"]);
    let acceptor = TlsAcceptor::from(Arc::new(server_config(
        certs.clone(),
        key,
        Some(&[&TLS13]),
        vec![],
    )));
    // Client pinned to TLS 1.2 only — no overlap with the server.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_config = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS12])
            .expect("TLS 1.2 supported")
            .with_root_certificates(client_trusted_roots(&certs))
            .with_no_client_auth(),
    );

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    let client_task = async {
        TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };
    let (_, client_result) = tokio::join!(server_task, client_task);
    assert!(
        client_result.is_err(),
        "version-overlap failure must abort the handshake"
    );
}

/// Rebuilds a root store from the test certificates.
fn client_trusted_roots(certs: &[CertificateDer<'static>]) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.clone()).expect("test root adds");
    }
    roots
}

#[tokio::test]
async fn alpn_mismatch_aborts_the_handshake() {
    let (certs, key) = self_signed_for(&["localhost"]);
    // Server offers only http/1.1; the client offers only h2.
    let acceptor = TlsAcceptor::from(Arc::new(server_config(
        certs.clone(),
        key,
        None,
        vec![b"http/1.1".to_vec()],
    )));
    let mut client_config = (*client_trusting(&certs)).clone();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let client_config = Arc::new(client_config);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    let client_task = async {
        TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .map(|_| ())
    };
    let server_task = async { acceptor.accept(server_stream).await.map(|_| ()) };
    let (_, client_result) = tokio::join!(server_task, client_task);

    let error = client_result.expect_err("ALPN mismatch must abort");
    let text = error_chain_text(&error).to_lowercase();
    assert!(
        text.contains("protocol") || text.contains("alpn"),
        "rejection must mention protocol negotiation, got: {text}"
    );
}

#[tokio::test]
async fn matching_alpn_negotiates_the_server_choice() {
    let (certs, key) = self_signed_for(&["localhost"]);
    let acceptor = TlsAcceptor::from(Arc::new(server_config(
        certs.clone(),
        key,
        None,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )));
    let mut client_config = (*client_trusting(&certs)).clone();
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client_config = Arc::new(client_config);

    let (client_stream, server_stream) = duplex(8 * 1024);
    let name = ServerName::try_from("localhost").unwrap();
    // A round-trip exchange keeps both sides of the handshake alive until
    // they are synchronized (dropping the client right after connect races
    // the server's accept).
    let server_task = async {
        let mut tls = acceptor
            .accept(server_stream)
            .await
            .expect("server accepts");
        let mut buf = [0u8; 1];
        tls.read_exact(&mut buf).await.expect("server reads");
        tls.write_all(&buf).await.expect("server echoes");
        tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
    };
    let client_task = async {
        let mut tls = TlsConnector::from(client_config)
            .connect(name, client_stream)
            .await
            .expect("client connects");
        tls.write_all(b"x").await.expect("client writes");
        let mut buf = [0u8; 1];
        tls.read_exact(&mut buf).await.expect("client reads");
        assert_eq!(&buf, b"x");
        tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
    };
    let (server_protocol, client_protocol) = tokio::join!(server_task, client_task);
    assert_eq!(server_protocol, Some(b"h2".to_vec()));
    assert_eq!(client_protocol, Some(b"h2".to_vec()));
}

// ---------------------------------------------------------------------------
// Shuffle and cipher-order invariants (no handshake needed).
// ---------------------------------------------------------------------------

#[test]
fn shuffle_preserves_the_extension_multiset() {
    use aeris_tls::fingerprints::CHROMIUM;
    // Fisher-Yates must be a permutation: same multiset, same length, and
    // (probabilistically) actually different from the fixed order.
    let fixed = aeris_tls::system_client_config_with_profile_and_shuffle(Some(&CHROMIUM), false)
        .expect("fixed-order config");
    let mut saw_difference = false;
    for _ in 0..8 {
        let shuffled =
            aeris_tls::system_client_config_with_profile_and_shuffle(Some(&CHROMIUM), true)
                .expect("shuffled config");
        // ExtensionType is not Ord; compare by wire value multiset.
        let wire = |order: &[rustls::ExtensionType]| -> Vec<u16> {
            let mut codes: Vec<u16> = order.iter().map(|e| u16::from(*e)).collect();
            codes.sort_unstable();
            codes
        };
        let a = wire(&fixed.browser_extension_order);
        let b = wire(&shuffled.browser_extension_order);
        assert_eq!(a.len(), b.len(), "shuffle preserves length");
        assert_eq!(a, b, "shuffle must be a permutation of the fixed order");
        if shuffled.browser_extension_order != fixed.browser_extension_order {
            saw_difference = true;
        }
    }
    // Identity with probability 1/13! per draw — eight identical draws is
    // not a plausible CSPRNG outcome.
    assert!(
        saw_difference,
        "shuffle never permuted the extension order in 8 draws"
    );
}

#[test]
fn cipher_order_partition_survives_unknown_suites() {
    // A custom order mixing known suites with a non-existent code must
    // partition exactly like the Chromium order does: listed suites first
    // in the given relative order, everything else in provider order after.
    let baseline = rustls::crypto::aws_lc_rs::default_provider();
    let before: Vec<u16> = baseline
        .cipher_suites
        .iter()
        .map(|cs| u16::from(cs.suite()))
        .collect();

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // 0xffff is not a real suite — it must be inert.
    aeris_tls::apply_cipher_order(&mut provider, &[0x1301, 0xffff, 0x1302]);
    let after: Vec<u16> = provider
        .cipher_suites
        .iter()
        .map(|cs| u16::from(cs.suite()))
        .collect();

    // The listed suites lead, in the given order.
    assert_eq!(after[0], 0x1301);
    assert_eq!(after[1], 0x1302);
    // Multiset preserved.
    let mut sorted_before = before.clone();
    let mut sorted_after = after.clone();
    sorted_before.sort();
    sorted_after.sort();
    assert_eq!(sorted_before, sorted_after, "order must not drop suites");
    // Unlisted suites keep their relative provider order.
    let listed = [0x1301u16, 0x1302];
    let unlisted_before: Vec<u16> = before
        .iter()
        .filter(|c| !listed.contains(c))
        .copied()
        .collect();
    let unlisted_after: Vec<u16> = after
        .iter()
        .filter(|c| !listed.contains(c))
        .copied()
        .collect();
    assert_eq!(
        unlisted_before, unlisted_after,
        "unlisted suites must keep provider order"
    );
}

#[test]
fn empty_cipher_order_keeps_provider_order() {
    let baseline = rustls::crypto::aws_lc_rs::default_provider();
    let before: Vec<u16> = baseline
        .cipher_suites
        .iter()
        .map(|cs| u16::from(cs.suite()))
        .collect();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    aeris_tls::apply_cipher_order(&mut provider, &[]);
    let after: Vec<u16> = provider
        .cipher_suites
        .iter()
        .map(|cs| u16::from(cs.suite()))
        .collect();
    assert_eq!(before, after, "empty order must be a no-op (stable sort)");
}

// ---------------------------------------------------------------------------
// Degenerate profile shapes and zero-weight pool boundaries (D-54).
// ---------------------------------------------------------------------------

/// Synthetic single-extension card: exercises the shuffle `len < 2` guard —
/// with one extension there is nothing to permute, and the order must stay
/// untouched even when shuffle is requested.
static ONE_EXT_PROFILE: aeris_tls::BrowserProfile = aeris_tls::BrowserProfile {
    id: "one-ext-test",
    extension_order: Some(&[rustls::ExtensionType::ServerName]),
    cipher_order: None,
    alpn: &[],
    provenance: aeris_tls::Provenance::Synthetic {
        source: "test-only guard exercise",
    },
    pool_weight: 0,
    grease: false,
};

/// Same shape with a non-zero Mihomo pool weight (weighted-pool boundary).
static WEIGHTED_PROFILE: aeris_tls::BrowserProfile = aeris_tls::BrowserProfile {
    id: "weighted-test",
    extension_order: Some(&[rustls::ExtensionType::ServerName]),
    cipher_order: None,
    alpn: &[],
    provenance: aeris_tls::Provenance::Synthetic {
        source: "test-only pool boundary",
    },
    pool_weight: 7,
    grease: false,
};

#[test]
fn shuffle_guard_tolerates_single_extension_profile() {
    // A profile with one extension must build without permutation: the
    // early-return guard keeps the captured order verbatim (no panic, no
    // reordering) even with shuffle=true.
    let config =
        aeris_tls::system_client_config_with_profile_and_shuffle(Some(&ONE_EXT_PROFILE), true)
            .expect("system trust store available");
    assert_eq!(
        config.browser_extension_order,
        vec![rustls::ExtensionType::ServerName]
    );
}

#[test]
fn weighted_pool_boundaries_are_exhaustive() {
    use aeris_tls::fingerprints::pool_pick_weighted;
    // Empty pool and all-zero weights: no card can ever be picked.
    assert!(pool_pick_weighted(&[], 0).is_none());
    assert!(pool_pick_weighted(&[&ONE_EXT_PROFILE], 5).is_none());
    // Mixed pool: every roll in [0, weighted) lands on the weighted card;
    // the zero-weight card is never reachable.
    let pool = [&ONE_EXT_PROFILE, &WEIGHTED_PROFILE];
    for roll in 0..7u128 {
        assert_eq!(pool_pick_weighted(&pool, roll), Some(&WEIGHTED_PROFILE));
    }
    // roll == total is outside the documented domain; the implementation
    // still must not panic (last-card fallback).
    assert!(pool_pick_weighted(&pool, 7).is_some());
}
