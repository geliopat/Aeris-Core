//! Shared localhost test harness (D-54 б3): rustls test certificate,
//! deterministic [`Rng`] implementations and quinn endpoint-pair builders
//! used by the `#[cfg(test)]` modules of `cc`, `connect`, `tcp` and `udp`.
//!
//! Test-only: never compiled into the library (`#[cfg(test)] mod` in
//! `lib.rs`). No external network — every server binds an ephemeral port on
//! 127.0.0.1.
//!
//! The certificate is a THROWAWAY fixture: ECDSA P-256, CN=localhost,
//! SAN `DNS:localhost, IP:127.0.0.1`, generated once with OpenSSL for the
//! offline harness (valid 2026-12-25 .. 2036-12-22). It MUST carry
//! end-entity constraints (`basicConstraints CA:FALSE`): rustls rejects a
//! CA-flagged certificate as an end-entity one (`CaUsedAsEndEntity`) and the
//! handshake dies. The private key is embedded next to it and protects
//! nothing — it exists only so rustls can complete a local QUIC handshake in
//! tests. rcgen is NOT a dependency of this crate (Cargo.toml is frozen),
//! hence the embedded DER.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use quinn::{Endpoint, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{Error, ErrorKind, Result, Rng};

/// Self-signed test certificate (DER, base64). See module docs.
pub const TEST_CERT_DER_B64: &str = concat!(
    "MIIBvTCCAWOgAwIBAgIUE9a5lbRkh5bywgZNCGTBXCgBUKAwCgYIKoZIzj0EAwIw",
    "FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyNTA3NDE0OVoXDTM2MTIyMjA3",
    "NDE0OVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D",
    "AQcDQgAEK9uXlqrXxn6lAm0mBlG0iD2hJ9/vUK0zZHztVVOJKUfSWDrtMvISyk5W",
    "ekN7YF78lihlXdTT5YLryQtbM1gCCaOBkjCBjzAdBgNVHQ4EFgQU9IcEh0OiBP/7",
    "RixFpsGBvQ5ZbOgwHwYDVR0jBBgwFoAU9IcEh0OiBP/7RixFpsGBvQ5ZbOgwGgYD",
    "VR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/",
    "BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0gAMEUCIB1C",
    "KRjTaIfxIndVmcj/332aZRtgQbScm6dEE9G8TAG5AiEAwzKyLoCjA0+cFqXMPwY6",
    "ZiSnKEZLr4mHq6MUHsbJJUY=",
);

/// Throwaway PKCS#8 test key (DER, base64). See module docs.
pub const TEST_KEY_PKCS8_DER_B64: &str = concat!(
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgV/tkgQ8xW0zvfVPa",
    "LMeJY0UVkPPWm1YusNRVP7z8u8ChRANCAAQr25eWqtfGfqUCbSYGUbSIPaEn3+9Q",
    "rTNkfO1VU4kpR9JYOu0y8hLKTlZ6Q3tgXvyWKGVd1NPlguvJC1szWAIJ",
);

fn b64_decode(const_b64: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(const_b64)
        .expect("embedded test fixture is valid base64")
}

/// The throwaway test certificate + key pair for the harness.
pub fn test_cert_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    (
        vec![CertificateDer::from(b64_decode(TEST_CERT_DER_B64))],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(b64_decode(TEST_KEY_PKCS8_DER_B64))),
    )
}

/// rustls server config trusting nothing extra, offering `alpn`.
pub fn rustls_server_config(alpn: &[Vec<u8>]) -> Arc<rustls::server::ServerConfig> {
    let (certs, key) = test_cert_key();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::server::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("provider supports safe defaults")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("valid self-signed server config");
    cfg.alpn_protocols = alpn.to_vec();
    Arc::new(cfg)
}

/// rustls client config trusting exactly the throwaway test certificate.
pub fn rustls_client_config(alpn: &[Vec<u8>]) -> Arc<rustls::ClientConfig> {
    let (certs, _) = test_cert_key();
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).expect("trust anchor");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("provider supports safe defaults")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.to_vec();
    Arc::new(cfg)
}

// ---------------------------------------------------------------------------
// Deterministic Rng implementations (crate convention: xorshift64*)
// ---------------------------------------------------------------------------

/// Seeded deterministic Rng (xorshift64*), same convention as the codec
/// module tests.
pub struct LcgRng(pub u64);

impl Rng for LcgRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        for b in buf.iter_mut() {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            *b = x.wrapping_mul(0x2545_F491_4F6C_DD1D) as u8;
        }
        Ok(())
    }
}

/// Rng that ALWAYS fails ([`ErrorKind::CsprngFailure`]): error-path injection
/// for every `fill_random` call site.
pub struct FailRng;

impl Rng for FailRng {
    fn fill_random(&mut self, _buf: &mut [u8]) -> Result<()> {
        Err(Error::new(ErrorKind::CsprngFailure, "test rng failure"))
    }
}

/// Rng serving a scripted sequence of byte patterns: every `fill_random`
/// consumes the next pattern (truncated or cyclically extended to `buf`);
/// after the last entry the sequence REPEATS. For exact draw control
/// (e.g. forcing a rejection-sampling retry).
pub struct SeqRng {
    patterns: Vec<Vec<u8>>,
    cursor: usize,
}

impl SeqRng {
    pub fn new(patterns: &[&[u8]]) -> Self {
        Self {
            patterns: patterns.iter().map(|&p| p.to_vec()).collect(),
            cursor: 0,
        }
    }
}

impl Rng for SeqRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        assert!(!self.patterns.is_empty(), "SeqRng requires patterns");
        let pattern = &self.patterns[self.cursor % self.patterns.len()];
        self.cursor += 1;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = pattern[i % pattern.len()];
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// quinn endpoint pairs over loopback
// ---------------------------------------------------------------------------

/// Bound, connected pair: client + server endpoints (kept alive by this
/// struct) and the established [`quinn::Connection`]s.
pub struct Pair {
    pub client_ep: Endpoint,
    pub server_ep: Endpoint,
    pub client: quinn::Connection,
    pub server: quinn::Connection,
}

/// Client config over the harness trust anchor with a custom transport.
pub fn client_config_with_transport(transport: TransportConfig) -> quinn::ClientConfig {
    let tls = rustls_client_config(&[b"h3".to_vec()]);
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone())
        .expect("harness client crypto config");
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    config
}

/// Establish a loopback QUIC pair with the default client transport.
pub async fn quinn_pair() -> Pair {
    quinn_pair_with(TransportConfig::default()).await
}

/// Establish a loopback QUIC pair with a custom client transport config.
pub async fn quinn_pair_with(client_transport: TransportConfig) -> Pair {
    quinn_pair_with_both(client_transport, TransportConfig::default()).await
}

/// Establish a loopback QUIC pair with custom client AND server transports.
///
/// Note on stream limits: quinn ADVERTISES `max_concurrent_*_streams` to the
/// peer (transport parameter `initial_max_streams_*`), i.e. the value limits
/// streams opened BY THE PEER. A limit blocking the client's `open_bi()` must
/// therefore be set on the SERVER transport.
///
/// Fails loudly (panic) on handshake trouble — a harness, not an assertion
/// target; the handshake timeout is generous so slow CI does not flake.
pub async fn quinn_pair_with_both(
    client_transport: TransportConfig,
    server_transport: TransportConfig,
) -> Pair {
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
    let server_tls = rustls_server_config(&[b"h3".to_vec()]);
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
            .expect("harness server crypto config"),
    ));
    server_config.transport_config(Arc::new(server_transport));
    let server_ep = Endpoint::server(server_config, parse_addr("127.0.0.1:0"))
        .expect("harness server endpoint bind");
    let server_addr = server_ep.local_addr().expect("server local addr");

    // ВАЖНО: accept сервера обязан опрашиваться ПАРАЛЛЕЛЬНО с хендшейком
    // клиента: серверная сторона соединения отдаётся будущим `Incoming`, и
    // последовательный await (клиент → accept) висит до таймаута (эмпирика
    // D-54 б3; паттерн — как в харнессе aeris-tuic). Clone эндпоинта держит
    // драйвер I/O сервера живым; оригинал остаётся в поле `Pair`.
    let acceptor = {
        let server_ep_for_accept = server_ep.clone();
        tokio::spawn(async move {
            // `Endpoint::accept()` — значение Future; разрешается в
            // `Option<Incoming>` (None — endpoint закрыт).
            let incoming = tokio::time::timeout(HANDSHAKE_TIMEOUT, server_ep_for_accept.accept())
                .await
                .expect("server accept timed out")
                .expect("серверный endpoint закрыт во время хендшейка");
            tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming)
                .await
                .expect("server handshake timed out")
                .expect("server handshake failed")
        })
    };

    let mut client_ep = Endpoint::client(parse_addr("0.0.0.0:0")).expect("harness client endpoint");
    client_ep.set_default_client_config(client_config_with_transport(client_transport));

    let connecting = client_ep
        .connect(server_addr, "localhost")
        .expect("connect setup");
    let client = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .expect("handshake timed out")
        .expect("handshake failed");
    let server = acceptor.await.expect("паника серверного acceptor'а");
    Pair {
        client_ep,
        server_ep,
        client,
        server,
    }
}

fn parse_addr(s: &str) -> SocketAddr {
    s.parse().expect("static test address")
}

/// Bounded state-polling wait: returns as soon as `cond()` holds, `false` on
/// timeout. Used ONLY to synchronize harness tasks (ACK delivery etc.) —
/// assertions always run on the final state, never on elapsed time.
pub async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Bind an ephemeral loopback UDP socket that NEVER reads (blackhole):
/// packets sent to it vanish, triggering client-side timeouts deterministically.
pub fn blackhole_udp_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind(parse_addr("127.0.0.1:0")).expect("blackhole bind");
    let addr = socket.local_addr().expect("blackhole addr");
    // Keep the socket (and thus the port) alive for the caller: leak the
    // handle intentionally — the process exits after the test anyway.
    std::mem::forget(socket);
    addr
}

#[cfg(test)]
mod smoke {
    use super::*;

    /// Harness sanity: the embedded certificate handshakes, the pair moves a
    /// datagram and a stream byte each way.
    #[tokio::test]
    async fn pair_handshake_and_echo() {
        let pair = quinn_pair().await;
        // Datagram roundtrip.
        pair.client
            .send_datagram(bytes::Bytes::from_static(b"ping"))
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), pair.server.read_datagram())
            .await
            .expect("datagram timeout")
            .expect("datagram read");
        assert_eq!(&got[..], b"ping");
        // Stream roundtrip: сервер принимает стрим и эхо-отвечает.
        let server_conn = pair.server.clone();
        let echo = tokio::spawn(async move {
            // accept_bi() → (SendStream, RecvStream).
            let (mut send, mut recv) = server_conn.accept_bi().await.expect("серверный accept_bi");
            let mut buf = [0u8; 3];
            recv.read_exact(&mut buf).await.expect("серверный read");
            send.write_all(&buf).await.expect("серверное эхо");
            send.finish().expect("серверный finish");
        });
        let (mut cs, mut cr) = tokio::time::timeout(Duration::from_secs(10), pair.client.open_bi())
            .await
            .expect("open_bi timeout")
            .expect("open_bi");
        cs.write_all(b"abc").await.expect("stream write");
        cs.finish().expect("finish");
        let mut buf = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(10), cr.read_exact(&mut buf))
            .await
            .expect("read_exact timeout")
            .expect("read_exact");
        assert_eq!(&buf, b"abc");
        echo.await.expect("паника эхо-таска");
    }
}
