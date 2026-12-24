//! Offline transport tests (D-54 batch 1): DoT/DoH/DoH-plain transports
//! and the tls.rs plumbing against LOCAL fake servers on 127.0.0.1.
//! TLS uses an rcgen self-signed cert (same pin as the aeris-tls dev-dep
//! — no new graph node). No external network; every server binds an
//! ephemeral port. The DoT roundtrip pins the D-54 fix (framed query
//! previously never reached the TLS writer).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use aeris_dns::transports::{
    DnsTransport, DnsTransportError, DohPlainTransport, DohTransport, DotTransport, TcpTransport,
    UdpTransport,
};
use aeris_dns::{DohH2Transport, DohH3Transport, DoqTransport};

const SERVER_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// TLS plumbing helpers (server side, blocking std IO)
// ---------------------------------------------------------------------------

fn self_signed() -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("rcgen test cert");
    (
        vec![rustls::pki_types::CertificateDer::from(cert.cert)],
        rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.signing_key.serialize_der(),
        )),
    )
}

fn server_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Arc<rustls::server::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::server::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("provider supports safe defaults")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("valid self-signed server config"),
    )
}

fn client_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).expect("trust anchor");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("provider supports safe defaults")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Drive a server-side rustls handshake to completion.
fn server_handshake(conn: &mut rustls::ServerConnection, stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(SERVER_TIMEOUT))
        .expect("read timeout");
    loop {
        while conn.wants_write() {
            conn.write_tls(stream).expect("server write_tls");
        }
        match conn.read_tls(stream) {
            Ok(0) => panic!("server: closed during handshake"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("server read_tls: {e}"),
        }
        conn.process_new_packets().expect("server process");
        if !conn.is_handshaking() {
            return;
        }
    }
}

/// Fill `dst` from the TLS connection. Drain-first: the handshake may have
/// already buffered the payload, so we must read the decrypted buffer BEFORE
/// calling `read_tls` (which would block on a stream with no pending bytes —
/// a deadlock when the peer is itself waiting for our response).
fn fill_conn(conn: &mut rustls::ServerConnection, stream: &mut TcpStream, dst: &mut [u8]) {
    let mut filled = 0usize;
    while filled < dst.len() {
        // 1. Drain whatever is already decrypted. Empty buffer surfaces as
        //    `Err(WouldBlock)` (rustls ReadWorker contract), not `Ok(0)`.
        loop {
            match conn.reader().read(&mut dst[filled..]) {
                Ok(0) => break,
                Ok(n) => {
                    filled += n;
                    if filled >= dst.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("server reader: {e}"),
            }
        }
        if filled >= dst.len() {
            break;
        }
        // 2. Fetch more bytes from the wire.
        match conn.read_tls(stream) {
            Ok(0) => panic!("server: closed early"),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("server read_tls: {e}"),
        }
        conn.process_new_packets().expect("server process");
    }
}

// ---------------------------------------------------------------------------
// Fake servers
// ---------------------------------------------------------------------------

/// DoT server: framed query in → framed response out. An empty `response`
/// yields the zero-length frame (ClosedEarly path on the client).
fn spawn_dot_server(
    listener: TcpListener,
    config: Arc<rustls::server::ServerConfig>,
    response: Vec<u8>,
    done: mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            let _ = done.send(());
            return;
        };
        let mut conn = rustls::ServerConnection::new(config).expect("server conn");
        server_handshake(&mut conn, &mut stream);
        let mut len_buf = [0u8; 2];
        fill_conn(&mut conn, &mut stream, &mut len_buf);
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut query = vec![0u8; len];
        fill_conn(&mut conn, &mut stream, &mut query);
        let mut framed = vec![0u8; 2 + response.len()];
        framed[..2].copy_from_slice(&(response.len() as u16).to_be_bytes());
        framed[2..].copy_from_slice(&response);
        conn.writer().write_all(&framed).expect("server write");
        conn.write_tls(&mut stream).expect("server flush");
        let _ = done.send(());
    });
}

/// DoH-over-TLS server: reads the request head, answers HTTP with the
/// given status/body. `garbage=true` answers with raw non-TLS bytes after
/// the request (client process_new_packets must fail → typed Tls error).
fn spawn_doh_tls_server(
    listener: TcpListener,
    config: Arc<rustls::server::ServerConfig>,
    status: u16,
    body: Vec<u8>,
    garbage: bool,
    done: mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            let _ = done.send(());
            return;
        };
        stream.set_read_timeout(Some(SERVER_TIMEOUT)).ok();
        let mut conn = rustls::ServerConnection::new(config).expect("server conn");
        server_handshake(&mut conn, &mut stream);
        // Read until the head separator or EOF (drain-first: the request
        // may already be buffered by the handshake's final process step).
        let mut raw = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            // Drain already-decrypted bytes first.
            let mut got_sep = false;
            loop {
                match conn.reader().read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            got_sep = true;
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if got_sep {
                break;
            }
            // Need more bytes from the wire.
            match conn.read_tls(&mut stream) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            if conn.process_new_packets().is_err() {
                break;
            }
        }
        if garbage {
            // Raw bytes that are not a valid TLS record.
            let _ = stream.write_all(b"garbage-not-a-tls-record");
            let _ = stream.flush();
            let _ = done.send(());
            return;
        }
        let mut out = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        out.extend_from_slice(&body);
        conn.writer().write_all(&out).expect("server write");
        conn.write_tls(&mut stream).expect("server flush");
        let _ = done.send(());
    });
}

/// Plain-HTTP DoH server: same semantics without TLS. `no_separator`
/// answers without the head terminator; `garbage_body` skips the body.
fn spawn_doh_plain_server(
    listener: TcpListener,
    status: u16,
    body: Vec<u8>,
    no_separator: bool,
    done: mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            let _ = done.send(());
            return;
        };
        stream.set_read_timeout(Some(SERVER_TIMEOUT)).ok();
        // Read until the head separator or EOF.
        let mut raw = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if no_separator {
            let _ = stream.write_all(b"no separator anywhere in this response");
            let _ = stream.flush();
            let _ = done.send(());
            return;
        }
        let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n\r\n").into_bytes();
        out.extend_from_slice(&body);
        let _ = stream.write_all(&out);
        let _ = stream.flush();
        let _ = done.send(());
    });
}

/// Plain TCP server for the framing edge: reads one framed query, answers
/// with the given raw bytes (used for the zero-length frame → ClosedEarly).
fn spawn_framed_tcp_server(listener: TcpListener, answer: Vec<u8>, done: mpsc::Sender<()>) {
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            let _ = done.send(());
            return;
        };
        stream.set_read_timeout(Some(SERVER_TIMEOUT)).ok();
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_ok() {
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; len];
            let _ = stream.read_exact(&mut q);
            let _ = stream.write_all(&answer);
            let _ = stream.flush();
        }
        let _ = done.send(());
    });
}

fn bind() -> (
    TcpListener,
    SocketAddr,
    mpsc::Sender<()>,
    mpsc::Receiver<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    (listener, addr, tx, rx)
}

fn wait_done(rx: mpsc::Receiver<()>) {
    rx.recv_timeout(SERVER_TIMEOUT)
        .expect("server thread finished");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn udp_transport_describe() {
    // D-54: describe surface of the plain UDP transport.
    let t = UdpTransport {
        addr: SocketAddr::from(([192, 0, 2, 1], 53)),
    };
    assert_eq!(t.describe(), "udp://192.0.2.1:53");
}

#[test]
fn tcp_zero_length_frame_is_closed_early() {
    // D-54: the RFC 7766 framing guard — a zero-length prefix means the
    // peer closed without a message.
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_framed_tcp_server(listener, vec![0x00, 0x00], done_tx);
    let t = TcpTransport { addr };
    let err = t
        .query(&[0x01, 0x02])
        .expect_err("zero-length frame must fail");
    assert!(matches!(err, DnsTransportError::ClosedEarly));
    wait_done(done_rx);
}

#[test]
fn dot_transport_roundtrip() {
    // D-54: full DoT exchange. Pins the D-54 fix — the framed query must
    // reach the server through the TLS writer (previously it never did).
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_dot_server(listener, config, vec![0xAA, 0xBB, 0xCC], done_tx);
    let t = DotTransport {
        addr,
        server_name: "localhost".to_owned(),
        config: client_cfg,
    };
    let resp = t.query(&[0x01, 0x02, 0x03]).expect("DoT roundtrip");
    assert_eq!(resp, vec![0xAA, 0xBB, 0xCC]);
    assert_eq!(t.describe(), format!("dot://{addr}"));
    wait_done(done_rx);
}

#[test]
fn dot_transport_ip_literal_sni() {
    // D-54: the IpAddress SNI variant (RFC 6066 §3) for IP-literal
    // endpoints — the cert carries the 127.0.0.1 SAN.
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_dot_server(listener, config, vec![0x01], done_tx);
    let t = DotTransport {
        addr,
        server_name: "127.0.0.1".to_owned(),
        config: client_cfg,
    };
    let resp = t.query(&[0x09]).expect("IP-literal SNI roundtrip");
    assert_eq!(resp, vec![0x01]);
    wait_done(done_rx);
}

#[test]
fn dot_transport_zero_length_frame() {
    // D-54: read_tls_framed rejects a zero-length answer frame.
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_dot_server(listener, config, vec![], done_tx);
    let t = DotTransport {
        addr,
        server_name: "localhost".to_owned(),
        config: client_cfg,
    };
    let err = t.query(&[0x01]).expect_err("zero-length frame must fail");
    assert!(matches!(err, DnsTransportError::ClosedEarly));
    wait_done(done_rx);
}

#[test]
fn doh_tls_roundtrip_and_describe() {
    // D-54: DoH over TLS — GET request head, 200 response, body extracted.
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_tls_server(listener, config, 200, b"DNSBODY".to_vec(), false, done_tx);
    let t = DohTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "localhost".to_owned(),
        config: client_cfg,
    };
    let resp = t.query(&[0x01, 0x02]).expect("DoH TLS roundtrip");
    assert_eq!(resp, b"DNSBODY");
    assert_eq!(t.describe(), "doh://localhost");
    wait_done(done_rx);
}

#[test]
fn doh_tls_bad_status() {
    // D-54: non-200 status surfaces typed.
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_tls_server(listener, config, 503, vec![], false, done_tx);
    let t = DohTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "localhost".to_owned(),
        config: client_cfg,
    };
    let err = t.query(&[0x01]).expect_err("503 must fail");
    assert!(matches!(err, DnsTransportError::BadStatus(503)));
    wait_done(done_rx);
}

#[test]
fn doh_tls_garbage_response_is_typed_tls_error() {
    // D-54: non-TLS bytes after the request fail process_new_packets →
    // the typed Tls error arm (never a panic, never a silent empty body).
    let (certs, key) = self_signed();
    let config = server_config(certs.clone(), key);
    let client_cfg = client_config(certs);
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_tls_server(listener, config, 200, vec![], true, done_tx);
    let t = DohTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "localhost".to_owned(),
        config: client_cfg,
    };
    let err = t.query(&[0x01]).expect_err("garbage must fail");
    assert!(matches!(err, DnsTransportError::Tls(_)));
    wait_done(done_rx);
}

#[test]
fn doh_plain_roundtrip_and_describe() {
    // D-54: plaintext DoH (http:// scheme) roundtrip.
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_plain_server(listener, 200, b"PLAINBODY".to_vec(), false, done_tx);
    let t = DohPlainTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
    };
    let resp = t.query(&[0x01, 0x02]).expect("plain DoH roundtrip");
    assert_eq!(resp, b"PLAINBODY");
    assert_eq!(t.describe(), "doh-plain://doh.example");
    wait_done(done_rx);
}

#[test]
fn doh_plain_error_shapes() {
    // D-54: the three plaintext failure shapes — bad status, empty body,
    // missing head separator.
    // (a) bad status
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_plain_server(listener, 404, vec![], false, done_tx);
    let t = DohPlainTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
    };
    assert!(matches!(
        t.query(&[0x01]).expect_err("404"),
        DnsTransportError::BadStatus(404)
    ));
    wait_done(done_rx);
    // (b) empty body with 200
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_plain_server(listener, 200, vec![], false, done_tx);
    let t = DohPlainTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
    };
    assert!(matches!(
        t.query(&[0x01]).expect_err("empty body"),
        DnsTransportError::ClosedEarly
    ));
    wait_done(done_rx);
    // (c) no head separator
    let (listener, addr, done_tx, done_rx) = bind();
    spawn_doh_plain_server(listener, 200, vec![], true, done_tx);
    let t = DohPlainTransport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
    };
    assert!(matches!(
        t.query(&[0x01]).expect_err("no separator"),
        DnsTransportError::ClosedEarly
    ));
    wait_done(done_rx);
}

// ---------------------------------------------------------------------------
// Network-bound transports (DoH H2 / DoH H3 / DoQ): offline `describe`
// surface. Their `query_async` success paths require a live h2/h3/QUIC
// server and are covered by the informational live-matrix cells in
// `dns_live_interop.rs` (D-54 category L — documented network gate).
// ---------------------------------------------------------------------------

#[test]
fn network_transports_describe_surface() {
    // D-54: describe() never leaks beyond the endpoint; no network touched.
    let cfg = client_config(vec![]);
    let addr: SocketAddr = ([198, 51, 100, 7], 443).into();
    let h2 = DohH2Transport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
        config: cfg.clone(),
    };
    assert_eq!(h2.describe(), "h2://198.51.100.7:443/dns-query");
    let h3 = DohH3Transport {
        addr,
        path: "/dns-query".to_owned(),
        server_name: "doh.example".to_owned(),
        config: cfg.clone(),
    };
    assert_eq!(h3.describe(), "h3://198.51.100.7:443/dns-query");
    let doq = DoqTransport {
        addr: ([198, 51, 100, 7], 853).into(),
        server_name: "doh.example".to_owned(),
        config: cfg,
    };
    assert_eq!(doq.describe(), "doq://198.51.100.7:853");
}
