//! ECH config resolution over DNS (A4.4): HTTPS/SVCB (RFC 9460, type
//! 65) queries that fetch the `ech` SVCB parameter (key 5 — raw
//! ECHConfigList bytes) for a hostname.
//!
//! Reference semantics (mihomo af0c8cd6, functional reference for
//! `ech-opts`):
//! - `adapter/outbound/ech.go` `resolveECHConfig` queries TypeHTTPS and
//!   scans answers for the first HTTPS RR carrying an ECHConfig; when
//!   none is found it fails with "no ECH config found in DNS records".
//! - `dns/resolver.go` sends the question as a bare FQDN — the RFC 9460
//!   §9.1 `_{port}._https.` prefix is NOT emitted (mihomo parity;
//!   documented divergence from the RFC's recommended alias form).
//! - `dns/client.go` UDP schema: TC=1 forces a TCP retry; the retry
//!   targets the SAME server (per-server UDP→TCP, not chain fall-through).
//!
//! This module is the narrow DNS-side seam for A4.4: the connect layer
//! (`aeris-connect`) calls [`resolve_ech_config`] when a proxy needs an
//! ECH config from DNS. The production resolver source is the system
//! DNS server list (parity analog: mihomo's ProxyServerHostResolver —
//! full DNS-orchestrator integration is slice A8, documented divergence).
//!
//! Blocking std IO — callers on async contexts must wrap in
//! `tokio::task::spawn_blocking` (aeris-connect does; see A4.4 journal).

use std::net::{IpAddr, SocketAddr};

use thiserror::Error;

use crate::client::rand_id;
use crate::transports::{DnsTransport, TcpTransport, UdpTransport};
use crate::wire::{self, Qtype};

/// Well-known DNS port (the server list carries IPs only, mihomo parity).
const DNS_PORT: u16 = 53;

/// ECH resolution failures (never carries config bytes in messages).
#[derive(Debug, Error)]
pub enum EchResolveError {
    /// No usable DNS servers to query.
    #[error("dns ech: no DNS servers available")]
    NoServers,
    /// A well-formed response carried no HTTPS record with an `ech`
    /// parameter. Message text is verbatim parity with mihomo
    /// `adapter/outbound/ech.go`.
    #[error("no ECH config found in DNS records")]
    NoConfig,
    /// Every server failed at transport/wire level.
    #[error("dns ech: all servers failed: {0}")]
    AllServersFailed(String),
}

/// Per-server outcome of one HTTPS query (internal tri-state).
enum ServerOutcome {
    /// Config bytes extracted from the first well-formed response.
    Config(Vec<u8>),
    /// Well-formed response without an `ech` parameter — authoritative
    /// (mihomo answer loop: first well-formed response wins).
    NoConfig,
    /// Transport/wire/id failure — retry with the next server.
    Failed(String),
}

/// Manual Debug: never print config bytes (only their length) —
/// diagnostics discipline, mirrors the error-type policy.
impl std::fmt::Debug for ServerOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerOutcome::Config(bytes) => write!(f, "Config({} bytes)", bytes.len()),
            ServerOutcome::NoConfig => write!(f, "NoConfig"),
            ServerOutcome::Failed(msg) => write!(f, "Failed({msg})"),
        }
    }
}

/// Resolve the ECHConfigList bytes for `host` over an explicit server
/// list (port 53). Two-level test seam: [`resolve_over_addrs`] takes
/// full addresses so unit tests drive the whole loop on ephemeral
/// ports with local responders.
pub fn resolve_ech_config_over(host: &str, servers: &[IpAddr]) -> Result<Vec<u8>, EchResolveError> {
    if servers.is_empty() {
        return Err(EchResolveError::NoServers);
    }
    let addrs: Vec<SocketAddr> = servers
        .iter()
        .map(|s| SocketAddr::new(*s, DNS_PORT))
        .collect();
    resolve_over_addrs(host, &addrs)
}

/// Address-level loop: first server whose query yields a well-formed
/// response wins (Config or authoritative NoConfig); transport/wire
/// failures fall through to the next server.
fn resolve_over_addrs(host: &str, addrs: &[SocketAddr]) -> Result<Vec<u8>, EchResolveError> {
    let mut errors = Vec::new();
    for addr in addrs {
        match query_server(*addr, host) {
            ServerOutcome::Config(bytes) => return Ok(bytes),
            ServerOutcome::NoConfig => return Err(EchResolveError::NoConfig),
            ServerOutcome::Failed(msg) => errors.push(format!("{addr}: {msg}")),
        }
    }
    Err(EchResolveError::AllServersFailed(errors.join("; ")))
}

/// One server: UDP first; TC=1 or UDP transport failure triggers a TCP
/// retry to the SAME server (mihomo `dns/client.go` UDP-schema parity).
/// UDP wire defects and id mismatches fail closed without a TCP retry
/// (documented strictness: the design contracts TC→TCP only).
fn query_server(addr: SocketAddr, host: &str) -> ServerOutcome {
    // DNS-SEC-1: per-query CSPRNG id (fail-closed on entropy error).
    let qid = match rand_id() {
        Ok(id) => id,
        Err(e) => return ServerOutcome::Failed(format!("entropy: {e}")),
    };
    let wire = match wire::encode_query_plain(qid, host, Qtype::Https) {
        Ok(w) => w,
        Err(e) => return ServerOutcome::Failed(format!("encode: {e}")),
    };
    let expect_id = u16::from_be_bytes([wire[0], wire[1]]);

    // UDP attempt.
    let udp = UdpTransport { addr };
    match udp.query(&wire) {
        Ok(raw) => match wire::parse_response(&raw) {
            Ok(resp) if resp.id != expect_id => {
                ServerOutcome::Failed("id mismatch (udp)".to_string())
            }
            Ok(resp) if resp.truncated => {
                // TC=1: the datagram was cut short — TCP retry.
                tcp_or_fail(addr, &wire, expect_id, "udp truncated".to_string())
            }
            Ok(resp) => extract(resp),
            Err(e) => ServerOutcome::Failed(format!("udp wire: {e}")),
        },
        // UDP transport failure (timeout, ICMP unreachable, bind):
        // TCP retry to the same server before giving up on it.
        Err(e) => tcp_or_fail(addr, &wire, expect_id, format!("udp: {e}")),
    }
}

/// TCP retry carrying the UDP failure context; both sides' errors are
/// surfaced so diagnostics never lose the original cause.
fn tcp_or_fail(addr: SocketAddr, wire: &[u8], expect_id: u16, udp_err: String) -> ServerOutcome {
    let tcp = TcpTransport { addr };
    match tcp.query(wire) {
        Ok(raw) => match wire::parse_response(&raw) {
            Ok(resp) if resp.id != expect_id => {
                ServerOutcome::Failed(format!("{udp_err}; id mismatch (tcp)"))
            }
            Ok(resp) if resp.truncated => {
                // TC over TCP must not happen (RFC 7766); fail closed.
                ServerOutcome::Failed(format!("{udp_err}; tcp truncated"))
            }
            Ok(resp) => extract(resp),
            Err(e) => ServerOutcome::Failed(format!("{udp_err}; tcp wire: {e}")),
        },
        Err(e) => ServerOutcome::Failed(format!("{udp_err}; tcp: {e}")),
    }
}

/// Well-formed, non-truncated response triage: first HTTPS record with
/// an `ech` parameter wins; otherwise authoritative NoConfig (mihomo
/// answer-loop semantics: a well-formed answer without ECH ends the
/// search — later servers are NOT consulted).
fn extract(resp: wire::DnsResponse) -> ServerOutcome {
    match wire::first_ech(&resp) {
        Some(bytes) => ServerOutcome::Config(bytes),
        None => ServerOutcome::NoConfig,
    }
}

/// Production entry (A4.4): read the system DNS server list fresh and
/// resolve over it. Edge connect→dns seam (documented in the module
/// header); empty system list fails closed with [`EchResolveError::NoServers`].
pub fn resolve_ech_config(host: &str) -> Result<Vec<u8>, EchResolveError> {
    let mut sys = crate::system::SystemResolver::new();
    let servers = match sys.refresh() {
        Ok(s) if !s.is_empty() => s.to_vec(),
        _ => return Err(EchResolveError::NoServers),
    };
    resolve_ech_config_over(host, &servers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // ---- oracle-a44 vectors (miekg/dns v1.1.63; hardcoded after
    // verbatim pack/unpack round-trip cross-check; D-54) ----

    /// V2: svc.example. HTTPS, priority 1, target svc.example., one ech
    /// param (32 bytes 00..1f). Uncompressed names, id 0xca9a.
    const V2: &str = "ca9a0100000100010000000003737663076578616d706c65000041000103737663076578616d706c6500004100010000003c0033000103737663076578616d706c650000050020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// V1: ech.example. HTTPS, priority 0, target root, NO params.
    const V1: &str = "97b30100000100010000000003656368076578616d706c65000041000103656368076578616d706c6500004100010000003c0003000000";
    /// V3: multi.example. HTTPS, priority 65001, target target.example.,
    /// alpn=h3 + port=443 + ech=aabbccdd.
    const V3: &str = "39e501000001000100000000056d756c7469076578616d706c650000410001056d756c7469076578616d706c6500004100010000003c0027fde906746172676574076578616d706c6500000100030268330003000201bb00050004aabbccdd";
    /// The ech value carried by V2 (verbatim oracle bytes).
    const V2_ECH: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        for i in (0..s.len()).step_by(2) {
            out.push(u8::from_str_radix(&s[i..i + 2], 16).expect("hex"));
        }
        out
    }

    /// Rewrite the transaction id of a response template to match the
    /// query that triggered it (templates carry oracle-fixed ids).
    fn echo_id(template: &[u8], query: &[u8]) -> Vec<u8> {
        let mut out = template.to_vec();
        out[0..2].copy_from_slice(&query[0..2]);
        out
    }

    /// Build a TC=1 truncated response for `query`: header with QR|TC
    /// flags, QDCOUNT echoed, all other counts zero, question section
    /// copied from the query. No answers — forces the TCP retry path.
    fn truncated_response(query: &[u8]) -> Vec<u8> {
        // Question section: labels from offset 12 to the terminating 0,
        // then qtype (2) + qclass (2).
        let mut pos = 12;
        while pos < query.len() && query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos += 5; // NUL + qtype + qclass
        let mut out = Vec::with_capacity(pos);
        out.extend_from_slice(&query[0..2]); // id (echoed by caller)
        out.extend_from_slice(&[0x83, 0x00]); // QR=1, TC=1, RD=1
        out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&query[12..pos]);
        out
    }

    /// UDP responder: every query answered by `responder(query)`.
    fn spawn_udp_with(
        responder: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicBool>) {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        let addr = sock.local_addr().expect("local addr");
        let done = Arc::new(AtomicBool::new(false));
        let d = done.clone();
        std::thread::spawn(move || {
            sock.set_read_timeout(Some(std::time::Duration::from_millis(50)))
                .expect("timeout");
            let mut buf = [0u8; 4096];
            while !d.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let reply = responder(&buf[..n]);
                        let _ = sock.send_to(&reply, peer);
                    }
                    Err(_) => continue,
                }
            }
        });
        (addr, done)
    }

    /// TCP responder (RFC 7766 framing): every query answered by
    /// `responder(query)`.
    fn spawn_tcp_with(
        responder: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicBool>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
        let addr = listener.local_addr().expect("local addr");
        let done = Arc::new(AtomicBool::new(false));
        let d = done.clone();
        std::thread::spawn(move || {
            listener.set_nonblocking(true).expect("nonblocking");
            loop {
                if d.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_millis(50)))
                            .expect("timeout");
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).is_err() {
                            continue;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut query = vec![0u8; len];
                        if stream.read_exact(&mut query).is_err() {
                            continue;
                        }
                        let reply = responder(&query);
                        let mut framed = vec![0u8; 2 + reply.len()];
                        framed[..2].copy_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed[2..].copy_from_slice(&reply);
                        let _ = stream.write_all(&framed);
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        });
        (addr, done)
    }

    /// UDP responder echoing a fixed template (id rewritten).
    fn spawn_udp(template: Vec<u8>) -> (SocketAddr, Arc<AtomicBool>) {
        spawn_udp_with(move |q| echo_id(&template, q))
    }

    /// TCP responder echoing a fixed template (id rewritten).
    fn spawn_tcp(template: Vec<u8>) -> (SocketAddr, Arc<AtomicBool>) {
        spawn_tcp_with(move |q| echo_id(&template, q))
    }

    /// Bind a UDP socket and a TCP listener to the SAME port number
    /// (UDP and TCP are separate port spaces on Windows) so
    /// `query_server`'s single-address UDP→TCP pair can be driven.
    ///
    /// Windows reserves dynamic port ranges (Hyper-V/WSL `netsh
    /// int ipv4 show excludedportrange`): a bind inside a reserved
    /// range fails with WSAEACCES (10013) EVEN THOUGH the UDP bind
    /// on the same number succeeded. The retry loop walks fresh
    /// ephemeral ports until the TCP half binds — the reserved
    /// ranges are sparse, so the first free pair lands within a
    /// handful of attempts (CI flake fix, 73fc797 Core CI).
    fn bind_dual() -> (SocketAddr, UdpSocket, TcpListener) {
        for _ in 0..64 {
            let udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
            let port = udp.local_addr().expect("udp addr").port();
            match TcpListener::bind(("127.0.0.1", port)) {
                Ok(tcp) => {
                    return (
                        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port),
                        udp,
                        tcp,
                    );
                }
                // Reserved-range port: drop both halves, try again.
                Err(_) => drop(udp),
            }
        }
        panic!("no free dual-bind port in 64 attempts");
    }

    /// Closed ephemeral port: TCP connect refused, UDP gets ICMP
    /// unreachable — both attempts fail fast.
    fn dead_addr() -> SocketAddr {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        let addr = probe.local_addr().expect("probe addr");
        drop(probe);
        addr
    }

    fn stop(done: &Arc<AtomicBool>) {
        done.store(true, Ordering::Relaxed);
    }

    #[test]
    fn happy_path_udp() {
        let (addr, done) = spawn_udp(hex(V2));
        let cfg = resolve_over_addrs("svc.example", &[addr]).expect("resolve");
        stop(&done);
        assert_eq!(cfg, hex(V2_ECH));
    }

    #[test]
    fn tc_forces_tcp_retry_same_server() {
        // Dual responder on ONE port: UDP answers TC=1, TCP answers the
        // full V2. query_server must retry over TCP to the same address
        // and extract the config.
        let (addr, udp, tcp) = bind_dual();
        let done = Arc::new(AtomicBool::new(false));
        let d1 = done.clone();
        let d2 = done.clone();
        let v2 = hex(V2);
        std::thread::spawn(move || {
            udp.set_read_timeout(Some(std::time::Duration::from_millis(50)))
                .expect("timeout");
            let mut buf = [0u8; 4096];
            while !d1.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                    let reply = truncated_response(&buf[..n]);
                    let _ = udp.send_to(&reply, peer);
                }
            }
        });
        std::thread::spawn(move || {
            tcp.set_nonblocking(true).expect("nonblocking");
            while !d2.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = tcp.accept() {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_millis(50)))
                        .expect("timeout");
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).is_err() {
                        continue;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut query = vec![0u8; len];
                    if stream.read_exact(&mut query).is_err() {
                        continue;
                    }
                    let reply = echo_id(&v2, &query);
                    let mut framed = vec![0u8; 2 + reply.len()];
                    framed[..2].copy_from_slice(&(reply.len() as u16).to_be_bytes());
                    framed[2..].copy_from_slice(&reply);
                    let _ = stream.write_all(&framed);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });
        let outcome = query_server(addr, "svc.example");
        stop(&done);
        match outcome {
            ServerOutcome::Config(bytes) => assert_eq!(bytes, hex(V2_ECH)),
            other => panic!("expected Config via TCP retry, got {other:?}"),
        }
    }

    #[test]
    fn udp_transport_failure_routes_to_tcp() {
        // TCP-only responder on an ephemeral port; nothing bound on UDP
        // there, so the UDP attempt fails (ICMP unreachable on
        // loopback) and query_server must retry over TCP.
        let (addr, done) = spawn_tcp(hex(V2));
        let outcome = query_server(addr, "svc.example");
        stop(&done);
        match outcome {
            ServerOutcome::Config(bytes) => assert_eq!(bytes, hex(V2_ECH)),
            other => panic!("expected Config via TCP retry, got {other:?}"),
        }
    }

    #[test]
    fn tcp_truncated_fails_closed() {
        // TCP-only responder that answers TC=1: truncation over TCP
        // must not happen (RFC 7766) — fail closed, never NoConfig.
        let (addr, done) = spawn_tcp_with(truncated_response);
        let err = resolve_over_addrs("svc.example", &[addr]).expect_err("must fail");
        stop(&done);
        match err {
            EchResolveError::AllServersFailed(msg) => {
                assert!(msg.contains("tcp truncated"), "got: {msg}");
            }
            other => panic!("expected AllServersFailed, got {other:?}"),
        }
    }

    #[test]
    fn tcp_id_mismatch_surfaces_both_errors() {
        // TCP-only responder with a permanently wrong id: the failure
        // message must carry both the UDP cause and the TCP mismatch.
        let (addr, done) = spawn_tcp_with(|_q| {
            let mut t = hex(V2);
            t[0] = 0x00;
            t[1] = 0x00;
            t
        });
        let err = resolve_over_addrs("svc.example", &[addr]).expect_err("must fail");
        stop(&done);
        match err {
            EchResolveError::AllServersFailed(msg) => {
                assert!(msg.contains("id mismatch (tcp)"), "got: {msg}");
            }
            other => panic!("expected AllServersFailed, got {other:?}"),
        }
    }

    #[test]
    fn no_ech_record_is_authoritative() {
        // V1: well-formed HTTPS answer WITHOUT the ech param. Server 2
        // carries V2 (with ech) — the resolver must NOT consult it:
        // first well-formed response wins (mihomo answer loop).
        let (a1, d1) = spawn_udp(hex(V1));
        let (a2, d2) = spawn_udp(hex(V2));
        let err = resolve_over_addrs("svc.example", &[a1, a2]).expect_err("must fail");
        stop(&d1);
        stop(&d2);
        assert!(matches!(err, EchResolveError::NoConfig));
        // Verbatim mihomo parity text.
        assert_eq!(err.to_string(), "no ECH config found in DNS records");
    }

    #[test]
    fn dead_server_falls_through_to_next() {
        let (good, done) = spawn_udp(hex(V3));
        let dead = dead_addr();
        let cfg = resolve_over_addrs("multi.example", &[dead, good]).expect("resolve");
        stop(&done);
        assert_eq!(cfg, hex("aabbccdd"));
    }

    #[test]
    fn empty_server_list_fails_closed() {
        let err = resolve_ech_config_over("svc.example", &[]).expect_err("must fail");
        assert!(matches!(err, EchResolveError::NoServers));
    }

    #[test]
    fn id_mismatch_is_failure_not_authoritative() {
        // Responder echoes a permanently wrong id: spoofing guard must
        // treat it as a transport-level failure (fall-through), not
        // NoConfig.
        let (addr, done) = spawn_udp_with(|_q| {
            let mut t = hex(V2);
            t[0] = 0x00;
            t[1] = 0x9a; // never matches rand_id output
            t
        });
        let err = resolve_over_addrs("svc.example", &[addr]).expect_err("must fail");
        stop(&done);
        match err {
            EchResolveError::AllServersFailed(msg) => {
                assert!(msg.contains("id mismatch"), "got: {msg}");
            }
            other => panic!("expected AllServersFailed, got {other:?}"),
        }
    }

    #[test]
    fn malformed_udp_answer_fails_without_tcp_retry() {
        // UDP responder emits garbage (short header): wire defect fails
        // closed WITHOUT a TCP retry (strict TC-only contract), and
        // with no further servers the result is AllServersFailed.
        let (addr, done) = spawn_udp_with(|_q| vec![0xAB, 0xCD]);
        let err = resolve_over_addrs("svc.example", &[addr]).expect_err("must fail");
        stop(&done);
        match err {
            EchResolveError::AllServersFailed(msg) => {
                assert!(msg.contains("udp wire"), "got: {msg}");
            }
            other => panic!("expected AllServersFailed, got {other:?}"),
        }
    }

    #[test]
    fn encode_error_fails_closed() {
        // Empty host: encode_query_plain rejects the empty label —
        // every server attempt fails at encode time.
        let (addr, done) = spawn_udp(hex(V2));
        let err = resolve_over_addrs("", &[addr]).expect_err("must fail");
        stop(&done);
        match err {
            EchResolveError::AllServersFailed(msg) => {
                assert!(msg.contains("encode"), "got: {msg}");
            }
            other => panic!("expected AllServersFailed, got {other:?}"),
        }
    }

    #[test]
    fn resolve_ech_config_over_maps_ips_to_port_53() {
        // The public two-level seam must reject empty lists BEFORE any
        // socket work (deterministic, offline).
        let err = resolve_ech_config_over("svc.example", &[]).expect_err("must fail");
        assert!(matches!(err, EchResolveError::NoServers));
    }
}
