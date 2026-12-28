//! zapret_probe — the concrete probe transport (10g-4а, D-g23).
//!
//! The `ProbeTransport` seam (aeris-dpi probe.rs:331-336, decision D1)
//! is SYNCHRONOUS and free of HTTP/TLS dependencies: the concrete
//! implementation «HTTPS через DIRECT-путь ядра и DNS ядра»
//! (D-38/ARCHITECTURE:81) lands HERE, in the core (the dependency cone
//! already carries aeris-dns/aeris-tls/rustls — zero new graph nodes).
//!
//! # Architecture (the sync diagnostic class)
//!
//! The bridge is fully SYNCHRONOUS — the aeris-dns diagnostic class
//! (std TcpStream + explicit timeouts + rustls over a blocking stream,
//! the DoH precedent): no block_on, no runtime ownership, callable from
//! ANY thread (the tick-grid thread, the watchdog worker, tests). The
//! proxy-path I/O class (aeris-transport, async capacity-disciplined)
//! is a different concern — probes are diagnostics, not data flows.
//!
//! Phases per attempt (parity the reference probes.rs@78bc61e):
//!
//! 1. Dns — the pinned target host through an explicit-config UDP query
//!    path (aeris-dns wire primitives; NEVER the system resolver —
//!    D-36); `dns_ms` measures this phase;
//! 2. Tcp — connect to the request host (the reference pattern where
//!    the DNS host and the URL host differ: the Discord probes);
//! 3. Tls — rustls handshake (system trust via [`aeris_tls`], SNI with
//!    the IpAddress variant for literals — the aeris-dns tls.rs shape);
//! 4. Http — one HTTP/1.1 GET (`Connection: close`, browser User-Agent
//!    parity), status line + optional deep-body phase past the freeze
//!    zone (48 KiB target / 32 KiB pass / 5 s chunk / 10 s deadline).
//!
//! `latency_ms` = the HTTP-phase interval (from BEFORE the TCP connect
//! to the headers received — parity the reference `http_time_ms` /
//! `total_rtt > 450` rule).
//!
//! # Custom targets (the M-6 guard parity)
//!
//! `ProbeTarget::Custom` normalizes (HTTPS-only, host/port split —
//! IPv6-aware) and passes the reference guards: public-routable IPs
//! only ([`is_public_ip`] full range checks), no localhost-style
//! hostnames, DNS-rebinding check (EVERY resolved address public).
//! Divergence: the reference caps untrusted redirects at 2; this bridge
//! follows NO redirects at all — the first status is reported (the ok
//! set counts 301/302 «reachable»), fail-closed against redirect-chain
//! bouncing.
//!
//! # Documented divergences (D-36 discipline)
//!
//! 1. DNS phase shape: the reference caps resolution at 2 s around the
//!    system `lookup_host`. Aeris policy D-36 replaces the system
//!    resolver with an explicit-config query path — the phase budget
//!    (DNS_TIMEOUT_MS) IS honoured here (a bridge-local UDP query with
//!    the socket timeout bounded by the phase deadline), and every
//!    resolved address is extracted (the rebinding guard needs them;
//!    `BootstrapResolver::resolve` returns only the first A record).
//!    UDP-only per server (the resolver's UDP+TCP pairing is the
//!    resolution-layer shape; the diagnostic phase keeps one path).
//! 2. No connection pooling / no keep-alive: one stream per probe
//!    (clarity over speed — the aeris-dns tls.rs rationale; the probe
//!    cadence is minutes).
//! 3. QUIC/UDP kinds: honest `Failure` (this bridge is HTTPS-only —
//!    D-16/D7; a separate transport owns those kinds).
//! 4. GoogleVideo URL: the reference combines YouTube/GoogleVideo into
//!    ONE probe; the Aeris D-16 four-target set probes googlevideo.com
//!    with the same generate_204 shape (the fact verifies in the live
//!    run — 10g-7 ELEVATED).
//! 5. Deep-body byte accounting counts RAW body bytes (transfer
//!    framing included for chunked responses); the verdict thresholds
//!    are unaffected in practice (the framing overhead is tiny
//!    relative to the 16 KB freeze-zone judgement).

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use aeris_dns::{Qtype, RecordData, encode_query, parse_response};
use aeris_dpi::probe::{
    BodyVerdict, ProbeKind, ProbeMetrics, ProbeOutcome, ProbePhase, ProbeRequest, ProbeTarget,
    ProbeTransport, defaults,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

/// The browser User-Agent parity (the reference client builder —
/// probes.rs@78bc61e `DiagnosticsService::new`).
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

/// The reference connect-phase cap (probes.rs client builder: 2500 ms).
const CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);

/// The pinned probe port (all reference probes target :443).
const HTTPS_PORT: u16 = 443;

/// The DNS query id base (the reference flavour — 0x4152; rotated per
/// query via the atomic counter).
const DNS_QUERY_ID_BASE: u16 = 0x4152;

// ---------------------------------------------------------------------------
// the fixed-target endpoint map (parity probes.rs@78bc61e)
// ---------------------------------------------------------------------------

/// One fixed-target endpoint shape (the reference `probe_*` methods).
#[derive(Clone, Debug, PartialEq, Eq)]
struct FixedEndpoint {
    /// The pinned target host (the DNS-phase timing host — parity the
    /// reference `lookup_host` on `host:port`).
    dns_host: &'static str,
    /// The request host (SNI/Host header; the reference pattern where
    /// the DNS host and the URL host differ: the Discord probes).
    url_host: &'static str,
    /// The light-probe request path.
    path: &'static str,
    /// The deep-probe path (a body-bearing URL; `None` = the light
    /// path stands — a short body then reads ShortBody, «не судить»).
    deep_path: Option<&'static str>,
}

/// The fixed-target map (the D-16 four; `Custom` is NOT fixed — it
/// normalizes separately). Parity sources: `probe_youtube`
/// (www.youtube.com/generate_204), `probe_youtube_deep` (homepage —
/// generate_204 has no body), `probe_discord` (DNS gateway.discord.gg +
/// URL discord.com/api/v10/gateway), `probe_discord_voice` (DNS
/// discord.media + URL discord.com/api/v10/voice/regions).
fn fixed_endpoint(target: &ProbeTarget) -> Option<FixedEndpoint> {
    match target {
        ProbeTarget::YouTube => Some(FixedEndpoint {
            dns_host: "www.youtube.com",
            url_host: "www.youtube.com",
            path: "/generate_204",
            deep_path: Some("/"),
        }),
        // The reference combines YouTube/GoogleVideo into ONE probe;
        // the four-target set probes the pinned googlevideo.com host
        // with the same generate_204 shape (divergence 4).
        ProbeTarget::GoogleVideo => Some(FixedEndpoint {
            dns_host: "googlevideo.com",
            url_host: "googlevideo.com",
            path: "/generate_204",
            deep_path: Some("/"),
        }),
        ProbeTarget::DiscordGateway => Some(FixedEndpoint {
            dns_host: "gateway.discord.gg",
            url_host: "discord.com",
            path: "/api/v10/gateway",
            deep_path: None,
        }),
        ProbeTarget::DiscordVoice => Some(FixedEndpoint {
            dns_host: "discord.media",
            url_host: "discord.com",
            path: "/api/v10/voice/regions",
            deep_path: None,
        }),
        ProbeTarget::Custom(_) => None,
    }
}

// ---------------------------------------------------------------------------
// custom-target normalization (parity probe_custom + parse_host_port)
// ---------------------------------------------------------------------------

/// The custom-target rejection classes (parity the reference messages,
/// English technical text for log neutrality).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CustomTargetError {
    /// Empty target text.
    Empty,
    /// A plain-HTTP target (HTTPS-only parity).
    PlainHttp,
    /// A non-HTTPS scheme or a malformed host/port shape.
    InvalidUrl,
    /// No host in the target text.
    NoHost,
}

impl CustomTargetError {
    /// The honest rejection detail (no secrets — AGENTS §2).
    fn detail(self) -> String {
        match self {
            Self::Empty => "empty target".to_owned(),
            Self::PlainHttp => "HTTP is forbidden for arbitrary probes — use HTTPS".to_owned(),
            Self::InvalidUrl => "malformed target — only HTTPS is allowed".to_owned(),
            Self::NoHost => "no host in the target".to_owned(),
        }
    }
}

/// One normalized custom target (host unbracketed, port, path+query).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CustomRequest {
    host: String,
    port: u16,
    path: String,
}

/// Normalize the custom target text (parity `probe_custom` steps 1-2:
/// trim → empty/plain-HTTP rejects → https prefix or hostport-before-
/// slash → host/port split (IPv6-aware) → bracket strip). The scheme
/// guard rejects every non-HTTPS scheme (the reference relies on
/// `reqwest::Url::parse`; the minimal transcription checks the scheme
/// prefix + the host shape).
fn normalize_custom(text: &str) -> Result<CustomRequest, CustomTargetError> {
    let clean = text.trim();
    if clean.is_empty() {
        return Err(CustomTargetError::Empty);
    }
    if clean.starts_with("http://") {
        return Err(CustomTargetError::PlainHttp);
    }
    // The scheme guard: every «scheme://» form must be HTTPS (parity
    // reqwest — the scheme comparison is case-insensitive there; a
    // mixed-case «HTTP://» fails closed into InvalidUrl).
    if let Some((scheme, _)) = clean.split_once("://")
        && !scheme.eq_ignore_ascii_case("https")
    {
        return Err(CustomTargetError::InvalidUrl);
    }
    // After the guard a present scheme IS https — strip it.
    let rest = clean.split_once("://").map_or(clean, |(_, rem)| rem);
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_owned(), format!("/{p}")),
        None => (rest.to_owned(), "/".to_owned()),
    };
    if hostport.is_empty() {
        return Err(CustomTargetError::NoHost);
    }
    let (host, port) = parse_host_port(&hostport);
    if host.is_empty() {
        return Err(CustomTargetError::NoHost);
    }
    // Bracketed IPv6 literal → unbracketed (parity reqwest `host_str`).
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map(str::to_owned)
        .unwrap_or(host);
    // A stray colon (unbracketed) is not a valid host shape.
    if host.contains(':') && host.parse::<IpAddr>().is_err() {
        return Err(CustomTargetError::InvalidUrl);
    }
    Ok(CustomRequest { host, port, path })
}

/// Split `host`, `host:port`, `[::1]` or `[::1]:port` into (host, port)
/// — the reference `parse_host_port` transcription (IPv6-aware: a bare
/// IPv6 literal never splits on colons).
fn parse_host_port(input: &str) -> (String, u16) {
    let input = input.trim();
    if input.is_empty() {
        return (String::new(), HTTPS_PORT);
    }
    if let Some(rest) = input.strip_prefix('[') {
        // Bracketed IPv6 literal, optionally followed by :port.
        if let Some(end) = rest.find(']') {
            let host = format!("[{}]", &rest[..end]);
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(HTTPS_PORT);
            return (host, port);
        }
        return (input.to_owned(), HTTPS_PORT);
    }
    // Only split on ':' when there is exactly one (hostname / IPv4 + port).
    if input.matches(':').count() == 1
        && let Some((h, p)) = input.split_once(':')
        && !h.is_empty()
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_owned(), port);
    }
    (input.to_owned(), HTTPS_PORT)
}

// ---------------------------------------------------------------------------
// the M-6 guards (parity is_public_ip + the localhost-name list)
// ---------------------------------------------------------------------------

/// True only for publicly routable IP addresses (the reference M-6 SSRF
/// guard — explicit range checks, no nightly-only `is_global`). Parity
/// transcription of `is_public_ip` (probes.rs@78bc61e). NOTE: this is
/// the PROBE guard shape — distinct from aeris-dns `rebind::
/// is_private_addr` (the DNS-06 resolution guard, a different range
/// set and purpose); both stay pinned by their own tests.
fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 10 {
                return false;
            } // 10.0.0.0/8
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return false;
            } // 172.16.0.0/12
            if o[0] == 192 && o[1] == 168 {
                return false;
            } // 192.168.0.0/16
            if o[0] == 127 {
                return false;
            } // 127.0.0.0/8 loopback
            if o[0] == 169 && o[1] == 254 {
                return false;
            } // 169.254.0.0/16 link-local
            if o[0] >= 224 {
                return false;
            } // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
            if o[0] == 0 {
                return false;
            } // 0.0.0.0/8 ("this network")
            if o[0] == 100 && (64..=127).contains(&o[1]) {
                return false;
            } // 100.64.0.0/10 CGNAT
            // Documentation / TEST-NET ranges.
            if (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped / IPv4-compatible forms embed an IPv4 address:
            // judge them by the IPv4 rules (parity the reference —
            // ::ffff:192.168.0.1 must NOT sail through as «public»).
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(&IpAddr::V4(v4));
            }
            let seg = v6.segments();
            if seg[..6] == [0, 0, 0, 0, 0, 0] {
                // IPv4-compatible form (:: and ::1 land here → the IPv4
                // rules reject them).
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_public_ip(&IpAddr::V4(v4));
            }
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            if (seg[0] & 0xfe00) == 0xfc00 {
                return false;
            } // fc00::/7 unique local
            if (seg[0] & 0xffc0) == 0xfe80 {
                return false;
            } // fe80::/10 link-local
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            } // 2001:db8::/32 documentation
            true
        }
    }
}

/// The localhost-style hostname guard (parity `probe_custom`: the
/// outright-blocked name list).
fn is_local_hostname(host: &str) -> bool {
    let h = host.to_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".invalid")
}

// ---------------------------------------------------------------------------
// HTTP wire helpers (the minimal exchange shapes)
// ---------------------------------------------------------------------------

/// Build the one-shot HTTP/1.1 request head (the reference shape: GET +
/// Host + browser User-Agent; `Connection: close` — divergence 2).
fn build_request_head(host: &str, port: u16, path: &str) -> String {
    let host_header = if port == HTTPS_PORT {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
    )
}

/// The malformed-head class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeadError;

/// Extract the HTTP status code from the response head (the status
/// line must carry the `HTTP/` version prefix; a missing head separator
/// still allows the status extraction — the probe judges the code).
fn parse_response_head(raw: &[u8]) -> Result<u16, HeadError> {
    let line_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..line_end]);
    let status_line = head.lines().next().ok_or(HeadError)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(HeadError)?;
    if !version.starts_with("HTTP/") {
        return Err(HeadError);
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(HeadError)
}

/// The pinned ok set (transcription of the aeris-dpi rule —
/// probe.rs:268-270: success class + 204 + 301 + 302; the redirect
/// codes stay «reachable» here). The bridge needs it for the deep-phase
/// gate (parity: the reference runs the body only on an ok status).
fn response_is_ok(code: u16) -> bool {
    code / 100 == 2 || code == 204 || code == 301 || code == 302
}

/// The deep-body verdict accounting (parity `download_body_sample`:
/// bytes >= pass → Passed; clean EOF below → ShortBody («не судить» —
/// the header verdict stands, INCLUDING zero bytes); stall/error/
/// deadline below → Stalled — fail-closed).
fn body_verdict_of(bytes: u64, eof: bool, pass_bytes: u64) -> BodyVerdict {
    if bytes >= pass_bytes {
        BodyVerdict::Passed
    } else if eof {
        BodyVerdict::ShortBody
    } else {
        BodyVerdict::Stalled
    }
}

// ---------------------------------------------------------------------------
// the phase budgets
// ---------------------------------------------------------------------------

/// The remaining budget until `deadline` (zero once past).
fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// One TLS chunk read outcome (the body loop and the header loop share
/// the reader shape; the callers map the classes per phase semantics).
enum TlsChunk {
    /// Plaintext bytes arrived.
    Data(usize),
    /// The peer closed (read_tls surfaced EOF).
    Eof,
    /// No data within the socket timeout window.
    TimedOut,
    /// A read/process failure (the honest detail — no secrets).
    Failed(String),
}

/// Read one chunk of TLS plaintext: feed the connection until plaintext
/// arrives or the socket surfaces EOF/timeout/error (the blocking-socket
/// shape; each `read_tls` is bounded by the socket timeout the caller
/// sets).
fn read_tls_chunk(conn: &mut ClientConnection, stream: &mut TcpStream, buf: &mut [u8]) -> TlsChunk {
    loop {
        match conn.reader().read(buf) {
            Ok(n) if n > 0 => return TlsChunk::Data(n),
            Ok(_) => {
                // No buffered plaintext — pull the next TLS record.
                match conn.read_tls(stream) {
                    Ok(0) => return TlsChunk::Eof,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::TimedOut => return TlsChunk::TimedOut,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return TlsChunk::TimedOut,
                    Err(e) => return TlsChunk::Failed(e.to_string()),
                }
                if let Err(e) = conn.process_new_packets() {
                    return TlsChunk::Failed(e.to_string());
                }
                // Loop: the reader may now hold plaintext.
            }
            Err(e) => return TlsChunk::Failed(e.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// the bridge
// ---------------------------------------------------------------------------

/// The probe shape one attempt resolves to (fixed map / custom
/// normalization).
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeShape {
    /// The pinned target host (the DNS-phase timing host).
    dns_host: String,
    /// The request host (SNI/Host; the connection target after resolve).
    url_host: String,
    /// The request port.
    port: u16,
    /// The request path (deep-adjusted).
    path: String,
    /// Whether the DNS-rebinding guard applies (custom targets only).
    rebinding_guard: bool,
}

/// Resolve the target shape (the fixed map / the custom normalization +
/// text guards). The DNS-rebinding guard needs resolution — it runs in
/// the DNS phase (`rebinding_guard`).
fn probe_shape(target: &ProbeTarget, deep_body: bool) -> Result<ProbeShape, String> {
    if let ProbeTarget::Custom(text) = target {
        let custom = normalize_custom(text).map_err(CustomTargetError::detail)?;
        // The text guards (parity probe_custom): public IPs only, no
        // localhost-style names.
        if let Ok(ip) = custom.host.parse::<IpAddr>() {
            if !is_public_ip(&ip) {
                return Err("target rejected: private and local IPs are not probeable".to_owned());
            }
        } else if is_local_hostname(&custom.host) {
            return Err("target rejected: local hostnames are not probeable".to_owned());
        }
        return Ok(ProbeShape {
            dns_host: custom.host.clone(),
            url_host: custom.host,
            port: custom.port,
            // A custom target has no deep variant: the deep phase reads
            // the normalized path (a short body → ShortBody — honest).
            path: custom.path,
            rebinding_guard: true,
        });
    }
    let endpoint = fixed_endpoint(target)
        .ok_or_else(|| "target rejected: unsupported probe target".to_owned())?;
    let path = if deep_body {
        endpoint.deep_path.unwrap_or(endpoint.path)
    } else {
        endpoint.path
    };
    Ok(ProbeShape {
        dns_host: endpoint.dns_host.to_owned(),
        url_host: endpoint.url_host.to_owned(),
        port: HTTPS_PORT,
        path: path.to_owned(),
        rebinding_guard: false,
    })
}

/// The DNS phase failure classes.
enum DnsPhaseError {
    /// The phase budget exhausted.
    TimedOut,
    /// No server answered with an address (the honest tail — no
    /// secrets: nameserver addresses are config, not secrets).
    NoAnswer(String),
    /// A wire-level defect.
    Wire(String),
}

/// The concrete probe transport (D-g23): HTTPS-over-DIRECT through the
/// core DNS. Construct via [`DirectProbeTransport::with_system_trust`]
/// (the production shape — the system trust store, main.rs precedent)
/// or [`DirectProbeTransport::new`] (an injected config).
pub struct DirectProbeTransport {
    nameservers: Vec<SocketAddr>,
    tls: Arc<ClientConfig>,
    query_id: AtomicU16,
}

impl DirectProbeTransport {
    /// Build with an injected TLS config (the test/composition seam).
    pub fn new(nameservers: Vec<SocketAddr>, tls: Arc<ClientConfig>) -> Self {
        Self {
            nameservers,
            tls,
            query_id: AtomicU16::new(DNS_QUERY_ID_BASE),
        }
    }

    /// Build with the system trust store (the production shape —
    /// `aeris_tls::system_client_config`, the main.rs precedent).
    pub fn with_system_trust(nameservers: Vec<SocketAddr>) -> Result<Self, String> {
        let tls = aeris_tls::system_client_config().map_err(|e| e.to_string())?;
        Ok(Self::new(nameservers, Arc::new(tls)))
    }

    /// One explicit-config UDP DNS query pass: every A/AAAA answer of
    /// the first server that answers with NOERROR (the rebinding guard
    /// needs ALL addresses — divergence 1). The socket timeouts ride
    /// the phase deadline (the budget IS honoured — parity the
    /// reference 2 s cap shape).
    fn dns_query_all(&self, host: &str, deadline: Instant) -> Result<Vec<IpAddr>, DnsPhaseError> {
        // IP literal short-circuit (parity bootstrap.rs:47-52).
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let id = self.query_id.fetch_add(1, Ordering::Relaxed);
        let query =
            encode_query(id, host, Qtype::A).map_err(|e| DnsPhaseError::Wire(e.to_string()))?;
        let mut last_error = String::new();
        for server in &self.nameservers {
            let budget = remaining(deadline);
            if budget.is_zero() {
                return Err(DnsPhaseError::TimedOut);
            }
            let socket = if server.is_ipv6() {
                UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            };
            let socket = match socket {
                Ok(s) => s,
                Err(e) => {
                    last_error = e.to_string();
                    continue;
                }
            };
            let _ = socket.set_read_timeout(Some(budget));
            let _ = socket.set_write_timeout(Some(budget));
            if socket.send_to(&query, server).is_err() {
                // The send failure rides the next-server chain.
                continue;
            }
            let mut buf = [0u8; 4096];
            match socket.recv_from(&mut buf) {
                Ok((n, _)) => match parse_response(&buf[..n]) {
                    Ok(resp) if resp.rcode == 0 => {
                        let addrs: Vec<IpAddr> = resp
                            .answers
                            .iter()
                            .filter_map(|r| match &r.data {
                                RecordData::A(v4) => Some(IpAddr::V4(*v4)),
                                RecordData::Aaaa(v6) => Some(IpAddr::V6(*v6)),
                                _ => None,
                            })
                            .collect();
                        if !addrs.is_empty() {
                            return Ok(addrs);
                        }
                        // NODATA: the next server (parity bootstrap).
                    }
                    Ok(_) => {} // rcode != 0: the next server.
                    Err(e) => last_error = e.to_string(),
                },
                Err(e) if e.kind() == ErrorKind::TimedOut => return Err(DnsPhaseError::TimedOut),
                Err(e) => last_error = e.to_string(),
            }
        }
        Err(DnsPhaseError::NoAnswer(format!(
            "no answer from any configured nameserver ({last_error})"
        )))
    }
}

impl ProbeTransport for DirectProbeTransport {
    /// One probe attempt (the phase chain D-g23; honest observations —
    /// the detail text carries no secrets, AGENTS §2).
    fn probe(&self, request: &ProbeRequest) -> ProbeOutcome {
        // 0. the kind gate (honest rejection — divergence 3).
        if request.kind != ProbeKind::Https {
            return ProbeOutcome::Failure {
                phase: ProbePhase::Http,
                detail: "the DIRECT probe bridge is HTTPS-only (D-16/D7); \
                         QUIC/UDP kinds need a separate transport"
                    .to_owned(),
            };
        }

        let attempt_start = Instant::now();
        let attempt_deadline = attempt_start + request.timeout;

        // 1. the target shape (fixed map / custom normalization+guards).
        let shape = match probe_shape(&request.target, request.deep_body) {
            Ok(shape) => shape,
            Err(detail) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Dns,
                    detail,
                };
            }
        };

        // 2. the DNS phase — dns_ms on the pinned target host (parity
        //    timing); the phase budget honours DNS_TIMEOUT_MS (capped
        //    by the attempt budget).
        let dns_budget = request
            .timeout
            .min(Duration::from_millis(defaults::DNS_TIMEOUT_MS));
        let dns_deadline = attempt_start + dns_budget;
        let dns_start = Instant::now();
        let dns_addrs = match self.dns_query_all(&shape.dns_host, dns_deadline) {
            Ok(addrs) => addrs,
            Err(DnsPhaseError::TimedOut) => {
                return ProbeOutcome::Timeout {
                    phase: ProbePhase::Dns,
                };
            }
            Err(DnsPhaseError::NoAnswer(detail)) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Dns,
                    detail,
                };
            }
            Err(DnsPhaseError::Wire(detail)) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Dns,
                    detail,
                };
            }
        };
        let dns_ms = dns_start.elapsed().as_millis() as u64;

        // The rebinding guard (custom targets): EVERY resolved address
        // must be publicly routable (parity probe_custom M-6).
        if shape.rebinding_guard {
            if dns_addrs.is_empty() {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Dns,
                    detail: "target rejected: the host does not resolve to any address".to_owned(),
                };
            }
            if let Some(ip) = dns_addrs.iter().find(|ip| !is_public_ip(ip)) {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Dns,
                    detail: format!(
                        "target rejected: the host resolves to a non-public address ({ip})"
                    ),
                };
            }
        }
        if dns_addrs.is_empty() {
            return ProbeOutcome::Failure {
                phase: ProbePhase::Dns,
                detail: format!("dns: {} did not resolve to any address", shape.dns_host),
            };
        }

        // The connection address: the request host (the reference
        // resolves it inside the client — unmeasured; reuse when the
        // hosts coincide).
        let conn_addr = if shape.url_host == shape.dns_host {
            SocketAddr::new(dns_addrs[0], shape.port)
        } else {
            let conn_deadline = Instant::now() + dns_budget;
            match self.dns_query_all(&shape.url_host, conn_deadline) {
                Ok(addrs) if !addrs.is_empty() => SocketAddr::new(addrs[0], shape.port),
                Ok(_) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Dns,
                        detail: format!("dns: {} did not resolve", shape.url_host),
                    };
                }
                Err(DnsPhaseError::TimedOut) => {
                    return ProbeOutcome::Timeout {
                        phase: ProbePhase::Dns,
                    };
                }
                Err(DnsPhaseError::NoAnswer(detail)) | Err(DnsPhaseError::Wire(detail)) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Dns,
                        detail,
                    };
                }
            }
        };

        // 3. the TCP phase — latency_ms starts HERE (parity: the
        //    reference http_start precedes the connection).
        let latency_start = Instant::now();
        let connect_budget = remaining(attempt_deadline).min(CONNECT_TIMEOUT);
        if connect_budget.is_zero() {
            return ProbeOutcome::Timeout {
                phase: ProbePhase::Tcp,
            };
        }
        let mut stream = match TcpStream::connect_timeout(&conn_addr, connect_budget) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::TimedOut => {
                return ProbeOutcome::Timeout {
                    phase: ProbePhase::Tcp,
                };
            }
            Err(e) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Tcp,
                    detail: format!("tcp connect to {conn_addr}: {e}"),
                };
            }
        };
        let _ = stream.set_nodelay(true);

        // 4. the TLS phase (system trust; SNI with the IpAddress
        //    variant for literals — the aeris-dns tls.rs shape).
        let sni = match shape.url_host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => match ServerName::try_from(shape.url_host.clone()) {
                Ok(name) => name,
                Err(e) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Tls,
                        detail: format!("tls: invalid server name: {e}"),
                    };
                }
            },
        };
        let mut tls_conn = match ClientConnection::new(Arc::clone(&self.tls), sni) {
            Ok(conn) => conn,
            Err(e) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Tls,
                    detail: format!("tls: {e}"),
                };
            }
        };
        loop {
            if Instant::now() >= attempt_deadline {
                return ProbeOutcome::Timeout {
                    phase: ProbePhase::Tls,
                };
            }
            let _ = stream.set_read_timeout(Some(remaining(attempt_deadline)));
            while tls_conn.wants_write() {
                match tls_conn.write_tls(&mut stream) {
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::TimedOut => {
                        return ProbeOutcome::Timeout {
                            phase: ProbePhase::Tls,
                        };
                    }
                    Err(e) => {
                        return ProbeOutcome::Failure {
                            phase: ProbePhase::Tls,
                            detail: format!("tls: write: {e}"),
                        };
                    }
                }
            }
            match tls_conn.read_tls(&mut stream) {
                Ok(0) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Tls,
                        detail: "tls: the peer closed during the handshake".to_owned(),
                    };
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::TimedOut => {
                    return ProbeOutcome::Timeout {
                        phase: ProbePhase::Tls,
                    };
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Tls,
                        detail: format!("tls: read: {e}"),
                    };
                }
            }
            if let Err(e) = tls_conn.process_new_packets() {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Tls,
                    detail: format!("tls: {e}"),
                };
            }
            if !tls_conn.is_handshaking() {
                break;
            }
        }

        // 5. the HTTP phase — one GET, the headers until the separator.
        //    The deep budget replaces the attempt budget for the HTTP
        //    phase (parity: the reference per-request DEEP_PROBE_DEADLINE).
        let deep = request.deep_body;
        let http_deadline = if deep {
            latency_start + Duration::from_millis(defaults::DEEP_PROBE_DEADLINE_MS)
        } else {
            attempt_deadline
        };
        let head = build_request_head(&shape.url_host, shape.port, &shape.path);
        let _ = stream.set_write_timeout(Some(remaining(http_deadline)));
        if let Err(e) = tls_conn.writer().write_all(head.as_bytes()) {
            let outcome = if e.kind() == ErrorKind::TimedOut {
                ProbeOutcome::Timeout {
                    phase: ProbePhase::Http,
                }
            } else {
                ProbeOutcome::Failure {
                    phase: ProbePhase::Http,
                    detail: format!("http: write: {e}"),
                }
            };
            return outcome;
        }
        if let Err(e) = tls_conn.write_tls(&mut stream) {
            return ProbeOutcome::Failure {
                phase: ProbePhase::Http,
                detail: format!("http: tls write: {e}"),
            };
        }
        if let Err(e) = stream.flush() {
            return ProbeOutcome::Failure {
                phase: ProbePhase::Http,
                detail: format!("http: flush: {e}"),
            };
        }
        let mut raw: Vec<u8> = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if Instant::now() >= http_deadline {
                return ProbeOutcome::Timeout {
                    phase: ProbePhase::Http,
                };
            }
            let _ = stream.set_read_timeout(Some(remaining(http_deadline)));
            match read_tls_chunk(&mut tls_conn, &mut stream, &mut buf) {
                TlsChunk::Data(n) => raw.extend_from_slice(&buf[..n]),
                TlsChunk::Eof => break, // parse what arrived (malformed → Failure).
                TlsChunk::TimedOut => {
                    return ProbeOutcome::Timeout {
                        phase: ProbePhase::Http,
                    };
                }
                TlsChunk::Failed(detail) => {
                    return ProbeOutcome::Failure {
                        phase: ProbePhase::Http,
                        detail: format!("http: read: {detail}"),
                    };
                }
            }
        }
        let status = match parse_response_head(&raw) {
            Ok(code) => code,
            Err(_) => {
                return ProbeOutcome::Failure {
                    phase: ProbePhase::Http,
                    detail: "http: the response head is malformed (no HTTP status line)".to_owned(),
                };
            }
        };
        let latency_ms = latency_start.elapsed().as_millis() as u64;

        // 6. the deep-body phase (only on an ok status — parity the
        //    reference body gate).
        let mut body_bytes = None;
        let mut body_verdict = None;
        if deep && response_is_ok(status) {
            let body_start = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(raw.len());
            let mut bytes = (raw.len() - body_start) as u64;
            let mut eof = false;
            let target_bytes = defaults::DEEP_PROBE_TARGET_BYTES;
            let pass_bytes = defaults::DEEP_PROBE_PASS_BYTES;
            let chunk_timeout = Duration::from_millis(defaults::DEEP_PROBE_CHUNK_TIMEOUT_MS);
            while bytes < target_bytes && Instant::now() < http_deadline {
                let _ = stream.set_read_timeout(Some(chunk_timeout));
                match read_tls_chunk(&mut tls_conn, &mut stream, &mut buf) {
                    TlsChunk::Data(n) => bytes += n as u64,
                    TlsChunk::Eof => {
                        eof = true;
                        break;
                    }
                    // A stall (timeout) or an error fails closed
                    // (parity download_body_sample: «Read error, or no
                    // chunk within the window: stalled»).
                    TlsChunk::TimedOut | TlsChunk::Failed(_) => break,
                }
            }
            body_bytes = Some(bytes);
            body_verdict = Some(body_verdict_of(bytes, eof, pass_bytes));
        }

        ProbeOutcome::Success {
            metrics: ProbeMetrics {
                dns_ms: Some(dns_ms),
                latency_ms: Some(latency_ms),
                http_status: Some(status),
                body_bytes,
                body_verdict,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// tests (the pure parts — hermetic, no network; the live shapes ride
// the env-gated integration gates — D-g5)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The D-16 endpoint map parity (probes.rs@78bc61e).
    #[test]
    fn fixed_endpoint_map_matches_the_reference() {
        let yt = fixed_endpoint(&ProbeTarget::YouTube).expect("youtube");
        assert_eq!(yt.dns_host, "www.youtube.com");
        assert_eq!(yt.url_host, "www.youtube.com");
        assert_eq!(yt.path, "/generate_204");
        assert_eq!(yt.deep_path, Some("/"));

        let gv = fixed_endpoint(&ProbeTarget::GoogleVideo).expect("googlevideo");
        assert_eq!(gv.dns_host, "googlevideo.com");
        assert_eq!(gv.path, "/generate_204");

        let dg = fixed_endpoint(&ProbeTarget::DiscordGateway).expect("discord-gateway");
        assert_eq!(dg.dns_host, "gateway.discord.gg");
        assert_eq!(dg.url_host, "discord.com");
        assert_eq!(dg.path, "/api/v10/gateway");
        assert_eq!(dg.deep_path, None);

        let dv = fixed_endpoint(&ProbeTarget::DiscordVoice).expect("discord-voice");
        assert_eq!(dv.dns_host, "discord.media");
        assert_eq!(dv.url_host, "discord.com");
        assert_eq!(dv.path, "/api/v10/voice/regions");

        assert!(fixed_endpoint(&ProbeTarget::Custom("x.com".into())).is_none());
    }

    /// The deep-path selection (YouTube homepage parity; Discord keeps
    /// the light path — a short body reads ShortBody).
    #[test]
    fn deep_path_selection_parity() {
        let light = probe_shape(&ProbeTarget::YouTube, false).expect("shape");
        assert_eq!(light.path, "/generate_204");
        let deep = probe_shape(&ProbeTarget::YouTube, true).expect("shape");
        assert_eq!(deep.path, "/");
        let dg_deep = probe_shape(&ProbeTarget::DiscordGateway, true).expect("shape");
        assert_eq!(dg_deep.path, "/api/v10/gateway");
    }

    /// The custom normalization parity (probe_custom steps).
    #[test]
    fn normalize_custom_parity_cases() {
        let bare = normalize_custom("example.com").expect("bare");
        assert_eq!(bare.host, "example.com");
        assert_eq!(bare.port, 443);
        assert_eq!(bare.path, "/");

        let with_path = normalize_custom("example.com/path?q=1").expect("path");
        assert_eq!(with_path.host, "example.com");
        assert_eq!(with_path.path, "/path?q=1");

        let full_url = normalize_custom("https://x.com/y").expect("url");
        assert_eq!(full_url.host, "x.com");
        assert_eq!(full_url.path, "/y");

        let port = normalize_custom("example.com:8443").expect("port");
        assert_eq!(port.port, 8443);

        let v6 = normalize_custom("[::1]:8443").expect("v6");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8443);

        assert_eq!(normalize_custom(""), Err(CustomTargetError::Empty));
        assert_eq!(normalize_custom("   "), Err(CustomTargetError::Empty));
        assert_eq!(
            normalize_custom("http://x.com"),
            Err(CustomTargetError::PlainHttp)
        );
        assert_eq!(
            normalize_custom("ftp://x.com"),
            Err(CustomTargetError::InvalidUrl)
        );
        assert_eq!(
            normalize_custom("example.com:notaport"),
            Err(CustomTargetError::InvalidUrl)
        );
        assert_eq!(
            normalize_custom("https:///path"),
            Err(CustomTargetError::NoHost)
        );
        // reqwest parity: the scheme comparison is case-insensitive.
        let upper = normalize_custom("HTTPS://x.com/y").expect("upper-case scheme");
        assert_eq!(upper.host, "x.com");
        assert_eq!(upper.path, "/y");
    }

    /// The host/port split parity table (the reference tests).
    #[test]
    fn parse_host_port_parity_table() {
        assert_eq!(
            parse_host_port("example.com"),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_host_port("example.com:8080"),
            ("example.com".to_owned(), 8080)
        );
        assert_eq!(parse_host_port("1.2.3.4:53"), ("1.2.3.4".to_owned(), 53));
        assert_eq!(parse_host_port("[::1]"), ("[::1]".to_owned(), 443));
        assert_eq!(parse_host_port("[::1]:5353"), ("[::1]".to_owned(), 5353));
        // A bare IPv6 literal never splits on colons.
        assert_eq!(parse_host_port("::1"), ("::1".to_owned(), 443));
        assert_eq!(
            parse_host_port("example.com:notaport"),
            ("example.com:notaport".to_owned(), 443)
        );
    }

    /// The M-6 public-IP guard parity table (the reference tests +
    /// the pinned range set).
    #[test]
    fn is_public_ip_parity_table() {
        let check = |s: &str| is_public_ip(&s.parse::<IpAddr>().unwrap());
        // IPv4 private/loopback/link-local/reserved.
        assert!(!check("10.0.0.5"));
        assert!(!check("172.16.0.1"));
        assert!(!check("172.31.255.255"));
        assert!(!check("192.168.1.1"));
        assert!(!check("127.0.0.1"));
        assert!(!check("169.254.1.1"));
        assert!(!check("224.0.0.1"));
        assert!(!check("240.0.0.1"));
        assert!(!check("0.1.2.3"));
        assert!(!check("100.64.0.1"));
        assert!(!check("100.127.255.255"));
        // CGNAT boundary: 100.128.x is NOT CGNAT.
        assert!(check("100.128.0.1"));
        // TEST-NET documentation ranges.
        assert!(!check("192.0.2.1"));
        assert!(!check("198.51.100.1"));
        assert!(!check("203.0.113.1"));
        // Public v4.
        assert!(check("8.8.8.8"));
        assert!(check("1.1.1.1"));
        // IPv4-mapped / IPv4-compatible forms (the reference tests).
        assert!(!check("::ffff:192.168.0.1"));
        assert!(!check("::ffff:127.0.0.1"));
        assert!(!check("::ffff:10.0.0.5"));
        assert!(!check("::192.168.0.1"));
        assert!(!check("::127.0.0.1"));
        assert!(check("::ffff:8.8.8.8"));
        assert!(check("::8.8.8.8"));
        // Plain v6.
        assert!(check("2606:4700:4700::1111"));
        assert!(!check("fe80::1"));
        assert!(!check("fd00::1"));
        assert!(!check("fc00::1"));
        assert!(!check("::1"));
        assert!(!check("2001:db8::1"));
    }

    /// The localhost-name guard parity.
    #[test]
    fn is_local_hostname_parity() {
        assert!(is_local_hostname("localhost"));
        assert!(is_local_hostname("LOCALHOST"));
        assert!(is_local_hostname("foo.localhost"));
        assert!(is_local_hostname("printer.local"));
        assert!(is_local_hostname("db.internal"));
        assert!(is_local_hostname("x.invalid"));
        assert!(!is_local_hostname("example.com"));
        assert!(!is_local_hostname("notlocalhost.com"));
        assert!(!is_local_hostname("localhost.example.com"));
    }

    /// The request-head shape (UA parity + Connection: close).
    #[test]
    fn request_head_shape_parity() {
        let head = build_request_head("www.youtube.com", 443, "/generate_204");
        assert!(head.starts_with("GET /generate_204 HTTP/1.1\r\n"));
        assert!(head.contains("Host: www.youtube.com\r\n"));
        assert!(!head.contains("Host: www.youtube.com:443"));
        assert!(head.contains(&format!("User-Agent: {USER_AGENT}\r\n")));
        assert!(head.ends_with("Connection: close\r\n\r\n"));

        let headed = build_request_head("example.com", 8443, "/");
        assert!(headed.contains("Host: example.com:8443\r\n"));
    }

    /// The response-head parsing (status extraction + malformed).
    #[test]
    fn response_head_parsing() {
        assert_eq!(
            parse_response_head(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap(),
            204
        );
        assert_eq!(
            parse_response_head(b"HTTP/1.0 301 Moved\r\nLocation: /\r\n\r\n").unwrap(),
            301
        );
        // No separator yet — the status line still parses.
        assert_eq!(
            parse_response_head(b"HTTP/1.1 404 Not Found\r\n").unwrap(),
            404
        );
        assert!(parse_response_head(b"garbage").is_err());
        assert!(parse_response_head(b"").is_err());
        assert!(parse_response_head(b"HTTP/1.1 abc\r\n\r\n").is_err());
    }

    /// The ok-set transcription (probe.rs:268-270 parity).
    #[test]
    fn ok_rule_transcription() {
        for ok in [200u16, 201, 204, 299, 301, 302] {
            assert!(response_is_ok(ok), "{ok} must be ok");
        }
        for not in [199u16, 300, 303, 400, 404, 500, 503] {
            assert!(!response_is_ok(not), "{not} must NOT be ok");
        }
    }

    /// The deep-body verdict accounting (parity download_body_sample).
    #[test]
    fn body_verdict_thresholds() {
        let pass = defaults::DEEP_PROBE_PASS_BYTES;
        // Passed at/above the threshold.
        assert_eq!(body_verdict_of(pass, false, pass), BodyVerdict::Passed);
        assert_eq!(body_verdict_of(pass + 1, false, pass), BodyVerdict::Passed);
        assert_eq!(body_verdict_of(48 * 1024, false, pass), BodyVerdict::Passed);
        // ShortBody: clean EOF below (INCLUDING zero bytes — «не судить»).
        assert_eq!(
            body_verdict_of(pass - 1, true, pass),
            BodyVerdict::ShortBody
        );
        assert_eq!(
            body_verdict_of(16 * 1024, true, pass),
            BodyVerdict::ShortBody
        );
        assert_eq!(body_verdict_of(0, true, pass), BodyVerdict::ShortBody);
        // Stalled: partial/zero WITHOUT EOF (fail-closed).
        assert_eq!(
            body_verdict_of(16 * 1024, false, pass),
            BodyVerdict::Stalled
        );
        assert_eq!(body_verdict_of(0, false, pass), BodyVerdict::Stalled);
    }

    /// The custom-target text guards (probe_shape).
    #[test]
    fn custom_target_text_guards() {
        // Private IP literal → rejected.
        let err =
            probe_shape(&ProbeTarget::Custom("192.168.1.1".into()), false).expect_err("private");
        assert!(err.contains("rejected"), "{err}");
        // Loopback literal → rejected.
        assert!(probe_shape(&ProbeTarget::Custom("127.0.0.1".into()), false).is_err());
        // Localhost name → rejected.
        assert!(probe_shape(&ProbeTarget::Custom("localhost".into()), false).is_err());
        // Public host → accepted (the rebinding guard rides the DNS phase).
        let shape = probe_shape(&ProbeTarget::Custom("example.com".into()), false).expect("ok");
        assert_eq!(shape.url_host, "example.com");
        assert_eq!(shape.dns_host, "example.com");
        assert!(shape.rebinding_guard);
        assert_eq!(shape.port, 443);
    }

    /// The classify round-trip from synthetic metrics (the bridge
    /// observations feed the pure classifier — hermetic).
    #[test]
    fn classify_roundtrip_from_synthetic_metrics() {
        let ok = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                dns_ms: Some(10),
                latency_ms: Some(100),
                http_status: Some(204),
                ..Default::default()
            },
        };
        assert_eq!(
            aeris_dpi::probe::classify(&ok, 450),
            aeris_dpi::probe::ProbeStatus::Operational
        );

        let slow = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                latency_ms: Some(451),
                http_status: Some(200),
                ..Default::default()
            },
        };
        assert_eq!(
            aeris_dpi::probe::classify(&slow, 450),
            aeris_dpi::probe::ProbeStatus::Degraded
        );

        let not_ok = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                latency_ms: Some(100),
                http_status: Some(404),
                ..Default::default()
            },
        };
        assert_eq!(
            aeris_dpi::probe::classify(&not_ok, 450),
            aeris_dpi::probe::ProbeStatus::Degraded
        );

        let stalled = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                latency_ms: Some(100),
                http_status: Some(200),
                body_verdict: Some(BodyVerdict::Stalled),
                ..Default::default()
            },
        };
        assert_eq!(
            aeris_dpi::probe::classify(&stalled, 450),
            aeris_dpi::probe::ProbeStatus::Degraded
        );

        let blocked = ProbeOutcome::Failure {
            phase: ProbePhase::Dns,
            detail: "x".into(),
        };
        assert_eq!(
            aeris_dpi::probe::classify(&blocked, 450),
            aeris_dpi::probe::ProbeStatus::Blocked
        );
    }
}
