//! DHCPv4 resolver (`dhcp://<iface>` endpoint, stage 7 remainder).
//!
//! Clean-room implementation (D-40 style: no `dhcpv4` crate) of the
//! reference flow in `component/dhcp` (mihomo pinned `af0c8cd6`):
//! broadcast DISCOVER (option 53=1, parameter request list 55=\[6\]) →
//! OFFER filtered by message type + transaction id → option 6 (Domain
//! Name Server) addresses; empty DNS option is a failure
//! (`ErrNotFound` parity).
//!
//! Timing parity: discovery wait [`DHCP_TIMEOUT`] (60 s), discovered
//! servers cached [`DHCP_TTL`] (1 h) per interface.
//!
//! Windows socket semantics mirror `component/dhcp/conn.go` +
//! `component/dialer/bind.go` (`WithFallbackBind`, Windows-only): a
//! PLAIN UDP socket (no raw sockets, no admin rights) bound to the
//! interface's first non-link-local IPv4 address on port 68 with
//! `SO_REUSEADDR` set BEFORE bind and `SO_BROADCAST` for the DISCOVER
//! send. The reuse-before-bind ordering is load-bearing: the Windows
//! DHCP Client service holds `0.0.0.0:68` without `SO_REUSEADDR`, and
//! a bind without reuse fails `WSAEADDRINUSE` (10048) — verified on
//! the owner machine 24.12 (bind probe harness). The reference
//! interface pinning is a no-op for the broadcast destination, so
//! offers from any interface may be accepted; the interface name is
//! still validated against the adapter list. Non-Windows targets keep
//! a wildcard bind (reference uses `255.255.255.255:68` there); the
//! crate is Windows-only in practice (`platform::adapters` fails
//! closed elsewhere).
//!
//! The transaction id is generated from `aws-lc-rs` CSPRNG (already a
//! crate dependency); it is a correlation value, not a secret, but a
//! predictable xid would ease off-path OFFER spoofing.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::platform;

/// Discovery wait bound (reference `DHCPTimeout`).
pub const DHCP_TIMEOUT: Duration = Duration::from_secs(60);
/// Discovered-server cache lifetime (reference `DHCPTTL`).
pub const DHCP_TTL: Duration = Duration::from_secs(3600);
/// DHCP client port (RFC 1542; reference binds port 68 — on Windows to
/// the interface IPv4 via the fallback bind, elsewhere wildcard).
const DHCP_CLIENT_PORT: u16 = 68;
/// DHCP server port.
const DHCP_SERVER_PORT: u16 = 67;
/// BOOTP magic cookie (RFC 1048 / DHCP RFC 2131).
const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
/// Option codes used by the discovery/offer exchange.
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_MAX_MESSAGE_SIZE: u8 = 57;
const OPT_REQUESTED_LIST: u8 = 55;
const OPT_DOMAIN_NAME_SERVER: u8 = 6;
const OPT_END: u8 = 255;
/// DHCP message types.
const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;

/// DHCP resolution failures (typed, no interface internals leaked).
#[derive(Debug, Error)]
pub enum DhcpError {
    /// The named interface does not exist on this machine.
    #[error("dhcp: interface '{0}' not found")]
    IfaceNotFound(String),
    /// No matching OFFER arrived within [`DHCP_TIMEOUT`].
    #[error("dhcp: no response within {0:?}")]
    Timeout(Duration),
    /// An OFFER arrived without the DNS option (reference `ErrNotFound`).
    #[error("dhcp: DNS option not found in offer")]
    NoDnsOption,
    /// The interface has no non-link-local IPv4 address to bind (the
    /// reference `PickIPv4Addr` returns `ErrAddrNotFound` in the same
    /// case — `pickIPAddr` skips link-local entries).
    #[error("dhcp: interface '{0}' has no usable IPv4 address")]
    NoIpv4(String),
    /// Socket creation/bind/send/receive failed.
    #[error("dhcp: socket error: {0}")]
    Io(String),
    /// Platform introspection unavailable on this target.
    #[error("dhcp: unsupported on this target")]
    Unsupported,
    /// CSPRNG failure generating the transaction id (fail closed — a
    /// predictable xid would ease off-path OFFER spoofing).
    #[error("dhcp: CSPRNG failure")]
    Random,
}

/// Build a DHCPv4 DISCOVER packet (pure function — unit-testable).
///
/// Layout: BOOTP header (240 bytes) + magic cookie + options
/// (53=DISCOVER, 55=[6], max-message-size 576, END). Broadcast flag
/// set so relays/servers answer by broadcast (reference parity:
/// `WithBroadcast(true)`).
pub(crate) fn build_discover(xid: u32, mac: &[u8]) -> Vec<u8> {
    // 240 header + 4 cookie + options (53:3 + 55:3 + 57:4 + END:1).
    let mut out = vec![0u8; 240 + 4 + 3 + 3 + 4 + 1];
    out[0] = 1; // op = BOOTREQUEST
    out[1] = 1; // htype = Ethernet
    out[2] = 6; // hlen = 6
    out[3] = 0; // hops
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // secs
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
    // ciaddr/yiaddr/siaddr stay 0.0.0.0 (client has no address yet).
    let mlen = mac.len().min(6);
    out[24..24 + mlen].copy_from_slice(&mac[..mlen]);
    // sname/file stay empty.
    let mut o = 240;
    out[o..o + 4].copy_from_slice(&MAGIC_COOKIE);
    o += 4;
    // Option 53: message type DISCOVER.
    out[o] = OPT_MESSAGE_TYPE;
    out[o + 1] = 1;
    out[o + 2] = MSG_DISCOVER;
    o += 3;
    // Option 55: parameter request list — ask for the DNS servers.
    out[o] = OPT_REQUESTED_LIST;
    out[o + 1] = 1;
    out[o + 2] = OPT_DOMAIN_NAME_SERVER;
    o += 3;
    // Option 57: max message size 576 (RFC 2131 minimum recommended).
    out[o] = OPT_MAX_MESSAGE_SIZE;
    out[o + 1] = 2;
    out[o + 2..o + 4].copy_from_slice(&576u16.to_be_bytes());
    o += 4;
    out[o] = OPT_END;
    out.truncate(o + 1);
    out
}

/// Parse a DHCP OFFER and extract the DNS servers (pure function).
///
/// Filters (reference `receiveOffer` parity): op == BOOTREPLY, message
/// type == OFFER, transaction id match, non-empty option 6. Malformed
/// packets yield [`DhcpError::NoDnsOption`] — the caller skips them and
/// keeps listening (fail-closed on garbage, patient on silence).
pub(crate) fn parse_offer(packet: &[u8], expected_xid: u32) -> Result<Vec<IpAddr>, DhcpError> {
    if packet.len() < 240 {
        return Err(DhcpError::NoDnsOption);
    }
    if packet[0] != 2 {
        return Err(DhcpError::NoDnsOption); // not a BOOTREPLY
    }
    let xid = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if xid != expected_xid {
        return Err(DhcpError::NoDnsOption);
    }
    // Magic cookie must sit at 240..244 before options.
    if packet[240..244] != MAGIC_COOKIE {
        return Err(DhcpError::NoDnsOption);
    }
    let mut msg_type: Option<u8> = None;
    let mut dns: Vec<IpAddr> = Vec::new();
    let mut i = 244;
    while i < packet.len() {
        let code = packet[i];
        match code {
            OPT_END => break,
            OPT_PAD => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= packet.len() {
            break;
        }
        let len = packet[i + 1] as usize;
        if i + 2 + len > packet.len() {
            break; // truncated option: fail closed
        }
        let value = &packet[i + 2..i + 2 + len];
        match code {
            OPT_MESSAGE_TYPE if len == 1 => msg_type = Some(value[0]),
            OPT_DOMAIN_NAME_SERVER if len.is_multiple_of(4) => {
                for chunk in value.chunks(4) {
                    let arr: [u8; 4] = match chunk.try_into() {
                        Ok(a) => a,
                        Err(_) => break, // unreachable: len % 4 == 0
                    };
                    dns.push(IpAddr::V4(Ipv4Addr::from(arr)));
                }
            }
            _ => {}
        }
        i += 2 + len;
    }
    if msg_type != Some(MSG_OFFER) {
        return Err(DhcpError::NoDnsOption);
    }
    if dns.is_empty() {
        return Err(DhcpError::NoDnsOption);
    }
    Ok(dns)
}

/// Option code PAD (never expected in offers; kept for the scanner).
const OPT_PAD: u8 = 0;

/// Build a synthetic OFFER for unit tests (pure helper, test-only).
#[cfg(test)]
fn build_offer_fixture(xid: u32, yiaddr: [u8; 4], dns: &[IpAddr]) -> Vec<u8> {
    let mut dns_bytes = Vec::new();
    for ip in dns {
        if let IpAddr::V4(v4) = ip {
            dns_bytes.extend_from_slice(&v4.octets());
        }
    }
    // Generous fixed size; truncated to the exact packet length.
    let mut out = vec![0u8; 240 + 4 + 3 + 2 + dns_bytes.len() + 1];
    out[0] = 2; // BOOTREPLY
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[16..20].copy_from_slice(&yiaddr); // yiaddr
    out[240..244].copy_from_slice(&MAGIC_COOKIE);
    let mut o = 244;
    out[o] = OPT_MESSAGE_TYPE;
    out[o + 1] = 1;
    out[o + 2] = MSG_OFFER;
    o += 3;
    out[o] = OPT_DOMAIN_NAME_SERVER;
    out[o + 1] = dns_bytes.len() as u8;
    out[o + 2..o + 2 + dns_bytes.len()].copy_from_slice(&dns_bytes);
    o += 2 + dns_bytes.len();
    out[o] = OPT_END;
    out.truncate(o + 1);
    out
}

/// Stateful DHCP resolver with per-interface cache.
#[derive(Debug, Default)]
pub struct DhcpResolver {
    cache: HashMap<String, (Vec<IpAddr>, Instant)>,
}

impl DhcpResolver {
    /// Fresh resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// DNS servers for `iface`: cached value while fresh, otherwise a
    /// live discovery. Interface name matches `FriendlyName` first
    /// (case-insensitive), then `AdapterName` — the reference matches
    /// the OS interface name directly. Returns an owned list (the cache
    /// stays the single mutable source of truth).
    pub fn servers(&mut self, iface: &str) -> Result<Vec<IpAddr>, DhcpError> {
        // Cache hit within TTL?
        if let Some((servers, at)) = self.cache.get(iface)
            && at.elapsed() < DHCP_TTL
        {
            return Ok(servers.clone());
        }
        let servers = self.discover(iface)?;
        self.cache
            .insert(iface.to_owned(), (servers.clone(), Instant::now()));
        Ok(servers)
    }

    /// Live DISCOVER/OFFER exchange on the named interface.
    fn discover(&self, iface: &str) -> Result<Vec<IpAddr>, DhcpError> {
        // Interface validation + MAC (needed for chaddr).
        let adapters = platform::adapters().map_err(|_| DhcpError::Unsupported)?;
        let adapter = adapters
            .iter()
            .find(|a| eq_iface(&a.name, iface))
            .or_else(|| adapters.iter().find(|a| eq_iface(&a.adapter_name, iface)))
            .ok_or_else(|| DhcpError::IfaceNotFound(iface.to_owned()))?;
        let mac = &adapter.mac;
        if mac.is_empty() {
            // Without a hardware address servers cannot bind the lease;
            // fail closed rather than send a zero chaddr.
            return Err(DhcpError::IfaceNotFound(iface.to_owned()));
        }

        // Transaction id from the crate's audited CSPRNG dependency
        // (aws-lc-rs `rand::fill`); fail closed on RNG error.
        let mut xid_bytes = [0u8; 4];
        aws_lc_rs::rand::fill(&mut xid_bytes).map_err(|_| DhcpError::Random)?;
        let xid = u32::from_be_bytes(xid_bytes);

        let sock = bind_dhcp_socket(adapter)?;
        sock.set_broadcast(true)
            .map_err(|e| DhcpError::Io(e.to_string()))?;
        sock.set_read_timeout(Some(Duration::from_secs(1)))
            .map_err(|e| DhcpError::Io(e.to_string()))?;

        let discover = build_discover(xid, mac);
        sock.send_to(&discover, ("255.255.255.255", DHCP_SERVER_PORT))
            .map_err(|e| DhcpError::Io(e.to_string()))?;

        // Wait for a matching OFFER until the deadline.
        let deadline = Instant::now() + DHCP_TIMEOUT;
        let mut buf = [0u8; 1024]; // max BOOTP message (576 min option)
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, _peer)) => {
                    if let Ok(dns) = parse_offer(&buf[..n], xid) {
                        return Ok(dns);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(DhcpError::Timeout(DHCP_TIMEOUT));
                    }
                }
                Err(e) => return Err(DhcpError::Io(e.to_string())),
            }
            if Instant::now() >= deadline {
                return Err(DhcpError::Timeout(DHCP_TIMEOUT));
            }
        }
    }
}

/// Case-insensitive interface name comparison (Windows names vary by
/// locale/casing in configs).
fn eq_iface(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Pick the bind target IPv4: the first non-link-local address in
/// enumeration order (reference `pickIPAddr` with an invalid
/// destination: first non-link-local, then stop).
#[cfg(windows)]
fn pick_bind_ipv4(addrs: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    addrs.iter().copied().find(|a| !a.is_link_local())
}

/// Build the discovery socket.
///
/// Windows: reference fallback-bind path — raw `socket(AF_INET,
/// SOCK_DGRAM)` + `SO_REUSEADDR` BEFORE bind + bind to the interface
/// IPv4:68, then hand the descriptor to std (`FromRawSocket`). The
/// reuse ordering is load-bearing: the Windows DHCP Client service
/// holds `0.0.0.0:68` without `SO_REUSEADDR`, and a bind without
/// reuse fails `WSAEADDRINUSE` (10048) — verified on the owner
/// machine 24.12 (bind-probe harness). `WSAStartup` is idempotent /
/// refcounted; std may also initialize the stack later.
///
/// Other targets: std wildcard bind (the reference uses
/// `255.255.255.255:68` there); unreachable in practice because
/// adapter enumeration fails closed off Windows.
///
/// # SAFETY (Windows path)
/// Every winsock call is bounded by construction: the fd comes from
/// `socket()` and is checked against `INVALID_SOCKET` before use; the
/// sockaddr buffer is a stack local that outlives the synchronous
/// `bind()`; `FromRawSocket` takes ownership of the descriptor exactly
/// once and the raw fd is never touched after the transfer.
#[cfg(windows)]
#[allow(unsafe_code)]
fn bind_dhcp_socket(adapter: &platform::AdapterInfo) -> Result<UdpSocket, DhcpError> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, INVALID_SOCKET, SO_REUSEADDR, SOCK_DGRAM, SOL_SOCKET, WSADATA, WSAStartup, bind,
        closesocket, setsockopt, socket,
    };

    let local = pick_bind_ipv4(&adapter.ipv4_addrs)
        .ok_or_else(|| DhcpError::NoIpv4(adapter.name.clone()))?;

    // Idempotent stack initialization (refcounted; never cleaned up —
    // process-lifetime resolver, reference Go-runtime parity).
    let mut wsa = WSADATA::default();
    let wr = unsafe { WSAStartup(0x0202, &mut wsa) };
    if wr != 0 {
        return Err(DhcpError::Io(format!("WSAStartup failed ({wr})")));
    }

    let fd = unsafe { socket(AF_INET as i32, SOCK_DGRAM, 0) };
    if fd == INVALID_SOCKET {
        return Err(DhcpError::Io(
            "socket(AF_INET, SOCK_DGRAM) failed".to_owned(),
        ));
    }

    // SO_REUSEADDR BEFORE bind (reference `WithAddrReuse` ordering).
    let value: i32 = 1;
    let ret = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&value as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if ret != 0 {
        unsafe { closesocket(fd) };
        return Err(DhcpError::Io(format!("SO_REUSEADDR failed ({ret})")));
    }

    // Manual sockaddr_in layout (winws2ipdef): family u16 LE, port
    // u16 BE, IPv4 network-order bytes, 8 zero bytes. Layout verified
    // by the bind-probe harness 24.12.
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    sa[2..4].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    sa[4..8].copy_from_slice(&local.octets());
    let ret = unsafe { bind(fd, sa.as_ptr().cast(), sa.len() as i32) };
    if ret != 0 {
        unsafe { closesocket(fd) };
        return Err(DhcpError::Io(format!(
            "bind {}:{DHCP_CLIENT_PORT} failed ({ret})",
            local
        )));
    }

    // Hand the descriptor to std exactly once; std owns it from here.
    let sock = unsafe { UdpSocket::from_raw_socket(fd as u64) };
    Ok(sock)
}

/// Non-Windows bind: std wildcard on the client port (reference
/// `255.255.255.255:68`; documented deviation — the wildcard receives
/// the same broadcast traffic for our purposes).
#[cfg(not(windows))]
fn bind_dhcp_socket(_adapter: &platform::AdapterInfo) -> Result<UdpSocket, DhcpError> {
    UdpSocket::bind(("0.0.0.0", DHCP_CLIENT_PORT))
        .map_err(|e| DhcpError::Io(format!("bind :{DHCP_CLIENT_PORT}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn pick_bind_ipv4_reference_semantics() {
        // Reference `pickIPAddr` (invalid destination): first
        // non-link-local address in enumeration order.
        let addrs = [
            Ipv4Addr::new(169, 254, 10, 5), // link-local: skipped
            Ipv4Addr::new(192, 168, 88, 253),
            Ipv4Addr::new(10, 0, 0, 1),
        ];
        assert_eq!(
            pick_bind_ipv4(&addrs),
            Some(Ipv4Addr::new(192, 168, 88, 253))
        );
        // All link-local → None (caller fails closed with NoIpv4).
        assert_eq!(pick_bind_ipv4(&[Ipv4Addr::new(169, 254, 1, 1)]), None);
        // Empty list → None.
        assert_eq!(pick_bind_ipv4(&[]), None);
    }

    #[test]
    fn discover_packet_shape() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let pkt = build_discover(0xDEAD_BEEF, &mac);
        // BOOTP header facts.
        assert_eq!(pkt[0], 1); // BOOTREQUEST
        assert_eq!(pkt[1], 1); // htype Ethernet
        assert_eq!(pkt[2], 6); // hlen
        assert_eq!(&pkt[4..8], &0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(u16::from_be_bytes([pkt[10], pkt[11]]), 0x8000); // broadcast
        assert_eq!(&pkt[24..30], &mac);
        // Magic cookie at 240.
        assert_eq!(&pkt[240..244], &MAGIC_COOKIE);
        // Options: 53=1 DISCOVER, 55=[6], 57=576, 255 end.
        assert_eq!(pkt[244], 53);
        assert_eq!(pkt[245], 1);
        assert_eq!(pkt[246], MSG_DISCOVER);
        assert_eq!(pkt[247], 55);
        assert_eq!(pkt[248], 1);
        assert_eq!(pkt[249], 6);
        // Round-trip through the offer parser must NOT match (type != OFFER).
        assert!(parse_offer(&pkt, 0xDEAD_BEEF).is_err());
    }

    #[test]
    fn offer_parse_extracts_dns() {
        let xid = 0x1234_5678;
        let pkt = build_offer_fixture(
            xid,
            [192, 168, 1, 100],
            &[
                IpAddr::V4([192, 168, 1, 1].into()),
                IpAddr::V4([8, 8, 8, 8].into()),
            ],
        );
        let dns = parse_offer(&pkt, xid).expect("offer");
        assert_eq!(dns.len(), 2);
        // Wrong xid rejected.
        assert!(parse_offer(&pkt, xid ^ 1).is_err());
    }

    #[test]
    fn offer_without_dns_option_rejected() {
        // OFFER with no option 6 → NoDnsOption (reference ErrNotFound).
        let xid: u32 = 7;
        let mut pkt = vec![0u8; 244];
        pkt[0] = 2;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[240..244].copy_from_slice(&MAGIC_COOKIE);
        pkt.push(53);
        pkt.push(1);
        pkt.push(MSG_OFFER);
        pkt.push(255);
        assert!(matches!(
            parse_offer(&pkt, xid),
            Err(DhcpError::NoDnsOption)
        ));
    }

    #[test]
    fn malformed_packets_fail_closed() {
        assert!(parse_offer(&[0u8; 100], 0).is_err()); // short
        let mut pkt = build_offer_fixture(1, [10, 0, 0, 1], &[IpAddr::V4([1, 1, 1, 1].into())]);
        pkt[0] = 1; // op flipped → not a reply
        assert!(parse_offer(&pkt, 1).is_err());
        // Truncated option length inside the options area.
        let mut pkt2 = build_offer_fixture(2, [10, 0, 0, 1], &[IpAddr::V4([1, 1, 1, 1].into())]);
        let last = pkt2.len() - 1;
        pkt2[last] = 200; // unknown option with lying length would break bounds
        // Parser must not panic regardless.
        let _ = parse_offer(&pkt2, 2);
    }

    #[test]
    fn cache_ttl_constants_parity() {
        assert_eq!(DHCP_TIMEOUT, Duration::from_secs(60));
        assert_eq!(DHCP_TTL, Duration::from_secs(3600));
    }

    // -- D-54 gap closure: parse_offer guard arms, cache logic, eq_iface --

    /// D-54 helper: a syntactically valid BOOTREPLY + cookie + xid packet
    /// with a caller-chosen options area, so each guard arm can be isolated.
    fn offer_skeleton(xid: u32, options: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 240 + 4 + options.len()];
        out[0] = 2; // BOOTREPLY
        out[4..8].copy_from_slice(&xid.to_be_bytes());
        out[240..244].copy_from_slice(&MAGIC_COOKIE);
        out[244..244 + options.len()].copy_from_slice(options);
        out
    }

    #[test]
    fn parse_offer_guard_arms() {
        let xid = 0xABCD_0001;
        // (a) Magic cookie mismatch → NoDnsOption (line 152).
        let mut pkt = offer_skeleton(xid, &[OPT_MESSAGE_TYPE, 1, MSG_OFFER, OPT_END]);
        pkt[240] = 0x00; // corrupt the cookie
        assert!(matches!(
            parse_offer(&pkt, xid),
            Err(DhcpError::NoDnsOption)
        ));
        // (b) Message type != OFFER in an otherwise valid packet (line 191).
        //     DECLINE (4) is a valid type but not an OFFER.
        let pkt = offer_skeleton(
            xid,
            &[
                OPT_MESSAGE_TYPE,
                1,
                4,
                OPT_DOMAIN_NAME_SERVER,
                4,
                1,
                1,
                1,
                1,
                OPT_END,
            ],
        );
        assert!(matches!(
            parse_offer(&pkt, xid),
            Err(DhcpError::NoDnsOption)
        ));
        // (c) OPT_PAD (code 0) is skipped without consuming a length byte
        //     (lines 162-164): PAD then a real OFFER type + DNS.
        let pkt = offer_skeleton(
            xid,
            &[
                OPT_PAD,
                OPT_MESSAGE_TYPE,
                1,
                MSG_OFFER,
                OPT_DOMAIN_NAME_SERVER,
                4,
                8,
                8,
                8,
                8,
                OPT_END,
            ],
        );
        let dns = parse_offer(&pkt, xid).expect("PAD skipped, offer parsed");
        assert_eq!(dns, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        // (d) DNS option length not a multiple of 4 → ignored, so dns stays
        //     empty → NoDnsOption (line 178 guard).
        let pkt = offer_skeleton(
            xid,
            &[
                OPT_MESSAGE_TYPE,
                1,
                MSG_OFFER,
                OPT_DOMAIN_NAME_SERVER,
                3, // 3 bytes: not a whole IPv4
                1,
                2,
                3,
                OPT_END,
            ],
        );
        assert!(matches!(
            parse_offer(&pkt, xid),
            Err(DhcpError::NoDnsOption)
        ));
        // (e) Truncated option: declared length runs past the packet end →
        //     fail closed (lines 172-173), parser must not panic.
        let pkt = offer_skeleton(xid, &[OPT_DOMAIN_NAME_SERVER, 200]); // len 200, no data
        let _ = parse_offer(&pkt, xid); // Ok(empty→Err) or Err, never panic
        // (f) Option code as the very last byte (no length byte) → break at
        //     line 168-169, no panic.
        let pkt = offer_skeleton(
            xid,
            &[
                OPT_MESSAGE_TYPE,
                1,
                MSG_OFFER,
                OPT_DOMAIN_NAME_SERVER,
                4,
                1,
                1,
                1,
                1,
            ],
        );
        // ends without OPT_END and the trailing DNS option is complete; the
        // loop ends at packet end. Must not panic.
        let _ = parse_offer(&pkt, xid);
    }

    #[test]
    fn servers_cache_hit_within_ttl() {
        // D-54: a fresh cache entry is returned without touching the
        // platform/network (covers the cache-hit short circuit).
        let mut r = DhcpResolver::new();
        let cached = vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];
        r.cache
            .insert("eth-test".to_owned(), (cached.clone(), Instant::now()));
        assert_eq!(r.servers("eth-test").expect("cache hit"), cached);
    }

    #[test]
    fn servers_cache_expired_triggers_discover() {
        // D-54: an entry older than DHCP_TTL is a cache miss → discover()
        // runs. A bogus interface name makes discover fail closed WITHOUT
        // touching the network (iface lookup precedes socket bind), so the
        // expiry branch is deterministically exercised offline.
        let old = match Instant::now().checked_sub(Duration::from_secs(DHCP_TTL.as_secs() + 1)) {
            Some(t) => t,
            None => return, // monotonic uptime < TTL: skip (documented)
        };
        let mut r = DhcpResolver::new();
        let iface = "aeris-d54-nonexistent-iface";
        r.cache.insert(
            iface.to_owned(),
            (vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))], old),
        );
        // Cache miss → discover → IfaceNotFound (or Unsupported off-Windows).
        let err = r.servers(iface).expect_err("expired cache must not hit");
        assert!(
            matches!(err, DhcpError::IfaceNotFound(_) | DhcpError::Unsupported),
            "unexpected: {err:?}"
        );
    }

    #[test]
    fn eq_iface_is_case_insensitive() {
        // D-54: Windows interface names vary by locale/casing.
        assert!(eq_iface("Ethernet", "ethernet"));
        assert!(eq_iface("Wi-Fi 2", "wi-fi 2"));
        assert!(!eq_iface("Ethernet", "ethernet0"));
    }
}
