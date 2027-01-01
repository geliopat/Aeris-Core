//! UDP association relay-address resolution (reference adapter
//! `ListenPacketContext` + `socksPacketConn.WriteTo`).
//!
//! Reference semantics (component/dialer `listenConfig`): the local
//! association socket binds to `""` (any address, ephemeral port - the
//! dialer socket policy consumes the reply address ONLY for interface
//! selection/routing-mark); the ASSOCIATE reply address becomes the
//! datagram DESTINATION (`WriteTo(packet, uc.rAddr)`), with the server-IP
//! substitution for unspecified reply IPs. The Aeris wiring layer binds
//! its own sockets (aeris-trojan layering discipline: codec crates never
//! touch sockets); this module carries the pure destination rule.

use std::net::{IpAddr, SocketAddr};

use crate::wire::Socks5Address;
use crate::{Error, ErrorKind, Result};

/// Resolve the relay destination for association datagrams from the
/// ASSOCIATE reply (reference parity):
///
/// * reply address must be an IP family - a domain reply is
///   "invalid UDP bind address" (reference `Addr.UDPAddr()` returns nil,
///   the adapter rejects the association);
/// * an UNSPECIFIED reply IP (`0.0.0.0` / `::`) is substituted with the
///   server IP (reference `bindUDPAddr.IP.IsUnspecified()` branch); the
///   reply port is kept as-is.
///
/// `server_ip` is the resolver-chosen server address (reference resolves
/// the server with IPv4 preference via `resolveUDPAddr`; the Aeris wiring
/// layer supplies it from the node resolver).
pub fn relay_destination(reply: &Socks5Address, server_ip: IpAddr) -> Result<SocketAddr> {
    let mut addr = reply.socket_addr().ok_or(Error::new(
        ErrorKind::InvalidBindAddress,
        "invalid UDP bind address",
    ))?;
    if reply.host_is_unspecified_ip() {
        addr.set_ip(server_ip);
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specified_reply_is_kept() {
        let reply = Socks5Address::parse("203.0.113.7:9000").unwrap();
        let dest = relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into())).unwrap();
        assert_eq!(dest.to_string(), "203.0.113.7:9000");
    }

    #[test]
    fn unspecified_v4_reply_substitutes_server_ip() {
        let reply = Socks5Address::parse("0.0.0.0:9000").unwrap();
        let dest = relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into())).unwrap();
        assert_eq!(dest.to_string(), "198.51.100.1:9000");
    }

    #[test]
    fn unspecified_v6_reply_substitutes_server_ip() {
        let reply = Socks5Address::parse("[::]:9000").unwrap();
        let dest = relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into())).unwrap();
        assert_eq!(dest.to_string(), "198.51.100.1:9000");
    }

    #[test]
    fn domain_reply_is_invalid_bind() {
        let reply = Socks5Address::parse("example.com:9000").unwrap();
        assert_eq!(
            relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into()))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidBindAddress
        );
    }
}
