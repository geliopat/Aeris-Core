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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

/// AUD-T3A-05: выбор семейства привязки relay-сокета ПО семейству
/// НАЗНАЧЕНИЯ (паритет mihomo `component/dialer` `ListenPacket` @
/// `dialer.go:79-86` — `listenConfig` получает rAddrPort ассоциации и
/// выбирает семейство/интерфейс по адресу relay; `socks5.go:128-155` —
/// привязка через dialer-политику, НЕ жёсткий v4-wildcard): `send_to`
/// из IPv4-привязанного сокета на IPv6-назначение отказывает
/// (детерминированная проверка типов `InterNetwork → InterNetworkV6` —
/// трасса аудита), поэтому семейство привязки СЛЕДУЕТ за семейством
/// итогового назначения (после подмены unspecified —
/// [`relay_destination`]).
///
/// Wildcard + эфемерный порт сохраняются (паритет `ListenPacket("",
/// ...)`); привязка интерфейса UDP-сокета — паритет-фоллоу-аут (док
/// модуля `aeris-connect::socks5`).
#[must_use]
pub fn relay_bind_address(dest: SocketAddr) -> SocketAddr {
    match dest {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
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

    /// AUD-T3A-05: семейство привязки relay-сокета = семейство
    /// назначения (IPv6-назначение требует IPv6-привязки —
    /// `send_to` из v4-сокета на v6-адрес отказывает).
    #[test]
    fn bind_family_follows_the_destination() {
        let v4: SocketAddr = "203.0.113.7:9000".parse().unwrap();
        assert_eq!(
            relay_bind_address(v4).to_string(),
            "0.0.0.0:0",
            "IPv4-назначение → IPv4-привязка"
        );
        let v6: SocketAddr = "[2001:db8::7]:9000".parse().unwrap();
        assert_eq!(
            relay_bind_address(v6).to_string(),
            "[::]:0",
            "IPv6-назначение требует IPv6-привязки"
        );
        // Wildcard + эфемерный порт — паритет `ListenPacket("", ...)`.
        assert_eq!(relay_bind_address(v4).port(), 0);
        assert_eq!(relay_bind_address(v6).port(), 0);
    }

    /// AUD-T3A-05 (склейка с подменой): unspecified `[::]`-ответ с
    /// IPv4-сервером → назначение IPv4 → привязка IPv4 (семейство
    /// СЛЕДУЕТ за итоговым назначением, а не за сырым ответом).
    #[test]
    fn bind_family_follows_the_substituted_destination() {
        let reply = Socks5Address::parse("[::]:9000").unwrap();
        let dest = relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into())).unwrap();
        assert!(dest.is_ipv4());
        assert_eq!(relay_bind_address(dest).to_string(), "0.0.0.0:0");
        // Конкретный IPv6-ответ (НЕ unspecified) — подмены нет.
        let reply = Socks5Address::parse("[2001:db8::7]:9000").unwrap();
        let dest = relay_destination(&reply, IpAddr::V4([198, 51, 100, 1].into())).unwrap();
        assert!(dest.is_ipv6());
        assert_eq!(relay_bind_address(dest).to_string(), "[::]:0");
    }
}
