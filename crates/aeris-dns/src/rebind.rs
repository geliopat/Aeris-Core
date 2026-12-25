//! DNS-rebinding guard (DNS-06, stage 7): responses whose answers point
//! at private/reserved address space are rejected for public names — the
//! classic rebinding attack (public hostname → 127.0.0.1/10.x answer) is
//! dropped fail-closed, and the orchestrator falls through to the next
//! endpoint. Hosts-table and explicit private names are exempt (the owner
//! config legitimately maps internal names).

use std::net::IpAddr;

use crate::wire::{DnsResponse, RecordData};

/// True when `ip` is in private, loopback, link-local, CGNAT or otherwise
/// reserved space (RFC 1918, RFC 4193, RFC 6598, RFC 3927, special-use).
pub fn is_private_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (b[0] == 100 && (b[1] & 0b1100_0000) == 64) // RFC 6598 CGNAT
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_multicast(),
    }
}

/// Rebind-guard outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebindGuard {
    /// Answer is safe to use.
    Accept,
    /// Answer carried private-space addresses for a public name.
    Rejected(Vec<IpAddr>),
}

/// Guard one response: any answer address in private space rejects the
/// whole response (fail-closed; partial trust is not offered).
pub fn guard_response(resp: &DnsResponse, name: &str) -> RebindGuard {
    let private: Vec<IpAddr> = resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RecordData::A(v4) => Some(IpAddr::V4(*v4)),
            RecordData::Aaaa(v6) => Some(IpAddr::V6(*v6)),
            _ => None,
        })
        .filter(|ip| is_private_addr(*ip))
        .collect();
    if private.is_empty() {
        RebindGuard::Accept
    } else {
        // Exemption hook: callers with a hosts table / private-zone list
        // check `name` before calling; this layer stays policy-free.
        let _ = name;
        RebindGuard::Rejected(private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Qtype, Record};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn resp_with(ip: IpAddr) -> DnsResponse {
        DnsResponse {
            id: 1,
            rcode: 0,
            truncated: false,
            answers: vec![Record {
                name: "public.example".into(),
                qtype: Qtype::A,
                ttl: 60,
                data: match ip {
                    IpAddr::V4(v4) => RecordData::A(v4),
                    IpAddr::V6(v6) => RecordData::Aaaa(v6),
                },
            }],
        }
    }

    #[test]
    fn private_ranges_detected() {
        assert!(is_private_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_private_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_private_addr(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_private_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_private_addr(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))); // CGNAT
        assert!(is_private_addr(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_private_addr(IpAddr::V6("fd00::1".parse().unwrap())));
    }

    #[test]
    fn public_addresses_pass() {
        assert!(!is_private_addr(IpAddr::V4(Ipv4Addr::new(142, 250, 10, 1))));
        assert!(!is_private_addr(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_private_addr(IpAddr::V6(
            "2606:4700::1111".parse().unwrap()
        )));
    }

    #[test]
    fn rebinding_answer_rejected() {
        let resp = resp_with(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(
            guard_response(&resp, "public.example"),
            RebindGuard::Rejected(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );
    }

    #[test]
    fn clean_answer_accepted() {
        let resp = resp_with(IpAddr::V4(Ipv4Addr::new(142, 250, 10, 1)));
        assert_eq!(guard_response(&resp, "public.example"), RebindGuard::Accept);
    }

    #[test]
    fn private_v6_answer_rejected() {
        // D-54: the AAAA arm — a private IPv6 answer is rejected like v4.
        let fd00: IpAddr = "fd00::1".parse().unwrap();
        let resp = resp_with(fd00);
        assert_eq!(
            guard_response(&resp, "public.example"),
            RebindGuard::Rejected(vec![fd00])
        );
    }

    #[test]
    fn non_address_records_do_not_trigger_reject() {
        // D-54: CNAME records carry no address and must be skipped by the
        // guard rather than rejected or panicking.
        let mut resp = resp_with(IpAddr::V4(Ipv4Addr::new(142, 250, 10, 1)));
        resp.answers.push(Record {
            name: "public.example".into(),
            qtype: Qtype::A,
            ttl: 60,
            data: RecordData::Cname("cdn.example.net".into()),
        });
        assert_eq!(guard_response(&resp, "public.example"), RebindGuard::Accept);
    }
}
