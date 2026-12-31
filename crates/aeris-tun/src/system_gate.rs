//! V6 (срез 12-48D): the System-stack family gate predicate — parity
//! `netip.Addr.IsGlobalUnicast` (Go stdlib, GOROOT `net/netip/netip.go:
//! 605-634`; the reference calls it at the dispatch entry: `processIPv4`
//! `dst == broadcastAddr || !dst.IsGlobalUnicast()` and `processIPv6`
//! `!dst.IsGlobalUnicast()`, sing-tun v0.4.30 `stack_system.go:373-377`
//! / `:394-397`, clean-room).
//!
//! # The predicate (Go-exact mirror, house precedent: mirror quirks)
//!
//! - the 4-in-6 form UNMAPS before the checks (`Is4In6` branch) — the
//!   embedded v4 address decides;
//! - v4: `0.0.0.0` and `255.255.255.255` are NOT global unicast —
//!   EXACTLY those two spellings; `0.0.0.1` (the rest of 0/8) PASSES
//!   (the Go predicate checks `ip == IPv4Unspecified()`, not the 0/8
//!   range — mirrored quirk);
//! - v4 loopback = 127/8, multicast = 224/4, link-local unicast =
//!   169.254/16;
//! - v6: `::` (unspecified) and `::1` (loopback — `hi == 0 && lo == 1`,
//!   the exact spelling) are NOT global unicast; multicast = ff00::/8;
//!   link-local unicast = fe80::/10 (`v6u16(0)&0xffc0 == 0xfe80`);
//! - private RFC 1918 / ULA ranges PASS (the Go doc is explicit:
//!   "It also returns true even if ip is in the IPv4 private address
//!   space or IPv6 unique local address space").
//!
//! # Relation to the forwarder filter (different role — documented)
//!
//! [`crate::is_forwardable_v4`] / [`crate::is_forwardable_v6`] are the
//! Aeris CONTRACT rule set (contract decision 4 — stricter: the whole
//! 0/8 and 240/4 also drop) applied at the forwarder entry. This module
//! mirrors the REFERENCE predicate at the System-stack dispatch gate —
//! the two layers coexist with different roles; neither replaces the
//! other.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::Ipv6Header;

/// The frame destination address by family (the gate material —
/// срез 12-48D): the version nibble picks the grammar, the rips parser
/// validates the layout (fail-closed: `None` on any grammar failure —
/// the caller counts). The 4-in-6 frame reports the OUTER v6 address
/// (the reference `processIPv6` reads the outer header —
/// `stack_system.go:394-397`; the unmap quirk lives inside
/// [`is_global_unicast`], not here).
#[must_use]
pub fn frame_destination(frame: &[u8]) -> Option<IpAddr> {
    match frame.first()? >> 4 {
        4 => {
            let header = Ipv4Header::parse(frame).ok()?;
            Some(Ipv4Addr::from(header.dst_addr()).into())
        }
        6 => {
            let header = Ipv6Header::parse(frame).ok()?;
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&header.dst_addr());
            Some(Ipv6Addr::from(bytes).into())
        }
        _ => None,
    }
}

/// Whether `ip` is a global unicast address — the Go
/// `netip.Addr.IsGlobalUnicast` mirror (module docs carry the exact
/// rule set and the mirrored quirks).
#[must_use]
pub fn is_global_unicast(ip: IpAddr) -> bool {
    // The 4-in-6 unmap (parity `IsGlobalUnicast`'s Is4In6 branch): the
    // embedded v4 address decides the predicate.
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // The exact-two-spellings exclusion (0.0.0.0 / 255.255.255.255)
            // + 127/8 loopback + 224/4 multicast + 169.254/16 link-local.
            v4 != Ipv4Addr::UNSPECIFIED
                && v4 != Ipv4Addr::BROADCAST
                && octets[0] != 127
                && (octets[0] & 0xf0) != 0xe0
                && !(octets[0] == 169 && octets[1] == 254)
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            // :: (unspecified) + ::1 (loopback, the exact spelling: the
            // first fifteen bytes zero, the last one) + ff00::/8
            // multicast + fe80::/10 link-local unicast.
            v6 != Ipv6Addr::UNSPECIFIED
                && !(octets[..15].iter().all(|byte| *byte == 0) && octets[15] == 1)
                && octets[0] != 0xff
                && !(octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The empirical probe matrix (Go 1.27 netip, `broadcast_probe` —
    /// the semantics established against the toolchain source, not
    /// against taste).
    #[test]
    fn the_probe_matrix_holds() {
        let cases: &[(IpAddr, bool)] = &[
            (IpAddr::V4(Ipv4Addr::LOCALHOST), false),
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), false),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), true),
            (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), true),
            (IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), true),
            (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), false),
            (IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), false),
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), false),
            (IpAddr::V4(Ipv4Addr::BROADCAST), false),
            (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), true),
            (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), true),
            (IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), false),
            (IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2)), true),
            (IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)), true),
            (
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                false,
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
                false,
            ),
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), false),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                true,
            ),
        ];
        for (address, expected) in cases {
            assert_eq!(
                is_global_unicast(*address),
                *expected,
                "the probe matrix: {address}"
            );
        }
    }

    /// The mirrored quirks (HOUSE precedent: exact reference spelling +
    /// documentation — the module docs carry the rationale).
    #[test]
    fn the_mirrored_quirks_hold() {
        // 0.0.0.1: the Go predicate excludes the EXACT unspecified
        // spelling, not the 0/8 range — 0.0.0.1 PASSES.
        assert!(is_global_unicast(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1))));
        // 240/4: the Go predicate keeps it global (the Aeris forwarder
        // filter is stricter — a different role, module docs).
        assert!(is_global_unicast(Ipv4Addr::new(240, 0, 0, 1).into()));
        // ff01::1 (interface-local multicast): still ff00::/8 — drops.
        assert!(!is_global_unicast(IpAddr::V6(Ipv6Addr::new(
            0xff01, 0, 0, 0, 0, 0, 0, 1
        ))));
        // fe80::/10 boundary: fe80:: and febf:: are link-local, fec0::
        // is NOT (the /10 mask: the second byte's top two bits).
        assert!(!is_global_unicast(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 0
        ))));
        assert!(!is_global_unicast(IpAddr::V6(Ipv6Addr::new(
            0xfebe, 0, 0, 0, 0, 0, 0, 0
        ))));
        assert!(is_global_unicast(IpAddr::V6(Ipv6Addr::new(
            0xfec0, 0, 0, 0, 0, 0, 0, 0
        ))));
        // 4-in-6 unmap: the embedded v4 decides (::ffff:127.0.0.1 →
        // loopback → drops; ::ffff:93.184.216.34 → global → passes).
        assert!(!is_global_unicast(IpAddr::V6(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped()
        )));
        assert!(is_global_unicast(IpAddr::V6(
            Ipv4Addr::new(93, 184, 216, 34).to_ipv6_mapped()
        )));
        // ::2 is NOT loopback (the exact ::1 spelling only) — passes.
        assert!(is_global_unicast(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0, 0, 2
        ))));
        // 255.255.255.254: NOT the exact broadcast spelling — passes.
        assert!(is_global_unicast(IpAddr::V4(Ipv4Addr::new(
            255, 255, 255, 254
        ))));
    }

    /// Свёрнутый v4-кадр с заданным назначением (грамматика минимальна:
    /// `frame_destination` протокол не читает).
    fn v4_frame(dst: Ipv4Addr) -> Vec<u8> {
        let mut frame = vec![0u8; 20];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&20u16.to_be_bytes());
        frame[8] = 64;
        frame[9] = 1; // любой протокол — гейт его не читает
        frame[12..16].copy_from_slice(&[10, 0, 0, 1]);
        frame[16..20].copy_from_slice(&dst.octets());
        frame
    }

    /// Свёрнутый v6-кадр с заданным назначением.
    fn v6_frame(dst: Ipv6Addr) -> Vec<u8> {
        let mut frame = vec![0u8; 40];
        frame[0] = 0x60;
        frame[4..6].copy_from_slice(&0u16.to_be_bytes());
        frame[6] = 1; // следующий заголовок — неважен
        frame[7] = 64;
        frame[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame[24..40].copy_from_slice(&dst.octets());
        frame
    }

    #[test]
    fn frame_destination_reads_the_gate_material() {
        // v4: назначение из заголовка.
        assert_eq!(
            frame_destination(&v4_frame(Ipv4Addr::new(93, 184, 216, 34))),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        // v6: назначение из заголовка.
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        assert_eq!(frame_destination(&v6_frame(dst)), Some(IpAddr::V6(dst)));
        // 4-in-6: НАРУЖНЫЙ v6-адрес (паритет processIPv6 — внешний
        // заголовок; unmap живёт внутри is_global_unicast).
        let mapped = Ipv4Addr::new(93, 184, 216, 34).to_ipv6_mapped();
        assert_eq!(
            frame_destination(&v6_frame(mapped)),
            Some(IpAddr::V6(mapped))
        );
        // Чужой nibble + мусорная грамматика — fail-closed.
        assert_eq!(frame_destination(&[0x50; 60]), None);
        assert_eq!(frame_destination(&[0x45; 10]), None);
        assert_eq!(frame_destination(&[]), None);
    }
}
