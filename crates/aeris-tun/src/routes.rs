//! Route planning (C.5a slice, TUN-02).
//!
//! Reference basis (clean-room semantics research, pinned revisions):
//! - sing-tun `28b73db` (v0.4.30) `tun_rules.go` `BuildAutoRouteRanges`
//!   — the route-range grammar: explicit tables replace the default
//!   `0.0.0.0/0` / `::/0` covers when non-empty; exclusion lists are
//!   applied as a set difference (add ranges, remove exclude prefixes,
//!   emit the canonical cover); the IPv6 side exists only when the
//!   IPv6 gate let addresses through.
//! - sing-tun `tun_windows.go` — the Windows application path: ranges
//!   are added only under `AutoRoute` (the explicit tables therefore
//!   refine the plan only when auto-route is on — documented), the
//!   gateway comes from `Inet4GatewayAddr`/`Inet6GatewayAddr`
//!   (`tun.go`: explicit override, else the next address inside the
//!   prefix via `HasNextAddress`, else the address itself), and
//!   `strict-route` additionally requires a WFP sublayer
//!   (`AutoRoute && StrictRoute`) — the filter set itself is built by
//!   the Kill Switch planner (C.5b), this module only surfaces the
//!   `strict_wfp` flag.
//! - mihomo `af0c8cd6` `listener/sing_tun/server.go` — the family
//!   merge: the mixed `route-address`/`route-exclude-address` lists
//!   join the dedicated `inet4`/`inet6` tables before the plan is
//!   built (order: mixed list first, dedicated table second).
//!
//! Divergences from the reference (each documented, fail-closed
//! posture where applicable):
//! - The result cover is canonicalised (sorted by address, then
//!   prefix length; duplicates dropped) — the reference relies on
//!   `netipx.IPSet.Prefixes()` ordering; ours is explicit and
//!   deterministic for the device layer. AUD-T1-02 extends the
//!   canonical form to the full normalisation the reference normal
//!   form carries (mihomo `listener/sing_tun/server.go:166-191,
//!   410-413`): host bits are RESET on every written range and
//!   exclusion, and the plan collapses nested / adjacent prefixes
//!   (`ipaddress.collapse_addresses` normal form) BEFORE the covers
//!   reach Windows — the comparison is the normal form, not the
//!   output order.
//! - Address overflow at the universe boundary (`255.255.255.255/32`,
//!   `ffff:ffff:...:ffff/128`) yields the address itself as the
//!   gateway instead of Go's invalid-Addr fallthrough — same observable
//!   result, no invalid intermediate value.
//! - No route-count cap (parity: the reference has none); the
//!   difference algorithm is linear in fragments per exclusion, the
//!   plan size stays bounded by the exclusion list.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::{Ipv4Cidr, Ipv6Cidr, TunWiring, cidr_contains_v4, cidr_contains_v6};

/// The resolved OS route plan for the TUN device (C.5a).
///
/// Ranges are canonical covers in the FULL normal form (AUD-T1-02):
/// host bits reset on every written prefix, nested / adjacent
/// prefixes collapsed, sorted by (address, prefix length), duplicates
/// dropped. Gateways are `Some` exactly when auto-route is on and the
/// corresponding address family is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    /// Destination covers routed through the TUN device (IPv4).
    pub v4: Vec<Ipv4Cidr>,
    /// Destination covers routed through the TUN device (IPv6).
    pub v6: Vec<Ipv6Cidr>,
    /// Next-hop gateway for the v4 covers (derived from the TUN
    /// address; `None` without auto-route).
    pub gateway_v4: Option<Ipv4Addr>,
    /// Next-hop gateway for the v6 covers (`None` without auto-route
    /// or without IPv6 addresses).
    pub gateway_v6: Option<Ipv6Addr>,
    /// Whether `strict-route` requires the WFP sublayer
    /// (`auto-route && strict-route`, sing-tun `tun_windows.go`
    /// parity). The filter set itself is the Kill Switch planner's
    /// job (C.5b).
    pub strict_wfp: bool,
}

impl RoutePlan {
    /// Build the plan from the derived wiring and the routing flags.
    ///
    /// Deterministic and infallible: prefix subtraction over a finite
    /// universe always terminates (every split increases the prefix
    /// length; fragments bottom out at containment or disjointness).
    pub fn build(wiring: &TunWiring, auto_route: bool, strict_route: bool) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut gateway_v4 = None;
        let mut gateway_v6 = None;
        if auto_route {
            // IPv4 side: the derived prefix is always present (C.1
            // derivation), so the v4 branch always runs under
            // auto-route. Explicit tables replace the default cover;
            // the mixed list joins first (reference merge order).
            let mut ranges: Vec<Ipv4Cidr> = wiring
                .route_addresses_v4
                .iter()
                .chain(wiring.inet4_route_addresses.iter())
                .copied()
                .collect();
            if ranges.is_empty() {
                ranges.push(Ipv4Cidr {
                    addr: Ipv4Addr::UNSPECIFIED,
                    bits: 0,
                });
            }
            let excludes: Vec<Ipv4Cidr> = wiring
                .route_exclude_addresses_v4
                .iter()
                .chain(wiring.inet4_route_exclude_addresses.iter())
                .copied()
                .collect();
            for range in &ranges {
                v4.extend(subtract_v4(*range, &excludes));
            }
            // AUD-T1-02: the full normal form before the covers reach
            // Windows (host bits were reset inside the subtraction;
            // nesting + adjacency collapse here, on the union).
            collapse_v4(&mut v4);
            gateway_v4 = Some(derive_gateway_v4(wiring.inet4_address));

            // IPv6 side: only when the IPv6 gate let addresses
            // through (parity: the reference v6 branch keys on
            // `len(Inet6Address) > 0`).
            if !wiring.inet6_addresses.is_empty() {
                let mut ranges6: Vec<Ipv6Cidr> = wiring
                    .route_addresses_v6
                    .iter()
                    .chain(wiring.inet6_route_addresses.iter())
                    .copied()
                    .collect();
                if ranges6.is_empty() {
                    ranges6.push(Ipv6Cidr {
                        addr: Ipv6Addr::UNSPECIFIED,
                        bits: 0,
                    });
                }
                let excludes6: Vec<Ipv6Cidr> = wiring
                    .route_exclude_addresses_v6
                    .iter()
                    .chain(wiring.inet6_route_exclude_addresses.iter())
                    .copied()
                    .collect();
                for range in &ranges6 {
                    v6.extend(subtract_v6(*range, &excludes6));
                }
                // AUD-T1-02: the same normal form on the v6 union.
                collapse_v6(&mut v6);
                gateway_v6 = Some(derive_gateway_v6(wiring.inet6_addresses[0]));
            }
        }
        Self {
            v4,
            v6,
            gateway_v4,
            gateway_v6,
            strict_wfp: auto_route && strict_route,
        }
    }
}

/// Subtract the exclusion prefixes from one IPv4 range, returning the
/// canonical cover of the remainder (sorted by address, then prefix
/// length; duplicates dropped). AUD-T1-02: the written range AND every
/// exclusion ride masked (host bits reset — `10.1.2.3/8` enters as
/// `10.0.0.0/8`); the fragment split assumes network addresses, so an
/// unmasked written address would leak host bits into every fragment
/// handed to Windows.
pub fn subtract_v4(range: Ipv4Cidr, excludes: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    let range = Ipv4Cidr {
        addr: mask_v4(range.addr, range.bits),
        bits: range.bits,
    };
    let excludes: Vec<Ipv4Cidr> = excludes
        .iter()
        .map(|exclude| Ipv4Cidr {
            addr: mask_v4(exclude.addr, exclude.bits),
            bits: exclude.bits,
        })
        .collect();
    let mut out = Vec::new();
    subtract_v4_into(range, &excludes, &mut out);
    canonicalize_v4(&mut out);
    out
}

/// Subtract the exclusion prefixes from one IPv6 range; see
/// [`subtract_v4`] (the same host-bit reset discipline).
pub fn subtract_v6(range: Ipv6Cidr, excludes: &[Ipv6Cidr]) -> Vec<Ipv6Cidr> {
    let range = Ipv6Cidr {
        addr: mask_v6(range.addr, range.bits),
        bits: range.bits,
    };
    let excludes: Vec<Ipv6Cidr> = excludes
        .iter()
        .map(|exclude| Ipv6Cidr {
            addr: mask_v6(exclude.addr, exclude.bits),
            bits: exclude.bits,
        })
        .collect();
    let mut out = Vec::new();
    subtract_v6_into(range, &excludes, &mut out);
    canonicalize_v6(&mut out);
    out
}

/// Whether the prefix holds at least one address AFTER the written
/// address (`HasNextAddress` parity, sing-tun `stack.go:60-71`:
/// `Addr().Next()` must still lie INSIDE the prefix). The System
/// stack admission gate (срез 12-48C): `NewSystem` refuses with
/// "need one more IPv4 address in first prefix for system stack"
/// (`stack_system.go:86-88`) — the Aeris plane construction carries
/// the same typed refusal.
#[must_use]
pub fn has_next_address_v4(prefix: Ipv4Cidr) -> bool {
    u32::from(prefix.addr)
        .checked_add(1)
        .is_some_and(|next| contains_v4(prefix, Ipv4Addr::from(next)))
}

/// Derive the v4 next-hop gateway from a TUN prefix: the next address
/// inside the prefix when one exists (`HasNextAddress` parity), else
/// the address itself (sing-tun `tun.go` `Inet4GatewayAddr` default
/// branch, without the explicit override — the approved config field
/// set carries no gateway knob).
pub fn derive_gateway_v4(prefix: Ipv4Cidr) -> Ipv4Addr {
    if has_next_address_v4(prefix) {
        // The predicate proved the increment in-domain (no overflow).
        Ipv4Addr::from(u32::from(prefix.addr) + 1)
    } else {
        prefix.addr
    }
}

/// Derive the v6 next-hop gateway; see [`derive_gateway_v4`].
pub fn derive_gateway_v6(prefix: Ipv6Cidr) -> Ipv6Addr {
    match u128::from(prefix.addr).checked_add(1) {
        Some(next) if contains_v6(prefix, Ipv6Addr::from(next)) => Ipv6Addr::from(next),
        _ => prefix.addr,
    }
}

/// Whether the prefix holds at least one address AFTER the written
/// address in the v6 space (`HasNextAddress` parity, sing-tun
/// `stack.go:65-71` — the same shape as [`has_next_address_v4`]). The
/// System stack admission gate for the v6 first prefix (срез 12-48D):
/// `NewSystem` refuses with "need one more IPv6 address in first
/// prefix for system stack" (`stack_system.go:92-95`).
#[must_use]
pub fn has_next_address_v6(prefix: Ipv6Cidr) -> bool {
    u128::from(prefix.addr)
        .checked_add(1)
        .is_some_and(|next| contains_v6(prefix, Ipv6Addr::from(next)))
}

/// The reference broadcast address of the first v4 prefix (parity
/// `BroadcastAddr`, sing-tun `stack.go:73-81`) — INCLUDING the
/// reference XOR quirk: the masked address XOR the CIDR mask (NOT an
/// OR with the inverted mask — `192.168.1.5/24` yields `63.87.254.0`,
/// not `192.168.1.255`; the empirical probe established the spelling
/// against the toolchain source). House precedent: mirror the quirk
/// exactly + document (D-26 — byte-for-byte parity beats a "nicer"
/// computation; the live behaviour is gated by the live-run evidence).
///
/// `bits == 0`: Go's `net.CIDRMask(0, 32)` returns an empty mask and
/// the reference read would panic — the Aeris spelling degrades
/// honestly to the masked address (0.0.0.0) XOR zero; the shape never
/// reaches the plane (the config validation admits real prefixes).
#[must_use]
pub fn broadcast_addr_v4(prefix: Ipv4Cidr) -> Ipv4Addr {
    let masked = u32::from(mask_v4(prefix.addr, prefix.bits));
    let mask = if prefix.bits == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.bits))
    };
    Ipv4Addr::from(masked ^ mask)
}

/// Whether `ip` lies inside the (possibly unmasked) prefix network —
/// the shared house grammar ([`cidr_contains_v4`]).
fn contains_v4(prefix: Ipv4Cidr, ip: Ipv4Addr) -> bool {
    cidr_contains_v4(prefix, ip)
}

/// Whether `ip` lies inside the (possibly unmasked) prefix network —
/// the shared house grammar ([`cidr_contains_v6`]).
fn contains_v6(prefix: Ipv6Cidr, ip: Ipv6Addr) -> bool {
    cidr_contains_v6(prefix, ip)
}

/// Mask an IPv4 address down to `bits` network bits.
fn mask_v4(addr: Ipv4Addr, bits: u8) -> Ipv4Addr {
    if bits == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mask = u32::MAX << (32 - u32::from(bits));
    Ipv4Addr::from(u32::from(addr) & mask)
}

/// Mask an IPv6 address down to `bits` network bits.
fn mask_v6(addr: Ipv6Addr, bits: u8) -> Ipv6Addr {
    if bits == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = u128::MAX << (128 - u32::from(bits));
    Ipv6Addr::from(u128::from(addr) & mask)
}

/// Whether two prefixes overlap (the less-specific one contains the
/// network of the more-specific one).
fn overlaps_v4(range: Ipv4Cidr, exclude: Ipv4Cidr) -> bool {
    let bits = range.bits.min(exclude.bits);
    mask_v4(range.addr, bits) == mask_v4(exclude.addr, bits)
}

/// Whether two prefixes overlap; see [`overlaps_v4`].
fn overlaps_v6(range: Ipv6Cidr, exclude: Ipv6Cidr) -> bool {
    let bits = range.bits.min(exclude.bits);
    mask_v6(range.addr, bits) == mask_v6(exclude.addr, bits)
}

fn subtract_v4_into(range: Ipv4Cidr, excludes: &[Ipv4Cidr], out: &mut Vec<Ipv4Cidr>) {
    for &exclude in excludes {
        if !overlaps_v4(range, exclude) {
            continue;
        }
        if exclude.bits <= range.bits {
            // Overlapping and at least as general: the exclusion
            // covers the fragment entirely — it vanishes.
            return;
        }
        // The exclusion is strictly more specific: split the fragment
        // into its two children (one more network bit) and recurse.
        let base = u32::from(range.addr);
        let bit = 1u32 << (31 - u32::from(range.bits));
        subtract_v4_into(
            Ipv4Cidr {
                addr: Ipv4Addr::from(base & !bit),
                bits: range.bits + 1,
            },
            excludes,
            out,
        );
        subtract_v4_into(
            Ipv4Cidr {
                addr: Ipv4Addr::from(base | bit),
                bits: range.bits + 1,
            },
            excludes,
            out,
        );
        return;
    }
    // No exclusion touches the fragment: it survives intact.
    out.push(range);
}

fn subtract_v6_into(range: Ipv6Cidr, excludes: &[Ipv6Cidr], out: &mut Vec<Ipv6Cidr>) {
    for &exclude in excludes {
        if !overlaps_v6(range, exclude) {
            continue;
        }
        if exclude.bits <= range.bits {
            return;
        }
        let base = u128::from(range.addr);
        let bit = 1u128 << (127 - u32::from(range.bits));
        subtract_v6_into(
            Ipv6Cidr {
                addr: Ipv6Addr::from(base & !bit),
                bits: range.bits + 1,
            },
            excludes,
            out,
        );
        subtract_v6_into(
            Ipv6Cidr {
                addr: Ipv6Addr::from(base | bit),
                bits: range.bits + 1,
            },
            excludes,
            out,
        );
        return;
    }
    out.push(range);
}

/// Sort by (address, prefix length) and drop duplicates.
fn canonicalize_v4(list: &mut Vec<Ipv4Cidr>) {
    list.sort_by_key(|p| (p.addr, p.bits));
    list.dedup();
}

/// Sort by (address, prefix length) and drop duplicates.
fn canonicalize_v6(list: &mut Vec<Ipv6Cidr>) {
    list.sort_by_key(|p| (p.addr, p.bits));
    list.dedup();
}

/// Collapse the canonical v4 list into the normal form (AUD-T1-02 —
/// the reference normal form, `ipaddress.collapse_addresses`
/// semantics): prefixes contained in a broader kept prefix are
/// dropped, then adjacent equal-length siblings merge into their
/// common parent — repeated to a fixed point (a merge can expose a
/// new sibling pair at the parent length). The audit trace rides
/// here: `10.1.2.3/8` (masked `10.0.0.0/8`) + `10.1.0.0/16` → the
/// single `10.0.0.0/8`.
fn collapse_v4(list: &mut Vec<Ipv4Cidr>) {
    canonicalize_v4(list);
    // Containment drop: a prefix covered by a broader kept prefix
    // vanishes (the broader cover carries the whole network).
    let mut kept: Vec<Ipv4Cidr> = Vec::with_capacity(list.len());
    for &prefix in list.iter() {
        let contained = kept.iter().any(|other| {
            other.bits < prefix.bits && mask_v4(prefix.addr, other.bits) == other.addr
        });
        if !contained {
            kept.push(prefix);
        }
    }
    // Adjacent merge to a fixed point.
    loop {
        kept.sort_by_key(|p| (p.addr, p.bits));
        let mut merged: Vec<Ipv4Cidr> = Vec::with_capacity(kept.len());
        let mut index = 0;
        let mut did_merge = false;
        while index < kept.len() {
            let siblings = index + 1 < kept.len()
                && kept[index].bits == kept[index + 1].bits
                && kept[index].bits > 0
                && u32::from(kept[index].addr) + (1u32 << (32 - u32::from(kept[index].bits)))
                    == u32::from(kept[index + 1].addr);
            if siblings {
                merged.push(Ipv4Cidr {
                    addr: mask_v4(kept[index].addr, kept[index].bits - 1),
                    bits: kept[index].bits - 1,
                });
                index += 2;
                did_merge = true;
                continue;
            }
            merged.push(kept[index]);
            index += 1;
        }
        kept = merged;
        if !did_merge {
            break;
        }
    }
    *list = kept;
}

/// Collapse the canonical v6 list into the normal form; see
/// [`collapse_v4`] (the same discipline in the v6 space).
fn collapse_v6(list: &mut Vec<Ipv6Cidr>) {
    canonicalize_v6(list);
    let mut kept: Vec<Ipv6Cidr> = Vec::with_capacity(list.len());
    for &prefix in list.iter() {
        let contained = kept.iter().any(|other| {
            other.bits < prefix.bits && mask_v6(prefix.addr, other.bits) == other.addr
        });
        if !contained {
            kept.push(prefix);
        }
    }
    loop {
        kept.sort_by_key(|p| (p.addr, p.bits));
        let mut merged: Vec<Ipv6Cidr> = Vec::with_capacity(kept.len());
        let mut index = 0;
        let mut did_merge = false;
        while index < kept.len() {
            let siblings = index + 1 < kept.len()
                && kept[index].bits == kept[index + 1].bits
                && kept[index].bits > 0
                && u128::from(kept[index].addr) + (1u128 << (128 - u32::from(kept[index].bits)))
                    == u128::from(kept[index + 1].addr);
            if siblings {
                merged.push(Ipv6Cidr {
                    addr: mask_v6(kept[index].addr, kept[index].bits - 1),
                    bits: kept[index].bits - 1,
                });
                index += 2;
                did_merge = true;
                continue;
            }
            merged.push(kept[index]);
            index += 1;
        }
        kept = merged;
        if !did_merge {
            break;
        }
    }
    *list = kept;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteExcludeAction;

    fn v4(value: &str) -> Ipv4Cidr {
        let (addr, bits) = value.split_once('/').expect("fixture has /");
        Ipv4Cidr {
            addr: addr.parse().expect("valid v4 fixture"),
            bits: bits.parse().expect("valid bits fixture"),
        }
    }

    fn v6(value: &str) -> Ipv6Cidr {
        let (addr, bits) = value.split_once('/').expect("fixture has /");
        Ipv6Cidr {
            addr: addr.parse().expect("valid v6 fixture"),
            bits: bits.parse().expect("valid bits fixture"),
        }
    }

    /// Default wiring: the C.1 derived addressing (198.18.0.1/30 +
    /// fdfe:dcba:9876::1/126) with empty route tables.
    fn base_wiring() -> TunWiring {
        TunWiring {
            inet4_address: v4("198.18.0.1/30"),
            inet6_addresses: vec![v6("fdfe:dcba:9876::1/126")],
            loopback_addresses: Vec::new(),
            route_addresses_v4: Vec::new(),
            route_addresses_v6: Vec::new(),
            route_exclude_addresses_v4: Vec::new(),
            route_exclude_addresses_v6: Vec::new(),
            route_exclude_action: RouteExcludeAction::Drop,
            inet4_route_addresses: Vec::new(),
            inet4_route_exclude_addresses: Vec::new(),
            inet6_route_addresses: Vec::new(),
            inet6_route_exclude_addresses: Vec::new(),
        }
    }

    // ----- masking / containment primitives -----

    #[test]
    fn mask_and_contains_primitives() {
        assert_eq!(
            mask_v4(Ipv4Addr::new(192, 168, 5, 7), 0),
            Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            mask_v4(Ipv4Addr::new(192, 168, 5, 7), 16),
            Ipv4Addr::new(192, 168, 0, 0)
        );
        assert_eq!(
            mask_v4(Ipv4Addr::new(1, 2, 3, 4), 32),
            Ipv4Addr::new(1, 2, 3, 4)
        );
        assert!(contains_v4(
            v4("198.18.0.0/30"),
            Ipv4Addr::new(198, 18, 0, 3)
        ));
        assert!(!contains_v4(
            v4("198.18.0.0/30"),
            Ipv4Addr::new(198, 18, 0, 4)
        ));
        // Unmasked receiver address still defines the network.
        assert!(contains_v4(
            v4("198.18.0.1/30"),
            Ipv4Addr::new(198, 18, 0, 2)
        ));
        assert_eq!(mask_v6(Ipv6Addr::UNSPECIFIED, 0), Ipv6Addr::UNSPECIFIED);
        assert!(contains_v6(
            v6("fdfe:dcba:9876::/126"),
            "fdfe:dcba:9876::2".parse().expect("v6")
        ));
        assert!(!contains_v6(
            v6("fdfe:dcba:9876::/126"),
            "fdfe:dcba:9876::4".parse().expect("v6")
        ));
        // Overlap: less-specific contains the other's network.
        assert!(overlaps_v4(v4("0.0.0.0/0"), v4("192.168.0.0/16")));
        assert!(!overlaps_v4(v4("10.0.0.0/8"), v4("192.168.0.0/16")));
        // Equal prefixes overlap.
        assert!(overlaps_v4(v4("10.0.0.0/8"), v4("10.0.0.0/8")));
    }

    // ----- prefix subtraction (hand-traced covers) -----

    #[test]
    fn subtract_default_cover_minus_16() {
        // 0.0.0.0/0 minus 192.168.0.0/16 — the canonical 16-prefix
        // cover; coverage check: sizes sum to 2^32 - 2^16.
        let result = subtract_v4(v4("0.0.0.0/0"), &[v4("192.168.0.0/16")]);
        assert_eq!(
            result,
            vec![
                v4("0.0.0.0/1"),
                v4("128.0.0.0/2"),
                v4("192.0.0.0/9"),
                v4("192.128.0.0/11"),
                v4("192.160.0.0/13"),
                v4("192.169.0.0/16"),
                v4("192.170.0.0/15"),
                v4("192.172.0.0/14"),
                v4("192.176.0.0/12"),
                v4("192.192.0.0/10"),
                v4("193.0.0.0/8"),
                v4("194.0.0.0/7"),
                v4("196.0.0.0/6"),
                v4("200.0.0.0/5"),
                v4("208.0.0.0/4"),
                v4("224.0.0.0/3"),
            ]
        );
    }

    #[test]
    fn subtract_top_octet_cover() {
        // 0.0.0.0/0 minus 255.0.0.0/8 — the classic 8-prefix ladder.
        let result = subtract_v4(v4("0.0.0.0/0"), &[v4("255.0.0.0/8")]);
        assert_eq!(
            result,
            vec![
                v4("0.0.0.0/1"),
                v4("128.0.0.0/2"),
                v4("192.0.0.0/3"),
                v4("224.0.0.0/4"),
                v4("240.0.0.0/5"),
                v4("248.0.0.0/6"),
                v4("252.0.0.0/7"),
                v4("254.0.0.0/8"),
            ]
        );
    }

    #[test]
    fn subtract_v6_fd00_cover() {
        // ::/0 minus fd00::/8 — the ladder down to fc00::/8 +
        // fe00::/7 (fd00::/8 itself is consumed); coverage check:
        // sizes sum to 2^128 - 2^120.
        let result = subtract_v6(v6("::/0"), &[v6("fd00::/8")]);
        assert_eq!(
            result,
            vec![
                v6("::/1"),
                v6("8000::/2"),
                v6("c000::/3"),
                v6("e000::/4"),
                v6("f000::/5"),
                v6("f800::/6"),
                v6("fc00::/8"),
                v6("fe00::/7"),
            ]
        );
        let covered: u128 = result
            .iter()
            .map(|p| 1u128 << (128 - u32::from(p.bits)))
            .sum();
        // 2^128 - 2^120 = 2^120 * 255 (the direct 1<<128 would overflow).
        assert_eq!(covered, (1u128 << 120) * 255);
    }

    #[test]
    fn subtract_containment_and_disjointness() {
        // Exclusion covers the whole range: nothing remains.
        assert!(subtract_v4(v4("10.0.0.0/8"), &[v4("10.0.0.0/8")]).is_empty());
        // A less-specific exclusion also covers it.
        assert!(subtract_v4(v4("10.0.0.0/24"), &[v4("10.0.0.0/8")]).is_empty());
        // /0 exclusion consumes everything.
        assert!(subtract_v4(v4("10.0.0.0/8"), &[v4("0.0.0.0/0")]).is_empty());
        // Disjoint exclusion leaves the range intact.
        assert_eq!(
            subtract_v4(v4("10.0.0.0/8"), &[v4("192.168.0.0/16")]),
            vec![v4("10.0.0.0/8")]
        );
        // Empty exclusion list: unchanged.
        assert_eq!(subtract_v4(v4("10.0.0.0/8"), &[]), vec![v4("10.0.0.0/8")]);
    }

    #[test]
    fn subtract_partial_overlap_splits() {
        // Same-length halves.
        assert_eq!(
            subtract_v4(v4("10.0.0.0/24"), &[v4("10.0.0.128/25")]),
            vec![v4("10.0.0.0/25")]
        );
        // /24 minus an interior /29 (10.0.0.8..15): the remainder
        // expands to the surrounding ladder — hand-traced:
        // 0..7 stays /29, 16..31 /28, 32..63 /27, 64..127 /26,
        // 128..255 /25; coverage 248 = 256 - 8.
        assert_eq!(
            subtract_v4(v4("10.0.0.0/24"), &[v4("10.0.0.8/29")]),
            vec![
                v4("10.0.0.0/29"),
                v4("10.0.0.16/28"),
                v4("10.0.0.32/27"),
                v4("10.0.0.64/26"),
                v4("10.0.0.128/25"),
            ]
        );
    }

    #[test]
    fn subtract_multiple_excludes_compose() {
        // 0.0.0.0/0 minus 10.0.0.0/8 minus 192.168.0.0/16.
        let result = subtract_v4(v4("0.0.0.0/0"), &[v4("10.0.0.0/8"), v4("192.168.0.0/16")]);
        // Coverage check: 2^32 - 2^24 - 2^16.
        let covered: u128 = result
            .iter()
            .map(|p| 1u128 << (32 - u32::from(p.bits)))
            .sum();
        assert_eq!(covered, (1u128 << 32) - (1u128 << 24) - (1u128 << 16));
        // No fragment may intersect either exclusion.
        for fragment in &result {
            assert!(!overlaps_v4(*fragment, v4("10.0.0.0/8")));
            assert!(!overlaps_v4(*fragment, v4("192.168.0.0/16")));
        }
        // Sorted + deduped.
        let mut sorted = result.clone();
        sorted.sort_by_key(|p| (p.addr, p.bits));
        assert_eq!(result, sorted);
    }

    #[test]
    fn subtract_deduplicates_and_sorts() {
        let result = subtract_v4(v4("0.0.0.0/0"), &[v4("10.0.0.0/8"), v4("10.0.0.0/8")]);
        // Duplicate exclusions behave like one.
        assert_eq!(result, subtract_v4(v4("0.0.0.0/0"), &[v4("10.0.0.0/8")]));
        // Duplicate input ranges collapse in the plan builder; here
        // verify the canonicaliser directly via overlapping covers.
        let result = subtract_v4(v4("10.0.0.0/23"), &[v4("10.0.0.0/24"), v4("10.0.1.0/24")]);
        assert!(result.is_empty());
    }

    // ----- gateway derivation -----

    #[test]
    fn gateway_derivation_v4() {
        // /30 derived address: next inside the network.
        assert_eq!(
            derive_gateway_v4(v4("198.18.0.1/30")),
            Ipv4Addr::new(198, 18, 0, 2)
        );
        // /31: the pair member is inside.
        assert_eq!(
            derive_gateway_v4(v4("10.0.0.0/31")),
            Ipv4Addr::new(10, 0, 0, 1)
        );
        // /32: no next inside → the address itself.
        assert_eq!(
            derive_gateway_v4(v4("1.2.3.4/32")),
            Ipv4Addr::new(1, 2, 3, 4)
        );
        // Universe boundary: overflow → the address itself.
        assert_eq!(
            derive_gateway_v4(v4("255.255.255.255/32")),
            Ipv4Addr::new(255, 255, 255, 255)
        );
        // Unmasked network member still counts as inside.
        assert_eq!(
            derive_gateway_v4(v4("192.168.1.5/30")),
            Ipv4Addr::new(192, 168, 1, 6)
        );
    }

    #[test]
    fn has_next_address_v4_mirrors_the_system_stack_gate() {
        // The admission gate parity (срез 12-48C, `NewSystem`
        // "need one more IPv4 address"): the derived TUN prefix
        // (fake-ip address re-prefixed to /30) always holds a next.
        assert!(has_next_address_v4(v4("198.18.0.1/30")));
        // /31 pair member inside.
        assert!(has_next_address_v4(v4("10.0.0.0/31")));
        // /32: the only address — no next inside.
        assert!(!has_next_address_v4(v4("1.2.3.4/32")));
        // The prefix broadcast member: the next leaves the network.
        assert!(!has_next_address_v4(v4("198.18.0.3/30")));
        // Universe boundary: overflow refuses.
        assert!(!has_next_address_v4(v4("255.255.255.255/32")));
        // Unmasked member still counts (the verbatim-address parity).
        assert!(has_next_address_v4(v4("192.168.1.5/30")));
    }

    #[test]
    fn gateway_derivation_v6() {
        // Default inet6 address: ::1 → ::2 inside /126.
        assert_eq!(
            derive_gateway_v6(v6("fdfe:dcba:9876::1/126")),
            "fdfe:dcba:9876::2".parse::<Ipv6Addr>().expect("v6")
        );
        // /128: the address itself.
        assert_eq!(
            derive_gateway_v6(v6("fd00::1/128")),
            "fd00::1".parse::<Ipv6Addr>().expect("v6")
        );
        // Universe boundary overflow.
        assert_eq!(
            derive_gateway_v6(v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                .parse::<Ipv6Addr>()
                .expect("v6")
        );
    }

    // ----- plan builder -----

    #[test]
    fn plan_auto_route_off_is_empty() {
        let wiring = base_wiring();
        let plan = RoutePlan::build(&wiring, false, false);
        assert!(plan.v4.is_empty());
        assert!(plan.v6.is_empty());
        assert_eq!(plan.gateway_v4, None);
        assert_eq!(plan.gateway_v6, None);
        assert!(!plan.strict_wfp);
    }

    #[test]
    fn plan_default_covers_with_gateways() {
        let wiring = base_wiring();
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("0.0.0.0/0")]);
        assert_eq!(plan.v6, vec![v6("::/0")]);
        assert_eq!(plan.gateway_v4, Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(
            plan.gateway_v6,
            Some("fdfe:dcba:9876::2".parse::<Ipv6Addr>().expect("v6"))
        );
        assert!(!plan.strict_wfp);
    }

    #[test]
    fn plan_explicit_tables_replace_default_covers() {
        let mut wiring = base_wiring();
        wiring.inet4_route_addresses = vec![v4("10.0.0.0/8")];
        wiring.inet6_route_addresses = vec![v6("fd00::/8")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
        assert_eq!(plan.v6, vec![v6("fd00::/8")]);
    }

    #[test]
    fn plan_mixed_lists_join_dedicated_tables() {
        // Reference merge order: mixed list first, dedicated second.
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![v4("172.16.0.0/12")];
        wiring.inet4_route_addresses = vec![v4("10.0.0.0/8")];
        wiring.route_addresses_v6 = vec![v6("fc00::/7")];
        wiring.inet6_route_addresses = vec![v6("fd00::/8")];
        let plan = RoutePlan::build(&wiring, true, false);
        // Canonical order: by address. AUD-T1-02: the v6 side
        // COLLAPSES — `fd00::/8` lies inside `fc00::/7` (fc00::/7
        // covers fc00:: through fdff:...), the nested cover drops
        // and the normal form carries only the broader prefix.
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8"), v4("172.16.0.0/12")]);
        assert_eq!(plan.v6, vec![v6("fc00::/7")]);
    }

    // ----- AUD-T1-02: нормализация плана (host bits + схлопывание) -----

    #[test]
    fn plan_resets_host_bits_and_collapses_the_cover() {
        // Аудиторская трассировка: `10.1.2.3/8` + `10.1.0.0/16` —
        // две записи СЫРОГО плана; нормальная форма (маска host bits:
        // `10.0.0.0/8` ⊃ `10.1.0.0/16` → схлопывание) — одна
        // `10.0.0.0/8` (эталон: `ipaddress.collapse_addresses`).
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![v4("10.1.2.3/8"), v4("10.1.0.0/16")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
        // Смежные братья сливаются в родителя: два /9 → один /8.
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![v4("10.0.0.0/9"), v4("10.128.0.0/9")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
        // Цепочка слияний до фиксированной точки: четыре брата /9 →
        // два родителя /8 → один /7 (слияние на уровне родителя
        // обнаруживается только следующим проходом).
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![
            v4("10.0.0.0/9"),
            v4("10.128.0.0/9"),
            v4("11.0.0.0/9"),
            v4("11.128.0.0/9"),
        ];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/7")]);
        // Вложенность + слияние вместе: /16 внутри брата /9 выпал,
        // два брата /9 слились в /8.
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![v4("10.0.0.0/9"), v4("10.128.0.0/9"), v4("10.1.2.3/16")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
        // v6-сторона: вложенность + host bits.
        let mut wiring = base_wiring();
        wiring.route_addresses_v6 = vec![v6("2001:db8::1/32"), v6("2001:db8:1::/48")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v6, vec![v6("2001:db8::/32")]);
    }

    #[test]
    fn subtraction_treats_host_bit_written_inputs_as_masked() {
        // AUD-T1-02: исключение с host bits ведёт себя ТОЧНО как
        // замаскированное (инвариант маскирования на входе).
        assert_eq!(
            subtract_v4(v4("10.0.0.0/8"), &[v4("10.1.2.3/16")]),
            subtract_v4(v4("10.0.0.0/8"), &[v4("10.1.0.0/16")])
        );
        // Фрагменты — канонические сети (адрес замаскирован).
        for fragment in subtract_v4(v4("10.1.2.3/8"), &[]) {
            assert_eq!(mask_v4(fragment.addr, fragment.bits), fragment.addr);
        }
        assert_eq!(subtract_v4(v4("10.1.2.3/8"), &[]), vec![v4("10.0.0.0/8")]);
    }

    #[test]
    fn plan_excludes_apply_to_default_and_explicit_covers() {
        // Default cover minus exclusion.
        let mut wiring = base_wiring();
        wiring.route_exclude_addresses_v4 = vec![v4("192.168.0.0/16")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(
            plan.v4,
            subtract_v4(v4("0.0.0.0/0"), &[v4("192.168.0.0/16")])
        );
        // Explicit cover minus dedicated exclusion: 10.0.0.0/8 minus
        // 10.1.0.0/16 — the ladder around the consumed /16
        // (hand-traced; coverage 2^24 - 2^16).
        let mut wiring = base_wiring();
        wiring.inet4_route_addresses = vec![v4("10.0.0.0/8")];
        wiring.inet4_route_exclude_addresses = vec![v4("10.1.0.0/16")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(
            plan.v4,
            vec![
                v4("10.0.0.0/16"),
                v4("10.2.0.0/15"),
                v4("10.4.0.0/14"),
                v4("10.8.0.0/13"),
                v4("10.16.0.0/12"),
                v4("10.32.0.0/11"),
                v4("10.64.0.0/10"),
                v4("10.128.0.0/9"),
            ]
        );
    }

    #[test]
    fn plan_excludes_outside_cover_leave_it_intact() {
        let mut wiring = base_wiring();
        wiring.inet4_route_addresses = vec![v4("10.0.0.0/8")];
        wiring.route_exclude_addresses_v4 = vec![v4("192.168.0.0/16")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
    }

    #[test]
    fn plan_ipv6_gate_empty_drops_v6_side() {
        let mut wiring = base_wiring();
        wiring.inet6_addresses = Vec::new();
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("0.0.0.0/0")]);
        assert!(plan.v6.is_empty());
        assert_eq!(plan.gateway_v6, None);
        assert!(plan.gateway_v4.is_some());
    }

    #[test]
    fn plan_strict_wfp_flag_combinations() {
        let wiring = base_wiring();
        assert!(!RoutePlan::build(&wiring, false, false).strict_wfp);
        assert!(!RoutePlan::build(&wiring, false, true).strict_wfp);
        assert!(!RoutePlan::build(&wiring, true, false).strict_wfp);
        assert!(RoutePlan::build(&wiring, true, true).strict_wfp);
    }

    #[test]
    fn plan_deduplicates_overlapping_explicit_tables() {
        let mut wiring = base_wiring();
        wiring.route_addresses_v4 = vec![v4("10.0.0.0/8"), v4("10.0.0.0/8")];
        wiring.inet4_route_addresses = vec![v4("10.0.0.0/8")];
        let plan = RoutePlan::build(&wiring, true, false);
        assert_eq!(plan.v4, vec![v4("10.0.0.0/8")]);
    }

    // ----- System-стек гейты (срез 12-48D) -----

    #[test]
    fn has_next_address_v6_mirrors_the_reference_gate() {
        // /126 держит следующий адрес (::1 → ::2 в сети).
        assert!(has_next_address_v6(v6("fdfe:dcba:9876::1/126")));
        // /128 — отказ (паритет «need one more IPv6 address»).
        assert!(!has_next_address_v6(v6("fdfe:dcba:9876::1/128")));
        // u128::MAX — переполнение честно отказывает (в Go `Next()`
        // даёт невалидный Addr → тот же отказ).
        assert!(!has_next_address_v6(v6(
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
        )));
        // Unmasked-запись: сеть определяет префикс, адрес как написан.
        assert!(has_next_address_v6(v6("fdfe:dcba:9876::/126")));
    }

    #[test]
    fn broadcast_addr_v4_mirrors_the_xor_quirk() {
        // Эталонные векторы (эмпирический проб Go 1.27):
        // masked ^ CIDRMask — НЕ OR с инверсией.
        assert_eq!(
            broadcast_addr_v4(v4("192.168.1.5/24")),
            Ipv4Addr::new(63, 87, 254, 0)
        );
        assert_eq!(
            broadcast_addr_v4(v4("172.19.0.1/30")),
            Ipv4Addr::new(83, 236, 255, 252)
        );
        // Дефолтная пара-префикс плоскости: 198.18.0.1/30 →
        // 198.18.0.0 ^ 255.255.255.252 = 57.237.255.252.
        assert_eq!(
            broadcast_addr_v4(v4("198.18.0.1/30")),
            Ipv4Addr::new(57, 237, 255, 252)
        );
        // bits == 0: деградация честно (масшь = 0 → masked сам себе
        // broadcast); эталонная форма здесь паникует (пустая CIDRMask).
        assert_eq!(broadcast_addr_v4(v4("10.1.2.3/0")), Ipv4Addr::UNSPECIFIED);
    }
}
