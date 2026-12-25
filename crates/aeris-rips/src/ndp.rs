//! NDP message grammar: Neighbor Solicitation, Neighbor Advertisement,
//! Router Solicitation, Router Advertisement (RFC 4861, RFC 4191).
//!
//! Reference basis (clean-room semantics, pinned revisions - semantics
//! and RFC behaviour only, no code copied from Apache-2.0 sources):
//! the gtcpip NDP grammar of sing-tun `28b73db` (`ndp_neighbor_solicit.go`,
//! `ndp_neighbor_advert.go`, `ndp_router_solicit.go`,
//! `ndp_router_advert.go`): body offsets, minimum sizes, the NA flag
//! masks, the RA bit-fields, and the RFC 4191 route-preference encoding.
//!
//! # Coordinate system (documented divergence)
//!
//! The reference models NDP structs as the ICMPv6 message BODY (after
//! the 4-byte type/code/checksum header) with body-relative offsets.
//! Aeris views cover the WHOLE ICMPv6 message (wire coordinates) and
//! [`NsMessage::parse`] & friends additionally validate the type byte
//! (fail-closed: a misplaced NA buffer cannot parse as an NS). The
//! body-relative minimums of the reference map to whole-message
//! minimums: NS/NA 4 + 20 = 24, RS 4 + 4 = 8, RA 4 + 12 = 16.
//!
//! # Conventions
//!
//! - Lifetime/timer values are returned as RAW wire units with the
//!   unit in the method name (`*_seconds` / `*_millis`) instead of the
//!   reference's `time.Duration` (the stack crate stays free of time
//!   plumbing; C.7 converts where needed). Documented divergence.
//! - Parsers are immutable views; field mutation goes through
//!   module-level `set_*` functions with fail-closed revalidation
//!   (same shape as [`crate::icmp6`]).
//! - NDP hop limit handling ([`crate::icmp6::NDP_HOP_LIMIT`]) is the
//!   caller's (C.7) responsibility: it is an IPv6-header concern, not
//!   a message-body concern.

use crate::error::RipsError;
use crate::icmp6;
use crate::ndp_options::NdpOptions;

// ==================== whole-message minimum sizes ====================

/// Minimum size of a whole Neighbor Solicitation message: 4-byte
/// ICMPv6 header + reserved quad + 16-byte target address
/// (RFC 4861 section 4.3).
pub const NS_MIN_SIZE: usize = icmp6::HEADER_SIZE + 20;
/// Minimum size of a whole Neighbor Advertisement message: 4-byte
/// header + flags/reserved word + 16-byte target address (RFC 4861
/// section 4.4).
pub const NA_MIN_SIZE: usize = icmp6::HEADER_SIZE + 20;
/// Minimum size of a whole Router Solicitation message: 4-byte header
/// + reserved quad (RFC 4861 section 4.1).
pub const RS_MIN_SIZE: usize = icmp6::HEADER_SIZE + 4;
/// Minimum size of a whole Router Advertisement message: 4-byte header
/// + fixed 12-byte field block (RFC 4861 section 4.3/4.2).
pub const RA_MIN_SIZE: usize = icmp6::HEADER_SIZE + 12;

// Whole-message field offsets (private; accessors are the API).
const NS_TARGET: usize = 8; // reserved quad (4..8) + target (8..24)
const NS_OPTIONS: usize = 24;
const NA_FLAGS: usize = 4;
const NA_TARGET: usize = 8;
const NA_OPTIONS: usize = 24;
const RS_OPTIONS: usize = 8;
const RA_CUR_HOP_LIMIT: usize = 4;
const RA_FLAGS: usize = 5;
const RA_ROUTER_LIFETIME: usize = 6;
const RA_REACHABLE_TIME: usize = 8;
const RA_RETRANS_TIMER: usize = 12;
const RA_OPTIONS: usize = 16;

// NA flags byte masks (RFC 4861 section 4.4).
const NA_ROUTER_MASK: u8 = 1 << 7;
const NA_SOLICITED_MASK: u8 = 1 << 6;
const NA_OVERRIDE_MASK: u8 = 1 << 5;

// RA flags byte masks (RFC 4861 section 4.3 + RFC 4191 section 2.2).
const RA_MANAGED_MASK: u8 = 1 << 7;
const RA_OTHER_MASK: u8 = 1 << 6;
const RA_PRF_SHIFT: u32 = 3;
const RA_PRF_MASK: u8 = 0b11 << RA_PRF_SHIFT as usize;

/// Default router preference / route preference encoding
/// (RFC 4191 section 2.1): a two-bit signed integer.
///
/// Receive rules DIFFER between the two places the encoding appears
/// (documented, RFC 4191):
/// - RA header preference: a received Reserved (10) value MUST be
///   treated as Medium (00) - section 2.2.
/// - Route Information option: a received Reserved (10) value means
///   the option MUST be ignored - section 2.3. The variant is exposed
///   here unchanged; applying the ignore rule is the consumer's
///   (C.7) job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RoutePreference {
    /// Medium - the default (00).
    Medium = 0b00,
    /// High (01).
    High = 0b01,
    /// Reserved (10) - MUST NOT be sent.
    Reserved = 0b10,
    /// Low (11).
    Low = 0b11,
}

impl RoutePreference {
    /// Decodes the raw two-bit value (all four encodings are defined;
    /// no failure mode).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b01 => Self::High,
            0b10 => Self::Reserved,
            0b11 => Self::Low,
            _ => Self::Medium,
        }
    }

    /// The wire encoding of this preference.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

// ==================== shared parse guard ====================

fn parse_guard(bytes: &[u8], want_type: u8, min_size: usize) -> Result<(), RipsError> {
    if bytes.len() < min_size {
        return Err(RipsError::NdpTooShort {
            needed: min_size,
            available: bytes.len(),
        });
    }
    if bytes[0] != want_type {
        return Err(RipsError::NdpBadType {
            got: bytes[0],
            want: want_type,
        });
    }
    Ok(())
}

// ==================== Neighbor Solicitation ====================

/// Parsed Neighbor Solicitation message (RFC 4861 section 4.3), whole
/// ICMPv6 message coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsMessage<'a> {
    raw: &'a [u8],
}

impl<'a> NsMessage<'a> {
    /// Parses and validates a Neighbor Solicitation (type 135,
    /// [`NS_MIN_SIZE`] minimum, fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        parse_guard(bytes, icmp6::TYPE_NEIGHBOR_SOLICIT, NS_MIN_SIZE)?;
        Ok(Self { raw: bytes })
    }

    /// Reserved field (must be zero on transmission; ignored on
    /// receipt).
    #[must_use]
    pub fn reserved(&self) -> &'a [u8] {
        &self.raw[4..8]
    }

    /// Target Address field (the address whose link-layer address is
    /// being sought).
    #[must_use]
    pub fn target_address(&self) -> &'a [u8; 16] {
        self.raw[NS_TARGET..NS_TARGET + 16]
            .try_into()
            .expect("slice length is exactly 16")
    }

    /// Option area (SLLAO and friends, RFC 4861 section 4.6.1).
    #[must_use]
    pub fn options(&self) -> NdpOptions<'a> {
        NdpOptions::new(&self.raw[NS_OPTIONS..])
    }
}

/// Replaces the target address of a Neighbor Solicitation buffer
/// (fail-closed: type + minimum size revalidated).
pub fn set_ns_target_address(buf: &mut [u8], addr: &[u8; 16]) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_NEIGHBOR_SOLICIT, NS_MIN_SIZE)?;
    buf[NS_TARGET..NS_TARGET + 16].copy_from_slice(addr);
    Ok(())
}

// ==================== Neighbor Advertisement ====================

/// Parsed Neighbor Advertisement message (RFC 4861 section 4.4),
/// whole ICMPv6 message coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NaMessage<'a> {
    raw: &'a [u8],
}

impl<'a> NaMessage<'a> {
    /// Parses and validates a Neighbor Advertisement (type 136,
    /// [`NA_MIN_SIZE`] minimum, fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        parse_guard(bytes, icmp6::TYPE_NEIGHBOR_ADVERT, NA_MIN_SIZE)?;
        Ok(Self { raw: bytes })
    }

    /// Router flag (R): sender is a router.
    #[must_use]
    pub fn router_flag(&self) -> bool {
        self.raw[NA_FLAGS] & NA_ROUTER_MASK != 0
    }

    /// Solicited flag (S): response to a Neighbor Solicitation for
    /// the target address (as opposed to an unsolicited advert).
    #[must_use]
    pub fn solicited_flag(&self) -> bool {
        self.raw[NA_FLAGS] & NA_SOLICITED_MASK != 0
    }

    /// Override flag (O): this advertisement should override any
    /// cached information.
    #[must_use]
    pub fn override_flag(&self) -> bool {
        self.raw[NA_FLAGS] & NA_OVERRIDE_MASK != 0
    }

    /// Target Address field.
    #[must_use]
    pub fn target_address(&self) -> &'a [u8; 16] {
        self.raw[NA_TARGET..NA_TARGET + 16]
            .try_into()
            .expect("slice length is exactly 16")
    }

    /// Option area (SLLAO/TLLAO, RFC 4861 section 4.6.1).
    #[must_use]
    pub fn options(&self) -> NdpOptions<'a> {
        NdpOptions::new(&self.raw[NA_OPTIONS..])
    }
}

/// Replaces the target address of a Neighbor Advertisement buffer
/// (fail-closed revalidation).
pub fn set_na_target_address(buf: &mut [u8], addr: &[u8; 16]) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_NEIGHBOR_ADVERT, NA_MIN_SIZE)?;
    buf[NA_TARGET..NA_TARGET + 16].copy_from_slice(addr);
    Ok(())
}

fn set_na_flag(buf: &mut [u8], mask: u8, on: bool) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_NEIGHBOR_ADVERT, NA_MIN_SIZE)?;
    if on {
        buf[NA_FLAGS] |= mask;
    } else {
        buf[NA_FLAGS] &= !mask;
    }
    Ok(())
}

/// Sets/clears the Router flag of a Neighbor Advertisement buffer.
pub fn set_na_router_flag(buf: &mut [u8], on: bool) -> Result<(), RipsError> {
    set_na_flag(buf, NA_ROUTER_MASK, on)
}

/// Sets/clears the Solicited flag of a Neighbor Advertisement buffer.
pub fn set_na_solicited_flag(buf: &mut [u8], on: bool) -> Result<(), RipsError> {
    set_na_flag(buf, NA_SOLICITED_MASK, on)
}

/// Sets/clears the Override flag of a Neighbor Advertisement buffer.
pub fn set_na_override_flag(buf: &mut [u8], on: bool) -> Result<(), RipsError> {
    set_na_flag(buf, NA_OVERRIDE_MASK, on)
}

// ==================== Router Solicitation ====================

/// Parsed Router Solicitation message (RFC 4861 section 4.1), whole
/// ICMPv6 message coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsMessage<'a> {
    raw: &'a [u8],
}

impl<'a> RsMessage<'a> {
    /// Parses and validates a Router Solicitation (type 133,
    /// [`RS_MIN_SIZE`] minimum, fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        parse_guard(bytes, icmp6::TYPE_ROUTER_SOLICIT, RS_MIN_SIZE)?;
        Ok(Self { raw: bytes })
    }

    /// Reserved field (must be zero on transmission; ignored on
    /// receipt).
    #[must_use]
    pub fn reserved(&self) -> &'a [u8] {
        &self.raw[4..8]
    }

    /// Option area (RS carries only source-address-style options;
    /// RFC 4861 section 4.1).
    #[must_use]
    pub fn options(&self) -> NdpOptions<'a> {
        NdpOptions::new(&self.raw[RS_OPTIONS..])
    }
}

// ==================== Router Advertisement ====================

/// Parsed Router Advertisement message (RFC 4861 section 4.3 with
/// RFC 4191 section 2.2 extensions), whole ICMPv6 message
/// coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaMessage<'a> {
    raw: &'a [u8],
}

impl<'a> RaMessage<'a> {
    /// Parses and validates a Router Advertisement (type 134,
    /// [`RA_MIN_SIZE`] minimum, fail-closed).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RipsError> {
        parse_guard(bytes, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
        Ok(Self { raw: bytes })
    }

    /// Current Hop Limit field.
    #[must_use]
    pub fn cur_hop_limit(&self) -> u8 {
        self.raw[RA_CUR_HOP_LIMIT]
    }

    /// Managed address configuration flag (M): addresses via
    /// stateful (DHCPv6) configuration.
    #[must_use]
    pub fn managed_addr_config_flag(&self) -> bool {
        self.raw[RA_FLAGS] & RA_MANAGED_MASK != 0
    }

    /// Other configuration flag (O): other configuration via
    /// stateful protocol.
    #[must_use]
    pub fn other_config_flag(&self) -> bool {
        self.raw[RA_FLAGS] & RA_OTHER_MASK != 0
    }

    /// Default Router Preference field (RFC 4191 section 2.2).
    ///
    /// A received Reserved (10) value is exposed as-is here; the RFC
    /// receive rule (treat as Medium) belongs to the consumer (C.7).
    #[must_use]
    pub fn default_router_preference(&self) -> RoutePreference {
        RoutePreference::from_bits(self.raw[RA_FLAGS] >> RA_PRF_SHIFT)
    }

    /// Router Lifetime field, SECONDS (0 = not a default router).
    #[must_use]
    pub fn router_lifetime_seconds(&self) -> u16 {
        u16::from_be_bytes([
            self.raw[RA_ROUTER_LIFETIME],
            self.raw[RA_ROUTER_LIFETIME + 1],
        ])
    }

    /// Reachable Time field, MILLISECONDS (0 = unspecified).
    #[must_use]
    pub fn reachable_time_millis(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[RA_REACHABLE_TIME],
            self.raw[RA_REACHABLE_TIME + 1],
            self.raw[RA_REACHABLE_TIME + 2],
            self.raw[RA_REACHABLE_TIME + 3],
        ])
    }

    /// Retrans Timer field, MILLISECONDS (0 = unspecified).
    #[must_use]
    pub fn retrans_timer_millis(&self) -> u32 {
        u32::from_be_bytes([
            self.raw[RA_RETRANS_TIMER],
            self.raw[RA_RETRANS_TIMER + 1],
            self.raw[RA_RETRANS_TIMER + 2],
            self.raw[RA_RETRANS_TIMER + 3],
        ])
    }

    /// Option area (PI/RI/RDNSS/DNSSL, RFC 4861 section 4.6).
    #[must_use]
    pub fn options(&self) -> NdpOptions<'a> {
        NdpOptions::new(&self.raw[RA_OPTIONS..])
    }
}

/// Sets the Current Hop Limit field (fail-closed revalidation).
pub fn set_ra_cur_hop_limit(buf: &mut [u8], hop_limit: u8) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    buf[RA_CUR_HOP_LIMIT] = hop_limit;
    Ok(())
}

/// Sets/clears the Managed address configuration flag (fail-closed
/// revalidation).
pub fn set_ra_managed_flag(buf: &mut [u8], on: bool) -> Result<(), RipsError> {
    set_ra_flag(buf, RA_MANAGED_MASK, on)
}

/// Sets/clears the Other configuration flag (fail-closed
/// revalidation).
pub fn set_ra_other_flag(buf: &mut [u8], on: bool) -> Result<(), RipsError> {
    set_ra_flag(buf, RA_OTHER_MASK, on)
}

/// Writes the Default Router Preference field (fail-closed
/// revalidation; the caller decides the receive-side Reserved rule -
/// [`RoutePreference::Reserved`] MUST NOT be sent per RFC 4191).
pub fn set_ra_router_preference(buf: &mut [u8], pref: RoutePreference) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    buf[RA_FLAGS] =
        (buf[RA_FLAGS] & !RA_PRF_MASK) | ((pref.to_bits() << RA_PRF_SHIFT as usize) & RA_PRF_MASK);
    Ok(())
}

fn set_ra_flag(buf: &mut [u8], mask: u8, on: bool) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    if on {
        buf[RA_FLAGS] |= mask;
    } else {
        buf[RA_FLAGS] &= !mask;
    }
    Ok(())
}

/// Sets the Router Lifetime field, seconds (fail-closed
/// revalidation).
pub fn set_ra_router_lifetime(buf: &mut [u8], seconds: u16) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    buf[RA_ROUTER_LIFETIME..RA_ROUTER_LIFETIME + 2].copy_from_slice(&seconds.to_be_bytes());
    Ok(())
}

/// Sets the Reachable Time field, milliseconds (fail-closed
/// revalidation).
pub fn set_ra_reachable_time(buf: &mut [u8], millis: u32) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    buf[RA_REACHABLE_TIME..RA_REACHABLE_TIME + 4].copy_from_slice(&millis.to_be_bytes());
    Ok(())
}

/// Sets the Retrans Timer field, milliseconds (fail-closed
/// revalidation).
pub fn set_ra_retrans_timer(buf: &mut [u8], millis: u32) -> Result<(), RipsError> {
    parse_guard(buf, icmp6::TYPE_ROUTER_ADVERT, RA_MIN_SIZE)?;
    buf[RA_RETRANS_TIMER..RA_RETRANS_TIMER + 4].copy_from_slice(&millis.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a whole NDP message: type byte + payload starting at
    /// the body (after the 4-byte type/code/checksum header).
    fn msg(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 4 + body.len()];
        buf[0] = typ;
        buf[4..].copy_from_slice(body);
        buf
    }

    #[test]
    fn minimum_sizes_match_rfc_layouts() {
        // NS/NA: header + reserved/flags word + target (16).
        assert_eq!(NS_MIN_SIZE, 24);
        assert_eq!(NA_MIN_SIZE, 24);
        // RS: header + reserved quad.
        assert_eq!(RS_MIN_SIZE, 8);
        // RA: header + 12-byte fixed block.
        assert_eq!(RA_MIN_SIZE, 16);
    }

    #[test]
    fn route_preference_encoding() {
        // RFC 4191 section 2.1: 01 High, 00 Medium, 11 Low, 10 Reserved.
        assert_eq!(RoutePreference::from_bits(0b00), RoutePreference::Medium);
        assert_eq!(RoutePreference::from_bits(0b01), RoutePreference::High);
        assert_eq!(RoutePreference::from_bits(0b10), RoutePreference::Reserved);
        assert_eq!(RoutePreference::from_bits(0b11), RoutePreference::Low);
        // Only the low two bits matter.
        assert_eq!(RoutePreference::from_bits(0b101), RoutePreference::High);
        assert_eq!(RoutePreference::from_bits(0b110), RoutePreference::Reserved);
        assert_eq!(RoutePreference::from_bits(0b111), RoutePreference::Low);
        // Wire encoding round-trips.
        for pref in [
            RoutePreference::Medium,
            RoutePreference::High,
            RoutePreference::Reserved,
            RoutePreference::Low,
        ] {
            assert_eq!(RoutePreference::from_bits(pref.to_bits()), pref);
        }
    }

    #[test]
    fn ns_parse_and_accessors() {
        let mut target = [0u8; 16];
        target[15] = 1;
        let body: Vec<u8> = std::iter::once(0u8) // reserved quad placeholder
            .chain(std::iter::repeat_n(0, 3))
            .chain(target.iter().copied())
            .chain([0x01, 0x01, 0xde, 0xad]) // one option-ish tail
            .collect();
        // Body = reserved(4) + target(16) + options(4) = 24 -> total 28.
        let m = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &body);
        assert_eq!(m.len(), 28);
        let ns = NsMessage::parse(&m).unwrap();
        assert_eq!(ns.reserved(), &[0, 0, 0, 0]);
        assert_eq!(ns.target_address(), &target);
        assert_eq!(ns.options().raw(), &[0x01, 0x01, 0xde, 0xad]);
    }

    #[test]
    fn ns_parse_fail_closed() {
        // Too short (even by one byte).
        let short = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 19]);
        assert!(matches!(
            NsMessage::parse(&short),
            Err(RipsError::NdpTooShort {
                needed: 24,
                available: 23
            })
        ));
        // Empty buffer.
        assert!(matches!(
            NsMessage::parse(&[]),
            Err(RipsError::NdpTooShort { .. })
        ));
        // Wrong type (an NA buffer misrouted here).
        let wrong = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &[0u8; 20]);
        assert!(matches!(
            NsMessage::parse(&wrong),
            Err(RipsError::NdpBadType {
                got: 136,
                want: 135
            })
        ));
        // Exact minimum parses (no options).
        let exact = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 20]);
        let ns = NsMessage::parse(&exact).unwrap();
        assert_eq!(ns.options().raw(), &[] as &[u8]);
    }

    #[test]
    fn ns_set_target_address() {
        let mut m = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 20]);
        let mut addr = [0u8; 16];
        addr[0] = 0xfe;
        addr[15] = 0x2a;
        set_ns_target_address(&mut m, &addr).unwrap();
        let ns = NsMessage::parse(&m).unwrap();
        assert_eq!(ns.target_address(), &addr);
        // Fail-closed: wrong type / short buffer.
        let mut wrong = msg(icmp6::TYPE_ROUTER_SOLICIT, &[0u8; 20]);
        assert!(matches!(
            set_ns_target_address(&mut wrong, &addr),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ns_target_address(&mut m[..23], &addr),
            Err(RipsError::NdpTooShort { .. })
        ));
    }

    #[test]
    fn na_flags_and_accessors() {
        // Flags byte: R=1<<7, S=1<<6, O=1<<5.
        let target = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let mut body = vec![0u8; 20];
        body[0] = NA_ROUTER_MASK | NA_SOLICITED_MASK | NA_OVERRIDE_MASK;
        body[4..20].copy_from_slice(&target);
        body.push(0x02); // options tail (1 byte)
        let m = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &body);
        let na = NaMessage::parse(&m).unwrap();
        assert!(na.router_flag());
        assert!(na.solicited_flag());
        assert!(na.override_flag());
        assert_eq!(na.target_address(), &target);
        assert_eq!(na.options().raw(), &[0x02]);
        // All flags clear.
        let mut body0 = vec![0u8; 20];
        body0[4..20].copy_from_slice(&target);
        let m0 = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &body0);
        let na0 = NaMessage::parse(&m0).unwrap();
        assert!(!na0.router_flag());
        assert!(!na0.solicited_flag());
        assert!(!na0.override_flag());
    }

    #[test]
    fn na_flag_masks_independent() {
        // Each flag isolated: setting one must not disturb others.
        let target = [7u8; 16];
        let mut body = vec![0u8; 20];
        body[4..20].copy_from_slice(&target);
        let mut m = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &body);
        set_na_router_flag(&mut m, true).unwrap();
        let na = NaMessage::parse(&m).unwrap();
        assert!(na.router_flag() && !na.solicited_flag() && !na.override_flag());
        set_na_solicited_flag(&mut m, true).unwrap();
        let na = NaMessage::parse(&m).unwrap();
        assert!(na.router_flag() && na.solicited_flag() && !na.override_flag());
        set_na_override_flag(&mut m, true).unwrap();
        let na = NaMessage::parse(&m).unwrap();
        assert!(na.router_flag() && na.solicited_flag() && na.override_flag());
        // Clearing leaves the other two intact.
        set_na_router_flag(&mut m, false).unwrap();
        let na = NaMessage::parse(&m).unwrap();
        assert!(!na.router_flag() && na.solicited_flag() && na.override_flag());
        // Exact flag byte values (hand-computed): only the R bit.
        set_na_solicited_flag(&mut m, false).unwrap();
        set_na_override_flag(&mut m, false).unwrap();
        set_na_router_flag(&mut m, true).unwrap();
        assert_eq!(m[NA_FLAGS], 0x80);
    }

    #[test]
    fn na_parse_fail_closed() {
        let short = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &[0u8; 19]);
        assert!(matches!(
            NaMessage::parse(&short),
            Err(RipsError::NdpTooShort {
                needed: 24,
                available: 23
            })
        ));
        let wrong = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 20]);
        assert!(matches!(
            NaMessage::parse(&wrong),
            Err(RipsError::NdpBadType {
                got: 135,
                want: 136
            })
        ));
    }

    #[test]
    fn na_setters_fail_closed() {
        let target = [3u8; 16];
        let mut good = msg(icmp6::TYPE_NEIGHBOR_ADVERT, &[0u8; 20]);
        set_na_target_address(&mut good, &target).unwrap();
        assert_eq!(NaMessage::parse(&good).unwrap().target_address(), &target);
        // Wrong type for every setter family.
        let mut wrong = msg(icmp6::TYPE_ROUTER_ADVERT, &[0u8; 20]);
        assert!(matches!(
            set_na_target_address(&mut wrong, &target),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_na_router_flag(&mut wrong, true),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_na_solicited_flag(&mut wrong, true),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_na_override_flag(&mut wrong, true),
            Err(RipsError::NdpBadType { .. })
        ));
        // Short buffers.
        assert!(matches!(
            set_na_target_address(&mut good[..23], &target),
            Err(RipsError::NdpTooShort { .. })
        ));
        assert!(matches!(
            set_na_router_flag(&mut good[..23], true),
            Err(RipsError::NdpTooShort { .. })
        ));
    }

    #[test]
    fn rs_parse_and_accessors() {
        let m = msg(
            icmp6::TYPE_ROUTER_SOLICIT,
            &[0, 0, 0, 0, 0x01, 0x01, 0xbe, 0xef],
        );
        let rs = RsMessage::parse(&m).unwrap();
        assert_eq!(rs.reserved(), &[0, 0, 0, 0]);
        assert_eq!(rs.options().raw(), &[0x01, 0x01, 0xbe, 0xef]);
        // Exact minimum (no options).
        let exact = msg(icmp6::TYPE_ROUTER_SOLICIT, &[0u8; 4]);
        let rs2 = RsMessage::parse(&exact).unwrap();
        assert_eq!(rs2.options().raw(), &[] as &[u8]);
        // Fail-closed.
        assert!(matches!(
            RsMessage::parse(&msg(icmp6::TYPE_ROUTER_SOLICIT, &[0u8; 3])),
            Err(RipsError::NdpTooShort {
                needed: 8,
                available: 7
            })
        ));
        assert!(matches!(
            RsMessage::parse(&msg(icmp6::TYPE_ROUTER_ADVERT, &[0u8; 12])),
            Err(RipsError::NdpBadType {
                got: 134,
                want: 133
            })
        ));
    }

    #[test]
    fn ra_parse_and_accessors() {
        // Fixed block: CurHopLimit, M|O|Prf, RouterLifetime,
        // ReachableTime, RetransTimer + options tail.
        let mut body = vec![0u8; 12];
        body[0] = 64; // Cur Hop Limit
        body[1] = RA_MANAGED_MASK | RA_OTHER_MASK | (0b01 << RA_PRF_SHIFT as usize); // M + O + High
        body[2..4].copy_from_slice(&1800u16.to_be_bytes()); // Router Lifetime
        body[4..8].copy_from_slice(&0u32.to_be_bytes()); // Reachable Time (unspecified)
        body[8..12].copy_from_slice(&3000u32.to_be_bytes()); // Retrans Timer
        let mut full = msg(icmp6::TYPE_ROUTER_ADVERT, &body);
        full.extend_from_slice(&[0x03, 0x04]); // options tail
        let ra = RaMessage::parse(&full).unwrap();
        assert_eq!(ra.cur_hop_limit(), 64);
        assert!(ra.managed_addr_config_flag());
        assert!(ra.other_config_flag());
        assert_eq!(ra.default_router_preference(), RoutePreference::High);
        assert_eq!(ra.router_lifetime_seconds(), 1800);
        assert_eq!(ra.reachable_time_millis(), 0);
        assert_eq!(ra.retrans_timer_millis(), 3000);
        assert_eq!(ra.options().raw(), &[0x03, 0x04]);
    }

    #[test]
    fn ra_preference_all_values_from_wire() {
        // Every two-bit preference decodes, including Reserved.
        for (bits, want) in [
            (0b00, RoutePreference::Medium),
            (0b01, RoutePreference::High),
            (0b10, RoutePreference::Reserved),
            (0b11, RoutePreference::Low),
        ] {
            let mut body = vec![0u8; 12];
            body[1] = bits << RA_PRF_SHIFT as usize;
            let m = msg(icmp6::TYPE_ROUTER_ADVERT, &body);
            let ra = RaMessage::parse(&m).unwrap();
            assert_eq!(ra.default_router_preference(), want);
        }
        // M/O bits do not leak into the preference.
        let mut body = vec![0u8; 12];
        body[1] = RA_MANAGED_MASK | RA_OTHER_MASK | 0b11 << RA_PRF_SHIFT as usize;
        let m = msg(icmp6::TYPE_ROUTER_ADVERT, &body);
        let ra = RaMessage::parse(&m).unwrap();
        assert_eq!(ra.default_router_preference(), RoutePreference::Low);
    }

    #[test]
    fn ra_parse_fail_closed() {
        assert!(matches!(
            RaMessage::parse(&msg(icmp6::TYPE_ROUTER_ADVERT, &[0u8; 11])),
            Err(RipsError::NdpTooShort {
                needed: 16,
                available: 15
            })
        ));
        assert!(matches!(
            RaMessage::parse(&msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 12])),
            Err(RipsError::NdpBadType {
                got: 135,
                want: 134
            })
        ));
    }

    #[test]
    fn ra_setters_round_trip() {
        let mut m = msg(icmp6::TYPE_ROUTER_ADVERT, &[0u8; 12]);
        set_ra_cur_hop_limit(&mut m, 255).unwrap();
        set_ra_managed_flag(&mut m, true).unwrap();
        set_ra_other_flag(&mut m, true).unwrap();
        set_ra_router_preference(&mut m, RoutePreference::Low).unwrap();
        set_ra_router_lifetime(&mut m, 0xffff).unwrap();
        set_ra_reachable_time(&mut m, 0xdead_beef).unwrap();
        set_ra_retrans_timer(&mut m, 42).unwrap();
        let ra = RaMessage::parse(&m).unwrap();
        assert_eq!(ra.cur_hop_limit(), 255);
        assert!(ra.managed_addr_config_flag());
        assert!(ra.other_config_flag());
        assert_eq!(ra.default_router_preference(), RoutePreference::Low);
        assert_eq!(ra.router_lifetime_seconds(), 0xffff);
        assert_eq!(ra.reachable_time_millis(), 0xdead_beef);
        assert_eq!(ra.retrans_timer_millis(), 42);
        // Preference write preserves M/O bits and only touches Prf.
        set_ra_router_preference(&mut m, RoutePreference::Medium).unwrap();
        let ra = RaMessage::parse(&m).unwrap();
        assert_eq!(ra.default_router_preference(), RoutePreference::Medium);
        assert!(ra.managed_addr_config_flag());
        assert!(ra.other_config_flag());
        // Flags clear independently.
        set_ra_managed_flag(&mut m, false).unwrap();
        let ra = RaMessage::parse(&m).unwrap();
        assert!(!ra.managed_addr_config_flag() && ra.other_config_flag());
    }

    #[test]
    fn ra_setters_fail_closed() {
        let mut good = msg(icmp6::TYPE_ROUTER_ADVERT, &[0u8; 12]);
        let mut wrong = msg(icmp6::TYPE_NEIGHBOR_SOLICIT, &[0u8; 12]);
        assert!(matches!(
            set_ra_cur_hop_limit(&mut wrong, 64),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_managed_flag(&mut wrong, true),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_other_flag(&mut wrong, true),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_router_preference(&mut wrong, RoutePreference::High),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_router_lifetime(&mut wrong, 1),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_reachable_time(&mut wrong, 1),
            Err(RipsError::NdpBadType { .. })
        ));
        assert!(matches!(
            set_ra_retrans_timer(&mut wrong, 1),
            Err(RipsError::NdpBadType { .. })
        ));
        // Short buffers.
        assert!(matches!(
            set_ra_cur_hop_limit(&mut good[..15], 64),
            Err(RipsError::NdpTooShort { .. })
        ));
        assert!(matches!(
            set_ra_retrans_timer(&mut good[..15], 1),
            Err(RipsError::NdpTooShort { .. })
        ));
    }
}
