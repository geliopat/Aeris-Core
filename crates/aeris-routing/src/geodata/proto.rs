//! Minimal protobuf wire decoding for the Mihomo geodata `.dat` lists.
//!
//! Reference schema (`component/geodata/router/config.proto`):
//!
//! ```text
//! GeoIPList   { repeated GeoIP  entry = 1; }
//! GeoIP       { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
//! CIDR        { bytes ip = 1; uint32 prefix = 2; }
//! GeoSiteList { repeated GeoSite entry = 1; }
//! GeoSite     { string country_code = 1; repeated Domain domain = 2; }
//! Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
//! Attribute   { string key = 1; oneof typed_value { bool bool_value = 2; int64 int_value = 3; } }
//! ```
//!
//! `GeoIP.country_code` / `GeoSite.country_code` carry the country code /
//! list name a rule references (`GEOIP,RU` / `GEOSITE,google`); the reference
//! matches them case-insensitively (`strings.EqualFold`). `Domain.type`
//! selects the match semantics (see [`GeoSiteDomainKind`]).
//!
//! `Domain.attribute` carries the attribute keys the reference `@attr`
//! filter compares against (`BooleanMatcher` checks key presence only — the
//! typed value is never consulted, so only the key is decoded).
//!
//! The wire decoding here is hand-rolled (D-40: no new upstream; the schema
//! is small and stable). Only the field numbers/wire types above are
//! recognised; unknown fields are skipped, malformed data fails closed.

use std::net::IpAddr;

/// Errors decoding a geodata binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeodataError {
    /// Input ended mid-field (truncated varint/length/payload).
    Truncated,
    /// A field carried a wire type unexpected for its position.
    WireType,
    /// A varint exceeded 10 bytes (more than 64 bits).
    VarintOverflow,
    /// A `CIDR.ip` field was neither 4 nor 16 bytes.
    BadCidrIp,
    /// A `CIDR.prefix` exceeded the address bit length.
    BadCidrPrefix,
    /// A string/bytes field was not valid UTF-8.
    Utf8,
    /// A `Domain.type` carried an unknown discriminant.
    UnknownDomainType(u64),
}

impl std::fmt::Display for GeodataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "geodata: truncated input"),
            Self::WireType => write!(f, "geodata: unexpected wire type"),
            Self::VarintOverflow => write!(f, "geodata: varint overflow"),
            Self::BadCidrIp => write!(f, "geodata: CIDR ip must be 4 or 16 bytes"),
            Self::BadCidrPrefix => write!(f, "geodata: CIDR prefix exceeds address length"),
            Self::Utf8 => write!(f, "geodata: invalid UTF-8 in string field"),
            Self::UnknownDomainType(v) => write!(f, "geodata: unknown domain type {v}"),
        }
    }
}

impl std::error::Error for GeodataError {}

/// One GeoIP CIDR record: a raw address plus a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoIpCidr {
    /// Network address (4-byte → `V4`, 16-byte → `V6`).
    pub addr: IpAddr,
    /// Leading-one count of the network mask.
    pub prefix: u32,
}

/// A decoded `GeoIP` entry (one country/list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpEntry {
    /// Country code or list name (matched case-insensitively).
    pub country_code: String,
    /// CIDR records belonging to the entry.
    pub cidrs: Vec<GeoIpCidr>,
    /// Reference `reverse_match` flag; parsed for fidelity, the matcher
    /// does not consult it (parity: the reference CIDR matcher ignores it).
    pub reverse_match: bool,
}

/// `Domain.type` discriminant selecting the match semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoSiteDomainKind {
    /// `Plain` (0): substring match (reference `strmatcher.Substr`).
    Plain,
    /// `Regex` (1): regular expression, case-sensitive.
    Regex,
    /// `Domain` (2): root domain — suffix match (`+.value`).
    Domain,
    /// `Full` (3): exact match.
    Full,
}

/// A decoded `Domain` record inside a `GeoSite` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoSiteDomain {
    /// Match semantics selector.
    pub kind: GeoSiteDomainKind,
    /// Pattern value.
    pub value: String,
    /// Attribute keys (reference `Domain.Attribute[].key`; the typed value
    /// is never consulted by the `@attr` filter, so it is not decoded).
    pub attrs: Vec<String>,
}

/// A decoded `GeoSite` entry (one list/category).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoSiteEntry {
    /// List name (matched case-insensitively against the rule payload).
    pub list_name: String,
    /// Domain records belonging to the list.
    pub domains: Vec<GeoSiteDomain>,
}

// ---------------------------------------------------------------------------
// Wire cursor
// ---------------------------------------------------------------------------

/// A forward cursor over protobuf wire bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    /// LEB128 varint, capped at 10 bytes (64 bits).
    fn varint(&mut self) -> Result<u64, GeodataError> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = *self.bytes.get(self.pos).ok_or(GeodataError::Truncated)?;
            self.pos += 1;
            let low = u64::from(byte & 0x7f);
            if shift >= 64 || (shift == 63 && low > 1) {
                return Err(GeodataError::VarintOverflow);
            }
            result |= low << shift;
            if byte < 0x80 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    /// `(field_number, wire_type)` from the next tag varint.
    fn tag(&mut self) -> Result<(u32, u8), GeodataError> {
        let value = self.varint()?;
        Ok(((value >> 3) as u32, (value & 0x7) as u8))
    }

    /// Length-delimited payload slice (advances past it).
    fn bytes_field(&mut self) -> Result<&'a [u8], GeodataError> {
        let len = self.varint()? as usize;
        let end = self.pos.checked_add(len).ok_or(GeodataError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(GeodataError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn fixed32(&mut self) -> Result<u32, GeodataError> {
        let end = self.pos.checked_add(4).ok_or(GeodataError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(GeodataError::Truncated)?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn fixed64(&mut self) -> Result<u64, GeodataError> {
        let end = self.pos.checked_add(8).ok_or(GeodataError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(GeodataError::Truncated)?;
        self.pos = end;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Skip a field of the given wire type (unknown fields).
    fn skip(&mut self, wire_type: u8) -> Result<(), GeodataError> {
        match wire_type {
            0 => {
                self.varint()?;
            }
            1 => {
                self.fixed64()?;
            }
            2 => {
                self.bytes_field()?;
            }
            5 => {
                self.fixed32()?;
            }
            // Groups (3/4) are deprecated and absent from these schemas.
            _ => return Err(GeodataError::WireType),
        }
        Ok(())
    }

    fn string_field(&mut self) -> Result<String, GeodataError> {
        let slice = self.bytes_field()?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| GeodataError::Utf8)
    }
}

// ---------------------------------------------------------------------------
// List decoders
// ---------------------------------------------------------------------------

/// Decode a `GeoIPList` (the `GeoIP.dat` payload).
pub fn decode_geoip_list(bytes: &[u8]) -> Result<Vec<GeoIpEntry>, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut entries = Vec::new();
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => {
                let entry_bytes = reader.bytes_field()?;
                entries.push(decode_geoip(entry_bytes)?);
            }
            (1, _) => return Err(GeodataError::WireType),
            _ => reader.skip(wire)?,
        }
    }
    Ok(entries)
}

fn decode_geoip(bytes: &[u8]) -> Result<GeoIpEntry, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut country_code = String::new();
    let mut cidrs = Vec::new();
    let mut reverse_match = false;
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => country_code = reader.string_field()?,
            (2, 2) => cidrs.push(decode_cidr(reader.bytes_field()?)?),
            (3, 0) => reverse_match = reader.varint()? != 0,
            _ => reader.skip(wire)?,
        }
    }
    Ok(GeoIpEntry {
        country_code,
        cidrs,
        reverse_match,
    })
}

fn decode_cidr(bytes: &[u8]) -> Result<GeoIpCidr, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut ip_bytes: Option<&[u8]> = None;
    let mut prefix: Option<u32> = None;
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => ip_bytes = Some(reader.bytes_field()?),
            (2, 0) => {
                // proto3 `uint32`: reject values that do not fit 32 bits
                // instead of silently truncating.
                let value = reader.varint()?;
                if value > u32::MAX.into() {
                    return Err(GeodataError::BadCidrPrefix);
                }
                prefix = Some(value as u32);
            }
            _ => reader.skip(wire)?,
        }
    }
    let raw = ip_bytes.ok_or(GeodataError::Truncated)?;
    let addr = match raw.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(raw);
            IpAddr::V4(std::net::Ipv4Addr::from(octets))
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(raw);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
        _ => return Err(GeodataError::BadCidrIp),
    };
    let prefix = prefix.ok_or(GeodataError::Truncated)?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(GeodataError::BadCidrPrefix);
    }
    Ok(GeoIpCidr { addr, prefix })
}

/// Decode a `GeoSiteList` (the `GeoSite.dat` payload).
pub fn decode_geosite_list(bytes: &[u8]) -> Result<Vec<GeoSiteEntry>, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut entries = Vec::new();
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => {
                let entry_bytes = reader.bytes_field()?;
                entries.push(decode_geosite(entry_bytes)?);
            }
            (1, _) => return Err(GeodataError::WireType),
            _ => reader.skip(wire)?,
        }
    }
    Ok(entries)
}

fn decode_geosite(bytes: &[u8]) -> Result<GeoSiteEntry, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut list_name = String::new();
    let mut domains = Vec::new();
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => list_name = reader.string_field()?,
            (2, 2) => domains.push(decode_domain(reader.bytes_field()?)?),
            _ => reader.skip(wire)?,
        }
    }
    Ok(GeoSiteEntry { list_name, domains })
}

fn decode_domain(bytes: &[u8]) -> Result<GeoSiteDomain, GeodataError> {
    let mut reader = Reader::new(bytes);
    // proto3 default for an absent enum field is 0 (Plain); tolerate absence
    // but require the field to be well-formed when present.
    let mut kind = GeoSiteDomainKind::Plain;
    let mut value = String::new();
    let mut attrs = Vec::new();
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 0) => {
                let discriminant = reader.varint()?;
                kind = match discriminant {
                    0 => GeoSiteDomainKind::Plain,
                    1 => GeoSiteDomainKind::Regex,
                    2 => GeoSiteDomainKind::Domain,
                    3 => GeoSiteDomainKind::Full,
                    other => return Err(GeodataError::UnknownDomainType(other)),
                };
            }
            (2, 2) => value = reader.string_field()?,
            (3, 2) => attrs.push(decode_attribute_key(reader.bytes_field()?)?),
            _ => reader.skip(wire)?,
        }
    }
    Ok(GeoSiteDomain { kind, value, attrs })
}

/// Decodes one `Domain.Attribute` record: the key (field 1) is the only
/// part the reference `@attr` filter consumes; the typed-value oneof is
/// skipped.
fn decode_attribute_key(bytes: &[u8]) -> Result<String, GeodataError> {
    let mut reader = Reader::new(bytes);
    let mut key = String::new();
    while !reader.at_end() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, 2) => key = reader.string_field()?,
            _ => reader.skip(wire)?,
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Emit a protobuf varint into `out`.
    fn put_varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    /// Emit a length-delimited field (tag = field<<3|2).
    fn put_bytes(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        put_varint(out, (u64::from(field) << 3) | 2);
        put_varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    /// Emit a varint field (tag = field<<3|0).
    fn put_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
        put_varint(out, u64::from(field) << 3);
        put_varint(out, value);
    }

    #[test]
    fn decodes_geoip_list() {
        // CIDR { ip = 4 bytes 1.2.3.0, prefix = 24 }
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3, 0]);
        put_varint_field(&mut cidr, 2, 24);
        // GeoIP { country_code = "RU", cidr = [cidr], reverse_match = false }
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"RU");
        put_bytes(&mut geoip, 2, &cidr);
        // GeoIPList { entry = [geoip] }
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        let decoded = decode_geoip_list(&list).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].country_code, "RU");
        assert!(!decoded[0].reverse_match);
        assert_eq!(decoded[0].cidrs.len(), 1);
        assert_eq!(
            decoded[0].cidrs[0].addr,
            "1.2.3.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(decoded[0].cidrs[0].prefix, 24);
    }

    #[test]
    fn decodes_geoip_ipv6_cidr() {
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[0x20, 0x01, 0x0d, 0xb8]); // 2001:0db8:: (first 4 of 16)
        // pad to 16 bytes
        let raw = {
            let mut v = vec![0x20, 0x01, 0x0d, 0xb8];
            v.extend_from_slice(&[0u8; 12]);
            v
        };
        cidr.clear();
        put_bytes(&mut cidr, 1, &raw);
        put_varint_field(&mut cidr, 2, 32);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"DE");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        let decoded = decode_geoip_list(&list).expect("decode");
        assert_eq!(
            decoded[0].cidrs[0].addr,
            "2001:db8::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(decoded[0].cidrs[0].prefix, 32);
    }

    #[test]
    fn decodes_geosite_list_with_types() {
        // Domain { type = 2 (Domain), value = "example.com" }
        let mut domain = Vec::new();
        put_varint_field(&mut domain, 1, 2);
        put_bytes(&mut domain, 2, b"example.com");
        // GeoSite { country_code = "google", domain = [domain] }
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"google");
        put_bytes(&mut site, 2, &domain);
        // GeoSiteList { entry = [site] }
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &site);

        let decoded = decode_geosite_list(&list).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].list_name, "google");
        assert_eq!(decoded[0].domains.len(), 1);
        assert_eq!(decoded[0].domains[0].kind, GeoSiteDomainKind::Domain);
        assert_eq!(decoded[0].domains[0].value, "example.com");
    }

    #[test]
    fn decodes_domain_attribute_keys() {
        // Attribute { key = "ads" } (field 3 of Domain); the typed-value
        // oneof (fields 2/3 of Attribute) must be skipped, not decoded.
        let mut attribute = Vec::new();
        put_bytes(&mut attribute, 1, b"ads");
        put_varint_field(&mut attribute, 2, 1); // bool_value = true (ignored)
        let mut domain = Vec::new();
        put_varint_field(&mut domain, 1, 2); // Domain
        put_bytes(&mut domain, 2, b"doubleclick.net");
        put_bytes(&mut domain, 3, &attribute);
        // A second attribute without a key: an empty key is kept (the
        // reference GetKey default is "").
        let mut empty_attribute = Vec::new();
        put_varint_field(&mut empty_attribute, 3, 42); // int_value (ignored)
        put_bytes(&mut domain, 3, &empty_attribute);
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"list");
        put_bytes(&mut site, 2, &domain);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &site);

        let decoded = decode_geosite_list(&list).expect("decode");
        assert_eq!(
            decoded[0].domains[0].attrs,
            vec!["ads".to_owned(), String::new()]
        );
    }

    #[test]
    fn skips_unknown_fields() {
        // GeoIP { country_code = "US", <unknown field 99 varint> }
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"US");
        put_varint_field(&mut geoip, 99, 12345);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        let decoded = decode_geoip_list(&list).expect("decode");
        assert_eq!(decoded[0].country_code, "US");
    }

    #[test]
    fn rejects_bad_cidr_ip_length() {
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3]); // 3 bytes — invalid
        put_varint_field(&mut cidr, 2, 24);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"XX");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        assert_eq!(decode_geoip_list(&list), Err(GeodataError::BadCidrIp));
    }

    #[test]
    fn rejects_prefix_over_address_length() {
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3, 4]);
        put_varint_field(&mut cidr, 2, 33); // > 32 for IPv4
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"XX");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        assert_eq!(decode_geoip_list(&list), Err(GeodataError::BadCidrPrefix));
    }

    #[test]
    fn rejects_truncated_input() {
        // Tag says field 1 length-delimited with length 10, but no payload.
        let mut list = vec![0x0a, 0x0a];
        list.extend_from_slice(&[0u8; 3]);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::Truncated));
    }

    #[test]
    fn rejects_unknown_domain_type() {
        let mut domain = Vec::new();
        put_varint_field(&mut domain, 1, 7); // unknown enum
        put_bytes(&mut domain, 2, b"x.com");
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"list");
        put_bytes(&mut site, 2, &domain);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &site);

        assert_eq!(
            decode_geosite_list(&list),
            Err(GeodataError::UnknownDomainType(7))
        );
    }

    #[test]
    fn geodata_error_display_parity() {
        // Every GeodataError arm renders a stable diagnostics message.
        assert_eq!(
            GeodataError::Truncated.to_string(),
            "geodata: truncated input"
        );
        assert_eq!(
            GeodataError::WireType.to_string(),
            "geodata: unexpected wire type"
        );
        assert_eq!(
            GeodataError::VarintOverflow.to_string(),
            "geodata: varint overflow"
        );
        assert_eq!(
            GeodataError::BadCidrIp.to_string(),
            "geodata: CIDR ip must be 4 or 16 bytes"
        );
        assert_eq!(
            GeodataError::BadCidrPrefix.to_string(),
            "geodata: CIDR prefix exceeds address length"
        );
        assert_eq!(
            GeodataError::Utf8.to_string(),
            "geodata: invalid UTF-8 in string field"
        );
        assert_eq!(
            GeodataError::UnknownDomainType(9).to_string(),
            "geodata: unknown domain type 9"
        );
    }

    #[test]
    fn varint_overflow_rejected() {
        // Ten continuation bytes with a top byte above 1: the 64-bit cap
        // must fire instead of wrapping the shift.
        let mut bytes = vec![0x80u8; 10];
        bytes.push(0x02);
        assert_eq!(decode_geoip_list(&bytes), Err(GeodataError::VarintOverflow));
    }

    #[test]
    fn unknown_fields_fixed_and_bytes_wire_types_are_skipped() {
        // List-level unknown fields on wire types 1 (fixed64), 2 (bytes)
        // and 5 (fixed32) are skipped; the entry still decodes.
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"US");
        let mut list = Vec::new();
        put_varint(&mut list, (97u64 << 3) | 1);
        list.extend_from_slice(&7u64.to_le_bytes());
        put_bytes(&mut list, 98, b"payload");
        put_varint(&mut list, (99u64 << 3) | 5);
        list.extend_from_slice(&11u32.to_le_bytes());
        put_bytes(&mut list, 1, &geoip);

        let decoded = decode_geoip_list(&list).expect("decode");
        assert_eq!(decoded[0].country_code, "US");
    }

    #[test]
    fn deprecated_group_wire_type_rejected() {
        // Wire types 3/4 (deprecated groups) fail closed.
        let mut list = Vec::new();
        put_varint(&mut list, (100u64 << 3) | 3);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::WireType));
    }

    #[test]
    fn fixed_width_unknown_field_truncation() {
        // A fixed64 field with fewer than 8 bytes left fails truncated.
        let mut list = Vec::new();
        put_varint(&mut list, (97u64 << 3) | 1);
        list.extend_from_slice(&[1, 2, 3]);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::Truncated));

        // A fixed32 field with fewer than 4 bytes left fails truncated.
        let mut list = Vec::new();
        put_varint(&mut list, (99u64 << 3) | 5);
        list.extend_from_slice(&[1, 2]);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::Truncated));
    }

    #[test]
    fn list_field_one_wrong_wire_type_rejected() {
        // Field 1 with a non-length-delimited wire type fails closed
        // (both list decoders share the shape).
        let mut list = Vec::new();
        put_varint(&mut list, 1u64 << 3); // wire type 0
        put_varint(&mut list, 7);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::WireType));

        let mut list = Vec::new();
        put_varint(&mut list, 1u64 << 3);
        put_varint(&mut list, 7);
        assert_eq!(decode_geosite_list(&list), Err(GeodataError::WireType));
    }

    #[test]
    fn reverse_match_flag_decoded() {
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[9, 9, 9, 0]);
        put_varint_field(&mut cidr, 2, 24);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"US");
        put_bytes(&mut geoip, 2, &cidr);
        put_varint_field(&mut geoip, 3, 1); // reverse_match = true
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);

        let decoded = decode_geoip_list(&list).expect("decode");
        assert!(decoded[0].reverse_match);
    }

    #[test]
    fn cidr_prefix_varint_overflow_and_unknown_fields() {
        // A prefix varint above 32 bits fails closed instead of silently
        // truncating.
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3, 4]);
        put_varint_field(&mut cidr, 2, u64::from(u32::MAX) + 1);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"XX");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);
        assert_eq!(decode_geoip_list(&list), Err(GeodataError::BadCidrPrefix));

        // An unknown field inside the CIDR record is skipped.
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[5, 6, 7, 8]);
        put_varint_field(&mut cidr, 2, 24);
        put_varint_field(&mut cidr, 9, 77);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"YY");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);
        let decoded = decode_geoip_list(&list).expect("decode");
        assert_eq!(decoded[0].cidrs[0].prefix, 24);
    }

    #[test]
    fn domain_kind_arms_decode() {
        // The remaining discriminant arms: Plain (0), Regex (1), Full (3).
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"kinds");
        for (discriminant, value) in [
            (0u64, "substr.example"),
            (1, r"^regex\.example$"),
            (3, "exact.example"),
        ] {
            let mut domain = Vec::new();
            put_varint_field(&mut domain, 1, discriminant);
            put_bytes(&mut domain, 2, value.as_bytes());
            put_bytes(&mut site, 2, &domain);
        }
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &site);

        let decoded = decode_geosite_list(&list).expect("decode");
        let kinds: Vec<GeoSiteDomainKind> = decoded[0].domains.iter().map(|d| d.kind).collect();
        assert_eq!(
            kinds,
            vec![
                GeoSiteDomainKind::Plain,
                GeoSiteDomainKind::Regex,
                GeoSiteDomainKind::Full,
            ]
        );
    }

    #[test]
    fn unknown_fields_skipped_at_every_geosite_level() {
        // List-level, geosite-level and domain-level unknown fields all
        // skip without disturbing the decoded record.
        let mut domain = Vec::new();
        put_varint_field(&mut domain, 1, 3);
        put_bytes(&mut domain, 2, b"exact.example");
        put_varint_field(&mut domain, 9, 1); // unknown inside domain
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"list");
        put_varint_field(&mut site, 8, 2); // unknown inside geosite
        put_bytes(&mut site, 2, &domain);
        let mut list = Vec::new();
        put_varint_field(&mut list, 77, 3); // unknown at list level
        put_bytes(&mut list, 1, &site);

        let decoded = decode_geosite_list(&list).expect("decode");
        assert_eq!(decoded[0].list_name, "list");
        assert_eq!(decoded[0].domains[0].kind, GeoSiteDomainKind::Full);
        assert_eq!(decoded[0].domains[0].value, "exact.example");
    }
}
