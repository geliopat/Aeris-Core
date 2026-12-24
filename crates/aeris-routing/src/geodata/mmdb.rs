//! MaxMind DB reader (stage 8, sub-item 3, slice B).
//!
//! Clean-room implementation of the MaxMind DB file format v2.0 (public
//! spec: maxmind.github.io/MaxMind-DB) with the semantics the reference
//! relies on (Mihomo v1.19.35 `af0c8cd6`: `component/mmdb` on top of
//! `oschwald/maxminddb-golang` v1.12.0). No code copied (D-26/D-40); the
//! reader is verified against the owner's corpus and a Go oracle over the
//! same library.
//!
//! Layout (spec): binary search tree at offset 0 (`node_count` nodes of
//! `record_size`-bit record pairs), a 16-byte separator, the data section,
//! then the metadata block terminated by the `\xab\xcd\xefMaxMind.com`
//! marker (the *last* occurrence wins; the metadata itself is a data
//! structure starting right after the marker, pointers relative to the
//! metadata section).
//!
//! Lookup semantics mirror the reference library:
//! - record `< node_count` → descend to that node;
//! - record `== node_count` → empty record (no data);
//! - record `> node_count` → data-section pointer
//!   (`offset = value - node_count - 16`);
//! - IPv4 (and IPv4-mapped IPv6) in an IPv6 database enters through the
//!   `::/96` subtree root (96 left branches from the root, reference
//!   `setIPv4Start`);
//! - IPv6 in an IPv4 database is a family error (reference: error, which
//!   Mihomo ignores → empty result; the extractors below do the same).
//!
//! Divergations from the reference (documented; fail-closed or graceful
//! where the reference would panic or misbehave):
//! - strings are validated as UTF-8 (the reference trusts the data);
//! - decoding is bounded: depth 512 (reference parity) plus a value-count
//!   budget of 65536 per the spec's reader-resource guidance (the
//!   reference has no value budget because it decodes schema-directed);
//!   key pointer chains are hop-capped (the reference recurses without a
//!   cap and would stack-overflow on a crafted cycle);
//! - required metadata keys are enforced (spec: required for validity);
//! - pointer size escapes are not applied to pointers (spec: the low five
//!   bits of a pointer control byte are SSVVV directly; the reference
//!   library applies escapes first, which only differs for raw pointer
//!   sizes 29-31 that MaxMind writers never emit);
//! - `lookup_asn` on the ipinfo database with an `asn` shorter than two
//!   bytes yields `""` instead of panicking on the reference's slice;
//! - a field type mismatch inside a record decodes independently per
//!   field (the reference aborts the whole decode at the first mismatch,
//!   leaving a partially-filled struct).

use std::net::IpAddr;

/// Marker terminating the data section and starting the metadata block.
const METADATA_MARKER: &[u8] = &[
    0xAB, 0xCD, 0xEF, b'M', b'a', b'x', b'M', b'i', b'n', b'd', b'.', b'c', b'o', b'm',
];

/// Data section separator size (spec).
const SEPARATOR_SIZE: usize = 16;

/// Maximum metadata section size including the marker (spec).
const MAX_METADATA_SIZE: usize = 128 * 1024;

/// Maximum data structure nesting depth (reference parity: libmaxminddb /
/// maxminddb-golang both cap at 512).
const MAX_DEPTH: usize = 512;

/// Maximum decoded value count per lookup/metadata decode (spec reader
/// resource guidance; stricter than the reference, which decodes
/// schema-directed).
const MAX_VALUE_BUDGET: usize = 65536;

/// Maximum pointer hops while resolving a map key (defensive cap; the
/// reference recurses uncapped).
const MAX_KEY_HOPS: usize = 64;

/// Data-section pointer bases by pointer size class (spec).
const POINTER_BASES: [u128; 4] = [0, 2048, 526336, 0];

/// Reader failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmdbError {
    /// No `\xab\xcd\xefMaxMind.com` marker in the file.
    MissingMarker,
    /// Metadata section exceeds the 128 KiB spec bound.
    MetadataTooLarge,
    /// A required metadata key is absent or of the wrong type.
    MetadataInvalid(&'static str),
    /// `record_size` outside {24, 28, 32} (reference parity).
    UnsupportedRecordSize(u32),
    /// `ip_version` outside {4, 6}.
    UnsupportedIpVersion(u32),
    /// The search tree does not fit before the data section.
    InconsistentSections,
    /// A wire position ran past its section buffer.
    Truncated,
    /// A string field was not valid UTF-8.
    Utf8,
    /// A control byte carried an unknown/deprecated type.
    UnknownType(u8),
    /// A fixed-size type carried the wrong payload size.
    BadSize,
    /// A pointer resolved outside its section.
    BadPointer,
    /// Data structure nesting exceeded [`MAX_DEPTH`].
    DepthExceeded,
    /// Decoded value count exceeded [`MAX_VALUE_BUDGET`].
    ValueBudgetExceeded,
    /// Map key was neither a string nor a pointer chain ending in a
    /// string, or the pointer chain exceeded [`MAX_KEY_HOPS`].
    BadKey,
    /// IPv6 address looked up in an IPv4-only database.
    FamilyMismatch,
    /// The search tree ended on a node number below `node_count`.
    InvalidNode,
    /// Arithmetic overflow while computing section geometry.
    Overflow,
}

impl std::fmt::Display for MmdbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingMarker => write!(f, "mmdb: missing metadata marker"),
            Self::MetadataTooLarge => write!(f, "mmdb: metadata section exceeds 128 KiB"),
            Self::MetadataInvalid(key) => write!(f, "mmdb: invalid metadata key {key:?}"),
            Self::UnsupportedRecordSize(size) => {
                write!(f, "mmdb: unsupported record size {size}")
            }
            Self::UnsupportedIpVersion(version) => {
                write!(f, "mmdb: unsupported ip version {version}")
            }
            Self::InconsistentSections => {
                write!(f, "mmdb: search tree overlaps the data section")
            }
            Self::Truncated => write!(f, "mmdb: truncated input"),
            Self::Utf8 => write!(f, "mmdb: invalid UTF-8 in string field"),
            Self::UnknownType(t) => write!(f, "mmdb: unknown data type {t}"),
            Self::BadSize => write!(f, "mmdb: bad payload size for type"),
            Self::BadPointer => write!(f, "mmdb: pointer outside the section"),
            Self::DepthExceeded => write!(f, "mmdb: data structure depth exceeded"),
            Self::ValueBudgetExceeded => write!(f, "mmdb: decoded value budget exceeded"),
            Self::BadKey => write!(f, "mmdb: map key is not a bounded string"),
            Self::FamilyMismatch => write!(f, "mmdb: IPv6 address in an IPv4-only database"),
            Self::InvalidNode => write!(f, "mmdb: invalid node in search tree"),
            Self::Overflow => write!(f, "mmdb: arithmetic overflow"),
        }
    }
}

impl std::error::Error for MmdbError {}

/// Decoded database metadata (the keys the reference consumes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmdbMetadata {
    /// Record structure name selecting the value layout
    /// (reference `Metadata.DatabaseType`).
    pub database_type: String,
    /// 4 or 6.
    pub ip_version: u32,
    /// Number of search-tree nodes.
    pub node_count: u32,
    /// Bits per record: 24, 28 or 32.
    pub record_size: u32,
    /// Database build timestamp (Unix epoch).
    pub build_epoch: u64,
}

/// A decoded MaxMind database. Immutable and cheap to share behind an
/// [`std::sync::Arc`]; lookups are pure reads over the owned bytes.
pub struct Mmdb {
    bytes: Vec<u8>,
    meta: MmdbMetadata,
    /// Byte size of the search tree (`node_count * record_size / 4`).
    search_tree_size: usize,
    /// First byte of the data section (`search_tree_size + 16`).
    data_start: usize,
    /// One past the last data-section byte (marker position).
    data_end: usize,
    /// Start node for 32-bit lookups in an IPv6 database.
    ipv4_start: u32,
    /// Bytes per node (`record_size / 4`).
    node_mult: usize,
}

impl std::fmt::Debug for Mmdb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never dump the owned bytes (multi-megabyte databases).
        f.debug_struct("Mmdb")
            .field("metadata", &self.meta)
            .field("search_tree_size", &self.search_tree_size)
            .field("data_start", &self.data_start)
            .field("data_end", &self.data_end)
            .field("ipv4_start", &self.ipv4_start)
            .finish()
    }
}

impl Mmdb {
    /// Parses and validates a database from its full bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, MmdbError> {
        let marker_pos = find_last_marker(bytes).ok_or(MmdbError::MissingMarker)?;
        let meta_start = marker_pos + METADATA_MARKER.len();
        if METADATA_MARKER.len() + (bytes.len() - meta_start) > MAX_METADATA_SIZE {
            return Err(MmdbError::MetadataTooLarge);
        }
        let meta = decode_metadata(&bytes[meta_start..])?;
        if !matches!(meta.record_size, 24 | 28 | 32) {
            return Err(MmdbError::UnsupportedRecordSize(meta.record_size));
        }
        if !matches!(meta.ip_version, 4 | 6) {
            return Err(MmdbError::UnsupportedIpVersion(meta.ip_version));
        }
        let node_mult = (meta.record_size / 4) as usize;
        let search_tree_size = (meta.node_count as usize)
            .checked_mul(node_mult)
            .ok_or(MmdbError::Overflow)?;
        let data_start = search_tree_size
            .checked_add(SEPARATOR_SIZE)
            .ok_or(MmdbError::Overflow)?;
        if data_start > marker_pos {
            return Err(MmdbError::InconsistentSections);
        }
        let mut db = Self {
            bytes: bytes.to_vec(),
            meta,
            search_tree_size,
            data_start,
            data_end: marker_pos,
            ipv4_start: 0,
            node_mult,
        };
        db.ipv4_start = db.compute_ipv4_start();
        Ok(db)
    }

    /// Decoded metadata.
    pub fn metadata(&self) -> &MmdbMetadata {
        &self.meta
    }

    /// IPv4 start node (reference `ipv4Start`; 0 for IPv4 databases).
    pub fn ipv4_start(&self) -> u32 {
        self.ipv4_start
    }

    /// Follows 96 left branches from the root (reference `setIPv4Start`);
    /// stops early when a branch leaves the node range.
    fn compute_ipv4_start(&self) -> u32 {
        if self.meta.ip_version != 6 {
            return 0;
        }
        let mut node: u32 = 0;
        for _ in 0..96 {
            if node >= self.meta.node_count {
                break;
            }
            // node < node_count keeps the record read inside the tree.
            node = self
                .read_record(node, 0)
                .expect("node below node_count keeps the read in bounds");
        }
        node
    }

    /// Reads the left (0) or right (1) record of `node_number`.
    /// `None` only when the node lies outside the search tree.
    fn read_record(&self, node_number: u32, side: u8) -> Option<u32> {
        let offset = (node_number as usize).checked_mul(self.node_mult)?;
        let node = self
            .bytes
            .get(offset..offset.checked_add(self.node_mult)?)?;
        Some(match self.meta.record_size {
            24 => {
                let base = if side == 0 { 0 } else { 3 };
                (node[base] as u32) << 16 | (node[base + 1] as u32) << 8 | node[base + 2] as u32
            }
            28 => {
                if side == 0 {
                    ((node[3] as u32 & 0xF0) << 20)
                        | (node[0] as u32) << 16
                        | (node[1] as u32) << 8
                        | node[2] as u32
                } else {
                    ((node[3] as u32 & 0x0F) << 24)
                        | (node[4] as u32) << 16
                        | (node[5] as u32) << 8
                        | node[6] as u32
                }
            }
            // 32 is validated by parse.
            _ => {
                let base = if side == 0 { 0 } else { 4 };
                (node[base] as u32) << 24
                    | (node[base + 1] as u32) << 16
                    | (node[base + 2] as u32) << 8
                    | node[base + 3] as u32
            }
        })
    }

    /// Walks the search tree for `ip` and decodes the record value.
    ///
    /// `Ok(None)` is an empty record (no data for the address);
    /// `Err(FamilyMismatch)` mirrors the reference's IPv6-in-IPv4 error.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbValue>, MmdbError> {
        // Reference parity: `ip.To4()` unmaps IPv4-mapped IPv6 addresses
        // before the family check. The raw bytes live in a 16-byte buffer
        // so both address families share one walk shape.
        let mut raw = [0u8; 16];
        let (bit_count, start) = match ip {
            IpAddr::V4(v4) => {
                raw[..4].copy_from_slice(&v4.octets());
                (32usize, self.ipv4_start)
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(mapped) => {
                    raw[..4].copy_from_slice(&mapped.octets());
                    (32usize, self.ipv4_start)
                }
                None => {
                    if self.meta.ip_version == 4 {
                        return Err(MmdbError::FamilyMismatch);
                    }
                    raw.copy_from_slice(&v6.octets());
                    (128usize, 0)
                }
            },
        };
        let mut node = start;
        let mut i = 0;
        while i < bit_count && node < self.meta.node_count {
            let bit = (raw[i >> 3] >> (7 - (i % 8))) & 1;
            let Some(next) = self.read_record(node, bit) else {
                // Unreachable for node < node_count (the tree geometry is
                // validated); defensive fail-closed.
                return Err(MmdbError::InvalidNode);
            };
            node = next;
            i += 1;
        }
        if node == self.meta.node_count {
            return Ok(None);
        }
        if node < self.meta.node_count {
            return Err(MmdbError::InvalidNode);
        }
        // Data-section pointer (spec): value - node_count - 16.
        let offset = (node as usize)
            .checked_sub(self.meta.node_count as usize + SEPARATOR_SIZE)
            .ok_or(MmdbError::BadPointer)?;
        let end = self
            .data_start
            .checked_add(offset)
            .ok_or(MmdbError::BadPointer)?;
        if end > self.data_end {
            return Err(MmdbError::BadPointer);
        }
        // The decoder runs over the whole section: pointers inside the
        // record stay within section bounds.
        let mut decoder = Decoder {
            buffer: &self.bytes[self.data_start..self.data_end],
            budget: MAX_VALUE_BUDGET,
        };
        decoder.value(offset, 0).map(|(value, _)| value).map(Some)
    }

    /// Reference `IPReader.LookupCode` parity (Mihomo `component/mmdb`).
    ///
    /// - `sing-geoip`: root string value;
    /// - `Meta-geoip0`: root string or array of strings;
    /// - otherwise (GeoLite2/MaxMind): `country.iso_code`, lowercased.
    ///
    /// A failed/empty lookup yields an empty vector (the reference ignores
    /// the lookup error and keeps zero values). Non-string items inside a
    /// `Meta-geoip0` array are skipped (the reference would panic on its
    /// type assertion).
    pub fn lookup_code(&self, ip: IpAddr) -> Vec<String> {
        let value = match self.lookup(ip) {
            Ok(Some(value)) => value,
            _ => return Vec::new(),
        };
        match self.meta.database_type.as_str() {
            "sing-geoip" => match value.as_str() {
                Some(code) if !code.is_empty() => vec![code.to_owned()],
                _ => Vec::new(),
            },
            "Meta-geoip0" => match &value {
                MmdbValue::Str(code) if !code.is_empty() => vec![code.clone()],
                MmdbValue::Array(items) => items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect(),
                _ => Vec::new(),
            },
            _ => {
                let code = value
                    .get_map("country")
                    .and_then(|v| v.get_map("iso_code"))
                    .and_then(MmdbValue::as_str)
                    .filter(|code| !code.is_empty());
                code.map(|code| vec![code.to_lowercase()])
                    .unwrap_or_default()
            }
        }
    }

    /// Reference `ASNReader.LookupASN` parity (Mihomo `component/mmdb`).
    ///
    /// - `GeoLite2-ASN` / `DBIP-ASN-Lite (compat=GeoLite2-ASN)`:
    ///   `autonomous_system_number` as a decimal string (a missing or
    ///   oversized value reads as `"0"`, matching the reference's zero
    ///   struct) plus `autonomous_system_organization`;
    /// - `ipinfo generic_asn_free.mmdb`: `asn` without its two-character
    ///   `AS` prefix plus `name` (a value shorter than the prefix yields
    ///   `""` instead of the reference's panic);
    /// - any other database type: `("", "")` (the reference logs and
    ///   returns empties).
    pub fn lookup_asn(&self, ip: IpAddr) -> (String, String) {
        match self.meta.database_type.as_str() {
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => {
                let value = match self.lookup(ip) {
                    Ok(Some(value)) => value,
                    _ => return ("0".to_owned(), String::new()),
                };
                let asn = value
                    .get_map("autonomous_system_number")
                    .and_then(MmdbValue::as_uint)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                let aso = value
                    .get_map("autonomous_system_organization")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or_default();
                (asn.to_string(), aso.to_owned())
            }
            "ipinfo generic_asn_free.mmdb" => {
                let value = match self.lookup(ip) {
                    Ok(Some(value)) => value,
                    _ => return (String::new(), String::new()),
                };
                let asn = value
                    .get_map("asn")
                    .and_then(MmdbValue::as_str)
                    .map(|asn| asn.get(2..).unwrap_or_default().to_owned())
                    .unwrap_or_default();
                let name = value
                    .get_map("name")
                    .and_then(MmdbValue::as_str)
                    .unwrap_or_default();
                (asn, name.to_owned())
            }
            _ => (String::new(), String::new()),
        }
    }
}

/// A decoded data-section value (the shapes the reference consumers need;
/// the full type set is decoded so unknown record shapes stay navigable).
#[derive(Debug, Clone, PartialEq)]
pub enum MmdbValue {
    /// Map with unique keys (later duplicates replace earlier values in
    /// place, matching the reference's Go-map assignment).
    Map(Vec<(String, MmdbValue)>),
    /// Array.
    Array(Vec<MmdbValue>),
    /// UTF-8 string.
    Str(String),
    /// uint16/uint32/uint64/uint128 widened to 128 bits.
    Uint(u128),
    /// int32 (signed).
    Int(i32),
    /// boolean (the size bit carries the value).
    Bool(bool),
    /// float32/float64 widened to 64 bits.
    Float(f64),
    /// Raw bytes.
    Bytes(Vec<u8>),
}

impl MmdbValue {
    /// Map entry lookup (keys are unique after decode).
    pub fn get_map(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// String value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    /// Unsigned integer value (any uint width).
    pub fn as_uint(&self) -> Option<u128> {
        match self {
            Self::Uint(value) => Some(*value),
            _ => None,
        }
    }

    /// Array value.
    pub fn as_array(&self) -> Option<&[MmdbValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Metadata decoding
// ---------------------------------------------------------------------------

fn find_last_marker(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < METADATA_MARKER.len() {
        return None;
    }
    (0..=(bytes.len() - METADATA_MARKER.len()))
        .rev()
        .find(|&start| &bytes[start..start + METADATA_MARKER.len()] == METADATA_MARKER)
}

/// Decodes the metadata map at offset 0 of the metadata section.
fn decode_metadata(section: &[u8]) -> Result<MmdbMetadata, MmdbError> {
    let mut decoder = Decoder {
        buffer: section,
        budget: MAX_VALUE_BUDGET,
    };
    let (root, _) = decoder.value(0, 0)?;
    let map = match root {
        MmdbValue::Map(entries) => entries,
        _ => return Err(MmdbError::MetadataInvalid("root")),
    };
    let mut node_count = None;
    let mut record_size = None;
    let mut ip_version = None;
    let mut database_type = None;
    let mut build_epoch = None;
    for (key, value) in &map {
        match key.as_str() {
            "node_count" => node_count = value.as_uint().and_then(|v| u32::try_from(v).ok()),
            "record_size" => record_size = value.as_uint().and_then(|v| u32::try_from(v).ok()),
            "ip_version" => ip_version = value.as_uint().and_then(|v| u32::try_from(v).ok()),
            "database_type" => database_type = value.as_str().map(str::to_owned),
            "build_epoch" => build_epoch = value.as_uint().and_then(|v| u64::try_from(v).ok()),
            _ => {}
        }
    }
    Ok(MmdbMetadata {
        database_type: database_type.ok_or(MmdbError::MetadataInvalid("database_type"))?,
        ip_version: ip_version.ok_or(MmdbError::MetadataInvalid("ip_version"))?,
        node_count: node_count.ok_or(MmdbError::MetadataInvalid("node_count"))?,
        record_size: record_size.ok_or(MmdbError::MetadataInvalid("record_size"))?,
        build_epoch: build_epoch.ok_or(MmdbError::MetadataInvalid("build_epoch"))?,
    })
}

// ---------------------------------------------------------------------------
// Data-section decoding
// ---------------------------------------------------------------------------

/// Controller-byte data types (spec + reference enum). Types 1-7 encode
/// directly in the control byte's top three bits; 8+ use the extended form
/// (control byte top bits 000, next byte carries `type - 7`).
mod type_id {
    pub const POINTER: u8 = 1;
    pub const STRING: u8 = 2;
    pub const FLOAT64: u8 = 3;
    pub const BYTES: u8 = 4;
    pub const UINT16: u8 = 5;
    pub const UINT32: u8 = 6;
    pub const MAP: u8 = 7;
    pub const INT32: u8 = 8;
    pub const UINT64: u8 = 9;
    pub const UINT128: u8 = 10;
    pub const ARRAY: u8 = 11;
    pub const BOOL: u8 = 14;
    pub const FLOAT32: u8 = 15;
}

/// Bounded decoder over one section buffer (data section or metadata).
struct Decoder<'a> {
    buffer: &'a [u8],
    budget: usize,
}

impl Decoder<'_> {
    /// `(type, size, offset-after-control)` from the control byte at
    /// `offset`. Size escapes (29/30/31) apply to non-extended types only.
    fn control(&self, offset: usize) -> Result<(u8, u64, usize), MmdbError> {
        let ctrl = *self.buffer.get(offset).ok_or(MmdbError::Truncated)?;
        let type_id = ctrl >> 5;
        let size = u64::from(ctrl & 0x1f);
        let next = offset + 1;
        if type_id == 0 {
            // Extended type: the next byte carries `type - 7`; the size is
            // the control byte's low five bits (reference parity; the
            // reference adds 7 in uint8 arithmetic, so wrap too).
            let extended = *self.buffer.get(next).ok_or(MmdbError::Truncated)?;
            let resolved = extended.wrapping_add(7);
            return Ok((resolved, size, next + 1));
        }
        let (size, next) = match size {
            29 => {
                let extra = *self.buffer.get(next).ok_or(MmdbError::Truncated)?;
                (29 + u64::from(extra), next + 1)
            }
            30 => {
                let bytes = self
                    .buffer
                    .get(next..next + 2)
                    .ok_or(MmdbError::Truncated)?;
                (
                    285 + u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                    next + 2,
                )
            }
            31 => {
                let bytes = self
                    .buffer
                    .get(next..next + 3)
                    .ok_or(MmdbError::Truncated)?;
                // Three-byte big-endian length (the zero pad sits at the
                // low end, not the high end).
                (
                    65821 + u64::from(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])),
                    next + 3,
                )
            }
            size => (size, next),
        };
        Ok((type_id, size, next))
    }

    /// Resolves a pointer control field (spec SSVVV encoding; no size
    /// escapes for pointers). Returns `(target, offset-after-pointer)`.
    fn pointer(&self, size: u64, offset: usize) -> Result<(u128, usize), MmdbError> {
        let pointer_size = (((size >> 3) & 0x3) + 1) as usize;
        let end = offset
            .checked_add(pointer_size)
            .ok_or(MmdbError::Truncated)?;
        let bytes = self.buffer.get(offset..end).ok_or(MmdbError::Truncated)?;
        let prefix: u128 = if pointer_size == 4 {
            0
        } else {
            u128::from(size & 0x7)
        };
        let mut value = prefix;
        for &byte in bytes {
            value = (value << 8) | u128::from(byte);
        }
        let base = POINTER_BASES[pointer_size - 1];
        Ok((value + base, end))
    }

    /// Decodes the value at `offset`; returns `(value, offset-after-the-
    /// encoded-field)`. For a pointer the resolved value is returned but
    /// the after-offset stays after the pointer field (reference parity).
    fn value(&mut self, offset: usize, depth: usize) -> Result<(MmdbValue, usize), MmdbError> {
        if depth > MAX_DEPTH {
            return Err(MmdbError::DepthExceeded);
        }
        if self.budget == 0 {
            return Err(MmdbError::ValueBudgetExceeded);
        }
        self.budget -= 1;
        let (type_id, size, next) = self.control(offset)?;
        match type_id {
            type_id::POINTER => {
                let (target, after) = self.pointer(size, next)?;
                let target = usize::try_from(target).map_err(|_| MmdbError::BadPointer)?;
                if target >= self.buffer.len() {
                    return Err(MmdbError::BadPointer);
                }
                let (value, _) = self.value(target, depth + 1)?;
                Ok((value, after))
            }
            type_id::STRING => {
                let end = next
                    .checked_add(size as usize)
                    .ok_or(MmdbError::Truncated)?;
                let slice = self.buffer.get(next..end).ok_or(MmdbError::Truncated)?;
                let text = std::str::from_utf8(slice).map_err(|_| MmdbError::Utf8)?;
                Ok((MmdbValue::Str(text.to_owned()), end))
            }
            type_id::FLOAT64 => {
                if size != 8 {
                    return Err(MmdbError::BadSize);
                }
                let bytes = self
                    .buffer
                    .get(next..next + 8)
                    .ok_or(MmdbError::Truncated)?;
                let bits = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                Ok((MmdbValue::Float(f64::from_bits(bits)), next + 8))
            }
            type_id::BYTES => {
                let end = next
                    .checked_add(size as usize)
                    .ok_or(MmdbError::Truncated)?;
                let slice = self.buffer.get(next..end).ok_or(MmdbError::Truncated)?;
                Ok((MmdbValue::Bytes(slice.to_vec()), end))
            }
            type_id::UINT16 => {
                let (value, after) = self.uint(size, next, 2)?;
                Ok((value, after))
            }
            type_id::UINT32 => {
                let (value, after) = self.uint(size, next, 4)?;
                Ok((value, after))
            }
            type_id::UINT64 => {
                let (value, after) = self.uint(size, next, 8)?;
                Ok((value, after))
            }
            type_id::UINT128 => {
                if size > 16 {
                    return Err(MmdbError::BadSize);
                }
                let end = next
                    .checked_add(size as usize)
                    .ok_or(MmdbError::Truncated)?;
                let slice = self.buffer.get(next..end).ok_or(MmdbError::Truncated)?;
                let mut value: u128 = 0;
                for &byte in slice {
                    value = (value << 8) | u128::from(byte);
                }
                Ok((MmdbValue::Uint(value), end))
            }
            type_id::MAP => {
                let count = usize::try_from(size).map_err(|_| MmdbError::BadSize)?;
                let mut entries: Vec<(String, MmdbValue)> = Vec::with_capacity(count.min(64));
                let mut offset = next;
                for _ in 0..count {
                    let (key, after_key) = self.key(offset)?;
                    let (value, after_value) = self.value(after_key, depth + 1)?;
                    match entries.iter_mut().find(|(k, _)| *k == key) {
                        Some(slot) => slot.1 = value,
                        None => entries.push((key, value)),
                    }
                    offset = after_value;
                }
                Ok((MmdbValue::Map(entries), offset))
            }
            type_id::INT32 => {
                if size > 4 {
                    return Err(MmdbError::BadSize);
                }
                let end = next
                    .checked_add(size as usize)
                    .ok_or(MmdbError::Truncated)?;
                let slice = self.buffer.get(next..end).ok_or(MmdbError::Truncated)?;
                // Accumulate in u32 (shifts cannot overflow), then read the
                // two's-complement sign like the reference's int32 build.
                let mut raw: u32 = 0;
                for &byte in slice {
                    raw = (raw << 8) | u32::from(byte);
                }
                Ok((MmdbValue::Int(raw as i32), end))
            }
            type_id::ARRAY => {
                let count = usize::try_from(size).map_err(|_| MmdbError::BadSize)?;
                let mut items: Vec<MmdbValue> = Vec::with_capacity(count.min(64));
                let mut offset = next;
                for _ in 0..count {
                    let (item, after) = self.value(offset, depth + 1)?;
                    items.push(item);
                    offset = after;
                }
                Ok((MmdbValue::Array(items), offset))
            }
            type_id::BOOL => {
                if size > 1 {
                    return Err(MmdbError::BadSize);
                }
                Ok((MmdbValue::Bool(size != 0), next))
            }
            type_id::FLOAT32 => {
                if size != 4 {
                    return Err(MmdbError::BadSize);
                }
                let bytes = self
                    .buffer
                    .get(next..next + 4)
                    .ok_or(MmdbError::Truncated)?;
                let bits = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                Ok((MmdbValue::Float(f64::from(f32::from_bits(bits))), next + 4))
            }
            other => Err(MmdbError::UnknownType(other)),
        }
    }

    /// Decodes a big-endian unsigned integer of at most `max_size` bytes;
    /// returns `(value, offset-after)`.
    fn uint(
        &self,
        size: u64,
        offset: usize,
        max_size: usize,
    ) -> Result<(MmdbValue, usize), MmdbError> {
        if size > max_size as u64 {
            return Err(MmdbError::BadSize);
        }
        let end = offset
            .checked_add(size as usize)
            .ok_or(MmdbError::Truncated)?;
        let slice = self.buffer.get(offset..end).ok_or(MmdbError::Truncated)?;
        let mut value: u128 = 0;
        for &byte in slice {
            value = (value << 8) | u128::from(byte);
        }
        Ok((MmdbValue::Uint(value), end))
    }

    /// Decodes a map key: a string, or a pointer chain ending in a string
    /// (reference `decodeKey`); returns `(key, offset-after)`.
    ///
    /// The after-offset is past the pointer field that *started* the chain
    /// (reference parity: `decodeKey` returns the pointer offset, not the
    /// end of the string it resolves to), so map iteration continues at
    /// the value encoding. For a direct string key the after-offset is
    /// past the string bytes. Pointer hops are capped at
    /// [`MAX_KEY_HOPS`] (the reference recurses uncapped; defensive).
    fn key(&mut self, offset: usize) -> Result<(String, usize), MmdbError> {
        let mut offset = offset;
        let mut iteration_after: Option<usize> = None;
        for _ in 0..MAX_KEY_HOPS {
            let (type_id, size, next) = self.control(offset)?;
            match type_id {
                type_id::POINTER => {
                    let (target, after) = self.pointer(size, next)?;
                    let target = usize::try_from(target).map_err(|_| MmdbError::BadPointer)?;
                    if target >= self.buffer.len() {
                        return Err(MmdbError::BadPointer);
                    }
                    iteration_after.get_or_insert(after);
                    offset = target;
                }
                type_id::STRING => {
                    let end = next
                        .checked_add(size as usize)
                        .ok_or(MmdbError::Truncated)?;
                    let slice = self.buffer.get(next..end).ok_or(MmdbError::Truncated)?;
                    let text = std::str::from_utf8(slice).map_err(|_| MmdbError::Utf8)?;
                    return Ok((text.to_owned(), iteration_after.unwrap_or(end)));
                }
                _ => return Err(MmdbError::BadKey),
            }
        }
        Err(MmdbError::BadKey)
    }
}

/// Test-only database builders shared across the crate's test modules
/// (the mmdb reader tests and the matcher geodata tests). Not compiled
/// outside `cfg(test)`.
#[cfg(test)]
pub(crate) mod test_builders {
    use super::{METADATA_MARKER, SEPARATOR_SIZE};

    pub(crate) fn enc_string(text: &str) -> Vec<u8> {
        let len = text.len();
        let mut out = Vec::with_capacity(len + 4);
        // Control byte with the spec's size escapes: < 29 inline, 29 →
        // +1 byte, 30 → +2 bytes, 31 → +3 bytes.
        if len < 29 {
            out.push(0x40 | len as u8); // type 2 (string)
        } else if len < 285 {
            out.push(0x40 | 29);
            out.push((len - 29) as u8);
        } else if len < 65821 {
            out.push(0x40 | 30);
            let extra = len - 285;
            out.push(((extra >> 8) & 0xff) as u8);
            out.push((extra & 0xff) as u8);
        } else {
            out.push(0x40 | 31);
            let extra = len - 65821;
            out.push(((extra >> 16) & 0xff) as u8);
            out.push(((extra >> 8) & 0xff) as u8);
            out.push((extra & 0xff) as u8);
        }
        out.extend_from_slice(text.as_bytes());
        out
    }

    pub(crate) fn enc_uint32(value: u32) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        // Minimal width; zero encodes as size 0 (spec: zero length = 0).
        let width = if value == 0 {
            0
        } else {
            4 - value.leading_zeros() / 8
        } as usize;
        let mut out = vec![0xC0 | width as u8]; // type 6 (uint32)
        out.extend_from_slice(&bytes[4 - width..]);
        out
    }

    pub(crate) fn enc_uint64(value: u64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let width = if value == 0 {
            0
        } else {
            8 - value.leading_zeros() / 8
        } as usize;
        // Extended type 9 (uint64): ctrl top bits 000, next byte 9-7=2.
        let mut out = vec![width as u8, 0x02];
        out.extend_from_slice(&bytes[8 - width..]);
        out
    }

    pub(crate) fn enc_map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0xE0 | pairs.len() as u8]; // type 7 (map)
        for (key, value) in pairs {
            out.extend_from_slice(&enc_string(key));
            out.extend_from_slice(value);
        }
        out
    }

    pub(crate) fn enc_metadata(
        database_type: &str,
        node_count: u32,
        record_size: u32,
        ip_version: u32,
    ) -> Vec<u8> {
        // Layout (spec): the marker comes first, the metadata map body
        // follows it (pointers inside the body are relative to the
        // metadata section start).
        let mut out = METADATA_MARKER.to_vec();
        out.extend_from_slice(&enc_map(&[
            ("database_type", enc_string(database_type)),
            ("ip_version", enc_uint32(ip_version)),
            ("node_count", enc_uint32(node_count)),
            ("record_size", enc_uint32(record_size)),
            ("build_epoch", enc_uint64(1_700_000_000)),
        ]));
        out
    }

    /// Builds a small IPv4 database: 2 nodes, 24-bit records, node 0
    /// left → data pointer at offset 0, both right records → empty.
    pub(crate) fn build_country_db() -> Vec<u8> {
        let node_count = 2u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32; // → data offset 0
        let mut tree = Vec::new();
        // Node 0: left = data pointer, right = node_count (empty).
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        // Node 1: both records empty.
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        assert_eq!(tree.len(), 12);

        // Record shape for the default (GeoLite2/MaxMind) branch:
        // country.iso_code.
        let data = enc_map(&[("country", enc_map(&[("iso_code", enc_string("US"))]))]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&data);
        db.extend_from_slice(&enc_metadata("GeoIP2-Country", node_count, 24, 4));
        db
    }

    /// Builds a small IPv4 ASN database (the `GeoLite2-ASN` record shape
    /// the reference `ASNReader.LookupASN` reads): every address resolves
    /// to the given ASN pair.
    pub(crate) fn build_asn_db(asn: u32, org: &str) -> Vec<u8> {
        let node_count = 2u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32; // → data offset 0
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        assert_eq!(tree.len(), 12);

        let data = enc_map(&[
            ("autonomous_system_number", enc_uint32(asn)),
            ("autonomous_system_organization", enc_string(org)),
        ]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&data);
        db.extend_from_slice(&enc_metadata("GeoLite2-ASN", node_count, 24, 4));
        db
    }
}

#[cfg(test)]
mod tests {
    use super::test_builders::*;
    use super::*;

    // -- tests ---------------------------------------------------------------

    #[test]
    fn marker_search_finds_last_occurrence() {
        let mut bytes = b"payload with embedded marker \xab\xcd\xefMaxMind.com inside".to_vec();
        let real_marker_pos = bytes.len();
        bytes.extend_from_slice(METADATA_MARKER);
        bytes.extend_from_slice(b"trailing metadata bytes");
        assert_eq!(find_last_marker(&bytes), Some(real_marker_pos));
    }

    #[test]
    fn missing_marker_rejected() {
        assert!(matches!(
            Mmdb::parse(b"no marker anywhere in this file......."),
            Err(MmdbError::MissingMarker)
        ));
        // Input shorter than the marker itself.
        assert!(matches!(
            Mmdb::parse(b"short"),
            Err(MmdbError::MissingMarker)
        ));
    }

    #[test]
    fn parses_metadata_and_looks_up() {
        let db = Mmdb::parse(&build_country_db()).expect("parse");
        assert_eq!(db.metadata().database_type, "GeoIP2-Country");
        assert_eq!(db.metadata().node_count, 2);
        assert_eq!(db.metadata().record_size, 24);
        assert_eq!(db.metadata().ip_version, 4);
        assert_eq!(db.metadata().build_epoch, 1_700_000_000);

        // First bit of 1.2.3.4 is 0 → left record → data pointer → "US".
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(db.lookup_code(ip), vec!["US".to_lowercase()]);
        // First bit of 128.0.0.1 is 1 → right record → empty.
        let ip: IpAddr = "128.0.0.1".parse().unwrap();
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
    }

    #[test]
    fn lookup_code_default_branch_reads_country_iso_code() {
        // database_type GeoLite2-Country shape: country.iso_code.
        let node_count = 1u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        let record = enc_map(&[(
            "country",
            enc_map(&[("iso_code", enc_string("DE")), ("names", enc_map(&[]))]),
        )]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&record);
        db.extend_from_slice(&enc_metadata("GeoLite2-Country", node_count, 24, 4));

        let db = Mmdb::parse(&db).expect("parse");
        // First bit of any address: node 0 left and right both point to the
        // same record; 8.8.8.8 (first bit 0) resolves through the left.
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(db.lookup_code(ip), vec!["de".to_owned()]);
    }

    #[test]
    fn lookup_asn_geolite2_branch() {
        let node_count = 1u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        // One node, 24-bit records: both records point at the record.
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        let record = enc_map(&[
            ("autonomous_system_number", enc_uint32(15169)),
            ("autonomous_system_organization", enc_string("Google LLC")),
        ]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&record);
        db.extend_from_slice(&enc_metadata("GeoLite2-ASN", node_count, 24, 4));

        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(
            db.lookup_asn(ip),
            ("15169".to_owned(), "Google LLC".to_owned())
        );
    }

    #[test]
    fn lookup_asn_unknown_database_type_is_empty() {
        let db = Mmdb::parse(&build_country_db()).expect("parse");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(db.lookup_asn(ip), (String::new(), String::new()));
    }

    #[test]
    fn lookup_asn_ipinfo_strips_as_prefix() {
        let node_count = 1u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        let record = enc_map(&[
            ("asn", enc_string("AS13335")),
            ("name", enc_string("Cloudflare")),
        ]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&record);
        db.extend_from_slice(&enc_metadata(
            "ipinfo generic_asn_free.mmdb",
            node_count,
            24,
            4,
        ));

        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(
            db.lookup_asn(ip),
            ("13335".to_owned(), "Cloudflare".to_owned())
        );
    }

    #[test]
    fn unsupported_record_size_rejected() {
        // A database whose metadata claims record_size 20 must be
        // rejected (the reference supports only 24/28/32).
        let mut db = METADATA_MARKER.to_vec();
        db.extend_from_slice(&enc_map(&[
            ("database_type", enc_string("x")),
            ("ip_version", enc_uint32(4)),
            ("node_count", enc_uint32(0)),
            ("record_size", enc_uint32(20)),
            ("build_epoch", enc_uint64(0)),
        ]));
        assert!(matches!(
            Mmdb::parse(&db),
            Err(MmdbError::UnsupportedRecordSize(20))
        ));
    }

    #[test]
    fn ipv6_in_ipv4_database_is_family_error() {
        let db = Mmdb::parse(&build_country_db()).expect("parse");
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(db.lookup(ip), Err(MmdbError::FamilyMismatch));
    }

    #[test]
    fn ipv4_mapped_in_ipv4_database_uses_v4_path() {
        let db = Mmdb::parse(&build_country_db()).expect("parse");
        let mapped: IpAddr = "1.2.3.4".parse().unwrap();
        let v6_mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert!(db.lookup(mapped).unwrap().is_some());
        assert!(db.lookup(v6_mapped).unwrap().is_some());
    }

    #[test]
    fn truncated_data_section_fails_closed() {
        // Node 0 left points far past the data section.
        let node_count = 1u32;
        let bad_pointer = node_count + SEPARATOR_SIZE as u32 + 1000;
        let mut tree = vec![0u8; 6];
        tree[0] = (bad_pointer >> 16) as u8;
        tree[1] = (bad_pointer >> 8) as u8;
        tree[2] = bad_pointer as u8;
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&enc_string("US"));
        db.extend_from_slice(&enc_metadata("test", node_count, 24, 4));
        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(db.lookup(ip).is_err());
    }

    #[test]
    fn map_keys_may_be_pointers() {
        // Record layout (data section): offset 0 a 1-entry map whose key
        // is a 1-byte pointer to offset 5; the value string follows the
        // pointer field and the key string lives after it. Iteration must
        // continue after the pointer field (reference `decodeKey` parity)
        // — with the string-end offset the value would decode into the
        // wrong bytes and fail.
        let mut data = Vec::new();
        data.push(0xE1); // map, size 1
        data.push(0x20); // pointer, size class 1 byte, prefix 0
        data.push(0x05); // target offset 5 (the key string)
        data.extend_from_slice(&enc_string("v")); // value after the pointer (offset 3..5)
        data.extend_from_slice(&enc_string("k")); // key target (offset 5..7)
        let node_count = 1u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&data);
        db.extend_from_slice(&enc_metadata("test", node_count, 24, 4));

        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let value = db.lookup(ip).expect("lookup").expect("record");
        assert_eq!(value.get_map("k").and_then(MmdbValue::as_str), Some("v"));
    }

    // -- Error taxonomy -------------------------------------------------------

    #[test]
    fn mmdb_error_display_parity() {
        // Every MmdbError arm renders a stable diagnostics message.
        let cases: &[(MmdbError, &str)] = &[
            (MmdbError::MissingMarker, "mmdb: missing metadata marker"),
            (
                MmdbError::MetadataTooLarge,
                "mmdb: metadata section exceeds 128 KiB",
            ),
            (
                MmdbError::MetadataInvalid("database_type"),
                "mmdb: invalid metadata key \"database_type\"",
            ),
            (
                MmdbError::UnsupportedRecordSize(20),
                "mmdb: unsupported record size 20",
            ),
            (
                MmdbError::UnsupportedIpVersion(5),
                "mmdb: unsupported ip version 5",
            ),
            (
                MmdbError::InconsistentSections,
                "mmdb: search tree overlaps the data section",
            ),
            (MmdbError::Truncated, "mmdb: truncated input"),
            (MmdbError::Utf8, "mmdb: invalid UTF-8 in string field"),
            (MmdbError::UnknownType(12), "mmdb: unknown data type 12"),
            (MmdbError::BadSize, "mmdb: bad payload size for type"),
            (MmdbError::BadPointer, "mmdb: pointer outside the section"),
            (
                MmdbError::DepthExceeded,
                "mmdb: data structure depth exceeded",
            ),
            (
                MmdbError::ValueBudgetExceeded,
                "mmdb: decoded value budget exceeded",
            ),
            (MmdbError::BadKey, "mmdb: map key is not a bounded string"),
            (
                MmdbError::FamilyMismatch,
                "mmdb: IPv6 address in an IPv4-only database",
            ),
            (MmdbError::InvalidNode, "mmdb: invalid node in search tree"),
            (MmdbError::Overflow, "mmdb: arithmetic overflow"),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), *expected);
        }
    }

    #[test]
    fn mmdb_debug_does_not_dump_the_bytes() {
        // The Debug impl summarizes geometry without the owned buffer.
        let db = Mmdb::parse(&build_country_db()).expect("parse");
        let text = format!("{db:?}");
        assert!(text.starts_with("Mmdb {"));
        assert!(text.contains("GeoIP2-Country"));
        // The owned buffer never reaches the output: the metadata marker
        // present in the raw bytes must not appear in the summary.
        assert!(
            !text
                .as_bytes()
                .windows(METADATA_MARKER.len())
                .any(|w| w == METADATA_MARKER)
        );
    }

    // -- Parser geometry --------------------------------------------------------

    /// Wraps a metadata block into a bare file: empty search tree, the
    /// 16-byte separator, an empty data section, then the metadata.
    fn meta_only(metadata: Vec<u8>) -> Vec<u8> {
        let mut bytes = vec![0u8; SEPARATOR_SIZE];
        bytes.extend_from_slice(&metadata);
        bytes
    }

    #[test]
    fn metadata_section_over_the_spec_bound_is_rejected() {
        // Marker + more than 128 KiB of trailing bytes.
        let mut bytes = METADATA_MARKER.to_vec();
        bytes.extend_from_slice(&vec![0u8; MAX_METADATA_SIZE]);
        assert_eq!(
            Mmdb::parse(&bytes).unwrap_err(),
            MmdbError::MetadataTooLarge
        );
    }

    #[test]
    fn unsupported_ip_version_is_rejected() {
        let bytes = meta_only(enc_metadata("x", 0, 24, 5));
        assert_eq!(
            Mmdb::parse(&bytes).unwrap_err(),
            MmdbError::UnsupportedIpVersion(5)
        );
    }

    #[test]
    fn search_tree_overlapping_the_data_section_is_rejected() {
        // A million 24-bit nodes need 6 MiB of tree; the file has none.
        let bytes = meta_only(enc_metadata("x", 1_000_000, 24, 4));
        assert_eq!(
            Mmdb::parse(&bytes).unwrap_err(),
            MmdbError::InconsistentSections
        );
    }

    #[test]
    fn metadata_root_must_be_a_map() {
        let mut bytes = METADATA_MARKER.to_vec();
        bytes.extend_from_slice(&enc_string("not a map"));
        assert_eq!(
            Mmdb::parse(&bytes).unwrap_err(),
            MmdbError::MetadataInvalid("root")
        );
    }

    #[test]
    fn unknown_metadata_keys_are_ignored() {
        // meta_only expects the metadata block to start with the marker;
        // enc_metadata is marker + map, so build the block explicitly.
        let mut metadata = METADATA_MARKER.to_vec();
        metadata.extend_from_slice(&enc_map(&[
            ("database_type", enc_string("x")),
            ("ip_version", enc_uint32(4)),
            ("node_count", enc_uint32(0)),
            ("record_size", enc_uint32(24)),
            ("build_epoch", enc_uint64(7)),
            ("description", enc_string("ignored extra key")),
        ]));
        let db = Mmdb::parse(&meta_only(metadata)).expect("parse");
        assert_eq!(db.metadata().build_epoch, 7);
    }

    // -- Search tree geometry ----------------------------------------------------

    /// Builds a database of the given type with 24-bit node records.
    fn tree_db_typed(
        database_type: &str,
        node_count: u32,
        ip_version: u32,
        records: &[u32],
        data: &[u8],
    ) -> Vec<u8> {
        let mut db = Vec::new();
        for record in records {
            db.extend_from_slice(&record.to_be_bytes()[1..]);
        }
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(data);
        db.extend_from_slice(&enc_metadata(database_type, node_count, 24, ip_version));
        db
    }

    /// Builds a 24-bit-record database of type `test`.
    fn tree_db(node_count: u32, ip_version: u32, records: &[u32], data: &[u8]) -> Vec<u8> {
        tree_db_typed("test", node_count, ip_version, records, data)
    }

    #[test]
    fn ipv6_start_follows_left_branches() {
        // IPv6 database: node 0 left -> 1, everything else -> 2 (== node
        // count). The 96-branch walk stops at node 2.
        let db_bytes = tree_db(2, 6, &[1, 2, 2, 2], &[]);
        let db = Mmdb::parse(&db_bytes).expect("parse");
        assert_eq!(db.ipv4_start(), 2);
        // A native IPv6 address walks into the empty record.
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(db.lookup(ip), Ok(None));
        // IPv4-mapped enters through the IPv4 start node (also empty).
        let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert_eq!(db.lookup(mapped), Ok(None));
    }

    #[test]
    fn ipv4_start_stops_at_a_zero_node_count() {
        // No nodes at all: the walk breaks on the first iteration.
        let db = tree_db(0, 6, &[], &[]);
        let db = Mmdb::parse(&db).expect("parse");
        assert_eq!(db.ipv4_start(), 0);
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(db.lookup(ip), Ok(None));
    }

    #[test]
    fn search_tree_ending_on_a_node_is_invalid() {
        // Node 1 loops back to itself on the left branch: after all 32
        // bits the walk still sits on node 1 < node_count.
        let db_bytes = tree_db(2, 4, &[1, 2, 1, 2], &[]);
        let db = Mmdb::parse(&db_bytes).expect("parse");
        let ip: IpAddr = "0.0.0.0".parse().unwrap();
        assert_eq!(db.lookup(ip), Err(MmdbError::InvalidNode));
    }

    #[test]
    fn record_size_28_round_trip() {
        // 28-bit records: node 0 left = 17 (data pointer), right = 1
        // (empty). Left encoding: node[2] carries the value; right: the
        // second record lives in bytes 3 (nibble) .. 6.
        let mut tree = vec![0u8; 7];
        tree[2] = 17; // left record = 17
        tree[6] = 1; // right record = 1 == node_count
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&enc_map(&[(
            "country",
            enc_map(&[("iso_code", enc_string("US"))]),
        )]));
        db.extend_from_slice(&enc_metadata("GeoIP2-Country", 1, 28, 4));

        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "1.2.3.4".parse().unwrap(); // first bit 0 -> left
        assert_eq!(db.lookup_code(ip), vec!["us".to_owned()]);
        let ip: IpAddr = "128.0.0.1".parse().unwrap(); // first bit 1 -> empty
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
    }

    #[test]
    fn record_size_32_round_trip() {
        // 32-bit records: left in bytes 0..4, right in bytes 4..8.
        let mut tree = vec![0u8; 8];
        tree[3] = 17; // left record = 17
        tree[7] = 1; // right record = 1 == node_count
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&enc_map(&[(
            "country",
            enc_map(&[("iso_code", enc_string("US"))]),
        )]));
        db.extend_from_slice(&enc_metadata("GeoIP2-Country", 1, 32, 4));

        let db = Mmdb::parse(&db).expect("parse");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(db.lookup_code(ip), vec!["us".to_owned()]);
        let ip: IpAddr = "128.0.0.1".parse().unwrap();
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
    }

    // -- lookup_code database-type branches --------------------------------------

    /// Builds a single-node database whose record is `data`.
    fn record_db(database_type: &str, data: &[u8]) -> Vec<u8> {
        let node_count = 1u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(data);
        db.extend_from_slice(&enc_metadata(database_type, node_count, 24, 4));
        db
    }

    #[test]
    fn lookup_code_sing_geoip_branch() {
        let db = Mmdb::parse(&record_db("sing-geoip", &enc_string("SG"))).expect("parse");
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(db.lookup_code(ip), vec!["SG".to_owned()]);

        // Empty string yields nothing.
        let db = Mmdb::parse(&record_db("sing-geoip", &enc_string(""))).expect("parse");
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());

        // Non-string values yield nothing.
        let db = Mmdb::parse(&record_db("sing-geoip", &enc_uint32(5))).expect("parse");
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
    }

    #[test]
    fn lookup_code_meta_geoip0_branch() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        // Plain string record.
        let db = Mmdb::parse(&record_db("Meta-geoip0", &enc_string("US"))).expect("parse");
        assert_eq!(db.lookup_code(ip), vec!["US".to_owned()]);

        // Array record: strings keep their order, other items are skipped.
        let mut array = vec![0x02, 0x04]; // extended type 11 (array), 2 items
        array.extend_from_slice(&enc_string("A"));
        array.extend_from_slice(&enc_string("B"));
        array.extend_from_slice(&enc_uint32(7)); // skipped: not a string
        let db = Mmdb::parse(&record_db("Meta-geoip0", &array)).expect("parse");
        assert_eq!(db.lookup_code(ip), vec!["A".to_owned(), "B".to_owned()]);

        // Empty string and non-string/non-array shapes yield nothing.
        let db = Mmdb::parse(&record_db("Meta-geoip0", &enc_string(""))).expect("parse");
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
        let db = Mmdb::parse(&record_db("Meta-geoip0", &enc_uint32(5))).expect("parse");
        assert_eq!(db.lookup_code(ip), Vec::<String>::new());
    }

    #[test]
    fn lookup_asn_empty_records_yield_reference_empties() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        // GeoLite2-ASN with an empty record reads as ASN "0".
        let asn_db =
            Mmdb::parse(&tree_db_typed("GeoLite2-ASN", 1, 4, &[1, 1], &[])).expect("parse");
        assert_eq!(asn_db.lookup_asn(ip), ("0".to_owned(), String::new()));

        // The ipinfo shape yields empty strings.
        let asn_db = Mmdb::parse(&tree_db_typed(
            "ipinfo generic_asn_free.mmdb",
            1,
            4,
            &[1, 1],
            &[],
        ))
        .expect("parse");
        assert_eq!(asn_db.lookup_asn(ip), (String::new(), String::new()));
    }

    // -- MmdbValue accessors --------------------------------------------------------

    #[test]
    fn value_accessors_match_only_their_own_variant() {
        let map = MmdbValue::Map(vec![("a".to_owned(), MmdbValue::Uint(1))]);
        assert_eq!(map.get_map("a"), Some(&MmdbValue::Uint(1)));
        assert_eq!(map.get_map("b"), None);
        assert_eq!(MmdbValue::Uint(1).get_map("a"), None);
        assert_eq!(MmdbValue::Str("s".to_owned()).as_str(), Some("s"));
        assert_eq!(MmdbValue::Uint(1).as_str(), None);
        assert_eq!(MmdbValue::Uint(7).as_uint(), Some(7));
        assert_eq!(MmdbValue::Str("s".to_owned()).as_uint(), None);
        assert_eq!(
            MmdbValue::Array(vec![MmdbValue::Uint(1)]).as_array(),
            Some(&[MmdbValue::Uint(1)][..])
        );
        assert_eq!(MmdbValue::Array(vec![]).as_array(), Some(&[][..]));
        assert_eq!(MmdbValue::Uint(1).as_array(), None);
    }

    // -- Decoder type arms -----------------------------------------------------------

    /// Decodes the single value at offset 0 of `buffer`.
    fn decode_one(buffer: &[u8]) -> Result<MmdbValue, MmdbError> {
        let mut decoder = Decoder {
            buffer,
            budget: MAX_VALUE_BUDGET,
        };
        decoder.value(0, 0).map(|(value, _)| value)
    }

    #[test]
    fn decoder_fixed_width_types() {
        // float64: control type 3, size 8.
        let mut buffer = vec![0x68];
        buffer.extend_from_slice(&1.5f64.to_be_bytes());
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Float(1.5)));
        // float64 with the wrong size.
        assert_eq!(decode_one(&[0x69, 0x00]), Err(MmdbError::BadSize));
        // float64 with a truncated payload.
        assert_eq!(decode_one(&[0x68]), Err(MmdbError::Truncated));

        // bytes: control type 4.
        assert_eq!(
            decode_one(&[0x83, 1, 2, 3]),
            Ok(MmdbValue::Bytes(vec![1, 2, 3]))
        );

        // uint16: control type 5, size 2.
        assert_eq!(decode_one(&[0xA2, 0x01, 0x00]), Ok(MmdbValue::Uint(256)));
        // uint16 oversized payload.
        assert_eq!(decode_one(&[0xA3, 1, 2, 3]), Err(MmdbError::BadSize));

        // uint32: control type 6.
        assert_eq!(decode_one(&[0xC2, 0x01, 0x02]), Ok(MmdbValue::Uint(0x0102)));

        // float32: extended type 15 (next byte 8), size 4.
        let mut buffer = vec![0x04, 0x08];
        buffer.extend_from_slice(&1.0f32.to_be_bytes());
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Float(1.0)));
        // float32 with the wrong size.
        assert_eq!(decode_one(&[0x05, 0x08]), Err(MmdbError::BadSize));
    }

    #[test]
    fn decoder_extended_types() {
        // uint128: extended type 10 (next byte 3), size 16, big-endian
        // payload accumulation.
        let mut buffer = vec![0x10, 0x03];
        buffer.extend_from_slice(&[0u8; 14]);
        buffer.push(0xAB);
        buffer.push(0xCD);
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Uint(0xABCD)));
        // uint128 oversized size.
        assert_eq!(decode_one(&[0x11, 0x03]), Err(MmdbError::BadSize));
        // uint128 truncated payload.
        assert_eq!(
            decode_one(&[0x10, 0x03, 0x01, 0x02]),
            Err(MmdbError::Truncated)
        );

        // int32: extended type 8 (next byte 1), size 4, two's complement.
        assert_eq!(
            decode_one(&[0x04, 0x01, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok(MmdbValue::Int(-1))
        );
        // int32 oversized size.
        assert_eq!(decode_one(&[0x05, 0x01]), Err(MmdbError::BadSize));

        // bool: extended type 14 (next byte 7); the size bit carries the
        // value.
        assert_eq!(decode_one(&[0x01, 0x07]), Ok(MmdbValue::Bool(true)));
        assert_eq!(decode_one(&[0x00, 0x07]), Ok(MmdbValue::Bool(false)));
        // bool oversized size.
        assert_eq!(decode_one(&[0x02, 0x07]), Err(MmdbError::BadSize));

        // Unknown extended type: next byte 5 resolves to type 12.
        assert_eq!(decode_one(&[0x00, 0x05]), Err(MmdbError::UnknownType(12)));

        // Extended control truncated (no type byte).
        assert_eq!(decode_one(&[0x00]), Err(MmdbError::Truncated));
    }

    #[test]
    fn decoder_array_and_map_shapes() {
        // Array of two strings: extended type 11, size 2.
        let mut buffer = vec![0x02, 0x04];
        buffer.extend_from_slice(&enc_string("a"));
        buffer.extend_from_slice(&enc_string("b"));
        assert_eq!(
            decode_one(&buffer),
            Ok(MmdbValue::Array(vec![
                MmdbValue::Str("a".to_owned()),
                MmdbValue::Str("b".to_owned())
            ]))
        );

        // Map with a duplicate key: the later value replaces the earlier.
        // Both key/value pairs are single-byte strings (control 0x41).
        let buffer = [0xE2, 0x41, b'k', 0x41, b'v', 0x41, b'k', 0x41, b'w'];
        assert_eq!(
            decode_one(&buffer),
            Ok(MmdbValue::Map(vec![(
                "k".to_owned(),
                MmdbValue::Str("w".to_owned())
            )]))
        );
    }

    #[test]
    fn decoder_string_escapes_and_failures() {
        // Size escape 29 (+1 byte).
        let text = "x".repeat(300);
        let buffer = enc_string(&text);
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Str(text)));
        // Size escape 31 (+3 bytes).
        let text = "y".repeat(70_000);
        let buffer = enc_string(&text);
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Str(text)));
        // Escape 29 without its extra byte.
        assert_eq!(decode_one(&[0x5D]), Err(MmdbError::Truncated));
        // String payload truncated.
        assert_eq!(decode_one(&[0x43, b'a']), Err(MmdbError::Truncated));
        // Invalid UTF-8.
        assert_eq!(decode_one(&[0x42, 0xFF, 0xFE]), Err(MmdbError::Utf8));
    }

    #[test]
    fn decoder_pointer_resolution() {
        // 1-byte pointer (size class 0, prefix 0) targeting a string:
        // the target byte follows the control, and the string lives at
        // offset 2.
        let mut buffer = vec![0x20, 0x02];
        buffer.extend_from_slice(&enc_string("p"));
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Str("p".to_owned())));

        // 4-byte pointer: the prefix collapses to zero.
        let mut buffer = vec![0x38, 0, 0, 0, 5];
        buffer.extend_from_slice(&enc_string("q"));
        assert_eq!(decode_one(&buffer), Ok(MmdbValue::Str("q".to_owned())));

        // Pointer past the section end.
        assert_eq!(decode_one(&[0x20, 0x63]), Err(MmdbError::BadPointer));

        // Pointer cycle: the depth guard fires before the budget. The
        // guard permits 513 nested frames (reference parity:
        // maxminddb-golang caps at the same 512), which exceeds the
        // harness thread stack, so the decode runs on a thread with a
        // generous explicit stack.
        let handle = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| decode_one(&[0x20u8, 0x00]))
            .expect("spawn");
        let decoded = handle.join().expect("thread completes");
        assert_eq!(decoded, Err(MmdbError::DepthExceeded));
    }

    #[test]
    fn decoder_value_budget_guard() {
        // The budget check precedes any decoding.
        let mut decoder = Decoder {
            buffer: &[0x40],
            budget: 0,
        };
        assert_eq!(
            decoder.value(0, 0).err(),
            Some(MmdbError::ValueBudgetExceeded)
        );
    }

    #[test]
    fn decoder_key_failure_shapes() {
        // Key that is neither a string nor a pointer chain.
        assert_eq!(
            decode_one(&[0xE1, 0xC1, 0x05, 0x00]),
            Err(MmdbError::BadKey)
        );
        // Key pointer past the section end.
        assert_eq!(
            decode_one(&[0xE1, 0x20, 0x63, 0x41, b'v']),
            Err(MmdbError::BadPointer)
        );
        // Key pointer cycling into itself exceeds the hop cap.
        assert_eq!(decode_one(&[0xE1, 0x20, 0x01]), Err(MmdbError::BadKey));
    }
}
