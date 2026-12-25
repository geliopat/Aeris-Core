//! Typed errors of the RIPS stack core (C.3).
//!
//! Fail-closed posture (D-35): every parsing/validation boundary maps
//! its rejection to a typed variant; no panics on malformed input.
//! Error payloads are `Copy`-friendly primitives or `&'static str`
//! reasons so variants stay `Clone + PartialEq + Eq`.

/// One error type for the whole IP-layer slice; variants are grouped by
/// subsystem so callers can match on a family.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RipsError {
    // ============================ IPv4 ============================
    #[error("ipv4 header too short: need {needed} bytes, have {available}")]
    Ipv4TooShort { needed: usize, available: usize },

    #[error("ipv4 bad version: got {0}, want 4")]
    Ipv4BadVersion(u8),

    #[error("ipv4 header length field {0} (IHL) out of range: header must be 20..=60 bytes")]
    Ipv4BadHeaderLength(u8),

    #[error(
        "ipv4 datagram truncated: header needs {needed} bytes, total length declares {total_len}"
    )]
    Ipv4Truncated { needed: usize, total_len: u16 },

    #[error("ipv4 checksum mismatch: computed {computed:#06x}, field holds {expected:#06x}")]
    Ipv4ChecksumMismatch { computed: u16, expected: u16 },

    #[error("ipv4 option malformed at header offset {offset}: {reason}")]
    Ipv4OptionMalformed { offset: usize, reason: &'static str },

    #[error("ipv4 total length {needed} exceeds the 16-bit header field (C.7d1 encode boundary)")]
    Ipv4TotalLengthOverflow { needed: usize },

    // ============================ IPv6 ============================
    #[error("ipv6 header too short: need {needed} bytes, have {available}")]
    Ipv6TooShort { needed: usize, available: usize },

    #[error("ipv6 bad version: got {0}, want 6")]
    Ipv6BadVersion(u8),

    #[error(
        "ipv6 datagram truncated: payload length declares {payload_len} bytes, have {available}"
    )]
    Ipv6Truncated { payload_len: u16, available: usize },

    #[error("ipv6 payload length {needed} exceeds the 16-bit header field (C.7d1 encode boundary)")]
    Ipv6PayloadLengthOverflow { needed: usize },

    // ==================== IPv6 extension headers ====================
    #[error("ipv6 extension header malformed: {reason}")]
    Ipv6ExtMalformed { reason: &'static str },

    #[error("ipv6 extension header type {0} is not supported by this stack")]
    Ipv6ExtUnsupported(u8),

    // ============================ TCP ============================
    #[error("tcp segment too short: need {needed} bytes, have {available}")]
    TcpTooShort { needed: usize, available: usize },

    #[error(
        "tcp data offset {data_offset} invalid: header must be at least 20 bytes and fit within the {available}-byte segment"
    )]
    TcpBadDataOffset {
        data_offset: usize,
        available: usize,
    },

    // ============================ UDP ============================
    #[error("udp datagram too short: need {needed} bytes, have {available}")]
    UdpTooShort { needed: usize, available: usize },

    // ============================ ICMP ===========================
    #[error(
        "icmp message too short: need {needed} bytes, have {available} (family-specific minimum)"
    )]
    IcmpTooShort { needed: usize, available: usize },

    // ============================ NDP ============================
    #[error("ndp message too short: need {needed} bytes, have {available}")]
    NdpTooShort { needed: usize, available: usize },

    #[error("ndp message type {got} does not match the expected type {want} (RFC 4861)")]
    NdpBadType { got: u8, want: u8 },

    #[error("ndp option type {kind} malformed: {reason}")]
    NdpOptionMalformed { kind: u8, reason: &'static str },

    // ================= checksum maintenance =================
    #[error("checksum address update failed: {reason}")]
    ChecksumAddressUpdate { reason: &'static str },

    // ========================= fragments =========================
    #[error("ipv6 fragment malformed: {reason}")]
    FragmentMalformed { reason: &'static str },

    // ========================= prefixes =========================
    #[error("invalid CIDR prefix: {reason}")]
    InvalidCidr { reason: &'static str },

    // =================== congestion control ===================
    #[error("congestion control config invalid: {reason}")]
    CongestionConfigInvalid { reason: &'static str },

    // ======================= keepalive =========================
    #[error("keepalive config invalid: {reason}")]
    KeepAliveConfigInvalid { reason: &'static str },
}

#[cfg(test)]
mod tests {
    use super::RipsError;

    // Display formatting of every variant is part of the typed-error
    // contract (diagnostics must stay human-readable and stable).
    #[test]
    fn display_covers_every_variant() {
        let cases: Vec<(RipsError, &str)> = vec![
            (
                RipsError::Ipv4TooShort {
                    needed: 20,
                    available: 3,
                },
                "ipv4 header too short: need 20 bytes, have 3",
            ),
            (
                RipsError::Ipv4BadVersion(5),
                "ipv4 bad version: got 5, want 4",
            ),
            (
                RipsError::Ipv4BadHeaderLength(4),
                "ipv4 header length field 4 (IHL) out of range: header must be 20..=60 bytes",
            ),
            (
                RipsError::Ipv4Truncated {
                    needed: 24,
                    total_len: 20,
                },
                "ipv4 datagram truncated: header needs 24 bytes, total length declares 20",
            ),
            (
                RipsError::Ipv4ChecksumMismatch {
                    computed: 0x1234,
                    expected: 0x5678,
                },
                "ipv4 checksum mismatch: computed 0x1234, field holds 0x5678",
            ),
            (
                RipsError::Ipv4OptionMalformed {
                    offset: 22,
                    reason: "length below minimum",
                },
                "ipv4 option malformed at header offset 22: length below minimum",
            ),
            (
                RipsError::Ipv4TotalLengthOverflow { needed: 70_000 },
                "ipv4 total length 70000 exceeds the 16-bit header field (C.7d1 encode boundary)",
            ),
            (
                RipsError::Ipv6TooShort {
                    needed: 40,
                    available: 10,
                },
                "ipv6 header too short: need 40 bytes, have 10",
            ),
            (
                RipsError::Ipv6PayloadLengthOverflow { needed: 70_000 },
                "ipv6 payload length 70000 exceeds the 16-bit header field (C.7d1 encode boundary)",
            ),
            (
                RipsError::Ipv6BadVersion(4),
                "ipv6 bad version: got 4, want 6",
            ),
            (
                RipsError::Ipv6Truncated {
                    payload_len: 100,
                    available: 50,
                },
                "ipv6 datagram truncated: payload length declares 100 bytes, have 50",
            ),
            (
                RipsError::Ipv6ExtMalformed {
                    reason: "truncated extension header",
                },
                "ipv6 extension header malformed: truncated extension header",
            ),
            (
                RipsError::Ipv6ExtUnsupported(50),
                "ipv6 extension header type 50 is not supported by this stack",
            ),
            (
                RipsError::FragmentMalformed {
                    reason: "more-fragment size not a multiple of 8",
                },
                "ipv6 fragment malformed: more-fragment size not a multiple of 8",
            ),
            (
                RipsError::InvalidCidr {
                    reason: "prefix length out of range",
                },
                "invalid CIDR prefix: prefix length out of range",
            ),
            (
                RipsError::TcpTooShort {
                    needed: 20,
                    available: 7,
                },
                "tcp segment too short: need 20 bytes, have 7",
            ),
            (
                RipsError::TcpBadDataOffset {
                    data_offset: 16,
                    available: 20,
                },
                "tcp data offset 16 invalid: header must be at least 20 bytes and fit within the 20-byte segment",
            ),
            (
                RipsError::ChecksumAddressUpdate {
                    reason: "address lengths differ",
                },
                "checksum address update failed: address lengths differ",
            ),
            (
                RipsError::UdpTooShort {
                    needed: 8,
                    available: 5,
                },
                "udp datagram too short: need 8 bytes, have 5",
            ),
            (
                RipsError::IcmpTooShort {
                    needed: 8,
                    available: 6,
                },
                "icmp message too short: need 8 bytes, have 6 (family-specific minimum)",
            ),
            (
                RipsError::NdpTooShort {
                    needed: 24,
                    available: 20,
                },
                "ndp message too short: need 24 bytes, have 20",
            ),
            (
                RipsError::NdpBadType {
                    got: 136,
                    want: 135,
                },
                "ndp message type 136 does not match the expected type 135 (RFC 4861)",
            ),
            (
                RipsError::NdpOptionMalformed {
                    kind: 3,
                    reason: "zero-valued length field",
                },
                "ndp option type 3 malformed: zero-valued length field",
            ),
            (
                RipsError::CongestionConfigInvalid {
                    reason: "mss must be >= 1",
                },
                "congestion control config invalid: mss must be >= 1",
            ),
            (
                RipsError::KeepAliveConfigInvalid {
                    reason: "interval must be >= 1ns",
                },
                "keepalive config invalid: interval must be >= 1ns",
            ),
        ];
        for (err, want) in cases {
            assert_eq!(err.to_string(), want);
            // Debug must render too (diagnostics logging contract).
            let dbg = format!("{err:?}");
            assert!(!dbg.is_empty());
        }
    }

    // Variants stay equality-comparable (typed-error contract for tests).
    #[test]
    fn variants_are_clone_and_eq() {
        let a = RipsError::Ipv4BadVersion(4);
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, RipsError::Ipv4BadVersion(5));
    }
}
