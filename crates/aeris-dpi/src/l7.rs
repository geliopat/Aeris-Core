//! L7 protocol/payload identification — parity with `protocol.c` /
//! `protocol.h` @ `b2be05b5b98` (name tables, bit-mask matching).
//!
//! Mask semantics (parity `l7_proto_match` / `l7_payload_match`):
//! mask `0` (`ALL`) matches everything; a set bit matches that exact
//! protocol; the `KNOWN` bit additionally matches every protocol with
//! a discriminant greater than `KNOWN` and less than `LAST`.

use crate::error::DpiError;

/// L7 protocol (`--filter-l7=`), parity `t_l7proto` / `l7proto_name[]`.
///
/// `Default` = `All` (0): the reference memsets `t_ctrack`, so a fresh
/// track carries `l7proto = 0 = L7_ALL` (protocol.h:9-10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum L7Proto {
    #[default]
    All = 0,
    Unknown = 1,
    Known = 2,
    Http = 3,
    Tls = 4,
    Dtls = 5,
    Quic = 6,
    Wireguard = 7,
    Dht = 8,
    Discord = 9,
    Stun = 10,
    Xmpp = 11,
    Dns = 12,
    Mtproto = 13,
    Bt = 14,
    UtpBt = 15,
}

/// L7 payload type (`--payload=`, `--payload-disable=`,
/// `--reasm-disable=`), parity `t_l7payload` / `l7payload_name[]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum L7Payload {
    All = 0,
    Unknown = 1,
    Empty = 2,
    Known = 3,
    Ipv4 = 4,
    Ipv6 = 5,
    Icmp = 6,
    HttpReq = 7,
    HttpReply = 8,
    TlsClientHello = 9,
    TlsServerHello = 10,
    DtlsClientHello = 11,
    DtlsServerHello = 12,
    QuicInitial = 13,
    WireguardInitiation = 14,
    WireguardResponse = 15,
    WireguardCookie = 16,
    WireguardKeepalive = 17,
    WireguardData = 18,
    Dht = 19,
    DiscordIpDiscovery = 20,
    Stun = 21,
    XmppStream = 22,
    XmppStarttls = 23,
    XmppProceed = 24,
    XmppFeatures = 25,
    DnsQuery = 26,
    DnsResponse = 27,
    MtprotoInitial = 28,
    BtHandshake = 29,
    UtpBtHandshake = 30,
}

/// Parity `L7P_NONE == L7P_LAST == 31`: the default
/// `payload_disable`/`reasm_disable` bit is `1 << 31`.
pub const L7P_NONE_INDEX: u32 = 31;
/// Parity `init_params`: `payload_disable = reasm_payload_disable =
/// 1ULL << L7P_NONE`.
pub const PAYLOAD_DISABLE_DEFAULT: u64 = 1 << L7P_NONE_INDEX;

/// Name tables (verbatim order/strings of `l7proto_name[]` /
/// `l7payload_name[]`).
pub const L7PROTO_NAMES: [&str; 16] = [
    "all",
    "unknown",
    "known",
    "http",
    "tls",
    "dtls",
    "quic",
    "wireguard",
    "dht",
    "discord",
    "stun",
    "xmpp",
    "dns",
    "mtproto",
    "bt",
    "utp_bt",
];
pub const L7PAYLOAD_NAMES: [&str; 31] = [
    "all",
    "unknown",
    "empty",
    "known",
    "ipv4",
    "ipv6",
    "icmp",
    "http_req",
    "http_reply",
    "tls_client_hello",
    "tls_server_hello",
    "dtls_client_hello",
    "dtls_server_hello",
    "quic_initial",
    "wireguard_initiation",
    "wireguard_response",
    "wireguard_cookie",
    "wireguard_keepalive",
    "wireguard_data",
    "dht",
    "discord_ip_discovery",
    "stun",
    "xmpp_stream",
    "xmpp_starttls",
    "xmpp_proceed",
    "xmpp_features",
    "dns_query",
    "dns_response",
    "mtproto_initial",
    "bt_handshake",
    "utp_bt_handshake",
];

impl L7Proto {
    fn from_index(i: u8) -> Option<Self> {
        Some(match i {
            0 => Self::All,
            1 => Self::Unknown,
            2 => Self::Known,
            3 => Self::Http,
            4 => Self::Tls,
            5 => Self::Dtls,
            6 => Self::Quic,
            7 => Self::Wireguard,
            8 => Self::Dht,
            9 => Self::Discord,
            10 => Self::Stun,
            11 => Self::Xmpp,
            12 => Self::Dns,
            13 => Self::Mtproto,
            14 => Self::Bt,
            15 => Self::UtpBt,
            _ => return None,
        })
    }
    pub fn from_name(name: &str) -> Option<Self> {
        L7PROTO_NAMES
            .iter()
            .position(|n| *n == name)
            .and_then(|i| Self::from_index(i as u8))
    }
    pub fn as_str(self) -> &'static str {
        L7PROTO_NAMES[self as usize]
    }
    /// Parity `L7_LAST` (exclusive upper bound of the known-set match).
    const LAST: u8 = 16;
    /// Parity `L7_KNOWN`.
    const KNOWN: u8 = 2;
}

impl L7Payload {
    fn from_index(i: u8) -> Option<Self> {
        Some(match i {
            0 => Self::All,
            1 => Self::Unknown,
            2 => Self::Empty,
            3 => Self::Known,
            4 => Self::Ipv4,
            5 => Self::Ipv6,
            6 => Self::Icmp,
            7 => Self::HttpReq,
            8 => Self::HttpReply,
            9 => Self::TlsClientHello,
            10 => Self::TlsServerHello,
            11 => Self::DtlsClientHello,
            12 => Self::DtlsServerHello,
            13 => Self::QuicInitial,
            14 => Self::WireguardInitiation,
            15 => Self::WireguardResponse,
            16 => Self::WireguardCookie,
            17 => Self::WireguardKeepalive,
            18 => Self::WireguardData,
            19 => Self::Dht,
            20 => Self::DiscordIpDiscovery,
            21 => Self::Stun,
            22 => Self::XmppStream,
            23 => Self::XmppStarttls,
            24 => Self::XmppProceed,
            25 => Self::XmppFeatures,
            26 => Self::DnsQuery,
            27 => Self::DnsResponse,
            28 => Self::MtprotoInitial,
            29 => Self::BtHandshake,
            30 => Self::UtpBtHandshake,
            _ => return None,
        })
    }
    pub fn from_name(name: &str) -> Option<Self> {
        L7PAYLOAD_NAMES
            .iter()
            .position(|n| *n == name)
            .and_then(|i| Self::from_index(i as u8))
    }
    pub fn as_str(self) -> &'static str {
        L7PAYLOAD_NAMES[self as usize]
    }
    /// Parity `L7P_LAST` (exclusive upper bound).
    const LAST: u8 = 31;
    /// Parity `L7P_KNOWN`.
    const KNOWN: u8 = 3;
}

/// Bit-mask over [`L7Proto`] (parity `filter_l7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct L7Mask(pub u64);

impl L7Mask {
    /// Parity `L7_ALL == 0`: mask zero matches everything.
    pub const ALL: Self = Self(0);

    /// Parity `parse_l7_list`: comma-separated names; `all` resets
    /// the mask to zero and stops parsing (parity `break`); an empty
    /// element (including a trailing comma) is an error.
    pub fn parse_list(option: &'static str, s: &str) -> Result<Self, DpiError> {
        let mut mask = 0u64;
        for item in s.split(',') {
            match L7Proto::from_name(item) {
                Some(L7Proto::All) => {
                    mask = 0;
                    break;
                }
                Some(p) => mask |= 1 << (p as u8),
                None => {
                    return Err(DpiError::InvalidValue {
                        option,
                        value: s.to_owned(),
                        reason: "l7 protocol name",
                    });
                }
            }
        }
        Ok(Self(mask))
    }

    pub fn is_all(self) -> bool {
        self.0 == 0
    }

    /// Parity `l7_proto_match`.
    pub fn matches_proto(self, p: L7Proto) -> bool {
        if self.is_all() {
            return true;
        }
        let idx = p as u8;
        if self.0 & (1 << idx) != 0 {
            return true;
        }
        self.0 & (1 << L7Proto::KNOWN) != 0 && idx > L7Proto::KNOWN && idx < L7Proto::LAST
    }
}

/// Bit-mask over [`L7Payload`] (parity `payload_type`,
/// `params.payload_disable`, `params.reasm_payload_disable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct L7PMask(pub u64);

impl L7PMask {
    /// Parity `L7P_ALL == 0`.
    pub const ALL: Self = Self(0);

    /// Parity `parse_l7p_list`: comma-separated names; `all` resets
    /// the mask to zero and stops.
    pub fn parse_list(option: &'static str, s: &str) -> Result<Self, DpiError> {
        let mut mask = 0u64;
        for item in s.split(',') {
            match L7Payload::from_name(item) {
                Some(L7Payload::All) => {
                    mask = 0;
                    break;
                }
                Some(p) => mask |= 1 << (p as u8),
                None => {
                    return Err(DpiError::InvalidValue {
                        option,
                        value: s.to_owned(),
                        reason: "l7 payload name",
                    });
                }
            }
        }
        Ok(Self(mask))
    }

    pub fn is_all(self) -> bool {
        self.0 == 0
    }

    /// Parity `l7_payload_match`.
    pub fn matches_payload(self, p: L7Payload) -> bool {
        if self.is_all() {
            return true;
        }
        let idx = p as u8;
        if self.0 & (1 << idx) != 0 {
            return true;
        }
        self.0 & (1 << L7Payload::KNOWN) != 0 && idx > L7Payload::KNOWN && idx < L7Payload::LAST
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_name_tables_parity() {
        assert_eq!(L7Proto::from_name("mtproto"), Some(L7Proto::Mtproto));
        assert_eq!(L7Proto::from_name("utp_bt"), Some(L7Proto::UtpBt));
        assert_eq!(L7Proto::from_name("all"), Some(L7Proto::All));
        assert_eq!(L7Proto::from_name(""), None);
        assert_eq!(L7Proto::from_name("HTTP"), None); // exact-case parity
        assert_eq!(
            L7Payload::from_name("discord_ip_discovery"),
            Some(L7Payload::DiscordIpDiscovery)
        );
        assert_eq!(
            L7Payload::from_name("quic_initial"),
            Some(L7Payload::QuicInitial)
        );
        assert_eq!(L7PAYLOAD_NAMES.len(), 31);
        assert_eq!(L7P_NONE_INDEX, 31);
        assert_eq!(PAYLOAD_DISABLE_DEFAULT, 1u64 << 31);
    }

    #[test]
    fn mask_parse_all_resets_and_stops() {
        // parity: `all` zeroes the mask and breaks the loop
        let m = L7Mask::parse_list("--filter-l7", "http,all,tls").unwrap();
        assert_eq!(m, L7Mask::ALL);
        assert!(m.is_all());
        let m = L7Mask::parse_list("--filter-l7", "discord,stun").unwrap();
        assert_eq!(m.0, (1 << 9) | (1 << 10));
    }

    #[test]
    fn mask_parse_rejects_empty_elements() {
        assert!(L7Mask::parse_list("--filter-l7", "").is_err());
        assert!(L7Mask::parse_list("--filter-l7", "http,").is_err());
        assert!(L7Mask::parse_list("--filter-l7", "http,unknownx").is_err());
        assert!(L7PMask::parse_list("--payload", "tls_client_hello,").is_err());
    }

    #[test]
    fn mask_match_known_semantics() {
        // parity l7_proto_match: KNOWN bit matches all protos above KNOWN
        let known = L7Mask::parse_list("--filter-l7", "known").unwrap();
        assert!(known.matches_proto(L7Proto::Http));
        assert!(known.matches_proto(L7Proto::UtpBt));
        assert!(!known.matches_proto(L7Proto::Unknown));
        assert!(!known.matches_proto(L7Proto::All));
        let exact = L7Mask::parse_list("--filter-l7", "discord").unwrap();
        assert!(exact.matches_proto(L7Proto::Discord));
        assert!(!exact.matches_proto(L7Proto::Stun));
        let all = L7Mask::ALL;
        assert!(all.matches_proto(L7Proto::Dns));
        // payload mask parity
        let pm = L7PMask::parse_list("--payload", "quic_initial,tls_client_hello").unwrap();
        assert!(pm.matches_payload(L7Payload::QuicInitial));
        assert!(pm.matches_payload(L7Payload::TlsClientHello));
        assert!(!pm.matches_payload(L7Payload::Stun));
    }
}
