//! Адреса AnyTLS: сериализация целевого адреса стрима и адресов UoT-датаграмм.
//!
//! В протоколе ДВА семейства байтов адреса (кросс-сверка mihomo `af0c8cd6`
//! + anytls-go `fd6167a` + `metacubex/sing@v0.5.9`):
//!
//! 1. **SocksaddrSerializer** (sing-box `common/metadata/socksaddr.go`,
//!    стандартный SOCKS5-плейт) — целевой адрес стрима (первый PSH после
//!    SYN) и поле `Destination` UoT-запроса:
//!    `0x01`=IPv4(4) / `0x04`=IPv6(16) / `0x03`=FQDN(u8-длина ≤255), затем
//!    порт BE u16.
//! 2. **uot AddrParser** (`metacubex/sing@v0.5.9 common/uot/protocol.go`) —
//!    податаграммные адреса UoT v2: `0x00`=IPv4 / `0x01`=IPv6 /
//!    `0x02`=FQDN(u8-длина), затем порт BE u16.
//!
//! Формат тела FQDN — SOCKS-string (u8-длина + UTF-8 байты,
//! `WriteSocksString`): длина считается В БАЙТАХ, не в символах.
//!
//! Отклонение (документировано): sing-box не валидирует символьный набор
//! домена (только длину ≤255); мы сохраняем паритет (парсер на приёме
//! длина-ограничен, конструктор — длина+непустота), символьные ограничения
//! — забота прикладного слоя (SOCKS5-запрос уже валидирован).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Error, ErrorKind, Result};

/// Максимальная длина сериализованного адреса: тег(1) + u8-длина(1) +
/// домен(255) + порт(2).
pub const MAX_ADDRESS_LEN: usize = 1 + 1 + 255 + 2;

/// UoT v2: магический FQDN-адрес назначения UDP-ассоциации
/// (`metacubex/sing common/uot/protocol.go` `MagicAddress`).
pub const UOT_V2_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
/// UoT v1 (legacy): `sp.udp-over-tcp.arpa` (поддерживается серверами,
/// но mihomo-клиент использует только v2 — [`uot_request_destination`]
/// по умолчанию v2).
pub const UOT_V1_MAGIC: &str = "sp.udp-over-tcp.arpa";

/// Семейство байтов адреса (см. доку модуля).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyScheme {
    /// SocksaddrSerializer (sing-box стандарт): 0x01 IPv4 / 0x04 IPv6 /
    /// 0x03 FQDN.
    Socksaddr,
    /// uot AddrParser: 0x00 IPv4 / 0x01 IPv6 / 0x02 FQDN.
    Uot,
}

impl FamilyScheme {
    #[must_use]
    fn ipv4_byte(self) -> u8 {
        match self {
            Self::Socksaddr => 0x01,
            Self::Uot => 0x00,
        }
    }
    #[must_use]
    fn ipv6_byte(self) -> u8 {
        match self {
            Self::Socksaddr => 0x04,
            Self::Uot => 0x01,
        }
    }
    #[must_use]
    fn fqdn_byte(self) -> u8 {
        match self {
            Self::Socksaddr => 0x03,
            Self::Uot => 0x02,
        }
    }
    fn family_from_u8(self, b: u8) -> Result<FamilyOf> {
        match (self, b) {
            (Self::Socksaddr, 0x01) | (Self::Uot, 0x00) => Ok(FamilyOf::Ipv4),
            (Self::Socksaddr, 0x04) | (Self::Uot, 0x01) => Ok(FamilyOf::Ipv6),
            (Self::Socksaddr, 0x03) | (Self::Uot, 0x02) => Ok(FamilyOf::Fqdn),
            _ => Err(Error::with_context(
                ErrorKind::InvalidFrame,
                "unknown address family byte",
                format!("{b:#04x}"),
            )),
        }
    }
}

/// Разобранное семейство адреса (внутренний AUX-тип декодера).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FamilyOf {
    Ipv4,
    Ipv6,
    Fqdn,
}

/// Decoded/encoded network address (адрес + порт; порт 0 допустим только
/// для магического UoT-назначения, konstruруется [`uot_request_destination`]).
///
/// Домен хранится БЕЗ префикса длины (байт длины — только на wire);
/// конструктор [`Address::domain`] валидирует непустоту + 255 байт.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// Домен: UTF-8 байты имени (≤255) + порт.
    Domain { name: Vec<u8>, port: u16 },
    /// IPv4 (4 байта) + порт.
    Ipv4([u8; 4], u16),
    /// IPv6 (16 байт) + порт.
    Ipv6([u8; 16], u16),
}

impl Address {
    /// Construct a domain address; fail-closed на пустом имени или длине
    /// > 255 байт (u8-префикс на wire).
    pub fn domain(name: impl Into<Vec<u8>>, port: u16) -> Result<Self> {
        let name = name.into();
        if name.is_empty() || name.len() > u8::MAX as usize {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "domain name empty or longer than 255 bytes",
            ));
        }
        Ok(Self::Domain { name, port })
    }

    /// Construct an IPv4 address.
    #[must_use]
    pub fn ipv4(octets: [u8; 4], port: u16) -> Self {
        Self::Ipv4(octets, port)
    }

    /// Construct an IPv6 address.
    #[must_use]
    pub fn ipv6(octets: [u8; 16], port: u16) -> Self {
        Self::Ipv6(octets, port)
    }

    /// Порт адреса.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Domain { port, .. } | Self::Ipv4(_, port) | Self::Ipv6(_, port) => *port,
        }
    }

    /// Encoded size in bytes (fail-closed: домен > 255 байт — конструктор
    /// [`Address::domain`] уже отсекает; проверка — защита от прямого
    /// конструирования variant'ом).
    pub fn encoded_len(&self) -> Result<usize> {
        Ok(match self {
            Self::Ipv4(_, _) => 1 + 4 + 2,
            Self::Ipv6(_, _) => 1 + 16 + 2,
            Self::Domain { name, .. } => {
                if name.len() > u8::MAX as usize {
                    return Err(Error::new(
                        ErrorKind::InvalidAddress,
                        "domain name longer than 255 bytes",
                    ));
                }
                1 + 1 + name.len() + 2
            }
        })
    }

    /// Encode into `out` (достаточно [`MAX_ADDRESS_LEN`] байт); возвращает
    /// число записанных байт.
    pub fn encode(&self, out: &mut [u8], scheme: FamilyScheme) -> Result<usize> {
        let len = self.encoded_len()?;
        if out.len() < len {
            return Err(Error::new(
                ErrorKind::InvalidFrame,
                "address buffer too small",
            ));
        }
        match self {
            Self::Ipv4(octets, port) => {
                out[0] = scheme.ipv4_byte();
                out[1..5].copy_from_slice(octets);
                out[5..7].copy_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(octets, port) => {
                out[0] = scheme.ipv6_byte();
                out[1..17].copy_from_slice(octets);
                out[17..19].copy_from_slice(&port.to_be_bytes());
            }
            Self::Domain { name, port } => {
                out[0] = scheme.fqdn_byte();
                // J (D-54 б3 с2): ветка отказа try_from недостижима — encode()
                // ВЫЗЫВАЕТ encoded_len()? ПЕРЕД печатью (тот же условию:
                // name.len() > 255 уже вернул Err там).
                out[1] = u8::try_from(name.len()).map_err(|_| {
                    Error::new(
                        ErrorKind::InvalidAddress,
                        "domain name longer than 255 bytes",
                    )
                })?;
                out[2..2 + name.len()].copy_from_slice(name);
                let p = 2 + name.len();
                out[p..p + 2].copy_from_slice(&port.to_be_bytes());
            }
        }
        Ok(len)
    }

    /// Encode into a fresh Vec.
    pub fn to_bytes(&self, scheme: FamilyScheme) -> Result<Vec<u8>> {
        let len = self.encoded_len()?;
        let mut out = vec![0u8; len];
        let n = self.encode(&mut out, scheme)?;
        out.truncate(n);
        Ok(out)
    }

    /// Decode from the head of `bytes` (возвращает адрес + число
    /// потреблённых байт).
    pub fn decode(bytes: &[u8], scheme: FamilyScheme) -> Result<(Self, usize)> {
        let family_byte = *bytes
            .first()
            .ok_or_else(|| Error::new(ErrorKind::Truncated, "address: missing family byte"))?;
        let family = scheme.family_from_u8(family_byte)?;
        match family {
            FamilyOf::Ipv4 => {
                if bytes.len() < 1 + 4 + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "address: ipv4 truncated"));
                }
                let mut octets = [0u8; 4];
                octets.copy_from_slice(&bytes[1..5]);
                let port = u16::from_be_bytes([bytes[5], bytes[6]]);
                Ok((Self::Ipv4(octets, port), 7))
            }
            FamilyOf::Ipv6 => {
                if bytes.len() < 1 + 16 + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "address: ipv6 truncated"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[1..17]);
                let port = u16::from_be_bytes([bytes[17], bytes[18]]);
                Ok((Self::Ipv6(octets, port), 19))
            }
            FamilyOf::Fqdn => {
                if bytes.len() < 2 {
                    return Err(Error::new(
                        ErrorKind::Truncated,
                        "address: fqdn len truncated",
                    ));
                }
                let name_len = bytes[1] as usize;
                if bytes.len() < 2 + name_len + 2 {
                    return Err(Error::new(ErrorKind::Truncated, "address: fqdn truncated"));
                }
                let name = bytes[2..2 + name_len].to_vec();
                let port = u16::from_be_bytes([bytes[2 + name_len], bytes[3 + name_len]]);
                Ok((Self::Domain { name, port }, 2 + name_len + 2))
            }
        }
    }

    /// Display-форма (диагностика; НЕ секрет).
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Ipv4(o, p) => format!("{}.{}.{}.{}:{p}", o[0], o[1], o[2], o[3]),
            Self::Ipv6(o, p) => {
                let ip = Ipv6Addr::from(*o);
                format!("[{ip}]:{p}")
            }
            Self::Domain { name, port } => {
                format!("{}:{port}", String::from_utf8_lossy(name))
            }
        }
    }
}

/// UoT v2: назначение UDP-ассоциации — магический FQDN, порт 0
/// (`uot.RequestDestination(2)`; mihomo `ListenPacketContext` пишет его
/// как SocksAddr первого PSH стрима).
#[must_use]
pub fn uot_request_destination() -> Address {
    // Порт 0: магическое назначение не имеет порта (семантика
    // `M.Socksaddr{Fqdn: MagicAddress}` — IsValid по FQDN, порт пишется
    // нулевым).
    Address::Domain {
        name: UOT_V2_MAGIC.as_bytes().to_vec(),
        port: 0,
    }
}

/// Parse a `host:port` строку назначения.
///
/// Конвенция (прецедент среза E): IPv6 — скобочная нотация (`[::1]:80`);
/// IPv4 — точечная запись; всё остальное — домен (UTF-8, ≤255 байт).
/// Порт — `1..=65535` (fail-closed; 0 и нечисловые — ошибка; порт 0
/// допустим ТОЛЬКО для внутреннего магического UoT-назначения). Голый
/// IPv6 без скобок НЕ поддерживается (двусмысленность с доменом) —
/// ошибка (прецедент: net.SplitHostPort mihomo/Go).
pub fn parse_host_port(s: &str) -> Result<Address> {
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| Error::new(ErrorKind::InvalidAddress, "host:port missing ':'"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidAddress, "port out of range"))?;
    if port == 0 {
        return Err(Error::new(ErrorKind::InvalidAddress, "port zero"));
    }
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        let ip: Ipv6Addr = inner
            .parse()
            .map_err(|_| Error::new(ErrorKind::InvalidAddress, "invalid IPv6 literal"))?;
        return Ok(Address::Ipv6(ip.octets(), port));
    }
    if host.contains(':') {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "bare IPv6 requires bracket notation",
        ));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Address::Ipv4(ip.octets(), port));
    }
    Address::domain(host.as_bytes().to_vec(), port)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socksaddr_family_bytes_match_sing_box() {
        // sing-box common/metadata/socksaddr.go: 0x01 IPv4 / 0x04 IPv6 /
        // 0x03 FQDN.
        let v4 = Address::ipv4([192, 0, 2, 1], 443);
        assert_eq!(
            v4.to_bytes(FamilyScheme::Socksaddr).unwrap(),
            vec![0x01, 192, 0, 2, 1, 0x01, 0xBB]
        );
        let dom = Address::domain("example.com", 80).unwrap();
        assert_eq!(
            dom.to_bytes(FamilyScheme::Socksaddr).unwrap(),
            vec![
                0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0, 80
            ]
        );
    }

    #[test]
    fn uot_family_bytes_differs_from_socksaddr() {
        // metacubex/sing common/uot/protocol.go AddrParser: 0x00 IPv4 /
        // 0x01 IPv6 / 0x02 FQDN — ДРУГОЕ семейство, чем у стрим-адреса.
        let v4 = Address::ipv4([10, 0, 0, 1], 53);
        assert_eq!(
            v4.to_bytes(FamilyScheme::Uot).unwrap(),
            vec![0x00, 10, 0, 0, 1, 0, 53]
        );
        let dom = Address::domain("a.b", 5353).unwrap();
        assert_eq!(
            dom.to_bytes(FamilyScheme::Uot).unwrap(),
            vec![0x02, 3, b'a', b'.', b'b', 0x14, 0xE9] // 5353 = 0x14E9
        );
    }

    #[test]
    fn roundtrip_all_families_both_schemes() {
        let addrs = vec![
            Address::ipv4([1, 2, 3, 4], 80),
            Address::ipv6([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443),
            Address::domain("длинный.домен.пример", 8080).unwrap(), // UTF-8 > ASCII
            Address::domain("x", 1).unwrap(),
        ];
        for scheme in [FamilyScheme::Socksaddr, FamilyScheme::Uot] {
            for a in &addrs {
                let bytes = a.to_bytes(scheme).unwrap();
                let (decoded, n) = Address::decode(&bytes, scheme).unwrap();
                assert_eq!(n, bytes.len());
                assert_eq!(decoded, *a);
            }
        }
    }

    #[test]
    fn ipv6_socksaddr_wire() {
        let a = Address::ipv6([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443);
        let bytes = a.to_bytes(FamilyScheme::Socksaddr).unwrap();
        assert_eq!(bytes[0], 0x04);
        assert_eq!(bytes.len(), 19);
    }

    #[test]
    fn domain_length_limits() {
        assert!(Address::domain("", 80).is_err());
        assert!(Address::domain(vec![0u8; 256], 80).is_err());
        assert!(Address::domain(vec![b'a'; 255], 80).is_ok());
    }

    #[test]
    fn truncated_inputs_fail_closed() {
        assert!(Address::decode(&[], FamilyScheme::Socksaddr).is_err());
        assert!(Address::decode(&[0x01, 1, 2], FamilyScheme::Socksaddr).is_err()); // ipv4 truncated
        assert!(Address::decode(&[0x09], FamilyScheme::Socksaddr).is_err()); // unknown family
        assert!(Address::decode(&[0x03, 5, b'a', b'b'], FamilyScheme::Socksaddr).is_err()); // fqdn truncated
    }

    #[test]
    fn parse_host_port_conventions() {
        // IPv4.
        assert_eq!(
            parse_host_port("192.0.2.1:443").unwrap(),
            Address::ipv4([192, 0, 2, 1], 443)
        );
        // Домен.
        assert_eq!(
            parse_host_port("example.com:80").unwrap(),
            Address::domain("example.com", 80).unwrap()
        );
        // Скобочный IPv6.
        let v6 = parse_host_port("[2001:db8::1]:8080").unwrap();
        assert!(matches!(v6, Address::Ipv6(_, 8080)));
        // Голый IPv6 — ошибка (двусмысленность).
        assert!(parse_host_port("2001:db8::1:80").is_err());
        // Порт 0 / нечисловой / отсутствует — ошибки.
        assert!(parse_host_port("example.com:0").is_err());
        assert!(parse_host_port("example.com:http").is_err());
        assert!(parse_host_port("example.com").is_err());
        assert!(parse_host_port("example.com:99999").is_err());
    }

    #[test]
    fn uot_magic_destination() {
        let dest = uot_request_destination();
        assert_eq!(dest.port(), 0);
        match &dest {
            Address::Domain { name, .. } => assert_eq!(name, UOT_V2_MAGIC.as_bytes()),
            _ => panic!("expected domain"),
        }
        // wire: 0x03 + u8(23) + magic + порт 0 (семантика
        // M.Socksaddr{Fqdn: MagicAddress} в mihomo ListenPacketContext).
        let bytes = dest.to_bytes(FamilyScheme::Socksaddr).unwrap();
        assert_eq!(bytes[0], 0x03);
        assert_eq!(bytes[1], 23);
        assert_eq!(&bytes[2..25], UOT_V2_MAGIC.as_bytes());
        assert_eq!(&bytes[25..27], &[0, 0]);
    }

    #[test]
    fn display_forms() {
        assert_eq!(
            Address::ipv4([192, 0, 2, 1], 443).display(),
            "192.0.2.1:443"
        );
        assert_eq!(
            Address::domain("example.com", 80).unwrap().display(),
            "example.com:80"
        );
        // IPv6 — скобочная нотация (паритет parse_host_port).
        // 2001:0db8::1 = 20 01 0d b8 + 10 нулей + 01.
        let v6 = Address::ipv6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443,
        );
        assert_eq!(v6.display(), "[2001:db8::1]:443");
    }

    #[test]
    fn encode_buffer_too_small_fails() {
        // Граница: буфер меньше закодированной длины — ошибка, не паника.
        let a = Address::ipv4([1, 2, 3, 4], 80);
        let mut out = vec![0u8; 6]; // нужно 7.
        assert!(a.encode(&mut out, FamilyScheme::Socksaddr).is_err());
        let mut out = vec![0u8; 7]; // ровно — ок.
        assert_eq!(a.encode(&mut out, FamilyScheme::Socksaddr).unwrap(), 7);
        // IPv6-граница.
        let v6 = Address::ipv6([0u8; 16], 1);
        let mut out = vec![0u8; 18]; // нужно 19.
        assert!(v6.encode(&mut out, FamilyScheme::Uot).is_err());
    }

    #[test]
    fn encoded_len_domain_overflow_direct_construction() {
        // Variant-конструирование обходит валидацию конструктора —
        // encoded_len обязан отказательно отработать (защита от прямого
        // конструирования, доку метода).
        let big = Address::Domain {
            name: vec![b'a'; 256],
            port: 80,
        };
        assert!(big.encoded_len().is_err());
        // J (D-54 б3 с2): ветка u8::try_from в encode() недостижима —
        // encoded_len() уже отказал выше по тому же условию.
        assert!(big.to_bytes(FamilyScheme::Socksaddr).is_err());
    }

    #[test]
    fn domain_255_bytes_encodes_fits_u8() {
        // Граница: ровно 255 — максимум u8-префикса.
        let a = Address::domain(vec![b'z'; 255], 65535).unwrap();
        assert_eq!(a.encoded_len().unwrap(), 1 + 1 + 255 + 2);
        let bytes = a.to_bytes(FamilyScheme::Socksaddr).unwrap();
        assert_eq!(bytes.len(), 259);
        assert_eq!(bytes[1], 255);
        assert_eq!(&bytes[257..], &[0xFF, 0xFF]);
        let (decoded, n) = Address::decode(&bytes, FamilyScheme::Socksaddr).unwrap();
        assert_eq!(n, 259);
        assert_eq!(decoded, a);
    }

    #[test]
    fn decode_ipv6_truncated_and_unknown_family_uot() {
        // IPv6: тег верный, тела не хватает — Truncated.
        assert!(Address::decode(&[0x04, 1, 2, 3], FamilyScheme::Socksaddr).is_err());
        // Uot-семейство: свои теги (0x00/0x01/0x02); чужой байт — ошибка.
        assert!(Address::decode(&[0x01, 0], FamilyScheme::Uot).is_err()); // 0x01 в Uot = IPv6, усечён
        assert!(Address::decode(&[0x03], FamilyScheme::Uot).is_err()); // 0x03 — Socksaddr-тег, в Uot неизвестен
        // FQDN в Uot: только тег без байта длины — Truncated.
        assert!(Address::decode(&[0x02], FamilyScheme::Uot).is_err());
    }

    #[test]
    fn decode_fqdn_zero_length_name() {
        // Граница: длина 0 — валидный (хотя пустой и неконструируемый)
        // wire-адрес: декодер обязан вернуть его без паники.
        let bytes = [0x03u8, 0x00, 0x1F, 0x90]; // FQDN("") + порт 8080
        let (addr, n) = Address::decode(&bytes, FamilyScheme::Socksaddr).unwrap();
        assert_eq!(n, 4);
        assert_eq!(
            addr,
            Address::Domain {
                name: vec![],
                port: 8080
            }
        );
        // J (D-54 б3 с2): конструктор такой адрес не создаёт (пустое имя
        // — ошибка) — ветка декодера защитная.
    }

    #[test]
    fn parse_host_port_ipv6_edge_cases() {
        // Скобки есть, тело — не IPv6 — ошибка.
        assert!(parse_host_port("[not-an-ip]:80").is_err());
        // Пустые скобки.
        assert!(parse_host_port("[]:80").is_err());
        // IPv6 в скобках + порт 65535 — граница.
        let v6 = parse_host_port("[::1]:65535").unwrap();
        assert_eq!(v6.port(), 65535);
        //IPv4-границы: 255.255.255.255 ок; 256-октет — домен (не IPv4).
        assert!(parse_host_port("255.255.255.255:1").is_ok());
        assert!(matches!(
            parse_host_port("256.0.0.1:1").unwrap(),
            Address::Domain { .. }
        ));
        // Нечисловой/дробный порт — ошибка (u16 parse строгий).
        // (Ведущий '+' Rust принимает — это NOT ошибка, не тестируем.)
        assert!(parse_host_port("example.com: 80").is_err());
        assert!(parse_host_port("example.com:80x").is_err());
        assert!(parse_host_port("example.com:8.0").is_err());
    }

    #[test]
    fn port_accessor_all_families() {
        assert_eq!(Address::ipv4([1, 2, 3, 4], 100).port(), 100);
        assert_eq!(Address::ipv6([0u8; 16], 200).port(), 200);
        assert_eq!(Address::domain("a", 300).unwrap().port(), 300);
    }

    #[test]
    fn encode_exact_bytes_both_schemes() {
        // Точная байтовая раскладка IPv6 в обеих схемах (кросс-сверка
        // тегов 0x04/0x01 и порядка порт-BE-в-хвосте).
        let octets = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let a = Address::ipv6(octets, 0x1234);
        let socks = a.to_bytes(FamilyScheme::Socksaddr).unwrap();
        assert_eq!(socks[0], 0x04);
        assert_eq!(&socks[1..17], &octets[..]);
        assert_eq!(&socks[17..], &[0x12, 0x34]);
        let uot = a.to_bytes(FamilyScheme::Uot).unwrap();
        assert_eq!(uot[0], 0x01);
        assert_eq!(&uot[17..], &[0x12, 0x34]);
    }
}
