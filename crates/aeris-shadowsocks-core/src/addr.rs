//! Addr-кодек классического Shadowsocks (SOCKS5-стиль) — паритет
//! Xray `addrParser` (`proxy/shadowsocks/protocol.go:24-31`) ≡
//! sing-shadowsocks2 `M.SocksaddrSerializer.WriteAddrPort`/
//! `ReadAddrPort` ≡ mihomo `SocksaddrSerializer` (прецедент:
//! aeris-shadowsocks2022 `address.rs` — та же раскладка).
//!
//! # Wire-раскладка (семья байта ПЕРВЫМ, порт ПОСЛЕДНИМ)
//!
//! * `0x01` ‖ IPv4(4) ‖ BE16(port) — 7 байт;
//! * `0x03` ‖ domainLen(1) ‖ domain ‖ BE16(port) — 4 + len байт;
//! * `0x04` ‖ IPv6(16) ‖ BE16(port) — 19 байт.
//!
//! # Расхождения (D-36 честная фиксация)
//!
//! * Xray-парсер маскирует байт семьи `b & 0x0F` (легаси-толерантность
//!   `WithAddressTypeParser`); Aeris принимает ТОЧНЫЕ байты семьи на
//!   пути чтения (fail-closed — строгее).
//! * Домен: строгий UTF-8 (Xray/Go допускают произвольные байты);
//!   невалидный UTF-8 → [`Error::InvalidAddress`] (прецедент
//!   aeris-shadowsocks2022).

use crate::Error;

/// Адрес назначения (family-tagged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    /// IPv4 (4 байта).
    Ipv4([u8; 4]),
    /// Доменное имя (на wire — с префиксом длины; хранится как
    /// UTF-8 — невалидный UTF-8 fail-closed, модуль-док).
    Domain(String),
    /// IPv6 (16 байт).
    Ipv6([u8; 16]),
}

/// Пара адрес + порт (BE16) — «addrport» классической SS-спеки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrPort {
    addr: Addr,
    port: u16,
}

impl AddrPort {
    /// Construct пара адрес/порт.
    pub fn new(addr: Addr, port: u16) -> Self {
        Self { addr, port }
    }

    /// Адрес.
    #[must_use]
    pub fn addr(&self) -> &Addr {
        &self.addr
    }

    /// Порт.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Забрать адрес.
    pub fn into_addr(self) -> Addr {
        self.addr
    }

    /// Сериализованная длина пары (включая BE16 порт).
    #[must_use]
    pub fn len(&self) -> usize {
        self.addr.len_with_port()
    }

    /// True при нулевой длине (для валидных адресов недостижимо).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Сериализовать `addr ‖ BE16(port)` в `out`.
    ///
    /// # Errors
    /// [`Error::InvalidAddress`] — домен пуст ИЛИ длиннее 255 байт.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.addr.write_to(out, self.port)
    }

    /// Сериализовать в новый буфер.
    ///
    /// # Errors
    /// См. [`AddrPort::write_to`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(self.len());
        self.write_to(&mut out)?;
        Ok(out)
    }
}

impl Addr {
    /// Сериализованная длина БЕЗ порта: IPv4 = 5, домен = 2 + len,
    /// IPv6 = 17.
    #[must_use]
    pub fn addr_len(&self) -> usize {
        match self {
            Self::Ipv4(_) => 1 + 4,
            Self::Domain(domain) => 1 + 1 + domain.len(),
            Self::Ipv6(_) => 1 + 16,
        }
    }

    /// Сериализованная длина С BE16-портом.
    #[must_use]
    pub fn len_with_port(&self) -> usize {
        self.addr_len() + 2
    }

    /// Сериализовать `atyp ‖ addr ‖ BE16(port)` в `out` (паритет
    /// Xray `WriteAddressPort` / `SocksaddrSerializer.WriteAddrPort`).
    ///
    /// # Errors
    /// [`Error::InvalidAddress`] — домен пуст ИЛИ длиннее 255 байт
    /// (граница байта длины).
    pub fn write_to(&self, out: &mut Vec<u8>, port: u16) -> Result<(), Error> {
        match self {
            Self::Ipv4(ip) => {
                out.push(0x01);
                out.extend_from_slice(ip);
            }
            Self::Domain(domain) => {
                if domain.is_empty() || domain.len() > u8::MAX as usize {
                    return Err(Error::InvalidAddress("domain length outside 1..=255"));
                }
                out.push(0x03);
                out.push(domain.len() as u8);
                out.extend_from_slice(domain.as_bytes());
            }
            Self::Ipv6(ip) => {
                out.push(0x04);
                out.extend_from_slice(ip);
            }
        }
        out.extend_from_slice(&port.to_be_bytes());
        Ok(())
    }

    /// Разобрать `atyp ‖ addr ‖ BE16(port)` из начала `data`.
    ///
    /// Возвращает `(addr, port, consumed)`. Fail-closed: неизвестный
    /// байт семьи, обрезанный буфер, невалидный UTF-8 домена
    /// (паритет Xray `addrParser`/`ReadAddrPort` — строгее по
    /// семейному байту, см. модуль-док).
    ///
    /// # Errors
    /// [`Error::InvalidAddress`] / [`Error::ShortPacket`] — см. выше.
    pub fn read_from(data: &[u8]) -> Result<(Self, u16, usize), Error> {
        if data.is_empty() {
            return Err(Error::ShortPacket);
        }
        match data[0] {
            0x01 => {
                if data.len() < 1 + 4 + 2 {
                    return Err(Error::ShortPacket);
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&data[1..5]);
                let port = u16::from_be_bytes([data[5], data[6]]);
                Ok((Self::Ipv4(ip), port, 7))
            }
            0x03 => {
                if data.len() < 2 {
                    return Err(Error::ShortPacket);
                }
                let domain_len = data[1] as usize;
                if data.len() < 2 + domain_len + 2 {
                    return Err(Error::ShortPacket);
                }
                let domain = std::str::from_utf8(&data[2..2 + domain_len])
                    .map_err(|_| Error::InvalidAddress("domain is not valid UTF-8"))?
                    .to_string();
                let port_offset = 2 + domain_len;
                let port = u16::from_be_bytes([data[port_offset], data[port_offset + 1]]);
                Ok((Self::Domain(domain), port, port_offset + 2))
            }
            0x04 => {
                if data.len() < 1 + 16 + 2 {
                    return Err(Error::ShortPacket);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&data[1..17]);
                let port = u16::from_be_bytes([data[17], data[18]]);
                Ok((Self::Ipv6(ip), port, 19))
            }
            // Неизвестный байт семьи — fail-closed (значения байтов
            // никогда не попадают в диагностику; Xray-маска 0x0F —
            // расхождение, модуль-док).
            _ => Err(Error::InvalidAddress("unknown address family byte")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_roundtrip() {
        let addr = Addr::Ipv4([192, 0, 2, 1]);
        let mut out = Vec::new();
        addr.write_to(&mut out, 443).unwrap();
        assert_eq!(out, vec![0x01, 192, 0, 2, 1, 0x01, 0xBB]);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 443);
        assert_eq!(consumed, 7);
    }

    #[test]
    fn ipv6_roundtrip() {
        let addr = Addr::Ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let mut out = Vec::new();
        addr.write_to(&mut out, 53).unwrap();
        assert_eq!(out.len(), 19);
        assert_eq!(out[0], 0x04);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 53);
        assert_eq!(consumed, 19);
    }

    #[test]
    fn domain_roundtrip() {
        let addr = Addr::Domain("example.com".to_string());
        let mut out = Vec::new();
        addr.write_to(&mut out, 80).unwrap();
        assert_eq!(out[0], 0x03);
        assert_eq!(out[1], 11);
        assert_eq!(&out[2..13], b"example.com");
        assert_eq!(&out[13..15], &[0x00, 0x50]);
        let (parsed, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(port, 80);
        assert_eq!(consumed, 15);
    }

    /// Формулы длин (паритет Xray `AddrPortLength`).
    #[test]
    fn lengths_match_reference_formulas() {
        assert_eq!(Addr::Ipv4([0; 4]).len_with_port(), 7);
        assert_eq!(Addr::Domain("a.b".to_string()).len_with_port(), 7);
        assert_eq!(Addr::Ipv6([0; 16]).len_with_port(), 19);
    }

    #[test]
    fn read_rejects_unknown_family_and_truncation() {
        assert!(matches!(Addr::read_from(&[]), Err(Error::ShortPacket)));
        // Неизвестная семья (0x02) — fail-closed (строже Xray-маски).
        assert!(matches!(
            Addr::read_from(&[0x02, 0, 0, 0, 0, 0, 0]),
            Err(Error::InvalidAddress(_))
        ));
        // Обрезанный IPv4 (семья + 3 байта).
        assert!(matches!(
            Addr::read_from(&[0x01, 1, 2, 3]),
            Err(Error::ShortPacket)
        ));
        // Обрезанный домен (байт длины обещает больше, чем есть).
        assert!(matches!(
            Addr::read_from(&[0x03, 10, b'a']),
            Err(Error::ShortPacket)
        ));
        // Невалидный UTF-8 домен — fail-closed (строгое расхождение).
        assert!(matches!(
            Addr::read_from(&[0x03, 2, 0xFF, 0xFE, 0, 80]),
            Err(Error::InvalidAddress(_))
        ));
    }

    #[test]
    fn domain_length_bounds() {
        // Пустой домен — fail-closed при записи.
        let mut out = Vec::new();
        assert!(Addr::Domain(String::new()).write_to(&mut out, 80).is_err());
        // 255-байтный домен — wire-максимум (байт длины).
        let big = "a".repeat(255);
        let mut out = Vec::new();
        assert!(Addr::Domain(big).write_to(&mut out, 80).is_ok());
        // 256 байт — сверх байта длины.
        let too_big = "a".repeat(256);
        assert!(Addr::Domain(too_big).write_to(&mut out, 80).is_err());
    }

    #[test]
    fn addrport_pair_serialization() {
        let pair = AddrPort::new(Addr::Ipv4([10, 0, 0, 1]), 5353);
        let mut out = Vec::new();
        pair.write_to(&mut out).unwrap();
        assert_eq!(out.len(), pair.len());
        let (addr, port, consumed) = Addr::read_from(&out).unwrap();
        assert_eq!(AddrPort::new(addr, port), pair);
        assert_eq!(consumed, out.len());
        // encode() эквивалентен write_to().
        assert_eq!(pair.encode().unwrap(), out);
    }

    /// Кросс-вектор формы Xray `addrParser`: байт семьи 0x01/0x03/0x04
    /// плюс порт BE16 (прочитан protocol.go:24-31 — раскладка
    /// IDENTICAL aeris-shadowsocks2022; здесь — перекрёстная фиксация).
    #[test]
    fn xray_addr_parser_shape_vectors() {
        // IPv4: 93.184.216.34:443.
        let out = Addr::Ipv4([93, 184, 216, 34]).write_to_vec(443);
        assert_eq!(out, vec![0x01, 93, 184, 216, 34, 0x01, 0xBB]);
        // Домен: localhost:80.
        let out = Addr::Domain("localhost".to_string()).write_to_vec(80);
        assert_eq!(
            out,
            vec![
                0x03, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x00, 0x50
            ]
        );
        // IPv6: ::1:53.
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        let out = Addr::Ipv6(v6).write_to_vec(53);
        assert_eq!(out.len(), 19);
        assert_eq!(out[0], 0x04);
        assert_eq!(&out[17..19], &[0x00, 0x35]);
    }

    /// Тестовый хелпер: write_to в новый буфер (без Result — формы
    /// валидны по построению теста).
    impl Addr {
        fn write_to_vec(&self, port: u16) -> Vec<u8> {
            let mut out = Vec::new();
            self.write_to(&mut out, port).expect("валидный адрес");
            out
        }
    }
}
