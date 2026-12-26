//! STUN-кодек Hysteria2 Realms (срез A4.3; чистая комната — эталон
//! `sing-quic/hysteria2/internal/stun/stun.go`).
//!
//! Подмножество RFC 5389/8489, используемое дискавери:
//! * Binding Request (type `0x0001`, длина 0) с magic cookie
//!   `0x2112A442` и 12-байтовым transaction ID — 20 байт, без
//!   атрибутов;
//! * ответ: заголовок 20 байт + атрибуты; извлекается только
//!   `XOR-MAPPED-ADDRESS` (type `0x0020`): семейство 1 = IPv4 /
//!   2 = IPv6, порт ^= `BE16(cookie >> 16)`, IP ^= `cookie ‖ txnID`.
//!
//! Отличия от полного RFC (паритет эталона — точные):
//! * cookie проверяется в байтах [4..8] (RFC 8489 COMPATIBILITY
//!   MODE — эталон `IsMessage`/`Decode`);
//! * тело ответа обрезается до `HeaderSize + attrLen` (хвост
//!   отбрасывается — эталон `Decode`);
//! * парсинг атрибутов: заголовок 4 байт (type + length), значение
//!   с 4-байтовым паддингом `(len + 3) & !3`; усечение → ошибка;
//! * длина значения XOR-MAPPED-ADDRESS Строгая: `4 + ipLen`
//!   (эталон — иначе ошибка);
//! * неизвестное семейство → ошибка.
//!
//! Замечание паритета (задокументировано): дискавери сверяет
//! ТОЛЬКО transaction ID, не source-адрес (эталон `stun.go`
//! `Discover`: `pending[message.TransactionID]`) — поведение
//! референса сохранено.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::{Error, ErrorKind, Result, Rng};

/// Размер transaction ID (эталон `TransactionIDSize`).
pub(crate) const TXN_ID_SIZE: usize = 12;
/// Размер заголовка STUN (эталон `HeaderSize`).
pub(crate) const HEADER_SIZE: usize = 20;

/// Magic cookie (эталон `magicCookie`).
const MAGIC_COOKIE: u32 = 0x2112A442;
/// Тип Binding Request (эталон `bindingRequestType`).
const BINDING_REQUEST_TYPE: u16 = 0x0001;
/// Тип атрибута XOR-MAPPED-ADDRESS (эталон `attrXORMappedAddr`).
const ATTR_XOR_MAPPED_ADDR: u16 = 0x0020;
/// Семейство IPv4 в XOR-MAPPED-ADDRESS (эталон).
const XOR_FAMILY_IPV4: u8 = 0x01;
/// Семейство IPv6 в XOR-MAPPED-ADDRESS (эталон).
const XOR_FAMILY_IPV6: u8 = 0x02;

/// Decoded STUN-сообщение: усечённый raw-буфер
/// (`HeaderSize + attrLen`) + transaction ID (эталон `Message`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StunMessage {
    pub(crate) raw: Vec<u8>,
    pub(crate) transaction_id: [u8; TXN_ID_SIZE],
}

/// Сформировать Binding Request (эталон `NewBindingRequest`):
/// случайный txnID (12 байт CSPRNG); 20 байт: type BE16, длина 0
/// BE16, cookie BE32, txnID.
pub(crate) fn new_binding_request<R: Rng + ?Sized>(
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; TXN_ID_SIZE])> {
    let mut transaction_id = [0u8; TXN_ID_SIZE];
    rng.fill_random(&mut transaction_id).map_err(|e| {
        Error::with_context(
            ErrorKind::CsprngFailure,
            "realm STUN transaction ID",
            e.to_string(),
        )
    })?;
    let mut raw = vec![0u8; HEADER_SIZE];
    raw[0..2].copy_from_slice(&BINDING_REQUEST_TYPE.to_be_bytes());
    raw[2..4].copy_from_slice(&0u16.to_be_bytes());
    raw[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    raw[8..HEADER_SIZE].copy_from_slice(&transaction_id);
    Ok((raw, transaction_id))
}

/// Декодировать STUN-сообщение (эталон `Decode`): длина ≥ 20;
/// cookie; длина атрибутов из `BE16(raw[2..4])`; полный буфер =
/// `HEADER_SIZE + attrLen` (хвост отбрасывается).
pub(crate) fn decode(data: &[u8]) -> Result<StunMessage> {
    if data.len() < HEADER_SIZE {
        return Err(Error::new(
            ErrorKind::Truncated,
            "realm STUN message too short",
        ));
    }
    if u32::from_be_bytes([data[4], data[5], data[6], data[7]]) != MAGIC_COOKIE {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm STUN invalid magic cookie",
        ));
    }
    let attr_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if data.len() < HEADER_SIZE + attr_len {
        return Err(Error::new(
            ErrorKind::Truncated,
            "realm STUN truncated message",
        ));
    }
    let raw = data[..HEADER_SIZE + attr_len].to_vec();
    let mut transaction_id = [0u8; TXN_ID_SIZE];
    transaction_id.copy_from_slice(&raw[8..HEADER_SIZE]);
    Ok(StunMessage {
        raw,
        transaction_id,
    })
}

impl StunMessage {
    /// Извлечь XOR-MAPPED-ADDRESS (эталон `XORMappedAddress`):
    /// обход атрибутов; найденный `0x0020` — строгая длина
    /// `4 + ipLen`; порт ^= `BE16(cookie >> 16)`; IP ^=
    /// `cookie ‖ txnID`; отсутствие атрибута → ошибка.
    pub(crate) fn xor_mapped_address(&self) -> Result<SocketAddr> {
        let attr_len = u16::from_be_bytes([self.raw[2], self.raw[3]]) as usize;
        let mut body = &self.raw[HEADER_SIZE..HEADER_SIZE + attr_len];
        while body.len() >= 4 {
            let attr_type = u16::from_be_bytes([body[0], body[1]]);
            let value_len = u16::from_be_bytes([body[2], body[3]]) as usize;
            let padded_len = (value_len + 3) & !3;
            if 4 + padded_len > body.len() {
                return Err(Error::new(
                    ErrorKind::Truncated,
                    "realm STUN truncated attribute",
                ));
            }
            let value = &body[4..4 + value_len];
            body = &body[4 + padded_len..];
            if attr_type != ATTR_XOR_MAPPED_ADDR {
                continue;
            }
            if value.len() < 4 {
                return Err(Error::new(
                    ErrorKind::InvalidFrame,
                    "realm STUN XOR-MAPPED-ADDRESS too short",
                ));
            }
            let family = value[1];
            let port = u16::from_be_bytes([value[2], value[3]]) ^ ((MAGIC_COOKIE >> 16) as u16);
            let ip_len = match family {
                XOR_FAMILY_IPV4 => 4usize,
                XOR_FAMILY_IPV6 => 16,
                other => {
                    return Err(Error::with_context(
                        ErrorKind::InvalidFrame,
                        "realm STUN unknown XOR-MAPPED-ADDRESS family",
                        other.to_string(),
                    ));
                }
            };
            if value.len() != 4 + ip_len {
                return Err(Error::new(
                    ErrorKind::InvalidFrame,
                    "realm STUN XOR-MAPPED-ADDRESS length mismatch",
                ));
            }
            // Ключ = cookie(4) ‖ txnID(12) — 16 байт.
            let mut key = [0u8; 4 + TXN_ID_SIZE];
            key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            key[4..].copy_from_slice(&self.transaction_id);
            let mut ip = [0u8; 16];
            for i in 0..ip_len {
                ip[i] = value[4 + i] ^ key[i];
            }
            return if ip_len == 4 {
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from([ip[0], ip[1], ip[2], ip[3]]),
                    port,
                )))
            } else {
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip),
                    port,
                    0,
                    0,
                )))
            };
        }
        Err(Error::new(
            ErrorKind::InvalidFrame,
            "realm STUN XOR-MAPPED-ADDRESS not found",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ZeroRng;
    impl Rng for ZeroRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            buf.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
            Ok(())
        }
    }

    /// Собрать ответ с XOR-MAPPED-ADDRESS (тестовый конструктор —
    /// обфускация по эталонной формуле).
    fn build_response(txn: [u8; TXN_ID_SIZE], family: u8, ip: &[u8], port: u16) -> Vec<u8> {
        let mut raw = vec![0u8; HEADER_SIZE];
        raw[0..2].copy_from_slice(&0x0101u16.to_be_bytes()); // Binding Response (парсит только атрибуты)
        raw[2..4].copy_from_slice(&0u16.to_be_bytes()); // placeholder length
        raw[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        raw[8..HEADER_SIZE].copy_from_slice(&txn);
        let mut value = vec![0u8; 4 + ip.len()];
        value[0] = 0x00; // reserved
        value[1] = family;
        let xport = port ^ ((MAGIC_COOKIE >> 16) as u16);
        value[2..4].copy_from_slice(&xport.to_be_bytes());
        let mut key = [0u8; 4 + TXN_ID_SIZE];
        key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        key[4..].copy_from_slice(&txn);
        for i in 0..ip.len() {
            value[4 + i] = ip[i] ^ key[i];
        }
        let attr_len = value.len();
        // Паритет STUN: длина СООБЩЕНИЯ = сумма длин атрибутов =
        // заголовок атрибута (тип 2 + длина 2) + значение.
        raw[2..4].copy_from_slice(&((4 + attr_len) as u16).to_be_bytes());
        raw[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        raw.extend_from_slice(&0x0020u16.to_be_bytes()); // attr type
        raw.extend_from_slice(&(attr_len as u16).to_be_bytes()); // attr length
        raw.extend_from_slice(&value);
        raw
    }

    #[test]
    fn binding_request_layout() {
        let (raw, txn) = new_binding_request(&mut ZeroRng).expect("request");
        assert_eq!(raw.len(), HEADER_SIZE);
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), BINDING_REQUEST_TYPE);
        assert_eq!(u16::from_be_bytes([raw[2], raw[3]]), 0);
        assert_eq!(
            u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
            MAGIC_COOKIE
        );
        assert_eq!(&raw[8..HEADER_SIZE], &txn);
        assert_eq!(txn, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    }

    #[test]
    fn decode_truncation_and_trailing() {
        let txn = [9u8; TXN_ID_SIZE];
        let full = build_response(txn, XOR_FAMILY_IPV4, &[203, 0, 113, 10], 4433);
        // Хвост после HeaderSize+attrLen — отбрасывается (паритет).
        let mut with_tail = full.clone();
        with_tail.extend_from_slice(&[0xFF; 7]);
        let msg = decode(&with_tail).expect("decode");
        assert_eq!(msg.raw.len(), full.len());
        // Усечённое сообщение.
        let truncated = full[..full.len() - 2].to_vec();
        assert!(decode(&truncated).is_err());
        // Короткий заголовок.
        assert!(decode(&full[..HEADER_SIZE - 1]).is_err());
        // Битый cookie.
        let mut bad_cookie = full.clone();
        bad_cookie[4] ^= 0xFF;
        assert!(decode(&bad_cookie).is_err());
    }

    #[test]
    fn xor_mapped_ipv4_and_ipv6() {
        let txn = [5u8; TXN_ID_SIZE];
        let msg = decode(&build_response(
            txn,
            XOR_FAMILY_IPV4,
            &[93, 184, 216, 34],
            8080,
        ))
        .expect("decode");
        let addr = msg.xor_mapped_address().expect("v4");
        assert_eq!(addr.port(), 8080);
        assert!(addr.ip().is_ipv4());
        assert_eq!(
            addr.ip().to_string(),
            Ipv4Addr::new(93, 184, 216, 34).to_string()
        );

        let mut ip6 = [0u8; 16];
        ip6[0] = 0x20;
        ip6[1] = 0x01;
        ip6[15] = 0x01;
        let msg = decode(&build_response(txn, XOR_FAMILY_IPV6, &ip6, 443)).expect("decode");
        let addr = msg.xor_mapped_address().expect("v6");
        assert_eq!(addr.port(), 443);
        assert_eq!(addr.ip(), std::net::IpAddr::V6(Ipv6Addr::from(ip6)));
    }

    #[test]
    fn xor_mapped_errors() {
        let txn = [3u8; TXN_ID_SIZE];
        // Нет атрибута (длина 0).
        let mut raw = vec![0u8; HEADER_SIZE];
        raw[2..4].copy_from_slice(&0u16.to_be_bytes());
        raw[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        raw[8..HEADER_SIZE].copy_from_slice(&txn);
        let msg = decode(&raw).expect("decode empty attrs");
        assert!(msg.xor_mapped_address().is_err());
        // Неизвестное семейство.
        let bad_family = build_response(txn, 0x05, &[1, 2, 3, 4], 80);
        let msg = decode(&bad_family).expect("decode");
        assert!(msg.xor_mapped_address().is_err());
        // Строгая длина значения: attr length 5 вместо 8.
        let mut mismatch = build_response(txn, XOR_FAMILY_IPV4, &[1, 2, 3, 4], 80);
        let attr_len_pos = HEADER_SIZE + 2;
        mismatch[attr_len_pos..attr_len_pos + 2].copy_from_slice(&5u16.to_be_bytes());
        let msg = decode(&mismatch).expect("decode");
        // Значение обрезано декодером до 5 байт → 4+4 != 5 → ошибка.
        assert!(msg.xor_mapped_address().is_err());
        // Значение короче 4 байт: длина атрибута 2 (значение — 2
        // байта), но сообщение объявляет 8 байт атрибутов — итерация
        // проходит гейт паддинга (4+4 ≤ 8) и падает на ветке
        // `len(value) < 4` (паритет «XOR-MAPPED-ADDRESS too short»).
        let mut too_short = build_response(txn, XOR_FAMILY_IPV4, &[1, 2, 3, 4], 80);
        too_short[HEADER_SIZE + 2..HEADER_SIZE + 4].copy_from_slice(&2u16.to_be_bytes());
        too_short[2..4].copy_from_slice(&8u16.to_be_bytes());
        too_short.truncate(HEADER_SIZE + 8);
        let msg = decode(&too_short).expect("decode short");
        assert!(msg.xor_mapped_address().is_err());
    }

    #[test]
    fn attribute_padding_and_skip() {
        // Сначала чужой атрибут с паддингом, потом XOR-MAPPED.
        let txn = [7u8; TXN_ID_SIZE];
        let mut raw = vec![0u8; HEADER_SIZE];
        raw[2..4].copy_from_slice(&0u16.to_be_bytes());
        raw[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        raw[8..HEADER_SIZE].copy_from_slice(&txn);
        // Чужой атрибут: тип 0x0021, длина 5 → паддинг до 8.
        raw.extend_from_slice(&0x0021u16.to_be_bytes());
        raw.extend_from_slice(&5u16.to_be_bytes());
        raw.extend_from_slice(&[1, 2, 3, 4, 5, 0, 0, 0]);
        // XOR-MAPPED (IPv4, порт 53) — ЦЕЛИКОМ атрибут (тип + длина +
        // значение), паритет раскладки STUN.
        let resp = build_response(txn, XOR_FAMILY_IPV4, &[1, 2, 3, 4], 53);
        let mapped = &resp[HEADER_SIZE..];
        // Длина заранее: `raw[2..4]` — мутабельный борроу на время
        // copy_from_slice, а аргумент читает raw.len().
        let total_attr_len = (raw.len() - HEADER_SIZE + mapped.len()) as u16;
        raw[2..4].copy_from_slice(&total_attr_len.to_be_bytes());
        raw.extend_from_slice(mapped);
        let msg = decode(&raw).expect("decode");
        let addr = msg.xor_mapped_address().expect("mapped after padding");
        assert_eq!(addr.port(), 53);
    }
}
