//! TUIC v5 wire codec (clean room).
//!
//! Wire-авторитет: SPEC.md `tuic-protocol/tuic` @ `8e118f2` (версия
//! протокола `0x05`); кросс-валидация: формальная wire-спецификация wind
//! (`wire/tuic.vest`, Verus-проверенная) + Mihomo `transport/tuic/v5` @
//! `af0c8cd6` (tie-breaker клиентской семантики, AGENTS §2). Код не
//! переносится (AGENTS §2 / D-26) — только семантика байтов.
//!
//! # Формат кадра
//!
//! ```text
//! +-----+------+----------+
//! | VER | TYPE |   OPT    |
//! +-----+------+----------+
//! |  1  |  1   | Variable |
//! ```
//!
//! `VER` = `0x05`; `TYPE`: `0x00` Authenticate, `0x01` Connect, `0x02`
//! Packet, `0x03` Dissociate, `0x04` Heartbeat. Все многбайтовые поля —
//! Big Endian (SPEC §Overview).
//!
//! # Адреса
//!
//! `Address` = `[TYPE u8][ADDR][PORT u16be]`; TYPE: `0x00` домен (первый
//! байт ADDR — длина имени в байтах UTF-8), `0x01` IPv4 (4 байта), `0x02`
//! IPv6 (16 байт), `0xff` None — ТОЛЬКО байт TYPE, без ADDR/PORT (не
//! первый фрагмент UDP-пакета).
//!
//! # Packet
//!
//! `[ASSOC_ID u16][PKT_ID u16][FRAG_TOTAL u8][FRAG_ID u8][SIZE u16]
//! [ADDR][DATA]`; `SIZE` — длина payload ТЕКУЩЕГО фрагмента (байты после
//! переменной части адреса — уточнение `.vest`-спецификации wind).
//!
//! Fail-closed: любой битый/неполный ввод — типизированная ошибка; длина
//! payload сверяется строго (лишние/недостающие байты — [`ErrorKind::
//! InvalidFrame`]/[`ErrorKind::Truncated`]).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Error, ErrorKind, Result};

/// TUIC protocol version (SPEC.md §Version).
pub const VERSION: u8 = 0x05;

/// Maximum encoded address size: tag(1) + domain-length(1) + name(255) +
/// port(2). (wind `wire::MAX_ADDRESS_LEN` — та же граница.)
pub const MAX_ADDRESS_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

/// Fixed size of the Packet command body BEFORE the address: ASSOC_ID(2) +
/// PKT_ID(2) + FRAG_TOTAL(1) + FRAG_ID(1) + SIZE(2). (wind `PACKET_LEN`.)
pub const PACKET_FIXED_LEN: usize = 8;

/// Authenticate body size: UUID(16) + TOKEN(32).
pub const AUTH_BODY_LEN: usize = 16 + 32;

/// Heartbeat frame (SPEC: пустое тело; транспорт — QUIC-датаграмма).
pub const HEARTBEAT_FRAME: [u8; 2] = [VERSION, 0x04];

/// Command type (SPEC §Command Types).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandTag {
    /// `0x00` — аутентификация мультиплексированного потока.
    Auth = 0x00,
    /// `0x01` — Establish TCP relay.
    Connect = 0x01,
    /// `0x02` — (фрагмент) UDP-пакета.
    Packet = 0x02,
    /// `0x03` — завершить UDP-сессию.
    Dissociate = 0x03,
    /// `0x04` — keep-alive QUIC-соединения.
    Heartbeat = 0x04,
}

impl CommandTag {
    /// Parse with fail-closed validation (SPEC перечисляет ровно пять типов).
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Auth),
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Packet),
            0x03 => Ok(Self::Dissociate),
            0x04 => Ok(Self::Heartbeat),
            other => Err(Error::with_context(
                ErrorKind::InvalidFrame,
                "unknown command tag",
                format!("{other:#04x}"),
            )),
        }
    }

    /// Wire representation.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Address type byte (SPEC §Address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressTag {
    /// `0x00` — доменное имя (длина в первом байте тела).
    Domain = 0x00,
    /// `0x01` — IPv4 (4 байта).
    Ipv4 = 0x01,
    /// `0x02` — IPv6 (16 байт).
    Ipv6 = 0x02,
    /// `0xff` — отсутствие адреса (не первый фрагмент UDP-пакета).
    None = 0xFF,
}

impl AddressTag {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Domain),
            0x01 => Ok(Self::Ipv4),
            0x02 => Ok(Self::Ipv6),
            0xFF => Ok(Self::None),
            other => Err(Error::with_context(
                ErrorKind::InvalidFrame,
                "unknown address tag",
                format!("{other:#04x}"),
            )),
        }
    }

    #[must_use]
    fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded/encoded network address.
///
/// Домен хранится БЕЗ префикса длины (байт длины добавляется только на wire);
/// конструктор [`Address::domain`] валидирует границу 255 байт (u8-префикс,
/// UTF-8-байты — wind `domain_prefix_counts_utf8_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// Домен: UTF-8 байты имени (≤ 255) + порт.
    Domain { name: Vec<u8>, port: u16 },
    /// IPv4 (4 байта) + порт.
    Ipv4([u8; 4], u16),
    /// IPv6 (16 байт) + порт.
    Ipv6([u8; 16], u16),
    /// None: только тег на wire (без тела и порта).
    None,
}

impl Address {
    /// Construct a domain address; fail-closed на длине > 255 байт.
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

    /// The None address (non-first UDP fragments).
    #[must_use]
    pub fn none() -> Self {
        Self::None
    }

    /// Port (None для [`Address::None`]).
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Domain { port, .. } | Self::Ipv4(_, port) | Self::Ipv6(_, port) => Some(*port),
            Self::None => None,
        }
    }

    /// Encoded size in bytes (fail-closed: домен > 255 байт невалиден —
    /// конструктор [`Address::domain`] это уже отсекает; проверка —
    /// защита от прямого конструирования variant'ом).
    pub fn encoded_len(&self) -> Result<usize> {
        Ok(match self {
            Self::None => 1,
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
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let len = self.encoded_len()?;
        if out.len() < len {
            return Err(Error::new(
                ErrorKind::InvalidFrame,
                "address buffer too small",
            ));
        }
        match self {
            Self::None => {
                out[0] = AddressTag::None.as_u8();
            }
            Self::Ipv4(octets, port) => {
                out[0] = AddressTag::Ipv4.as_u8();
                out[1..5].copy_from_slice(octets);
                out[5..7].copy_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(octets, port) => {
                out[0] = AddressTag::Ipv6.as_u8();
                out[1..17].copy_from_slice(octets);
                out[17..19].copy_from_slice(&port.to_be_bytes());
            }
            Self::Domain { name, port } => {
                out[0] = AddressTag::Domain.as_u8();
                out[1] = name.len() as u8; // проверено в encoded_len
                out[2..2 + name.len()].copy_from_slice(name);
                let p = 2 + name.len();
                out[p..p + 2].copy_from_slice(&port.to_be_bytes());
            }
        }
        Ok(len)
    }

    /// `host:port` строка для логов/диагностики (домен — UTF-8; IPv6 —
    /// скобочная нотация). НЕ для секретов; адрес — не секрет.
    #[must_use]
    pub fn to_display(&self) -> String {
        match self {
            Self::None => "<none>".to_string(),
            Self::Ipv4(o, p) => format!("{}.{}.{}.{}:{p}", o[0], o[1], o[2], o[3]),
            Self::Ipv6(o, p) => {
                let addr = Ipv6Addr::from(*o);
                format!("[{addr}]:{p}")
            }
            Self::Domain { name, port } => {
                let name = String::from_utf8_lossy(name);
                format!("{name}:{port}")
            }
        }
    }
}

/// Decode an address from the front of `input`; returns the address and the
/// number of bytes consumed. Fail-closed (неизвестный тег / обрезанные поля).
pub fn parse_address(input: &[u8]) -> Result<(Address, usize)> {
    let tag_byte = *input
        .first()
        .ok_or_else(|| Error::new(ErrorKind::Truncated, "address tag missing"))?;
    match AddressTag::from_u8(tag_byte)? {
        AddressTag::None => Ok((Address::None, 1)),
        AddressTag::Ipv4 => {
            take(input, 1, 4)?;
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&input[1..5]);
            take(input, 5, 2)?;
            let port = u16::from_be_bytes([input[5], input[6]]);
            Ok((Address::Ipv4(octets, port), 7))
        }
        AddressTag::Ipv6 => {
            take(input, 1, 16)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&input[1..17]);
            take(input, 17, 2)?;
            let port = u16::from_be_bytes([input[17], input[18]]);
            Ok((Address::Ipv6(octets, port), 19))
        }
        AddressTag::Domain => {
            take(input, 1, 1)?;
            let name_len = input[1] as usize;
            take(input, 2, name_len)?;
            let name = input[2..2 + name_len].to_vec();
            take(input, 2 + name_len, 2)?;
            let port = u16::from_be_bytes([input[2 + name_len], input[3 + name_len]]);
            Ok((Address::Domain { name, port }, 4 + name_len))
        }
    }
}

/// Bounds-checked slice extraction helper (fail-closed).
fn take(input: &[u8], at: usize, len: usize) -> Result<()> {
    if input.len() < at + len {
        Err(Error::new(ErrorKind::Truncated, "address field truncated"))
    } else {
        Ok(())
    }
}

/// Decode a Packet command body (после 2-байтного заголовка): фикс-поля +
/// адрес + ровно `SIZE` байт payload. Возвращает payload как слайс ввода.
#[derive(Debug)]
pub struct DecodedPacket<'a> {
    /// UDP relay session ID (ASSOC_ID).
    pub assoc_id: u16,
    /// UDP packet ID (PKT_ID) — ключ реассембли.
    pub pkt_id: u16,
    /// FRAG_TOTAL — всего фрагментов (1 = не фрагментирован).
    pub frag_total: u8,
    /// FRAG_ID — номер текущего фрагмента.
    pub frag_id: u8,
    /// SIZE — длина payload текущего фрагмента (байты после адреса).
    pub size: u16,
    /// Адрес цели (клиент→сервер) / источника (сервер→клиент); у не-первых
    /// фрагментов — [`Address::None`].
    pub address: Address,
    /// Payload текущего фрагмента (ровно `size` байт).
    pub data: &'a [u8],
}

/// Decode a full Packet frame (заголовок + тело) из единого буфера
/// (датаграмма или один unidirectional-стрим). Строгая длина: лишние байты
/// после payload — [`ErrorKind::InvalidFrame`].
pub fn parse_packet(input: &[u8]) -> Result<DecodedPacket<'_>> {
    let (tag, head_len) = parse_header(input)?;
    if tag != CommandTag::Packet {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "expected Packet command",
        ));
    }
    let body = &input[head_len..];
    if body.len() < PACKET_FIXED_LEN {
        return Err(Error::new(
            ErrorKind::Truncated,
            "packet fixed fields truncated",
        ));
    }
    let assoc_id = u16::from_be_bytes([body[0], body[1]]);
    let pkt_id = u16::from_be_bytes([body[2], body[3]]);
    let frag_total = body[4];
    let frag_id = body[5];
    let size = u16::from_be_bytes([body[6], body[7]]) as usize;

    let (address, addr_len) = parse_address(&body[PACKET_FIXED_LEN..])?;
    let data_at = PACKET_FIXED_LEN + addr_len;
    if body.len() < data_at + size {
        return Err(Error::new(ErrorKind::Truncated, "packet payload truncated"));
    }
    if body.len() > data_at + size {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "trailing bytes after payload",
        ));
    }
    Ok(DecodedPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        size: size as u16,
        address,
        data: &body[data_at..data_at + size],
    })
}

/// Decode the 2-byte command header; validates VERSION (fail-closed).
/// Возвращает тег и число потреблённых байт (всегда 2).
pub fn parse_header(input: &[u8]) -> Result<(CommandTag, usize)> {
    if input.len() < 2 {
        return Err(Error::new(ErrorKind::Truncated, "command header truncated"));
    }
    let version = input[0];
    if version != VERSION {
        return Err(Error::with_context(
            ErrorKind::Version,
            "unsupported TUIC version",
            format!("{version:#04x}"),
        ));
    }
    let tag = CommandTag::from_u8(input[1])?;
    Ok((tag, 2))
}

/// Decode an Authenticate frame (заголовок + UUID(16) + TOKEN(32)).
pub fn parse_auth(input: &[u8]) -> Result<([u8; 16], [u8; 32], usize)> {
    let (tag, head_len) = parse_header(input)?;
    if tag != CommandTag::Auth {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "expected Authenticate command",
        ));
    }
    let body = &input[head_len..];
    if body.len() < AUTH_BODY_LEN {
        return Err(Error::new(ErrorKind::Truncated, "auth body truncated"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&body[..16]);
    let mut token = [0u8; 32];
    token.copy_from_slice(&body[16..48]);
    Ok((uuid, token, head_len + AUTH_BODY_LEN))
}

/// Decode a Dissociate frame (заголовок + ASSOC_ID u16).
pub fn parse_dissociate(input: &[u8]) -> Result<(u16, usize)> {
    let (tag, head_len) = parse_header(input)?;
    if tag != CommandTag::Dissociate {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "expected Dissociate command",
        ));
    }
    let body = &input[head_len..];
    if body.len() < 2 {
        return Err(Error::new(
            ErrorKind::Truncated,
            "dissociate assoc id truncated",
        ));
    }
    Ok((u16::from_be_bytes([body[0], body[1]]), head_len + 2))
}

/// Validate a Heartbeat frame (заголовок; тело пустое). Строгий размер:
/// любые байты после заголовка — [`ErrorKind::InvalidFrame`].
pub fn parse_heartbeat(input: &[u8]) -> Result<usize> {
    let (tag, head_len) = parse_header(input)?;
    if tag != CommandTag::Heartbeat {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "expected Heartbeat command",
        ));
    }
    if input.len() > head_len {
        return Err(Error::new(
            ErrorKind::InvalidFrame,
            "heartbeat frame carries trailing bytes",
        ));
    }
    Ok(head_len)
}

// ---------------------------------------------------------------------------
// Encode (клиентские команды)
// ---------------------------------------------------------------------------

/// Encode the Authenticate frame (50 байт): заголовок + UUID + TOKEN.
pub fn encode_auth(uuid: &[u8; 16], token: &[u8; 32], out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.reserve(2 + AUTH_BODY_LEN);
    out.push(VERSION);
    out.push(CommandTag::Auth.as_u8());
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    Ok(())
}

/// Encode a Connect frame: заголовок + адрес.
pub fn encode_connect(addr: &Address, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.push(VERSION);
    out.push(CommandTag::Connect.as_u8());
    let mut scratch = [0u8; MAX_ADDRESS_LEN];
    let n = addr.encode(&mut scratch)?;
    out.extend_from_slice(&scratch[..n]);
    Ok(())
}

/// Encode a Packet frame: заголовок + фикс-поля + адрес + payload.
/// `SIZE` = длина `payload` (у16; больше — [`ErrorKind::PayloadTooLarge`],
/// fail-closed вместо усечения — wind `PayloadTooLarge`).
#[allow(clippy::too_many_arguments)]
pub fn encode_packet(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &Address,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let size = u16::try_from(payload.len()).map_err(|_| {
        Error::new(
            ErrorKind::PayloadTooLarge,
            "udp payload exceeds u16 size field",
        )
    })?;
    out.clear();
    out.push(VERSION);
    out.push(CommandTag::Packet.as_u8());
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&size.to_be_bytes());
    let mut scratch = [0u8; MAX_ADDRESS_LEN];
    let n = addr.encode(&mut scratch)?;
    out.extend_from_slice(&scratch[..n]);
    out.extend_from_slice(payload);
    Ok(())
}

/// Encode a Dissociate frame (4 байта): заголовок + ASSOC_ID.
pub fn encode_dissociate(assoc_id: u16, out: &mut [u8; 4]) {
    out[0] = VERSION;
    out[1] = CommandTag::Dissociate.as_u8();
    out[2..4].copy_from_slice(&assoc_id.to_be_bytes());
}

// ---------------------------------------------------------------------------
// Парсинг «host:port» и UUID (конфиг-серфейс / диал)
// ---------------------------------------------------------------------------

/// Parse a `host:port` destination string into an [`Address`].
///
/// Конвенция (прецедент среза D): IPv6 — скобочная нотация (`[::1]:80`);
/// IPv4 — точечная запись; всё остальное — домен (UTF-8, ≤ 255 байт).
/// Порт — `1..=65535` (fail-closed; 0 и нечисловые — ошибка). Голый IPv6
/// без скобок НЕ поддерживается (двусмысленность с доменом) — ошибка.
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
    // Голый IPv6 (незакрытая скобочная нотация) — двусмысленность с
    // доменом: fail-closed (прецедент: net.SplitHostPort mihomo/Go).
    if host.contains(':') {
        return Err(Error::new(
            ErrorKind::InvalidAddress,
            "bare IPv6 requires bracket notation",
        ));
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Address::Ipv4(ip.octets(), port));
    }
    // Домен: байты UTF-8; пустое имя — ошибка.
    Address::domain(host.as_bytes().to_vec(), port)
}

/// Parse a canonical UUID string (`8-4-4-4-12`, hex, регистр не важен)
/// в 16 байт. Fail-closed: любые отклонения от канонической формы — ошибка.
pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err(Error::new(ErrorKind::InvalidAddress, "uuid length != 36"));
    }
    for (i, expected) in [(8, b'-'), (13, b'-'), (18, b'-'), (23, b'-')] {
        if b[i] != expected {
            return Err(Error::new(
                ErrorKind::InvalidAddress,
                "uuid hyphen position",
            ));
        }
    }
    let mut out = [0u8; 16];
    let mut pos = 0usize;
    for (group_start, group_len) in [(0, 8), (9, 4), (14, 4), (19, 4), (24, 12)] {
        // Пара символов = 1 байт: внутри группы смещение i*2.
        for i in 0..group_len / 2 {
            let hi = hex_nibble(b[group_start + i * 2])?;
            let lo = hex_nibble(b[group_start + i * 2 + 1])?;
            out[pos] = (hi << 4) | lo;
            pos += 1;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::new(
            ErrorKind::InvalidAddress,
            "uuid: non-hex character",
        )),
    }
}

// ---------------------------------------------------------------------------
// Unit-тесты (байтовые векторы: SPEC + тесты wind wire + ручная сборка)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Векторы из тестов wind `wire/mod.rs`
    /// (`command_prefixes_match_tuic_v5_and_leave_trailing_bytes`) —
    /// кросс-валидация байтов с формальной .vest-спецификацией.
    #[test]
    fn wind_known_frames() {
        let uuid = [0x11; 16];
        let token = [0x22; 32];

        let mut out = Vec::new();
        encode_auth(&uuid, &token, &mut out).unwrap();
        let expected = [&[5, 0][..], &uuid, &token].concat();
        assert_eq!(out, expected);

        out.clear();
        encode_connect(&Address::ipv4([192, 0, 2, 1], 443), &mut out).unwrap();
        assert_eq!(out, vec![5, 1, 1, 192, 0, 2, 1, 1, 0xbb]);

        // Вектор wind — ПРЕФИКС кадра Packet с синтетическим size=0x0102
        // ( wind `encode_frame` пишет только заголовок+фикс-поля+адрес,
        // payload отдельно). Воспроизводим поле size честно: payload
        // длиной 0x0102, сверяем префикс (первые 11 байт).
        let big_payload = vec![0u8; 0x0102];
        out.clear();
        encode_packet(
            0x1234,
            0xabcd,
            3,
            1,
            &Address::none(),
            &big_payload,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            &out[..11],
            &[5, 2, 0x12, 0x34, 0xab, 0xcd, 3, 1, 1, 2, 0xff]
        );
        assert_eq!(out.len(), 11 + big_payload.len());

        let mut diss = [0u8; 4];
        encode_dissociate(0xabcd, &mut diss);
        assert_eq!(diss, [5, 3, 0xab, 0xcd]);

        assert_eq!(HEARTBEAT_FRAME, [5, 4]);
    }

    #[test]
    fn header_version_and_tag_validation() {
        // Версия != 0x05 — fail-closed.
        assert_eq!(
            parse_header(&[0x04, 0x00]).unwrap_err().kind(),
            ErrorKind::Version
        );
        // Неизвестный тег.
        assert_eq!(
            parse_header(&[0x05, 0x09]).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        // Обрезка.
        assert_eq!(
            parse_header(&[0x05]).unwrap_err().kind(),
            ErrorKind::Truncated
        );
        let (tag, n) = parse_header(&[0x05, 0x02, 0xff]).unwrap();
        assert_eq!(tag, CommandTag::Packet);
        assert_eq!(n, 2);
    }

    #[test]
    fn address_roundtrip_all_tags() {
        let cases = vec![
            Address::domain("example.com", 8443).unwrap(),
            Address::ipv4([192, 0, 2, 1], 443),
            Address::ipv6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                53,
            ),
            Address::none(),
        ];
        for addr in cases {
            let mut buf = vec![0u8; MAX_ADDRESS_LEN];
            let n = addr.encode(&mut buf).unwrap();
            let (decoded, consumed) = parse_address(&buf[..n]).unwrap();
            assert_eq!(consumed, n);
            assert_eq!(&decoded, &addr);
        }
    }

    #[test]
    fn domain_length_prefix_is_utf8_bytes() {
        // 255 UTF-8-байт (префикс длины) — максимум; 256 — ошибка
        // (паритет wind `domain_prefix_counts_utf8_bytes`).
        let ok = vec![b'x'; 255];
        assert!(Address::domain(ok, 1).is_ok());
        assert!(Address::domain(vec![b'y'; 256], 1).is_err());
        assert!(Address::domain(Vec::<u8>::new(), 1).is_err());
    }

    #[test]
    fn packet_strict_length() {
        // Невес: заголовок + фикс + адрес(None) + ровно SIZE байт.
        let mut buf = Vec::new();
        encode_packet(7, 8, 1, 0, &Address::none(), &[0xAA, 0xBB], &mut buf).unwrap();
        let pkt = parse_packet(&buf).unwrap();
        assert_eq!(pkt.assoc_id, 7);
        assert_eq!(pkt.pkt_id, 8);
        assert_eq!(pkt.frag_total, 1);
        assert_eq!(pkt.frag_id, 0);
        assert_eq!(pkt.size, 2);
        assert_eq!(pkt.data, &[0xAA, 0xBB]);
        assert_eq!(pkt.address, Address::None);

        // Лишние байты — ошибка.
        let mut extra = buf.clone();
        extra.push(0x00);
        assert_eq!(
            parse_packet(&extra).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
        // Недостающие байты payload.
        buf.truncate(buf.len() - 1);
        assert_eq!(parse_packet(&buf).unwrap_err().kind(), ErrorKind::Truncated);
    }

    #[test]
    fn auth_and_dissociate_and_heartbeat_parse() {
        let uuid = [0x11; 16];
        let token = [0x22; 32];
        let mut buf = Vec::new();
        encode_auth(&uuid, &token, &mut buf).unwrap();
        let (u, t, n) = parse_auth(&buf).unwrap();
        assert_eq!((u, t, n), (uuid, token, 50));

        let mut diss = [0u8; 4];
        encode_dissociate(0x1234, &mut diss);
        let (id, n) = parse_dissociate(&diss).unwrap();
        assert_eq!((id, n), (0x1234, 4));

        assert_eq!(parse_heartbeat(&HEARTBEAT_FRAME).unwrap(), 2);
        assert_eq!(
            parse_heartbeat(&[5, 4, 0]).unwrap_err().kind(),
            ErrorKind::InvalidFrame
        );
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            parse_host_port("192.0.2.1:443").unwrap(),
            Address::ipv4([192, 0, 2, 1], 443)
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]:80").unwrap(),
            Address::ipv6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                80
            )
        );
        assert_eq!(
            parse_host_port("example.com:8443").unwrap(),
            Address::domain("example.com", 8443).unwrap()
        );
        // Ошибки: нет ':', нулевой/невалидный порт, голый IPv6.
        assert_eq!(
            parse_host_port("example.com").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            parse_host_port("example.com:0").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            parse_host_port("example.com:99999").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            parse_host_port("::1:80").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn uuid_parsing() {
        let canonical = "3a738e45-6ca6-4a4e-a9ff-552e7be34be1";
        let parsed = parse_uuid(canonical).unwrap();
        assert_eq!(parsed[0], 0x3a);
        assert_eq!(parsed[15], 0xe1);
        // Регистр не важен.
        assert_eq!(parse_uuid(&canonical.to_uppercase()).unwrap(), parsed);
        // Ошибки: длина, дефисы, не-hex.
        assert_eq!(
            parse_uuid("3a738e45-6ca6-4a4e-a9ff-552e7be34be")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            parse_uuid("3a738e456ca64a4ea9ff552e7be34be1")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
        assert_eq!(
            parse_uuid("3a738e45-6ca6-4a4e-a9ff-552e7be34beG")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidAddress
        );
    }

    #[test]
    fn payload_too_large_is_refused_not_truncated() {
        let mut buf = Vec::new();
        let big = vec![0u8; u16::MAX as usize + 1];
        assert_eq!(
            encode_packet(1, 1, 1, 0, &Address::none(), &big, &mut buf)
                .unwrap_err()
                .kind(),
            ErrorKind::PayloadTooLarge
        );
        // Граница: ровно u16::MAX — валидно.
        let edge = vec![0u8; u16::MAX as usize];
        assert!(encode_packet(1, 1, 1, 0, &Address::none(), &edge, &mut buf).is_ok());
    }

    #[test]
    fn unknown_address_tag_is_fail_closed() {
        // Тег 0x03 не определён SPEC (перечислены 0x00/0x01/0x02/0xff).
        let e = parse_address(&[0x03, 0, 0, 0, 0, 0, 0]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "unknown address tag");
        // Диагностика пира (не секрет) — в context.
        assert_eq!(e.context().unwrap(), "0x03");
        // Пустой ввод — тег отсутствует.
        let e = parse_address(&[]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "address tag missing");
    }

    #[test]
    fn address_port_accessor() {
        assert_eq!(
            Address::domain("example.com", 8443).unwrap().port(),
            Some(8443)
        );
        assert_eq!(Address::ipv4([192, 0, 2, 1], 443).port(), Some(443));
        assert_eq!(
            Address::ipv6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                53
            )
            .port(),
            Some(53)
        );
        // None-адрес (не первый фрагмент) порта не имеет.
        assert_eq!(Address::none().port(), None);
    }

    #[test]
    fn encoded_len_guards_directly_constructed_domain() {
        // Конструктор `domain` отсекает >255; прямая конструкция variant'ом —
        // защита `encoded_len` (fail-closed вместо усечения префикса длины).
        let oversized = Address::Domain {
            name: vec![b'x'; u8::MAX as usize + 1],
            port: 80,
        };
        let e = oversized.encoded_len().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAddress);
        assert_eq!(e.detail(), "domain name longer than 255 bytes");
        // Ровно 255 — валидно: 1 тег + 1 длина + 255 имя + 2 порт.
        let max_name = Address::Domain {
            name: vec![b'x'; u8::MAX as usize],
            port: 80,
        };
        assert_eq!(max_name.encoded_len().unwrap(), 1 + 1 + 255 + 2);
        // Длины остальных тегов.
        assert_eq!(Address::none().encoded_len().unwrap(), 1);
        assert_eq!(Address::ipv4([0; 4], 1).encoded_len().unwrap(), 7);
        assert_eq!(Address::ipv6([0; 16], 1).encoded_len().unwrap(), 1 + 16 + 2);
    }

    #[test]
    fn encode_into_undersized_buffer_is_refused() {
        // IPv4-адресу нужно 7 байт; буфер меньше — fail-closed.
        let addr = Address::ipv4([192, 0, 2, 1], 443);
        let e = addr.encode(&mut [0u8; 6]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "address buffer too small");
        // Ровно в размер — ок (граница).
        let mut exact = [0u8; 7];
        assert_eq!(addr.encode(&mut exact).unwrap(), 7);
        // None-адрес: 1 байт.
        let mut one = [0u8; 1];
        assert_eq!(Address::none().encode(&mut one).unwrap(), 1);
        assert_eq!(one[0], 0xff);
    }

    #[test]
    fn to_display_renders_all_tags() {
        assert_eq!(Address::none().to_display(), "<none>");
        assert_eq!(
            Address::ipv4([192, 0, 2, 1], 443).to_display(),
            "192.0.2.1:443"
        );
        assert_eq!(
            Address::ipv6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                53
            )
            .to_display(),
            "[2001:db8::1]:53"
        );
        assert_eq!(
            Address::domain("example.com", 8443).unwrap().to_display(),
            "example.com:8443"
        );
        // Не-UTF8 имя (прямая конструкция variant'ом) — lossy, без паники.
        let invalid_utf8 = Address::Domain {
            name: vec![0xff, 0xfe],
            port: 80,
        };
        assert!(invalid_utf8.to_display().ends_with(":80"));
    }

    #[test]
    fn parse_address_truncated_fields() {
        // IPv4: тег есть, октеты обрезаны.
        let e = parse_address(&[0x01, 192, 0, 2]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "address field truncated");
        // IPv4: октеты есть, порт обрезан.
        assert!(parse_address(&[0x01, 192, 0, 2, 1, 0]).is_err());
        // IPv6: тело обрезано.
        assert!(parse_address(&[0x02, 0x20, 0x01]).is_err());
        // Домен: длина заявлена, имя/порт обрезаны.
        assert!(parse_address(&[0x00, 5, b'e', b'x']).is_err());
        assert!(parse_address(&[0x00, 1, b'e', 0]).is_err());
    }

    #[test]
    fn parse_packet_rejects_wrong_tag_and_short_body() {
        // Заголовок валиден, но тег не Packet (Heartbeat).
        let e = parse_packet(&HEARTBEAT_FRAME).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "expected Packet command");
        // Packet-кадр с обрезанными фикс-полями (< 8 байт тела).
        let e = parse_packet(&[VERSION, 0x02, 0x00, 0x01]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "packet fixed fields truncated");
        // Packet-кадр с валидным заголовком, но тег Auth.
        let mut auth = Vec::new();
        encode_auth(&[0x11; 16], &[0x22; 32], &mut auth).unwrap();
        assert_eq!(
            parse_packet(&auth).unwrap_err().detail(),
            "expected Packet command"
        );
    }

    #[test]
    fn parse_auth_rejects_wrong_tag_and_short_body() {
        // CONNECT-кадр вместо AUTH.
        let mut connect = Vec::new();
        encode_connect(&Address::ipv4([192, 0, 2, 1], 443), &mut connect).unwrap();
        let e = parse_auth(&connect).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "expected Authenticate command");
        // AUTH-кадр с обрезанным телом (< 48 байт).
        let e = parse_auth(&[VERSION, 0x00, 0x11, 0x22]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "auth body truncated");
    }

    #[test]
    fn parse_dissociate_rejects_wrong_tag_and_short_body() {
        // PACKET-кадр вместо DISSOCIATE.
        let mut pkt = Vec::new();
        encode_packet(1, 2, 1, 0, &Address::none(), &[], &mut pkt).unwrap();
        let e = parse_dissociate(&pkt).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "expected Dissociate command");
        // DISSOCIATE с одним байтом ASSOC_ID.
        let e = parse_dissociate(&[VERSION, 0x03, 0xab]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Truncated);
        assert_eq!(e.detail(), "dissociate assoc id truncated");
    }

    #[test]
    fn parse_heartbeat_rejects_wrong_tag() {
        // PACKET-кадр вместо HEARTBEAT.
        let mut pkt = Vec::new();
        encode_packet(1, 2, 1, 0, &Address::none(), &[], &mut pkt).unwrap();
        let e = parse_heartbeat(&pkt).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "expected Heartbeat command");
    }

    #[test]
    fn host_port_edge_cases() {
        // Невалидный IPv6-литерал в скобках.
        assert_eq!(
            parse_host_port("[not-an-ip]:80").unwrap_err().kind(),
            ErrorKind::InvalidAddress
        );
        // Пустые скобки.
        assert!(parse_host_port("[]:80").is_err());
        // Пустой хост (":80") — домен пуст → ошибка.
        assert!(parse_host_port(":80").is_err());
        // Порт вне u16 (отрицательный/большой) — ошибка парсинга.
        assert!(parse_host_port("example.com:-1").is_err());
        // IPv4-допустимая граница порта.
        assert_eq!(
            parse_host_port("192.0.2.1:65535").unwrap(),
            Address::ipv4([192, 0, 2, 1], 65535)
        );
    }

    #[test]
    fn uuid_hyphen_positions_are_strict() {
        // Каноничная форма, но дефис на позиции 13 заменён символом.
        let broken = "3a738e45-6ca6a4a4e-a9ff-552e7be34be1";
        assert_eq!(broken.len(), 36);
        let e = parse_uuid(broken).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidAddress);
        assert_eq!(e.detail(), "uuid hyphen position");
        // Дефис на позиции 23 заменён.
        let broken2 = "3a738e45-6ca6-4a4e-a9ff552e-7be34be1";
        assert_eq!(broken2.len(), 36);
        assert!(parse_uuid(broken2).is_err());
    }
}
