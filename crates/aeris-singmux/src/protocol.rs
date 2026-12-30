//! Sing-mux wire constants и грамматики (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12`:
//! - `protocol.go:16-25` — идентификаторы протоколов (`ProtocolSmux=0`,
//!   `ProtocolYAMux=1`, `ProtocolH2Mux=2`) и версий (`Version0=0`,
//!   `Version1=1`);
//! - `protocol.go:27-30` — PLACEHOLDER-адрес сессии
//!   `sp.mux.sing-box.arpa:444`;
//! - `protocol.go:38-101` — переговорный заголовок: `version` (1B) +
//!   `protocol` (1B); при `Version1` — флаг паддинга (1B) и, если
//!   включён, `paddingLen` (u16 BE) + столько случайных байт;
//!   длина паддинга — `256 + rand.Intn(512)` (`protocol.go:83`);
//! - `protocol.go:103-158` — `StreamRequest`: `flags` (u16 BE;
//!   `flagUDP=1`, `flagAddr=2`) + адрес+порт;
//! - `protocol.go:161-178` — `StreamResponse`: статус (1B; 0=успех,
//!   1=ошибка) + при ошибке VString-сообщение;
//! - адресный кодек — `metacubex/sing@v0.5.9/common/metadata/
//!   serializer.go:50-129` + `socksaddr.go:3-6` (дефолтный
//!   `SocksaddrSerializer`: 0x01=IPv4 (4B), 0x04=IPv6 (16B,
//!   `.Unwrap()` — map-адреса разворачиваются при чтении,
//!   `serializer.go:158`), 0x03=Fqdn (u8-длина + байты, максимум 255 —
//!   `serializer.go:212-222`); порт — u16 BE, пишется ТОЛЬКО для
//!   валидного адреса (`serializer.go:111-113`); пустой адрес —
//!   семейство 0xFF без порта (`serializer.go:159-161`);
//! - VString — `sing@v0.5.9/common/rw/varint.go:65-79`: LEB128-длина
//!   + сырые байты.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Протокол `smux` (эталон `protocol.go:17`).
pub const PROTOCOL_SMUX: u8 = 0;
/// Протокол `yamux` (эталон `protocol.go:18`).
pub const PROTOCOL_YAMUX: u8 = 1;
/// Протокол `h2mux` (эталон `protocol.go:19`; дефолт эталона —
/// `client.go:72`: пустое имя → h2mux).
pub const PROTOCOL_H2MUX: u8 = 2;

/// Имя протокола сессии (паритет множества `client.go:71-80`;
/// неизвестное имя отклоняется на гейте `aeris-config` C8 —
/// отказ-время как эталоне `mux.NewClient`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// h2mux (дефолт эталона: пустое имя — `client.go:72`).
    #[default]
    H2Mux,
    /// smux v1.
    Smux,
    /// yamux.
    Yamux,
}

impl Protocol {
    /// Разбор имени конфига (`""`/`h2mux`/`smux`/`yamux`;
    /// неизвестное — `None`, паритет `client.go:71-80`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Protocol> {
        match name {
            "" | "h2mux" => Some(Protocol::H2Mux),
            "smux" => Some(Protocol::Smux),
            "yamux" => Some(Protocol::Yamux),
            _ => None,
        }
    }

    /// Имя протокола для диагностики (без значений профиля).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::H2Mux => "h2mux",
            Protocol::Smux => "smux",
            Protocol::Yamux => "yamux",
        }
    }

    /// Wire-идентификатор протокола (паритет `protocol.go:16-20`).
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Protocol::Smux => PROTOCOL_SMUX,
            Protocol::Yamux => PROTOCOL_YAMUX,
            Protocol::H2Mux => PROTOCOL_H2MUX,
        }
    }
}

/// Negotiation-версия 0: заголовок без флага паддинга
/// (эталон `protocol.go:23`).
pub const VERSION0: u8 = 0;
/// Negotiation-версия 1: заголовок + флаг паддинга
/// (эталон `protocol.go:24`).
pub const VERSION1: u8 = 1;

/// Флаг UDP-сети `StreamRequest` (эталон `protocol.go:104`).
pub const FLAG_UDP: u16 = 1;
/// Флаг адреса пакета `StreamRequest` (эталон `protocol.go:105`).
pub const FLAG_ADDR: u16 = 2;
/// Статус успеха `StreamResponse` (эталон `protocol.go:106`).
pub const STATUS_SUCCESS: u8 = 0;
/// Статус ошибки `StreamResponse` (эталон `protocol.go:107`).
pub const STATUS_ERROR: u8 = 1;

/// PLACEHOLDER-домен underlying-соединения сессии (эталон
/// `client.go:27-30`: `M.Socksaddr{Fqdn: "sp.mux.sing-box.arpa",
/// Port: 444}`): REALITY-цель едет в `StreamRequest` стрима, а
/// underlying-соединение ноды ведётся на этот фиксированный адрес.
pub const SESSION_PLACEHOLDER_DOMAIN: &str = "sp.mux.sing-box.arpa";
/// PLACEHOLDER-порт underlying-соединения сессии (эталон
/// `client.go:30`).
pub const SESSION_PLACEHOLDER_PORT: u16 = 444;

/// Переговорный заголовок сессии (эталон `protocol.go:32-36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Версия переговорного заголовка (0/1).
    pub version: u8,
    /// Идентификатор протокола сессии.
    pub protocol: u8,
    /// Включён ли паддинг (только при `VERSION1`).
    pub padding: bool,
}

impl Request {
    /// Кодировка заголовка (+ опциональный случайный паддинг при
    /// `VERSION1 + padding` — длина `256 + rand(0..512)`, паритет
    /// `protocol.go:83`; энтропия — `rand::rng()`-эквивалент ниже).
    ///
    /// Возвращает заголовок; паддинг-БАЙТЫ не входят (эталон
    /// `EncodeRequest` расширяет буфер нулями — содержимое
    /// незначимо, длина — да).
    pub fn encode(&self, padding_len: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.push(self.version);
        out.push(self.protocol);
        if self.version == VERSION1 {
            out.push(u8::from(self.padding));
            if self.padding {
                out.extend_from_slice(&padding_len.to_be_bytes());
            }
        }
        out
    }

    /// Длина заголовка версии 0 (эталон `protocol.go:76-78`).
    pub const fn version0_len() -> usize {
        2
    }

    /// Полный переговорный префикс: заголовок + НУЛЕВЫЕ
    /// паддинг-байты при `VERSION1 + padding` (паритет
    /// `EncodeRequest`: `buffer.Extend(paddingLen)` —
    /// `buf.Buffer` дополняет НУлями, `protocol.go:96`).
    #[must_use]
    pub fn prefix(&self, padding_len: u16) -> Vec<u8> {
        let mut out = self.encode(padding_len);
        if self.version == VERSION1 && self.padding {
            out.resize(out.len() + usize::from(padding_len), 0);
        }
        out
    }
}

/// Случайная длина паддинга переговорного заголовка
/// (паритет `256 + rand.Intn(512)` — `protocol.go:83`).
pub fn random_padding_len() -> u16 {
    // Без новой зависимости: детерминированная обёртка над
    // системной энтропией ноды (транспортная случайность паддинга —
    // не криптографический секрет; источник — время+адресный шум
    // процесса).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    256 + ((nanos >> 16) % 512) as u16
}

/// Цель мультиплекс-стрима (адресный дом — паритет
/// `M.Socksaddr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// IPv4-цель.
    V4(Ipv4Addr),
    /// IPv6-цель.
    V6(Ipv6Addr),
    /// Домен (u8-длина; максимум 255 байт — эталон
    /// `serializer.go:213-216` «fqdn too long»).
    Domain(String),
}

/// Кодировка адреса+порта `StreamRequest` (паритет
/// `SocksaddrSerializer.WriteAddrPort`: адрес, затем u16 BE порт;
/// порт НЕ пишется для невалидной цели — `serializer.go:111-113`;
/// невалидная = пустой адрес — семейство 0xFF, `serializer.go:52-53`).
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] — домен длиннее 255 байт.
pub fn encode_address(out: &mut Vec<u8>, address: &Address, port: Option<u16>) -> io::Result<()> {
    match address {
        Address::V4(addr) => {
            out.push(0x01);
            out.extend_from_slice(&addr.octets());
        }
        Address::V6(addr) => {
            out.push(0x04);
            out.extend_from_slice(&addr.octets());
        }
        Address::Domain(domain) => {
            if domain.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the sing-mux domain exceeds 255 bytes",
                ));
            }
            out.push(0x03);
            out.push(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    if let Some(port) = port {
        out.extend_from_slice(&port.to_be_bytes());
    }
    Ok(())
}

/// Запрос открытия мультиплекс-стрима (эталон `protocol.go:110-158`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamRequest {
    /// UDP-сеть (флаг `flagUDP`).
    pub udp: bool,
    /// Адрес цели.
    pub address: Address,
    /// Порт цели (`None` — невалидная цель: порт не кодируется).
    pub port: Option<u16>,
    /// Флаг адреса пакета (флаг `flagAddr`).
    pub packet_addr: bool,
}

impl StreamRequest {
    /// Кодировка запроса (паритет `EncodeStreamRequest`: u16 BE
    /// флаги + адрес+порт; `packet_addr` с невалидной целью —
    /// подстановка PLACEHOLDER-адреса, `protocol.go:150-155`).
    ///
    /// # Errors
    ///
    /// Прокси-ошибка [`encode_address`] (домен > 255 байт).
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut flags = 0u16;
        if self.udp {
            flags |= FLAG_UDP;
        }
        if self.packet_addr {
            flags |= FLAG_ADDR;
        }
        // Невалидная цель + флаг адреса пакета → PLACEHOLDER-адрес
        // С его портом (паритет protocol.go:152-155).
        let (address, port) = if self.packet_addr && self.port.is_none() {
            (
                &Address::Domain(SESSION_PLACEHOLDER_DOMAIN.to_owned()),
                Some(SESSION_PLACEHOLDER_PORT),
            )
        } else {
            (&self.address, self.port)
        };
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&flags.to_be_bytes());
        encode_address(&mut out, address, port)?;
        Ok(out)
    }
}

/// Ответ на открытие стрима (эталон `protocol.go:161-178`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamResponse {
    /// Статус (0=успех).
    pub status: u8,
    /// Сообщение ошибки (VString — только при статусе ошибки).
    pub message: String,
}

/// Чтение VString (LEB128-длина + байты — паритет
/// `rw.ReadVString`).
///
/// # Errors
/// [`io::ErrorKind::InvalidData`] — повреждённый LEB128 или
/// обрыв.
pub fn read_vstring(bytes: &mut ByteCursor<'_>) -> io::Result<String> {
    let mut length: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = bytes.read_u8()?;
        length |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the sing-mux vstring length overflows",
            ));
        }
    }
    let length = usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the vstring length is too big"))?;
    let raw = bytes.read_slice(length)?;
    String::from_utf8(raw.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8"))
}

/// POS-курсор байтов (чтение без буферизации — кадры уже
/// прочитаны).
pub struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    /// Новый курсор.
    pub const fn new(bytes: &'a [u8]) -> Self {
        ByteCursor { bytes, pos: 0 }
    }

    /// Один байт.
    ///
    /// # Errors
    /// [`io::ErrorKind::UnexpectedEof`] — конец буфера.
    pub fn read_u8(&mut self) -> io::Result<u8> {
        let byte = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the frame ended"))?;
        self.pos += 1;
        Ok(byte)
    }

    /// Срез фиксированной длины.
    ///
    /// # Errors
    /// [`io::ErrorKind::UnexpectedEof`] — нехватка байт.
    pub fn read_slice(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the frame ended"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Остаток буфера.
    pub fn remainder(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
}

/// Чтение `StreamResponse` из хвоста кадра (паритет
/// `ReadStreamResponse`: статус + VString при ошибке).
///
/// # Errors
/// Прокси-ошибки [`read_vstring`] / [`ByteCursor`].
pub fn decode_stream_response(bytes: &mut ByteCursor<'_>) -> io::Result<StreamResponse> {
    let status = bytes.read_u8()?;
    let message = if status == STATUS_ERROR {
        read_vstring(bytes)?
    } else {
        String::new()
    };
    Ok(StreamResponse { status, message })
}

/// Чтение `StreamRequest` из хвоста кадра (паритет
/// `ReadStreamRequest` @ `protocol.go:116-135`: u16 BE флаги +
/// `SocksaddrSerializer.ReadAddrPort` — `serializer.go:175-196`:
/// адрес (семейство 0x01/0x04/0x03), затем порт u16 BE;
/// `packet_addr` значим только для UDP-флага — маска эталона
/// `:128-133`).
///
/// Отличия (задокументированы):
/// - семейство 0xFF (пустой адрес эталона `AddressFamilyEmpty`) —
///   ОТКАЗ: дом [`Address`] пустой формы не имеет, клиентская
///   обёртка его не кодирует (невалидная цель отказывает раньше —
///   [`encode_address`]);
/// - не-UTF8 тело домена лоссируется (эталонная Go-строка — байты
///   без валидации).
///
/// # Errors
/// Прокси-ошибки [`ByteCursor`]; неизвестное семейство адреса;
/// пустой адрес.
pub fn decode_stream_request(bytes: &mut ByteCursor<'_>) -> io::Result<StreamRequest> {
    let mut flags_bytes = [0u8; 2];
    flags_bytes.copy_from_slice(bytes.read_slice(2)?);
    let flags = u16::from_be_bytes(flags_bytes);
    let udp = flags & FLAG_UDP != 0;
    // Маска эталона: флаг адреса пакета читается ТОЛЬКО в UDP-ветке
    // (`protocol.go:128-133`).
    let packet_addr = udp && flags & FLAG_ADDR != 0;
    let family = bytes.read_u8()?;
    let address = match family {
        0x01 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(bytes.read_slice(4)?);
            Address::V4(Ipv4Addr::from(octets))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes.read_slice(16)?);
            Address::V6(Ipv6Addr::from(octets))
        }
        0x03 => {
            let len = bytes.read_u8()? as usize;
            Address::Domain(String::from_utf8_lossy(bytes.read_slice(len)?).into_owned())
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the sing-mux stream request carries an empty address",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the sing-mux address family {other:#04x} is unknown"),
            ));
        }
    };
    // Порт u16 BE после валидного адреса (паритет
    // `serializer.go:188-190`; 0xFF-ветка выше уже отказала).
    let mut port_bytes = [0u8; 2];
    port_bytes.copy_from_slice(bytes.read_slice(2)?);
    Ok(StreamRequest {
        udp,
        address,
        port: Some(u16::from_be_bytes(port_bytes)),
        packet_addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version0_header_is_two_bytes() {
        let request = Request {
            version: VERSION0,
            protocol: PROTOCOL_SMUX,
            padding: false,
        };
        assert_eq!(request.encode(0), vec![0, PROTOCOL_SMUX]);
    }

    #[test]
    fn version1_header_carries_the_padding_flag() {
        let request = Request {
            version: VERSION1,
            protocol: PROTOCOL_H2MUX,
            padding: true,
        };
        assert_eq!(request.encode(300), vec![1, PROTOCOL_H2MUX, 1, 1, 44]);
        let quiet = Request {
            version: VERSION1,
            protocol: PROTOCOL_YAMUX,
            padding: false,
        };
        assert_eq!(quiet.encode(0), vec![1, PROTOCOL_YAMUX, 0]);
    }

    #[test]
    fn address_grammar_matches_the_reference() {
        let mut out = Vec::new();
        encode_address(&mut out, &Address::V4([198, 51, 100, 1].into()), Some(443)).unwrap();
        assert_eq!(out, vec![0x01, 198, 51, 100, 1, 1, 187]);
        let mut out = Vec::new();
        encode_address(&mut out, &Address::Domain("example.com".into()), Some(80)).unwrap();
        assert_eq!(
            out,
            vec![
                0x03, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0, 80
            ]
        );
        // Невалидная цель: порт НЕ кодируется (паритет
        // serializer.go:111-113).
        let mut out = Vec::new();
        encode_address(&mut out, &Address::Domain("x".into()), None).unwrap();
        assert_eq!(out, vec![0x03, 1, b'x']);
    }

    #[test]
    fn overlong_domain_refuses() {
        let long = "a".repeat(256);
        let mut out = Vec::new();
        let error = encode_address(&mut out, &Address::Domain(long), Some(1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn stream_request_flags_carry_udp_and_addr() {
        let request = StreamRequest {
            udp: true,
            address: Address::V4([1, 2, 3, 4].into()),
            port: Some(53),
            packet_addr: true,
        };
        // Паритет EncodeStreamRequest: флаги u16 BE (UDP|Addr =
        // 0x0003) + семейство 0x01 + 4 байта IPv4 + порт u16 BE.
        assert_eq!(request.encode().unwrap(), vec![0, 3, 1, 1, 2, 3, 4, 0, 53]);
    }

    #[test]
    fn vstring_and_response_round_trip() {
        // LEB128: длина 300 → 0xAC 0x02 (паритет uvarint).
        let mut bytes = vec![STATUS_ERROR, 0xac, 0x02];
        bytes.extend_from_slice(&"x".repeat(300).into_bytes());
        let mut cursor = ByteCursor::new(&bytes);
        let response = decode_stream_response(&mut cursor).unwrap();
        assert_eq!(response.status, STATUS_ERROR);
        assert_eq!(response.message.len(), 300);

        let ok = [STATUS_SUCCESS];
        let mut cursor = ByteCursor::new(&ok);
        let response = decode_stream_response(&mut cursor).unwrap();
        assert_eq!(response.status, STATUS_SUCCESS);
        assert!(response.message.is_empty());
    }

    #[test]
    fn stream_request_decodes_the_encoder_grammar() {
        // Round-trip: кодировка → декодирование (семейства + флаги).
        for request in [
            StreamRequest {
                udp: false,
                address: Address::V4([198, 51, 100, 1].into()),
                port: Some(443),
                packet_addr: false,
            },
            StreamRequest {
                udp: false,
                address: Address::V6([0x20; 16].into()),
                port: Some(80),
                packet_addr: false,
            },
            StreamRequest {
                udp: true,
                address: Address::Domain("sp.mux.sing-box.arpa".into()),
                port: Some(444),
                packet_addr: true,
            },
        ] {
            let bytes = request.encode().unwrap();
            let mut cursor = ByteCursor::new(&bytes);
            let decoded = decode_stream_request(&mut cursor).unwrap();
            assert_eq!(decoded, request);
            assert!(cursor.remainder().is_empty());
        }
    }

    #[test]
    fn stream_request_decode_masks_packet_addr_like_the_reference() {
        // Маска эталона `protocol.go:128-133`: флаг адреса пакета
        // значим ТОЛЬКО в UDP-ветке (TCP-запрос с FLAG_ADDR —
        // packet_addr=false после декодирования).
        let request = StreamRequest {
            udp: false,
            address: Address::V4([1, 2, 3, 4].into()),
            port: Some(53),
            packet_addr: true,
        };
        let bytes = request.encode().unwrap();
        let mut cursor = ByteCursor::new(&bytes);
        let decoded = decode_stream_request(&mut cursor).unwrap();
        assert!(!decoded.udp);
        assert!(!decoded.packet_addr, "the TCP mask of the reference");
        assert_eq!(decoded.port, Some(53));
    }

    #[test]
    fn stream_request_decode_refuses_the_house_edge_cases() {
        // Пустой адрес (семейство 0xFF) — дом-отказ (отличие
        // задокументировано в доке функции).
        let mut cursor = ByteCursor::new(&[0, 0, 0xff]);
        let error = decode_stream_request(&mut cursor).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // Неизвестное семейство.
        let mut cursor = ByteCursor::new(&[0, 0, 0x07]);
        assert!(decode_stream_request(&mut cursor).is_err());
        // Обрыв (порт не дочитан).
        let mut cursor = ByteCursor::new(&[0, 3, 1, 1, 2, 3, 4]);
        assert!(decode_stream_request(&mut cursor).is_err());
    }
}
