//! Кодек KCP-сегментов — побайтовый чистая комната оркл
//! `transport/mkcp/segment.go` @ `af0c8cd6` (формат идентичен
//! Xray `transport/internet/kcp/segment.go` и v2ray — наследие v2ray).
//!
//! Раскладка (всё big-endian):
//!
//! * общие 4 байта: `conv u16 | cmd u8 | option u8`;
//! * DATA (cmd=1, 18+N): `timestamp u32 | number u32 | sendingNext u32 |
//!   payloadLen u16 | payload`;
//! * ACK (cmd=0, 17+4N): `receivingWindow u32 | receivingNext u32 |
//!   timestamp u32 | count u8 | numbers u32×N`;
//! * CmdOnly (cmd=2/3, 16): `sendingNext u32 | receivingNext u32 |
//!   peerRTO u32`.
//!
//! Парсинг (`readSegment`): нехватка байт → `None` (остаток датаграммы
//! отбрасывается вызывающим — семантика оркл `packetReader.read`);
//! любой `cmd` кроме 0/1 разбирается как CmdOnly (ветка `default` оркл).

/// Команда ACK.
pub const COMMAND_ACK: u8 = 0;
/// Команда DATA.
pub const COMMAND_DATA: u8 = 1;
/// Команда TERMINATE.
pub const COMMAND_TERMINATE: u8 = 2;
/// Команда PING.
pub const COMMAND_PING: u8 = 3;
/// Опция «закрывается» (оркл `segmentOptionClose`).
pub const OPTION_CLOSE: u8 = 1;
/// Overhead DATA-сегмента без payload (оркл `dataSegmentOverhead`).
pub const DATA_SEGMENT_OVERHEAD: usize = 18;

/// DATA-сегмент (серилизуемая часть; рантайм-поля `transmit`/`timeout`
/// живут в send-window соединения — оркл `dataSegment` сериализует только
/// wire-поля).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSegment {
    pub conv: u16,
    pub option: u8,
    pub timestamp: u32,
    pub number: u32,
    pub sending_next: u32,
    pub payload: Vec<u8>,
}

/// ACK-сегмент.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckSegment {
    pub conv: u16,
    pub option: u8,
    pub receiving_window: u32,
    pub receiving_next: u32,
    pub timestamp: u32,
    pub numbers: Vec<u32>,
}

/// CmdOnly-сегмент (TERMINATE/PING и любые прочие команды).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdOnlySegment {
    pub conv: u16,
    pub cmd: u8,
    pub option: u8,
    pub sending_next: u32,
    pub receiving_next: u32,
    pub peer_rto: u32,
}

/// Сегмент KCP (любой из трёх форм).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Data(DataSegment),
    Ack(AckSegment),
    CmdOnly(CmdOnlySegment),
}

impl Segment {
    /// Conversation id (оркл `conversation()`).
    pub fn conversation(&self) -> u16 {
        match self {
            Self::Data(s) => s.conv,
            Self::Ack(s) => s.conv,
            Self::CmdOnly(s) => s.conv,
        }
    }

    /// Команда (оркл `command()`; у DATA/Ack — константа формы).
    pub fn command(&self) -> u8 {
        match self {
            Self::Data(_) => COMMAND_DATA,
            Self::Ack(_) => COMMAND_ACK,
            Self::CmdOnly(s) => s.cmd,
        }
    }

    /// Опция сегмента.
    pub fn option(&self) -> u8 {
        match self {
            Self::Data(s) => s.option,
            Self::Ack(s) => s.option,
            Self::CmdOnly(s) => s.option,
        }
    }

    /// Размер серилизованного сегмента в байтах (оркл `byteSize()`).
    pub fn byte_size(&self) -> usize {
        match self {
            Self::Data(s) => DATA_SEGMENT_OVERHEAD + s.payload.len(),
            Self::Ack(s) => 17 + s.numbers.len() * 4,
            Self::CmdOnly(_) => 16,
        }
    }

    /// Сериализация в буфер точного размера [`Self::byte_size`]
    /// (оркл `serialize`; паника при нехватке места — как невалидный
    /// вызов оркл).
    pub fn serialize(&self, buf: &mut [u8]) {
        let need = self.byte_size();
        assert!(buf.len() >= need, "segment buffer too small");
        match self {
            Self::Data(s) => {
                buf[0..2].copy_from_slice(&s.conv.to_be_bytes());
                buf[2] = COMMAND_DATA;
                buf[3] = s.option;
                buf[4..8].copy_from_slice(&s.timestamp.to_be_bytes());
                buf[8..12].copy_from_slice(&s.number.to_be_bytes());
                buf[12..16].copy_from_slice(&s.sending_next.to_be_bytes());
                buf[16..18].copy_from_slice(&(s.payload.len() as u16).to_be_bytes());
                buf[18..need].copy_from_slice(&s.payload);
            }
            Self::Ack(s) => {
                buf[0..2].copy_from_slice(&s.conv.to_be_bytes());
                buf[2] = COMMAND_ACK;
                buf[3] = s.option;
                buf[4..8].copy_from_slice(&s.receiving_window.to_be_bytes());
                buf[8..12].copy_from_slice(&s.receiving_next.to_be_bytes());
                buf[12..16].copy_from_slice(&s.timestamp.to_be_bytes());
                buf[16] = s.numbers.len() as u8;
                let mut n = 17;
                for number in &s.numbers {
                    buf[n..n + 4].copy_from_slice(&number.to_be_bytes());
                    n += 4;
                }
            }
            Self::CmdOnly(s) => {
                buf[0..2].copy_from_slice(&s.conv.to_be_bytes());
                buf[2] = s.cmd;
                buf[3] = s.option;
                buf[4..8].copy_from_slice(&s.sending_next.to_be_bytes());
                buf[8..12].copy_from_slice(&s.receiving_next.to_be_bytes());
                buf[12..16].copy_from_slice(&s.peer_rto.to_be_bytes());
            }
        }
    }

    /// Парсинг одного сегмента из начала буфера (оркл `readSegment`).
    ///
    /// `None` — нехватка байт (вызывающий отбрасывает остаток);
    /// `Some((segment, consumed))` — сегмент и число потреблённых байт.
    pub fn parse(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < 4 {
            return None;
        }
        let conv = u16::from_be_bytes([buf[0], buf[1]]);
        let cmd = buf[2];
        let opt = buf[3];
        let b = &buf[4..];
        match cmd {
            COMMAND_DATA => {
                if b.len() < 14 {
                    return None;
                }
                let data_len = u16::from_be_bytes([b[12], b[13]]) as usize;
                if b.len() < 14 + data_len {
                    return None;
                }
                let seg = DataSegment {
                    conv,
                    option: opt,
                    timestamp: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                    number: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                    sending_next: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                    payload: b[14..14 + data_len].to_vec(),
                };
                Some((Self::Data(seg), 4 + 14 + data_len))
            }
            COMMAND_ACK => {
                if b.len() < 13 {
                    return None;
                }
                let count = b[12] as usize;
                if b.len() < 13 + count * 4 {
                    return None;
                }
                let mut numbers = Vec::with_capacity(count);
                for i in 0..count {
                    numbers.push(u32::from_be_bytes([
                        b[13 + i * 4],
                        b[14 + i * 4],
                        b[15 + i * 4],
                        b[16 + i * 4],
                    ]));
                }
                let seg = AckSegment {
                    conv,
                    option: opt,
                    receiving_window: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                    receiving_next: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                    timestamp: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                    numbers,
                };
                Some((Self::Ack(seg), 4 + 13 + count * 4))
            }
            // Оркл `default`: любая иная команда — CmdOnly-форма.
            _ => {
                if b.len() < 12 {
                    return None;
                }
                let seg = CmdOnlySegment {
                    conv,
                    cmd,
                    option: opt,
                    sending_next: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                    receiving_next: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                    peer_rto: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                };
                Some((Self::CmdOnly(seg), 4 + 12))
            }
        }
    }
}

/// Разбор всех сегментов из буфера (оркл `packetReader.read` цикл:
/// `None` → остановка, остаток отбрасывается).
pub fn parse_all(buf: &[u8]) -> Vec<Segment> {
    let mut segments = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        match Segment::parse(rest) {
            Some((seg, consumed)) => {
                segments.push(seg);
                rest = &rest[consumed..];
            }
            None => break,
        }
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_segment_layout() {
        let seg = Segment::Data(DataSegment {
            conv: 0x1234,
            option: 0,
            timestamp: 0xAABBCCDD,
            number: 7,
            sending_next: 3,
            payload: vec![1, 2, 3],
        });
        assert_eq!(seg.byte_size(), 21);
        let mut buf = vec![0u8; seg.byte_size()];
        seg.serialize(&mut buf);
        assert_eq!(
            buf,
            vec![
                0x12, 0x34, // conv
                0x01, 0x00, // cmd=DATA, option
                0xAA, 0xBB, 0xCC, 0xDD, // timestamp
                0x00, 0x00, 0x00, 0x07, // number
                0x00, 0x00, 0x00, 0x03, // sendingNext
                0x00, 0x03, // payloadLen
                1, 2, 3, // payload
            ]
        );
        let (parsed, consumed) = Segment::parse(&buf).unwrap();
        assert_eq!(consumed, 21);
        assert_eq!(parsed, seg);
    }

    #[test]
    fn ack_segment_layout() {
        let seg = Segment::Ack(AckSegment {
            conv: 1,
            option: OPTION_CLOSE,
            receiving_window: 100,
            receiving_next: 50,
            timestamp: 999,
            numbers: vec![40, 41, 42],
        });
        assert_eq!(seg.byte_size(), 17 + 12);
        let mut buf = vec![0u8; seg.byte_size()];
        seg.serialize(&mut buf);
        assert_eq!(buf[2], COMMAND_ACK);
        assert_eq!(buf[3], OPTION_CLOSE);
        assert_eq!(buf[16], 3);
        let (parsed, consumed) = Segment::parse(&buf).unwrap();
        assert_eq!(consumed, 29);
        assert_eq!(parsed, seg);
    }

    #[test]
    fn cmd_only_layout() {
        let seg = Segment::CmdOnly(CmdOnlySegment {
            conv: 2,
            cmd: COMMAND_PING,
            option: 0,
            sending_next: 10,
            receiving_next: 20,
            peer_rto: 100,
        });
        assert_eq!(seg.byte_size(), 16);
        let mut buf = vec![0u8; seg.byte_size()];
        seg.serialize(&mut buf);
        assert_eq!(buf[2], COMMAND_PING);
        let (parsed, consumed) = Segment::parse(&buf).unwrap();
        assert_eq!(consumed, 16);
        assert_eq!(parsed, seg);
    }

    #[test]
    fn parse_truncated_returns_none() {
        // Меньше 4 байт — нет.
        assert!(Segment::parse(&[0, 0, 1]).is_none());
        // DATA с нехваткой заголовка/данных.
        let mut buf = vec![0u8; 4 + 14];
        buf[2] = COMMAND_DATA;
        buf[4 + 12] = 0;
        buf[4 + 13] = 5; // dataLen=5, данных нет.
        assert!(Segment::parse(&buf).is_none());
        // ACK с нехваткой списка.
        let mut buf = vec![0u8; 4 + 13];
        buf[2] = COMMAND_ACK;
        buf[4 + 12] = 2; // count=2, чисел нет.
        assert!(Segment::parse(&buf).is_none());
        // CmdOnly с нехваткой.
        let mut buf = vec![0u8; 4 + 11];
        buf[2] = COMMAND_TERMINATE;
        assert!(Segment::parse(&buf).is_none());
    }

    #[test]
    fn unknown_command_parses_as_cmd_only() {
        // Оркл `default`: cmd=99 → CmdOnly-форма.
        let buf = [0u8, 0, 99, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let (seg, consumed) = Segment::parse(&buf).unwrap();
        assert_eq!(consumed, 16);
        match seg {
            // D (D-54 б3): ветка паники мертва — cmd=99 гарантированно
            // парсится как CmdOnly (оркл default-ветка); достижима
            // только при поломке самого теста.
            Segment::CmdOnly(s) => assert_eq!(s.cmd, 99),
            _ => panic!("expected CmdOnly"),
        }
    }

    #[test]
    fn parse_all_multiple_segments_and_tail_discard() {
        let a = Segment::CmdOnly(CmdOnlySegment {
            conv: 1,
            cmd: COMMAND_PING,
            option: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 0,
        });
        let b = Segment::Data(DataSegment {
            conv: 1,
            option: 0,
            timestamp: 0,
            number: 0,
            sending_next: 0,
            payload: vec![9],
        });
        let mut buf = Vec::new();
        for seg in [&a, &b] {
            let mut tmp = vec![0u8; seg.byte_size()];
            seg.serialize(&mut tmp);
            buf.extend_from_slice(&tmp);
        }
        // Хвост < минимального сегмента отбрасывается (семантика оркл).
        buf.extend_from_slice(&[0, 0, 1]);
        let parsed = parse_all(&buf);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], a);
        assert_eq!(parsed[1], b);
    }

    #[test]
    fn accessors_conversation_command_option() {
        // Оркл conversation()/command()/option() — все три формы.
        let data = Segment::Data(DataSegment {
            conv: 0x1234,
            option: 2,
            timestamp: 0,
            number: 0,
            sending_next: 0,
            payload: vec![],
        });
        let ack = Segment::Ack(AckSegment {
            conv: 0x0102,
            option: OPTION_CLOSE,
            receiving_window: 0,
            receiving_next: 0,
            timestamp: 0,
            numbers: vec![],
        });
        let cmd = Segment::CmdOnly(CmdOnlySegment {
            conv: 0x0304,
            cmd: COMMAND_TERMINATE,
            option: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 0,
        });
        assert_eq!(data.conversation(), 0x1234);
        assert_eq!(data.command(), COMMAND_DATA);
        assert_eq!(data.option(), 2);
        assert_eq!(ack.conversation(), 0x0102);
        assert_eq!(ack.command(), COMMAND_ACK);
        assert_eq!(ack.option(), OPTION_CLOSE);
        assert_eq!(cmd.conversation(), 0x0304);
        assert_eq!(cmd.command(), COMMAND_TERMINATE);
        assert_eq!(cmd.option(), 0);
    }

    #[test]
    fn parse_truncated_exact_boundaries() {
        // DATA: ровно 13 байт после общего заголовка (< 14) → None.
        let mut buf = vec![0u8; 4 + 13];
        buf[2] = COMMAND_DATA;
        assert!(Segment::parse(&buf).is_none());
        // DATA: ровно 14+0 — валидный сегмент с пустым payload.
        let mut buf = vec![0u8; 4 + 14];
        buf[2] = COMMAND_DATA;
        let (seg, consumed) = Segment::parse(&buf).expect("14 байт хватает");
        assert_eq!(consumed, 18);
        assert!(matches!(seg, Segment::Data(ref s) if s.payload.is_empty()));
        // ACK: ровно 12 байт после заголовка (< 13) → None.
        let mut buf = vec![0u8; 4 + 12];
        buf[2] = COMMAND_ACK;
        assert!(Segment::parse(&buf).is_none());
        // ACK: ровно 13 + count*4 — валиден (count=0).
        let mut buf = vec![0u8; 4 + 13];
        buf[2] = COMMAND_ACK;
        let (seg, consumed) = Segment::parse(&buf).expect("13 байт хватает");
        assert_eq!(consumed, 17);
        assert!(matches!(seg, Segment::Ack(ref a) if a.numbers.is_empty()));
        // ACK: count=1, нехватка одного числа → None.
        let mut buf = vec![0u8; 4 + 13 + 3];
        buf[2] = COMMAND_ACK;
        buf[4 + 12] = 1;
        assert!(Segment::parse(&buf).is_none());
        // CmdOnly (любое неизвестное cmd): ровно 12 — валиден.
        let mut buf = vec![0u8; 4 + 12];
        buf[2] = 7;
        let (seg, consumed) = Segment::parse(&buf).expect("12 байт хватает");
        assert_eq!(consumed, 16);
        assert!(matches!(seg, Segment::CmdOnly(_)));
        // Пустой буфер → None (граница < 4).
        assert!(Segment::parse(&[]).is_none());
    }
}
