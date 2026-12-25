//! Заголовки-маскировка пакета — чистая комната оркл
//! `transport/mkcp/header.go` @ `af0c8cd6`.
//!
//! Имя заголовка (`mkcp-opts.header`, регистронезависимо):
//!
//! * `""` / `none` / `noop` → [`PacketHeader::Noop`] (0 байт);
//! * `srtp` → 4 байта: `0xb5e8` BE + инкрементный `number u16`
//!   (случайные 16 бит старт; инкремент **до** записи);
//! * `utp` → 4 байта: `connectionID u16` (случайные 16 бит) +
//!   `0x01` + `0x00` (без инкремента);
//! * `wechat-video` / `wechat` → 13 байт: `a1 08` + инкрементный
//!   `sn u32` (старт — случайные 16 бит) + `00 10 11 18 30 22 30`;
//! * `dtls` → 13 байт: `17 fe fd` + `epoch u16` (случайный старт) +
//!   `00 00` + `sequence u32` (от 0, инкремент после записи) +
//!   `length u16` (старт 17; после записи `+= 17`, при `> 100`
//!   `-= 50`);
//! * `wireguard` → 4 байта: `04 00 00 00` (константа);
//! * неизвестное имя → Noop (оркл `default`).
//!
//! Оркл использует `math/rand` (`rand.Int63() >> 47` — случайные
//! 16 бит); Aeris использует CSPRNG (D-30: aws-lc-rs) — распределение
//! эквивалентно (равномерные 16 бит), wire-семантика идентична.

use crate::Error;

/// Заголовок-маскировка датаграммы с рантайм-состоянием счётчиков.
#[derive(Clone, Debug)]
pub enum PacketHeader {
    /// `none/noop/""` и неизвестные имена: 0 байт.
    Noop,
    /// `srtp`: случайные 16 бит старт, инкремент на каждую датаграмму.
    Srtp { number: u16 },
    /// `utp`: случайный connectionID, константные версия/расширение.
    Utp { connection_id: u16 },
    /// `wechat-video`/`wechat`: случайные 16 бит старт (в нижние биты
    /// `sn u32` — оркл `uint32(uint16(rand...))`), инкремент на
    /// каждую датаграмму.
    WechatVideo { sn: u32 },
    /// `dtls`: случайный epoch, sequence от 0, length от 17.
    Dtls {
        epoch: u16,
        sequence: u32,
        length: u16,
    },
    /// `wireguard`: константа.
    Wireguard,
}

/// Случайные 16 бит (оркл `uint16(rand.Int63() >> 47)`).
fn random_u16() -> Result<u16, Error> {
    let mut buf = [0u8; 2];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| Error::Csprng)?;
    Ok(u16::from_be_bytes(buf))
}

impl PacketHeader {
    /// Конструкция по имени (оркл `newPacketHeader`,
    /// `strings.ToLower`-семантика).
    pub fn new(name: &str) -> Result<Self, Error> {
        Ok(match name.to_ascii_lowercase().as_str() {
            "" | "none" | "noop" => Self::Noop,
            "srtp" => Self::Srtp {
                number: random_u16()?,
            },
            "utp" => Self::Utp {
                connection_id: random_u16()?,
            },
            "wechat-video" | "wechat" => Self::WechatVideo {
                sn: u32::from(random_u16()?),
            },
            "dtls" => Self::Dtls {
                epoch: random_u16()?,
                sequence: 0,
                length: 17,
            },
            "wireguard" => Self::Wireguard,
            // Оркл `default`: неизвестное имя → noop.
            _ => Self::Noop,
        })
    }

    /// Размер заголовка в байтах (оркл `size()`).
    pub fn size(&self) -> usize {
        match self {
            Self::Noop => 0,
            Self::Srtp { .. } | Self::Utp { .. } | Self::Wireguard => 4,
            Self::WechatVideo { .. } | Self::Dtls { .. } => 13,
        }
    }

    /// Запись заголовка в буфер точного размера [`Self::size`]
    /// (оркл `serialize`; инкременты счётчиков — до/после записи по
    /// оркл-семантике).
    pub fn serialize(&mut self, buf: &mut [u8]) {
        match self {
            Self::Noop => {}
            Self::Srtp { number } => {
                *number = number.wrapping_add(1);
                buf[0..2].copy_from_slice(&0xb5e8u16.to_be_bytes());
                buf[2..4].copy_from_slice(&number.to_be_bytes());
            }
            Self::Utp { connection_id } => {
                buf[0..2].copy_from_slice(&connection_id.to_be_bytes());
                buf[2] = 0x01;
                buf[3] = 0x00;
            }
            Self::WechatVideo { sn } => {
                *sn = sn.wrapping_add(1);
                buf[0] = 0xa1;
                buf[1] = 0x08;
                buf[2..6].copy_from_slice(&sn.to_be_bytes());
                buf[6] = 0x00;
                buf[7] = 0x10;
                buf[8] = 0x11;
                buf[9] = 0x18;
                buf[10] = 0x30;
                buf[11] = 0x22;
                buf[12] = 0x30;
            }
            Self::Dtls {
                epoch,
                sequence,
                length,
            } => {
                buf[0] = 23;
                buf[1] = 254;
                buf[2] = 253;
                buf[3..5].copy_from_slice(&epoch.to_be_bytes());
                buf[5] = 0;
                buf[6] = 0;
                buf[7..11].copy_from_slice(&sequence.to_be_bytes());
                *sequence = sequence.wrapping_add(1);
                buf[11..13].copy_from_slice(&length.to_be_bytes());
                *length = length.wrapping_add(17);
                if *length > 100 {
                    *length -= 50;
                }
            }
            Self::Wireguard => {
                buf[0] = 0x04;
                buf[1] = 0x00;
                buf[2] = 0x00;
                buf[3] = 0x00;
            }
        }
    }
}

// Утилиты для теста инкрементной семантики (не публичный API).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_mapping() {
        assert!(matches!(PacketHeader::new(""), Ok(PacketHeader::Noop)));
        assert!(matches!(PacketHeader::new("none"), Ok(PacketHeader::Noop)));
        assert!(matches!(PacketHeader::new("noop"), Ok(PacketHeader::Noop)));
        assert!(matches!(
            PacketHeader::new("SRTP"),
            Ok(PacketHeader::Srtp { .. })
        ));
        assert!(matches!(
            PacketHeader::new("utp"),
            Ok(PacketHeader::Utp { .. })
        ));
        assert!(matches!(
            PacketHeader::new("WeChat-Video"),
            Ok(PacketHeader::WechatVideo { .. })
        ));
        assert!(matches!(
            PacketHeader::new("wechat"),
            Ok(PacketHeader::WechatVideo { .. })
        ));
        assert!(matches!(
            PacketHeader::new("dtls"),
            Ok(PacketHeader::Dtls { .. })
        ));
        assert!(matches!(
            PacketHeader::new("wireguard"),
            Ok(PacketHeader::Wireguard)
        ));
        // Неизвестное имя → noop (оркл default).
        assert!(matches!(PacketHeader::new("quic"), Ok(PacketHeader::Noop)));
    }

    #[test]
    fn sizes() {
        assert_eq!(PacketHeader::Noop.size(), 0);
        assert_eq!(PacketHeader::new("srtp").unwrap().size(), 4);
        assert_eq!(PacketHeader::new("utp").unwrap().size(), 4);
        assert_eq!(PacketHeader::new("wireguard").unwrap().size(), 4);
        assert_eq!(PacketHeader::new("wechat").unwrap().size(), 13);
        assert_eq!(PacketHeader::new("dtls").unwrap().size(), 13);
    }

    #[test]
    fn srtp_increments_before_write() {
        let mut h = PacketHeader::Srtp { number: 0xfffe };
        let mut buf = [0u8; 4];
        h.serialize(&mut buf);
        // Инкремент до записи: 0xfffe + 1 = 0xffff.
        assert_eq!(buf, [0xb5, 0xe8, 0xff, 0xff]);
        h.serialize(&mut buf);
        // Переполнение у16 (оркл uint16++ — wrapping).
        assert_eq!(buf, [0xb5, 0xe8, 0x00, 0x00]);
    }

    #[test]
    fn utp_constant_body() {
        let mut h = PacketHeader::Utp {
            connection_id: 0xabcd,
        };
        let mut buf = [0u8; 4];
        h.serialize(&mut buf);
        h.serialize(&mut buf);
        // Без инкремента: два вызова идентичны.
        assert_eq!(buf, [0xab, 0xcd, 0x01, 0x00]);
    }

    #[test]
    fn wechat_video_layout_and_sn() {
        let mut h = PacketHeader::WechatVideo { sn: 0xffff };
        let mut buf = [0u8; 13];
        h.serialize(&mut buf);
        // sn: 0xffff + 1 = 0x00010000 (u32 без переполнения).
        assert_eq!(buf[0..6], [0xa1, 0x08, 0x00, 0x01, 0x00, 0x00]);
        assert_eq!(buf[6..13], [0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
    }

    #[test]
    fn dtls_length_walk() {
        // Оркл: length старт 17; после записи += 17; при > 100 -= 50.
        let mut h = PacketHeader::Dtls {
            epoch: 0xbeef,
            sequence: 0,
            length: 17,
        };
        let mut buf = [0u8; 13];
        let lengths = [17u16, 34, 51, 68, 85, 52, 69]; // 102 > 100 → 52.
        for expect in lengths {
            h.serialize(&mut buf);
            assert_eq!(buf[0..3], [23, 254, 253]);
            assert_eq!(buf[3..5], [0xbe, 0xef]);
            assert_eq!(buf[5..7], [0, 0]);
            assert_eq!(u16::from_be_bytes([buf[11], buf[12]]), expect);
        }
        // sequence инкрементируется после записи: 0, 1, 2, ...
        match h {
            // D (D-54 б3): ветка паники мертва — h гарантированно
            // Dtls (тест конструирует его сам); достижима только при
            // поломке самого теста.
            PacketHeader::Dtls { sequence, .. } => assert_eq!(sequence, 7),
            _ => panic!("expected dtls"),
        }
    }

    #[test]
    fn dtls_sequence_increments_after_write() {
        let mut h = PacketHeader::Dtls {
            epoch: 0,
            sequence: 5,
            length: 17,
        };
        let mut buf = [0u8; 13];
        h.serialize(&mut buf);
        assert_eq!(u32::from_be_bytes([buf[7], buf[8], buf[9], buf[10]]), 5);
        match h {
            // D (D-54 б3): ветка паники мертва — h гарантированно Dtls
            // (тест конструирует его сам); достижима только при
            // поломке самого теста.
            PacketHeader::Dtls { sequence, .. } => assert_eq!(sequence, 6),
            _ => panic!("expected dtls"),
        }
    }

    #[test]
    fn wireguard_constant() {
        let mut h = PacketHeader::Wireguard;
        let mut buf = [0u8; 4];
        h.serialize(&mut buf);
        assert_eq!(buf, [0x04, 0x00, 0x00, 0x00]);
    }
}
