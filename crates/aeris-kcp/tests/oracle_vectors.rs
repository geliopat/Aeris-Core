//! Побайтовая верификация кодека aeris-kcp против Go-оркл фикстур
//! mihomo `transport/mkcp` @ `af0c8cd6` (v1.19.35).
//!
//! Фикстуры сгенерированы харнессом `kcp-oracle-harness` (untracked —
//! инструкция владельца «харнесс не коммитится», M-13; НЕ D-37: фикстуры-
//! векторы коммитятся) из **оригинальных** исходников
//! оркл (segment.go/auth.go/header.go/config.go, только stdlib-
//! импорты): серилизация сегментов, simpleAuth seal (границы
//! паддинга), арифметика окон (включая u32-переполнение и
//! целочисленное деление `1000/tti`), структура заголовков-
//! маскировок, детерминированная часть GCM-ключа.
//!
//! Rust-код — чистая комната (AGENTS §2): фикстуры проверяют
//! wire-совместимость, исходный GPL-код не переносился.

use aeris_kcp::auth;
use aeris_kcp::config::MkcpConfig;
use aeris_kcp::header::PacketHeader;
use aeris_kcp::segment::{COMMAND_PING, COMMAND_TERMINATE, Segment};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixtures {
    segments: Vec<SegVector>,
    auth: Vec<AuthVector>,
    windows: Vec<WindowVector>,
    headers: Vec<HeaderVector>,
    gcm_keys: Vec<GcmKeyVector>,
}

#[derive(Deserialize)]
struct SegVector {
    name: String,
    hex: String,
    size: usize,
}

#[derive(Deserialize)]
struct AuthVector {
    plain_hex: String,
    seal_hex: String,
}

#[derive(Deserialize)]
struct WindowVector {
    mtu: u32,
    tti: u32,
    uplink: u32,
    downlink: u32,
    write_buffer: u32,
    read_buffer: u32,
    sending_in_flight: u32,
    receiving_in_flight: u32,
    sending_buffer: u32,
    receiving_buffer: u32,
}

#[derive(Deserialize)]
struct HeaderVector {
    name: String,
    size: usize,
    first_hex: String,
    second_hex: String,
}

#[derive(Deserialize)]
struct GcmKeyVector {
    seed: String,
    key_hex: String,
}

fn load() -> Fixtures {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mkcp_vectors_mihomo.json"
    );
    let raw = std::fs::read_to_string(path).expect("фикстуры-оркл читаются");
    serde_json::from_str(&raw).expect("фикстуры-оркл валидны")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "чётная длина hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("валидный hex"))
        .collect()
}

#[test]
fn segment_vectors_serialize_and_parse() {
    for v in load().segments {
        let bytes = unhex(&v.hex);
        assert_eq!(bytes.len(), v.size, "длина фикстура {}", v.name);
        // Парсинг: потреблено ровно все байты.
        let (seg, consumed) = Segment::parse(&bytes).unwrap_or_else(|| {
            panic!("сегмент {} парсится", v.name);
        });
        assert_eq!(consumed, v.size);
        // Ре-сериализация побайтово идентична оркл.
        assert_eq!(seg.byte_size(), v.size);
        let mut out = vec![0u8; v.size];
        seg.serialize(&mut out);
        assert_eq!(out, bytes, "побайтовый сериализм {}", v.name);
        // Структурные проверки по имени.
        match v.name.as_str() {
            "data" | "data_empty_close" => {
                assert!(matches!(seg, Segment::Data(_)), "{}: data", v.name);
            }
            "ack" | "ack_empty" => {
                assert!(matches!(seg, Segment::Ack(_)), "{}: ack", v.name);
            }
            "ping" => match &seg {
                Segment::CmdOnly(s) => {
                    assert_eq!(s.cmd, COMMAND_PING, "ping cmd");
                    assert_eq!(s.peer_rto, 100);
                }
                _ => panic!("ping: cmdonly"),
            },
            "terminate_close" => match &seg {
                Segment::CmdOnly(s) => {
                    assert_eq!(s.cmd, COMMAND_TERMINATE);
                    assert_eq!(s.option, 1, "terminate: close-бит");
                }
                _ => panic!("terminate: cmdonly"),
            },
            "unknown_cmd_99" => match &seg {
                Segment::CmdOnly(s) => {
                    // Оркл default-ветка: неизвестный cmd → CmdOnly.
                    assert_eq!(s.cmd, 99);
                }
                _ => panic!("unknown cmd: cmdonly"),
            },
            other => panic!("неизвестная фикстура {other}"),
        }
    }
}

#[test]
fn auth_vectors_seal_and_open() {
    for v in load().auth {
        let plain = unhex(&v.plain_hex);
        let sealed = unhex(&v.seal_hex);
        // Overhead ровно 6.
        assert_eq!(sealed.len(), 6 + plain.len());
        // Наш seal побайтово == оркл seal (включая XOR-обфускацию
        // и паддинг-семантику).
        assert_eq!(
            auth::simple_seal(&plain),
            sealed,
            "seal для длины {}",
            plain.len()
        );
        // Наш open == оркл open.
        assert_eq!(auth::simple_open(&sealed).expect("открывается"), plain);
    }
}

#[test]
fn window_vectors_match_oracle_arithmetic() {
    for v in load().windows {
        let cfg = MkcpConfig {
            mtu: v.mtu,
            tti: v.tti,
            uplink_capacity: v.uplink,
            downlink_capacity: v.downlink,
            write_buffer: v.write_buffer,
            read_buffer: v.read_buffer,
            ..Default::default()
        };
        let label = format!(
            "окно mtu={} tti={} up={} down={}",
            v.mtu, v.tti, v.uplink, v.downlink
        );
        assert_eq!(cfg.sending_in_flight_size(), v.sending_in_flight, "{label}");
        assert_eq!(
            cfg.receiving_in_flight_size(),
            v.receiving_in_flight,
            "{label}"
        );
        assert_eq!(cfg.sending_buffer_size(), v.sending_buffer, "{label}");
        assert_eq!(cfg.receiving_buffer_size(), v.receiving_buffer, "{label}");
    }
}

#[test]
fn header_vectors_structure_and_parity() {
    for v in load().headers {
        let first = unhex(&v.first_hex);
        let second = unhex(&v.second_hex);
        assert_eq!(first.len(), v.size, "{}: размер 1", v.name);
        assert_eq!(second.len(), v.size, "{}: размер 2", v.name);

        // Структурные проверки оркл-фикстур.
        match v.name.as_str() {
            "" | "none" | "noop" | "bogus" => {
                assert_eq!(v.size, 0, "{}: noop-размер", v.name);
            }
            "srtp" => {
                assert_eq!(&first[0..2], &[0xb5, 0xe8], "srtp магия");
                assert_eq!(&second[0..2], &[0xb5, 0xe8], "srtp магия 2");
                let n1 = u16::from_be_bytes([first[2], first[3]]);
                let n2 = u16::from_be_bytes([second[2], second[3]]);
                assert_eq!(n2, n1.wrapping_add(1), "srtp инкремент");
            }
            "utp" => {
                assert_eq!(first, second, "utp без инкремента");
                assert_eq!(first[2], 0x01, "utp версия");
                assert_eq!(first[3], 0x00, "utp расширение");
            }
            "wechat-video" | "wechat" => {
                assert_eq!(&first[0..2], &[0xa1, 0x08], "wechat магия");
                assert_eq!(
                    &first[6..13],
                    &[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30],
                    "wechat хвост"
                );
                let sn1 = u32::from_be_bytes([first[2], first[3], first[4], first[5]]);
                let sn2 = u32::from_be_bytes([second[2], second[3], second[4], second[5]]);
                assert_eq!(sn2, sn1.wrapping_add(1), "wechat инкремент");
                // Оркл: старт — случайные 16 бит в нижние биты u32.
                assert!(sn1 <= 0xffff, "wechat старт 16 бит");
            }
            "dtls" => {
                assert_eq!(&first[0..3], &[23, 254, 253], "dtls магия");
                assert_eq!(&first[5..7], &[0, 0], "dtls нули");
                // sequence: 0 → 1 (инкремент после записи).
                assert_eq!(
                    u32::from_be_bytes([first[7], first[8], first[9], first[10]]),
                    0
                );
                assert_eq!(
                    u32::from_be_bytes([second[7], second[8], second[9], second[10]]),
                    1
                );
                // length: 17 → 34 (после записи += 17).
                assert_eq!(u16::from_be_bytes([first[11], first[12]]), 17);
                assert_eq!(u16::from_be_bytes([second[11], second[12]]), 34);
            }
            "wireguard" => {
                assert_eq!(first, &[0x04, 0x00, 0x00, 0x00], "wireguard константа");
                assert_eq!(second, &[0x04, 0x00, 0x00, 0x00], "wireguard константа 2");
            }
            other => panic!("неизвестный заголовок {other}"),
        }

        // Паритет нашей реализации: тот же размер и та же
        // структура/инкрементная семантика (случайные старты
        // исключены из сравнения).
        let mut ours = PacketHeader::new(&v.name).expect("наш заголовок");
        assert_eq!(ours.size(), v.size, "{}: наш размер", v.name);
        let mut b1 = vec![0u8; ours.size()];
        ours.serialize(&mut b1);
        let mut b2 = vec![0u8; ours.size()];
        ours.serialize(&mut b2);
        match v.name.as_str() {
            "" | "none" | "noop" | "bogus" => {
                assert!(b1.is_empty());
            }
            "srtp" => {
                assert_eq!(&b1[0..2], &[0xb5, 0xe8]);
                let n1 = u16::from_be_bytes([b1[2], b1[3]]);
                let n2 = u16::from_be_bytes([b2[2], b2[3]]);
                assert_eq!(n2, n1.wrapping_add(1));
            }
            "utp" => {
                assert_eq!(b1, b2);
                assert_eq!(b1[2], 0x01);
                assert_eq!(b1[3], 0x00);
            }
            "wechat-video" | "wechat" => {
                assert_eq!(&b1[0..2], &[0xa1, 0x08]);
                assert_eq!(&b1[6..13], &[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
                let sn1 = u32::from_be_bytes([b1[2], b1[3], b1[4], b1[5]]);
                let sn2 = u32::from_be_bytes([b2[2], b2[3], b2[4], b2[5]]);
                assert_eq!(sn2, sn1.wrapping_add(1));
                assert!(sn1 <= 0xffff);
            }
            "dtls" => {
                assert_eq!(&b1[0..3], &[23, 254, 253]);
                assert_eq!(u32::from_be_bytes([b1[7], b1[8], b1[9], b1[10]]), 0);
                assert_eq!(u32::from_be_bytes([b2[7], b2[8], b2[9], b2[10]]), 1);
                assert_eq!(u16::from_be_bytes([b1[11], b1[12]]), 17);
                assert_eq!(u16::from_be_bytes([b2[11], b2[12]]), 34);
            }
            "wireguard" => {
                assert_eq!(b1, &[0x04, 0x00, 0x00, 0x00]);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn gcm_key_vectors() {
    for v in load().gcm_keys {
        // Ключ = sha256(seed)[:16] (оркл config.go security()).
        assert_eq!(
            auth::gcm_key(&v.seed).as_slice(),
            unhex(&v.key_hex).as_slice(),
            "ключ seed {:?}",
            v.seed
        );
    }
}
