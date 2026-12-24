//! Oracle fixture replay tests (PROTO-02, P1 slice E: TUIC v5).
//!
//! Committed byte-vector fixture from an independent Go oracle (clean
//! room, D-26/D-29/D-48):
//!
//! * `fixtures/tuic_vectors_mihomo.json` — mihomo `transport/tuic/v5`
//!   @ `af0c8cd6` (tie-breaker клиентской семантики по AGENTS §2):
//!   Authenticate/Connect/Packet/Dissociate/Heartbeat frame captures
//!   (все типы адреса, фрагментация с `AtypNone`, edge-кейсы пустого и
//!   u16::MAX payload).
//!
//! Направление проверки — ДВОЙНОЕ на каждый вектор:
//!
//! 1. encode: наш [`aeris_tuic::wire`] воспроизводит байты mihomo
//!    точь-в-точь;
//! 2. decode: наш парсер принимает байты mihomo и извлекает те же поля.
//!
//! Токен аутентификации (RFC 5705) в фикстуре НЕ воспроизводится
//! офлайн (у mihomo `GenToken` требует живой `quic.ConnectionState`);
//! конвенция (label = сырые байты UUID, context = пароль) сверена
//! статически по трём источникам — см. `meta.notes` фикстуры.
//!
//! Кросс-валидация с каноничной серверной реализацией (wind/Itsusinn
//! `de1ae6a4`) — байт-векторы её тестов встроены в юнит-тесты
//! `src/wire.rs` (`wind_known_frames`); живой интероп — стенд-зонд
//! (отдельная фаза, D-47).
#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use aeris_tuic::wire::{self, Address};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Fixture schema (генератор: tuic_oracle/main.go, clean-room обёртки)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Meta {
    oracle: String,
    baseline: String,
    #[serde(default)]
    notes: Vec<String>,
}

impl Meta {
    fn describe(&self) -> String {
        format!(
            "{} @ {} ({} notes)",
            self.oracle,
            self.baseline,
            self.notes.len()
        )
    }
}

/// Адрес в JSON: домен (имя БЕЗ префикса длины) / IPv4 / IPv6 / None.
#[derive(Deserialize)]
struct AddrJson {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    ipv4: String,
    #[serde(default)]
    ipv6: String,
    #[serde(default)]
    port: u16,
}

impl AddrJson {
    fn to_address(&self) -> Address {
        match self.kind.as_str() {
            "domain" => Address::domain(self.domain.as_bytes().to_vec(), self.port)
                .expect("домен фикстуры ≤ 255 байт"),
            "ipv4" => {
                let ip: Ipv4Addr = self.ipv4.parse().expect("IPv4 фикстуры");
                Address::ipv4(ip.octets(), self.port)
            }
            "ipv6" => {
                let ip: Ipv6Addr = self.ipv6.parse().expect("IPv6 фикстуры");
                Address::ipv6(ip.octets(), self.port)
            }
            "none" => Address::none(),
            other => panic!("неизвестный тип адреса фикстуры: {other:?}"),
        }
    }
}

#[derive(Deserialize)]
struct AuthVec {
    name: String,
    uuid_hex: String,
    token_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct ConnectVec {
    name: String,
    addr: AddrJson,
    wire_hex: String,
}

#[derive(Deserialize)]
struct PacketVec {
    name: String,
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: AddrJson,
    data_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct DissociateVec {
    name: String,
    assoc_id: u16,
    wire_hex: String,
}

#[derive(Deserialize)]
struct HeartbeatVec {
    name: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct Fixtures {
    meta: Meta,
    auth_frames: Vec<AuthVec>,
    connect_frames: Vec<ConnectVec>,
    packet_frames: Vec<PacketVec>,
    dissociate_frames: Vec<DissociateVec>,
    heartbeat_frames: Vec<HeartbeatVec>,
}

fn load() -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("tuic_vectors_mihomo.json");
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn hex_decode(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex digit") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex digit") as u8;
        out.push(hi << 4 | lo);
        i += 2;
    }
    out
}

// ---------------------------------------------------------------------------
// Fixture sanity
// ---------------------------------------------------------------------------

#[test]
fn fixture_sizes() {
    let f = load();
    assert_eq!(f.auth_frames.len(), 1);
    assert_eq!(f.connect_frames.len(), 3);
    assert_eq!(f.packet_frames.len(), 6);
    assert_eq!(f.dissociate_frames.len(), 1);
    assert_eq!(f.heartbeat_frames.len(), 1);
    assert!(f.meta.baseline.starts_with("af0c8cd6"), "mihomo baseline");
    assert!(
        f.meta.oracle.contains("mihomo"),
        "oracle: {}",
        f.meta.describe()
    );
    assert!(
        !f.meta.notes.is_empty(),
        "фикстура обязана документировать ограничения"
    );
}

// ---------------------------------------------------------------------------
// Authenticate
// ---------------------------------------------------------------------------

#[test]
fn auth_frames_replay() {
    let f = load();
    for v in &f.auth_frames {
        let uuid = <[u8; 16]>::try_from(hex_decode(&v.uuid_hex)).expect("uuid 16 байт");
        let token = <[u8; 32]>::try_from(hex_decode(&v.token_hex)).expect("token 32 байта");
        let wire = hex_decode(&v.wire_hex);

        // 1. encode: наш кодек воспроизводит байты mihomo.
        let mut ours = Vec::new();
        wire::encode_auth(&uuid, &token, &mut ours).expect("encode_auth");
        assert_eq!(ours, wire, "{}: encode расхождение", v.name);

        // 2. decode: наш парсер извлекает те же поля из байтов mihomo.
        let (u, t, n) = wire::parse_auth(&wire).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(u, uuid, "{}: uuid", v.name);
        assert_eq!(t, token, "{}: token", v.name);
        assert_eq!(n, wire.len(), "{}: consume", v.name);
    }
}

// ---------------------------------------------------------------------------
// Connect
// ---------------------------------------------------------------------------

#[test]
fn connect_frames_replay() {
    let f = load();
    for v in &f.connect_frames {
        let addr = v.addr.to_address();
        let wire = hex_decode(&v.wire_hex);

        // 1. encode.
        let mut ours = Vec::new();
        wire::encode_connect(&addr, &mut ours).expect("encode_connect");
        assert_eq!(ours, wire, "{}: encode расхождение", v.name);

        // 2. decode: заголовок + адрес.
        let (tag, head) = wire::parse_header(&wire).expect("parse_header");
        assert_eq!(tag, wire::CommandTag::Connect, "{}: тег", v.name);
        let (decoded, consumed) = wire::parse_address(&wire[head..]).expect("parse_address");
        assert_eq!(consumed + head, wire.len(), "{}: consume", v.name);
        assert_eq!(&decoded, &addr, "{}: адрес", v.name);
    }
}

// ---------------------------------------------------------------------------
// Packet
// ---------------------------------------------------------------------------

#[test]
fn packet_frames_replay() {
    let f = load();
    for v in &f.packet_frames {
        let addr = v.addr.to_address();
        let data = hex_decode(&v.data_hex);
        let wire = hex_decode(&v.wire_hex);

        // 1. encode: SIZE = длина payload текущего фрагмента.
        let mut ours = Vec::new();
        wire::encode_packet(
            v.assoc_id,
            v.pkt_id,
            v.frag_total,
            v.frag_id,
            &addr,
            &data,
            &mut ours,
        )
        .expect("encode_packet");
        assert_eq!(ours, wire, "{}: encode расхождение", v.name);

        // 2. decode.
        let pkt = wire::parse_packet(&wire).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(pkt.assoc_id, v.assoc_id, "{}: assoc", v.name);
        assert_eq!(pkt.pkt_id, v.pkt_id, "{}: pkt", v.name);
        assert_eq!(pkt.frag_total, v.frag_total, "{}: total", v.name);
        assert_eq!(pkt.frag_id, v.frag_id, "{}: frag", v.name);
        assert_eq!(pkt.size as usize, data.len(), "{}: size", v.name);
        assert_eq!(&pkt.address, &addr, "{}: адрес", v.name);
        assert_eq!(pkt.data, &data[..], "{}: payload", v.name);
    }
}

// ---------------------------------------------------------------------------
// Dissociate / Heartbeat
// ---------------------------------------------------------------------------

#[test]
fn dissociate_frames_replay() {
    let f = load();
    for v in &f.dissociate_frames {
        let wire = hex_decode(&v.wire_hex);

        let mut ours = [0u8; 4];
        wire::encode_dissociate(v.assoc_id, &mut ours);
        assert_eq!(ours.to_vec(), wire, "{}: encode расхождение", v.name);

        let (id, n) = wire::parse_dissociate(&wire).expect("parse_dissociate");
        assert_eq!(id, v.assoc_id, "{}: assoc", v.name);
        assert_eq!(n, wire.len(), "{}: consume", v.name);
    }
}

#[test]
fn heartbeat_frames_replay() {
    let f = load();
    for v in &f.heartbeat_frames {
        let wire = hex_decode(&v.wire_hex);
        assert_eq!(wire, wire::HEARTBEAT_FRAME, "{}: кадр", v.name);
        assert_eq!(wire::parse_heartbeat(&wire).expect("parse_heartbeat"), 2);
    }
}
