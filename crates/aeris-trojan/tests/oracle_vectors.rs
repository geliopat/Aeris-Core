//! Byte-parity tests of the `aeris-trojan` codec against the committed
//! Trojan oracle vectors.
//!
//! Provenance: generated from the pinned Xray-core baseline `cb0b20e`
//! (vector generator `trojanoracle`, black-box: only its output bytes are
//! compared — nothing is ported). The vectors were additionally verified
//! byte-for-byte against an independent Python path (hashlib.sha224 +
//! hand-built wire bytes; zero divergences). Mihomo `af0c8cd6` agrees on
//! the identical header/packet layout (source-level cross-check:
//! `WriteHeader`/`WritePacket`/`Key`).
//!
//! Vectors cover: key derivation (6 passwords incl. empty/UTF-8/1000-char),
//! TCP headers (v4/v6/domain), UDP associations (v4/domain with
//! 9/1000/0-byte datagrams), and the reference edge behaviour (255/256-char
//! domains, charset rejection, oversize read rejection, write-side staging
//! boundary). Aeris fail-closed divergences are asserted as documented in
//! the crate docs.

#![allow(clippy::too_many_lines)]

use aeris_trojan::header::{Command, encode, parse_header};
use aeris_trojan::{Address, ErrorKind, MAX_PACKET_LEN, TrojanClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Hex-decode helper (test-only).
fn unhex(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (b[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push(hi << 4 | lo);
        i += 2;
    }
    out
}

// ---------------------------------------------------------------------------
// Key derivation vectors — captured off the wire (the first 56 bytes of the
// written header are exactly the oracle key).
// ---------------------------------------------------------------------------

// oracle password
#[tokio::test]
async fn key_vector_wire_0() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new("password");
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
    );
}

// oracle password
#[tokio::test]
async fn key_vector_wire_1() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new("aeris-trojan-stand-test-2026");
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"ebf3ae083e126a74e74683c6d108ef64666e58ecbea53d4ec871f39a"
    );
}

// empty password
#[tokio::test]
async fn key_vector_wire_2() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new("");
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
    );
}

// oracle password
#[tokio::test]
async fn key_vector_wire_3() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new("aBc123-_.~");
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"d6526269e2de7802fb4a211c0dd1aff085d6cf2b8bcf80e69371abdb"
    );
}

// oracle password
#[tokio::test]
async fn key_vector_wire_4() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new("пароль-тест-2026");
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"22fe9a663c0bbd4f0d4efff2716942174d9b0e696c5668f47079b81a"
    );
}

// 1000-char password
#[tokio::test]
async fn key_vector_wire_5() {
    let (client_side, mut server_side) = tokio::io::duplex(4096);
    let client = TrojanClient::new(&"x".repeat(1000));
    let addr = Address::V4([127, 0, 0, 1]);
    let _session = client
        .connect_tcp(client_side, &addr, 80)
        .await
        .expect("connect");
    let mut buf = [0u8; 56];
    server_side.read_exact(&mut buf).await.expect("read key");
    assert_eq!(
        &buf[..],
        b"3fd1f1f34b2c22d0ca7f496aa180079401d28c7d9dd96dff5ce4d05c"
    );
}

// ---------------------------------------------------------------------------
// TCP header vectors (encode parity + parse round-trip).
// ---------------------------------------------------------------------------

const TCP_WIRE_0: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a01017f00000104d20d0a7465737420737472696e67",
);

const TCP_WIRE_1: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a0104000000000000000000000000000000011f900d0a7465737420737472696e67",
);

const TCP_WIRE_2: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a01030b6578616d706c652e636f6d01bb0d0a7465737420737472696e67",
);

const TCP_WIRE_3: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a010309612d622e635f642e6500500d0a7465737420737472696e67",
);

fn tcp_key() -> [u8; 56] {
    let mut key = [0u8; 56];
    key.copy_from_slice(b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01");
    key
}

#[test]
fn tcp_vector_0_encode_parity() {
    let addr = Address::V4([127, 0, 0, 1]);
    let mut wire = encode(&tcp_key(), Command::Tcp, &addr, 1234);
    wire.extend_from_slice(b"test string");
    assert_eq!(wire, unhex(TCP_WIRE_0));
}

#[test]
fn tcp_vector_0_roundtrip() {
    let wire = unhex(TCP_WIRE_0);
    let (consumed, header) = parse_header(&wire, 0).expect("parse");
    assert_eq!(consumed, wire.len() - 11);
    assert_eq!(header.command, Command::Tcp);
    assert_eq!(header.port, 1234);
    assert_eq!(header.addr, Address::V4([127, 0, 0, 1]));
    assert_eq!(&wire[consumed..], b"test string");
}

#[test]
fn tcp_vector_1_encode_parity() {
    let addr = Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut wire = encode(&tcp_key(), Command::Tcp, &addr, 8080);
    wire.extend_from_slice(b"test string");
    assert_eq!(wire, unhex(TCP_WIRE_1));
}

#[test]
fn tcp_vector_1_roundtrip() {
    let wire = unhex(TCP_WIRE_1);
    let (consumed, header) = parse_header(&wire, 0).expect("parse");
    assert_eq!(consumed, wire.len() - 11);
    assert_eq!(header.command, Command::Tcp);
    assert_eq!(header.port, 8080);
    assert_eq!(
        header.addr,
        Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    );
    assert_eq!(&wire[consumed..], b"test string");
}

#[test]
fn tcp_vector_2_encode_parity() {
    let addr = Address::domain("example.com").expect("domain");
    let mut wire = encode(&tcp_key(), Command::Tcp, &addr, 443);
    wire.extend_from_slice(b"test string");
    assert_eq!(wire, unhex(TCP_WIRE_2));
}

#[test]
fn tcp_vector_2_roundtrip() {
    let wire = unhex(TCP_WIRE_2);
    let (consumed, header) = parse_header(&wire, 0).expect("parse");
    assert_eq!(consumed, wire.len() - 11);
    assert_eq!(header.command, Command::Tcp);
    assert_eq!(header.port, 443);
    assert_eq!(header.addr, Address::domain("example.com").expect("domain"));
    assert_eq!(&wire[consumed..], b"test string");
}

#[test]
fn tcp_vector_3_encode_parity() {
    let addr = Address::domain("a-b.c_d.e").expect("domain");
    let mut wire = encode(&tcp_key(), Command::Tcp, &addr, 80);
    wire.extend_from_slice(b"test string");
    assert_eq!(wire, unhex(TCP_WIRE_3));
}

#[test]
fn tcp_vector_3_roundtrip() {
    let wire = unhex(TCP_WIRE_3);
    let (consumed, header) = parse_header(&wire, 0).expect("parse");
    assert_eq!(consumed, wire.len() - 11);
    assert_eq!(header.command, Command::Tcp);
    assert_eq!(header.port, 80);
    assert_eq!(header.addr, Address::domain("a-b.c_d.e").expect("domain"));
    assert_eq!(&wire[consumed..], b"test string");
}

// ---------------------------------------------------------------------------
// UDP association vectors (encode parity + session-level parse).
// ---------------------------------------------------------------------------

const UDP_WIRE_0: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a03017f00000114e90d0a017f00000114e900090d0a68656c6c6f20756470017f00000114e903e80d0a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a017f00000114e900000d0a",
);

const UDP_WIRE_1: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a03010808080800350d0a0108080808003500090d0a68656c6c6f207564700108080808003503e80d0a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a0108080808003500000d0a",
);

const UDP_WIRE_2: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a03030b646e732e6578616d706c6514e90d0a030b646e732e6578616d706c6514e900090d0a68656c6c6f20756470030b646e732e6578",
    "616d706c6514e903e80d0a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a",
    "7a7a7a030b646e732e6578616d706c6514e900000d0a",
);

#[test]
fn udp_vector_0_encode_parity() {
    let addr = Address::V4([127, 0, 0, 1]);
    let mut wire = encode(&tcp_key(), Command::Udp, &addr, 5353);
    // datagram: 9 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(9u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"hello udp");
    // datagram: 1000 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(1000u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&vec![b'z'; 1000]);
    // datagram: 0 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(0u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    assert_eq!(wire, unhex(UDP_WIRE_0));
}

#[tokio::test]
async fn udp_vector_0_session_parse() {
    let (client_side, mut server_side) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::V4([127, 0, 0, 1]);
    let mut session = client
        .connect_udp(client_side, &addr, 5353)
        .await
        .expect("connect");
    let wire = unhex(UDP_WIRE_0);
    server_side
        .write_all(&wire[68..])
        .await
        .expect("write packets");
    let (src, sport, payload) = session.recv().await.expect("recv");
    assert_eq!(src, Address::V4([127, 0, 0, 1]));
    assert_eq!(sport, 5353);
    assert_eq!(payload, b"hello udp");
    let (src, sport, payload) = session.recv().await.expect("recv 1");
    assert_eq!(src, Address::V4([127, 0, 0, 1]));
    assert_eq!(sport, 5353);
    assert_eq!(payload.len(), 1000);
    assert!(payload.iter().all(|&b| b == b'z'));
    let (src, sport, payload) = session.recv().await.expect("recv 0");
    assert_eq!(src, Address::V4([127, 0, 0, 1]));
    assert_eq!(sport, 5353);
    assert!(payload.is_empty());
}

#[test]
fn udp_vector_1_encode_parity() {
    let addr = Address::V4([8, 8, 8, 8]);
    let mut wire = encode(&tcp_key(), Command::Udp, &addr, 53);
    // datagram: 9 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 53, &addr);
    wire.extend_from_slice(&(9u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"hello udp");
    // datagram: 1000 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 53, &addr);
    wire.extend_from_slice(&(1000u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&vec![b'z'; 1000]);
    // datagram: 0 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 53, &addr);
    wire.extend_from_slice(&(0u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    assert_eq!(wire, unhex(UDP_WIRE_1));
}

#[tokio::test]
async fn udp_vector_1_session_parse() {
    let (client_side, mut server_side) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::V4([8, 8, 8, 8]);
    let mut session = client
        .connect_udp(client_side, &addr, 53)
        .await
        .expect("connect");
    let wire = unhex(UDP_WIRE_1);
    server_side
        .write_all(&wire[68..])
        .await
        .expect("write packets");
    let (src, sport, payload) = session.recv().await.expect("recv");
    assert_eq!(src, Address::V4([8, 8, 8, 8]));
    assert_eq!(sport, 53);
    assert_eq!(payload, b"hello udp");
    let (src, sport, payload) = session.recv().await.expect("recv 1");
    assert_eq!(src, Address::V4([8, 8, 8, 8]));
    assert_eq!(sport, 53);
    assert_eq!(payload.len(), 1000);
    assert!(payload.iter().all(|&b| b == b'z'));
    let (src, sport, payload) = session.recv().await.expect("recv 0");
    assert_eq!(src, Address::V4([8, 8, 8, 8]));
    assert_eq!(sport, 53);
    assert!(payload.is_empty());
}

#[test]
fn udp_vector_2_encode_parity() {
    let addr = Address::domain("dns.example").expect("domain");
    let mut wire = encode(&tcp_key(), Command::Udp, &addr, 5353);
    // datagram: 9 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(9u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(b"hello udp");
    // datagram: 1000 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(1000u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&vec![b'z'; 1000]);
    // datagram: 0 payload bytes
    aeris_trojan::address::write_addrport(&mut wire, 5353, &addr);
    wire.extend_from_slice(&(0u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    assert_eq!(wire, unhex(UDP_WIRE_2));
}

#[tokio::test]
async fn udp_vector_2_session_parse() {
    let (client_side, mut server_side) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::domain("dns.example").expect("domain");
    let mut session = client
        .connect_udp(client_side, &addr, 5353)
        .await
        .expect("connect");
    let wire = unhex(UDP_WIRE_2);
    server_side
        .write_all(&wire[76..])
        .await
        .expect("write packets");
    let (src, sport, payload) = session.recv().await.expect("recv");
    assert_eq!(src, Address::domain("dns.example").expect("domain"));
    assert_eq!(sport, 5353);
    assert_eq!(payload, b"hello udp");
    let (src, sport, payload) = session.recv().await.expect("recv 1");
    assert_eq!(src, Address::domain("dns.example").expect("domain"));
    assert_eq!(sport, 5353);
    assert_eq!(payload.len(), 1000);
    assert!(payload.iter().all(|&b| b == b'z'));
    let (src, sport, payload) = session.recv().await.expect("recv 0");
    assert_eq!(src, Address::domain("dns.example").expect("domain"));
    assert_eq!(sport, 5353);
    assert!(payload.is_empty());
}

// ---------------------------------------------------------------------------
// Edge cases (reference behaviour capture; Aeris divergences asserted where
// documented in the crate docs).
// ---------------------------------------------------------------------------

const DOMAIN_255_WIRE: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a0103ff616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616100500d0a78",
);

#[test]
fn edge_domain_255_encode_parity() {
    let addr = Address::domain(&"a".repeat(255)).expect("255-char domain");
    let mut wire = encode(&tcp_key(), Command::Tcp, &addr, 80);
    wire.extend_from_slice(b"x");
    assert_eq!(wire, unhex(DOMAIN_255_WIRE));
}

#[test]
fn edge_domain_256_fail_closed() {
    // Reference write path truncates the length byte to 0 for a 256-char
    // domain (oracle edge vector domain_256_write); Aeris rejects > 255.
    let err = Address::domain(&"b".repeat(256)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidAddress);
}

#[test]
fn edge_domain_invalid_charset_read() {
    // key('0'*56) + CRLF + cmd(1) + atyp=3 len=5 'exa m' + CRLF
    // (oracle edge vector domain_invalid_charset_read).
    let mut wire = vec![b'0'; 56];
    wire.extend_from_slice(b"\r\n");
    wire.push(1);
    wire.extend_from_slice(&[0x03, 5]);
    wire.extend_from_slice(b"exa m");
    wire.extend_from_slice(b"\r\n");
    let err = parse_header(&wire, 0).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidAddress);
}

#[tokio::test]
async fn edge_udp_oversize_read() {
    let (client_side, mut server_side) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::V4([127, 0, 0, 1]);
    let mut session = client
        .connect_udp(client_side, &addr, 4817)
        .await
        .expect("connect");
    // len field = 8193 (oracle edge vector udp_oversize_read).
    let mut resp = vec![0x01, 127, 0, 0, 1, 0x12, 0xd1, 0x20, 0x01, b'\r', b'\n'];
    resp.extend(std::iter::repeat_n(b'q', 8193));
    server_side.write_all(&resp).await.expect("write");
    server_side.flush().await.expect("flush");
    let err = session.recv().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::OversizePacket);
}

#[test]
fn edge_udp_write_boundary_8181() {
    // Oracle edge vector udp_write_boundary_8181: the reference client's
    // staging buffer caps a v4 packet payload at 8181 bytes (11-byte
    // overhead). The wire contract is the server's 8192 read limit; the
    // structural prefix below is byte-exact oracle output, the uniform
    // payload run is asserted by rule + total length (8260).
    let addr = Address::V4([127, 0, 0, 1]);
    let mut wire = encode(&tcp_key(), Command::Udp, &addr, 53);
    aeris_trojan::address::write_addrport(&mut wire, 53, &addr);
    wire.extend_from_slice(&(8181u16).to_be_bytes());
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&vec![b'z'; 8181]);
    assert_eq!(wire.len(), 8260);
    // Structural prefix: header(68) + addrport(7) + len(2) + CRLF(2) = 79
    // bytes, then the payload run. Oracle prefix bytes:
    let prefix = unhex(UDP_BOUNDARY_PREFIX);
    assert_eq!(&wire[..prefix.len()], &prefix[..]);
}

#[tokio::test]
async fn edge_udp_write_boundary_roundtrip() {
    // The boundary packet parses back through the session read path
    // (8181 <= 8192 server read limit — oracle round-trip verified).
    let (client_side, mut server_side) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::V4([127, 0, 0, 1]);
    let mut session = client
        .connect_udp(client_side, &addr, 53)
        .await
        .expect("connect");
    let mut resp = Vec::with_capacity(11 + 8181);
    aeris_trojan::address::write_addrport(&mut resp, 53, &addr);
    resp.extend_from_slice(&(8181u16).to_be_bytes());
    resp.extend_from_slice(b"\r\n");
    resp.extend_from_slice(&vec![b'z'; 8181]);
    server_side.write_all(&resp).await.expect("write");
    server_side.flush().await.expect("flush");
    let (src, sport, payload) = session.recv().await.expect("recv");
    assert_eq!(src, addr);
    assert_eq!(sport, 53);
    assert_eq!(payload.len(), 8181);
    assert!(payload.iter().all(|&b| b == b'z'));
}

#[tokio::test]
async fn edge_udp_send_ceiling() {
    let (client_side, _server) = tokio::io::duplex(65536);
    let client = TrojanClient::new("password");
    let addr = Address::V4([127, 0, 0, 1]);
    let mut session = client
        .connect_udp(client_side, &addr, 53)
        .await
        .expect("connect");
    let ok = vec![0u8; MAX_PACKET_LEN];
    session.send(&ok).await.expect("send at ceiling");
    let too_big = vec![0u8; MAX_PACKET_LEN + 1];
    let err = session.send(&too_big).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::OversizePacket);
}

const UDP_BOUNDARY_PREFIX: &str = concat!(
    "6436336463393139653230316437626334633832353633306432636632356664633933643462326630643436373036643239303338643031",
    "0d0a03017f00000100350d0a017f00000100351ff50d0a",
);
