//! Split-half concurrency tests (C.7d4b): the TUN bridge drives a session's
//! two directions from separate tasks; these tests exercise the halves over
//! `tokio::io::duplex` streams with a minimal peer fixture speaking the Xray
//! wire format through the PUBLIC codec (`decode_request_header` /
//! `encode_response_header` / the length-prefixed datagram frame) — no wire
//! grammar duplication (AGENTS §3).
//!
//! The vision framing keeps its dedicated coverage in `vless_client.rs` (the
//! session API delegates to the halves after the C.7d4b restructure, so those
//! tests guard the vision paths through the new structure).

use aeris_vless::client::{VlessRequestConfig, VlessTarget, connect_over, connect_over_udp};
use aeris_vless::{
    Addons, Address, Command, ResponseHeader, decode_request_header, encode_response_header,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// The test account id (never secret material in tests; fixed for
/// determinism).
const ACCOUNT: [u8; 16] = [0x11; 16];

/// The directed test target (documentation range).
fn test_target() -> VlessTarget {
    VlessTarget {
        address: Address::Ipv4([203, 0, 113, 2]),
        port: 443,
    }
}

fn request_config() -> VlessRequestConfig {
    VlessRequestConfig {
        account_id: ACCOUNT,
        target: test_target(),
        vision: false,
    }
}

/// Encode an empty-addons VLESS response header (version + zero length) —
/// the same grammar fixture `vless_client.rs` uses.
fn encode_empty_response() -> Vec<u8> {
    let response = ResponseHeader {
        addons: Addons::default(),
    };
    let mut header = Vec::new();
    encode_response_header(&response, &mut header).expect("encode response");
    header
}

/// Decode the VLESS request header from the peer side by accumulating bytes
/// until the codec can decode them (the lazy-client leftover discipline —
/// the `vless_client.rs` fixture pattern, over the raw duplex stream).
async fn peer_read_request(peer: &mut DuplexStream) -> (aeris_vless::RequestHeader, u16) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match decode_request_header(&buf, 0) {
            Ok((header, port, _consumed)) => {
                // The fixture never batches body data with the header; the
                // leftover stays empty by construction.
                assert!(_consumed == buf.len(), "no body may precede the header");
                return (header, port);
            }
            Err(err) if err.kind() == "unexpected-eof" => {
                let n = peer.read(&mut tmp).await.expect("peer read");
                assert!(n > 0, "the client closed before the request header");
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => panic!("request header decode failed: {err}"),
        }
    }
}

/// The TCP split test: the uplink half writes while the downlink half reads —
/// both directions progress independently (the concurrency the TUN bridge
/// relies on). The peer sends an unsolicited downlink message first, echoes
/// the client data, then closes (EOF reaches the downlink half).
#[tokio::test]
async fn split_halves_drive_both_directions_concurrently() {
    let (client_stream, mut peer) = duplex(64 * 1024);
    let session = connect_over(client_stream, request_config())
        .await
        .expect("connect_over");
    let (mut reader, mut writer) = session.split();

    // The peer fixture: request header in, unsolicited downlink + echo out.
    let peer_task = tokio::spawn(async move {
        let (request, port) = peer_read_request(&mut peer).await;
        assert_eq!(request.command, Command::Tcp, "TCP command byte");
        assert_eq!(
            request.address,
            Some(Address::Ipv4([203, 0, 113, 2])),
            "target address"
        );
        assert_eq!(port, 443, "target port");
        // The unsolicited downlink rides WITH the response header (the
        // reference batching posture — the lazy client consumes both).
        let mut down = encode_empty_response();
        down.extend_from_slice(b"server-hello");
        peer.write_all(&down).await.expect("peer downlink");
        // Echo the client uplink until EOF.
        let mut buf = [0u8; 1024];
        loop {
            let n = peer.read(&mut buf).await.expect("peer echo read");
            if n == 0 {
                break;
            }
            peer.write_all(&buf[..n]).await.expect("peer echo write");
        }
    });

    // The downlink half reads the unsolicited message (the lazy response
    // header never surfaces to the caller).
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), reader.read(&mut buf))
        .await
        .expect("downlink read within the budget")
        .expect("downlink read");
    assert_eq!(&buf[..n], b"server-hello", "the unsolicited downlink");

    // The uplink half writes WHILE the downlink half stays live: the echo
    // proves both directions progressed independently.
    writer.write(b"client-data").await.expect("uplink write");
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), reader.read(&mut buf))
        .await
        .expect("echo read within the budget")
        .expect("echo read");
    assert_eq!(&buf[..n], b"client-data", "the echoed uplink");

    // Closing the session reaches the peer as EOF once BOTH halves drop:
    // tokio's split shares the stream until the last half goes (half-close
    // is not the split contract — the TUN bridge drops both handles when
    // the pipeline evicts a session). The peer's echo loop ending on EOF is
    // the propagation assertion; the read half's own EOF path is guarded by
    // the sequential session tests (`vless_client.rs`).
    drop(writer);
    drop(reader);
    peer_task.await.expect("peer task");
}

/// The UDP split test: the write half sends the length-prefixed datagram, the
/// read half receives the framed response (the lazy response header is
/// consumed by the first recv — the reference batching posture).
#[tokio::test]
async fn udp_split_halves_exchange_datagrams() {
    let (client_stream, mut peer) = duplex(64 * 1024);
    let session = connect_over_udp(client_stream, request_config())
        .await
        .expect("connect_over_udp");
    let (mut reader, writer) = session.split();

    // The peer fixture: request header in; response header out; then frame
    // the echo datagram.
    let peer_task = tokio::spawn(async move {
        let (request, port) = peer_read_request(&mut peer).await;
        assert_eq!(request.command, Command::Udp, "UDP command byte");
        assert_eq!(port, 443, "target port");
        peer.write_all(&encode_empty_response())
            .await
            .expect("peer response header");
        // One datagram in, one datagram out (length-prefixed frame).
        let mut len_bytes = [0u8; 2];
        peer.read_exact(&mut len_bytes)
            .await
            .expect("peer datagram len");
        let len = u16::from_be_bytes(len_bytes) as usize;
        let mut payload = vec![0u8; len];
        peer.read_exact(&mut payload)
            .await
            .expect("peer datagram body");
        assert_eq!(payload, b"query", "the datagram payload");
        // The fixture answers one datagram; the lengths differ on purpose so
        // the framing round-trips asymmetrically (the echo is NOT length-equal).
        let mut frame = Vec::with_capacity(b"answer".len() + 2);
        frame.extend_from_slice(&(b"answer".len() as u16).to_be_bytes());
        frame.extend_from_slice(b"answer");
        peer.write_all(&frame).await.expect("peer datagram out");
        // Keep the stream alive until the client half drops.
        let mut tmp = [0u8; 16];
        let _ = peer.read(&mut tmp).await;
    });

    // The write half sends (the task pair proves independence: the send and
    // the recv run on separate handles).
    let writer_task = tokio::spawn(async move {
        let mut writer = writer;
        writer.send_datagram(b"query").await.expect("udp send");
    });
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        reader.recv_datagram(&mut buf),
    )
    .await
    .expect("udp recv within the budget")
    .expect("udp recv");
    assert_eq!(&buf[..n], b"answer", "the framed response datagram");

    writer_task.await.expect("writer task");
    drop(reader);
    peer_task.await.expect("peer task");
}

/// The halves are independently droppable: dropping both halves tears the
/// session down (the peer observes the close — the RAII discipline the bridge
/// relies on for session eviction).
#[tokio::test]
async fn dropping_the_halves_closes_the_session() {
    let (client_stream, mut peer) = duplex(64 * 1024);
    let session = connect_over(client_stream, request_config())
        .await
        .expect("connect_over");
    let (reader, writer) = session.split();
    drop(reader);
    drop(writer);
    // The peer's request-header read completes (the header rode before the
    // drop), then the echo loop observes EOF.
    let (request, _) = peer_read_request(&mut peer).await;
    assert_eq!(request.command, Command::Tcp);
    let mut tmp = [0u8; 16];
    let n = peer.read(&mut tmp).await.expect("peer read after drop");
    assert_eq!(n, 0, "the peer observes the session close");
}
