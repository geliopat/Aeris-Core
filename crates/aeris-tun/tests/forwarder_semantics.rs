//! Integration semantics of the C.7c forwarder layer — the full
//! forward cycle exercised through the public API: config → wiring →
//! forwarder over the test double → dispatch/terminator/reflection,
//! with an INDEPENDENT checksum oracle (aeris_rips grammar) verifying
//! the reflected frame (no driver, no admin rights required; D-54).
//! D-71 срез 2: the UDP side terminates through the `UdpTerminator`
//! (единый путь — the rips transport carries every plane's UDP).

use aeris_rips::checksum;
use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::udp::{self as udp_grammar, UdpHeader};
use aeris_rips::udp_transport::{DequeueOutcome, UdpAddr, UdpFlowKey};
use aeris_tun::{
    FakeTunDevice, ForwardPolicy, ForwardStats, Forwarder, FrameDispatch, RawTunConfig,
    StepOutcome, TimeSource, TunConfig, UdpTerminator,
};

const PROTO_TCP: u8 = 6;

// ===== Test-local frame grammars (fixtures; the unit suite carries
// the classification matrix, this file carries the END-TO-END cycle).

fn v4_frame(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x45, 0x00];
    frame.extend_from_slice(&[0, 0]); // total_len placeholder
    frame.extend_from_slice(&[0, 1]); // id
    frame.extend_from_slice(&[0, 0]); // flags/fragment
    frame.push(64); // TTL
    frame.push(protocol);
    frame.extend_from_slice(&[0, 0]); // checksum placeholder
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(payload);
    let total = frame.len() as u16;
    frame[2..4].copy_from_slice(&total.to_be_bytes());
    let xsum = checksum::compute(&frame[..20]);
    frame[10..12].copy_from_slice(&xsum.to_be_bytes());
    frame
}

/// Build a UDP datagram (header + payload) with a correct checksum;
/// `zero_checksum` emits the IPv4 "not computed" marker.
fn udp_datagram(
    src_port: u16,
    dst_port: u16,
    data: &[u8],
    src_addr: &[u8],
    dst_addr: &[u8],
    zero_checksum: bool,
) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + data.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    let udp_len = (8 + data.len()) as u16;
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum placeholder
    udp.extend_from_slice(data);
    if !zero_checksum {
        let pseudo = checksum::pseudo_header_checksum(
            udp_grammar::PROTOCOL_NUMBER,
            src_addr,
            dst_addr,
            udp_len,
        );
        let mut acc = pseudo;
        acc = checksum::sum_with(&udp[..8], acc);
        acc = checksum::sum_with(data, acc);
        udp[6..8].copy_from_slice(&(!acc).to_be_bytes());
    }
    udp
}

fn v4_udp_frame(
    src_port: u16,
    dst_port: u16,
    src: [u8; 4],
    dst: [u8; 4],
    data: &[u8],
    zero_checksum: bool,
) -> Vec<u8> {
    let udp = udp_datagram(src_port, dst_port, data, &src, &dst, zero_checksum);
    v4_frame(udp_grammar::PROTOCOL_NUMBER, src, dst, &udp)
}

/// RFC 1071 verification property over a UDP datagram buffer:
/// pseudo-header + datagram (including the stored field) folds to
/// 0xffff. INDEPENDENT oracle (the forwarder must not verify itself).
fn udp_checksum_ok(udp_bytes: &[u8], src: &[u8], dst: &[u8]) -> bool {
    let len = u16::from_be_bytes([udp_bytes[4], udp_bytes[5]]);
    let pseudo = checksum::pseudo_header_checksum(udp_grammar::PROTOCOL_NUMBER, src, dst, len);
    checksum::combine(pseudo, checksum::sum(udp_bytes)) == 0xffff
}

#[derive(Default)]
struct RecordingDispatch {
    tcp: Vec<Vec<u8>>,
    icmp: Vec<Vec<u8>>,
}

impl FrameDispatch for RecordingDispatch {
    fn on_tcp(&mut self, frame: &[u8]) {
        self.tcp.push(frame.to_vec());
    }
    fn on_icmp(&mut self, frame: &[u8]) {
        self.icmp.push(frame.to_vec());
    }
}

/// The stepping clock for the terminator (D-54).
struct StepClock {
    value: u64,
    step: u64,
}

impl TimeSource for StepClock {
    fn now_ns(&mut self) -> u64 {
        let current = self.value;
        self.value = self.value.saturating_add(self.step);
        current
    }
}

/// The composite dispatch (the loop composition mirror — the
/// production shape rides aeris-core `tun_runtime`): the UDP side
/// terminates into the rips machine, the TCP/ICMP frames ride the
/// recorder.
struct CompositeDispatch {
    udp: UdpTerminator,
    recorder: RecordingDispatch,
}

impl FrameDispatch for CompositeDispatch {
    fn on_tcp(&mut self, frame: &[u8]) {
        self.recorder.on_tcp(frame);
    }
    fn on_icmp(&mut self, frame: &[u8]) {
        self.recorder.on_icmp(frame);
    }
    fn on_udp(&mut self, frame: &[u8]) {
        self.udp.on_udp(frame);
    }
    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        self.udp.drain_replies(out);
        self.recorder.drain_replies(out);
    }
}

/// Config-driven wiring snapshot: the exception list comes from the
/// typed config boundary (family split already applied by `wiring()`).
fn config_wiring(exclude_v4: &[&str]) -> aeris_tun::TunWiring {
    let raw = RawTunConfig {
        enable: true,
        device: "aeris0".to_owned(),
        stack: "mixed".to_owned(),
        route_exclude_address: exclude_v4.iter().map(|s| (*s).to_owned()).collect(),
        ..RawTunConfig::default()
    };
    let config =
        TunConfig::from_raw(&raw, &aeris_tun::TunBuildOptions::default()).expect("config builds");
    config.wiring()
}

/// The full forward cycle from config to dispatch/terminator/reflection.
#[test]
fn full_forward_cycle_from_config() {
    let wiring = config_wiring(&["192.168.0.0/16"]);

    let mut device = FakeTunDevice::new("aeris0", 1500);
    device.start_session().unwrap();
    let global_src = [198, 51, 100, 1];
    let global_dst = [203, 0, 113, 2];
    let loop_src = [127, 0, 0, 1];
    let loop_dst = [127, 0, 0, 2];
    // Frame queue (order = pump order).
    device.push_rx_frame(v4_frame(PROTO_TCP, global_src, global_dst, b"tcp"));
    device.push_rx_frame(v4_udp_frame(
        5353, 53, global_src, global_dst, b"query", false,
    ));
    device.push_rx_frame(v4_frame(PROTO_TCP, global_src, [192, 168, 5, 5], b"excl"));
    device.push_rx_frame(v4_frame(PROTO_TCP, global_src, [224, 0, 0, 1], b"mcast"));
    device.push_rx_frame(v4_udp_frame(1111, 2222, loop_src, loop_dst, b"loop", false));
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
    let mut dispatch = CompositeDispatch {
        udp: UdpTerminator::new(StepClock {
            value: 0,
            step: 1_000_000,
        }),
        recorder: RecordingDispatch::default(),
    };

    // 1. TCP dispatch.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::TcpDispatched
    );
    // 2. UDP into the full-cone transport.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::UdpDispatched
    );
    // 3. Excluded destination: dropped excluded (no leak through the
    //    tunnel — the wiring exception list is consumed).
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::DroppedExcluded
    );
    // 4. Multicast: silent filter drop.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::DroppedFiltered
    );
    // 5. Loopback UDP: reflected back to the device.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::UdpReflected
    );
    // Empty ring afterwards.
    assert_eq!(forwarder.pump_step(&mut dispatch, 0).unwrap(), None);

    // Stats: every frame accounted exactly once.
    let stats: &ForwardStats = forwarder.stats();
    assert_eq!(stats.frames_read, 5);
    assert_eq!(stats.tcp_dispatched, 1);
    assert_eq!(stats.udp_reflected, 1);
    assert_eq!(stats.dropped_excluded, 1);
    assert_eq!(stats.dropped_filtered, 1);
    assert_eq!(stats.reflection_write_drops, 0);
    // The UDP queue diagnostics ride the transport (D-71 срез 2).
    assert_eq!(dispatch.udp.stats().enqueued, 1);
    assert_eq!(dispatch.udp.stats().dropped_flow_full, 0);
    assert_eq!(dispatch.udp.stats().dropped_nic_cap, 0);
    assert_eq!(dispatch.udp.stats().dropped_closed, 0);
    assert_eq!(dispatch.recorder.tcp.len(), 1);
    assert!(dispatch.recorder.icmp.is_empty());

    // Transport: the UDP datagram drains under the full-cone key.
    let key = UdpFlowKey {
        src: UdpAddr::V4(global_src),
        src_port: 5353,
    };
    match dispatch.udp.transport_mut().dequeue(&key, 0) {
        DequeueOutcome::Datagram(datagram) => {
            assert_eq!(datagram.dst, UdpAddr::V4(global_dst));
            assert_eq!(datagram.dst_port, 53);
            assert_eq!(datagram.payload, b"query");
        }
        other => panic!("unexpected dequeue: {other:?}"),
    }

    // Reflection write-back: exactly one frame, addressing swapped,
    // BOTH checksums valid under the independent oracle.
    let tx = forwarder.device().tx_log();
    assert_eq!(tx.len(), 1);
    let reflected = &tx[0];
    assert_eq!(&reflected[12..16], &loop_dst); // reflected src
    assert_eq!(&reflected[16..20], &loop_src); // reflected dst
    let header = Ipv4Header::parse(reflected).expect("grammar valid");
    assert!(header.verify_checksum(), "v4 header checksum");
    let hdr_len = header.header_len();
    let udp = UdpHeader::parse(&reflected[hdr_len..]).expect("udp grammar");
    assert_eq!(udp.source_port(), 2222);
    assert_eq!(udp.destination_port(), 1111);
    let udp_len = usize::from(udp.length());
    assert!(
        udp_checksum_ok(&reflected[hdr_len..hdr_len + udp_len], &loop_dst, &loop_src),
        "udp pseudo-header checksum over the swapped addresses"
    );
    assert_eq!(&reflected[hdr_len + 8..hdr_len + 12], b"loop");
}

/// Closed-transport discipline through the forwarder: enqueues after
/// close_all drop with the closed diagnostic; the pump keeps running.
#[test]
fn closed_registry_drops_through_forwarder() {
    let wiring = config_wiring(&[]);
    let mut device = FakeTunDevice::new("aeris0", 1500);
    device.start_session().unwrap();
    device.push_rx_frame(v4_udp_frame(
        5353,
        53,
        [198, 51, 100, 1],
        [203, 0, 113, 2],
        b"late",
        false,
    ));
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
    let mut dispatch = CompositeDispatch {
        udp: UdpTerminator::new(StepClock {
            value: 0,
            step: 1_000_000,
        }),
        recorder: RecordingDispatch::default(),
    };
    dispatch.udp.transport_mut().close_all();

    let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
    assert_eq!(outcome, StepOutcome::UdpDispatched);
    assert_eq!(dispatch.udp.stats().dropped_closed, 1);
    assert_eq!(dispatch.udp.stats().enqueued, 0);
    // The loop keeps running (the reference loop never stops on drops).
    assert_eq!(forwarder.pump_step(&mut dispatch, 0).unwrap(), None);
}

/// Configured broadcast address drops silently (policy context).
#[test]
fn configured_broadcast_address_drops() {
    let wiring = config_wiring(&[]);
    let mut device = FakeTunDevice::new("aeris0", 1500);
    device.start_session().unwrap();
    device.push_rx_frame(v4_frame(
        PROTO_TCP,
        [198, 51, 100, 1],
        [192, 168, 1, 255],
        b"bcast",
    ));
    let policy = ForwardPolicy {
        broadcast_address: Some([192, 168, 1, 255]),
        ..ForwardPolicy::default()
    };
    let mut forwarder = Forwarder::new(device, policy, wiring);
    let mut dispatch = RecordingDispatch::default();

    let outcome = forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap();
    assert_eq!(outcome, StepOutcome::DroppedFiltered);
    assert_eq!(forwarder.stats().dropped_filtered, 1);
    assert!(dispatch.tcp.is_empty());
    // Same destination WITHOUT the configured broadcast: forwardable.
    let wiring2 = config_wiring(&[]);
    let mut device2 = FakeTunDevice::new("aeris0", 1500);
    device2.start_session().unwrap();
    device2.push_rx_frame(v4_frame(
        PROTO_TCP,
        [198, 51, 100, 1],
        [192, 168, 1, 255],
        b"bcast",
    ));
    let mut forwarder2 = Forwarder::new(device2, ForwardPolicy::default(), wiring2);
    assert_eq!(
        forwarder2.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::TcpDispatched
    );
}

/// An IPv4 fragment frame (the unit suite carries the grammar matrix;
/// this file carries the END-TO-END reassembly cycle).
fn v4_fragment(
    protocol: u8,
    src: [u8; 4],
    dst: [u8; 4],
    id: u16,
    offset_bytes: u16,
    more: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = v4_frame(protocol, src, dst, payload);
    frame[4..6].copy_from_slice(&id.to_be_bytes());
    // The flags/fragment word: bits 12..0 = the offset field in
    // 8-byte units, bit 13 = MF (0x2000 in the high byte).
    let word = (offset_bytes / 8) | if more { 0x2000 } else { 0 };
    frame[6..8].copy_from_slice(&word.to_be_bytes());
    frame
}

/// The fragmentation cycle end-to-end: fragments buffer, the
/// completion re-enters the pipeline (depth 1) and dispatches the
/// synthetic CLEAN frame through the config wiring.
#[test]
fn fragment_reassembly_cycle_from_config() {
    let wiring = config_wiring(&[]);
    let src = [198, 51, 100, 1];
    let dst = [203, 0, 113, 2];
    let mut device = FakeTunDevice::new("aeris0", 1500);
    device.start_session().unwrap();
    device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 7, 0, true, b"AAAAAAAA"));
    device.push_rx_frame(v4_fragment(PROTO_TCP, src, dst, 7, 8, false, b"BBBBBBBB"));
    let mut forwarder = Forwarder::new(device, ForwardPolicy::default(), wiring);
    let mut dispatch = RecordingDispatch::default();

    // 1. The first fragment buffers.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::FragmentPending
    );
    // 2. The completion re-enters and dispatches the synthetic frame.
    assert_eq!(
        forwarder.pump_step(&mut dispatch, 0).unwrap().unwrap(),
        StepOutcome::TcpDispatched
    );
    // Empty ring afterwards.
    assert_eq!(forwarder.pump_step(&mut dispatch, 0).unwrap(), None);

    let stats = forwarder.stats();
    assert_eq!(stats.frames_read, 2);
    assert_eq!(stats.fragments_buffered, 1);
    assert_eq!(stats.reassembled, 1);
    assert_eq!(stats.tcp_dispatched, 1);

    // The dispatched frame: the synthetic CLEAN header (atomic, the
    // identification round-trips the wire field, the checksum fresh
    // under the INDEPENDENT oracle) and the concatenated payload.
    assert_eq!(dispatch.tcp.len(), 1);
    let dispatched = &dispatch.tcp[0];
    let header = Ipv4Header::parse(dispatched).expect("grammar valid");
    assert_eq!(header.id(), 7);
    assert_eq!(header.total_len(), 36);
    assert!(!header.is_fragment());
    assert!(header.verify_checksum(), "v4 header checksum");
    let mut expected = b"AAAAAAAA".to_vec();
    expected.extend_from_slice(b"BBBBBBBB");
    assert_eq!(&dispatched[20..], &expected);
}
