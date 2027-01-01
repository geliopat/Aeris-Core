//! D-71 срез 2 (п.1(б), 01.01.2027): the UDP terminator — the
//! dispatch-side owner of the RIPS datagram machine (единый путь:
//! EVERY UDP frame — System/Rips/Mixed — rides the rips transport,
//! решение владельца 01.01 (a)).
//!
//! Shape: the [`TcpTerminator`] mirror — the terminator owns the
//! transport (the [`UdpFlowRegistry`] from `aeris_rips::udp_transport`
//! — срез 1 перенёс домен сюда из C.7c) + the injected clock + the
//! replies buffer; the consumer APIs take `now_ns` from the caller
//! (the loop clock discipline), the trait method reads the injected
//! [`TimeSource`].
//!
//! # Dispatch boundary discipline (D-71 п.4)
//!
//! The forwarder validated the IP grammar, the UDP gate, the
//! fragmentation and the loopback reflection BEFORE the dispatch
//! (contract order); the raw frame crosses the boundary. The
//! terminator RE-PARSES it (the `parse_tcp_frame` precedent: v4 / v6
//! / 4in6-embedded, fail-closed) — an extension chain never rides the
//! boundary (the forwarder walk rebuilds synthetic clean frames for
//! exactly this reason). A grammar failure here drops silently (the
//! trusted local TUN posture — unreachable behind the forwarder
//! gate; documented).
//!
//! # Clock discipline (D-54)
//!
//! The activity stamps ride the INJECTED clock (the trait method);
//! the consumer side (sweep/close) takes `now_ns` from the caller —
//! the loop drives every phase timestamp from its plane clock. The
//! production composition injects the system clock family (both
//! clocks share the real-time base; the construction gap is bounded
//! and far below any idle horizon); the tests inject stepping grids
//! (assertions ride the counters, not the grid alignment).
//!
//! # Replies buffer
//!
//! Mirrors the `TcpTerminator` shape (D-71 п.6): UDP ingestion owes
//! NO frames under the current semantics (connectionless — no SYN-ACK
//! analogue; the pipeline response frames ride the loop buffer
//! directly through `pump_udp`), so the buffer stays empty; it exists
//! for the future reply obligations (e.g. an ICMP-unreachable path)
//! and keeps the write-back composition uniform.
//!
//! # MTU / fragmentation — NOT a terminator concern (D-71 п.6)
//!
//! Incoming fragmentation resolves in the forwarder BEFORE the
//! dispatch; an oversized reply leaves through the device write-back
//! (`write_back_replies`/`frag_write`). The MTU is the device
//! setting — never hardcoded here (the «1420» figure is a WG-profile
//! anchor, `tun_wg.rs`, not a terminator constant).

use aeris_rips::ipv4::Ipv4Header;
use aeris_rips::ipv6::{self as ipv6_grammar, Ipv6Header};
use aeris_rips::udp::{self as udp_grammar, UdpHeader};
use aeris_rips::udp_transport::{UdpAddr, UdpDatagram, UdpFlowRegistry, UdpFlowStats};

use crate::forwarder::FrameDispatch;
use crate::tcp_session::TimeSource;

/// The UDP terminator: the dispatch-side owner of the rips datagram
/// machine (единый путь — D-71 п.4/п.6).
pub struct UdpTerminator {
    transport: UdpFlowRegistry,
    // The Send bound (the C.7d4 threaded-runtime amendment — the
    // `TcpTerminator` mirror): the clock crosses the thread boundary
    // with the terminator in the threaded loop entry.
    clock: Box<dyn TimeSource + Send>,
    replies: Vec<Vec<u8>>,
}

impl UdpTerminator {
    /// Build the terminator over the injected clock (D-54: injection
    /// only — the domain crate never reads the system clock directly;
    /// the production wiring injects the loop clock family).
    pub fn new(clock: impl TimeSource + Send + 'static) -> Self {
        Self {
            transport: UdpFlowRegistry::new(),
            clock: Box::new(clock),
            replies: Vec::new(),
        }
    }

    /// The rips transport (the consumer pipeline reaches it through
    /// this handle — `pump_udp` drains it, the tick grid sweeps it,
    /// the shutdown closes it).
    #[must_use]
    pub fn transport(&self) -> &UdpFlowRegistry {
        &self.transport
    }

    /// Mutable transport access (drain/sweep/close).
    pub fn transport_mut(&mut self) -> &mut UdpFlowRegistry {
        &mut self.transport
    }

    /// The transport diagnostics (the registry counts every enqueue
    /// outcome inline — enqueued / dropped_flow_full / dropped_nic_cap
    /// / dropped_closed / idle_*; the terminator adds no duplicate
    /// counters).
    #[must_use]
    pub fn stats(&self) -> &UdpFlowStats {
        self.transport.stats()
    }
}

impl FrameDispatch for UdpTerminator {
    fn on_tcp(&mut self, _frame: &[u8]) {
        // Role separation (documented): the TCP/ICMP dispatch rides
        // the session plane; the loop composition (aeris-core
        // `tun_runtime`) routes those frames to the plane and the UDP
        // frames HERE. A bare terminator as the dispatch carries the
        // UDP side only — TCP/ICMP frames reaching it are inert
        // (no plane wired: nothing to terminate into).
    }

    fn on_icmp(&mut self, _frame: &[u8]) {
        // Role separation — the `on_tcp` note (the ICMP handler rides
        // the session plane).
    }

    fn on_udp(&mut self, frame: &[u8]) {
        // The re-parse discipline (the `parse_tcp_frame` precedent):
        // the raw frame carries the addressing (v4 / v6 / 4in6-
        // embedded); a grammar failure drops silently (trusted local
        // TUN — the forwarder gate precedes).
        let Some(datagram) = parse_udp_datagram(frame) else {
            return;
        };
        let now_ns = self.clock.now_ns();
        // The registry counts every outcome inline (UdpFlowStats):
        // refused datagrams never refresh the activity (the transport
        // discipline — a refused input is not consumed work).
        self.transport.enqueue(datagram, now_ns);
    }

    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        // The buffer stays empty under the current semantics (the
        // module docs); the append keeps the write-back composition
        // uniform with the plane side.
        out.append(&mut self.replies);
    }
}

/// Parse one incoming frame into its UDP datagram. Fail-closed (D-35):
/// any grammar failure (IP parse, protocol mismatch, UDP header,
/// length bounds) yields `None` — the caller drops silently (the
/// trusted local TUN posture; the `parse_tcp_frame` mirror).
///
/// The inbound UDP checksum is NOT verified (the house posture: the
/// local TUN is trusted — the forwarder reflection keeps its own
/// checksum discipline; D-71 п.3).
fn parse_udp_datagram(frame: &[u8]) -> Option<UdpDatagram> {
    match frame.first()? >> 4 {
        4 => {
            let header = Ipv4Header::parse(frame).ok()?;
            if header.protocol() != udp_grammar::PROTOCOL_NUMBER {
                return None;
            }
            let udp_start = header.header_len();
            let udp = UdpHeader::parse(frame.get(udp_start..)?).ok()?;
            build_datagram(
                UdpAddr::V4(header.src_addr()),
                UdpAddr::V4(header.dst_addr()),
                &udp,
                udp_start,
                frame,
            )
        }
        6 => {
            let header = Ipv6Header::parse(frame).ok()?;
            match header.next_header() {
                // Direct next-header policy: UDP itself.
                n if n == udp_grammar::PROTOCOL_NUMBER => {
                    let udp =
                        UdpHeader::parse(frame.get(ipv6_grammar::FIXED_HEADER_SIZE..)?).ok()?;
                    build_datagram(
                        UdpAddr::V6(header.src_addr()),
                        UdpAddr::V6(header.dst_addr()),
                        &udp,
                        ipv6_grammar::FIXED_HEADER_SIZE,
                        frame,
                    )
                }
                // IPv4 encapsulation (AIL): the embedded v4 header
                // carries the effective addressing (the full-cone
                // identity policy — the forwarder documented policy:
                // the embedded v4 identity IS the flow identity).
                4 => {
                    let embedded =
                        Ipv4Header::parse(frame.get(ipv6_grammar::FIXED_HEADER_SIZE..)?).ok()?;
                    if embedded.protocol() != udp_grammar::PROTOCOL_NUMBER {
                        return None;
                    }
                    let udp_start = ipv6_grammar::FIXED_HEADER_SIZE + embedded.header_len();
                    let udp = UdpHeader::parse(frame.get(udp_start..)?).ok()?;
                    build_datagram(
                        UdpAddr::V4(embedded.src_addr()),
                        UdpAddr::V4(embedded.dst_addr()),
                        &udp,
                        udp_start,
                        frame,
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Assemble the datagram from the validated header pieces. The length
/// bounds mirror the forwarder gate EXACTLY (the same frame crossed
/// both checks — the bounds agree by construction): the declared UDP
/// length covers header + payload, stays within the frame.
fn build_datagram(
    src: UdpAddr,
    dst: UdpAddr,
    udp: &UdpHeader<'_>,
    udp_start: usize,
    frame: &[u8],
) -> Option<UdpDatagram> {
    let udp_len = usize::from(udp.length());
    if udp_len < udp_grammar::MIN_SIZE || udp_start + udp_len > frame.len() {
        return None;
    }
    Some(UdpDatagram {
        src,
        src_port: udp.source_port(),
        dst,
        dst_port: udp.destination_port(),
        payload: frame[udp_start + udp_grammar::MIN_SIZE..udp_start + udp_len].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_rips::checksum;
    use aeris_rips::udp_transport::{DequeueOutcome, UdpFlowKey};

    // ===== Test doubles (D-54) =====

    /// The stepping clock: every `now_ns` call returns the current
    /// value and advances by the step (the runtime fixture shape).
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

    fn terminator_at(value: u64, step: u64) -> UdpTerminator {
        UdpTerminator::new(StepClock { value, step })
    }

    // ===== Frame builders (test-local grammars — the inbound posture
    // does NOT verify the checksums; the v4 checksum rides anyway for
    // the parser-boundary parity with the forwarder fixtures) =====

    fn udp_bytes(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&src_port.to_be_bytes());
        out.extend_from_slice(&dst_port.to_be_bytes());
        out.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]); // checksum placeholder
        out.extend_from_slice(payload);
        out
    }

    fn v4_frame(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(20 + payload.len());
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(protocol);
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(payload);
        let xsum = checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    fn v6_frame(next_header: u8, src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x60, 0, 0, 0];
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.push(next_header);
        frame.push(64); // hop limit
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(payload);
        frame
    }

    const V4_SRC: [u8; 4] = [198, 51, 100, 1];
    const V4_DST: [u8; 4] = [203, 0, 113, 2];
    const V6_SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const V6_DST: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // ===== The seam tests =====

    #[test]
    fn on_udp_v4_enqueues_under_the_injected_clock() {
        let mut terminator = terminator_at(7, 3);
        let frame = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V4_SRC,
            V4_DST,
            &udp_bytes(4000, 53, b"query"),
        );
        FrameDispatch::on_udp(&mut terminator, &frame);
        assert_eq!(terminator.stats().enqueued, 1);
        assert_eq!(terminator.transport().pending_total(), 1);
        // The full-cone key carries the SOURCE only; the stamp rides
        // the injected clock.
        let key = UdpFlowKey {
            src: UdpAddr::V4(V4_SRC),
            src_port: 4000,
        };
        assert_eq!(terminator.transport().last_activity(&key), Some(7));
        match terminator.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(dg) => {
                assert_eq!(dg.src, UdpAddr::V4(V4_SRC));
                assert_eq!(dg.dst, UdpAddr::V4(V4_DST));
                assert_eq!(dg.src_port, 4000);
                assert_eq!(dg.dst_port, 53);
                assert_eq!(dg.payload, b"query");
            }
            other => panic!("the datagram must dequeue: {other:?}"),
        }
    }

    #[test]
    fn on_udp_v6_enqueues_v6_endpoints() {
        let mut terminator = terminator_at(0, 1);
        let frame = v6_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V6_SRC,
            V6_DST,
            &udp_bytes(3333, 4444, b"v6-payload"),
        );
        FrameDispatch::on_udp(&mut terminator, &frame);
        let key = UdpFlowKey {
            src: UdpAddr::V6(V6_SRC),
            src_port: 3333,
        };
        match terminator.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(dg) => {
                assert_eq!(dg.src, UdpAddr::V6(V6_SRC));
                assert_eq!(dg.dst, UdpAddr::V6(V6_DST));
                assert_eq!(dg.payload, b"v6-payload");
            }
            other => panic!("the datagram must dequeue: {other:?}"),
        }
    }

    #[test]
    fn on_udp_4in6_uses_the_embedded_v4_identity() {
        // The embedded v4 header carries the effective addressing
        // (the forwarder documented policy — the full-cone identity
        // policy).
        let embedded_src = [198, 51, 100, 1];
        let embedded_dst = [203, 0, 113, 2];
        let embedded = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            embedded_src,
            embedded_dst,
            &udp_bytes(5353, 80, b"tunnel"),
        );
        // The outer v6 fixed header declares next header 4 (AIL).
        let mut mapped_dst = [0u8; 16];
        mapped_dst[10] = 0xff;
        mapped_dst[11] = 0xff;
        mapped_dst[12..16].copy_from_slice(&embedded_dst);
        let frame = v6_frame(4, V6_SRC, mapped_dst, &embedded);
        let mut terminator = terminator_at(0, 1);
        FrameDispatch::on_udp(&mut terminator, &frame);
        // The flow key rides the EMBEDDED v4 source (not the outer
        // v6 addresses).
        let key = UdpFlowKey {
            src: UdpAddr::V4(embedded_src),
            src_port: 5353,
        };
        match terminator.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(dg) => {
                assert_eq!(dg.src, UdpAddr::V4(embedded_src));
                assert_eq!(dg.dst, UdpAddr::V4(embedded_dst));
                assert_eq!(dg.payload, b"tunnel");
            }
            other => panic!("the datagram must dequeue: {other:?}"),
        }
    }

    #[test]
    fn on_udp_refuses_broken_grammars_silently() {
        let mut terminator = terminator_at(0, 1);
        // (a) v4 with a non-UDP protocol: the protocol gate refuses.
        FrameDispatch::on_udp(&mut terminator, &v4_frame(6, V4_SRC, V4_DST, b"t"));
        // (b) UDP length field below the minimum: the bounds refuse.
        let mut short_len = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V4_SRC,
            V4_DST,
            &udp_bytes(1, 2, b""),
        );
        // The datagram starts at offset 20; its length field at
        // datagram offset 4.
        short_len[24..26].copy_from_slice(&4u16.to_be_bytes());
        FrameDispatch::on_udp(&mut terminator, &short_len);
        // (c) UDP length beyond the frame: the bounds refuse.
        let mut long_len = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V4_SRC,
            V4_DST,
            &udp_bytes(1, 2, b""),
        );
        long_len[24..26].copy_from_slice(&u16::MAX.to_be_bytes());
        FrameDispatch::on_udp(&mut terminator, &long_len);
        // (d) v6 with a non-UDP next header.
        FrameDispatch::on_udp(&mut terminator, &v6_frame(6, V6_SRC, V6_DST, b"t"));
        // (e) 4in6 with an embedded non-UDP protocol.
        let embedded_tcp = v4_frame(6, V4_SRC, V4_DST, b"t");
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        mapped[12..16].copy_from_slice(&V4_DST);
        FrameDispatch::on_udp(&mut terminator, &v6_frame(4, V6_SRC, mapped, &embedded_tcp));
        // (f) Truncated frame: the IP parse refuses.
        FrameDispatch::on_udp(&mut terminator, &[0x45, 0x00]);
        // (g) Unknown version nibble.
        FrameDispatch::on_udp(&mut terminator, &[0x50; 20]);
        // (h) Empty buffer.
        FrameDispatch::on_udp(&mut terminator, &[]);
        // Every refusal is silent: no enqueue, no flow materialises.
        assert_eq!(terminator.stats().enqueued, 0);
        assert_eq!(terminator.transport().flow_count(), 0);
        assert_eq!(terminator.transport().pending_total(), 0);
    }

    #[test]
    fn on_udp_stamps_each_datagram_from_the_clock() {
        let mut terminator = terminator_at(100, 50);
        let first = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V4_SRC,
            V4_DST,
            &udp_bytes(4000, 53, b"a"),
        );
        let second = v4_frame(
            udp_grammar::PROTOCOL_NUMBER,
            V4_SRC,
            V4_DST,
            &udp_bytes(4001, 53, b"b"),
        );
        FrameDispatch::on_udp(&mut terminator, &first);
        let key_a = UdpFlowKey {
            src: UdpAddr::V4(V4_SRC),
            src_port: 4000,
        };
        assert_eq!(terminator.transport().last_activity(&key_a), Some(100));
        FrameDispatch::on_udp(&mut terminator, &second);
        let key_b = UdpFlowKey {
            src: UdpAddr::V4(V4_SRC),
            src_port: 4001,
        };
        assert_eq!(terminator.transport().last_activity(&key_b), Some(150));
        assert_eq!(terminator.stats().enqueued, 2);
    }

    #[test]
    fn tcp_icmp_roles_are_inert_and_replies_start_empty() {
        // Role separation (the module docs): the TCP/ICMP frames
        // reaching a bare terminator change nothing; the replies
        // buffer starts empty (UDP ingestion owes no frames).
        let mut terminator = terminator_at(0, 1);
        FrameDispatch::on_tcp(&mut terminator, &v4_frame(6, V4_SRC, V4_DST, b"t"));
        FrameDispatch::on_icmp(&mut terminator, &v4_frame(1, V4_SRC, V4_DST, b"e"));
        let mut replies = Vec::new();
        FrameDispatch::drain_replies(&mut terminator, &mut replies);
        assert!(replies.is_empty());
        assert_eq!(terminator.stats().enqueued, 0);
        assert_eq!(terminator.transport().flow_count(), 0);
    }

    #[test]
    fn transport_handle_aliases_the_registry() {
        // The consumer handle reaches the same machine (the loop
        // drains through it): an external enqueue is visible through
        // the stats and drains through the same queue.
        let mut terminator = terminator_at(0, 1);
        terminator.transport_mut().enqueue(
            UdpDatagram {
                src: UdpAddr::V4(V4_SRC),
                src_port: 5353,
                dst: UdpAddr::V4(V4_DST),
                dst_port: 53,
                payload: b"external".to_vec(),
            },
            42,
        );
        assert_eq!(terminator.stats().enqueued, 1);
        let key = UdpFlowKey {
            src: UdpAddr::V4(V4_SRC),
            src_port: 5353,
        };
        assert_eq!(terminator.transport().last_activity(&key), Some(42));
        match terminator.transport_mut().dequeue(&key, 0) {
            DequeueOutcome::Datagram(dg) => assert_eq!(dg.payload, b"external"),
            other => panic!("the datagram must dequeue: {other:?}"),
        }
    }
}
