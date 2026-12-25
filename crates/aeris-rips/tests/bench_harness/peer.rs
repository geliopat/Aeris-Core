//! The scripted peer (C.6a harness; test scripting, not product).
//!
//! The peer stands in for the wire's other side on the clean channel:
//! it answers the engine's SYN with a SYN-ACK carrying the workload
//! MSS, verifies every data segment's payload against the positional
//! pattern ([`crate::workload::pattern_byte`], integrity per D-54),
//! sends one cumulative ACK per segment, and echoes the close with a
//! combined FIN-ACK (the engine then walks FIN-WAIT-2 -> TIME-WAIT ->
//! CLOSED under the driver's clock jump).
//!
//! Determinism: the peer reads no clock (the clean-channel scenario
//! carries no timers); the driver owns the virtual clock for the
//! engine side. Loss scenarios (where the peer would also need timed
//! state) land in C.6d.
//!
//! Fail-closed integrity: every protocol surprise (a segment in an
//! unexpected state, an out-of-order sequence, a pattern mismatch, a
//! reset) is RECORDED in [`Peer::mismatches`] - the run continues so
//! one pass surfaces every violation, and the driver asserts the list
//! empty at the end.

use aeris_rips::engine::OutSegment;
use aeris_rips::seqnum::{Size, Value};
use aeris_rips::tcp::{Flags, SynOptions};

use crate::bench_harness::wire::{
    self, DatagramBuilder, LOCAL_IP, LOCAL_PORT, PEER_IP, PEER_PORT, WireError,
};
use crate::bench_harness::workload::pattern_byte;

/// The peer's fixed initial sequence number.
pub const PEER_ISS_RAW: u32 = 0x7777_0001;

/// The advertised receive window (the u16 ceiling; scaling off).
pub const PEER_WINDOW: u32 = 65_535;

/// The peer's lifecycle position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    /// Before any segment arrived.
    Initial,
    /// The SYN was answered; waiting for data.
    SynReceived,
    /// Data flowing (established on the peer side).
    Established,
    /// The close exchange completed.
    Closed,
}

/// The scripted peer for one benchmark run.
#[derive(Debug)]
pub struct Peer {
    /// The lifecycle position.
    pub state: PeerState,
    /// The peer's initial sequence number.
    pub peer_iss: Value,
    /// The expected next sequence from the engine (in-order stream).
    pub rcv_nxt: Value,
    /// The engine's first data byte (ISS + 1: the SYN consumes ISS).
    pub engine_base: Value,
    /// Payload bytes verified so far.
    pub acked_bytes: u64,
    /// Data segments verified so far.
    pub verified_segments: u64,
    /// Recorded integrity/protocol violations (must stay empty).
    pub mismatches: Vec<String>,
    local_mss: u32,
    builder: DatagramBuilder,
}

impl Peer {
    /// A fresh peer facing the engine's `engine_iss`, advertising
    /// `local_mss`.
    pub fn new(engine_iss: Value, local_mss: u32) -> Self {
        Self {
            state: PeerState::Initial,
            peer_iss: Value::from_raw(PEER_ISS_RAW),
            rcv_nxt: Value::from_raw(0),
            engine_base: engine_iss.add(Size::from_raw(1)),
            acked_bytes: 0,
            verified_segments: 0,
            mismatches: Vec::new(),
            local_mss,
            builder: DatagramBuilder::new(),
        }
    }

    /// Ingests one engine-originated datagram; returns the datagrams
    /// owed back (empty when the segment needs no answer).
    pub fn ingest_wire(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        let parsed = wire::parse_datagram(bytes, LOCAL_IP, PEER_IP)?;
        let is_syn = parsed.flags.contains(Flags::SYN);
        let is_fin = parsed.flags.contains(Flags::FIN);
        let is_rst = parsed.flags.contains(Flags::RST);

        if is_rst {
            self.mismatches
                .push(format!("unexpected RST in state {:?}", self.state));
            return Ok(Vec::new());
        }
        if is_syn {
            return self.on_syn(&parsed);
        }
        if is_fin {
            return self.on_fin(&parsed);
        }
        if parsed.payload.is_empty() {
            // A bare ACK: nothing owed on the clean channel.
            return Ok(Vec::new());
        }
        self.on_data(&parsed)
    }

    fn on_syn(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        if self.state != PeerState::Initial {
            self.mismatches
                .push(format!("SYN in state {:?}, expected INITIAL", self.state));
            return Ok(Vec::new());
        }
        // Integrity: the SYN must carry the engine's ISS (the base is
        // ISS+1, so the ISS is the base minus one byte).
        let expected_iss = self.engine_base.add(Size::from_raw(u32::MAX));
        if parsed.seq != expected_iss {
            self.mismatches.push(format!(
                "SYN seq {} expected {}",
                parsed.seq.raw(),
                expected_iss.raw()
            ));
        }
        // The SYN consumes the engine's ISS: the data edge is ISS+1.
        self.rcv_nxt = self.engine_base;
        self.state = PeerState::SynReceived;
        let response = OutSegment {
            seq: self.peer_iss,
            ack: self.engine_base,
            flags: Flags::SYN.union(Flags::ACK),
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: self.local_mss,
                ..SynOptions::default()
            }),
        };
        Ok(vec![self.emit(&response)?])
    }

    fn on_data(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        if !matches!(self.state, PeerState::SynReceived | PeerState::Established) {
            self.mismatches.push(format!(
                "data in state {:?}, expected SYN-RECEIVED/ESTABLISHED",
                self.state
            ));
            return Ok(Vec::new());
        }
        if parsed.seq != self.rcv_nxt {
            self.mismatches.push(format!(
                "out-of-order data: seq {} expected {}",
                parsed.seq.raw(),
                self.rcv_nxt.raw()
            ));
            // Keep the stream position (the clean channel never
            // reorders; a mismatch here is a harness/product bug the
            // run must surface, not paper over).
            return Ok(Vec::new());
        }
        // Integrity: the positional pattern by offset from the engine
        // base (D-54: byte-for-byte verification). `a.size(b)` is the
        // distance FROM a TO b, so the offset of `seq` from the base
        // is `engine_base.size(seq)`.
        let offset = u64::from(self.engine_base.size(parsed.seq).raw());
        for (i, byte) in parsed.payload.iter().enumerate() {
            let expected = pattern_byte(offset + i as u64);
            if *byte != expected {
                self.mismatches.push(format!(
                    "payload mismatch at offset {}: expected {}, got {}",
                    offset + i as u64,
                    expected,
                    byte
                ));
                break; // one record per segment suffices
            }
        }
        let len = parsed.payload.len();
        self.rcv_nxt = self.rcv_nxt.add(Size::from_raw(len as u32));
        self.acked_bytes += len as u64;
        self.verified_segments += 1;
        self.state = PeerState::Established;
        // The pure ACK rides at PEER_ISS+1: the peer's SYN consumed
        // PEER_ISS, and a pure ACK carries no sequence space - a ACK
        // at PEER_ISS would sit BELOW the engine's receive edge and
        // Table 6 would answer it with a challenge ACK (polluting the
        // outbox with empty segments on every acknowledgement).
        let response = OutSegment {
            seq: self.peer_iss.add(Size::from_raw(1)),
            ack: self.rcv_nxt,
            flags: Flags::ACK,
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        Ok(vec![self.emit(&response)?])
    }

    fn on_fin(&mut self, parsed: &wire::Parsed<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        if self.state == PeerState::Closed {
            self.mismatches
                .push("FIN after the close exchange".to_string());
            return Ok(Vec::new());
        }
        // The FIN consumes one sequence byte; the peer closes with a
        // combined FIN-ACK from its own sequence space. The peer's
        // SYN consumed PEER_ISS and no data was sent, so the peer's
        // FIN rides at PEER_ISS+1 (a FIN at PEER_ISS would sit BELOW
        // the engine's receive edge and Table 6 would drop it).
        let ack = parsed.seq.add(Size::from_raw(1));
        self.state = PeerState::Closed;
        let response = OutSegment {
            seq: self.peer_iss.add(Size::from_raw(1)),
            ack,
            flags: Flags::FIN.union(Flags::ACK),
            window: PEER_WINDOW,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        Ok(vec![self.emit(&response)?])
    }

    fn emit(&mut self, seg: &OutSegment) -> Result<Vec<u8>, WireError> {
        wire::build_segment(
            seg,
            PEER_IP,
            LOCAL_IP,
            PEER_PORT,
            LOCAL_PORT,
            &mut self.builder,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_harness::workload;

    const ENGINE_ISS: u32 = 0x1234_5678;

    fn engine_wire(seg: &OutSegment) -> Vec<u8> {
        let mut builder = DatagramBuilder::new();
        wire::build_segment(seg, LOCAL_IP, PEER_IP, LOCAL_PORT, PEER_PORT, &mut builder)
            .expect("engine segment encodes")
    }

    fn engine_syn() -> OutSegment {
        OutSegment {
            seq: Value::from_raw(ENGINE_ISS),
            ack: Value::from_raw(0),
            flags: Flags::SYN,
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: Some(SynOptions {
                mss: 1460,
                ..SynOptions::default()
            }),
        }
    }

    fn engine_data(offset: u32, len: usize) -> OutSegment {
        let payload: Vec<u8> = (0..len as u64)
            .map(|i| pattern_byte(offset as u64 + i))
            .collect();
        OutSegment {
            seq: Value::from_raw(ENGINE_ISS).add(Size::from_raw(1 + offset)),
            ack: Value::from_raw(PEER_ISS_RAW),
            flags: Flags::ACK.union(Flags::PSH),
            window: 65_535,
            payload,
            sack_blocks: Vec::new(),
            syn: None,
        }
    }

    fn peer() -> Peer {
        Peer::new(Value::from_raw(ENGINE_ISS), 1460)
    }

    #[test]
    fn syn_yields_synack_with_mss() {
        let mut peer = peer();
        let responses = peer
            .ingest_wire(&engine_wire(&engine_syn()))
            .expect("SYN parses");
        assert_eq!(responses.len(), 1);
        assert_eq!(peer.state, PeerState::SynReceived);
        assert!(peer.mismatches.is_empty());
        // Parse the answer back and check every field.
        let parsed = wire::parse_datagram(&responses[0], PEER_IP, LOCAL_IP).expect("parse");
        assert_eq!(parsed.seq, Value::from_raw(PEER_ISS_RAW));
        assert_eq!(parsed.ack, Value::from_raw(ENGINE_ISS + 1));
        assert_eq!(parsed.flags, Flags::SYN.union(Flags::ACK));
        assert_eq!(parsed.window, PEER_WINDOW);
        assert_eq!(parsed.syn.expect("MSS option").mss, 1460);
    }

    #[test]
    fn data_is_verified_and_acked_cumulatively() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        // Two segments: 100 bytes then 251 bytes (pattern wraps).
        let r1 = peer
            .ingest_wire(&engine_wire(&engine_data(0, 100)))
            .expect("data 1");
        let p1 = wire::parse_datagram(&r1[0], PEER_IP, LOCAL_IP).expect("ack 1");
        assert_eq!(p1.ack, Value::from_raw(ENGINE_ISS + 1 + 100));
        assert_eq!(p1.flags, Flags::ACK);
        let r2 = peer
            .ingest_wire(&engine_wire(&engine_data(100, 251)))
            .expect("data 2");
        let p2 = wire::parse_datagram(&r2[0], PEER_IP, LOCAL_IP).expect("ack 2");
        assert_eq!(p2.ack, Value::from_raw(ENGINE_ISS + 1 + 351));
        assert_eq!(peer.acked_bytes, 351);
        assert_eq!(peer.verified_segments, 2);
        assert_eq!(peer.state, PeerState::Established);
        assert!(peer.mismatches.is_empty(), "{:?}", peer.mismatches);
    }

    #[test]
    fn corrupted_payload_is_recorded() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        let mut seg = engine_data(0, 10);
        seg.payload[5] ^= 0xff;
        peer.ingest_wire(&engine_wire(&seg)).expect("data");
        assert_eq!(peer.mismatches.len(), 1);
        assert!(peer.mismatches[0].contains("payload mismatch at offset 5"));
    }

    #[test]
    fn out_of_order_sequence_is_recorded() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        // Skip the first segment: seq lands past rcv_nxt.
        peer.ingest_wire(&engine_wire(&engine_data(100, 10)))
            .expect("data");
        assert_eq!(peer.mismatches.len(), 1);
        assert!(peer.mismatches[0].contains("out-of-order"));
        assert_eq!(peer.acked_bytes, 0);
    }

    #[test]
    fn fin_closes_with_combined_finack() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        let fin_seq = Value::from_raw(ENGINE_ISS + 500);
        let fin = OutSegment {
            seq: fin_seq,
            ack: Value::from_raw(PEER_ISS_RAW),
            flags: Flags::FIN.union(Flags::ACK),
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let responses = peer.ingest_wire(&engine_wire(&fin)).expect("FIN");
        assert_eq!(responses.len(), 1);
        assert_eq!(peer.state, PeerState::Closed);
        let parsed = wire::parse_datagram(&responses[0], PEER_IP, LOCAL_IP).expect("parse");
        assert_eq!(parsed.flags, Flags::FIN.union(Flags::ACK));
        // The peer's FIN rides at PEER_ISS+1 (the SYN consumed
        // PEER_ISS; no data was sent).
        assert_eq!(parsed.seq, Value::from_raw(PEER_ISS_RAW + 1));
        assert_eq!(parsed.ack, Value::from_raw(ENGINE_ISS + 501));
    }

    #[test]
    fn bare_ack_needs_no_answer() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        let ack = OutSegment {
            seq: Value::from_raw(ENGINE_ISS + 1),
            ack: Value::from_raw(PEER_ISS_RAW + 1),
            flags: Flags::ACK,
            window: 65_535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        let responses = peer.ingest_wire(&engine_wire(&ack)).expect("ack");
        assert!(responses.is_empty());
        assert!(peer.mismatches.is_empty());
    }

    #[test]
    fn rst_is_recorded() {
        let mut peer = peer();
        let rst = OutSegment {
            seq: Value::from_raw(ENGINE_ISS),
            ack: Value::from_raw(0),
            flags: Flags::RST,
            window: 0,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        peer.ingest_wire(&engine_wire(&rst)).expect("rst");
        assert_eq!(peer.mismatches.len(), 1);
        assert!(peer.mismatches[0].contains("unexpected RST"));
    }

    #[test]
    fn syn_twice_is_recorded() {
        let mut peer = peer();
        peer.ingest_wire(&engine_wire(&engine_syn())).expect("SYN");
        peer.ingest_wire(&engine_wire(&engine_syn()))
            .expect("SYN again");
        assert_eq!(peer.mismatches.len(), 1);
        assert!(peer.mismatches[0].contains("SYN in state"));
    }

    #[test]
    fn workload_pattern_helper_matches_peer_expectations() {
        // The peer and the driver share one pattern source; pin it.
        assert_eq!(workload::pattern_byte(0), 0);
        assert_eq!(workload::pattern_byte(251), 0);
    }
}
