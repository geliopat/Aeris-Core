//! Raw packet queue — parity `packet_queue.c` / `packet_queue.h`
//! (zapret2 @ `b2be05b5b98`) and the `rawsend` family
//! (darkmagic.c:2066-2085).
//!
//! Clean room (D-26/D-40): an independent transcription. The queue is
//! the delayed-packet store of a conntrack entry (`ctrack->delayed`,
//! max 64 — conntrack.h:32) and the replay buffer of the reasm
//! orchestration; the INJECTION itself (raw sockets on Linux,
//! WinDivert on Windows) is the runtime unit's concern (10e-единца 6)
//! — 4c models the control flow against an injectable [`RawSink`].
//!
//! Divergences (structural, D-36):
//!
//! 1. `struct sockaddr_storage dst` → [`IpAddrView`] (family +
//!    address; the ports live inside the packet bytes — the reference
//!    never reads them from the sockaddr).
//! 2. `char ifin[IFNAMSIZ]`/`ifout` truncation → owned
//!    `Option<String>` (Windows interface names «IfIdx.SubIfIdx» are
//!    short; no truncation surface).
//! 3. `tpos` + `tpos_present` → `Option<Positions>`.
//! 4. malloc/OOM paths are absent (Rust allocation cannot fail here —
//!    parity `reasm.rs` divergence discipline).
//! 5. `rawpacket_free` is implicit (`Vec`/`VecDeque` ownership).

use std::collections::VecDeque;

use crate::conntrack::Positions;
use crate::dissect::IpAddrView;

/// A queued raw packet — parity `struct rawpacket`.
#[derive(Clone, Debug)]
pub struct RawPacket {
    /// Injection destination (parity `dst`; family + address).
    pub dst: IpAddrView,
    /// Input interface name (parity `ifin`; NULL = none).
    pub ifin: Option<String>,
    /// Output interface name (parity `ifout`; NULL = none).
    pub ifout: Option<String>,
    /// Original firewall mark (parity `fwmark_orig`; replay passes it
    /// to the pipeline — desync.c:2355).
    pub fwmark_orig: u32,
    /// Firewall mark for injection (parity `fwmark`).
    pub fwmark: u32,
    /// Full packet length (parity `len`).
    pub len: usize,
    /// Transport payload length (parity `len_payload`; the replay
    /// offset accounting uses it — desync.c:2372).
    pub len_payload: usize,
    /// Packet bytes (parity `packet`).
    pub packet: Vec<u8>,
    /// Position snapshot for replay (parity `tpos` + `tpos_present`).
    pub tpos: Option<Positions>,
    /// True = reasm of packets from the server side (parity
    /// `server_side` — selects the replay position lane).
    pub server_side: bool,
}

impl RawPacket {
    /// Parity `rawpacket_queue` field assembly: `len` = the data
    /// length; the interface names are stored as-is (divergence 2).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dst: IpAddrView,
        fwmark_orig: u32,
        fwmark: u32,
        ifin: Option<&str>,
        ifout: Option<&str>,
        data: &[u8],
        len_payload: usize,
        tpos: Option<Positions>,
        server_side: bool,
    ) -> Self {
        Self {
            dst,
            ifin: ifin.map(str::to_owned),
            ifout: ifout.map(str::to_owned),
            fwmark_orig,
            fwmark,
            len: data.len(),
            len_payload,
            packet: data.to_vec(),
            tpos,
            server_side,
        }
    }
}

/// A bounded FIFO of raw packets — parity `struct rawpacket_queue`.
#[derive(Clone, Debug, Default)]
pub struct RawPacketQueue {
    q: VecDeque<RawPacket>,
    /// Parity `max_packets`; 0 = unbounded (parity: the limit check is
    /// gated on `q->max_packets` being non-zero — packet_queue.c:39).
    max_packets: usize,
}

impl RawPacketQueue {
    /// Parity `rawpacket_queue_init`.
    pub fn new(max_packets: usize) -> Self {
        Self {
            q: VecDeque::new(),
            max_packets,
        }
    }

    /// Configured limit (diagnostics).
    pub fn max_packets(&self) -> usize {
        self.max_packets
    }

    /// Parity `rawpacket_queue_count`.
    pub fn count(&self) -> usize {
        self.q.len()
    }

    /// Parity `rawpacket_queue_empty`.
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// Parity `rawpacket_queue` push: `false` when the queue is full
    /// (parity: returns NULL — the caller drops the packet).
    pub fn push(&mut self, rp: RawPacket) -> bool {
        if self.max_packets != 0 && self.q.len() >= self.max_packets {
            return false;
        }
        self.q.push_back(rp);
        true
    }

    /// Parity `rawpacket_dequeue` (FIFO head).
    pub fn dequeue(&mut self) -> Option<RawPacket> {
        self.q.pop_front()
    }
}

/// Runtime injection surface — parity the `rawsend` family
/// (darkmagic.c:2066-2085). Wired in 10e-единца 6 (WinDivert send);
/// the queue/verdict/offset control flow is parity-complete without
/// it (4c models against a mock sink in tests).
pub trait RawSink {
    /// Parity `rawsend(dst, fwmark, ifout, data, len)`: deliver one
    /// raw packet. `true` = delivered (parity return value; the
    /// callers aggregate with `&=` exactly where the reference does —
    /// and IGNORE the result where it does not, e.g. the RST
    /// injection desync.c:483).
    fn rawsend(&mut self, dst: IpAddrView, fwmark: u32, ifout: Option<&str>, data: &[u8]) -> bool;
}

/// Parity `rawsend_rp` (darkmagic.c:2074-2077): replay one queued
/// packet through the sink.
pub fn rawsend_rp<S: RawSink + ?Sized>(sink: &mut S, rp: &RawPacket) -> bool {
    sink.rawsend(rp.dst, rp.fwmark, rp.ifout.as_deref(), &rp.packet)
}

/// Parity `rawsend_rep` (darkmagic.c:2066-2072): send `repeats`
/// copies, SHORT-CIRCUIT on the first failure (NOT the `&=`
/// aggregation of [`rawsend_queue`] — the reference loop returns
/// false immediately). `repeats == 0` sends nothing → true (parity:
/// the loop body never runs); the rawsend host functions normalise
/// 0→1 before calling (lua.c:2985).
pub fn rawsend_rep<S: RawSink + ?Sized>(
    sink: &mut S,
    dst: IpAddrView,
    fwmark: u32,
    ifout: Option<&str>,
    data: &[u8],
    repeats: i32,
) -> bool {
    for _ in 0..repeats {
        if !sink.rawsend(dst, fwmark, ifout, data) {
            return false;
        }
    }
    true
}

/// Parity `rawsend_queue` (darkmagic.c:2078-2085): drain the queue,
/// send every packet, aggregate the results with `&=` (NO
/// short-circuit — parity `b &= rawsend_rp(rp)` evaluates every
/// send).
pub fn rawsend_queue<S: RawSink + ?Sized>(sink: &mut S, q: &mut RawPacketQueue) -> bool {
    let mut b = true;
    while let Some(rp) = q.dequeue() {
        let ok = rawsend_rp(sink, &rp);
        b = b && ok;
    }
    b
}

/// Parity `send_delayed` (desync.c:591-599): flush the track's
/// delayed queue through the sink; an empty queue is a no-op `true`.
pub fn send_delayed<S: RawSink + ?Sized>(sink: &mut S, delayed: &mut RawPacketQueue) -> bool {
    if !delayed.is_empty() {
        rawsend_queue(sink, delayed)
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock sink: records every injection; optionally fails.
    #[derive(Default)]
    struct MockSink {
        sent: Vec<(IpAddrView, u32, Option<String>, Vec<u8>)>,
        fail: bool,
        /// 6г(ii-a): fail on the N-th (1-based) call only — the
        /// short-circuit parity of `rawsend_rep` needs a partial
        /// failure.
        fail_at_nth: Option<usize>,
    }

    impl RawSink for MockSink {
        fn rawsend(
            &mut self,
            dst: IpAddrView,
            fwmark: u32,
            ifout: Option<&str>,
            data: &[u8],
        ) -> bool {
            self.sent
                .push((dst, fwmark, ifout.map(str::to_owned), data.to_vec()));
            if self.fail {
                return false;
            }
            !matches!(self.fail_at_nth, Some(n) if self.sent.len() == n)
        }
    }

    fn rp(tag: u8) -> RawPacket {
        RawPacket::new(
            IpAddrView::V4([10, 0, 0, 1]),
            0xAA,
            0xBB,
            Some("eth0"),
            Some("eth1"),
            &[tag; 8],
            4,
            None,
            false,
        )
    }

    #[test]
    fn queue_fifo_order_and_count() {
        let mut q = RawPacketQueue::new(4);
        assert!(q.is_empty());
        assert!(q.push(rp(1)));
        assert!(q.push(rp(2)));
        assert_eq!(q.count(), 2);
        assert_eq!(q.dequeue().unwrap().packet[0], 1);
        assert_eq!(q.dequeue().unwrap().packet[0], 2);
        assert!(q.is_empty());
        assert!(q.dequeue().is_none());
    }

    #[test]
    fn queue_max_packets_rejects_overflow() {
        let mut q = RawPacketQueue::new(2);
        assert!(q.push(rp(1)));
        assert!(q.push(rp(2)));
        // parity packet_queue.c:39 — full queue rejects the push
        assert!(!q.push(rp(3)));
        assert_eq!(q.count(), 2);
        // unbounded: max_packets == 0 never rejects
        let mut q0 = RawPacketQueue::new(0);
        for i in 0..100u8 {
            assert!(q0.push(rp(i)));
        }
        assert_eq!(q0.count(), 100);
    }

    #[test]
    fn rawpacket_fields_parity() {
        let r = rp(7);
        assert_eq!(r.len, 8);
        assert_eq!(r.len_payload, 4);
        assert_eq!(r.fwmark_orig, 0xAA);
        assert_eq!(r.fwmark, 0xBB);
        assert_eq!(r.ifin.as_deref(), Some("eth0"));
        assert_eq!(r.ifout.as_deref(), Some("eth1"));
        assert!(r.tpos.is_none());
        assert!(!r.server_side);
    }

    #[test]
    fn send_delayed_empty_is_true() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        assert!(send_delayed(&mut sink, &mut q));
        assert!(sink.sent.is_empty());
    }

    #[test]
    fn rawsend_queue_drains_and_aggregates() {
        let mut sink = MockSink::default();
        let mut q = RawPacketQueue::new(64);
        q.push(rp(1));
        q.push(rp(2));
        q.push(rp(3));
        assert!(rawsend_queue(&mut sink, &mut q));
        assert_eq!(sink.sent.len(), 3);
        // parity: fwmark (not fwmark_orig) + ifout + full packet
        assert_eq!(sink.sent[0].1, 0xBB);
        assert_eq!(sink.sent[0].2.as_deref(), Some("eth1"));
        assert_eq!(sink.sent[0].3.len(), 8);
        // queue fully drained
        assert!(q.is_empty());
    }

    #[test]
    fn rawsend_queue_no_short_circuit() {
        // parity `b &= rawsend_rp(rp)` — every packet is attempted
        // even after a failure; the aggregate reflects it
        let mut sink = MockSink {
            fail: true,
            ..Default::default()
        };
        let mut q = RawPacketQueue::new(64);
        q.push(rp(1));
        q.push(rp(2));
        assert!(!rawsend_queue(&mut sink, &mut q));
        assert_eq!(sink.sent.len(), 2);
        assert!(q.is_empty());
    }

    #[test]
    fn send_delayed_flushes_track_queue() {
        let mut sink = MockSink::default();
        let mut track_q = RawPacketQueue::new(64);
        track_q.push(rp(9));
        assert!(send_delayed(&mut sink, &mut track_q));
        assert_eq!(sink.sent.len(), 1);
        assert_eq!(sink.sent[0].3[0], 9);
        assert!(track_q.is_empty());
    }

    #[test]
    fn rawsend_rep_repeats_and_short_circuits() {
        // parity darkmagic.c:2066-2072: every copy goes through with
        // the same dst/fwmark/ifout/data
        let mut sink = MockSink::default();
        assert!(rawsend_rep(
            &mut sink,
            IpAddrView::V4([9, 9, 9, 9]),
            0x11,
            Some("eth0"),
            &[1u8, 2, 3],
            3
        ));
        assert_eq!(sink.sent.len(), 3);
        assert_eq!(sink.sent[0].0, IpAddrView::V4([9, 9, 9, 9]));
        assert_eq!(sink.sent[0].1, 0x11);
        assert_eq!(sink.sent[0].2.as_deref(), Some("eth0"));
        assert_eq!(sink.sent[2].3, vec![1u8, 2, 3]);

        // parity: repeats == 0 — the loop body never runs → true
        let mut sink0 = MockSink::default();
        assert!(rawsend_rep(
            &mut sink0,
            IpAddrView::V4([1, 1, 1, 1]),
            0,
            None,
            &[7],
            0
        ));
        assert!(sink0.sent.is_empty());

        // parity: SHORT-CIRCUIT on the first failure (NOT the `&=`
        // aggregation of rawsend_queue) — copies 3-4 of a 4-repeat
        // burst are NOT sent after the 2nd fails
        let mut sinkf = MockSink {
            fail_at_nth: Some(2),
            ..Default::default()
        };
        assert!(!rawsend_rep(
            &mut sinkf,
            IpAddrView::V4([2, 2, 2, 2]),
            0,
            None,
            &[7],
            4
        ));
        assert_eq!(sinkf.sent.len(), 2);
    }
}
