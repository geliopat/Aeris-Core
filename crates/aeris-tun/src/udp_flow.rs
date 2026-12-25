//! C.7c per-flow UDP queues + NIC datagram cap (pure domain).
//!
//! Provenance (clean-room, journal 25.12 facts):
//! - Full-cone binding: the flow key carries the SOURCE addr:port
//!   ONLY — reply packets may go to any destination (the destination
//!   lives in the datagram metadata as per-packet override material,
//!   never in the key).
//! - Per-flow queue capacity 1024 datagrams; overflow drops with a
//!   diagnostic counter (never an error, never a blocking path).
//! - Lazy allocation: a flow materialises with its first datagram
//!   (many idle flows cost nothing until the C.7d idle reclamation).
//! - closeAll discipline: on registry close every flow observes EOF
//!   (the handler side releases outbound); double close is idempotent
//!   (identity-check fact: a new flow may already own the source —
//!   here, flows created after close never do: enqueue refuses).
//! - NIC cap: a global bound on pending datagrams (cheap DoS gate)
//!   ON TOP of the closed fragment semantics (fragment untouched).
//! - Deadline methods are intentionally absent (datagrams — no-op
//!   contract per the journal fact).
//!
//! The handler side (dequeue consumer) lands with C.7d; this module
//! is the queue machinery itself, fully testable without a driver.

use std::collections::{HashMap, VecDeque};

/// Per-flow queue capacity: 1024 datagrams (reference parity — the
/// Xray full-cone handler limit recorded in the journal).
pub const UDP_FLOW_QUEUE_CAPACITY: usize = 1024;
/// NIC pending-datagram cap (cheap DoS gate). The journal fixes the
/// mechanism, not the number; the value mirrors the reference NIC
/// channel size (1024) — documented internal decision.
pub const NIC_DATAGRAM_CAP: usize = 1024;

/// A source/destination address tag (owned bytes; no stack knowledge).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UdpAddr {
    /// IPv4 address.
    V4([u8; 4]),
    /// IPv6 address.
    V6([u8; 16]),
}

/// Full-cone flow key: SOURCE addr:port ONLY (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    /// Source address.
    pub src: UdpAddr,
    /// Source port.
    pub src_port: u16,
}

/// A queued datagram: addressing metadata + owned payload copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Source address (full-cone key component).
    pub src: UdpAddr,
    /// Source port (full-cone key component).
    pub src_port: u16,
    /// Destination address (per-packet override material — never a
    /// key component).
    pub dst: UdpAddr,
    /// Destination port.
    pub dst_port: u16,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// The full-cone flow key of this datagram (source only).
    #[must_use]
    pub fn flow_key(&self) -> UdpFlowKey {
        UdpFlowKey {
            src: self.src,
            src_port: self.src_port,
        }
    }
}

/// Outcome of [`UdpFlowRegistry::enqueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Queued into the flow.
    Queued,
    /// The flow queue hit [`UDP_FLOW_QUEUE_CAPACITY`]: dropped with
    /// the diagnostic counter.
    DroppedFlowFull,
    /// The NIC pending cap hit: dropped with the diagnostic counter.
    DroppedNicCap,
    /// The registry or the target flow is closed: dropped (the
    /// handler side observes EOF via dequeue). The C.7d2 amendment
    /// extended the variant from the registry-level close to the
    /// per-flow close ([`UdpFlowRegistry::close`]) - a late enqueue
    /// into a closed flow refuses here too (documented).
    DroppedFlowClosed,
}

/// Outcome of [`UdpFlowRegistry::dequeue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DequeueOutcome {
    /// One pending datagram (FIFO order).
    Datagram(UdpDatagram),
    /// The flow is closed and drained: EOF — the dispatcher releases
    /// outbound (journal closeAll discipline).
    Eof,
    /// The flow is open with nothing pending right now.
    Empty,
    /// No flow exists for the key.
    UnknownFlow,
}

/// Diagnostic counters of the registry (drop diagnostics per contract).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpFlowStats {
    /// Datagrams successfully queued (cumulative).
    pub enqueued: u64,
    /// Drops: flow queue full.
    pub dropped_flow_full: u64,
    /// Drops: NIC pending cap.
    pub dropped_nic_cap: u64,
    /// Drops: closed registry or closed target flow (the C.7d2
    /// per-flow close shares the counter).
    pub dropped_closed: u64,
}

/// One flow's queue state (private: the registry owns the lifecycle).
#[derive(Debug, Default)]
struct FlowQueue {
    datagrams: VecDeque<UdpDatagram>,
    closed: bool,
}

/// Per-flow UDP queue registry (C.7c contract decisions 7-8).
#[derive(Debug, Default)]
pub struct UdpFlowRegistry {
    flows: HashMap<UdpFlowKey, FlowQueue>,
    pending_total: usize,
    closed: bool,
    stats: UdpFlowStats,
}

impl UdpFlowRegistry {
    /// An empty registry (no flows, open).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue one datagram into its full-cone flow.
    ///
    /// Check order (documented, tested): registry closed → existing
    /// flow overflow (the specific per-flow diagnostic precedes the
    /// global gate and involves no allocation) → NIC pending cap
    /// (checked before lazy allocation so a refused new flow never
    /// materialises) → lazy flow allocation + push. The flow capacity
    /// invariant holds by construction: an existing flow was checked
    /// above; a newly allocated one starts empty. Every non-`Queued`
    /// outcome bumps its diagnostic counter; nothing blocks and no
    /// input content is echoed (D-35).
    pub fn enqueue(&mut self, datagram: UdpDatagram) -> EnqueueOutcome {
        if self.closed {
            self.stats.dropped_closed += 1;
            return EnqueueOutcome::DroppedFlowClosed;
        }
        let key = datagram.flow_key();
        // A closed flow refuses late datagrams (the C.7d2 per-flow
        // close: the variant semantics extended from the registry
        // level; the drain-first discipline stands - pending bytes
        // still dequeue, then EOF).
        if let Some(flow) = self.flows.get(&key)
            && flow.closed
        {
            self.stats.dropped_closed += 1;
            return EnqueueOutcome::DroppedFlowClosed;
        }
        // Existing-flow overflow: per-flow diagnostic first (the two
        // reference limits are equal at 1024 — with the global gate
        // first this outcome would be unreachable, i.e. a dead
        // branch; AGENTS §3).
        if let Some(flow) = self.flows.get(&key)
            && flow.datagrams.len() >= UDP_FLOW_QUEUE_CAPACITY
        {
            self.stats.dropped_flow_full += 1;
            return EnqueueOutcome::DroppedFlowFull;
        }
        // Global NIC pending cap (cheap DoS gate) before allocation.
        if self.pending_total >= NIC_DATAGRAM_CAP {
            self.stats.dropped_nic_cap += 1;
            return EnqueueOutcome::DroppedNicCap;
        }
        // Lazy allocation: the flow materialises with its first
        // datagram (idle flows cost nothing).
        let flow = self.flows.entry(key).or_default();
        flow.datagrams.push_back(datagram);
        self.pending_total += 1;
        self.stats.enqueued += 1;
        EnqueueOutcome::Queued
    }

    /// Dequeue one datagram from the flow (FIFO).
    ///
    /// A closed flow drains first, then reports [`DequeueOutcome::Eof`]
    /// (closeAll discipline: the handler observes EOF only after the
    /// queue empties). An open flow with nothing pending reports
    /// [`DequeueOutcome::Empty`].
    pub fn dequeue(&mut self, key: &UdpFlowKey) -> DequeueOutcome {
        let Some(flow) = self.flows.get_mut(key) else {
            return DequeueOutcome::UnknownFlow;
        };
        if let Some(datagram) = flow.datagrams.pop_front() {
            self.pending_total -= 1;
            return DequeueOutcome::Datagram(datagram);
        }
        if flow.closed {
            DequeueOutcome::Eof
        } else {
            DequeueOutcome::Empty
        }
    }

    /// Close every flow (closeAll discipline): subsequent enqueues
    /// refuse, drains finish into EOF. Idempotent — a double close
    /// stays inert (flows created after a close never exist: the
    /// registry-level refusal precedes allocation).
    pub fn close_all(&mut self) {
        self.closed = true;
        for flow in self.flows.values_mut() {
            flow.closed = true;
        }
    }

    /// Close ONE flow (the C.7d2 consumer surface): the flow drains
    /// its pending datagrams first, then reports EOF (the closeAll
    /// discipline per flow). A late enqueue into the closed flow
    /// refuses with [`EnqueueOutcome::DroppedFlowClosed`] (the variant
    /// semantics extended - documented). Unknown keys are inert (no
    /// allocation on read - the dequeue discipline stands).
    pub fn close(&mut self, key: &UdpFlowKey) {
        if let Some(flow) = self.flows.get_mut(key) {
            flow.closed = true;
        }
    }

    /// Iterate the materialised flow keys (the consumer pipeline's
    /// flow detection - C.7d3). The HashMap order is NOT stable:
    /// tests collect and sort for determinism (D-54).
    pub fn flow_keys(&self) -> impl Iterator<Item = &UdpFlowKey> + '_ {
        self.flows.keys()
    }

    /// Number of materialised flows (diagnostics; idle reclamation
    /// lands with C.7d).
    #[must_use]
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Total pending datagrams across all flows.
    #[must_use]
    pub fn pending_total(&self) -> usize {
        self.pending_total
    }

    /// Diagnostic counters.
    #[must_use]
    pub fn stats(&self) -> &UdpFlowStats {
        &self.stats
    }

    /// Whether [`UdpFlowRegistry::close_all`] ran.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> UdpDatagram {
        UdpDatagram {
            src: UdpAddr::V4([198, 51, 100, 1]),
            src_port,
            dst: UdpAddr::V4([203, 0, 113, 2]),
            dst_port,
            payload: payload.to_vec(),
        }
    }

    fn key(src_port: u16) -> UdpFlowKey {
        UdpFlowKey {
            src: UdpAddr::V4([198, 51, 100, 1]),
            src_port,
        }
    }

    #[test]
    fn enqueue_dequeue_fifo_and_lazy_allocation() {
        let mut registry = UdpFlowRegistry::new();
        // Lazy allocation: no flow exists before the first datagram.
        assert_eq!(registry.flow_count(), 0);
        assert_eq!(registry.pending_total(), 0);

        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"a")),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"b")),
            EnqueueOutcome::Queued
        );
        // Same source flow (full-cone key: src only — the destination
        // never splits flows).
        let mut cross_dst = datagram(1000, 443, b"c");
        cross_dst.dst = UdpAddr::V4([10, 0, 0, 1]);
        assert_eq!(registry.enqueue(cross_dst), EnqueueOutcome::Queued);
        // A different source port is a different flow.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"d")),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.flow_count(), 2);
        assert_eq!(registry.pending_total(), 4);
        assert_eq!(registry.stats().enqueued, 4);

        // FIFO within the flow; the cross-destination datagram stays
        // in the SAME flow (full-cone).
        let first = registry.dequeue(&key(1000));
        assert_eq!(first, DequeueOutcome::Datagram(datagram(1000, 53, b"a")));
        let second = registry.dequeue(&key(1000));
        assert!(matches!(second, DequeueOutcome::Datagram(ref d) if d.payload == b"b"));
        let third = registry.dequeue(&key(1000));
        assert!(
            matches!(third, DequeueOutcome::Datagram(ref d) if d.dst == UdpAddr::V4([10, 0, 0, 1]))
        );
        assert_eq!(registry.pending_total(), 1);

        // Open flow, nothing pending: Empty. Unknown key: UnknownFlow.
        assert_eq!(registry.dequeue(&key(1000)), DequeueOutcome::Empty);
        assert_eq!(registry.dequeue(&key(9999)), DequeueOutcome::UnknownFlow);
    }

    #[test]
    fn flow_capacity_exact_boundary_and_overflow_drop() {
        let mut registry = UdpFlowRegistry::new();
        // Exact capacity: the 1024th datagram queues.
        for index in 0..UDP_FLOW_QUEUE_CAPACITY {
            assert_eq!(
                registry.enqueue(datagram(1000, 53, &[index as u8])),
                EnqueueOutcome::Queued,
                "datagram {index}"
            );
        }
        assert_eq!(registry.pending_total(), UDP_FLOW_QUEUE_CAPACITY);
        // Overflow of the SAME flow: the per-flow diagnostic wins
        // (checked before the global gate — reachable with the equal
        // reference limits).
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"overflow")),
            EnqueueOutcome::DroppedFlowFull
        );
        assert_eq!(registry.stats().dropped_flow_full, 1);
        assert_eq!(registry.pending_total(), UDP_FLOW_QUEUE_CAPACITY);
        // The global NIC cap is exhausted too (the limits are equal):
        // a NEW flow drops at the global gate, without materialising.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"blocked")),
            EnqueueOutcome::DroppedNicCap
        );
        assert_eq!(registry.stats().dropped_nic_cap, 1);
        assert_eq!(registry.flow_count(), 1);
        // Draining one datagram re-opens exactly one global slot.
        assert!(matches!(
            registry.dequeue(&key(1000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"admitted")),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.pending_total(), UDP_FLOW_QUEUE_CAPACITY);
    }

    #[test]
    fn nic_cap_bounds_total_pending_and_drops() {
        let mut registry = UdpFlowRegistry::new();
        // NIC cap == flow capacity in the reference parity values: one
        // saturated flow reaches the global cap.
        for index in 0..NIC_DATAGRAM_CAP {
            assert_eq!(
                registry.enqueue(datagram(1000, 53, &[index as u8])),
                EnqueueOutcome::Queued,
                "datagram {index}"
            );
        }
        // Global cap reached: a DIFFERENT flow also drops (the DoS
        // gate bounds the total pending, not just one flow).
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"blocked")),
            EnqueueOutcome::DroppedNicCap
        );
        assert_eq!(registry.stats().dropped_nic_cap, 1);
        // Draining one datagram re-opens exactly one slot.
        assert!(matches!(
            registry.dequeue(&key(1000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"admitted")),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.pending_total(), NIC_DATAGRAM_CAP);
    }

    #[test]
    fn close_all_discipline_and_idempotence() {
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"pending"));
        registry.enqueue(datagram(2000, 53, b"also"));

        // Double close stays inert.
        registry.close_all();
        registry.close_all();
        assert!(registry.is_closed());

        // Enqueue after close refuses with the closed counter.
        assert_eq!(
            registry.enqueue(datagram(3000, 53, b"late")),
            EnqueueOutcome::DroppedFlowClosed
        );
        assert_eq!(registry.stats().dropped_closed, 1);
        // No new flow materialises after close (identity-check fact).
        assert_eq!(registry.flow_count(), 2);

        // Existing flows drain first, THEN report EOF (closeAll).
        assert!(matches!(
            registry.dequeue(&key(1000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(1000)), DequeueOutcome::Eof);
        assert!(matches!(
            registry.dequeue(&key(2000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(2000)), DequeueOutcome::Eof);
        // Unknown flow after close: UnknownFlow (no allocation on read).
        assert_eq!(registry.dequeue(&key(9999)), DequeueOutcome::UnknownFlow);
        assert_eq!(registry.pending_total(), 0);
    }

    #[test]
    fn per_flow_close_drains_then_eof_and_refuses_late() {
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"pending"));
        registry.enqueue(datagram(2000, 53, b"other"));

        // Close ONE flow: the other stays open.
        registry.close(&key(1000));
        // The closed flow drains its pending datagram first, THEN EOF
        // (the closeAll discipline per flow).
        assert!(matches!(
            registry.dequeue(&key(1000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(1000)), DequeueOutcome::Eof);
        // A late enqueue into the closed flow refuses (the extended
        // variant semantics - the shared dropped_closed counter).
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"late")),
            EnqueueOutcome::DroppedFlowClosed
        );
        assert_eq!(registry.stats().dropped_closed, 1);
        // The open flow still enqueues and dequeues.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"fresh")),
            EnqueueOutcome::Queued
        );
        assert!(matches!(
            registry.dequeue(&key(2000)),
            DequeueOutcome::Datagram(_)
        ));
        // Unknown key: inert (no allocation on read).
        registry.close(&key(9999));
        assert_eq!(registry.flow_count(), 2);
        // The registry-level close still covers everything: the open
        // flow drains its remaining datagram first, then EOF.
        registry.close_all();
        assert!(registry.is_closed());
        assert!(matches!(
            registry.dequeue(&key(2000)),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(2000)), DequeueOutcome::Eof);
    }

    #[test]
    fn flow_keys_lists_materialised_flows() {
        let mut registry = UdpFlowRegistry::new();
        assert_eq!(registry.flow_keys().count(), 0);
        registry.enqueue(datagram(1000, 53, b"a"));
        registry.enqueue(datagram(2000, 53, b"b"));
        registry.enqueue(datagram(1000, 443, b"c"));
        // The full-cone key merges the destinations: two materialised
        // flows (the HashMap order is unstable - sort for the
        // determinism check, D-54).
        let mut keys: Vec<u16> = registry.flow_keys().map(|k| k.src_port).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec![1000, 2000]);
    }

    #[test]
    fn stats_and_capacity_constants_are_pinned() {
        // Reference parity values (journal facts).
        assert_eq!(UDP_FLOW_QUEUE_CAPACITY, 1024);
        assert_eq!(NIC_DATAGRAM_CAP, 1024);
        let registry = UdpFlowRegistry::new();
        let stats = registry.stats();
        assert_eq!(
            *stats,
            UdpFlowStats {
                enqueued: 0,
                dropped_flow_full: 0,
                dropped_nic_cap: 0,
                dropped_closed: 0,
            }
        );
    }

    #[test]
    fn full_cone_key_ignores_destination() {
        // Two datagrams with different destinations but the same
        // source share one flow key.
        let a = datagram(5353, 80, b"a");
        let mut b = datagram(5353, 443, b"b");
        b.dst = UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        b.src = UdpAddr::V4([198, 51, 100, 1]);
        assert_eq!(a.flow_key(), b.flow_key());
        // A different source address splits flows even at equal port.
        let mut c = datagram(5353, 80, b"c");
        c.src = UdpAddr::V4([198, 51, 100, 2]);
        assert_ne!(a.flow_key(), c.flow_key());
        // Families never collide (distinct enum variants).
        let mut d = datagram(5353, 80, b"d");
        d.src = UdpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_ne!(a.flow_key(), d.flow_key());
    }
}
