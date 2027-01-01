//! RIPS UDP transport: the per-flow datagram machine (D-71, п.1(б)
//! срез 1, TUN-01).
//!
//! Provenance (D-71 срез 1, 01.01.2027): the domain machinery MIGRATED
//! here from `aeris_tun::udp_flow` (C.7c) WITHOUT semantic change —
//! the reference-parity values and disciplines are preserved verbatim
//! (journal facts 25.12):
//! - Full-cone binding: the flow key carries the SOURCE addr:port
//!   ONLY — reply packets may go to any destination (the destination
//!   lives in the datagram metadata as per-packet override material,
//!   never in the key).
//! - Per-flow queue capacity 1024 datagrams; overflow drops with a
//!   diagnostic counter (never an error, never a blocking path).
//! - Lazy allocation: a flow materialises with its first datagram
//!   (many idle flows cost nothing; the idle reclamation closes and
//!   removes the stale ones — [`UdpFlowRegistry::sweep_idle`]).
//! - closeAll discipline: on registry close every flow observes EOF
//!   (the handler side releases outbound); double close is idempotent
//!   (identity-check fact: a new flow may already own the source —
//!   here, flows created after close never do: enqueue refuses).
//! - NIC cap: a global bound on pending datagrams (cheap DoS gate)
//!   ON TOP of the closed fragment semantics (fragment untouched).
//! - Deadline methods are intentionally absent (datagrams — no-op
//!   contract per the journal fact).
//!
//! Crate discipline (D-71 п.1, по образцу [`crate::engine`]): the
//! module exchanges STRUCTURED datagrams — not IP frames: frame
//! parsing (the [`crate::udp`] grammar), checksums over wire bytes and
//! the IP envelope stay the CALLER's job (the `aeris-tun` terminator,
//! срез 2). The caller injects monotonic nanoseconds into every
//! timestamped entry point (D-54 determinism — the transport never
//! reads a clock); no logging; `forbid(unsafe_code)` (lib posture).
//!
//! The module knows NOTHING about devices, planes or the routing
//! pipeline (D-71 п.5): it owns queues and lifecycle; the pipeline
//! routes whatever dequeues. The consumer side (the payload pipeline
//! drain) landed with C.7d3 in the caller crates.

use std::collections::{HashMap, VecDeque};

/// Per-flow queue capacity: 1024 datagrams (reference parity — the
/// Xray full-cone handler limit recorded in the journal).
pub const UDP_FLOW_QUEUE_CAPACITY: usize = 1024;
/// NIC pending-datagram cap (cheap DoS gate). The journal fixes the
/// mechanism, not the number; the value mirrors the reference NIC
/// channel size (1024) — documented internal decision.
pub const NIC_DATAGRAM_CAP: usize = 1024;

/// The default idle-reclamation horizon (C.7d4): five minutes, the
/// reference default (mihomo `UDPTimeout` — journal FACT D4-5).
pub const UDP_FLOW_IDLE_HORIZON_NS: u64 = 5 * 60 * 1_000_000_000;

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
    /// Flows closed by [`UdpFlowRegistry::sweep_idle`] as idle (the
    /// drain-first discipline stands: pending bytes still dequeue,
    /// then EOF).
    pub idle_closed: u64,
    /// Flows removed by [`UdpFlowRegistry::sweep_idle`] as closed and
    /// drained (the C.7d4 leak fix: the registry map no longer grows
    /// forever on abandoned flows).
    pub idle_removed: u64,
}

/// One flow's queue state (private: the registry owns the lifecycle).
#[derive(Debug, Default)]
struct FlowQueue {
    datagrams: VecDeque<UdpDatagram>,
    closed: bool,
    /// Last activity timestamp (ns): refreshed on enqueue (a datagram
    /// arrives) and on dequeue (the consumer takes a datagram — the
    /// reference `WithUpdateAgeOnGet` pattern). Idle sweeps compare
    /// against it.
    last_activity_ns: u64,
}

/// Per-flow UDP queue registry (C.7c contract decisions 7-8; D-71
/// срез 1: canonical home inside the RIPS crate — the Mixed plane's
/// UDP side and the System path share THIS machine (единый путь,
/// решение владельца 01.01)).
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
    /// input content is echoed (D-35). The caller injects `now_ns`
    /// (D-54 determinism) — the flow activity timestamp for the idle
    /// sweep; refused datagrams do NOT refresh activity: a refused
    /// input is not consumed work.
    pub fn enqueue(&mut self, datagram: UdpDatagram, now_ns: u64) -> EnqueueOutcome {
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
        flow.last_activity_ns = now_ns;
        self.pending_total += 1;
        self.stats.enqueued += 1;
        EnqueueOutcome::Queued
    }

    /// Dequeue one datagram from the flow (FIFO).
    ///
    /// A closed flow drains first, then reports [`DequeueOutcome::Eof`]
    /// (closeAll discipline: the handler observes EOF only after the
    /// queue empties). An open flow with nothing pending reports
    /// [`DequeueOutcome::Empty`]. A popped datagram refreshes the flow
    /// activity ([`DequeueOutcome::Empty`]/[`DequeueOutcome::Eof`] do
    /// not: an empty observation is silence, not consumption — the
    /// reference `WithUpdateAgeOnGet` pattern).
    pub fn dequeue(&mut self, key: &UdpFlowKey, now_ns: u64) -> DequeueOutcome {
        let Some(flow) = self.flows.get_mut(key) else {
            return DequeueOutcome::UnknownFlow;
        };
        if let Some(datagram) = flow.datagrams.pop_front() {
            self.pending_total -= 1;
            flow.last_activity_ns = now_ns;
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

    /// The C.7d4 idle reclamation sweep:
    ///
    /// - **Closed and drained flows are REMOVED** from the registry
    ///   (the leak fix: the map no longer grows forever on abandoned
    ///   flows; counter `idle_removed`). The drain-first discipline
    ///   stands: a closed flow WITH pending datagrams stays until the
    ///   consumer drains it (EOF observed), then a later sweep removes
    ///   it.
    /// - **Open flows silent past `horizon_ns` are closed** (counter
    ///   `idle_closed`; drain-first: their pending datagrams still
    ///   dequeue, then EOF). The reference default horizon is five
    ///   minutes (mihomo `UDPTimeout` — [`UDP_FLOW_IDLE_HORIZON_NS`]).
    ///
    /// ORDERING INVARIANT (the runtime loop guarantees it): the
    /// consumer's drain phase runs BEFORE this sweep within one
    /// iteration — a flow removed here was already observed as EOF by
    /// the consumer in an earlier phase (the consumer cache eviction
    /// rides that EOF; a deletion before the observation would leak
    /// the cache entry).
    pub fn sweep_idle(&mut self, now_ns: u64, horizon_ns: u64) {
        let mut idle: Vec<UdpFlowKey> = Vec::new();
        let mut removed: Vec<UdpFlowKey> = Vec::new();
        for (key, flow) in &self.flows {
            if flow.closed && flow.datagrams.is_empty() {
                removed.push(key.clone());
            } else if !flow.closed && now_ns.saturating_sub(flow.last_activity_ns) > horizon_ns {
                idle.push(key.clone());
            }
        }
        for key in &idle {
            if let Some(flow) = self.flows.get_mut(key) {
                flow.closed = true;
            }
            self.stats.idle_closed += 1;
        }
        for key in &removed {
            // Pending is empty by construction (the removal arm
            // checked it); the subtraction keeps the accounting honest.
            if let Some(flow) = self.flows.remove(key) {
                self.pending_total -= flow.datagrams.len();
            }
            self.stats.idle_removed += 1;
        }
    }

    /// Number of materialised flows (diagnostics).
    #[must_use]
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// The last activity timestamp of one flow (diagnostics: the idle
    /// sweep comparisons are observable without reaching into the
    /// queue internals). `None` = no such flow.
    #[must_use]
    pub fn last_activity(&self, key: &UdpFlowKey) -> Option<u64> {
        self.flows.get(key).map(|flow| flow.last_activity_ns)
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

    /// Fixed clock for the mechanical call sites (activity tests use explicit values).
    const NOW: u64 = 0;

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
            registry.enqueue(datagram(1000, 53, b"a"), NOW),
            EnqueueOutcome::Queued
        );
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"b"), NOW),
            EnqueueOutcome::Queued
        );
        // Same source flow (full-cone key: src only — the destination
        // never splits flows).
        let mut cross_dst = datagram(1000, 443, b"c");
        cross_dst.dst = UdpAddr::V4([10, 0, 0, 1]);
        assert_eq!(registry.enqueue(cross_dst, NOW), EnqueueOutcome::Queued);
        // A different source port is a different flow.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"d"), NOW),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.flow_count(), 2);
        assert_eq!(registry.pending_total(), 4);
        assert_eq!(registry.stats().enqueued, 4);

        // FIFO within the flow; the cross-destination datagram stays
        // in the SAME flow (full-cone).
        let first = registry.dequeue(&key(1000), NOW);
        assert_eq!(first, DequeueOutcome::Datagram(datagram(1000, 53, b"a")));
        let second = registry.dequeue(&key(1000), NOW);
        assert!(matches!(second, DequeueOutcome::Datagram(ref d) if d.payload == b"b"));
        let third = registry.dequeue(&key(1000), NOW);
        assert!(
            matches!(third, DequeueOutcome::Datagram(ref d) if d.dst == UdpAddr::V4([10, 0, 0, 1]))
        );
        assert_eq!(registry.pending_total(), 1);

        // Open flow, nothing pending: Empty. Unknown key: UnknownFlow.
        assert_eq!(registry.dequeue(&key(1000), NOW), DequeueOutcome::Empty);
        assert_eq!(
            registry.dequeue(&key(9999), NOW),
            DequeueOutcome::UnknownFlow
        );
    }

    #[test]
    fn flow_capacity_exact_boundary_and_overflow_drop() {
        let mut registry = UdpFlowRegistry::new();
        // Exact capacity: the 1024th datagram queues.
        for index in 0..UDP_FLOW_QUEUE_CAPACITY {
            assert_eq!(
                registry.enqueue(datagram(1000, 53, &[index as u8]), NOW),
                EnqueueOutcome::Queued,
                "datagram {index}"
            );
        }
        assert_eq!(registry.pending_total(), UDP_FLOW_QUEUE_CAPACITY);
        // Overflow of the SAME flow: the per-flow diagnostic wins
        // (checked before the global gate — reachable with the equal
        // reference limits).
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"overflow"), NOW),
            EnqueueOutcome::DroppedFlowFull
        );
        assert_eq!(registry.stats().dropped_flow_full, 1);
        assert_eq!(registry.pending_total(), UDP_FLOW_QUEUE_CAPACITY);
        // The global NIC cap is exhausted too (the limits are equal):
        // a NEW flow drops at the global gate, without materialising.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"blocked"), NOW),
            EnqueueOutcome::DroppedNicCap
        );
        assert_eq!(registry.stats().dropped_nic_cap, 1);
        assert_eq!(registry.flow_count(), 1);
        // Draining one datagram re-opens exactly one global slot.
        assert!(matches!(
            registry.dequeue(&key(1000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"admitted"), NOW),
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
                registry.enqueue(datagram(1000, 53, &[index as u8]), NOW),
                EnqueueOutcome::Queued,
                "datagram {index}"
            );
        }
        // Global cap reached: a DIFFERENT flow also drops (the DoS
        // gate bounds the total pending, not just one flow).
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"blocked"), NOW),
            EnqueueOutcome::DroppedNicCap
        );
        assert_eq!(registry.stats().dropped_nic_cap, 1);
        // Draining one datagram re-opens exactly one slot.
        assert!(matches!(
            registry.dequeue(&key(1000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"admitted"), NOW),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.pending_total(), NIC_DATAGRAM_CAP);
    }

    #[test]
    fn close_all_discipline_and_idempotence() {
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"pending"), NOW);
        registry.enqueue(datagram(2000, 53, b"also"), NOW);
        // Double close stays inert.
        registry.close_all();
        registry.close_all();
        assert!(registry.is_closed());

        // Enqueue after close refuses with the closed counter.
        assert_eq!(
            registry.enqueue(datagram(3000, 53, b"late"), NOW),
            EnqueueOutcome::DroppedFlowClosed
        );
        assert_eq!(registry.stats().dropped_closed, 1);
        // No new flow materialises after close (identity-check fact).
        assert_eq!(registry.flow_count(), 2);

        // Existing flows drain first, THEN report EOF (closeAll).
        assert!(matches!(
            registry.dequeue(&key(1000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(1000), NOW), DequeueOutcome::Eof);
        assert!(matches!(
            registry.dequeue(&key(2000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(2000), NOW), DequeueOutcome::Eof);
        // Unknown flow after close: UnknownFlow (no allocation on read).
        assert_eq!(
            registry.dequeue(&key(9999), NOW),
            DequeueOutcome::UnknownFlow
        );
        assert_eq!(registry.pending_total(), 0);
    }

    #[test]
    fn per_flow_close_drains_then_eof_and_refuses_late() {
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"pending"), NOW);
        registry.enqueue(datagram(2000, 53, b"other"), NOW);
        // Close ONE flow: the other stays open.
        registry.close(&key(1000));
        // The closed flow drains its pending datagram first, THEN EOF
        // (the closeAll discipline per flow).
        assert!(matches!(
            registry.dequeue(&key(1000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(1000), NOW), DequeueOutcome::Eof);
        // A late enqueue into the closed flow refuses (the extended
        // variant semantics - the shared dropped_closed counter).
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"late"), NOW),
            EnqueueOutcome::DroppedFlowClosed
        );
        assert_eq!(registry.stats().dropped_closed, 1);
        // The open flow still enqueues and dequeues.
        assert_eq!(
            registry.enqueue(datagram(2000, 53, b"fresh"), NOW),
            EnqueueOutcome::Queued
        );
        assert!(matches!(
            registry.dequeue(&key(2000), NOW),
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
            registry.dequeue(&key(2000), NOW),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(2000), NOW), DequeueOutcome::Eof);
    }

    #[test]
    fn flow_keys_lists_materialised_flows() {
        let mut registry = UdpFlowRegistry::new();
        assert_eq!(registry.flow_keys().count(), 0);
        registry.enqueue(datagram(1000, 53, b"a"), NOW);
        registry.enqueue(datagram(2000, 53, b"b"), NOW);
        registry.enqueue(datagram(1000, 443, b"c"), NOW);
        // The full-cone key merges the destinations: two materialised
        // flows (the HashMap order is unstable - sort for the
        // determinism check, D-54).
        let mut keys: Vec<u16> = registry.flow_keys().map(|k| k.src_port).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec![1000, 2000]);
    }

    #[test]
    fn activity_refreshes_on_enqueue_and_dequeue_only() {
        // Enqueue refreshes activity; a REFUSED input does not (a
        // refused datagram is not consumed work).
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"a"), 100);
        assert_eq!(registry.last_activity(&key(1000)), Some(100));
        // Fill the flow to the capacity: the overflow refusal keeps
        // the activity at the last ACCEPTED datagram.
        for index in 1..UDP_FLOW_QUEUE_CAPACITY {
            registry.enqueue(datagram(1000, 53, &[index as u8]), 200 + index as u64);
        }
        registry.enqueue(datagram(1000, 53, b"overflow"), 9999);
        assert_eq!(
            registry.last_activity(&key(1000)),
            Some(200 + (UDP_FLOW_QUEUE_CAPACITY as u64 - 1)),
            "the refused datagram must not refresh activity"
        );
        // Dequeue refreshes activity; an Empty observation does NOT
        // (silence is not consumption — the WithUpdateAgeOnGet
        // pattern).
        assert!(matches!(
            registry.dequeue(&key(1000), 5000),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.last_activity(&key(1000)), Some(5000));
        // Drain the rest at a fixed time, then observe Empty twice:
        // activity stays at the last POP.
        while matches!(
            registry.dequeue(&key(1000), 6000),
            DequeueOutcome::Datagram(_)
        ) {}
        assert_eq!(registry.last_activity(&key(1000)), Some(6000));
        assert_eq!(registry.dequeue(&key(1000), 7000), DequeueOutcome::Empty);
        assert_eq!(
            registry.last_activity(&key(1000)),
            Some(6000),
            "Empty must not refresh activity"
        );
        // Unknown flow: inert.
        assert_eq!(registry.last_activity(&key(9999)), None);
    }

    #[test]
    fn sweep_idle_closes_silent_flows_past_the_horizon() {
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"a"), 100);
        // Within the horizon (difference == horizon, NOT past it): the
        // flow stays open — the comparison is strict.
        registry.sweep_idle(100 + UDP_FLOW_IDLE_HORIZON_NS, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.flow_count(), 1);
        assert_eq!(registry.stats().idle_closed, 0);
        // Past the horizon: closed (drain-first: pending still
        // dequeues, then EOF).
        registry.sweep_idle(100 + UDP_FLOW_IDLE_HORIZON_NS + 1, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_closed, 1);
        assert_eq!(registry.flow_count(), 1, "closing keeps the flow");
        // The pending datagram still drains (drain-first discipline).
        assert!(matches!(
            registry.dequeue(&key(1000), 0),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.dequeue(&key(1000), 0), DequeueOutcome::Eof);
        // A late enqueue into the idle-closed flow refuses.
        assert_eq!(
            registry.enqueue(datagram(1000, 53, b"late"), 0),
            EnqueueOutcome::DroppedFlowClosed
        );
        // The sweep is idempotent on the closed flow (no double
        // counting; removal waits for the drained state below).
        registry.sweep_idle(0, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_closed, 1);
        assert_eq!(registry.stats().idle_removed, 1, "closed+drained removed");
        assert_eq!(registry.flow_count(), 0);
    }

    #[test]
    fn sweep_idle_keeps_pending_flows_and_recent_ones() {
        let mut registry = UdpFlowRegistry::new();
        // Flow 1000: datagrams enqueued long ago and never consumed —
        // the flow IS idle; the drain-first discipline closes it and
        // the pending bytes still dequeue.
        registry.enqueue(datagram(1000, 53, b"old1"), 100);
        registry.enqueue(datagram(1000, 53, b"old2"), 100);
        // Flow 2000: active one tick before the sweep — survives.
        let now = 10_000 + UDP_FLOW_IDLE_HORIZON_NS + 1;
        registry.enqueue(datagram(2000, 53, b"fresh"), now - 1);

        registry.sweep_idle(now, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_closed, 1);
        // The idle flow closed with pending: the datagrams still
        // dequeue (drain-first), then EOF; the flow is NOT removed
        // while pending remains.
        assert_eq!(registry.flow_count(), 2);
        assert!(matches!(
            registry.dequeue(&key(1000), now),
            DequeueOutcome::Datagram(_)
        ));
        assert_eq!(registry.stats().idle_removed, 0);
        // The second pending datagram drains too (drain-first keeps
        // going until the queue empties).
        assert!(matches!(
            registry.dequeue(&key(1000), now),
            DequeueOutcome::Datagram(_)
        ));
        // After the drain: EOF, then a later sweep removes the
        // closed+empty flow.
        assert_eq!(registry.dequeue(&key(1000), now), DequeueOutcome::Eof);
        registry.sweep_idle(now, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_removed, 1);
        assert_eq!(registry.flow_count(), 1);
        // The recent flow survives untouched.
        assert!(matches!(
            registry.dequeue(&key(2000), now),
            DequeueOutcome::Datagram(_)
        ));
    }

    #[test]
    fn sweep_idle_removes_closed_and_drained_flows() {
        // The C.7d4 leak fix: close() + full drain, then the sweep
        // removes the flow from the map (it used to live forever).
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"pending"), 100);
        registry.close(&key(1000));
        // Closed WITH pending: stays (drain-first).
        registry.sweep_idle(10_000, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.flow_count(), 1);
        assert_eq!(registry.stats().idle_removed, 0);
        // Drain, then sweep: removed.
        assert!(matches!(
            registry.dequeue(&key(1000), 200),
            DequeueOutcome::Datagram(_)
        ));
        registry.sweep_idle(10_000, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_removed, 1);
        assert_eq!(registry.flow_count(), 0);
        assert_eq!(registry.pending_total(), 0);
        // The removal is honest accounting: a second sweep is inert.
        registry.sweep_idle(10_000, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_removed, 1);
    }

    #[test]
    fn sweep_idle_clock_backwards_is_safe() {
        // A backwards clock reading saturates to zero silence: the
        // flow survives (fail-safe direction — never kill on a clock
        // glitch).
        let mut registry = UdpFlowRegistry::new();
        registry.enqueue(datagram(1000, 53, b"a"), 1_000_000);
        registry.sweep_idle(100, UDP_FLOW_IDLE_HORIZON_NS);
        assert_eq!(registry.stats().idle_closed, 0);
        assert_eq!(registry.flow_count(), 1);
    }

    #[test]
    fn stats_and_capacity_constants_are_pinned() {
        // Reference parity values (journal facts).
        assert_eq!(UDP_FLOW_QUEUE_CAPACITY, 1024);
        assert_eq!(NIC_DATAGRAM_CAP, 1024);
        assert_eq!(UDP_FLOW_IDLE_HORIZON_NS, 5 * 60 * 1_000_000_000);
        let registry = UdpFlowRegistry::new();
        let stats = registry.stats();
        assert_eq!(
            *stats,
            UdpFlowStats {
                enqueued: 0,
                dropped_flow_full: 0,
                dropped_nic_cap: 0,
                dropped_closed: 0,
                idle_closed: 0,
                idle_removed: 0,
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

    // --- D-71 срез 1: новые тесты миграции (D-54-глубина) ---

    #[test]
    fn v6_flows_coexist_with_v4_under_the_same_caps() {
        // v4 + v6 flows in ONE registry: the full-cone key separates
        // families (distinct enum variants); the caps are shared
        // (the NIC gate bounds the TOTAL pending across families).
        let mut registry = UdpFlowRegistry::new();
        let mut v6 = datagram(5353, 53, b"v6");
        v6.src = UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.dst = UdpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(registry.enqueue(v6.clone(), NOW), EnqueueOutcome::Queued);
        assert_eq!(
            registry.enqueue(datagram(5353, 53, b"v4"), NOW),
            EnqueueOutcome::Queued
        );
        assert_eq!(registry.flow_count(), 2);
        assert_eq!(registry.pending_total(), 2);
        // Drain the v6 flow verbatim (payload + addressing survive).
        let v6_key = v6.flow_key();
        assert_eq!(
            registry.dequeue(&v6_key, NOW),
            DequeueOutcome::Datagram(v6.clone())
        );
        assert_eq!(registry.pending_total(), 1);
        // The v4 flow still holds its datagram (families stay
        // separate under the shared caps), then silence.
        assert_eq!(
            registry.dequeue(&key(5353), NOW),
            DequeueOutcome::Datagram(datagram(5353, 53, b"v4"))
        );
        assert_eq!(registry.pending_total(), 0);
        assert_eq!(registry.dequeue(&key(5353), NOW), DequeueOutcome::Empty);
    }

    #[test]
    fn drain_completeness_every_flow_empties_then_eof() {
        // The runtime residual invariant (tun_runtime: «один
        // residual-проход полон по построению»): a drain phase that
        // walks every materialised flow until Empty/EOF leaves the
        // registry with ZERO pending — the transport never strands a
        // queued datagram.
        let mut registry = UdpFlowRegistry::new();
        for port in [1000u16, 2000, 3000] {
            registry.enqueue(datagram(port, 53, b"a"), NOW);
            registry.enqueue(datagram(port, 53, b"b"), NOW);
        }
        assert_eq!(registry.pending_total(), 6);
        // One residual pass over the flow keys (the HashMap order is
        // unstable — completeness must not depend on it).
        let keys: Vec<UdpFlowKey> = registry.flow_keys().cloned().collect();
        assert_eq!(keys.len(), 3);
        let mut drained = 0usize;
        for key in &keys {
            loop {
                match registry.dequeue(key, NOW) {
                    DequeueOutcome::Datagram(_) => drained += 1,
                    DequeueOutcome::Empty | DequeueOutcome::Eof => break,
                    DequeueOutcome::UnknownFlow => panic!("a materialised flow vanished"),
                }
            }
        }
        assert_eq!(drained, 6);
        assert_eq!(registry.pending_total(), 0);
        // A second pass observes silence only (Empty everywhere —
        // open flows stay open, no EOF before close).
        for key in &keys {
            assert_eq!(registry.dequeue(key, NOW), DequeueOutcome::Empty);
        }
        assert_eq!(registry.stats().enqueued, 6);
    }

    #[test]
    fn payload_bytes_survive_verbatim() {
        // The transport copies payloads verbatim (no mutation, no
        // truncation): a near-maximum payload (60 000 bytes — the
        // 65507 datagram limit lives ABOVE this module, the grammar
        // owns it) plus a zero-heavy pattern round-trip byte-exact.
        let mut registry = UdpFlowRegistry::new();
        let big: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
        let mut dg = datagram(4000, 53, &[]);
        dg.payload = big.clone();
        assert_eq!(registry.enqueue(dg, NOW), EnqueueOutcome::Queued);
        // A zero-run payload alongside (zero bytes are data, never
        // framing here — the grammar decides validity upstream).
        let mut zero = datagram(4000, 53, &[]);
        zero.payload = vec![0u8; 1024];
        assert_eq!(registry.enqueue(zero.clone(), NOW), EnqueueOutcome::Queued);
        // FIFO: the big datagram pops first, byte-exact.
        assert_eq!(
            registry.dequeue(&key(4000), NOW),
            DequeueOutcome::Datagram(datagram(4000, 53, &big))
        );
        // The zero-run pops next, verbatim.
        assert_eq!(
            registry.dequeue(&key(4000), NOW),
            DequeueOutcome::Datagram(zero)
        );
        assert_eq!(registry.pending_total(), 0);
    }
}
