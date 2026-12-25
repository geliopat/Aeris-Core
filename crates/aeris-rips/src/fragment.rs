//! IP fragment reassembly engine (IPv4 + IPv6).
//!
//! Clean-room against gvisor `e2cbcd6` `pkg/tcpip/network/internal/
//! fragmentation` (hole model, Linux-parity limits) and the endpoint
//! pre-checks in `.../ipv4/ipv4.go` + `.../ipv6/ipv6.go`; RFC 791
//! section 2.3/3.1/3.2, RFC 815, RFC 8200 section 4.5, RFC 6946.
//!
//! # Model
//!
//! - A reassembler owns a tiling of the payload range `[0, 65535]` in
//!   8-byte blocks: an initial "hole" `[0, 65535]` marked final; every
//!   accepted fragment shrinks its hole and spawns left/right holes
//!   (right hole only when More Fragments is set).
//! - Overlap (partial fit into a free hole, or non-exact fit into a
//!   filled hole) and conflict (final fragment landing on a non-final
//!   or differently-sized filled hole, or beyond all holes) drop the
//!   WHOLE reassembler (RFC 8200 section 4.5 for IPv6; Linux-parity
//!   `inet_fragment.c` for IPv4). Exact duplicates are ignored, never
//!   dropped.
//! - Fragment identity: IPv4 `{src, dst, id, proto}` (RFC 791 section
//!   2.3); IPv6 `{src, dst, id}` - protocol excluded (RFC 8200 section
//!   4.5), the transport protocol comes from the FIRST fragment only.
//! - Limits (Linux parity): block size 8; memory high 4 MiB / low
//!   3 MiB with oldest-first eviction; reassembly timeout 30 s (IPv4)
//!   / 60 s (IPv6).
//!
//! # Determinism
//!
//! The table is clock-agnostic: the caller injects monotonic
//! milliseconds into [`Fragmentation::process`] and
//! [`Fragmentation::evict_expired`]. No threads, no OS timers - the
//! C.7 wiring owns scheduling (D-54 testability).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};

use crate::error::RipsError;

/// Maximum reassembled payload for IPv4 fragments (reference bound:
/// 65,536 octets; RFC 791 section 3.2 design discussion).
pub const MAX_PAYLOAD_V4: usize = 65_536;
/// Maximum reassembled payload for IPv6 fragments (RFC 8200 section
/// 4.5: 65,535 octets).
pub const MAX_PAYLOAD_V6: usize = 65_535;
/// Fragment offset unit in bytes (RFC 791 section 3.1 / RFC 8200
/// section 4.5).
pub const BLOCK_SIZE: usize = 8;
/// Default high memory threshold (Linux `ipfrag_high_thresh` parity).
pub const DEFAULT_HIGH_MEM_LIMIT: usize = 4 * 1024 * 1024;
/// Default low memory threshold (Linux `ipfrag_low_thresh` parity).
pub const DEFAULT_LOW_MEM_LIMIT: usize = 3 * 1024 * 1024;
/// Default IPv4 reassembly timeout, milliseconds (Linux parity: 30 s).
pub const DEFAULT_TIMEOUT_V4_MS: u64 = 30_000;
/// Default IPv6 reassembly timeout, milliseconds (Linux parity: 60 s).
pub const DEFAULT_TIMEOUT_V6_MS: u64 = 60_000;
/// Highest representable payload offset (u16 domain of the hole model).
const MAX_OFFSET: u16 = u16::MAX;

/// Inclusive fragment payload range in byte offsets (both ends are
/// valid indices into the reassembled payload). Bundling the pair
/// keeps [`Fragmentation::process`] arguments named and count-safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentSpan {
    /// First byte offset (must be block-aligned).
    pub first: u16,
    /// Last byte offset (inclusive).
    pub last: u16,
}

/// Fragment identity used as the reassembly table key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FragmentKey {
    /// IPv4: source, destination, identification, protocol (RFC 791
    /// section 2.3 - the ID is unique per src-dst-proto).
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        id: u32,
        proto: u8,
    },
    /// IPv6: source, destination, identification - protocol excluded
    /// (RFC 8200 section 4.5).
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        id: u32,
    },
}

impl FragmentKey {
    /// `true` for IPv6 keys (timeout family selection).
    #[must_use]
    pub fn is_v6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }
}

/// Reassembly table limits (injectable for deterministic tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentationConfig {
    /// Evict oldest reassemblers while memory exceeds this (bytes).
    pub high_mem_limit: usize,
    /// Eviction stops once memory drops to this (bytes).
    pub low_mem_limit: usize,
    /// IPv4 reassembly timeout (milliseconds).
    pub timeout_v4_ms: u64,
    /// IPv6 reassembly timeout (milliseconds).
    pub timeout_v6_ms: u64,
}

impl Default for FragmentationConfig {
    fn default() -> Self {
        Self {
            high_mem_limit: DEFAULT_HIGH_MEM_LIMIT,
            low_mem_limit: DEFAULT_LOW_MEM_LIMIT,
            timeout_v4_ms: DEFAULT_TIMEOUT_V4_MS,
            timeout_v6_ms: DEFAULT_TIMEOUT_V6_MS,
        }
    }
}

/// Why a whole reassembler was dropped (fail-closed reporting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentDrop {
    /// Overlapping fragments (RFC 8200 section 4.5 / Linux parity).
    Overlap,
    /// Conflicting final fragment sequence.
    Conflict,
}

/// Outcome of feeding one fragment into the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    /// Fragment stored; datagram still incomplete.
    Incomplete,
    /// All holes filled: reassembled payload + transport protocol of
    /// the FIRST fragment.
    Complete { proto: u8, data: Vec<u8> },
    /// The whole reassembler was dropped; the caller must discard the
    /// datagram (no reassembly will ever complete for this key).
    Dropped(FragmentDrop),
}

/// Internal verdict of [`Reassembler::process`].
enum Verdict {
    Incomplete,
    Complete { proto: u8, data: Vec<u8> },
    Overlap,
    Conflict,
}

/// One contiguous range of the payload space.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hole {
    first: u16,
    last: u16,
    filled: bool,
    final_: bool,
    data: Vec<u8>,
}

/// In-flight reassembly state for one fragment identity.
#[derive(Debug)]
struct Reassembler {
    holes: Vec<Hole>,
    filled: usize,
    /// Transport protocol of the first fragment (IPv6 semantics).
    proto: u8,
    created_at_ms: u64,
    timeout_ms: u64,
}

impl Reassembler {
    fn new(now_ms: u64, timeout_ms: u64) -> Self {
        Self {
            holes: vec![Hole {
                first: 0,
                last: MAX_OFFSET,
                filled: false,
                final_: true,
                data: Vec::new(),
            }],
            filled: 0,
            proto: 0,
            created_at_ms: now_ms,
            timeout_ms,
        }
    }

    fn total_mem(&self) -> usize {
        self.holes
            .iter()
            .filter(|h| h.filled)
            .map(|h| h.data.len())
            .sum()
    }

    /// Processes one fragment against the hole tiling. Argument
    /// validation lives in [`Fragmentation::process`]; this method
    /// never mutates state on the rejection paths (overlap/conflict),
    /// so the caller can account memory uniformly.
    fn process(&mut self, first: u16, last: u16, more: bool, proto: u8, data: &[u8]) -> Verdict {
        let mut hole_found = false;
        for i in 0..self.holes.len() {
            let (h_first, h_last, h_filled, h_final) = {
                let h = &self.holes[i];
                (h.first, h.last, h.filled, h.final_)
            };
            // No intersection: skip.
            if last < h_first || h_last < first {
                continue;
            }
            // Partial fit into the hole: overlap -> drop everything.
            if first < h_first || h_last < last {
                return Verdict::Overlap;
            }
            // Final-fragment contract: the hole must be final; a filled
            // hole must end exactly at `last`.
            if !more && (!h_final || (h_filled && h_last != last)) {
                return Verdict::Conflict;
            }
            hole_found = true;
            if h_filled {
                // Exact duplicate: ignore (never drops the packet).
                if first == h_first && last == h_last {
                    break;
                }
                // Subset of a filled hole: overlap -> drop everything.
                return Verdict::Overlap;
            }
            // Split the hole around the incoming fragment.
            if first > h_first {
                self.holes.push(Hole {
                    first: h_first,
                    last: first - 1,
                    filled: false,
                    final_: false,
                    data: Vec::new(),
                });
            }
            let spawns_right = last < h_last && more;
            if spawns_right {
                self.holes.push(Hole {
                    first: last + 1,
                    last: h_last,
                    filled: false,
                    final_: h_final,
                    data: Vec::new(),
                });
            }
            self.holes[i] = Hole {
                first,
                last,
                filled: true,
                final_: if spawns_right { false } else { h_final },
                data: data.to_vec(),
            };
            self.filled += 1;
            if first == 0 {
                // First fragment: transport protocol source of truth
                // (IPv6 allows differing protocols across fragments).
                self.proto = proto;
            }
            break;
        }
        if !hole_found {
            // J (P3-C C.3): unreachable by construction - holes tile
            // [0, 65535] contiguously, so any in-range fragment
            // intersects a hole; defensive guard mirrored from the
            // reference (classified as Conflict there).
            return Verdict::Conflict;
        }
        if self.filled < self.holes.len() {
            return Verdict::Incomplete;
        }
        // All holes filled: stitch in offset order.
        self.holes.sort_by_key(|h| h.first);
        let mut out = Vec::new();
        for h in &self.holes {
            out.extend_from_slice(&h.data);
        }
        Verdict::Complete {
            proto: self.proto,
            data: out,
        }
    }
}

/// The reassembly table (single-threaded; C.7 wiring owns scheduling).
#[derive(Debug)]
pub struct Fragmentation {
    map: HashMap<FragmentKey, Reassembler>,
    /// Creation order for oldest-first eviction; entries may go stale
    /// (released early) and are pruned lazily.
    order: VecDeque<FragmentKey>,
    mem_size: usize,
    config: FragmentationConfig,
}

impl Fragmentation {
    /// Creates a table with the given limits.
    #[must_use]
    pub fn new(config: FragmentationConfig) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            mem_size: 0,
            config,
        }
    }

    /// Creates a table with reference defaults (Linux parity).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(FragmentationConfig::default())
    }

    /// Current configured limits.
    #[must_use]
    pub fn config(&self) -> FragmentationConfig {
        self.config
    }

    /// Bytes currently held by in-flight fragments.
    #[must_use]
    pub fn mem_size(&self) -> usize {
        self.mem_size
    }

    /// Number of in-flight reassemblies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// `true` when no reassembly is in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Drops all in-flight state.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.mem_size = 0;
    }

    fn timeout_for(&self, key: &FragmentKey) -> u64 {
        if key.is_v6() {
            self.config.timeout_v6_ms
        } else {
            self.config.timeout_v4_ms
        }
    }

    /// Memory currently attributed to `key` (0 when absent).
    fn mem_of(&self, key: &FragmentKey) -> usize {
        self.map.get(key).map_or(0, Reassembler::total_mem)
    }

    /// Removes a reassembler from the map (the order entry goes stale;
    /// callers adjust `mem_size` around this).
    fn remove(&mut self, key: &FragmentKey) {
        self.map.remove(key);
    }

    /// Feeds one fragment into the table.
    ///
    /// `span` carries the inclusive byte offsets of the fragment
    /// payload; `more` is the More Fragments flag; `proto` is the
    /// transport protocol marked in THIS fragment; `data` is the
    /// fragment payload (length must equal `last - first + 1`).
    ///
    /// Argument violations (misalignment, size mismatch) return
    /// [`RipsError::FragmentMalformed`] WITHOUT touching table state;
    /// overlap/conflict drop the whole reassembler and report
    /// [`ProcessOutcome::Dropped`].
    pub fn process(
        &mut self,
        now_ms: u64,
        key: FragmentKey,
        span: FragmentSpan,
        more: bool,
        proto: u8,
        data: &[u8],
    ) -> Result<ProcessOutcome, RipsError> {
        // ---- argument validation (reference Process() pre-checks) ----
        if span.first > span.last {
            return Err(RipsError::FragmentMalformed {
                reason: "first offset greater than last",
            });
        }
        if !span.first.is_multiple_of(BLOCK_SIZE as u16) {
            return Err(RipsError::FragmentMalformed {
                reason: "first offset not a multiple of block size",
            });
        }
        let size = usize::from(span.last) - usize::from(span.first) + 1;
        if more && !size.is_multiple_of(BLOCK_SIZE) {
            return Err(RipsError::FragmentMalformed {
                reason: "more-fragment size not a multiple of block size",
            });
        }
        if data.len() != size {
            return Err(RipsError::FragmentMalformed {
                reason: "fragment data size mismatch",
            });
        }

        // ---- table lookup / creation ----
        let timeout_ms = self.timeout_for(&key);
        match self.map.entry(key) {
            Entry::Vacant(v) => {
                v.insert(Reassembler::new(now_ms, timeout_ms));
                self.order.push_back(key);
            }
            Entry::Occupied(_) => {}
        }

        // ---- process with uniform memory accounting ----
        let mem_before = self.mem_of(&key);
        let verdict = {
            let r = self
                .map
                .get_mut(&key)
                .expect("key present after lookup/insert");
            r.process(span.first, span.last, more, proto, data)
        };
        let outcome = match verdict {
            Verdict::Overlap => {
                self.remove(&key);
                ProcessOutcome::Dropped(FragmentDrop::Overlap)
            }
            Verdict::Conflict => {
                self.remove(&key);
                ProcessOutcome::Dropped(FragmentDrop::Conflict)
            }
            Verdict::Incomplete => ProcessOutcome::Incomplete,
            Verdict::Complete { proto, data } => {
                self.remove(&key);
                ProcessOutcome::Complete { proto, data }
            }
        };
        let mem_after = self.mem_of(&key);
        self.mem_size = self
            .mem_size
            .saturating_sub(mem_before)
            .saturating_add(mem_after);

        // ---- memory eviction (oldest first, down to low limit) ----
        if self.mem_size > self.config.high_mem_limit {
            while self.mem_size > self.config.low_mem_limit {
                match self.pop_oldest_live() {
                    Some(k) => {
                        let held = self.mem_of(&k);
                        self.remove(&k);
                        self.mem_size = self.mem_size.saturating_sub(held);
                    }
                    // J (P3-C C.3): unreachable - mem_size > low_limit
                    // implies a non-empty map, and every live key has
                    // a queue entry (creation always pushes); the
                    // queue drains only together with the map.
                    None => break,
                }
            }
        }

        Ok(outcome)
    }

    /// Pops the oldest LIVE key from the order queue (pruning stale
    /// entries).
    fn pop_oldest_live(&mut self) -> Option<FragmentKey> {
        while let Some(front) = self.order.pop_front() {
            if self.map.contains_key(&front) {
                return Some(front);
            }
        }
        // J (P3-C C.3): unreachable for the same invariant as the
        // eviction loop's None arm (live map entry => live queue entry).
        None
    }

    /// Removes expired reassemblers (elapsed >= timeout). Returns the
    /// number dropped. Mixed families are handled by a full scan
    /// (timeouts differ between IPv4/IPv6, so early-stop on the oldest
    /// is NOT sound across families); stale order entries are pruned.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let mut dropped = 0;
        let old_order = std::mem::take(&mut self.order);
        let mut kept: VecDeque<FragmentKey> = VecDeque::with_capacity(old_order.len());
        for key in old_order {
            let expired = self
                .map
                .get(&key)
                .is_some_and(|r| now_ms.saturating_sub(r.created_at_ms) >= r.timeout_ms);
            if expired {
                let held = self.mem_of(&key);
                self.remove(&key);
                self.mem_size = self.mem_size.saturating_sub(held);
                dropped += 1;
            } else if self.map.contains_key(&key) {
                kept.push_back(key);
            }
            // else: stale order entry - pruned.
        }
        self.order = kept;
        dropped
    }
}

/// Validates a fragment BEFORE feeding the table (endpoint pre-checks,
/// reference parity): non-empty payload and the reassembled size bound
/// for the family.
///
/// `max_payload` is [`MAX_PAYLOAD_V4`] or [`MAX_PAYLOAD_V6`].
pub fn validate_fragment_payload(
    start: usize,
    len: usize,
    max_payload: usize,
) -> Result<(), RipsError> {
    if len == 0 {
        return Err(RipsError::FragmentMalformed {
            reason: "fragment marked but carries no payload",
        });
    }
    // start + len cannot overflow usize for u16-domain offsets and
    // bounded payloads on any supported platform; saturating_add keeps
    // the guard total (fail-closed).
    if start.saturating_add(len) > max_payload {
        return Err(RipsError::FragmentMalformed {
            reason: "reassembled payload would exceed maximum",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_v4(id: u32) -> FragmentKey {
        FragmentKey::V4 {
            src: [10, 0, 0, 1],
            dst: [10, 0, 0, 2],
            id,
            proto: 6,
        }
    }

    fn key_v6(id: u32) -> FragmentKey {
        FragmentKey::V6 {
            src: [0x20; 16],
            dst: [0x21; 16],
            id,
        }
    }

    fn frag(bytes: usize) -> Vec<u8> {
        (0..bytes).map(|i| (i % 251) as u8).collect()
    }

    // ---- happy paths ----

    #[test]
    fn two_fragments_assemble() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(48);
        let now = 1_000;
        let r1 = t
            .process(
                now,
                key_v4(7),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d1,
            )
            .unwrap();
        assert_eq!(r1, ProcessOutcome::Incomplete);
        assert_eq!(t.len(), 1);
        let r2 = t
            .process(
                now + 10,
                key_v4(7),
                FragmentSpan {
                    first: 80,
                    last: 127,
                },
                false,
                6,
                &d2,
            )
            .unwrap();
        match r2 {
            ProcessOutcome::Complete { proto, data } => {
                assert_eq!(proto, 6);
                assert_eq!(data.len(), 128);
                assert_eq!(&data[..80], &d1[..]);
                assert_eq!(&data[80..], &d2[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(t.is_empty());
        assert_eq!(t.mem_size(), 0);
    }

    #[test]
    fn out_of_order_completion_on_last_piece() {
        let mut t = Fragmentation::with_defaults();
        let now = 0;
        let d1 = frag(80);
        let d2 = frag(80);
        let d3 = frag(80);
        // Final fragment first, then head, then middle.
        let r = t
            .process(
                now,
                key_v4(1),
                FragmentSpan {
                    first: 160,
                    last: 239,
                },
                false,
                6,
                &d3,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        let r = t
            .process(
                now,
                key_v4(1),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d1,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        let r = t
            .process(
                now,
                key_v4(1),
                FragmentSpan {
                    first: 80,
                    last: 159,
                },
                true,
                6,
                &d2,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { data, .. } => {
                assert_eq!(data.len(), 240);
                assert_eq!(&data[..80], &d1[..]);
                assert_eq!(&data[80..160], &d2[..]);
                assert_eq!(&data[160..], &d3[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(t.is_empty());
    }

    #[test]
    fn single_atomic_fragment_completes() {
        // One fragment, More clear, offset 0: the whole datagram.
        let mut t = Fragmentation::with_defaults();
        let d = frag(100);
        let r = t
            .process(
                0,
                key_v4(2),
                FragmentSpan { first: 0, last: 99 },
                false,
                17,
                &d,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { proto, data } => {
                assert_eq!(proto, 17);
                assert_eq!(data, d);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn ipv6_proto_from_first_fragment() {
        // IPv6: differing protocols across fragments; the FIRST
        // fragment's protocol wins (RFC 8200 section 4.5).
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(80);
        t.process(
            0,
            key_v6(9),
            FragmentSpan { first: 0, last: 79 },
            true,
            17,
            &d1,
        )
        .unwrap();
        let r = t
            .process(
                0,
                key_v6(9),
                FragmentSpan {
                    first: 80,
                    last: 159,
                },
                false,
                6,
                &d2,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { proto, .. } => assert_eq!(proto, 17),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn ipv4_keys_isolated_by_proto() {
        // Same src/dst/id but different protocols: separate
        // reassemblies (RFC 791 section 2.3).
        let mut t = Fragmentation::with_defaults();
        let mut k_udp = key_v4(5);
        if let FragmentKey::V4 { proto, .. } = &mut k_udp {
            *proto = 17;
        }
        let d = frag(80);
        t.process(
            0,
            key_v4(5),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        t.process(0, k_udp, FragmentSpan { first: 0, last: 79 }, true, 17, &d)
            .unwrap();
        assert_eq!(t.len(), 2);
        t.process(
            0,
            key_v4(5),
            FragmentSpan {
                first: 80,
                last: 159,
            },
            false,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.len(), 1);
        t.process(
            0,
            k_udp,
            FragmentSpan {
                first: 80,
                last: 159,
            },
            false,
            17,
            &d,
        )
        .unwrap();
        assert!(t.is_empty());
    }

    #[test]
    fn ipv6_keys_ignore_proto_in_identity() {
        // IPv6 identity excludes protocol: same src/dst/id with
        // different proto marks still ONE reassembly.
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v6(3),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        let r = t
            .process(
                0,
                key_v6(3),
                FragmentSpan {
                    first: 80,
                    last: 159,
                },
                false,
                17,
                &d,
            )
            .unwrap();
        assert!(matches!(r, ProcessOutcome::Complete { .. }));
        assert!(t.is_empty());
    }

    // ---- duplicates ----

    #[test]
    fn exact_duplicate_ignored_not_dropped() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(48);
        t.process(
            0,
            key_v4(4),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d1,
        )
        .unwrap();
        // Exact duplicate of the first fragment.
        let r = t
            .process(
                0,
                key_v4(4),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d1,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        assert_eq!(t.len(), 1);
        // Completion still works.
        let r = t
            .process(
                0,
                key_v4(4),
                FragmentSpan {
                    first: 80,
                    last: 127,
                },
                false,
                6,
                &d2,
            )
            .unwrap();
        assert!(matches!(r, ProcessOutcome::Complete { .. }));
    }

    #[test]
    fn duplicate_at_nonzero_offset_ignored() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(8),
            FragmentSpan {
                first: 80,
                last: 159,
            },
            true,
            6,
            &d,
        )
        .unwrap();
        let r = t
            .process(
                0,
                key_v4(8),
                FragmentSpan {
                    first: 80,
                    last: 159,
                },
                true,
                6,
                &d,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn duplicate_after_full_fill_creates_new_reassembler() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(80);
        t.process(
            0,
            key_v4(4),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d1,
        )
        .unwrap();
        t.process(
            0,
            key_v4(4),
            FragmentSpan {
                first: 80,
                last: 159,
            },
            false,
            6,
            &d2,
        )
        .unwrap();
        assert!(t.is_empty());
        // A late duplicate creates a NEW reassembler (the old one is
        // gone) - it stays incomplete.
        let r = t
            .process(
                0,
                key_v4(4),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d1,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        assert_eq!(t.len(), 1);
    }

    // ---- overlap / conflict ----

    #[test]
    fn partial_overlap_drops_whole_reassembler() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(80);
        t.process(
            0,
            key_v4(6),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d1,
        )
        .unwrap();
        // [48, 127]: partially inside the filled hole [0, 79] AND the
        // free hole [80, 65535] -> overlap on the first hit.
        let r = t
            .process(
                0,
                key_v4(6),
                FragmentSpan {
                    first: 48,
                    last: 127,
                },
                true,
                6,
                &d2,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Dropped(FragmentDrop::Overlap));
        assert!(t.is_empty());
        assert_eq!(t.mem_size(), 0);
    }

    #[test]
    fn subset_of_filled_hole_is_overlap() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(8),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        // [16, 79] fits entirely inside the FILLED hole [0, 79] but is
        // not an exact duplicate -> overlap.
        let small = frag(64);
        let r = t
            .process(
                0,
                key_v4(8),
                FragmentSpan {
                    first: 16,
                    last: 79,
                },
                true,
                6,
                &small,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Dropped(FragmentDrop::Overlap));
        assert!(t.is_empty());
    }

    #[test]
    fn final_fragment_on_non_final_hole_is_conflict() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        // First fragment [0,79] More set: hole [0,79] loses final.
        t.process(
            0,
            key_v4(10),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        // Final fragment re-covering [0,79]: hole is not final ->
        // conflict -> drop.
        let r = t
            .process(
                0,
                key_v4(10),
                FragmentSpan { first: 0, last: 79 },
                false,
                6,
                &d,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Dropped(FragmentDrop::Conflict));
        assert!(t.is_empty());
    }

    #[test]
    fn final_fragment_wrong_end_is_conflict() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(12),
            FragmentSpan {
                first: 160,
                last: 239,
            },
            true,
            6,
            &d,
        )
        .unwrap();
        // Hole [160, 239] is FILLED; a final fragment [160, 199] ends
        // differently -> conflict.
        let small = frag(40);
        let r = t
            .process(
                0,
                key_v4(12),
                FragmentSpan {
                    first: 160,
                    last: 199,
                },
                false,
                6,
                &small,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Dropped(FragmentDrop::Conflict));
        assert!(t.is_empty());
    }

    // ---- argument validation ----

    #[test]
    fn validation_first_greater_than_last() {
        let mut t = Fragmentation::with_defaults();
        let e = t
            .process(
                0,
                key_v4(1),
                FragmentSpan {
                    first: 80,
                    last: 79,
                },
                false,
                6,
                &[],
            )
            .unwrap_err();
        assert_eq!(
            e,
            RipsError::FragmentMalformed {
                reason: "first offset greater than last"
            }
        );
        assert!(t.is_empty());
    }

    #[test]
    fn validation_first_not_block_aligned() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(8);
        let e = t
            .process(
                0,
                key_v4(1),
                FragmentSpan { first: 4, last: 11 },
                false,
                6,
                &d,
            )
            .unwrap_err();
        assert_eq!(
            e,
            RipsError::FragmentMalformed {
                reason: "first offset not a multiple of block size"
            }
        );
    }

    #[test]
    fn validation_more_fragment_not_block_sized() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(7); // 7 bytes, More set
        let e = t
            .process(
                0,
                key_v4(1),
                FragmentSpan { first: 0, last: 6 },
                true,
                6,
                &d,
            )
            .unwrap_err();
        assert_eq!(
            e,
            RipsError::FragmentMalformed {
                reason: "more-fragment size not a multiple of block size"
            }
        );
        // Final fragment may be non-block-sized.
        let r = t
            .process(
                0,
                key_v4(1),
                FragmentSpan { first: 0, last: 6 },
                false,
                6,
                &d,
            )
            .unwrap();
        assert!(matches!(r, ProcessOutcome::Complete { .. }));
    }

    #[test]
    fn validation_data_size_mismatch() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        let e = t
            .process(
                0,
                key_v4(1),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d[..79],
            )
            .unwrap_err();
        assert_eq!(
            e,
            RipsError::FragmentMalformed {
                reason: "fragment data size mismatch"
            }
        );
        assert!(t.is_empty());
    }

    // ---- timeouts ----

    #[test]
    fn expiry_drops_incomplete_reassembly() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            1_000,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.len(), 1);
        // IPv4 timeout 30s: at 30_999 not yet expired (elapsed 29_999).
        assert_eq!(t.evict_expired(30_999), 0);
        assert_eq!(t.len(), 1);
        // At 31_000: elapsed 30_000 >= timeout -> expired.
        assert_eq!(t.evict_expired(31_000), 1);
        assert!(t.is_empty());
        assert_eq!(t.mem_size(), 0);
    }

    #[test]
    fn ipv6_timeout_is_longer() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v6(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        // At 31_000: IPv6 (60s) NOT expired while IPv4 would be.
        assert_eq!(t.evict_expired(31_000), 0);
        assert_eq!(t.evict_expired(60_000), 1);
    }

    #[test]
    fn expiry_mixed_families_full_scan() {
        // IPv4 created FIRST but expires earlier than a later IPv6:
        // the full scan must catch both at their own deadlines.
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        t.process(
            0,
            key_v6(2),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.evict_expired(31_000), 1); // only the IPv4
        assert_eq!(t.len(), 1);
        assert_eq!(t.evict_expired(60_000), 1); // now the IPv6
        assert!(t.is_empty());
    }

    #[test]
    fn completed_reassembly_not_expired() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(80);
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d1,
        )
        .unwrap();
        t.process(
            0,
            key_v4(1),
            FragmentSpan {
                first: 80,
                last: 159,
            },
            false,
            6,
            &d2,
        )
        .unwrap();
        // Table empty: eviction is a no-op (stale order entry pruned).
        assert_eq!(t.evict_expired(999_999), 0);
        assert!(t.order.is_empty());
    }

    // ---- memory eviction ----

    #[test]
    fn memory_eviction_oldest_first() {
        // Config with tiny limits to force eviction deterministically.
        let cfg = FragmentationConfig {
            high_mem_limit: 200,
            low_mem_limit: 100,
            ..FragmentationConfig::default()
        };
        let mut t = Fragmentation::new(cfg);
        let d = frag(80);
        // Three reassemblies of 80 bytes each: after the third, mem =
        // 240 > 200 -> evict oldest until <= 100.
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        t.process(
            0,
            key_v4(2),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        let r = t
            .process(
                0,
                key_v4(3),
                FragmentSpan { first: 0, last: 79 },
                true,
                6,
                &d,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        // mem was 240 > 200; evict v4(1) -> 160 > 100; evict v4(2) ->
        // 80 <= 100 stop. Oldest two gone, newest kept.
        assert_eq!(t.len(), 1);
        assert_eq!(t.mem_size(), 80);
        // The survivor must be key v4(3): completing it works.
        let r = t
            .process(
                0,
                key_v4(3),
                FragmentSpan {
                    first: 80,
                    last: 159,
                },
                false,
                6,
                &d,
            )
            .unwrap();
        assert!(matches!(r, ProcessOutcome::Complete { .. }));
    }

    #[test]
    fn memory_counter_consistency() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.mem_size(), 80);
        // Duplicate does not double-count.
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.mem_size(), 80);
        // Second fragment adds.
        t.process(
            0,
            key_v4(1),
            FragmentSpan {
                first: 80,
                last: 159,
            },
            false,
            6,
            &d,
        )
        .unwrap();
        assert_eq!(t.mem_size(), 0);
    }

    #[test]
    fn memory_accounting_after_drop() {
        let mut t = Fragmentation::with_defaults();
        let d1 = frag(80);
        let d2 = frag(80);
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d1,
        )
        .unwrap();
        t.process(
            0,
            key_v4(2),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d2,
        )
        .unwrap();
        assert_eq!(t.mem_size(), 160);
        // Drop one via overlap.
        let small = frag(64);
        t.process(
            0,
            key_v4(1),
            FragmentSpan {
                first: 16,
                last: 79,
            },
            true,
            6,
            &small,
        )
        .unwrap();
        assert_eq!(t.mem_size(), 80);
        assert_eq!(t.len(), 1);
    }

    // ---- validate_fragment_payload ----

    #[test]
    fn validate_payload_empty() {
        assert_eq!(
            validate_fragment_payload(0, 0, MAX_PAYLOAD_V4),
            Err(RipsError::FragmentMalformed {
                reason: "fragment marked but carries no payload"
            })
        );
    }

    #[test]
    fn validate_payload_v4_bound() {
        // start + len <= 65536 allowed.
        assert!(validate_fragment_payload(65_536 - 8, 8, MAX_PAYLOAD_V4).is_ok());
        assert!(validate_fragment_payload(65_536 - 7, 8, MAX_PAYLOAD_V4).is_err());
        // Oversized reason.
        assert!(matches!(
            validate_fragment_payload(60_000, 6_000, MAX_PAYLOAD_V4),
            Err(RipsError::FragmentMalformed {
                reason: "reassembled payload would exceed maximum"
            })
        ));
    }

    #[test]
    fn validate_payload_v6_bound() {
        assert!(validate_fragment_payload(65_535 - 8, 8, MAX_PAYLOAD_V6).is_ok());
        assert!(validate_fragment_payload(65_535 - 7, 8, MAX_PAYLOAD_V6).is_err());
    }

    // ---- clear / config ----

    #[test]
    fn clear_resets_state() {
        let mut t = Fragmentation::with_defaults();
        let d = frag(80);
        t.process(
            0,
            key_v4(1),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        t.process(
            0,
            key_v4(2),
            FragmentSpan { first: 0, last: 79 },
            true,
            6,
            &d,
        )
        .unwrap();
        t.clear();
        assert!(t.is_empty());
        assert_eq!(t.mem_size(), 0);
        assert_eq!(t.evict_expired(u64::MAX), 0);
    }

    #[test]
    fn defaults_match_reference() {
        let c = FragmentationConfig::default();
        assert_eq!(c.high_mem_limit, 4 * 1024 * 1024);
        assert_eq!(c.low_mem_limit, 3 * 1024 * 1024);
        assert_eq!(c.timeout_v4_ms, 30_000);
        assert_eq!(c.timeout_v6_ms, 60_000);
        assert_eq!(MAX_PAYLOAD_V4, 65_536);
        assert_eq!(MAX_PAYLOAD_V6, 65_535);
        assert_eq!(BLOCK_SIZE, 8);
    }

    #[test]
    fn config_accessor_round_trip() {
        let cfg = FragmentationConfig {
            high_mem_limit: 111,
            low_mem_limit: 22,
            timeout_v4_ms: 3,
            timeout_v6_ms: 4,
        };
        let t = Fragmentation::new(cfg);
        assert_eq!(t.config(), cfg);
        assert_eq!(
            Fragmentation::with_defaults().config(),
            FragmentationConfig::default()
        );
    }

    #[test]
    fn key_family_predicate() {
        assert!(!key_v4(1).is_v6());
        assert!(key_v6(1).is_v6());
    }

    // ---- stress-ish determinism scenario ----

    #[test]
    fn many_fragments_single_datagram() {
        // 9 fragments of 800 bytes + final of 500: block-aligned except
        // the final (allowed).
        let mut t = Fragmentation::with_defaults();
        let now = 0;
        let mut expected = Vec::new();
        for i in 0..9u16 {
            let d = frag(800);
            expected.extend_from_slice(&d);
            let first = i * 800;
            let last = first + 799;
            let r = t
                .process(now, key_v4(77), FragmentSpan { first, last }, true, 6, &d)
                .unwrap();
            assert_eq!(r, ProcessOutcome::Incomplete, "fragment {i}");
        }
        let d_last = frag(500);
        expected.extend_from_slice(&d_last);
        let r = t
            .process(
                now,
                key_v4(77),
                FragmentSpan {
                    first: 7_200,
                    last: 7_699,
                },
                false,
                6,
                &d_last,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { data, .. } => assert_eq!(data, expected),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn max_offset_fragment() {
        // Fragment reaching the very end of the u16 offset domain:
        // [65528, 65535] final spawns an unfilled left hole [0, 65527]
        // (final=false), so the datagram stays incomplete until the
        // head arrives as a more-fragment.
        let mut t = Fragmentation::with_defaults();
        let d = frag(8);
        let r = t
            .process(
                0,
                key_v4(1),
                FragmentSpan {
                    first: 65_528,
                    last: 65_535,
                },
                false,
                6,
                &d,
            )
            .unwrap();
        assert_eq!(r, ProcessOutcome::Incomplete);
        assert_eq!(t.len(), 1);
        // Head fragment [0, 65527] More set: exact fit into the left
        // hole -> completion with the full 65,536-byte payload.
        let head = frag(65_528);
        let r = t
            .process(
                0,
                key_v4(1),
                FragmentSpan {
                    first: 0,
                    last: 65_527,
                },
                true,
                6,
                &head,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { data, .. } => assert_eq!(data.len(), 65_536),
            other => panic!("unexpected {other:?}"),
        }
        assert!(t.is_empty());
    }

    #[test]
    fn final_then_more_head_completes() {
        // Reverse order of the previous scenario: head first (More),
        // then the tail final fragment.
        let mut t = Fragmentation::with_defaults();
        let head = frag(65_528);
        let tail = frag(8);
        t.process(
            0,
            key_v4(1),
            FragmentSpan {
                first: 0,
                last: 65_527,
            },
            true,
            6,
            &head,
        )
        .unwrap();
        let r = t
            .process(
                0,
                key_v4(1),
                FragmentSpan {
                    first: 65_528,
                    last: 65_535,
                },
                false,
                6,
                &tail,
            )
            .unwrap();
        match r {
            ProcessOutcome::Complete { data, .. } => assert_eq!(data.len(), 65_536),
            other => panic!("unexpected {other:?}"),
        }
    }
}
