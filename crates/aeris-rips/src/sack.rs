//! SACK scoreboard and wire-block selection (slice C.4c-1).
//!
//! Two halves, both clean-room over the pinned references:
//!
//! - [`SackScoreboard`] - the SENDER-side record of what the peer says
//!   it has received past `snd.una` (RFC 2018 section 5). Semantics are
//!   the Xray `tcp_lightweight.sackAdd` parity (pinned `cb0b20e`,
//!   MPL-2.0): sorted non-overlapping intervals `[start, end)` in
//!   serial space, insertion with union-merge, capacity 1024 entries
//!   (the reference `tcpHeld`), silent drop of a non-mergeable block
//!   once full, plus the `hole` scan and the `flight` accounting used
//!   by the retransmission engine.
//! - [`select_wire_blocks`] - the RECEIVER-side selection of which
//!   held intervals go into the outgoing SACK option: at most four
//!   blocks (RFC 2018 section 3: `8*n + 2 <= 40`), three when the
//!   Timestamp option shares the 40-byte ceiling, and the block
//!   containing the most recently held segment first (RFC 2018
//!   section 4: the first block MUST reflect the newest change).
//!
//! # Deliberate divergences from the reference (documented)
//!
//! - [`SackScoreboard::add`] rejects an empty or serially inverted
//!   interval (`end <= start`) instead of trusting the caller: the
//!   reference validates at the wire site and its `sackAdd` assumes a
//!   non-empty block. Fail-closed at the public boundary (D-35); the
//!   wire-site validation still applies on top in C.4c-3.
//! - A block that STRADDLES the new `snd.una` is dropped whole by
//!   [`SackScoreboard::remove_acked`] (reference parity: the delete
//!   loop tests only the block start). The straddled remainder stays
//!   invisible until the peer's next cumulative ACK covers it; the
//!   flight accounting then treats it as unacked, which is the
//!   conservative direction.
//! - [`select_wire_blocks`] reproduces the reference quirk that the
//!   reserved first slot is sacrificed when no held block contains the
//!   most-recent marker: at most three blocks go out in that case even
//!   without timestamps. RFC 2018 permits four; the reference chooses
//!   never to claim a "newest" block it cannot identify, and we keep
//!   that conservatism.
//! - The receiver-side hold queue itself (payload-carrying `rcvHeld`
//!   analogue with its own capacity) joins with the rx engine in
//!   C.4c-4; this slice provides the interval machinery only.
//!
//! # Serial arithmetic
//!
//! All comparisons go through [`seqnum::Value`] (RFC 1982 half-space
//! rules); sizes are [`seqnum::Size`] with wrapping subtraction done on
//! raw words inside the half-space assumption, exactly like the
//! reference's `int32(a - b)` idiom.

use crate::seqnum::{Size, Value};
use crate::tcp::{MAX_SACK_BLOCKS, SackBlock};

/// Capacity of the sender-side scoreboard: the reference `tcpHeld`
/// (Xray `tcp_lightweight.go`, pinned `cb0b20e`). A non-mergeable block
/// arriving at capacity is dropped silently (parity).
pub const MAX_HELD_BLOCKS: usize = 1024;

/// Sender-side record of peer-reported received blocks past `snd.una`.
///
/// Invariant: `blocks` stays sorted in serial order, non-overlapping,
/// and non-adjacent (merge on add collapses touching intervals), within
/// a half-space of 2^31 around the active sequence window.
#[derive(Debug, Clone, Default)]
pub struct SackScoreboard {
    blocks: Vec<SackBlock>,
}

impl SackScoreboard {
    /// An empty scoreboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The recorded blocks in serial order.
    #[must_use]
    pub fn blocks(&self) -> &[SackBlock] {
        &self.blocks
    }

    /// True when no block is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Number of recorded blocks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Records `[start, end)` reported by the peer (reference `sackAdd`
    /// parity).
    ///
    /// Finds the insertion point (first block ending before `start`),
    /// unions every block that starts at or before `end` (the reference
    /// merges touching intervals too), and splices the merged block in.
    /// Returns `false` - without mutating - when the interval is empty
    /// or serially inverted (fail-closed divergence), or when no merge
    /// is possible and the scoreboard already holds
    /// [`MAX_HELD_BLOCKS`] entries (reference parity: silent drop).
    pub fn add(&mut self, start: Value, end: Value) -> bool {
        if !start.less_than(end) {
            return false;
        }
        // Insertion point: first block whose end is strictly before
        // the new start (reference: `int32(sacked[i][1]-start) < 0`).
        let mut i = 0;
        while i < self.blocks.len() && self.blocks[i].end.less_than(start) {
            i += 1;
        }
        // Union every block starting at or before the new end
        // (reference: `int32(sacked[j][0]-end) <= 0`).
        let mut j = i;
        let mut start = start;
        let mut end = end;
        while j < self.blocks.len() && self.blocks[j].start.less_than_or_equal(end) {
            if self.blocks[j].start.less_than(start) {
                start = self.blocks[j].start;
            }
            if self.blocks[j].end.greater_than(end) {
                end = self.blocks[j].end;
            }
            j += 1;
        }
        if i == j && self.blocks.len() == MAX_HELD_BLOCKS {
            return false;
        }
        self.blocks.splice(i..j, [SackBlock { start, end }]);
        true
    }

    /// Drops every recorded block whose start is at or before the new
    /// cumulative `una` (reference parity, including the whole-block
    /// drop of a straddling block - see the module docs).
    pub fn remove_acked(&mut self, una: Value) {
        let mut n = 0;
        while n < self.blocks.len() && self.blocks[n].start.less_than_or_equal(una) {
            n += 1;
        }
        self.blocks.drain(..n);
    }

    /// First hole at or after `from`, bounded by `lost` (reference
    /// `hole` parity): scan the blocks in serial order; the first block
    /// starting after `from` caps the hole, blocks ending after `from`
    /// advance it. Returns `(start, end)` with `start == end` when no
    /// hole exists.
    #[must_use]
    pub fn first_hole(&self, from: Value, lost: Value) -> (Value, Value) {
        let mut seq = from;
        let mut end = lost;
        for block in &self.blocks {
            if block.start.greater_than(seq) {
                end = block.start;
                break;
            }
            if block.end.greater_than(seq) {
                seq = block.end;
            }
        }
        if end.less_than(seq) {
            end = seq;
        }
        (seq, end)
    }

    /// Bytes still outstanding on the wire (reference `flight` parity):
    /// the unacked span minus what the peer reports it has, minus the
    /// span already retransmitted from `resent` while recovering.
    /// Outside recovery the whole unacked span is the answer.
    #[must_use]
    pub fn flight_size(
        &self,
        una: Value,
        nxt: Value,
        recovering: bool,
        resent: Value,
        lost: Value,
    ) -> Size {
        // Unacked span [una, nxt): the wrapped distance una -> nxt.
        let mut outstanding = una.size(nxt);
        if !recovering {
            return outstanding;
        }
        let mut seq = resent;
        for block in &self.blocks {
            // The peer has the whole block: not outstanding.
            outstanding = Size::from_raw(
                outstanding
                    .raw()
                    .wrapping_sub(block.start.size(block.end).raw()),
            );
            // From the retransmission cursor up to the block start:
            // already retransmitted, not outstanding either.
            if block.start.greater_than(seq) {
                outstanding =
                    Size::from_raw(outstanding.raw().wrapping_sub(seq.size(block.start).raw()));
            }
            if block.end.greater_than(seq) {
                seq = block.end;
            }
        }
        // Everything past the cursor up to `lost` was retransmitted.
        if lost.greater_than(seq) {
            outstanding = Size::from_raw(outstanding.raw().wrapping_sub(seq.size(lost).raw()));
        }
        outstanding
    }
}

/// Selects the blocks for an outgoing SACK option into `out` and
/// returns how many were written (reference `sendAck` parity, RFC 2018
/// sections 3-4). The selected blocks land CONTIGUOUSLY in
/// `out[0..returned]`; the caller encodes exactly that prefix.
///
/// `held` must be sorted, non-overlapping receiver-held intervals;
/// `rcv_last` marks the sequence number of the most recently held
/// segment (the block containing it MUST go first); `stamps` reserves
/// option space for the Timestamp option, shrinking the room from
/// [`MAX_SACK_BLOCKS`] to three. `out` needs room for
/// [`MAX_SACK_BLOCKS`] entries; a shorter slice shrinks the room
/// accordingly, an empty slice selects nothing (fail-soft).
pub fn select_wire_blocks(
    held: &[SackBlock],
    rcv_last: Option<Value>,
    stamps: bool,
    out: &mut [SackBlock],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    // Room: four blocks without timestamps, three with (RFC 2018
    // section 3: 8*n + 2 <= 40, timestamps take 10 + 2 padding).
    let full_room = if stamps {
        MAX_SACK_BLOCKS - 1
    } else {
        MAX_SACK_BLOCKS
    };
    let room = full_room.min(out.len());
    // Slot 0 is reserved for the newest block; the others fill in held
    // order while room remains (reference: `n` starts at 1).
    let mut count = 1;
    let mut newest = false;
    for block in held {
        let recent = rcv_last
            .is_some_and(|last| block.start.less_than_or_equal(last) && last.less_than(block.end));
        if recent {
            out[0] = *block;
            newest = true;
        } else if count < room {
            out[count] = *block;
            count += 1;
        }
    }
    // Without an identifiable newest block the reserved slot is never
    // written and is sacrificed (reference parity quirk: the reference
    // returns the `list[1:]` view); compact the filled slots down so
    // the result stays a contiguous prefix.
    if newest {
        count
    } else {
        for i in 1..count {
            out[i - 1] = out[i];
        }
        count - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(raw: u32) -> Value {
        Value::from_raw(raw)
    }

    fn block(start: u32, end: u32) -> SackBlock {
        SackBlock {
            start: v(start),
            end: v(end),
        }
    }

    // ==================== add: basic ordering ====================

    #[test]
    fn add_single_block() {
        let mut sb = SackScoreboard::new();
        assert!(sb.is_empty());
        assert!(sb.add(v(100), v(200)));
        assert_eq!(sb.len(), 1);
        assert_eq!(sb.blocks(), &[block(100, 200)]);
    }

    #[test]
    fn add_inserts_in_serial_order() {
        let mut sb = SackScoreboard::new();
        assert!(sb.add(v(300), v(400)));
        assert!(sb.add(v(100), v(200)));
        assert!(sb.add(v(500), v(600)));
        assert_eq!(
            sb.blocks(),
            &[block(100, 200), block(300, 400), block(500, 600)]
        );
    }

    #[test]
    fn add_insertion_scan_stops_at_first_non_ending_block() {
        // The insertion walk only skips blocks that end BEFORE the new
        // start; a block starting inside [100, 350) stops the walk at
        // index 0 and the merge loop then unions all three intervals.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(350));
        sb.add(v(500), v(600));
        assert!(sb.add(v(300), v(550)));
        assert_eq!(sb.blocks(), &[block(100, 600)]);
    }

    // ==================== add: merging ====================

    #[test]
    fn add_merges_overlapping() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(200));
        assert!(sb.add(v(150), v(250)));
        assert_eq!(sb.blocks(), &[block(100, 250)]);
    }

    #[test]
    fn add_merges_adjacent() {
        // Touching intervals merge (reference condition is <=, not <).
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(200));
        assert!(sb.add(v(200), v(300)));
        assert_eq!(sb.blocks(), &[block(100, 300)]);
    }

    #[test]
    fn add_merges_contained() {
        // A block fully inside an existing one leaves it unchanged.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(400));
        assert!(sb.add(v(150), v(200)));
        assert_eq!(sb.blocks(), &[block(100, 400)]);
    }

    #[test]
    fn add_merges_spanning() {
        // A block covering several existing ones collapses them.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(150));
        sb.add(v(200), v(250));
        sb.add(v(300), v(350));
        assert!(sb.add(v(50), v(400)));
        assert_eq!(sb.blocks(), &[block(50, 400)]);
    }

    #[test]
    fn add_merges_left_and_right_neighbors() {
        // Union extends the new block on both sides.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(120));
        sb.add(v(180), v(200));
        assert!(sb.add(v(110), v(190)));
        assert_eq!(sb.blocks(), &[block(100, 200)]);
    }

    // ==================== add: rejection ====================

    #[test]
    fn add_rejects_empty_interval() {
        let mut sb = SackScoreboard::new();
        assert!(!sb.add(v(100), v(100)));
        assert!(sb.is_empty());
    }

    #[test]
    fn add_rejects_inverted_interval() {
        let mut sb = SackScoreboard::new();
        // Serially inverted: end before start.
        assert!(!sb.add(v(200), v(100)));
        assert!(sb.is_empty());
        // Rejection must not disturb existing state.
        sb.add(v(300), v(400));
        assert!(!sb.add(v(500), v(450)));
        assert_eq!(sb.blocks(), &[block(300, 400)]);
    }

    // ==================== add: wrap-around ====================

    #[test]
    fn add_orders_across_the_wrap_point() {
        // Serially, 0xffff_fff0 precedes 0x0000_0010; insertion and
        // merge must respect the circle, not the raw words.
        let mut sb = SackScoreboard::new();
        sb.add(v(0x0000_0100), v(0x0000_0200));
        assert!(sb.add(v(0xffff_fff0), v(0x0000_0050)));
        // The wrap block precedes 0x100 serially (distance 0x150).
        assert_eq!(
            sb.blocks(),
            &[
                block(0xffff_fff0, 0x0000_0050),
                block(0x0000_0100, 0x0000_0200)
            ]
        );
    }

    #[test]
    fn add_merges_across_the_wrap_point() {
        let mut sb = SackScoreboard::new();
        sb.add(v(0x0000_0000), v(0x0000_0005));
        // [0xffff_fff0, 0x10) overlaps [0, 5) on the circle.
        assert!(sb.add(v(0xffff_fff0), v(0x0000_0010)));
        assert_eq!(sb.blocks(), &[block(0xffff_fff0, 0x0000_0010)]);
    }

    // ==================== add: capacity ====================

    #[test]
    fn add_drops_non_mergeable_at_capacity() {
        let mut sb = SackScoreboard::new();
        // 1024 well-separated blocks: [0,2), [4,6), ... each new block
        // cannot merge (gap of 2 between neighbours).
        for i in 0..MAX_HELD_BLOCKS {
            let start = u32::try_from(i).unwrap() * 4;
            assert!(sb.add(v(start), v(start + 2)));
        }
        assert_eq!(sb.len(), MAX_HELD_BLOCKS);
        // One more disjoint block: dropped silently (parity).
        let beyond = u32::try_from(MAX_HELD_BLOCKS).unwrap() * 4;
        assert!(!sb.add(v(beyond), v(beyond + 2)));
        assert_eq!(sb.len(), MAX_HELD_BLOCKS);
    }

    #[test]
    fn add_merges_at_capacity_instead_of_dropping() {
        let mut sb = SackScoreboard::new();
        for i in 0..MAX_HELD_BLOCKS {
            let start = u32::try_from(i).unwrap() * 4;
            sb.add(v(start), v(start + 2));
        }
        // The last recorded block is [4094, 4096): a block starting at
        // 4095 merges instead of dropping, keeping the capacity.
        let last_start = u32::try_from(MAX_HELD_BLOCKS - 1).unwrap() * 4;
        assert!(sb.add(v(last_start + 1), v(last_start + 300)));
        assert_eq!(sb.len(), MAX_HELD_BLOCKS);
        let merged = sb.blocks()[MAX_HELD_BLOCKS - 1];
        assert_eq!(merged.start, v(last_start));
        assert_eq!(merged.end, v(last_start + 300));
    }

    // ==================== remove_acked ====================

    #[test]
    fn remove_acked_drops_blocks_at_or_below_una() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(200));
        sb.add(v(300), v(400));
        sb.add(v(500), v(600));
        sb.remove_acked(v(350));
        // [100,200) and [300,400) start at or below 350: gone.
        assert_eq!(sb.blocks(), &[block(500, 600)]);
    }

    #[test]
    fn remove_acked_drops_straddling_block_whole() {
        // Documented parity quirk: only the block START is tested, so a
        // straddling block goes whole even though its tail is still
        // unacked.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(400));
        sb.remove_acked(v(200));
        assert!(sb.is_empty());
    }

    #[test]
    fn remove_acked_keeps_blocks_above_una() {
        let mut sb = SackScoreboard::new();
        sb.add(v(400), v(500));
        sb.remove_acked(v(399));
        assert_eq!(sb.blocks(), &[block(400, 500)]);
        // Exact start equality drops (<= semantics).
        sb.remove_acked(v(400));
        assert!(sb.is_empty());
    }

    #[test]
    fn remove_acked_with_empty_board() {
        let mut sb = SackScoreboard::new();
        sb.remove_acked(v(12345));
        assert!(sb.is_empty());
    }

    // ==================== first_hole ====================

    #[test]
    fn first_hole_finds_gap_between_blocks() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(150));
        sb.add(v(200), v(300));
        // Scanning from 100: [100,150) covered, then the hole is
        // [150, 200) - capped by the next block start.
        assert_eq!(sb.first_hole(v(100), v(1000)), (v(150), v(200)));
    }

    #[test]
    fn first_hole_capped_by_lost_when_no_block_intervenes() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(150));
        // No block starts after 150: the hole runs to `lost`.
        assert_eq!(sb.first_hole(v(100), v(400)), (v(150), v(400)));
    }

    #[test]
    fn first_hole_empty_when_fully_covered() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(500));
        // Everything up to `lost` is covered: the scan advances seq past
        // lost (the block end wins), then the reference clamp sets
        // end = seq - an empty hole positioned at the scan cursor, NOT
        // at lost (parity with `hole`: `if int32(end-seq) < 0 end = seq`).
        assert_eq!(sb.first_hole(v(100), v(400)), (v(500), v(500)));
    }

    #[test]
    fn first_hole_empty_when_from_beyond_lost() {
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(200));
        // end < seq after the scan: clamped to empty.
        assert_eq!(sb.first_hole(v(500), v(300)), (v(500), v(500)));
    }

    #[test]
    fn first_hole_on_empty_board() {
        let sb = SackScoreboard::new();
        assert_eq!(sb.first_hole(v(50), v(90)), (v(50), v(90)));
    }

    #[test]
    fn first_hole_skips_blocks_below_from() {
        // Blocks entirely below `from` are skipped by the scan; the
        // hole starts at `from` itself.
        let mut sb = SackScoreboard::new();
        sb.add(v(10), v(20));
        sb.add(v(30), v(40));
        sb.add(v(60), v(70));
        assert_eq!(sb.first_hole(v(45), v(100)), (v(45), v(60)));
    }

    #[test]
    fn first_hole_advances_through_contiguous_blocks() {
        // Contiguous blocks (merged by add) behave as one span; a hole
        // starts only after the merged end.
        let mut sb = SackScoreboard::new();
        sb.add(v(100), v(150));
        sb.add(v(150), v(200));
        sb.add(v(250), v(300));
        assert_eq!(sb.first_hole(v(100), v(500)), (v(200), v(250)));
    }

    // ==================== flight_size ====================

    #[test]
    fn flight_size_outside_recovery_is_the_whole_unacked_span() {
        let sb = SackScoreboard::new();
        // No accounting at all while not recovering: the whole unacked
        // span [100, 600) = 500 bytes.
        assert_eq!(
            sb.flight_size(v(100), v(600), false, v(100), v(100)),
            v(100).size(v(600))
        );
        // Even with blocks recorded, recovery=false short-circuits.
        let mut sb = SackScoreboard::new();
        sb.add(v(200), v(300));
        assert_eq!(
            sb.flight_size(v(100), v(600), false, v(250), v(250)),
            v(100).size(v(600))
        );
    }

    #[test]
    fn flight_size_deducts_sacked_blocks() {
        let mut sb = SackScoreboard::new();
        sb.add(v(200), v(300)); // peer has [200,300): 100 bytes
        // Unacked [100,600) = 500; minus the block (100); the span from
        // the retransmission cursor (resent=100) to the block start
        // counts as retransmitted (100); the cursor advances to 300 and
        // lost=200 does not exceed it. 500 - 100 - 100 = 300.
        let flight = sb.flight_size(v(100), v(600), true, v(100), v(200));
        assert_eq!(flight.raw(), 300);
    }

    #[test]
    fn flight_size_deducts_retransmitted_span_up_to_blocks() {
        let mut sb = SackScoreboard::new();
        sb.add(v(300), v(400));
        // Unacked 500; block covers 100; from resent=150 to block
        // start 300 was retransmitted (150); lost=600 caps the tail
        // deduction at the block end path.
        // seq advances to 400 (block end > resent); lost(600) > seq(400)
        // deducts 200 more.
        let flight = sb.flight_size(v(100), v(600), true, v(150), v(600));
        // 500 - 100 (block) - 150 (resent..block start) - 200 (seq..lost)
        assert_eq!(flight.raw(), 50);
    }

    #[test]
    fn flight_size_zero_when_everything_accounted() {
        let mut sb = SackScoreboard::new();
        sb.add(v(200), v(400));
        // Unacked [100,400) = 300; block covers 200; resent=100, so the
        // [resent, block start) deduction is skipped (block start 200 >
        // seq 100 DOES deduct 100); seq advances to 400; lost=400 does
        // not exceed seq.
        // 300 - 200 (block) - 100 (resent..start) = 0.
        let flight = sb.flight_size(v(100), v(400), true, v(100), v(400));
        assert_eq!(flight.raw(), 0);
    }

    #[test]
    fn flight_size_ignores_blocks_at_or_below_resent_when_recovering() {
        // A block entirely below the retransmission cursor: the cursor
        // never moves backwards and no deduction applies for it beyond
        // the block size itself.
        let mut sb = SackScoreboard::new();
        sb.add(v(120), v(180));
        // Unacked [100,300) = 200; block 60; resent=200: block start
        // 120 is NOT > seq 200, block end 180 NOT > 200 -> seq stays;
        // lost=300 > 200 deducts 100.
        // 200 - 60 - 100 = 40.
        let flight = sb.flight_size(v(100), v(300), true, v(200), v(300));
        assert_eq!(flight.raw(), 40);
    }

    // ==================== select_wire_blocks ====================

    #[test]
    fn select_prefers_the_newest_block() {
        // RFC 2018 section 4: the block with the most recently held
        // segment goes first.
        let held = [block(100, 200), block(300, 400), block(500, 600)];
        let mut out = [block(0, 0), block(0, 0), block(0, 0), block(0, 0)];
        let n = select_wire_blocks(&held, Some(v(550)), false, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], block(500, 600));
        assert_eq!(out[1], block(100, 200));
        assert_eq!(out[2], block(300, 400));
    }

    #[test]
    fn select_caps_at_four_blocks() {
        let held = [
            block(100, 200),
            block(300, 400),
            block(500, 600),
            block(700, 800),
            block(900, 1000),
        ];
        let mut out = [block(0, 0); 4];
        // No newest marker: slot 0 sacrificed, the filled slots compact
        // down, three blocks go out.
        let n = select_wire_blocks(&held, None, false, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], block(100, 200));
        assert_eq!(out[1], block(300, 400));
        assert_eq!(out[2], block(500, 600));
    }

    #[test]
    fn select_caps_at_four_with_newest() {
        let held = [
            block(100, 200),
            block(300, 400),
            block(500, 600),
            block(700, 800),
            block(900, 1000),
        ];
        let mut out = [block(0, 0); 4];
        let n = select_wire_blocks(&held, Some(v(150)), false, &mut out);
        assert_eq!(n, 4);
        assert_eq!(out[0], block(100, 200));
        assert_eq!(out[1], block(300, 400));
        assert_eq!(out[2], block(500, 600));
        assert_eq!(out[3], block(700, 800));
    }

    #[test]
    fn select_reserves_room_for_timestamps() {
        let held = [
            block(100, 200),
            block(300, 400),
            block(500, 600),
            block(700, 800),
        ];
        let mut out = [block(0, 0); 4];
        // With timestamps: room 3; newest first + two others.
        let n = select_wire_blocks(&held, Some(v(350)), true, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], block(300, 400));
        assert_eq!(out[1], block(100, 200));
        assert_eq!(out[2], block(500, 600));
    }

    #[test]
    fn select_without_newest_sacrifices_a_slot() {
        // Reference quirk: without an identifiable newest block the
        // reserved slot 0 is dropped, so at most room-1 blocks go out.
        let held = [
            block(100, 200),
            block(300, 400),
            block(500, 600),
            block(700, 800),
        ];
        let mut out = [block(0, 0); 4];
        let n = select_wire_blocks(&held, Some(v(9999)), false, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], block(100, 200));
        assert_eq!(out[1], block(300, 400));
        assert_eq!(out[2], block(500, 600));
    }

    #[test]
    fn select_empty_held() {
        let mut out = [block(0, 0); 4];
        let n = select_wire_blocks(&[], Some(v(100)), false, &mut out);
        assert_eq!(n, 0);
    }

    #[test]
    fn select_single_block_with_newest() {
        let held = [block(100, 200)];
        let mut out = [block(0, 0); 4];
        let n = select_wire_blocks(&held, Some(v(150)), false, &mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0], block(100, 200));
    }

    #[test]
    fn select_newest_at_block_boundary() {
        // The newest marker belongs to the block containing it: end is
        // exclusive, so a marker exactly at a block end is NOT in it.
        let held = [block(100, 200), block(300, 400)];
        let mut out = [block(0, 0); 4];
        // 300 is the start of the second block: newest = second.
        let n = select_wire_blocks(&held, Some(v(300)), false, &mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0], block(300, 400));
        assert_eq!(out[1], block(100, 200));
    }

    #[test]
    fn select_shrinks_room_for_short_output() {
        // Fail-soft: a short output slice shrinks the room instead of
        // panicking.
        let held = [block(100, 200), block(300, 400), block(500, 600)];
        let mut out = [block(0, 0); 2];
        let n = select_wire_blocks(&held, Some(v(550)), false, &mut out);
        // Room clamped to 2: newest + one other, then sacrifice rule
        // does not apply (newest found).
        assert_eq!(n, 2);
        assert_eq!(out[0], block(500, 600));
        assert_eq!(out[1], block(100, 200));
    }

    #[test]
    fn select_empty_output_slice() {
        let held = [block(100, 200)];
        let mut out: [SackBlock; 0] = [];
        let n = select_wire_blocks(&held, Some(v(150)), false, &mut out);
        assert_eq!(n, 0);
    }

    #[test]
    fn select_newest_marker_in_last_held_block() {
        // The newest block arrives late in held order: earlier blocks
        // already took slots 1.., newest overwrites slot 0.
        let held = [block(100, 200), block(300, 400), block(900, 1000)];
        let mut out = [block(0, 0); 4];
        let n = select_wire_blocks(&held, Some(v(950)), false, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], block(900, 1000));
        assert_eq!(out[1], block(100, 200));
        assert_eq!(out[2], block(300, 400));
    }

    // ==================== accessors ====================

    #[test]
    fn accessors_track_state() {
        let sb = SackScoreboard::new();
        assert!(sb.is_empty());
        assert_eq!(sb.len(), 0);
        assert!(sb.blocks().is_empty());
        let mut sb = SackScoreboard::new();
        sb.add(v(1), v(2));
        assert!(!sb.is_empty());
        assert_eq!(sb.len(), 1);
    }
}
