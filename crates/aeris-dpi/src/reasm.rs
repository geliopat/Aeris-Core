//! Incremental reassembly — parity `t_reassemble` /
//! `ReasmInit`/`ReasmFeed`/`ReasmHasSpace`/`ReasmClear`
//! (zapret2 `conntrack.h:47-52` + `conntrack.c:402-446` @
//! `b2be05b5b98`).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! reassembly semantics. The reference header states the contract
//! explicitly: «this structure helps to reassemble continuous
//! packet streams. it does NOT support out-of-orders».
//!
//! Model: a session is opened with the expected message size and
//! the starting seq ([`Reassemble::new`]); each packet payload is
//! fed with its seq ([`Reassemble::feed`]). A forward gap opens a
//! hole → the session FAILS (the caller must [`Reassemble::clear`]
//! it). A backward overlap REPLACES the old bytes at the same
//! offset (the reference comment: «unix behavior»). Success means
//! exactly `size` bytes were received ([`Reassemble::is_full`]).
//!
//! Parity notes (divergences documented, D-36 discipline):
//!
//! 1. **No allocation-failure path.** The reference `ReasmInit`
//!    returns false when `malloc` fails; in Rust an allocation
//!    failure is not a recoverable value error, so [`Reassemble::new`]
//!    cannot fail and the `bool` return is dropped.
//! 2. **`ReasmResize` is NOT transcribed**: the reference declares
//!    it in `conntrack.h:115` but never defines it in any `.c` —
//!    a dead declaration (10e FACT recon).
//! 3. **`clear` keeps `seq`** (parity: `ReasmClear` frees the buffer
//!    and zeroes `size`/`size_present` but does NOT touch `seq`);
//!    a fresh session goes through `new` again.
//! 4. **Wrapping seq arithmetic kept exact**: `dseq = seq -
//!    reasm->seq` and `neg_overlap = reasm->seq - seq` are u32
//!    wraps; the gates `dseq < REASM_MAX_NEG` (gap ahead) and
//!    `neg_overlap > REASM_MAX_NEG` (overlap too big) are
//!    transcribed literally, quirks included (e.g. a forward jump
//!    ≥ `REASM_MAX_NEG` passes the first gate — the second gate
//!    then sees the wrapped small `neg_overlap`).
//! 5. **Buffer size is caller-chosen** (parity: the reference
//!    caller in desync.c sizes the malloc); this module does not
//!    impose `RECONSTRUCT_MAX_SIZE`.

/// Max tolerated backward overlap / minimum forward-gap failure
/// window (parity `REASM_MAX_NEG`, conntrack.c:417).
pub const REASM_MAX_NEG: u32 = 0x0010_0000;

/// A reassembly session — parity `t_reassemble`.
#[derive(Debug, Clone, Default)]
pub struct Reassemble {
    buf: Vec<u8>,
    /// Expected message size (parity `size`; 0 = empty session).
    size: usize,
    /// Bytes stored so far (parity `size_present`).
    size_present: usize,
    /// Current seq — the position the NEXT in-order byte lands on
    /// (parity `seq`).
    seq: u32,
}

impl Reassemble {
    /// Open a session — parity `ReasmInit(size_requested, seq_start)`
    /// (divergence 1: cannot fail).
    pub fn new(size_requested: usize, seq_start: u32) -> Self {
        Self {
            buf: vec![0u8; size_requested],
            size: size_requested,
            size_present: 0,
            seq: seq_start,
        }
    }

    /// Destroy the session content — parity `ReasmClear`
    /// (divergence 3: `seq` survives, exactly like the reference).
    pub fn clear(&mut self) {
        self.buf.clear();
        self.size = 0;
        self.size_present = 0;
    }

    /// Feed a payload chunk — parity `ReasmFeed` (conntrack.c:418).
    ///
    /// `false` means the session FAILED (gap about to appear, or
    /// overlap too big, or buffer overflow) — the caller must
    /// [`Reassemble::clear`] it. `true` covers both a successful
    /// advance and the «everything is before the starting pos»
    /// no-op (parity :429).
    pub fn feed(&mut self, seq: u32, payload: &[u8]) -> bool {
        let len = payload.len();
        // Gap-ahead gate (parity :420-422): a forward jump smaller
        // than REASM_MAX_NEG would open a hole -> fail. A jump of
        // zero is the in-order case; a jump >= REASM_MAX_NEG wraps
        // past the gate (quirk 4).
        let dseq = seq.wrapping_sub(self.seq);
        if dseq != 0 && dseq < REASM_MAX_NEG {
            return false;
        }
        // Backward overlap: how far `seq` trails the current pos.
        let neg_overlap = self.seq.wrapping_sub(seq);
        if neg_overlap > REASM_MAX_NEG {
            return false; // too big minus (parity :423-425)
        }
        // Bytes of this chunk that fall entirely before the stored
        // prefix (parity :427-429). The reference mixes uint32
        // (neg_overlap) with size_t (szignore); in usize arithmetic
        // the promotion is exact and szignore <= neg_overlap always.
        let present = self.size_present;
        let neg_overlap_us = neg_overlap as usize;
        let szignore = neg_overlap_us.saturating_sub(present);
        if szignore >= len {
            return true; // everything is before the starting pos
        }
        let szcopy = len - szignore;
        let neg = neg_overlap_us - szignore;
        // Overflow gate (parity :432-433). No underflow: after the
        // szignore adjustment `neg <= present` always.
        if present - neg + szcopy > self.size {
            return false; // buffer overflow
        }
        // Overlapping data replaces old bytes — unix behavior
        // (parity :434-435).
        let dst = present - neg;
        self.buf[dst..dst + szcopy].copy_from_slice(&payload[szignore..]);
        // The position advances only past the replaced prefix
        // (parity :436-440).
        if szcopy > neg {
            let adv = szcopy - neg;
            self.size_present += adv;
            self.seq = self.seq.wrapping_add(adv as u32);
        }
        true
    }

    /// Whether `len` more bytes fit the session — parity
    /// `ReasmHasSpace`.
    #[inline]
    pub fn has_space(&self, len: usize) -> bool {
        self.size_present + len <= self.size
    }

    /// Whether the session was opened with a size — parity
    /// `ReasmIsEmpty` (the reference checks `size == 0`).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Whether exactly the expected size was received — parity
    /// `ReasmIsFull`.
    #[inline]
    pub fn is_full(&self) -> bool {
        !self.is_empty() && self.size_present == self.size
    }

    /// The received bytes so far (parity: the caller knows the
    /// message size; on [`Reassemble::is_full`] this is the whole
    /// message).
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.size_present]
    }

    /// Current seq (parity `seq`).
    #[inline]
    pub fn seq(&self) -> u32 {
        self.seq
    }

    /// Expected message size (parity `size`).
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Bytes stored so far (parity `size_present`).
    #[inline]
    pub fn size_present(&self) -> usize {
        self.size_present
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_feed_fills_session() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abcde"));
        assert!(r.feed(1005, b"fghij"));
        assert!(r.is_full());
        assert_eq!(r.bytes(), b"abcdefghij");
        assert_eq!(r.seq(), 1010);
        assert_eq!(r.size_present(), 10);
    }

    #[test]
    fn forward_gap_fails_session() {
        let mut r = Reassemble::new(100, 1000);
        assert!(r.feed(1000, b"ab"));
        // Forward jump of 5 bytes opens a hole -> fail (parity
        // :420-422).
        assert!(!r.feed(1007, b"cd"));
    }

    #[test]
    fn forward_jump_beyond_max_neg_fails_second_gate() {
        // Quirk 4 transcription: dseq >= REASM_MAX_NEG passes the
        // first gate, but the wrapped neg_overlap then exceeds
        // REASM_MAX_NEG and the second gate fails.
        let mut r = Reassemble::new(16, 100);
        let far = 100u32.wrapping_add(REASM_MAX_NEG + 1);
        // neg_overlap = 100 - far wraps to 2^32 - (MAX_NEG+1),
        // which is > MAX_NEG → fail (parity :423-425).
        assert!(!r.feed(far, b"xy"));
    }

    #[test]
    fn backward_overlap_replaces_unix_style() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abcdef"));
        // Overlap of 3 bytes at seq 1003: replaces "def".
        assert!(r.feed(1003, b"XYZ"));
        assert_eq!(r.bytes(), b"abcXYZ");
        assert_eq!(r.size_present(), 6); // no advance (fully replaced)
        assert_eq!(r.seq(), 1006);
    }

    #[test]
    fn overlap_past_end_advances() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abc"));
        // seq 1002, payload 5: neg_overlap=1 replaces "c", 4 bytes
        // extend: present 3+4=7, seq 1003+4=1007.
        assert!(r.feed(1002, b"defff"));
        assert_eq!(r.bytes(), b"abdefff");
        assert_eq!(r.size_present(), 7);
        assert_eq!(r.seq(), 1007);
    }

    #[test]
    fn chunk_fully_before_start_is_noop_true() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abcd"));
        // seq 998 with 2 bytes: szignore covers everything.
        assert!(r.feed(998, b"xy"));
        assert_eq!(r.bytes(), b"abcd");
        assert_eq!(r.seq(), 1004);
    }

    #[test]
    fn chunk_partly_before_start() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abcd"));
        // seq 998, payload "xyZZ": neg_overlap=6 > present=4 →
        // szignore=2 skips "xy"; "ZZ" replaces "ab" at offset 0;
        // szcopy(2) <= adjusted neg_overlap(4) → NO advance
        // (parity :436: the condition is strict >).
        assert!(r.feed(998, b"xyZZ"));
        assert_eq!(r.bytes(), b"ZZcd");
        assert_eq!(r.size_present(), 4);
        assert_eq!(r.seq(), 1004);
    }

    #[test]
    fn overflow_fails() {
        let mut r = Reassemble::new(4, 1000);
        assert!(!r.feed(1000, b"abcdef"));
    }

    #[test]
    fn overlap_beyond_max_neg_fails() {
        let mut r = Reassemble::new(100, 1000);
        // seq trails by more than REASM_MAX_NEG.
        let far_back = 1000u32.wrapping_sub(REASM_MAX_NEG + 1);
        assert!(!r.feed(far_back, b"xy"));
    }

    #[test]
    fn seq_wraparound_continuity() {
        let mut r = Reassemble::new(64, u32::MAX - 15);
        // 32 bytes ending exactly at the wrap: seq becomes
        // (MAX-15) + 32 = 16 after the wrap.
        assert!(r.feed(u32::MAX - 15, &[0xA5u8; 32]));
        assert_eq!(r.seq(), 16);
        // Next chunk starts exactly at the wrapped position.
        assert!(r.feed(16, &[0x5Au8; 10]));
        assert_eq!(r.seq(), 26);
        assert_eq!(r.size_present(), 42);
    }

    #[test]
    fn has_space_and_state_predicates() {
        let mut r = Reassemble::new(4, 0);
        assert!(r.has_space(4));
        assert!(!r.has_space(5));
        assert!(!r.is_empty());
        assert!(!r.is_full());
        assert!(r.feed(0, b"ab"));
        assert!(r.has_space(2));
        assert!(!r.has_space(3));
        assert!(r.feed(2, b"cd"));
        assert!(r.is_full());
        // Empty session (size 0): parity ReasmIsEmpty.
        let e = Reassemble::new(0, 5);
        assert!(e.is_empty());
        assert!(!e.is_full());
    }

    #[test]
    fn clear_resets_content_keeps_seq() {
        let mut r = Reassemble::new(10, 1000);
        assert!(r.feed(1000, b"abcd"));
        r.clear();
        assert!(r.is_empty()); // size == 0 (parity)
        assert_eq!(r.size_present(), 0);
        assert_eq!(r.seq(), 1004); // seq survives (parity :402-407)
        assert!(r.bytes().is_empty());
    }
}
