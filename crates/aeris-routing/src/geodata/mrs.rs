//! MRS rule-set payloads: the zstd envelope and the succinct bodies
//! (stage 8, sub-item 3, slice C).
//!
//! Reference parity anchors (Mihomo v1.19.35, `af0c8cd6`):
//! - `rules/provider/mrs_reader.go` — the envelope: zstd stream, the
//!   `MRS\x01` magic, the behavior byte, the entry count and the reserved
//!   extra block;
//! - `component/trie/domain_set.go` + `domain_set_bin.go` — the domain
//!   body: version byte, the `leaves`/`labelBitmap`/`labels` succinct
//!   arrays and the `keys` traversal that enumerates stored patterns;
//! - `component/cidr/ipcidr_set_bin.go` — the IP body: version byte and
//!   inclusive `from`/`to` address pairs (16-byte big-endian, unmapped on
//!   read);
//! - `constant/provider/interface.go` — the behavior byte values.
//!
//! Clean room per D-26/D-40: no reference code is copied; the format is
//! re-derived from the reference semantics and the RFC 8878 decoder in
//! [`crate::geodata::zstd`].
//!
//! Aeris posture (D-35 fail-closed): every length is bounds-checked
//! against the remaining decoded bytes before allocation, the succinct
//! structure is validated against the writer invariants (exact bitmap
//! word count, exact boundary-bit population, zero high bits), the key
//! traversal carries a visited-per-node guard, a depth cap, an output
//! byte cap and a pattern count cap, and negative envelope counts are
//! rejected. The reference
//! would panic or walk arbitrarily on inputs violating those invariants;
//! realistic writer-produced files satisfy them exactly (oracle-checked).
//!
//! The domain body yields the *internal* reversed storage keys verbatim;
//! the reference `Foreach` conversion (strip one trailing `+` marker,
//! reverse back to domain order) and pattern validation are the caller's
//! job (`provider.rs`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::geodata::zstd::{self, ZstdError};

/// Envelope magic (`MRSv1`).
pub const MRS_MAGIC: [u8; 4] = *b"MRS\x01";

/// Behavior byte values (reference `RuleBehavior.Byte()`).
pub const BEHAVIOR_DOMAIN: u8 = 0;
/// Behavior byte value for IP CIDR sets.
pub const BEHAVIOR_IPCIDR: u8 = 1;
/// Behavior byte value for classical rule sets. The reference has no MRS
/// representation for classical providers (`ErrInvalidFormat`).
pub const BEHAVIOR_CLASSICAL: u8 = 2;

/// Hard cap on the decoded size of one MRS payload. Real rule sets are
/// far below this; the cap bounds hostile-input work (D-35). The
/// reference imposes no cap (documented divergence).
const MAX_MRS_DECODED: usize = 64 * 1024 * 1024;

/// Cap on the total reconstructed pattern bytes emitted by one domain
/// body. Real domains are <= 253 bytes; the sum over a realistic rule
/// set stays far below the cap (D-35).
const MAX_MRS_PATTERN_BYTES: usize = 64 * 1024 * 1024;

/// Cap on the number of patterns one domain body may emit. The byte cap
/// alone does not bound the per-pattern vector overhead of a hostile
/// structure with millions of tiny keys; realistic domain rule sets stay
/// far below this (D-35). The reference imposes no cap (documented
/// divergence).
const MAX_MRS_PATTERN_COUNT: usize = 1 << 22;

/// Trie traversal depth cap. Real domains never approach it; a deeper
/// structure is corrupt (D-35).
const MAX_MRS_TRIE_DEPTH: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Typed failure taxonomy for MRS decoding.
///
/// Every variant maps to a distinct failure class so callers (and the C3
/// oracle verification) can compare taxonomies precisely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MrsError {
    /// The zstd frame could not be decoded (carries the frame taxonomy).
    CorruptFrame(ZstdError),
    /// Envelope magic bytes mismatch.
    InvalidMagic,
    /// Envelope behavior byte does not match the requested behavior.
    BehaviorMismatch,
    /// Classical behavior has no MRS representation (reference
    /// `ErrInvalidFormat`: the classical strategy is not an MRS strategy).
    ClassicalBehavior,
    /// Negative entry count (Aeris fail-closed divergence: the reference
    /// would carry the negative count into `Count()`).
    NegativeCount,
    /// Negative reserved extra-block length.
    NegativeLength,
    /// Input ended in the middle of a required structure (envelope field
    /// or body array).
    Truncated,
    /// Body format violation: bad version, zero length field, succinct
    /// structure inconsistent with the writer invariants, traversal guard
    /// tripped, or reconstructed pattern output over the cap.
    InvalidBody,
}

impl fmt::Display for MrsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptFrame(_) => f.write_str("mrs payload zstd frame is corrupt"),
            Self::InvalidMagic => f.write_str("mrs envelope magic bytes are invalid"),
            Self::BehaviorMismatch => f.write_str("mrs envelope behavior byte does not match"),
            Self::ClassicalBehavior => {
                f.write_str("mrs format has no classical behavior representation")
            }
            Self::NegativeCount => f.write_str("mrs envelope entry count is negative"),
            Self::NegativeLength => f.write_str("mrs envelope extra length is negative"),
            Self::Truncated => f.write_str("mrs payload ended mid-structure"),
            Self::InvalidBody => f.write_str("mrs body format is invalid"),
        }
    }
}

impl std::error::Error for MrsError {}

// ---------------------------------------------------------------------------
// Decoded payload
// ---------------------------------------------------------------------------

/// One decoded MRS body, dispatched by behavior byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrsBody {
    /// Domain set: internal reversed storage keys in `keys()` traversal
    /// order. Bytes are the stored labels verbatim; the `Foreach`
    /// conversion and validation are the caller's job.
    DomainPatterns(Vec<Vec<u8>>),
    /// IP CIDR set: inclusive `from`/`to` ranges with unmapped addresses.
    /// Invalid ranges (mixed families, `from > to`) are kept verbatim —
    /// the reference keeps them too and they simply never match.
    IpRanges(Vec<(IpAddr, IpAddr)>),
}

/// A fully decoded MRS payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MrsDecoded {
    /// Envelope entry count (reference `FromMrs(reader, int(count))`).
    pub count: i64,
    /// Decoded body.
    pub body: MrsBody,
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

/// Decodes one MRS payload for the given behavior byte.
///
/// Reference `rulesMrsParse` parity: zstd stream decode, magic, behavior
/// byte, entry count, reserved extra block, then the behavior-specific
/// body. Trailing decoded bytes after the body are ignored (the reference
/// never drains the stream).
pub fn decode_mrs(payload: &[u8], expected_behavior: u8) -> Result<MrsDecoded, MrsError> {
    let frame = zstd::decode_frame(payload, MAX_MRS_DECODED).map_err(MrsError::CorruptFrame)?;
    let mut cur = Cursor::new(&frame.content);

    // header
    let mut magic = [0u8; 4];
    cur.read_exact(&mut magic)?;
    if magic != MRS_MAGIC {
        return Err(MrsError::InvalidMagic);
    }

    // behavior
    let behavior = cur.read_u8()?;
    if behavior != expected_behavior {
        return Err(MrsError::BehaviorMismatch);
    }

    // count (Aeris divergence: negative counts fail closed)
    let count = cur.read_i64_be()?;
    if count < 0 {
        return Err(MrsError::NegativeCount);
    }

    // extra (reserved for future using)
    let length = cur.read_i64_be()?;
    if length < 0 {
        return Err(MrsError::NegativeLength);
    }
    if length > 0 {
        let n = usize::try_from(length).map_err(|_| MrsError::Truncated)?;
        cur.skip(n)?;
    }

    // body
    let body = match expected_behavior {
        BEHAVIOR_DOMAIN => MrsBody::DomainPatterns(read_domain_set(cur.remaining())?),
        BEHAVIOR_IPCIDR => MrsBody::IpRanges(read_ip_cidr_set(cur.remaining())?),
        // The provider gates classical behavior before calling; any other
        // byte value fails closed.
        _ => return Err(MrsError::InvalidBody),
    };
    Ok(MrsDecoded { count, body })
}

// ---------------------------------------------------------------------------
// Byte cursor
// ---------------------------------------------------------------------------

/// Bounds-checked big-endian cursor over the decoded body.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn read_u8(&mut self) -> Result<u8, MrsError> {
        let byte = *self.data.get(self.pos).ok_or(MrsError::Truncated)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), MrsError> {
        let end = self.pos.checked_add(out.len()).ok_or(MrsError::Truncated)?;
        let slice = self.data.get(self.pos..end).ok_or(MrsError::Truncated)?;
        out.copy_from_slice(slice);
        self.pos = end;
        Ok(())
    }

    fn read_i64_be(&mut self) -> Result<i64, MrsError> {
        let mut buf = [0u8; 8];
        self.read_exact(&mut buf)?;
        Ok(i64::from_be_bytes(buf))
    }

    /// Reads `count` big-endian u64 values; `count` must fit the remaining
    /// bytes (each value needs 8 bytes) before allocation.
    fn read_u64_array(&mut self, count: usize) -> Result<Vec<u64>, MrsError> {
        let bytes = count.checked_mul(8).ok_or(MrsError::Truncated)?;
        if bytes > self.remaining().len() {
            return Err(MrsError::Truncated);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let mut buf = [0u8; 8];
            self.read_exact(&mut buf)?;
            out.push(u64::from_be_bytes(buf));
        }
        Ok(out)
    }

    fn skip(&mut self, n: usize) -> Result<(), MrsError> {
        let end = self.pos.checked_add(n).ok_or(MrsError::Truncated)?;
        if end > self.data.len() {
            return Err(MrsError::Truncated);
        }
        self.pos = end;
        Ok(())
    }
}

/// Reads an array length field: big-endian i64, must be >= 1 (reference
/// `length < 1` rejection).
fn read_array_length(cur: &mut Cursor<'_>) -> Result<usize, MrsError> {
    let length = cur.read_i64_be()?;
    if length < 1 {
        return Err(MrsError::InvalidBody);
    }
    usize::try_from(length).map_err(|_| MrsError::Truncated)
}

// ---------------------------------------------------------------------------
// Domain set body
// ---------------------------------------------------------------------------

/// Reads the succinct domain-set body and enumerates its internal keys.
///
/// Reference `ReadDomainSetBin` + `keys` parity with Aeris fail-closed
/// validation of the writer invariants (see module docs).
fn read_domain_set(data: &[u8]) -> Result<Vec<Vec<u8>>, MrsError> {
    let mut cur = Cursor::new(data);

    // version
    if cur.read_u8()? != 1 {
        return Err(MrsError::InvalidBody);
    }

    // leaves
    let leaves_count = read_array_length(&mut cur)?;
    let leaves = cur.read_u64_array(leaves_count)?;

    // labelBitmap
    let bitmap_count = read_array_length(&mut cur)?;
    let bitmap = cur.read_u64_array(bitmap_count)?;

    // labels
    let labels_count = read_array_length(&mut cur)?;
    if labels_count > cur.remaining().len() {
        return Err(MrsError::Truncated);
    }
    let labels = cur.remaining()[..labels_count].to_vec();
    cur.skip(labels_count)?;

    validate_and_enumerate(&leaves, &bitmap, &labels)
}

/// Validates the succinct structure against the writer invariants and
/// enumerates the stored keys (reference `keys` traversal parity).
///
/// Writer invariants (reference `buildDomainSet` + `setBit`):
/// - nodes = labels.len() + 1 (every edge targets exactly one node, the
///   root has no incoming edge);
/// - labelBitmap logical bit count = 2*nodes - 1, encoded in exactly
///   ceil(bits/64) words, with zero high bits in the last word;
/// - boundary (one) bits = nodes; child (zero) bits = labels.len();
/// - leaves has enough words to address every node.
fn validate_and_enumerate(
    leaves: &[u64],
    bitmap: &[u64],
    labels: &[u8],
) -> Result<Vec<Vec<u8>>, MrsError> {
    let nodes = labels.len() + 1;
    let logical_bits = 2 * labels.len() + 1;
    let required_words = logical_bits.div_ceil(64);

    // Exact word count and boundary population.
    if bitmap.len() != required_words {
        return Err(MrsError::InvalidBody);
    }
    let mut ones = 0u64;
    for word in bitmap {
        ones += word.count_ones() as u64;
    }
    if ones as usize != nodes {
        return Err(MrsError::InvalidBody);
    }
    // High bits of the last word beyond the logical length must be zero.
    let remainder = logical_bits % 64;
    if remainder != 0 {
        let last = bitmap[bitmap.len() - 1];
        if last >> remainder as u64 != 0 {
            return Err(MrsError::InvalidBody);
        }
    }
    // Leaves must address every node.
    let leaves_words = nodes.div_ceil(64);
    if leaves.len() < leaves_words {
        return Err(MrsError::InvalidBody);
    }

    let index = BitIndex::new(bitmap);
    let mut visited = vec![false; nodes];
    let mut current_key: Vec<u8> = Vec::new();
    let mut emitted_bytes = 0usize;
    let mut out: Vec<Vec<u8>> = Vec::new();

    // Iterative DFS mirroring the reference recursion. A frame carries the
    // node, the current bit and the key length to restore when the frame
    // completes: the incoming edge label is popped together with the
    // frame's own labels (reference `traverse` pops one label per child
    // after the recursive call returns).
    struct Frame {
        node: usize,
        bm: usize,
        restore: usize,
    }

    // Root frame.
    visited[0] = true;
    if index.get(leaves, 0).ok_or(MrsError::InvalidBody)? {
        out.push(current_key.clone());
    }
    let mut stack: Vec<Frame> = vec![Frame {
        node: 0,
        bm: 0,
        restore: 0,
    }];

    while !stack.is_empty() {
        let top = stack.len() - 1;
        let node = stack[top].node;
        let bm = stack[top].bm;

        let bit = index.get(bitmap, bm).ok_or(MrsError::InvalidBody)?;
        if bit {
            // Node boundary: the frame is complete. Pop and restore the
            // key length (the incoming edge label leaves together with
            // the frame's own labels).
            let frame = stack.pop().expect("frame on stack");
            current_key.truncate(frame.restore);
            continue;
        }

        // Edge label: labels[bm - node] (reference parity).
        let label_pos = bm.checked_sub(node).ok_or(MrsError::InvalidBody)?;
        let label = *labels.get(label_pos).ok_or(MrsError::InvalidBody)?;
        current_key.push(label);

        // nextNodeId = countZeros(labelBitmap, bm+1)
        let next_node = bm + 1 - index.ones_before(bitmap, bm + 1) as usize;
        // Defensive validation: isolating this branch needs a crafted
        // bitmap that trips the label-bounds or select guards below first
        // (the edge position must stay inside `labels` while the computed
        // child escapes the node range). Kept fail-closed for malformed
        // bodies; the reachable corruption shapes are covered above.
        if next_node == 0 || next_node >= nodes {
            return Err(MrsError::InvalidBody);
        }
        // nextBmIdx = selectIthOne(labelBitmap, nextNodeId-1) + 1
        let next_bm = index
            .select(bitmap, (next_node as u64) - 1)?
            .checked_add(1)
            .ok_or(MrsError::InvalidBody)?;
        if visited[next_node] {
            // A valid trie is a tree: every node has one incoming
            // edge and is visited once. Defensive validation: reaching a
            // revisit needs a bitmap whose two edge ranks collapse onto
            // one node without tripping the guards above first.
            return Err(MrsError::InvalidBody);
        }
        if stack.len() >= MAX_MRS_TRIE_DEPTH {
            return Err(MrsError::InvalidBody);
        }
        visited[next_node] = true;

        // Descend: the parent resumes after this edge on its next visit;
        // the child frame restores the key length to before the edge
        // label.
        stack[top].bm = bm + 1;
        stack.push(Frame {
            node: next_node,
            bm: next_bm,
            restore: current_key.len() - 1,
        });
        if index.get(leaves, next_node).ok_or(MrsError::InvalidBody)? {
            // The root push above is a single empty key and cannot hit
            // the count cap; only the descent emits accumulate. The caps
            // guard against decompression-bomb-shaped bodies: reaching
            // them needs millions of leaves (or 64 MiB of pattern bytes),
            // disproportionate for a unit test — fail-closed by design.
            if out.len() >= MAX_MRS_PATTERN_COUNT {
                return Err(MrsError::InvalidBody);
            }
            emitted_bytes += current_key.len();
            if emitted_bytes > MAX_MRS_PATTERN_BYTES {
                return Err(MrsError::InvalidBody);
            }
            out.push(current_key.clone());
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Rank / select over the bitmap words
// ---------------------------------------------------------------------------

/// Rank/select support over 64-bit bitmap words (reference
/// `bitmap.IndexSelect32R64` semantics, reimplemented): rank counts set
/// bits strictly before a position, select returns the position of the
/// j-th set bit (0-based).
struct BitIndex {
    /// Cumulative set-bit counts: `cum[w]` = ones in words `0..w`.
    cum: Vec<u64>,
}

impl BitIndex {
    fn new(bitmap: &[u64]) -> Self {
        let mut cum = Vec::with_capacity(bitmap.len() + 1);
        let mut total = 0u64;
        cum.push(0u64);
        for word in bitmap {
            total += word.count_ones() as u64;
            cum.push(total);
        }
        Self { cum }
    }

    /// Number of set bits strictly before position `i`.
    fn ones_before(&self, bitmap: &[u64], i: usize) -> u64 {
        let word = i / 64;
        let bit = i % 64;
        let mut ones = self.cum[word.min(self.cum.len() - 1)];
        if word < bitmap.len() && bit > 0 {
            let mask = !0u64 >> (64 - bit);
            ones += (bitmap[word] & mask).count_ones() as u64;
        }
        ones
    }

    /// Bit at position `i`; `None` past the end of the words.
    fn get(&self, bitmap: &[u64], i: usize) -> Option<bool> {
        let word = bitmap.get(i / 64)?;
        Some(word >> (i % 64) & 1 != 0)
    }

    /// Position of the j-th set bit (0-based); `None` when past the last
    /// set bit.
    fn select(&self, bitmap: &[u64], j: u64) -> Result<usize, MrsError> {
        let total = *self.cum.last().expect("cum non-empty");
        if j >= total {
            return Err(MrsError::InvalidBody);
        }
        // First word whose cumulative end exceeds j.
        let word = self.cum.partition_point(|&c| c <= j) - 1;
        let within = j - self.cum[word];
        let mut seen = 0u64;
        for bit in 0..64 {
            if bitmap[word] >> bit & 1 != 0 {
                if seen == within {
                    return Ok(word * 64 + bit);
                }
                seen += 1;
            }
        }
        // J (defensive, unreachable): `cum` is derived from the bitmap at
        // build time, so whenever `j < total` the selected word holds
        // more than `within` set bits and the loop always finds it.
        Err(MrsError::InvalidBody)
    }
}

// ---------------------------------------------------------------------------
// IP CIDR set body
// ---------------------------------------------------------------------------

/// Reads the IP CIDR-set body: version byte plus inclusive from/to pairs.
///
/// Reference `ReadIpCidrSet` parity: 16-byte big-endian addresses,
/// `netip.AddrFrom16(...).Unmap()` semantics (IPv4-mapped forms become
/// plain IPv4). Invalid ranges are kept verbatim (the reference keeps
/// them; `Contains` reports false).
fn read_ip_cidr_set(data: &[u8]) -> Result<Vec<(IpAddr, IpAddr)>, MrsError> {
    let mut cur = Cursor::new(data);

    // version
    if cur.read_u8()? != 1 {
        return Err(MrsError::InvalidBody);
    }

    // rr
    let count = read_array_length(&mut cur)?;
    if count
        .checked_mul(32)
        .is_none_or(|bytes| bytes > cur.remaining().len())
    {
        return Err(MrsError::Truncated);
    }
    let mut ranges = Vec::with_capacity(count);
    for _ in 0..count {
        let mut from_bytes = [0u8; 16];
        cur.read_exact(&mut from_bytes)?;
        let mut to_bytes = [0u8; 16];
        cur.read_exact(&mut to_bytes)?;
        ranges.push((addr_from_16_unmap(from_bytes), addr_from_16_unmap(to_bytes)));
    }
    Ok(ranges)
}

/// `netip.AddrFrom16(bytes).Unmap()` parity: an IPv4-mapped address
/// (`::ffff:a.b.c.d`, i.e. ten zero bytes then `ff ff`) becomes its plain
/// IPv4 form; everything else stays IPv6. `AddrFrom16` always yields a
/// valid address (even all-zero bytes become `::`), so the result is
/// always valid.
fn addr_from_16_unmap(bytes: [u8; 16]) -> IpAddr {
    if bytes[..10].iter().all(|&b| b == 0) && bytes[10] == 0xff && bytes[11] == 0xff {
        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(bytes))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Frame construction helpers (raw blocks; small bodies) --------------

    fn raw_block(last: bool, data: &[u8]) -> Vec<u8> {
        let bh = (last as u32) | ((data.len() as u32) << 3);
        let mut out = vec![bh as u8, (bh >> 8) as u8, (bh >> 16) as u8];
        out.extend_from_slice(data);
        out
    }

    /// Magic + FHD(no flags) + 1 KiB window descriptor + blocks.
    fn plain_frame(blocks: &[Vec<u8>]) -> Vec<u8> {
        frame_with_window(0x00, blocks)
    }

    /// Same as [`plain_frame`] but with an explicit window-descriptor byte
    /// (`window_log = 10 + (wd >> 3)`); large raw blocks need a window at
    /// least as big as the block cap the decoder applies.
    fn frame_with_window(wd: u8, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&zstd::FRAME_MAGIC);
        frame.push(0x00);
        frame.push(wd);
        for b in blocks {
            frame.extend_from_slice(b);
        }
        frame
    }

    fn envelope(behavior: u8, count: i64, extra: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MRS_MAGIC);
        out.push(behavior);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&(extra.len() as i64).to_be_bytes());
        out.extend_from_slice(extra);
        out.extend_from_slice(body);
        out
    }

    fn mrs_payload(behavior: u8, count: i64, body: &[u8]) -> Vec<u8> {
        let content = envelope(behavior, count, &[], body);
        plain_frame(&[raw_block(true, &content)])
    }

    // -- Test-only succinct builder (reference `buildDomainSet` parity) -----

    /// Builds the succinct arrays from reversed internal keys, mirroring
    /// the reference construction (sort, compact, BFS). Test oracle only.
    fn build_set(keys: &[Vec<u8>]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
        let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
        sorted.sort();
        sorted.dedup();

        let mut leaves = vec![0u64];
        let mut bitmap = vec![0u64];
        let mut labels: Vec<u8> = Vec::new();

        let set_bit = |bm: &mut Vec<u64>, i: usize, v: u64| {
            while i / 64 >= bm.len() {
                bm.push(0);
            }
            bm[i / 64] |= v << (i % 64);
        };

        let mut node_id = 0usize;
        let mut queue: Vec<(usize, usize)> = vec![(0, sorted.len())];
        let mut l_idx = 0usize;
        let mut col = 0usize;
        while !queue.is_empty() {
            let mut next: Vec<(usize, usize)> = Vec::new();
            for &(s, e) in &queue {
                let mut s = s;
                if col == sorted[s].len() {
                    set_bit(&mut leaves, node_id, 1);
                    s += 1;
                }
                let mut j = s;
                while j < e {
                    let frm = j;
                    while j < e && sorted[j][col] == sorted[frm][col] {
                        j += 1;
                    }
                    next.push((frm, j));
                    labels.push(sorted[frm][col]);
                    set_bit(&mut bitmap, l_idx, 0);
                    l_idx += 1;
                }
                set_bit(&mut bitmap, l_idx, 1);
                l_idx += 1;
                node_id += 1;
            }
            queue = next;
            col += 1;
        }
        (leaves, bitmap, labels)
    }

    fn domain_body(keys: &[Vec<u8>]) -> Vec<u8> {
        let (leaves, bitmap, labels) = build_set(keys);
        let mut body = vec![1u8];
        body.extend_from_slice(&(leaves.len() as i64).to_be_bytes());
        for w in &leaves {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for w in &bitmap {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(&labels);
        body
    }

    fn ip_body(ranges: &[(IpAddr, IpAddr)]) -> Vec<u8> {
        let as16 = |ip: IpAddr| -> [u8; 16] {
            match ip {
                IpAddr::V4(v4) => {
                    let mut b = [0u8; 16];
                    b[10] = 0xff;
                    b[11] = 0xff;
                    b[12..].copy_from_slice(&v4.octets());
                    b
                }
                IpAddr::V6(v6) => v6.octets(),
            }
        };
        let mut body = vec![1u8];
        body.extend_from_slice(&(ranges.len() as i64).to_be_bytes());
        for (from, to) in ranges {
            body.extend_from_slice(&as16(*from));
            body.extend_from_slice(&as16(*to));
        }
        body
    }

    fn rev(domain: &str) -> Vec<u8> {
        domain.bytes().rev().collect()
    }

    // -- Happy paths ---------------------------------------------------------

    #[test]
    fn domain_set_single_key_hand_traced() {
        // {"a.com"} — hand-traced succinct structure (independent of the
        // test builder): reversed key "moc.a", 6 nodes. Each node emits
        // one child (zero) bit then its boundary (one) bit; node 5 is the
        // terminal of the single key:
        //   bits 0..10 = [0,1, 0,1, 0,1, 0,1, 0,1, 1] = 0x6AA,
        //   leaf bit at node 5, labels "moc.a".
        let leaves = [1u64 << 5];
        let bitmap = [0x6AAu64];
        let labels = b"moc.a".to_vec();
        assert_eq!(bitmap[0].count_ones(), 6); // nodes = labels + 1

        let mut body = vec![1u8];
        body.extend_from_slice(&1i64.to_be_bytes());
        body.extend_from_slice(&leaves[0].to_be_bytes());
        body.extend_from_slice(&1i64.to_be_bytes());
        body.extend_from_slice(&bitmap[0].to_be_bytes());
        body.extend_from_slice(&5i64.to_be_bytes());
        body.extend_from_slice(&labels);

        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).unwrap();
        assert_eq!(decoded.count, 1);
        assert_eq!(decoded.body, MrsBody::DomainPatterns(vec![rev("a.com")]));
    }

    #[test]
    fn domain_set_wildcard_and_suffix_roundtrip() {
        // Reference builder semantics for the pattern set:
        //   "*.example.com" -> key "moc.elpmaxe.*"
        //   "example.com"   -> key "moc.elpmaxe"
        //   ".example.com"  -> stored via the "+" shorthand, but any key
        //                      enumerating back to ".example.com" works
        //                      for the reader (it returns raw keys).
        let keys = vec![
            rev("*.example.com"),
            rev("example.com"),
            rev(".example.com"),
        ];
        let body = domain_body(&keys);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 3, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).unwrap();
        assert_eq!(decoded.count, 3);
        // Sorted reversed keys: "moc.elpmaxe" < "moc.elpmaxe." <
        // "moc.elpmaxe.*"; the exact key terminates at the shared node,
        // then the '.' edge leads to the suffix key's node, then the
        // '*' edge to the wildcard key's node.
        let MrsBody::DomainPatterns(patterns) = decoded.body else {
            panic!("domain body expected");
        };
        assert_eq!(
            patterns,
            vec![
                rev("example.com"),
                rev(".example.com"),
                rev("*.example.com")
            ]
        );
    }

    #[test]
    fn domain_set_multi_key_roundtrip() {
        let keys = vec![rev("a.com"), rev("b.com"), rev("c.a.com"), rev("*.d.com")];
        let body = domain_body(&keys);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 4, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).unwrap();
        let MrsBody::DomainPatterns(patterns) = decoded.body else {
            panic!("domain body expected");
        };
        // Sorted reversed keys: a.com, b.com, c.a.com, *.d.com ->
        // DFS enumeration in label order.
        assert_eq!(patterns.len(), 4);
        assert!(patterns.contains(&rev("a.com")));
        assert!(patterns.contains(&rev("*.d.com")));
    }

    #[test]
    fn domain_set_with_extra_block() {
        let body = domain_body(&[rev("a.com")]);
        let content = envelope(BEHAVIOR_DOMAIN, 1, b"reserved-bytes", &body);
        let payload = plain_frame(&[raw_block(true, &content)]);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).unwrap();
        assert_eq!(decoded.count, 1);
        assert_eq!(decoded.body, MrsBody::DomainPatterns(vec![rev("a.com")]));
    }

    #[test]
    fn domain_set_trailing_content_ignored() {
        // The reference never drains the stream: trailing decoded bytes
        // after the body are ignored.
        let body = domain_body(&[rev("a.com")]);
        let content = envelope(BEHAVIOR_DOMAIN, 1, &[], &body);
        let mut padded = content.clone();
        padded.extend_from_slice(b"trailing garbage");
        let payload = plain_frame(&[raw_block(true, &padded)]);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).unwrap();
        assert_eq!(decoded.body, MrsBody::DomainPatterns(vec![rev("a.com")]));
    }

    #[test]
    fn ip_set_roundtrip() {
        // v4 pairs are written as ::ffff: mapped bytes (reference
        // `As16`) and must arrive back unmapped; v6 pairs verbatim.
        let ranges = vec![
            (
                IpAddr::V4("1.2.3.0".parse().unwrap()),
                IpAddr::V4("1.2.3.255".parse().unwrap()),
            ),
            (
                IpAddr::V6("2001:db8::".parse().unwrap()),
                IpAddr::V6("2001:db8::ffff".parse().unwrap()),
            ),
            (
                IpAddr::V4("93.184.216.0".parse().unwrap()),
                IpAddr::V4("93.184.216.255".parse().unwrap()),
            ),
        ];
        let body = ip_body(&ranges);
        // The first v4 pair carries the mapped prefix on disk.
        assert_eq!(body[9 + 10], 0xff);
        assert_eq!(body[9 + 11], 0xff);

        let payload = mrs_payload(BEHAVIOR_IPCIDR, 3, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_IPCIDR).unwrap();
        assert_eq!(decoded.count, 3);
        assert_eq!(decoded.body, MrsBody::IpRanges(ranges));
    }

    #[test]
    fn ip_set_zero_addresses_are_valid_v6() {
        // AddrFrom16(all zeros) is the valid address `::` (not invalid).
        let body = ip_body(&[(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        )]);
        let payload = mrs_payload(BEHAVIOR_IPCIDR, 1, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_IPCIDR).unwrap();
        assert_eq!(
            decoded.body,
            MrsBody::IpRanges(vec![(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            )])
        );
    }

    // -- Envelope errors ------------------------------------------------------

    #[test]
    fn corrupt_zstd_frame() {
        assert_eq!(
            decode_mrs(b"not a zstd frame", BEHAVIOR_DOMAIN),
            Err(MrsError::CorruptFrame(ZstdError::MagicMismatch))
        );
    }

    #[test]
    fn invalid_magic() {
        let content = b"XRS\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00";
        let payload = plain_frame(&[raw_block(true, content)]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidMagic)
        );
    }

    #[test]
    fn behavior_mismatch() {
        let body = domain_body(&[rev("a.com")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_IPCIDR),
            Err(MrsError::BehaviorMismatch)
        );
    }

    #[test]
    fn negative_count_and_length() {
        let body = domain_body(&[rev("a.com")]);
        // count = -1 (envelope layout: magic[0..4], behavior[4],
        // count[5..13], length[13..21], extra...).
        let content = envelope(BEHAVIOR_DOMAIN, -1, &[], &body);
        let payload = plain_frame(&[raw_block(true, &content)]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::NegativeCount)
        );

        // extra length = -1
        let mut bad = envelope(BEHAVIOR_DOMAIN, 1, &[], &body);
        bad[13..21].copy_from_slice(&(-1i64).to_be_bytes());
        let payload = plain_frame(&[raw_block(true, &bad)]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::NegativeLength)
        );
    }

    #[test]
    fn truncated_envelope_fields() {
        // Magic only.
        let payload = plain_frame(&[raw_block(true, b"MRS\x01")]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::Truncated)
        );
        // Magic + behavior, count truncated.
        let payload = plain_frame(&[raw_block(true, b"MRS\x01\x00\x00\x00")]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::Truncated)
        );
        // Extra block longer than the remaining content.
        let body = domain_body(&[rev("a.com")]);
        let mut content = envelope(BEHAVIOR_DOMAIN, 1, &[], &body);
        content[4 + 1 + 8..4 + 1 + 16].copy_from_slice(&1000i64.to_be_bytes());
        let payload = plain_frame(&[raw_block(true, &content)]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::Truncated)
        );
    }

    // -- Body errors ----------------------------------------------------------

    #[test]
    fn body_version_and_lengths() {
        // Version 2.
        let mut body = domain_body(&[rev("a.com")]);
        body[0] = 2;
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );

        // leaves count = 0.
        let mut body = domain_body(&[rev("a.com")]);
        body[1..9].copy_from_slice(&0i64.to_be_bytes());
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );

        // Truncated labels array.
        let body = domain_body(&[rev("a.com")]);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body[..body.len() - 2]);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::Truncated)
        );
    }

    #[test]
    fn body_bitmap_invariants() {
        // Garbage high bit in the last bitmap word.
        let keys = vec![rev("a.com")];
        let (leaves, mut bitmap, labels) = build_set(&keys);
        let logical_bits = 2 * labels.len() + 1;
        if logical_bits % 64 != 0 {
            bitmap[0] |= 1u64 << 63;
        }
        let mut body = vec![1u8];
        body.extend_from_slice(&(leaves.len() as i64).to_be_bytes());
        for w in &leaves {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for w in &bitmap {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(&labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );

        // Extra boundary bit (population mismatch).
        let (leaves, mut bitmap, labels) = build_set(&keys);
        let logical_bits = 2 * labels.len() + 1;
        let last_word = bitmap.len() - 1;
        let high = logical_bits % 64;
        // Set a one bit below the logical end that is currently zero.
        let limit = if high == 0 { 64 } else { high };
        for bit in (0..limit).rev() {
            if bitmap[last_word] >> bit & 1 == 0 {
                bitmap[last_word] |= 1u64 << bit;
                break;
            }
        }
        let mut body = vec![1u8];
        body.extend_from_slice(&(leaves.len() as i64).to_be_bytes());
        for w in &leaves {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for w in &bitmap {
            body.extend_from_slice(&w.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(&labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );
    }

    #[test]
    fn body_leaves_too_short() {
        // leaves array missing entirely (count 1 but zero words needed...
        // craft: nodes > 64 leaves coverage is not triggered; instead use
        // a structure where leaves.len() < ceil(nodes/64) is impossible —
        // use count=1 word but nodes=1: valid. So test the negative path
        // via a truncated leaves array instead.
        let body = vec![1u8, 0, 0, 0, 0, 0, 0, 0, 1]; // version + count=1, no word data
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::Truncated)
        );
    }

    #[test]
    fn ip_set_truncated_pair() {
        let mut body = ip_body(&[(
            IpAddr::V4("1.2.3.0".parse().unwrap()),
            IpAddr::V4("1.2.3.255".parse().unwrap()),
        )]);
        body.truncate(body.len() - 4);
        let payload = mrs_payload(BEHAVIOR_IPCIDR, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_IPCIDR),
            Err(MrsError::Truncated)
        );
    }

    #[test]
    fn addr_from_16_unmap_semantics() {
        // ::ffff:1.2.3.4 -> 1.2.3.4
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        mapped[12..].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            addr_from_16_unmap(mapped),
            IpAddr::V4("1.2.3.4".parse().unwrap())
        );
        // ::ffff:0:0 (mapped zero) -> 0.0.0.0
        let mut mapped_zero = [0u8; 16];
        mapped_zero[10] = 0xff;
        mapped_zero[11] = 0xff;
        assert_eq!(
            addr_from_16_unmap(mapped_zero),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        // All zeros -> :: (valid v6, not unmapped).
        assert_eq!(
            addr_from_16_unmap([0u8; 16]),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        );
        // Not mapped: ff at byte 9 stays v6.
        let mut almost = [0u8; 16];
        almost[9] = 0xff;
        almost[10] = 0xff;
        assert_eq!(
            addr_from_16_unmap(almost),
            IpAddr::V6(Ipv6Addr::from(almost))
        );
    }

    #[test]
    fn classical_behavior_fails_closed() {
        // The provider gates classical behavior before calling; a stray
        // behavior byte mismatches, and the defensive dispatch branch
        // rejects the classical byte value itself.
        let body = domain_body(&[rev("a.com")]);
        let payload = mrs_payload(BEHAVIOR_CLASSICAL, 1, &body);
        assert_eq!(decode_mrs(&payload, 200), Err(MrsError::BehaviorMismatch));
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_CLASSICAL),
            Err(MrsError::InvalidBody)
        );
    }

    // -- Rank/select sanity ---------------------------------------------------

    #[test]
    fn bit_index_rank_select() {
        // Bitmap "010010" over one word (bits: 0,1,0,0,1,0).
        let bitmap = [1u64 << 1 | 1u64 << 4];
        let index = BitIndex::new(&bitmap);
        assert_eq!(index.ones_before(&bitmap, 0), 0);
        assert_eq!(index.ones_before(&bitmap, 2), 1);
        // Ones strictly before position 5: positions 1 and 4.
        assert_eq!(index.ones_before(&bitmap, 5), 2);
        assert_eq!(index.ones_before(&bitmap, 6), 2);
        assert_eq!(index.get(&bitmap, 1), Some(true));
        assert_eq!(index.get(&bitmap, 0), Some(false));
        assert_eq!(index.get(&bitmap, 64), None);
        // selectIthOne("010010", 0) == 1; selectIthOne("010010", 1) == 4.
        assert_eq!(index.select(&bitmap, 0).unwrap(), 1);
        assert_eq!(index.select(&bitmap, 1).unwrap(), 4);
        assert!(index.select(&bitmap, 2).is_err());
    }

    #[test]
    fn mrs_error_display_parity() {
        // Every error arm renders a stable diagnostics message.
        assert_eq!(
            MrsError::CorruptFrame(ZstdError::MagicMismatch).to_string(),
            "mrs payload zstd frame is corrupt"
        );
        assert_eq!(
            MrsError::InvalidMagic.to_string(),
            "mrs envelope magic bytes are invalid"
        );
        assert_eq!(
            MrsError::BehaviorMismatch.to_string(),
            "mrs envelope behavior byte does not match"
        );
        assert_eq!(
            MrsError::ClassicalBehavior.to_string(),
            "mrs format has no classical behavior representation"
        );
        assert_eq!(
            MrsError::NegativeCount.to_string(),
            "mrs envelope entry count is negative"
        );
        assert_eq!(
            MrsError::NegativeLength.to_string(),
            "mrs envelope extra length is negative"
        );
        assert_eq!(
            MrsError::Truncated.to_string(),
            "mrs payload ended mid-structure"
        );
        assert_eq!(
            MrsError::InvalidBody.to_string(),
            "mrs body format is invalid"
        );
    }

    /// Serializes one succinct domain body (version 1) from its parts.
    fn serialize_set_body(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
        let mut body = vec![1u8];
        body.extend_from_slice(&(leaves.len() as i64).to_be_bytes());
        for word in leaves {
            body.extend_from_slice(&word.to_be_bytes());
        }
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for word in bitmap {
            body.extend_from_slice(&word.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(labels);
        body
    }

    #[test]
    fn body_bitmap_word_count_mismatch_rejected() {
        // An extra bitmap word (population untouched) fails the exact
        // word-count check before anything else consults the bitmap.
        let keys = vec![rev("a.com")];
        let (leaves, bitmap, labels) = build_set(&keys);
        let mut bitmap = bitmap;
        bitmap.push(0);
        let body = serialize_set_body(&leaves, &bitmap, &labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );
    }

    #[test]
    fn body_high_bit_garbage_keeps_population() {
        // Garbage above the logical bitmap end with the population kept
        // intact: the boundary check (not the count check) must fire.
        let keys = vec![rev("a.com")];
        let (leaves, mut bitmap, labels) = build_set(&keys);
        let logical_bits = 2 * labels.len() + 1;
        let high = logical_bits % 64;
        assert_ne!(high, 0, "test input must leave boundary bits");
        // Clear the lowest set bit below the logical end, then set bit 63:
        // the population stays at `nodes`, only the boundary changes.
        let mut cleared = false;
        for bit in 0..high {
            if bitmap[0] >> bit & 1 != 0 {
                bitmap[0] &= !(1u64 << bit);
                cleared = true;
                break;
            }
        }
        assert!(cleared, "the small set must carry a clearable bit");
        bitmap[0] |= 1u64 << 63;
        let body = serialize_set_body(&leaves, &bitmap, &labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );
    }

    #[test]
    fn body_leaves_words_missing_rejected() {
        // nodes > 64 needs two leaf words; a one-word leaves array fails
        // the coverage check.
        let key: Vec<u8> = (0..70u8).map(|i| b'!' + i).collect();
        let (leaves, bitmap, labels) = build_set(&[key]);
        assert!(
            labels.len() + 1 > 64,
            "test input must exceed one leaf word"
        );
        // Serialize with the leaves length field truncated to one word.
        let mut body = vec![1u8];
        body.extend_from_slice(&1i64.to_be_bytes());
        body.extend_from_slice(&leaves[0].to_be_bytes());
        body.extend_from_slice(&(bitmap.len() as i64).to_be_bytes());
        for word in &bitmap {
            body.extend_from_slice(&word.to_be_bytes());
        }
        body.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        body.extend_from_slice(&labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );
    }

    #[test]
    fn body_root_leaf_enumerates_empty_key() {
        // The root-leaf push is only reachable with a non-empty labels
        // array (`read_array_length` rejects a zero-length one), so build a
        // valid single-key set and additionally mark the root as a leaf.
        // Validation never cross-checks leaf bits against the structure, so
        // the root push enumerates the empty key alongside the real one.
        let key = vec![b'x'];
        let (mut leaves, bitmap, labels) = build_set(std::slice::from_ref(&key));
        leaves[0] |= 1; // set the root leaf bit
        let body = serialize_set_body(&leaves, &bitmap, &labels);
        let payload = mrs_payload(BEHAVIOR_DOMAIN, 1, &body);
        let decoded = decode_mrs(&payload, BEHAVIOR_DOMAIN).expect("valid structure");
        let MrsBody::DomainPatterns(patterns) = decoded.body else {
            panic!("domain body expected");
        };
        // Empty key (root leaf) plus the built key, in traversal order.
        assert_eq!(patterns, vec![Vec::<u8>::new(), key]);
    }

    #[test]
    fn body_trie_depth_cap_rejected() {
        // A single key longer than the depth cap: the iterative DFS stack
        // must trip the guard instead of growing without bound. The frame
        // declares a 256 KiB window so the ~96 KiB raw block fits under the
        // decoder's `min(window, MAX_COMPRESSED_BLOCK_SIZE)` cap.
        let key = vec![b'a'; 70_000];
        let (leaves, bitmap, labels) = build_set(&[key]);
        let body = serialize_set_body(&leaves, &bitmap, &labels);
        let payload = frame_with_window(
            0x40,
            &[raw_block(true, &envelope(BEHAVIOR_DOMAIN, 1, &[], &body))],
        );
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_DOMAIN),
            Err(MrsError::InvalidBody)
        );
    }

    #[test]
    fn ip_set_bad_version_rejected() {
        // The CIDR-set body pins version 1; anything else fails closed.
        let body = vec![2u8];
        let payload = mrs_payload(BEHAVIOR_IPCIDR, 0, &body);
        assert_eq!(
            decode_mrs(&payload, BEHAVIOR_IPCIDR),
            Err(MrsError::InvalidBody)
        );
    }
}
