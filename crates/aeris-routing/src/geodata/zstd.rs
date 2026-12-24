//! Hand-rolled Zstandard (RFC 8878) frame decoder — clean-room, stage 8
//! sub-item 3 slice C (docs/DECISIONS.md D-40/D-41).
//!
//! # Why this exists
//!
//! MRS rule-set files (`.mrs`) wrap their `MRS\x01` envelope in a
//! Zstandard frame. The workspace dependency lock contains no Zstandard
//! crate and D-40 mandates a manual clean-room decoder with no new
//! upstream dependencies. This module decodes exactly what the MRS corpus
//! uses: frames with magic `28 B5 2F FD`, optional XXH64 checksum, no
//! dictionaries (non-zero `Dictionary_ID` fails closed).
//!
//! # Semantics pinned by research (klauspost/compress v1.17.9 + RFC 8878)
//!
//! - **Backward bit streams** (sequences, Huffman literals): the last
//!   byte carries the terminator — its highest set bit (index `h`) marks
//!   the end; useful data lives below it. Reading proceeds downwards from
//!   the terminator; the first bit read becomes the MSB of the result.
//! - **Forward byte streams** (FSE table headers): little-endian,
//!   LSB-first within bytes, with the reference zero-padding fallback when
//!   fewer than 4 bytes remain (the padding reads the *last* bytes of the
//!   whole section, not the bytes at the cursor).
//! - **Sequences header table order** is LL, OF, ML (bits 7-6, 5-4, 3-2 of
//!   the mode byte; reserved bits 1-0 must be zero). Extra bits per
//!   sequence are read OF → ML → LL. The state update reads one combined
//!   value laid out `[LL][ML][OF]` from MSB.
//! - **Repeat offsets** start `{1, 4, 8}` with the reference
//!   `literals_length == 0` shift. **Deviation (D-35 fail-closed):** when
//!   `Repeated_Offset1 - 1 == 0` this decoder errors, while the reference
//!   silently forces the offset to 1.
//! - **Two-pass sequence execution** mirrors the reference taxonomy: the
//!   decode pass validates sequences (`mo == 0 && ml > 0`, `ml >
//!   maxMatchLen`, block-size and literal-budget checks) before the
//!   execute pass validates match offsets (`mo > t + history`,
//!   `mo > window`) and copies.
//! - **Stream-close strictness**: sequence and Huffman-literal readers
//!   require exact consumption (leftover bits are corruption); the
//!   Huffman-weight FSE reader zero-pads reads once exhausted and lets
//!   the final exact-consumption check decide (reference parity).
//! - **RLE blocks** consume exactly one data byte regardless of the
//!   declared block size (reference parity) and expand to that size.
//!
//! # Error taxonomy mapping (for the C3 oracle)
//!
//! Go reference errors map onto variants as follows: `io.ErrUnexpectedEOF`
//! / "extra bits" / "bits remain" → `SeqStreamOverread` /
//! `SeqStreamNotConsumed` / `HuffStreamOverread` / `HuffStreamNotConsumed`
//! depending on the reader; "input too small" / truncated slices →
//! `Truncated`; table validation messages → `CorruptFseTable` /
//! `CorruptHuffWeights` / `CorruptSymbolRange`; size caps →
//! `WindowSizeTooLarge` / `BlockSizeTooLarge` / `LiteralsTooLarge` /
//! `BlockOutputTooLarge` / `MaxDecodedExceeded` / `FrameSizeExceeded` /
//! `FrameSizeMismatch`; checksum → `CrcMismatch`.
//!
//! # Safety
//!
//! `#![forbid(unsafe_code)]` applies workspace-wide; this module is pure
//! bounds-checked Rust with hard caps on every allocation derived from
//! untrusted input (block size ≤ min(128 KiB, window), sequence output ≤
//! min(128 KiB, window), caller-provided `max_decoded` cap).

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Typed failure taxonomy for the Zstd frame decoder.
///
/// Every variant maps to a distinct corruption class so callers (and the
/// C3 oracle verification) can compare error taxonomies precisely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZstdError {
    /// Input ended in the middle of a required structure.
    Truncated,
    /// Frame magic number mismatch.
    MagicMismatch,
    /// Reserved bit set in the frame header descriptor.
    ReservedBitSet,
    /// Non-zero `Dictionary_ID` — dictionaries are out of scope (fail
    /// closed, D-35); MRS streams never use them.
    DictionaryUnsupported,
    /// Window descriptor exceeds the decoder maximum (1 << 29).
    WindowSizeTooLarge,
    /// Window descriptor below the 1 KiB minimum.
    WindowSizeTooSmall,
    /// Declared block size exceeds min(128 KiB, window size).
    BlockSizeTooLarge,
    /// Compressed block shorter than the 2-byte minimum, or a literals /
    /// sequences section too short for its header or body.
    BlockTooSmall,
    /// Reserved block type (3).
    ReservedBlockType,
    /// `Number_of_Sequences == 0` but bytes remain in the block.
    SequencesHeaderWithTrailingData,
    /// Reserved bits of the sequences mode byte are non-zero.
    SequencesModeReservedBits,
    /// FSE distribution table failed validation.
    CorruptFseTable,
    /// Symbol value outside the range allowed for its table type.
    CorruptSymbolRange,
    /// Huffman weights failed validation (too large, bad Kraft sum,
    /// non-power-of-two completion, missing terminator, etc.).
    CorruptHuffWeights,
    /// Literals section (or its Huffman table description) too small.
    LiteralsSectionTooSmall,
    /// Regenerated literals size exceeds min(128 KiB, window).
    LiteralsTooLarge,
    /// Treeless literals block without a previous Huffman table.
    TreelessWithoutHistory,
    /// Huffman-compressed literals decoded past the target size.
    HuffOutputOverrun,
    /// Huffman bitstream ended before the target size was reached.
    HuffStreamNotConsumed,
    /// Huffman bitstream read past its terminator (over-consumed).
    HuffStreamOverread,
    /// FSE sequence bitstream was not consumed exactly.
    SeqStreamNotConsumed,
    /// FSE sequence bitstream read past its terminator (over-consumed).
    SeqStreamOverread,
    /// `Repeated_Offset1 - 1 == 0` with `literals_length == 0` — the
    /// reference marks this corruption; Aeris fails closed instead of
    /// forcing offset 1 (documented deviation).
    ZeroRepeatOffset,
    /// Match length exceeds 131074, or zero offset with positive length.
    BadSequence,
    /// Match offset beyond current history or window.
    BadMatchOffset,
    /// Block output would exceed min(128 KiB, window size).
    BlockOutputTooLarge,
    /// Decoded size passed the caller's hard cap.
    MaxDecodedExceeded,
    /// Decoded size passed the frame's declared `Frame_Content_Size`.
    FrameSizeExceeded,
    /// Decoded size differs from the declared `Frame_Content_Size`.
    FrameSizeMismatch,
    /// RFC-reserved `Frame_Content_Size` value (2^64-2 / 2^64-1); the
    /// reference treats these as "unknown", Aeris fails closed (D-35).
    ReservedFrameContentSize,
    /// XXH64 content checksum mismatch (low 32 bits, little-endian).
    CrcMismatch,
}

impl core::fmt::Display for ZstdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::Truncated => "truncated input",
            Self::MagicMismatch => "zstd frame magic mismatch",
            Self::ReservedBitSet => "reserved bit set in frame header",
            Self::DictionaryUnsupported => "non-zero Dictionary_ID (dictionaries unsupported)",
            Self::WindowSizeTooLarge => "window size too large",
            Self::WindowSizeTooSmall => "window size too small",
            Self::BlockSizeTooLarge => "block size too large",
            Self::BlockTooSmall => "block or section too small",
            Self::ReservedBlockType => "reserved block type",
            Self::SequencesHeaderWithTrailingData => "zero sequences with trailing data",
            Self::SequencesModeReservedBits => "reserved bits in sequences mode byte",
            Self::CorruptFseTable => "corrupt FSE distribution table",
            Self::CorruptSymbolRange => "symbol outside allowed range",
            Self::CorruptHuffWeights => "corrupt Huffman weights",
            Self::LiteralsSectionTooSmall => "literals section too small",
            Self::LiteralsTooLarge => "regenerated literals size too large",
            Self::TreelessWithoutHistory => "treeless literals block without history table",
            Self::HuffOutputOverrun => "huffman decoding past target size",
            Self::HuffStreamNotConsumed => "huffman stream ended before target size",
            Self::HuffStreamOverread => "huffman bitstream overread",
            Self::SeqStreamNotConsumed => "sequence bitstream not consumed exactly",
            Self::SeqStreamOverread => "sequence bitstream overread",
            Self::ZeroRepeatOffset => "Repeated_Offset1 - 1 == 0",
            Self::BadSequence => "invalid sequence",
            Self::BadMatchOffset => "match offset beyond history",
            Self::BlockOutputTooLarge => "block output too large",
            Self::MaxDecodedExceeded => "decoded size exceeded hard cap",
            Self::FrameSizeExceeded => "frame content size exceeded",
            Self::FrameSizeMismatch => "frame content size mismatch",
            Self::ReservedFrameContentSize => "reserved frame content size value",
            Self::CrcMismatch => "content checksum mismatch",
        };
        f.write_str(s)
    }
}

impl core::error::Error for ZstdError {}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Zstandard frame magic number (RFC 8878 §3.1.1).
pub const FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Maximum compressed block size (RFC 8878 §3.1.1.4).
const MAX_COMPRESSED_BLOCK_SIZE: usize = 128 << 10;
const MAX_WINDOW_SIZE: u64 = 1 << 29;
const MIN_WINDOW_SIZE: u64 = 1 << 10;
/// Maximum match length (RFC 8878 §3.1.1.5.2: 131072 + 2).
const MAX_MATCH_LEN: usize = 131_074;
/// Huffman decoding table log cap (huff0 `tableLogMax`).
const HUFF_TABLE_LOG_MAX: u32 = 11;
/// klauspost parity: the weight FSE decoder errors once output reaches
/// 255 symbols (`fse.DecompressLimit`).
const WEIGHT_FSE_MAX_OUTPUT: usize = 255;
/// FSE table log caps: sequences ≤ 9 (zstd `tablelogAbsoluteMax`),
/// Huffman weights ≤ 15 (fse `tablelogAbsoluteMax`).
const FSE_MIN_TABLE_LOG: u32 = 5;
const FSE_SEQ_TABLE_LOG_MAX: u32 = 9;
const FSE_WEIGHT_TABLE_LOG_MAX: u32 = 15;

/// Table order in the sequences header: LL, OF, ML (RFC 8878 §3.1.1.5,
/// klauspost `tableIndex`: tableLiteralLengths=0, tableOffsets=1,
/// tableMatchLengths=2).
const TABLE_LL: usize = 0;
const TABLE_OF: usize = 1;
const TABLE_ML: usize = 2;

/// Maximum symbol codes per table type (RFC 8878 §3.1.1.5.1, klauspost
/// `maxTableSymbol`).
const MAX_TABLE_SYMBOL: [u32; 3] = [35, 30, 52];

// ---------------------------------------------------------------------------
// Forward byte reader (FSE table headers)
// ---------------------------------------------------------------------------

/// Little-endian byte reader with the reference padding semantics: when
/// fewer than 4 bytes remain, `uint32` packs the *last* bytes of the
/// whole section (klauspost `byteReader.Uint32` fallback).
struct ByteReader<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, off: 0 }
    }

    /// Signed remaining length (the reference uses `int`, which can go
    /// negative after over-advance).
    fn remain_signed(&self) -> isize {
        self.data.len() as isize - self.off as isize
    }

    fn remain(&self) -> usize {
        self.remain_signed().max(0) as usize
    }

    fn overread(&self) -> bool {
        self.off > self.data.len()
    }

    /// Little-endian u32 at `off` with the reference padding fallback.
    fn uint32(&self) -> u32 {
        let r = self.remain_signed();
        if r >= 4 {
            u32::from_le_bytes([
                self.data[self.off],
                self.data[self.off + 1],
                self.data[self.off + 2],
                self.data[self.off + 3],
            ])
        } else if r <= 0 {
            0
        } else {
            // Reference: for i := 1; i <= r; i++ { v = (v << 8) | b[len-i] }
            let mut v = 0u32;
            for i in 1..=(r as usize) {
                v = (v << 8) | self.data[self.data.len() - i] as u32;
            }
            v
        }
    }

    /// Read one byte and advance (reference `Uint8` + `advance(1)`).
    fn next_u8(&mut self) -> Result<u8, ZstdError> {
        if self.remain() < 1 {
            return Err(ZstdError::Truncated);
        }
        let v = self.data[self.off];
        self.off += 1;
        Ok(v)
    }

    /// Advance with a corruption guard: the reference would panic or wrap
    /// on pathological offsets; Aeris fails closed instead.
    fn try_advance(&mut self, n: usize) -> Result<(), ZstdError> {
        if n > self.data.len() + 64 {
            return Err(ZstdError::CorruptFseTable);
        }
        self.off = self.off.saturating_add(n).min(self.data.len() + 64);
        Ok(())
    }

    fn advance(&mut self, n: usize) {
        self.off += n;
    }

    /// Unread portion (reference `unread`).
    fn unread(&self) -> &'a [u8] {
        let off = self.off.min(self.data.len());
        &self.data[off..]
    }
}

/// Go-style right shift for u32: counts >= 32 yield zero (klauspost
/// relies on this in near-end table-header arithmetic).
fn shr32(v: u32, n: u32) -> u32 {
    if n >= 32 { 0 } else { v >> n }
}

// ---------------------------------------------------------------------------
// Backward bit reader (sequences, Huffman literals, weight FSE)
// ---------------------------------------------------------------------------

/// Why [`BitReader::new`] rejected its payload.
#[derive(Debug)]
enum BitInitError {
    /// Empty payload.
    Empty,
    /// Last byte zero — no terminator found.
    NoTerminator,
}

/// Backward bitstream reader over one entropy payload.
///
/// The last byte holds the terminator: its highest set bit (index `h`)
/// marks the end; useful bits live below it. The cursor starts one bit
/// below the terminator and walks down towards bit 0. `read_bits`
/// returns the first-read bit as the MSB of the result.
///
/// This mirrors the klauspost register model: `remaining()` corresponds
/// to `64 - bitsRead` (useful bits left), the terminator adjustment
/// corresponds to `bitsRead += 8 - highBits(last)`, and exact consumption
/// corresponds to `close()` passing.
struct BitReader<'a> {
    data: &'a [u8],
    /// Next bit position to read; payload bit `p` is
    /// `(data[p / 8] >> (p % 8)) & 1`, LSB-first within bytes.
    cursor: i64,
    /// Number of unread useful bits (terminator excluded); negative once
    /// the reader over-consumed.
    avail: i64,
}

impl<'a> BitReader<'a> {
    /// Positions the cursor one bit below the terminator of `data`.
    fn new(data: &'a [u8]) -> Result<Self, BitInitError> {
        let last = *data.last().ok_or(BitInitError::Empty)?;
        if last == 0 {
            return Err(BitInitError::NoTerminator);
        }
        let h = 7 - last.leading_zeros() as i64;
        let terminator = 8 * (data.len() as i64 - 1) + h;
        Ok(Self {
            data,
            cursor: terminator - 1,
            avail: terminator,
        })
    }

    /// Bits left unread (terminator excluded).
    fn remaining(&self) -> i64 {
        self.avail
    }

    /// Reads `n` bits, first-read bit landing in the MSB slot.
    ///
    /// Strict mode errors (with `on_overread`) when fewer than `n` bits
    /// remain; lenient mode zero-pads and lets the final check decide.
    ///
    /// Valid streams never request more than 32 bits at once (sequence
    /// state updates cap at 32 in the reference); corrupt streams may,
    /// and the wrapping shift keeps accumulation total without panicking
    /// (the reference truncates to u32 there as well).
    fn read_bits(
        &mut self,
        n: u32,
        strict: bool,
        on_overread: ZstdError,
    ) -> Result<u32, ZstdError> {
        if n == 0 {
            return Ok(0);
        }
        if strict && self.avail < n as i64 {
            return Err(on_overread);
        }
        let mut value = 0u32;
        for _ in 0..n {
            let bit = if self.cursor >= 0 {
                let p = self.cursor as usize;
                ((self.data[p / 8] >> (p % 8)) & 1) as u32
            } else {
                0
            };
            value = value.wrapping_shl(1) | bit;
            self.cursor -= 1;
            self.avail -= 1;
        }
        Ok(value)
    }

    /// Peeks `n` bits without consuming (zero-padded past the end).
    fn peek_bits(&self, n: u32) -> u32 {
        let mut value = 0u32;
        let mut c = self.cursor;
        for _ in 0..n {
            let bit = if c >= 0 {
                let p = c as usize;
                ((self.data[p / 8] >> (p % 8)) & 1) as u32
            } else {
                0
            };
            value = (value << 1) | bit;
            c -= 1;
        }
        value
    }

    /// Consumes `n` bits without returning them (may over-consume; the
    /// final check decides).
    fn advance(&mut self, n: i64) {
        self.cursor -= n;
        self.avail -= n;
    }

    /// Lenient get for the weight FSE reader: returns zero without
    /// consuming once the stream is exhausted (klauspost
    /// `getBits`/`bitsRead >= 64` equivalence). Partial over-reads
    /// zero-pad; the final exact-consumption check decides.
    fn get_bits_zero_when_done(&mut self, n: u32) -> u32 {
        if n == 0 || self.avail <= 0 {
            return 0;
        }
        // Unwrap: lenient path never errors.
        self.read_bits(n, false, ZstdError::CorruptHuffWeights)
            .expect("lenient read cannot fail")
    }
}

// ---------------------------------------------------------------------------
// XXH64 (frame content checksum)
// ---------------------------------------------------------------------------

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn xxh_round(acc: u64, input: u64) -> u64 {
    let acc = acc.wrapping_add(input.wrapping_mul(P2));
    acc.rotate_left(31).wrapping_mul(P1)
}

fn xxh_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh_round(0, val);
    (acc ^ val).wrapping_mul(P1).wrapping_add(P4)
}

/// Streaming XXH64 (cespare/xxhash semantics as vendored by klauspost).
struct Xxh64 {
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    total: u64,
    mem: [u8; 32],
    n: usize,
}

impl Xxh64 {
    fn new() -> Self {
        Self {
            v1: P1.wrapping_add(P2),
            v2: P2,
            v3: 0,
            v4: 0u64.wrapping_sub(P1),
            total: 0,
            mem: [0; 32],
            n: 0,
        }
    }

    fn update(&mut self, mut b: &[u8]) {
        self.total = self.total.wrapping_add(b.len() as u64);
        if self.n + b.len() < 32 {
            self.mem[self.n..self.n + b.len()].copy_from_slice(b);
            self.n += b.len();
            return;
        }
        if self.n > 0 {
            let c = (32 - self.n).min(b.len());
            self.mem[self.n..self.n + c].copy_from_slice(&b[..c]);
            self.v1 = xxh_round(
                self.v1,
                u64::from_le_bytes(self.mem[0..8].try_into().unwrap()),
            );
            self.v2 = xxh_round(
                self.v2,
                u64::from_le_bytes(self.mem[8..16].try_into().unwrap()),
            );
            self.v3 = xxh_round(
                self.v3,
                u64::from_le_bytes(self.mem[16..24].try_into().unwrap()),
            );
            self.v4 = xxh_round(
                self.v4,
                u64::from_le_bytes(self.mem[24..32].try_into().unwrap()),
            );
            b = &b[c..];
            self.n = 0;
        }
        while b.len() >= 32 {
            let (chunk, rest) = b.split_at(32);
            self.v1 = xxh_round(self.v1, u64::from_le_bytes(chunk[0..8].try_into().unwrap()));
            self.v2 = xxh_round(
                self.v2,
                u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
            );
            self.v3 = xxh_round(
                self.v3,
                u64::from_le_bytes(chunk[16..24].try_into().unwrap()),
            );
            self.v4 = xxh_round(
                self.v4,
                u64::from_le_bytes(chunk[24..32].try_into().unwrap()),
            );
            b = rest;
        }
        self.mem[..b.len()].copy_from_slice(b);
        self.n = b.len();
    }

    fn finalize(self) -> u64 {
        let mut h = if self.total >= 32 {
            let h = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
            let h = xxh_merge_round(h, self.v1);
            let h = xxh_merge_round(h, self.v2);
            let h = xxh_merge_round(h, self.v3);
            xxh_merge_round(h, self.v4)
        } else {
            self.v3.wrapping_add(P5)
        };
        h = h.wrapping_add(self.total);
        let mut b = &self.mem[..self.n.min(31)];
        while b.len() >= 8 {
            let k1 = xxh_round(0, u64::from_le_bytes(b[0..8].try_into().unwrap()));
            h ^= k1;
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            b = &b[8..];
        }
        if b.len() >= 4 {
            h ^= u64::from(u32::from_le_bytes(b[0..4].try_into().unwrap())).wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            b = &b[4..];
        }
        for &byte in b {
            h ^= u64::from(byte).wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h
    }
}
// ---------------------------------------------------------------------------
// FSE symbol tables and predefined distributions
// ---------------------------------------------------------------------------

/// `(baseline, number_of_bits)` pair for a symbol code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BaseOffset {
    baseline: u32,
    add_bits: u8,
}

/// Symbol tables per RFC 8878 §3.1.1.5.1 (LL / OF / ML), matching
/// klauspost `symbolTableX` exactly.
mod symbol_tables {
    use super::BaseOffset;

    /// klauspost `fillBase`: walk baselines with the given bit widths.
    fn fill(base: u32, bits: &[u8]) -> Vec<BaseOffset> {
        let mut out = Vec::with_capacity(bits.len());
        let mut b = base;
        for &nbits in bits {
            out.push(BaseOffset {
                baseline: b,
                add_bits: nbits,
            });
            b += 1u32 << nbits;
        }
        out
    }

    /// Literals-length codes 0..=35 (36 entries).
    pub fn ll() -> Vec<BaseOffset> {
        let mut t: Vec<BaseOffset> = (0..16u32)
            .map(|i| BaseOffset {
                baseline: i,
                add_bits: 0,
            })
            .collect();
        t.extend(fill(
            16,
            &[
                1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ],
        ));
        t
    }

    /// Offset codes 0..=30 (31 entries; klauspost `maxOffsetBits+1`).
    pub fn of() -> Vec<BaseOffset> {
        let mut t = vec![
            BaseOffset {
                baseline: 0,
                add_bits: 0,
            };
            31
        ];
        t[1] = BaseOffset {
            baseline: 1,
            add_bits: 1,
        };
        t[2..].copy_from_slice(&fill(
            1,
            &[
                2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
                25, 26, 27, 28, 29, 30,
            ],
        ));
        t
    }

    /// Match-length codes 0..=52 (53 entries).
    pub fn ml() -> Vec<BaseOffset> {
        let mut t: Vec<BaseOffset> = (0..32u32)
            .map(|i| BaseOffset {
                baseline: i + 3,
                add_bits: 0,
            })
            .collect();
        t.extend(fill(
            35,
            &[
                1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ],
        ));
        t
    }
}

/// Predefined distributions per RFC 8878 §3.1.1.5.4, extracted exactly
/// from the reference `fsePredef` tables.
mod predefined {
    /// Literals lengths: accuracy log 6, 36 symbols.
    pub const LL: &[i16] = &[
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1,
        1, 1, -1, -1, -1, -1,
    ];
    /// Offsets: accuracy log 5, 29 symbols.
    pub const OF: &[i16] = &[
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
    ];
    /// Match lengths: accuracy log 6, 53 symbols (reference `fsePredef`
    /// rows verbatim: 1, 4, 3, 2x6, 1x37, -1x7).
    pub const ML: &[i16] = &[
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
    ];
}

// ---------------------------------------------------------------------------
// FSE decoding tables
// ---------------------------------------------------------------------------

/// One decoding-table row: symbol code, bits for the next state, next
/// state baseline and transformed output baseline / extra-bits width.
#[derive(Clone, Copy)]
struct DecEntry {
    nb_bits: u8,
    symbol: u8,
    new_state: u16,
    baseline: u32,
    add_bits: u8,
}

impl DecEntry {
    const ZERO: DecEntry = DecEntry {
        nb_bits: 0,
        symbol: 0,
        new_state: 0,
        baseline: 0,
        add_bits: 0,
    };
}

/// FSE decoding table.
struct FseTable {
    dt: Vec<DecEntry>,
    table_log: u32,
}

impl FseTable {
    fn mask(&self) -> usize {
        (1usize << self.table_log) - 1
    }
}

fn table_step(table_size: usize) -> usize {
    (table_size >> 1) + (table_size >> 3) + 3
}

/// Position of the highest set bit (klauspost `highBits`/`highBit32`).
fn high_bits(val: u32) -> u32 {
    31 - val.leading_zeros()
}

/// Builds the FSE decoding table from a normalized distribution
/// (klauspost `buildDtable` parity).
///
/// `new_state_strict` selects the validation variant: the zstd sequence
/// tables reject `newState > tableSize`, the fse weight tables reject
/// `newState >= tableSize`.
fn build_d_table(
    norm: &[i16],
    symbol_len: usize,
    table_log: u32,
    new_state_strict: bool,
) -> Result<Vec<DecEntry>, ZstdError> {
    let table_size = 1usize << table_log;
    let mut dt = vec![DecEntry::ZERO; table_size];
    let mut symbol_next = [0u16; 256];

    // Phase 1: low-probability symbols get single rows from the end.
    let mut high_threshold = table_size as isize - 1;
    for i in 0..symbol_len {
        let v = norm[i];
        if v == -1 {
            // Fail-closed guard: the reference would index negative.
            if high_threshold < 0 {
                return Err(ZstdError::CorruptFseTable);
            }
            dt[high_threshold as usize].symbol = i as u8;
            high_threshold -= 1;
            symbol_next[i] = 1;
        } else {
            symbol_next[i] = v as u16;
        }
    }
    if high_threshold < 0 {
        return Err(ZstdError::CorruptFseTable);
    }

    // Phase 2: spread symbols with the modular step, skipping the
    // low-probability area; the walk must land back on position 0.
    let mut position = 0usize;
    let step = table_step(table_size);
    let mask = table_size - 1;
    for (ss, &count) in norm.iter().enumerate().take(symbol_len) {
        for _ in 0..count.max(0) as usize {
            dt[position].symbol = ss as u8;
            loop {
                position = (position + step) & mask;
                if (position as isize) <= high_threshold {
                    break;
                }
            }
        }
    }
    if position != 0 {
        return Err(ZstdError::CorruptFseTable);
    }

    // Phase 3: per-row state transitions.
    for (u, row) in dt.iter_mut().enumerate() {
        let symbol = row.symbol as usize;
        let next_state = symbol_next[symbol];
        // Fail-closed guards: valid tables never reference state 0 (every
        // placed symbol has norm >= 1) and never exceed 2^(tableLog+1);
        // corruption would underflow the shift arithmetic. The reference
        // wraps/misbehaves there instead; both reject the table.
        if next_state == 0 {
            return Err(ZstdError::CorruptFseTable);
        }
        let high = high_bits(next_state as u32);
        if high > table_log {
            return Err(ZstdError::CorruptFseTable);
        }
        symbol_next[symbol] = next_state + 1;
        let n_bits = table_log - high;
        let shifted = (next_state as u32).wrapping_shl(n_bits);
        // J (defensive, unreachable): next_state >= 2^high and
        // n_bits = table_log - high imply shifted >= 2^table_log.
        if shifted < table_size as u32 {
            return Err(ZstdError::CorruptFseTable);
        }
        let new_state = shifted - table_size as u32;
        // J (defensive, unreachable): next_state < 2^(high+1) bounds
        // shifted < 2^(table_log+1), hence new_state < table_size always.
        if new_state_strict {
            if new_state >= table_size as u32 {
                return Err(ZstdError::CorruptFseTable);
            }
        } else if new_state > table_size as u32 {
            return Err(ZstdError::CorruptFseTable);
        }
        if new_state == u as u32 && n_bits == 0 {
            return Err(ZstdError::CorruptFseTable);
        }
        row.nb_bits = n_bits as u8;
        row.new_state = new_state as u16;
    }
    Ok(dt)
}

/// Transforms table rows with a symbol table (baseline / extra bits).
fn transform_table(dt: &mut [DecEntry], table: &[BaseOffset]) -> Result<(), ZstdError> {
    for entry in dt.iter_mut() {
        let symbol = entry.symbol as usize;
        if symbol >= table.len() {
            return Err(ZstdError::CorruptSymbolRange);
        }
        let lu = table[symbol];
        entry.baseline = lu.baseline;
        entry.add_bits = lu.add_bits;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// FSE table-header reader (forward byte stream)
// ---------------------------------------------------------------------------

/// Result of an FSE distribution header parse.
struct NormCount {
    norm: [i16; 256],
    symbol_len: usize,
    table_log: u32,
}

/// Reads an FSE distribution header — one unified implementation covering
/// both reference variants (zstd sequence tables: table log ≤ 9, symbol
/// codes capped per table type; fse weight tables: table log ≤ 15, no
/// symbol cap). Bit accounting mirrors klauspost exactly, including the
/// near-end rewind onto the last four bytes and the wrapping `bitCount`
/// arithmetic on corrupt input.
fn read_n_count(
    br: &mut ByteReader,
    max_table_log: u32,
    charnum_cap: Option<u32>,
    err: ZstdError,
) -> Result<NormCount, ZstdError> {
    if br.remain_signed() < 4 {
        return Err(ZstdError::Truncated);
    }
    let mut bit_stream = br.uint32();
    let mut nb_bits = (bit_stream & 0xF) + FSE_MIN_TABLE_LOG;
    if nb_bits > max_table_log {
        return Err(err);
    }
    bit_stream >>= 4;
    let mut bit_count: u64 = 4;
    let table_log = nb_bits;
    let mut remaining: i64 = (1i64 << nb_bits) + 1;
    let mut threshold: u32 = 1 << nb_bits;
    let mut got_total: i64 = 0;
    nb_bits += 1;
    let mut norm = [0i16; 256];
    let mut charnum: u32 = 0;
    let mut previous0 = false;

    while remaining > 1 && !charnum_cap.is_some_and(|cap| charnum > cap) {
        if previous0 {
            // Zero-run encoding: 24s, then 3s, then a 2-bit tail.
            let mut n0 = charnum as usize;
            while bit_stream & 0xFFFF == 0xFFFF {
                n0 += 24;
                if br.remain_signed() > 5 {
                    br.advance(2);
                    bit_stream = shr32(br.uint32(), bit_count as u32);
                } else {
                    bit_stream >>= 16;
                    bit_count = bit_count.wrapping_add(16);
                }
            }
            while bit_stream & 3 == 3 {
                n0 += 3;
                bit_stream >>= 2;
                bit_count = bit_count.wrapping_add(2);
            }
            n0 += (bit_stream & 3) as usize;
            bit_count = bit_count.wrapping_add(2);
            if n0 > 255 {
                return Err(err);
            }
            while (charnum as usize) < n0 {
                norm[(charnum & 0xFF) as usize] = 0;
                charnum += 1;
            }
            // Realign to a byte boundary when cheap.
            let r = br.remain_signed();
            if r >= 7 || r - (bit_count >> 3) as isize >= 4 {
                br.try_advance((bit_count >> 3) as usize)?;
                bit_count &= 7;
                bit_stream = shr32(br.uint32(), bit_count as u32);
            } else {
                bit_stream >>= 2;
            }
        }

        let max = (2 * threshold - 1) as i64 - remaining;
        let mut count: i64;
        if ((bit_stream & (threshold - 1)) as i64) < max {
            count = (bit_stream & (threshold - 1)) as i64;
            bit_count = bit_count.wrapping_add((nb_bits - 1) as u64);
        } else {
            count = (bit_stream & (2 * threshold - 1)) as i64;
            if count >= threshold as i64 {
                count -= max;
            }
            bit_count = bit_count.wrapping_add(nb_bits as u64);
        }

        count -= 1;
        if count < 0 {
            remaining += count;
            got_total -= count;
        } else {
            remaining -= count;
            got_total += count;
        }
        norm[(charnum & 0xFF) as usize] = count as i16;
        charnum += 1;
        previous0 = count == 0;
        while remaining < threshold as i64 {
            // J (defensive, unreachable): the count arithmetic keeps
            // remaining >= 1 for every symbol (a negative count shifts
            // remaining by at most its own magnitude), so threshold
            // reaching 1 coincides with remaining == 1, which ends the
            // outer loop first. The reference would underflow nbBits.
            if threshold == 1 {
                return Err(err);
            }
            nb_bits -= 1;
            threshold >>= 1;
        }

        // Realign to a byte boundary when cheap.
        let r = br.remain_signed();
        if r >= 7 || r - (bit_count >> 3) as isize >= 4 {
            br.try_advance((bit_count >> 3) as usize)?;
            bit_count &= 7;
            bit_stream = shr32(br.uint32(), (bit_count & 31) as u32);
        } else {
            // Near the very end: rewind onto the last 4 bytes and keep
            // the bit accounting (reference wrapping arithmetic).
            let delta = 8i64 * (br.data.len() as i64 - 4 - br.off as i64);
            bit_count = bit_count.wrapping_sub(delta as u64);
            br.off = br.data.len().saturating_sub(4);
            bit_stream = shr32(br.uint32(), (bit_count & 31) as u32);
        }
    }

    let symbol_len = charnum as usize;
    if symbol_len <= 1 || symbol_len > 256 {
        return Err(err);
    }
    if remaining != 1 {
        return Err(err);
    }
    if bit_count > 32 {
        return Err(err);
    }
    // J (defensive, unreachable): remaining tracks got_total exactly
    // (R_final = R0 - got_total), so leaving the loop with remaining == 1
    // implies got_total == 2^table_log by construction.
    if got_total != 1i64 << table_log {
        return Err(err);
    }
    br.advance(((bit_count + 7) >> 3) as usize);
    Ok(NormCount {
        norm,
        symbol_len,
        table_log,
    })
}

// ---------------------------------------------------------------------------
// Huffman weights (two-state FSE variant)
// ---------------------------------------------------------------------------

/// Decodes the Huffman weight series compressed with the two-state FSE
/// variant (klauspost `fse.Decompress` semantics, scope = weight bytes).
///
/// Reads once exhausted return zero (reference `getBits` parity); the
/// final exact-consumption check decides. Output is capped at 255
/// symbols (reference `DecompressLimit`).
fn decode_weights(section: &[u8]) -> Result<Vec<u8>, ZstdError> {
    let mut br = ByteReader::new(section);
    let parsed = read_n_count(
        &mut br,
        FSE_WEIGHT_TABLE_LOG_MAX,
        None,
        ZstdError::CorruptHuffWeights,
    )?;
    let dt = build_d_table(&parsed.norm, parsed.symbol_len, parsed.table_log, true)?;
    let table_log = parsed.table_log;
    let mut rdr = BitReader::new(br.unread()).map_err(|_| ZstdError::CorruptHuffWeights)?;

    let mask = (1usize << table_log) - 1;
    let mut out: Vec<u8> = Vec::new();
    let mut s1 = rdr.get_bits_zero_when_done(table_log) as usize;
    let mut s2 = rdr.get_bits_zero_when_done(table_log) as usize;

    loop {
        // s1.finished(): stream exhausted and the next state needs bits.
        if rdr.remaining() <= 0 && dt[s1].nb_bits > 0 {
            out.push(dt[s1].symbol);
            out.push(dt[s2].symbol);
            break;
        }
        // s1.next()
        let e = dt[s1];
        let low = rdr.get_bits_zero_when_done(e.nb_bits as u32);
        s1 = (e.new_state as usize + low as usize) & mask;
        out.push(e.symbol);
        // s2.finished()
        if rdr.remaining() <= 0 && dt[s2].nb_bits > 0 {
            out.push(dt[s2].symbol);
            out.push(dt[s1].symbol);
            break;
        }
        // s2.next()
        let e = dt[s2];
        let low = rdr.get_bits_zero_when_done(e.nb_bits as u32);
        s2 = (e.new_state as usize + low as usize) & mask;
        out.push(e.symbol);
        if out.len() >= WEIGHT_FSE_MAX_OUTPUT {
            return Err(ZstdError::CorruptHuffWeights);
        }
    }
    if out.len() > WEIGHT_FSE_MAX_OUTPUT {
        return Err(ZstdError::CorruptHuffWeights);
    }
    // close(): exact consumption required.
    if rdr.remaining() != 0 {
        return Err(ZstdError::CorruptHuffWeights);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Huffman tree
// ---------------------------------------------------------------------------

/// Huffman decoding table: `dt[index] = nbits | symbol << 8`.
struct HuffTable {
    dt: Vec<u16>,
    table_log: u32,
}

/// Reads a Huffman tree description (klauspost `huff0.ReadTable`).
///
/// Returns the decoding table and the number of input bytes consumed by
/// the description.
fn read_huff_table(input: &[u8]) -> Result<(HuffTable, usize), ZstdError> {
    if input.len() <= 1 {
        return Err(ZstdError::LiteralsSectionTooSmall);
    }
    let header = input[0];
    let mut weights: Vec<u8>;
    if header >= 128 {
        // Direct representation: two weights per byte, upper nibble first.
        let o_size = (header - 127) as usize;
        let i_size = o_size.div_ceil(2);
        if input.len() < 1 + i_size {
            return Err(ZstdError::LiteralsSectionTooSmall);
        }
        let mut w = vec![0u8; o_size];
        for n in 0..o_size {
            let byte = input[1 + n / 2];
            w[n] = if n % 2 == 0 { byte >> 4 } else { byte & 15 };
        }
        weights = w;
    } else {
        // FSE-compressed weights.
        let i_size = header as usize;
        if input.len() < 1 + i_size {
            return Err(ZstdError::LiteralsSectionTooSmall);
        }
        weights = decode_weights(&input[1..1 + i_size])?;
    }

    // Weight validation (huff0 semantics).
    let mut symbol_len = weights.len();
    let mut rank_stats = [0u32; 12];
    let mut weight_total: u32 = 0;
    for &v in weights.iter() {
        if v as u32 > HUFF_TABLE_LOG_MAX {
            return Err(ZstdError::CorruptHuffWeights);
        }
        rank_stats[v as usize] += 1;
        weight_total += (1u32 << v) >> 1;
    }
    if weight_total == 0 {
        return Err(ZstdError::CorruptHuffWeights);
    }
    let table_log = high_bits(weight_total) + 1;
    if table_log > HUFF_TABLE_LOG_MAX {
        return Err(ZstdError::CorruptHuffWeights);
    }
    // Implicit last weight completing to the next power of two.
    let total = 1u32 << table_log;
    let rest = total - weight_total;
    let verif = 1u32 << high_bits(rest);
    let last_weight = high_bits(rest) + 1;
    if verif != rest {
        return Err(ZstdError::CorruptHuffWeights);
    }
    weights.push(last_weight as u8);
    symbol_len += 1;
    rank_stats[last_weight as usize] += 1;

    if rank_stats[1] < 2 || rank_stats[1] & 1 != 0 {
        return Err(ZstdError::CorruptHuffWeights);
    }

    // Starting index per weight rank.
    let mut next_rank_start: u32 = 0;
    for w in 1..=table_log {
        let current = next_rank_start;
        next_rank_start = next_rank_start.wrapping_add(rank_stats[w as usize] << (w - 1));
        rank_stats[w as usize] = current;
    }

    // Fill the decoding table.
    let mut dt = vec![0u16; 1usize << table_log];
    for (n, &w) in weights.iter().enumerate().take(symbol_len) {
        if w == 0 {
            continue;
        }
        let length = (1u32 << w) >> 1;
        let entry = ((table_log + 1 - w as u32) as u16) | ((n as u16) << 8);
        let start = rank_stats[w as usize] as usize;
        dt[start..start + length as usize].fill(entry);
        rank_stats[w as usize] += length;
    }
    Ok((HuffTable { dt, table_log }, 1 + weights_header_size(header)))
}

/// Size of the weight description bytes (header + payload) inside the
/// literals section.
fn weights_header_size(header: u8) -> usize {
    if header >= 128 {
        let o_size = (header - 127) as usize;
        o_size.div_ceil(2)
    } else {
        header as usize
    }
}

/// Decodes one Huffman-coded stream (1X layout) into exactly `target`
/// symbols; strict exact-consumption close.
fn huff_decode_1x(table: &HuffTable, input: &[u8], target: usize) -> Result<Vec<u8>, ZstdError> {
    let mut rdr = BitReader::new(input).map_err(|_| ZstdError::HuffStreamOverread)?;
    let mut out: Vec<u8> = Vec::with_capacity(target.min(1 << 20));
    while rdr.remaining() > 0 {
        if out.len() >= target {
            return Err(ZstdError::HuffOutputOverrun);
        }
        let idx = rdr.peek_bits(table.table_log) as usize;
        let e = table.dt[idx];
        let nbits = (e & 0xFF) as i64;
        if nbits == 0 {
            // Unreachable for validated tables (Kraft equality covers
            // the whole table); guard against corrupt input.
            return Err(ZstdError::CorruptHuffWeights);
        }
        let sym = (e >> 8) as u8;
        rdr.advance(nbits);
        out.push(sym);
    }
    if rdr.remaining() < 0 {
        return Err(ZstdError::HuffStreamOverread);
    }
    if out.len() != target {
        return Err(ZstdError::HuffStreamNotConsumed);
    }
    Ok(out)
}

/// Decodes four interleaved Huffman streams (4X layout).
///
/// Each stream writes its own slot of `ceil(target/4)` symbols; slots are
/// clamped to the target size. The reference rejects some small-target
/// boundary cases it cannot interleave (e.g. target 3 or 5); this decoder
/// accepts them per the mathematical slot layout — divergence documented,
/// valid corpora never hit the boundary.
fn huff_decode_4x(table: &HuffTable, input: &[u8], target: usize) -> Result<Vec<u8>, ZstdError> {
    if input.len() < 6 {
        return Err(ZstdError::LiteralsSectionTooSmall);
    }
    let lengths = [
        u16::from_le_bytes([input[0], input[1]]) as usize,
        u16::from_le_bytes([input[2], input[3]]) as usize,
        u16::from_le_bytes([input[4], input[5]]) as usize,
    ];
    let mut start = 6usize;
    let mut streams: [&[u8]; 4] = [&[], &[], &[], &[]];
    for i in 0..3 {
        let len = lengths[i];
        // klauspost parity: a stream reaching exactly the input end is
        // rejected ("truncated input (or invalid offset)").
        if start + len >= input.len() {
            return Err(ZstdError::Truncated);
        }
        streams[i] = &input[start..start + len];
        start += len;
    }
    streams[3] = &input[start..];

    let dst_every = target.div_ceil(4);
    let mut out = vec![0u8; target];
    for i in 0..4 {
        let slot = target.saturating_sub(i * dst_every).min(dst_every);
        if slot == 0 {
            continue;
        }
        let decoded = huff_decode_1x(table, streams[i], slot)?;
        out[i * dst_every..i * dst_every + slot].copy_from_slice(&decoded);
    }
    Ok(out)
}
// ---------------------------------------------------------------------------
// Literals section
// ---------------------------------------------------------------------------

/// Decodes the literals section of a compressed block.
///
/// Returns the regenerated literals and the number of block bytes the
/// section consumed. Body lengths follow the reference exactly: Raw uses
/// `regen`, RLE uses one byte, Compressed/Treeless use `comp`.
fn decode_literals(
    data: &[u8],
    window: usize,
    huff: &mut Option<HuffTable>,
) -> Result<(Vec<u8>, usize), ZstdError> {
    if data.len() < 2 {
        return Err(ZstdError::BlockTooSmall);
    }
    let b0 = data[0];
    let lit_type = b0 & 3;
    let size_format = (b0 >> 2) & 3;

    // Header parse yields (regen, comp, header length, 4-stream flag).
    let (regen, comp, hdr_len, four_streams): (usize, usize, usize, bool) = match lit_type {
        0 | 1 => {
            // Raw / RLE literals.
            match size_format {
                0 | 2 => ((b0 >> 3) as usize, 0, 1, false),
                1 => {
                    // J (defensive, unreachable): the entry check above
                    // already rejected inputs shorter than two bytes.
                    if data.len() < 2 {
                        return Err(ZstdError::BlockTooSmall);
                    }
                    ((b0 >> 4) as usize | ((data[1] as usize) << 4), 0, 2, false)
                }
                _ => {
                    if data.len() < 3 {
                        return Err(ZstdError::BlockTooSmall);
                    }
                    (
                        (b0 >> 4) as usize | ((data[1] as usize) << 4) | ((data[2] as usize) << 12),
                        0,
                        3,
                        false,
                    )
                }
            }
        }
        _ => {
            // Compressed / Treeless literals.
            match size_format {
                0 | 1 => {
                    if data.len() < 3 {
                        return Err(ZstdError::BlockTooSmall);
                    }
                    let n =
                        (b0 >> 4) as usize | ((data[1] as usize) << 4) | ((data[2] as usize) << 12);
                    (n & 1023, n >> 10, 3, size_format == 1)
                }
                2 => {
                    if data.len() < 4 {
                        return Err(ZstdError::BlockTooSmall);
                    }
                    let n = (b0 >> 4) as usize
                        | ((data[1] as usize) << 4)
                        | ((data[2] as usize) << 12)
                        | ((data[3] as usize) << 20);
                    (n & 16_383, n >> 14, 4, true)
                }
                _ => {
                    if data.len() < 5 {
                        return Err(ZstdError::BlockTooSmall);
                    }
                    let n = (b0 >> 4) as usize
                        | ((data[1] as usize) << 4)
                        | ((data[2] as usize) << 12)
                        | ((data[3] as usize) << 20)
                        | ((data[4] as usize) << 28);
                    (n & 262_143, n >> 18, 5, true)
                }
            }
        }
    };

    if regen > window.min(MAX_COMPRESSED_BLOCK_SIZE) {
        return Err(ZstdError::LiteralsTooLarge);
    }

    let body_len = match lit_type {
        0 => regen,
        1 => 1,
        _ => comp,
    };
    if data.len() < hdr_len + body_len {
        return Err(ZstdError::BlockTooSmall);
    }
    let body = &data[hdr_len..hdr_len + body_len];
    let consumed = hdr_len + body_len;

    let literals = match lit_type {
        0 => body.to_vec(),
        1 => vec![body[0]; regen],
        // lit_type = b0 & 3, so `_` covers Compressed (2) and Treeless (3).
        _ => {
            let decoded;
            if lit_type == 3 {
                // Treeless: reuse the history table.
                let t = huff.as_ref().ok_or(ZstdError::TreelessWithoutHistory)?;
                decoded = if four_streams {
                    huff_decode_4x(t, body, regen)?
                } else {
                    huff_decode_1x(t, body, regen)?
                };
            } else {
                // Compressed: read the table, then decode the remainder.
                let (t, c) = read_huff_table(body)?;
                // J (defensive, unreachable): the table reader validates
                // its own weight-section bounds before returning the
                // consumed count, so c <= body.len() always.
                if c > body.len() {
                    return Err(ZstdError::LiteralsSectionTooSmall);
                }
                let stream = &body[c..];
                decoded = if four_streams {
                    huff_decode_4x(&t, stream, regen)?
                } else {
                    huff_decode_1x(&t, stream, regen)?
                };
                *huff = Some(t);
            }
            decoded
        }
    };
    Ok((literals, consumed))
}

// ---------------------------------------------------------------------------
// Sequences section
// ---------------------------------------------------------------------------

/// Decoded sequence triple (baseline-inclusive values).
#[derive(Clone, Copy)]
struct SeqVals {
    ll: usize,
    ml: usize,
    mo: usize,
}

/// Reads the sequences section header and distribution tables, decodes
/// all sequences (pass 1, reference `decode` checks), then executes them
/// (pass 2, reference `executeSimple` checks and copies).
#[allow(clippy::too_many_arguments)]
fn decode_sequences(
    seq_section: &[u8],
    literals: &[u8],
    window: usize,
    tables: &mut [Option<FseTable>; 3],
    prev_offsets: &mut [u32; 3],
    out: &mut Vec<u8>,
    hist: &[u8],
) -> Result<(), ZstdError> {
    if seq_section.is_empty() {
        return Err(ZstdError::BlockTooSmall);
    }
    let mut br = ByteReader::new(seq_section);

    // Number_of_Sequences (reference surfaces short headers as
    // ErrBlockTooSmall; keep the taxonomy).
    // J (defensive, unreachable): the is_empty check above guarantees at
    // least one byte, so `remain() < 1` never fires here.
    let byte0 = if br.remain() < 1 {
        return Err(ZstdError::BlockTooSmall);
    } else {
        br.next_u8()?
    };
    let n_seqs = if byte0 < 128 {
        byte0 as usize
    } else if byte0 < 255 {
        if br.remain() < 1 {
            return Err(ZstdError::BlockTooSmall);
        }
        let b1 = br.next_u8()?;
        (((byte0 - 128) as usize) << 8) | b1 as usize
    } else {
        if br.remain() < 2 {
            return Err(ZstdError::BlockTooSmall);
        }
        let b1 = br.next_u8()?;
        let b2 = br.next_u8()?;
        0x7F00 + b1 as usize + ((b2 as usize) << 8)
    };
    if n_seqs == 0 {
        if br.remain() != 0 {
            return Err(ZstdError::SequencesHeaderWithTrailingData);
        }
        // Output defined solely by the literals section.
        out.extend_from_slice(literals);
        return Ok(());
    }

    // Mode byte + per-table distributions (order LL, OF, ML).
    if br.remain() < 1 {
        return Err(ZstdError::BlockTooSmall);
    }
    let comp_mode = br.next_u8()?;
    if comp_mode & 3 != 0 {
        return Err(ZstdError::SequencesModeReservedBits);
    }
    let sym_tables = [
        symbol_tables::ll(),
        symbol_tables::of(),
        symbol_tables::ml(),
    ];
    for i in 0..3 {
        let mode = (comp_mode >> (6 - i * 2)) & 3;
        match mode {
            0 => {
                // Predefined distribution.
                let (norm, symbol_len, table_log) = match i {
                    TABLE_LL => (predefined::LL, predefined::LL.len(), 6u32),
                    TABLE_OF => (predefined::OF, predefined::OF.len(), 5u32),
                    _ => (predefined::ML, predefined::ML.len(), 6u32),
                };
                let mut dt = build_d_table(norm, symbol_len, table_log, false)?;
                transform_table(&mut dt, &sym_tables[i])?;
                tables[i] = Some(FseTable { dt, table_log });
            }
            1 => {
                // RLE mode: single symbol byte.
                if br.remain() < 1 {
                    return Err(ZstdError::BlockTooSmall);
                }
                let v = br.next_u8()?;
                if (v as usize) >= sym_tables[i].len() {
                    return Err(ZstdError::CorruptSymbolRange);
                }
                let lu = sym_tables[i][v as usize];
                tables[i] = Some(FseTable {
                    dt: vec![DecEntry {
                        nb_bits: 0,
                        symbol: v,
                        new_state: 0,
                        baseline: lu.baseline,
                        add_bits: lu.add_bits,
                    }],
                    table_log: 0,
                });
            }
            2 => {
                // FSE-compressed distribution.
                let parsed = read_n_count(
                    &mut br,
                    FSE_SEQ_TABLE_LOG_MAX,
                    Some(MAX_TABLE_SYMBOL[i]),
                    ZstdError::CorruptFseTable,
                )?;
                let mut dt =
                    build_d_table(&parsed.norm, parsed.symbol_len, parsed.table_log, false)?;
                transform_table(&mut dt, &sym_tables[i])?;
                tables[i] = Some(FseTable {
                    dt,
                    table_log: parsed.table_log,
                });
            }
            _ => {
                // Repeat mode: keep the previous table. A missing history
                // is surfaced in the state-initialization step below —
                // reference parity: Go sets a repeat flag during the table
                // pass and only fails ("sequence decoder not defined") in
                // initialize, i.e. after the bitstream init check.
            }
        }
        // J (defensive, unreachable): the mode handlers keep the reader
        // within bounds — RLE checks the remaining length first, and the
        // FSE header reader's realignment arithmetic (bounded bit counts
        // plus the guarded try_advance / near-end rewind) never leaves
        // `off` past the end.
        if br.overread() {
            return Err(ZstdError::Truncated);
        }
    }

    // Entropy payload (backward bit stream).
    let mut rdr = BitReader::new(br.unread()).map_err(|_| ZstdError::SeqStreamOverread)?;

    // Initial states, read in reference order: LL, OF, ML.
    let mut states = [DecEntry::ZERO; 3];
    for i in 0..3 {
        let t = tables[i].as_ref().ok_or(ZstdError::CorruptFseTable)?;
        let idx = rdr.read_bits(t.table_log, true, ZstdError::SeqStreamOverread)? as usize;
        states[i] = t.dt[idx];
    }

    let max_block = window.min(MAX_COMPRESSED_BLOCK_SIZE);

    // Pass 1: decode all sequences with the reference decode-phase checks
    // (in order: zero-offset, match length, block size, literal budget).
    let mut seqs: Vec<SeqVals> = Vec::with_capacity(n_seqs.min(4096));
    let mut seq_size: usize = 0;
    let mut lit_remain = literals.len();
    for i in 0..n_seqs {
        let ll_e = states[TABLE_LL];
        let ml_e = states[TABLE_ML];
        let of_e = states[TABLE_OF];

        let mut ll = ll_e.baseline as usize;
        let ll_b = ll_e.add_bits;
        let mut ml = ml_e.baseline as usize;
        let ml_b = ml_e.add_bits;
        let mut mo = of_e.baseline as usize;
        let mo_b = of_e.add_bits;

        // Extra bits read in reverse order: OF, ML, LL.
        mo += rdr.read_bits(mo_b as u32, true, ZstdError::SeqStreamOverread)? as usize;
        ml += rdr.read_bits(ml_b as u32, true, ZstdError::SeqStreamOverread)? as usize;
        ll += rdr.read_bits(ll_b as u32, true, ZstdError::SeqStreamOverread)? as usize;

        // Offset resolution (repeat-offset rules; D-35 deviation for
        // `Repeated_Offset1 - 1 == 0`).
        if mo_b > 1 {
            prev_offsets[2] = prev_offsets[1];
            prev_offsets[1] = prev_offsets[0];
            prev_offsets[0] = mo as u32;
        } else {
            if ll == 0 {
                // literals_length == 0: repeated offsets shift by one.
                mo += 1;
            }
            if mo == 0 {
                mo = prev_offsets[0] as usize;
            } else {
                let temp = resolve_repeat_offset(mo, prev_offsets)?;
                if mo != 1 {
                    prev_offsets[2] = prev_offsets[1];
                }
                prev_offsets[1] = prev_offsets[0];
                prev_offsets[0] = temp;
                mo = temp as usize;
            }
        }

        // Decode-phase validation (reference order).
        if mo == 0 && ml > 0 {
            return Err(ZstdError::BadSequence);
        }
        // J (defensive, unreachable): the match-length symbol table tops
        // out at baseline 65539 + 16 extra bits = 131074 = MAX_MATCH_LEN,
        // so the decoded length can never exceed the cap.
        if ml > MAX_MATCH_LEN {
            return Err(ZstdError::BadSequence);
        }
        seq_size = seq_size.saturating_add(ll).saturating_add(ml);
        if seq_size > max_block {
            return Err(ZstdError::BlockOutputTooLarge);
        }
        // Reference decrements litRemain by ll and errors on negative.
        lit_remain = lit_remain.checked_sub(ll).ok_or(ZstdError::BadSequence)?;

        seqs.push(SeqVals { ll, ml, mo });
        if i + 1 == n_seqs {
            // Last sequence: no state update.
            break;
        }

        // State update: one combined read laid out [LL][ML][OF] from MSB.
        let n = ll_e.nb_bits as u32 + ml_e.nb_bits as u32 + of_e.nb_bits as u32;
        if n == 0 {
            for (j, e) in states.iter_mut().enumerate() {
                let mask = tables[j].as_ref().map_or(0, |t| t.mask());
                *e = tables[j].as_ref().unwrap().dt[(e.new_state as usize) & mask];
            }
        } else {
            let bits = rdr.read_bits(n, true, ZstdError::SeqStreamOverread)?;
            // State-update layout is [OF.nbBits][ML.nbBits][LL.nbBits] from
            // LSB. The reference keys the shifts/masks on the per-state
            // transition bit counts (nb_bits) — NOT the symbol value extra
            // bits (add_bits) that drive literal/match decoding above.
            let ml_nb = ml_e.nb_bits as u32;
            let of_nb = of_e.nb_bits as u32;
            let ml_mask = (1u32 << (ml_nb & 15)) - 1;
            let of_mask = (1u32 << (of_nb & 15)) - 1;
            // Reference masks shift counts with & 31 (uint semantics);
            // keep the masks so corrupt wide tables cannot panic here.
            let ll_add = bits >> ((ml_nb + of_nb) & 31);
            let ml_add = (bits >> (of_nb & 31)) & ml_mask;
            let of_add = bits & of_mask;
            let masks = [
                tables[TABLE_LL].as_ref().unwrap().mask(),
                tables[TABLE_OF].as_ref().unwrap().mask(),
                tables[TABLE_ML].as_ref().unwrap().mask(),
            ];
            states[TABLE_LL] = tables[TABLE_LL].as_ref().unwrap().dt
                [(ll_e.new_state as usize + ll_add as usize) & masks[TABLE_LL]];
            states[TABLE_OF] = tables[TABLE_OF].as_ref().unwrap().dt
                [(of_e.new_state as usize + of_add as usize) & masks[TABLE_OF]];
            states[TABLE_ML] = tables[TABLE_ML].as_ref().unwrap().dt
                [(ml_e.new_state as usize + ml_add as usize) & masks[TABLE_ML]];
        }
    }

    seq_size = seq_size.saturating_add(lit_remain);
    if seq_size > max_block {
        return Err(ZstdError::BlockOutputTooLarge);
    }
    // Strict close: the sequence bitstream must be consumed exactly.
    if rdr.remaining() != 0 {
        return Err(if rdr.remaining() > 0 {
            ZstdError::SeqStreamNotConsumed
        } else {
            // J (defensive, unreachable): every read above is strict and
            // rejects before dipping below zero, so the remainder cannot
            // go negative here.
            ZstdError::SeqStreamOverread
        });
    }

    // Pass 2: execute (reference `executeSimple`).
    let start_len = out.len();
    let mut lit_pos = 0usize;
    for seq in &seqs {
        // Literals first; the offset check uses the post-copy position.
        out.extend_from_slice(&literals[lit_pos..lit_pos + seq.ll]);
        lit_pos += seq.ll;
        let t = out.len() - start_len;

        if seq.mo > t + hist.len() || seq.mo > window {
            return Err(ZstdError::BadMatchOffset);
        }

        // Copy from history when the match starts before the block.
        let mut ml_rem = seq.ml;
        let v = seq.mo as isize - t as isize;
        if v > 0 {
            let start = hist.len() - v as usize;
            if ml_rem > v as usize {
                out.extend_from_slice(&hist[start..]);
                ml_rem -= v as usize;
            } else {
                out.extend_from_slice(&hist[start..start + ml_rem]);
                ml_rem = 0;
            }
        }
        // Overlapping copy within the current block output.
        if ml_rem > 0 {
            let t1 = out.len() - start_len;
            let start = t1 - seq.mo;
            for k in 0..ml_rem {
                let b = out[start + k];
                out.push(b);
            }
        }
    }
    // Final literals.
    out.extend_from_slice(&literals[lit_pos..]);
    Ok(())
}

/// Resolves a repeat-offset code (2 or 3) against the offset history;
/// code 3 with `Repeated_Offset1 == 1` fails closed (D-35 deviation —
/// the reference forces the offset to 1 there).
fn resolve_repeat_offset(mo: usize, prev_offsets: &[u32; 3]) -> Result<u32, ZstdError> {
    if mo == 3 {
        prev_offsets[0]
            .checked_sub(1)
            .ok_or(ZstdError::ZeroRepeatOffset)
    } else {
        Ok(prev_offsets[mo])
    }
}

// ---------------------------------------------------------------------------
// Compressed block
// ---------------------------------------------------------------------------

/// Decodes one compressed block into `out` (history = `hist`).
#[allow(clippy::too_many_arguments)]
fn decode_compressed_block(
    data: &[u8],
    window: usize,
    tables: &mut [Option<FseTable>; 3],
    prev_offsets: &mut [u32; 3],
    huff: &mut Option<HuffTable>,
    hist: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ZstdError> {
    if data.len() < 2 {
        return Err(ZstdError::BlockTooSmall);
    }
    let (literals, consumed) = decode_literals(data, window, huff)?;
    let seq_section = &data[consumed..];
    decode_sequences(
        seq_section,
        &literals,
        window,
        tables,
        prev_offsets,
        out,
        hist,
    )
}

// ---------------------------------------------------------------------------
// Frame decoding
// ---------------------------------------------------------------------------

/// One decoded Zstandard frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Decoded frame content.
    pub content: Vec<u8>,
    /// Number of input bytes the frame (including checksum) consumed.
    pub consumed: usize,
}

/// Decodes one Zstandard frame from the front of `input`.
///
/// Skippable frames preceding the zstd frame are skipped. `max_decoded`
/// is the caller's hard cap on the decoded size (fail-closed against
/// hostile inputs, D-35). Returns the decoded content and the total
/// number of input bytes consumed (frame + trailing checksum).
pub fn decode_frame(input: &[u8], max_decoded: usize) -> Result<DecodedFrame, ZstdError> {
    let mut pos = 0usize;

    // Skip skippable frames (magic 0x50 0x2A 0x4D 0x18 + LE size).
    loop {
        if input.len() - pos < 4 {
            return Err(ZstdError::MagicMismatch);
        }
        let sig = [input[pos], input[pos + 1], input[pos + 2], input[pos + 3]];
        if sig[1] == 0x2A && sig[2] == 0x4D && sig[3] == 0x18 && sig[0] & 0xF0 == 0x50 {
            if input.len() - pos < 8 {
                return Err(ZstdError::Truncated);
            }
            let size = u32::from_le_bytes([
                input[pos + 4],
                input[pos + 5],
                input[pos + 6],
                input[pos + 7],
            ]) as usize;
            if input.len() - pos - 8 < size {
                return Err(ZstdError::Truncated);
            }
            pos += 8 + size;
            continue;
        }
        break;
    }

    if input.len() - pos < 4 || input[pos..pos + 4] != FRAME_MAGIC {
        return Err(ZstdError::MagicMismatch);
    }
    pos += 4;

    // Frame header descriptor.
    if pos >= input.len() {
        return Err(ZstdError::Truncated);
    }
    let fhd = input[pos];
    pos += 1;
    let single_segment = fhd & (1 << 5) != 0;
    if fhd & (1 << 3) != 0 {
        return Err(ZstdError::ReservedBitSet);
    }

    // Window descriptor (only when not single-segment).
    let mut window: u64 = 0;
    if !single_segment {
        if pos >= input.len() {
            return Err(ZstdError::Truncated);
        }
        let wd = input[pos];
        pos += 1;
        let window_log = 10 + (wd >> 3);
        let base = 1u64 << window_log;
        window = base + (base / 8) * (wd & 7) as u64;
        if window > MAX_WINDOW_SIZE {
            return Err(ZstdError::WindowSizeTooLarge);
        }
    }

    // Dictionary ID (zero required — dictionaries fail closed, D-35).
    let dict_size = match fhd & 3 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    if dict_size > 0 {
        if input.len() - pos < dict_size {
            return Err(ZstdError::Truncated);
        }
        let mut id = 0u32;
        for i in 0..dict_size {
            id |= (input[pos + i] as u32) << (8 * i);
        }
        pos += dict_size;
        if id != 0 {
            return Err(ZstdError::DictionaryUnsupported);
        }
    }

    // Frame content size.
    let v = fhd >> 6;
    let fcs_size = if v == 0 {
        if single_segment { 1 } else { 0 }
    } else {
        1usize << v
    };
    let mut fcs: Option<u64> = None;
    if fcs_size > 0 {
        if input.len() - pos < fcs_size {
            return Err(ZstdError::Truncated);
        }
        let raw = match fcs_size {
            1 => input[pos] as u64,
            // Two-byte FCS field carries an offset of 256.
            2 => u16::from_le_bytes([input[pos], input[pos + 1]]) as u64 + 256,
            4 => u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                as u64,
            _ => u64::from_le_bytes([
                input[pos],
                input[pos + 1],
                input[pos + 2],
                input[pos + 3],
                input[pos + 4],
                input[pos + 5],
                input[pos + 6],
                input[pos + 7],
            ]),
        };
        pos += fcs_size;
        // Fail-closed: RFC-reserved FCS values (D-35 deviation — the
        // reference treats 2^64-1 as "unknown" instead of rejecting).
        if fcs_size == 8 && raw >= u64::MAX - 1 {
            return Err(ZstdError::ReservedFrameContentSize);
        }
        fcs = Some(raw);
    }

    let has_checksum = fhd & (1 << 2) != 0;

    // Window finalization.
    if window == 0 && single_segment {
        window = fcs.unwrap_or(0).max(MIN_WINDOW_SIZE);
        if window > max_decoded as u64 {
            return Err(ZstdError::MaxDecodedExceeded);
        }
    }
    // J (defensive, unreachable): both window paths floor at the minimum
    // — the descriptor yields window_log >= 10 (base >= 1024), and the
    // single-segment finalization above clamps to MIN_WINDOW_SIZE.
    if window < MIN_WINDOW_SIZE {
        return Err(ZstdError::WindowSizeTooSmall);
    }
    if window > max_decoded as u64 {
        return Err(ZstdError::MaxDecodedExceeded);
    }
    let window = window as usize;

    let mut content: Vec<u8> = Vec::new();
    let mut crc = Xxh64::new();
    let mut tables: [Option<FseTable>; 3] = [None, None, None];
    let mut prev_offsets = [1u32, 4, 8];
    let mut huff: Option<HuffTable> = None;

    // Block loop.
    loop {
        if input.len() - pos < 3 {
            return Err(ZstdError::Truncated);
        }
        let bh =
            (input[pos] as u32) | ((input[pos + 1] as u32) << 8) | ((input[pos + 2] as u32) << 16);
        pos += 3;
        let last = bh & 1 != 0;
        let btype = (bh >> 1) & 3;
        let size = (bh >> 3) as usize;
        if btype == 3 {
            return Err(ZstdError::ReservedBlockType);
        }
        if size > MAX_COMPRESSED_BLOCK_SIZE || size > window {
            return Err(ZstdError::BlockSizeTooLarge);
        }
        if btype == 2 && size < 2 {
            return Err(ZstdError::BlockTooSmall);
        }

        match btype {
            0 => {
                // Raw block.
                if input.len() - pos < size {
                    return Err(ZstdError::Truncated);
                }
                let data = &input[pos..pos + size];
                pos += size;
                content.extend_from_slice(data);
                crc.update(data);
            }
            1 => {
                // RLE block: consumes exactly one data byte regardless of
                // the declared size (reference parity).
                if input.len() - pos < 1 {
                    return Err(ZstdError::Truncated);
                }
                let v = input[pos];
                pos += 1;
                let block_out = vec![v; size];
                content.extend_from_slice(&block_out);
                crc.update(&block_out);
            }
            2 => {
                // Compressed block.
                if input.len() - pos < size {
                    return Err(ZstdError::Truncated);
                }
                let data = &input[pos..pos + size];
                pos += size;
                // Reference architecture: the block output buffer is
                // separate from the history slice, so match copies never
                // alias the destination. The history is the trailing
                // `min(content.len(), window)` bytes already decoded — the
                // exact span a match offset can legally reach back to.
                let hist_start = content.len().saturating_sub(window);
                let mut block_out: Vec<u8> = Vec::new();
                {
                    let hist = &content[hist_start..];
                    decode_compressed_block(
                        data,
                        window,
                        &mut tables,
                        &mut prev_offsets,
                        &mut huff,
                        hist,
                        &mut block_out,
                    )?;
                }
                crc.update(&block_out);
                content.extend_from_slice(&block_out);
            }
            // J (defensive, unreachable): block type 3 is rejected above
            // (ReservedBlockType), so only types 0-2 reach this match.
            _ => unreachable!(),
        }

        if content.len() > max_decoded {
            return Err(ZstdError::MaxDecodedExceeded);
        }
        if let Some(fcs) = fcs
            && content.len() as u64 > fcs
        {
            return Err(ZstdError::FrameSizeExceeded);
        }
        if last {
            break;
        }
    }

    if let Some(fcs) = fcs
        && content.len() as u64 != fcs
    {
        return Err(ZstdError::FrameSizeMismatch);
    }
    if has_checksum {
        if input.len() - pos < 4 {
            return Err(ZstdError::Truncated);
        }
        let want = u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
        pos += 4;
        let got = crc.finalize() as u32;
        if got != want {
            return Err(ZstdError::CrcMismatch);
        }
    }

    Ok(DecodedFrame {
        content,
        consumed: pos,
    })
}
// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn xxh64_of(data: &[u8]) -> u64 {
        let mut d = Xxh64::new();
        d.update(data);
        d.finalize()
    }

    /// Asserts the error variant of a `Result` whose success type lacks
    /// `Debug`/`PartialEq` (DecEntry, NormCount, HuffTable, ...).
    fn assert_err_with<T>(result: Result<T, ZstdError>, expected: ZstdError) {
        assert_eq!(result.err(), Some(expected));
    }

    #[test]
    fn xxh64_known_vectors() {
        // Canonical XXH64 values (xxHash test suite).
        assert_eq!(xxh64_of(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64_of(b"abc"), 0x44BC_2CF5_AD77_0999);
    }

    #[test]
    fn xxh64_streaming_matches_single_shot() {
        let data: Vec<u8> = (0..100u32).map(|i| (i % 251) as u8).collect();
        let mut single = Xxh64::new();
        single.update(&data);
        let mut streaming = Xxh64::new();
        streaming.update(&data[..37]);
        streaming.update(&data[37..38]);
        streaming.update(&data[38..]);
        assert_eq!(single.finalize(), streaming.finalize());

        // Boundary: exactly 32 bytes.
        let d32 = [7u8; 32];
        let mut a = Xxh64::new();
        a.update(&d32);
        let mut b = Xxh64::new();
        b.update(&d32[..16]);
        b.update(&d32[16..]);
        assert_eq!(a.finalize(), b.finalize());
    }

    #[test]
    fn bitreader_backward_semantics() {
        // 0x05: terminator at bit position 2; useful bits below: pos1=0, pos0=1.
        let mut rdr = BitReader::new(&[0x05]).unwrap();
        assert_eq!(rdr.remaining(), 2);
        assert_eq!(
            rdr.read_bits(1, true, ZstdError::SeqStreamOverread)
                .unwrap(),
            0
        );
        assert_eq!(
            rdr.read_bits(1, true, ZstdError::SeqStreamOverread)
                .unwrap(),
            1
        );
        assert_eq!(rdr.remaining(), 0);

        // Multi-bit read: first-read bit becomes the MSB.
        // 0x13 = 0b0001_0011: terminator at pos 4; pos3..0 = 0,0,1,1.
        let mut rdr2 = BitReader::new(&[0x13]).unwrap();
        assert_eq!(
            rdr2.read_bits(4, true, ZstdError::SeqStreamOverread)
                .unwrap(),
            0b0011
        );
        assert_eq!(rdr2.remaining(), 0);

        // Strict overread errors; lenient zero-pads.
        let mut rdr3 = BitReader::new(&[0x01]).unwrap();
        assert_eq!(rdr3.remaining(), 0);
        assert!(
            rdr3.read_bits(1, true, ZstdError::SeqStreamOverread)
                .is_err()
        );
        let mut rdr4 = BitReader::new(&[0x01]).unwrap();
        assert_eq!(rdr4.get_bits_zero_when_done(3), 0);
    }

    #[test]
    fn bitreader_init_errors() {
        assert!(BitReader::new(&[]).is_err());
        assert!(BitReader::new(&[0x00]).is_err());
    }

    #[test]
    fn symbol_table_spot_values() {
        let ll = symbol_tables::ll();
        assert_eq!(ll.len(), 36);
        assert_eq!(
            ll[0],
            BaseOffset {
                baseline: 0,
                add_bits: 0
            }
        );
        assert_eq!(
            ll[15],
            BaseOffset {
                baseline: 15,
                add_bits: 0
            }
        );
        assert_eq!(
            ll[35],
            BaseOffset {
                baseline: 65536,
                add_bits: 16
            }
        );

        let of = symbol_tables::of();
        assert_eq!(of.len(), 31);
        assert_eq!(
            of[0],
            BaseOffset {
                baseline: 0,
                add_bits: 0
            }
        );
        assert_eq!(
            of[1],
            BaseOffset {
                baseline: 1,
                add_bits: 1
            }
        );
        assert_eq!(
            of[2],
            BaseOffset {
                baseline: 1,
                add_bits: 2
            }
        );
        assert_eq!(
            of[30],
            BaseOffset {
                baseline: (1 << 30) - 3,
                add_bits: 30
            }
        );

        let ml = symbol_tables::ml();
        assert_eq!(ml.len(), 53);
        assert_eq!(
            ml[0],
            BaseOffset {
                baseline: 3,
                add_bits: 0
            }
        );
        assert_eq!(
            ml[31],
            BaseOffset {
                baseline: 34,
                add_bits: 0
            }
        );
        assert_eq!(
            ml[52],
            BaseOffset {
                baseline: 65539,
                add_bits: 16
            }
        );
    }

    #[test]
    fn predefined_tables_build() {
        assert_eq!(predefined::LL.len(), 36);
        assert_eq!(predefined::OF.len(), 29);
        assert_eq!(predefined::ML.len(), 53);
        let ll = build_d_table(predefined::LL, 36, 6, false).unwrap();
        assert_eq!(ll.len(), 64);
        let of = build_d_table(predefined::OF, 29, 5, false).unwrap();
        assert_eq!(of.len(), 32);
        let ml = build_d_table(predefined::ML, 53, 6, false).unwrap();
        assert_eq!(ml.len(), 64);
    }

    // -- Frame construction helpers -----------------------------------------

    fn raw_block(last: bool, data: &[u8]) -> Vec<u8> {
        let bh = (last as u32) | ((data.len() as u32) << 3);
        let mut out = vec![bh as u8, (bh >> 8) as u8, (bh >> 16) as u8];
        out.extend_from_slice(data);
        out
    }

    fn rle_block(last: bool, size: usize, byte: u8) -> Vec<u8> {
        let bh = (last as u32) | (1 << 1) | ((size as u32) << 3);
        vec![bh as u8, (bh >> 8) as u8, (bh >> 16) as u8, byte]
    }

    /// Magic + FHD(no flags) + window descriptor (1 KiB) + blocks.
    fn plain_frame(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00);
        frame.push(0x00);
        for b in blocks {
            frame.extend_from_slice(b);
        }
        frame
    }

    #[test]
    fn raw_frame_roundtrip() {
        let data = b"hello aeris zstd decoder";
        let frame = plain_frame(&[raw_block(true, data)]);
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, data);
        assert_eq!(out.consumed, frame.len());
    }

    #[test]
    fn rle_frame_roundtrip() {
        let frame = plain_frame(&[rle_block(true, 100, 0xAB)]);
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, vec![0xAB; 100]);
    }

    #[test]
    fn rle_block_zero_size_still_consumes_one_byte() {
        // Reference parity: RLE consumes exactly one data byte even when
        // the declared size is zero.
        let frame = plain_frame(&[rle_block(true, 0, 0xFF)]);
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert!(out.content.is_empty());
        assert_eq!(out.consumed, frame.len());
    }

    #[test]
    fn multi_block_frame() {
        let blocks = vec![
            raw_block(false, b"aa"),
            rle_block(false, 10, b'b'),
            raw_block(true, b"cc"),
        ];
        let frame = plain_frame(&blocks);
        let out = decode_frame(&frame, 1 << 20).unwrap();
        let mut expected = b"aa".to_vec();
        expected.extend_from_slice(&b"b".repeat(10));
        expected.extend_from_slice(b"cc");
        assert_eq!(out.content, expected);
    }

    #[test]
    fn single_segment_fcs_roundtrip() {
        let data = b"abc";
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20); // single segment, FCS field v=0 -> 1 byte
        frame.push(3); // FCS = 3
        frame.extend_from_slice(&raw_block(true, data));
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, data);
    }

    #[test]
    fn two_byte_fcs_with_checksum() {
        // Mirrors corpus FHD variant 0x64: single segment + 2-byte FCS
        // (offset 256) + checksum.
        let data: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let sum = xxh64_of(&data) as u32;
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x64); // v=1 (2-byte FCS) | single segment | checksum
        let fcs_field = (data.len() as u16).wrapping_sub(256);
        frame.extend_from_slice(&fcs_field.to_le_bytes());
        frame.extend_from_slice(&raw_block(true, &data));
        frame.extend_from_slice(&sum.to_le_bytes());
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, data);
        assert_eq!(out.consumed, frame.len());
    }

    #[test]
    fn fcs_mismatch_and_exceeded() {
        let data = b"abc";
        // Declared 4, actual 3 -> mismatch.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(4);
        frame.extend_from_slice(&raw_block(true, data));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::FrameSizeMismatch
        );
        // Declared 2, block produces 3 -> exceeded during the block loop.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(2);
        frame.extend_from_slice(&raw_block(true, data));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::FrameSizeExceeded
        );
    }

    #[test]
    fn crc_ok_and_mismatch() {
        let data = b"checksum me";
        let sum = xxh64_of(data) as u32;
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x04); // checksum flag, non-single-segment
        frame.push(0x00); // window descriptor
        frame.extend_from_slice(&raw_block(true, data));
        frame.extend_from_slice(&sum.to_le_bytes());
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, data);

        // Corrupt the checksum.
        let mut bad = frame.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            decode_frame(&bad, 1 << 20).unwrap_err(),
            ZstdError::CrcMismatch
        );
    }

    #[test]
    fn max_decoded_cap() {
        let frame = plain_frame(&[raw_block(true, b"abcdef")]);
        assert_eq!(
            decode_frame(&frame, 3).unwrap_err(),
            ZstdError::MaxDecodedExceeded
        );
    }

    #[test]
    fn magic_and_header_errors() {
        // Bad magic.
        let mut frame = plain_frame(&[raw_block(true, b"x")]);
        frame[0] = 0x00;
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::MagicMismatch
        );
        // Too short.
        assert_eq!(
            decode_frame(&[0x28, 0xB5], 1 << 20).unwrap_err(),
            ZstdError::MagicMismatch
        );
        // Reserved FHD bit.
        let mut frame = plain_frame(&[raw_block(true, b"x")]);
        frame[4] |= 0x08;
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::ReservedBitSet
        );
    }

    #[test]
    fn reserved_block_type() {
        // Block type 3.
        let bh = 1u32 | (3 << 1);
        let mut frame = plain_frame(&[]);
        frame.push(bh as u8);
        frame.push(0);
        frame.push(0);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::ReservedBlockType
        );
    }

    #[test]
    fn block_size_exceeds_window() {
        // Window 1 KiB (wd=0), raw block declares 2000 bytes.
        let bh = 1u32 | (2000u32 << 3);
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00);
        frame.push(0x00);
        frame.push(bh as u8);
        frame.push((bh >> 8) as u8);
        frame.push((bh >> 16) as u8);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::BlockSizeTooLarge
        );
    }

    #[test]
    fn window_size_too_large() {
        // wd = 0xFF -> windowLog 41 -> beyond the 1<<29 cap.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00);
        frame.push(0xFF);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::WindowSizeTooLarge
        );
    }

    #[test]
    fn dictionary_id_fails_closed() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x01); // dict ID flag = 1 byte
        frame.push(0x00); // window descriptor
        frame.push(0x05); // dict ID = 5 -> unsupported
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::DictionaryUnsupported
        );
    }

    #[test]
    fn skippable_frame_is_skipped() {
        let payload = b"skip me";
        let mut frame = vec![0x50, 0x2A, 0x4D, 0x18];
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&plain_frame(&[raw_block(true, b"ok")]));
        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, b"ok");
        assert_eq!(out.consumed, frame.len());
    }

    #[test]
    fn truncated_frame() {
        let frame = plain_frame(&[raw_block(true, b"abcdef")]);
        // Chop the last block header byte.
        let truncated = &frame[..frame.len() - 1];
        assert_eq!(
            decode_frame(truncated, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
    }

    #[test]
    fn huff0_literals_handcrafted() {
        // Compressed literals (type 2, sizeFormat 0): regen=2, comp=3.
        // Table: direct weights [1, 1] -> implicit last weight 2,
        // tableLog=2, symbols 0/1 at indices 0/1, symbol 2 at 2/3.
        // Bitstream 0x11 = 0b0001_0001: terminator at bit position 4;
        // useful bits pos3..pos0 = 0,0,0,1. First index (tableLog=2):
        // (pos3,pos2) = 0 -> sym 0; second: (pos1,pos0) = 1 -> sym 1.
        let block_data = vec![
            0x22, // lit header: (regen=2)<<4 | sizeFormat 0 | type 2
            0xC0, // n = regen | comp<<10 = 2 | 3<<10 = 3074 -> b1 = 3074>>4 = 192
            0x00, // b2 = 3074>>12 = 0
            129,  // table header: oSize = 2
            0x11, // weights [1, 1]
            0x11, // bitstream
            0x00, // nSeqs = 0
        ];

        let bh = 1u32 | (2 << 1) | ((block_data.len() as u32) << 3);
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20); // single segment
        frame.push(2); // FCS = 2
        frame.push(bh as u8);
        frame.push((bh >> 8) as u8);
        frame.push((bh >> 16) as u8);
        frame.extend_from_slice(&block_data);

        let out = decode_frame(&frame, 1 << 20).unwrap();
        assert_eq!(out.content, vec![0, 1]);
    }

    #[test]
    fn treeless_without_history_errors() {
        // Treeless literals (type 3) with no previous table.
        let block_data = vec![
            0x13, // (regen=1)<<4 | sizeFormat 0 | type 3
            0x40, // n = 1 | 1<<10 = 1025 -> b1 = 1025>>4 = 64
            0x00, // b2 = 0
            0x01, // bitstream body (comp = 1)
            0x00, // nSeqs = 0
        ];
        let bh = 1u32 | (2 << 1) | ((block_data.len() as u32) << 3);
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(1); // FCS = 1
        frame.push(bh as u8);
        frame.push((bh >> 8) as u8);
        frame.push((bh >> 16) as u8);
        frame.extend_from_slice(&block_data);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::TreelessWithoutHistory
        );
    }

    #[test]
    fn sequences_zero_with_trailing_data() {
        // Raw literals (type 0, regen=1), then nSeqs=0 with trailing
        // bytes -> error.
        let block_data = vec![
            0x08, // (regen=1)<<3 | sizeFormat 0 | type 0
            0x5A, // literal byte
            0x00, // nSeqs = 0
            0xFF, // trailing data -> corruption
        ];
        let bh = 1u32 | (2 << 1) | ((block_data.len() as u32) << 3);
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(1);
        frame.push(bh as u8);
        frame.push((bh >> 8) as u8);
        frame.push((bh >> 16) as u8);
        frame.extend_from_slice(&block_data);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::SequencesHeaderWithTrailingData
        );
    }

    // -- Error taxonomy ------------------------------------------------------

    #[test]
    fn zstd_error_display_parity() {
        // Every ZstdError arm renders a stable diagnostics message.
        let cases: &[(ZstdError, &str)] = &[
            (ZstdError::Truncated, "truncated input"),
            (ZstdError::MagicMismatch, "zstd frame magic mismatch"),
            (
                ZstdError::ReservedBitSet,
                "reserved bit set in frame header",
            ),
            (
                ZstdError::DictionaryUnsupported,
                "non-zero Dictionary_ID (dictionaries unsupported)",
            ),
            (ZstdError::WindowSizeTooLarge, "window size too large"),
            (ZstdError::WindowSizeTooSmall, "window size too small"),
            (ZstdError::BlockSizeTooLarge, "block size too large"),
            (ZstdError::BlockTooSmall, "block or section too small"),
            (ZstdError::ReservedBlockType, "reserved block type"),
            (
                ZstdError::SequencesHeaderWithTrailingData,
                "zero sequences with trailing data",
            ),
            (
                ZstdError::SequencesModeReservedBits,
                "reserved bits in sequences mode byte",
            ),
            (ZstdError::CorruptFseTable, "corrupt FSE distribution table"),
            (
                ZstdError::CorruptSymbolRange,
                "symbol outside allowed range",
            ),
            (ZstdError::CorruptHuffWeights, "corrupt Huffman weights"),
            (
                ZstdError::LiteralsSectionTooSmall,
                "literals section too small",
            ),
            (
                ZstdError::LiteralsTooLarge,
                "regenerated literals size too large",
            ),
            (
                ZstdError::TreelessWithoutHistory,
                "treeless literals block without history table",
            ),
            (
                ZstdError::HuffOutputOverrun,
                "huffman decoding past target size",
            ),
            (
                ZstdError::HuffStreamNotConsumed,
                "huffman stream ended before target size",
            ),
            (ZstdError::HuffStreamOverread, "huffman bitstream overread"),
            (
                ZstdError::SeqStreamNotConsumed,
                "sequence bitstream not consumed exactly",
            ),
            (ZstdError::SeqStreamOverread, "sequence bitstream overread"),
            (ZstdError::ZeroRepeatOffset, "Repeated_Offset1 - 1 == 0"),
            (ZstdError::BadSequence, "invalid sequence"),
            (ZstdError::BadMatchOffset, "match offset beyond history"),
            (ZstdError::BlockOutputTooLarge, "block output too large"),
            (
                ZstdError::MaxDecodedExceeded,
                "decoded size exceeded hard cap",
            ),
            (ZstdError::FrameSizeExceeded, "frame content size exceeded"),
            (ZstdError::FrameSizeMismatch, "frame content size mismatch"),
            (
                ZstdError::ReservedFrameContentSize,
                "reserved frame content size value",
            ),
            (ZstdError::CrcMismatch, "content checksum mismatch"),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), *expected);
        }
    }

    // -- ByteReader / BitReader primitives -----------------------------------

    #[test]
    fn bytereader_padding_and_guards() {
        // Reference padding fallback: fewer than 4 bytes left packs the
        // LAST bytes of the whole section (klauspost uint32 parity).
        let br = ByteReader::new(&[0x01, 0x02, 0x03]);
        assert_eq!(br.uint32(), 0x03_02_01);
        // Exhausted reader (remaining <= 0) reads zero.
        let br = ByteReader::new(&[]);
        assert_eq!(br.uint32(), 0);
        // next_u8 fails closed at the end.
        let mut br = ByteReader::new(&[0x01]);
        assert_eq!(br.next_u8(), Ok(0x01));
        assert_eq!(br.next_u8(), Err(ZstdError::Truncated));
        // try_advance beyond the corruption horizon fails closed.
        let mut br = ByteReader::new(&[0u8; 4]);
        assert_eq!(br.try_advance(4 + 64 + 1), Err(ZstdError::CorruptFseTable));
        assert!(br.try_advance(64).is_ok());
    }

    #[test]
    fn bitreader_zero_pads_past_the_start() {
        // Terminator 0x81: highest bit at position 7 -> 7 useful bits
        // (only bit 0 is set). A lenient 10-bit read walks three
        // positions below zero and zero-pads (the reference register
        // model does the same): the useful bit ends up shifted into the
        // MSB slot after three pad zeros -> 0b1000.
        let mut rdr = BitReader::new(&[0x81]).unwrap();
        let value = rdr
            .read_bits(10, false, ZstdError::SeqStreamOverread)
            .unwrap();
        assert_eq!(value, 8);
        assert_eq!(rdr.remaining(), -3);
    }

    // -- FSE table building ---------------------------------------------------

    #[test]
    fn build_d_table_rejects_corrupt_distributions() {
        // More low-probability (-1) symbols than table rows.
        let norm = [-1i16; 33];
        assert_err_with(
            build_d_table(&norm, 33, 5, false),
            ZstdError::CorruptFseTable,
        );
        // Exactly table_size low-probability symbols: the threshold walk
        // lands below zero with nothing left to place.
        let norm = [-1i16; 32];
        assert_err_with(
            build_d_table(&norm, 32, 5, false),
            ZstdError::CorruptFseTable,
        );
        // The placement walk must land back on position 0.
        let mut norm = [0i16; 32];
        norm[0] = 1;
        assert_err_with(
            build_d_table(&norm, 2, 5, false),
            ZstdError::CorruptFseTable,
        );
        // A row whose symbol has no normalized count references state 0.
        // table_log 3 makes the modular step collapse (8 == 0 mod 8), so
        // the placement never advances and rows stay zero-filled.
        let norm = [0i16, 1];
        assert_err_with(
            build_d_table(&norm, 2, 3, false),
            ZstdError::CorruptFseTable,
        );
        // A transition state above the table log overflows the shift math.
        let mut norm = [0i16; 32];
        norm[0] = 64;
        assert_err_with(
            build_d_table(&norm, 32, 5, false),
            ZstdError::CorruptFseTable,
        );
        // A zero-bit self-loop row would spin forever.
        let mut norm = [0i16; 32];
        norm[0] = 32;
        assert_err_with(
            build_d_table(&norm, 32, 5, false),
            ZstdError::CorruptFseTable,
        );
    }

    #[test]
    fn transform_table_rejects_symbol_out_of_range() {
        // Symbols beyond the table type's vocabulary fail closed.
        let mut norm = [0i16; 256];
        norm[40] = 16;
        norm[41] = 16;
        let mut dt = match build_d_table(&norm, 42, 5, false) {
            Ok(dt) => dt,
            Err(e) => panic!("valid placement: {e:?}"),
        };
        assert_eq!(
            transform_table(&mut dt, &symbol_tables::ll()),
            Err(ZstdError::CorruptSymbolRange)
        );
    }

    // -- FSE header reader ----------------------------------------------------

    #[test]
    fn read_n_count_header_errors() {
        // Fewer than 4 bytes to start.
        let mut br = ByteReader::new(&[1, 2, 3]);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::Truncated,
        );
        // Table log above the variant cap.
        let mut br = ByteReader::new(&[0xFF, 0, 0, 0]);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
        // Zero-count symbols repeated near the end: every iteration adds
        // to the bit count without a realignment opportunity, and the
        // wrapping accounting crosses 32 before the close checks.
        let mut br = ByteReader::new(&[0x00, 0x00, 0x00, 0x00]);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
        // The charnum cap exits the loop with an unfinished distribution.
        let mut br = ByteReader::new(&[0x20, 0x00, 0x00, 0x00]);
        assert_err_with(
            read_n_count(&mut br, 9, Some(1), ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
    }

    #[test]
    fn read_n_count_zero_run_near_end() {
        // Zero-run encoding near the very end of the section: the 16-bit
        // run check hits the short-remain else branch, the 2-bit tail
        // walk consumes the rest, and the zero symbols fill the table.
        // Layout: nibble 0 = table log 5; symbol 1 reads count raw=1
        // (count 0 -> previous0); bytes 1..5 = FE FF FF 7F give the
        // 0xFFFF-run after the byte realignment; the trailing zeros keep
        // the distribution unfinished so the close checks reject.
        let mut br = ByteReader::new(&[0x10, 0xFE, 0xFF, 0xFF, 0x7F, 0x00]);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
    }

    #[test]
    fn read_n_count_zero_run_over_255_rejected() {
        // Zero-run accumulation crossing the 255-symbol cap: symbol 1
        // reads raw count 1 (count 0 -> previous0), then the long run of
        // 0xFFFF groups plus the 2-bit tail pushes n0 past 255 before the
        // guard fires. Layout: nibble 0 = table log 5; byte 1 = 0xFE sets
        // bit 1 for the post-realignment 0xFFFF pattern; the 0xFF filler
        // feeds twelve 24-step iterations.
        let mut bytes = vec![0x10, 0xFE];
        bytes.extend_from_slice(&[0xFF; 26]);
        let mut br = ByteReader::new(&bytes);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
    }

    #[test]
    fn read_n_count_single_symbol_distribution_rejected() {
        // A distribution that completes after a single symbol: the path-2
        // raw count 63 (63 >= threshold 32, minus max 30 = 33, minus one
        // = 32) drains `remaining` from 33 to 1 with charnum still 1;
        // the inner while halves the threshold down to 1 without the
        // `threshold == 1` guard firing (remaining 1 is never < 1), the
        // outer loop ends, and the close check rejects symbol_len <= 1
        // (a table needs at least two symbols). Layout: nibble 0 =
        // table log 5; stream bits 4-9 = 63 (path 2: low 5 bits >= max
        // 30, full 6-bit count 63). Bytes: 0xF0 sets stream bits 4-7,
        // 0x03 sets stream bits 8-9.
        let mut br = ByteReader::new(&[0xF0, 0x03, 0x00, 0x00]);
        assert_err_with(
            read_n_count(&mut br, 9, None, ZstdError::CorruptFseTable),
            ZstdError::CorruptFseTable,
        );
    }

    #[test]
    fn weights_fse_s2_finished_break() {
        // Two-symbol distribution (table log 5, counts 16/16) followed by
        // an all-zero bitstream: the initial state lands on symbol 1's
        // first row, then states collapse to 0; the stream exhausts
        // exactly at an s2 transition and the s2.finished break flushes
        // the state pair (7 full iterations + one s1 step + the break).
        let section = [0x10, 0x3F, 0x00, 0x00, 0x00, 0x03];
        let mut expected = vec![0u8; 17];
        expected[0] = 1;
        assert_eq!(decode_weights(&section), Ok(expected));
    }

    #[test]
    fn weights_fse_output_cap_mid_loop() {
        // Same distribution with a long all-ones stream: every row has
        // nb_bits=1, so each iteration emits two symbols; the 255-symbol
        // cap fires mid-loop before the stream runs out.
        let mut section = vec![0x10, 0x3F, 0x00, 0x00, 0x00, 0x03];
        section.extend_from_slice(&[0xFF; 29]);
        section.push(0x04); // terminator at bit 2 of the last byte
        assert_eq!(decode_weights(&section), Err(ZstdError::CorruptHuffWeights));
    }

    #[test]
    fn weights_fse_output_cap_after_break() {
        // Stream sized so the exhaustion lands exactly on the s1.finished
        // break with 254 symbols already out: the break pushes two more,
        // crossing the 255 cap after the loop.
        let mut section = vec![0x10, 0x3F, 0x00, 0x00, 0x00, 0x03];
        section.extend_from_slice(&[0xFF; 29]);
        section.push(0x01); // terminator at bit 0 of the last byte
        assert_eq!(decode_weights(&section), Err(ZstdError::CorruptHuffWeights));
    }

    #[test]
    fn weights_fse_overread_close_rejects() {
        // Table log 8 distribution (counts 128/128 — every row has
        // nb_bits=1) with a two-byte trailing stream: the first state
        // read consumes a full 8 bits, the second state's init then
        // partially over-reads the single remaining bit (lenient
        // zero-padding drives `avail` to -7), the s1.finished break
        // fires, and the exact-consumption close check rejects the
        // negative remainder. Header encoding: nibble 0 = 3 (table log
        // 8); stream bits 0-7 = 129 (path-1 raw count for symbol 0:
        // 129 < max 254); stream bits 8-15 = 255 (path-2 raw count for
        // symbol 1: low 7 bits 127 >= max 126, full 8-bit count 255 >=
        // 128 -> minus max 126 -> 129). The parse consumes three bytes
        // in total (one realignment advance plus the final two-byte
        // advance), leaving bytes [3..5] as the payload.
        let section = [0x13, 0xF8, 0x0F, 0x00, 0x03];
        assert_eq!(decode_weights(&section), Err(ZstdError::CorruptHuffWeights));
    }

    // -- Huffman table reading --------------------------------------------------

    #[test]
    fn huff_table_rejects_corrupt_weight_sets() {
        // Empty / single-byte input.
        assert_err_with(read_huff_table(&[]), ZstdError::LiteralsSectionTooSmall);
        // Direct weights truncated mid-description.
        assert_err_with(
            read_huff_table(&[0xFF, 0x11]),
            ZstdError::LiteralsSectionTooSmall,
        );
        // FSE weights truncated mid-description.
        assert_err_with(
            read_huff_table(&[0x05, 0x10, 0x3F]),
            ZstdError::LiteralsSectionTooSmall,
        );
        // A weight above the table log cap.
        assert_err_with(
            read_huff_table(&[0x81, 0xC0]),
            ZstdError::CorruptHuffWeights,
        );
        // All-zero weights: no Kraft mass at all.
        assert_err_with(
            read_huff_table(&[0x81, 0x00]),
            ZstdError::CorruptHuffWeights,
        );
        // Four weight-11 symbols overflow the table log cap.
        assert_err_with(
            read_huff_table(&[0x83, 0xBB, 0xBB]),
            ZstdError::CorruptHuffWeights,
        );
        // Weights [3, 1]: total 5 rounds to 8, remainder 3 is not a power
        // of two (Kraft equality fails).
        assert_err_with(
            read_huff_table(&[0x81, 0x31]),
            ZstdError::CorruptHuffWeights,
        );
        // A single weight-2 symbol leaves zero weight-1 symbols.
        assert_err_with(
            read_huff_table(&[0x80, 0x20]),
            ZstdError::CorruptHuffWeights,
        );
    }

    // -- Huffman stream decoding ------------------------------------------------

    /// The shared test table: direct weights [1, 1] -> table log 2.
    fn test_huff_table() -> HuffTable {
        match read_huff_table(&[129, 0x11]) {
            Ok((table, _)) => table,
            Err(e) => panic!("table: {e:?}"),
        }
    }

    #[test]
    fn huff_decode_1x_error_paths() {
        let table = test_huff_table();
        // More symbols in the stream than the target allows.
        assert_eq!(
            huff_decode_1x(&table, &[0x11], 1),
            Err(ZstdError::HuffOutputOverrun)
        );
        // A code consuming past the terminator overreads: one useful bit
        // left, but the 2-bit code advances the cursor below zero.
        assert_eq!(
            huff_decode_1x(&table, &[0x02], 2),
            Err(ZstdError::HuffStreamOverread)
        );
        // Clean exhaustion before the target size is reached: 0x05 holds
        // exactly one 2-bit code, target asks for two symbols.
        assert_eq!(
            huff_decode_1x(&table, &[0x05], 2),
            Err(ZstdError::HuffStreamNotConsumed)
        );
    }

    #[test]
    fn huff_decode_4x_layout_and_slots() {
        let table = test_huff_table();
        // Input shorter than the length header.
        assert_eq!(
            huff_decode_4x(&table, &[0; 5], 4),
            Err(ZstdError::LiteralsSectionTooSmall)
        );
        // A stream reaching exactly the input end is rejected
        // (klauspost parity): lengths [1, 0, 0], stream byte at the very
        // end -> first slice check hits the boundary.
        let mut input: Vec<u8> = Vec::new();
        for len in [1u16, 0, 0] {
            input.extend_from_slice(&len.to_le_bytes());
        }
        input.push(0x05);
        assert_eq!(huff_decode_4x(&table, &input, 4), Err(ZstdError::Truncated));

        // Happy path: four single-symbol streams (target 4).
        let mut input: Vec<u8> = Vec::new();
        for len in [1u16, 1, 1] {
            input.extend_from_slice(&len.to_le_bytes());
        }
        input.extend_from_slice(&[0x05, 0x05, 0x05, 0x05]);
        assert_eq!(huff_decode_4x(&table, &input, 4).unwrap(), vec![1, 1, 1, 1]);

        // Slot clamping: target 5 -> slots [2, 2, 1, 0]; the last slot is
        // skipped entirely. Bit order (LSB-first, first-read bit lands in
        // the MSB slot): 0x11 has its terminator at bit 4, useful bits
        // 0,0,0,1 -> first peek 0b00 -> symbol 0, second 0b01 -> symbol 1.
        // The trailing byte keeps stream 2 from reaching the input end
        // (which the reference rejects); slot 3 is zero, never decoded.
        let mut input: Vec<u8> = Vec::new();
        for len in [1u16, 1, 1] {
            input.extend_from_slice(&len.to_le_bytes());
        }
        input.extend_from_slice(&[0x11, 0x11, 0x05, 0x00]);
        let out = huff_decode_4x(&table, &input, 5).unwrap();
        assert_eq!(out.len(), 5);
        // Streams 0/1 decode two symbols each, stream 2 one (0x05 -> 1).
        assert_eq!(&out[..2], &[0, 1]);
        assert_eq!(&out[2..4], &[0, 1]);
        assert_eq!(out[4], 1);
    }

    // -- Literals section --------------------------------------------------------

    #[test]
    fn literals_header_shapes_and_caps() {
        let mut none = None;
        // Shorter than any header.
        assert_eq!(
            decode_literals(&[0x00], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Raw, 3-byte regen header truncated.
        assert_eq!(
            decode_literals(&[0x0C, 0x05], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Raw, 3-byte regen header valid but body missing.
        assert_eq!(
            decode_literals(&[0x0C, 0x05, 0x00], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Compressed, 3-byte header truncated.
        assert_eq!(
            decode_literals(&[0x22, 0x00], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Compressed, 4-byte header truncated.
        assert_eq!(
            decode_literals(&[0x2A, 0x00, 0x00], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Compressed, 5-byte header truncated.
        assert_eq!(
            decode_literals(&[0x2E, 0x00, 0x00, 0x00], 1024, &mut none),
            Err(ZstdError::BlockTooSmall)
        );
        // Zero-length compressed bodies fail inside the table reader.
        assert_eq!(
            decode_literals(&[0x2A, 0x00, 0x00, 0x00], 1024, &mut none),
            Err(ZstdError::LiteralsSectionTooSmall)
        );
        assert_eq!(
            decode_literals(&[0x2E, 0x00, 0x00, 0x00, 0x00], 1024, &mut none),
            Err(ZstdError::LiteralsSectionTooSmall)
        );
        // Regeneration beyond the window cap fails closed.
        assert_eq!(
            decode_literals(&[0xF2, 0x3F, 0x00], 100, &mut none),
            Err(ZstdError::LiteralsTooLarge)
        );
        // RLE literals expand a single byte.
        let (lits, consumed) = decode_literals(&[0x19, 0xAB], 1024, &mut none).unwrap();
        assert_eq!(lits, vec![0xAB; 3]);
        assert_eq!(consumed, 2);
    }

    #[test]
    fn literals_twelve_bit_size_format() {
        let mut none = None;
        // Raw literals with the 12-bit size format: b0 carries the low
        // size nibble in bits 4-7, data[1] the upper eight. regen = 2 |
        // (1 << 4) = 18.
        let mut data = vec![0x24, 0x01];
        data.extend_from_slice(&[0xA5; 18]);
        let (lits, consumed) = decode_literals(&data, 1024, &mut none).unwrap();
        assert_eq!(lits.len(), 18);
        assert!(lits.iter().all(|&b| b == 0xA5));
        assert_eq!(consumed, 20);
        // RLE literals with the same header shape: one body byte expands
        // to the declared 18.
        let (lits, consumed) = decode_literals(&[0x25, 0x01, 0xAB], 1024, &mut none).unwrap();
        assert_eq!(lits, vec![0xAB; 18]);
        assert_eq!(consumed, 3);
    }

    #[test]
    fn treeless_and_compressed_four_stream_literals() {
        // Treeless with four streams: history table reused, four
        // single-symbol streams (lengths [1, 1, 1]).
        let mut hist = Some(test_huff_table());
        let data = [
            0x47, 0x80, 0x02, // header: type 3, format 1 (4x), regen 4, comp 10
            1, 0, 1, 0, 1, 0, // stream lengths
            0x05, 0x05, 0x05, 0x05, // one symbol each
        ];
        let (lits, _) = decode_literals(&data, 1024, &mut hist).unwrap();
        assert_eq!(lits, vec![1, 1, 1, 1]);

        // Treeless single-stream: two bytes give exactly four symbols.
        let mut hist = Some(test_huff_table());
        let data = [0x43, 0x80, 0x00, 0x00, 0x01];
        let (lits, _) = decode_literals(&data, 1024, &mut hist).unwrap();
        assert_eq!(lits, vec![0, 0, 0, 0]);

        // Compressed four streams: the table description prefixes the body.
        let mut hist = None;
        let data = [
            0x46, 0x00, 0x03, // header: type 2, format 1 (4x), regen 4, comp 12
            129, 0x11, // direct weights [1, 1]
            1, 0, 1, 0, 1, 0, // stream lengths
            0x05, 0x05, 0x05, 0x05, // one symbol each
        ];
        let (lits, _) = decode_literals(&data, 1024, &mut hist).unwrap();
        assert_eq!(lits, vec![1, 1, 1, 1]);
        // The history table was stored for later treeless blocks.
        assert!(hist.is_some());
    }

    // -- Sequences section ---------------------------------------------------------

    /// Builds the `decode_sequences` argument scaffolding with the given
    /// repeat-offset history.
    fn seq_scaffold(prev: [u32; 3]) -> ([Option<FseTable>; 3], [u32; 3], Vec<u8>) {
        ([None, None, None], prev, Vec::new())
    }

    #[test]
    fn sequences_header_shapes() {
        // Empty section.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        assert_eq!(
            decode_sequences(&[], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockTooSmall)
        );
        // Two-byte sequence count without the second byte.
        assert_eq!(
            decode_sequences(&[200], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockTooSmall)
        );
        // 0xFF count prefix without both extension bytes.
        assert_eq!(
            decode_sequences(&[255, 5], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockTooSmall)
        );
        // Full 0xFF count form, then the mode byte is missing.
        assert_eq!(
            decode_sequences(
                &[255, 0, 0],
                b"",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                &[]
            ),
            Err(ZstdError::BlockTooSmall)
        );
        // One sequence, no mode byte.
        assert_eq!(
            decode_sequences(&[1], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockTooSmall)
        );
        // Reserved mode bits.
        assert_eq!(
            decode_sequences(&[1, 1], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::SequencesModeReservedBits)
        );
    }

    #[test]
    fn sequences_table_modes() {
        // Predefined distributions for all three tables; the bitstream is
        // missing entirely -> init fails.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        assert_eq!(
            decode_sequences(&[1, 0], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::SeqStreamOverread)
        );
        // RLE mode for all three tables (mode byte 0x54: bit pairs
        // 01/01/01, reserved low bits 00): missing symbol byte.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        assert_eq!(
            decode_sequences(&[1, 0x54], b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockTooSmall)
        );
        // RLE symbol beyond the table vocabulary.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        assert_eq!(
            decode_sequences(
                &[1, 0x40, 36],
                b"",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                &[]
            ),
            Err(ZstdError::CorruptSymbolRange)
        );
        // Repeat mode without a history table fails at state init.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        assert_eq!(
            decode_sequences(
                &[1, 0xC0, 0x01],
                b"",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                &[]
            ),
            Err(ZstdError::CorruptFseTable)
        );
    }

    #[test]
    fn sequences_repeat_offset_resolution() {
        // OF code 0 (baseline 0), LL code 0, ML code 0 (baseline 3): the
        // zero-offset rules shift the repeat offset through the history.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        // Section: nSeqs=1, mode 0x54 (RLE everywhere), symbols
        // LL=0, OF=0, ML=0; bitstream 0x01 has no useful bits (all
        // add_bits are 0 -> zero reads, exact close passes).
        let section = [1u8, 0x54, 0, 0, 0, 0x01];
        // mo resolves to prev_offsets[1] = 4 via the repeat path.
        assert_eq!(
            decode_sequences(
                &section,
                b"",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                b"ABCDEFGH"
            ),
            Ok(())
        );
        // The match copied from history: offset 4 into an 8-byte history
        // starts at 'E', match length 3 (ML baseline).
        assert_eq!(out, b"EFG");
    }

    #[test]
    fn sequences_validation_errors() {
        let (mut tables, mut prev, mut out) = seq_scaffold([0, 0, 0]);
        // Zero offset with a positive match length.
        let section = [1u8, 0x54, 1, 0, 0, 0x01];
        assert_eq!(
            decode_sequences(
                &section,
                b"\xAA",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                &[]
            ),
            Err(ZstdError::BadSequence)
        );

        // Literal budget underflow: LL=3 with two literal bytes.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        let section = [1u8, 0x54, 3, 0, 0, 0x01];
        assert_eq!(
            decode_sequences(
                &section,
                b"\xAA\xBB",
                1024,
                &mut tables,
                &mut prev,
                &mut out,
                &[]
            ),
            Err(ZstdError::BadSequence)
        );

        // In-loop output cap: window 4, match length 5 (ML code 2).
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        let section = [1u8, 0x54, 0, 0, 2, 0x01];
        assert_eq!(
            decode_sequences(&section, b"", 4, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockOutputTooLarge)
        );

        // Post-loop output cap: the leftover literals push the total over.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        let section = [1u8, 0x54, 0, 0, 0, 0x01];
        let lits = vec![0xAA; 10];
        assert_eq!(
            decode_sequences(&section, &lits, 4, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BlockOutputTooLarge)
        );

        // Match offset beyond the decoded history: window 4 with an empty
        // history, the repeat path resolves mo to prev_offsets[1] = 4 and
        // the execute-phase bound check rejects it.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        let section = [1u8, 0x54, 0, 0, 0, 0x01];
        assert_eq!(
            decode_sequences(&section, b"", 4, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::BadMatchOffset)
        );
    }

    #[test]
    fn sequences_close_requires_exact_consumption() {
        // Two RLE sequences with a one-bit leftover: the state update runs
        // through the zero-bit path, then the strict close rejects.
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        let section = [2u8, 0x54, 0, 0, 0, 0x03];
        assert_eq!(
            decode_sequences(&section, b"", 1024, &mut tables, &mut prev, &mut out, &[]),
            Err(ZstdError::SeqStreamNotConsumed)
        );
    }

    #[test]
    fn sequences_history_copy_branches() {
        // Offset 4 with a 4-byte history and match length 6: the copy
        // spans the history tail and then overlaps the block output.
        let (mut tables, mut prev, mut out) = seq_scaffold([4, 4, 4]);
        // LL code 1 (baseline 1), OF code 0, ML code 3 (baseline 6).
        let section = [1u8, 0x54, 1, 0, 3, 0x01];
        decode_sequences(
            &section,
            b"\xAA",
            1024,
            &mut tables,
            &mut prev,
            &mut out,
            b"\x01\x02\x03\x04",
        )
        .expect("decode");
        // literals + history tail (3 bytes) + overlapping repeat (3).
        assert_eq!(out, vec![0xAA, 0x02, 0x03, 0x04, 0xAA, 0x02, 0x03]);
    }

    #[test]
    fn sequences_repeat_offset_history_shift() {
        // Two sequences with OF code 1 (baseline 1, one extra bit): the
        // first reads extra 0 -> mo 1 (Repeated_Offset1: the third
        // history slot does NOT shift), the second reads extra 1 -> mo 2
        // (Repeated_Offset2: the history pair shifts). Bitstream 0x05
        // carries terminator bit 2; payload bits are read cursor-down
        // (bit 1 = 0 first, then bit 0 = 1).
        let (mut tables, mut prev, mut out) = seq_scaffold([1, 4, 8]);
        // 2 sequences, all-RLE mode; LL code 1, OF code 1, ML code 3.
        let section = [2u8, 0x54, 1, 1, 3, 0x05];
        decode_sequences(
            &section,
            b"\xAA\xBB",
            1024,
            &mut tables,
            &mut prev,
            &mut out,
            b"\x01\x02\x03\x04",
        )
        .expect("decode");
        // The second sequence shifted the pair and stored Repeated_Offset2.
        assert_eq!(prev, [8, 4, 1]);
        // literals + history tail (3) + overlap (3) + literal + overlap (6).
        assert_eq!(
            out,
            vec![
                0xAA, 0x02, 0x03, 0x04, 0xAA, 0x02, 0x03, 0xBB, 0xAA, 0x02, 0x03, 0x04, 0xAA, 0x02,
            ]
        );
    }

    #[test]
    fn resolve_repeat_offset_arms() {
        // Code 3 subtracts one from Repeated_Offset1; zero fails closed.
        assert_eq!(
            resolve_repeat_offset(3, &[0, 0, 0]),
            Err(ZstdError::ZeroRepeatOffset)
        );
        assert_eq!(resolve_repeat_offset(3, &[5, 0, 0]).unwrap(), 4);
        // Codes 1/2 index the history directly.
        assert_eq!(resolve_repeat_offset(1, &[9, 4, 8]).unwrap(), 4);
        assert_eq!(resolve_repeat_offset(2, &[9, 4, 8]).unwrap(), 8);
    }

    #[test]
    fn compressed_block_too_small() {
        let mut tables = [None, None, None];
        let mut prev = [1, 4, 8];
        let mut huff = None;
        let mut out = Vec::new();
        assert_eq!(
            decode_compressed_block(
                &[0x00],
                1024,
                &mut tables,
                &mut prev,
                &mut huff,
                &[],
                &mut out
            ),
            Err(ZstdError::BlockTooSmall)
        );
    }

    // -- Frame-level corruption shapes --------------------------------------------

    #[test]
    fn skippable_frame_truncation() {
        // Skippable signature without the size field.
        let input = [0x50, 0x2A, 0x4D, 0x18, 1, 2, 3];
        assert_eq!(
            decode_frame(&input, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Declared payload larger than the input.
        let mut input = vec![0x50, 0x2A, 0x4D, 0x18];
        input.extend_from_slice(&10u32.to_le_bytes());
        input.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(
            decode_frame(&input, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
    }

    #[test]
    fn frame_header_truncation_shapes() {
        // Magic only: the FHD byte is missing.
        assert_eq!(
            decode_frame(&FRAME_MAGIC, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Non-single-segment without the window descriptor.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Single segment without the FCS byte.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Block header truncated mid-field.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(1);
        frame.push(0x01);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Checksum flagged but absent.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x24); // single segment + checksum
        frame.push(1);
        frame.extend_from_slice(&raw_block(true, b"x"));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
    }

    #[test]
    fn dictionary_id_widths_and_truncation() {
        // Two-byte dictionary ID (zero) decodes.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x02); // FHD: dict size 2
        frame.push(0x00); // window descriptor (1 KiB)
        frame.extend_from_slice(&[0, 0]); // dictionary ID
        frame.extend_from_slice(&raw_block(true, b"x"));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap().content,
            b"x".to_vec()
        );
        // Four-byte dictionary ID (zero) decodes.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x03); // FHD: dict size 4
        frame.push(0x00);
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(&raw_block(true, b"y"));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap().content,
            b"y".to_vec()
        );
        // Truncated dictionary ID.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x02);
        frame.push(0x00);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
        // Non-zero dictionary ID fails closed.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x02);
        frame.push(0x00);
        frame.extend_from_slice(&[1, 0]);
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::DictionaryUnsupported
        );
    }

    #[test]
    fn wide_fcs_fields_and_reserved_values() {
        // 4-byte FCS field.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0xA0); // v=2 (4-byte FCS) + single segment
        frame.extend_from_slice(&3u32.to_le_bytes());
        frame.extend_from_slice(&raw_block(true, b"abc"));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap().content,
            b"abc".to_vec()
        );
        // 8-byte FCS field.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0xE0); // v=3 (8-byte FCS) + single segment
        frame.extend_from_slice(&2u64.to_le_bytes());
        frame.extend_from_slice(&raw_block(true, b"ab"));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap().content,
            b"ab".to_vec()
        );
        // RFC-reserved FCS values fail closed (D-35 deviation).
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0xE0);
        frame.extend_from_slice(&u64::MAX.to_le_bytes());
        frame.extend_from_slice(&raw_block(true, b""));
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::ReservedFrameContentSize
        );
    }

    #[test]
    fn single_segment_window_cap_and_block_shapes() {
        // Compressed block declaring a size below the minimum.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(1);
        frame.extend_from_slice(&[13, 0, 0]); // btype 2, size 1
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::BlockTooSmall
        );

        // RLE block without its data byte.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(1);
        frame.extend_from_slice(&[11, 0, 0]); // btype 1, size 1
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );

        // Compressed block truncated mid-body.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(5);
        frame.extend_from_slice(&[45, 0, 0]); // btype 2, size 5
        frame.extend_from_slice(&[0x22, 0xC0, 0x00]); // only 3 bytes present
        assert_eq!(
            decode_frame(&frame, 1 << 20).unwrap_err(),
            ZstdError::Truncated
        );
    }

    #[test]
    fn in_loop_decoded_cap() {
        // Two 600-byte raw blocks under a 1 KiB window: the second block
        // pushes the content past the caller's hard cap.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x00); // non-single-segment
        frame.push(0x00); // window descriptor (1 KiB)
        frame.extend_from_slice(&raw_block(false, &vec![0xAA; 600]));
        frame.extend_from_slice(&raw_block(true, &vec![0xBB; 600]));
        assert_eq!(
            decode_frame(&frame, 1024).unwrap_err(),
            ZstdError::MaxDecodedExceeded
        );
    }

    #[test]
    fn single_segment_window_hard_cap() {
        // Single-segment frame: the window derives from the FCS and must
        // stay under the caller's hard cap.
        let mut frame = Vec::new();
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(0x20);
        frame.push(200); // FCS = 200 -> window = max(200, 1024) = 1024
        frame.extend_from_slice(&raw_block(true, b"ab"));
        assert_eq!(
            decode_frame(&frame, 512).unwrap_err(),
            ZstdError::MaxDecodedExceeded
        );
    }
}
