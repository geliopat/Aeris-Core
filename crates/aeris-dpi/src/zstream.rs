//! Slice 10c: incremental gzip/gunzip engines — parity with the
//! `userdata_zs` family of `lua.c` (`gunzip_init`/`gunzip_inflate`/
//! `gunzip_end`, `gzip_init`/`gzip_deflate`/`gzip_end` @
//! `b2be05b5b98`), realized on the `flate2` mem API (journal 10c
//! decision 7: zstream via flate2 — already in the graph since 10b).
//!
//! ## windowBits parity (verified against zlib sources, madler/zlib
//! v1.3.1 `inflate.c`/`deflate.c`)
//!
//! INFLATE (`inflateReset2`, inflate.c:141-176): for `wb >= 0`,
//! `wrap = (wb >> 4) + 5` and `wb &= 15` when `wb < 48`; validation
//! `wb != 0 && (wb < 8 || wb > 15)` fails the init. Negative `wb`
//! must be `-8..-15` (raw). Consequences for the accepted values:
//!
//! - `47` (the reference `gunzip_init` default): wrap=7 — gzip OR
//!   zlib auto-detect (HEAD state: `wrap&2` + magic, else `wrap&1`);
//! - `31` (and `16`, `25..31`): wrap=6 — gzip ONLY (a non-gzip
//!   first bytes fail "incorrect header check");
//! - `8..15` (and `0`): wrap=5 — zlib wrapper only;
//! - negative `-8..-15`: wrap=0 — raw deflate;
//! - `1..7`, `17..23`, `33..39`, `>= 48`, `< -15`: init fails
//!   (parity `Z_STREAM_ERROR` -> the Lua layer returns `nil`).
//!
//! CHECKSUM VERIFICATION (inflate.c HEAD/CHECK/LENGTH states): the
//! `wrap & 4` bit gates the trailer verification — and EVERY
//! accepted wrapped value (wrap 5/6/7) has bit 4 set, so wrapped
//! formats are ALWAYS verified: gzip CRC32+ISIZE ("incorrect data
//! check"/"incorrect length check"), zlib ADLER32 (checked inside
//! flate2). Raw (wrap=0) has no trailer.
//!
//! DEFLATE (`deflateInit2`, deflate.c:380-440): negative `wb`
//! (`-8..-15`) -> raw; `8..15` -> zlib wrapper; `16..31` -> gzip
//! wrapper with `wb -= 16` required to land in `9..15` (`24` is
//! rejected by the `windowBits == 8 && wrap != 1` rule); `level`
//! must be `0..9`; anything else -> init fails -> `nil`.
//! The reference `gzip_init` default is `31` (gzip wrapper).
//!
//! ## Semantic vs byte parity
//!
//! The gzip wrapper for the DEFLATE direction (header/trailer) and
//! the gzip parsing for the INFLATE direction are implemented here on
//! top of flate2's raw DEFLATE because flate2's mem API exposes only
//! zlib/raw formats without the `any_zlib` feature (our configuration
//! — see DEPENDENCY-POLICY 10b). The produced streams are valid
//! gzip/zlib/raw per RFC 1950-1952 with correct CRC32/ISIZE/adler32;
//! BYTE identity with zlib output is NOT claimed (different compressor
//! implementation) and `memLevel` does not affect the miniz_oxide
//! backend window/hash sizing — recorded as a structural note.
//!
//! ## Loop parity
//!
//! The C reference drives zlib with manual buffer growth
//! (`BUFMIN`/`Z_INFL_BUF_INCREMENT`/`Z_DEFL_BUF_INCREMENT`); the
//! observable SEMANTICS are the loop-exit conditions, mirrored here:
//!
//! - inflate: `Z_STREAM_END` → eof=true; `Z_BUF_ERROR` with input
//!   exhausted → eof=false; any other failure → error (the Lua layer
//!   renders parity `(nil, nil)`);
//! - deflate: `Z_STREAM_END` → eof=true; `Z_OK` with input exhausted
//!   and `flush != Z_FINISH` → eof=false; `Z_BUF_ERROR` → error (the
//!   reference does NOT tolerate it here, except the documented
//!   no-progress case zlib reports as Z_OK);
//! - the `expected` chunk-size hints only sized the C manual buffers;
//!   a growable Rust output makes them performance hints (accepted,
//!   used for `with_capacity` only).

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

/// Parity `BUFMIN` (lua.c:3565): minimum output spare before growth.
/// The reference buffer increments (`Z_INFL_BUF_INCREMENT`=16384,
/// `Z_DEFL_BUF_INCREMENT`=8192, lua.c:3566-3567) sized the C manual
/// buffers during growth; a Rust `Vec` grows on demand, so only the
/// BUFMIN spare floor is observable here (module docs).
const BUFMIN: usize = 64;

/// Upper bound for the per-call scratch buffer (the C manual buffers
/// grow without bound in theory; list files here are bounded by the
/// distribution — 16 MiB of scratch per call is generous and keeps
/// allocation predictable).
const SCRATCH_MAX: usize = 16 * 1024 * 1024;

/// Outcome of an engine operation failing where the reference pushes
/// `(nil, nil)` (codec failure) or a Lua error (structural problems).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZstreamError {
    /// Parity inflate/deflate codec failure (`Z_DATA_ERROR` etc.).
    Codec,
    /// Gzip trailer checksum mismatch (verify formats only).
    ChecksumMismatch,
    /// Gzip header invalid for the selected format.
    InvalidHeader,
}

/// Inflate wrapper selection (parity `wrap` bits of `inflateReset2`;
/// see the module docs — every accepted wrapped value carries the
/// `wrap & 4` verification bit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InflateFormat {
    /// wrap=7: gzip or zlib auto-detect, trailer verified.
    AutoVerify,
    /// wrap=6: gzip only, CRC32+ISIZE verified.
    GzipVerify,
    /// wrap=5: zlib wrapper (ADLER32 verified by flate2).
    Zlib,
    /// wrap==0: raw deflate, no trailer.
    Raw,
}

/// Deflate wrapper selection (parity `wrap` of `deflateInit2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeflateFormat {
    /// wrap==2: gzip wrapper (manual header/trailer + raw DEFLATE).
    Gzip,
    /// wrap==1: zlib wrapper.
    Zlib,
    /// wrap==0: raw DEFLATE.
    Raw,
}

// ---------------------------------------------------------------------------
// inflate direction
// ---------------------------------------------------------------------------

/// Resumable RFC 1952 header parser (gzip), fed incrementally.
/// Fixed header layout (RFC 1952 §2.3): ID1 ID2 CM FLG MTIME(4)
/// XFL OS, then the optional fields gated by the FLG bits
/// (FEXTRA 0x04, FHCRC 0x02, FNAME 0x08, FCOMMENT 0x10).
#[derive(Clone, Debug)]
struct GzHeaderParser {
    stage: GzStage,
    flags: u8,
    /// byte counter for the fixed-size sub-fields (Id, Mtime, Hcrc)
    counter: u8,
    /// remaining FEXTRA payload bytes to skip
    extra_remaining: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GzStage {
    /// ID1 ID2 magic (0x1F 0x8B)
    Id,
    /// CM (must be 8)
    Cm,
    /// FLG
    Flg,
    /// MTIME: 4 bytes (skipped)
    Mtime,
    /// XFL: 1 byte (skipped)
    Xfl,
    /// OS: 1 byte (skipped)
    Os,
    /// FEXTRA: 2-byte LE length
    ExtraLen,
    /// FEXTRA: payload (skipped)
    ExtraData,
    /// FNAME: NUL-terminated (skipped)
    Name,
    /// FCOMMENT: NUL-terminated (skipped)
    Comment,
    /// FHCRC: 2 bytes (skipped — the reference does not verify it
    /// against the header bytes beyond the wrap&4 gate; parity
    /// inflate.c:795 compares the 16-bit HCRC field only)
    Hcrc,
    /// header complete
    Ready,
}

impl GzHeaderParser {
    fn new() -> Self {
        Self {
            stage: GzStage::Id,
            flags: 0,
            counter: 0,
            extra_remaining: 0,
        }
    }

    /// Stage following the optional-field chain present so far
    /// (parity inflate.c:686-782 ordering: FNAME > FCOMMENT >
    /// FHCRC > done). Used after OS and after the FEXTRA payload.
    fn tail_stage(&self) -> GzStage {
        if self.flags & 0x08 != 0 {
            GzStage::Name
        } else if self.flags & 0x10 != 0 {
            GzStage::Comment
        } else if self.flags & 0x02 != 0 {
            GzStage::Hcrc
        } else {
            GzStage::Ready
        }
    }

    /// Feed header bytes. Returns `(consumed, complete)`: `consumed`
    /// counts the header bytes taken (the payload starts right
    /// after); errors map to parity `Z_DATA_ERROR` ("incorrect
    /// header check", "unknown compression method", ...).
    fn feed(&mut self, input: &[u8]) -> Result<(usize, bool), ZstreamError> {
        let mut i = 0;
        while i < input.len() && self.stage != GzStage::Ready {
            let b = input[i];
            i += 1;
            match self.stage {
                GzStage::Id => {
                    // parity: magic 1F 8B checked byte by byte
                    let expect = if self.counter == 0 { 0x1F } else { 0x8B };
                    if b != expect {
                        return Err(ZstreamError::InvalidHeader);
                    }
                    self.counter += 1;
                    if self.counter == 2 {
                        self.stage = GzStage::Cm;
                        self.counter = 0;
                    }
                }
                GzStage::Cm => {
                    if b != 8 {
                        // parity: unknown compression method
                        return Err(ZstreamError::InvalidHeader);
                    }
                    self.stage = GzStage::Flg;
                }
                GzStage::Flg => {
                    self.flags = b;
                    self.stage = if b & 0x04 != 0 {
                        GzStage::ExtraLen
                    } else {
                        GzStage::Mtime
                    };
                }
                GzStage::Mtime => {
                    self.counter += 1;
                    if self.counter == 4 {
                        self.counter = 0;
                        self.stage = GzStage::Xfl;
                    }
                }
                GzStage::Xfl => {
                    self.stage = GzStage::Os;
                }
                GzStage::Os => {
                    self.stage = self.tail_stage();
                }
                GzStage::ExtraLen => {
                    // 2-byte LE length: first byte low, second high
                    if self.counter == 0 {
                        self.extra_remaining = b as u32;
                    } else {
                        self.extra_remaining |= (b as u32) << 8;
                    }
                    self.counter += 1;
                    if self.counter == 2 {
                        self.counter = 0;
                        self.stage = if self.extra_remaining > 0 {
                            GzStage::ExtraData
                        } else {
                            self.tail_stage()
                        };
                    }
                }
                GzStage::ExtraData => {
                    self.extra_remaining -= 1;
                    if self.extra_remaining == 0 {
                        self.stage = self.tail_stage();
                    }
                }
                GzStage::Name => {
                    if b == 0 {
                        self.stage = if self.flags & 0x10 != 0 {
                            GzStage::Comment
                        } else if self.flags & 0x02 != 0 {
                            GzStage::Hcrc
                        } else {
                            GzStage::Ready
                        };
                    }
                }
                GzStage::Comment => {
                    if b == 0 {
                        self.stage = if self.flags & 0x02 != 0 {
                            GzStage::Hcrc
                        } else {
                            GzStage::Ready
                        };
                    }
                }
                GzStage::Hcrc => {
                    self.counter += 1;
                    if self.counter == 2 {
                        self.stage = GzStage::Ready;
                    }
                }
                GzStage::Ready => unreachable!("loop guard stops at Ready"),
            }
        }
        Ok((i, self.stage == GzStage::Ready))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InflateStage {
    /// deciding format (Auto/GzipNoVerify only, until 2 bytes arrive)
    Decide,
    /// parsing the gzip header
    GzHeader,
    /// feeding the gzip payload through raw DEFLATE
    GzPayload,
    /// collecting the gzip trailer (verify formats only)
    GzTrailer,
    /// zlib/raw payload straight through flate2
    Direct,
    /// stream ended (parity: further calls make no progress)
    Ended,
}

/// Incremental gunzip engine (parity `gunzip_inflate` core).
pub struct InflateEngine {
    format: InflateFormat,
    stage: InflateStage,
    /// Auto/GzipNoVerify: bytes buffered until the format decision
    decide_buf: Vec<u8>,
    gz_parser: GzHeaderParser,
    /// flate2 decoder for the payload (created when the payload starts)
    decomp: Option<Decompress>,
    /// payload checksum for the verify formats
    crc: crc32fast::Hasher,
    /// produced output bytes (ISIZE parity)
    produced: u64,
    /// collected trailer bytes (verify formats)
    trailer: Vec<u8>,
}

impl InflateEngine {
    /// Parity `gunzip_init(windowBits?)`: `None` where `inflateInit2`
    /// fails (the Lua layer pushes `nil`).
    pub fn new(window_bits: Option<i64>) -> Option<Self> {
        let wb = window_bits.unwrap_or(47); // parity default 47
        // parity inflateReset2 wrap derivation
        let format = if wb < 0 {
            if wb < -15 {
                return None;
            }
            InflateFormat::Raw
        } else {
            let wrap = (wb >> 4) + 5;
            let masked = if wb < 48 { wb & 15 } else { wb };
            if masked != 0 && !(8..=15).contains(&masked) {
                return None; // parity Z_STREAM_ERROR
            }
            match (wrap & 2 != 0, wrap & 1 != 0) {
                (true, true) => InflateFormat::AutoVerify,
                (true, false) => InflateFormat::GzipVerify,
                (false, true) => InflateFormat::Zlib,
                // wrap >= 5 always sets bit 0; arm kept total
                (false, false) => return None,
            }
        };
        let (stage, decomp) = match format {
            InflateFormat::Raw => (
                InflateStage::Direct,
                Some(Decompress::new(false)), // raw payload
            ),
            // zlib wrapper needs no decision: straight through
            // (ADLER32 verification happens inside flate2)
            InflateFormat::Zlib => (InflateStage::Direct, Some(Decompress::new(true))),
            InflateFormat::AutoVerify | InflateFormat::GzipVerify => (InflateStage::Decide, None),
        };
        Some(Self {
            format,
            stage,
            decide_buf: Vec::new(),
            gz_parser: GzHeaderParser::new(),
            decomp,
            crc: crc32fast::Hasher::new(),
            produced: 0,
            trailer: Vec::new(),
        })
    }

    /// Parity `gunzip_inflate(zs, data, expected?)` core loop.
    /// Returns `(output, eof)`; `Err` maps to parity `(nil, nil)`.
    pub fn inflate(
        &mut self,
        data: &[u8],
        expected: Option<usize>,
    ) -> Result<(Vec<u8>, bool), ZstreamError> {
        // parity bufchunk sizing (performance hint only in Rust)
        let bufchunk = expected.unwrap_or(data.len() * 4);
        let mut out: Vec<u8> = Vec::with_capacity(bufchunk.min(SCRATCH_MAX));
        let mut scratch = vec![0u8; bufchunk.clamp(BUFMIN, SCRATCH_MAX)];
        let mut eof = false;
        let mut input = data;

        // Decide stage first: buffer until the format is decidable
        if self.stage == InflateStage::Decide {
            self.decide_buf.extend_from_slice(input);
            input = &[];
            if self.decide_buf.len() < 2 {
                // parity: need more bytes — no progress, no error
                return Ok((out, false));
            }
            let is_gzip = self.decide_buf[0] == 0x1F && self.decide_buf[1] == 0x8B;
            match self.format {
                InflateFormat::GzipVerify => {
                    if !is_gzip {
                        // parity HEAD state: wrap&2 set, wrap&1
                        // clear -> a non-gzip start fails the zlib
                        // header check ("incorrect header check")
                        return Err(ZstreamError::InvalidHeader);
                    }
                    self.stage = InflateStage::GzHeader;
                }
                InflateFormat::AutoVerify => {
                    if is_gzip {
                        self.stage = InflateStage::GzHeader;
                    } else {
                        self.decomp = Some(Decompress::new(true));
                        self.stage = InflateStage::Direct;
                    }
                }
                InflateFormat::Zlib | InflateFormat::Raw => {
                    unreachable!("Decide stage only for Auto/Gzip formats")
                }
            }
            // replay the buffered bytes through the chosen path
            let decided = std::mem::take(&mut self.decide_buf);
            self.feed_payload(&decided, &mut out, &mut scratch, &mut eof)?;
        }

        // remaining input through the state machine
        if !input.is_empty() {
            self.feed_payload(input, &mut out, &mut scratch, &mut eof)?;
        }
        Ok((out, eof))
    }

    /// Drive the state machine over `input` (the parity inflate loop).
    fn feed_payload(
        &mut self,
        input: &[u8],
        out: &mut Vec<u8>,
        scratch: &mut [u8],
        eof: &mut bool,
    ) -> Result<(), ZstreamError> {
        let mut rest = input;
        loop {
            match self.stage {
                InflateStage::GzHeader => {
                    let (consumed, complete) = self.gz_parser.feed(rest)?;
                    rest = &rest[consumed..];
                    if complete {
                        // payload starts: raw DEFLATE under the wrapper
                        self.decomp = Some(Decompress::new(false));
                        self.crc = crc32fast::Hasher::new();
                        self.produced = 0;
                        self.stage = InflateStage::GzPayload;
                        if rest.is_empty() {
                            return Ok(());
                        }
                    } else if rest.is_empty() {
                        // header spans feeds: wait for more input
                        // (parity: inflate waits for the header bytes)
                        return Ok(());
                    }
                }
                InflateStage::GzPayload | InflateStage::Direct => {
                    let decomp = self
                        .decomp
                        .as_mut()
                        .expect("decoder exists in payload stages");
                    let before_out = decomp.total_out();
                    let before_in = decomp.total_in();
                    let status = decomp
                        .decompress(rest, scratch, FlushDecompress::None)
                        .map_err(|_| ZstreamError::Codec)?;
                    let produced = (decomp.total_out() - before_out) as usize;
                    let consumed = (decomp.total_in() - before_in) as usize;
                    if produced == 0 && consumed == 0 {
                        // no progress: parity Z_BUF_ERROR handling —
                        // input left -> fatal, exhausted -> break
                        // (eof stays false)
                        if !rest.is_empty() {
                            return Err(ZstreamError::Codec);
                        }
                        return Ok(());
                    }
                    if self.stage == InflateStage::GzPayload {
                        self.crc.update(&scratch[..produced]);
                        self.produced += produced as u64;
                    } else {
                        self.produced += produced as u64;
                    }
                    out.extend_from_slice(&scratch[..produced]);
                    rest = &rest[consumed..];
                    match status {
                        Status::StreamEnd => {
                            if self.stage == InflateStage::GzPayload {
                                // parity CHECK/LENGTH states: the
                                // gzip trailer (CRC32 + ISIZE) is
                                // consumed and verified — every
                                // accepted gzip wrap value carries
                                // the wrap&4 bit (module docs)
                                self.stage = InflateStage::GzTrailer;
                                if rest.is_empty() {
                                    return Ok(());
                                }
                            } else {
                                *eof = true;
                                self.stage = InflateStage::Ended;
                                return Ok(());
                            }
                        }
                        Status::BufError => {
                            // parity: avail_in remaining -> zerr;
                            // exhausted -> break (eof stays false)
                            if !rest.is_empty() {
                                return Err(ZstreamError::Codec);
                            }
                            return Ok(());
                        }
                        Status::Ok => {
                            if rest.is_empty() {
                                // parity: next iteration would hit
                                // Z_BUF_ERROR with avail_in == 0
                                return Ok(());
                            }
                        }
                    }
                }
                InflateStage::GzTrailer => {
                    let need = 8 - self.trailer.len();
                    let take = need.min(rest.len());
                    self.trailer.extend_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if self.trailer.len() == 8 {
                        // verify CRC32 (LE) + ISIZE (LE)
                        let crc = u32::from_le_bytes([
                            self.trailer[0],
                            self.trailer[1],
                            self.trailer[2],
                            self.trailer[3],
                        ]);
                        let isz = u32::from_le_bytes([
                            self.trailer[4],
                            self.trailer[5],
                            self.trailer[6],
                            self.trailer[7],
                        ]);
                        if crc != self.crc.clone().finalize() || isz != self.produced as u32 {
                            return Err(ZstreamError::ChecksumMismatch);
                        }
                        *eof = true;
                        self.stage = InflateStage::Ended;
                    }
                    if rest.is_empty() {
                        return Ok(());
                    }
                }
                InflateStage::Decide | InflateStage::Ended => {
                    // parity: post-STREAM_END inflate makes no progress
                    // (Decide cannot be reached here — handled above)
                    return Ok(());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// deflate direction
// ---------------------------------------------------------------------------

/// gzip wrapper header (RFC 1952): magic, CM=8, FLG=0, MTIME=0,
/// XFL=0, OS=0xFF (unknown). Structural note: zlib picks XFL/OS by
/// level/platform; the bytes are not semantically observed by the
/// reference scripts (they round-trip through gunzip).
const GZIP_HEADER: [u8; 10] = [0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];

/// Incremental deflate engine (parity `gzip_deflate` core).
pub struct DeflateEngine {
    format: DeflateFormat,
    comp: Compress,
    /// gzip trailer state: checksum of ALL input fed so far (the
    /// hasher carries the state across calls; per-call offsets are
    /// local to `deflate`)
    crc: crc32fast::Hasher,
    header_emitted: bool,
    finished: bool,
}

impl DeflateEngine {
    /// Parity `gzip_init(windowBits?, level?, memlevel?)`: `None`
    /// where `deflateInit2` fails (the Lua layer pushes `nil`).
    /// `memlevel` is accepted but does not affect the miniz_oxide
    /// backend (structural note in the module docs).
    pub fn new(
        window_bits: Option<i64>,
        level: Option<i64>,
        _memlevel: Option<i64>,
    ) -> Option<Self> {
        let wb = window_bits.unwrap_or(31); // parity default 31
        let lvl = level.unwrap_or(9); // parity default 9
        // parity deflateInit2 level validation
        if !(0..=9).contains(&lvl) {
            return None;
        }
        let format = if wb < 0 {
            if !(-15..=-8).contains(&wb) {
                return None;
            }
            DeflateFormat::Raw
        } else if wb <= 15 {
            if wb < 8 {
                return None;
            }
            DeflateFormat::Zlib
        } else if wb <= 31 {
            // parity: wrap=2 (gzip), wb -= 16 must land in 9..15
            // (wb==8 with wrap!=1 is rejected by deflate.c:428)
            let masked = wb - 16;
            if !(9..=15).contains(&masked) {
                return None;
            }
            DeflateFormat::Gzip
        } else {
            return None;
        };
        let comp = Compress::new(
            Compression::new(lvl as u32),
            matches!(format, DeflateFormat::Zlib),
        );
        Some(Self {
            format,
            comp,
            crc: crc32fast::Hasher::new(),
            header_emitted: false,
            finished: false,
        })
    }

    /// Parity `gzip_deflate(zs, data?, expected?)` core loop.
    /// `None`/empty data means `Z_FINISH` (parity `flush = l ?
    /// Z_NO_FLUSH : Z_FINISH`). Returns `(output, eof)`; `Err` maps to
    /// parity `(nil, nil)`.
    pub fn deflate(
        &mut self,
        data: Option<&[u8]>,
        expected: Option<usize>,
    ) -> Result<(Vec<u8>, bool), ZstreamError> {
        if self.finished {
            // parity: deflate after Z_STREAM_END requires a reset;
            // the reference scripts always call gzip_end afterwards
            return Ok((Vec::new(), false));
        }
        let input = data.unwrap_or(&[]);
        let l = input.len();
        let flush = if l > 0 {
            FlushCompress::None
        } else {
            FlushCompress::Finish
        };
        // parity bufchunk sizing (performance hint only in Rust)
        let bufchunk = BUFMIN + expected.unwrap_or(l / 2);
        let mut out: Vec<u8> = Vec::with_capacity(bufchunk.min(SCRATCH_MAX));
        let mut scratch = vec![0u8; bufchunk.clamp(BUFMIN, SCRATCH_MAX)];
        let mut cursor = 0usize;
        // offset into the CURRENT `input` already checksummed (the
        // hasher state persists across calls; the offset does not)
        let mut fed = 0usize;
        let mut eof = false;

        // parity: the gzip header is written by the first deflate call
        if self.format == DeflateFormat::Gzip && !self.header_emitted {
            out.extend_from_slice(&GZIP_HEADER);
            self.header_emitted = true;
        }

        loop {
            let before_out = self.comp.total_out();
            let before_in = self.comp.total_in();
            let status = self
                .comp
                .compress(&input[cursor..], &mut scratch, flush)
                .map_err(|_| ZstreamError::Codec)?;
            let produced = (self.comp.total_out() - before_out) as usize;
            let consumed = (self.comp.total_in() - before_in) as usize;
            if produced == 0 && consumed == 0 {
                // no progress: parity Z_BUF_ERROR handling (module
                // docs — the reference treats it as fatal here,
                // except the documented no-progress case)
                if flush != FlushCompress::Finish && cursor >= input.len() {
                    break;
                }
                return Err(ZstreamError::Codec);
            }
            out.extend_from_slice(&scratch[..produced]);
            cursor += consumed;
            if self.format == DeflateFormat::Gzip {
                // checksum the input consumed by THIS call (the
                // hasher accumulates across calls)
                self.crc.update(&input[fed..cursor]);
                fed = cursor;
            }
            match status {
                Status::StreamEnd => {
                    if self.format == DeflateFormat::Gzip {
                        // parity: the gzip trailer (CRC32 + ISIZE, LE)
                        // closes the stream. ISIZE is the TOTAL
                        // uncompressed size across ALL calls
                        // (comp.total_in()), not the per-call cursor.
                        out.extend_from_slice(&self.crc.clone().finalize().to_le_bytes());
                        out.extend_from_slice(&(self.comp.total_in() as u32).to_le_bytes());
                    }
                    eof = true;
                    self.finished = true;
                    break;
                }
                Status::Ok => {
                    // parity: Z_OK && !avail_in && flush != Z_FINISH
                    // -> break (eof=false); the C loop also requires
                    // avail_out > 0 — with a full scratch the next
                    // iteration produces the same eof=false outcome
                    if cursor >= input.len() && flush != FlushCompress::Finish {
                        break;
                    }
                }
                Status::BufError => {
                    // parity: deflate treats Z_BUF_ERROR as fatal; the
                    // documented no-progress case (Z_NO_FLUSH, input
                    // exhausted, output space available) is a Z_OK
                    // break in zlib — flate2 may surface it here:
                    if flush != FlushCompress::Finish && cursor >= input.len() {
                        break;
                    }
                    return Err(ZstreamError::Codec);
                }
            }
        }
        Ok((out, eof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// synthesize a gzip member (test helper — flate2 writer)
    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn gunzip_roundtrip_chunked() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let gz = gzip_bytes(&payload);
        let mut eng = InflateEngine::new(None).unwrap(); // parity default 47
        let mut acc = Vec::new();
        let mut eof = false;
        // feed in small chunks (parity gunzip_file block pattern)
        for chunk in gz.chunks(777) {
            let (out, e) = eng.inflate(chunk, Some(chunk.len() * 4)).unwrap();
            acc.extend_from_slice(&out);
            eof = e;
            if eof {
                break;
            }
        }
        assert!(eof, "stream must end with eof=true");
        assert_eq!(acc, payload);
    }

    #[test]
    fn gunzip_default_autodetect_gzip_and_zlib() {
        let payload = b"hello aeris zstream".to_vec();
        // gzip input (default 47)
        let gz = gzip_bytes(&payload);
        let mut eng = InflateEngine::new(None).unwrap();
        let (out, eof) = eng.inflate(&gz, None).unwrap();
        assert_eq!(out, payload);
        assert!(eof);
        // zlib input (default 47 auto-detect)
        let zlib = zlib_bytes(&payload);
        let mut eng2 = InflateEngine::new(None).unwrap();
        let (out2, eof2) = eng2.inflate(&zlib, None).unwrap();
        assert_eq!(out2, payload);
        assert!(eof2);
    }

    #[test]
    fn gunzip_gzip_only_window31() {
        let payload = b"window 31 gzip".to_vec();
        let gz = gzip_bytes(&payload);
        let mut eng = InflateEngine::new(Some(31)).unwrap();
        let (out, eof) = eng.inflate(&gz, None).unwrap();
        assert_eq!(out, payload);
        assert!(eof);
        // non-gzip input with window 31 -> header error (parity
        // HEAD state: wrap=6 has no zlib allowance)
        let mut eng2 = InflateEngine::new(Some(31)).unwrap();
        let zlib = zlib_bytes(b"x");
        assert!(matches!(
            eng2.inflate(&zlib, None),
            Err(ZstreamError::InvalidHeader)
        ));
        // parity wrap&4: window 31 VERIFIES the trailer too
        let mut gz_bad = gzip_bytes(&payload);
        let n = gz_bad.len();
        gz_bad[n - 8] ^= 0xFF; // corrupt CRC32
        let mut eng3 = InflateEngine::new(Some(31)).unwrap();
        assert!(matches!(
            eng3.inflate(&gz_bad, None),
            Err(ZstreamError::ChecksumMismatch)
        ));
    }

    #[test]
    fn gunzip_raw_window_negative() {
        // raw deflate (parity windowBits -15)
        let payload = b"raw deflate body".to_vec();
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(&payload).unwrap();
        let raw = enc.finish().unwrap();
        let mut eng = InflateEngine::new(Some(-15)).unwrap();
        let (out, eof) = eng.inflate(&raw, None).unwrap();
        assert_eq!(out, payload);
        assert!(eof);
    }

    #[test]
    fn gunzip_checksum_mismatch_detected() {
        let payload = b"corrupt me".to_vec();
        let mut gz = gzip_bytes(&payload);
        // corrupt the CRC32 trailer (last 8 bytes: CRC + ISIZE)
        let n = gz.len();
        gz[n - 8] ^= 0xFF;
        let mut eng = InflateEngine::new(None).unwrap();
        let res = eng.inflate(&gz, None);
        assert!(matches!(res, Err(ZstreamError::ChecksumMismatch)));
    }

    #[test]
    fn gunzip_truncated_stream_no_eof() {
        let payload: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        let gz = gzip_bytes(&payload);
        // feed everything except the last 4 bytes: no Z_STREAM_END
        let mut eng = InflateEngine::new(None).unwrap();
        let (out, eof) = eng.inflate(&gz[..gz.len() - 4], None).unwrap();
        assert!(!eof);
        assert!(!out.is_empty());
        // feeding the remainder completes the stream
        let (out2, eof2) = eng.inflate(&gz[gz.len() - 4..], None).unwrap();
        assert!(eof2);
        let mut acc = out;
        acc.extend_from_slice(&out2);
        assert_eq!(acc, payload);
    }

    #[test]
    fn gunzip_invalid_window_init_fails() {
        // parity inflateReset2 validation matrix (module docs):
        // wrap = (wb >> 4) + 5, wb &= 15 when wb < 48, then
        // wb != 0 && (wb < 8 || wb > 15) fails.
        assert!(InflateEngine::new(None).is_some()); // default 47
        assert!(InflateEngine::new(Some(47)).is_some()); // wrap=7 auto
        assert!(InflateEngine::new(Some(0)).is_some()); // wrap=5, wb=0 exempt
        assert!(InflateEngine::new(Some(8)).is_some()); // wrap=5 zlib
        assert!(InflateEngine::new(Some(15)).is_some()); // wrap=5 zlib
        assert!(InflateEngine::new(Some(16)).is_some()); // wrap=6, wb=0 exempt
        assert!(InflateEngine::new(Some(25)).is_some()); // wrap=6 gzip
        assert!(InflateEngine::new(Some(31)).is_some()); // wrap=6 gzip
        assert!(InflateEngine::new(Some(32)).is_some()); // wrap=7, wb=0 exempt
        assert!(InflateEngine::new(Some(40)).is_some()); // wrap=7 auto
        assert!(InflateEngine::new(Some(-8)).is_some()); // raw
        assert!(InflateEngine::new(Some(-15)).is_some()); // raw
        // rejected values
        assert!(InflateEngine::new(Some(1)).is_none()); // masked 1 < 8
        assert!(InflateEngine::new(Some(7)).is_none()); // masked 7 < 8
        assert!(InflateEngine::new(Some(17)).is_none()); // masked 1 < 8
        assert!(InflateEngine::new(Some(23)).is_none()); // masked 7 < 8
        assert!(InflateEngine::new(Some(33)).is_none()); // masked 1 < 8
        assert!(InflateEngine::new(Some(48)).is_none()); // no mask, > 15
        assert!(InflateEngine::new(Some(100)).is_none()); // no mask, > 15
        assert!(InflateEngine::new(Some(-16)).is_none()); // < -15
        assert!(InflateEngine::new(Some(-20)).is_none()); // < -15
    }

    #[test]
    fn gunzip_header_with_extras_and_name() {
        // build a gzip member WITH FNAME + FCOMMENT to exercise the
        // parser paths (flate2's writer never emits them)
        let payload = b"extras header".to_vec();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&[0x1F, 0x8B, 0x08]);
        body.push(0x08 | 0x10); // FLG: FNAME | FCOMMENT
        body.extend_from_slice(&0u32.to_le_bytes()); // MTIME
        body.push(0); // XFL
        body.push(0xFF); // OS
        body.extend_from_slice(b"name.txt\0");
        body.extend_from_slice(b"comment\0");
        // deflate payload (raw DEFLATE via the mem API)
        let mut c = Compress::new(Compression::new(6), false);
        let mut scratch = vec![0u8; 4096];
        let st = c
            .compress(&payload, &mut scratch, FlushCompress::Finish)
            .unwrap();
        assert_eq!(st, Status::StreamEnd);
        let produced = c.total_out() as usize;
        let comp: Vec<u8> = scratch[..produced].to_vec();
        // trailer
        body.extend_from_slice(&comp);
        body.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut eng = InflateEngine::new(None).unwrap();
        // feed byte-by-byte to stress the resumable header parser
        let mut acc = Vec::new();
        let mut eof = false;
        for &b in &body {
            let (out, e) = eng.inflate(&[b], None).unwrap();
            acc.extend_from_slice(&out);
            eof = e;
        }
        assert!(eof);
        assert_eq!(acc, payload);
    }

    #[test]
    fn deflate_roundtrip_gzip() {
        let payload: Vec<u8> = (0..50_000u32)
            .map(|i| (i.wrapping_mul(31) % 256) as u8)
            .collect();
        let mut eng = DeflateEngine::new(None, None, None).unwrap(); // parity defaults
        let mut comp = Vec::new();
        // parity gzip_file block pattern: feed blocks, then an empty
        // call finishes the stream (Z_FINISH)
        for chunk in payload.chunks(16_384) {
            let (out, e) = eng.deflate(Some(chunk), Some(chunk.len())).unwrap();
            comp.extend_from_slice(&out);
            assert!(!e, "non-final block must not end the stream");
        }
        let (out, e) = eng.deflate(None, None).unwrap(); // empty -> Z_FINISH
        comp.extend_from_slice(&out);
        assert!(e);
        // the result must be a valid gzip member decoding to the payload
        let mut dec = flate2::read::GzDecoder::new(comp.as_slice());
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, payload);
    }

    #[test]
    fn deflate_init_validation() {
        assert!(DeflateEngine::new(Some(31), Some(9), Some(8)).is_some());
        assert!(DeflateEngine::new(Some(10), Some(0), Some(1)).is_some()); // zlib wrapper
        assert!(DeflateEngine::new(Some(-9), None, None).is_some()); // raw
        assert!(DeflateEngine::new(Some(10), Some(10), None).is_none()); // level > 9
        assert!(DeflateEngine::new(Some(24), None, None).is_none()); // parity wb==8&&wrap!=1
        assert!(DeflateEngine::new(Some(100), None, None).is_none());
        assert!(DeflateEngine::new(Some(0), None, None).is_none()); // wb < 8
    }

    #[test]
    fn deflate_single_shot_finish() {
        // parity: gzip_deflate(zs) with NO data at all -> empty gzip
        // member (header + trailer of an empty stream)
        let mut eng = DeflateEngine::new(None, None, None).unwrap();
        let (out, eof) = eng.deflate(None, None).unwrap();
        assert!(eof);
        // decode: empty payload
        let mut dec = flate2::read::GzDecoder::new(out.as_slice());
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert!(back.is_empty());
    }

    #[test]
    fn deflate_zlib_and_raw_formats() {
        let payload = b"format check".to_vec();
        // zlib wrapper (windowBits 10)
        let mut eng = DeflateEngine::new(Some(10), None, None).unwrap();
        let (mut comp, eof) = eng.deflate(Some(&payload), None).unwrap();
        let (more, eof2) = eng.deflate(None, None).unwrap();
        comp.extend_from_slice(&more);
        assert!(eof || eof2);
        let mut dec = flate2::read::ZlibDecoder::new(comp.as_slice());
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, payload);
        // raw (windowBits -10)
        let mut eng = DeflateEngine::new(Some(-10), None, None).unwrap();
        let (mut comp, _) = eng.deflate(Some(&payload), None).unwrap();
        let (more, _) = eng.deflate(None, None).unwrap();
        comp.extend_from_slice(&more);
        let mut dec = flate2::read::DeflateDecoder::new(comp.as_slice());
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, payload);
    }
}
