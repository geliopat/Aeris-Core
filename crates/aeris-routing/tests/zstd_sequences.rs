//! Regression test for the zstd sequence-decode path on a real frame.
//!
//! The hand-crafted unit frames in `src/geodata/zstd.rs` only exercise raw
//! / RLE blocks and Huffman literals with `nSeqs = 0`; they never drive the
//! FSE sequence decoder. The two bugs the MRS corpus oracle (slice C3)
//! surfaced both live in that uncovered path:
//!
//! 1. sequence state-update bit layout — the shifts/masks must key on the
//!    per-state transition bit counts (`nb_bits`), not the symbol value
//!    extra bits (`add_bits`); a wrong layout desynchronises the FSE states
//!    after the first sequence and yields garbage offsets;
//! 2. multi-block inter-block history slicing — covered by the env-gated
//!    corpus oracle instead (`geoip-for-ru.mrs`, 6 blocks), so this unit
//!    fixture keeps ordinary CI protecting the single-block sequence path.
//!
//! The fixture is a single compressed block (FHD `0x64`, checksum) produced
//! by the pinned reference encoder (klauspost/compress v1.17.9 — the same
//! library the Mihomo baseline uses) over 34350 bytes of semi-repetitive
//! text, so it carries hundreds of FSE-coded sequences. It is reference
//! *output* used as test data, not borrowed implementation (the D-26/D-40
//! clean-room rule applies to code, not to verifier output).
//!
//! `decode_frame` verifies the in-frame XXH64 checksum, so a successful
//! decode at the expected length proves the bytes are bit-perfect; the
//! prefix/suffix spot checks document the source content.

use aeris_routing::geodata::decode_frame;

/// Real single-block compressed frame, 922 bytes.
const FRAME: &[u8] = include_bytes!("fixtures/zstd_sequences.zst");

#[test]
fn compressed_sequences_fixture_roundtrip() {
    let out = decode_frame(FRAME, 1 << 20).expect("fixture frame must decode");
    // Fully consumed; exact length; bit-perfect content (checksum-verified).
    assert_eq!(out.consumed, FRAME.len());
    assert_eq!(out.content.len(), 34_350);
    assert!(out.content.starts_with(b"alpha-0;"));
    assert!(out.content.ends_with(b"kappa-83;"));
}
