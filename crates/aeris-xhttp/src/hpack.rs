//! HPACK Huffman code lengths (RFC 7541 Appendix B).
//!
//! Only the *length* table is needed: XHTTP tokenish padding (and its server
//! validation) measure padding candidates with the HPACK Huffman encoded
//! length — see Xray `splithttp/xpadding.go` (`hpack.HuffmanEncodeLength`)
//! and Mihomo `transport/xhttp/xpadding.go`. The encoded length is the sum of
//! per-byte code bit lengths rounded up to an octet boundary
//! (`(bits + 7) / 8`), matching the Go oracle `golang.org/x/net/http2/hpack`.
//!
//! Provenance: the 256 bit lengths are factual data from RFC 7541 Appendix B
//! (maximum code length 30 bits), cross-checked value-by-value against
//! `golang.org/x/net` `http2/hpack/tables.go` (`huffmanCodeLen`,
//! BSD-3-Clause). No reference code is copied; the table below was
//! transcribed from the RFC and verified against the known encoded length of
//! `www.example.com` (12 bytes, RFC 7541 Appendix C).

/// Huffman code bit lengths indexed by byte value (RFC 7541 Appendix B).
const CODE_LEN: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Number of bytes required to Huffman-encode `data` (Go
/// `hpack.HuffmanEncodeLength`): per-byte code bit lengths summed, rounded up
/// to an octet boundary.
pub fn huffman_encode_length(data: &[u8]) -> u64 {
    let bits: u64 = data
        .iter()
        .map(|&b| u64::from(CODE_LEN[usize::from(b)]))
        .sum();
    bits.div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_shape() {
        assert_eq!(CODE_LEN.len(), 256);
        // RFC 7541: shortest codes are 5 bits, longest 30 bits.
        assert_eq!(CODE_LEN.iter().min(), Some(&5));
        assert_eq!(CODE_LEN.iter().max(), Some(&30));
        // Spot checks cross-validated against golang.org/x/net
        // http2/hpack.HuffmanEncodeLength (Go oracle, x/net v0.65.0):
        // 'a' 0x61 5 bits, '0' 0x30 5 bits, 'A' 0x41 6 bits, ' ' 6 bits,
        // 'X' 0x58 8 bits, 'Y' 0x59 7 bits, 'Z' 0x5A 8 bits.
        assert_eq!(CODE_LEN[usize::from(b'a')], 5);
        assert_eq!(CODE_LEN[usize::from(b'0')], 5);
        assert_eq!(CODE_LEN[usize::from(b'A')], 6);
        assert_eq!(CODE_LEN[usize::from(b'X')], 8);
        assert_eq!(CODE_LEN[usize::from(b'Y')], 7);
        assert_eq!(CODE_LEN[usize::from(b'Z')], 8);
        assert_eq!(CODE_LEN[usize::from(b' ')], 6);
    }

    #[test]
    fn empty_encodes_to_zero() {
        assert_eq!(huffman_encode_length(b""), 0);
    }

    #[test]
    fn known_encoded_lengths() {
        // RFC 7541 Appendix C: "www.example.com" Huffman-encodes to 12 bytes.
        assert_eq!(huffman_encode_length(b"www.example.com"), 12);
        // 5-bit 'a': 1 char -> 1 byte (padded), 3 chars -> 15 bits -> 2 bytes.
        assert_eq!(huffman_encode_length(b"a"), 1);
        assert_eq!(huffman_encode_length(b"aaa"), 2);
        assert_eq!(huffman_encode_length(b"aaaa"), 3);
        // Digits '3'..'9' are 6 bits each: 4 chars -> 24 bits -> 3 bytes.
        assert_eq!(huffman_encode_length(b"3456"), 3);
        // 'X' is an 8-bit code: two 'X' -> 16 bits -> 2 bytes (Go oracle).
        assert_eq!(huffman_encode_length(b"XX"), 2);
    }

    #[test]
    fn every_byte_value_indexed_consistently() {
        // All 256 table slots are reachable and each single-byte encoded
        // length equals ceil(code_len / 8) with code lengths in 5..=30.
        for b in 0u16..=255 {
            let len = CODE_LEN[b as usize];
            assert!((5..=30).contains(&len), "byte {b}: {len} bits");
            assert_eq!(
                huffman_encode_length(&[b as u8]),
                u64::from(len).div_ceil(8),
                "byte {b}"
            );
        }
        // Mixed-width strings sum per-byte lengths before the final round-up.
        // 'a'(5) + '0'(5) + 'A'(6) = 16 bits -> 2 bytes.
        assert_eq!(huffman_encode_length(b"a0A"), 2);
        // A run of the widest code (30 bits, byte 0x0A): 3 chars -> 90 bits
        // -> 12 bytes.
        assert_eq!(huffman_encode_length(&[0x0A, 0x0A, 0x0A]), 12);
    }
}
