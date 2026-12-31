//! Frame codec primitives: length/header encoding and nonce arithmetic.
//!
//! Parity targets (reference `common.go`):
//! - `EncodeLength` / `DecodeLength` — 2-byte big-endian length.
//! - `EncodeHeader` / `DecodeHeader` — `[23, 3, 3, len>>8, len]`; the
//!   length covers `payload ‖ tag(16)`; valid range
//!   `[17, 16640]` (Xray/RFC 8446 bound — see [`MAX_FRAME_LENGTH`]).
//!   A bad magic decodes to length 0 (reference behaviour: the XorConn
//!   path ignores the error and uses the raw value).
//! - `IncreaseNonce` — 12-byte counter, incremented from the last byte
//!   with carry through all bytes (wraps `0xff × 12` → `0x00 × 12`).

use crate::encryption::{
    Error, HEADER_LEN, HEADER_MAGIC, MAX_FRAME_LENGTH, MAX_NONCE, MIN_FRAME_LENGTH, Result,
};

/// Encode a 2-byte big-endian length (reference `EncodeLength`).
///
/// # Panics
/// In debug builds if `l > 0xffff` (callers only encode frame lengths,
/// which the codec range-checks).
#[must_use]
pub fn encode_length(l: usize) -> [u8; 2] {
    debug_assert!(l <= 0xffff, "frame length exceeds 16 bits");
    [(l >> 8) as u8, (l & 0xff) as u8]
}

/// Decode a 2-byte big-endian length (reference `DecodeLength`).
#[must_use]
pub fn decode_length(b: [u8; 2]) -> usize {
    (b[0] as usize) << 8 | b[1] as usize
}

/// Encode a 5-byte frame header (reference `EncodeHeader`).
pub fn encode_header(h: &mut [u8; HEADER_LEN], l: usize) {
    h[0..3].copy_from_slice(&HEADER_MAGIC);
    h[3..5].copy_from_slice(&encode_length(l));
}

/// Decode the raw header length without validation (reference
/// `DecodeHeader` return value): a bad magic yields 0; otherwise the
/// stored 16-bit length. The XorConn skip logic uses this form and
/// ignores validation errors (reference: `c.OutSkip, _ = DecodeHeader(...)`).
#[must_use]
pub fn decode_header_raw(h: &[u8; HEADER_LEN]) -> usize {
    let mut l = ((h[3] as usize) << 8) | h[4] as usize;
    if h[0] != HEADER_MAGIC[0] || h[1] != HEADER_MAGIC[1] || h[2] != HEADER_MAGIC[2] {
        l = 0;
    }
    l
}

/// Decode and validate a frame header (reference `DecodeHeader` +
/// `ErrInvalidHeader`). Errors with [`Error::InvalidHeader`] when the
/// magic is wrong (raw length collapses to 0, below the minimum) or the
/// length is outside `[17, 16640]`.
pub fn decode_header(h: &[u8; HEADER_LEN]) -> Result<usize> {
    let l = decode_header_raw(h);
    if !(MIN_FRAME_LENGTH..=MAX_FRAME_LENGTH).contains(&l) {
        return Err(Error::InvalidHeader);
    }
    Ok(l)
}

/// Increment a 12-byte nonce in place (reference `IncreaseNonce`): the
/// last byte is incremented first, carries propagate towards byte 0 and
/// the whole counter wraps (`0xff × 12` → `0x00 × 12`).
pub fn increase_nonce(nonce: &mut [u8; crate::encryption::NONCE_LEN]) {
    for i in 0..crate::encryption::NONCE_LEN {
        let idx = crate::encryption::NONCE_LEN - 1 - i;
        nonce[idx] = nonce[idx].wrapping_add(1);
        if nonce[idx] != 0 {
            break;
        }
    }
}

/// Whether the nonce reached `MaxNonce` (reference `MaxNonce` equality
/// checks in `CommonConn`).
#[must_use]
pub fn nonce_is_max(nonce: &[u8; crate::encryption::NONCE_LEN]) -> bool {
    nonce == &MAX_NONCE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_roundtrip() {
        assert_eq!(encode_length(0), [0, 0]);
        assert_eq!(encode_length(17), [0, 17]);
        assert_eq!(encode_length(258), [1, 2]);
        assert_eq!(encode_length(16_640), [65, 0]); // 0x4100
        assert_eq!(decode_length([1, 2]), 258);
        assert_eq!(decode_length([0x41, 0x00]), 16_640);
    }

    #[test]
    fn header_roundtrip_and_magic() {
        let mut h = [0u8; HEADER_LEN];
        encode_header(&mut h, 1234);
        assert_eq!(h, [23, 3, 3, 4, 210]); // 1234 = 0x04D2
        assert_eq!(decode_header(&h).unwrap(), 1234);
        assert_eq!(decode_header_raw(&h), 1234);
    }

    #[test]
    fn header_validation_bounds() {
        let mut h = [0u8; HEADER_LEN];
        // Below minimum (16): invalid.
        encode_header(&mut h, 16);
        assert!(matches!(decode_header(&h), Err(Error::InvalidHeader)));
        // Minimum (17): valid.
        encode_header(&mut h, 17);
        assert_eq!(decode_header(&h).unwrap(), 17);
        // Maximum (16640): valid; mihomo's relaxed 17000 rejected.
        encode_header(&mut h, MAX_FRAME_LENGTH);
        assert_eq!(decode_header(&h).unwrap(), MAX_FRAME_LENGTH);
        encode_header(&mut h, 17_000);
        assert!(matches!(decode_header(&h), Err(Error::InvalidHeader)));
    }

    #[test]
    fn header_bad_magic_collapses_to_zero() {
        let mut h = [0u8; HEADER_LEN];
        encode_header(&mut h, 500);
        h[0] = 22; // break the magic
        // Raw decode: 0 (reference XorConn behaviour).
        assert_eq!(decode_header_raw(&h), 0);
        // Validated decode: invalid (0 < 17).
        assert!(matches!(decode_header(&h), Err(Error::InvalidHeader)));
    }

    #[test]
    fn nonce_increment_carry() {
        // Oracle vector B3n: 00..0a0b -> 00..0a0c.
        let mut n = [0u8; 12];
        n[10] = 0x0a;
        n[11] = 0x0b;
        increase_nonce(&mut n);
        assert_eq!(n[11], 0x0c);

        // Oracle vector B4n: carry out of the last byte.
        let mut n = [0xfe; 12];
        increase_nonce(&mut n);
        let expected: [u8; 12] = [0xfe; 11]
            .into_iter()
            .chain([0xff])
            .collect::<Vec<u8>>()
            .try_into()
            .unwrap();
        assert_eq!(n, expected);

        // Oracle vector B5n: full wrap 0xff × 12 -> 0x00 × 12, then +11.
        let mut n = [0xff; 12];
        increase_nonce(&mut n);
        assert_eq!(n, [0u8; 12]);
        for _ in 0..11 {
            increase_nonce(&mut n);
        }
        assert_eq!(n[11], 0x0b);
        assert!(n[..11].iter().all(|&b| b == 0));
    }

    #[test]
    fn nonce_max_detection() {
        let max = MAX_NONCE;
        assert!(nonce_is_max(&max));
        let mut n = [0u8; 12];
        increase_nonce(&mut n);
        assert!(!nonce_is_max(&n));
    }
}
