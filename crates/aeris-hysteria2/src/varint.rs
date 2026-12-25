//! QUIC variable-length integer encoding/decoding (RFC 9000 §16).
//!
//! Hysteria2 uses QUIC varints for every length prefix (address, padding,
//! message). The two high bits of the first byte encode the total width:
//! `00` → 1 byte, `01` → 2, `10` → 4, `11` → 8. The payload is big-endian
//! with the prefix bits masked out. References: `quicvarint` (apernet/quic-go)
//! and the `varintPut` helper in `core/internal/protocol/proxy.go`; the
//! thresholds below are the reference `maxVarInt1..8` constants.
//!
//! Divergence (fail-closed): the reference `varintPut` *panics* when a value
//! exceeds the 62-bit range; Aeris returns [`ErrorKind::Varint`] instead.

use crate::{Error, ErrorKind, Result};

/// Largest value encodable in 1 byte (reference `maxVarInt1`).
const MAX1: u64 = 63;
/// Largest value encodable in 2 bytes (reference `maxVarInt2`).
const MAX2: u64 = 16_383;
/// Largest value encodable in 4 bytes (reference `maxVarInt4`).
const MAX4: u64 = 1_073_741_823;
/// Largest value encodable in 8 bytes (reference `maxVarInt8`).
const MAX8: u64 = 4_611_686_018_427_387_903;

/// Encoded width in bytes for `value` (reference `quicvarint.Len`).
///
/// Returns [`None`] when `value` exceeds the 62-bit varint range and cannot
/// be encoded.
#[must_use]
pub fn encoded_len(value: u64) -> Option<usize> {
    if value <= MAX1 {
        Some(1)
    } else if value <= MAX2 {
        Some(2)
    } else if value <= MAX4 {
        Some(4)
    } else if value <= MAX8 {
        Some(8)
    } else {
        None
    }
}

/// Encode `value` into the front of `buf`, returning the bytes written.
///
/// Fails when `buf` is too small or `value` is out of the 62-bit range
/// (reference `varintPut`, which panics on overflow — Aeris fails closed).
pub fn put(buf: &mut [u8], value: u64) -> Result<usize> {
    let n = encoded_len(value).ok_or(Error::new(
        ErrorKind::Varint,
        "value exceeds 62-bit varint range",
    ))?;
    if buf.len() < n {
        return Err(Error::new(
            ErrorKind::Truncated,
            "buffer too small for varint",
        ));
    }
    match n {
        1 => buf[0] = value as u8,
        2 => {
            buf[0] = ((value >> 8) as u8) | 0x40;
            buf[1] = value as u8;
        }
        4 => {
            buf[0] = ((value >> 24) as u8) | 0x80;
            buf[1] = (value >> 16) as u8;
            buf[2] = (value >> 8) as u8;
            buf[3] = value as u8;
        }
        // n == 8
        _ => {
            buf[0] = ((value >> 56) as u8) | 0xc0;
            buf[1] = (value >> 48) as u8;
            buf[2] = (value >> 40) as u8;
            buf[3] = (value >> 32) as u8;
            buf[4] = (value >> 24) as u8;
            buf[5] = (value >> 16) as u8;
            buf[6] = (value >> 8) as u8;
            buf[7] = value as u8;
        }
    }
    Ok(n)
}

/// Append the encoding of `value` to `buf` (convenience for `Vec`-based
/// writers). Returns [`ErrorKind::Varint`] when `value` is out of range.
pub fn append(buf: &mut Vec<u8>, value: u64) -> Result<()> {
    let n = encoded_len(value).ok_or(Error::new(
        ErrorKind::Varint,
        "value exceeds 62-bit varint range",
    ))?;
    buf.resize(buf.len() + n, 0);
    let start = buf.len() - n;
    put(&mut buf[start..], value)?;
    Ok(())
}

/// Parse a varint from the front of `buf`, returning `(value, width)`.
///
/// Reference `quicvarint.Parse`. Fails on empty input or when the prefix
/// implies more bytes than the buffer holds.
pub fn parse(buf: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = buf.first() else {
        return Err(Error::new(ErrorKind::Truncated, "empty varint buffer"));
    };
    let width = 1usize << (first >> 6); // prefix 00/01/10/11 → 1/2/4/8
    if buf.len() < width {
        return Err(Error::new(
            ErrorKind::Truncated,
            "varint extends past buffer",
        ));
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &buf[1..width] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, width))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-computed RFC 9000 boundary vectors (width thresholds + edges).
    #[test]
    fn encoded_len_boundaries() {
        assert_eq!(encoded_len(0), Some(1));
        assert_eq!(encoded_len(63), Some(1)); // MAX1
        assert_eq!(encoded_len(64), Some(2));
        assert_eq!(encoded_len(16_383), Some(2)); // MAX2
        assert_eq!(encoded_len(16_384), Some(4));
        assert_eq!(encoded_len(1_073_741_823), Some(4)); // MAX4
        assert_eq!(encoded_len(1_073_741_824), Some(8));
        assert_eq!(encoded_len(MAX8), Some(8));
        assert_eq!(encoded_len(MAX8 + 1), None); // out of range
        assert_eq!(encoded_len(u64::MAX), None);
    }

    #[test]
    fn put_known_encodings() {
        // 1 byte: 0x00..0x3f verbatim.
        let mut buf = [0u8; 8];
        assert_eq!(put(&mut buf, 0).unwrap(), 1);
        assert_eq!(buf[0], 0x00);
        assert_eq!(put(&mut buf, 63).unwrap(), 1);
        assert_eq!(buf[0], 0x3f);
        // 2 bytes: 64 → 0x40 0x40.
        assert_eq!(put(&mut buf, 64).unwrap(), 2);
        assert_eq!(&buf[..2], &[0x40, 0x40]);
        // 4 bytes: MAX4 = 0x3FFFFFFF → top 6 bits (0x3F) | prefix 0x80 = 0xBF,
        // затем 0xff 0xff 0xff.
        assert_eq!(put(&mut buf, MAX4).unwrap(), 4);
        assert_eq!(&buf[..4], &[0xbf, 0xff, 0xff, 0xff]);
        // 8 bytes: MAX8 → 0xc0 prefix.
        assert_eq!(put(&mut buf, MAX8).unwrap(), 8);
        assert_eq!(buf[0] & 0xc0, 0xc0);
    }

    #[test]
    fn roundtrip_all_widths() {
        for value in [
            0u64,
            1,
            62,
            63,
            64,
            100,
            16_382,
            16_383,
            16_384,
            100_000,
            1_073_741_822,
            1_073_741_823,
            1_073_741_824,
            4_611_686_018_427_387_902,
            MAX8,
        ] {
            let mut buf = [0u8; 8];
            let n = put(&mut buf, value).unwrap();
            assert_eq!(n, encoded_len(value).unwrap(), "width mismatch for {value}");
            let (parsed, pn) = parse(&buf[..n]).unwrap();
            assert_eq!(parsed, value, "roundtrip failed for {value}");
            assert_eq!(pn, n);
        }
    }

    #[test]
    fn parse_truncated_fails() {
        // A 2-byte-prefix varint (0x40) needs 2 bytes; only 1 available.
        let buf = [0x40u8];
        assert_eq!(parse(&buf).unwrap_err().kind(), ErrorKind::Truncated);
        // Empty buffer.
        assert_eq!(parse(&[]).unwrap_err().kind(), ErrorKind::Truncated);
    }

    #[test]
    fn put_out_of_range_fails() {
        let mut buf = [0u8; 8];
        assert_eq!(
            put(&mut buf, MAX8 + 1).unwrap_err().kind(),
            ErrorKind::Varint
        );
    }

    #[test]
    fn put_buffer_too_small_fails() {
        let mut buf = [0u8; 1];
        // 64 needs 2 bytes, buffer holds 1.
        assert_eq!(put(&mut buf, 64).unwrap_err().kind(), ErrorKind::Truncated);
    }

    #[test]
    fn append_matches_put() {
        let mut vec = Vec::new();
        append(&mut vec, 1_000).unwrap();
        append(&mut vec, 0).unwrap();
        // 1000 → 2 bytes ((1000>>8)|0x40 = 0x43, 1000&0xff = 0xe8), 0 → 1 byte.
        assert_eq!(vec.len(), 3);
        assert_eq!(&vec[..2], &[0x43, 0xe8]);
        let (v1, n1) = parse(&vec).unwrap();
        assert_eq!(v1, 1_000);
        assert_eq!(n1, 2);
        let (v2, n2) = parse(&vec[n1..]).unwrap();
        assert_eq!(v2, 0);
        assert_eq!(n2, 1);
    }

    /// append: значение вне 62-битного диапазона → Varint, буфер не изменён.
    #[test]
    fn append_out_of_range_fails() {
        let mut vec = vec![0xaa];
        assert_eq!(
            append(&mut vec, MAX8 + 1).unwrap_err().kind(),
            ErrorKind::Varint
        );
        // Отказ ДО ресайза: исходное содержимое целое.
        assert_eq!(vec, vec![0xaa]);
        assert_eq!(
            append(&mut vec, u64::MAX).unwrap_err().kind(),
            ErrorKind::Varint
        );
        // Граница: MAX8 ещё кодируется (8 байт), результат парсится обратно.
        append(&mut vec, MAX8).unwrap();
        assert_eq!(vec.len(), 9);
        let (v, n) = parse(&vec[1..]).unwrap();
        assert_eq!(v, MAX8);
        assert_eq!(n, 8);
    }

    /// parse: ширины 4/8 байт при полном буфере; хвостовые байты игнорируются
    /// (возвращается ширина префикса); неполный многобайтный префикс →
    /// Truncated.
    #[test]
    fn parse_widths_and_ignores_trailing() {
        // 4-байтный: префикс 0x80, старшие 6 бит = 0 → значение 1
        // (не-минимальная кодировка; хвост 0xff игнорируется).
        let buf4 = [0x80u8, 0x00, 0x00, 0x01, 0xff];
        let (v, n) = parse(&buf4).unwrap();
        assert_eq!((v, n), (1, 4));
        // Неполный 4-байтный префикс → Truncated.
        assert_eq!(parse(&buf4[..3]).unwrap_err().kind(), ErrorKind::Truncated);
        // 8-байтный: префикс 0xc0 в старшем байте (топ-2 бита = 11),
        // остальные 7 байт — значение big-endian (0x…02 = 2).
        let mut buf8 = [0u8; 8];
        buf8[0] = 0xc0;
        buf8[7] = 2;
        let (v, n) = parse(&buf8).unwrap();
        assert_eq!((v, n), (2, 8));
        // Неполный 8-байтный префикс → Truncated.
        assert_eq!(parse(&buf8[..7]).unwrap_err().kind(), ErrorKind::Truncated);
    }
}
