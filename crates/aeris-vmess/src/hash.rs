//! Hand-rolled hash helpers required by VMess that are not provided by the
//! pinned dependency set (see DEPENDENCY-POLICY): FNV-1a 32a, CRC32 (IEEE),
//! and HMAC-MD5 on top of [`md5::compute`].
//!
//! MD5 itself comes from the pinned `md5 =0.7.0` crate (stainless-steel,
//! Apache-2.0 OR MIT, zero dependencies). HMAC-MD5 follows RFC 2104 with the
//! MD5 block size of 64 bytes; ipad/opad are applied manually because the
//! `hmac` crate is hard-wired to SHA-2 family hashes.

/// MD5 block size in bytes (RFC 1321).
const MD5_BLOCK_SIZE: usize = 64;

/// FNV-1a 32-bit hash (used for the plaintext header trailer and legacy
/// chunk checksums). Matches Go's `hash/fnv.New32a()`.
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2_166_136_261; // offset basis
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619); // prime
    }
    hash
}

/// CRC32 (IEEE 802.3, reflected polynomial `0xEDB88320`), bitwise table-free
/// implementation. Matches Go's `hash/crc32.ChecksumIEEE` and is used inside
/// the authID block.
pub fn crc32ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Raw MD5 digest (16 bytes).
pub fn md5_16(data: &[u8]) -> [u8; 16] {
    md5::compute(data).into()
}

/// HMAC-MD5 (RFC 2104) — 16 bytes.
///
/// Used for the legacy id-prefix: `HMAC-MD5(alterKey, BE64(timestamp))`.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    // Key handling per RFC 2104: hash if longer than the block size,
    // otherwise zero-pad to the block size.
    let mut k = [0u8; MD5_BLOCK_SIZE];
    if key.len() > MD5_BLOCK_SIZE {
        let hashed = md5_16(key);
        k[..16].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; MD5_BLOCK_SIZE];
    let mut opad = [0u8; MD5_BLOCK_SIZE];
    for i in 0..MD5_BLOCK_SIZE {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    // inner = MD5(ipad ‖ data)
    let mut inner_input = Vec::with_capacity(MD5_BLOCK_SIZE + data.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(data);
    let inner = md5_16(&inner_input);

    // outer = MD5(opad ‖ inner)
    let mut outer_input = [0u8; MD5_BLOCK_SIZE + 16];
    outer_input[..MD5_BLOCK_SIZE].copy_from_slice(&opad);
    outer_input[MD5_BLOCK_SIZE..].copy_from_slice(&inner);
    md5_16(&outer_input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a32_vectors() {
        // Go: fnv.New32a() over the same bytes.
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    #[test]
    fn crc32ieee_vectors() {
        // Go: crc32.ChecksumIEEE.
        assert_eq!(crc32ieee(b""), 0);
        assert_eq!(crc32ieee(b"a"), 0xE8B7BE43);
        assert_eq!(crc32ieee(b"123456789"), 0xCBF43926);
    }

    #[test]
    fn md5_vectors() {
        // RFC 1321 test suite.
        assert_eq!(hex(&md5_16(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5_16(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn hmac_md5_rfc2202_vector_1() {
        // RFC 2202 HMAC-MD5 test case 1: key = 0x0b × 16, data = "Hi There".
        let key = [0x0b; 16];
        assert_eq!(
            hex(&hmac_md5(&key, b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
    }

    #[test]
    fn hmac_md5_rfc2202_vector_2() {
        // RFC 2202 test case 2: key = "Jefe", data = "what do ya want for nothing?"
        // (digest verified against the RFC text, Go crypto/hmac, and Python hmac).
        assert_eq!(
            hex(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn hmac_md5_long_key() {
        // RFC 2202 test case 6: key = 0xaa × 80 (> block size → hashed).
        let key = [0xaa; 80];
        assert_eq!(
            hex(&hmac_md5(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
