//! XorConn primitives: the `VLESS`-context AES-256-CTR stream and the
//! in-place header/skip transform state machines.
//!
//! Parity targets (reference `xor.go`):
//! - `NewCTR(key, iv)`: the AES-256 key is `BLAKE3-DeriveKey("VLESS",
//!   key)` ("avoids using key directly"), then AES-256-CTR with the
//!   16-byte IV (full-block big-endian counter — `ctr::Ctr128BE`).
//! - `XorConn.Write` / `XorConn.Read`: 5-byte frame headers are XORed
//!   in place so middleboxes cannot correlate the traffic; the decoded
//!   header length is the number of payload bytes to pass through before
//!   the next header. Partial headers accumulate across buffer
//!   boundaries; the CTR stream state carries over every call. The
//!   reference ignores header validation errors here (`OutSkip, _ =
//!   DecodeHeader(...)`) — the raw length is used as-is (a bad magic
//!   collapses to skip 0).
//!
//! The reference mutates the caller buffer in place and writes/reads the
//! whole buffer; the async `CommonConn`/`XorConn` wrappers (12-49B) keep
//! that discipline — [`XorOut::transform`] / [`XorIn::transform`] are the
//! pure codec halves, unit-tested here.
//!
//! Deviation (fail-closed): the reference `PeerCTR` is a nil interface
//! until the 0-RTT path initialises it; a nil dereference would panic.
//! [`XorIn`] rejects the transform with [`Error::Crypto`] instead —
//! unreachable in a conformant flow (the initial 16-byte `inSkip`
//! covers the window before initialisation).

use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};

use crate::encryption::codec;
use crate::encryption::{CTR_CONTEXT, Error, HEADER_LEN, Result};

/// AES-256-CTR with a full-block big-endian counter (reference
/// `cipher.NewCTR(aes.NewCipher(derive("VLESS", key)), iv)`).
pub type Aes256Ctr = Ctr128BE<aes::Aes256>;

/// Construct the XorConn CTR stream (reference `NewCTR`).
///
/// # Errors
/// [`Error::Crypto`] when the IV is not 16 bytes (protocol constant;
/// defensive — the reference ignores this failure mode).
pub fn new_ctr(key: &[u8], iv: &[u8]) -> Result<Aes256Ctr> {
    let derived = blake3::derive_key_from_bytes(CTR_CONTEXT, key);
    Aes256Ctr::new_from_slices(&derived, iv).map_err(|_| Error::crypto("aes-256-ctr key/iv length"))
}

/// Outbound XorConn transform state (reference `XorConn` write side:
/// `OutSkip` / `OutHeader` / `CTR`).
pub struct XorOut {
    ctr: Aes256Ctr,
    skip: usize,
    /// Accumulated plaintext header bytes (capacity 5, reference
    /// `make([]byte, 0, 5)` — "important").
    header: Vec<u8>,
}

impl XorOut {
    /// Construct with the outbound CTR stream and the initial skip
    /// (reference `NewXorConn(..., ctr, _, outSkip, _)`; the 0-RTT path
    /// passes `len(PreWrite)` so the raw hello prefix is untouched).
    #[must_use]
    pub fn new(ctr: Aes256Ctr, out_skip: usize) -> Self {
        Self {
            ctr,
            skip: out_skip,
            header: Vec::with_capacity(HEADER_LEN),
        }
    }

    /// Transform `buf` in place (reference `XorConn.Write` loop): header
    /// positions are XORed with the CTR stream, `skip` bytes pass
    /// through untouched, partial headers accumulate across calls.
    pub fn transform(&mut self, buf: &mut [u8]) {
        let mut off = 0usize;
        loop {
            let rem = buf.len() - off;
            if rem <= self.skip {
                self.skip -= rem;
                break;
            }
            off += self.skip;
            self.skip = 0;
            let need = HEADER_LEN - self.header.len();
            let rem = buf.len() - off;
            if rem < need {
                // Partial header: the plaintext bytes are stored for the
                // skip decode, the wire bytes are obfuscated.
                self.header.extend_from_slice(&buf[off..]);
                self.ctr.apply_keystream(&mut buf[off..]);
                break;
            }
            // Complete header: decode the skip from the plaintext bytes
            // (reference decodes before obfuscating the tail), then XOR.
            self.header.extend_from_slice(&buf[off..off + need]);
            let hdr: [u8; HEADER_LEN] = self
                .header
                .as_slice()
                .try_into()
                .expect("header accumulator holds exactly 5 bytes");
            self.skip = codec::decode_header_raw(&hdr);
            self.header.clear();
            self.ctr.apply_keystream(&mut buf[off..off + need]);
            off += need;
        }
    }
}

/// Inbound XorConn transform state (reference `XorConn` read side:
/// `InSkip` / `InHeader` / `PeerCTR`).
pub struct XorIn {
    /// The peer CTR stream; `None` until the 0-RTT path initialises it
    /// (reference lazy `PeerCTR` assignment in `CommonConn.Read`).
    peer_ctr: Option<Aes256Ctr>,
    skip: usize,
    /// Accumulated deobfuscated header bytes.
    header: Vec<u8>,
}

impl XorIn {
    /// Construct with the (possibly absent) peer CTR stream and the
    /// initial skip (reference `NewXorConn(_, _, peerCTR, _, inSkip)`;
    /// the 0-RTT path passes 16 so the raw `serverRandom` prefix is
    /// handed to `CommonConn.Read` untouched).
    #[must_use]
    pub fn new(peer_ctr: Option<Aes256Ctr>, in_skip: usize) -> Self {
        Self {
            peer_ctr,
            skip: in_skip,
            header: Vec::with_capacity(HEADER_LEN),
        }
    }

    /// Install the peer CTR stream once known (reference
    /// `xorConn.PeerCTR = NewCTR(c.UnitedKey, serverRandom)`).
    pub fn set_peer_ctr(&mut self, ctr: Aes256Ctr) {
        self.peer_ctr = Some(ctr);
    }

    /// Transform the first `n` bytes of `buf` in place (reference
    /// `XorConn.Read` loop over `b[:n]`): wire bytes are deobfuscated
    /// and header positions decoded into the skip counter.
    ///
    /// # Errors
    /// [`Error::Crypto`] when a transform is required before the peer
    /// CTR was installed (unreachable in a conformant flow — see the
    /// module docs).
    pub fn transform(&mut self, buf: &mut [u8], n: usize) -> Result<()> {
        debug_assert!(n <= buf.len());
        let mut off = 0usize;
        loop {
            let rem = n - off;
            if rem <= self.skip {
                self.skip -= rem;
                break;
            }
            off += self.skip;
            self.skip = 0;
            let need = HEADER_LEN - self.header.len();
            let rem = n - off;
            if rem < need {
                let ctr = self
                    .peer_ctr
                    .as_mut()
                    .ok_or_else(|| Error::crypto("xor peer CTR not initialized"))?;
                ctr.apply_keystream(&mut buf[off..n]);
                self.header.extend_from_slice(&buf[off..n]);
                break;
            }
            let ctr = self
                .peer_ctr
                .as_mut()
                .ok_or_else(|| Error::crypto("xor peer CTR not initialized"))?;
            ctr.apply_keystream(&mut buf[off..off + need]);
            self.header.extend_from_slice(&buf[off..off + need]);
            let hdr: [u8; HEADER_LEN] = self
                .header
                .as_slice()
                .try_into()
                .expect("header accumulator holds exactly 5 bytes");
            self.skip = codec::decode_header_raw(&hdr);
            self.header.clear();
            off += need;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Go probe's `pattern(n)` generator: `(i*37 + 101) mod 251`.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| ((i as u32 * 37 + 101) % 251) as u8)
            .collect()
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Reference keystream: XOR zeros with a fresh stream.
    fn keystream(key: &[u8], iv: &[u8], len: usize) -> Vec<u8> {
        let mut ctr = new_ctr(key, iv).unwrap();
        let mut out = vec![0u8; len];
        ctr.apply_keystream(&mut out);
        out
    }

    #[test]
    fn ctr_matches_oracle_c0_c1() {
        // Oracle vector C0: derived key from pattern(32) under "VLESS".
        let ctr_key = pattern(32);
        let derived = blake3::derive_key_from_bytes(CTR_CONTEXT, &ctr_key);
        assert_eq!(
            derived.to_vec(),
            hex_decode("92054c1fa593a8b9c7de5b530332400fd2b070dfc0faf7e0a60db4f4695bd5ea")
        );

        // Oracle vector C1: XOR 1000 pattern bytes under pattern(16) IV.
        let iv = pattern(16);
        let pt = pattern(1000);
        let mut ctr = new_ctr(&ctr_key, &iv).unwrap();
        let mut out = pt.clone();
        ctr.apply_keystream(&mut out);
        assert_eq!(
            out,
            hex_decode(
                "0db42d1801d57a09c30dede3f6f17bbade8ec710c602032a2477eb9ced60f8b43a123f225b41b62d\
52555ff857a6d91002ee629caed88d9b4c18445c0bd7319e86aefddd9a3af7d38f1415827c199b7c21247352976928b5d5169350675cbedd9bc516653\
33b242d989e8879627d111547e4d204feae7bbb579206b117be2a68cf3b0cc215cd44ed35f80aadb65b000d7ec329de5fe7e743a5da357d6ca70d1881eb\
2e24bacb993ec91465bf99f0f695727c11170cd319f1644d7e7c80cb242c2d0a9f17fc025d03a53c8e13cd74253299054ab1061352fbc5db59e673e71d9\
16d0ce8baa19af1fa58a8d625024dc8ddf470d54cc4e81143e8ee13d09a623dac1fee490f6726b5ce67c1097d938c7218399f374d72cfb332a5a2b745c5\
b90f721e6af95cc55eb348f0f9ff2cda5dc39fd923aa35d0b0a871f881aeaf072eed1dfeaa85752a82da6681b35c7d5a262821613e491e92357579feb1a\
573d26924b35ef0eaab18e415dde381d53b140441b7550fc69fa1fb9a84398c1ca9de57c32020e54d5ebe5981d03856f9d2e215dbe91285c3c2e9190cc3\
c3951f01bbcec781759f5e7c04aa3a96a1bd1a0eeb6b8f5aa9e57002aea5cfbc1924e2500d52bf7dca40d3e00a8cf272f018fa2686826e7d294b5138986\
1d7bb40db51842413a10b2c04745799f11e2bccc9e0915009740159743b10f6fe3fbe80ec85f70b7faf70b34c43ae14d0623d7e8f4c1746d8a3a5e57724f\
2590b9c28142f19733c58a381214731f9b1945e085184df7c4e3fbdf547519e90eff8eb561ea92617dbec5114a935c07e0341aba3942ec0dd5a1c94e7c8\
f15fcd61ec181a993a059f54d7b852b2514c4b08a34e566e33c2ee304ac64157e44182d1a5b6390e4086cd6cc9ba192f31db36bdf9a99965ecf88112fdd\
7d702fcf9bc23ab1fbb9f17802ab4e7a302019acd057bb40abb5b6c20057e22da1e429398bad210ffa0bf3fecf6c8f54c9acc8c0b4c4b874a84ef1b08664\
070b68edaeef9dcd8a5155831f0d48d0de9548cb5a1b4d51396bac84aad462cf5f5d1c4e6cd9b43ae13d1289d162ecce0a96f3fb3ab156f9ad13b262fa2\
89c6ea048341e9a835864a2a357266d792d0669730670b72e20860a9269626bfcae5f97903d342a5e25ffdf587438205d3426a597efe5fb9f8cf47d229ae\
1d530befc7b6d5ce20f263eb56e7cb502cd3cf6f589a175474e277f520c2ab985daa6a49fdb009d5f41a817c427efb3c34d9444d40bb8ceb9ae9888da5ee\
aa9740d0205db725873472bb829e8355b6705aa6322c26d8d1414e65f510a3d92cbccd8300b9766acdbd4f7b845b54860e2a44c4e55e6babeb2faab2dba6\
e62a58bb01eaf32410cbfd18d05324fc29651e1d2d7a2bbc8d4c3185e9de445fa93b8d98"
            )
        );
    }

    #[test]
    fn ctr_carry_iv_matches_oracle_c2() {
        // Oracle vector C2: counter carry across the full 16-byte block
        // (IV ending 0xff 0xff), 64 bytes of 0x5a plaintext.
        let ctr_key = pattern(32);
        let mut iv = [0u8; 16];
        iv[14] = 0xff;
        iv[15] = 0xff;
        let mut ctr = new_ctr(&ctr_key, &iv).unwrap();
        let mut out = vec![0x5au8; 64];
        ctr.apply_keystream(&mut out);
        assert_eq!(
            out,
            hex_decode(
                "b4e87ba82fd5bb6b134beacf07550651554d6ce3647f9344c0e183c2351cfd960f6445449899b86a3c6c10c8e5830cdbea5ff16143ec1abce893c595cb2f5ed0"
            )
        );
    }

    #[test]
    fn xor_out_transform_header_and_skip() {
        // Wire scenario: hdr(l=4) + 4 payload + hdr(l=2) + 2 payload.
        let key = b"xor-test-key-32-bytes-long!!!!";
        let iv = [0x11u8; 16];
        let ks = keystream(key, &iv, 16);
        let mut plain = Vec::new();
        plain.extend_from_slice(&[23, 3, 3, 0, 4]);
        plain.extend_from_slice(b"pppp");
        plain.extend_from_slice(&[23, 3, 3, 0, 2]);
        plain.extend_from_slice(b"pp");
        assert_eq!(plain.len(), 16);

        let mut out = XorOut::new(new_ctr(key, &iv).unwrap(), 0);
        let mut buf = plain.clone();
        out.transform(&mut buf);

        // Header positions XORed with consecutive keystream bytes;
        // payload untouched.
        let mut expected = plain.clone();
        for i in 0..5 {
            expected[i] ^= ks[i];
        }
        for i in 0..5 {
            expected[9 + i] ^= ks[5 + i];
        }
        assert_eq!(buf, expected);
    }

    #[test]
    fn xor_out_partial_header_split() {
        // Header split across two transforms: CTR state must carry over.
        let key = b"xor-split-key-32-bytes-long!!!";
        let iv = [0x22u8; 16];
        let ks = keystream(key, &iv, 12);
        let mut out = XorOut::new(new_ctr(key, &iv).unwrap(), 0);

        let mut buf1 = vec![23u8, 3, 3]; // partial header (3 of 5)
        out.transform(&mut buf1);
        assert_eq!(buf1[0], 23 ^ ks[0]);
        assert_eq!(buf1[1], 3 ^ ks[1]);
        assert_eq!(buf1[2], 3 ^ ks[2]);

        let mut buf2 = vec![0x5a, 7]; // header tail (bytes 3..5)
        out.transform(&mut buf2);
        // Tail XORed with the carried-over keystream bytes 3..5.
        assert_eq!(buf2[0], 0x5a ^ ks[3]);
        assert_eq!(buf2[1], 7 ^ ks[4]);
    }

    #[test]
    fn xor_out_initial_skip_passthrough() {
        // 0-RTT shape: the raw PreWrite prefix passes through untouched.
        let key = b"xor-skip-key-32-bytes-long!!!!";
        let iv = [0x33u8; 16];
        let mut out = XorOut::new(new_ctr(key, &iv).unwrap(), 7);
        let mut buf = vec![0xaa; 10];
        out.transform(&mut buf);
        // First 7 bytes untouched; bytes 7..10 are the start of a header
        // (XORed, skip decoded from them).
        assert_eq!(&buf[..7], &[0xaa; 7]);
        let ks = keystream(key, &iv, 3);
        assert_eq!(buf[7], 0xaa ^ ks[0]);
        assert_eq!(buf[8], 0xaa ^ ks[1]);
        assert_eq!(buf[9], 0xaa ^ ks[2]);
    }

    #[test]
    fn xor_in_mirror_of_out() {
        // Deobfuscation restores the plaintext and recovers skips.
        let key = b"xor-mirror-key-32-bytes-long!!";
        let iv = [0x44u8; 16];
        let ks = keystream(key, &iv, 16);
        let mut plain = Vec::new();
        plain.extend_from_slice(&[23, 3, 3, 0, 4]);
        plain.extend_from_slice(b"pppp");
        plain.extend_from_slice(&[23, 3, 3, 0, 2]);
        plain.extend_from_slice(b"pp");

        let mut wire = plain.clone();
        for i in 0..5 {
            wire[i] ^= ks[i];
        }
        for i in 0..5 {
            wire[9 + i] ^= ks[5 + i];
        }

        let mut inp = XorIn::new(Some(new_ctr(key, &iv).unwrap()), 0);
        let mut buf = wire;
        let n = buf.len();
        inp.transform(&mut buf, n).unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn xor_in_without_peer_ctr_fails_closed() {
        // Uninitialised peer CTR + required transform: fail closed
        // (the reference would nil-dereference).
        let mut inp = XorIn::new(None, 0);
        let mut buf = [0u8; 8];
        assert!(matches!(
            inp.transform(&mut buf, 8),
            Err(Error::Crypto("xor peer CTR not initialized"))
        ));
        // But skip passthrough still works without the CTR.
        let mut inp = XorIn::new(None, 8);
        let mut buf = [0u8; 8];
        inp.transform(&mut buf, 8).unwrap();
    }

    #[test]
    fn xor_bad_magic_header_uses_raw_zero_skip() {
        // Reference ignores validation: a bad magic collapses the skip
        // to 0 (next bytes are treated as a new header immediately).
        let key = b"xor-badmagic-key-32-bytes-lo";
        let iv = [0x55u8; 16];
        let ks = keystream(key, &iv, 10);
        let mut out = XorOut::new(new_ctr(key, &iv).unwrap(), 0);
        // Header with broken magic and length 100: raw decode -> 0.
        let mut buf = vec![22u8, 3, 3, 0, 100];
        out.transform(&mut buf);
        // All 5 bytes are still treated as header positions (skip 0 ->
        // loop continues with the remaining buffer as the next header).
        assert_eq!(buf[0], 22 ^ ks[0]);
        assert_eq!(buf[4], 100 ^ ks[4]);
    }
}
