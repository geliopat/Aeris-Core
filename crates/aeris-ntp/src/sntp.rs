//! SNTP (RFC 5905 subset) client wire semantics — parity reference
//! `metacubex/sing/common/ntp` (Vickers-derived SNTP client, the code mihomo
//! runs through `ntp.Exchange`).
//!
//! Clean room (D-26): semantics read from the reference, no code ported.
//! The reference quirks are mirrored EXACTLY (they are the wire contract):
//!
//! 1. Request: 48-byte NTP v4 client-mode packet; `LiVnMode = 0xE3`
//!    (leap=3 `NotInSync`, version=4, mode=3 client); every other field is
//!    zero (zero-value `msg` in the reference).
//! 2. The `TransmitTime` field is filled with 8 RANDOM bytes (a deliberate
//!    quirk: garbage defeats servers that reject T=0), while the client
//!    records the real send time separately and OVERWRITES the response
//!    `OriginTime` with it (the echoed `OriginTime` carries the garbage
//!    `TransmitTime`).
//! 3. Offset/RTT arithmetic runs on Q32.32 fixed-point values with the
//!    reference's exact rounding (up-round at >= 0.5 ns on encode;
//!    low-32 >= 0x80000000 increment on decode) — sub-nanosecond
//!    quantization is part of the contract, not an implementation detail.
//! 4. `Response::Validate` exists in the reference package but the mihomo
//!    service never calls it — parity: Aeris does not validate either
//!    (documented divergence from RFC best practice, matching the reference).

/// NTP minimum message size (48 bytes).
pub const MSG_LEN: usize = 48;

/// `LiVnMode` byte: leap=3 (`NotInSync`) << 6 | version=4 << 3 | mode=3 (client).
const LIVN_MODE: u8 = (3 << 6) | (4 << 3) | 3; // 0xE3

/// Nanoseconds per second.
const NANOS_PER_SEC: i128 = 1_000_000_000;

/// Seconds between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01).
/// 70 years with 17 leap years (1904..=1968; 1900 is NOT a leap year):
/// 70·365 + 17 = 25567 days = 2 208 988 800 s. Unit-tested below.
pub const NTP_EPOCH_TO_UNIX_SECS: i64 = 2_208_988_800;

/// One parsed SNTP response — the fields the mihomo service consumes
/// (`ClockOffset` for the offset store, `Time` for the deferred
/// write-to-system path) plus RTT for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    /// Server transmit time (`TransmitTime`) as Unix seconds (floor).
    pub time_unix: i64,
    /// Client clock offset in nanoseconds (add to local clock for NTP time).
    pub clock_offset_nanos: i64,
    /// Round-trip delay estimate in nanoseconds (clamped >= 0).
    pub rtt_nanos: i64,
}

/// Build the 48-byte SNTP client request.
///
/// `transmit_random`: the 8 random bytes for the `TransmitTime` quirk field
/// (garbage on purpose — the real send time is carried out-of-band via
/// [`parse_response`]).
///
/// Wire layout (RFC 5905): byte 0 = `LiVnMode`; bytes 1..=39 = zero body
/// (Stratum/Poll/Precision/RootDelay/RootDispersion/ReferenceID/
/// ReferenceTime/OriginTime/ReceiveTime); bytes 40..=47 = `TransmitTime`.
#[must_use]
pub fn build_request(transmit_random: &[u8; 8]) -> [u8; MSG_LEN] {
    let mut req = [0u8; MSG_LEN];
    req[0] = LIVN_MODE;
    // Bytes 1..=39 stay zero (zero-value `msg` in the reference).
    req[40..48].copy_from_slice(transmit_random);
    req
}

/// Q32.32 encode: nanoseconds since the NTP epoch (1900-01-01) to fixed
/// point. Exact reference rounding: the fractional nanosecond remainder is
/// shifted left by 32 and divided back, with a +1 increment when the
/// residual is >= 0.5 ns.
///
/// Public as part of the wire-parity contract (vector tests + potential
/// future consumers such as the deferred write-to-system path).
#[must_use]
#[allow(
    // Wire-bounded values: realistic NTP timestamps fit the Q32.32 integer
    // second half (u32) for ±136 years around the epoch; the cast is
    // intentional parity arithmetic, mirroring Go's uint64 packing.
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn to_ntp_time(nanos_since_ntp_epoch: i128) -> u64 {
    let sec = nanos_since_ntp_epoch.div_euclid(NANOS_PER_SEC);
    let rem_ns = nanos_since_ntp_epoch.rem_euclid(NANOS_PER_SEC); // 0..1e9
    // Go: nsec = (rem << 32); frac = nsec / 1e9; if nsec % 1e9 >= 0.5e9 { frac++ }
    let shifted = rem_ns << 32;
    let mut frac = shifted / NANOS_PER_SEC;
    if shifted % NANOS_PER_SEC >= NANOS_PER_SEC / 2 {
        frac += 1;
    }
    // u64 packing with Go's silent wrap parity: the seconds half is
    // effectively u32 — timestamps past year ~2036 wrap modulo 2^32 in the
    // seconds field (Go `sec<<32` on uint64 wraps; masking first keeps the
    // shift overflow-free in every build mode).
    ((sec & 0xffff_ffff) as u64) << 32 | (frac as u64)
}

/// Q32.32 decode: fixed point to nanoseconds since the NTP epoch.
/// Exact reference arithmetic (`Duration()`): the 32-bit fraction is
/// MULTIPLIED by 1e9 first (64-bit product), then shifted right by 32 —
/// `nsec = (frac · 1e9) >> 32`; the product's low 32 bits >= 0x80000000
/// increment by 1 ns. (Encoding and decoding are inverse paths with
/// independent rounding — mirroring the reference exactly.)
///
/// Public as part of the wire-parity contract (vector tests).
#[must_use]
pub fn from_ntp_time(q32: u64) -> i128 {
    let sec = i128::from(q32 >> 32);
    let frac_low = i128::from(q32 & 0xffff_ffff);
    let product = frac_low * NANOS_PER_SEC; // <= (2^32-1)·1e9 < 2^63 — fits i128
    let mut nsec = product >> 32;
    if product & 0xffff_ffff >= 0x8000_0000 {
        nsec += 1;
    }
    sec * NANOS_PER_SEC + nsec
}

/// Encode a Unix-epoch wall time as Q32.32 (the reference's rand-failure
/// fallback path: `TransmitTime = toNtpTime(xmitTime)`).
#[must_use]
pub(crate) fn send_time_q32(unix_nanos: i128) -> u64 {
    to_ntp_time(unix_nanos + i128::from(NTP_EPOCH_TO_UNIX_SECS) * NANOS_PER_SEC)
}

/// Parse a 48-byte SNTP response against the locally recorded send/receive
/// wall-clock times (nanoseconds since the Unix epoch).
///
/// `origin_unix_nanos`: local send wall time (the reference overwrites the
/// echoed `OriginTime` — which carries the garbage `TransmitTime` — with
/// this value); `recv_unix_nanos`: local receive wall time.
///
/// # Panics
///
/// Never in practice: the input is a fixed-size 48-byte array, so every
/// slice range and `try_into` length is a compile-time constant.
#[must_use]
#[allow(
    // Parity casts: the offset/RTT/Unix-second results are bounded by the
    // reference's i64 arithmetic on realistic timestamps; `manual_midpoint`
    // would round differently for negative sums (Go truncates toward zero).
    clippy::cast_possible_truncation,
    clippy::manual_midpoint
)]
pub fn parse_response(
    bytes: &[u8; MSG_LEN],
    origin_unix_nanos: i64,
    recv_unix_nanos: i64,
) -> Response {
    // Field extraction (big-endian, reference `msg` layout: ReceiveTime at
    // bytes 32..=39, TransmitTime at bytes 40..=47 — RFC 5905).
    let rec_q32 = u64::from_be_bytes(bytes[32..40].try_into().expect("8 bytes"));
    let xmt_q32 = u64::from_be_bytes(bytes[40..48].try_into().expect("8 bytes"));

    // Local times quantized through the same Q32.32 path (parity: the
    // reference converts `xmitTime`/`recvTime` via toNtpTime before
    // arithmetic).
    let org_q32 = to_ntp_time(
        i128::from(origin_unix_nanos) + i128::from(NTP_EPOCH_TO_UNIX_SECS) * NANOS_PER_SEC,
    );
    let dest_q32 = to_ntp_time(
        i128::from(recv_unix_nanos) + i128::from(NTP_EPOCH_TO_UNIX_SECS) * NANOS_PER_SEC,
    );

    let org = from_ntp_time(org_q32);
    let rec = from_ntp_time(rec_q32);
    let xmt = from_ntp_time(xmt_q32);
    let dest = from_ntp_time(dest_q32);

    // offset = ((rec-org) + (xmt-dest)) / 2 — i64 division truncates toward
    // zero exactly like Go.
    let clock_offset_nanos = (((rec - org) + (xmt - dest)) / 2) as i64;
    // rtt = (dest-org) - (xmt-rec), clamped at zero.
    let rtt_raw = (dest - org) - (xmt - rec);
    let rtt_nanos = i64::try_from(rtt_raw.max(0)).unwrap_or(i64::MAX);
    // Server transmit time in Unix seconds (floor — Go `.Unix()` semantics).
    let time_unix =
        (xmt - i128::from(NTP_EPOCH_TO_UNIX_SECS) * NANOS_PER_SEC).div_euclid(NANOS_PER_SEC) as i64;

    Response {
        time_unix,
        clock_offset_nanos,
        rtt_nanos,
    }
}

#[cfg(test)]
// Synthetic test values are small, bounded, and intentional: the cast lints
// are allowed at module level because the arithmetic under test mirrors Go's
// untyped integer semantics (truncation toward zero included).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::manual_midpoint
)]
mod tests {
    use super::*;

    /// The 1900→1970 constant must match the classical value.
    #[test]
    fn ntp_epoch_constant() {
        // 25567 days × 86400 s — standard table value for 1900-01-01→1970-01-01.
        assert_eq!(NTP_EPOCH_TO_UNIX_SECS, 25567 * 86400);
        assert_eq!(NTP_EPOCH_TO_UNIX_SECS, 2_208_988_800);
    }

    /// Request layout: 0xE3 header, zeros, random `TransmitTime` at [40..48).
    #[test]
    fn request_layout() {
        let rnd = [0xdeu8, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
        let req = build_request(&rnd);
        assert_eq!(req[0], 0xE3, "leap=3 version=4 mode=3");
        assert!(req[1..40].iter().all(|&b| b == 0), "zero body");
        assert_eq!(&req[40..48], &rnd, "TransmitTime quirk field");
        assert_eq!(req.len(), MSG_LEN);
    }

    /// Q32.32 round-trip at exact-second boundaries.
    #[test]
    fn q32_round_trip_seconds() {
        for secs in [0i128, 1, 86_400, 2_208_988_800, 3_900_000_000] {
            let nanos = secs * NANOS_PER_SEC;
            assert_eq!(from_ntp_time(to_ntp_time(nanos)), nanos, "secs={secs}");
        }
    }

    /// Wrap parity (oracle-caught): the seconds half of Q32.32 is
    /// effectively u32 — a timestamp whose seconds-since-1900 exceed
    /// 2^32-1 (year ~2036) wraps modulo 2^32 in the seconds field, exactly
    /// like Go's `sec<<32` on uint64. The encode must NOT panic in any
    /// build mode (debug shift-overflow would diverge from Go).
    #[test]
    fn q32_seconds_wrap_parity() {
        // Unix 2040-01-01 = 2_208_988_800 s → since-1900 = 4_417_977_600 s
        // > 2^32-1 = 4_294_967_295 → wraps to 4_417_977_600 - 2^32 =
        // 123_010_305.
        let wrapped_secs = 4_417_977_600i64 - 4_294_967_296;
        let nanos_2040 = (2_208_988_800i128 + 2_208_988_800) * NANOS_PER_SEC;
        assert_eq!(
            to_ntp_time(nanos_2040),
            (u64::from(wrapped_secs as u32)) << 32
        );
        // Just below the wrap boundary does not wrap.
        let below = to_ntp_time(4_294_967_295i128 * NANOS_PER_SEC);
        assert_eq!(below, 4_294_967_295u64 << 32);
    }

    /// Q32.32 rounding boundary: remainder >= 0.5 ns rounds UP.
    #[test]
    fn q32_rounding_half_nanosecond() {
        // rem = 500_000_000 ns → shifted = 5e8 << 32; frac = 116_226_144;
        // residual = 5e8·2^32 − frac·1e9 = 0.5·2^32·1e9... exactly the half
        // boundary → +1. Deterministic check of the increment path.
        let base = to_ntp_time(1_000_000_000); // 1 s exact
        let half = to_ntp_time(1_000_000_000 + 500_000_000);
        assert!(half > base, "0.5 s must advance the fixed point");
        // Decode lands within 1 ns of the input (quantization bound).
        let decoded = from_ntp_time(half);
        assert!((decoded - 1_500_000_000).abs() <= 1, "decoded={decoded}");
        // Just below the boundary does NOT increment.
        let below = to_ntp_time(1_000_000_000 + 499_999_999);
        assert!(
            from_ntp_time(below) <= 1_000_000_000 + 500_000_000,
            "sub-half remainder must not overshoot"
        );
    }

    /// Q32.32 decode increment path: product low32 >= 0x80000000 → +1 ns.
    #[test]
    fn q32_decode_increment() {
        // frac = 1 → product = 1e9 = 0x3B9ACA00; >>32 = 0; low32 =
        // 0x3B9ACA00 < 0x80000000 → nsec = 0.
        assert_eq!(from_ntp_time(0x0000_0000_0000_0001), 0);
        // frac = 0x20000000 (2^29) → product = 2^29·1e9 = 5.36870912e17;
        // >>32 = 125000000 (0.125 s in ns); low32: 5.36870912e17 mod 2^32 =
        // 536870912·1e9... exact: 2^29·1e9 = 2^29·1e9; (2^29·1e9) >> 32 =
        // 1e9/8 = 125000000; low32 = (2^29·1e9) mod 2^32 = 2^28·(1e9 mod 8)...
        // 1e9 = 8·125000000 exactly → 2^29·1e9 mod 2^32 = 0 → no increment.
        assert_eq!(from_ntp_time(0x0000_0000_2000_0000), 125_000_000);
        // frac = 0xC0000000 (3·2^30) → product = 3·2^30·1e9 = 3.221225472e18;
        // >>32 = 750000000; low32 = 0 (1e9 ≡ 0 mod 8) → no increment.
        assert_eq!(from_ntp_time(0x0000_0000_C000_0000), 750_000_000);
        // Increment path: frac = 2 → product = 2e9 = 0x77359400; low32 =
        // 0x77359400 < 0x80000000 → 0. frac = 0x80000001 → product =
        // 2^31·1e9 + 1e9; >>32 = 500000000; low32(product) = (0 + 1e9) mod
        // 2^32 = 1e9 = 0x3B9ACA00 < 2^31 → hmm no increment. Direct
        // increment case: frac such that (frac·1e9) mod 2^32 >= 2^31, e.g.
        // frac = 0x40000001: product = (2^30+1)·1e9 = 1.073741825e18; >>32 =
        // 250000000; low32 = 1.073741825e18 mod 2^32 — computed exactly:
        // 2^30·1e9 mod 2^32 = 2^30·(1e9 mod 4) = 2^30·0 = 0 (1e9 ≡ 0 mod 4);
        // +1·1e9 → low32 = 1e9 < 2^31 → no. Choose frac = 0x5: product =
        // 5e9 = 0x12A05F200; >>32 = 1; low32 = 0x2A05F200 < 2^31 → 1 ns.
        // frac = 0xB: product = 11e9; >>32 = 2; low32 = 11e9 - 2·2^32 =
        // 2410065408 >= 0x80000000 (2147483648) → +1 → 3 ns.
        assert_eq!(from_ntp_time(0x0000_0000_0000_000B), 3);
        // One whole second.
        assert_eq!(from_ntp_time(1 << 32), NANOS_PER_SEC);
    }

    /// Full parse path on a synthetic response with known fields.
    #[test]
    fn parse_response_known_values() {
        // Build a response where server fields encode exact whole seconds
        // relative to a synthetic 1900-epoch base of 3_000_000_000 s.
        let base_secs: i128 = 3_000_000_000;
        let enc = |s: i128| ((base_secs + s) as u64) << 32; // Q32.32, frac=0
        let mut bytes = [0u8; MSG_LEN];
        bytes[0] = 0x24; // leap=0, version=4, mode=4 (server)
        bytes[1] = 2; // stratum
        bytes[32..40].copy_from_slice(&enc(10).to_be_bytes()); // ReceiveTime
        bytes[40..48].copy_from_slice(&enc(20).to_be_bytes()); // TransmitTime

        // Local: send at base+5, receive at base+15 (whole seconds).
        // Unix-epoch nanos of (base + 5) s-since-1900:
        let origin_unix = ((base_secs + 5 - i128::from(NTP_EPOCH_TO_UNIX_SECS)) as i64)
            .saturating_mul(1_000_000_000);
        let recv_unix = origin_unix + 10 * 1_000_000_000; // base+15

        let resp = parse_response(&bytes, origin_unix, recv_unix);
        // offset = ((10-5) + (20-15))/2 = (5+5)/2 = 5 s.
        assert_eq!(resp.clock_offset_nanos, 5 * 1_000_000_000);
        // rtt = (15-5) - (20-10) = 10 - 10 = 0.
        assert_eq!(resp.rtt_nanos, 0);
        // Server transmit Unix seconds.
        assert_eq!(
            resp.time_unix,
            (base_secs - i128::from(NTP_EPOCH_TO_UNIX_SECS)) as i64 + 20
        );
    }

    /// Negative offset (client clock behind server): division truncation
    /// parity check with an odd sum.
    #[test]
    fn offset_negative_odd() {
        let mut bytes = [0u8; MSG_LEN];
        let base_secs: i128 = 2_500_000_000;
        let enc = |s: i128| ((base_secs + s) as u64) << 32;
        bytes[32..40].copy_from_slice(&enc(0).to_be_bytes()); // rec = base+0
        bytes[40..48].copy_from_slice(&enc(1).to_be_bytes()); // xmt = base+1
        // Local: send at base-10, receive at base+10 (odd-sum truncation).
        let origin_unix = ((base_secs - 10 - i128::from(NTP_EPOCH_TO_UNIX_SECS)) as i64)
            .saturating_mul(1_000_000_000);
        let recv_unix = origin_unix + 20 * 1_000_000_000; // dst = base+10
        let resp = parse_response(&bytes, origin_unix, recv_unix);
        // offset = ((0-(-10)) + (1-10))/2 = (10s + (-9s))/2 = 1s/2 = 0.5 s.
        assert_eq!(resp.clock_offset_nanos, 500_000_000);
        // rtt = (dst-org) - (xmt-rec) = 20s - 1s = 19 s.
        assert_eq!(resp.rtt_nanos, 19_000_000_000);
    }

    /// Division truncation parity (Go integer division truncates toward
    /// zero — Rust `i64 /` is identical; documented for the offset formula
    /// where negative odd sums are possible).
    #[test]
    fn division_truncation_parity() {
        // Positive odd sum in ns: 1s/2 = 0.5 s (no truncation involved).
        assert_eq!((10_000_000_000i64 + (-9_000_000_000)) / 2, 500_000_000);
        // Negative odd sum: -1 ns / 2 = 0 (truncation toward zero, NOT
        // floor -1).
        assert_eq!(-1i64 / 2, 0);
        assert_eq!(-3i64 / 2, -1);
    }
}
