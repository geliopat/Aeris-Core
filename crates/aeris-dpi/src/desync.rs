//! Desync decision mechanics — parity `desync.c` (zapret2 @
//! `b2be05b5b98`): position predicates (:716-775), verdict
//! aggregation (:921-934), Lua result validation (:884-919) and the
//! instance naming (`lua.c:52-55`).
//!
//! Clean room (D-26/D-40): an independent transcription of the pure
//! C-side mechanics that the `desync()` machine (:935) drives AROUND
//! the Lua technique functions. The Lua orchestration itself (arg
//! table, pcall, per-instance cutoff tables) is the runtime binding
//! unit (10e-единца 6); the technique bodies are the Lua fixtures
//! (10c model / 10f-10g).
//!
//! Parity notes:
//!
//! 1. **u32 seq arithmetic kept**: `pos_get` modes `s`/`p` compute
//!    `seq_last - seq0` / `pos - seq0` with u32 WRAPPING in C, then
//!    widen to u64 — transcribed literally (`wrapping_sub`).
//! 2. **`pos == NULL` semantics kept exactly**: `check_pos_from`/
//!    `check_pos_to` return false for a missing position in every
//!    mode except `a` (always); `check_pos_cutoff` has the reference's
//!    asymmetric null handling (:767-771) — for a missing position
//!    the cutoff is `!to || !from`, which for the common `x`/bounded
//!    modes degenerates to «cutoff».
//! 3. **Overflow modes**: `s`/`p` positions are unusable once
//!    `rseq_over_2g` is set (`pos_overflow`, :716-719) — both bounds
//!    then evaluate false (never in range, cutoff true).
//! 4. **Verdict bits** (darkmagic.h:101-108): PASS=0 / MODIFY=1 /
//!    DROP=2 / MASK=3 / PRESERVE_NEXT=4 / NOCSUM=8 /
//!    MASK_VALID=15 / MASK_VALID_LUA=7. A Lua technique may only
//!    return values within `MASK_VALID_LUA` (validation parity
//!    :905-909); aggregation (:921-934) keeps v1's flag bits, takes
//!    the stronger action (DROP > MODIFY > PASS), and OR-s in
//!    v2's PRESERVE_NEXT.

use crate::conntrack::Position;
use crate::l7::{L7PMask, L7Payload};
use crate::ranges::{PacketRange, PosMode};

/// VERDICT_PASS (darkmagic.h:101).
pub const VERDICT_PASS: u8 = 0;
/// VERDICT_MODIFY (darkmagic.h:102).
pub const VERDICT_MODIFY: u8 = 1;
/// VERDICT_DROP (darkmagic.h:103).
pub const VERDICT_DROP: u8 = 2;
/// Action bits (darkmagic.h:104).
pub const VERDICT_MASK: u8 = 3;
/// PRESERVE_NEXT flag (darkmagic.h:105).
pub const VERDICT_PRESERVE_NEXT: u8 = 4;
/// Valid Lua return mask (darkmagic.h:106).
pub const VERDICT_MASK_VALID_LUA: u8 = VERDICT_MASK | VERDICT_PRESERVE_NEXT;
/// NOCSUM flag (darkmagic.h:107).
pub const VERDICT_NOCSUM: u8 = 8;
/// Valid overall mask (darkmagic.h:108).
pub const VERDICT_MASK_VALID: u8 = 15;

/// Position overflow flag — parity `pos_overflow` (desync.c:716).
/// Only the seq-relative modes (`s`/`p`) can overflow.
#[inline]
pub fn pos_overflow(pos: Option<&Position>, mode: PosMode) -> bool {
    matches!(mode, PosMode::S | PosMode::P) && pos.is_some_and(|p| p.rseq_over_2g)
}

/// Position value by mode — parity `pos_get` (desync.c:720).
///
/// Missing position → 0 (parity). Modes `s`/`p` use u32 WRAPPING
/// subtraction then widen (parity note 1).
#[inline]
pub fn pos_get(pos: Option<&Position>, mode: PosMode) -> u64 {
    match pos {
        None => 0,
        Some(p) => match mode {
            PosMode::N => p.pcounter,
            PosMode::D => p.pdcounter,
            PosMode::S => u64::from(p.seq_last.wrapping_sub(p.seq0)),
            PosMode::P => u64::from(p.pos.wrapping_sub(p.seq0)),
            PosMode::B => p.pbcounter,
            PosMode::X | PosMode::A => 0,
        },
    }
}

/// Lower bound check — parity `check_pos_from` (desync.c:735).
pub fn check_pos_from(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.from.mode == PosMode::X || pos_overflow(pos, range.from.mode) {
        return false;
    }
    if range.from.mode != PosMode::A {
        return pos.is_some_and(|p| pos_get(Some(p), range.from.mode) >= u64::from(range.from.pos));
    }
    true
}

/// Upper bound check — parity `check_pos_to` (desync.c:751).
///
/// The bound is EXCLUSIVE unless `upper_cutoff` is false, in which
/// case equality also passes (parity :760).
pub fn check_pos_to(pos: Option<&Position>, range: &PacketRange) -> bool {
    if range.to.mode == PosMode::X || pos_overflow(pos, range.to.mode) {
        return false;
    }
    if range.to.mode != PosMode::A {
        return pos.is_some_and(|p| {
            let ps = pos_get(Some(p), range.to.mode);
            ps < u64::from(range.to.pos) || (!range.upper_cutoff && ps == u64::from(range.to.pos))
        });
    }
    true
}

/// Cutoff condition — parity `check_pos_cutoff` (desync.c:767).
///
/// With a position: cutoff ⇔ the upper bound is missed. Without one
/// (parity note 2): `!to || !from`.
pub fn check_pos_cutoff(pos: Option<&Position>, range: &PacketRange) -> bool {
    let bto = check_pos_to(pos, range);
    match pos {
        Some(_) => !bto,
        None => !bto || !check_pos_from(pos, range),
    }
}

/// In-range condition — parity `check_pos_range` (desync.c:772).
pub fn check_pos_range(pos: Option<&Position>, range: &PacketRange) -> bool {
    check_pos_from(pos, range) && check_pos_to(pos, range)
}

/// Payload filter check — parity `l7_payload_match` call sites
/// (:1001/:1095): `wanted` is the technique's `payload_type` filter
/// ([`L7PMask`], the 10a surface); `payload` is the packet's payload
/// type discovered by the pipeline.
#[inline]
pub fn l7_payload_match(payload: L7Payload, wanted: L7PMask) -> bool {
    wanted.matches_payload(payload)
}

/// Whether a raw Lua-returned verdict value is valid — parity
/// `desync_get_result`'s integer gate (desync.c:905-909): only bits
/// within [`VERDICT_MASK_VALID_LUA`] are allowed.
#[inline]
pub fn is_valid_lua_verdict(v: u8) -> bool {
    (v & !VERDICT_MASK_VALID_LUA) == 0
}

/// Verdict aggregation — parity `verdict_aggregate`
/// (desync.c:921-934): keep v1's flag bits; the stronger action wins
/// (DROP beats MODIFY beats PASS); v2's PRESERVE_NEXT is OR-ed in.
pub fn verdict_aggregate(v1: u8, v2: u8) -> u8 {
    let mut action = v1 & VERDICT_MASK;
    match v2 & VERDICT_MASK {
        VERDICT_MODIFY => {
            if action == VERDICT_PASS {
                action = VERDICT_MODIFY;
            }
        }
        VERDICT_DROP => {
            action = VERDICT_DROP;
        }
        _ => {}
    }
    (v1 & !VERDICT_MASK) | action | (v2 & VERDICT_PRESERVE_NEXT)
}

/// Instance name — parity `desync_instance` (lua.c:52-55):
/// `"{func}_{dp_n}_{func_n}"` (the reference snprintf into 256 bytes;
/// Aeris builds a `String`, no truncation surface).
pub fn desync_instance(func: &str, dp_n: u32, func_n: u32) -> String {
    format!("{func}_{dp_n}_{func_n}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ranges::{PacketPos, PosMode};

    fn pos(
        pcounter: u64,
        pdcounter: u64,
        pbcounter: u64,
        seq_last: u32,
        seq0: u32,
        pos_v: u32,
    ) -> Position {
        Position {
            pcounter,
            pdcounter,
            pbcounter,
            seq_last,
            seq0,
            pos: pos_v,
            ..Default::default()
        }
    }

    fn range(from: PacketPos, to: PacketPos, upper_cutoff: bool) -> PacketRange {
        PacketRange {
            from,
            to,
            upper_cutoff,
        }
    }

    fn p(mode: PosMode, v: u32) -> PacketPos {
        PacketPos { mode, pos: v }
    }

    #[test]
    fn pos_get_modes_and_wrapping() {
        let t = pos(7, 3, 100, 5000, 1000, 5003);
        assert_eq!(pos_get(Some(&t), PosMode::N), 7);
        assert_eq!(pos_get(Some(&t), PosMode::D), 3);
        assert_eq!(pos_get(Some(&t), PosMode::B), 100);
        assert_eq!(pos_get(Some(&t), PosMode::S), 4000); // 5000-1000
        assert_eq!(pos_get(Some(&t), PosMode::P), 4003); // 5003-1000
        assert_eq!(pos_get(None, PosMode::N), 0);
        // u32 wrapping parity: seq_last < seq0 wraps, then widens.
        let wrapped = pos(0, 0, 0, 10, 0xFFFF_FFF0, 10);
        assert_eq!(pos_get(Some(&wrapped), PosMode::S), 26); // 10 - (-16)
    }

    #[test]
    fn pos_overflow_only_s_p_modes() {
        let mut t = pos(0, 0, 0, 0, 0, 0);
        t.rseq_over_2g = true;
        assert!(pos_overflow(Some(&t), PosMode::S));
        assert!(pos_overflow(Some(&t), PosMode::P));
        assert!(!pos_overflow(Some(&t), PosMode::N));
        assert!(!pos_overflow(None, PosMode::S));
        let t2 = pos(0, 0, 0, 0, 0, 0);
        assert!(!pos_overflow(Some(&t2), PosMode::S));
    }

    #[test]
    fn from_bound_semantics() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // x → false even with a position.
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::X, 0), p(PosMode::A, 0), false)
        ));
        // a → true always.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        assert!(check_pos_from(
            None,
            &range(p(PosMode::A, 0), p(PosMode::A, 0), false)
        ));
        // n10: pcounter 10 >= 10 → true; n11 → false.
        assert!(check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 10), p(PosMode::A, 0), false)
        ));
        assert!(!check_pos_from(
            Some(&t),
            &range(p(PosMode::N, 11), p(PosMode::A, 0), false)
        ));
        // missing position with a bounded mode → false.
        assert!(!check_pos_from(
            None,
            &range(p(PosMode::N, 1), p(PosMode::A, 0), false)
        ));
        // overflow mode → false despite a position.
        let mut over = pos(100, 0, 0, 0, 0, 0);
        over.rseq_over_2g = true;
        assert!(!check_pos_from(
            Some(&over),
            &range(p(PosMode::S, 1), p(PosMode::A, 0), false)
        ));
    }

    #[test]
    fn to_bound_exclusive_vs_inclusive() {
        let t = pos(10, 0, 0, 0, 0, 0);
        // '<' cutoff marker: upper_cutoff=true → equality EXCLUDED.
        let excl = range(p(PosMode::A, 0), p(PosMode::N, 10), true);
        assert!(!check_pos_to(Some(&t), &excl));
        // '-' marker: upper_cutoff=false → equality included.
        let incl = range(p(PosMode::A, 0), p(PosMode::N, 10), false);
        assert!(check_pos_to(Some(&t), &incl));
        // below the bound → true in both.
        assert!(check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::N, 11), true)
        ));
        // x bound → false.
        assert!(!check_pos_to(
            Some(&t),
            &range(p(PosMode::A, 0), p(PosMode::X, 0), false)
        ));
    }

    #[test]
    fn cutoff_asymmetry_with_missing_position() {
        let bounded = range(p(PosMode::N, 1), p(PosMode::N, 5), false);
        // pos present and in range → no cutoff.
        let t = pos(3, 0, 0, 0, 0, 0);
        assert!(!check_pos_cutoff(Some(&t), &bounded));
        // pos present beyond the upper bound → cutoff.
        let t2 = pos(9, 0, 0, 0, 0, 0);
        assert!(check_pos_cutoff(Some(&t2), &bounded));
        // missing position with an 'a' upper bound: to=true, so
        // cutoff = !to || !from = false || !false... from 'a' →
        // check_pos_from(None,'a')=true → cutoff false.
        let always_to = range(p(PosMode::A, 0), p(PosMode::A, 0), false);
        assert!(!check_pos_cutoff(None, &always_to));
        // missing position with 'x' to-bound: to=false → cutoff.
        let never_to = range(p(PosMode::A, 0), p(PosMode::X, 0), false);
        assert!(check_pos_cutoff(None, &never_to));
    }

    #[test]
    fn range_check_combines_bounds() {
        let t = pos(3, 0, 0, 0, 0, 0);
        let r = range(p(PosMode::N, 1), p(PosMode::N, 5), true);
        assert!(check_pos_range(Some(&t), &r));
        let r2 = range(p(PosMode::N, 4), p(PosMode::N, 5), true);
        assert!(!check_pos_range(Some(&t), &r2));
    }

    #[test]
    fn verdict_aggregate_table() {
        // PASS + nothing → PASS (flags kept).
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_PASS), VERDICT_PASS);
        // PASS + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_PASS, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // MODIFY + MODIFY → MODIFY.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_MODIFY),
            VERDICT_MODIFY
        );
        // DROP wins over everything.
        assert_eq!(
            verdict_aggregate(VERDICT_MODIFY, VERDICT_DROP),
            VERDICT_DROP
        );
        assert_eq!(verdict_aggregate(VERDICT_PASS, VERDICT_DROP), VERDICT_DROP);
        // DROP + MODIFY → DROP (v2 action only upgrades PASS).
        assert_eq!(
            verdict_aggregate(VERDICT_DROP, VERDICT_MODIFY),
            VERDICT_DROP
        );
        // v1 flags survive (NOCSUM), v2 PRESERVE_NEXT is OR-ed in.
        assert_eq!(
            verdict_aggregate(
                VERDICT_MODIFY | VERDICT_NOCSUM,
                VERDICT_PASS | VERDICT_PRESERVE_NEXT
            ),
            VERDICT_MODIFY | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
        // v2 without action change keeps v1's action.
        assert_eq!(
            verdict_aggregate(VERDICT_DROP | VERDICT_NOCSUM, VERDICT_PRESERVE_NEXT),
            VERDICT_DROP | VERDICT_NOCSUM | VERDICT_PRESERVE_NEXT
        );
    }

    #[test]
    fn lua_verdict_validation() {
        assert!(is_valid_lua_verdict(VERDICT_PASS));
        assert!(is_valid_lua_verdict(VERDICT_MODIFY | VERDICT_PRESERVE_NEXT)); // 5 ≤ 7
        assert!(!is_valid_lua_verdict(VERDICT_NOCSUM)); // 8 > 7
        assert!(!is_valid_lua_verdict(VERDICT_DROP | VERDICT_NOCSUM)); // 10
    }

    #[test]
    fn instance_naming_parity() {
        assert_eq!(desync_instance("tcpseg", 2, 1), "tcpseg_2_1");
        assert_eq!(desync_instance("fake", 0, 12), "fake_0_12");
    }

    #[test]
    fn payload_match_delegates_to_l7() {
        // The delegation is the 10a surface (L7PMask::matches_payload);
        // a smoke check that the helper routes through it.
        assert!(l7_payload_match(L7Payload::Unknown, L7PMask::ALL));
        assert!(!l7_payload_match(
            L7Payload::Unknown,
            L7PMask(1 << (L7Payload::TlsClientHello as u8))
        ));
    }
}
