//! TCP sequence-number arithmetic (RFC 1982 serial numbers).
//!
//! Sequence numbers are 32-bit words on a circle: comparison is only
//! meaningful within a half-space of 2^31 (RFC 1982 section 2), where
//! `v < w` iff the wrapped distance `v - w` has its sign bit set. The
//! types wrap by construction (`wrapping_*`), so arithmetic never
//! panics and never saturates.
//!
//! Deliberate API choice: `Value`/`Size` do NOT implement `PartialOrd`/
//! `Ord`. A derived linear order on the raw `u32` would be WRONG for
//! serial arithmetic (e.g. `0 < 0xffff_ffff` linearly, but on the wire
//! `0xffff_ffff` precedes `0`). Ordering goes exclusively through
//! [`Value::less_than`] & friends. `PartialEq`/`Eq` remain exact-equality
//! (wrap-agnostic) and are safe.
//!
//! Reference basis (clean-room semantics, pinned revisions): the
//! reference `seqnum` package of the gtcpip header grammar (sing-tun
//! `28b73db`, semantics of RFC 1982 serial arithmetic) - representation
//! only, no code copied.

/// A TCP sequence number or acknowledgement number on the 2^32 circle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Value(u32);

/// A length/offset in sequence-number space (number of segments or
/// bytes counted as sequence distances).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Size(u32);

impl Value {
    /// Wraps a raw 32-bit wire value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw 32-bit value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Serial "is before" (RFC 1982 section 2): true iff `v - w` (wrapping)
    /// lies in the half-space `[2^31, 2^32)`, i.e. its sign bit is set.
    /// Meaningful only within a half-space of 2^31 around the compared
    /// values.
    #[must_use]
    pub const fn less_than(self, w: Value) -> bool {
        ((self.0.wrapping_sub(w.0)) as i32) < 0
    }

    /// Serial "is before or equal".
    #[must_use]
    pub const fn less_than_or_equal(self, w: Value) -> bool {
        // Raw-word equality (the derived PartialEq is not const).
        self.0 == w.0 || self.less_than(w)
    }

    /// Serial "is after" (mirror of [`Value::less_than`]).
    #[must_use]
    pub const fn greater_than(self, w: Value) -> bool {
        w.less_than(self)
    }

    /// Serial "is after or equal" (mirror of [`Value::less_than_or_equal`]).
    #[must_use]
    pub const fn greater_than_or_equal(self, w: Value) -> bool {
        w.less_than_or_equal(self)
    }

    /// Serial range test `[a, b)`: true iff the wrapped distance `v - a`
    /// is strictly smaller than the wrapped distance `b - a`. Empty or
    /// fully-wrapped ranges (`b == a`) are never satisfied.
    #[must_use]
    pub const fn in_range(self, a: Value, b: Value) -> bool {
        self.0.wrapping_sub(a.0) < b.0.wrapping_sub(a.0)
    }

    /// Window test: true iff `self` lies in `[first, first + size)`.
    #[must_use]
    pub const fn in_window(self, first: Value, size: Size) -> bool {
        self.in_range(first, first.add(size))
    }

    /// Sequence value `size` positions after `self` (wrapping).
    #[must_use]
    pub const fn add(self, size: Size) -> Value {
        Value(self.0.wrapping_add(size.0))
    }

    /// Wrapped serial distance `[self, w)`: the size of the window that
    /// starts at `self` and ends (exclusive) at `w`. Meaningful only
    /// within a half-space of 2^31.
    #[must_use]
    pub fn size(self, w: Value) -> Size {
        Size(w.0.wrapping_sub(self.0))
    }

    /// Advances `self` by `size` in place (wrapping).
    pub fn update_forward(&mut self, size: Size) {
        self.0 = self.0.wrapping_add(size.0);
    }
}

impl Size {
    /// Wraps a raw 32-bit size value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw 32-bit value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// True iff the size is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// `v + size` (wrapping serial addition); mirrors [`Value::add`].
impl std::ops::Add<Size> for Value {
    type Output = Value;

    fn add(self, size: Size) -> Value {
        self.add(size)
    }
}

/// `v - w` as a wrapped serial difference (mirrors raw 32-bit
/// subtraction); the distance FROM `w` TO `v` is [`Value::size`].
impl std::ops::Sub for Value {
    type Output = Size;

    fn sub(self, w: Value) -> Size {
        Size(self.0.wrapping_sub(w.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(raw: u32) -> Value {
        Value::from_raw(raw)
    }

    fn s(raw: u32) -> Size {
        Size::from_raw(raw)
    }

    #[test]
    fn raw_round_trip_and_default() {
        assert_eq!(v(0xdead_beef).raw(), 0xdead_beef);
        assert_eq!(s(42).raw(), 42);
        assert_eq!(Value::default(), v(0));
        assert_eq!(Size::default(), s(0));
        assert!(s(0).is_zero());
        assert!(!s(1).is_zero());
    }

    #[test]
    fn less_than_basic_and_wrap() {
        // Basic ordering inside a half-space.
        assert!(v(5).less_than(v(10)));
        assert!(!v(10).less_than(v(5)));
        assert!(!v(7).less_than(v(7)));
        // Across the wrap point: 0xffff_ffff precedes 0 on the circle.
        assert!(v(0xffff_ffff).less_than(v(0)));
        assert!(!v(0).less_than(v(0xffff_ffff)));
        // Just past the wrap: distance from 0 to 1 is 1 (forward).
        assert!(v(0).less_than(v(1)));
        assert!(!v(1).less_than(v(0)));
    }

    #[test]
    fn less_than_half_space_boundary() {
        // RFC 1982: comparison meaningful within a half-space of 2^31.
        // Distance exactly 2^31: sign bit set -> "less" (documented edge).
        assert!(v(0).less_than(v(0x8000_0000)));
        // Distance 2^31 + 1 wraps to a positive sign -> not "less".
        assert!(!v(0).less_than(v(0x8000_0001)));
        // Symmetric edge from the other side.
        assert!(v(0x8000_0000).greater_than(v(0)));
        assert!(!v(0x8000_0001).greater_than(v(0)));
    }

    #[test]
    fn le_and_ge_mirrors() {
        assert!(v(5).less_than_or_equal(v(5)));
        assert!(v(5).less_than_or_equal(v(6)));
        assert!(!v(6).less_than_or_equal(v(5)));
        assert!(v(6).greater_than_or_equal(v(6)));
        assert!(v(6).greater_than_or_equal(v(5)));
        assert!(!v(5).greater_than_or_equal(v(6)));
        assert!(v(5).greater_than(v(4)));
        assert!(!v(4).greater_than(v(5)));
    }

    #[test]
    fn in_range_basics() {
        // [3, 8): inside, at-start in, at-end out.
        assert!(v(5).in_range(v(3), v(8)));
        assert!(v(3).in_range(v(3), v(8)));
        assert!(!v(8).in_range(v(3), v(8)));
        assert!(!v(2).in_range(v(3), v(8)));
        // Single-element range.
        assert!(v(3).in_range(v(3), v(4)));
        assert!(!v(4).in_range(v(3), v(4)));
        // Empty range (b == a) is never satisfied.
        assert!(!v(3).in_range(v(3), v(3)));
        assert!(!v(0).in_range(v(3), v(3)));
    }

    #[test]
    fn in_range_across_wrap() {
        // [0xffff_fffe, 2): contains fffffe, ffffff, 0, 1; not 2.
        let a = v(0xffff_fffe);
        let b = v(2);
        assert!(v(0xffff_fffe).in_range(a, b));
        assert!(v(0xffff_ffff).in_range(a, b));
        assert!(v(0).in_range(a, b));
        assert!(v(1).in_range(a, b));
        assert!(!v(2).in_range(a, b));
        assert!(!v(3).in_range(a, b));
    }

    #[test]
    fn in_window_uses_first_plus_size() {
        // Window [3, 3+4) = [3, 7).
        assert!(v(3).in_window(v(3), s(4)));
        assert!(v(6).in_window(v(3), s(4)));
        assert!(!v(7).in_window(v(3), s(4)));
        // Zero-size window is empty.
        assert!(!v(3).in_window(v(3), s(0)));
        // Window across the wrap.
        assert!(v(0).in_window(v(0xffff_ffff), s(2))); // [ffffffff, 1)
        assert!(!v(1).in_window(v(0xffff_ffff), s(2)));
    }

    #[test]
    fn add_and_update_forward_wrap() {
        assert_eq!(v(0xffff_ffff).add(s(1)), v(0));
        assert_eq!(v(0xffff_ffff).add(s(2)), v(1));
        assert_eq!(v(10).add(s(0)), v(10));
        let mut x = v(0xffff_fffe);
        x.update_forward(s(3));
        assert_eq!(x, v(1));
        // Operator mirror.
        assert_eq!(v(0xffff_ffff) + s(2), v(1));
    }

    #[test]
    fn size_is_wrapped_distance() {
        assert_eq!(v(3).size(v(8)), s(5));
        // Across the wrap: distance fffffe -> 1 is 3.
        assert_eq!(v(0xffff_fffe).size(v(1)), s(3));
        // Self-distance is zero.
        assert_eq!(v(123).size(v(123)), s(0));
        // Operator mirror.
        assert_eq!(v(8) - v(3), s(5));
    }

    #[test]
    fn eq_is_exact_not_serial() {
        // Eq compares raw words: no serial semantics, no wrap surprise.
        assert_eq!(v(5), v(5));
        assert_ne!(v(5), v(6));
        // Hash consistency for map keys (C.4c connection tables).
        let mut map = std::collections::HashMap::new();
        map.insert(v(0xffff_ffff), "a");
        assert_eq!(map.get(&v(0xffff_ffff)), Some(&"a"));
        assert_eq!(map.get(&v(0)), None);
    }

    #[test]
    fn debug_renders() {
        // Diagnostics contract: Debug must render values readably.
        let dbg = format!("{:?}", v(0x1234));
        assert!(dbg.contains("1234") || dbg.contains("4660"), "got {dbg}");
        let sdbg = format!("{:?}", s(7));
        assert!(!sdbg.is_empty());
    }
}
