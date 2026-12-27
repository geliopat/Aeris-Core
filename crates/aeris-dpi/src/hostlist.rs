//! Hostlist pool — parity with `hostlist.c` `addpool` /
//! `SearchHostList` and the pool semantics of `pools.c`
//! (`ADD_HOSTLIST_POOL` / `HostlistPoolGetStr`) @ `b2be05b5b98`.
//!
//! Slice 10b (DPI-03). Clean room: the state machines below were
//! read from the pinned reference revision; no upstream code is
//! ported.
//!
//! ## Line grammar (parity `addpool`)
//!
//! - leading spaces/tabs are skipped;
//! - a line whose first remaining character is one of `#`, `;`,
//!   `/`, CR, LF is a comment — skipped (the reference treats CR/LF
//!   as comment starts so ragged buffers degrade gracefully);
//! - flags `^` (STRICT_MATCH) and `!` (EXCEMPT) may interleave in
//!   any order/combination before the token;
//! - the token runs until space/tab/CR/LF/NUL and is lowercased
//!   ASCII-in-place (the reference `tolower((unsigned char))` leaves
//!   non-ASCII bytes untouched — parity);
//! - everything after the token until end-of-line is ignored;
//! - duplicate hosts: FIRST wins — the existing entry and its flags
//!   are kept, the duplicate's flags are dropped (parity
//!   `ADD_HOSTLIST_POOL` hash-find semantics).
//!
//! ## Matching (parity `SearchHostList`)
//!
//! Walk the full host, then each leading-label-stripped suffix
//! (`www.google.com` → `google.com` → `com`). `bHostFull` is true
//! only on the first iteration: a STRICT entry found on a suffix
//! iteration is a negative (strict_mismatch) and the walk
//! CONTINUES; an EXCEMPT match stops the walk with `Excempted`; a
//! plain match returns `Matched` immediately. With
//! `no_match_subdomains` only the full host is examined.

use std::collections::BTreeMap;

/// Per-entry flags (parity `HOSTLIST_POOL_FLAG_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostlistFlags {
    /// `^` — match the full host only (no suffix iterations).
    pub strict: bool,
    /// `!` — exemption (negation inside an include collection;
    /// in auto lists an exemption counts as exclusion — parity
    /// `HostlistCheck_`).
    pub excempt: bool,
}

/// Result of one `SearchHostList` walk (parity return value plus
/// the `excempted` out-parameter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostlistSearch {
    /// No entry matched.
    NoMatch,
    /// A non-exempt (or full-host strict) entry matched.
    Matched,
    /// An EXCEMPT entry matched; the walk stopped there.
    Excempted,
}

/// A hostlist pool: host → flags. `BTreeMap` gives deterministic
/// iteration for diagnostics/tests (the reference uses an unordered
/// uthash; membership semantics do not depend on order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostlistPool {
    entries: BTreeMap<String, HostlistFlags>,
}

impl HostlistPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Number of entries (diagnostics parity: `Loaded %d hosts`).
    pub fn entry_iter(&self) -> impl Iterator<Item = (&str, &HostlistFlags)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Parity `addpool` over ONE line: parse flags/token, insert
    /// with first-wins duplicate semantics. Returns `true` when an
    /// entry was inserted (comment/empty lines — `false`). The
    /// remainder of the line after the token is ignored (parity).
    pub fn add_line(&mut self, line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut i = 0;
        // leading spaces/tabs
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        // comment line? (parity: first char in "#;/\r\n" or EOL)
        if i >= bytes.len() || matches!(bytes[i], b'#' | b';' | b'/' | b'\r' | b'\n') {
            return false;
        }
        // flags: '^' and '!' in any order
        let mut flags = HostlistFlags::default();
        while i < bytes.len() && (bytes[i] == b'^' || bytes[i] == b'!') {
            match bytes[i] {
                b'^' => flags.strict = true,
                b'!' => flags.excempt = true,
                _ => unreachable!("guarded by the while condition"),
            }
            i += 1;
        }
        // token until space/tab/CR/LF/NUL, lowercased ASCII-in-place
        let start = i;
        while i < bytes.len()
            && bytes[i] != b' '
            && bytes[i] != b'\t'
            && bytes[i] != b'\r'
            && bytes[i] != b'\n'
            && bytes[i] != 0
        {
            i += 1;
        }
        if i == start {
            // only flags on the line: the reference would add an
            // empty-string entry (p == end); keep parity by adding
            // the empty host with the scanned flags.
            self.add_raw("", flags);
            return true;
        }
        // SAFETY-free ASCII lowercasing via from_utf8 lossy is NOT
        // parity (invalid UTF-8 would be replaced): operate on the
        // byte slice and re-validate.
        let token_bytes = &bytes[start..i];
        let token = match std::str::from_utf8(token_bytes) {
            Ok(s) => s.to_ascii_lowercase(),
            Err(_) => {
                // invalid UTF-8 inside the token: the reference keeps
                // raw bytes; Rust strings require UTF-8 — tighten by
                // skipping the entry (documented divergence; valid
                // domain lists are ASCII).
                return false;
            }
        };
        self.add_raw(&token, flags);
        true
    }

    /// Insert with first-wins duplicate semantics (parity
    /// `ADD_HOSTLIST_POOL`: existing entry and flags kept).
    fn add_raw(&mut self, host: &str, flags: HostlistFlags) {
        self.entries.entry(host.to_owned()).or_insert(flags);
    }

    /// Parity `NonEmptyHostlist`: an empty pool never matches
    /// anything by itself, but the reference guarantees a non-NULL
    /// pool by adding the impossible host `@&()` — an empty include
    /// COLLECTION still passes the check (old-compat), so the
    /// impossible host protects single-list semantics.
    pub fn ensure_non_empty(&mut self) {
        if self.entries.is_empty() {
            self.entries.entry("@&()".to_owned()).or_default();
        }
    }

    /// Parity `SearchHostList`: suffix walk with strict/excempt
    /// flag semantics.
    pub fn search(&self, host: &str, no_match_subdomains: bool) -> HostlistSearch {
        let mut current = host;
        let mut b_host_full = true;
        loop {
            if let Some(flags) = self.entries.get(current) {
                if flags.strict && !b_host_full {
                    // negative: strict_mismatch — the walk continues
                    // to shorter suffixes (parity).
                } else if flags.excempt {
                    return HostlistSearch::Excempted;
                } else {
                    return HostlistSearch::Matched;
                }
            }
            if no_match_subdomains {
                return HostlistSearch::NoMatch;
            }
            // strip the leading label: advance past the first dot.
            match current.find('.') {
                Some(dot) => current = &current[dot + 1..],
                None => return HostlistSearch::NoMatch,
            }
            b_host_full = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_token_and_comment() {
        let mut p = HostlistPool::new();
        assert!(p.add_line("example.com"));
        assert!(p.add_line("  spaced.com  trailing junk"));
        assert!(!p.add_line("# comment"));
        assert!(!p.add_line("; comment"));
        assert!(!p.add_line("/ comment"));
        assert!(!p.add_line(""));
        assert!(!p.add_line("   "));
        assert_eq!(p.len(), 2);
        assert!(p.search("example.com", false) == HostlistSearch::Matched);
        assert!(p.search("spaced.com", false) == HostlistSearch::Matched);
    }

    #[test]
    fn parse_lowercases_ascii_only() {
        let mut p = HostlistPool::new();
        assert!(p.add_line("ExAmPlE.CoM"));
        assert!(p.search("example.com", false) == HostlistSearch::Matched);
        // lookups are exact (the reference lowercases list entries;
        // hosts arrive already lowercased from DNS decoding)
        assert!(p.search("EXAMPLE.COM", false) == HostlistSearch::NoMatch);
    }

    #[test]
    fn parse_flags_any_order() {
        let mut p = HostlistPool::new();
        assert!(p.add_line("^strict.com"));
        assert!(p.add_line("!^mixed.com"));
        assert!(p.add_line("^!mixed2.com"));
        let strict = HostlistFlags {
            strict: true,
            excempt: false,
        };
        let excempt = HostlistFlags {
            strict: false,
            excempt: true,
        };
        assert_eq!(p.entry_iter().collect::<Vec<_>>().len(), 3);
        assert!(p.search("strict.com", false) == HostlistSearch::Matched);
        // ^strict.com matched on suffix iteration must be negative:
        assert!(p.search("sub.strict.com", false) == HostlistSearch::NoMatch);
        let _ = (strict, excempt);
    }

    #[test]
    fn duplicates_first_wins_keeps_existing_flags() {
        let mut p = HostlistPool::new();
        assert!(p.add_line("dup.com"));
        assert!(p.add_line("^!dup.com")); // duplicate: flags dropped
        // parity ADD_HOSTLIST_POOL: first entry (no flags) kept
        assert!(p.search("dup.com", false) == HostlistSearch::Matched);
        // a ^ duplicate would only match the full host; since flags
        // were dropped, suffix matching still works:
        assert!(p.search("sub.dup.com", false) == HostlistSearch::Matched);
    }

    #[test]
    fn suffix_walk_parity() {
        let mut p = HostlistPool::new();
        p.add_line("google.com");
        // full host
        assert!(p.search("google.com", false) == HostlistSearch::Matched);
        // suffix iteration
        assert!(p.search("www.google.com", false) == HostlistSearch::Matched);
        // no_match_subdomains: full host only
        assert!(p.search("www.google.com", true) == HostlistSearch::NoMatch);
        assert!(p.search("google.com", true) == HostlistSearch::Matched);
        // deeper suffix chain
        let mut p2 = HostlistPool::new();
        p2.add_line("com");
        assert!(p2.search("a.b.com", false) == HostlistSearch::Matched);
    }

    #[test]
    fn strict_only_full_host() {
        let mut p = HostlistPool::new();
        p.add_line("^dns.google");
        assert!(p.search("dns.google", false) == HostlistSearch::Matched);
        // suffix iteration: strict_mismatch negative, walk continues,
        // nothing else matches
        assert!(p.search("x.dns.google", false) == HostlistSearch::NoMatch);
        // strict + another plain entry on a shorter suffix: strict
        // mismatch does NOT stop the walk
        let mut p2 = HostlistPool::new();
        p2.add_line("^dns.google");
        p2.add_line("google");
        assert!(p2.search("x.dns.google", false) == HostlistSearch::Matched);
    }

    #[test]
    fn excempt_stops_walk() {
        let mut p = HostlistPool::new();
        p.add_line("!secret.google");
        p.add_line("google");
        // excempt on the longer suffix wins (walk order: full host
        // first)
        assert!(
            p.search("secret.google", false) == HostlistSearch::Excempted,
            "excempt must stop the walk before shorter-suffix matches"
        );
        assert!(p.search("other.google", false) == HostlistSearch::Matched);
    }

    #[test]
    fn ensure_non_empty_parity() {
        let mut p = HostlistPool::new();
        p.ensure_non_empty();
        assert_eq!(p.len(), 1);
        // the impossible host never matches realistic input
        assert!(p.search("example.com", false) == HostlistSearch::NoMatch);
        // non-empty pools are untouched
        let mut p2 = HostlistPool::new();
        p2.add_line("a.com");
        p2.ensure_non_empty();
        assert_eq!(p2.len(), 1);
    }

    #[test]
    fn flags_only_line_adds_empty_host_parity() {
        // parity addpool: after flags, p == end -> empty-string entry
        let mut p = HostlistPool::new();
        assert!(p.add_line("^"));
        assert_eq!(p.len(), 1);
        assert!(p.entry_iter().next().unwrap().0.is_empty());
    }
}
