//! Windows path semantics and home layout for reloadable resources
//! (stage 8, sub-item 4).
//!
//! # Reference parity
//!
//! The lexical primitives mirror the Go standard library as used by the
//! reference (`path/filepath` on Windows, which delegates to
//! `internal/filepathlite`): `Clean`, `Join`, `Rel`, `IsAbs`,
//! `VolumeName`, `IsLocal`, `Dir`, `SplitList`. The home-layout layer
//! mirrors `constant/path.go` (`Resolve`, `IsSafePath`, `GetPathByHash`,
//! cache/geo file discovery).
//!
//! The reference derives its home directory from the environment
//! (`os.UserHomeDir()` + `.config/mihomo`, `XDG_CONFIG_HOME` fallback) and
//! reads `SAFE_PATHS`/`SKIP_SAFE_PATH_CHECK` from the environment. Aeris
//! keeps that decision outside this crate: [`PathLayout`] takes the home
//! directory and additional safe paths from the caller (config-driven;
//! D-26 internal decision).
//!
//! Internal implementations are byte-oriented exactly like the Go
//! originals (separators, `:` and volume prefixes are ASCII, so byte-level
//! splitting never breaks UTF-8 sequences); public wrappers speak `&str`.
//!
//! # Divergences (documented)
//!
//! 1. `IsLocal` reserved-name check: for a reserved base name *with an
//!    extension* (e.g. `CON.txt`) the reference calls `RtlIsDosDeviceName_U`
//!    (ntdll FFI; measured on the Win11 dev host it answers 0 — such names
//!    are local). Aeris forbids `unsafe_code` in logic crates (the narrow
//!    FFI precedent stays inside `aeris-ipc`/`aeris-store`), so such names
//!    are conservatively treated as reserved (`is_local` = false — fail
//!    closed). Names without extension (`CON`, `COM1`, `CONIN$`, ...) and
//!    non-reserved digit forms (`COM0`, `COM10`) match the reference
//!    exactly; the R5 oracle harness pins the divergence explicitly.
//! 2. `Rel` element comparison uses Go `strings.EqualFold` (Unicode simple
//!    case folding). ASCII comparison is exact here; non-ASCII inputs use a
//!    per-rune lowercase approximation.
//! 3. `IsSafePath` also short-circuits on the reference's `features.CMFA`
//!    build tag (Android build, always false in the Aeris Windows build);
//!    the condition is absent.
//! 4. The reference mutates package-level name variables (`GeoipName`,
//!    `GeositeName`, ...) during geo-file discovery; the Aeris accessors
//!    only return paths.
//! 5. `LazyBuf` materialisation guards the theoretical index-out-of-range
//!    the Go original would panic on; analysis shows the state is
//!    unreachable, the guard changes no behaviour.

use std::fmt;

use crate::hash::ContentHash;

/// Windows path separator (parity `filepath.Separator`).
pub const SEPARATOR: u8 = b'\\';

/// Valid-UTF-8 view of internally produced bytes.
///
/// Every byte vector in this module originates from valid UTF-8 input,
/// split only at ASCII boundaries (separators, `:`, volume prefixes) or
/// rebuilt from copied bytes plus ASCII additions; validity holds by
/// construction, so `expect` documents an invariant, not a runtime branch.
fn utf8(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("path bytes are valid UTF-8 by construction")
}

// ---------------------------------------------------------------------------
// Lexical primitives — byte-oriented ports of the Go `path/filepath`
// Windows implementation (`internal/filepathlite` + `path_windows.go`).
// ---------------------------------------------------------------------------

/// Parity `filepathlite.IsPathSeparator`.
fn is_path_separator(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// ASCII byte case-fold (parity `filepathlite.toUpper`).
fn to_upper(c: u8) -> u8 {
    c.to_ascii_uppercase()
}

/// Parity `filepathlite.cutPath`: split around the first separator.
fn cut_path(path: &[u8]) -> (&[u8], &[u8], bool) {
    for (i, &c) in path.iter().enumerate() {
        if is_path_separator(c) {
            return (&path[..i], &path[i + 1..], true);
        }
    }
    (path, &[], false)
}

/// Parity `filepathlite.pathHasPrefixFold`: case-insensitive prefix match
/// with separator equivalence; when `s` is longer than `prefix`, the byte
/// at `prefix.len()` must be a separator.
fn path_has_prefix_fold(s: &[u8], prefix: &[u8]) -> bool {
    if s.len() < prefix.len() {
        return false;
    }
    for i in 0..prefix.len() {
        if is_path_separator(prefix[i]) {
            if !is_path_separator(s[i]) {
                return false;
            }
        } else if to_upper(prefix[i]) != to_upper(s[i]) {
            return false;
        }
    }
    if s.len() > prefix.len() {
        // When longer, the byte after the prefix must be a separator.
        return is_path_separator(s[prefix.len()]);
    }
    true
}

/// Parity `filepathlite.uncLen`: index of the second separator at or after
/// `prefix_len`, or the whole path when fewer than two separators follow.
fn unc_len(path: &[u8], prefix_len: usize) -> usize {
    let mut count = 0;
    for (i, &c) in path.iter().enumerate().skip(prefix_len) {
        if is_path_separator(c) {
            count += 1;
            if count == 2 {
                return i;
            }
        }
    }
    path.len()
}

/// Parity `filepathlite.validVolumeNameLen`: `n` unless the volume prefix
/// `path[..n]` contains a `..` element.
fn valid_volume_name_len(path: &[u8], n: usize) -> usize {
    let mut rest = &path[..n];
    while !rest.is_empty() {
        let (part, next, _) = cut_path(rest);
        if part == b".." {
            return 0;
        }
        rest = next;
    }
    n
}

/// Parity `filepathlite.volumeNameLen` (Windows variant).
fn volume_name_len_bytes(path: &[u8]) -> usize {
    if path.len() >= 2 && path[1] == b':' {
        // Drive letter prefix. Not restricted to A-Z (parity comment:
        // Windows itself does not enforce the letter set).
        return 2;
    }
    if path.is_empty() || !is_path_separator(path[0]) {
        // No volume component.
        return 0;
    }
    if path_has_prefix_fold(path, br"\\.")
        || path_has_prefix_fold(path, br"\\?")
        || path_has_prefix_fold(path, br"\??")
    {
        // Device prefixes: `\\.\` (local device), `\\?\` / `\??\` (root
        // local device). A matched prefix of length 3 implies len >= 4 or
        // the exact-length case handled below, so `path[4..]` is in range.
        if path.len() == 3 {
            return 3;
        }
        if path_has_prefix_fold(&path[4..], b"UNC") {
            // `\\.\UNC\host\share`: host and share are part of the volume.
            return valid_volume_name_len(path, unc_len(path, br"\\.\UNC\".len()));
        }
        // The component after the device prefix belongs to the volume name
        // (parity: keeps `\\?\c:\` volume-trailing-separator behaviour).
        let (_, rest, found) = cut_path(&path[4..]);
        if !found {
            return valid_volume_name_len(path, path.len());
        }
        return valid_volume_name_len(path, path.len() - rest.len() - 1);
    }
    if path.len() >= 2 && is_path_separator(path[1]) {
        // UNC path `\\host\share`.
        return valid_volume_name_len(path, unc_len(path, 2));
    }
    0
}

/// Parity `filepath.VolumeName` length (public for oracle pinning, R5).
pub fn volume_name_len(path: &str) -> usize {
    volume_name_len_bytes(path.as_bytes())
}

/// Parity `filepathlite.VolumeName` (Windows): the separator-normalised
/// volume prefix (`C:`, `\\host\share`, `\\?\C:` ...).
pub fn volume_name(path: &str) -> String {
    let bytes = path.as_bytes();
    let vol = &bytes[..volume_name_len_bytes(bytes)];
    utf8(&from_slash_vec(vol)).to_string()
}

/// Parity `filepath.IsAbs` (Windows).
pub fn is_abs(path: &str) -> bool {
    let bytes = path.as_bytes();
    let len = volume_name_len_bytes(bytes);
    if len == 0 {
        return false;
    }
    // A leading double separator makes the path absolute (UNC/device).
    // (Any non-zero volume length implies len >= 2 — parity analysis.)
    if bytes.len() >= 2 && is_path_separator(bytes[0]) && is_path_separator(bytes[1]) {
        return true;
    }
    let rest = &bytes[len..];
    !rest.is_empty() && is_path_separator(rest[0])
}

/// Parity `filepathlite.lazybuf`: output buffer that stays lazy (reads
/// from the input) until the first diverging append.
struct LazyBuf<'a> {
    /// Path portion after the volume name (Go `path` field).
    path: &'a [u8],
    /// Full original path (Go `volAndPath` field).
    vol_and_path: &'a [u8],
    vol_len: usize,
    /// `None` keeps the output lazy; materialised on first divergence.
    buf: Option<Vec<u8>>,
    w: usize,
}

impl<'a> LazyBuf<'a> {
    /// Parity `lazybuf.index`.
    fn index(&self, i: usize) -> u8 {
        match &self.buf {
            None => self.path[i],
            Some(buf) => buf[i],
        }
    }

    /// Parity `lazybuf.append`.
    fn append(&mut self, c: u8) {
        if self.buf.is_none() {
            if self.w < self.path.len() && self.path[self.w] == c {
                self.w += 1;
                return;
            }
            let mut buf = self.path.to_vec();
            if buf.len() <= self.w {
                // Divergence note 5: the Go original would index out of
                // range here; the state is unreachable by analysis. The
                // guard keeps Rust memory-safe without behaviour change.
                buf.resize(self.w + 1, 0);
            }
            self.buf = Some(buf);
        }
        // The if-let always matches here (the block above materialises the
        // buffer when lazy); the defensive shape keeps the borrow explicit
        // (J-class, D-54: the implicit else is unreachable).
        if let Some(buf) = self.buf.as_mut() {
            buf[self.w] = c;
        }
        self.w += 1;
    }

    /// Parity `lazybuf.prepend` (only reached with a materialised buffer —
    /// `post_clean` guards on `buf != nil`).
    fn prepend(&mut self, prefix: &[u8]) {
        if let Some(buf) = self.buf.as_mut() {
            let mut grown = prefix.to_vec();
            grown.extend_from_slice(buf);
            *buf = grown;
        }
        self.w += prefix.len();
    }

    /// Parity `lazybuf.string`.
    fn string(&self) -> Vec<u8> {
        match &self.buf {
            None => self.vol_and_path[..self.vol_len + self.w].to_vec(),
            Some(buf) => {
                let mut out = self.vol_and_path[..self.vol_len].to_vec();
                out.extend_from_slice(&buf[..self.w]);
                out
            }
        }
    }
}

/// Parity `filepathlite.postClean`: keeps cleaned relative paths from
/// becoming absolute (`a/../c:` must not turn into drive-relative `c:`;
/// `\a\..\??\c:\x` must not turn into `\??\c:\x`).
fn post_clean(out: &mut LazyBuf) {
    if out.vol_len != 0 || out.buf.is_none() {
        return;
    }
    let buf = out.buf.as_ref().expect("guarded above");
    // Go ranges over the full materialised buffer; bytes past `w` are zero
    // fill (neither separator nor ':'), so scanning `0..out.w` is exact.
    let mut colon_in_first_element = false;
    for &c in &buf[..out.w] {
        if is_path_separator(c) {
            break;
        }
        if c == b':' {
            colon_in_first_element = true;
            break;
        }
    }
    if colon_in_first_element {
        out.prepend(&[b'.', SEPARATOR]);
        return;
    }
    if out.w >= 3 && is_path_separator(buf[0]) && buf[1] == b'?' && buf[2] == b'?' {
        out.prepend(&[SEPARATOR, b'.']);
    }
}

/// Parity `filepathlite.FromSlash` (Windows: `/` → `\`).
fn from_slash_vec(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&c| if c == b'/' { SEPARATOR } else { c })
        .collect()
}

/// Core `Clean` implementation (bytes in, bytes out).
fn clean_vec(path: &[u8]) -> Vec<u8> {
    let original = path;
    let vol_len = volume_name_len_bytes(original);
    let rest = &original[vol_len..];
    if rest.is_empty() {
        if vol_len > 1 && is_path_separator(original[0]) && is_path_separator(original[1]) {
            // Complete UNC/device volume with no remaining components.
            // (vol_len > 1 implies len >= 2.)
            return from_slash_vec(original);
        }
        let mut out = original.to_vec();
        out.push(b'.');
        return out;
    }
    let rooted = is_path_separator(rest[0]);
    let mut out = LazyBuf {
        path: rest,
        vol_and_path: original,
        vol_len,
        buf: None,
        w: 0,
    };
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.append(SEPARATOR);
        r = 1;
        dotdot = 1;
    }
    let n = rest.len();
    while r < n {
        if is_path_separator(rest[r]) {
            // Empty path element.
            r += 1;
        } else if rest[r] == b'.' && (r + 1 == n || is_path_separator(rest[r + 1])) {
            // "." element.
            r += 1;
        } else if rest.get(r + 1) == Some(&b'.') && (r + 2 == n || is_path_separator(rest[r + 2])) {
            // ".." element: backtrack to the last separator. (`r + 1 < n`
            // holds: the "." branch above consumed `r + 1 == n`.)
            r += 2;
            if out.w > dotdot {
                // Can backtrack.
                out.w -= 1;
                while out.w > dotdot && !is_path_separator(out.index(out.w)) {
                    out.w -= 1;
                }
            } else if !rooted {
                // Cannot backtrack, but not rooted: append ".." element.
                if out.w > 0 {
                    out.append(SEPARATOR);
                }
                out.append(b'.');
                out.append(b'.');
                dotdot = out.w;
            }
        } else {
            // Real path element: add a separator when needed, then copy.
            if (rooted && out.w != 1) || (!rooted && out.w != 0) {
                out.append(SEPARATOR);
            }
            while r < n && !is_path_separator(rest[r]) {
                out.append(rest[r]);
                r += 1;
            }
        }
    }
    if out.w == 0 {
        // Turn empty string into ".".
        out.append(b'.');
    }
    post_clean(&mut out);
    from_slash_vec(&out.string())
}

/// Parity `filepath.Clean` (Windows semantics).
pub fn clean(path: &str) -> String {
    utf8(&clean_vec(path.as_bytes())).to_string()
}

/// Parity `filepath.Join` (Windows variant,
/// `path/filepath/path_windows.go::join`).
pub fn join(elem: &[&str]) -> String {
    let mut b: Vec<u8> = Vec::new();
    let mut last_char: u8 = 0;
    for e_str in elem {
        let mut e: &[u8] = e_str.as_bytes();
        if b.is_empty() {
            // First non-empty element: appended unchanged.
        } else if is_path_separator(last_char) {
            // Previous element ends in a separator: strip leading
            // separators from the next element (avoids creating a UNC path
            // from non-UNC elements; `Join("\\", "host", "share")` still
            // produces `\\host\share`).
            while !e.is_empty() && is_path_separator(e[0]) {
                e = &e[1..];
            }
            // `\` followed by `??...` becomes `\.\??...` (device-path
            // fixup against root-local-device misparsing).
            if b.len() == 1 && e.starts_with(b"??") && (e.len() == 2 || is_path_separator(e[2])) {
                b.extend_from_slice(br".\");
            }
        } else if last_char == b':' {
            // Drive-relative element: no separator inserted
            // (`C:` + `f` = `C:f`; the next element may re-anchor with `\`).
        } else {
            // Add a separator between elements.
            b.push(SEPARATOR);
            last_char = SEPARATOR;
        }
        if !e.is_empty() {
            b.extend_from_slice(e);
            last_char = e[e.len() - 1];
        }
    }
    if b.is_empty() {
        return String::new();
    }
    utf8(&clean_vec(&b)).to_string()
}

/// Parity `sameWord` (Windows: `strings.EqualFold`).
///
/// ASCII comparison is exact (ASCII is a fixed point of Go's simple case
/// folding). Non-ASCII inputs use a per-rune lowercase approximation —
/// divergence note 2.
fn same_word(a: &[u8], b: &[u8]) -> bool {
    if a == b || a.eq_ignore_ascii_case(b) {
        return true;
    }
    // Invalid UTF-8 is unreachable from the public API: every caller
    // derives byte slices from `&str` paths (J-class, D-54). The guard
    // keeps the helper total for internal reuse.
    let (Ok(a), Ok(b)) = (std::str::from_utf8(a), std::str::from_utf8(b)) else {
        return false;
    };
    let mut a_chars = a.chars();
    let mut b_chars = b.chars();
    loop {
        match (a_chars.next(), b_chars.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if fold_char(x) != fold_char(y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Lowercase representative of a rune (approximation of Go
/// `unicode.SimpleFold`; see `same_word`).
fn fold_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Parity `filepath.Rel` (Windows). `None` mirrors the reference errors
/// ("can't make X relative to Y" / base element `..`).
pub fn rel(base_path: &str, targ_path: &str) -> Option<String> {
    let base_vol = volume_name_bytes(base_path);
    let targ_vol = volume_name_bytes(targ_path);
    let mut base = clean_vec(base_path.as_bytes());
    let mut targ = clean_vec(targ_path.as_bytes());
    if same_word(&targ, &base) {
        return Some(".".to_string());
    }
    // Strip the (identically-shaped, case-folded) volume prefixes.
    base = base[base_vol.len()..].to_vec();
    targ = targ[targ_vol.len()..].to_vec();
    if base.as_slice() == b"." {
        base.clear();
    } else if base.is_empty() && volume_name_len_bytes(&base_vol) > 2 {
        // UNC-like base with no components: treat any matching target as
        // absolute (parity comment in `filepath.Rel`).
        base = vec![SEPARATOR];
    }
    // Can't use IsAbs — `\a` and `a` are both relative in Windows.
    let base_slashed = base.first() == Some(&SEPARATOR);
    let targ_slashed = targ.first() == Some(&SEPARATOR);
    if base_slashed != targ_slashed || !same_word(&base_vol, &targ_vol) {
        return None;
    }
    // Position base[b0..bi] and targ[t0..ti] at the first differing
    // elements (parity `filepath.Rel` element walk).
    let bl = base.len();
    let tl = targ.len();
    let (mut b0, mut bi, mut t0, mut ti) = (0usize, 0usize, 0usize, 0usize);
    loop {
        while bi < bl && base[bi] != SEPARATOR {
            bi += 1;
        }
        while ti < tl && targ[ti] != SEPARATOR {
            ti += 1;
        }
        if !same_word(&targ[t0..ti], &base[b0..bi]) {
            break;
        }
        if bi < bl {
            bi += 1;
        }
        if ti < tl {
            ti += 1;
        }
        b0 = bi;
        t0 = ti;
    }
    if &base[b0..bi] == b".." {
        return None;
    }
    if b0 != bl {
        // Base elements left: go up before going down.
        let seps = base[b0..bl].iter().filter(|&&c| c == SEPARATOR).count();
        let mut buf: Vec<u8> = vec![b'.', b'.'];
        for _ in 0..seps {
            buf.extend_from_slice(&[SEPARATOR, b'.', b'.']);
        }
        if t0 != tl {
            buf.push(SEPARATOR);
            buf.extend_from_slice(&targ[t0..]);
        }
        return Some(utf8(&clean_vec(&buf)).to_string());
    }
    Some(utf8(&targ[t0..]).to_string())
}

/// Separator-normalised volume prefix (bytes); internal helper for `rel`.
fn volume_name_bytes(path: &str) -> Vec<u8> {
    let bytes = path.as_bytes();
    from_slash_vec(&bytes[..volume_name_len_bytes(bytes)])
}

/// Parity `filepathlite.isReservedBaseName` (Windows).
fn is_reserved_base_name(name: &[u8]) -> bool {
    if name.len() == 3 {
        let upper = [to_upper(name[0]), to_upper(name[1]), to_upper(name[2])];
        if upper == *b"CON" || upper == *b"PRN" || upper == *b"AUX" || upper == *b"NUL" {
            return true;
        }
    }
    if name.len() >= 4 {
        let prefix = [to_upper(name[0]), to_upper(name[1]), to_upper(name[2])];
        if prefix == *b"COM" || prefix == *b"LPT" {
            if name.len() == 4 && (b'1'..=b'9').contains(&name[3]) {
                return true;
            }
            // Superscript ¹, ², ³ count as digits too (parity).
            let tail = &name[3..];
            return tail == "\u{b9}".as_bytes()
                || tail == "\u{b2}".as_bytes()
                || tail == "\u{b3}".as_bytes();
        }
    }
    // CONIN$ / CONOUT$ open console handles (parity).
    if name.len() == 6 && name[5] == b'$' && equal_fold(name, b"CONIN$") {
        return true;
    }
    if name.len() == 7 && name[6] == b'$' && equal_fold(name, b"CONOUT$") {
        return true;
    }
    false
}

/// Parity `filepathlite.equalFold` (ASCII byte fold; used for
/// `CONIN$`/`CONOUT$` only).
fn equal_fold(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| to_upper(*x) == to_upper(*y))
}

/// Parity `filepathlite.isReservedName` (Windows).
///
/// Divergence note 1: reserved base names *with an extension* are treated
/// as reserved (fail closed) instead of consulting `RtlIsDosDeviceName_U`.
fn is_reserved_name(name: &[u8]) -> bool {
    // Device names can have arbitrary trailing characters following a dot
    // or colon: cut the base at the first one.
    let mut base = name;
    for (i, &c) in name.iter().enumerate() {
        if c == b':' || c == b'.' {
            base = &name[..i];
            break;
        }
    }
    // Trailing spaces in the last path element are ignored.
    while base.last() == Some(&b' ') {
        base = &base[..base.len() - 1];
    }
    if !is_reserved_base_name(base) {
        return false;
    }
    // Either the whole name is reserved, or it is a reserved name with an
    // extension (conservative divergence — see module docs).
    true
}

/// Parity `filepath.IsLocal` (Windows, `filepathlite.isLocal`).
pub fn is_local(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if is_path_separator(bytes[0]) {
        // Path rooted in the current drive.
        return false;
    }
    if bytes.contains(&b':') {
        // Colons are only valid when marking a drive letter ("C:foo").
        // Rejecting any path with a colon is conservative but safe (parity).
        return false;
    }
    let mut has_dots = false;
    let mut rest = bytes;
    while !rest.is_empty() {
        let (part, next, _) = cut_path(rest);
        if part == b"." || part == b".." {
            has_dots = true;
        }
        if is_reserved_name(part) {
            return false;
        }
        rest = next;
    }
    let cleaned: Vec<u8> = if has_dots {
        clean_vec(bytes)
    } else {
        bytes.to_vec()
    };
    let cleaned = cleaned.as_slice();
    // Parity: `path == ".." || HasPrefix(path, `..\`)` rejects.
    !(cleaned == b".." || cleaned.starts_with(b"..\\"))
}

/// Parity `filepath.Dir` (Windows, `filepathlite.Dir`).
pub fn dir(path: &str) -> String {
    let bytes = path.as_bytes();
    let vol_len = volume_name_len_bytes(bytes);
    // Walk back to the last separator at or after the volume name; `i`
    // ends one past it (or at `vol_len - 1` / -1 when none is found).
    let mut i = bytes.len() as isize - 1;
    while i >= vol_len as isize && !is_path_separator(bytes[i as usize]) {
        i -= 1;
    }
    let tail = &bytes[vol_len..(i + 1) as usize];
    let cleaned = clean_vec(tail);
    let vol = from_slash_vec(&bytes[..vol_len]);
    if utf8(&cleaned) == "." && vol_len > 2 {
        // Must be UNC: the whole volume is the directory.
        return utf8(&vol).to_string();
    }
    let mut out = vol;
    out.extend_from_slice(&cleaned);
    utf8(&out).to_string()
}

/// Parity `filepath.SplitList` (Windows: `;` list separator; quotes are
/// respected while splitting and removed afterwards). The reference caller
/// (`constant/path.go`) additionally trims each entry and drops empties —
/// that filtering is the caller's business.
pub fn split_list(list: &str) -> Vec<String> {
    if list.is_empty() {
        return Vec::new();
    }
    let mut result: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut quoted = false;
    for (i, c) in list.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => {
                result.push(strip_quotes(&list[start..i]));
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    result.push(strip_quotes(&list[start..]));
    result
}

fn strip_quotes(s: &str) -> String {
    s.replace('"', "")
}

// ---------------------------------------------------------------------------
// Home layout — parity `constant/path.go`.
// ---------------------------------------------------------------------------

/// Parity `constant.ErrNotSafePath`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrNotSafePath {
    /// The rejected (unresolved) path.
    pub path: String,
    /// The safe-path list the check consulted.
    pub safe_paths: Vec<String>,
}

impl fmt::Display for ErrNotSafePath {
    /// Message shape parity `ErrNotSafePath.Error()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{}]",
            self.path,
            self.safe_paths.join(" ")
        )
    }
}

impl std::error::Error for ErrNotSafePath {}

/// Home-directory layout for reloadable resources (parity `constant/path.go`
/// `path` struct: `Resolve`, `IsSafePath`, `GetPathByHash`, cache and geo
/// file accessors).
///
/// The reference initialises from the environment (`UserHomeDir` +
/// `.config/mihomo`, `XDG_CONFIG_HOME` fallback, `SAFE_PATHS`,
/// `SKIP_SAFE_PATH_CHECK`); Aeris is config-driven — the caller supplies
/// the home directory and additional safe paths (D-26 internal decision).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathLayout {
    home_dir: String,
    safe_paths: Vec<String>,
    allow_unsafe_path: bool,
}

impl PathLayout {
    /// Layout rooted at `home_dir` with no additional safe paths.
    pub fn new(home_dir: impl Into<String>) -> Self {
        Self {
            home_dir: home_dir.into(),
            safe_paths: Vec::new(),
            allow_unsafe_path: false,
        }
    }

    /// Parity `SetHomeDir`.
    pub fn set_home_dir(&mut self, root: impl Into<String>) {
        self.home_dir = root.into();
    }

    /// Home directory (parity `HomeDir`).
    pub fn home_dir(&self) -> &str {
        &self.home_dir
    }

    /// Append an additional safe path (parity: `SAFE_PATHS` environment
    /// list — the caller supplies the parsed/trimmed entries).
    pub fn add_safe_path(&mut self, path: impl Into<String>) {
        self.safe_paths.push(path.into());
    }

    /// Parity `SKIP_SAFE_PATH_CHECK` gate.
    pub fn set_allow_unsafe_path(&mut self, allow: bool) {
        self.allow_unsafe_path = allow;
    }

    /// Parity `Resolve`: absolute paths pass through unchanged; relative
    /// paths join onto the home directory.
    pub fn resolve(&self, path: &str) -> String {
        if is_abs(path) {
            path.to_string()
        } else {
            join(&[&self.home_dir, path])
        }
    }

    /// Parity `SafePaths`: the home directory plus the additional list.
    pub fn safe_paths(&self) -> Vec<String> {
        let mut paths = vec![self.home_dir.clone()];
        paths.extend(self.safe_paths.iter().cloned());
        paths
    }

    /// Parity `IsSafePath`: true when the resolved path stays inside the
    /// home directory or any additional safe path. Divergence note 3
    /// (reference `features.CMFA` short-circuit absent).
    pub fn is_safe_path(&self, path: &str) -> bool {
        if self.allow_unsafe_path {
            return true;
        }
        let resolved = self.resolve(path);
        for safe in self.safe_paths() {
            // Parity: `rel, err := Rel(safe, path); err == nil && IsLocal(rel)`.
            if let Some(relative) = rel(&safe, &resolved)
                && is_local(&relative)
            {
                return true;
            }
        }
        false
    }

    /// Parity `ErrNotSafePath`.
    pub fn err_not_safe_path(&self, path: &str) -> ErrNotSafePath {
        ErrNotSafePath {
            path: path.to_string(),
            safe_paths: self.safe_paths(),
        }
    }

    /// Parity `GetPathByHash`: `home/prefix/<hash(name)>` — the default
    /// file location for providers without an explicit `path` (reference:
    /// `rules/provider/parse.go` prefix "rules", `adapter/provider/
    /// parser.go` prefix "proxies"). Hash algorithm divergence: see
    /// [`crate::hash`].
    pub fn get_path_by_hash(&self, prefix: &str, name: &str) -> String {
        let hash = ContentHash::of(name.as_bytes()).to_hex();
        join(&[&self.home_dir, prefix, &hash])
    }

    /// Parity `Cache`: the ETag/hash cache file (`cache.db`).
    pub fn cache_file(&self) -> String {
        join(&[&self.home_dir, "cache.db"])
    }

    /// Parity `OldCache`.
    pub fn old_cache(&self) -> String {
        join(&[&self.home_dir, ".cache"])
    }

    /// Parity `GeoSite`.
    pub fn geo_site(&self) -> String {
        discover(&self.home_dir, &["GeoSite.dat"], "GeoSite.dat")
    }

    /// Parity `GeoIP`.
    pub fn geo_ip(&self) -> String {
        discover(&self.home_dir, &["GeoIP.dat"], "GeoIP.dat")
    }

    /// Parity `MMDB`: the GeoIP country database, discovering legacy
    /// names (`Country.mmdb`, `geoip.db`, `geoip.metadb`).
    pub fn mmdb(&self) -> String {
        discover(
            &self.home_dir,
            &["Country.mmdb", "geoip.db", "geoip.metadb"],
            "geoip.metadb",
        )
    }

    /// Parity `ASN`.
    pub fn asn(&self) -> String {
        discover(&self.home_dir, &["ASN.mmdb"], "ASN.mmdb")
    }

    /// Parity `BundleMRS`.
    pub fn bundle_mrs(&self) -> String {
        discover(&self.home_dir, &["BundleMRS.7z"], "BundleMRS.7z")
    }
}

/// Directory-scan discovery shared by the geo-file accessors (parity
/// `constant/path.go`): the first non-directory entry whose name
/// case-insensitively matches one of `candidates`; otherwise the default
/// name joined onto the home directory. A home-directory read error
/// yields `""` (parity).
fn discover(home_dir: &str, candidates: &[&str], default_name: &str) -> String {
    let entries = match std::fs::read_dir(home_dir) {
        Ok(entries) => entries,
        Err(_) => return String::new(),
    };
    for entry in entries.flatten() {
        // file_type() can fail if the entry vanishes mid-scan (metadata
        // race); skipping keeps discovery best-effort (J-class, D-54: the
        // race is not deterministically steerable).
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            // Directories are skipped (parity comment).
            continue;
        }
        // Go file names are native strings; ASCII candidate names make
        // lossy UTF-8 comparison exact in practice (divergence note 2).
        let name = entry.file_name().to_string_lossy().into_owned();
        if candidates.iter().any(|c| name.eq_ignore_ascii_case(c)) {
            return join(&[home_dir, &name]);
        }
    }
    join(&[home_dir, default_name])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    // --- Clean ---

    #[test]
    fn clean_basic() {
        assert_eq!(clean(r"a\b\..\c"), r"a\c");
        assert_eq!(clean("a/b/../c"), r"a\c");
        assert_eq!(clean(""), ".");
        assert_eq!(clean("."), ".");
        assert_eq!(clean(".."), "..");
        assert_eq!(clean("a/.."), ".");
        assert_eq!(clean("a/b/."), r"a\b");
        assert_eq!(clean(r"\a\..\b"), r"\b");
        assert_eq!(clean("a//b"), r"a\b");
        assert_eq!(clean("./a"), "a");
        assert_eq!(clean("../a"), r"..\a");
    }

    #[test]
    fn clean_volume_and_unc() {
        assert_eq!(clean(r"C:\a\b"), r"C:\a\b");
        assert_eq!(clean(r"C:a"), r"C:a");
        assert_eq!(clean(r"C:\a\b\..\c"), r"C:\a\c");
        // UNC volume preserved.
        assert_eq!(clean(r"\\host\share\a"), r"\\host\share\a");
        assert_eq!(clean(r"\\host\share\a\b\.."), r"\\host\share\a");
        // Device paths.
        assert_eq!(clean(r"\\?\C:\a"), r"\\?\C:\a");
        // Oracle pins (Go stdlib probe, reload_probe/results.tsv):
        // a device-prefix volume consuming the whole path returns as-is.
        assert_eq!(clean(r"\\host"), r"\\host");
        assert_eq!(clean(r"\\?\C:"), r"\\?\C:");
        assert_eq!(clean(r"\\.\UNC\host\share\a"), r"\\.\UNC\host\share\a");
        // Bare separator volumes survive untouched (oracle pins:
        // `\` → `\`, `\\` → `\\`).
        assert_eq!(clean("\\"), "\\");
        assert_eq!(clean(r"\\"), r"\\");
        assert_eq!(clean(r"C:\"), r"C:\");
    }

    #[test]
    fn clean_post_clean_guards() {
        // Oracle pins: `a/../c:` must not become drive-relative `c:`;
        // `\a\..\??\c:\x` must not become `\??\c:\x`.
        assert_eq!(clean("a/../c:"), r".\c:");
        assert_eq!(clean(r"\a\..\??\c:\x"), r"\.\??\c:\x");
        // Deeper backtrack: the `\??\` guard only fires at position 0.
        assert_eq!(clean(r"\a\b\..\??\c:\x"), r"\a\??\c:\x");
    }

    // --- Join ---

    #[test]
    fn join_parity() {
        // Oracle pins (Go stdlib probe, reload_probe/results.tsv).
        assert_eq!(join(&[r"C:\", "a"]), r"C:\a");
        assert_eq!(join(&[r"C:", "f"]), r"C:f");
        assert_eq!(join(&[r"C:", r"\f"]), r"C:\f");
        assert_eq!(join(&[r"\\", "host", "share"]), r"\\host\share");
        assert_eq!(join(&[]), "");
        assert_eq!(join(&[""]), "");
        assert_eq!(join(&["", "", "a"]), "a");
        assert_eq!(join(&["a", "", "b"]), r"a\b");
        assert_eq!(join(&["./rule-sets", "x.mrs"]), r"rule-sets\x.mrs");
        assert_eq!(join(&[r"C:\home", "./x"]), r"C:\home\x");
        // Trailing separators on intermediate elements survive to Clean.
        assert_eq!(join(&[r"C:\home\", "rule-sets"]), r"C:\home\rule-sets");
        // Device-path fixups.
        assert_eq!(join(&[r"\", "??", "C:"]), r"\.\??\C:");
        assert_eq!(join(&[r"\", "?", r"\"]), r"\?");
        assert_eq!(join(&["a", "b\\c"]), r"a\b\c");
    }

    // --- Rel ---

    #[test]
    fn rel_parity() {
        // Oracle pins (Go stdlib probe, reload_probe/results.tsv).
        assert_eq!(rel(r"C:\a", r"C:\a\b"), Some("b".to_string()));
        // Same depth, different branch: up + down (not bare "..").
        assert_eq!(rel(r"C:\a", r"C:\b"), Some(r"..\b".to_string()));
        assert_eq!(rel(r"C:\a", r"C:\a"), Some(".".to_string()));
        // Target is cleaned before comparison.
        assert_eq!(rel(r"C:\a", r"C:\a\b\..\c"), Some("c".to_string()));
        // Same drive, different branches: up first, then down.
        assert_eq!(rel(r"C:\D", r"C:\a"), Some(r"..\a".to_string()));
        // Different volumes / rooted-vs-relative shape: error.
        assert_eq!(rel(r"C:\a", r"D:\b"), None);
        assert_eq!(rel(r"C:\a", r"\\host\share\a"), None);
        assert_eq!(rel(r"C:\", "C:"), None);
        // Base exhausted, target deeper.
        assert_eq!(rel("a", "a\\b"), Some("b".to_string()));
        // Drive-relative base with drive-relative target.
        assert_eq!(rel("C:", "C:a"), Some("a".to_string()));
        // Base with unresolvable ".." element: error.
        assert_eq!(rel("..", "a"), None);
        // Case-insensitive volumes and elements.
        assert_eq!(rel(r"C:\A", r"c:\a\b"), Some("b".to_string()));
        // UNC volumes.
        assert_eq!(
            rel(r"\\host\share\a", r"\\host\share\b"),
            Some(r"..\b".to_string())
        );
        assert_eq!(
            rel(r"\\host\share", r"\\host\share\a\b.mrs"),
            Some(r"a\b.mrs".to_string())
        );
        // Device-UNC volume: target component stays relative.
        assert_eq!(
            rel(r"\\.\UNC\host\share", r"\\.\UNC\host\share\a"),
            Some("a".to_string())
        );
    }

    // --- IsAbs / VolumeName / Dir ---

    #[test]
    fn is_abs_and_volume_name() {
        assert!(is_abs(r"C:\a"));
        assert!(is_abs(r"C:\"));
        assert!(!is_abs(r"C:a"));
        assert!(!is_abs("a\\b"));
        assert!(!is_abs(""));
        assert!(is_abs(r"\\host\share\a"));
        assert!(is_abs(r"\\?\C:\a"));
        assert_eq!(volume_name(r"C:\a"), "C:");
        assert_eq!(volume_name(r"\\host\share\a"), r"\\host\share");
        assert_eq!(volume_name(r"\\?\C:\a"), r"\\?\C:");
        assert_eq!(volume_name("a\\b"), "");
        assert_eq!(volume_name_len(r"C:a"), 2);
    }

    #[test]
    fn dir_parity() {
        // Oracle pins (Go stdlib probe, reload_probe/results.tsv).
        assert_eq!(dir(r"C:\a\b"), r"C:\a");
        assert_eq!(dir(r"C:\a"), r"C:\");
        assert_eq!(dir("a"), ".");
        assert_eq!(dir(r"a\b"), "a");
        assert_eq!(dir(r"\a\b"), r"\a");
        assert_eq!(dir(""), ".");
        // UNC: the trailing separator of the last kept component survives.
        assert_eq!(dir(r"\\host\share\x"), r"\\host\share\");
        assert_eq!(dir(r"\\host\share"), r"\\host\share");
        assert_eq!(dir(r"\\?\C:\a"), r"\\?\C:\");
        // Quirk pinned: drive-relative root cleans "." onto the volume.
        assert_eq!(dir("C:"), "C:.");
        // Trailing separators are cleaned away.
        assert_eq!(dir(r"a\b\"), r"a\b");
    }

    // --- IsLocal ---

    #[test]
    fn is_local_parity() {
        assert!(is_local("a/b"));
        assert!(is_local(r"a\b\c.mrs"));
        assert!(is_local("rule-sets/geosite-private.mrs"));
        assert!(!is_local(""));
        assert!(!is_local("/a"));
        assert!(!is_local(r"\a"));
        // Colons are conservatively rejected outside drive position 1.
        assert!(!is_local("C:a"));
        assert!(!is_local("a:b"));
        // Reserved device names (any case) — oracle pins.
        assert!(!is_local("CON"));
        assert!(!is_local("con"));
        assert!(!is_local("NUL"));
        assert!(!is_local("COM1"));
        assert!(!is_local("lpt9"));
        assert!(!is_local("CONIN$"));
        assert!(!is_local("CONOUT$"));
        assert!(!is_local("conin$"));
        assert!(!is_local("COM\u{b9}"));
        assert!(!is_local("COM\u{b2}"));
        assert!(!is_local("COM\u{b3}"));
        assert!(!is_local(r"a\CON\b"));
        // Oracle pins: digits outside 1..9 are NOT reserved.
        assert!(is_local("COM0"));
        assert!(is_local("COM10"));
        // Divergence note 1 (measured): Go answers true for reserved base
        // + extension on Win11 (RtlIsDosDeviceName_U = 0); Aeris fails
        // closed and rejects them. R5 harness pins this explicitly.
        assert!(!is_local("CON.txt"));
        assert!(!is_local("con.exe"));
        assert!(!is_local("nul.txt"));
        assert!(!is_local("AUX.FOO"));
        // Dot elements.
        assert!(!is_local(".."));
        assert!(!is_local("../a"));
        assert!(is_local("a/..")); // cleans to "."
        assert!(is_local("a/./b"));
        assert!(is_local("."));
        assert!(is_local("x..y")); // "x.." is not a dot element
        // Trailing spaces are ignored for reserved-name detection.
        assert!(!is_local("CON "));
    }

    // --- SplitList ---

    #[test]
    fn split_list_parity() {
        assert_eq!(split_list(""), Vec::<String>::new());
        assert_eq!(split_list("a"), vec!["a".to_string()]);
        assert_eq!(split_list("a;b"), vec!["a".to_string(), "b".to_string()]);
        assert_eq!(
            split_list("a;b;c"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        // Quotes are respected while splitting, removed afterwards.
        assert_eq!(
            split_list(r#""a;b";c"#),
            vec!["a;b".to_string(), "c".to_string()]
        );
        assert_eq!(
            split_list("a;;b"),
            vec!["a".to_string(), "".to_string(), "b".to_string()]
        );
    }

    // --- PathLayout ---

    fn temp_home(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aeris-reload-paths-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        std::fs::create_dir_all(&dir).expect("create temp home");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_relative_and_absolute() {
        let home = temp_home("resolve");
        let layout = PathLayout::new(home.to_string_lossy().as_ref());
        assert_eq!(
            layout.resolve("rule-sets/x.mrs"),
            join(&[home.to_string_lossy().as_ref(), r"rule-sets\x.mrs"])
        );
        let abs = format!(r"{}\other\y.yaml", home.to_string_lossy());
        assert_eq!(layout.resolve(&abs), abs);
        cleanup(&home);
    }

    #[test]
    fn safe_path_boundaries() {
        let home = temp_home("safe");
        let home_str = home.to_string_lossy().into_owned();
        let mut layout = PathLayout::new(home_str.clone());
        // Subpath of home: safe.
        assert!(layout.is_safe_path("rule-sets/geosite.mrs"));
        // Escape via "..": unsafe.
        assert!(!layout.is_safe_path("../escape.yaml"));
        assert!(!layout.is_safe_path(r"..\..\Windows\system32\x.dll"));
        // Additional safe path: safe inside it. (Relative paths always
        // resolve under home, so the outside case needs an absolute path.)
        let extra = temp_home("safe-extra");
        layout.add_safe_path(extra.to_string_lossy().as_ref());
        assert!(layout.is_safe_path(&join(&[extra.to_string_lossy().as_ref(), "x.mrs"])));
        assert!(!layout.is_safe_path(r"C:\Windows\System32\drivers\etc\hosts"));
        // Allow-unsafe gate.
        layout.set_allow_unsafe_path(true);
        assert!(layout.is_safe_path("anything/at/all"));
        // Error value shape.
        layout.set_allow_unsafe_path(false);
        let err = layout.err_not_safe_path("../nope");
        assert_eq!(err.path, "../nope");
        assert_eq!(err.safe_paths.len(), 2);
        assert!(
            err.to_string()
                .starts_with("path is not subpath of home directory")
        );
        cleanup(&home);
        cleanup(&extra);
    }

    #[test]
    fn get_path_by_hash_deterministic() {
        let home = temp_home("hashpath");
        let layout = PathLayout::new(home.to_string_lossy().as_ref());
        let url = "https://example.com/rules.yaml?token=x";
        let first = layout.get_path_by_hash("rules", url);
        let second = layout.get_path_by_hash("rules", url);
        assert_eq!(first, second);
        // home/rules/<64-hex>
        let prefix = format!(r"{}\rules{}", home.to_string_lossy(), SEPARATOR as char);
        assert!(first.starts_with(&prefix));
        let name = &first[prefix.len()..];
        assert_eq!(name.len(), 64);
        assert!(
            name.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
        );
        // Different URLs → different files.
        assert_ne!(
            first,
            layout.get_path_by_hash("rules", "https://other/y.yaml")
        );
        // Different prefixes → different files.
        assert_ne!(first, layout.get_path_by_hash("proxies", url));
        cleanup(&home);
    }

    #[test]
    fn cache_and_geo_defaults() {
        let home = temp_home("layout");
        let layout = PathLayout::new(home.to_string_lossy().as_ref());
        let home_str = home.to_string_lossy().into_owned();
        assert_eq!(layout.cache_file(), join(&[&home_str, "cache.db"]));
        assert_eq!(layout.old_cache(), join(&[&home_str, ".cache"]));
        // Empty home → defaults.
        assert_eq!(layout.geo_ip(), join(&[&home_str, "GeoIP.dat"]));
        assert_eq!(layout.geo_site(), join(&[&home_str, "GeoSite.dat"]));
        assert_eq!(layout.asn(), join(&[&home_str, "ASN.mmdb"]));
        assert_eq!(layout.mmdb(), join(&[&home_str, "geoip.metadb"]));
        assert_eq!(layout.bundle_mrs(), join(&[&home_str, "BundleMRS.7z"]));
        cleanup(&home);
    }

    #[test]
    fn geo_discovery_finds_existing_files() {
        let home = temp_home("geo");
        std::fs::write(home.join("GeoIP.dat"), b"x").unwrap();
        std::fs::write(home.join("ASN.mmdb"), b"y").unwrap();
        let layout = PathLayout::new(home.to_string_lossy().as_ref());
        let home_str = home.to_string_lossy().into_owned();
        assert_eq!(layout.geo_ip(), join(&[&home_str, "GeoIP.dat"]));
        assert_eq!(layout.asn(), join(&[&home_str, "ASN.mmdb"]));
        // Legacy mmdb name discovery.
        std::fs::write(home.join("geoip.metadb"), b"z").unwrap();
        assert_eq!(layout.mmdb(), join(&[&home_str, "geoip.metadb"]));
        std::fs::remove_file(home.join("geoip.metadb")).unwrap();
        std::fs::write(home.join("Country.mmdb"), b"w").unwrap();
        assert_eq!(layout.mmdb(), join(&[&home_str, "Country.mmdb"]));
        // Case-insensitive match (parity strings.EqualFold).
        std::fs::remove_file(home.join("Country.mmdb")).unwrap();
        std::fs::write(home.join("country.mmdb"), b"w").unwrap();
        assert_eq!(layout.mmdb(), join(&[&home_str, "country.mmdb"]));
        // Missing home → "" (parity ReadDir error).
        let missing = PathLayout::new(home.to_string_lossy().as_ref().to_owned() + r"\no-such-dir");
        assert_eq!(missing.geo_ip(), "");
        cleanup(&home);
    }

    // ------------------------------------------------------------------
    // D-54 deep coverage: volume edges, backtrack-to-root, join strips,
    // rel upward walk + Unicode fold, layout accessors, directory skip.
    // ------------------------------------------------------------------

    #[test]
    fn volume_name_device_and_dotdot_pins() {
        // Exact-length device prefix: `\\.` / `\\?` are the whole volume
        // (parity filepathlite volumeNameLen len==3 case).
        assert_eq!(volume_name(r"\\."), r"\\.");
        assert_eq!(volume_name(r"\\?"), r"\\?");
        // A `..` element inside the volume prefix invalidates it (parity
        // validVolumeNameLen → 0).
        assert_eq!(volume_name(r"\\a\..\b"), "");
        assert_eq!(volume_name_len(r"\\a\..\b"), 0);
    }

    #[test]
    fn clean_rooted_backtrack_to_volume_root() {
        // `C:\..` backtracks to the volume root — no component can pop the
        // rooted prefix (parity Clean).
        assert_eq!(clean(r"C:\.."), r"C:\");
        assert_eq!(clean(r"\\host\share\.."), r"\\host\share\");
    }

    #[test]
    fn join_strips_leading_separators_of_next_element() {
        // Previous element ends in a separator → leading separators of the
        // next element are stripped (no accidental UNC from plain parts).
        assert_eq!(join(&[r"a\", r"\b"]), r"a\b");
        assert_eq!(join(&[r"a\", r"\\b"]), r"a\b");
    }

    #[test]
    fn rel_upward_walk_and_unicode_fold() {
        // Base has elements left after the common prefix: go up first,
        // then down (two separators below the common root → `..\..`).
        assert_eq!(rel("a\\b\\c", "a"), Some(r"..\..".to_string()));
        // Non-ASCII case folding (divergence note 2): É/é fold equal, so
        // the cleaned paths compare equal → ".".
        assert_eq!(rel(r"a\CAFÉ", r"a\café"), Some(".".to_string()));
    }

    #[test]
    fn layout_home_dir_accessors() {
        let home = temp_home("accessors");
        let mut layout = PathLayout::new("C:\\initial");
        // Parity HomeDir.
        assert_eq!(layout.home_dir(), "C:\\initial");
        // Parity SetHomeDir.
        layout.set_home_dir(home.to_string_lossy().as_ref());
        assert_eq!(layout.home_dir(), home.to_string_lossy().as_ref());
        cleanup(&home);
    }

    #[test]
    fn geo_discovery_skips_directories() {
        let home = temp_home("geo-dir");
        // A DIRECTORY named like a candidate must be skipped (parity
        // comment in discover): only non-directory entries match.
        std::fs::create_dir(home.join("Country.mmdb")).unwrap();
        let layout = PathLayout::new(home.to_string_lossy().as_ref());
        let home_str = home.to_string_lossy().into_owned();
        // Falls through to the default name (the directory is NOT picked).
        assert_eq!(layout.mmdb(), join(&[&home_str, "geoip.metadb"]));
        cleanup(&home);
    }
}
