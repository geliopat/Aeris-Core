//! Slice 10c: applist registry — parity with `applist.c` @
//! `b2be05b5b98` (`applist_add_spec`/`applist_load_file`/
//! `applist_add_process`/`normalize_process_name`).
//!
//! ## Model parity
//!
//! - Collections are keyed by name; a repeated `--applist name:...`
//!   MERGES into the existing collection (`applist_add_checked` is
//!   idempotent, applist.c:154).
//! - Process names are stored in a deduplicated pool
//!   (`strpool_add_checked`, applist.c:211).
//! - Windows normalization (applist.c:163-214): basename after the
//!   last `\` or `/`, then Unicode lowercase (`CharLowerBuffW`);
//!   an empty basename (input empty or ending with a separator)
//!   fails the whole spec load silently (ok=false).
//!
//! ## File format parity (applist.c:226-266)
//!
//! - `fgets(line, APP_PATH_MAX=1024, f)`: at most 1023 bytes per
//!   call. The reference fails a line when the buffer holds no
//!   `\n` AND the file is not at EOF after the read. Emulated
//!   byte-wise: `fgets` consumes `min(line_len, 1023)` bytes; the
//!   failure triggers when those bytes hold no `\n` and content
//!   remains. Consequence: line content (excluding `\n`) up to
//!   1022 bytes is accepted; 1023+ bytes always fails — even for a
//!   final line without a trailing newline (the 1023-byte read
//!   leaves the rest of the file unconsumed, so feof stays false).
//! - A UTF-8 BOM (EF BB BF) on the FIRST line only is stripped
//!   (applist.c:246-248).
//! - `trim` (helpers.c:64): ASCII whitespace both ends (C locale
//!   `isspace`).
//! - Empty lines and lines starting with `#` are skipped.
//! - Every other line goes through `applist_add_process`; a
//!   `MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS)` failure
//!   fails the load — in Aeris the bytes are decoded per line and
//!   an invalid UTF-8 sequence is a typed error.
//!
//! ## Divergences (recorded)
//!
//! - Iteration order: the reference `LIST_INSERT_HEAD` yields
//!   REVERSE declaration order; Aeris keeps declaration order.
//!   Only the name-keyed lookup is order-independent, and
//!   multi-applist match priority is a slice 10g concern.
//! - The reference validates C strings as UTF-8 per process line
//!   (`MB_ERR_INVALID_CHARS`); Aeris decodes each ACCEPTED line the
//!   same way (comment/empty lines are never validated — parity).
//! - Live process matching (`app_process_for_conn`, netlink/iphlpapi)
//!   is a slice 10g concern; this module is the declarative model
//!   and the merge semantics only (journal 10c decision 9).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::args::{ApplSource, ApplSpec};
use crate::error::DpiError;

/// Parity `APP_PATH_MAX` (applist.c:55): the `fgets` buffer size.
pub const APP_PATH_MAX: usize = 1024;

/// One named applist collection (parity `struct applist`: name +
/// deduplicated process-name pool in insertion order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applist {
    name: String,
    items: Vec<String>,
}

impl Applist {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Process names in insertion order, deduplicated (parity
    /// `strpool` walk).
    pub fn processes(&self) -> &[String] {
        &self.items
    }

    pub fn contains(&self, process: &str) -> bool {
        self.items.iter().any(|p| p == process)
    }

    /// Parity `applist_add_process` on the Windows path: normalize
    /// (basename + lowercase) then dedup-add. Returns false where
    /// the reference returns false (empty/separator-terminated
    /// input -> `normalize_process_name` NULL).
    fn add_process(&mut self, input: &str) -> bool {
        let Some(normalized) = normalize_process_name(input) else {
            return false;
        };
        if self.items.contains(&normalized) {
            return true; // strpool_add_checked: duplicate is a no-op success
        }
        self.items.push(normalized);
        true
    }
}

/// Parity `normalize_process_name` (applist.c:198): strip the path
/// down to the basename after the last `\` or `/`, then Unicode
/// lowercase. `None` where the reference returns NULL (empty input
/// or a basename that is empty — the input ends with a separator).
///
/// `pub(crate)` (10g-6б): the live-applist module reuses the SAME
/// grammar for the wide image paths (`process_name_from_wide` —
/// applist.c:163-195 shares the basename/lowercase lines).
pub(crate) fn normalize_process_name(input: &str) -> Option<String> {
    if input.is_empty() {
        return None; // parity: !*input
    }
    // parity: the last separator position wins (path + 1... base)
    let base = match input.rfind(['\\', '/']) {
        Some(pos) => &input[pos + 1..],
        None => input,
    };
    if base.is_empty() {
        return None; // parity: !*base (trailing separator)
    }
    // parity CharLowerBuffW: Unicode-aware lowercase. The reference
    // validates the input as UTF-8 first (MB_ERR_INVALID_CHARS);
    // Aeris Strings are UTF-8 by construction (file lines are
    // decoded before they reach here).
    Some(base.to_lowercase())
}

/// Registry of named applist collections (parity
/// `struct applist_head`): declaration order preserved, repeated
/// names merged (module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplistRegistry {
    lists: Vec<Applist>,
}

impl ApplistRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parity `applist_search`.
    pub fn search(&self, name: &str) -> Option<&Applist> {
        self.lists.iter().find(|l| l.name == name)
    }

    /// Parity `applist_add_spec` for an already grammar-validated
    /// spec (slice 10a `parse_appl_spec`): merge by name, then fill
    /// the collection from a file or an inline process list.
    pub fn add_spec(&mut self, spec: &ApplSpec) -> Result<(), DpiError> {
        // parity applist_add_checked: repeated names merge
        let idx = match self.lists.iter().position(|l| l.name == spec.name) {
            Some(i) => i,
            None => {
                self.lists.push(Applist {
                    name: spec.name.clone(),
                    items: Vec::new(),
                });
                self.lists.len() - 1
            }
        };
        let list = &mut self.lists[idx];
        match &spec.source {
            ApplSource::File(path) => {
                // parity: sep[1] && applist_load_file(...) — the file
                // failure fails the whole spec
                load_file(&spec.name, list, Path::new(path))?;
            }
            ApplSource::Processes(procs) => {
                // parity applist_add_spec inline loop: trim per item,
                // empty item fails the spec. (The 10a grammar already
                // rejects empty items; the runtime check keeps the
                // merge path total for hand-built specs.)
                for p in procs {
                    // parity trim (helpers.c:64): ASCII whitespace
                    let p = p.trim_matches(|c: char| c.is_ascii_whitespace());
                    if p.is_empty() || !list.add_process(p) {
                        return Err(DpiError::ApplistProcessInvalid {
                            list: spec.name.clone(),
                            name: p.to_owned(),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

/// Parity `applist_load_file` (applist.c:226): byte-wise
/// `fgets(1024)` emulation, first-line BOM strip, ASCII trim,
/// `#`/empty skip, per-line UTF-8 decode, normalize+dedup add.
fn load_file(list_name: &str, list: &mut Applist, path: &Path) -> Result<(), DpiError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|source| DpiError::ApplistFileRead {
            path: path.display().to_string(),
            source,
        })?;

    // parity fgets: split into lines keeping the terminator; each
    // fgets call consumes min(line_len, APP_PATH_MAX - 1) bytes.
    // The reference fails when the consumed buffer holds no '\n'
    // AND the file is not exhausted after the read (module docs).
    let max_content = APP_PATH_MAX - 2; // 1022: see module docs
    let mut first_line = true;
    let mut rest: &[u8] = &bytes;
    while !rest.is_empty() {
        let line_end = match rest.iter().position(|&b| b == b'\n') {
            Some(pos) => pos + 1, // include the '\n' (fgets keeps it)
            None => rest.len(),   // final line at EOF
        };
        // what ONE fgets call would consume for this line
        let consumed = line_end.min(APP_PATH_MAX - 1);
        let buffer_has_nl = rest[..consumed].contains(&b'\n');
        let file_continues = rest.len() > consumed;
        if !buffer_has_nl && file_continues {
            return Err(DpiError::ApplistLineTooLong {
                path: path.display().to_string(),
                max: max_content,
            });
        }
        let raw = &rest[..line_end];
        rest = &rest[line_end..];
        // parity memmove(line, line + 3, ...) — the BOM strip happens
        // BEFORE the trim and the '#'/empty checks (a BOM-only first
        // line becomes empty)
        let raw = if first_line && raw.len() >= 3 && raw[..3] == *b"\xEF\xBB\xBF" {
            &raw[3..]
        } else {
            raw
        };
        first_line = false;
        // parity trim: ASCII whitespace both ends (C locale)
        let trimmed = trim_ascii(raw);
        if trimmed.is_empty() || trimmed[0] == b'#' {
            continue;
        }
        // parity MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS)
        // inside applist_add_process: an undecodable line fails
        // the load.
        let text = std::str::from_utf8(trimmed).map_err(|_| DpiError::ApplistInvalidUtf8 {
            path: path.display().to_string(),
        })?;
        if !list.add_process(text) {
            return Err(DpiError::ApplistProcessInvalid {
                list: list_name.to_owned(),
                name: text.to_owned(),
            });
        }
    }
    Ok(())
}

/// Parity helpers.c:64 `trim` under the C locale: ASCII whitespace
/// (`isspace`: space, \t, \n, \v, \f, \r) at both ends.
fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map(|pos| pos + 1)
        .unwrap_or(0);
    if start >= end {
        return &[];
    }
    &bytes[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aeris-dpi-10c-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut f = File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        drop(f);
        path
    }

    #[test]
    fn inline_specs_merge_by_name_and_dedup() {
        let mut reg = ApplistRegistry::new();
        // parity applist_add_checked: repeated names merge
        reg.add_spec(&crate::args::ApplSpec {
            name: "games".into(),
            source: ApplSource::Processes(vec!["chrome.exe".into(), "firefox.exe".into()]),
        })
        .unwrap();
        reg.add_spec(&crate::args::ApplSpec {
            name: "games".into(),
            source: ApplSource::Processes(vec!["firefox.exe".into(), "opera.exe".into()]),
        })
        .unwrap();
        assert_eq!(reg.lists.len(), 1);
        let games = reg.search("games").unwrap();
        // dedup + insertion order
        assert_eq!(
            games.processes(),
            &[
                "chrome.exe".to_string(),
                "firefox.exe".to_string(),
                "opera.exe".to_string()
            ]
        );
    }

    #[test]
    fn windows_normalization_parity() {
        let mut reg = ApplistRegistry::new();
        reg.add_spec(&crate::args::ApplSpec {
            name: "n".into(),
            source: ApplSource::Processes(vec![
                r"C:\Program Files\Chrome.EXE".into(), // basename + lowercase
                "mixed\\Path\\FIREFOX.exe".into(),     // mixed separators
                "/usr/bin/Lynx".into(),                // posix separator
                "Simple.exe".into(),                   // bare name
            ]),
        })
        .unwrap();
        let n = reg.search("n").unwrap();
        assert_eq!(
            n.processes(),
            &[
                "chrome.exe".to_string(),
                "firefox.exe".to_string(),
                "lynx".to_string(),
                "simple.exe".to_string(),
            ]
        );
    }

    #[test]
    fn invalid_process_names_fail_the_spec() {
        let mut reg = ApplistRegistry::new();
        // trailing separator: basename empty -> normalize NULL
        let e = reg
            .add_spec(&crate::args::ApplSpec {
                name: "x".into(),
                source: ApplSource::Processes(vec![r"C:\".into()]),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistProcessInvalid { .. }));
        // empty item (runtime guard for hand-built specs)
        let e = reg
            .add_spec(&crate::args::ApplSpec {
                name: "y".into(),
                source: ApplSource::Processes(vec!["  ".into()]),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistProcessInvalid { .. }));
    }

    #[test]
    fn unicode_lowercase_parity() {
        let mut reg = ApplistRegistry::new();
        reg.add_spec(&crate::args::ApplSpec {
            name: "u".into(),
            source: ApplSource::Processes(vec!["FOO-BAR.exe".into(), "Ünïcode.EXE".into()]),
        })
        .unwrap();
        let u = reg.search("u").unwrap();
        assert!(u.contains("foo-bar.exe"));
        assert!(u.contains("ünïcode.exe"));
    }

    #[test]
    fn file_parsing_parity() {
        let dir = temp_dir("applist-file");
        // BOM + comments + blanks + CRLF + trailing spaces
        let content = b"\xEF\xBB\xBF# comment\r\n  \r\nchrome.EXE  \r\n\tfirefox.exe\r\n#END";
        let path = write_file(&dir, "list.txt", content);
        let mut reg = ApplistRegistry::new();
        reg.add_spec(&crate::args::ApplSpec {
            name: "f".into(),
            source: ApplSource::File(path.display().to_string()),
        })
        .unwrap();
        let f = reg.search("f").unwrap();
        assert_eq!(
            f.processes(),
            &["chrome.exe".to_string(), "firefox.exe".to_string()]
        );

        // missing file -> typed error
        let e = reg
            .add_spec(&crate::args::ApplSpec {
                name: "m".into(),
                source: ApplSource::File(dir.join("nope.txt").display().to_string()),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistFileRead { .. }));

        // invalid UTF-8 on an ADDED line -> error; on a comment ->
        // skipped WITHOUT validation (parity: trim/# check precede
        // MultiByteToWideChar)
        let bad = write_file(&dir, "bad.txt", b"# \xFF\xFE comment\nchrome.exe\n");
        let mut reg2 = ApplistRegistry::new();
        reg2.add_spec(&crate::args::ApplSpec {
            name: "b".into(),
            source: ApplSource::File(bad.display().to_string()),
        })
        .unwrap(); // comment with invalid bytes is fine
        assert_eq!(
            reg2.search("b").unwrap().processes(),
            &["chrome.exe".to_string()]
        );
        let bad2 = write_file(&dir, "bad2.txt", b"\xFF\xFE proc\n");
        let e = reg2
            .add_spec(&crate::args::ApplSpec {
                name: "b2".into(),
                source: ApplSource::File(bad2.display().to_string()),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistInvalidUtf8 { .. }));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn line_length_parity() {
        let dir = temp_dir("applist-long");
        // 1022 bytes of content + '\n' -> OK
        let ok_line = format!("{}\n", "a".repeat(APP_PATH_MAX - 2));
        let path = write_file(&dir, "ok.txt", ok_line.as_bytes());
        let mut reg = ApplistRegistry::new();
        reg.add_spec(&crate::args::ApplSpec {
            name: "ok".into(),
            source: ApplSource::File(path.display().to_string()),
        })
        .unwrap();
        // 1023 bytes of content + '\n' -> fgets buffer fills before
        // the newline -> too long (parity)
        let bad_line = format!("{}\n", "a".repeat(APP_PATH_MAX - 1));
        let path2 = write_file(&dir, "bad.txt", bad_line.as_bytes());
        let e = reg
            .add_spec(&crate::args::ApplSpec {
                name: "bad".into(),
                source: ApplSource::File(path2.display().to_string()),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistLineTooLong { max: 1022, .. }));
        // a too-long line at EOF (no trailing '\n') is ALSO rejected:
        // fgets fills 1023 bytes, feof is still false (more content)
        let path3 = write_file(&dir, "eof.txt", "a".repeat(APP_PATH_MAX).as_bytes());
        let e = reg
            .add_spec(&crate::args::ApplSpec {
                name: "eof".into(),
                source: ApplSource::File(path3.display().to_string()),
            })
            .unwrap_err();
        assert!(matches!(e, DpiError::ApplistLineTooLong { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn trim_is_ascii_whitespace_only() {
        // parity C-locale isspace: only space \t \n \v \f \r
        assert_eq!(trim_ascii(b"  \t a \r\n "), b"a");
        assert_eq!(trim_ascii(b""), b"");
        assert_eq!(trim_ascii(b"   "), b"");
        // bytes >= 0x80 are never trimmed (C locale)
        assert_eq!(trim_ascii(&[0xC3, 0xA9, b' ']), &[0xC3, 0xA9]);
    }
}
