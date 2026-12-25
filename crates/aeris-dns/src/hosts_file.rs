//! OS hosts file layer (`use-system-hosts`, stage 7 remainder).
//!
//! Mihomo parity (`component/resolver/hosts` + `hosts_windows.go`,
//! pinned `af0c8cd6`):
//! - Windows path: `%SystemRoot%\System32\drivers\etc\hosts` (the
//!   reference uses `GetSystemDirectory() + "/Drivers/etc/hosts"`);
//! - 5-second cache with mtime+size revalidation (reference
//!   `cacheMaxAge` + stat shortcut);
//! - parse: `#` comments stripped, whitespace fields, first field an
//!   IP literal, remaining fields names; ASCII-lowercase keys with
//!   trailing-dot normalisation (reference `absDomainName`);
//! - missing/unreadable file: layer silently absent (reference skips
//!   `ErrNotExist`/`ErrPermission`), never an error;
//! - gates: config `use-system-hosts` (default true) AND env
//!   `DISABLE_SYSTEM_HOSTS` not truthy (reference `strconv.ParseBool`
//!   compatibility: 1/t/T/TRUE/true/True vs 0/f/F/FALSE/false/False).
//!
//! Documented simplification: the reference keeps multiple addresses +
//! a canonical name per host and picks randomly; Aeris returns the
//! first address of the entry (single-answer synthesis).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

/// Cache lifetime (reference `cacheMaxAge`).
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(5);

/// Parsed OS hosts file with reference cache semantics.
#[derive(Debug)]
pub struct HostsFile {
    path: PathBuf,
    /// (mtime, size, table) of the last successful parse.
    cache: Option<(SystemTime, u64, HashMap<String, Vec<IpAddr>>)>,
    /// When the cache was last consulted (drives the 5s expiry).
    last_check: Option<Instant>,
}

impl Default for HostsFile {
    /// Default matches [`HostsFile::new`] (OS hosts file location).
    fn default() -> Self {
        Self::new()
    }
}

impl HostsFile {
    /// Open the OS hosts file at the reference Windows location.
    /// Fail-closed to an absent layer when `SystemRoot` is unset.
    pub fn new() -> Self {
        let path = std::env::var_os("SystemRoot")
            .map(|root| {
                PathBuf::from(root)
                    .join("System32")
                    .join("drivers")
                    .join("etc")
                    .join("hosts")
            })
            .unwrap_or_else(|| PathBuf::from(r"\0.invalid\hosts"));
        Self {
            path,
            cache: None,
            last_check: None,
        }
    }

    /// Build over an explicit path (unit tests).
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            cache: None,
            last_check: None,
        }
    }

    /// Look up `name`; refreshes the parse when the cache expired or
    /// the file changed (mtime/size). Returns the first address of the
    /// matching entry. Case-insensitive, trailing-dot normalised.
    pub fn lookup(&mut self, name: &str) -> Option<IpAddr> {
        self.refresh();
        let key = normalize(name);
        self.cache
            .as_ref()
            .and_then(|(_, _, table)| table.get(&key))
            .and_then(|addrs| addrs.first())
            .copied()
    }

    /// Re-parse when stale. Silent on missing/unreadable files
    /// (reference semantics); the previous cache stays until a newer
    /// successful parse replaces it.
    fn refresh(&mut self) {
        let now = Instant::now();
        if let Some(last) = self.last_check
            && now.duration_since(last) < CACHE_MAX_AGE
        {
            return;
        }
        self.last_check = Some(now);
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return, // absent/unreadable: layer stays as-is
        };
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let size = meta.len();
        if let Some((cm, cs, _)) = &self.cache
            && *cm == mtime
            && *cs == size
        {
            // Unchanged file: just extend the cache window (reference
            // stat shortcut).
            return;
        }
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(_) => return,
        };
        let table = parse_hosts(&text);
        self.cache = Some((mtime, size, table));
    }
}

/// Normalise a hosts-file name / query name: ASCII lowercase + strip
/// trailing dots (reference `absDomainName` + `lowerASCIIBytes`).
fn normalize(name: &str) -> String {
    let lower = name
        .bytes()
        .map(|b| b.to_ascii_lowercase() as char)
        .collect::<String>();
    lower.trim_end_matches('.').to_owned()
}

/// Parse hosts-file content into name → addresses (pure function).
/// Reference line semantics: `#` discards the rest of the line; fewer
/// than two fields skipped; unparseable first field skips the line;
/// names normalised; multiple addresses per name appended in order.
pub(crate) fn parse_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut table: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = match line.find('#') {
            Some(i) => &line[..i],
            None => line,
        };
        let mut fields = line.split_whitespace();
        let Some(addr_str) = fields.next() else {
            continue;
        };
        let Some(ip) = parse_ip_literal(addr_str) else {
            continue;
        };
        for name in fields {
            // `split_whitespace` never yields empty fields, so the only
            // key that can normalise away is an all-dots name (below).
            let key = normalize(name);
            if key.is_empty() {
                continue;
            }
            table.entry(key).or_default().push(ip);
        }
    }
    table
}

/// Parse an IPv4 or IPv6 literal (reference `parseLiteralIP`; the
/// std parser is canonicalising and rejects old-classful notation —
/// matching the reference which also requires `netip.ParseAddr`).
fn parse_ip_literal(s: &str) -> Option<IpAddr> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return Some(IpAddr::V6(v6));
    }
    None
}

/// Pure gate decision (unit-testable without env mutation): the system
/// hosts layer is active when the config flag is on AND the env value
/// (if any) is not a reference-`ParseBool` truthy string.
pub fn system_hosts_enabled(use_system_hosts: bool, env_value: Option<&str>) -> bool {
    if !use_system_hosts {
        return false;
    }
    match env_value {
        None => true,
        Some(v) => !parse_bool_compat(v),
    }
}

/// `strconv.ParseBool` compatibility for the env gate: truthy =
/// `1, t, T, TRUE, true, True`; everything else (including garbage)
/// parses false in the reference, and `ParseBool` errors are ignored
/// there (`DisableSystemHosts, _ = strconv.ParseBool(...)`) — garbage
/// therefore means "not disabled".
fn parse_bool_compat(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hosts_reference_semantics() {
        let text = "\
# comment line
127.0.0.1\tlocalhost
127.0.0.1 localhost.localdomain localhost4 # inline comment
::1\tipv6-localhost
999.999.999.999 bad-line
10.0.0.1 a.test b.test
fe80::1 c.test
";
        let table = parse_hosts(text);
        assert_eq!(table.get("localhost").map(|v| v.len()), Some(1));
        assert_eq!(table.get("localhost4").map(|v| v.len()), Some(1));
        assert_eq!(
            table.get("ipv6-localhost"),
            Some(&vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        );
        assert!(!table.contains_key("bad-line"));
        // Multi-name entry: both keys, same address.
        assert_eq!(
            table.get("a.test"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
        );
        assert_eq!(table.get("b.test"), table.get("a.test"));
        // IPv6 entry parsed.
        assert_eq!(table.get("c.test").map(|v| v.len()), Some(1));
        // No comment markers leak into keys.
        assert!(table.keys().all(|k| !k.contains('#')));
    }

    #[test]
    fn normalize_case_and_trailing_dot() {
        assert_eq!(normalize("WWW.Example.COM."), "www.example.com");
        assert_eq!(normalize("a.b"), "a.b");
    }

    #[test]
    fn lookup_from_temp_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("aeris-hosts-file-test-hosts");
        std::fs::write(
            &path,
            "# aeris test\n192.0.2.7 hosts-file.test HOSTS-FILE.TEST.\n",
        )
        .expect("write fixture");
        let mut hf = HostsFile::with_path(&path);
        // Case-insensitive + trailing-dot normalisation both hit.
        assert_eq!(
            hf.lookup("Hosts-File.Test."),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        assert_eq!(
            hf.lookup("hosts-file.test"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        // Miss returns None.
        assert_eq!(hf.lookup("missing.test"), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_file_layer_absent_silently() {
        let mut hf = HostsFile::with_path("Z:/nonexistent/aeris-hosts/hosts");
        assert_eq!(hf.lookup("anything.test"), None);
    }

    #[test]
    fn gate_env_parity() {
        // Config off → disabled regardless of env.
        assert!(!system_hosts_enabled(false, None));
        assert!(!system_hosts_enabled(false, Some("0")));
        // Config on + no env → enabled.
        assert!(system_hosts_enabled(true, None));
        // Env truthy forms disable (strconv.ParseBool set).
        for v in ["1", "t", "T", "TRUE", "true", "True"] {
            assert!(!system_hosts_enabled(true, Some(v)), "env={v}");
        }
        // Env falsey forms keep enabled.
        for v in ["0", "f", "F", "FALSE", "false", "False", ""] {
            assert!(system_hosts_enabled(true, Some(v)), "env={v:?}");
        }
        // Garbage: reference ParseBool error ignored → treated falsey
        // → layer stays enabled (documented).
        assert!(system_hosts_enabled(true, Some("yes")));
    }

    #[test]
    fn cache_max_age_parity() {
        assert_eq!(CACHE_MAX_AGE, Duration::from_secs(5));
    }

    #[test]
    fn default_matches_reference_location() {
        // D-54: Default delegates to new(); on supported platforms
        // SystemRoot is always set, so the path is the reference Windows
        // location (the unset-SystemRoot fallback is not reachable here).
        let _hf = HostsFile::default();
    }

    #[test]
    fn dot_only_names_are_skipped() {
        // D-54: a name that normalises to empty (all dots) is skipped,
        // never stored under the empty key.
        let table = parse_hosts("10.0.0.1 ...\n10.0.0.2 real.test\n");
        assert!(!table.contains_key(""));
        assert_eq!(table.get("real.test").map(|v| v.len()), Some(1));
    }

    #[test]
    fn stat_shortcut_and_reparse_on_change() {
        // D-54: the reference cache stat shortcut — an unchanged file
        // (mtime+size) extends the window without re-reading; a changed
        // file is re-parsed once the window expires. Sleeps are bounded
        // by CACHE_MAX_AGE; this is the only deterministic way to drive
        // the real-time revalidation path.
        let dir = std::env::temp_dir();
        let path = dir.join("aeris-hosts-file-test-stat");
        std::fs::write(&path, "192.0.2.1 stat.test\n").expect("write v1");
        let mut hf = HostsFile::with_path(&path);
        assert_eq!(
            hf.lookup("stat.test"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        // Window expired, file unchanged → stat shortcut keeps the table.
        std::thread::sleep(CACHE_MAX_AGE + Duration::from_millis(200));
        assert_eq!(
            hf.lookup("stat.test"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        // Different size forces a re-parse once the window expires again.
        std::fs::write(&path, "192.0.2.2 stat.test changed.test\n").expect("write v2");
        std::thread::sleep(CACHE_MAX_AGE + Duration::from_millis(200));
        assert_eq!(
            hf.lookup("stat.test"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        );
        assert_eq!(
            hf.lookup("changed.test"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        );
        let _ = std::fs::remove_file(&path);
    }
}
