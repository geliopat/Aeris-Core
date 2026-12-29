//! `aeris doctor` — local diagnostics (D-60, уровень 1): endpoint
//! availability, driver DLL presence (helps the D-50 TREK A track: the
//! owner sees immediately that `wintun.dll`/`WinDivert.dll` are not
//! installed), and version reporting.
//!
//! Discipline:
//! - honest levels: `[ok]` / `[warn]` / `[fail]`; a missing endpoint is
//!   `[warn]` (the service may legitimately not be installed yet —
//!   slice 12-3), never a silent pass;
//! - driver candidates are reported EXACTLY as the loader resolves them
//!   (reuse of the FFI crates' `default_candidate_paths`, AGENTS §3) —
//!   existence check only, the DLLs are NEVER loaded here;
//! - the report is diagnostic, not a gate: `aeris doctor` exits 0 after
//!   printing it (documented in HELP);
//! - no values beyond paths/versions/identifiers ride the report
//!   (the input-values discipline).

#[cfg(windows)]
use std::path::{Path, PathBuf};

/// Severity of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Check passed.
    Ok,
    /// Check did not pass but is not fatal (e.g. endpoint not up yet).
    Warn,
    /// Check failed (internal diagnostic problem).
    Fail,
}

impl Level {
    fn marker(self) -> &'static str {
        match self {
            Self::Ok => "[ok]  ",
            Self::Warn => "[warn]",
            Self::Fail => "[fail]",
        }
    }
}

/// One diagnostic check with optional detail lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Severity.
    pub level: Level,
    /// One-line result.
    pub title: String,
    /// Additional lines (candidates, hints, server identity).
    pub detail: Vec<String>,
}

impl Check {
    #[must_use]
    pub fn ok(title: impl Into<String>) -> Self {
        Self {
            level: Level::Ok,
            title: title.into(),
            detail: Vec::new(),
        }
    }

    #[must_use]
    pub fn warn(title: impl Into<String>, detail: Vec<String>) -> Self {
        Self {
            level: Level::Warn,
            title: title.into(),
            detail,
        }
    }

    #[must_use]
    pub fn fail(title: impl Into<String>, detail: Vec<String>) -> Self {
        Self {
            level: Level::Fail,
            title: title.into(),
            detail,
        }
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut lines = vec![format!("  {} {}", self.level.marker(), self.title)];
        lines.extend(self.detail.iter().map(|line| format!("         {line}")));
        lines.join("\n")
    }
}

/// The full doctor report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Checks in reporting order.
    pub checks: Vec<Check>,
}

impl Report {
    /// Adds a check.
    pub fn push(&mut self, check: Check) {
        self.checks.push(check);
    }

    /// Renders the report: header, checks, summary counts.
    #[must_use]
    pub fn render(&self) -> String {
        let mut lines = vec!["aeris doctor".to_owned()];
        lines.extend(self.checks.iter().map(Check::render));
        let ok = self
            .checks
            .iter()
            .filter(|check| check.level == Level::Ok)
            .count();
        let warn = self
            .checks
            .iter()
            .filter(|check| check.level == Level::Warn)
            .count();
        let fail = self
            .checks
            .iter()
            .filter(|check| check.level == Level::Fail)
            .count();
        lines.push(format!("summary: {ok} ok, {warn} warn, {fail} fail"));
        lines.join("\n")
    }
}

/// Runs the diagnostics against the given pipe (None — endpoint A).
#[must_use]
pub fn run(pipe: Option<&str>) -> Report {
    let mut report = Report::default();
    report.push(Check::ok(format!("CLI version: {}", crate::version())));
    #[cfg(windows)]
    {
        report.push(endpoint_check(pipe));
        report.push(driver_check(
            "wintun.dll",
            &aeris_wintun::default_candidate_paths(),
        ));
        report.push(driver_check(
            "WinDivert.dll",
            &aeris_windivert::default_candidate_paths(),
        ));
    }
    report
}

/// Endpoint availability: connect, handshake, `core.ping`. Unreachable
/// is a WARN with an honest hint (service not installed / standalone not
/// hosting — slices 12-2b/12-3), never a silent pass.
#[cfg(windows)]
fn endpoint_check(pipe: Option<&str>) -> Check {
    use aeris_ipc::client::IpcClient;
    use aeris_ipc::contract::methods;
    use serde_json::json;

    let pipe_name = pipe.unwrap_or(crate::PIPE_ENDPOINT_A);
    let options = aeris_ipc::client::ClientOptions {
        kind: aeris_ipc::contract::ClientKind::Cli,
        version: crate::version().to_owned(),
        name: Some("aeris-doctor".to_owned()),
        capabilities: vec![aeris_ipc::contract::Capability::Read],
        contract_versions: aeris_ipc::contract::SUPPORTED_CONTRACT_VERSIONS.to_vec(),
    };
    match IpcClient::connect(pipe_name, &options) {
        Ok(mut client) => {
            let hello = client.hello();
            let mut detail = vec![format!(
                "contract v{}, server: kind={:?}, version={}, core={}, mode={:?}, instance={}",
                hello.contract_version,
                hello.server.kind,
                hello.server.version,
                hello.server.core_version,
                hello.server.mode,
                hello.server.instance_id,
            )];
            match client.invoke(methods::CORE_PING, json!({})) {
                Ok(value) => {
                    let time = value
                        .get("time_utc")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("?");
                    detail.push(format!("core ping: OK (server time {time})"));
                    Check {
                        level: Level::Ok,
                        title: format!("endpoint '{pipe_name}': reachable"),
                        detail,
                    }
                }
                Err(error) => {
                    detail.push(format!(
                        "core ping failed: {} [{}]",
                        error.message,
                        error.code_name()
                    ));
                    Check::warn(
                        format!("endpoint '{pipe_name}': reachable, ping failed"),
                        detail,
                    )
                }
            }
        }
        Err(error) => Check::warn(
            format!("endpoint '{pipe_name}': not reachable"),
            vec![
                format!("diagnostic: {} [{}]", error.message, error.code_name()),
                "hint: install/start the AerisCore service (slice 12-3) or run the core in \
                 standalone mode hosting endpoint A"
                    .to_owned(),
            ],
        ),
    }
}

/// Driver DLL presence over the loader-resolved candidates. Existence
/// check only — the DLL is never loaded by doctor (no loader code runs
/// from a diagnostic).
#[cfg(windows)]
fn driver_check(name: &str, candidates: &[PathBuf]) -> Check {
    driver_check_with(name, candidates, |path| path.is_file())
}

/// Pure core of [`driver_check`] (testable without touching the file
/// system): reports found candidates, or lists every checked candidate
/// as a WARN when none exists.
#[cfg(windows)]
fn driver_check_with(name: &str, candidates: &[PathBuf], exists: impl Fn(&Path) -> bool) -> Check {
    let found: Vec<&Path> = candidates
        .iter()
        .map(PathBuf::as_path)
        .filter(|path| exists(path))
        .collect();
    match found.first() {
        Some(path) => Check::ok(format!("{name}: found at {}", path.display())),
        None => Check::warn(
            format!("{name}: not found"),
            candidates
                .iter()
                .map(|path| format!("checked: {}", path.display()))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_levels_render_with_markers() {
        let ok = Check::ok("CLI version: 0.1.0");
        assert_eq!(ok.render(), "  [ok]   CLI version: 0.1.0");
        let warn = Check::warn("endpoint: not reachable", vec!["hint: x".to_owned()]);
        let rendered = warn.render();
        assert!(
            rendered.contains("[warn] endpoint: not reachable"),
            "{rendered}"
        );
        assert!(rendered.contains("hint: x"), "{rendered}");
        let fail = Check::fail("internal problem", Vec::new());
        assert_eq!(fail.render(), "  [fail] internal problem");
    }

    #[cfg(windows)]
    #[test]
    fn driver_check_reports_found_candidate() {
        let candidates = vec![
            PathBuf::from(r"C:\app\wintun.dll"),
            PathBuf::from(r"C:\Windows\System32\wintun.dll"),
        ];
        let check = driver_check_with("wintun.dll", &candidates, |path| {
            path.to_string_lossy().contains("System32")
        });
        assert_eq!(check.level, Level::Ok);
        assert!(check.title.contains("found at"), "{}", check.title);
        assert!(check.title.contains("System32"), "{}", check.title);
        assert!(check.detail.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn driver_check_warns_with_all_candidates_when_missing() {
        let candidates = vec![
            PathBuf::from(r"C:\app\WinDivert.dll"),
            PathBuf::from(r"C:\Windows\System32\WinDivert.dll"),
        ];
        let check = driver_check_with("WinDivert.dll", &candidates, |_| false);
        assert_eq!(check.level, Level::Warn);
        assert!(check.title.contains("not found"), "{}", check.title);
        assert_eq!(check.detail.len(), 2);
        assert!(check.detail[0].contains("C:\\app\\WinDivert.dll"));
        assert!(check.detail[1].contains("System32"));
    }

    #[test]
    fn report_renders_markers_and_summary() {
        let mut report = Report::default();
        report.push(Check::ok("CLI version: 0.1.0"));
        report.push(Check::warn(
            "endpoint: not reachable",
            vec!["diagnostic: pipe closed".to_owned()],
        ));
        report.push(Check::fail("internal problem", Vec::new()));
        let rendered = report.render();
        assert!(rendered.starts_with("aeris doctor"), "{rendered}");
        assert!(rendered.contains("[ok]   CLI version: 0.1.0"), "{rendered}");
        assert!(
            rendered.contains("[warn] endpoint: not reachable"),
            "{rendered}"
        );
        assert!(rendered.contains("diagnostic: pipe closed"), "{rendered}");
        assert!(rendered.contains("[fail] internal problem"), "{rendered}");
        assert!(
            rendered.contains("summary: 1 ok, 1 warn, 1 fail"),
            "{rendered}"
        );
    }
}
