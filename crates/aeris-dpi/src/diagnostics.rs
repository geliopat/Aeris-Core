//! Diagnostics model — DPI-04 (stage 10, slice 10f-4).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! pinned requirement surface and the reference diagnostics shapes
//! — no upstream code is copied.
//!
//! ## Requirement facts (pinned docs)
//!
//! 1. ARCHITECTURE:81 — «Проверять драйвер, конфликты, античиты без
//!    вмешательства в них, CPU/ОЗУ, DNS, логи» (the six check
//!    areas: driver, conflicts, anti-cheat observation WITHOUT
//!    interference, CPU/RAM, DNS, logs);
//! 2. ARCHITECTURE:45 (Observability) — «Метрики, журналы,
//!    диагностика, отчёты без секретов»;
//! 3. D2 (журнал «10f — ПЛАН»): диагностика через существующий шов
//!    `DlogSink`; привязка `aeris-core::log` — 10g;
//! 4. План :5207-5212: модель диагностики + уровневый вывод +
//!    ручное обновление (паритет gui manual refresh) + env-гейты
//!    живых частей (паттерн L-гейтов 10d; живой прогон — 10g).
//!
//! ## Reference parity shapes (zapret2-gui@78bc61e, src/types.ts)
//!
//! 1. `WindivertDriverStatus.state`: "ok" | "not_installed" |
//!    "service_disabled" | "stale_path" | "driver_file_missing" |
//!    "check_failed" | "not_applicable" (+ service_start_type /
//!    service_binary_path / expected_path);
//! 2. `ConflictItem`: name / kind ("process" | "service") / pid /
//!    description — конфликты ПО и служб (наблюдение; античиты
//!    входят в ту же поверхность — без вмешательства);
//! 3. `SupervisorStatus`: state ("stopped" | "starting" |
//!    "running" | "stopping" | "error") / pid / active_strategy /
//!    uptime_secs / last_engine_error (напр. "windivert_conflict");
//! 4. `LogEntry`: timestamp / level ("stdout" | "stderr" | "info" |
//!    "warn" | "error" | "tgproxy") / message;
//!    `total_logs_buffered` (буфер логов движка);
//! 5. `DnsStatus`: adapter_name / current_dns / active_provider /
//!    dns_scope ("full" | "split") / split_dns_active;
//! 6. ручное обновление (DiagnosticsCard): кнопка запускает
//!    пересборку отчёта по запросу — форма «снимок по требованию».
//!
//! ## Divergences (documented, D-36 discipline)
//!
//! 1. **Messages are presentation.** The gui ships human-readable
//!    RU one-liners (`message` fields); the crate model carries
//!    STATES — message rendering is the GUI surface (10g/stage 12).
//! 2. **`tgproxy` log level excluded** — the gui-specific Telegram
//!    bridge level has no Aeris counterpart (the bridge is not in
//!    the stage-10 contract).
//! 3. **CPU/RAM = injected metrics.** The gui types carry no
//!    resource shape (the backend supplies it elsewhere); Aeris
//!    models it as an injected usage snapshot. Warning threshold
//!    80% CPU — an Aeris decision (bounded, documented); memory is
//!    reported without a threshold (absolute bounds depend on the
//!    machine).
//! 4. **Dns subset.** The gui `DnsStatus` also carries provider
//!    MANAGEMENT fields (available_providers, split servers); the
//!    diagnostics model keeps the observation subset (adapter,
//!    current servers, active provider, scope, split-active).
//! 5. **Severity mapping is an Aeris decision** (the gui renders
//!    states without severities): see [`DriverHealth`]
//!    and [`findings`]. The DLOG-family level parity holds:
//!    Warning/Info lines go through `DlogLevel::Debug` (the
//!    reference DLOG = LOG_DEBUG), failures through
//!    `DlogLevel::Error` (DLOG_ERR = LOG_ERR).
//! 6. **Live collection is 10g.** The crate defines the collector
//!    seam ([`DiagnosticsCollector`]) and the snapshot shape; the
//!    concrete live collectors (driver service queries, conflict
//!    scan, resource sampling, DNS read, log tail) land in the core
//!    bridge with the L-gate env pattern (10d parity). The crate
//!    model itself performs NO system observation — anti-cheat
//!    «без вмешательства» holds by construction.

use crate::lua_runtime::{DlogLevel, DlogSink};

// ---------------------------------------------------------------------------
// engine state (parity SupervisorStatus.state / SupervisorState)
// ---------------------------------------------------------------------------

/// The engine lifecycle state (parity `SupervisorState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EngineState {
    /// Not running.
    #[default]
    Stopped,
    /// Transitioning to running.
    Starting,
    /// Running.
    Running,
    /// Transitioning to stopped.
    Stopping,
    /// Failed (see `EngineDiagnostics::last_engine_error`).
    Error,
}

/// Engine diagnostics (parity `SupervisorStatus` observation
/// subset: state/pid/active strategy/uptime/last fatal error).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineDiagnostics {
    /// Lifecycle state.
    pub state: EngineState,
    /// Engine pid (None when not running).
    pub pid: Option<u32>,
    /// Active strategy identifier (None when stopped/unset).
    pub active_strategy: Option<String>,
    /// Uptime seconds (None when not running).
    pub uptime_secs: Option<u64>,
    /// Last fatal engine error code (parity `last_engine_error`,
    /// e.g. the windivert conflict shape); None otherwise.
    pub last_engine_error: Option<String>,
}

// ---------------------------------------------------------------------------
// driver health (parity WindivertDriverStatus)
// ---------------------------------------------------------------------------

/// Driver registration health (parity `WindivertDriverStatus.state`
/// — the seven reference states, one-to-one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverHealth {
    /// Registered and usable.
    Ok,
    /// Driver not installed (manual install — R10-D3 delivery).
    NotInstalled,
    /// Driver service disabled.
    ServiceDisabled,
    /// Service points at a stale binary path.
    StalePath,
    /// Driver file missing on disk.
    DriverFileMissing,
    /// Health check failed (honest error shape).
    CheckFailed,
    /// Not applicable (e.g. standalone mode without capture).
    NotApplicable,
}

impl DriverHealth {
    /// Whether capture through the driver is possible in this state
    /// (Ok only; NotApplicable is outside the capture question).
    pub fn capture_possible(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// Driver diagnostics (parity `WindivertDriverStatus` fields; the
/// RU `message` one-liner is presentation — divergence 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverDiagnostics {
    /// Registration health state.
    pub health: DriverHealth,
    /// Driver service start type (parity `service_start_type`).
    pub service_start_type: Option<String>,
    /// Service binary path (parity `service_binary_path`).
    pub service_binary_path: Option<String>,
    /// Expected binary path (parity `expected_path`).
    pub expected_path: Option<String>,
}

// ---------------------------------------------------------------------------
// conflicts (parity ConflictItem — observation without interference)
// ---------------------------------------------------------------------------

/// Conflict kind (parity `ConflictItem.kind`: "process" | "service").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictKind {
    /// Conflicting process.
    Process,
    /// Conflicting service.
    Service,
}

/// One conflicting item (parity `ConflictItem`). Anti-cheat entries
/// belong to the same observation surface — the model never
/// interferes with them (ARCHITECTURE:81 «античиты без вмешательства
/// в них»; divergence 6 — by construction).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictItem {
    /// Item name (process/service name).
    pub name: String,
    /// Process or service.
    pub kind: ConflictKind,
    /// Pid (process items; None for services).
    pub pid: Option<u32>,
    /// Human-readable description source (the reference carries a
    /// description string; rendering is presentation).
    pub description: String,
}

// ---------------------------------------------------------------------------
// resources (CPU/RAM — divergence 3)
// ---------------------------------------------------------------------------

/// Engine resource usage snapshot (divergence 3 — injected metrics;
/// no gui type parity).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ResourceUsage {
    /// CPU percent of the engine process (None when not sampled).
    pub cpu_percent: Option<f64>,
    /// Resident memory bytes (None when not sampled).
    pub memory_bytes: Option<u64>,
}

/// CPU warning threshold, percent (Aeris decision — divergence 3).
pub const CPU_WARN_PERCENT: f64 = 80.0;

// ---------------------------------------------------------------------------
// DNS (parity DnsStatus observation subset — divergence 4)
// ---------------------------------------------------------------------------

/// DNS scope (parity `DnsStatus.dns_scope`: "full" | "split").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsScope {
    /// Full scope (all traffic through the core DNS).
    Full,
    /// Split scope (selected traffic only).
    Split,
}

/// DNS diagnostics (parity `DnsStatus` observation subset —
/// divergence 4; the provider-management fields stay out).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsDiagnostics {
    /// Adapter name the servers were read from.
    pub adapter_name: Option<String>,
    /// Currently configured DNS servers.
    pub current_dns: Vec<String>,
    /// Active provider identifier (core DNS provider — D-38: no
    /// separate DPI DNS).
    pub active_provider: Option<String>,
    /// Configured scope.
    pub scope: Option<DnsScope>,
    /// Split DNS active right now.
    pub split_active: Option<bool>,
}

// ---------------------------------------------------------------------------
// logs (parity LogEntry levels — divergence 2)
// ---------------------------------------------------------------------------

/// Log level (parity `LogEntry.level` minus `tgproxy` — divergence
/// 2: the gui-specific Telegram bridge level has no Aeris
/// counterpart).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    /// Engine stdout.
    Stdout,
    /// Engine stderr.
    Stderr,
    /// Informational.
    Info,
    /// Warning.
    Warn,
    /// Error.
    Error,
}

/// One buffered log record (parity `LogEntry` observation subset:
/// timestamp/level/message — the client-side React key id stays in
/// the GUI layer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// Timestamp, ns since the UNIX epoch (injected clock — the
    /// crate discipline).
    pub timestamp_ns: u64,
    /// Level.
    pub level: LogLevel,
    /// Message text.
    pub message: String,
}

/// Log channel snapshot (parity `total_logs_buffered` + the recent
/// records the diagnostics surface shows).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogSnapshot {
    /// Total entries buffered by the engine log channel (parity
    /// `total_logs_buffered`).
    pub buffered_total: usize,
    /// Recent records (the diagnostics window).
    pub recent: Vec<LogRecord>,
}

// ---------------------------------------------------------------------------
// snapshot + collector seam (manual refresh parity)
// ---------------------------------------------------------------------------

/// One diagnostics snapshot (the manual-refresh shape: collected on
/// demand — parity the gui DiagnosticsCard refresh button).
#[derive(Clone, Debug, PartialEq)]
pub struct DiagnosticsSnapshot {
    /// Collection stamp, ns since the UNIX epoch (injected clock).
    pub collected_at_ns: u64,
    /// Engine lifecycle diagnostics.
    pub engine: EngineDiagnostics,
    /// Driver health diagnostics.
    pub driver: DriverDiagnostics,
    /// Conflict observations (process/service).
    pub conflicts: Vec<ConflictItem>,
    /// CPU/RAM usage snapshot.
    pub resources: ResourceUsage,
    /// DNS observation subset.
    pub dns: DnsDiagnostics,
    /// Log channel snapshot.
    pub logs: LogSnapshot,
}

impl DiagnosticsSnapshot {
    /// Error-level records inside the recent log window.
    pub fn log_error_count(&self) -> usize {
        self.logs
            .recent
            .iter()
            .filter(|r| r.level == LogLevel::Error)
            .count()
    }
}

/// The collector seam (decision D1 pattern — the crate defines the
/// shape, the core bridge 10g implements the live collectors with
/// the L-gate env pattern; divergence 6).
///
/// `Send + Sync`: the core bridge shares the implementation across
/// threads (the same discipline as [`crate::probe::ProbeTransport`]).
pub trait DiagnosticsCollector: Send + Sync {
    /// Collect one snapshot (manual refresh: the caller invokes on
    /// demand; `now_ns` stamps — injected clock discipline).
    ///
    /// The implementation performs NO interference with observed
    /// systems (anti-cheat «без вмешательства» — ARCHITECTURE:81);
    /// observation-only collection is the contract.
    fn collect(&self, now_ns: u64) -> DiagnosticsSnapshot;
}

// ---------------------------------------------------------------------------
// findings (level-based output — D2)
// ---------------------------------------------------------------------------

/// A diagnostics area (the six ARCHITECTURE:81 check areas + the
/// engine lifecycle that frames them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticArea {
    /// Engine lifecycle state.
    Engine,
    /// Driver / capture seam.
    Driver,
    /// Conflicts (process/service, incl. anti-cheat observation).
    Conflicts,
    /// CPU/RAM resources.
    Resources,
    /// DNS state.
    Dns,
    /// Log channel.
    Logs,
}

/// Finding severity (divergence 5 — Aeris severity mapping; the
/// DLOG-family level parity: Warning/Info → `DlogLevel::Debug`,
/// failures → `DlogLevel::Error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingLevel {
    /// Informational observation.
    Info,
    /// Degraded state worth attention.
    Warning,
    /// Failure state (capture impossible / engine error).
    Error,
}

/// One finding (the crate output shape — messages are rendered by
/// the consumer; divergence 1 keeps rendering out of the crate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Area the finding belongs to.
    pub area: DiagnosticArea,
    /// Severity.
    pub level: FindingLevel,
    /// Machine-readable detail key (e.g. the driver state name,
    /// the conflict name, the error code) — the rendering surface
    /// maps it to text.
    pub detail: String,
}

/// CPU warning threshold check (divergence 3).
fn cpu_warning(usage: &ResourceUsage) -> bool {
    usage.cpu_percent.is_some_and(|p| p >= CPU_WARN_PERCENT)
}

/// Derive the findings list from a snapshot (the severity mapping —
/// divergence 5, Aeris decisions documented):
///
/// - engine: Error → Error (with `last_engine_error`); Stopped/
///   Starting/Stopping → Warning; Running → none;
/// - driver: NotInstalled/ServiceDisabled/DriverFileMissing →
///   Error (capture impossible); StalePath/CheckFailed → Warning;
///   Ok/NotApplicable → none;
/// - conflicts: one Warning per item (name/kind/pid detail);
/// - resources: CPU >= [`CPU_WARN_PERCENT`] → Warning;
/// - dns: no current servers → Warning;
/// - logs: Error-level records in the recent window → one Warning
///   carrying the count.
pub fn findings(snapshot: &DiagnosticsSnapshot) -> Vec<Finding> {
    let mut out = Vec::new();

    // engine lifecycle
    match snapshot.engine.state {
        EngineState::Error => out.push(Finding {
            area: DiagnosticArea::Engine,
            level: FindingLevel::Error,
            detail: snapshot
                .engine
                .last_engine_error
                .clone()
                .unwrap_or_else(|| "engine_error".to_owned()),
        }),
        EngineState::Stopped | EngineState::Starting | EngineState::Stopping => out.push(Finding {
            area: DiagnosticArea::Engine,
            level: FindingLevel::Warning,
            detail: format!("{:?}", snapshot.engine.state),
        }),
        EngineState::Running => {}
    }

    // driver health
    let driver_detail = match snapshot.driver.health {
        DriverHealth::Ok | DriverHealth::NotApplicable => None,
        DriverHealth::NotInstalled
        | DriverHealth::ServiceDisabled
        | DriverHealth::DriverFileMissing => Some((FindingLevel::Error, "driver")),
        DriverHealth::StalePath | DriverHealth::CheckFailed => {
            Some((FindingLevel::Warning, "driver"))
        }
    };
    if let Some((level, base)) = driver_detail {
        out.push(Finding {
            area: DiagnosticArea::Driver,
            level,
            detail: format!("{base}:{:?}", snapshot.driver.health),
        });
    }

    // conflicts (observation only)
    for conflict in &snapshot.conflicts {
        out.push(Finding {
            area: DiagnosticArea::Conflicts,
            level: FindingLevel::Warning,
            detail: format!(
                "conflict:{:?}:{}:{}",
                conflict.kind,
                conflict.name,
                conflict
                    .pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_owned())
            ),
        });
    }

    // resources
    if cpu_warning(&snapshot.resources) {
        out.push(Finding {
            area: DiagnosticArea::Resources,
            level: FindingLevel::Warning,
            detail: format!(
                "cpu:{}%",
                snapshot
                    .resources
                    .cpu_percent
                    .map(|p| p as u32)
                    .unwrap_or(0)
            ),
        });
    }

    // dns
    if snapshot.dns.current_dns.is_empty() {
        out.push(Finding {
            area: DiagnosticArea::Dns,
            level: FindingLevel::Warning,
            detail: "dns:no_servers".to_owned(),
        });
    }

    // logs
    let error_count = snapshot.log_error_count();
    if error_count > 0 {
        out.push(Finding {
            area: DiagnosticArea::Logs,
            level: FindingLevel::Warning,
            detail: format!("logs:error_records:{error_count}"),
        });
    }

    out
}

/// Emit the snapshot findings through the DLOG seam (decision D2 —
/// the `aeris-core::log` binding lands in 10g). Level parity with
/// the reference DLOG family (divergence 5): Warning/Info lines go
/// through [`DlogLevel::Debug`] (DLOG = LOG_DEBUG), failures through
/// [`DlogLevel::Error`] (DLOG_ERR = LOG_ERR).
///
/// Returns the number of emitted lines.
pub fn summarize(snapshot: &DiagnosticsSnapshot, sink: &dyn DlogSink) -> usize {
    let emitted = findings(snapshot);
    for finding in &emitted {
        let level = match finding.level {
            FindingLevel::Error => DlogLevel::Error,
            FindingLevel::Warning | FindingLevel::Info => DlogLevel::Debug,
        };
        let detail = format!(
            "diagnostics: {:?} {:?} {}",
            finding.area, finding.level, finding.detail
        );
        sink.log(level, false, &detail);
    }
    emitted.len()
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua_runtime::RecordingDlogSink;

    /// A healthy snapshot (no findings) as the baseline.
    fn healthy() -> DiagnosticsSnapshot {
        DiagnosticsSnapshot {
            collected_at_ns: 1_000,
            engine: EngineDiagnostics {
                state: EngineState::Running,
                pid: Some(4242),
                active_strategy: Some("strategy-1".to_owned()),
                uptime_secs: Some(3600),
                last_engine_error: None,
            },
            driver: DriverDiagnostics {
                health: DriverHealth::Ok,
                service_start_type: Some("auto".to_owned()),
                service_binary_path: Some("C:\\bin\\windivert.sys".to_owned()),
                expected_path: Some("C:\\bin\\windivert.sys".to_owned()),
            },
            conflicts: vec![],
            resources: ResourceUsage {
                cpu_percent: Some(12.5),
                memory_bytes: Some(64 * 1024 * 1024),
            },
            dns: DnsDiagnostics {
                adapter_name: Some("Ethernet".to_owned()),
                current_dns: vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()],
                active_provider: Some("cloudflare".to_owned()),
                scope: Some(DnsScope::Full),
                split_active: Some(false),
            },
            logs: LogSnapshot {
                buffered_total: 128,
                recent: vec![LogRecord {
                    timestamp_ns: 900,
                    level: LogLevel::Info,
                    message: "started".to_owned(),
                }],
            },
        }
    }

    // -- baseline -----------------------------------------------------------

    #[test]
    fn healthy_snapshot_has_no_findings() {
        assert!(findings(&healthy()).is_empty());
    }

    // -- engine lifecycle (parity SupervisorState) ---------------------------

    #[test]
    fn engine_error_state_maps_to_error_finding() {
        let mut snap = healthy();
        snap.engine.state = EngineState::Error;
        snap.engine.last_engine_error = Some("windivert_conflict".to_owned());
        snap.engine.pid = None;
        let found = findings(&snap);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].area, DiagnosticArea::Engine);
        assert_eq!(found[0].level, FindingLevel::Error);
        assert_eq!(found[0].detail, "windivert_conflict");
    }

    #[test]
    fn engine_error_without_code_falls_back() {
        let mut snap = healthy();
        snap.engine.state = EngineState::Error;
        let found = findings(&snap);
        assert_eq!(found[0].detail, "engine_error");
    }

    #[test]
    fn engine_transitions_are_warnings_running_is_clean() {
        for state in [
            EngineState::Stopped,
            EngineState::Starting,
            EngineState::Stopping,
        ] {
            let mut snap = healthy();
            snap.engine.state = state;
            let found = findings(&snap);
            assert_eq!(found.len(), 1, "{state:?} must warn");
            assert_eq!(found[0].level, FindingLevel::Warning);
        }
        // Running — clean (baseline)
        assert!(findings(&healthy()).is_empty());
    }

    // -- driver health (parity WindivertDriverStatus states) -----------------

    #[test]
    fn driver_states_severity_mapping() {
        // capture-impossible states → Error
        for health in [
            DriverHealth::NotInstalled,
            DriverHealth::ServiceDisabled,
            DriverHealth::DriverFileMissing,
        ] {
            let mut snap = healthy();
            snap.driver.health = health;
            let found = findings(&snap);
            assert_eq!(found.len(), 1, "{health:?} must error");
            assert_eq!(found[0].level, FindingLevel::Error);
            assert_eq!(found[0].area, DiagnosticArea::Driver);
            assert!(
                found[0].detail.contains("driver:"),
                "detail carries the area key"
            );
        }
        // degraded-but-alive states → Warning
        for health in [DriverHealth::StalePath, DriverHealth::CheckFailed] {
            let mut snap = healthy();
            snap.driver.health = health;
            let found = findings(&snap);
            assert_eq!(
                found[0].level,
                FindingLevel::Warning,
                "{health:?} must warn"
            );
        }
        // Ok / NotApplicable → no finding
        for health in [DriverHealth::Ok, DriverHealth::NotApplicable] {
            let mut snap = healthy();
            snap.driver.health = health;
            assert!(findings(&snap).is_empty(), "{health:?} must stay clean");
        }
    }

    #[test]
    fn driver_capture_possible_only_when_ok() {
        assert!(DriverHealth::Ok.capture_possible());
        assert!(!DriverHealth::NotInstalled.capture_possible());
        assert!(!DriverHealth::CheckFailed.capture_possible());
        // NotApplicable — вне вопроса захвата (standalone-режим)
        assert!(!DriverHealth::NotApplicable.capture_possible());
    }

    // -- conflicts (parity ConflictItem — observation only) -------------------

    #[test]
    fn conflicts_each_item_warns() {
        let mut snap = healthy();
        snap.conflicts = vec![
            ConflictItem {
                name: "anti_cheat_process".to_owned(),
                kind: ConflictKind::Process,
                pid: Some(777),
                description: "наблюдение без вмешательства".to_owned(),
            },
            ConflictItem {
                name: "conflicting_service".to_owned(),
                kind: ConflictKind::Service,
                pid: None,
                description: "служба".to_owned(),
            },
        ];
        let found = findings(&snap);
        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .all(|f| f.area == DiagnosticArea::Conflicts && f.level == FindingLevel::Warning)
        );
        assert!(found[0].detail.contains("anti_cheat_process"));
        assert!(found[0].detail.contains("777"));
        // процесс: kind в детали; служба: pid «-»
        assert!(found[1].detail.contains("Service"));
        // служба: pid-слот «-» в хвосте детали
        assert!(found[1].detail.ends_with(":-"));
    }

    // -- resources (CPU/RAM — divergence 3) -----------------------------------

    #[test]
    fn cpu_threshold_warning() {
        // ниже порога — чисто
        let mut snap = healthy();
        snap.resources.cpu_percent = Some(79.9);
        assert!(findings(&snap).is_empty());
        // порог и выше — Warning
        snap.resources.cpu_percent = Some(CPU_WARN_PERCENT);
        let found = findings(&snap);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].area, DiagnosticArea::Resources);
        assert_eq!(found[0].level, FindingLevel::Warning);
        assert!(found[0].detail.contains("80%"));
        // не sampled — чисто (модель не выдумывает данные)
        let mut none = healthy();
        none.resources.cpu_percent = None;
        assert!(findings(&none).is_empty());
    }

    // -- DNS (parity DnsStatus subset — divergence 4) -------------------------

    #[test]
    fn dns_without_servers_warns() {
        let mut snap = healthy();
        snap.dns.current_dns.clear();
        let found = findings(&snap);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].area, DiagnosticArea::Dns);
        assert_eq!(found[0].level, FindingLevel::Warning);
        assert_eq!(found[0].detail, "dns:no_servers");
    }

    // -- logs (parity LogEntry levels — divergence 2) -------------------------

    #[test]
    fn log_error_records_warn_once_with_count() {
        let mut snap = healthy();
        snap.logs.recent = vec![
            LogRecord {
                timestamp_ns: 1,
                level: LogLevel::Error,
                message: "e1".to_owned(),
            },
            LogRecord {
                timestamp_ns: 2,
                level: LogLevel::Warn,
                message: "w".to_owned(),
            },
            LogRecord {
                timestamp_ns: 3,
                level: LogLevel::Error,
                message: "e2".to_owned(),
            },
            LogRecord {
                timestamp_ns: 4,
                level: LogLevel::Stdout,
                message: "o".to_owned(),
            },
        ];
        assert_eq!(snap.log_error_count(), 2);
        let found = findings(&snap);
        // одна запись на область (со счётчиком) — не по записи
        let log_found: Vec<_> = found
            .iter()
            .filter(|f| f.area == DiagnosticArea::Logs)
            .collect();
        assert_eq!(log_found.len(), 1);
        assert!(log_found[0].detail.contains("2"));
    }

    // -- DlogSink output (D2 — level parity) ----------------------------------

    #[test]
    fn summarize_emits_through_dlog_seam_with_level_parity() {
        let sink = RecordingDlogSink::new();
        let mut snap = healthy();
        snap.driver.health = DriverHealth::NotInstalled; // Error-линия
        snap.conflicts = vec![ConflictItem {
            name: "c1".to_owned(),
            kind: ConflictKind::Process,
            pid: Some(1),
            description: "d".to_owned(),
        }]; // Warning-линия (Debug)

        let emitted = summarize(&snap, &sink);
        assert_eq!(emitted, 2);
        let lines = sink.lines();
        assert_eq!(lines.len(), 2);
        // порядок: движок (чисто) → драйвер (Error) → конфликты (Debug)
        assert_eq!(lines[0].0, DlogLevel::Error);
        assert!(lines[0].2.contains("diagnostics: Driver Error"));
        assert!(!lines[0].1); // condup=false (паритет DLOG/DLOG_ERR)
        assert_eq!(lines[1].0, DlogLevel::Debug);
        assert!(lines[1].2.contains("diagnostics: Conflicts Warning"));
    }

    #[test]
    fn summarize_clean_snapshot_emits_nothing() {
        let sink = RecordingDlogSink::new();
        assert_eq!(summarize(&healthy(), &sink), 0);
        assert!(sink.is_empty());
    }

    // -- collector seam (manual refresh parity) --------------------------------

    /// Mock collector (decision D1 pattern — unit tests over the
    /// seam, never over the system).
    struct MockCollector {
        template: DiagnosticsSnapshot,
    }

    impl DiagnosticsCollector for MockCollector {
        fn collect(&self, now_ns: u64) -> DiagnosticsSnapshot {
            let mut snap = self.template.clone();
            snap.collected_at_ns = now_ns;
            snap
        }
    }

    #[test]
    fn manual_refresh_collects_on_demand() {
        // паритет ручного обновления: снимок по запросу, часы
        // инъецированы, состояние детерминированно
        let collector = MockCollector {
            template: healthy(),
        };
        let first = collector.collect(1_000);
        let second = collector.collect(2_000);
        assert_eq!(first.collected_at_ns, 1_000);
        assert_eq!(second.collected_at_ns, 2_000);
        assert!(findings(&second).is_empty());
        // состояние вне метки времени идентично (детерминизм мока)
        let mut f = first;
        f.collected_at_ns = 0;
        let mut s = second;
        s.collected_at_ns = 0;
        assert_eq!(f, s);
    }

    #[test]
    fn collector_trait_is_shareable() {
        // Send+Sync дисципллина шва (core-мост делит реализацию —
        // паритет ProbeTransport)
        fn assert_shareable<T: DiagnosticsCollector + Send + Sync>() {}
        assert_shareable::<MockCollector>();
    }
}
