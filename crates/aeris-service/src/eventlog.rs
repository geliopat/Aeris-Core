//! Windows Event Log channel for `AerisSvc` (slice 12-3c-i;
//! ARCHITECTURE §8: «причину записывать в журнал»).
//!
//! Design (decision 12-3c-i):
//! - the event SHAPE is pure data ([`ServiceEvent`] → rendering): the
//!   id/type/strings mapping is unit-testable without Win32;
//! - `report()` registers the source, writes ONE event and deregisters
//!   (events are rare lifecycle points — stateless reporting avoids
//!   threading a non-`Send` HANDLE across the service threads);
//! - honest fallback: if the source cannot be registered or the write
//!   fails (permissions, skeleton environment), the event goes to
//!   stderr — never a panic, never silent;
//! - SERVICE MODE ONLY (SCM/LocalSystem): the foreground debug mode
//!   keeps its stderr diagnostics (decision 12-3c-i — user-context
//!   source registration may be refused; the fallback documents it).
//!
//! Redaction discipline: the rendered strings carry lifecycle facts
//! only (uptime, attempt, delay, the recorded §7 mismatch reason — a
//! version string); never configuration values, keys or URLs.

#![allow(unsafe_code)] // M-06: boundary-модуль — SAFETY на каждый сайт
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW,
};

/// Win32 event types (`EVENTLOG_*`). The windows-sys 0.101 EventLog
/// module ships the function signatures only — the constants are
/// pinned here with their documented values.
const EVENTLOG_ERROR_TYPE: u16 = 1;
const EVENTLOG_WARNING_TYPE: u16 = 2;
const EVENTLOG_INFORMATION_TYPE: u16 = 4;

/// One service lifecycle event (pure data — rendering is testable
/// without Win32).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEvent {
    /// The service finished its startup bootstrap (endpoints hosted).
    ServiceStarted,
    /// The service stopped (graceful SCM lifecycle).
    ServiceStopped,
    /// A core child process was launched.
    CoreStarted,
    /// A core child process exited (measured uptime; zero for wait
    /// errors and launcher failures — the supervisor pins that).
    CoreExited { uptime_ms: u64 },
    /// A restart was scheduled after an unexpected exit (backoff).
    RestartScheduled { attempt: u32, delay_ms: u64 },
    /// The service entered safe mode (ARCHITECTURE §8 — the reason is
    /// mandatory in the log).
    SafeMode { reason: String },
    /// The core worker is gone (endpoint B lost the registration):
    /// client sessions were closed with the `core.unavailable` event
    /// (IPC-CONTRACT §6).
    CoreUnavailable,
    /// Endpoint B rejected a core worker for version incompatibility
    /// (IPC-CONTRACT §7 — the safe-cycle wiring reads the reason).
    VersionMismatch { reason: String },
    /// The endpoint-A DACL was re-derived after a console-session change
    /// (contract §2, slice 12-3c-ii): client sessions were closed with
    /// the `session.reset` event.
    DaclRederived,
    /// The config snapshot was delivered to the core worker over
    /// endpoint B (`core.config.sync`, slice 12-6a-1): the worker
    /// answered `applied_generation`. The generation is a lifecycle
    /// fact (never a configuration value — the redaction discipline).
    ConfigSynced { generation: u64 },
    /// The config sync to the core worker failed (slice 12-6a-1): the
    /// push did not land (channel error / timeout) or the snapshot was
    /// unreadable. The reason is structural (the sanitized `IpcError`
    /// message or the store error — never configuration values); the
    /// worker keeps its last applied state.
    ConfigSyncFailed { reason: String },
}

impl ServiceEvent {
    /// The rendering: `(event type, event id, insertion strings)`.
    /// Pure — unit-tested without Win32.
    #[must_use]
    pub fn render(&self) -> (u16, u32, Vec<String>) {
        match self {
            Self::ServiceStarted => (
                EVENTLOG_INFORMATION_TYPE,
                1000,
                vec![
                    "AerisSvc started; hosting endpoint A (clients) and endpoint B (core control)."
                        .to_owned(),
                ],
            ),
            Self::ServiceStopped => (
                EVENTLOG_INFORMATION_TYPE,
                1001,
                vec!["AerisSvc stopped.".to_owned()],
            ),
            Self::CoreStarted => (
                EVENTLOG_INFORMATION_TYPE,
                1002,
                vec!["core child process launched.".to_owned()],
            ),
            Self::CoreExited { uptime_ms } => (
                EVENTLOG_WARNING_TYPE,
                1003,
                vec![format!("core exited after {uptime_ms} ms.")],
            ),
            Self::RestartScheduled { attempt, delay_ms } => (
                EVENTLOG_INFORMATION_TYPE,
                1004,
                vec![format!(
                    "core restart {attempt} scheduled in {delay_ms} ms (backoff)."
                )],
            ),
            Self::SafeMode { reason } => (
                EVENTLOG_ERROR_TYPE,
                1005,
                vec![format!("SAFE MODE — {reason}")],
            ),
            Self::CoreUnavailable => (
                EVENTLOG_ERROR_TYPE,
                1006,
                vec![
                    "the core worker is gone (endpoint B); client sessions closed with the \
                     core.unavailable event."
                        .to_owned(),
                ],
            ),
            Self::VersionMismatch { reason } => (
                EVENTLOG_ERROR_TYPE,
                1007,
                vec![format!("endpoint B rejected the core: {reason}")],
            ),
            Self::DaclRederived => (
                EVENTLOG_INFORMATION_TYPE,
                1008,
                vec![
                    "endpoint A DACL re-derived after a console-session change; client \
                     sessions closed with the session.reset event."
                        .to_owned(),
                ],
            ),
            Self::ConfigSynced { generation } => (
                EVENTLOG_INFORMATION_TYPE,
                1009,
                vec![format!(
                    "config snapshot (generation {generation}) delivered to the core worker \
                     over endpoint B."
                )],
            ),
            Self::ConfigSyncFailed { reason } => (
                EVENTLOG_WARNING_TYPE,
                1010,
                vec![format!("config sync to the core worker failed: {reason}")],
            ),
        }
    }
}

/// Reports one event to the Application log under the `AerisSvc`
/// source (D-62). Honest fallback on any failure: stderr, never a
/// panic, never silent (the skeleton discipline).
pub fn report(event: &ServiceEvent) {
    let (event_type, id, strings) = event.render();
    let source = aeris_ipc::winpipe::to_wide(crate::SERVICE_NAME);
    // SAFETY: `source` outlives the call (local buffer); a null server
    // name means the local machine.
    let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if handle.is_null() {
        eprintln!(
            "aeris-svc: Event Log unavailable (event {id}: {})",
            strings.join(" ")
        );
        return;
    }
    let wide_strings: Vec<Vec<u16>> = strings
        .iter()
        .map(|s| aeris_ipc::winpipe::to_wide(s))
        .collect();
    let pointers: Vec<*const u16> = wide_strings.iter().map(|s| s.as_ptr()).collect();
    // SAFETY: `pointers` references the wide strings built above (all
    // live until the call returns); no user SID, no raw data.
    let reported = unsafe {
        ReportEventW(
            handle,
            event_type,
            0, // category
            id,
            std::ptr::null_mut(),
            pointers.len() as u16,
            0,
            pointers.as_ptr(),
            std::ptr::null(),
        )
    };
    // SAFETY: the handle came from the registration above and is still
    // owned by this call.
    unsafe { DeregisterEventSource(handle) };
    if reported == 0 {
        eprintln!("aeris-svc: cannot write Event Log entry {id}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendering_covers_every_event_with_stable_ids() {
        let cases = [
            (
                ServiceEvent::ServiceStarted,
                1000,
                EVENTLOG_INFORMATION_TYPE,
            ),
            (
                ServiceEvent::ServiceStopped,
                1001,
                EVENTLOG_INFORMATION_TYPE,
            ),
            (ServiceEvent::CoreStarted, 1002, EVENTLOG_INFORMATION_TYPE),
            (
                ServiceEvent::CoreExited { uptime_ms: 250 },
                1003,
                EVENTLOG_WARNING_TYPE,
            ),
            (
                ServiceEvent::RestartScheduled {
                    attempt: 2,
                    delay_ms: 2000,
                },
                1004,
                EVENTLOG_INFORMATION_TYPE,
            ),
            (
                ServiceEvent::SafeMode {
                    reason: "test".to_owned(),
                },
                1005,
                EVENTLOG_ERROR_TYPE,
            ),
            (ServiceEvent::CoreUnavailable, 1006, EVENTLOG_ERROR_TYPE),
            (
                ServiceEvent::VersionMismatch {
                    reason: "v9 vs v1".to_owned(),
                },
                1007,
                EVENTLOG_ERROR_TYPE,
            ),
            (ServiceEvent::DaclRederived, 1008, EVENTLOG_INFORMATION_TYPE),
            (
                ServiceEvent::ConfigSynced { generation: 3 },
                1009,
                EVENTLOG_INFORMATION_TYPE,
            ),
            (
                ServiceEvent::ConfigSyncFailed {
                    reason: "timeout".to_owned(),
                },
                1010,
                EVENTLOG_WARNING_TYPE,
            ),
        ];
        for (event, id, event_type) in cases {
            let (rendered_type, rendered_id, strings) = event.render();
            assert_eq!(rendered_type, event_type, "{event:?}");
            assert_eq!(rendered_id, id, "{event:?}");
            assert!(!strings.is_empty(), "{event:?}");
            // Every rendered string carries the event's own facts.
            assert!(strings.iter().all(|s| !s.is_empty()), "{event:?}");
        }
    }

    #[test]
    fn rendering_carries_the_facts() {
        let (_, _, strings) = ServiceEvent::CoreExited { uptime_ms: 1500 }.render();
        assert!(strings[0].contains("1500"), "{strings:?}");
        let (_, _, strings) = ServiceEvent::SafeMode {
            reason: "budget exhausted".to_owned(),
        }
        .render();
        assert!(strings[0].contains("budget exhausted"), "{strings:?}");
        let (_, _, strings) = ServiceEvent::VersionMismatch {
            reason: "contract version 9 vs 1".to_owned(),
        }
        .render();
        assert!(
            strings[0].contains("contract version 9 vs 1"),
            "{strings:?}"
        );
        // 12-6a-1: the config-sync facts (generation + structural
        // reason — never configuration values).
        let (_, _, strings) = ServiceEvent::ConfigSynced { generation: 7 }.render();
        assert!(strings[0].contains('7'), "{strings:?}");
        let (_, _, strings) = ServiceEvent::ConfigSyncFailed {
            reason: "a command is already in flight on endpoint B".to_owned(),
        }
        .render();
        assert!(strings[0].contains("already in flight"), "{strings:?}");
    }

    /// Message-ресурсы (артефакт дистрибуции 12-18): каждый ID
    /// таблицы `render()` присутствует в `.mc`-источнике
    /// (`tools/event_messages/aeris_svc.mc` — генератор
    /// `tools/gen_event_messages.py`; первичный источник — этот
    /// файл). Compile-время защита от дрейфа ID.
    #[test]
    fn message_resources_cover_every_event_id() {
        const MC: &str = include_str!("../../../tools/event_messages/aeris_svc.mc");
        let cases = [
            ServiceEvent::ServiceStarted,
            ServiceEvent::ServiceStopped,
            ServiceEvent::CoreStarted,
            ServiceEvent::CoreExited { uptime_ms: 1 },
            ServiceEvent::RestartScheduled {
                attempt: 1,
                delay_ms: 1,
            },
            ServiceEvent::SafeMode {
                reason: "r".to_owned(),
            },
            ServiceEvent::CoreUnavailable,
            ServiceEvent::VersionMismatch {
                reason: "r".to_owned(),
            },
            ServiceEvent::DaclRederived,
            ServiceEvent::ConfigSynced { generation: 1 },
            ServiceEvent::ConfigSyncFailed {
                reason: "r".to_owned(),
            },
        ];
        for event in &cases {
            let (rendered_type, id, _) = event.render();
            let needle = format!("MessageId={id}\r\n");
            assert!(
                MC.contains(&needle),
                "ID {id} ({event:?}) отсутствует в message-ресурсах"
            );
            // Пасторайт «%1»: формат-строка рендерит инсерционные
            // строки как есть (семантика рантайма сохранена).
            // Блок: `MessageId=<id>` → `SymbolicName=` → `Language=` →
            // текст (строки CRLF-файла; сплит по '\n' оставляет '\r').
            let block = MC
                .split(&needle)
                .nth(1)
                .and_then(|rest| rest.split('\n').nth(2))
                .unwrap_or_default();
            assert_eq!(block.trim(), "%1", "формат-строка ID {id} — пасторайт «%1»");
            assert_ne!(rendered_type, 0, "тип события значим");
        }
    }

    #[test]
    fn report_live_write_is_env_gated() {
        // Writing to the REAL Application log from a unit test would
        // pollute the owner's Event Log on every `cargo test` run —
        // the live write is verified by the 12-3c-iii service gate
        // (the real service lifecycle under LocalSystem). The env
        // gate exists for manual smoke runs (TESTING.md discipline):
        // `$env:AERIS_EVENTLOG_SMOKE = "1"; cargo test -p aeris-service
        // eventlog -- --nocapture`
        if std::env::var_os("AERIS_EVENTLOG_SMOKE").is_none() {
            eprintln!("skip: AERIS_EVENTLOG_SMOKE not set (live Event Log write)");
            return;
        }
        // The contract on ANY environment: reporting never panics —
        // the source registration may be refused (user context) → the
        // stderr fallback carries the event honestly.
        report(&ServiceEvent::CoreStarted);
    }
}
