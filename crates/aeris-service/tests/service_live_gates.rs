#![cfg(windows)]
//! Live ELEVATED gate for the `AerisSvc` service (stage 12, slice
//! 12-3c-iii; SYS-01). Runs ONLY with `AERIS_SVC_LIVE=1`
//! (TESTING.md §1.1 — без env тест самоскипается с маркером `skip:`).
//!
//! Manual elevated procedure (the installation documented in
//! `aeris-svc --help`): create → start → RUNNING → endpoint-A
//! verification (the elevated harness client is granted Admin — the
//! handshake invariant; lifecycle calls forward to the real skeleton
//! core through endpoint B; the config surface stays local) → repeat
//! push (12-6a-2: a local `rules.user.add` mutation re-triggers the
//! sync — a 1009 carrying "generation 2") → stop → STOPPED → Event Log
//! read-back (1000/1002/1009/1001 under the `AerisSvc` source — 1009
//! proves the 12-6a config-sync path landed on the real worker) →
//! delete → gone. CleanupGuard (28.12 инцидентная дисциплина) removes
//! the service even on panic; сетевых изменений нет.
//!
//! Refusal discipline: a foreign `AerisSvc` installation is NEVER
//! touched (honest skip); a missing prerequisite (`aeris-core.exe`
//! beside the service binary) is an honest skip with the build
//! instruction; a non-elevated harness is an honest skip.
//!
//! Event Log queries run through [`run_ps_script`] (slice 12-6a-3): a
//! temporary `.ps1` + `-File` — the `-Command` quoting collapses on
//! XPath expressions with spaces (diagnosed empirically). BOTH Event
//! Log assertions are RecordId-fresh (slice 12-6a-3/12-6a-4): a stale
//! event from a previous run cannot fake either of them.
//!
//! Implementation note (журнал 12-3c-iii): the lifecycle runs through
//! the typed SCM API (advapi32), NOT shelled-out `sc.exe` — the nested
//! quoting of `binPath= "<exe>" service` through CreateProcess argument
//! escaping is fragile; the API calls are deterministic and typed. The
//! documented human procedure stays `sc.exe` (`aeris-svc --help`).
//!
//! Run manually from an ELEVATED shell:
//! `$env:AERIS_SVC_LIVE = "1"; cargo build -p aeris-service -p aeris-core;`
//! `cargo test -p aeris-service --test service_live_gates -- --nocapture`

use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{Capability, ClientKind, methods};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SERVICE_DOES_NOT_EXIST, FALSE, GetLastError,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const SERVICE_NAME: &str = "AerisSvc";
const SERVICE_DISPLAY: &str = "Aeris Core";
const LIVE_ENV: &str = "AERIS_SVC_LIVE";
/// The contract's endpoint-A pipe name (ServerOptions::default).
const API_PIPE: &str = r"\\.\pipe\aeris.api.v1";

/// Win32 `DELETE` access right (0x00010000). The windows-sys home of
/// this constant (`Win32_Storage_FileSystem`) is NOT enabled for
/// `aeris-service`; the value is pinned here with its documented value
/// (the `eventlog.rs` EVENTLOG_* precedent).
const DELETE_ACCESS: u32 = 0x0001_0000;

/// The harness service-handle access mask: status polling, start, stop,
/// delete (CleanupGuard).
const SERVICE_ACCESS: u32 = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE_ACCESS;

fn live_enabled() -> bool {
    std::env::var(LIVE_ENV).is_ok_and(|v| v == "1")
}

/// ELEVATED probe: Administrators group + high integrity — the SAME
/// invariant the handshake Admin grant uses (`verify_admin_token`; the
/// pipe-side path `verify_admin_client` impersonates a pipe client, the
/// harness checks its OWN process token).
fn elevated() -> bool {
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the
    // call; `OpenProcessToken` allocates a query handle closed below on
    // every path; `verify_admin_token` reads the token fail-closed.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return false;
        }
        let result = aeris_ipc::winpipe::verify_admin_token(token);
        CloseHandle(token);
        result
    }
}

/// `(dwCurrentState, dwWin32ExitCode)`; state 0 marks a query failure
/// (the callers treat it as "unknown/gone").
///
/// # Safety
/// `handle` must be a live service handle owned by the caller.
unsafe fn state_of(handle: SC_HANDLE) -> (u32, u32) {
    // SAFETY: `handle` is a live service handle owned by the caller;
    // `status` is stack storage outliving the call.
    unsafe {
        let mut status = std::mem::zeroed::<SERVICE_STATUS>();
        if QueryServiceStatus(handle, &mut status) == FALSE {
            return (0, GetLastError());
        }
        (status.dwCurrentState, status.dwWin32ExitCode)
    }
}

fn wait_for_state(handle: SC_HANDLE, want: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `handle` stays live for the whole wait (the caller
        // closes it after).
        let (state, _) = unsafe { state_of(handle) };
        if state == want {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// True when `AerisSvc` already exists. ANY error other than 1060 is
/// treated as "exists" — refuse rather than risk clobbering a foreign
/// installation.
///
/// # Safety
/// `manager` must be a live SCM handle owned by the caller.
unsafe fn service_exists(manager: SC_HANDLE, name_w: &[u16]) -> bool {
    // SAFETY: `manager` is a live SCM handle owned by the caller; the
    // wide buffer outlives the call; a returned handle is closed here.
    unsafe {
        let handle = OpenServiceW(manager, name_w.as_ptr(), SERVICE_QUERY_STATUS);
        if handle.is_null() {
            GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST
        } else {
            CloseServiceHandle(handle);
            true
        }
    }
}

/// The 28.12 инцидентная дисциплина: the service must not survive the
/// gate even on panic/early exit. Best-effort removal on drop; the
/// explicit delete path stands the guard down (idempotent).
#[derive(Default)]
struct CleanupGuard {
    armed: bool,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        eprintln!("CleanupGuard: removing {SERVICE_NAME} (early-exit path)");
        // SAFETY: the guard owns the removal; every handle is closed on
        // every path; diagnostics never panic inside Drop.
        unsafe {
            let name_w = aeris_ipc::winpipe::to_wide(SERVICE_NAME);
            let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                eprintln!(
                    "CleanupGuard: OpenSCManagerW failed (Win32 {})",
                    GetLastError()
                );
                return;
            }
            let handle = OpenServiceW(
                manager,
                name_w.as_ptr(),
                SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
            );
            if handle.is_null() {
                let err = GetLastError();
                if err != ERROR_SERVICE_DOES_NOT_EXIST {
                    eprintln!("CleanupGuard: OpenServiceW failed (Win32 {err})");
                }
                CloseServiceHandle(manager);
                return;
            }
            // Stop when running, then delete (bounded wait — the guard
            // must not hang the harness).
            let (state, _) = state_of(handle);
            if state != SERVICE_STOPPED {
                let mut status = std::mem::zeroed::<SERVICE_STATUS>();
                if ControlService(handle, SERVICE_CONTROL_STOP, &mut status) == FALSE {
                    eprintln!(
                        "CleanupGuard: ControlService(STOP) failed (Win32 {})",
                        GetLastError()
                    );
                }
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    let (s, _) = state_of(handle);
                    if s == SERVICE_STOPPED || s == 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            if DeleteService(handle) == FALSE {
                eprintln!(
                    "CleanupGuard: DeleteService failed (Win32 {})",
                    GetLastError()
                );
            }
            CloseServiceHandle(handle);
            CloseServiceHandle(manager);
        }
    }
}

/// The live endpoint-A surface: the elevated harness client is granted
/// Admin (contract §8 — elevated client + verified Administrators
/// token), lifecycle calls forward to the REAL skeleton core through
/// endpoint B, and the config surface stays LOCAL (the 12-3b split).
fn verify_endpoint_a() {
    // Admin grant invariant (contract §8).
    let mut client = harness_client();
    assert!(
        client.granted_capabilities().contains(&Capability::Admin),
        "the elevated harness must be granted Admin: {:?}",
        client.granted_capabilities()
    );
    // Lifecycle forwarded through B — the real skeleton core answers
    // honestly (`time_utc` is a real timestamp; no exact value pinned).
    let ping = client
        .invoke(methods::CORE_PING, json!({}))
        .expect("core.ping forwards through B");
    assert!(ping.get("time_utc").is_some(), "core.ping payload: {ping}");
    let status = client
        .invoke(methods::STATUS_GET, json!({}))
        .expect("status.get forwards");
    assert_eq!(
        status["service"]["hosted"],
        json!(true),
        "status.get: {status}"
    );
    // Config stays LOCAL (the service hosts the ProfileStore).
    let tested = client
        .invoke(
            methods::CONFIG_TEST,
            json!({ "yaml": "mode: rule\nmixed-port: 7890\n" }),
        )
        .expect("config.test serves locally");
    assert_eq!(tested["ok"], json!(true), "config.test: {tested}");
}

/// Connects the elevated harness client to endpoint A with a bounded
/// retry (the server-bootstrap race — the 5 s budget of RUNNING).
fn harness_client() -> IpcClient {
    for _ in 0..100 {
        match IpcClient::connect(
            API_PIPE,
            &ClientOptions {
                kind: ClientKind::Gui,
                version: "0.1.0-test".to_owned(),
                name: Some("live-gate".to_owned()),
                capabilities: vec![Capability::Read, Capability::Operator, Capability::Admin],
                ..ClientOptions::default()
            },
        ) {
            Ok(connected) => return connected,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    panic!("endpoint A must accept the harness client within 5 s of RUNNING");
}

/// Runs a PowerShell query through a TEMPORARY script file (slice
/// 12-6a-3): the `-Command` quoting collapses on XPath expressions
/// with spaces (diagnosed empirically 29.12 — the quotes get stripped
/// and the expression splits into positional arguments; the spaceless
/// `]and(` variant returns EMPTY with NO stderr), while the `-File`
/// path carries the script verbatim (proven with the probe scripts of
/// the same diagnosis — spaced XPath + `EventID` filter work through
/// the file). The file is removed after the run; the PID-unique name
/// makes a leftover from a killed run harmless (never a collision).
/// Returns `(stdout, stderr, success)`.
fn run_ps_script(script: &str) -> (String, String, bool) {
    let path = std::env::temp_dir().join(format!("aeris-gate-{}.ps1", std::process::id()));
    std::fs::write(&path, script).expect("the temporary query script writes");
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&path)
        .output()
        .expect("powershell.exe runs");
    let _ = std::fs::remove_file(&path);
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

/// The current maximum `RecordId` among the `AerisSvc` events (slice
/// 12-6a-4): the freshness baseline for the Event Log assertions —
/// RecordId grows monotonically within the log, so an event with a
/// RecordId ABOVE the baseline was written AFTER the baseline was
/// taken. A fresh/empty log yields 0 (any RecordId is fresher); the
/// log never wraps within a gate budget.
fn eventlog_recordid_baseline() -> u64 {
    let (text, stderr, success) = run_ps_script(
        "Get-WinEvent -LogName Application -FilterXPath \"*[System[Provider[@Name='AerisSvc']]]\" -MaxEvents 100 -ErrorAction SilentlyContinue | ForEach-Object { $_.RecordId }",
    );
    assert!(success, "the baseline query failed: {stderr}");
    text.lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// The repeat-push leg (slice 12-6a-2): a LOCAL config mutation via
/// endpoint A (`rules.user.add` — the skeleton store starts at
/// generation 1) must re-trigger the sync push. This is the
/// generation-change trigger that the 12-6b ReCreate cycle will ride
/// on. The assertion is STRICT (slice 12-6a-3): a 1009 event whose
/// message carries "generation 2" AND whose `RecordId` is FRESHER
/// than the baseline taken before the mutation — RecordId grows
/// monotonically within the log, so a stale "generation 2" from a
/// PREVIOUS run can no longer satisfy it (slice 12-6a-4 extends the
/// same technique to [`verify_event_log`]).
///
/// Bounded wait: the sync poll cadence is 250 ms; the budget covers a
/// loaded machine. The queries run through [`run_ps_script`] (the
/// `-File` path — proper XPath with the `EventID` filter); the text
/// lives in `Properties[0].Value`, NOT in `.Message` (the provider
/// has no message resources — `.Message` is null; diagnosed
/// empirically 29.12).
fn verify_repeat_push() {
    // The RecordId baseline: the current maximum among the AerisSvc
    // events BEFORE the mutation (slice 12-6a-4: extracted into the
    // shared helper — [`verify_event_log`] rides it too).
    let baseline = eventlog_recordid_baseline();

    let mut client = harness_client();
    let added = client
        .invoke(
            methods::RULES_USER_ADD,
            json!({
                "rule": "DOMAIN-SUFFIX,example.com,DIRECT",
                "expected_generation": 1
            }),
        )
        .expect("rules.user.add serves locally");
    assert_eq!(
        added["generation"],
        json!(2),
        "the skeleton store must advance to generation 2: {added}"
    );

    // Wait for the repeat push: a FRESH 1009 carrying "generation 2".
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut text = String::new();
    let mut stderr = String::new();
    while Instant::now() < deadline {
        let (out_text, out_stderr, _success) = run_ps_script(
            "Get-WinEvent -LogName Application -FilterXPath \"*[System[Provider[@Name='AerisSvc'] and EventID=1009]]\" -MaxEvents 20 -ErrorAction SilentlyContinue | ForEach-Object { \"{0}|{1}\" -f $_.RecordId, $_.Properties[0].Value }",
        );
        text = out_text;
        stderr = out_stderr;
        let hit = text.lines().any(|line| {
            line.split_once('|').is_some_and(|(record_id, message)| {
                record_id
                    .trim()
                    .parse::<u64>()
                    .is_ok_and(|rid| rid > baseline)
                    && message.contains("generation 2")
            })
        });
        if hit {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!(
        "no fresh 1009 with \"generation 2\" (RecordId > {baseline}) within 15 s \
         of the mutation: stdout={text} stderr={stderr}"
    );
}

/// Event Log read-back (the slice's observability claim, live): the
/// clean lifecycle must have written 1000 (started), 1002 (core
/// launched), 1009 (the config snapshot delivered to the core worker —
/// the 12-6a/12-6a-1 push path over the REAL endpoint B) and 1001
/// (stopped) under the `AerisSvc` source. The query runs through
/// `Get-WinEvent -FilterXPath` via [`run_ps_script`] (the `-File`
/// path — slice 12-6a-3): wevtutil's XPath queries are rejected with
/// ERROR_INVALID_PARAMETER on the reference machine while
/// Get-WinEvent accepts the SAME expression (verified empirically
/// 29.12); read-only query, no log mutations.
///
/// Freshness (slice 12-6a-4): the assertion counts ONLY events whose
/// `RecordId` is fresher than `baseline` (taken before the service
/// started) — the established latest-events caveat is CLOSED here:
/// an id from a PREVIOUS gate run can no longer satisfy it.
fn verify_event_log(baseline: u64) {
    let (text, stderr, success) = run_ps_script(
        "Get-WinEvent -LogName Application -FilterXPath \"*[System[Provider[@Name='AerisSvc']]]\" -MaxEvents 50 -ErrorAction Stop | ForEach-Object { \"{0}|{1}\" -f $_.RecordId, $_.Id }",
    );
    assert!(success, "Get-WinEvent query failed: {stderr}");
    let ids: Vec<u32> = text
        .lines()
        .filter_map(|line| {
            let (record_id, id) = line.split_once('|')?;
            let fresh = record_id
                .trim()
                .parse::<u64>()
                .is_ok_and(|rid| rid > baseline);
            fresh.then(|| id.trim().parse::<u32>().ok()).flatten()
        })
        .collect();
    for id in [1000u32, 1002, 1009, 1001] {
        assert!(
            ids.contains(&id),
            "Event Log missing FRESH id {id} (AerisSvc source, \
             RecordId > {baseline}): stdout={text}"
        );
    }
}

#[test]
fn service_live_elevated_cycle() {
    if !live_enabled() {
        eprintln!("skip: no AERIS_SVC_LIVE=1");
        return;
    }
    if !elevated() {
        eprintln!(
            "skip: AERIS_SVC_LIVE set but the harness is NOT ELEVATED (Administrators + \
             high integrity) — re-run from an elevated shell"
        );
        return;
    }
    let svc_exe = PathBuf::from(env!("CARGO_BIN_EXE_aeris-svc"));
    assert!(
        svc_exe.exists(),
        "the service binary must exist (cargo test builds it)"
    );
    let core_exe = svc_exe
        .parent()
        .expect("the binary has a parent dir")
        .join("aeris-core.exe");
    if !core_exe.exists() {
        eprintln!(
            "skip: {} missing — prerequisite: cargo build -p aeris-core",
            core_exe.display()
        );
        return;
    }

    let name_w = aeris_ipc::winpipe::to_wide(SERVICE_NAME);
    let display_w = aeris_ipc::winpipe::to_wide(SERVICE_DISPLAY);
    // The SCM binPath convention: the image path (quoted) + the service
    // mode argument documented in `aeris-svc --help`.
    let path_w = aeris_ipc::winpipe::to_wide(&format!("\"{}\" service", svc_exe.display()));

    let mut guard = CleanupGuard::default();
    // SAFETY: every wide buffer outlives its call; handles are closed on
    // every path (the guard covers the panic path).
    unsafe {
        // SC_MANAGER_CREATE_SERVICE — the create right (CONNECT alone
        // yields ERROR_ACCESS_DENIED on CreateServiceW).
        let manager = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        assert!(
            !manager.is_null(),
            "OpenSCManagerW failed (Win32 {})",
            GetLastError()
        );

        // Refuse a foreign installation — never clobber.
        if service_exists(manager, &name_w) {
            CloseServiceHandle(manager);
            eprintln!(
                "skip: {SERVICE_NAME} already exists — the gate never touches a foreign \
                 installation"
            );
            return;
        }

        let handle = CreateServiceW(
            manager,
            name_w.as_ptr(),
            display_w.as_ptr(),
            SERVICE_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            // lpServiceStartName = null → LocalSystem (the service model,
            // SYS-01); no password needed.
            std::ptr::null(),
            std::ptr::null(),
        );
        if handle.is_null() {
            let err = GetLastError();
            CloseServiceHandle(manager);
            panic!(
                "CreateServiceW failed (Win32 {err}) — the elevated harness must create \
                 the service"
            );
        }
        guard.armed = true;

        // The freshness baseline for the Event Log assertions (slice
        // 12-6a-4): taken BEFORE the service starts — everything the
        // run writes is fresher (RecordId grows monotonically).
        let log_baseline = eventlog_recordid_baseline();

        // Start + wait RUNNING: the bootstrap hosts endpoints A and B,
        // then the first StartCore flips SCM to RUNNING (ScmHooks).
        if StartServiceW(handle, 0, std::ptr::null()) == FALSE {
            let err = GetLastError();
            // Failure path: delete before the guard arms further — the
            // service must not survive a failed start either.
            DeleteService(handle);
            CloseServiceHandle(handle);
            CloseServiceHandle(manager);
            panic!("StartServiceW failed (Win32 {err})");
        }
        assert!(
            wait_for_state(handle, SERVICE_RUNNING, Duration::from_secs(30)),
            "the service must reach RUNNING within 30 s of start"
        );

        // The live endpoint-A surface.
        verify_endpoint_a();

        // The repeat-push leg (12-6a-2): the local mutation re-triggers
        // the sync push (generation 1 → 2 — the 12-6b ReCreate trigger).
        verify_repeat_push();

        // Stop + wait STOPPED (clean SCM lifecycle).
        let mut status = std::mem::zeroed::<SERVICE_STATUS>();
        assert_ne!(
            ControlService(handle, SERVICE_CONTROL_STOP, &mut status),
            FALSE,
            "ControlService(STOP) failed (Win32 {})",
            GetLastError()
        );
        let stopped = {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let last = state_of(handle);
                if last.0 == SERVICE_STOPPED || Instant::now() >= deadline {
                    break last;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        };
        assert_eq!(
            stopped.0, SERVICE_STOPPED,
            "the service must reach STOPPED within 30 s (state/exit {:?})",
            stopped
        );
        // A clean stop carries no Win32 failure (the 1083 class and
        // 31 safe mode are startup failures, not stop outcomes).
        assert_eq!(stopped.1, 0, "clean stop exit code: {:?}", stopped);

        // Event Log read-back (1001 is reported BEFORE the STOPPED
        // transition — no race at this point). The assertion counts
        // ONLY the events THIS run wrote (freshness baseline).
        verify_event_log(log_baseline);

        // Delete + stand the guard down; the deletion completes when the
        // last handle closes.
        assert_ne!(
            DeleteService(handle),
            FALSE,
            "DeleteService failed (Win32 {})",
            GetLastError()
        );
        CloseServiceHandle(handle);
        guard.armed = false;
        CloseServiceHandle(manager);
    }

    // Gone verification (fresh probe — bounded retry: the deletion
    // completes as handles close).
    // SAFETY: fresh manager handle, closed below on every path.
    let gone = unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        assert!(
            !manager.is_null(),
            "OpenSCManagerW failed for the gone check"
        );
        let mut gone = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !service_exists(manager, &name_w) {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        CloseServiceHandle(manager);
        gone
    };
    assert!(gone, "{SERVICE_NAME} must be gone after delete");
}
