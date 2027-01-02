//! Stage 12 (slice 12-3b) — the core service mode: the worker side of
//! endpoint B (IPC-CONTRACT §4, `\\.\pipe\aeris.core.v1`).
//!
//! [`run`] is the entry point behind `aeris-core.exe service` (launched
//! by `AerisSvc`; D-62 — service and core are different processes). The
//! worker:
//!
//! 1. connects to endpoint B presenting [`ClientKind::Core`] (the
//!    channel rejects every other identity — contract §4; the OS DACL
//!    already narrows the pipe to SYSTEM, contract §1 п.2);
//! 2. registers with `core.register` carrying the contract version
//!    negotiated on `Hello` (§7 cross-check — a contradiction ends the
//!    session; the service records the reason for its safe-mode wiring,
//!    slice 12-3c);
//! 3. dispatches service-issued commands until the session ends:
//!    - `core.ping` → `{ time_utc }` (the SAME wire shape as endpoint
//!      A — one formatting source: `aeris_ipc::dispatch::rfc3339_utc`);
//!    - `status.get` → the worker's honest lifecycle identity (all
//!      modules `unavailable` until the runtime loops land;
//!      `service.hosted: true` — the worker runs under the hosted
//!      service). The config block stays absent: the pushed snapshot
//!      lives in the [`RuntimeHost`](crate::runtime_host) (12-6a), and
//!      the status wire shape does not change (PROJECT decision 4 —
//!      observability without a contract change);
//!    - `wg.status` → `{ legs: [] }` — the honest empty legs list
//!      (AUD-T7-06: A маршрутизирует lifecycle-методы на B наравне
//!      с прочими; шов рантайма беззначенно пуст до живой проводки
//!      12-17-iv — контракт §8.1; никогда не выдуманное состояние);
//!    - `core.config.sync` → the service pushes its current config
//!      snapshot (`{ generation, config }`); the host parses + gates
//!      it (fail-closed standalone) and answers `{ applied_generation }`
//!      (12-6a — owner decision (a): the service IS the configuration
//!      authority, the worker owns the applied snapshot);
//!    - `core.shutdown` → `{}` answered first, then a graceful exit;
//!    - anything else → [`ErrorCode::UnknownMethod`] (the worker
//!      executes nothing outside its documented subset — the
//!      contract §1/§9 discipline: no arbitrary commands).
//!
//! # Exit codes (the supervisor restart discipline, slice 12-3a)
//!
//! - `0` — graceful shutdown (`core.shutdown` answered and delivered);
//! - `1` — endpoint B unreachable, registration rejected, or the
//!   session ended unexpectedly (the service supervises the restart;
//!   the safe-mode wiring for version incompatibility lands in 12-3c).
//!
//! # Skeleton boundaries (honest, not silently missing)
//!
//! - No capabilities are requested or used: the B channel grants none —
//!   the service process IS the privilege boundary (contract §4);
//! - The dispatch loop is single-threaded blocking (the `IpcClient`
//!   shape); request deadlines are the service's side (`issue_command`
//!   timeout — a slow worker fails the service command, it never blocks
//!   the service beyond its deadline);
//! - The runtime loops: the LIVE TUN session direction (12-12-iv) IS
//!   wired — the applied documents feed the direction owner thread
//!   (the device + the phases + the loop ride it; `status.get`
//!   reports the session honestly); the DNS direction (AUD-T2-15 —
//!   AGENTS §2 «DNS имеет собственный lifecycle») IS wired too: the
//!   machine lives with the GENERATION (not the TUN session —
//!   Always On, ARCHITECTURE:61) and `status.get` reports `dns`
//!   independently (`running`/`stopped`/`unavailable`); the serving
//!   paths (`dns.listen` — AUD-Q11-a реализован: [`crate::dns_listener`],
//!   жизнь слушателя = поколение; IPC-команды — T7-05)
//!   ride their own slices; the config
//!   snapshot owner ([`RuntimeHost`](crate::runtime_host), 12-6a)
//!   holds the pushed document — the directions consume it;
//! - The provider cycle direction (12-9b) IS wired: applied documents
//!   feed the detached owner thread (the п.4 onUpdate ping consumption
//!   and the geo composition ride it); the live pipeline consumption
//!   IS wired too (12-23 — B-проводка): владелец публикует снимки в
//!   sender-слот ТЕКУЩЕЙ сессии через роутер
//!   ([`ProviderRoutingRouter`](crate::provider_wiring::
//!   ProviderRoutingRouter)), сессия потребляет на tick-гриде
//!   (горячее применение без разрыва — SPECIFICATION:55);
//! - The worker issues no beats (`Ping`); the service's `Pong` answers
//!   are ignored defensively.

use crate::ntp_hub::NtpSettings;
use crate::provider_wiring::{ProviderApplySink, ProviderRoutingRouter};
use crate::runtime_host::RuntimeHost;
use crate::tun_direction::TunDirectionHandle;
use aeris_ipc::client::{ClientOptions, IpcClient};
use aeris_ipc::contract::{
    CORE_CONFIG_SYNC_METHOD, CORE_REGISTER_METHOD, ClientKind, ClientMessage, ErrorCode, IpcError,
    SUPPORTED_CONTRACT_VERSIONS, ServerMessage, methods,
};
use aeris_ipc::core_channel::CORE_PIPE_NAME;
use aeris_ipc::dispatch::rfc3339_utc;
use aeris_ipc::runtime::RuntimeModuleState;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Runs the endpoint-B worker until the session ends. The entry point
/// behind `aeris-core.exe service` (Windows-only: the control channel
/// is a named pipe).
pub fn run() -> ExitCode {
    run_on(CORE_PIPE_NAME)
}

/// The worker loop against `pipe_name` (the integration tests inject a
/// loopback endpoint; production uses [`CORE_PIPE_NAME`]).
fn run_on(pipe_name: &str) -> ExitCode {
    let options = ClientOptions {
        kind: ClientKind::Core,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        name: Some(format!("aeris-core-worker:{}", std::process::id())),
        // The B channel grants no capabilities: the service process is
        // the privilege boundary (contract §4).
        capabilities: vec![],
        contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
    };
    let mut client = match IpcClient::connect(pipe_name, &options) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("aeris-core: service mode cannot reach endpoint B: {error}");
            return ExitCode::FAILURE;
        }
    };
    // §7 cross-check: register with the version negotiated on Hello —
    // a contradiction ends the session (the service records the reason
    // for its safe-mode wiring, 12-3c).
    let negotiated = client.hello().contract_version;
    let register = serde_json::json!({
        "contract_version": negotiated,
        "core_version": env!("CARGO_PKG_VERSION"),
        "worker_id": format!("pid:{}", std::process::id()),
    });
    if let Err(error) = client.invoke(CORE_REGISTER_METHOD, register) {
        eprintln!("aeris-core: service mode registration rejected: {error}");
        return ExitCode::FAILURE;
    }
    // Dispatch until the session ends (the service supervises restarts).
    // The runtime host (12-6a) owns the pushed config snapshot for the
    // whole session — the worker's side of the service↔core config flow.
    let host = RuntimeHost::new();
    // The NTP direction (12-6b): the detached owner thread with its
    // own tokio runtime; the sync-push settings drift over the
    // channel (the dispatch never waits on the resolution).
    let (ntp_sink, ntp_owner) = crate::ntp_runtime::spawn_owner_thread();
    // The provider cycle direction (12-9b): the detached owner thread
    // (12-6b precedent) consumes the applied documents after a
    // SUCCESSFUL sync; the dispatch never waits on the cycle (the
    // channel, not the work). The worker home derives from the
    // environment (owner decision 29.12.2026 (a) — the reference
    // `os.UserHomeDir()` + `.config/mihomo` derivation); NOT derivable
    // → the honest skip (the worker continues — the NTP
    // factory-failure precedent).
    // Срез 12-23 (B-проводка): роутер наблюдателя — ЕДИНЫЙ слот
    // sender-а на обе направления: владелец цикла провайдеров
    // публикует снимки в ТЕКУЩУЮ генерацию сессии, директор TUN
    // меняет слот ПЕРЕД спавном каждой генерации.
    let routing_router: ProviderRoutingRouter =
        crate::provider_wiring::new_provider_routing_router();
    let provider_direction = spawn_provider_direction(Some(Arc::clone(&routing_router)));
    // The TUN session direction (12-12-iv): the applied documents
    // feed the direction owner (the device + the phases + the loop
    // ride the session thread — D-g21); the dispatch never waits
    // (the channel, not the work — the 12-6b precedent).
    let tun_direction = crate::tun_direction::spawn_tun_direction(Some(routing_router));
    let code = dispatch_loop(
        &mut client,
        &host,
        &ntp_sink,
        provider_direction.as_ref().map(|(sink, _)| sink),
        &tun_direction.0,
    );
    // The worker exit closes the owner threads: the NTP handle is
    // stopped with the offset reset awaited (the parity deferred
    // SetOffset(0)), then joined; the provider sink drops — the owner
    // loop ends, the п.4 loops close with the await (п.4 `Close()`
    // parity), the geo scheduler aborts, the thread joins.
    drop(ntp_sink);
    let _ = ntp_owner.join();
    if let Some((provider_sink, provider_owner)) = provider_direction {
        drop(provider_sink);
        let _ = provider_owner.join();
    }
    // The TUN direction: the sink drops — the director ends, having
    // stopped the session (the drain discipline lives in the driver:
    // the adapter removal LAST), then joins; the DNS control owner
    // joins AFTER the director (AUD-T2-15: the director holds the
    // last direction-side sender — the control channel closes only
    // when both the handle and the director dropped theirs).
    drop(tun_direction.0);
    let _ = tun_direction.1.join();
    let _ = tun_direction.2.join();
    code
}

/// The provider cycle direction spawn (12-9b): the worker home from
/// the environment (owner decision (a) — parity `constant/path.go`
/// init: `HOME`/`USERPROFILE` + `.config/mihomo`, `XDG_CONFIG_HOME`
/// fallback) → the detached owner thread. `None` — NOT derivable (the
/// honest skip: the worker continues without the direction).
///
/// `observer` — роутер наблюдателя (срез 12-23 — B-проводка):
/// публикации владельца уходят в sender-слот ТЕКУЩЕЙ сессии;
/// `None` — потребитель отсутствует честно (публикации остаются
/// внутри владельца — дисциплина до 12-23).
fn spawn_provider_direction(
    observer: Option<ProviderRoutingRouter>,
) -> Option<(ProviderApplySink, std::thread::JoinHandle<()>)> {
    let Some(home) = crate::provider_wiring::worker_home_dir() else {
        // Честная структурная диагностика: направление отсутствует —
        // воркер продолжается без цикла провайдеров (прецедент
        // провала фабрики NTP — направление дрейфует, сессия живёт).
        eprintln!("aeris-core: provider cycle home not derivable; the cycle stays inert");
        return None;
    };
    Some(crate::provider_wiring::spawn_provider_owner_thread(
        home.to_string_lossy().to_string(),
        observer,
    ))
}

/// The dispatch loop (the session until endpoint B ends): the honest
/// commands of the worker subset; after a SUCCESSFUL `core.config.sync`
/// the NTP direction (12-6b) и the provider cycle direction (12-9b) are
/// fed — the snapshot уже лёг в хост, направления получают его по
/// каналу (диспетч не ждёт ни резолв, ни цикл).
fn dispatch_loop(
    client: &mut IpcClient,
    host: &RuntimeHost,
    ntp_sink: &std::sync::mpsc::Sender<NtpSettings>,
    provider_sink: Option<&ProviderApplySink>,
    tun_direction: &TunDirectionHandle,
) -> ExitCode {
    loop {
        match client.next_server_message() {
            Ok(ServerMessage::Command {
                correlation_id,
                method,
                params,
            }) => {
                let graceful = method == methods::CORE_SHUTDOWN;
                let result = dispatch_command(host, &method, &params, Some(tun_direction));
                // NTP-направление (12-6b): после УСПЕШНОГО синх-пуша
                // — извлечение настроек и отправка владельцу.
                //KANAL-мгновенный: резолв НЕ блокирует диспетч
                // (дедлайн `issue_command` 5 с на стороне службы).
                // Провайдер-направление (12-9b): тот же триггер —
                // применённый документ уходит владельцу цикла.
                // TUN-направление (12-12-iv): тот же триггер —
                // применённый документ уходит владельцу сессии
                // (конфиг-гейты решает направление — воркер жив).
                if method == CORE_CONFIG_SYNC_METHOD && result.is_ok() {
                    forward_ntp_settings(host, ntp_sink);
                    forward_provider_document(host, provider_sink);
                    forward_tun_document(host, tun_direction);
                }
                let answer = match result {
                    Ok(value) => ClientMessage::command_result_ok(correlation_id, value),
                    Err(error) => ClientMessage::command_result_err(correlation_id, error),
                };
                // The answer goes out BEFORE any exit: the service must
                // observe the `core.shutdown` result, not a bare drop.
                if client.send(&answer).is_err() {
                    eprintln!("aeris-core: service mode lost endpoint B while answering {method}");
                    return ExitCode::FAILURE;
                }
                if graceful {
                    return ExitCode::SUCCESS;
                }
            }
            // The worker issues no beats; a Pong means the service
            // answered a frame it never received — ignore defensively.
            Ok(ServerMessage::Pong { .. }) => {}
            // Any other server frame (Result/Event/HelloOk/HelloReject)
            // after registration is a protocol violation on this channel
            // (contract §5.1 — the worker answers commands with
            // CommandResult only); the session ends either way.
            Ok(_) => {
                eprintln!(
                    "aeris-core: service mode protocol violation on endpoint B; the session ends"
                );
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("aeris-core: service mode endpoint B session ended: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
}

/// The NTP direction feed (12-6b): the applied document → the typed
/// settings → the owner thread. A factory failure is STRUCTURAL
/// diagnostics only (field paths, never values — the envelope
/// discipline): the snapshot already landed, the NTP direction drifts
/// until the next change. The send failure is the closed channel (the
/// worker exit races the last answer) — never the answer's failure.
fn forward_ntp_settings(host: &RuntimeHost, sink: &std::sync::mpsc::Sender<NtpSettings>) {
    let Some(document) = host.document() else {
        // До первого успешного пуша настроек нет (честно).
        return;
    };
    forward_ntp_settings_from(&document, sink);
}

/// The document-side seam (the factory failure path is reachable in
/// tests: the host never lets a gate-failing document through, but
/// the seam tests the extraction contract directly).
fn forward_ntp_settings_from(
    document: &aeris_config::ConfigDocument,
    sink: &std::sync::mpsc::Sender<NtpSettings>,
) {
    match NtpSettings::from_document(document) {
        Ok(settings) => {
            let _ = sink.send(settings);
        }
        Err(error) => {
            eprintln!("aeris-core: ntp settings extraction failed: {error}");
        }
    }
}

/// The provider cycle direction feed (12-9b): the applied generation →
/// the owner thread (ReCreate per generation). The direction absent
/// (home NOT derivable — the honest skip) or no snapshot applied yet →
/// the feed stays silent. The send failure is the closed channel (the
/// worker exit races the last answer) — never the answer's failure
/// (the 12-6b precedent). 5б: канал несёт [`AppliedSnapshot`] —
/// документ + ОБЩИЙ реестр пулов генерации (фетч-шов консумирует пул
/// ноды из ТОГО ЖЕ реестра, что TUN-направление — решения владельца
/// 01.01 узлы 5/6).
fn forward_provider_document(host: &RuntimeHost, sink: Option<&ProviderApplySink>) {
    let Some(sink) = sink else {
        // Направление отсутствует (честный пропуск — воркер
        // продолжается без цикла провайдеров).
        return;
    };
    let Some(snapshot) = host.snapshot() else {
        // До первого успешного пуша снимка нет (честно).
        return;
    };
    let _ = sink.send(snapshot);
}

/// The TUN session direction feed (12-12-iv): the applied generation →
/// the direction owner thread (ReCreate per generation; the config
/// gates — tun-секция/`enable` — решает САМО направление: документ без
/// tun-секции не поднимает сессию, воркер жив). No snapshot applied
/// yet → the feed stays silent. The send failure is the closed channel
/// (the worker exit races the last answer) — never the answer's
/// failure (the 12-6b precedent). 5б: пейлоад — [`AppliedSnapshot`]
/// (документ + ОБЩИЙ реестр пулов генерации — одна генерация = один
/// реестр для TUN- и провайдер-направлений).
fn forward_tun_document(host: &RuntimeHost, direction: &TunDirectionHandle) {
    let Some(snapshot) = host.snapshot() else {
        // До первого успешного пуша снимка нет (честно).
        return;
    };
    direction.push(snapshot);
}

/// The worker's documented command subset (the contract §4/§8
/// discipline: nothing outside this list executes — `UnknownMethod`).
/// `core.ping`/`status.get`/`core.shutdown` take no params;
/// `wg.status` takes an empty object (AUD-T7-06 — strict, like the
/// standalone branch) and answers the honest empty legs list;
/// `core.config.sync` carries `{ generation, config }` (12-6a).
fn dispatch_command(
    host: &RuntimeHost,
    method: &str,
    params: &serde_json::Value,
    tun: Option<&TunDirectionHandle>,
) -> Result<serde_json::Value, IpcError> {
    match method {
        methods::CORE_PING => Ok(serde_json::json!({
            "time_utc": rfc3339_utc(unix_secs_now()),
        })),
        methods::STATUS_GET => Ok(worker_status(tun)),
        methods::WG_STATUS => {
            // AUD-T7-06: A маршрутизирует `wg.status` на B наравне с
            // lifecycle-методами (контракт §8.1 — шов рантайма
            // `RuntimeStatus::wg_legs` беззначенно пуст до живой
            // проводки 12-17-iv); честный ответ — ПУСТОЙ список ног,
            // никогда не выдуманное состояние. Params — строго пустой
            // объект (паритет standalone-ветки `dispatch::wg_status`:
            // A пересылает params как есть, строгость — на исполнителе).
            let obj = params.as_object().ok_or_else(|| {
                IpcError::new(
                    ErrorCode::InvalidParams,
                    "wg.status: params must be an object",
                )
            })?;
            if !obj.is_empty() {
                return Err(IpcError::new(
                    ErrorCode::InvalidParams,
                    "wg.status: unknown parameter",
                ));
            }
            Ok(serde_json::json!({ "legs": [] }))
        }
        CORE_CONFIG_SYNC_METHOD => {
            let generation = params
                .get("generation")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "core.config.sync: generation must be an integer",
                    )
                })?;
            let config = params
                .get("config")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "core.config.sync: config must be a string",
                    )
                })?;
            // Fail-closed standalone (the `runtime_host` precedent): the
            // parse + gate errors carry field paths only — never profile
            // values (the DIAGNOSTICS discipline, safe for the envelope).
            host.apply_config(generation, config)
                .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
            Ok(serde_json::json!({ "applied_generation": generation }))
        }
        methods::CORE_SHUTDOWN => Ok(serde_json::json!({})),
        _ => Err(IpcError::new(
            ErrorCode::UnknownMethod,
            format!("the service-mode worker does not execute {method}"),
        )),
    }
}

/// The worker's honest lifecycle identity: the modules report what
/// the worker ACTUALLY owns — never fabricated states. The LIVE TUN
/// session direction (12-12-iv) flips `vpn`/`transport`/`dns`/`tun`
/// to `running` WHILE the session loop executes (the components are
/// really alive inside it); the DPI plane (12-13) reports its OWN
/// honest state (independent component — AGENTS §2): `running`
/// while the ZAPRET engine executes, `failed` when the plane
/// refused (delivery/engine), `unavailable` when no module was
/// installed (no `zapret:` section — kill-switch precedent). No
/// direction (тестовая форма) / no session — every module
/// `unavailable`. `service.hosted` is `true` (the worker runs under
/// the hosted service). The config block stays absent: the pushed
/// snapshot lives in the `RuntimeHost` (12-6a) and the status wire
/// shape is unchanged (PROJECT decision 4 — observability without a
/// contract change).
fn worker_status(tun: Option<&TunDirectionHandle>) -> serde_json::Value {
    let session_alive = tun.is_some_and(TunDirectionHandle::session_running);
    let dpi_running = tun.is_some_and(TunDirectionHandle::dpi_running);
    let dpi_failed = tun.is_some_and(TunDirectionHandle::dpi_failed);
    // AUD-T2-15: DNS-признаки НЕЗАВИСИМЫ от сессии TUN (AGENTS §2 —
    // DNS имеет собственный lifecycle; ARCHITECTURE:61 — DNS работает
    // при отключённом VPN): направление читает их из DNS-ячеек, не
    // из сессионных.
    let dns_running = tun.is_some_and(TunDirectionHandle::dns_running);
    let dns_stopped = tun.is_some_and(TunDirectionHandle::dns_stopped);
    worker_status_with_session(
        session_alive,
        dpi_running,
        dpi_failed,
        dns_running,
        dns_stopped,
    )
}

/// The pure status mapping (тестируемая серцевина): сессия живёт →
/// `vpn`/`transport`/`tun` — `running`; DPI — НЕЗАВИСИМЫЙ
/// признак (12-13): `running` (движок исполняется) / `failed`
/// (plane отказал) / `unavailable` (модуль не ставился); DNS —
/// НЕЗАВИСИМЫЙ признак (AUD-T2-15, AGENTS §2): `running`
/// (машина поколения живёт, `dns.enable` ВКЛ) / `stopped` (машина
/// собрана, гейт ВЫКЛ — AUD-T2-04) / `unavailable` (машины в
/// поколении нет); иначе — `unavailable`.
fn worker_status_with_session(
    session_alive: bool,
    dpi_running: bool,
    dpi_failed: bool,
    dns_running: bool,
    dns_stopped: bool,
) -> serde_json::Value {
    let unavailable = RuntimeModuleState::Unavailable.as_str();
    let session_state = if session_alive {
        RuntimeModuleState::Running.as_str()
    } else {
        unavailable
    };
    let dpi_state = if dpi_running {
        RuntimeModuleState::Running.as_str()
    } else if dpi_failed {
        RuntimeModuleState::Failed.as_str()
    } else {
        unavailable
    };
    // AUD-T2-15: DNS НЕ маппится от сессии — собственный lifecycle
    // (Always On: сессия может быть мертва, DNS — running).
    let dns_state = if dns_running {
        RuntimeModuleState::Running.as_str()
    } else if dns_stopped {
        RuntimeModuleState::Stopped.as_str()
    } else {
        unavailable
    };
    serde_json::json!({
        "mode": "service",
        "core": {
            "version": env!("CARGO_PKG_VERSION"),
            "core_version": env!("CARGO_PKG_VERSION"),
            "instance_id": instance_id(),
        },
        "modules": {
            "vpn": session_state,
            "transport": session_state,
            "dns": dns_state,
            "dpi": dpi_state,
            "tun": session_state,
        },
        "service": { "hosted": true },
    })
}

/// A per-run worker instance id (the `core_channel` shape: pid-nanos —
/// diagnostics only, never an identity boundary).
fn instance_id() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    )
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_ipc::core_channel::{CoreChannelOptions, CoreChannelServer};
    use aeris_ipc::winpipe::test_api_dacl_sddl;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    static PIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Unique pipe name per test (parallel-safe loopback; the prefix
    /// differs from the `core_channel` tests' — different binaries, but
    /// the discipline keeps names distinct everywhere).
    fn test_pipe_name() -> String {
        let n = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\aeris.core.test.w{n}")
    }

    #[test]
    fn ping_answers_the_endpoint_a_wire_shape() {
        let value = dispatch_command(
            &RuntimeHost::new(),
            methods::CORE_PING,
            &serde_json::json!({}),
            None,
        )
        .expect("ping");
        let time = value
            .get("time_utc")
            .and_then(|value| value.as_str())
            .expect("time_utc");
        // RFC 3339 UTC shape (YYYY-MM-DDTHH:MM:SSZ) — the same source
        // formats the endpoint-A answers (one wire shape, §4).
        assert_eq!(time.len(), 20, "{time}");
        assert!(time.ends_with('Z'), "{time}");
        assert_eq!(&time[4..5], "-", "{time}");
        assert_eq!(&time[10..11], "T", "{time}");
    }

    #[test]
    fn status_reports_honest_unavailable_modules_and_hosting() {
        // Без живой сессии и без DNS-машины (тестовая форма:
        // направления нет) — все модули честно `unavailable`.
        let value = worker_status_with_session(false, false, false, false, false);
        assert_eq!(value["mode"], serde_json::json!("service"));
        for module in ["vpn", "transport", "dns", "dpi", "tun"] {
            assert_eq!(
                value["modules"][module],
                serde_json::json!("unavailable"),
                "{module}"
            );
        }
        assert_eq!(value["service"]["hosted"], serde_json::json!(true));
        // The config block stays the service's surface — the worker
        // never fabricates generation/profile state.
        assert!(value.get("config").is_none());
        // The instance id carries the worker pid shape.
        assert!(
            value["core"]["instance_id"]
                .as_str()
                .is_some_and(|id| id.starts_with(&format!("{}-", std::process::id()))),
            "{:?}",
            value["core"]["instance_id"]
        );
    }

    /// Сессия живёт (признак направления) → `vpn`/`transport`/`tun` —
    /// `running`; DPI — НЕЗАВИСИМЫЙ признак (12-13): без модуля
    /// честно `unavailable`; DNS — НЕЗАВИСИМЫЙ (AUD-T2-15): машины в
    /// поколении нет — честно `unavailable` (НЕ «running» от сессии).
    #[test]
    fn status_reports_running_while_the_session_lives() {
        let value = worker_status_with_session(true, false, false, false, false);
        for module in ["vpn", "transport", "tun"] {
            assert_eq!(
                value["modules"][module],
                serde_json::json!("running"),
                "{module}"
            );
        }
        assert_eq!(value["modules"]["dpi"], serde_json::json!("unavailable"));
        assert_eq!(value["modules"]["dns"], serde_json::json!("unavailable"));
        // Форма wire НЕ меняется (PROJECT решение 4).
        assert_eq!(value["mode"], serde_json::json!("service"));
        assert!(value.get("config").is_none());
    }

    /// DPI-признак НЕЗАВИСИМ (срез 12-13, AGENTS §2): движок
    /// исполняется → `dpi` — `running` НЕЗАВИСИМО от сессии;
    /// отказ plane → `failed`; сессия при этом живёт.
    #[test]
    fn status_reports_the_dpi_plane_independently() {
        // Движок исполняется.
        let value = worker_status_with_session(true, true, false, false, false);
        assert_eq!(value["modules"]["dpi"], serde_json::json!("running"));
        assert_eq!(value["modules"]["vpn"], serde_json::json!("running"));
        // Plane отказал (доставка/движок) — честно `failed`,
        // сессия продолжается.
        let value = worker_status_with_session(true, false, true, false, false);
        assert_eq!(value["modules"]["dpi"], serde_json::json!("failed"));
        assert_eq!(value["modules"]["vpn"], serde_json::json!("running"));
        // Форма wire НЕ меняется (PROJECT решение 4).
        assert!(value.get("config").is_none());
    }

    /// AUD-T2-15 (AGENTS §2 — DNS имеет собственный lifecycle;
    /// ARCHITECTURE:61 — DNS Always On): DNS-признаки НЕЗАВИСИМЫ от
    /// сессии TUN — сессия мертва, DNS-машина живёт → `running`;
    /// гейт `dns.enable` выключен → честно `stopped`.
    #[test]
    fn status_reports_the_dns_direction_independently() {
        // Always On: сессии нет — DNS работает.
        let value = worker_status_with_session(false, false, false, true, false);
        assert_eq!(value["modules"]["dns"], serde_json::json!("running"));
        assert_eq!(
            value["modules"]["vpn"],
            serde_json::json!("unavailable"),
            "сессия при этом мертва"
        );
        // SERVICE-гейт `dns.enable` выключен (AUD-T2-04) — честно
        // `stopped`, НЕ `unavailable` (машина собрана).
        let value = worker_status_with_session(true, false, false, false, true);
        assert_eq!(value["modules"]["dns"], serde_json::json!("stopped"));
        // Сессия живёт + DNS-машина работает — оба признака живы.
        let value = worker_status_with_session(true, false, false, true, false);
        assert_eq!(value["modules"]["dns"], serde_json::json!("running"));
        assert_eq!(value["modules"]["vpn"], serde_json::json!("running"));
    }

    #[test]
    fn shutdown_answers_empty_and_foreign_methods_reject() {
        let host = RuntimeHost::new();
        assert_eq!(
            dispatch_command(&host, methods::CORE_SHUTDOWN, &serde_json::json!({}), None)
                .expect("shutdown"),
            serde_json::json!({})
        );
        // A lifecycle-allowlisted method outside the worker subset
        // (config owns the service's A-side surface, 12-3b-ii) and a
        // truly foreign method both reject identically.
        for method in ["config.test", "no.such.method"] {
            let error = dispatch_command(&host, method, &serde_json::json!({}), None)
                .expect_err("must reject");
            assert_eq!(error.code, ErrorCode::UnknownMethod, "{method}");
        }
    }

    /// AUD-T7-06: A пересылает `wg.status` на B — воркер исполняет
    /// метод и отвечает ЧЕСТНЫМ пустым списком ног (шов рантайма
    /// беззначенно пуст до живой проводки 12-17-iv — контракт §8.1),
    /// НЕ `UnknownMethod`. Params — строго пустой объект (паритет
    /// standalone-ветки `dispatch::wg_status`).
    #[test]
    fn wg_status_answers_the_honest_empty_legs_list() {
        let host = RuntimeHost::new();
        assert_eq!(
            dispatch_command(&host, methods::WG_STATUS, &serde_json::json!({}), None)
                .expect("wg.status"),
            serde_json::json!({ "legs": [] })
        );
        // Строгая форма params: не-объект или любое поле —
        // InvalidParams (как standalone-ветка).
        for params in [
            serde_json::json!(null),
            serde_json::json!(5),
            serde_json::json!({ "legs": [] }),
        ] {
            let error = dispatch_command(&host, methods::WG_STATUS, &params, None)
                .expect_err("bad params reject");
            assert_eq!(error.code, ErrorCode::InvalidParams, "{params}");
        }
    }

    #[test]
    fn config_sync_applies_the_snapshot_and_reports_the_generation() {
        // 12-6a: the pushed snapshot lands in the host; the answer
        // carries the applied generation (the wire shape).
        let host = RuntimeHost::new();
        let value = dispatch_command(
            &host,
            CORE_CONFIG_SYNC_METHOD,
            &serde_json::json!({
                "generation": 7,
                "config": "mode: rule\nmixed-port: 7890\n",
            }),
            None,
        )
        .expect("sync");
        assert_eq!(value, serde_json::json!({ "applied_generation": 7 }));
        assert_eq!(host.applied_generation(), Some(7));
    }

    #[test]
    fn config_sync_rejects_bad_shapes_and_broken_documents() {
        let host = RuntimeHost::new();
        // Missing/wrong-typed fields → InvalidParams (stable code).
        for params in [
            serde_json::json!({ "config": "mode: rule\nmixed-port: 7890\n" }),
            serde_json::json!({ "generation": 1 }),
            serde_json::json!({ "generation": "1", "config": "mode: rule\n" }),
            serde_json::json!({ "generation": 1, "config": 5 }),
        ] {
            let error = dispatch_command(&host, CORE_CONFIG_SYNC_METHOD, &params, None)
                .expect_err("bad shape rejects");
            assert_eq!(error.code, ErrorCode::InvalidParams, "{params}");
        }
        // A parseable-but-broken document fails the parse/gate — the
        // diagnostics stay value-free (the envelope discipline) and the
        // owner state stays empty.
        let error = dispatch_command(
            &host,
            CORE_CONFIG_SYNC_METHOD,
            &serde_json::json!({ "generation": 2, "config": "mode: rule\nproxies: [\n" }),
            None,
        )
        .expect_err("broken document rejects");
        assert_eq!(error.code, ErrorCode::InvalidParams);
        assert_eq!(host.applied_generation(), None);
    }

    #[test]
    fn forward_extracts_the_enabled_settings() {
        // 12-6b: включённый документ → настройки приходят владельцу.
        let host = RuntimeHost::new();
        host.apply_config(
            1,
            "mode: rule\nntp:\n  enable: true\n  server: time.example\n  interval: 60\n",
        )
        .expect("apply");
        let (sender, receiver) = std::sync::mpsc::channel();
        forward_ntp_settings(&host, &sender);
        let settings = receiver.recv().expect("the owner receives the settings");
        assert!(settings.enable);
        assert_eq!(settings.server, "time.example");
        assert_eq!(settings.interval_minutes, 60);
    }

    #[test]
    fn forward_without_a_document_sends_nothing() {
        // До первого успешного пуша шов молчит (честно: настроек нет).
        let host = RuntimeHost::new();
        let (sender, receiver) = std::sync::mpsc::channel();
        forward_ntp_settings(&host, &sender);
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn forward_without_the_section_defaults_disabled() {
        // Секция `ntp:` отсутствует → дефолты фабрики (выключено —
        // владелец не спавнит службу; паритет отсутствующей секции).
        let host = RuntimeHost::new();
        host.apply_config(1, "mode: rule\n").expect("apply");
        let (sender, receiver) = std::sync::mpsc::channel();
        forward_ntp_settings(&host, &sender);
        let settings = receiver.recv().expect("the owner receives the defaults");
        assert!(!settings.enable);
    }

    #[test]
    fn forward_factory_failure_sends_nothing() {
        // Провал фабрики → структурная диагностика, БЕЗ отправки
        // (снимок уже лёг — направление дрейфует до следующего
        // изменения). Через шов-приёмник: документ, НЕ пропустивший
        // структурный гейт (в хосте такая форма невозможна — формы
        // гейта и фабрики совпадают, дисциплина ntp_hub; шов
        // тестирует контракт извлечения напрямую).
        let document =
            aeris_config::ConfigDocument::parse("mode: rule\nntp:\n  enable: 1\n".to_owned())
                .expect("parse");
        let (sender, receiver) = std::sync::mpsc::channel();
        forward_ntp_settings_from(&document, &sender);
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn forward_tun_document_pushes_without_stalling() {
        // 12-12-iv: фид — канал, не работа (диспетч НЕ ждёт сессию).
        // Документ БЕЗ tun-секции: сессия-поток честно скапится на
        // конфиг-гейте (ДО OS-эффектов — офлайн-безопасно); фид
        // пушит и не блокируется. 5б: фид несёт снимок-генерацию
        // (документ + реестр) — через НАСТОЯЩИЙ `forward_tun_document`.
        let host = RuntimeHost::new();
        host.apply_config(1, "mode: rule\n").expect("apply");
        let (handle, owner, dns_owner) = crate::tun_direction::spawn_tun_direction(None);
        forward_tun_document(&host, &handle);
        // Направление живёт; состояние честно IDLE (сессии нет).
        assert!(!handle.session_running());
        drop(handle);
        let _ = owner.join();
        // AUD-T2-15: контрольный владелец DNS завершается закрытием
        // канала (все sender-ы дропнуты — ручка и директор).
        let _ = dns_owner.join();
    }

    #[test]
    fn forward_provider_document_sends_the_applied_snapshot() {
        // 12-9b: применённая генерация уходит владельцу цикла
        // провайдеров (тот же триггер, что и NTP — успешный синх-
        // пуш). 5б: пейлоад — снимок (документ + ОБЩИЙ реестр
        // пулов генерации — тот же `Arc`, что у TUN-направления).
        let host = RuntimeHost::new();
        host.apply_config(1, "mode: rule\n").expect("apply");
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        forward_provider_document(&host, Some(&sender));
        let snapshot = receiver
            .try_recv()
            .expect("the owner receives the snapshot");
        // Тот же неизменяемый снимок (Arc — без копирования):
        // документ И реестр — тот же экземпляр, что у хоста.
        let applied = host.snapshot().expect("applied");
        assert!(std::sync::Arc::ptr_eq(
            &snapshot.document,
            &applied.document
        ));
        assert!(std::sync::Arc::ptr_eq(&snapshot.pools, &applied.pools));
    }

    #[test]
    fn forward_provider_direction_skips_honestly() {
        // Направление отсутствует (home НЕ выводим — честный пропуск)
        // ИЛИ документ ещё не применён → шов молчит (дисциплина
        // forward_without_a_document_sends_nothing, 12-6b).
        let host = RuntimeHost::new();
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        forward_provider_document(&host, None);
        forward_provider_document(&host, Some(&sender));
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn worker_round_trip_over_a_real_endpoint_b() {
        let pipe_name = test_pipe_name();
        let server = CoreChannelServer::start(
            CoreChannelOptions::new()
                .with_pipe_name(pipe_name.clone())
                .with_sddl(test_api_dacl_sddl()),
        )
        .expect("start");
        let worker_pipe = pipe_name.clone();
        let worker = std::thread::spawn(move || run_on(&worker_pipe));

        // Registration: the worker presents the negotiated version (§7).
        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        let registration = server.registration().expect("registered");
        assert!(
            registration.worker_id.starts_with("pid:"),
            "{}",
            registration.worker_id
        );
        assert_eq!(registration.contract_version, 1);

        // The documented subset answers over the real channel.
        let ping = server
            .issue_command(
                methods::CORE_PING,
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .expect("ping");
        assert!(ping.get("time_utc").is_some(), "{ping}");
        let status = server
            .issue_command(
                methods::STATUS_GET,
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .expect("status");
        assert_eq!(status["service"]["hosted"], serde_json::json!(true));
        assert_eq!(status["modules"]["vpn"], serde_json::json!("unavailable"));

        // The config push (12-6a): the documented snapshot lands over
        // the REAL endpoint B; the answer carries the generation.
        let synced = server
            .issue_command(
                CORE_CONFIG_SYNC_METHOD,
                serde_json::json!({
                    "generation": 42,
                    "config": "mode: rule\nmixed-port: 7891\n",
                }),
                Duration::from_secs(5),
            )
            .expect("config sync");
        assert_eq!(synced, serde_json::json!({ "applied_generation": 42 }));

        // Foreign methods reject with the stable code.
        let unknown = server
            .issue_command(
                "no.such.method",
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .expect_err("unknown method");
        assert_eq!(unknown.code, ErrorCode::UnknownMethod);

        // Shutdown: the answer is delivered, then the worker exits 0.
        let shutdown = server
            .issue_command(
                methods::CORE_SHUTDOWN,
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .expect("shutdown");
        assert_eq!(shutdown, serde_json::json!({}));
        assert_eq!(worker.join().expect("worker join"), ExitCode::SUCCESS);
        server.shutdown();
    }
}
