//! Endpoint B — the service↔core control channel (contract §2, §4;
//! stage 12, slice 12-3b).
//!
//! Shape (skeleton, honest):
//! - the service hosts `\\.\pipe\aeris.core.v1` with a SYSTEM-only DACL
//!   (the OS enforces the trust boundary — contract §1 п.2);
//! - ONE core connection at a time (a single core instance — contract
//!   §2 «единый экземпляр ядра»); after the core disconnects the pipe
//!   instance is recreated so the supervised restart can reconnect;
//! - handshake: the core sends `Hello` (kind MUST be `Core`; versions
//!   intersect or `HelloReject`); the first command is `core.register`
//!   carrying the contract version (§7) — a mismatch is recorded
//!   ([`CoreChannelServer::version_mismatch_reason`]) for the supervisor's
//!   safe-mode wiring (slice 12-3c);
//! - after registration the service issues commands (`ServerMessage::
//!   Command`, additive v1 variant) and the core answers
//!   (`ClientMessage::CommandResult`). Commands are SERIALIZED (one
//!   in flight — ARCHITECTURE §1 «операции сериализуются»); a command
//!   that does not answer within its deadline fails with `Timeout`
//!   (skeleton limitation: no `Cancel` over B yet).
//!
//! Threading: one accept thread runs the session inline (blocking reads);
//! [`CoreChannelServer::issue_command`] writes from the caller thread
//! (overlapped I/O allows a concurrent read+write; writes are serialized
//! through a shared lock — the `ServerPipe` contract).
//!
//! Not in this slice (documented, not silently missing): core→service
//! events (the envelope has no client-direction `Event`; the skeleton
//! core emits none), `Cancel` over B, DACL re-derivation, the live
//! ELEVATED gate (12-3c).

use crate::codec;
use crate::contract::{
    CORE_REGISTER_METHOD, ClientKind, ClientMessage, ErrorCode, HelloOk, IpcError, REJECT_POLICY,
    REJECT_VERSION_MISMATCH, RunMode, SUPPORTED_CONTRACT_VERSIONS, ServerIdentity, ServerMessage,
};
use crate::winpipe::{
    ReadOutcome, ServerPipe, accept_connection, core_dacl_sddl, create_server_pipe,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Fixed pipe name of endpoint B (contract §2; a rename is a contract
/// change).
pub const CORE_PIPE_NAME: &str = r"\\.\pipe\aeris.core.v1";

/// Retry delay when the pipe instance cannot be created/accepted yet.
const RETRY_DELAY: Duration = Duration::from_millis(20);

/// Poll slice of [`CoreChannelServer::wait_registration`].
const REGISTRATION_POLL: Duration = Duration::from_millis(20);

/// How long the instance stays alive after the core disconnects, so the
/// core's final frames are not discarded (the `ServerPipe::
/// wait_for_disconnect` rationale, endpoint-A precedent).
const DISCONNECT_WAIT: Duration = Duration::from_secs(2);

/// Strict params schema of `core.register` (contract §4/§7). Unknown
/// fields are rejected (§5.1: strict-schema methods).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRegisterParams {
    /// The core's contract version; cross-checked against the version
    /// negotiated on `Hello` (§7 defence in depth).
    pub contract_version: u8,
    /// The core implementation version (diagnostics).
    pub core_version: String,
    /// Worker identity (the skeleton uses `pid:<n>`).
    pub worker_id: String,
}

/// A registered core worker (what the service may command).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreRegistration {
    pub contract_version: u8,
    pub core_version: String,
    pub worker_id: String,
    /// Version string the core presented on `Hello`.
    pub client_version: String,
}

/// Server configuration. Pipe name defaults to [`CORE_PIPE_NAME`]; the
/// DACL defaults to SYSTEM-only ([`core_dacl_sddl`]) — tests override
/// both (the loopback runner is not SYSTEM).
#[derive(Default)]
pub struct CoreChannelOptions {
    pub pipe_name: Option<String>,
    pub sddl: Option<String>,
}

impl CoreChannelOptions {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_pipe_name(mut self, pipe_name: impl Into<String>) -> Self {
        self.pipe_name = Some(pipe_name.into());
        self
    }

    #[must_use]
    pub fn with_sddl(mut self, sddl: impl Into<String>) -> Self {
        self.sddl = Some(sddl.into());
        self
    }
}

/// The in-flight command answer channel: the sender half the session
/// delivers the core's `CommandResult` through; the service-side caller
/// waits on the receiver half (slice 12-3b, endpoint B).
type AnswerSender = Sender<Result<serde_json::Value, IpcError>>;

/// State shared between the accept/session thread and command callers.
struct Shared {
    shutdown: Arc<AtomicBool>,
    /// The live core pipe (set while a session runs; `None` between
    /// disconnect and the next connect).
    current_pipe: Mutex<Option<Arc<ServerPipe>>>,
    registration: Mutex<Option<CoreRegistration>>,
    mismatch_reason: Mutex<Option<String>>,
    /// In-flight command responder (serialized commands — one entry).
    pending: Mutex<Option<(u64, AnswerSender)>>,
    correlation: AtomicU64,
    /// Serializes `write_frame` calls (session replies + issued commands).
    write_lock: Mutex<()>,
    instance_id: String,
}

/// A running endpoint-B server. Dropping it signals shutdown; the accept
/// thread is detached (the IpcServer precedent) and ends at the next
/// shutdown check.
pub struct CoreChannelServer {
    shared: Arc<Shared>,
    pipe_name: String,
}

impl CoreChannelServer {
    /// Starts the endpoint-B host. Validates that the pipe can be created
    /// with the DACL up front (clear errors instead of spinning threads).
    pub fn start(options: CoreChannelOptions) -> Result<Self, IpcError> {
        let pipe_name = options
            .pipe_name
            .clone()
            .unwrap_or_else(|| CORE_PIPE_NAME.to_owned());
        let sddl = options.sddl.unwrap_or_else(core_dacl_sddl);
        let probe = create_server_pipe(&pipe_name, &sddl, 1)?;
        drop(probe);

        let shutdown = Arc::new(AtomicBool::new(false));
        let instance_id = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let shared = Arc::new(Shared {
            shutdown: Arc::clone(&shutdown),
            current_pipe: Mutex::new(None),
            registration: Mutex::new(None),
            mismatch_reason: Mutex::new(None),
            pending: Mutex::new(None),
            correlation: AtomicU64::new(0),
            write_lock: Mutex::new(()),
            instance_id,
        });

        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn({
                let shared = Arc::clone(&shared);
                let accept_name = pipe_name.clone();
                move || accept_loop(accept_name, sddl, shared)
            })
            .map_err(|_| IpcError::new(ErrorCode::Internal, "cannot start accept thread"))?;
        // The accept thread is detached: it ends on shutdown (checked
        // between instances) or when the session's blocking read resolves.
        drop(handle);

        Ok(Self { shared, pipe_name })
    }

    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// The registered core worker, if any (cleared on disconnect).
    pub fn registration(&self) -> Option<CoreRegistration> {
        lock(&self.shared.registration).clone()
    }

    /// The §7 version-incompatibility reason, if a core was rejected.
    pub fn version_mismatch_reason(&self) -> Option<String> {
        lock(&self.shared.mismatch_reason).clone()
    }

    /// Waits up to `timeout` for a registration OR a recorded mismatch
    /// (whichever lands first; `None` = the timeout expired).
    pub fn wait_registration(&self, timeout: Duration) -> Option<()> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.shared.shutdown.load(Ordering::Relaxed) {
                return None;
            }
            if self.registration().is_some() || self.version_mismatch_reason().is_some() {
                return Some(());
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(REGISTRATION_POLL);
        }
    }

    /// Issues one command to the registered core and waits for its answer.
    ///
    /// Errors: `Internal` (no registered core), `Io` (write/disconnect),
    /// `Timeout` (the core did not answer in time — skeleton limitation:
    /// the session survives), or the core's own error envelope.
    pub fn issue_command(
        &self,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, IpcError> {
        if self.registration().is_none() {
            return Err(IpcError::new(
                ErrorCode::Internal,
                "no registered core worker on endpoint B",
            ));
        }
        let pipe = {
            let guard = lock(&self.shared.current_pipe);
            Arc::clone(
                guard
                    .as_ref()
                    .ok_or_else(|| IpcError::new(ErrorCode::Io, "core connection is gone"))?,
            )
        };
        let correlation_id = self.shared.correlation.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel();
        {
            let mut guard = lock(&self.shared.pending);
            if guard.is_some() {
                // Serialized commands (ARCHITECTURE §1): one in flight.
                return Err(IpcError::new(
                    ErrorCode::RateLimited,
                    "a command is already in flight on endpoint B",
                ));
            }
            *guard = Some((correlation_id, tx));
        }
        let frame = codec::encode_frame(&ServerMessage::command(correlation_id, method, params))?;
        let write = {
            let _guard = lock(&self.shared.write_lock);
            pipe.write_frame(&frame)
        };
        if let Err(error) = write {
            self.take_pending(correlation_id);
            return Err(error);
        }
        match rx.recv_timeout(timeout) {
            Ok(result) => {
                self.take_pending(correlation_id);
                result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.take_pending(correlation_id);
                Err(IpcError::new(
                    ErrorCode::Timeout,
                    "the core worker did not answer the command in time",
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.take_pending(correlation_id);
                Err(IpcError::new(
                    ErrorCode::Io,
                    "the core session ended before answering",
                ))
            }
        }
    }

    fn take_pending(&self, correlation_id: u64) {
        let mut guard = lock(&self.shared.pending);
        // Clear only while the slot still holds OUR command (a completed
        // answer already took it; a different id would be a newer cycle).
        if matches!(guard.as_ref(), Some((id, _)) if *id == correlation_id) {
            *guard = None;
        }
    }

    /// Signals a graceful shutdown: no new sessions; the current session
    /// ends immediately (the pending overlapped read is cancelled — the
    /// core observes the disconnect).
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Relaxed);
        if let Some(pipe) = lock(&self.shared.current_pipe).as_ref() {
            pipe.request_close();
            pipe.cancel_io();
        }
    }
}

impl Drop for CoreChannelServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The lifecycle-forwarding seam (slice 12-3b-ii): endpoint B IS the
/// forwarder in service mode — `IpcServer` routes the §8.1 lifecycle
/// methods (`core.ping`/`status.get`/`core.shutdown`) through
/// [`CoreChannelServer::issue_command`]. The capability gates ran
/// BEFORE dispatch (contract §1 п.4 — no bypass on the forwarding
/// path); the command deadline is bounded by the caller (`Timeout`).
impl crate::dispatch::CoreForward for CoreChannelServer {
    fn forward(
        &self,
        method: &str,
        params: &serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, IpcError> {
        self.issue_command(method, params.clone(), timeout)
    }
}

/// Lock helper with poison recovery (the state machines are the truth,
/// never the lock — the core_root/ipc_status precedent).
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn accept_loop(name: String, sddl: String, shared: Arc<Shared>) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        let pipe = match create_server_pipe(&name, &sddl, 1) {
            Ok(pipe) => pipe,
            Err(_) => {
                std::thread::sleep(RETRY_DELAY);
                continue;
            }
        };
        if accept_connection(&pipe, &shared.shutdown).is_err() {
            std::thread::sleep(RETRY_DELAY);
            continue;
        }
        let pipe = Arc::new(pipe);
        *lock(&shared.current_pipe) = Some(Arc::clone(&pipe));
        // The session runs INLINE on the accept thread (one core at a
        // time): no per-session spawn, no handle juggling.
        run_session(&pipe, &shared);
        *lock(&shared.current_pipe) = None;
        // Clear the registration so `registration()` reflects reality
        // between core runs (the supervisor reads it after the loop).
        *lock(&shared.registration) = None;
    }
}

/// One core connection: handshake → register → command loop.
fn run_session(pipe: &ServerPipe, shared: &Shared) {
    // Phase 1: handshake (§6: the first frame must be Hello).
    let frame = match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => bytes,
        _ => return,
    };
    let message: ClientMessage = match codec::decode_frame(&frame) {
        Ok(message) => message,
        Err(_) => return,
    };
    let ClientMessage::Hello { hello } = message else {
        return; // any other first frame: the session ends (§6).
    };
    if hello.client.kind != ClientKind::Core {
        // Endpoint B is the core channel (§4): any other identity is a
        // policy rejection (the OS DACL already narrows it to SYSTEM).
        answer_and_end(
            pipe,
            shared,
            &ServerMessage::HelloReject(crate::contract::HelloReject {
                reason: REJECT_POLICY.to_owned(),
            }),
        );
        return;
    }
    let common = hello
        .contract_versions
        .iter()
        .copied()
        .filter(|version| SUPPORTED_CONTRACT_VERSIONS.contains(version))
        .max();
    let Some(contract_version) = common else {
        answer_and_end(
            pipe,
            shared,
            &ServerMessage::HelloReject(crate::contract::HelloReject {
                reason: REJECT_VERSION_MISMATCH.to_owned(),
            }),
        );
        *lock(&shared.mismatch_reason) = Some(format!(
            "endpoint B handshake: the core offers {:?}, supported {:?}",
            hello.contract_versions, SUPPORTED_CONTRACT_VERSIONS
        ));
        return;
    };
    let hello_ok = ServerMessage::HelloOk(HelloOk {
        contract_version,
        server: ServerIdentity {
            kind: ClientKind::Service,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            // The core's implementation version arrives with `core.register`;
            // the Hello-time value is what the core presented.
            core_version: hello.client.version.clone(),
            mode: RunMode::Service,
            instance_id: shared.instance_id.clone(),
        },
        granted_capabilities: vec![],
        streams: vec![],
    });
    if write_message(pipe, shared, &hello_ok).is_err() {
        return;
    }

    // Phase 2: the first command is `core.register` (§4, §7).
    let frame = match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => bytes,
        _ => return,
    };
    let message: ClientMessage = match codec::decode_frame(&frame) {
        Ok(message) => message,
        Err(_) => return,
    };
    let ClientMessage::Invoke {
        correlation_id,
        method,
        params,
    } = message
    else {
        return; // anything else before registration ends the session.
    };
    if method != CORE_REGISTER_METHOD {
        answer_and_end(
            pipe,
            shared,
            &ServerMessage::result_err(
                correlation_id,
                IpcError::new(
                    ErrorCode::Protocol,
                    "core.register must be the first command",
                ),
            ),
        );
        return;
    }
    let register: CoreRegisterParams = match serde_json::from_value(params) {
        Ok(register) => register,
        Err(_) => {
            answer_and_end(
                pipe,
                shared,
                &ServerMessage::result_err(
                    correlation_id,
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "core.register params are malformed",
                    ),
                ),
            );
            return;
        }
    };
    if register.contract_version != contract_version {
        // §7: the version cross-check fails — record the reason (the
        // supervisor's safe-mode wiring reads it in 12-3c) and end.
        answer_and_end(
            pipe,
            shared,
            &ServerMessage::result_err(
                correlation_id,
                IpcError::new(
                    ErrorCode::Protocol,
                    "core.register contract version does not match the handshake",
                ),
            ),
        );
        *lock(&shared.mismatch_reason) = Some(format!(
            "endpoint B core.register: contract version {} vs negotiated {}",
            register.contract_version, contract_version
        ));
        return;
    }
    // A successful registration clears any earlier mismatch reason:
    // the surface reflects the LATEST session outcome (the supervisor's
    // 12-3c safe-mode wiring reads it per restart cycle).
    *lock(&shared.mismatch_reason) = None;
    let registration = CoreRegistration {
        contract_version: register.contract_version,
        core_version: register.core_version,
        worker_id: register.worker_id,
        client_version: hello.client.version.clone(),
    };
    *lock(&shared.registration) = Some(registration);
    if write_message(
        pipe,
        shared,
        &ServerMessage::result_ok(correlation_id, serde_json::json!({ "registered": true })),
    )
    .is_err()
    {
        return;
    }

    // Phase 3: the command loop until the core disconnects.
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        match pipe.read_frame() {
            ReadOutcome::Frame(bytes) => {
                let message: ClientMessage = match codec::decode_frame(&bytes) {
                    Ok(message) => message,
                    Err(_) => break,
                };
                match message {
                    ClientMessage::CommandResult {
                        correlation_id,
                        ok,
                        result,
                        error,
                    } => {
                        let deliver = {
                            let mut guard = lock(&shared.pending);
                            guard.take()
                        };
                        // A result for an id we did not issue (or a second
                        // one while none is in flight): drop defensively —
                        // serialized commands mean at most one answer.
                        if let Some((id, tx)) = deliver {
                            if id == correlation_id {
                                let outcome = if ok {
                                    result.map(Ok).unwrap_or_else(|| {
                                        Err(IpcError::new(
                                            ErrorCode::Protocol,
                                            "command result carries no value",
                                        ))
                                    })
                                } else {
                                    Err(error.unwrap_or_else(|| {
                                        IpcError::new(ErrorCode::Internal, "command failed")
                                    }))
                                };
                                let _ = tx.send(outcome);
                            } else {
                                // Wrong id: the waiter would hang until its
                                // timeout; fail it explicitly instead.
                                let _ = tx.send(Err(IpcError::new(
                                    ErrorCode::Protocol,
                                    "command result correlation mismatch",
                                )));
                            }
                        }
                    }
                    ClientMessage::Ping { correlation_id } => {
                        if write_message(pipe, shared, &ServerMessage::Pong { correlation_id })
                            .is_err()
                        {
                            break;
                        }
                    }
                    // Hello (duplicate), Invoke, Cancel, Subscribe,
                    // Unsubscribe (and any other frame) after registration:
                    // protocol violations on this channel (§5.1 — the core
                    // answers commands with CommandResult and beats with
                    // Ping; nothing else exists in the client direction) —
                    // the session ends.
                    _ => break,
                }
            }
            ReadOutcome::Disconnected => {
                // Let the core's final frames drain before the instance
                // dies (the endpoint-A rationale).
                pipe.wait_for_disconnect(DISCONNECT_WAIT);
                break;
            }
            ReadOutcome::Closed | ReadOutcome::Error(_) => break,
        }
    }
    // Fail any in-flight command waiter explicitly (no silent hangs).
    if let Some((_, tx)) = lock(&shared.pending).take() {
        let _ = tx.send(Err(IpcError::new(ErrorCode::Io, "the core session ended")));
    }
    pipe.request_close();
}

/// Encodes + writes one frame under the shared write lock.
fn write_message(
    pipe: &ServerPipe,
    shared: &Shared,
    message: &ServerMessage,
) -> Result<(), IpcError> {
    let frame = codec::encode_frame(message)?;
    let _guard = lock(&shared.write_lock);
    pipe.write_frame(&frame)
}

/// Writes the FINAL frame of a session and keeps the instance alive long
/// enough for the peer to read it: closing a named-pipe handle discards
/// buffered frames the client has not read yet (the endpoint-A
/// `CLIENT_DISCONNECT_WAIT` rationale, server.rs). Without this wait a
/// rejection (`HelloReject`, a `core.register` error) races the handle
/// close and the peer may observe a bare disconnect instead.
fn answer_and_end(pipe: &ServerPipe, shared: &Shared, message: &ServerMessage) {
    if write_message(pipe, shared, message).is_err() {
        return;
    }
    pipe.wait_for_disconnect(DISCONNECT_WAIT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientOptions, IpcClient};
    use crate::contract::methods;
    use crate::winpipe::test_api_dacl_sddl;
    use std::sync::atomic::AtomicUsize;

    static PIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Unique pipe name per test (parallel-safe loopback).
    fn test_options() -> CoreChannelOptions {
        let n = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        CoreChannelOptions::new()
            .with_pipe_name(format!(r"\\.\pipe\aeris.core.test.b{n}"))
            .with_sddl(test_api_dacl_sddl())
    }

    /// The core side of the handshake: connects, registers, and answers
    /// commands until the server ends the session. Returns the registration
    /// result and echoes every command method it saw.
    fn fake_core(
        pipe_name: &str,
        register_version: u8,
        seen: Arc<Mutex<Vec<String>>>,
    ) -> Result<(), IpcError> {
        let options = ClientOptions {
            kind: ClientKind::Core,
            version: "0.1.0-test".to_owned(),
            name: Some("fake-core".to_owned()),
            capabilities: vec![],
            contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
        };
        let mut client = IpcClient::connect(pipe_name, &options)?;
        client.invoke(
            CORE_REGISTER_METHOD,
            serde_json::json!({
                "contract_version": register_version,
                "core_version": "0.1.0-test",
                "worker_id": format!("pid:{}", std::process::id()),
            }),
        )?;
        // Command loop until the server closes the session.
        loop {
            match client.next_server_message() {
                Ok(ServerMessage::Command {
                    correlation_id,
                    method,
                    ..
                }) => {
                    seen.lock().expect("seen").push(method.clone());
                    let answer = client.send(&ClientMessage::command_result_ok(
                        correlation_id,
                        serde_json::json!({ "echo": method }),
                    ));
                    if answer.is_err() {
                        return Ok(());
                    }
                }
                Ok(ServerMessage::Pong { .. }) => {}
                Ok(_) => {}
                Err(_) => return Ok(()),
            }
        }
    }

    #[test]
    fn register_then_command_round_trip() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_thread = Arc::clone(&seen);
        let core = std::thread::spawn(move || fake_core(&pipe_name, 1, seen_thread));

        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        let registration = server.registration().expect("registered");
        assert_eq!(registration.contract_version, 1);
        assert_eq!(
            registration.worker_id,
            format!("pid:{}", std::process::id())
        );

        let value = server
            .issue_command(
                methods::CORE_PING,
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .expect("command");
        assert_eq!(value, serde_json::json!({ "echo": methods::CORE_PING }));
        assert_eq!(
            *seen.lock().expect("seen"),
            vec![methods::CORE_PING.to_owned()]
        );

        server.shutdown();
        let _ = core.join();
    }

    #[test]
    fn hello_with_wrong_kind_is_rejected() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        let options = ClientOptions {
            kind: ClientKind::Gui, // NOT Core: endpoint B is the core channel.
            ..ClientOptions::default()
        };
        let error = IpcClient::connect(&pipe_name, &options)
            .expect_err("a Gui client must be rejected on endpoint B");
        assert!(error.message.contains("rejected"), "{}", error.message);
        assert!(
            server
                .wait_registration(Duration::from_millis(200))
                .is_none()
        );
        assert!(server.registration().is_none());
        server.shutdown();
    }

    #[test]
    fn hello_version_mismatch_is_recorded() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        let options = ClientOptions {
            contract_versions: vec![9], // no intersection with [1].
            kind: ClientKind::Core,
            ..ClientOptions::default()
        };
        let _error = IpcClient::connect(&pipe_name, &options).expect_err("must reject");
        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        let reason = server.version_mismatch_reason().expect("reason recorded");
        assert!(reason.contains("handshake"), "{reason}");
        server.shutdown();
    }

    #[test]
    fn register_version_mismatch_is_recorded() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        // The core registers with a version that contradicts the handshake.
        let core = {
            let pipe_name = pipe_name.clone();
            std::thread::spawn(move || {
                let client_options = ClientOptions {
                    kind: ClientKind::Core,
                    ..ClientOptions::default()
                };
                let mut client = IpcClient::connect(&pipe_name, &client_options).expect("connect");
                client.invoke(
                    CORE_REGISTER_METHOD,
                    serde_json::json!({
                        "contract_version": 2, // negotiated: 1.
                        "core_version": "0.1.0-test",
                        "worker_id": "pid:test",
                    }),
                )
            })
        };
        let register_result = core.join().expect("join");
        assert!(
            register_result.is_err(),
            "register must fail: {:?}",
            register_result
        );
        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        assert!(server.registration().is_none());
        let reason = server.version_mismatch_reason().expect("reason recorded");
        assert!(reason.contains("core.register"), "{reason}");
        server.shutdown();
    }

    #[test]
    fn command_without_registration_fails() {
        let options = test_options();
        let server = CoreChannelServer::start(options).expect("start");
        let error = server
            .issue_command(
                methods::CORE_PING,
                serde_json::json!({}),
                Duration::from_millis(50),
            )
            .expect_err("must fail");
        assert_eq!(error.code, ErrorCode::Internal);
        server.shutdown();
    }

    #[test]
    fn command_timeout_fails_without_killing_the_session() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        // A core that registers but never answers.
        let core = {
            let pipe_name = pipe_name.clone();
            std::thread::spawn(move || {
                let client_options = ClientOptions {
                    kind: ClientKind::Core,
                    ..ClientOptions::default()
                };
                let mut client = IpcClient::connect(&pipe_name, &client_options).expect("connect");
                client.invoke(
                    CORE_REGISTER_METHOD,
                    serde_json::json!({
                        "contract_version": 1,
                        "core_version": "0.1.0-test",
                        "worker_id": "pid:silent",
                    }),
                )?;
                // Swallow frames without answering (the read ends on disconnect).
                while client.next_server_message().is_ok() {}
                Ok::<(), IpcError>(())
            })
        };
        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        let error = server
            .issue_command(
                methods::CORE_PING,
                serde_json::json!({}),
                Duration::from_millis(150),
            )
            .expect_err("must time out");
        assert_eq!(error.code, ErrorCode::Timeout);
        // The session survived: a second command also reaches the core
        // (it still does not answer — both time out, no wedge).
        let error = server
            .issue_command(
                methods::CORE_PING,
                serde_json::json!({}),
                Duration::from_millis(150),
            )
            .expect_err("must time out again");
        assert_eq!(error.code, ErrorCode::Timeout);
        server.shutdown();
        let _ = core.join();
    }

    #[test]
    fn disconnect_clears_the_registration() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let core = {
            let pipe_name = pipe_name.clone();
            std::thread::spawn(move || {
                let _ = fake_core(&pipe_name, 1, seen);
            })
        };
        assert!(server.wait_registration(Duration::from_secs(5)).is_some());
        // The core thread ends when the session ends; simulate the core
        // dropping its handle by shutting the server down after a moment.
        // (A real disconnect: drop the client — fake_core owns it, so end
        // the loop via shutdown and observe the registration clearing.)
        server.shutdown();
        let _ = core.join();
        // After the session ends the accept loop clears the slot; give it
        // a bounded moment (the instance recreation loop polls).
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while server.registration().is_some() && std::time::Instant::now() < deadline {
            std::thread::sleep(REGISTRATION_POLL);
        }
        assert!(server.registration().is_none());
    }

    #[test]
    fn frame_before_hello_ends_the_session() {
        let options = test_options();
        let pipe_name = options.pipe_name.clone().expect("name");
        let server = CoreChannelServer::start(options).expect("start");
        // A raw client that sends Invoke before Hello (§6 violation).
        let pipe = {
            use crate::winpipe::connect_client;
            // Retry briefly while the server creates the instance.
            let mut pipe = None;
            for _ in 0..30 {
                match connect_client(&pipe_name) {
                    Ok(client) => {
                        pipe = Some(client);
                        break;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
            pipe.expect("connect")
        };
        let frame =
            codec::encode_frame(&ClientMessage::Ping { correlation_id: 1 }).expect("encode");
        pipe.write_frame(&frame).expect("write");
        // The server ends the session; the client's next read fails.
        let outcome = pipe.read_frame();
        assert!(
            !matches!(outcome, ReadOutcome::Frame(_)),
            "the session must not answer a pre-handshake frame"
        );
        server.shutdown();
    }
}
