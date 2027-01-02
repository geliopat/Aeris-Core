//! Contract v1 IPC server (skeleton).
//!
//! Threading model, kept deliberately simple and blocking-free of tokio:
//! - one accept thread per pipe instance; each blocks on `ConnectNamedPipe`,
//!   spawns a session, and waits for it to finish before recreating the
//!   instance (so `instance_count` bounds simultaneous clients, and the
//!   `instance_count`-th + 1 client sees `ERROR_PIPE_BUSY` → `RateLimited`);
//! - per session: a reader thread (overlapped `ReadFile` loop) and a writer
//!   thread (overlapped `WriteFile` on the bounded [`EventQueue`]); overlapped
//!   I/O lets both run concurrently on one handle and makes pending operations
//!   cancellable during teardown;
//! - each `Invoke` runs on a short-lived worker thread bounded by
//!   `max_inflight`, carrying a cancellation token the reader can set via
//!   `Cancel`.
//!
//! The OS enforces the pipe DACL; this module enforces the method allowlist,
//! capabilities, correlation-id hygiene, in-flight bounds, and the two-lane
//! event backpressure (contract §4, §6, §8, §9).

use crate::codec;
use crate::contract::{
    Capability, ClientKind, ClientMessage, ErrorCode, HelloOk, HelloReject, IpcError,
    REJECT_VERSION_MISMATCH, RunMode, SUPPORTED_CONTRACT_VERSIONS, ServerIdentity, ServerMessage,
    finalize_cancelled, is_config_mutating, methods, required_capability, streams,
};
use crate::dispatch::{self, DispatchContext};
use crate::lanes::{EventQueue, Lane, PushOutcome};
use crate::winpipe::{
    ReadOutcome, ServerPipe, accept_connection, create_server_pipe, default_api_dacl_sddl,
    verify_admin_client,
};
use aeris_config::ProfileStore;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Retry delay when a pipe instance cannot be created or accepted yet.
const RETRY_DELAY: Duration = Duration::from_millis(20);

/// A write pending this long without completing is treated as stuck (the pipe
/// buffer is full because the client stopped reading) and is cancelled to
/// unblock session teardown. A shorter or CPU-starved writer is never
/// cancelled, so queued messages are always delivered (see [`Session::run`]).
const STUCK_WRITE: Duration = Duration::from_secs(2);

/// How long a session keeps the pipe instance alive after its writer has
/// drained, waiting for the client to read the final frames and disconnect.
/// Closing the instance earlier discards the buffered frames the client has
/// not read yet (named-pipe semantics): a client descheduled between its
/// request and its read would otherwise see the connection drop instead of
/// the server's final message (e.g. `HelloReject`).
const CLIENT_DISCONNECT_WAIT: Duration = Duration::from_secs(2);

/// Outcome of reserving an in-flight invoke slot.
enum InvokeSlot {
    Ready(Arc<AtomicBool>),
    Duplicate,
    RateLimited,
}

/// Server configuration. Pipe name and DACL default to the contract's
/// endpoint-A policy; tests override both.
pub struct ServerOptions {
    pub pipe_name: String,
    /// SDDL DACL; `None` uses [`default_api_dacl_sddl`].
    pub sddl: Option<String>,
    pub mode: RunMode,
    /// Simultaneous client connections (bounded accept queue, contract §3).
    pub instance_count: usize,
    /// Maximum in-flight invokes per session (contract §6).
    pub max_inflight: usize,
    /// The runtime status source for `status.get` (stage 12, slice 12-1a);
    /// `None` keeps the honest skeleton behaviour (every module reports
    /// `unavailable`).
    pub runtime: Option<Arc<dyn crate::runtime::RuntimeStatus>>,
    /// The lifecycle forwarder (slice 12-3b-ii): `Some` in service mode
    /// with endpoint B registered — `core.ping`/`status.get`/
    /// `core.shutdown` route to the core through B instead of executing
    /// locally. The capability gates still run BEFORE dispatch, so the
    /// forwarding path never bypasses them (contract §1 п.4).
    pub core_forward: Option<Arc<dyn crate::dispatch::CoreForward>>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            pipe_name: r"\\.\pipe\aeris.api.v1".to_owned(),
            sddl: None,
            mode: RunMode::Standalone,
            instance_count: 8,
            max_inflight: crate::contract::MAX_PENDING_CLIENT_FRAMES,
            runtime: None,
            core_forward: None,
        }
    }
}

/// Shared across sessions and worker threads.
struct ServerShared {
    ctx: DispatchContext,
    max_inflight: usize,
    /// Broadcast registry (contract §8.3, owner decision D-61): every live
    /// session publishes its event handles here, and config events are
    /// delivered to ALL subscribers of the `config` stream — not only to
    /// the mutator's session.
    subscribers: Mutex<Vec<Arc<SubscriberEntry>>>,
    /// Endpoint-A DACL state (slice 12-3c-ii): the live SDDL plus the IDLE
    /// listening instances by accept-thread slot, so
    /// [`IpcServer::rederive_dacl`] can force instance recreation on a
    /// console-session change (contract §2). The quiescence-gate fields
    /// (slice 12-3c-iii) make the recreation actually APPLY the new SDDL —
    /// see [`DaclState`].
    dacl: Mutex<DaclState>,
    /// Wakes accept threads parked on the recreation quiescence gate
    /// (slice 12-3c-iii — see [`DaclState`]).
    dacl_cv: Condvar,
}

/// Endpoint-A DACL state (slice 12-3c-ii). A slot holds `Some` ONLY while
/// its accept thread waits for a connection (an idle instance); busy
/// instances serve sessions and are closed through their session queues
/// (`close_sessions_with_event`), so they are deliberately NOT registered
/// here — forcing their close would drop the `session.reset` delivery race.
///
/// Quiescence gate (slice 12-3c-iii, empirical finding): a Windows named
/// pipe carries ONE security descriptor per pipe NAME — established when
/// the first instance creates the root object and kept until the LAST
/// instance handle closes. Recreating instances while any handle is alive
/// silently keeps the OLD DACL (verified: a locked-SDDL instance created
/// over a live test-SDDL root does NOT deny the denied identity), and
/// creating under a restrictive root fails with ACCESS_DENIED. The root
/// is destroyed only when the last handle closes — the next creation then
/// rebuilds it with the SDDL passed.
///
/// `generation` counts SDDL changes; `root_gen` is the generation the live
/// root was born under; `live_instances` counts open instance handles
/// (every registration +1, paired with exactly one decrement when the
/// accept thread drops its instance reference). An accept thread may
/// create an instance ONLY while the live root (if any) belongs to the
/// CURRENT generation — otherwise it parks on [`ServerShared::dacl_cv`]
/// until `live_instances == 0`, so the recreation applies the new SDDL.
struct DaclState {
    sddl: String,
    pipes: Vec<Option<Arc<ServerPipe>>>,
    /// SDDL change counter (bumped by [`IpcServer::rederive_dacl`]).
    generation: u64,
    /// Generation the live root object was born under (meaningless while
    /// `live_instances == 0` — the root is destroyed then).
    root_gen: u64,
    /// Open instance handles (idle slots + busy sessions).
    live_instances: usize,
}

/// One session's broadcast handles (D-61): the event queue, its live
/// subscription set and its per-session seq counter. A session registers
/// its entry when it starts and deregisters as soon as it stops reading;
/// delivery is gated by the subscription set, so pre-handshake sessions
/// (which cannot subscribe) never receive events.
///
/// `helloed` tracks the handshake completion separately (§5.1): the
/// session-level events (slice 12-3c-i — `core.unavailable`) bypass the
/// subscription gate but STILL require a completed handshake, so a
/// pre-handshake session never receives a frame before its `HelloOk`.
struct SubscriberEntry {
    queue: Arc<EventQueue>,
    subscriptions: Arc<Mutex<HashSet<String>>>,
    seq: Arc<AtomicU64>,
    helloed: Arc<AtomicBool>,
}

/// A running IPC server. Dropping it signals shutdown; accept threads stop
/// taking new connections once their current blocking call returns.
pub struct IpcServer {
    shutdown: Arc<AtomicBool>,
    shared: Arc<ServerShared>,
    pipe_name: String,
    #[allow(dead_code)]
    handles: Vec<JoinHandle<()>>,
}

impl IpcServer {
    /// Starts the server. Validates that the pipe endpoint can be created with
    /// the given DACL before spawning accept threads.
    pub fn start(store: Arc<ProfileStore>, options: ServerOptions) -> Result<Self, IpcError> {
        let sddl = options.sddl.clone().unwrap_or_else(default_api_dacl_sddl);
        // Validate the endpoint up front so callers get a clear error instead
        // of silently spinning accept threads.
        let probe = create_server_pipe(&options.pipe_name, &sddl, 1)?;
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
        let shared = Arc::new(ServerShared {
            ctx: DispatchContext {
                store,
                mode: options.mode,
                server_version: env!("CARGO_PKG_VERSION").to_owned(),
                core_version: env!("CARGO_PKG_VERSION").to_owned(),
                instance_id,
                shutdown: Arc::clone(&shutdown),
                runtime: options.runtime,
                core_forward: options.core_forward,
            },
            max_inflight: options.max_inflight,
            subscribers: Mutex::new(Vec::new()),
            dacl: Mutex::new(DaclState {
                sddl,
                pipes: (0..options.instance_count.max(1)).map(|_| None).collect(),
                generation: 0,
                root_gen: 0,
                live_instances: 0,
            }),
            dacl_cv: Condvar::new(),
        });

        let mut handles = Vec::with_capacity(options.instance_count);
        for slot in 0..options.instance_count.max(1) {
            let name = options.pipe_name.clone();
            let shared = Arc::clone(&shared);
            let shutdown = Arc::clone(&shutdown);
            let max_instances = options.instance_count.max(1) as u32;
            let handle = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    accept_loop(name, slot, max_instances, shared, shutdown);
                })
                .map_err(|_| IpcError::new(ErrorCode::Internal, "cannot start accept thread"))?;
            handles.push(handle);
        }
        Ok(Self {
            shutdown,
            shared: Arc::clone(&shared),
            pipe_name: options.pipe_name,
            handles,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Signals a graceful shutdown: no new sessions are accepted.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    /// Delivers a session-level event to every HANDSHAKED session and
    /// closes all sessions (contract §6 core failure — slice 12-3c-i;
    /// the service hosts this path when endpoint B shows the core gone).
    ///
    /// Semantics (documented in IPC-CONTRACT §8.3):
    /// - the event is UNCONDITIONAL — session-level, outside the
    ///   subscription allowlist (the `events.dropped` precedent), on
    ///   the control lane with each session's own seq counter;
    /// - pre-handshake sessions never receive a frame (§5.1): their
    ///   queues close without one;
    /// - after the push every queue closes: sessions drain the queued
    ///   frames and end, clients reconnect (a saturated control lane
    ///   is harmless here — the close follows either way).
    pub fn close_sessions_with_event(&self, stream: &str, payload: &serde_json::Value) {
        // Snapshot under the registry lock; push AFTER dropping it (the
        // broadcast_config_event locking discipline — a slow consumer
        // must never block registry mutations).
        let targets: Vec<Arc<SubscriberEntry>> = {
            let registry = self.shared.subscribers.lock().expect("subscribers");
            registry.iter().cloned().collect()
        };
        for entry in targets {
            if entry.helloed.load(Ordering::Relaxed) {
                let event = ServerMessage::Event {
                    stream: stream.to_owned(),
                    seq: entry.seq.fetch_add(1, Ordering::Relaxed) + 1,
                    payload: payload.clone(),
                };
                let _ = entry.queue.push(Lane::Control, event);
            }
            entry.queue.close();
        }
    }

    /// Re-derives the endpoint-A DACL (contract §2 — console-session
    /// change; slice 12-3c-ii). No-op when the SDDL is unchanged.
    ///
    /// On change (in order):
    /// 1. the SDDL generation is bumped and every IDLE listening instance
    ///    is asked to close — its accept wait polls `is_closed` (bounded
    ///    wake-up) and the accept thread then parks on the quiescence
    ///    gate (see [`DaclState`]) until the OLD root object is destroyed;
    /// 2. every client session is closed with the session-level
    ///    `session.reset` event (§2: «открытые сессии клиентов
    ///    закрываются с событием `session.reset`» — clients reconnect
    ///    against the re-derived DACL);
    /// 3. parked accept threads are woken to observe the new generation.
    ///
    /// TIMING: a named pipe keeps ONE security descriptor per pipe name —
    /// the root born under the first instance's SDDL — until the LAST
    /// instance handle closes (empirical finding, slice 12-3c-iii). The
    /// new DACL therefore becomes effective only after every old handle
    /// has closed: idle instances close promptly, busy sessions end
    /// through the queue close above (bounded by STUCK_WRITE /
    /// CLIENT_DISCONNECT_WAIT). Clients reconnecting during that window
    /// may briefly reach the old endpoint or fail — the client-side
    /// reconnect loop (contract §6 — exponential backoff) covers the gap.
    ///
    /// BUSY instances need no forcing: their sessions end through the
    /// queue close above, and the accept thread recreates the instance
    /// once the quiescence gate opens (their slots are unregistered
    /// while busy — see [`DaclState`]).
    pub fn rederive_dacl(&self, new_sddl: &str) {
        let changed = {
            let mut dacl = self.shared.dacl.lock().expect("dacl");
            if dacl.sddl == new_sddl {
                false
            } else {
                dacl.generation += 1;
                dacl.sddl = new_sddl.to_owned();
                true
            }
        };
        if !changed {
            return;
        }
        // Force the idle instances to close (they are the only ones
        // blocked in the accept wait; busy slots are not registered).
        // Their accept threads release their reservations and park on
        // the gate until every old handle has closed.
        let idle: Vec<Arc<ServerPipe>> = {
            let dacl = self.shared.dacl.lock().expect("dacl");
            dacl.pipes.iter().filter_map(|cell| cell.clone()).collect()
        };
        for pipe in idle {
            pipe.request_close();
        }
        self.close_sessions_with_event(
            streams::SESSION_RESET,
            &json!({ "reason": "console session changed" }),
        );
        // Wake parked accept threads so they observe the new generation
        // (they park again until the old handles drain).
        self.shared.dacl_cv.notify_all();
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

/// Releases one instance reservation taken by an accept thread (see
/// [`accept_loop`]) once the instance handle is GONE, and wakes threads
/// parked on the quiescence gate. The caller MUST have dropped every
/// `Arc<ServerPipe>` reference first — the counter tracks open handles,
/// and releasing early would let another thread create against a root
/// this handle still keeps alive.
fn release_instance_reservation(shared: &Arc<ServerShared>) {
    let mut dacl = shared.dacl.lock().expect("dacl");
    dacl.live_instances = dacl.live_instances.saturating_sub(1);
    drop(dacl);
    // A parked thread wakes when the last old handle closes; notifying
    // unconditionally is cheaper than reasoning about who might wait.
    shared.dacl_cv.notify_all();
}

fn accept_loop(
    name: String,
    slot: usize,
    max_instances: u32,
    shared: Arc<ServerShared>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        // Quiescence gate (slice 12-3c-iii): a named pipe carries ONE
        // security descriptor per pipe NAME — the root object born under
        // the SDDL of its first creation, kept until the LAST instance
        // handle closes. An instance created while an old-root handle is
        // alive silently keeps the OLD DACL, and creation under a
        // restrictive root fails with ACCESS_DENIED. An instance may
        // therefore only be created when the live root (if any) belongs
        // to the CURRENT SDDL generation; otherwise this thread parks on
        // `dacl_cv` until every old handle has closed (`live_instances`
        // reaching 0 destroys the root, so the next creation rebuilds it
        // with the fresh SDDL). The reservation (SDDL read + generation
        // stamp) is taken atomically under one lock hold, so it always
        // matches the SDDL the instance is created with.
        let reserved = {
            let mut dacl = shared.dacl.lock().expect("dacl");
            loop {
                if dacl.live_instances == 0 || dacl.root_gen == dacl.generation {
                    dacl.live_instances += 1;
                    dacl.root_gen = dacl.generation;
                    break Some((dacl.sddl.clone(), dacl.generation));
                }
                if shutdown.load(Ordering::Relaxed) {
                    break None;
                }
                // Bounded wait: the shutdown flag lives outside this
                // mutex, so a parked thread must re-check it periodically.
                // `wait_timeout` consumes the guard and hands back a fresh
                // one of the same lifetime.
                dacl = shared
                    .dacl_cv
                    .wait_timeout(dacl, RETRY_DELAY)
                    .expect("dacl")
                    .0;
            }
        };
        // Shutdown observed while parked: stop taking new connections.
        let Some((sddl, reserved_gen)) = reserved else {
            break;
        };
        let pipe = match create_server_pipe(&name, &sddl, max_instances) {
            Ok(pipe) => Arc::new(pipe),
            Err(_) => {
                // Creation failed: no handle exists, release the
                // reservation and retry.
                release_instance_reservation(&shared);
                std::thread::sleep(RETRY_DELAY);
                continue;
            }
        };
        // Register the IDLE instance so `rederive_dacl` can force a
        // recreation (the accept wait polls `is_closed` every
        // ACCEPT_POLL_MS), and check the reservation's generation IN THE
        // SAME LOCK HOLD. A re-derivation that landed between the
        // reservation and the creation bumps the generation AND snapshots
        // the registered slots under the same mutex, so exactly one of
        // the two holds:
        // - the snapshot saw this instance → it was force-closed below;
        // - the snapshot missed it → the generation check catches it.
        // Without the check an instance born under the previous SDDL
        // would serve connections against the OLD DACL until its session
        // happened to end.
        let stale = {
            let mut dacl = shared.dacl.lock().expect("dacl");
            if let Some(cell) = dacl.pipes.get_mut(slot) {
                *cell = Some(Arc::clone(&pipe));
            }
            let stale = dacl.generation != reserved_gen;
            if stale && let Some(cell) = dacl.pipes.get_mut(slot) {
                *cell = None;
            }
            stale
        };
        if stale {
            // Born under the previous generation: drop the handle, release
            // the reservation — the gate recreates under the current SDDL
            // (the old root dies with the last handle).
            drop(pipe);
            release_instance_reservation(&shared);
            continue;
        }
        let accepted = accept_connection(&pipe, &shutdown);
        {
            let mut dacl = shared.dacl.lock().expect("dacl");
            if let Some(cell) = dacl.pipes.get_mut(slot) {
                *cell = None;
            }
        }
        if accepted.is_err() {
            // Idle instance closed (forced by a re-derivation) or the
            // accept wait failed: drop the handle BEFORE releasing the
            // reservation (the counter tracks open handles).
            drop(pipe);
            release_instance_reservation(&shared);
            std::thread::sleep(RETRY_DELAY);
            continue;
        }
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let session_pipe = Arc::clone(&pipe);
        let session_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                Session::new(session_pipe, session_shared, done_tx).run();
            });
        // If the session thread cannot start, the endpoint is broken.
        if handle.is_err() {
            drop(pipe);
            release_instance_reservation(&shared);
            continue;
        }
        // Wait for the session to fully finish before recreating the instance,
        // so the same handle is never used by two sessions.
        let _ = done_rx.recv();
        // The session drops its pipe reference BEFORE signalling (see
        // `Session::run`); this reference is the last one — dropping it
        // closes the handle, THEN the reservation is released.
        drop(pipe);
        release_instance_reservation(&shared);
    }
}

/// One client connection: reader + writer + per-session state.
struct Session {
    pipe: Arc<ServerPipe>,
    queue: Arc<EventQueue>,
    shared: Arc<ServerShared>,
    helloed: bool,
    /// The handshake-completion flag shared with the broadcast registry
    /// (`SubscriberEntry.helloed` — slice 12-3c-i session-level events).
    helloed_flag: Arc<AtomicBool>,
    granted: Vec<Capability>,
    subscriptions: Arc<Mutex<HashSet<String>>>,
    inflight: Arc<Mutex<HashMap<u64, Arc<AtomicBool>>>>,
    seq: Arc<AtomicU64>,
    overflowed: bool,
    done_tx: Option<Sender<()>>,
}

impl Session {
    fn new(pipe: Arc<ServerPipe>, shared: Arc<ServerShared>, done_tx: Sender<()>) -> Self {
        Self {
            pipe,
            queue: Arc::new(EventQueue::new()),
            shared,
            helloed: false,
            helloed_flag: Arc::new(AtomicBool::new(false)),
            granted: Vec::new(),
            subscriptions: Arc::new(Mutex::new(HashSet::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            seq: Arc::new(AtomicU64::new(0)),
            overflowed: false,
            done_tx: Some(done_tx),
        }
    }

    fn run(mut self) {
        // Broadcast registry (contract §8.3, D-61): publish this session's
        // event handles so config mutations reach EVERY subscribed session;
        // delivery is gated by the subscription set (a pre-handshake
        // session cannot subscribe and never receives events).
        let entry = Arc::new(SubscriberEntry {
            queue: Arc::clone(&self.queue),
            subscriptions: Arc::clone(&self.subscriptions),
            seq: Arc::clone(&self.seq),
            helloed: Arc::clone(&self.helloed_flag),
        });
        self.shared
            .subscribers
            .lock()
            .expect("subscribers")
            .push(Arc::clone(&entry));

        // Tracks whether the writer delivered any frame: a session whose
        // writer delivered nothing (e.g. a pre-handshake protocol error) has
        // no buffered data to preserve and skips the disconnect wait below.
        let wrote_any = Arc::new(AtomicBool::new(false));
        let writer = self.spawn_writer(Arc::clone(&wrote_any));
        self.read_loop();
        // Stop broadcast delivery before tearing the queue down: a session
        // that stopped reading must not receive events anymore.
        self.shared
            .subscribers
            .lock()
            .expect("subscribers")
            .retain(|registered| !Arc::ptr_eq(registered, &entry));
        self.queue.close();
        // Deterministic drain: with the queue closed the writer delivers every
        // message still queued (e.g. a handshake reject produced at the very
        // end of the session) and then exits on its own, so the pipe handle
        // must not be torn down before that — closing it early disconnects the
        // client and loses those final messages.
        //
        // The writer can only fail to finish by itself when a write is stuck
        // on a full pipe buffer (the client stopped reading): the overlapped
        // write waits indefinitely. `write_busy` makes that state observable,
        // so the escape hatch cancels only a write that stayed pending across
        // the stuck threshold. A writer merely starved of CPU is never
        // cancelled and never refuses writes (`request_close` is the writer's
        // own signal on exit, not a teardown action).
        let mut stuck_since = Instant::now();
        while !writer.is_finished() {
            let now = Instant::now();
            if self.pipe.write_busy() {
                if now.duration_since(stuck_since) >= STUCK_WRITE {
                    self.pipe.cancel_io();
                    stuck_since = now;
                }
            } else {
                stuck_since = now;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = writer.join();
        // Keep the instance alive while the client reads the delivered frames:
        // closing the pipe discards buffered frames, and the client may be
        // descheduled between its request and its read (observed under load:
        // the client then saw the connection drop instead of the reject).
        if wrote_any.load(Ordering::Relaxed) {
            self.pipe.wait_for_disconnect(CLIENT_DISCONNECT_WAIT);
        }
        drop(self.pipe);
        if let Some(done_tx) = self.done_tx.take() {
            let _ = done_tx.send(());
        }
    }

    fn spawn_writer(&self, wrote_any: Arc<AtomicBool>) -> JoinHandle<()> {
        let queue = Arc::clone(&self.queue);
        let pipe = Arc::clone(&self.pipe);
        let seq = Arc::clone(&self.seq);
        std::thread::spawn(move || {
            while let Some(message) = queue.pop() {
                let frame = match codec::encode_frame(&message) {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                if pipe.write_frame(&frame).is_err() {
                    queue.close();
                    break;
                }
                wrote_any.store(true, Ordering::Relaxed);
                // Report dropped bulk events as a control notification.
                let drops = queue.drain_dropped();
                if !drops.is_empty() {
                    let mut by_stream = serde_json::Map::new();
                    for (stream, count) in drops {
                        by_stream.insert(stream, json!(count));
                    }
                    let notification = ServerMessage::Event {
                        stream: streams::EVENTS_DROPPED.to_owned(),
                        seq: seq.fetch_add(1, Ordering::Relaxed) + 1,
                        payload: json!({ "drops": by_stream }),
                    };
                    if queue.push(Lane::Control, notification) != PushOutcome::Accepted {
                        break;
                    }
                }
            }
            pipe.request_close();
        })
    }

    fn read_loop(&mut self) {
        loop {
            if self.overflowed {
                break;
            }
            match self.pipe.read_frame() {
                ReadOutcome::Frame(bytes) => {
                    let message: ClientMessage = match codec::decode_frame(&bytes) {
                        Ok(message) => message,
                        Err(error) => {
                            self.push_result_err(0, error);
                            break;
                        }
                    };
                    if !self.handle_message(message) {
                        break;
                    }
                }
                ReadOutcome::Disconnected | ReadOutcome::Closed => break,
                ReadOutcome::Error(error) => {
                    self.push_result_err(0, error);
                    break;
                }
            }
        }
    }

    /// Handles one client message; returns `false` to end the session.
    fn handle_message(&mut self, message: ClientMessage) -> bool {
        // Contract §5.1: any frame before the handshake is a protocol error.
        if !self.helloed && !matches!(message, ClientMessage::Hello { .. }) {
            return false;
        }
        match message {
            ClientMessage::Hello { hello } => self.handle_hello(hello),
            ClientMessage::Ping { correlation_id } => {
                self.push(ServerMessage::Pong { correlation_id }, Lane::Result);
                true
            }
            ClientMessage::Invoke {
                correlation_id,
                method,
                params,
            } => {
                self.handle_invoke(correlation_id, &method, &params);
                true
            }
            ClientMessage::Cancel { correlation_id } => {
                if let Some(token) = self.inflight.lock().expect("inflight").get(&correlation_id) {
                    token.store(true, Ordering::Relaxed);
                }
                true
            }
            ClientMessage::Subscribe {
                correlation_id,
                streams: requested,
            } => {
                self.handle_subscription(correlation_id, &requested, true);
                true
            }
            ClientMessage::Unsubscribe {
                correlation_id,
                streams: requested,
            } => {
                self.handle_subscription(correlation_id, &requested, false);
                true
            }
            // Endpoint-B-only variant (the service never issues a Command
            // on endpoint A): a CommandResult here is a protocol violation
            // (contract §5.1 — the session ends).
            ClientMessage::CommandResult { .. } => false,
        }
    }

    fn handle_hello(&mut self, hello: crate::contract::HelloParams) -> bool {
        if self.helloed {
            self.push_result_err(0, IpcError::new(ErrorCode::Protocol, "duplicate handshake"));
            return false;
        }
        let common = hello
            .contract_versions
            .iter()
            .copied()
            .filter(|version| SUPPORTED_CONTRACT_VERSIONS.contains(version))
            .max();
        let Some(version) = common else {
            self.push(
                ServerMessage::HelloReject(HelloReject {
                    reason: REJECT_VERSION_MISMATCH.to_owned(),
                }),
                Lane::Result,
            );
            return false;
        };
        // Capability policy (contract §4): local clients get read+operator;
        // admin only after an elevated-identity check; custom never in v1.
        let mut granted = Vec::new();
        for capability in &hello.capabilities_requested {
            match capability {
                Capability::Read | Capability::Operator => granted.push(capability.clone()),
                Capability::Admin => {
                    // SAFETY: `self.pipe.handle()` is the live connected handle
                    // of this session; verify_admin_client always reverts
                    // impersonation before returning.
                    #[allow(unsafe_code)] // M-06: boundary call into winpipe
                    let is_admin = unsafe { verify_admin_client(self.pipe.handle()) };
                    if is_admin {
                        granted.push(capability.clone());
                    }
                }
                Capability::Custom(_) => {}
            }
        }
        self.granted = granted.clone();
        self.helloed = true;
        // Publish the handshake completion to the registry: session-level
        // events (§6, slice 12-3c-i) reach this session from now on.
        self.helloed_flag.store(true, Ordering::Relaxed);
        let kind = match self.shared.ctx.mode {
            RunMode::Service => ClientKind::Service,
            RunMode::Standalone => ClientKind::Core,
        };
        let hello_ok = ServerMessage::HelloOk(HelloOk {
            contract_version: version,
            server: ServerIdentity {
                kind,
                version: self.shared.ctx.server_version.clone(),
                core_version: self.shared.ctx.core_version.clone(),
                mode: self.shared.ctx.mode,
                instance_id: self.shared.ctx.instance_id.clone(),
            },
            granted_capabilities: granted,
            streams: streams::ALL
                .iter()
                .map(|stream| stream.to_string())
                .collect(),
        });
        self.push(hello_ok, Lane::Result);
        true
    }

    fn handle_invoke(&mut self, correlation_id: u64, method: &str, params: &Value) {
        if !methods::ALL.contains(&method) {
            self.push_result_err(
                correlation_id,
                IpcError::new(
                    ErrorCode::UnknownMethod,
                    "method is not part of contract v1",
                ),
            );
            return;
        }
        let Some(required) = required_capability(method) else {
            self.push_result_err(
                correlation_id,
                IpcError::new(
                    ErrorCode::UnknownMethod,
                    "method is not part of contract v1",
                ),
            );
            return;
        };
        if !self.granted.contains(&required) {
            self.push_result_err(
                correlation_id,
                IpcError::new(
                    ErrorCode::CapabilityDenied,
                    format!("method requires capability '{}'", required.as_str()),
                ),
            );
            return;
        }
        let slot = {
            let mut inflight = self.inflight.lock().expect("inflight");
            if inflight.contains_key(&correlation_id) {
                InvokeSlot::Duplicate
            } else if inflight.len() >= self.shared.max_inflight {
                InvokeSlot::RateLimited
            } else {
                let token = Arc::new(AtomicBool::new(false));
                inflight.insert(correlation_id, Arc::clone(&token));
                InvokeSlot::Ready(token)
            }
        };
        let token = match slot {
            InvokeSlot::Duplicate => {
                self.push_result_err(
                    correlation_id,
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "duplicate correlation_id in flight",
                    ),
                );
                return;
            }
            InvokeSlot::RateLimited => {
                self.push_result_err(
                    correlation_id,
                    IpcError::new(ErrorCode::RateLimited, "too many in-flight requests"),
                );
                return;
            }
            InvokeSlot::Ready(token) => token,
        };

        let queue = Arc::clone(&self.queue);
        let inflight = Arc::clone(&self.inflight);
        let shared = Arc::clone(&self.shared);
        let method = method.to_owned();
        let params = params.clone();
        std::thread::spawn(move || {
            let result = if token.load(Ordering::Relaxed) {
                Err(IpcError::new(ErrorCode::Cancelled, "operation cancelled"))
            } else {
                let outcome = dispatch::execute(&shared.ctx, &method, &params, &token);
                // AUD-T6-04: отмена, замеченная после диспетча, НЕ
                // переписывает зафиксированную config-мутацию — её
                // честный исход проходит и публикует config-событие
                // (дисциплина — `contract::finalize_cancelled`);
                // немутирующие методы сохраняют пост-проверку.
                finalize_cancelled(&method, outcome, token.load(Ordering::Relaxed))
            };
            inflight.lock().expect("inflight").remove(&correlation_id);
            let message = match result {
                Ok(value) => {
                    // Config-mutating methods bump the generation; the event
                    // goes to EVERY session subscribed to the config stream
                    // (broadcast, contract §8.3 / D-61) — the mutator
                    // included. Delivered before this session's result, so
                    // the event-before-result FIFO ordering is preserved.
                    if is_config_mutating(&method)
                        && let Some(generation) = value.get("generation").and_then(Value::as_u64)
                    {
                        broadcast_config_event(&shared, generation, &method);
                    }
                    ServerMessage::result_ok(correlation_id, value)
                }
                Err(error) => ServerMessage::result_err(correlation_id, error),
            };
            if queue.push(Lane::Result, message) != PushOutcome::Accepted {
                queue.close();
            }
        });
    }

    fn handle_subscription(&mut self, correlation_id: u64, requested: &[String], subscribe: bool) {
        for stream in requested {
            if !streams::ALL.contains(&stream.as_str()) {
                self.push_result_err(
                    correlation_id,
                    IpcError::new(ErrorCode::NotFound, format!("unknown stream '{stream}'")),
                );
                return;
            }
        }
        {
            let mut subscriptions = self.subscriptions.lock().expect("subscriptions");
            for stream in requested {
                if subscribe {
                    subscriptions.insert(stream.clone());
                } else {
                    subscriptions.remove(stream);
                }
            }
        }
        self.push(
            ServerMessage::result_ok(correlation_id, json!({})),
            Lane::Result,
        );
    }

    fn push_result_err(&mut self, correlation_id: u64, error: IpcError) {
        self.push(
            ServerMessage::result_err(correlation_id, error),
            Lane::Result,
        );
    }

    fn push(&mut self, message: ServerMessage, lane: Lane) {
        if self.queue.push(lane, message) != PushOutcome::Accepted {
            // Control/Result saturation: the client is not consuming; close.
            self.overflowed = true;
            self.queue.close();
        }
    }
}

/// Delivers a config event to EVERY session subscribed to the `config`
/// stream (broadcast semantics — contract §8.3, owner decision D-61):
/// the mutator session learns of its own change, and every other
/// subscriber (e.g. a future GUI session) learns immediately as well.
///
/// Each receiving session keeps its OWN seq numbering (the per-session
/// counter orders the events that session receives — contract §3:
/// "порядок событий внутри потока гарантируется seq").
///
/// Locking: the registry is snapshotted under the registry lock and the
/// lock is dropped BEFORE any queue push, so a slow consumer can never
/// block registry mutations (subscribe/unsubscribe/teardown). A
/// subscriber that unsubscribed or deregistered between the snapshot and
/// the push is handled gracefully: pushing to a closed queue simply
/// refuses the event. A saturated control lane on a remote subscriber
/// gets the same remedy as any control overflow (contract §6 — the
/// client is not consuming): its queue is closed, the session's writer
/// drains and the session ends.
fn broadcast_config_event(shared: &ServerShared, generation: u64, method: &str) {
    let targets: Vec<Arc<SubscriberEntry>> = {
        let registry = shared.subscribers.lock().expect("subscribers");
        registry
            .iter()
            .filter(|entry| {
                entry
                    .subscriptions
                    .lock()
                    .expect("subscriptions")
                    .contains(streams::CONFIG)
            })
            .cloned()
            .collect()
    };
    for entry in targets {
        let event = ServerMessage::Event {
            stream: streams::CONFIG.to_owned(),
            seq: entry.seq.fetch_add(1, Ordering::Relaxed) + 1,
            payload: json!({ "generation": generation, "changed": [method] }),
        };
        if entry.queue.push(Lane::Control, event) != PushOutcome::Accepted {
            entry.queue.close();
        }
    }
}
