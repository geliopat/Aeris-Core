//! Contract v1 IPC client library (skeleton).
//!
//! The skeleton client is deliberately **single-threaded and synchronous**: it
//! owns its [`ClientPipe`] directly and performs blocking reads/writes on the
//! calling thread. This keeps lifetime and shutdown simple and correct —
//! dropping the client closes the handle, which the server observes as a
//! disconnect (contract §6) — and avoids background-thread leaks.
//!
//! Consequences (documented limitations of the skeleton, not the contract):
//! - Request deadlines (15/120 с) are not yet enforced; enforcing them requires
//!   overlapped I/O and lands with the async client in a later stage (contract
//!   §6 «Статус skeleton»). The HUNG-HANDSHAKE bound IS enforced (AUD-T6-03:
//!   contract §6 — «клиент … не рвёт соединение автоматически, кроме зависшего
//!   handshake (5 с)»): the handshake wait is bounded by
//!   [`HANDSHAKE_DEADLINE`] (a `PeekNamedPipe`-poll bounded wait — no
//!   overlapped I/O needed). The server always answers an
//!   `Invoke`/`Ping`/`Subscribe` or disconnects, so post-handshake reads
//!   terminate.
//! - The SPLIT API ([`IpcClient::begin_invoke`] + [`IpcClient::await_result`])
//!   supports several requests in flight on one connection: responses may
//!   arrive in ANY order (contract §5 «Ответы могут идти в любом порядке»;
//!   the server spawns a thread per request), so an out-of-order `Result`/
//!   `Pong` is BUFFERED ([`IpcClient::pending_responses`]) and consumed by
//!   its own waiter — never discarded (AUD-T6-01).
//! - Server-pushed events are buffered while the client reads (during
//!   handshake, `invoke`, `subscribe`, `ping`); [`IpcClient::drain_events`]
//!   returns them. A future async client will deliver events on a channel.
//!
//! Concurrency across *clients* (GUI, CLI, several mock clients) is fully
//! supported: each connection is independent and the server serializes
//! sessions.

use crate::codec;
use crate::contract::{
    Capability, ClientIdentity, ClientKind, ClientMessage, ErrorCode, HelloOk, HelloParams,
    IpcError, SUPPORTED_CONTRACT_VERSIONS, ServerMessage,
};
use crate::winpipe::{ClientPipe, ReadOutcome, connect_client};
use serde_json::Value;
use std::cell::Cell;
use std::collections::VecDeque;
use std::time::Duration;

/// Client configuration for the handshake.
pub struct ClientOptions {
    pub kind: ClientKind,
    pub version: String,
    pub name: Option<String>,
    /// Capabilities the client wants; the server grants per its policy.
    pub capabilities: Vec<Capability>,
    /// Contract versions offered; the server picks the highest common one.
    pub contract_versions: Vec<u8>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            kind: ClientKind::Mock,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            name: None,
            capabilities: vec![Capability::Read, Capability::Operator],
            contract_versions: SUPPORTED_CONTRACT_VERSIONS.to_vec(),
        }
    }
}

/// Connection attempts before giving up on a not-yet-available endpoint.
/// The ~3 s window covers a server whose accept thread is still starting or
/// briefly starved under load (instance creation retries every 20 ms); each
/// attempt is cheap and the whole window stays bounded.
const CONNECT_ATTEMPTS: usize = 30;
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// AUD-T6-03 (contract §6): the client does not auto-disconnect on request
/// timeouts, EXCEPT a hung handshake — 5 s. The skeleton reservation of
/// contract §6 covers the REQUEST deadlines (15/120 с, overlapped I/O);
/// the handshake bound is enforced here with a bounded wait
/// ([`ClientPipe::read_frame_deadline`] — `PeekNamedPipe` polling, no
/// overlapped I/O). An expired deadline surfaces as `ErrorCode::Timeout`.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(5);

/// A connected contract v1 client.
pub struct IpcClient {
    pipe: ClientPipe,
    correlation: Cell<u64>,
    event_buffer: VecDeque<ServerMessage>,
    /// AUD-T6-01 (contract §5 — «Ответы могут идти в любом порядке»):
    /// out-of-order `Result`/`Pong` frames, BUFFERED instead of
    /// discarded. The split API keeps several requests in flight on one
    /// connection (the server spawns a thread per request), so a
    /// waiter must find its frame among the buffered ones. Bounded by
    /// the number of requests this client started and has not waited
    /// for yet.
    pending_responses: VecDeque<ServerMessage>,
    hello: HelloOk,
}

impl std::fmt::Debug for IpcClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The pipe handle is deliberately opaque; the handshake state is the
        // useful part for diagnostics and test assertions.
        formatter
            .debug_struct("IpcClient")
            .field("contract_version", &self.hello.contract_version)
            .field("granted_capabilities", &self.hello.granted_capabilities)
            .finish_non_exhaustive()
    }
}

impl IpcClient {
    /// Connects and performs the handshake. Retries briefly while the endpoint
    /// is not yet available or busy; authorization failures are final.
    pub fn connect(pipe_name: &str, options: &ClientOptions) -> Result<IpcClient, IpcError> {
        let pipe = connect_with_retry(pipe_name)?;
        let hello = ClientMessage::Hello {
            hello: HelloParams {
                contract_versions: options.contract_versions.clone(),
                client: ClientIdentity {
                    kind: options.kind,
                    version: options.version.clone(),
                    name: options.name.clone(),
                },
                capabilities_requested: options.capabilities.clone(),
            },
        };
        let frame = codec::encode_frame(&hello)?;
        pipe.write_frame(&frame)?;
        // AUD-T6-03: the handshake wait is BOUNDED (contract §6 —
        // 5 s на зависший handshake): an accepted-but-unresponsive
        // server fails the connect honestly with `ErrorCode::Timeout`
        // instead of blocking the caller (CLI/doctor included) forever.
        let hello_ok = match read_server_message_deadline(&pipe, HANDSHAKE_DEADLINE)? {
            ServerMessage::HelloOk(ok) => ok,
            ServerMessage::HelloReject(reject) => {
                return Err(IpcError::new(
                    ErrorCode::Protocol,
                    format!("handshake rejected: {}", reject.reason),
                ));
            }
            _ => {
                return Err(IpcError::new(
                    ErrorCode::Protocol,
                    "unexpected handshake response",
                ));
            }
        };
        Ok(Self {
            pipe,
            correlation: Cell::new(0),
            event_buffer: VecDeque::new(),
            pending_responses: VecDeque::new(),
            hello: hello_ok,
        })
    }

    /// The accepted handshake (contract version, server identity, granted
    /// capabilities, streams).
    pub fn hello(&self) -> &HelloOk {
        &self.hello
    }

    /// Capabilities the server granted this session.
    pub fn granted_capabilities(&self) -> &[Capability] {
        &self.hello.granted_capabilities
    }

    fn next_correlation(&self) -> u64 {
        let next = self.correlation.get() + 1;
        self.correlation.set(next);
        next
    }

    /// Sends an `Invoke` and returns its correlation id without waiting.
    /// Pair with [`IpcClient::await_result`]; useful for cancellation.
    pub fn begin_invoke(&self, method: &str, params: Value) -> Result<u64, IpcError> {
        let correlation_id = self.next_correlation();
        let message = ClientMessage::Invoke {
            correlation_id,
            method: method.to_owned(),
            params,
        };
        let frame = codec::encode_frame(&message)?;
        self.pipe.write_frame(&frame)?;
        Ok(correlation_id)
    }

    /// Reads until the `Result` for `correlation_id` arrives, buffering any
    /// interleaved events.
    ///
    /// AUD-T6-01 (контракт §5 — «Ответы могут идти в любом порядке»):
    /// сначала проверяется буфер — `Result`, пришедший раньше ожидания
    /// (другой запрос в полёте), уже сохранён там; при чтении чужие
    /// `Result`/`Pong`-кадры буферизуются, а НЕ отбрасываются (сплит-API
    /// держит несколько запросов в полёте на одном соединении).
    pub fn await_result(&mut self, correlation_id: u64) -> Result<Value, IpcError> {
        if let Some(message) = self.take_pending_result(correlation_id) {
            return result_envelope(message);
        }
        loop {
            let message = read_server_message(&self.pipe)?;
            match message {
                ServerMessage::Event { .. } => {
                    self.event_buffer.push_back(message);
                }
                ServerMessage::Result {
                    correlation_id: id,
                    ok,
                    result,
                    error,
                } if id == correlation_id => {
                    return match (ok, result, error) {
                        (true, Some(value), _) => Ok(value),
                        (false, _, Some(error)) => Err(error),
                        _ => Err(IpcError::new(
                            ErrorCode::Protocol,
                            "malformed result envelope",
                        )),
                    };
                }
                // AUD-T6-01 (контракт §5 — любой порядок; сплит-API
                // держит несколько запросов в полёте): чужие
                // `Result`/`Pong`-кадры БУФЕРИЗУЮТСЯ — свой ожидающий
                // найдёт их в `pending_responses`. Прежнее
                // «ignore defensively» опиралось на неверное допущение
                // однопоточности: ответ B, пришедший раньше,
                // отбрасывался, и последующее ожидание B оставалось в
                // блокирующем чтении до закрытия канала.
                ServerMessage::Result { .. } | ServerMessage::Pong { .. } => {
                    self.pending_responses.push_back(message);
                }
                // A Command frame is endpoint-B-only (the service issues it
                // to the core worker); an endpoint-A client treats it as a
                // protocol violation.
                ServerMessage::Command { .. } => {
                    return Err(IpcError::new(
                        ErrorCode::Protocol,
                        "unexpected command frame on the client channel",
                    ));
                }
                ServerMessage::HelloOk(_) | ServerMessage::HelloReject(_) => {
                    return Err(IpcError::new(
                        ErrorCode::Protocol,
                        "unexpected handshake message after connect",
                    ));
                }
            }
        }
    }

    /// Sends an `Invoke` and waits for its `Result`.
    pub fn invoke(&mut self, method: &str, params: Value) -> Result<Value, IpcError> {
        let correlation_id = self.begin_invoke(method, params)?;
        self.await_result(correlation_id)
    }

    /// Sends a `Cancel` for an in-flight correlation id (fire-and-forget).
    pub fn cancel(&self, correlation_id: u64) -> Result<(), IpcError> {
        let message = ClientMessage::Cancel { correlation_id };
        let frame = codec::encode_frame(&message)?;
        self.pipe.write_frame(&frame)
    }

    /// Subscribes to event streams; waits for the acknowledgment.
    pub fn subscribe(&mut self, streams: &[&str]) -> Result<(), IpcError> {
        self.ack_rpc(ClientMessage::Subscribe {
            correlation_id: self.next_correlation(),
            streams: owned_streams(streams),
        })
    }

    /// Unsubscribes from event streams; waits for the acknowledgment.
    pub fn unsubscribe(&mut self, streams: &[&str]) -> Result<(), IpcError> {
        self.ack_rpc(ClientMessage::Unsubscribe {
            correlation_id: self.next_correlation(),
            streams: owned_streams(streams),
        })
    }

    /// Sends a `Ping` and waits for the matching `Pong`.
    pub fn ping(&mut self) -> Result<(), IpcError> {
        let correlation_id = self.next_correlation();
        let frame = codec::encode_frame(&ClientMessage::Ping { correlation_id })?;
        self.pipe.write_frame(&frame)?;
        // AUD-T6-01: `Pong`, уже пришедший не по порядку, — в буфере.
        if self
            .take_pending(|m| {
                matches!(m, ServerMessage::Pong { correlation_id: id } if *id == correlation_id)
            })
            .is_some()
        {
            return Ok(());
        }
        loop {
            let message = read_server_message(&self.pipe)?;
            match message {
                ServerMessage::Pong { correlation_id: id } if id == correlation_id => return Ok(()),
                ServerMessage::Event { .. } => {
                    self.event_buffer.push_back(message);
                }
                // AUD-T6-01: чужие кадры ответов буферизуются, НЕ
                // отбрасываются (контракт §5 — любой порядок).
                ServerMessage::Result { .. } | ServerMessage::Pong { .. } => {
                    self.pending_responses.push_back(message);
                }
                _ => continue,
            }
        }
    }

    /// Returns and clears events buffered while reading.
    pub fn drain_events(&mut self) -> Vec<ServerMessage> {
        std::mem::take(&mut self.event_buffer).into_iter().collect()
    }

    /// Sends one client frame (endpoint-B worker helper: the core answers a
    /// service-issued `Command` with [`ClientMessage::CommandResult`]).
    pub fn send(&self, message: &ClientMessage) -> Result<(), IpcError> {
        let frame = codec::encode_frame(message)?;
        self.pipe.write_frame(&frame)
    }

    /// Reads exactly one server frame (endpoint-B worker helper: the
    /// dispatch loop reacts to `Command`/`Pong`/`Result` frames). The frame
    /// is returned as-is (no event buffering here — the worker loop decides
    /// what to do with every variant).
    pub fn next_server_message(&mut self) -> Result<ServerMessage, IpcError> {
        read_server_message(&self.pipe)
    }

    fn ack_rpc(&mut self, message: ClientMessage) -> Result<(), IpcError> {
        let correlation_id = match &message {
            ClientMessage::Subscribe { correlation_id, .. }
            | ClientMessage::Unsubscribe { correlation_id, .. } => *correlation_id,
            _ => {
                return Err(IpcError::new(
                    ErrorCode::Internal,
                    "ack_rpc expects a subscription message",
                ));
            }
        };
        let frame = codec::encode_frame(&message)?;
        self.pipe.write_frame(&frame)?;
        // AUD-T6-01: ack-`Result`, уже пришедший не по порядку, — в буфере.
        if let Some(ack) = self.take_pending_result(correlation_id) {
            return ack_envelope(ack);
        }
        loop {
            let message = read_server_message(&self.pipe)?;
            match message {
                ServerMessage::Event { .. } => {
                    self.event_buffer.push_back(message);
                }
                ServerMessage::Result {
                    correlation_id: id,
                    ok,
                    error,
                    ..
                } if id == correlation_id => {
                    return if ok {
                        Ok(())
                    } else {
                        Err(error.unwrap_or_else(|| {
                            IpcError::new(ErrorCode::Internal, "request failed")
                        }))
                    };
                }
                // AUD-T6-01: чужие кадры ответов буферизуются, НЕ
                // отбрасываются (контракт §5 — любой порядок).
                ServerMessage::Result { .. } | ServerMessage::Pong { .. } => {
                    self.pending_responses.push_back(message);
                }
                _ => continue,
            }
        }
    }

    /// AUD-T6-01: удаляет и возвращает первый буферизованный кадр
    /// `Result` с данным `correlation_id` (ответ, пришедший не по
    /// порядку, пока ожидался другой запрос).
    fn take_pending_result(&mut self, correlation_id: u64) -> Option<ServerMessage> {
        self.take_pending(|m| {
            matches!(m, ServerMessage::Result { correlation_id: id, .. } if *id == correlation_id)
        })
    }

    /// AUD-T6-01: удаляет и возвращает первый буферизованный кадр
    /// ответов, удовлетворяющий `matches`.
    fn take_pending(&mut self, matches: impl Fn(&ServerMessage) -> bool) -> Option<ServerMessage> {
        let index = self.pending_responses.iter().position(matches)?;
        self.pending_responses.remove(index)
    }
}

/// AUD-T6-01: извлечение конверта `Result` (общий путь прямого чтения
/// и буфера — ожидающий находит свой кадр в обоих источниках).
fn result_envelope(message: ServerMessage) -> Result<Value, IpcError> {
    match message {
        ServerMessage::Result {
            ok, result, error, ..
        } => match (ok, result, error) {
            (true, Some(value), _) => Ok(value),
            (false, _, Some(error)) => Err(error),
            _ => Err(IpcError::new(
                ErrorCode::Protocol,
                "malformed result envelope",
            )),
        },
        _ => Err(IpcError::new(
            ErrorCode::Protocol,
            "malformed result envelope",
        )),
    }
}

/// AUD-T6-01: конверт ack-`Result` (общий путь прямого чтения и буфера).
fn ack_envelope(message: ServerMessage) -> Result<(), IpcError> {
    match message {
        ServerMessage::Result { ok, error, .. } => {
            if ok {
                Ok(())
            } else {
                Err(error.unwrap_or_else(|| IpcError::new(ErrorCode::Internal, "request failed")))
            }
        }
        _ => Err(IpcError::new(ErrorCode::Internal, "request failed")),
    }
}

fn owned_streams(streams: &[&str]) -> Vec<String> {
    streams.iter().map(|stream| (*stream).to_owned()).collect()
}

fn read_server_message(pipe: &ClientPipe) -> Result<ServerMessage, IpcError> {
    match pipe.read_frame() {
        ReadOutcome::Frame(bytes) => codec::decode_frame(&bytes),
        ReadOutcome::Disconnected => {
            Err(IpcError::new(ErrorCode::Io, "connection closed by server"))
        }
        ReadOutcome::Closed => Err(IpcError::new(ErrorCode::Io, "pipe closed")),
        ReadOutcome::Error(error) => Err(error),
    }
}

/// Reads one server frame with a BOUNDED wait (AUD-T6-03 — дедлайн
/// зависшего handshake, контракт §6). Маппинг ошибок идентичен
/// [`read_server_message`]; истечение дедлайна приходит как
/// `ErrorCode::Timeout` (классификация — внутри `read_frame_deadline`).
fn read_server_message_deadline(
    pipe: &ClientPipe,
    deadline: Duration,
) -> Result<ServerMessage, IpcError> {
    match pipe.read_frame_deadline(deadline) {
        ReadOutcome::Frame(bytes) => codec::decode_frame(&bytes),
        ReadOutcome::Disconnected => {
            Err(IpcError::new(ErrorCode::Io, "connection closed by server"))
        }
        ReadOutcome::Closed => Err(IpcError::new(ErrorCode::Io, "pipe closed")),
        ReadOutcome::Error(error) => Err(error),
    }
}

fn connect_with_retry(pipe_name: &str) -> Result<ClientPipe, IpcError> {
    let mut last_error = None;
    for _ in 0..CONNECT_ATTEMPTS {
        match connect_client(pipe_name) {
            Ok(pipe) => return Ok(pipe),
            Err(error) => {
                // Retry only while the endpoint is not up yet or is busy.
                if matches!(
                    error.code,
                    ErrorCode::NotFound | ErrorCode::RateLimited | ErrorCode::Io
                ) {
                    last_error = Some(error);
                    std::thread::sleep(CONNECT_RETRY_DELAY);
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| IpcError::new(ErrorCode::NotFound, "pipe endpoint is not available")))
}
