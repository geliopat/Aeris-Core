//! Chromium HTTP/2 fingerprint path (D-35 slice 2).
//!
//! Clean-room re-derivation of Xray-core `common/http2/chromium.go` @ `9729c7b`
//! (baseline journal: UPSTREAM.md `9729c7b`→`d936ae3`):
//! - SETTINGS values and order mirroring Chromium 159 (`net/http/http_network_session.cc`
//!   via `chromium.go` `chromiumSettings`): HeaderTableSize 64 KiB, EnablePush 0,
//!   InitialWindowSize 6 MiB, MaxFrameSize only if non-default (left unset —
//!   Chromium also omits it at the 16 KiB default), MaxHeaderListSize 256 KiB.
//! - The h2 crate encodes SETTINGS in the order
//!   HeaderTableSize → EnablePush → MaxConcurrentStreams → InitialWindowSize →
//!   MaxFrameSize → MaxHeaderListSize (verified in `h2/src/frame/settings.rs`
//!   `for_each`); with MaxConcurrentStreams and MaxFrameSize unset the emitted
//!   order is identical to Chromium's.
//!
//! Closed gaps (D-35):
//! - HEADERS priority (`chromiumPriority`): closed via the local h2 fork
//!   (`third_party/h2`, owner-approved 2026-12-22); `build_h2_request` attaches
//!   the captured Edge preset (root, exclusive, weight 255) through request
//!   extensions.
//! - Connection window (`chromiumHold`, connection level): Edge capture
//!   (2026-12-22, clean room) shows SETTINGS InitialWindowSize 6 MiB + a single
//!   `WINDOW_UPDATE` sid=0 raising the connection window from the 65535 default
//!   to 15 MiB (inc 15663105 = 15728640 − 65535). `chromium_h2_builder` already
//!   sets `initial_connection_window_size(15 MiB)`, which makes h2 emit exactly
//!   that single update via `set_target_window_size` (`client.rs`) — wire-identical.
//!
//! - Stream-level window cadence (`chromiumHold`): closed 2026-12-23 by a
//!   clean-room capture (16 MiB body over a real h2 server, headless Edge):
//!   Edge's stream WINDOW_UPDATE increments are 3145854/3153803/3153911 —
//!   each ≈ 6 MiB window/2 (3145728) plus frame-boundary epsilon; the single
//!   connection-level refund is 7864437 ≈ 15 MiB/2. That is exactly the
//!   stock h2 policy (`flow_control.rs` UNCLAIMED_NUMERATOR/DENOMINATOR = 1/2:
//!   update when unclaimed ≥ window/2, refund all unclaimed) — wire-identical
//!   at both levels. Xray's `chromiumHold = window/2 − window/64`
//!   (`common/http2/chromium.go` @ `cb0b20e`) is Xray's own proxy tuning, not
//!   Edge's on-wire cadence; no fork required (D-26: evidence over invention).
//!
//! Connection topology mirrors the reference and the existing packet-up path:
//! a FRESH TCP+TLS+h2 exchange per request (`splithttp/dialer.go` dials per
//! post). Fail-closed: if ALPN does not land on h2 or any frame errors, no
//! silent fallback to a non-emulated stack (D-35: emulation is mandatory).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aeris_xhttp::{Error, PreparedRequest};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

/// Chromium SETTINGS constants (`chromium.go`).
pub const CHROMIUM_HEADER_TABLE_SIZE: u32 = 64 << 10;
pub const CHROMIUM_STREAM_WINDOW: u32 = 6 << 20;
pub const CHROMIUM_CONN_WINDOW: u32 = 15 << 20;
pub const CHROMIUM_MAX_HEADER_LIST_SIZE: u32 = 256 << 10;

/// Firefox SETTINGS constants — wire capture 2026-12-23 (headless Firefox
/// 148, `holdcapture` stand, trusted test-root cert; owner-approved).
/// Capture: SETTINGS id=1 65536 (header table), id=2 0 (push disabled),
/// id=4 131072 (max frame size), id=5 16384 (initial window, the h2 default).
/// Firefox does NOT send id=3 (MAX_HEADER_LIST_SIZE) — omitted here. The
/// connection window stays at the 65535 default (no initial bump like
/// Chromium's 15 MiB); Firefox's own post-ack WINDOW_UPDATE cadence is a
/// documented partial-fidelity gap until phase C.
pub const FIREFOX_HEADER_TABLE_SIZE: u32 = 64 << 10;
pub const FIREFOX_MAX_FRAME_SIZE: u32 = 128 << 10;
pub const FIREFOX_STREAM_WINDOW: u32 = 16 << 10;

/// Build an h2 client connection configured with the Chromium SETTINGS set.
pub fn chromium_h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(CHROMIUM_STREAM_WINDOW)
        .initial_connection_window_size(CHROMIUM_CONN_WINDOW)
        .max_header_list_size(CHROMIUM_MAX_HEADER_LIST_SIZE);
    builder
}

/// Build an h2 client connection configured with the Firefox SETTINGS set
/// (23.12 wire capture above). No `initial_connection_window_size`: the
/// Firefox capture keeps the 65535 default (documented partial fidelity).
pub fn firefox_h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .header_table_size(FIREFOX_HEADER_TABLE_SIZE)
        .max_frame_size(FIREFOX_MAX_FRAME_SIZE)
        .initial_window_size(FIREFOX_STREAM_WINDOW);
    builder
}

/// Select the h2 SETTINGS builder for a resolved browser profile (phase B).
/// Firefox gets its captured set; every other profile (and `None`) keeps the
/// Chromium set — the interim policy of PARITY §3 (Chromium randomizes its
/// wire shape per connection, so a fixed Chromium order is the sanctioned
/// baseline).
///
/// `stream_window` — AUD-T3B-06: явное переопределение окна приёма
/// стрима (`SETTINGS_INITIAL_WINDOW_SIZE`; паритет mihomo
/// `HTTP2Config.MaxReceiveBufferPerStream` @ `transport/xhttp/client.go:226`).
/// `Some(w)` перекрывает окно отпечатка (вызов сеттера повторно —
/// последний Wins); `None` — окно отпечатка без изменений (дефолт /
/// `max-receive-buffer-per-stream` не задан).
pub fn h2_builder_for_profile(
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    stream_window: Option<u32>,
) -> h2::client::Builder {
    let mut builder = match profile.map(|p| p.id) {
        Some("firefox") => firefox_h2_builder(),
        _ => chromium_h2_builder(),
    };
    if let Some(w) = stream_window {
        // Сеттер мутирует на месте (`&mut self`) — последний вызов Wins.
        builder.initial_window_size(w);
    }
    builder
}

/// Perform one Chromium-fingerprinted h2 exchange over an already-established
/// TLS stream: send the prepared request (headers + optional buffered body),
/// await the response headers, then read the body until `min_bytes` collected
/// or end-of-stream.
///
/// The whole exchange is bounded by `deadline` (headers phase) and by a
/// 5-second per-frame budget (body phase). Returns `(status, body_bytes)`;
/// the caller checks the status via [`expect_success_h2`].
pub async fn chromium_h2_exchange<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body: Option<Bytes>,
    min_bytes: usize,
    deadline: Duration,
) -> Result<(u16, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    h2_exchange_with_profile(stream, request, body, min_bytes, deadline, None, None).await
}

/// Profile-aware variant of [`chromium_h2_exchange`]: the h2 SETTINGS set is
/// selected from the resolved browser profile (phase B; Firefox capture
/// 23.12). `None` keeps the Chromium set.
pub async fn h2_exchange_with_profile<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body: Option<Bytes>,
    min_bytes: usize,
    deadline: Duration,
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    stream_window: Option<u32>,
) -> Result<(u16, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, connection) = h2_builder_for_profile(profile, stream_window)
        .handshake(stream)
        .await
        .map_err(|_| Error::Transport)?;
    // Drive the connection state machine in the background for the life of
    // the request (h2 `Connection` is a future; it completes on shutdown).
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let end_of_stream = body.is_none();
    let (response_future, mut send_stream) = send_request
        .send_request(request, end_of_stream)
        .map_err(|_| Error::Transport)?;
    if let Some(data) = body {
        send_stream
            .send_data(data, true)
            .map_err(|_| Error::Transport)?;
    }

    let response = tokio::time::timeout(deadline, response_future)
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::UnexpectedStatus(status));
    }

    // Body phase: read frames until min_bytes collected or EOF, bounded by
    // deadline and a per-frame budget (mirrors `execute_packet_downlink`).
    let mut recv_stream = response.into_body();
    let mut buf: Vec<u8> = Vec::new();
    let limit = tokio::time::Instant::now() + deadline;
    while buf.len() < min_bytes && tokio::time::Instant::now() < limit {
        match tokio::time::timeout(Duration::from_secs(5), recv_stream.data()).await {
            Ok(Some(Ok(frame))) => {
                // h2 flow-control discipline (fork `share.rs` FlowControl
                // docs): the application MUST release capacity after
                // consuming a frame, else the peer's send window is never
                // replenished. Without it, a response larger than the
                // advertised stream window (Chromium 6 MiB / Firefox
                // 16 KiB) stalls the server, and the per-frame budget
                // below would silently truncate the body — data corruption
                // in the tunnel (negative control: 5.02s stall +
                // truncation at the window boundary). Release-then-copy
                // keeps the wire cadence identical to the captured
                // browsers (h2 batches WINDOW_UPDATE at window/2 — the
                // exact Edge cadence documented above).
                let len = frame.len();
                buf.extend_from_slice(&frame);
                if recv_stream.flow_control().release_capacity(len).is_err() {
                    break;
                }
            }
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => break,
        }
    }
    Ok((status, buf))
}

/// Borrowed-stream variant of [`chromium_h2_exchange`]: drives the h2
/// [`h2::client::Connection`] inline via `tokio::select!` instead of
/// `tokio::spawn`. Required for streams that cannot be `'static` — e.g. the
/// REALITY record adapter ([`aeris_reality::stream::RealityStream`]) borrows
/// its IO from the caller's exchange frame. Wire semantics are identical:
/// Chromium SETTINGS, HEADERS stream priority (via the request extension),
/// fail-closed on frame/handshake errors, same status and body-phase budget.
///
/// The fork's `Builder::handshake` requires only `AsyncRead + AsyncWrite +
/// Unpin` (no `Send`/`'static`) — the `Send + 'static` bound on
/// [`chromium_h2_exchange`] exists purely for the spawn.
pub async fn chromium_h2_exchange_inline<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body: Option<Bytes>,
    min_bytes: usize,
    deadline: Duration,
) -> Result<(u16, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    h2_exchange_inline_with_profile(stream, request, body, min_bytes, deadline, None, None).await
}

/// Profile-aware variant of [`chromium_h2_exchange_inline`] (see
/// [`h2_exchange_with_profile`]).
pub async fn h2_exchange_inline_with_profile<S>(
    mut stream: S,
    request: hyper::http::Request<()>,
    body: Option<Bytes>,
    min_bytes: usize,
    deadline: Duration,
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    stream_window: Option<u32>,
) -> Result<(u16, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut send_request, mut connection) = h2_builder_for_profile(profile, stream_window)
        .handshake(&mut stream)
        .await
        .map_err(|_| Error::Transport)?;

    let end_of_stream = body.is_none();
    let (mut response_future, mut send_stream) = send_request
        .send_request(request, end_of_stream)
        .map_err(|_| Error::Transport)?;
    if let Some(data) = body {
        send_stream
            .send_data(data, true)
            .map_err(|_| Error::Transport)?;
    }

    // Headers phase: poll the connection alongside the response future
    // (h2 processes frames only while the connection is polled). `None`
    // means the connection closed before the head arrived — fail closed.
    let head = tokio::time::timeout(deadline, async {
        tokio::select! {
            r = &mut response_future => Some(r),
            _ = &mut connection => None,
        }
    })
    .await
    .map_err(|_| Error::Transport)?;
    let response = match head {
        Some(Ok(r)) => r,
        Some(Err(_)) | None => return Err(Error::Transport),
    };

    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::UnexpectedStatus(status));
    }

    // Body phase: read frames until min_bytes collected or end-of-stream,
    // bounded by the deadline and a 5-second per-frame budget; the connection
    // stays alive via select (WINDOW_UPDATE processing).
    let mut recv_stream = response.into_body();
    let mut buf: Vec<u8> = Vec::new();
    let limit = tokio::time::Instant::now() + deadline;
    while buf.len() < min_bytes && tokio::time::Instant::now() < limit {
        // Fork signature: `data()` → `Option<Result<Bytes, h2::Error>>`
        // (share.rs). The connection stays alive via select so WINDOW_UPDATE
        // frames are processed while the body streams.
        match tokio::select! {
            d = recv_stream.data() => d,
            _ = &mut connection => break,
            _ = tokio::time::sleep(Duration::from_secs(5)) => break,
        } {
            Some(Ok(frame)) => {
                // h2 flow-control discipline (спавн-вариант выше): явный
                // возврат ёмкости после потребления фрейма, иначе окно
                // противной стороны не восстанавливается и крупный тело
                // молча усечётся по 5-секундному бюджету.
                let len = frame.len();
                buf.extend_from_slice(&frame);
                if recv_stream.flow_control().release_capacity(len).is_err() {
                    break;
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    Ok((status, buf))
}

/// Status check helper mirroring [`crate::client::HttpClient::expect_success`].
pub fn expect_success_h2(status: u16) -> Result<(), Error> {
    if !(200..300).contains(&status) {
        return Err(Error::UnexpectedStatus(status));
    }
    Ok(())
}

/// Stream-up uplink without awaiting the response head: Chromium h2
/// handshake, request head (no EOS), full body with EOS, brief connection
/// poll, then return — the caller drops the connection after the body is on
/// the wire. Mirrors the reference stream-up upload semantics where the uplink
/// response head is not promptly flushed (failures surface on the downlink
/// stream; see [`chromium_h2_uplink_fire_and_forget`]).
pub async fn chromium_h2_send_uplink_headless<S>(
    stream: &mut S,
    request: hyper::http::Request<()>,
    body: Bytes,
) -> Result<(), Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    h2_send_uplink_headless_with_profile(stream, request, body, None, None).await
}

/// Profile-aware variant of [`chromium_h2_send_uplink_headless`] (see
/// [`h2_exchange_with_profile`]).
pub async fn h2_send_uplink_headless_with_profile<S>(
    stream: &mut S,
    request: hyper::http::Request<()>,
    body: Bytes,
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    stream_window: Option<u32>,
) -> Result<(), Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut send_request, mut connection) = h2_builder_for_profile(profile, stream_window)
        .handshake(stream)
        .await
        .map_err(|_| Error::Transport)?;
    let (_response_future, mut send_stream) = send_request
        .send_request(request, false)
        .map_err(|_| Error::Transport)?;
    send_stream
        .send_data(body, true)
        .map_err(|_| Error::Transport)?;
    // Give the server a moment to drain the body before the caller drops the
    // connection (bounded; never blocks the downlink path).
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), &mut connection).await;
    Ok(())
}

/// Incremental downlink body of a Chromium h2 exchange: wraps the h2
/// [`h2::RecvStream`] so callers read frames without owning the connection.
pub struct H2Downlink {
    recv: h2::RecvStream,
    /// PING-луп соединения keep-alive (паритет-фоллоу-аут 5а —
    /// `h-keep-alive-period`): `None` — луп не запрошен (или
    /// персистентная сессия, где луп владеет
    /// [`crate::H2PersistentSession`]). Дроп downlink-а абортит луп:
    /// соединение CONNECTION-уровня живёт до дропа вызывающей
    /// стороной, а эталон пингует ЖИВЫЕ соединения транспорта — без
    /// привязки луп пинговал бы ЗАБРОШЕННОЕ соединение (пинги
    /// продлевали бы его жизнь вместо серверного idle-таймаута).
    ping: Option<tokio::task::JoinHandle<()>>,
}

impl H2Downlink {
    /// Crate-internal constructor (паритет-фоллоу-аут 4б —
    /// [`crate::h2_persistent`]: стримы персистентной сессии;
    /// PING-луп там владеет сессия — [`H2Downlink::ping`] `None`).
    pub(crate) fn from_recv(recv: h2::RecvStream) -> Self {
        Self { recv, ping: None }
    }

    /// Borrow the underlying receive stream (frame-by-frame reads).
    pub fn recv_mut(&mut self) -> &mut h2::RecvStream {
        &mut self.recv
    }
}

impl Drop for H2Downlink {
    fn drop(&mut self) {
        if let Some(ping) = self.ping.take() {
            ping.abort();
        }
    }
}

/// RAII-гард PING-задачи (5а): гасит луп при РАННЕМ выходе (ошибка
/// хендшейка стрима / дедлайн / статус — до возврата downlink-а,
/// который владеет хендлом); на успехе хендл «разоружается»
/// ([`PingOnDrop::disarm`]) и живёт в [`H2Downlink`]-е. Для
/// fire-and-forget аплинка: аборт внешней задачи роняет future —
/// дроп гарда абортит луп (дисциплина `UplinkGuard`).
struct PingOnDrop(Option<tokio::task::JoinHandle<()>>);

impl PingOnDrop {
    fn disarm(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.0.take()
    }
}

impl Drop for PingOnDrop {
    fn drop(&mut self) {
        if let Some(ping) = self.0.take() {
            ping.abort();
        }
    }
}

/// Завести PING-луп соединения (5а): хендл [`h2::PingPong`] берётся
/// из `Connection` ДО передачи соединения в драйв-задачу
/// (`ping_pong` — ОДИН раз на соединение); `None` (период не
/// запрошен либо хендл уже изъят) — лупа нет.
fn keepalive_ping<T>(
    connection: &mut h2::client::Connection<T>,
    keepalive: Option<Duration>,
) -> Option<tokio::task::JoinHandle<()>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let period = keepalive?;
    connection
        .ping_pong()
        .map(|pp| spawn_keepalive_ping(pp, period, None))
}

/// PING-луп keep-alive (паритет-фоллоу-аут 5а — `h-keep-alive-period`;
/// решение владельца 01.01: узлы 3/4 — строгий паритет): ОТДЕЛЬНАЯ
/// задача владеет хендлом [`h2::PingPong`] соединения (хендл берётся
/// из `Connection` ДО передачи соединения в драйв-задачу; `ping_pong`
/// — ОДИН раз на соединение): PING каждый `period` + ожидание PONG.
///
/// Семантика форка h2 (`proto/ping_pong.rs`): `send_ping` →
/// `PENDING_PING`; состояние возвращается в `EMPTY` только после
/// `poll_pong` — fire-and-forget БЕЗ потребления PONG дал бы единственный
/// PING за жизнь соединения, поэтому луп ждёт PONG (ОДИН незавершённый
/// PING). Ошибка (`CLOSED`/broken pipe — соединение мертво) — выход.
/// Смерть соединения гасит луп автоматически: дроп `UserPingsRx`
/// (внутренность `Connection`) ставит `CLOSED` + будит `pong_task`;
/// владелец хендла может абортить задачу раньше (дисциплина
/// `H2PersistentSession::Drop`).
///
/// `ticks` — счётчик успешных PING-циклов (прямая наблюдаемость
/// интервала в тестах; `None` — без счётчика).
pub(crate) fn spawn_keepalive_ping(
    mut ping_pong: h2::PingPong,
    period: Duration,
    ticks: Option<Arc<AtomicUsize>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        // Первый PING — через полный период (не сразу): семантика
        // периода (эталон: `SendPingTimeout` @ `client.go:227`).
        ticker.reset();
        loop {
            ticker.tick().await;
            if ping_pong.ping(h2::Ping::opaque()).await.is_ok() {
                if let Some(counter) = &ticks {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            } else {
                break;
            }
        }
    })
}

/// Open a Chromium-fingerprinted h2 stream on an established TLS connection:
/// handshake, send the request head, optionally pump a live uplink body from
/// a channel, await response headers (bounded by `deadline`), check status.
///
/// Returns `(status, downlink, uplink_guard)`. The uplink pump task is spawned
/// and its handle returned in the guard slot when a body channel is supplied;
/// dropping the guard aborts the pump (mirrors Xray `WaitReadCloser.cancel`).
/// The h2 connection driver runs for the life of the returned downlink.
pub async fn chromium_h2_open<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body_rx: Option<tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>>,
    deadline: Duration,
) -> Result<(u16, H2Downlink, Option<tokio::task::JoinHandle<()>>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // PING-луп не запрошен (legacy-форма без периода — семантика 5а
    // выносится вызывающей стороной через
    // [`h2_open_with_profile`]).
    h2_open_with_profile(stream, request, body_rx, deadline, None, None, None).await
}

/// Profile-aware variant of [`chromium_h2_open`] (see
/// [`h2_exchange_with_profile`]).
///
/// `keepalive` — период PING-лупа keep-alive соединения (паритет-
/// фоллоу-аут 5а — `h-keep-alive-period`; решение владельца 01.01:
/// узлы 3/4 — строгий паритет): `Some(period)` — PING каждый период
/// (первый — через полный период); `None` — без PING. Луп привязан
/// к [`H2Downlink`]: дроп downlink-а абортит его (эталон пингует
/// ЖИВЫЕ соединения транспорта); ранние ошибки (до возврата
/// downlink-а) гасят луп RAII-гардом.
pub async fn h2_open_with_profile<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body_rx: Option<tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>>,
    deadline: Duration,
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    keepalive: Option<Duration>,
    stream_window: Option<u32>,
) -> Result<(u16, H2Downlink, Option<tokio::task::JoinHandle<()>>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, mut connection) = h2_builder_for_profile(profile, stream_window)
        .handshake(stream)
        .await
        .map_err(|_| Error::Transport)?;
    // PING-луп (5а): хендл PING-пары — ДО передачи соединения в
    // драйв-задачу; RAII-гард гасит луп на ранних ошибках (успех —
    // хендл «разоружается» в H2Downlink).
    let mut ping_guard = PingOnDrop(keepalive_ping(&mut connection, keepalive));
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let streaming = body_rx.is_some();
    let (response_future, mut send_stream) = send_request
        .send_request(request, !streaming)
        .map_err(|_| Error::Transport)?;

    // Uplink pump: forward channel chunks as DATA frames; channel close ends
    // the stream; a producer error kills the stream (fail-closed — the server
    // sees a reset and the session fails via the downlink).
    let uplink_guard = body_rx.map(|mut rx| {
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                match chunk {
                    Ok(data) => {
                        if send_stream.send_data(data, false).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send_stream.send_data(Bytes::new(), true);
        })
    });

    let response = tokio::time::timeout(deadline, response_future)
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
    let status = response.status().as_u16();
    expect_success_h2(status)?;
    Ok((
        status,
        H2Downlink {
            recv: response.into_body(),
            ping: ping_guard.disarm(),
        },
        uplink_guard,
    ))
}

/// Fire-and-forget uplink pump for the stream-up mode: handshake, send the
/// request head without EOS, pump body chunks from the channel, close with
/// EOS on channel end, then drive the connection until it completes. The
/// response is deliberately not inspected — Xray does not flush the uplink
/// response promptly in stream-up mode; failures surface on the downlink
/// stream instead. Bounded by a generous deadline so a hung server cannot
/// leak the task forever (the session guard aborts it earlier on drop).
pub async fn chromium_h2_uplink_fire_and_forget<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    h2_uplink_fire_and_forget_with_profile(stream, request, body_rx, None, None, None).await
}

/// Profile-aware variant of [`chromium_h2_uplink_fire_and_forget`] (see
/// [`h2_exchange_with_profile`]).
///
/// `keepalive` — период PING-лупа keep-alive UPlink-соединения
/// (паритет-фоллоу-аут 5а — `h-keep-alive-period`; узлы 3/4 —
/// строгий паритет: долгоживущее соединение пингуется, пока живёт
/// аплинк). RAII-гард внутри future: нормальный выход / ошибка /
/// аборт внешней задачи (дроп `UplinkGuard`) — луп гаснет.
pub async fn h2_uplink_fire_and_forget_with_profile<S>(
    stream: S,
    request: hyper::http::Request<()>,
    mut body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    keepalive: Option<Duration>,
    stream_window: Option<u32>,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, mut connection) = h2_builder_for_profile(profile, stream_window)
        .handshake(stream)
        .await
        .map_err(|_| Error::Transport)?;
    // PING-луп (5а): гард живёт В future функции — дроп (выход/ошибка/
    // аборт внешней задачи) абортит луп.
    let _ping_guard = PingOnDrop(keepalive_ping(&mut connection, keepalive));
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let (_response_future, mut send_stream) = send_request
        .send_request(request, false)
        .map_err(|_| Error::Transport)?;

    while let Some(chunk) = body_rx.recv().await {
        match chunk {
            Ok(data) => {
                if send_stream.send_data(data, false).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = send_stream.send_data(Bytes::new(), true);
    // Keep the connection alive until the server closes it (bounded).
    let _ = tokio::time::timeout(Duration::from_secs(120), _response_future).await;
    Ok(())
}

/// Map a [`PreparedRequest`] body to optional bytes for the h2 exchange.
/// Mirrors `build_http_request`: `Stream` bodies are rejected here (the
/// stream modes run on the hyper-util path until slice 2c).
pub fn prepared_body(prepared: &PreparedRequest) -> Result<Option<Bytes>, Error> {
    match &prepared.body {
        aeris_xhttp::BodyKind::Empty => Ok(None),
        aeris_xhttp::BodyKind::Bytes(b) => Ok(Some(Bytes::from(b.clone()))),
        aeris_xhttp::BodyKind::Stream => Err(Error::StreamNotSupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_settings_constants_match_reference() {
        assert_eq!(CHROMIUM_HEADER_TABLE_SIZE, 65_536);
        assert_eq!(CHROMIUM_STREAM_WINDOW, 6_291_456);
        assert_eq!(CHROMIUM_CONN_WINDOW, 15_728_640);
        assert_eq!(CHROMIUM_MAX_HEADER_LIST_SIZE, 262_144);
    }

    #[test]
    fn firefox_settings_constants_match_capture() {
        // Wire capture 23.12 (headless Firefox 148, holdcapture stand):
        // SETTINGS id=1 65536, id=2 0, id=4 131072, id=5 16384.
        assert_eq!(FIREFOX_HEADER_TABLE_SIZE, 65_536);
        assert_eq!(FIREFOX_MAX_FRAME_SIZE, 131_072);
        assert_eq!(FIREFOX_STREAM_WINDOW, 16_384);
    }

    #[test]
    fn builder_selection_follows_profile() {
        // Phase B routing: the firefox card gets the captured SETTINGS set,
        // every other profile and None keep the Chromium set (interim policy).
        let firefox = aeris_tls::fingerprints::FIREFOX;
        assert_eq!(
            h2_builder_for_profile(Some(&firefox), None)
                .settings()
                .initial_window_size(),
            Some(FIREFOX_STREAM_WINDOW)
        );
        assert_eq!(
            h2_builder_for_profile(Some(&firefox), None).initial_target_connection_window_size(),
            None
        );
        assert_eq!(
            h2_builder_for_profile(Some(&aeris_tls::fingerprints::CHROMIUM), None)
                .initial_target_connection_window_size(),
            Some(CHROMIUM_CONN_WINDOW)
        );
        assert_eq!(
            h2_builder_for_profile(None, None).initial_target_connection_window_size(),
            Some(CHROMIUM_CONN_WINDOW)
        );
    }

    /// AUD-T3B-06 регрессия: явное `stream_window` ПЕРЕКРЫВАЕТ окно
    /// отпечатка (паритет mihomo `HTTP2Config.MaxReceiveBufferPerStream`);
    /// `None` — окно отпечатка без изменений.
    #[test]
    fn builder_stream_window_override() {
        // chromium-дефолт 6 MiB → явное 4096 перекрывает.
        assert_eq!(
            h2_builder_for_profile(None, Some(4096))
                .settings()
                .initial_window_size(),
            Some(4096)
        );
        // firefox-дефолт 16 KiB → явное 8 MiB перекрывает.
        let firefox = aeris_tls::fingerprints::FIREFOX;
        assert_eq!(
            h2_builder_for_profile(Some(&firefox), Some(8 << 20))
                .settings()
                .initial_window_size(),
            Some(8 << 20)
        );
        // None — дефолт отпечатка (chromium 6 MiB).
        assert_eq!(
            h2_builder_for_profile(None, None)
                .settings()
                .initial_window_size(),
            Some(CHROMIUM_STREAM_WINDOW)
        );
    }
}
