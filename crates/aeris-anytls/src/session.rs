//! Асинхронная сессия AnyTLS: TLS-транспорт + мультиплексор стримов.
//!
//! Архитектура (паритет mihomo `transport/anytls/session` @ `af0c8cd6`):
//!
//! ```text
//! AnytlsStream (handle)  ×N
//!   → Session (реестр стримов, sid-аллокатор, SYN-watcher)
//!     → writer-таск (кадры + padding-машина WriteState → TLS-записи)
//!     → recv-таск (кадры → стримы/контроль)
//!       → TLS-сессия (tokio::io::split: независимые read/write половины)
//! ```
//!
//! # Разделение труда тасков
//!
//! * **writer-таск** владеет `WriteHalf` + [`WriteState`] (буферизация
//!   packet 1, padding-машина, счётчик пакетов). Все команды записи
//!   (контрольные кадры, PSH-данные) приходят через `mpsc`-канал —
//!   строгий порядок обработки = сериализация `connLock` mihomo.
//!   Фрагментация PSH > 0xFFFF: ВСЕ кадры одним `writeConn`-вызовом
//!   (семантика mihomo `writeDataFrame` — контiguousность относительно
//!   контрольных кадров).
//! * **recv-таск** владеет `ReadHalf`: цикл чтения кадров →
//!   диспетч (стримы/контроль). Любой выход → [`SessionInner::shutdown`]
//!   (семантика mihomo `recvLoop`: `defer s.Close()`).
//!
//! # SYN-watcher (v2)
//!
//! mihomo `OpenStream`: при `sid >= 2 && peerVersion >= 2` — таймер 3s
//! (ОДИН слот: новый `OpenStream` отменяет предыдущий watcher; ЛЮБОЙ
//! SYNACK отменяет текущий; таймаут → `Close` сессии). Точная копия.
//!
//! # Отклонения от mihomo (документированы)
//!
//! * Входящий `cmdSYN` на клиенте: mihomo создаёт стрим и сразу закрывает
//!   (шлёт FIN); мы — fail-closed закрываем сессию (сервер в AnyTLS НЕ
//!   инициирует стримы; аномалия = ошибка, AGENTS §4).
//! * Неизвестная команда кадра: mihomo игнорирует («can't have data»); мы
//!   закрываем сессию (см. [`crate::wire::Command::from_u8`]).
//! * Закрытие сессии: mihomo `SetDeadline(now)` + `conn.Close()`
//!   (резко, очереди записи гибнут); мы — abort тасков (транспорт
//!   закроется при дропе половин). Контракт тот же: закрытие
//!   асимптотично, queued-FIN может не уйти.
//! * [`AnytlsStream::read`]: сначала drains уже доставленных данных, затем
//!   ошибка смерти (mihomo pipe: данные до закрывающего события — та же
//!   видимость; порядок «данные прежде смерти» безопаснее для релея).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::errmap::map_io_error;
use crate::padding::{PaddingScheme, WriteState};
use crate::wire::{self, CONTROL_SID, Command, Frame, FrameHeader, HEADER_LEN, MAX_FRAME_DATA_LEN};
use crate::{Error, ErrorKind, Result, Rng};

/// Таймаут SYN-watcher (mihomo `OpenStream`: `time.Second*3`).
pub const SYN_WATCHER_TIMEOUT: Duration = Duration::from_secs(3);

/// TLS-стрим поверх TCP (тип транспорта сессии).
pub type TlsTcpStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// Потолки очередей (AGENTS §4 «bounded queues»; решение владельца
/// 27.12 по ANYTLS-BUF-1 — щедрые потолки + документированная политика
/// переполнения по месту). Счёт — СООБЩЕНИЯ: размер одного сообщения
/// ограничен API вызывающей стороны (`write`/PSH-кадры ≤ `MAX_FRAME_DATA_LEN`
/// на кадр), накопление неограниченным быть не может.
///
/// Политика переполнения:
/// * пути ДАННЫХ (`WRITE_QUEUE_CAPACITY`, `STREAM_QUEUE_CAPACITY`) —
///   fail-closed: типизированная ошибка [`ErrorKind::QueueFull`]
///   (переполнение стрима убивает стрим, не сессию);
/// * очередь СОБЫТИЙ (`EVENT_QUEUE_CAPACITY`) — уведомления пула дропаются
///   (состояние сходится путями `SessionDied`/`forget_session`).
pub(crate) const WRITE_QUEUE_CAPACITY: usize = 512;
/// Потолки очередей (см. [`WRITE_QUEUE_CAPACITY`]): per-stream данные.
pub(crate) const STREAM_QUEUE_CAPACITY: usize = 256;
/// Потолки очередей (см. [`WRITE_QUEUE_CAPACITY`]): события клиента.
pub(crate) const EVENT_QUEUE_CAPACITY: usize = 256;

// ---------------------------------------------------------------------------
// Команды writer-таску
// ---------------------------------------------------------------------------

/// Команда записи (канал session → writer-таск; строгий порядок =
/// сериализация mihomo `connLock`).
pub(crate) enum WriteCmd {
    /// Переключить буферизацию (mihomo `OpenStream`: `buffering = false`
    /// сразу после SYN-кадра).
    SetBuffering(bool),
    /// Контрольный кадр (mihomo `writeControlFrame`: таймаут
    /// `control_write_timeout`, ошибка → `Close` сессии).
    Control {
        /// Команда.
        cmd: Command,
        /// StreamId.
        sid: u32,
        /// Данные кадра.
        data: Vec<u8>,
    },
    /// Данные стрима (mihomo `writeDataFrame`: фрагментация ≤ 0xFFFF,
    /// ВСЕ кадры одним `writeConn`; пустые данные — no-op).
    Data {
        /// StreamId.
        sid: u32,
        /// Payload.
        data: Vec<u8>,
    },
}

/// Событие сессии клиентскому супервайзеру (пул).
#[derive(Debug)]
pub(crate) enum ClientEvent {
    /// Сессия умерла (убрать из реестров).
    SessionDied(u64),
    /// Стрим закрыт (вернуть сессию в пул, если жива — mihomo `dieHook`).
    StreamClosed(u64),
}

// ---------------------------------------------------------------------------
// Состояние сессии
// ---------------------------------------------------------------------------

/// Смерть стрима (разделяется между реестром сессии и handle'ом стрима;
/// отделена от [`StreamState`], чтобы `tx` ронялся при удалении из
/// реестра — иначе `rx.recv()` стрима никогда не завершился бы).
#[derive(Debug, Default)]
pub(crate) struct StreamDeath {
    die: AtomicBool,
    err: Mutex<Option<Error>>,
}

impl StreamDeath {
    fn mark_dead(&self, err: Error) {
        if self.die.swap(true, Ordering::AcqRel) {
            return;
        }
        *self.err.lock().expect("stream death lock") = Some(err);
    }
    fn is_dead(&self) -> bool {
        self.die.load(Ordering::Acquire)
    }
    fn peek_err(&self) -> Option<Error> {
        self.err.lock().expect("stream death lock").clone()
    }
}

/// Запись реестра стримов: канал данных + смерть.
pub(crate) struct StreamState {
    /// Bounded (AGENTS §4; [`STREAM_QUEUE_CAPACITY`]): переполнение —
    /// смерть стрима ([`ErrorKind::QueueFull`]), см. `push_to_stream`.
    tx: mpsc::Sender<Vec<u8>>,
    death: Arc<StreamDeath>,
}

/// Разделяемое состояние сессии (владеют: сессия, стримы, таски).
pub(crate) struct SessionInner {
    seq: u64,
    /// Bounded (AGENTS §4; [`WRITE_QUEUE_CAPACITY`]): переполнение —
    /// типизированная ошибка ([`ErrorKind::QueueFull`]).
    write_tx: mpsc::Sender<WriteCmd>,
    /// Bounded (AGENTS §4; [`EVENT_QUEUE_CAPACITY`]): переполнение —
    /// дроп уведомления (пул сходится `SessionDied`-путями).
    events_tx: mpsc::Sender<ClientEvent>,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    /// Следующий sid (старт 1; 0 — зарезервирован под контрольные кадры).
    next_sid: AtomicU32,
    /// Версия пира (mihomo `peerVersion`; ставится из `cmdServerSettings`).
    peer_version: AtomicU8,
    die: AtomicBool,
    /// Схема padding (общая для клиента; сервер может обновить через
    /// `cmdUpdatePaddingScheme` — mihomo `atomic.Pointer` → async RwLock;
    /// snapshot на каждый `writeConn` — семантика `Load()`).
    scheme_store: Arc<tokio::sync::RwLock<Arc<PaddingScheme>>>,
    /// Слот SYN-watcher (ОДИН слот — mihomo `synDone`).
    syn_watcher: Mutex<Option<tokio::task::AbortHandle>>,
    /// Abort-хендлы тасков (закрытие сессии убивает транспорт).
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// Permit-wake для writer-таска (закрытие сессии будит его из
    /// `rx.recv()` — гонка «shutdown до регистрации abort-хендла»
    /// закрыта permit-семантикой `Notify::notify_one`).
    writer_wake: tokio::sync::Notify,
    /// Permit-wake для recv-таска (то же для блокировки на чтении).
    recv_wake: tokio::sync::Notify,
    control_write_timeout: Duration,
    /// `idleSince` для пула (ставится супервайзером при возврате).
    idle_since: Mutex<Instant>,
}

impl SessionInner {
    pub(crate) fn new(
        seq: u64,
        write_tx: mpsc::Sender<WriteCmd>,
        events_tx: mpsc::Sender<ClientEvent>,
        scheme_store: Arc<tokio::sync::RwLock<Arc<PaddingScheme>>>,
        control_write_timeout: Duration,
    ) -> Self {
        Self {
            seq,
            write_tx,
            events_tx,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(1),
            peer_version: AtomicU8::new(0),
            die: AtomicBool::new(false),
            scheme_store,
            syn_watcher: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            writer_wake: tokio::sync::Notify::new(),
            recv_wake: tokio::sync::Notify::new(),
            control_write_timeout,
            idle_since: Mutex::new(Instant::now()),
        }
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.die.load(Ordering::Acquire)
    }

    pub(crate) fn set_idle_since(&self, t: Instant) {
        *self.idle_since.lock().expect("idle lock") = t;
    }

    pub(crate) fn idle_since(&self) -> Instant {
        *self.idle_since.lock().expect("idle lock")
    }

    /// Зарегистрировать таск для abort при закрытии сессии.
    pub(crate) fn register_task(&self, h: tokio::task::AbortHandle) {
        self.tasks.lock().expect("tasks lock").push(h);
    }

    fn get_stream(&self, sid: u32) -> Option<Arc<StreamState>> {
        self.streams
            .lock()
            .expect("streams lock")
            .get(&sid)
            .cloned()
    }

    fn take_stream(&self, sid: u32) -> Option<Arc<StreamState>> {
        self.streams.lock().expect("streams lock").remove(&sid)
    }

    fn remove_stream(&self, sid: u32) {
        self.streams.lock().expect("streams lock").remove(&sid);
    }

    /// Контрольный кадр в writer (ошибка канала = writer мёртв = сессия
    /// при смерти; mihomo `writeControlFrame` ошибка → `Close`).
    /// Переполнение bounded-очереди — типизированный [`ErrorKind::QueueFull`]
    /// (решение владельца 27.12: fail-closed, не неограниченный буфер).
    pub(crate) fn write_control(&self, cmd: Command, sid: u32, data: Vec<u8>) -> Result<()> {
        self.write_tx
            .try_send(WriteCmd::Control { cmd, sid, data })
            .map_err(|err| map_write_queue_error(err, "session writer queue overflow"))
    }

    /// Пустой контроль-кадр (SYN/FIN/HeartResponse).
    pub(crate) fn write_control_empty(&self, cmd: Command, sid: u32) -> Result<()> {
        self.write_control(cmd, sid, Vec::new())
    }

    pub(crate) fn set_buffering(&self, enabled: bool) -> Result<()> {
        self.write_tx
            .try_send(WriteCmd::SetBuffering(enabled))
            .map_err(|err| map_write_queue_error(err, "session writer queue overflow"))
    }

    pub(crate) fn write_data(&self, sid: u32, data: Vec<u8>) -> Result<()> {
        self.write_tx
            .try_send(WriteCmd::Data { sid, data })
            .map_err(|err| map_write_queue_error(err, "session writer queue overflow"))
    }

    /// SYNACK received: снять текущий watcher (любой SYNACK — mihomo).
    fn cancel_syn_watcher(&self) {
        if let Some(h) = self.syn_watcher.lock().expect("watcher lock").take() {
            h.abort();
        }
    }

    /// Событие «стрим закрыт» (пул; только если сессия жива — mihomo
    /// `dieHook`: `if !session.IsClosed()`). Очередь событий bounded:
    /// переполнение — дроп уведомления (решение владельца 27.12; пул
    /// сходится путями `SessionDied`/`forget_session`).
    fn emit_stream_closed(&self) {
        if !self.is_closed() {
            let _ = self.events_tx.try_send(ClientEvent::StreamClosed(self.seq));
        }
    }

    /// Закрытие сессии (идемпотентно): die → стримы локально (без FIN) →
    /// abort тасков (транспорт закроется) → событие клиенту.
    pub(crate) fn shutdown(&self) {
        if self.die.swap(true, Ordering::AcqRel) {
            return;
        }
        // 1. Все стримы — локальная смерть (mihomo Close: closeLocally;
        //    пул-событий нет: dieHook видит закрытую сессию).
        let streams: Vec<Arc<StreamState>> = self
            .streams
            .lock()
            .expect("streams lock")
            .drain()
            .map(|(_, v)| v)
            .collect();
        for st in streams {
            st.death
                .mark_dead(Error::new(ErrorKind::Closed, "session closed"));
        }
        // 2. Убить таски (закрытие транспорта): abort — немедленно;
        //    permit-wake — если таск ещё не зарегистрирован (гонка
        //    spawn/shutdown) или блокирован на recv/чтении.
        let tasks: Vec<tokio::task::AbortHandle> =
            std::mem::take(&mut *self.tasks.lock().expect("tasks lock"));
        for h in tasks {
            h.abort();
        }
        self.writer_wake.notify_one();
        self.recv_wake.notify_one();
        // 3. Клиенту — очистка реестров (очередь событий bounded:
        //    переполнение — дроп, см. [`Self::emit_stream_closed`]).
        let _ = self.events_tx.try_send(ClientEvent::SessionDied(self.seq));
    }
}

/// Маппинг результата `try_send` в bounded-очереди writer'а в ошибку
/// крейта: `Full` — типизированное переполнение (fail-closed, решение
/// владельца 27.12 по ANYTLS-BUF-1), `Closed` — writer мёртв (семантика
/// прежняя: «сессия при смерти»).
fn map_write_queue_error<T>(err: mpsc::error::TrySendError<T>, full_detail: &'static str) -> Error {
    match err {
        mpsc::error::TrySendError::Full(_) => Error::new(ErrorKind::QueueFull, full_detail),
        mpsc::error::TrySendError::Closed(_) => {
            Error::new(ErrorKind::Closed, "session writer died")
        }
    }
}

/// Доставка PSH-полезной нагрузки стриму (диспетч recv-таска):
/// неизвестный sid — отбросить (mihomo: read + discard); receiver умер —
/// пропуск; переполнение bounded-очереди стрима — fail-closed смерть
/// СТРИМА (типизированная [`ErrorKind::QueueFull`] читателю + чистка
/// реестра + пул-событие; сессия жива — остальные стримы не затронуты;
/// решение владельца 27.12: данные не буферизуются неограниченно).
pub(crate) fn push_to_stream(inner: &SessionInner, sid: u32, payload: Vec<u8>) {
    let Some(st) = inner.get_stream(sid) else {
        return;
    };
    match st.tx.try_send(payload) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            inner.remove_stream(sid);
            st.death
                .mark_dead(Error::new(ErrorKind::QueueFull, "stream queue overflow"));
            inner.emit_stream_closed();
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

// ---------------------------------------------------------------------------
// Единые тела (M-16г — паритет-программа: стрим/сессия и половины
// делегируют, логика НЕ дублируется (AGENTS §3); прецедент —
// `aeris-trojan`/`aeris-vmess`)
// ---------------------------------------------------------------------------

/// Тело стрима: чтение (drain `pending` → `rx` → ошибка смерти) —
/// ЕДИНОЕ тело [`AnytlsStream::read`] и [`AnytlsStreamReadHalf::read`].
async fn stream_body_read(
    pending: &mut Vec<u8>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    death: &StreamDeath,
    buf: &mut [u8],
) -> Result<usize> {
    loop {
        if !pending.is_empty() {
            let n = buf.len().min(pending.len());
            buf[..n].copy_from_slice(&pending[..n]);
            pending.drain(..n);
            return Ok(n);
        }
        match rx.recv().await {
            Some(chunk) => *pending = chunk,
            None => {
                // Стрим/сессия умерли: ошибка смерти (mihomo:
                // n=0 + dieErr; dieErr ставится на всех путях смерти).
                return Err(death
                    .peek_err()
                    .unwrap_or_else(|| Error::new(ErrorKind::Closed, "stream closed")));
            }
        }
    }
}

/// Тело стрима: чтение ровно `buf.len()` байт (склеивает фрагменты
/// PSH-кадров) — ЕДИНОЕ тело [`AnytlsStreamReadHalf::read_exact`]
/// (UoT-фрейминг).
async fn stream_body_read_exact(
    pending: &mut Vec<u8>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    death: &StreamDeath,
    buf: &mut [u8],
) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = stream_body_read(pending, rx, death, &mut buf[off..]).await?;
        if n == 0 {
            return Err(Error::new(ErrorKind::Closed, "stream closed"));
        }
        off += n;
    }
    Ok(())
}

/// Тело стрима: запись (проверка смерти → PSH-очередь сессии) —
/// ЕДИНОЕ тело [`AnytlsStream::write`] и
/// [`AnytlsStreamWriteHalf::write`].
fn stream_body_write(
    death: &StreamDeath,
    inner: &SessionInner,
    sid: u32,
    data: &[u8],
) -> Result<()> {
    if death.is_dead() {
        return Err(death
            .peek_err()
            .unwrap_or_else(|| Error::new(ErrorKind::Closed, "stream closed")));
    }
    inner.write_data(sid, data.to_vec())
}

/// Тело стрима: плавное закрытие (FIN + удаление из реестра +
/// пул-событие) — ЕДИНОЕ тело [`AnytlsStream::close`],
/// [`AnytlsStreamWriteHalf::close`] и `Drop` write-половины
/// (идемпотентно — `closed_locally`).
fn stream_body_close(
    closed_locally: &mut bool,
    death: &StreamDeath,
    inner: &SessionInner,
    sid: u32,
) -> Result<()> {
    if *closed_locally {
        return Ok(());
    }
    *closed_locally = true;
    death.mark_dead(Error::new(ErrorKind::Closed, "stream closed"));
    if inner.is_closed() {
        // Сессия уже мертва: реестр(drained) чист; FIN не шлётся
        // (mihomo streamClosed: IsClosed → ErrClosedPipe).
        inner.remove_stream(sid);
        return Ok(());
    }
    // mihomo streamClosed: FIN (ошибка записи убьёт сессию в
    // writer-таске) → удаление из реестра.
    let _ = inner.write_control_empty(Command::Fin, sid);
    inner.remove_stream(sid);
    // dieHook: возврат сессии в пул (событие; сессия жива).
    inner.emit_stream_closed();
    Ok(())
}

// ---------------------------------------------------------------------------
// Сессия (публичная обёртка)
// ---------------------------------------------------------------------------

/// AnyTLS-сессия: один TLS-транспорт × N стримов.
pub(crate) struct Session {
    inner: Arc<SessionInner>,
}

impl Session {
    pub(crate) fn new(inner: Arc<SessionInner>) -> Self {
        Self { inner }
    }

    pub(crate) fn seq(&self) -> u64 {
        self.inner.seq()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub(crate) fn set_idle_since(&self, t: Instant) {
        self.inner.set_idle_since(t);
    }

    pub(crate) fn idle_since(&self) -> Instant {
        self.inner.idle_since()
    }

    /// Закрыть сессию (все стримы — локальная смерть; транспорт — вниз).
    pub(crate) fn close(&self) {
        self.inner.shutdown();
    }

    /// Открыть стрим (mihomo `OpenStream`): sid → watcher → SYN →
    /// buffering=false → реестр.
    pub(crate) fn open_stream(&self) -> Result<AnytlsStream> {
        let inner = &self.inner;
        if inner.is_closed() {
            return Err(Error::new(ErrorKind::Closed, "session closed"));
        }
        let sid = inner.next_sid.fetch_add(1, Ordering::Relaxed);
        if sid == CONTROL_SID {
            // Переполнение sid-пространства (следующий после u32::MAX = 0
            // — зарезервирован): fail-closed вместо тихого переиспользования.
            return Err(Error::new(
                ErrorKind::Exhausted,
                "stream id space exhausted",
            ));
        }
        // SYN-watcher: sid>=2 && peerVersion>=2; ОДИН слот (новый
        // OpenStream отменяет предыдущий watcher — mihomo).
        if sid >= 2 && inner.peer_version.load(Ordering::Acquire) >= 2 {
            let inner_arc = Arc::clone(inner);
            let mut slot = inner.syn_watcher.lock().expect("watcher lock");
            if let Some(h) = slot.take() {
                h.abort();
            }
            let h = tokio::spawn(async move {
                tokio::time::sleep(SYN_WATCHER_TIMEOUT).await;
                // Таймаут без SYNACK → закрыть сессию (mihomo
                // DeadlineWatcher).
                inner_arc.shutdown();
            });
            *slot = Some(h.abort_handle());
        }
        // SYN-кадр (буферизуется, пока buffering=true — packet 1).
        inner.write_control_empty(Command::Syn, sid)?;
        // buffering=false — СРАЗУ после SYN (порядок каналов; mihomo
        // OpenStream: `s.buffering = false` после writeControlFrame).
        inner.set_buffering(false)?;
        // Регистрация стрима (bounded-очередь: AGENTS §4; переполнение —
        // смерть стрима, см. `push_to_stream`).
        let death = Arc::new(StreamDeath::default());
        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        inner.streams.lock().expect("streams lock").insert(
            sid,
            Arc::new(StreamState {
                tx,
                death: Arc::clone(&death),
            }),
        );
        // Проверка смерти после регистрации (mihomo: select die).
        if inner.is_closed() {
            inner.remove_stream(sid);
            return Err(Error::new(ErrorKind::Closed, "session closed"));
        }
        Ok(AnytlsStream {
            sid,
            inner: Arc::clone(inner),
            death,
            rx,
            pending: Vec::new(),
            closed_locally: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Стрим (публичный handle)
// ---------------------------------------------------------------------------

/// AnyTLS-стрим: логическое соединение внутри сессии (мультиплексор).
///
/// Lifecycle (паритет mihomo `session/stream.go`):
/// * [`AnytlsStream::close`] — FIN серверу + удаление из реестра +
///   возврат сессии в пул (mihomo `closeWithError` → `streamClosed` →
///   `dieHook`); идемпотентен; drop — best-effort закрытие.
/// * FIN от сервера / смерть сессии — [`AnytlsStream::read`] вернёт
///   ошибку смерти (данные, доставленные до смерти, — сначала).
pub struct AnytlsStream {
    sid: u32,
    inner: Arc<SessionInner>,
    death: Arc<StreamDeath>,
    /// Bounded (AGENTS §4; [`STREAM_QUEUE_CAPACITY`]): заполняется
    /// recv-таском ([`push_to_stream`]), читается [`AnytlsStream::read`].
    rx: mpsc::Receiver<Vec<u8>>,
    /// Неполный хвост прочитанного PSH (read с buf меньше чанка).
    pending: Vec<u8>,
    closed_locally: bool,
}

impl AnytlsStream {
    /// StreamId стрима (диагностика).
    #[must_use]
    pub fn id(&self) -> u32 {
        self.sid
    }

    /// seq сессии, владеющей стримом (диагностика/пул).
    #[must_use]
    pub fn session_seq(&self) -> u64 {
        self.inner.seq()
    }

    /// Прочитать данные туннеля в `buf`.
    ///
    /// Сначала drains уже доставленные данные (включая хвост предыдущего
    /// чанка); после смерти стрима — ошибка смерти
    /// ([`ErrorKind::Closed`] / [`ErrorKind::RemoteStreamError`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // M-16г: тело — [`stream_body_read`] (единое;
        // [`AnytlsStreamReadHalf`] делегирует в него же).
        stream_body_read(&mut self.pending, &mut self.rx, &self.death, buf).await
    }

    /// Записать данные туннеля (один `writeDataFrame`: фрагментация
    /// ≤ 0xFFFF внутри, контiguousность — mihomo `writeDataFrame`).
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        // M-16г: тело — [`stream_body_write`] (единое;
        // [`AnytlsStreamWriteHalf`] делегирует в него же).
        stream_body_write(&self.death, &self.inner, self.sid, data)
    }

    /// Плавно закрыть стрим: FIN + удаление из реестра + пул-событие.
    /// Идемпотентен (mihomo `Close` → `closeWithError(io.ErrClosedPipe)`).
    pub async fn close(&mut self) -> Result<()> {
        self.close_inner()
    }

    /// Синхронная версия закрытия (используется `Drop`).
    ///
    /// M-16г: тело — [`stream_body_close`] (единое;
    /// [`AnytlsStreamWriteHalf::close`] и его `Drop` делегируют в него
    /// же).
    fn close_inner(&mut self) -> Result<()> {
        stream_body_close(&mut self.closed_locally, &self.death, &self.inner, self.sid)
    }

    /// Расщепить стрим на НЕЗАВИСИМые read/write-половины (M-16г —
    /// паритет сплита `aeris-trojan`/`aeris-vmess`: TUN-мост требует
    /// ДВЕ независимые владеющие половины конкурентных направлений;
    /// стрим AnyTLS уже канал-мультиплексор (приём — `rx`+`pending`,
    /// запись — PSH-очередь `SessionInner`), поэтому сплит —
    /// ПОЛЕВАЯ разборка с Arc-клонами общего состояния (без
    /// `tokio::io::split`).
    ///
    /// Состояния направленно раздельны: read-половина — `rx`/`pending`
    /// (доставка), write-половина — `closed_locally` (идемпотентность
    /// FIN); `death`/`inner`/`sid` — общие (Arc): смерть стрима
    /// видна обоим направлениям. Drop write-половины = best-effort
    /// закрытие (FIN + пул-событие — семантика mihomo `streamClosed`);
    /// Drop read-половины роняет приёмник (доставка прекращается —
    /// [`push_to_stream`] пропускает мёртвый приёмник).
    pub fn split(self) -> (AnytlsStreamReadHalf, AnytlsStreamWriteHalf) {
        // `AnytlsStream` реализует `Drop` — разборка полей запрещена
        // (E0509); сплит выполняется через `mem::replace`:
        // `closed_locally` повышается ЗАРАНЕЕ, поэтому `Drop`
        // становится NO-OP'ом (идемпотентное закрытие), а состояние
        // забирают половины (Write-половинаFIN-шлёт при своём Drop).
        let mut this = self;
        this.closed_locally = true;
        let sid = this.sid;
        let inner_slot = Arc::clone(&this.inner);
        let inner = std::mem::replace(&mut this.inner, inner_slot);
        let death_slot = Arc::clone(&this.death);
        let death = std::mem::replace(&mut this.death, death_slot);
        let rx = std::mem::replace(&mut this.rx, empty_receiver());
        let pending = std::mem::take(&mut this.pending);
        (
            AnytlsStreamReadHalf {
                sid,
                inner: Arc::clone(&inner),
                death: Arc::clone(&death),
                rx,
                pending,
            },
            AnytlsStreamWriteHalf {
                sid,
                inner,
                death,
                closed_locally: false,
            },
        )
    }
}

/// «Мёртвый» приёмник для `mem::replace` в [`AnytlsStream::split`]
/// (E0509: `Drop` запрещает разборку полей): без отправителя —
/// `recv` немедленно вернёт `None` (сам заглушка живёт до конца
/// сплита и дропается вместе оригиналом).
fn empty_receiver() -> mpsc::Receiver<Vec<u8>> {
    let (_tx, rx) = mpsc::channel(1);
    rx
}

impl Drop for AnytlsStream {
    fn drop(&mut self) {
        // Best-effort: drop без явного close = закрытие (FIN по
        // возможности; все операции синхронны).
        let _ = self.close_inner();
    }
}

impl std::fmt::Debug for AnytlsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsStream")
            .field("sid", &self.sid)
            .field("session_seq", &self.inner.seq())
            .field("closed", &self.closed_locally)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Половины стрима (M-16г — паритет-программа: TUN-мост)
// ---------------------------------------------------------------------------

/// Read-половина расщеплённого [`AnytlsStream`] (M-16г): канал
/// доставки (`rx` + хвост `pending` + `death`) — единое тело
/// ([`stream_body_read`]/[`stream_body_read_exact`]).
pub struct AnytlsStreamReadHalf {
    sid: u32,
    inner: Arc<SessionInner>,
    death: Arc<StreamDeath>,
    /// Bounded (AGENTS §4; [`STREAM_QUEUE_CAPACITY`]): заполняется
    /// recv-таском ([`push_to_stream`]), читается [`Self::read`].
    rx: mpsc::Receiver<Vec<u8>>,
    /// Неполный хвост прочитанного PSH (read с buf меньше чанка).
    pending: Vec<u8>,
}

/// Write-половина расщеплённого [`AnytlsStream`] (M-16г): PSH-очередь
/// сессии (`SessionInner`) + идемпотентность FIN — единые тела
/// ([`stream_body_write`]/[`stream_body_close`]). Drop — best-effort
/// закрытие (FIN + пул-событие; семантика mihomo `streamClosed`).
pub struct AnytlsStreamWriteHalf {
    sid: u32,
    inner: Arc<SessionInner>,
    death: Arc<StreamDeath>,
    closed_locally: bool,
}

impl AnytlsStreamReadHalf {
    /// StreamId стрима (диагностика).
    #[must_use]
    pub fn id(&self) -> u32 {
        self.sid
    }

    /// seq сессии, владеющей стримом (диагностика/пул).
    #[must_use]
    pub fn session_seq(&self) -> u64 {
        self.inner.seq()
    }

    /// Прочитать данные туннеля в `buf` (семантика —
    /// [`AnytlsStream::read`]).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        stream_body_read(&mut self.pending, &mut self.rx, &self.death, buf).await
    }

    /// Прочитать ровно `buf.len()` байт (UoT-фрейминг — склеивает
    /// фрагменты PSH-кадров; единое тело [`stream_body_read_exact`]).
    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        stream_body_read_exact(&mut self.pending, &mut self.rx, &self.death, buf).await
    }
}

impl std::fmt::Debug for AnytlsStreamReadHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsStreamReadHalf")
            .field("sid", &self.sid)
            .field("session_seq", &self.inner.seq())
            .finish()
    }
}

impl AnytlsStreamWriteHalf {
    /// StreamId стрима (диагностика).
    #[must_use]
    pub fn id(&self) -> u32 {
        self.sid
    }

    /// seq сессии, владеющей стримом (диагностика/пул).
    #[must_use]
    pub fn session_seq(&self) -> u64 {
        self.inner.seq()
    }

    /// Записать данные туннеля (семантика — [`AnytlsStream::write`]).
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        stream_body_write(&self.death, &self.inner, self.sid, data)
    }

    /// Плавно закрыть стрим (FIN + удаление из реестра + пул-событие;
    /// идемпотентен — семантика [`AnytlsStream::close`]).
    pub async fn close(&mut self) -> Result<()> {
        stream_body_close(&mut self.closed_locally, &self.death, &self.inner, self.sid)
    }
}

impl Drop for AnytlsStreamWriteHalf {
    fn drop(&mut self) {
        // Best-effort: drop без явного close = закрытие (FIN по
        // возможности; все операции синхронны — семантика
        // [`AnytlsStream`] Drop).
        let _ = stream_body_close(&mut self.closed_locally, &self.death, &self.inner, self.sid);
    }
}

impl std::fmt::Debug for AnytlsStreamWriteHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsStreamWriteHalf")
            .field("sid", &self.sid)
            .field("session_seq", &self.inner.seq())
            .field("closed", &self.closed_locally)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Writer-таск
// ---------------------------------------------------------------------------

/// Записать чанки (по одному `write_all` = одна TLS-запись) через
/// padding-машину (snapshot схемы на вызов — семантика mihomo `Load()`).
async fn write_chunks<R: Rng>(
    half: &mut tokio::io::WriteHalf<TlsTcpStream>,
    ws: &mut WriteState,
    scheme_store: &tokio::sync::RwLock<Arc<PaddingScheme>>,
    rng: &mut R,
    frame: Vec<u8>,
) -> Result<()> {
    let scheme = scheme_store.read().await.clone();
    if let Some(chunks) = ws.write_conn(&frame, &scheme, rng)? {
        for chunk in &chunks {
            half.write_all(chunk).await.map_err(map_io_error)?;
            // Flush НА КАЖДЫЙ чанк.rustls шифрует плейнтекст в записи
            // немедленно, но `Ok` от `write_all` НЕ гарантирует
            // доставку в TCP: при `WouldBlock` нижестоящего стрима
            // зашифрованные записи остаются в `sendable_tls` rustls —
            // и без последующей записи/flush остаются там бессрочно
            // (поймано стенд-интеропа: хвост payload >64KB завис в
            // буфере, сервер ждал кадры до закрытия соединения).
            // mihomo/Go-семантика: каждый `conn.Write` = набор записей,
            // СИНХРОННО записанных в транспорт (Go `writeRecordLocked`
            // → `c.write` → `net.Conn.Write` — без буферизации между
            // Write-вызовами); flush на чанк = тот же guarantee +
            // паритет границ записей (чанк = запись/записи, хвост
            // > 16KB фрагментируется внутри чанка — как в Go).
            half.flush().await.map_err(map_io_error)?;
        }
    }
    Ok(())
}

/// Writer-таск сессии: кадры + padding-машина → TLS-записи.
///
/// Выход: канал закрыт (все `SessionInner` дропнуты) / ошибка записи /
/// `die` сессии. Ошибка записи → [`SessionInner::shutdown`] (mihomo
/// `writeControlFrame`: ошибка → `s.Close()`).
pub(crate) async fn writer_task<R: Rng + Send + 'static>(
    mut half: tokio::io::WriteHalf<TlsTcpStream>,
    mut rx: mpsc::Receiver<WriteCmd>,
    inner: Arc<SessionInner>,
    mut rng: R,
) {
    let mut ws = WriteState::new();
    loop {
        // rx.recv() ИЛИ закрытие сессии (permit-wake: гонка
        // «shutdown до регистрации abort-хендла» закрыта).
        let cmd = tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(cmd) => cmd,
                None => break, // канал закрыт — все senders дропнуты
            },
            _ = inner.writer_wake.notified() => break,
        };
        if inner.is_closed() {
            break;
        }
        let result = match cmd {
            WriteCmd::SetBuffering(enabled) => {
                ws.set_buffering(enabled);
                Ok(())
            }
            WriteCmd::Control { cmd, sid, data } => {
                let mut frame = Vec::with_capacity(HEADER_LEN + data.len());
                let frame_enc = Frame { cmd, sid, data };
                if frame_enc.encode(&mut frame).is_err() {
                    // Fail-closed: кадр не сериализуется (данные > u16) —
                    // сессию не портим.
                    inner.shutdown();
                    break;
                }
                // mihomo writeControlFrame: SetWriteDeadline(now+5s).
                let write = write_chunks(&mut half, &mut ws, &inner.scheme_store, &mut rng, frame);
                match tokio::time::timeout(inner.control_write_timeout, write).await {
                    Ok(r) => r,
                    Err(_) => Err(Error::new(
                        ErrorKind::Timeout,
                        "control frame write timed out",
                    )),
                }
            }
            WriteCmd::Data { sid, data } => {
                if data.is_empty() {
                    continue; // mihomo writeDataFrame: len 0 → no-op.
                }
                // Фрагментация: ВСЕ PSH-кадры ОДНИМ writeConn-вызовом
                // (mihomo writeDataFrame — контiguousность).
                let mut frame = Vec::with_capacity(data.len() + wire::HEADER_LEN);
                let mut encode_err = None;
                for chunk in data.chunks(MAX_FRAME_DATA_LEN) {
                    let f = Frame {
                        cmd: Command::Push,
                        sid,
                        data: chunk.to_vec(),
                    };
                    if let Err(e) = f.encode(&mut frame) {
                        encode_err = Some(e);
                        break;
                    }
                }
                if let Some(e) = encode_err {
                    let _ = e;
                    inner.shutdown();
                    break;
                }
                write_chunks(&mut half, &mut ws, &inner.scheme_store, &mut rng, frame).await
            }
        };
        if result.is_err() {
            // Ошибка записи/таймаут → сессия мертва (mihomo).
            inner.shutdown();
            break;
        }
    }
    // Выход: half дропается → при дропе ReadHalf закроется транспорт.
}

// ---------------------------------------------------------------------------
// Recv-таск
// ---------------------------------------------------------------------------

/// Recv-таск сессии: цикл чтения кадров → диспетч.
///
/// Любой выход → [`SessionInner::shutdown`] (mihomo `recvLoop`:
/// `defer s.Close()`).
pub(crate) async fn recv_task(
    mut half: tokio::io::ReadHalf<TlsTcpStream>,
    inner: Arc<SessionInner>,
) {
    let _ = run_recv(&mut half, &inner).await;
    inner.shutdown();
}

async fn run_recv(
    half: &mut tokio::io::ReadHalf<TlsTcpStream>,
    inner: &Arc<SessionInner>,
) -> Result<()> {
    let mut hdr = [0u8; HEADER_LEN];
    loop {
        if inner.is_closed() {
            return Err(Error::new(ErrorKind::Closed, "session closed"));
        }
        // Чтение заголовка ИЛИ закрытие сессии (permit-wake; отмена
        // partially-completed read при смерти сессии допустима —
        // данные сессии уже не нужны).
        tokio::select! {
            r = half.read_exact(&mut hdr) => { r.map_err(map_io_error)?; }
            _ = inner.recv_wake.notified() => {
                return Err(Error::new(ErrorKind::Closed, "session closed"));
            }
        }
        let header = FrameHeader::parse(&hdr)?;
        match header.cmd {
            Command::Push => {
                let mut payload = vec![0u8; header.len as usize];
                if header.len > 0 {
                    half.read_exact(&mut payload).await.map_err(map_io_error)?;
                }
                // Диспетч в стрим (неизвестный sid — отбросить;
                // переполнение очереди стрима — его смерть; mihomo-
                // семантика + bounded-политика 27.12).
                push_to_stream(inner, header.sid, payload);
            }
            Command::Syn => {
                // Аномалия: сервер НЕ инициирует стримы (отклонение от
                // mihomo — fail-closed; см. доку модуля).
                return Err(Error::with_context(
                    ErrorKind::InvalidFrame,
                    "unexpected SYN from server",
                    format!("sid={}", header.sid),
                ));
            }
            Command::SynAck => {
                // Любой SYNACK снимает текущий watcher (mihomo).
                inner.cancel_syn_watcher();
                if header.len > 0 {
                    let mut text = vec![0u8; header.len as usize];
                    half.read_exact(&mut text).await.map_err(map_io_error)?;
                    // Отказ открытия стрима: "remote: <текст>"
                    // (mihomo closeWithError). FIN серверу + пул-событие
                    // (closeWithError → streamClosed).
                    let msg = String::from_utf8_lossy(&text);
                    if let Some(st) = inner.take_stream(header.sid) {
                        st.death.mark_dead(Error::with_context(
                            ErrorKind::RemoteStreamError,
                            "stream open failed",
                            format!("remote: {msg}"),
                        ));
                        let _ = inner.write_control_empty(Command::Fin, header.sid);
                        inner.emit_stream_closed();
                    }
                }
            }
            Command::Fin => {
                // FIN закрывает СТРИМ, не сессию (mihomo closeLocally:
                // без FIN-ответа; пул-событие — dieHook).
                if let Some(st) = inner.take_stream(header.sid) {
                    st.death
                        .mark_dead(Error::new(ErrorKind::Closed, "stream closed by peer"));
                    inner.emit_stream_closed();
                }
            }
            Command::Waste => {
                // Padding-заглушка: прочитать и отбросить (mihomo).
                if header.len > 0 {
                    let mut payload = vec![0u8; header.len as usize];
                    half.read_exact(&mut payload).await.map_err(map_io_error)?;
                }
            }
            Command::Settings => {
                // Клиентские Settings не отправляются сервером; входящие —
                // пропуск (mihomo: обработка только на сервере).
                if header.len > 0 {
                    let mut payload = vec![0u8; header.len as usize];
                    half.read_exact(&mut payload).await.map_err(map_io_error)?;
                }
            }
            Command::Alert => {
                // mihomo: закрытие сессии ТОЛЬКО при непустом тексте;
                // пустой Alert — пропуск.
                if header.len > 0 {
                    let mut text = vec![0u8; header.len as usize];
                    half.read_exact(&mut text).await.map_err(map_io_error)?;
                    let msg = String::from_utf8_lossy(&text).into_owned();
                    return Err(Error::with_context(
                        ErrorKind::RemoteAlert,
                        "alert from server",
                        msg,
                    ));
                }
            }
            Command::UpdatePaddingScheme => {
                if header.len > 0 {
                    let mut raw = vec![0u8; header.len as usize];
                    half.read_exact(&mut raw).await.map_err(map_io_error)?;
                    // mihomo UpdatePaddingScheme: при неуспехе парсинга —
                    // старая схема остаётся (warn).
                    if let Ok(scheme) = PaddingScheme::parse(&raw) {
                        *inner.scheme_store.write().await = Arc::new(scheme);
                    }
                }
            }
            Command::HeartRequest => {
                // Ответ тем же sid (mihomo; клиент heartbeat НЕ
                // инициирует — только отвечает).
                let _ = inner.write_control_empty(Command::HeartResponse, header.sid);
            }
            Command::HeartResponse => {} // mihomo: active keepalive not implemented.
            Command::ServerSettings => {
                if header.len > 0 {
                    let mut payload = vec![0u8; header.len as usize];
                    half.read_exact(&mut payload).await.map_err(map_io_error)?;
                    let entries = wire::decode_settings(&payload);
                    if let Some(v) = wire::settings_get(&entries, "v")
                        && let Ok(n) = v.parse::<u32>()
                    {
                        // mihomo: peerVersion = byte(v) при успешном
                        // Atoi (без проверки >= 2).
                        inner
                            .peer_version
                            .store((n & 0xFF) as u8, Ordering::Release);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_inner(
        seq: u64,
    ) -> (
        Arc<SessionInner>,
        mpsc::Receiver<WriteCmd>,
        mpsc::Receiver<ClientEvent>,
    ) {
        // Bounded-каналы с прод-потолками (AGENTS §4; тесты переполнения
        // строят свои каналы с малой ёмкостью явно).
        let (write_tx, write_rx) = mpsc::channel(WRITE_QUEUE_CAPACITY);
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().unwrap(),
        )));
        let inner = Arc::new(SessionInner::new(
            seq,
            write_tx,
            events_tx,
            scheme,
            Duration::from_secs(5),
        ));
        (inner, write_rx, events_rx)
    }

    // ===== M-16г: сплит-хирургия (половины делегируют в ЕДИНЫЕ тела) =====

    /// Сплит-харнес: минимальная сессия + стрим + канал команд
    /// writer'а + хендл внутреннего состояния (`push_to_stream` —
    /// эмуляция доставки recv-таска).
    fn split_harness() -> (AnytlsStream, mpsc::Receiver<WriteCmd>, Arc<SessionInner>) {
        let (inner, write_rx, _erx) = test_inner(1);
        let session = Session::new(Arc::clone(&inner));
        let stream = session.open_stream().unwrap();
        (stream, write_rx, inner)
    }

    /// Дренаж до первого PSH-`Data` (SYN/SetBuffering пропускаются —
    /// командами `open_stream`).
    async fn drain_data(rx: &mut mpsc::Receiver<WriteCmd>) -> (u32, Vec<u8>) {
        loop {
            match rx.recv().await {
                Some(WriteCmd::Data { sid, data }) => return (sid, data),
                Some(_) => continue,
                None => panic!("канал команд закрыт до DATA"),
            }
        }
    }

    #[tokio::test]
    async fn tcp_split_halves_round_trip() {
        let (stream, mut write_rx, inner) = split_harness();
        let sid = stream.id();
        let (mut read_half, write_half) = stream.split();
        // Write-половина: PSH — в очередь команд writer'а (кадры
        // фраментит writer-таск — тест консумирует команды).
        write_half.write(b"hello split").await.unwrap();
        let (data_sid, data) = drain_data(&mut write_rx).await;
        assert_eq!(data_sid, sid, "PSH ridden на sid стрима");
        assert_eq!(data, b"hello split");
        // Read-половина: доставка тем же каналом, что и реальных
        // данных (эмуляция recv-таска — `push_to_stream`).
        push_to_stream(&inner, sid, b"world split".to_vec());
        let mut buf = [0u8; 32];
        let n = read_half.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world split");
    }

    #[tokio::test]
    async fn tcp_split_write_half_drop_sends_fin() {
        let (stream, mut write_rx, _inner) = split_harness();
        let sid = stream.id();
        let (_read_half, write_half) = stream.split();
        drop(write_half);
        // Drop write-половины = best-effort закрытие (FIN + пул-
        // событие — семантика mihomo `streamClosed`; SYN/
        // SetBuffering пропускаются).
        loop {
            match write_rx.recv().await {
                Some(WriteCmd::Control {
                    cmd: Command::Fin,
                    sid: cmd_sid,
                    ..
                }) => {
                    assert_eq!(cmd_sid, sid);
                    break;
                }
                Some(_) => continue,
                None => panic!("канал закрыт до FIN"),
            }
        }
    }

    #[tokio::test]
    async fn tcp_split_read_half_reports_session_death() {
        let (stream, _write_rx, inner) = split_harness();
        let (mut read_half, _write_half) = stream.split();
        // Смерть сессии видна read-половине (общие `death`/канал —
        // доставка прекращается ошибкой смерти).
        inner.shutdown();
        let mut buf = [0u8; 8];
        let err = read_half.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
    }

    #[test]
    fn sid_allocation_starts_at_one() {
        let (inner, _wrx, _erx) = test_inner(1);
        let session = Session::new(Arc::clone(&inner));
        // sid=1: watcher НЕ ставится (sid < 2).
        let s1 = session.open_stream().unwrap();
        assert_eq!(s1.id(), 1);
        // SYN-кадр в канале writer'а.
        // (проверим через второй стрим + drain)
        let s2 = session.open_stream().unwrap();
        assert_eq!(s2.id(), 2);
        let _ = s1;
        let _ = s2;
    }

    #[test]
    fn stream_close_sends_fin_and_event() {
        let (inner, _wrx, mut erx) = test_inner(7);
        let session = Session::new(Arc::clone(&inner));
        let mut stream = session.open_stream().unwrap();
        // close: FIN + удаление + пул-событие (сессия жива).
        stream.close_inner().unwrap();
        // Событие StreamClosed в канале клиента.
        match erx.try_recv() {
            Ok(ClientEvent::StreamClosed(seq)) => assert_eq!(seq, 7),
            other => panic!("expected StreamClosed, got {other:?}"),
        }
        // Реестр пуст.
        assert!(inner.streams.lock().unwrap().is_empty());
        // Идемпотентность.
        assert!(stream.close_inner().is_ok());
    }

    #[test]
    fn session_close_kills_streams_without_event() {
        let (inner, _wrx, mut erx) = test_inner(9);
        let session = Session::new(Arc::clone(&inner));
        let _stream = session.open_stream().unwrap();
        // Закрытие сессии: стримы мертвы, пул-событий НЕТ (mihomo:
        // dieHook видит закрытую сессию), SessionDied — есть.
        session.close();
        match erx.try_recv() {
            Ok(ClientEvent::SessionDied(seq)) => assert_eq!(seq, 9),
            other => panic!("expected SessionDied, got {other:?}"),
        }
        // StreamClosed не было.
        assert!(matches!(
            erx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn fin_from_peer_closes_stream_not_session() {
        let (inner, _wrx, mut erx) = test_inner(3);
        let session = Session::new(Arc::clone(&inner));
        let _stream = session.open_stream().unwrap();
        // Симуляция: FIN от сервера (логика recv — take_stream + mark +
        // emit; здесь проверяем состояние реестра/событие).
        let st = inner.take_stream(1).unwrap();
        st.death
            .mark_dead(Error::new(ErrorKind::Closed, "stream closed by peer"));
        inner.emit_stream_closed();
        assert!(inner.get_stream(1).is_none());
        assert!(!inner.is_closed()); // сессия жива
        assert!(matches!(erx.try_recv(), Ok(ClientEvent::StreamClosed(3))));
    }

    #[tokio::test]
    async fn stream_read_drains_then_errors() {
        let (inner, _wrx, _erx) = test_inner(1);
        let session = Session::new(Arc::clone(&inner));
        let mut stream = session.open_stream().unwrap();
        // Симуляция доставки: стрим-состояние в реестре держит tx;
        // шлём чанк напрямую через реестр.
        let st = inner.get_stream(1).unwrap();
        st.tx.try_send(b"hello".to_vec()).unwrap();
        // ВАЖНО: тест не должен держать ссылку на StreamState — иначе tx
        // жив и rx.recv() никогда не завершится (дедлок).
        drop(st);
        // Смерть стрима (FIN) → tx дропается (take_stream) → rx закроется.
        inner.take_stream(1);
        let mut buf = [0u8; 16];
        // Сначала данные.
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        // Затем ошибка смерти (rx закрыт, метки смерти нет — аномалия →
        // Closed).
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
    }

    #[test]
    fn write_state_buffering_via_set_buffering() {
        // WriteState: buffering по умолчанию true; SetBuffering(false)
        // снимает буферизацию (семантика writer-таска).
        let mut ws = WriteState::new();
        assert!(ws.buffering());
        ws.set_buffering(false);
        assert!(!ws.buffering());
    }

    // -------------------------------------------------------------------------
    // Bounded-очереди (ANYTLS-BUF-1; решение владельца 27.12)
    // -------------------------------------------------------------------------

    /// Малая сессия для тестов переполнения writer-очереди.
    fn inner_with_write_capacity(capacity: usize) -> (Arc<SessionInner>, mpsc::Receiver<WriteCmd>) {
        let (write_tx, write_rx) = mpsc::channel(capacity);
        let (events_tx, _events_rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().unwrap(),
        )));
        let inner = Arc::new(SessionInner::new(
            1,
            write_tx,
            events_tx,
            scheme,
            Duration::from_secs(5),
        ));
        (inner, write_rx)
    }

    #[test]
    fn write_queue_overflow_is_typed_error() {
        // Переполнение очереди writer'а — типизированный QueueFull
        // (fail-closed), а не неограниченный буфер.
        let (inner, _wrx) = inner_with_write_capacity(2);
        assert!(inner.write_control_empty(Command::Syn, 1).is_ok());
        assert!(inner.write_control_empty(Command::Syn, 2).is_ok());
        let err = inner.write_control_empty(Command::Syn, 3).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::QueueFull);
        // Данные при полной очереди — тот же типизированный отказ.
        let err = inner.write_data(1, b"x".to_vec()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::QueueFull);
        // SetBuffering — тоже.
        let err = inner.set_buffering(false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::QueueFull);
    }

    #[test]
    fn write_queue_closed_maps_to_closed() {
        // Writer мёртв (receiver дропнут) — прежняя семантика Closed.
        let (inner, write_rx) = inner_with_write_capacity(2);
        drop(write_rx);
        let err = inner.write_control_empty(Command::Syn, 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "session writer died");
    }

    #[tokio::test]
    async fn stream_queue_overflow_kills_stream_not_session() {
        // Переполнение per-stream очереди: смерть СТРИМА (типизированная
        // ошибка читателю) + чистка реестра + пул-событие; сессия жива.
        let (inner, _wrx, mut erx) = test_inner(5);
        let session = Session::new(Arc::clone(&inner));
        let stream = session.open_stream().unwrap();
        let sid = stream.id();
        // Честно заполняем очередь до потолка.
        {
            let st = inner.get_stream(sid).unwrap();
            for _ in 0..STREAM_QUEUE_CAPACITY {
                st.tx.try_send(vec![0u8; 4]).unwrap();
            }
        }
        // Следующая доставка — переполнение.
        push_to_stream(&inner, sid, vec![1u8; 4]);
        // Реестр очищен, стрим мёртв с типизированной причиной.
        assert!(inner.get_stream(sid).is_none());
        let death_err = stream.death.peek_err().expect("stream marked dead");
        assert_eq!(death_err.kind(), ErrorKind::QueueFull);
        // Пул-событие (dieHook-семантика).
        assert!(matches!(
            erx.try_recv(),
            Ok(ClientEvent::StreamClosed(seq)) if seq == 5
        ));
        // Сессия ЖИВА (другие стримы не затронуты).
        assert!(!inner.is_closed());
        let _second = session.open_stream().unwrap();
    }

    #[test]
    fn event_queue_overflow_drops_without_panic() {
        // Очередь событий (уведомления): переполнение — дроп без паники
        // (решение владельца 27.12); состояние сессии при этом корректно.
        let (write_tx, _write_rx) = mpsc::channel(WRITE_QUEUE_CAPACITY);
        let (events_tx, mut events_rx) = mpsc::channel(1);
        let scheme = Arc::new(tokio::sync::RwLock::new(Arc::new(
            PaddingScheme::default_scheme().unwrap(),
        )));
        let inner = Arc::new(SessionInner::new(
            3,
            write_tx,
            events_tx,
            scheme,
            Duration::from_secs(5),
        ));
        inner.emit_stream_closed(); // 1-е — встанет в очередь.
        inner.emit_stream_closed(); // 2-е — Full → дроп (без паники).
        inner.shutdown(); // SessionDied → тоже дроп (очередь полна).
        assert!(inner.is_closed());
        let _ = events_rx.try_recv();
    }
}
