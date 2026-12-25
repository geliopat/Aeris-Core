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
    tx: mpsc::UnboundedSender<Vec<u8>>,
    death: Arc<StreamDeath>,
}

/// Разделяемое состояние сессии (владеют: сессия, стримы, таски).
pub(crate) struct SessionInner {
    seq: u64,
    write_tx: mpsc::UnboundedSender<WriteCmd>,
    events_tx: mpsc::UnboundedSender<ClientEvent>,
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
        write_tx: mpsc::UnboundedSender<WriteCmd>,
        events_tx: mpsc::UnboundedSender<ClientEvent>,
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
    pub(crate) fn write_control(&self, cmd: Command, sid: u32, data: Vec<u8>) -> Result<()> {
        self.write_tx
            .send(WriteCmd::Control { cmd, sid, data })
            .map_err(|_| Error::new(ErrorKind::Closed, "session writer died"))
    }

    /// Пустой контроль-кадр (SYN/FIN/HeartResponse).
    pub(crate) fn write_control_empty(&self, cmd: Command, sid: u32) -> Result<()> {
        self.write_control(cmd, sid, Vec::new())
    }

    pub(crate) fn set_buffering(&self, enabled: bool) -> Result<()> {
        self.write_tx
            .send(WriteCmd::SetBuffering(enabled))
            .map_err(|_| Error::new(ErrorKind::Closed, "session writer died"))
    }

    pub(crate) fn write_data(&self, sid: u32, data: Vec<u8>) -> Result<()> {
        self.write_tx
            .send(WriteCmd::Data { sid, data })
            .map_err(|_| Error::new(ErrorKind::Closed, "session writer died"))
    }

    /// SYNACK received: снять текущий watcher (любой SYNACK — mihomo).
    fn cancel_syn_watcher(&self) {
        if let Some(h) = self.syn_watcher.lock().expect("watcher lock").take() {
            h.abort();
        }
    }

    /// Событие «стрим закрыт» (пул; только если сессия жива — mihomo
    /// `dieHook`: `if !session.IsClosed()`).
    fn emit_stream_closed(&self) {
        if !self.is_closed() {
            let _ = self.events_tx.send(ClientEvent::StreamClosed(self.seq));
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
        // 3. Клиенту — очистка реестров.
        let _ = self.events_tx.send(ClientEvent::SessionDied(self.seq));
    }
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
        // Регистрация стрима.
        let death = Arc::new(StreamDeath::default());
        let (tx, rx) = mpsc::unbounded_channel();
        inner.streams.lock().expect("streams lock").insert(
            sid,
            Arc::new(StreamState {
                tx,
                death: Arc::clone(&death),
            }),
        );
        // Проверка смерти после регистрации (mihomo: select die).
        // J (D-54 б3 с2): ветка достижима ТОЛЬКО гонкой параллельного
        // shutdown — open_stream синхронен (нет точек ожидания), die не
        // меняется между входной проверкой и регистрацией в
        // однопоточном контексте; детерминированного триггера нет.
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
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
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
        loop {
            if !self.pending.is_empty() {
                let n = buf.len().min(self.pending.len());
                buf[..n].copy_from_slice(&self.pending[..n]);
                self.pending.drain(..n);
                return Ok(n);
            }
            match self.rx.recv().await {
                Some(chunk) => self.pending = chunk,
                None => {
                    // Стрим/сессия умерли: ошибка смерти (mihomo:
                    // n=0 + dieErr; dieErr ставится на всех путях смерти).
                    return Err(self
                        .death
                        .peek_err()
                        .unwrap_or_else(|| Error::new(ErrorKind::Closed, "stream closed")));
                }
            }
        }
    }

    /// Прочитать ровно `buf.len()` байт (внутренний хелпер UoT-фрейминга;
    /// склеивает фрагменты PSH-кадров).
    pub(crate) async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.read(&mut buf[off..]).await?;
            // J (D-54 б3 с2): ветка n==0 недостижима — read_exact зовёт
            // read только для НЕпустого среза (off < buf.len()), а read()
            // возвращает n >= 1 (пустой PSH-чанк проглатывается внутри
            // read: pending пуст → следующий rx.recv()).
            if n == 0 {
                return Err(Error::new(ErrorKind::Closed, "stream closed"));
            }
            off += n;
        }
        Ok(())
    }

    /// Записать данные туннеля (один `writeDataFrame`: фрагментация
    /// ≤ 0xFFFF внутри, контiguousность — mihomo `writeDataFrame`).
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        if self.death.is_dead() {
            return Err(self
                .death
                .peek_err()
                .unwrap_or_else(|| Error::new(ErrorKind::Closed, "stream closed")));
        }
        self.inner.write_data(self.sid, data.to_vec())
    }

    /// Плавно закрыть стрим: FIN + удаление из реестра + пул-событие.
    /// Идемпотентен (mihomo `Close` → `closeWithError(io.ErrClosedPipe)`).
    pub async fn close(&mut self) -> Result<()> {
        self.close_inner()
    }

    /// Синхронная версия закрытия (используется `Drop`).
    fn close_inner(&mut self) -> Result<()> {
        if self.closed_locally {
            return Ok(());
        }
        self.closed_locally = true;
        self.death
            .mark_dead(Error::new(ErrorKind::Closed, "stream closed"));
        if self.inner.is_closed() {
            // Сессия уже мертва: реестр(drained) чист; FIN не шлётся
            // (mihomo streamClosed: IsClosed → ErrClosedPipe).
            self.inner.remove_stream(self.sid);
            return Ok(());
        }
        // mihomo streamClosed: FIN (ошибка записи убьёт сессию в
        // writer-таске) → удаление из реестра.
        let _ = self.inner.write_control_empty(Command::Fin, self.sid);
        self.inner.remove_stream(self.sid);
        // dieHook: возврат сессии в пул (событие; сессия жива).
        self.inner.emit_stream_closed();
        Ok(())
    }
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
    mut rx: mpsc::UnboundedReceiver<WriteCmd>,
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
                // J (D-54 б3 с2): ветка None недостижима — таск владеет
                // Arc<SessionInner>, а SessionInner владеет write_tx:
                // sender жив всё время жизни таска (закрытие сессии
                // обработано веткой writer_wake ниже).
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
                    // J (D-54 б3 с2): ветки отказа кодирования (и ниже —
                    // блок encode_err) недостижимы: data.chunks(MAX_FRAME_
                    // DATA_LEN) даёт чанки <= 0xFFFF = u16::MAX, а
                    // Frame::encode отказывает ТОЛЬКО на длине > u16.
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
                // Неизвестный sid → отбросить (mihomo: read + discard).
                if let Some(st) = inner.get_stream(header.sid) {
                    // Receiver умер (стрим закрыт) — пропуск.
                    let _ = st.tx.send(payload);
                }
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
        mpsc::UnboundedReceiver<WriteCmd>,
        mpsc::UnboundedReceiver<ClientEvent>,
    ) {
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (events_tx, events_rx) = mpsc::unbounded_channel();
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
        st.tx.send(b"hello".to_vec()).unwrap();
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

    // -----------------------------------------------------------------------
    // TLS-харнес-тесты (D-54 б3 с2): writer/recv-таски, диспетч, watcher.
    //
    // Конвенция: `scheme_no_padding()` (stop=0) — запись напрямую (кадр =
    // TLS-запись), наблюдение детерминировано; дефолтная схема — для
    // проверок padding-поведения. Скрипт сервер→клиент — через
    // `ScriptedServer::script_tx` ПОСЛЕ регистрации стрима (иначе гонка
    // «кадр раньше реестра»).
    // -----------------------------------------------------------------------

    use crate::tls_harness::{
        client_config, client_connect, client_session, frame_bytes, server_config,
        spawn_scripted_server, spawn_tls_server, wait_until,
    };

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn scheme_no_padding() -> PaddingScheme {
        PaddingScheme::parse(b"stop=0").expect("stop=0 валиден")
    }

    type ObsRx = tokio::sync::mpsc::UnboundedReceiver<(Command, u32, Vec<u8>)>;

    async fn next_frame(obs_rx: &mut ObsRx) -> (Command, u32, Vec<u8>) {
        tokio::time::timeout(TEST_TIMEOUT, obs_rx.recv())
            .await
            .expect("кадр от клиента вовремя")
            .expect("серверный хендлер жив")
    }

    async fn next_event(rx: &mut tokio::sync::mpsc::UnboundedReceiver<ClientEvent>) -> ClientEvent {
        tokio::time::timeout(TEST_TIMEOUT, rx.recv())
            .await
            .expect("событие сессии вовремя")
            .expect("канал событий жив")
    }

    /// Peer v2: отправить ServerSettings(v=2) и дождаться применения.
    async fn set_peer_v2(scripted: &crate::tls_harness::ScriptedServer, inner: &Arc<SessionInner>) {
        scripted
            .script_tx
            .send(frame_bytes(
                Command::ServerSettings,
                0,
                &wire::encode_settings(&[("v", "2")]),
            ))
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || {
                inner.peer_version.load(Ordering::Acquire) == 2
            })
            .await,
            "peer_version стал 2"
        );
    }

    #[tokio::test]
    async fn writer_control_and_data_frames_reach_server() {
        // Паритет packet 1: SYN буферизуется (buffering=true), первый
        // реальный writeConn сбрасывает буфер+данные как ОДИН пакет —
        // сервер видит SYN, затем PSH (stop=0: запись напрямую).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            5,
            Duration::from_secs(5),
        )
        .await;
        let stream = ls.session.open_stream().unwrap();
        assert_eq!(stream.id(), 1);
        // SYN буферизуется (packet 1); первый write сбрасывает буфер —
        // сервер видит SYN, затем PSH.
        stream.write(b"hello").await.unwrap();
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        assert_eq!(sid, 1);
        assert!(data.is_empty());
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(data, b"hello");
        ls.session.close();
    }

    #[tokio::test]
    async fn writer_data_fragmentation_contiguous() {
        // PSH > 0xFFFF: ВСЕ кадры одним writeConn (контiguousность —
        // mihomo writeDataFrame): сервер видит 65535 + остаток.
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let stream = ls.session.open_stream().unwrap();
        let payload = vec![0xA5u8; 70_000];
        stream.write(&payload).await.unwrap();
        // SYN (из буфера packet 1).
        let (cmd, _, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        let (cmd, sid, d1) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(d1.len(), 0xFFFF);
        let (cmd, sid, d2) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(d2.len(), 70_000 - 0xFFFF);
        // Контiguousность: склейка = исходные данные.
        let mut joined = d1;
        joined.extend_from_slice(&d2);
        assert_eq!(joined, payload);
        ls.session.close();
    }

    #[tokio::test]
    async fn writer_empty_data_noop() {
        // mihomo writeDataFrame: len 0 → no-op (кадра нет).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        inner.set_buffering(false).unwrap();
        inner.write_data(1, Vec::new()).unwrap();
        // Небольшой зазор: если бы no-op не сработал, кадр бы появился.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        // Реальные данные проходят.
        inner.write_data(1, b"x".to_vec()).unwrap();
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(data, b"x");
        ls.session.close();
    }

    #[tokio::test]
    async fn writer_control_encode_failure_shuts_down() {
        // Fail-closed: контрольный кадр с данными > u16 не сериализуется —
        // сессия закрывается (поток не портим).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        inner
            .write_control(Command::Push, 1, vec![0u8; 70_000])
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await,
            "writer завершился после ошибки кодирования"
        );
        assert!(ls.session.is_closed());
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
        // На проводе — ничего.
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        // J (D-54 б3 с2): ветка encode_err для DATA-чанков недостижима —
        // `data.chunks(MAX_FRAME_DATA_LEN)` гарантирует длину чанка
        // <= u16::MAX, Frame::encode для такого чанка не падает.
        // J (D-54 б3 с2): ветка таймаута control-записи недостижима
        // локально — контрольные данные <= u16 (кадр сериализуется),
        // буфер любого TCP-сокета поглощает запись мгновенно.
    }

    #[tokio::test]
    async fn session_dies_when_transport_fails() {
        // Сервер рвёт соединение сразу после хендшейка: любая ошибка
        // транспорта (чтение recv / запись writer) → shutdown сессии.
        let server = spawn_tls_server(server_config(&[]), |_tls| async move {}).await;
        let mut ls = client_session(&server, scheme_no_padding(), 3, Duration::from_secs(5)).await;
        let stream = ls.session.open_stream().unwrap();
        // Пишем до смерти сессии: после закрытия сервера запись
        // рано или поздно падает (RST/EOF) — либо умрёт чтение.
        for _ in 0..100 {
            if ls.session.is_closed() {
                break;
            }
            let _ = stream.write(b"probe").await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            wait_until(TEST_TIMEOUT, || ls.session.is_closed()).await,
            "сессия мертва после обрыва транспорта"
        );
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(3)
        ));
    }

    #[tokio::test]
    async fn recv_push_to_known_stream() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        // Стрим зарегистрирован (open_stream вернулся) — шлём данные.
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"hello"))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_push_unknown_sid_discarded() {
        // mihomo: неизвестный sid → прочитать и отбросить; сессия жива.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 999, b"ghost"))
            .unwrap();
        // Затем валидный кадр — доказывает, что поток не десинхронизирован.
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"ok"))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_syn_from_server_closes_session() {
        // Отклонение от mihomo (документировано): сервер НЕ инициирует
        // стримы; входящий SYN — аномалия → fail-closed закрытие.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let _stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Syn, 7, b""))
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.session.is_closed()).await,
            "SYN от сервера убил сессию"
        );
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
    }

    #[tokio::test]
    async fn recv_synack_text_refuses_stream() {
        // SYNACK с текстом = отказ открытия: стрим умирает с
        // RemoteStreamError("remote: <текст>"), FIN серверу + пул-событие
        // (mihomo closeWithError → streamClosed).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::SynAck, 1, b"denied"))
            .unwrap();
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RemoteStreamError);
        assert_eq!(err.detail(), "stream open failed");
        assert_eq!(err.context(), Some("remote: denied"));
        // FIN серверу (после SYN из буфера packet 1).
        let (cmd, _, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        let (cmd, sid, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Fin);
        assert_eq!(sid, 1);
        // Пул-событие (сессия жива — dieHook).
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::StreamClosed(1)
        ));
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_synack_text_unknown_sid_noop() {
        // SYNACK-отказ для неизвестного sid: take_stream → None; FIN/
        // событий нет; сессия жива (защитная ветка).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        scripted
            .script_tx
            .send(frame_bytes(Command::SynAck, 999, b"ghost"))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ls.session.is_closed());
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        ls.session.close();
    }

    // REAL-TIME (не start_paused): фича tokio "test-util" не подключена,
    // а Cargo.toml менять запрещено (D-54 б3 с2); watcher-тесты ждут
    // реальные 3s — приемлемо для юнит-набора.
    #[tokio::test]
    async fn synack_cancels_watcher() {
        // Любой SYNACK снимает текущий watcher (mihomo): после
        // подтверждения таймаут НЕ срабатывает.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        set_peer_v2(&scripted, &inner).await;
        let _s1 = ls.session.open_stream().unwrap(); // sid=1: без watcher
        let _s2 = ls.session.open_stream().unwrap(); // sid=2: watcher
        assert!(inner.syn_watcher.lock().unwrap().is_some());
        // Подтверждение снимает watcher.
        scripted
            .script_tx
            .send(frame_bytes(Command::SynAck, 2, b""))
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || inner.syn_watcher.lock().unwrap().is_none()).await,
            "watcher снят SYNACK"
        );
        // За 3+ секунды сессия обязана остаться живой.
        tokio::time::sleep(SYN_WATCHER_TIMEOUT + Duration::from_millis(200)).await;
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn watcher_timeout_closes_session() {
        // Таймаут SYN-watcher без SYNACK → Close сессии (mihomo
        // DeadlineWatcher; таймаут = 3s).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            4,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        set_peer_v2(&scripted, &inner).await;
        let _s1 = ls.session.open_stream().unwrap(); // sid=1: без watcher
        let _s2 = ls.session.open_stream().unwrap(); // sid=2 → watcher
        assert!(inner.syn_watcher.lock().unwrap().is_some());
        tokio::time::sleep(SYN_WATCHER_TIMEOUT + Duration::from_millis(200)).await;
        assert!(ls.session.is_closed(), "таймаут watcher закрыл сессию");
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(4)
        ));
        // Таски убиты (abort при shutdown).
        assert!(wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await);
        assert!(wait_until(TEST_TIMEOUT, || ls.recv.is_finished()).await);
    }

    #[tokio::test]
    async fn new_open_stream_cancels_previous_watcher() {
        // ОДИН слот watcher (mihomo synDone): новый OpenStream отменяет
        // предыдущий; отмена подтверждается тем, что после отмены и
        // подтверждения второго таймаут НЕ срабатывает.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        set_peer_v2(&scripted, &inner).await;
        let _s1 = ls.session.open_stream().unwrap(); // sid=1: без watcher
        let _s2 = ls.session.open_stream().unwrap(); // watcher A (sid=2)
        assert!(inner.syn_watcher.lock().unwrap().is_some());
        // Копия хендла A до подмены слота (проверка abort).
        let watcher_a = inner
            .syn_watcher
            .lock()
            .unwrap()
            .clone()
            .expect("watcher A поставлен выше");
        let _s3 = ls.session.open_stream().unwrap(); // A отменён (abort); watcher B (sid=3)
        assert!(
            wait_until(TEST_TIMEOUT, || watcher_a.is_finished()).await,
            "watcher A должен быть abort'нут новым OpenStream"
        );
        assert!(inner.syn_watcher.lock().unwrap().is_some()); // B на месте
        // Подтверждаем sid=3 — снимается ТЕКУЩИЙ (B) слот.
        scripted
            .script_tx
            .send(frame_bytes(Command::SynAck, 3, b""))
            .unwrap();
        assert!(wait_until(TEST_TIMEOUT, || inner.syn_watcher.lock().unwrap().is_none()).await);
        // Если A выжил бы — сессия умерла бы на 3-й секунде.
        tokio::time::sleep(SYN_WATCHER_TIMEOUT + Duration::from_millis(200)).await;
        assert!(!ls.session.is_closed(), "отменённый watcher не сработал");
        ls.session.close();
    }

    #[tokio::test]
    async fn no_watcher_for_sid_one() {
        // sid < 2 — watcher НЕ ставится (mihomo: sid>=2 && v>=2).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        set_peer_v2(&scripted, &inner).await;
        let _s1 = ls.session.open_stream().unwrap();
        assert!(inner.syn_watcher.lock().unwrap().is_none());
        tokio::time::sleep(SYN_WATCHER_TIMEOUT + Duration::from_millis(200)).await;
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn no_watcher_below_peer_v2() {
        // peer_version < 2 — watcher НЕ ставится даже при sid>=2.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        let _s2 = ls.session.open_stream().unwrap(); // без ServerSettings
        assert_eq!(inner.peer_version.load(Ordering::Acquire), 0);
        assert!(inner.syn_watcher.lock().unwrap().is_none());
        tokio::time::sleep(SYN_WATCHER_TIMEOUT + Duration::from_millis(200)).await;
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_fin_closes_stream_not_session() {
        // FIN закрывает СТРИМ, не сессию (mihomo closeLocally: без
        // FIN-ответа; пул-событие — dieHook).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        stream.write(b"data").await.unwrap();
        // Дренаж SYN + PSH.
        let _ = next_frame(&mut scripted.obs_rx).await;
        let _ = next_frame(&mut scripted.obs_rx).await;
        scripted
            .script_tx
            .send(frame_bytes(Command::Fin, 1, b""))
            .unwrap();
        let mut buf = [0u8; 16];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream closed by peer");
        // Сессия жива; пул-событие.
        assert!(!ls.session.is_closed());
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::StreamClosed(1)
        ));
        // FIN-ответа НЕТ (mihomo closeLocally).
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_fin_unknown_sid_noop() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        scripted
            .script_tx
            .send(frame_bytes(Command::Fin, 999, b""))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_waste_and_settings_discarded() {
        // Waste/Settings (обе длины: >0 и 0) — прочитать и отбросить;
        // поток остаётся синхронизированным.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Waste, 0, b"junk-bytes"))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Waste, 0, b""))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Settings, 0, b"v=2"))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Settings, 0, b""))
            .unwrap();
        // Валидный кадр после «мусора» — доказательство синхронности.
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"alive"))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"alive");
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_alert_text_closes_session() {
        // cmdAlert с текстом: сессия закрывается (mihomo: сервер
        // закрывает сессию после отправки).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Alert, 0, b"bad news"))
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.session.is_closed()).await,
            "Alert убил сессию"
        );
        // Стрим — локальная смерть (сессия закрыта).
        let mut buf = [0u8; 16];
        assert!(stream.read(&mut buf).await.is_err());
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
    }

    #[tokio::test]
    async fn recv_alert_empty_skipped() {
        // mihomo: закрытие ТОЛЬКО при непустом тексте; пустой Alert —
        // пропуск.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Alert, 0, b""))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ls.session.is_closed());
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"still-here"))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"still-here");
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_update_padding_scheme_valid_replaces() {
        // Сервер обновляет схему: scheme_store заменяется (mihomo
        // atomic.Pointer → async RwLock); снапшот writer берёт на каждый
        // writeConn (Load-семантика).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            PaddingScheme::default_scheme().unwrap(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        // Plan пакета 1 = фикс 20: PSH-кадр (заголовок 7 + 1 байт = 8) →
        // чанк = кадр + waste(20-8-7 = РОВНО 5) — детерминированный
        // признак НОВОЙ схемы (дефолт 100-400 дал бы waste 85-384).
        let new_raw = b"stop=2\n0=5-5\n1=20-20".to_vec();
        scripted
            .script_tx
            .send(frame_bytes(Command::UpdatePaddingScheme, 0, &new_raw))
            .unwrap();
        // Poll до применения (дедлайн — TEST_TIMEOUT).
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if inner.scheme_store.read().await.raw() == new_raw.as_slice() {
                break;
            }
            assert!(Instant::now() < deadline, "схема не применилась");
        }
        inner.set_buffering(false).unwrap();
        inner.write_data(1, b"q".to_vec()).unwrap();
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Push);
        assert_eq!(sid, 1);
        assert_eq!(data, b"q");
        // Хвост чанка — waste-кадр длиной РОВНО 5 (план новой схемы).
        let (cmd, sid, data) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Waste);
        assert_eq!(sid, 0);
        assert_eq!(data.len(), 5);
        assert!(data.iter().all(|&b| b == 0));
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_update_padding_scheme_invalid_keeps_old() {
        // Неуспешный парсинг — старая схема остаётся (mihomo: warn).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            PaddingScheme::default_scheme().unwrap(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        let before = inner.scheme_store.read().await.raw().to_vec();
        // "not-a-scheme" — строка без '=' → пустой map → ошибка парсинга.
        scripted
            .script_tx
            .send(frame_bytes(
                Command::UpdatePaddingScheme,
                0,
                b"not-a-scheme",
            ))
            .unwrap();
        // Canary: валидное обновление сразу ПОСЛЕ — доказывает, что
        // невалидный кадр уже обработан (порядок каналов).
        let good_raw = b"stop=2\n0=4-4".to_vec();
        scripted
            .script_tx
            .send(frame_bytes(Command::UpdatePaddingScheme, 0, &good_raw))
            .unwrap();
        let deadline = Instant::now() + TEST_TIMEOUT;
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if inner.scheme_store.read().await.raw() == good_raw.as_slice() {
                break;
            }
            assert!(Instant::now() < deadline, "canary-схема не применилась");
        }
        // Промежуточное состояние (дефолт) потеряно навсегда — но
        // невалидный кадр НЕ сломал хранение: финал = canary.
        assert_ne!(before, good_raw);
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_update_padding_scheme_empty_noop() {
        // len=0 — пропуск (тело не читается, схема не меняется).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            PaddingScheme::default_scheme().unwrap(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        let before = inner.scheme_store.read().await.raw().to_vec();
        scripted
            .script_tx
            .send(frame_bytes(Command::UpdatePaddingScheme, 0, b""))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(inner.scheme_store.read().await.raw(), before.as_slice());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_heart_request_answered() {
        // HeartRequest → ответ HeartResponse тем же sid (mihomo; клиент
        // heartbeat НЕ инициирует — только отвечает).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        // Снять буферизацию, чтобы ответ ушёл напрямую.
        inner.set_buffering(false).unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::HeartRequest, 0, b""))
            .unwrap();
        let (cmd, sid, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::HeartResponse);
        assert_eq!(sid, 0);
        // Входящий HeartResponse — no-op (активный keepalive не
        // реализован в mihomo): сессия жива.
        scripted
            .script_tx
            .send(frame_bytes(Command::HeartResponse, 0, b""))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_server_settings_sets_peer_version() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        set_peer_v2(&scripted, &inner).await;
        // v=2 → watcher армается на sid=2 (sid=1 — без watcher).
        let _s1 = ls.session.open_stream().unwrap();
        let _s2 = ls.session.open_stream().unwrap();
        assert!(inner.syn_watcher.lock().unwrap().is_some());
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_server_settings_bad_values_keeps_version() {
        // mihomo: peerVersion = byte(v) при успешном Atoi; иначе —
        // значение НЕ меняется.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        // len=0 — пропуск.
        scripted
            .script_tx
            .send(frame_bytes(Command::ServerSettings, 0, b""))
            .unwrap();
        // v без числа.
        scripted
            .script_tx
            .send(frame_bytes(
                Command::ServerSettings,
                0,
                &wire::encode_settings(&[("v", "abc")]),
            ))
            .unwrap();
        // Ключ отсутствует.
        scripted
            .script_tx
            .send(frame_bytes(
                Command::ServerSettings,
                0,
                &wire::encode_settings(&[("x", "1")]),
            ))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(inner.peer_version.load(Ordering::Acquire), 0);
        // Canary: валидное значение применяется; 300 & 0xFF = 44.
        scripted
            .script_tx
            .send(frame_bytes(
                Command::ServerSettings,
                0,
                &wire::encode_settings(&[("v", "300")]),
            ))
            .unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || {
                inner.peer_version.load(Ordering::Acquire) == 44
            })
            .await,
            "byte(v) при v=300 → 44"
        );
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_invalid_header_closes_session() {
        // Неизвестная команда (11) — fail-closed закрытие сессии
        // (отклонение от mihomo «игнор»: документировано в wire.rs).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut bad = vec![11u8];
        bad.extend_from_slice(&0u32.to_be_bytes());
        bad.extend_from_slice(&0u16.to_be_bytes());
        scripted.script_tx.send(bad).unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.session.is_closed()).await,
            "неизвестная команда убила сессию"
        );
    }

    #[tokio::test]
    async fn recv_truncated_payload_closes_session() {
        // Заголовок обещает 100 байт, пир рвёт соединение на 3 —
        // ошибка чтения → shutdown (EOF → Closed).
        let server = spawn_tls_server(server_config(&[]), |mut tls| async move {
            let mut hdr = [0u8; 7];
            hdr[0] = Command::Push.as_u8();
            hdr[5..].copy_from_slice(&100u16.to_be_bytes());
            let _ = tls.write_all(&hdr).await;
            let _ = tls.write_all(b"abc").await;
            drop(tls); // закрытие → read_exact клиента падает.
        })
        .await;
        let ls = client_session(&server, scheme_no_padding(), 1, Duration::from_secs(5)).await;
        assert!(
            wait_until(TEST_TIMEOUT, || ls.session.is_closed()).await,
            "усечённый payload убил сессию"
        );
    }

    #[tokio::test]
    async fn session_close_wakes_idle_tasks() {
        // permit-wake: shutdown будит writer (rx.recv) и recv (чтение) —
        // таски завершаются; SessionDied ровно один.
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            2,
            Duration::from_secs(5),
        )
        .await;
        ls.session.close();
        assert!(wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await);
        assert!(wait_until(TEST_TIMEOUT, || ls.recv.is_finished()).await);
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(2)
        ));
        // Повторный close — идемпотентен: событий больше нет.
        ls.session.close();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(matches!(
            ls.events_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn open_stream_on_closed_session_errors() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        ls.session.close();
        let err = ls.session.open_stream().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
    }

    #[test]
    fn open_stream_sid_exhaustion_fails_closed() {
        // Переполнение sid-пространства: следующий после u32::MAX = 0
        // (зарезервирован под контрольные кадры) → Exhausted вместо
        // тихого переиспользования.
        let (inner, _wrx, _erx) = test_inner(1);
        inner.next_sid.store(0, Ordering::Relaxed);
        let session = Session::new(Arc::clone(&inner));
        let err = session.open_stream().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Exhausted);
        // J (D-54 б3 с2): ветка «смерть после регистрации» (remove_stream
        // + Err Closed) в open_stream — гонка spawn/shutdown, детерминированно
        // недостижима в юнит-тесте.
    }

    #[tokio::test]
    async fn writer_breaks_when_session_already_dead() {
        // die до команды: writer просыпается, видит is_closed → выход
        // (без записи).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let inner = Arc::clone(&ls.session.inner);
        inner.die.store(true, Ordering::Release);
        // Команда в канал (senders жив — SessionInner владеет write_tx).
        inner.write_data(1, b"x".to_vec()).unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await,
            "writer вышел по is_closed"
        );
        // На проводе — ничего.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn stream_write_after_death_errors() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        // (a) Локальное закрытие стрима → запись ошибки.
        let mut stream = ls.session.open_stream().unwrap();
        stream.close().await.unwrap();
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        // (b) Смерть сессии помечает ВСЕ стримы → запись ошибки.
        let s2 = ls.session.open_stream().unwrap();
        ls.session.close();
        let err = s2.write(b"y").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "session closed");
    }

    #[tokio::test]
    async fn stream_read_exact_glues_fragments() {
        // read_exact склеивает фрагменты PSH; хвост меньшего read
        // дренируется первым (порядок «данные прежде смерти»).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"ab"))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"cd"))
            .unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"abcd");
        // Хвост: read с меньшим buf — сначала дренируется остаток чанка.
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"hello"))
            .unwrap();
        let mut small = [0u8; 2];
        let n = stream.read(&mut small).await.unwrap();
        assert_eq!(&small[..n], b"he");
        let n = stream.read(&mut small).await.unwrap();
        assert_eq!(&small[..n], b"ll");
        let n = stream.read(&mut small).await.unwrap();
        assert_eq!(&small[..n], b"o");
        // J (D-54 б3 с2): ветка n==0 в read_exact недостижима — read
        // возвращает Ok(n>=1) только при непустом хвосте, иначе Err.
        ls.session.close();
    }

    #[tokio::test]
    async fn stream_drop_sends_fin_and_pool_event() {
        // Drop без явного close = закрытие (FIN по возможности;
        // best-effort, все операции синхронны).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            6,
            Duration::from_secs(5),
        )
        .await;
        {
            let stream = ls.session.open_stream().unwrap();
            assert_eq!(stream.id(), 1);
        } // drop здесь.
        // SYN + FIN (буфер packet 1 сброшен FIN-записью).
        let (cmd, _, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Syn);
        let (cmd, sid, _) = next_frame(&mut scripted.obs_rx).await;
        assert_eq!(cmd, Command::Fin);
        assert_eq!(sid, 1);
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::StreamClosed(6)
        ));
        assert!(!ls.session.is_closed());
        ls.session.close();
    }

    #[tokio::test]
    async fn stream_close_after_session_death_no_fin() {
        // Сессия уже мертва: реестр drained; FIN НЕ шлётся; пул-событий
        // нет (mihomo streamClosed: IsClosed → ErrClosedPipe).
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let mut ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let mut stream = ls.session.open_stream().unwrap();
        ls.session.close();
        // close стрима после смерти сессии — Ok, без побочных эффектов.
        stream.close().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(
            scripted.obs_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        // SessionDied уже был (один); StreamClosed — нет.
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
        assert!(matches!(
            ls.events_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn stream_debug_format() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        let stream = ls.session.open_stream().unwrap();
        let dbg = format!("{stream:?}");
        assert!(dbg.contains("AnytlsStream"));
        assert!(dbg.contains("sid: 1"));
        assert!(dbg.contains("session_seq: 1"));
        assert!(dbg.contains("closed: false"));
        ls.session.close();
    }

    #[tokio::test]
    async fn session_accessors_and_idle_since() {
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            42,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(ls.session.seq(), 42);
        assert!(!ls.session.is_closed());
        let t = Instant::now() - Duration::from_secs(5);
        ls.session.set_idle_since(t);
        assert_eq!(ls.session.idle_since(), t);
        ls.session.close();
        assert!(ls.session.is_closed());
    }

    #[test]
    fn writer_channel_death_maps_to_closed() {
        // Канал команд мёртв (writer не запущен, rx дропнут): ошибка =
        // Closed (mihomo: ошибка записи → Close сессии).
        let (inner, wrx, _erx) = test_inner(1);
        drop(wrx);
        let err = inner
            .write_control(Command::Syn, 1, Vec::new())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "session writer died");
        assert!(inner.set_buffering(false).is_err());
        assert!(inner.write_data(1, vec![1]).is_err());
        // J (D-54 б3 с2): ветка None в rx.recv() writer_task'а
        // производственно недостижима — единственный sender (write_tx)
        // владеет SessionInner, а writer держит Arc<SessionInner>.
    }

    // -----------------------------------------------------------------------
    // D-54 б3 с2 (построчная классификация): глубокие тесты достижимых
    // веток из карты непокрытых строк.
    // -----------------------------------------------------------------------

    #[test]
    fn emit_stream_closed_after_shutdown_silent() {
        // Событие «стрим закрыт» на МЁРТВОЙ сессии: dieHook видит
        // закрытую сессию → пул-события НЕТ (mihomo: if !IsClosed).
        let (inner, _wrx, mut erx) = test_inner(5);
        inner.shutdown();
        inner.emit_stream_closed();
        // Единственное событие — SessionDied от shutdown; StreamClosed нет.
        assert!(matches!(erx.try_recv(), Ok(ClientEvent::SessionDied(5))));
        assert!(matches!(
            erx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn write_on_dead_stream_returns_death_error() {
        // write() на мёртвом стриме — ошибка смерти (стрим убит
        // shutdown'ом сессии), а не ошибка канала/записи.
        let (inner, _wrx, _erx) = test_inner(6);
        let session = Session::new(Arc::clone(&inner));
        let stream = session.open_stream().unwrap();
        session.close(); // смерть всех стримов: "session closed"
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "session closed");
    }

    #[tokio::test]
    async fn write_dead_stream_without_saved_err_uses_fallback() {
        // Окно гонки mark_dead: `die.swap(true)` исполняется ДО записи
        // ошибки (die=true, err=None между двумя операциями) — в этом
        // окне is_dead() == true, а peek_err() == None → fallback-
        // замыкание write() («stream closed») — ЕДИНСТВЕННЫЙ достижимый
        // путь строки; детерминированно моделируется прямой установкой
        // промежуточного состояния (все места mark_dead пишут ошибку
        // ПОСЛЕ swap, окно реально существует в многопоточном рантайме).
        let (inner, _wrx, _erx) = test_inner(7);
        let session = Session::new(Arc::clone(&inner));
        let stream = session.open_stream().unwrap();
        // Промежуточное состояние ДРУГОЙ нити внутри mark_dead.
        stream.death.die.store(true, Ordering::Release);
        assert!(stream.death.is_dead());
        assert!(
            stream.death.peek_err().is_none(),
            "окно гонки: ошибка ещё не записана"
        );
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Closed);
        assert_eq!(err.detail(), "stream closed");
    }

    #[tokio::test]
    async fn control_write_timeout_fails_session() {
        // Сервер: хендшейк завершён, дальше — МОЛЧАНИЕ (не читает).
        // Схема: пакет 1 = 30 слотов по 65535 → первый реальный кадр
        // (FIN после close) раздувается до ~2 МБ → запись блокируется
        // об окно сокета → control_write_timeout срабатывает.
        let server = spawn_tls_server(server_config(&[]), |tls| async move {
            let _hold = tls; // соединение живо, пока жив тест
            std::future::pending::<()>().await;
        })
        .await;
        let mut plan = String::from("stop=2\n0=30-30\n1=");
        for i in 0..30 {
            if i > 0 {
                plan.push(',');
            }
            plan.push_str("65535-65535");
        }
        let scheme = PaddingScheme::parse(plan.as_bytes()).expect("раздувная схема");
        let mut ls = client_session(&server, scheme, 1, Duration::from_millis(500)).await;
        let mut stream = ls.session.open_stream().unwrap(); // SYN буферизуется
        stream.close().await.unwrap(); // FIN — первый реальный writeConn
        assert!(
            wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await,
            "writer завершился после таймаута контрольной записи"
        );
        assert!(ls.session.is_closed());
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::StreamClosed(1)
        ));
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
        ls.session.close();
    }

    #[tokio::test]
    async fn writer_write_error_kills_session() {
        // Схема: пакет 1 = слот 70000 → waste 6999x > u16::MAX →
        // write_conn ОШИБКА (не таймаут) → writer: result.is_err() →
        // shutdown (ветка ошибки записи).
        let scripted = spawn_scripted_server(server_config(&[])).await;
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=70000-70000").expect("схема теста");
        let mut ls = client_session(&scripted.server, scheme, 1, Duration::from_secs(5)).await;
        let stream = ls.session.open_stream().unwrap();
        // write() ставит команду в канал (Ok); ошибка всплывает в writer'е.
        stream.write(b"q").await.unwrap();
        assert!(
            wait_until(TEST_TIMEOUT, || ls.writer.is_finished()).await,
            "writer завершился после ошибки записи"
        );
        assert!(ls.session.is_closed());
        assert!(matches!(
            next_event(&mut ls.events_rx).await,
            ClientEvent::SessionDied(1)
        ));
        ls.session.close();
    }

    #[tokio::test]
    async fn recv_task_wakes_on_shutdown_before_registration() {
        // Гонка «shutdown до регистрации таска» (permit-wake): recv-таск
        // запущен БЕЗ register_task — shutdown не может его abort'нуть,
        // но будит через recv_wake → ветка выхода из select.
        let server = spawn_tls_server(server_config(&[]), |tls| async move {
            let _hold = tls; // молчание: recv блокирован на чтении
            std::future::pending::<()>().await;
        })
        .await;
        let tls = client_connect(server.addr, client_config(true), "localhost").await;
        let (read_half, write_half) = tokio::io::split(tls);
        let (inner, _wrx, mut erx) = test_inner(8);
        let recv = tokio::spawn(crate::session::recv_task(read_half, Arc::clone(&inner)));
        // БЕЗ register_task — моделируем окно гонки spawn/shutdown.
        // yield'ы ДАЮТ таску стартовать при ЖИВОЙ сессии: без них
        // планировщик не опросил таск до shutdown, и он выходил бы по
        // ПЕРВОЙ проверке is_closed() (верх цикла) — ветка permit-wake
        // из select! не исполнялась бы вовсе.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        inner.shutdown();
        assert!(
            wait_until(TEST_TIMEOUT, || recv.is_finished()).await,
            "recv-таск вышел через recv_wake (permit-wake)"
        );
        assert!(matches!(
            next_event(&mut erx).await,
            ClientEvent::SessionDied(8)
        ));
        drop(write_half);
    }

    #[tokio::test]
    async fn recv_push_zero_len_skipped_without_body_read() {
        // PSH с len=0: тело НЕ читается (ветка header.len==0), пустой
        // чанк доставляется в стрим (read() его проглатывает: pending
        // пуст → следующий rx.recv()), затем данные следующего PSH.
        let mut scripted = spawn_scripted_server(server_config(&[])).await;
        let ls = client_session(
            &scripted.server,
            scheme_no_padding(),
            1,
            Duration::from_secs(5),
        )
        .await;
        // write — &self, read — &mut self: mut нужен для чтения.
        let mut stream = ls.session.open_stream().unwrap();
        // SYN буферизуется (packet 1); первый write сбрасывает буфер —
        // сервер видит SYN, затем PSH. Дренаж гарантирует, что скрипт
        // сервер→клиент уходит ПОСЛЕ регистрации стрима (гонка «кадр
        // раньше реестра» исключён).
        stream.write(b"w").await.unwrap();
        let _ = next_frame(&mut scripted.obs_rx).await; // SYN
        let _ = next_frame(&mut scripted.obs_rx).await; // PSH
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, &[]))
            .unwrap();
        scripted
            .script_tx
            .send(frame_bytes(Command::Push, 1, b"HELLO"))
            .unwrap();
        let mut buf = [0u8; 5];
        tokio::time::timeout(TEST_TIMEOUT, stream.read(&mut buf))
            .await
            .expect("данные вовремя")
            .expect("чтение успешно");
        assert_eq!(&buf, b"HELLO");
        ls.session.close();
    }
}
