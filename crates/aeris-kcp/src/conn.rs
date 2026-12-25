//! KCP-соединение — чистая комната оркл `transport/mkcp/conn.go`
//! @ `af0c8cd6` (v1.19.35).
//!
//! # Архитектура
//!
//! [`MkcpStream`] — `AsyncRead + AsyncWrite` поверх UDP-сокета:
//!
//! * **reader-задача**: `recv_from` → [`PacketCodec::read_datagram`]
//!   → [`ConnInner::input`]; ошибка аутентификации — отбрасывание
//!   датаграммы (оркл `packetReader.read` → `return nil`);
//! * **flush-задача**: тикер TTI + `Notify` (паритет `flushNotify`
//!   канал ёмкостью 1) + `watch`-канал завершения; под мьютексом
//!   вычисляет сегменты (ACK/данные/ping), вне мьютекса — отправка
//!   (оркл `writeSegments`: до 5 попыток, сон 100 мс, ошибка
//!   игнорируется);
//! * **состояние** — `std::sync::Mutex<ConnInner>`: все критические
//!   секции синхронны (асинхронная работа — только `recv`/`send`/
//!   таймеры вне мьютекса), поэтому `poll_read`/`poll_write`
//!   берут мьютекс легально (без await внутри).
//!
//! # Паритет арифметики
//!
//! Вся арифметика повторяет оркл Go: `u32`-переполнение через
//! `wrapping_*` (оркл: `uint32` молча переполняется), целочисленное
//! деление, пороги `0x7fffffff`-семантика вычитаний (`wrapping_sub` +
//! сравнение). Timestamps — миллисекунды от создания соединения
//! ([`ConnInner::elapsed`], оркл `c.elapsed()`).
//!
//! # Отклонения от оркл (документированы)
//!
//! * **Дедлайны** (`SetReadDeadline`/`SetWriteDeadline`) не
//!   реализуются: сессионный слой Aeris (tokio) дедлайнов не
//!   использует; внутренние таймеры машины состояний (30000 idle,
//!   8000/4000/15000 терминальные, 3000 ping) сохранены полностью.
//! * **Backpressure**: оркл reader-goroutine кладёт датаграммы в
//!   канал ёмкостью 1024 и **отбрасывает** при переполнении
//!   (select-default); Aeris reader-задача применяет датаграммы
//!   последовательно (естественный backpressure через сокет) —
//!   wire-поведение идентично, кроме режимов перегрузки.
//! * **Drop** инициирует close-handshake идемпотентно (как явный
//!   `close()`); фоновые задачи живут до завершения разрыва
//!   (ограничено таймаутами оркл: худший случай ~23 с = 15000 +
//!   8000). Оркл goroutine-и живут до terminate независимо от ссылок
//!   вызывающей стороны; Rust-задачи не могут течь бесконечно после
//!   Drop.
//! * **Короткая запись**: оркл `Write` блокируется до полной записи
//!   или ошибки; `poll_write` может вернуть короткую запись
//!   (контракт `AsyncWrite` — вызывающий повторяет; сессионный слой
//!   использует `write_all`).
//! * **`poll_shutdown` при уже идущем закрытии** ждёт завершения
//!   (оркл `Close` вернул бы `net.ErrClosed` немедленно);
//!   идемпотентность сохранена, семантика — «дождаться».
//! * **Conv-счётчик**: оркл `globalConv uint32 = uint32(uint16(rand))`
//!   и `atomic.AddUint32` (обрезка до u16 при конвертации); Aeris —
//!   тот же контракт через `AtomicU32` + CSPRNG-инициализация
//!   (при сбое CSPRNG — fallback на время; conv не секрет).

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::Error;
use crate::config::MkcpConfig;
use crate::packet::PacketCodec;
use crate::segment::{
    COMMAND_PING, COMMAND_TERMINATE, DATA_SEGMENT_OVERHEAD, DataSegment, OPTION_CLOSE, Segment,
};

/// Состояния соединения (оркл `connState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    /// нормальное состояние.
    Active,
    /// инициатор закрыл, ждёт подтверждения peer.
    ReadyToClose,
    /// peer закрыл, ждёт инициатора.
    PeerClosed,
    /// отправка TERMINATE.
    Terminating,
    /// peer отправляет TERMINATE.
    PeerTerminating,
    /// завершено.
    Terminated,
}

/// ACK-элемент очереди подтверждения (оркл `ackItem`).
#[derive(Clone, Copy, Debug)]
struct AckItem {
    number: u32,
    timestamp: u32,
    next_flush: u32,
}

/// Сегмент в окне отправки с рантайм-полями (оркл `dataSegment`
/// сериализует только wire-поля; `transmit`/`timeout` — рантайм).
#[derive(Clone, Debug)]
struct PendingSegment {
    segment: DataSegment,
    transmit: u32,
    timeout: u32,
}

/// mKCP-стрим поверх UDP-сокета (Mihomo `network: mkcp`/`kcp`).
pub struct MkcpStream {
    inner: Arc<Mutex<ConnInner>>,
}

/// Общее состояние соединения (под мьютексом).
struct ConnInner {
    cfg: MkcpConfig,
    conv: u16,
    created: Instant,
    mss: usize,
    // RTT/RTO (оркл updateRTTLocked/updatePeerRTOLocked).
    rto: u32,
    rtt_variation: u32,
    srtt: u32,
    min_rtt: u32,
    rto_updated: u32,
    // Машина состояний.
    state: ConnState,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
    // Приём.
    read_buf: VecDeque<u8>,
    recv_cache: BTreeMap<u32, DataSegment>,
    recv_next: u32,
    ack_list: Vec<AckItem>,
    ack_dirty: bool,
    // Отправка.
    send_window: Vec<PendingSegment>,
    send_next: u32,
    first_unacked: u32,
    remote_recv_win: u32,
    total_in_flight_size: u32,
    control_window: u32,
    first_unacked_was_updated: bool,
    // Оповещения.
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    close_waker: Option<Waker>,
    flush_notify: Arc<tokio::sync::Notify>,
    done: bool,
    done_tx: watch::Sender<bool>,
}

/// Глобальный conversation-счётчик (оркл `globalConv`).
static GLOBAL_CONV: OnceLock<AtomicU32> = OnceLock::new();

fn next_conv() -> u16 {
    let counter = GLOBAL_CONV.get_or_init(|| {
        // Оркл: `uint32(uint16(rand.Int63() >> 47))` — случайные 16 бит.
        let mut buf = [0u8; 2];
        let start = aws_lc_rs::rand::fill(&mut buf)
            .map(|_| u32::from(u16::from_be_bytes(buf)))
            // J (D-54 б3): сбой системного CSPRNG (aws_lc_rs::rand)
            // не инжектируется из теста — защитная ветка; conv не
            // секрет, fallback на время допустим.
            .unwrap_or_else(|_| {
                // Fallback (conv не секрет): время в мс как u32.
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u32)
                    .unwrap_or(0)
            });
        AtomicU32::new(start)
    });
    // Оркл: `uint16(atomic.AddUint32(&globalConv, 1))` — инкремент и
    // обрезка до u16 (переполнение u32 молча переполняется).
    (counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)) as u16
}

fn lock(inner: &Mutex<ConnInner>) -> MutexGuard<'_, ConnInner> {
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}

/// mss соединения (оркл `newConn`: `mtu - overhead - 18`, мин 576).
fn stream_mss(mtu: u32, overhead: usize) -> usize {
    let mss = i64::from(mtu) - overhead as i64 - DATA_SEGMENT_OVERHEAD as i64;
    if mss < 576 { 576 } else { mss as usize }
}

impl MkcpStream {
    /// Соединение из готового UDP-сокета (оркл `Dial`: сокет +
    /// конфиг; conv — из глобального счётчика). Сокет — `Arc`:
    /// вызывающая сторона (aeris-connect `UdpStreamHandle`) может
    /// держать свой ссылочный счётчик до завершения стрима.
    /// Запускает reader/flush-задачи (требуется tokio-рантайм).
    pub fn new(socket: Arc<UdpSocket>, remote: SocketAddr, cfg: MkcpConfig) -> Result<Self, Error> {
        Self::with_conversation(socket, remote, cfg, next_conv())
    }

    /// Соединение с заданным conversation id. Публичный API
    /// (оркл) всегда берёт conv из глобального счётчика; явный conv
    /// нужен тестам (две стороны одной сессии) и симуляции
    /// сервера-листенера (оркл `listener.go`: сервер принимает conv
    /// клиента).
    pub(crate) fn with_conversation(
        socket: Arc<UdpSocket>,
        remote: SocketAddr,
        cfg: MkcpConfig,
        conv: u16,
    ) -> Result<Self, Error> {
        cfg.validate()?;
        let codec = PacketCodec::new(&cfg)?;
        let mss = stream_mss(cfg.mtu_v(), codec.overhead());
        let min_rtt = cfg.tti_v();
        let control_window = cfg.sending_in_flight_size();
        let tti_ms = u64::from(cfg.tti_v());
        let (done_tx, done_rx) = watch::channel(false);
        let flush_notify = Arc::new(tokio::sync::Notify::new());
        let inner = Arc::new(Mutex::new(ConnInner {
            cfg,
            conv,
            created: Instant::now(),
            mss,
            rto: 100,
            rtt_variation: 0,
            srtt: 0,
            min_rtt,
            rto_updated: 0,
            state: ConnState::Active,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            read_buf: VecDeque::new(),
            recv_cache: BTreeMap::new(),
            recv_next: 0,
            ack_list: Vec::new(),
            ack_dirty: false,
            send_window: Vec::new(),
            send_next: 0,
            first_unacked: 0,
            remote_recv_win: 32,
            total_in_flight_size: 0,
            control_window,
            first_unacked_was_updated: false,
            read_waker: None,
            write_waker: None,
            close_waker: None,
            flush_notify: flush_notify.clone(),
            done: false,
            done_tx,
        }));
        // Reader-задача (оркл Dial: goroutine чтения + Input).
        tokio::spawn(reader_loop(
            Arc::clone(&socket),
            codec.clone(),
            Arc::clone(&inner),
            done_rx.clone(),
        ));
        // Flush-задача (оркл flushLoop).
        tokio::spawn(flusher_loop(
            socket,
            remote,
            codec,
            Arc::clone(&inner),
            done_rx,
            tti_ms,
        ));
        Ok(Self { inner })
    }

    /// Conversation id соединения (диагностика/тесты).
    pub fn conversation(&self) -> u16 {
        lock(&self.inner).conv
    }

    /// MSS соединения (диагностика/тесты).
    pub fn mss(&self) -> usize {
        lock(&self.inner).mss
    }
}

// ---------------------------------------------------------------------------
// Задачи reader/flush
// ---------------------------------------------------------------------------

/// Reader-задача: датаграммы → сегменты → [`ConnInner::input`].
async fn reader_loop(
    socket: Arc<UdpSocket>,
    mut codec: PacketCodec,
    inner: Arc<Mutex<ConnInner>>,
    mut done: watch::Receiver<bool>,
) {
    // Оркл: буфер 64 КиБ.
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            biased;
            _ = done.changed() => break,
            res = socket.recv_from(&mut buf) => {
                let Ok((n, _peer)) = res else { break };
                let segments = match codec.read_datagram(&buf[..n]) {
                    Ok(segments) => segments,
                    // Оркл: ошибка аутентификации → отброс
                    // датаграммы (соединение не рвётся).
                    Err(_) => continue,
                };
                if segments.is_empty() {
                    continue;
                }
                let mut st = lock(&inner);
                let (wake_flush, terminate) = st.input(&segments);
                if wake_flush {
                    st.flush_notify.notify_one();
                }
                drop(st);
                if terminate {
                    do_terminate(&inner);
                }
            }
        }
    }
}

/// Flush-задача: тикер TTI + flush-уведомления + завершение.
async fn flusher_loop(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    mut codec: PacketCodec,
    inner: Arc<Mutex<ConnInner>>,
    mut done: watch::Receiver<bool>,
    tti_ms: u64,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(tti_ms));
    // Оркл `time.NewTicker`: пропущенные тики не копяттся.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let flush_notify = Arc::clone(&lock(&inner).flush_notify);
    loop {
        tokio::select! {
            biased;
            _ = done.changed() => break,
            _ = ticker.tick() => {}
            _ = flush_notify.notified() => {}
        }
        flush_once(&inner, &socket, remote, &mut codec).await;
    }
}

/// Plan одного цикла flush (результат фазы под мьютексом; мьютекс
/// освободляется до любого await — требование Send для задач).
enum FlushPlan {
    /// Соединение уже завершено — делать нечего.
    Done,
    /// Ветка Terminating: только TERMINATE-ping.
    Terminating { segment: Segment, terminate: bool },
    /// Обычная ветка: ACK + данные (+ ping по таймеру).
    Normal {
        segments: Vec<Segment>,
        terminate: bool,
    },
}

/// Один цикл flush (оркл `Conn.flush`).
async fn flush_once(
    inner: &Arc<Mutex<ConnInner>>,
    socket: &Arc<UdpSocket>,
    remote: SocketAddr,
    codec: &mut PacketCodec,
) {
    // Фаза 1: переходы состояний + построение сегментов под мьютексом.
    let plan = {
        let mut st = lock(inner);
        if st.done {
            // Оркл: `state == stateTerminated` → return.
            FlushPlan::Done
        } else {
            let current = st.elapsed();
            if st.state == ConnState::Active && current.wrapping_sub(st.last_incoming) >= 30000 {
                st.set_state(ConnState::ReadyToClose);
            }
            if st.state == ConnState::ReadyToClose && st.send_window.is_empty() {
                st.set_state(ConnState::Terminating);
            }
            if st.state == ConnState::Terminating {
                // Оркл: отдельная ветка — только TERMINATE-ping.
                let segment = st.ping_segment(COMMAND_TERMINATE, current);
                let mut terminate = false;
                if current.wrapping_sub(st.state_begin) > 8000 {
                    st.set_state(ConnState::Terminated);
                    terminate = true;
                }
                FlushPlan::Terminating { segment, terminate }
            } else {
                if st.state == ConnState::PeerTerminating
                    && current.wrapping_sub(st.state_begin) > 4000
                {
                    st.set_state(ConnState::Terminating);
                }
                if st.state == ConnState::ReadyToClose
                    && current.wrapping_sub(st.state_begin) > 15000
                {
                    st.set_state(ConnState::Terminating);
                }
                let mut segments = st.flush_acks(current);
                segments.extend(st.flush_send(current));
                if current.wrapping_sub(st.last_ping) >= 3000 {
                    segments.push(st.ping_segment(COMMAND_PING, current));
                }
                let terminate = st.state == ConnState::Terminated;
                FlushPlan::Normal {
                    segments,
                    terminate,
                }
            }
        }
        // Мьютекс освобождён здесь — до любого await.
    };
    // Фаза 2: отправка вне мьютекса (оркл writeSegments после Unlock).
    match plan {
        FlushPlan::Done => {}
        FlushPlan::Terminating { segment, terminate } => {
            write_segments(socket, remote, codec, vec![segment]).await;
            if terminate {
                do_terminate(inner);
            }
        }
        FlushPlan::Normal {
            segments,
            terminate,
        } => {
            write_segments(socket, remote, codec, segments).await;
            if terminate {
                do_terminate(inner);
            }
        }
    }
}

/// Отправка сегментов (оркл `writeSegments`: до 5 попыток, сон
/// 100 мс между, итоговая ошибка игнорируется).
async fn write_segments(
    socket: &Arc<UdpSocket>,
    remote: SocketAddr,
    codec: &mut PacketCodec,
    segments: Vec<Segment>,
) {
    for seg in &segments {
        let mut attempt = 0;
        loop {
            match codec.write_segment(seg, socket, remote).await {
                Ok(()) => break,
                Err(_) => {
                    attempt += 1;
                    if attempt >= 5 {
                        // Оркл: ошибка игнорируется после 5 попыток.
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Завершение
// ---------------------------------------------------------------------------

/// Terminate (оркл `Conn.terminate`, идемпотентно через `done`).
fn do_terminate(inner: &Arc<Mutex<ConnInner>>) {
    let mut st = lock(inner);
    if st.done {
        return;
    }
    st.set_state(ConnState::Terminated);
    st.signal_read();
    st.signal_write();
    st.done = true;
    if let Some(waker) = st.close_waker.take() {
        waker.wake();
    }
    let tx = st.done_tx.clone();
    drop(st);
    // Сокет закрывается, когда задачи увидят завершение и дропнут
    // свои clone (оркл закрывает closer сразу — эквивалентно по
    // wire-поведению: перестать отправлять).
    let _ = tx.send(true);
}

/// Initiate close (оркл `Conn.Close`): переходы состояний под
/// мьютексом + wakeFlush. Возвращает `(done_уже, terminate_сейчас)`.
fn initiate_close(inner: &Arc<Mutex<ConnInner>>, waker: Option<Waker>) -> (bool, bool) {
    let mut st = lock(inner);
    if st.done {
        return (true, false);
    }
    let mut terminate_now = false;
    match st.state {
        ConnState::ReadyToClose | ConnState::Terminating | ConnState::Terminated => {}
        ConnState::Active => st.set_state(ConnState::ReadyToClose),
        ConnState::PeerClosed => st.set_state(ConnState::Terminating),
        ConnState::PeerTerminating => {
            st.set_state(ConnState::Terminated);
            terminate_now = true;
        }
    }
    // Оркл: wakeFlush после Unlock.
    st.flush_notify.notify_one();
    if let Some(waker) = waker {
        st.close_waker = Some(waker);
    }
    (false, terminate_now)
}

// ---------------------------------------------------------------------------
// Машина состояний (оркл-методы, все — под мьютексом)
// ---------------------------------------------------------------------------

impl ConnInner {
    /// Миллисекунды от создания (оркл `elapsed`, обрезка до u32).
    fn elapsed(&self) -> u32 {
        self.created.elapsed().as_millis() as u32
    }

    fn signal_read(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    fn signal_write(&mut self) {
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
    }

    /// Переход состояния (оркл `setStateLocked`).
    fn set_state(&mut self, state: ConnState) {
        if self.state == state {
            return;
        }
        self.state = state;
        self.state_begin = self.elapsed();
        match state {
            ConnState::Active => {}
            ConnState::ReadyToClose => {
                self.signal_read();
                self.signal_write();
            }
            ConnState::PeerClosed => {
                self.send_window.clear();
                self.signal_write();
            }
            ConnState::Terminating | ConnState::PeerTerminating | ConnState::Terminated => {
                self.send_window.clear();
                self.signal_read();
                self.signal_write();
            }
        }
    }

    /// Обработка входящих сегментов (оркл `Conn.Input`).
    /// Возвращает `(wake_flush, terminate)`.
    fn input(&mut self, segments: &[Segment]) -> (bool, bool) {
        if segments.is_empty() {
            return (false, false);
        }
        if self.state == ConnState::Terminated {
            return (false, false);
        }
        let mut wake_flush = false;
        let mut terminate = false;
        let current = self.elapsed();
        self.last_incoming = current;
        for seg in segments {
            // Оркл: несовпадение conv → прервать обработку ВСЕГО
            // списка (`break`, не `continue`).
            if seg.conversation() != self.conv {
                break;
            }
            match seg {
                Segment::Data(s) => {
                    self.handle_option(s.option);
                    self.process_sending_next(s.sending_next);
                    let idx = s.number.wrapping_sub(self.recv_next);
                    if idx < self.cfg.receiving_in_flight_size() {
                        self.ack_list.push(AckItem {
                            number: s.number,
                            timestamp: s.timestamp,
                            next_flush: 0,
                        });
                        self.ack_dirty = true;
                        // Кэш: первый экземпляр номера (оркл: повтор
                        // номера игнорируется — `if !contains`-логика;
                        // `entry().or_insert_with` эквивалентен).
                        self.recv_cache.entry(s.number).or_insert_with(|| s.clone());
                    }
                    self.deliver();
                    wake_flush = true;
                }
                Segment::Ack(s) => {
                    self.handle_option(s.option);
                    if s.receiving_window > self.remote_recv_win {
                        self.remote_recv_win = s.receiving_window;
                    }
                    self.process_receiving_next(s.receiving_next);
                    if s.numbers.is_empty() {
                        continue;
                    }
                    let mut maxack = 0u32;
                    let mut maxack_removed = false;
                    for &number in &s.numbers {
                        let removed = self.process_ack(number);
                        if maxack < number {
                            maxack = number;
                            maxack_removed = removed;
                        }
                    }
                    if maxack_removed {
                        self.handle_fast_ack(maxack);
                        let rtt = current.wrapping_sub(s.timestamp);
                        if rtt < 10000 {
                            self.update_rtt(rtt, current);
                        }
                    }
                    wake_flush = true;
                }
                Segment::CmdOnly(s) => {
                    self.handle_option(s.option);
                    if s.cmd == COMMAND_TERMINATE {
                        match self.state {
                            ConnState::Active | ConnState::PeerClosed => {
                                self.set_state(ConnState::PeerTerminating)
                            }
                            ConnState::ReadyToClose => self.set_state(ConnState::Terminating),
                            ConnState::Terminating => {
                                self.set_state(ConnState::Terminated);
                                terminate = true;
                            }
                            _ => {}
                        }
                    }
                    self.process_receiving_next(s.receiving_next);
                    self.process_sending_next(s.sending_next);
                    self.update_peer_rto(s.peer_rto, current);
                    if s.option == OPTION_CLOSE || s.cmd == COMMAND_TERMINATE {
                        self.signal_read();
                        self.signal_write();
                    }
                }
            }
        }
        (wake_flush, terminate)
    }

    /// Бит закрытия в option сегмента (оркл `handleOptionLocked`).
    fn handle_option(&mut self, opt: u8) {
        if opt & OPTION_CLOSE == OPTION_CLOSE {
            match self.state {
                ConnState::ReadyToClose => self.set_state(ConnState::Terminating),
                ConnState::Active => self.set_state(ConnState::PeerClosed),
                _ => {}
            }
        }
    }

    /// Доставка упорядоченных сегментов в readBuf (оркл
    /// `deliverLocked`).
    fn deliver(&mut self) {
        let mut delivered = false;
        while let Some(seg) = self.recv_cache.remove(&self.recv_next) {
            self.recv_next = self.recv_next.wrapping_add(1);
            self.read_buf.extend(seg.payload);
            delivered = true;
        }
        if delivered {
            self.signal_read();
        }
    }

    /// Отсечение ackList по sendingNext (оркл
    /// `processSendingNextLocked`).
    fn process_sending_next(&mut self, next: u32) {
        if !self.ack_list.is_empty() {
            let before = self.ack_list.len();
            self.ack_list.retain(|ack| ack.number >= next);
            if self.ack_list.len() != before {
                self.ack_dirty = true;
            }
        }
    }

    /// Отсечение sendWindow по receivingNext (оркл
    /// `processReceivingNextLocked`).
    fn process_receiving_next(&mut self, next: u32) {
        let mut changed = false;
        self.send_window.retain(|seg| {
            if seg.segment.number < next {
                changed = true;
                false
            } else {
                true
            }
        });
        self.find_first_unacked();
        if changed {
            self.signal_write();
        }
    }

    /// Обработка ACK-номера (оркл `processAckLocked`).
    fn process_ack(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.first_unacked) > 0x7fffffff
            || number.wrapping_sub(self.send_next) < 0x7fffffff
        {
            return false;
        }
        for i in 0..self.send_window.len() {
            if self.send_window[i].segment.number == number {
                if self.total_in_flight_size > 0 {
                    self.total_in_flight_size -= 1;
                }
                self.send_window.remove(i);
                self.find_first_unacked();
                self.signal_write();
                return true;
            }
        }
        false
    }

    /// Ускорение ретрансмиссий по fast-ACK (оркл
    /// `handleFastAckLocked`).
    fn handle_fast_ack(&mut self, number: u32) {
        if self.send_window.is_empty() {
            return;
        }
        let reduction = self.rto / 3;
        if reduction == 0 {
            return;
        }
        for seg in self.send_window.iter_mut() {
            if number == seg.segment.number || number.wrapping_sub(seg.segment.number) > 0x7fffffff
            {
                return;
            }
            if seg.transmit > 0 && seg.timeout > reduction {
                seg.timeout -= reduction;
            }
        }
    }

    /// Поиск первого не подтверждённого (оркл
    /// `findFirstUnackedLocked`).
    fn find_first_unacked(&mut self) {
        let first = self.first_unacked;
        self.first_unacked = if self.send_window.is_empty() {
            self.send_next
        } else {
            self.send_window[0].segment.number
        };
        if first != self.first_unacked {
            self.first_unacked_was_updated = true;
        }
    }

    /// Обновление RTT/RTO (оркл `updateRTTLocked`).
    fn update_rtt(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7fffffff {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.rtt_variation = rtt / 2;
        } else {
            // |srtt − rtt| (оркл: знаковая разница с модулем; оба
            // значения < 2^31 — переполнения нет).
            let delta = self.srtt.abs_diff(rtt);
            self.rtt_variation = (self.rtt_variation.wrapping_mul(3).wrapping_add(delta)) / 4;
            self.srtt = (self.srtt.wrapping_mul(7).wrapping_add(rtt)) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let mut rto = if self.min_rtt < self.rtt_variation.wrapping_mul(4) {
            self.srtt.wrapping_add(self.rtt_variation.wrapping_mul(4))
        } else {
            self.srtt.wrapping_add(self.rtt_variation)
        };
        if rto > 10000 {
            rto = 10000;
        }
        self.rto = rto.wrapping_mul(5) / 4;
        self.rto_updated = current;
    }

    /// Обновление RTO от peer (оркл `updatePeerRTOLocked`).
    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if rto == 0 || current.wrapping_sub(self.rto_updated) < 3000 {
            return;
        }
        self.rto_updated = current;
        self.rto = rto;
    }

    /// Корректировка контрольного окна по потерям (оркл
    /// `onPacketLossLocked`).
    fn on_packet_loss(&mut self, loss_rate: u32) {
        if self.rto == 0 {
            return;
        }
        if loss_rate >= 15 {
            self.control_window = self.control_window.wrapping_mul(3) / 4;
        } else if loss_rate <= 5 {
            self.control_window = self.control_window.wrapping_add(self.control_window / 4);
        }
        if self.control_window < 16 {
            self.control_window = 16;
        }
        let max = self.cfg.sending_in_flight_size().wrapping_mul(2);
        if self.control_window > max {
            self.control_window = max;
        }
    }

    /// Новый ACK-сегмент (оркл `newAckSegmentLocked`).
    fn new_ack_segment(&self) -> crate::segment::AckSegment {
        let mut option = 0;
        if self.state == ConnState::ReadyToClose {
            option = OPTION_CLOSE;
        }
        crate::segment::AckSegment {
            conv: self.conv,
            option,
            receiving_next: self.recv_next,
            receiving_window: self
                .recv_next
                .wrapping_add(self.cfg.receiving_in_flight_size()),
            timestamp: 0,
            numbers: Vec::new(),
        }
    }

    /// Ping/TERMINATE-сегмент (оркл `pingSegmentLocked`; фиксирует
    /// `lastPing`).
    fn ping_segment(&mut self, cmd: u8, current: u32) -> Segment {
        let mut option = 0;
        if self.state == ConnState::ReadyToClose {
            option = OPTION_CLOSE;
        }
        self.last_ping = current;
        Segment::CmdOnly(crate::segment::CmdOnlySegment {
            conv: self.conv,
            cmd,
            option,
            sending_next: self.first_unacked,
            receiving_next: self.recv_next,
            peer_rto: self.rto,
        })
    }

    /// Очередь ACK (оркл `flushAcksLocked`).
    fn flush_acks(&mut self, current: u32) -> Vec<Segment> {
        if self.ack_list.is_empty() {
            return Vec::new();
        }
        let mut segments: Vec<Segment> = Vec::new();
        let mut candidates: Vec<u32> = Vec::new();
        let mut ack = self.new_ack_segment();
        let mut i = 0;
        while i < self.ack_list.len() {
            let number = self.ack_list[i].number;
            let timestamp = self.ack_list[i].timestamp;
            if self.ack_list[i].next_flush > current {
                // Оркл: cap(candidates) == 128.
                if candidates.len() < 128 {
                    candidates.push(number);
                }
                i += 1;
                continue;
            }
            ack.numbers.push(number);
            if timestamp.wrapping_sub(ack.timestamp) < 0x7fffffff {
                ack.timestamp = timestamp;
            }
            let mut timeout = self.rto / 2;
            if timeout < 20 {
                timeout = 20;
            }
            self.ack_list[i].next_flush = current.wrapping_add(timeout);
            if ack.numbers.len() == 128 {
                segments.push(Segment::Ack(std::mem::replace(
                    &mut ack,
                    self.new_ack_segment(),
                )));
                self.ack_dirty = false;
            }
            i += 1;
        }
        if self.ack_dirty || !ack.numbers.is_empty() {
            for &number in &candidates {
                if ack.numbers.len() == 128 {
                    break;
                }
                ack.numbers.push(number);
            }
            segments.push(Segment::Ack(ack));
            self.ack_dirty = false;
        }
        segments
    }

    /// Очередь отправки (оркл `flushSendLocked`).
    fn flush_send(&mut self, current: u32) -> Vec<Segment> {
        if self.send_window.is_empty() {
            if self.first_unacked_was_updated {
                self.first_unacked_was_updated = false;
                return vec![self.ping_segment(COMMAND_PING, current)];
            }
            return Vec::new();
        }
        let mut segments: Vec<Segment> = Vec::with_capacity(self.send_window.len());
        // Оркл: cwnd = sendingInFlightSize, ограничен
        // remoteRecvWin - firstUnacked, при Congestion —
        // controlWindow; затем ×20 (u32 wrap).
        let mut cwnd = self.cfg.sending_in_flight_size();
        let remote_window = self.remote_recv_win.wrapping_sub(self.first_unacked);
        if cwnd > remote_window {
            cwnd = remote_window;
        }
        if self.cfg.congestion && cwnd > self.control_window {
            cwnd = self.control_window;
        }
        cwnd = cwnd.wrapping_mul(20);

        let mut lost = 0u32;
        let mut in_flight = 0u32;
        for seg in self.send_window.iter_mut() {
            // Оркл: сегмент «созрел», если `current - timeout <
            // 0x7fffffff` (timeout == 0 → первый transmit).
            if current.wrapping_sub(seg.timeout) >= 0x7fffffff {
                continue;
            }
            if seg.transmit == 0 {
                self.total_in_flight_size = self.total_in_flight_size.wrapping_add(1);
            } else {
                lost = lost.wrapping_add(1);
            }
            let mut option = 0;
            if self.state == ConnState::ReadyToClose {
                option = OPTION_CLOSE;
            }
            seg.segment.conv = self.conv;
            seg.segment.timestamp = current;
            seg.segment.sending_next = self.first_unacked;
            seg.segment.option = option;
            seg.transmit = seg.transmit.wrapping_add(1);
            let mut timeout = self.rto;
            if timeout < self.cfg.tti_v() {
                timeout = self.cfg.tti_v();
            }
            seg.timeout = current.wrapping_add(timeout);
            segments.push(Segment::Data(seg.segment.clone()));
            in_flight = in_flight.wrapping_add(1);
            if in_flight >= cwnd {
                break;
            }
        }
        if self.cfg.congestion && in_flight > 0 && self.total_in_flight_size != 0 {
            let rate = lost.wrapping_mul(100) / self.total_in_flight_size;
            self.on_packet_loss(rate);
        }
        self.first_unacked_was_updated = false;
        segments
    }
}

// ---------------------------------------------------------------------------
// AsyncRead / AsyncWrite
// ---------------------------------------------------------------------------

impl AsyncRead for MkcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut st = lock(&this.inner);
        if !st.read_buf.is_empty() {
            // Оркл: данные доставляются даже в закрывающихся
            // состояниях.
            let n = std::cmp::min(buf.remaining(), st.read_buf.len());
            let dst = buf.initialize_unfilled();
            for (slot, &byte) in dst.iter_mut().zip(st.read_buf.iter()) {
                *slot = byte;
            }
            buf.advance(n);
            for _ in 0..n {
                st.read_buf.pop_front();
            }
            // Оркл: успешное чтение → wakeFlush.
            st.flush_notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if matches!(
            st.state,
            ConnState::ReadyToClose | ConnState::Terminating | ConnState::Terminated
        ) {
            // Оркл: io.EOF при пустом readBuf.
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            // Оркл: `Write([])` → (0, nil).
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let mut st = lock(&this.inner);
        let mut written = 0;
        while written < buf.len() {
            if st.state != ConnState::Active {
                // Оркл: io.ErrClosedPipe.
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mkcp: connection closed",
                )));
            }
            // Оркл: `len(sendWindow) <= sendingBufferSize` (окно
            // растёт до размера+1 — паритет квирка).
            if (st.send_window.len() as u32) <= st.cfg.sending_buffer_size() {
                let end = std::cmp::min(written + st.mss, buf.len());
                let number = st.send_next;
                st.send_next = st.send_next.wrapping_add(1);
                st.send_window.push(PendingSegment {
                    segment: DataSegment {
                        conv: 0,
                        option: 0,
                        timestamp: 0,
                        number,
                        sending_next: 0,
                        payload: buf[written..end].to_vec(),
                    },
                    transmit: 0,
                    timeout: 0,
                });
                st.signal_write();
                st.flush_notify.notify_one();
                written = end;
            } else {
                // Оркл: ожидание writeNotify (окно забито).
                st.write_waker = Some(cx.waker().clone());
                if written > 0 {
                    // Короткая запись: вызывающий повторит
                    // (write_all-семантика сессионного слоя).
                    return Poll::Ready(Ok(written));
                }
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Оркл: буферизации сверх окна отправки нет — flush no-op
        // (сегменты уходят flush-циклом).
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let (done, terminate_now) = initiate_close(&this.inner, Some(cx.waker().clone()));
        if done {
            return Poll::Ready(Ok(()));
        }
        if terminate_now {
            do_terminate(&this.inner);
            return Poll::Ready(Ok(()));
        }
        // Ожидание завершения handshake (ограничено таймаутами
        // оркл: ≤ 23 с).
        Poll::Pending
    }
}

impl Drop for MkcpStream {
    fn drop(&mut self) {
        // Оркл: close-handshake завершают фоновые задачи
        // (ограничено таймаутами оркл); fire-and-forget.
        let (_, terminate_now) = initiate_close(&self.inner, None);
        if terminate_now {
            do_terminate(&self.inner);
        }
    }
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    fn test_cfg() -> MkcpConfig {
        MkcpConfig::default()
    }

    fn test_inner(cfg: MkcpConfig) -> ConnInner {
        let (done_tx, _done_rx) = watch::channel(false);
        let mss = stream_mss(cfg.mtu_v(), 6);
        let min_rtt = cfg.tti_v();
        let control_window = cfg.sending_in_flight_size();
        ConnInner {
            cfg,
            conv: 0x0102,
            created: Instant::now(),
            mss,
            rto: 100,
            rtt_variation: 0,
            srtt: 0,
            min_rtt,
            rto_updated: 0,
            state: ConnState::Active,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            read_buf: VecDeque::new(),
            recv_cache: BTreeMap::new(),
            recv_next: 0,
            ack_list: Vec::new(),
            ack_dirty: false,
            send_window: Vec::new(),
            send_next: 0,
            first_unacked: 0,
            remote_recv_win: 32,
            total_in_flight_size: 0,
            control_window,
            first_unacked_was_updated: false,
            read_waker: None,
            write_waker: None,
            close_waker: None,
            flush_notify: Arc::new(tokio::sync::Notify::new()),
            done: false,
            done_tx,
        }
    }

    fn data_seg(conv: u16, number: u32, payload: &[u8]) -> Segment {
        Segment::Data(DataSegment {
            conv,
            option: 0,
            timestamp: 0,
            number,
            sending_next: 0,
            payload: payload.to_vec(),
        })
    }

    #[test]
    fn mss_minimum_is_576() {
        // Оркл: mtu 1350, overhead 6 → 1326.
        assert_eq!(stream_mss(1350, 6), 1326);
        // Маленький mtu → 576.
        assert_eq!(stream_mss(21, 6), 576);
        // Граница: overhead 1326 - 576 + 18 → mtu ровно 1326+24=...
        assert_eq!(stream_mss(600, 6), 576);
        assert_eq!(stream_mss(601, 6), 577);
    }

    #[test]
    fn input_data_queues_ack_and_delivers() {
        let mut st = test_inner(test_cfg());
        let segs = [
            data_seg(0x0102, 0, b"hello"),
            data_seg(0x0102, 1, b" world"),
        ];
        let (wake, terminate) = st.input(&segs);
        assert!(wake);
        assert!(!terminate);
        // Оба сегмента упорядочены → доставлены.
        let delivered: String = st.read_buf.iter().copied().map(|b| b as char).collect();
        assert_eq!(delivered, "hello world");
        assert_eq!(st.recv_next, 2);
        assert_eq!(st.ack_list.len(), 2);
        assert!(st.ack_dirty);
        // ACK-сегмент строится: receivingWindow = recvNext + окно.
        let ack = st.new_ack_segment();
        assert_eq!(ack.receiving_next, 2);
        assert_eq!(ack.receiving_window, 2 + st.cfg.receiving_in_flight_size());
    }

    #[test]
    fn input_out_of_order_holds_delivery() {
        let mut st = test_inner(test_cfg());
        // Сегмент 1 раньше 0 → не доставляется, ждёт в кэше.
        let segs = [data_seg(0x0102, 1, b"second")];
        st.input(&segs);
        assert!(st.read_buf.is_empty());
        assert!(st.recv_cache.contains_key(&1));
        // Сегмент 0 → доставка обоих.
        let segs = [data_seg(0x0102, 0, b"first")];
        st.input(&segs);
        let delivered: String = st.read_buf.iter().copied().map(|b| b as char).collect();
        assert_eq!(delivered, "firstsecond");
    }

    #[test]
    fn input_wrong_conv_breaks_whole_list() {
        let mut st = test_inner(test_cfg());
        // Оркл: conv-матч — break по всему списку.
        let segs = [data_seg(0x9999, 0, b"x"), data_seg(0x0102, 1, b"y")];
        let (wake, _) = st.input(&segs);
        // Первый сегмент чужого conv → break; даже второй (свой)
        // не обработан.
        assert!(!wake);
        assert!(st.read_buf.is_empty());
        assert!(st.ack_list.is_empty());
    }

    #[test]
    fn option_close_bit_transitions() {
        let mut st = test_inner(test_cfg());
        // Active + close-бит → PeerClosed (окно очищается).
        st.send_window.push(PendingSegment {
            segment: data_seg_to_data(0),
            transmit: 0,
            timeout: 0,
        });
        let seg = Segment::Data(DataSegment {
            conv: 0x0102,
            option: OPTION_CLOSE,
            timestamp: 0,
            number: 0,
            sending_next: 0,
            payload: vec![],
        });
        st.input(&[seg]);
        assert_eq!(st.state, ConnState::PeerClosed);
        assert!(st.send_window.is_empty());

        // ReadyToClose + close-бит → Terminating.
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::ReadyToClose);
        let seg = Segment::CmdOnly(crate::segment::CmdOnlySegment {
            conv: 0x0102,
            cmd: COMMAND_PING,
            option: OPTION_CLOSE,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 0,
        });
        st.input(&[seg]);
        assert_eq!(st.state, ConnState::Terminating);
    }

    fn data_seg_to_data(number: u32) -> DataSegment {
        DataSegment {
            conv: 0x0102,
            option: 0,
            timestamp: 0,
            number,
            sending_next: 0,
            payload: vec![1],
        }
    }

    #[test]
    fn terminate_command_transitions() {
        // Active → PeerTerminating.
        let mut st = test_inner(test_cfg());
        let term = || {
            Segment::CmdOnly(crate::segment::CmdOnlySegment {
                conv: 0x0102,
                cmd: COMMAND_TERMINATE,
                option: 0,
                sending_next: 0,
                receiving_next: 0,
                peer_rto: 0,
            })
        };
        let (_, terminate) = st.input(&[term()]);
        assert_eq!(st.state, ConnState::PeerTerminating);
        assert!(!terminate);

        // Terminating → Terminated + terminate.
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::Terminating);
        let (_, terminate) = st.input(&[term()]);
        assert_eq!(st.state, ConnState::Terminated);
        assert!(terminate);

        // Terminated → input игнорируется.
        let (wake, terminate) = st.input(&[term()]);
        assert!(!wake);
        assert!(!terminate);
    }

    #[test]
    fn ack_removes_from_send_window_and_updates_rtt() {
        let mut st = test_inner(test_cfg());
        // Положим три сегмента в окно.
        for number in [0u32, 1, 2] {
            st.send_window.push(PendingSegment {
                segment: data_seg_to_data(number),
                transmit: 1,
                timeout: 0,
            });
        }
        st.send_next = 3;
        st.first_unacked = 0;
        // ACK: receivingNext=0 (ничего неявно не получено), числа
        // [1] → явный ACK сегмента 1. NOTE: номер 0 в оркл не
        // обновляет RTT (`maxack < number` ложно при maxack=0) —
        // паритет квирка; для проверки RTT используем номер 1.
        let current = st.elapsed();
        let ack = Segment::Ack(crate::segment::AckSegment {
            conv: 0x0102,
            option: 0,
            receiving_window: 100,
            receiving_next: 0,
            timestamp: current.wrapping_sub(30),
            numbers: vec![1],
        });
        let (wake, _) = st.input(&[ack]);
        assert!(wake);
        // Сегмент 1 удалён, 0 и 2 остались.
        assert_eq!(st.send_window.len(), 2);
        assert_eq!(st.send_window[0].segment.number, 0);
        assert_eq!(st.send_window[1].segment.number, 2);
        assert_eq!(st.first_unacked, 0);
        assert_eq!(st.total_in_flight_size, 0);
        // remoteRecvWin обновлён (100 > 32).
        assert_eq!(st.remote_recv_win, 100);
        // RTT: srtt = 30, rttVar = 15, rto = (30 + 4·15)·5/4 = 112
        // (minRtt=50 < 60 → srtt+4rttVar; кап не сработал).
        assert_eq!(st.srtt, 30);
        assert_eq!(st.rtt_variation, 15);
        assert_eq!(st.rto, 112);
    }

    #[test]
    fn ack_number_zero_does_not_update_rtt_oracle_quirk() {
        // Оркл-квирк: `maxack` стартует с 0; ACK номера 0 не
        // обновляет RTT (условие `maxack < number` ложно).
        let mut st = test_inner(test_cfg());
        st.send_window.push(PendingSegment {
            segment: data_seg_to_data(0),
            transmit: 1,
            timeout: 0,
        });
        st.send_next = 1;
        let current = st.elapsed();
        let ack = Segment::Ack(crate::segment::AckSegment {
            conv: 0x0102,
            option: 0,
            receiving_window: 32,
            receiving_next: 0,
            timestamp: current.wrapping_sub(30),
            numbers: vec![0],
        });
        st.input(&[ack]);
        // Сегмент удалён (processAck сработал), но RTT не тронут.
        assert!(st.send_window.is_empty());
        assert_eq!(st.srtt, 0);
        assert_eq!(st.rto, 100);
    }

    #[test]
    fn update_rtt_floor_and_cap() {
        let mut st = test_inner(test_cfg());
        st.min_rtt = 50;
        // Первый замер: srtt = rtt, rttVar = rtt/2.
        st.update_rtt(10, 0);
        assert_eq!(st.srtt, 10);
        assert_eq!(st.rtt_variation, 5);
        // minRtt-пол: srtt не ниже 50.
        st.update_rtt(10, 1);
        assert_eq!(st.srtt, 50);
        // Cap 10000: огромный rttVar → rto обрезается.
        st.rtt_variation = 100000;
        st.srtt = 9000;
        st.update_rtt(9000, 2);
        // rto до капа: srtt + 4·rttVar (минRTT 50 < 400000) → > 10000
        // → кап → ×5/4.
        assert!(st.rto <= 10000 * 5 / 4);
    }

    #[test]
    fn update_peer_rto_window() {
        let mut st = test_inner(test_cfg());
        st.rto_updated = 0;
        // Оркл: обновлять только если не обновлялось 3000 мс.
        st.update_peer_rto(200, 1000);
        assert_eq!(st.rto, 100); // рано
        st.update_peer_rto(200, 3000);
        assert_eq!(st.rto, 200);
        assert_eq!(st.rto_updated, 3000);
        // rto == 0 → игнор.
        st.update_peer_rto(0, 9000);
        assert_eq!(st.rto, 200);
    }

    #[test]
    fn on_packet_loss_thresholds() {
        let mut st = test_inner(test_cfg());
        st.control_window = 100;
        // ≥ 15 → 3/4.
        st.on_packet_loss(15);
        assert_eq!(st.control_window, 75);
        // ≤ 5 → +1/4.
        st.on_packet_loss(5);
        assert_eq!(st.control_window, 75 + 18); // 75/4 = 18 (целочисл.)
        // 6..14 → без изменения.
        let before = st.control_window;
        st.on_packet_loss(10);
        assert_eq!(st.control_window, before);
        // Мин 16.
        st.control_window = 1;
        st.on_packet_loss(15);
        assert_eq!(st.control_window, 16);
        // Макс 2·sendingInFlightSize.
        st.control_window = u32::MAX;
        st.on_packet_loss(0);
        assert_eq!(st.control_window, st.cfg.sending_in_flight_size() * 2);
    }

    #[test]
    fn flush_send_first_transmit_and_window() {
        let mut st = test_inner(test_cfg());
        st.cfg.congestion = false;
        // Окно: 3 сегмента; cwnd = 194·20 → все уходят (первый
        // transmit).
        for number in 0..3 {
            st.send_window.push(PendingSegment {
                segment: data_seg_to_data(number),
                transmit: 0,
                timeout: 0,
            });
        }
        st.send_next = 3;
        st.first_unacked = 0;
        let current = st.elapsed();
        let segs = st.flush_send(current);
        assert_eq!(segs.len(), 3);
        // Wire-поля заполнены.
        match &segs[0] {
            Segment::Data(s) => {
                assert_eq!(s.conv, 0x0102);
                assert_eq!(s.sending_next, 0);
                assert_eq!(s.timestamp, current);
                assert_eq!(s.option, 0);
            }
            // D (D-54 б3): ветка паники мертва — flush_send всегда
            // возвращает DATA-сегменты из send_window; достижима
            // только при поломке самого теста.
            _ => panic!("expected data"),
        }
        assert_eq!(st.total_in_flight_size, 3);
        // Transmit-счётчики инкрементированы.
        for seg in &st.send_window {
            assert_eq!(seg.transmit, 1);
        }
        // Повторный flush без изменений времени → сегменты «не
        // созрели» (timeout > current) → пусто.
        let segs = st.flush_send(current);
        assert!(segs.is_empty());
    }

    #[test]
    fn flush_send_ready_to_close_sets_option() {
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::ReadyToClose);
        st.send_window.push(PendingSegment {
            segment: data_seg_to_data(0),
            transmit: 0,
            timeout: 0,
        });
        st.send_next = 1;
        let current = st.elapsed();
        let segs = st.flush_send(current);
        match &segs[0] {
            Segment::Data(s) => assert_eq!(s.option, OPTION_CLOSE),
            // D (D-54 б3): ветка паники мертва — окно непусто,
            // flush_send возвращает DATA; достижима только при
            // поломке самого теста.
            _ => panic!("expected data"),
        }
    }

    #[test]
    fn flush_send_empty_window_ping_on_update() {
        let mut st = test_inner(test_cfg());
        // Пустое окно + firstUnackedWasUpdated → ping.
        st.first_unacked_was_updated = true;
        let current = st.elapsed();
        let segs = st.flush_send(current);
        assert_eq!(segs.len(), 1);
        assert!(matches!(segs[0], Segment::CmdOnly(ref s) if s.cmd == COMMAND_PING));
        assert!(!st.first_unacked_was_updated);
        // Пустое окно без обновления → пусто.
        assert!(st.flush_send(current).is_empty());
    }

    #[test]
    fn flush_acks_chunking_and_next_flush() {
        let mut st = test_inner(test_cfg());
        // 200 ACK-элементов → чанки по 128.
        for number in 0..200u32 {
            st.ack_list.push(AckItem {
                number,
                timestamp: 0,
                next_flush: 0,
            });
        }
        st.ack_dirty = true;
        let current = st.elapsed();
        let segs = st.flush_acks(current);
        // 128 + 72.
        assert_eq!(segs.len(), 2);
        match &segs[0] {
            Segment::Ack(a) => assert_eq!(a.numbers.len(), 128),
            // D (D-54 б3): ветка паники мертва — чанк 128 гарантирован
            // (200 элементов); достижима только при поломке теста.
            _ => panic!("expected ack"),
        }
        match &segs[1] {
            Segment::Ack(a) => assert_eq!(a.numbers.len(), 72),
            // D (D-54 б3): ветка паники мертва — остаток 72
            // гарантирован; достижима только при поломке теста.
            _ => panic!("expected ack"),
        }
        // nextFlush = current + max(rto/2, 20) = current + 50.
        for item in &st.ack_list {
            // Все 200 обработаны (чанки), nextFlush выставлен.
            assert!(item.next_flush >= current);
        }
        assert!(!st.ack_dirty);
    }

    #[test]
    fn process_sending_next_prunes_ack_list() {
        let mut st = test_inner(test_cfg());
        for number in [0u32, 5, 10] {
            st.ack_list.push(AckItem {
                number,
                timestamp: 0,
                next_flush: 0,
            });
        }
        st.ack_dirty = false;
        st.process_sending_next(6);
        assert_eq!(st.ack_list.len(), 1);
        assert_eq!(st.ack_list[0].number, 10);
        assert!(st.ack_dirty);
    }

    #[test]
    fn initiate_close_transitions() {
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        // Active → ReadyToClose.
        let (done, terminate) = initiate_close(&inner, None);
        assert!(!done);
        assert!(!terminate);
        assert_eq!(lock(&inner).state, ConnState::ReadyToClose);
        // Повторный вызов — идемпотентен (уже закрывается).
        let (done, terminate) = initiate_close(&inner, None);
        assert!(!done);
        assert!(!terminate);
        // PeerTerminating → Terminated + terminate.
        {
            let mut st = lock(&inner);
            st.set_state(ConnState::PeerTerminating);
        }
        let (done, terminate) = initiate_close(&inner, None);
        assert!(!done);
        assert!(terminate);
        assert_eq!(lock(&inner).state, ConnState::Terminated);
    }

    #[test]
    fn do_terminate_is_idempotent_and_wakes() {
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        do_terminate(&inner);
        assert!(lock(&inner).done);
        // Повтор — no-op (не паника, done не меняется).
        do_terminate(&inner);
        assert!(lock(&inner).done);
    }

    #[test]
    fn next_conv_increments_and_truncates() {
        let a = next_conv();
        let b = next_conv();
        // Оркл: инкремент глобального счётчика (разные соединения —
        // разные conv; обрезка до u16).
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn stream_write_read_roundtrip() {
        // Два стрима поверх парных UDP-сокетов (мок-интероп без
        // второй реализации: обе стороны — одна машина состояний).
        let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        a.write_all(b"hello mkcp").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"hello mkcp");

        // Обратное направление.
        b.write_all(b"reply").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), a.read(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"reply");
    }

    #[tokio::test]
    async fn stream_large_payload_chunking() {
        let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();
        let mss = a.mss();
        // 5000 байт при mss ~1326 → 4 чанка.
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        assert!(payload.len() > mss);

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let written = {
            let payload = payload.clone();
            tokio::spawn(async move {
                a.write_all(&payload).await.unwrap();
                payload.len()
            })
        };
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while received.len() < 5000 {
            let n = tokio::time::timeout(Duration::from_secs(10), b.read(&mut buf))
                .await
                .expect("read timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF");
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(written.await.unwrap(), 5000);
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn stream_gcm_header_modes_roundtrip() {
        // Seed + header режимы (GCM + utp-заголовок).
        let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            seed: "interop".into(),
            header: "utp".into(),
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        a.write_all(b"gcm+utp").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"gcm+utp");
    }

    #[tokio::test]
    async fn stream_close_handshake() {
        let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // A закрывает; B (получив TERMINATE → PeerTerminating) тоже
        // закрывает → немедленно Terminated; A получает TERMINATE B
        // → Terminated.
        tokio::spawn(async move {
            let _ = a.shutdown().await;
        });
        // Даём TERMINATE дойти (tti 10 мс).
        tokio::time::sleep(Duration::from_millis(300)).await;
        tokio::time::timeout(Duration::from_secs(15), b.shutdown())
            .await
            .expect("b shutdown timeout")
            .unwrap();
        // B больше не читает/пишет: EOF.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(n, 0, "ожидался EOF после закрытия");
    }

    // -----------------------------------------------------------------------
    // D-54 б3: углубление покрытия — детерминированные инъекции состояния
    // (прямые вызовы flush_once/write_segments/poll_* с управляемым
    // состоянием и waker-счётчиком; без sleep-гонок).
    // -----------------------------------------------------------------------

    /// Счётчик пробуждений для ручных `Context` в poll_*-тестах.
    struct WakeCounter(Arc<AtomicUsize>);

    impl WakeCounter {
        fn shared() -> Arc<Self> {
            Arc::new(Self(Arc::new(AtomicUsize::new(0))))
        }
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Стрим без фоновых задач: poll_*-тесты не требуют рантайма.
    fn stream_without_tasks(cfg: MkcpConfig) -> (MkcpStream, Arc<Mutex<ConnInner>>) {
        let inner = Arc::new(Mutex::new(test_inner(cfg)));
        let stream = MkcpStream {
            inner: Arc::clone(&inner),
        };
        (stream, inner)
    }

    /// Ожидание предиката над состоянием: yield-цикл + общий таймаут
    /// (детерминированная замена sleep-гонок).
    async fn wait_until(
        inner: &Arc<Mutex<ConnInner>>,
        pred: impl Fn(&ConnInner) -> bool,
        limit: Duration,
    ) {
        tokio::time::timeout(limit, async {
            loop {
                if pred(&lock(inner)) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("состояние достигнуто в пределах таймаута");
    }

    /// Дать фоновым задачам завершиться (наблюдение `done`) после
    /// терминализации: возврат функций reader/flusher-циклов.
    async fn settle_tasks() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    fn cmd_only(conv: u16, cmd: u8, option: u8) -> Segment {
        Segment::CmdOnly(crate::segment::CmdOnlySegment {
            conv,
            cmd,
            option,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 0,
        })
    }

    fn pending(number: u32, transmit: u32, timeout: u32) -> PendingSegment {
        PendingSegment {
            segment: data_seg_to_data(number),
            transmit,
            timeout,
        }
    }

    fn ack_seg(
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    ) -> Segment {
        Segment::Ack(crate::segment::AckSegment {
            conv: 0x0102,
            option: 0,
            receiving_window,
            receiving_next,
            timestamp,
            numbers,
        })
    }

    #[test]
    fn set_state_active_branch_and_idempotence() {
        // Ветка `Active => {}` (переход из другого состояния).
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::ReadyToClose);
        st.set_state(ConnState::Active);
        assert_eq!(st.state, ConnState::Active);
        // Идемпотентность: повтор того же состояния — ранний возврат
        // (state_begin не сдвигается).
        let begin = st.state_begin;
        st.set_state(ConnState::Active);
        assert_eq!(st.state_begin, begin);
    }

    #[test]
    fn input_empty_segment_list_is_noop() {
        let mut st = test_inner(test_cfg());
        assert_eq!(st.input(&[]), (false, false));
    }

    #[test]
    fn input_data_at_receive_window_boundary() {
        // Оркл: ACK/кэш ставятся только при
        // `number - recvNext < receivingInFlightSize`.
        let mut st = test_inner(test_cfg());
        let window = st.cfg.receiving_in_flight_size();
        // Ровно на границе (== окно) — ВНЕ окна приёма: deliver/
        // wake_flush выполняются, но ACK не ставится.
        let (wake, terminate) = st.input(&[data_seg(0x0102, window, b"outside")]);
        assert!(wake);
        assert!(!terminate);
        assert!(st.ack_list.is_empty());
        assert!(st.recv_cache.is_empty());
        // Неупорядоченно (recvNext == 0) — не доставлено.
        assert!(st.read_buf.is_empty());
        // Граница окно-1 — ВНУТРИ окна.
        st.input(&[data_seg(0x0102, window - 1, b"inside")]);
        assert_eq!(st.ack_list.len(), 1);
        assert_eq!(st.ack_list[0].number, window - 1);
        assert!(st.recv_cache.contains_key(&(window - 1)));
    }

    #[test]
    fn input_ack_with_empty_numbers_continues() {
        // Оркл: пустой список ACK → `continue` до wake_flush;
        // окно приёма и receivingNext обрабатываются ранее.
        let mut st = test_inner(test_cfg());
        st.remote_recv_win = 10;
        let ack = ack_seg(50, 3, st.elapsed(), vec![]);
        let (wake, terminate) = st.input(&[ack]);
        assert!(!wake, "пустой ACK-список не будит flush");
        assert!(!terminate);
        assert_eq!(st.remote_recv_win, 50, "окно приёма обновлено");
    }

    #[test]
    fn input_ack_stale_rtt_not_applied() {
        // Оркл: RTT обновляется только при `rtt < 10000`; старый
        // timestamp (≥ 10000 мс) — ACK обрабатывается, RTT нет.
        let mut st = test_inner(test_cfg());
        st.send_window.push(pending(5, 1, 0));
        st.send_next = 6;
        st.first_unacked = 5;
        let current = st.elapsed();
        // timestamp на 10000 мс в прошлом → rtt == 10000 → отказ.
        let ack = ack_seg(32, 0, current.wrapping_sub(10_000), vec![5]);
        let (wake, _) = st.input(&[ack]);
        assert!(wake);
        // Сегмент удалён (process_ack сработал)...
        assert!(st.send_window.is_empty());
        // ...но RTT не тронут (единственный сегмент удалён →
        // handle_fast_ack при пустом окне — ранний возврат).
        assert_eq!(st.srtt, 0);
        assert_eq!(st.rto, 100);
    }

    #[test]
    fn process_ack_decrements_in_flight_and_misses() {
        // Удаление из окна уменьшает totalInFlightSize (оркл
        // `if c.totalInFlightSize > 0`).
        let mut st = test_inner(test_cfg());
        st.send_window.push(pending(0, 1, 0));
        st.send_window.push(pending(1, 1, 0));
        st.send_next = 2;
        st.first_unacked = 0;
        st.total_in_flight_size = 3; // +1 «на проводе» вне окна
        assert!(st.process_ack(0));
        assert_eq!(st.total_in_flight_size, 2);
        assert_eq!(st.send_window.len(), 1);
        // total == 0 → вычитание пропускается (не уходит под 0).
        st.total_in_flight_size = 0;
        st.send_window.push(pending(2, 1, 0));
        st.send_next = 3;
        assert!(st.process_ack(1));
        assert_eq!(st.total_in_flight_size, 0);
    }

    #[test]
    fn process_ack_number_not_in_window() {
        // Номер проходит гейты (равенство границ не строгое), но
        // отсутствует в окне → false, окно не тронуто.
        let mut st = test_inner(test_cfg());
        st.send_next = 5;
        st.first_unacked = 5; // пустое окно: firstUnacked == sendNext
        // 5 + 0x7fffffff: оба гейта проходят (== 0x7fffffff).
        assert!(!st.process_ack(5u32.wrapping_add(0x7fffffff)));
        assert!(st.send_window.is_empty());
        // Гейт 1: номер далеко позади firstUnacked → отказ.
        assert!(!st.process_ack(0));
    }

    #[test]
    fn handle_fast_ack_all_branches() {
        let mut st = test_inner(test_cfg());
        // Пустое окно → ранний возврат.
        st.handle_fast_ack(5);
        // rto < 3 → reduction == 0 → возврат без изменений.
        st.rto = 2;
        st.send_window.push(pending(10, 1, 100));
        st.handle_fast_ack(15);
        assert_eq!(st.send_window[0].timeout, 100);
        // rto = 100 → reduction = 33; transmit > 0, timeout >
        // reduction → ускорение.
        st.rto = 100;
        st.handle_fast_ack(15);
        assert_eq!(st.send_window[0].timeout, 67);
        // transmit == 0 → без изменения.
        st.send_window[0].transmit = 0;
        st.handle_fast_ack(15);
        assert_eq!(st.send_window[0].timeout, 67);
        // number == seg.number → возврат без ускорения.
        st.send_window[0].transmit = 1;
        st.handle_fast_ack(10);
        assert_eq!(st.send_window[0].timeout, 67);
        // timeout <= reduction → без изменения.
        st.send_window[0].timeout = 10;
        st.handle_fast_ack(15);
        assert_eq!(st.send_window[0].timeout, 10);
        // number позади сегмента (переполнение > 0x7fffffff) →
        // возврат.
        st.send_window[0].timeout = 100;
        st.handle_fast_ack(200); // 200 - 10 = 190 — не переполнение
        assert_eq!(st.send_window[0].timeout, 67); // 100 - 33
        st.handle_fast_ack(5); // 5 - 10 = переполнение → возврат
        assert_eq!(st.send_window[0].timeout, 67);
    }

    #[test]
    fn update_rtt_rejects_huge_and_accepts_boundary() {
        let mut st = test_inner(test_cfg());
        // > 0x7fffffff → отказ (оркл: знаковое сравнение).
        st.update_rtt(0x8000_0000, 0);
        assert_eq!(st.srtt, 0);
        st.update_rtt(u32::MAX, 0);
        assert_eq!(st.srtt, 0);
        // Ровно 0x7fffffff — проходит (первый замер).
        st.update_rtt(0x7fff_ffff, 1);
        assert_eq!(st.srtt, 0x7fff_ffff);
    }

    #[test]
    fn on_packet_loss_rto_zero_is_noop() {
        let mut st = test_inner(test_cfg());
        st.rto = 0;
        st.control_window = 100;
        st.on_packet_loss(100);
        assert_eq!(st.control_window, 100, "rto == 0 → ранний возврат");
    }

    #[test]
    fn ack_and_ping_segments_mark_ready_to_close() {
        let mut st = test_inner(test_cfg());
        // Active → option 0.
        assert_eq!(st.new_ack_segment().option, 0);
        st.first_unacked = 7;
        st.recv_next = 3;
        st.rto = 100;
        let current = st.elapsed();
        let ping = st.ping_segment(COMMAND_PING, current);
        assert!(matches!(
            ping,
            Segment::CmdOnly(ref s)
                if s.option == 0
                    && s.cmd == COMMAND_PING
                    && s.sending_next == 7
                    && s.receiving_next == 3
                    && s.peer_rto == 100
        ));
        assert_eq!(st.last_ping, current);
        // ReadyToClose → OPTION_CLOSE (закрывающийся узел маркирует
        // ACK/ping — оркл newAckSegmentLocked/pingSegmentLocked).
        st.set_state(ConnState::ReadyToClose);
        assert_eq!(st.new_ack_segment().option, OPTION_CLOSE);
        let ping = st.ping_segment(COMMAND_PING, st.elapsed());
        assert!(matches!(ping, Segment::CmdOnly(ref s) if s.option == OPTION_CLOSE));
    }

    #[test]
    fn input_terminate_remaining_state_transitions() {
        // ReadyToClose + TERMINATE → Terminating (не Terminated).
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::ReadyToClose);
        let (wake, terminate) = st.input(&[cmd_only(0x0102, COMMAND_TERMINATE, 0)]);
        assert_eq!(st.state, ConnState::Terminating);
        assert!(!terminate);
        assert!(!wake, "CmdOnly не будит flush");
        // PeerTerminating + TERMINATE → без изменений (ветка `_`).
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::PeerTerminating);
        let (_, terminate) = st.input(&[cmd_only(0x0102, COMMAND_TERMINATE, 0)]);
        assert_eq!(st.state, ConnState::PeerTerminating);
        assert!(!terminate);
        // PeerClosed + TERMINATE → PeerTerminating.
        let mut st = test_inner(test_cfg());
        st.set_state(ConnState::PeerClosed);
        let (_, terminate) = st.input(&[cmd_only(0x0102, COMMAND_TERMINATE, 0)]);
        assert_eq!(st.state, ConnState::PeerTerminating);
        assert!(!terminate);
    }

    #[test]
    fn flush_acks_deferred_candidates_and_timestamp_gate() {
        // Отложенные кандидаты (nextFlush > current) + кап 128 +
        // гейт timestamp (разница >= 0x7fffffff → ACK-timestamp не
        // обновляется) + пол timeout (rto/2 < 20 → 20).
        let mut st = test_inner(test_cfg());
        st.rto = 10; // rto/2 = 5 < 20 → пол 20
        st.ack_dirty = true;
        // A: немедленный flush, timestamp 0.
        st.ack_list.push(AckItem {
            number: 0,
            timestamp: 0,
            next_flush: 0,
        });
        // B: немедленный flush, далёкий timestamp → пропускается.
        st.ack_list.push(AckItem {
            number: 1,
            timestamp: 0x8000_0000,
            next_flush: 0,
        });
        // 129 отложенных кандидатов при капе 128.
        for number in 100..229u32 {
            st.ack_list.push(AckItem {
                number,
                timestamp: 0,
                next_flush: u32::MAX,
            });
        }
        let current = st.elapsed();
        let segs = st.flush_acks(current);
        // Один ACK-сегмент: 2 немедленных + 126 кандидатов = 128.
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].byte_size(), 17 + 4 * 128);
        // ACK timestamp == 0 (B с 0x80000000 пропущен гейтом).
        let raw = {
            let mut raw = vec![0u8; segs[0].byte_size()];
            segs[0].serialize(&mut raw);
            raw
        };
        assert_eq!(u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]), 0);
        // A/B: nextFlush = current + пол (20).
        assert_eq!(st.ack_list[0].next_flush, current.wrapping_add(20));
        assert_eq!(st.ack_list[1].next_flush, current.wrapping_add(20));
        // Кандидаты не сдвинуты.
        assert_eq!(st.ack_list[2].next_flush, u32::MAX);
        assert!(!st.ack_dirty);
    }

    #[test]
    fn flush_send_clamps_cwnd_to_remote_window() {
        // cwnd = min(sendingInFlightSize, remoteRecvWin -
        // firstUnacked), затем ×20: 1 × 20 = 20 из 30.
        let mut st = test_inner(test_cfg());
        st.remote_recv_win = 1;
        st.first_unacked = 0;
        for number in 0..30u32 {
            st.send_window.push(pending(number, 0, 0));
        }
        st.send_next = 30;
        let segs = st.flush_send(st.elapsed());
        assert_eq!(segs.len(), 20);
        assert_eq!(st.total_in_flight_size, 20);
    }

    #[test]
    fn flush_send_congestion_clamps_cwnd() {
        // Congestion: cwnd ≤ controlWindow; 32 → 2, ×20 = 40 из 50.
        let mut st = test_inner(test_cfg());
        st.cfg.congestion = true;
        st.control_window = 2;
        for number in 0..50u32 {
            st.send_window.push(pending(number, 0, 0));
        }
        st.send_next = 50;
        let segs = st.flush_send(st.elapsed());
        assert_eq!(segs.len(), 40);
    }

    #[test]
    fn flush_send_retransmit_counts_loss() {
        // Повторная передача (transmit > 0) → lost; при Congestion
        // считается rate и корректируется controlWindow; timeout =
        // max(rto, tti) → пол tti.
        let mut st = test_inner(test_cfg());
        st.cfg.congestion = true;
        st.rto = 10; // < tti 50 → timeout = 50
        st.send_window.push(pending(0, 1, 0)); // повтор → lost
        st.send_window.push(pending(1, 0, 0)); // первая → total
        st.send_next = 2;
        let before_cw = st.control_window;
        let current = st.elapsed();
        let segs = st.flush_send(current);
        assert_eq!(segs.len(), 2);
        assert_eq!(st.send_window[0].timeout, current.wrapping_add(50));
        assert_eq!(st.send_window[1].timeout, current.wrapping_add(50));
        assert_eq!(st.total_in_flight_size, 1);
        // rate = 1×100/1 = 100 ≥ 15 → controlWindow ×3/4.
        assert_eq!(st.control_window, before_cw * 3 / 4);
    }

    #[tokio::test]
    async fn write_segments_retries_then_gives_up() {
        // Оркл writeSegments: до 5 попыток, сон 100 мс, итоговая
        // ошибка игнорируется. IPv4-сокет + IPv6-адрес назначения —
        // детерминированная ошибка отправки (WSAEADDRNOTAVAIL).
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        let other: SocketAddr = "[::1]:9".parse().unwrap();
        let start = tokio::time::Instant::now();
        write_segments(
            &socket,
            other,
            &mut codec,
            vec![cmd_only(0x0102, COMMAND_PING, 0)],
        )
        .await;
        // 4 паузы × 100 мс до отказа после 5-й попытки.
        assert!(
            start.elapsed() >= Duration::from_millis(350),
            "оживались повторы с паузами"
        );
    }

    #[tokio::test]
    async fn flush_done_plan_is_noop() {
        // done == true → FlushPlan::Done: без сегментов, без
        // изменений состояния.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        lock(&inner).done = true;
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert!(st.done);
        assert_eq!(st.state, ConnState::Active);
    }

    #[tokio::test]
    async fn flush_idle_transition_to_terminating() {
        // Оркл: Active + простой ≥ 30000 мс → ReadyToClose; пустое
        // окно → Terminating; TERMINATE-ping отправляется.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        {
            let mut st = lock(&inner);
            st.created = Instant::now() - Duration::from_millis(31_000);
        }
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert_eq!(st.state, ConnState::Terminating);
        assert!(!st.done);
    }

    #[tokio::test]
    async fn flush_terminating_timeout_terminates() {
        // Terminating + > 8000 мс → Terminated + do_terminate.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        {
            let mut st = lock(&inner);
            st.set_state(ConnState::Terminating);
            st.state_begin = st.elapsed().wrapping_sub(9_000);
        }
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert_eq!(st.state, ConnState::Terminated);
        assert!(st.done, "do_terminate выполнен");
    }

    #[tokio::test]
    async fn flush_peer_terminating_timeout_to_terminating() {
        // PeerTerminating + > 4000 мс → Terminating.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        {
            let mut st = lock(&inner);
            st.set_state(ConnState::PeerTerminating);
            st.state_begin = st.elapsed().wrapping_sub(5_000);
        }
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert_eq!(st.state, ConnState::Terminating);
        assert!(!st.done);
    }

    #[tokio::test]
    async fn flush_ready_to_close_timeout_with_pending_window() {
        // ReadyToClose + > 15000 мс → Terminating; непустое окно
        // пропускает ранний переход (379); ping по таймеру 3000 мс
        // добавляется в том же цикле.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        {
            let mut st = lock(&inner);
            st.set_state(ConnState::ReadyToClose);
            st.state_begin = st.elapsed().wrapping_sub(16_000);
            st.last_ping = st.elapsed().wrapping_sub(3_000);
            st.send_window.push(pending(0, 0, 0));
            st.send_next = 1;
        }
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert_eq!(st.state, ConnState::Terminating);
        assert!(!st.done);
    }

    #[tokio::test]
    async fn flush_normal_plan_terminates_terminated_state() {
        // Состояние Terminated при done == false достижимо в проде в
        // окне между input() (установка Terminated) и do_terminate
        // (установка done) — reader разжимает мьютекс между ними.
        // flush_once обязан завершить соединение.
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(test_inner(test_cfg())));
        lock(&inner).set_state(ConnState::Terminated);
        let mut codec = PacketCodec::new(&test_cfg()).unwrap();
        flush_once(&inner, &Arc::new(sink), sink_addr, &mut codec).await;
        let st = lock(&inner);
        assert!(st.done);
        assert_eq!(st.state, ConnState::Terminated);
    }

    #[test]
    fn poll_write_empty_buffer_is_ready_zero() {
        let (mut stream, _inner) = stream_without_tasks(test_cfg());
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        // Оркл: `Write([])` → (0, nil) — состояние не проверяется.
        assert!(matches!(
            pinned.as_mut().poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
    }

    #[test]
    fn poll_write_closed_state_is_broken_pipe() {
        // Оркл: не-Active → io.ErrClosedPipe (BrokenPipe).
        for state in [
            ConnState::ReadyToClose,
            ConnState::PeerClosed,
            ConnState::Terminating,
            ConnState::PeerTerminating,
            ConnState::Terminated,
        ] {
            let (mut stream, inner) = stream_without_tasks(test_cfg());
            lock(&inner).set_state(state);
            let counter = WakeCounter::shared();
            let waker = Waker::from(Arc::clone(&counter));
            let mut cx = Context::from_waker(&waker);
            let mut pinned = Pin::new(&mut stream);
            // Контракт AsyncWrite: ошибка с kind BrokenPipe
            // (конструкция — в poll_write).
            assert!(
                matches!(
                    pinned.as_mut().poll_write(&mut cx, b"x"),
                    Poll::Ready(Err(_))
                ),
                "состояние {state:?} — отказ записи"
            );
        }
    }

    #[test]
    fn poll_write_backpressure_short_write_and_wake() {
        // write_buffer == mtu → sendingBufferSize == 1: окно растёт
        // до размера+1 (квирк `<=` оркл), затем backpressure с
        // короткой записью; освобождение окна будит write-waker.
        let cfg = MkcpConfig {
            mtu: 21,
            write_buffer: 21,
            read_buffer: 21,
            ..Default::default()
        };
        let (mut stream, inner) = stream_without_tasks(cfg);
        assert_eq!(stream.mss(), 576, "минимальный mss оркл");
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);

        // 1200 байт при mss 576: 576 + 576 принимаются (окно 0→1→2),
        // третий чанк — окно забито (len 2 > 1) → короткая запись.
        let data = vec![0xa5u8; 1200];
        assert!(matches!(
            pinned.as_mut().poll_write(&mut cx, &data),
            Poll::Ready(Ok(1152))
        ));
        {
            let st = lock(&inner);
            assert_eq!(st.send_window.len(), 2);
            assert!(st.write_waker.is_some(), "waker ожидания окна");
        }
        // ACK номера 0 → process_ack → signal_write будит.
        let wakes = counter.count();
        let ack = ack_seg(32, 0, lock(&inner).elapsed(), vec![0]);
        lock(&inner).input(&[ack]);
        assert_eq!(counter.count(), wakes + 1, "signal_write разбудил");
        assert_eq!(lock(&inner).send_window.len(), 1);
        // Хвост 48 байт: окно 1 <= 1 → запись проходит полностью.
        assert!(matches!(
            pinned.as_mut().poll_write(&mut cx, &data[1152..]),
            Poll::Ready(Ok(48))
        ));
    }

    #[test]
    fn poll_write_pending_when_window_full_at_entry() {
        // Окно забито до входа (written == 0) → Pending + waker;
        // освобождение через receivingNext (состояние Active) →
        // следующая запись проходит.
        let cfg = MkcpConfig {
            mtu: 21,
            write_buffer: 21,
            read_buffer: 21,
            ..Default::default()
        };
        let (mut stream, inner) = stream_without_tasks(cfg);
        {
            let mut st = lock(&inner);
            st.send_window.push(pending(0, 0, 0));
            st.send_window.push(pending(1, 0, 0));
            st.send_next = 2;
        }
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        let wakes = counter.count();
        assert!(matches!(
            pinned.as_mut().poll_write(&mut cx, b"x"),
            Poll::Pending
        ));
        assert!(lock(&inner).write_waker.is_some());
        // receivingNext == 2 → отсечение всего окна → signal_write.
        let ack = ack_seg(32, 2, lock(&inner).elapsed(), vec![]);
        lock(&inner).input(&[ack]);
        assert!(counter.count() > wakes, "окно освобождено — пробуждение");
        assert_eq!(lock(&inner).state, ConnState::Active);
        assert!(matches!(
            pinned.as_mut().poll_write(&mut cx, b"y"),
            Poll::Ready(Ok(1))
        ));
    }

    #[test]
    fn poll_flush_is_noop_ready() {
        // Оркл: буферизации сверх окна отправки нет — flush no-op.
        let (mut stream, _inner) = stream_without_tasks(test_cfg());
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        assert!(matches!(
            pinned.as_mut().poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn poll_shutdown_done_immediate() {
        // done → Ready(Ok) немедленно (идемпотентность).
        let (mut stream, inner) = stream_without_tasks(test_cfg());
        lock(&inner).done = true;
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        assert!(matches!(
            pinned.as_mut().poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn poll_shutdown_peer_terminating_terminates_now() {
        // PeerTerminating → Terminated + do_terminate → Ready(Ok).
        let (mut stream, inner) = stream_without_tasks(test_cfg());
        lock(&inner).set_state(ConnState::PeerTerminating);
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        assert!(matches!(
            pinned.as_mut().poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(lock(&inner).done);
        assert_eq!(lock(&inner).state, ConnState::Terminated);
    }

    #[test]
    fn poll_shutdown_active_pending_then_woken() {
        // Active → ReadyToClose + Pending; close-waker зарегистрирован;
        // do_terminate будит (завершение handshake).
        let (mut stream, inner) = stream_without_tasks(test_cfg());
        let counter = WakeCounter::shared();
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Pin::new(&mut stream);
        assert!(matches!(
            pinned.as_mut().poll_shutdown(&mut cx),
            Poll::Pending
        ));
        assert_eq!(lock(&inner).state, ConnState::ReadyToClose);
        assert!(lock(&inner).close_waker.is_some());
        let wakes = counter.count();
        do_terminate(&inner);
        assert!(counter.count() > wakes, "close-waker пробуждён");
        assert!(lock(&inner).done);
    }

    #[test]
    fn drop_peer_terminating_terminates() {
        // Drop при PeerTerminating → terminate_now → do_terminate
        // (идемпотентный close после удаления стрима).
        let (stream, inner) = stream_without_tasks(test_cfg());
        lock(&inner).set_state(ConnState::PeerTerminating);
        drop(stream);
        assert!(lock(&inner).done, "Drop завершил соединение");
        assert_eq!(lock(&inner).state, ConnState::Terminated);
    }

    #[test]
    fn drop_active_initiates_close_only() {
        // Drop при Active → только ReadyToClose (handshake фоновыми
        // задачами; done не выставляется синхронно).
        let (stream, inner) = stream_without_tasks(test_cfg());
        drop(stream);
        assert_eq!(lock(&inner).state, ConnState::ReadyToClose);
        assert!(!lock(&inner).done);
    }

    #[tokio::test]
    async fn public_constructor_and_accessors() {
        // MkcpStream::new: валидный конфиг + conv из глобального
        // счётчика; невалидный → Err до запуска задач.
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let a = MkcpStream::new(Arc::new(sa), sink_addr, cfg.clone()).unwrap();
        // conv стабилен (любое u16 из счётчика); mss — оркл-формула.
        let conv = a.conversation();
        assert_eq!(a.conversation(), conv);
        assert_eq!(a.mss(), stream_mss(cfg.mtu_v(), 6));
        // Невалидный конфиг → Err (задачи не запускаются).
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad = MkcpConfig {
            tti: 1001,
            ..Default::default()
        };
        assert!(MkcpStream::new(Arc::new(sb), sink_addr, bad).is_err());
    }

    #[tokio::test]
    async fn reader_drops_junk_and_stays_alive() {
        // Оркл packetReader.read: ошибка аутентификации → отброс
        // датаграммы (соединение не рвётся); валидная обёртка с
        // непарсящимся остатком → тоже отброс; трафик идёт дальше.
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();

        // Мусор с испорченным FNV → Err(Auth) → отброс.
        let src = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut junk = crate::auth::simple_seal(b"payload that never parses");
        junk[0] ^= 0xff;
        src.send_to(&junk, addr_b).await.unwrap();
        // Валидная simple-обёртка, внутри 3 байта (< минимального
        // сегмента) → parse_all пуст → отброс.
        let valid_junk = crate::auth::simple_seal(&[1, 2, 3]);
        src.send_to(&valid_junk, addr_b).await.unwrap();

        // Соединение живо: настоящий трафик доставляется.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        a.write_all(b"alive").await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"alive");
        assert_eq!(b.conversation(), 0x4242);
        // Состояние B не постраало от мусора.
        // (проверка через публичный доступ невозможен — состояние
        // видно косвенно: чтение работает.)
    }

    #[tokio::test]
    async fn full_close_handshake_both_sides_terminate() {
        // Полный handshake: обе стороны инициализируют close →
        // ReadyToClose → Terminating → обмен TERMINATE → каждая
        // сторона получает TERMINATE другой в состоянии Terminating →
        // Terminated + terminate (reader-путь do_terminate) → задачи
        // видят done и возвращаются.
        let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let cfg = MkcpConfig {
            tti: 10,
            ..Default::default()
        };
        let mut a =
            MkcpStream::with_conversation(Arc::new(sa), addr_b, cfg.clone(), 0x4242).unwrap();
        let mut b = MkcpStream::with_conversation(Arc::new(sb), addr_a, cfg, 0x4242).unwrap();
        let inner_a = Arc::clone(&a.inner);
        let inner_b = Arc::clone(&b.inner);

        use tokio::io::AsyncWriteExt;
        let handle_a = tokio::spawn(async move { a.shutdown().await.unwrap() });
        let handle_b = tokio::spawn(async move { b.shutdown().await.unwrap() });

        // Обе стороны достигают терминализации (обмен TERMINATE).
        wait_until(&inner_a, |st| st.done, Duration::from_secs(15)).await;
        wait_until(&inner_b, |st| st.done, Duration::from_secs(15)).await;
        // Задачи reader/flusher видят done и завершают циклы.
        settle_tasks().await;
        // Завершённые shutdown-будущности не паникуют.
        tokio::time::timeout(Duration::from_secs(5), handle_a)
            .await
            .expect("a shutdown")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle_b)
            .await
            .expect("b shutdown")
            .unwrap();
        assert!(lock(&inner_a).done && lock(&inner_b).done);
    }
}
