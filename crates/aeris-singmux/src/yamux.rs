//! Протокол `yamux` (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/yamux@v0.0.0-20250918083631-dd5f17c0be49` (форк
//! hashicorp/yamux; wire-формат ИДЕНТИЧЕН оригиналу) + профиль
//! эталона `sing-mux@v0.3.12/session.go:133-139` (`DefaultConfig`,
//! `LogOutput=Discard`; таймауты открытия/закрытия —
//! закомментированы):
//! - GRAMMATICS (`const.go:197-242`): заголовок 12 байт, всё в
//!   network order — `version(1B)=0 | type(1B) | flags u16 BE |
//!   StreamID u32 BE | Length u32 BE`; типы `DATA=0`,
//!   `WINDOW_UPDATE=1`, `PING=2`, `GO_AWAY=3`; флаги
//!   `SYN=0x0001`, `ACK=0x0002`, `FIN=0x0004`, `RST=0x0008`;
//! - OPEN (`session.go:238-239`, `stream.go:196-211`): открытие —
//!   WINDOW_UPDATE-кадр с флагом SYN; приём SYN — ACK-кадр при
//!   accept;
//! - ID (`session.go:150-154`): клиент 1 (нечётные), сервер 2
//!   (чётные), шаг +2; входящий SYN чужой чётности → фатальная
//!   ошибка («both endpoints are clients»);
//! - ОКНА (`mux.go:78-79`, `const.go:178-182`):
//!   `InitialStreamWindowSize = 256 KB`, `MaxStreamWindowSize =
//!   16 MB`; `MaxMessageSize = 64 KB` → DATA-кадр ≤ 65524 байт
//!   (`stream.go:180-181`);
//! - FLOW CONTROL (`stream.go:124-126`, `util.go:91-109`):
//!   WINDOW_UPDATE после чтений приложения, дельта = прочитано;
//!   получатель: `sendWindow += delta`;
//! - CLOSE (`stream.go:247-259, 302-332`): FIN — полузакрытие
//!   записи (чтение живо до EOF); RST — жёсткий сброс (код в
//!   Length); `Close()` форка = `CloseRead()+CloseWrite()` —
//!   поэтому sing-mux использует `CloseWrite` (FIN) для
//!   half-close (`session.go:115-121`);
//! - KEEPALIVE (`mux.go:73-74`): `EnableKeepAlive=true`, интервал
//!   30s; PING-запрос с SYN, ответ с ACK, id в Length
//!   (`session.go:623-630, 795-824`);
//! - GO_AWAY (`session.go:346-351`): коды 0=normal, 1=protoErr,
//!   2=internalErr.
//!
//! # Отличия от эталона (задокументировано)
//!
//! 1. Окно-апдейты: здесь — дельта = прочитано при накоплении
//!    ≥ INITIAL/2 (128 KB); эталон — GrowTo по `cap+len` +
//!    удвоение по RTT. Пир-семантика дельты та же (накопительная);
//!    различается только тайминг/размер апдейтов.
//! 2. Проверка превышения окна при приёме (эталон — GoAway-
//!    protoErr, `session.go:784-790`): здесь отложена (пир после
//!    негиации доверенный; превышение не обрабатывается).
//! 3. Keepalive: пинги шлются каждые 30s (паритет wire), но
//!    ТАЙМАУТ пинга (эталон — закрытие сессии,
//!    `session.go:443-471`) не принуждается: смерть соединения
//!    детектируется EOF/ошибкой underlying-потока.
//! 4. `Session::close` не шлёт GoAway (паритет `Close()` форка —
//!    GoAway не шлётся, `session.go:279-283`): FIN-кадры стримам +
//!    остановка writer'а; underlying закрывается по EOF/дропу.
//! 5. Очередь кадров — FIFO (эталон — send-очередь с
//!    коалесцингом, отключённым FIXME, `session.go:593-609`);
//!    wire-байты идентичны.
//! 6. Очередь кадров записи — UNBOUNDED (аналогично отличие 4
//!    [`crate::smux`]: у `tokio::sync::mpsc` нет `poll_send`);
//!    memory-риск ограничен окнами отправки (256 KB стартовое /
//!    16 MB потолок на стрим): чанк создаётся только при
//!    непустом окне.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::session::{BoxStreamFuture, Session, Stream};

/// Version-байт протокола (`const.go:136-139`: всегда 0).
const VERSION: u8 = 0;
/// DATA (`const.go:141`).
const TYPE_DATA: u8 = 0;
/// WINDOW_UPDATE (`const.go:142`).
const TYPE_WINDOW_UPDATE: u8 = 1;
/// PING (`const.go:143`).
const TYPE_PING: u8 = 2;
/// GO_AWAY (`const.go:144`).
const TYPE_GO_AWAY: u8 = 3;

/// SYN (`const.go:161`).
const FLAG_SYN: u16 = 0x0001;
/// ACK (`const.go:162`).
const FLAG_ACK: u16 = 0x0002;
/// FIN (`const.go:163`).
const FLAG_FIN: u16 = 0x0004;
/// RST (`const.go:164`).
const FLAG_RST: u16 = 0x0008;

/// `InitialStreamWindowSize` (`mux.go:78`: 256 KB).
const INITIAL_WINDOW: u32 = 256 * 1024;
/// `MaxStreamWindowSize` (`mux.go:79`: 16 MB).
const MAX_WINDOW: u32 = 16 * 1024 * 1024;
/// `MaxMessageSize` (`mux.go:82`: 64 KB) — потолок DATA-кадра
/// `stream.go:180-181`: `65536 - 12`.
const DATA_LIMIT: usize = 64 * 1024 - 12;
/// `KeepAliveInterval` (`mux.go:74`: 30s).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Порог отправки окон-апдейта (отличие 1: INITIAL/2).
const UPDATE_THRESHOLD: usize = (INITIAL_WINDOW / 2) as usize;
/// Ёмкость очереди входящих сообщений стрима.
const STREAM_INBOX: usize = 64;
/// `AcceptBacklog` (`mux.go:71`: 256) — серверная сторона.
const ACCEPT_BACKLOG: usize = 256;
/// GoAway-код «ошибка протокола» (`const.go:187`).
const GO_AWAY_PROTO_ERR: u32 = 1;

/// Сообщение входящего стрима.
enum Msg {
    /// Данные DATA-кадра.
    Data(Vec<u8>),
    /// FIN (полузакрытие записи пира; чтение живо до EOF).
    Fin,
    /// RST (жёсткий сброс; код — из Length кадра).
    Reset(u32),
    /// WINDOW_UPDATE (дельта окна отправки).
    Window(u32),
}

/// Общее состояние стрима (реестр сессии → хендл).
struct StreamShared {
    /// ID стрима (для кадров от хендла).
    id: u32,
    tx: mpsc::Sender<Msg>,
    /// Receiver живёт здесь до attach (открытие — клиент,
    /// accept — сервер); затем переезжает в хендл.
    rx: Mutex<Option<mpsc::Receiver<Msg>>>,
    /// Остаток окна отправки пира (байты).
    send_window: AtomicU32,
    /// Прочитано приложением с последнего апдейта (отличие 1).
    since_update: AtomicUsize,
}

/// Общее состояние сессии.
struct Inner {
    /// Очередь ЗАКОДИРОВАННЫХ кадров (writer-таск; unbounded —
    /// отличие 6).
    frame_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Реестр стримов (короткие критические секции — std Mutex).
    streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
    /// Aktивные стримы.
    count: AtomicUsize,
    /// Следующий ID (клиент: 1 — нечётные; сервер: 2 — чётные;
    /// паритет `session.go:150-154`).
    next_id: AtomicU32,
    /// Чётность нашей стороны: true = клиент (нечётные ID).
    client: bool,
    /// Флаг закрытия.
    closed: AtomicBool,
    /// Очередь приёма (серверная сторона). AsyncMutex: guard
    /// перехватывает `await` в `accept`.
    accept_tx: Option<mpsc::Sender<Arc<StreamShared>>>,
    accept_rx: AsyncMutex<Option<mpsc::Receiver<Arc<StreamShared>>>>,
}

/// Кодировка кадра (`const.go:234-242`).
fn encode_header(mtype: u8, flags: u16, sid: u32, length: u32) -> Vec<u8> {
    let mut header = vec![0u8; 12];
    header[0] = VERSION;
    header[1] = mtype;
    header[2..4].copy_from_slice(&flags.to_be_bytes());
    header[4..8].copy_from_slice(&sid.to_be_bytes());
    header[8..12].copy_from_slice(&length.to_be_bytes());
    header
}

/// Создать пару (sender, receiver) стрима.
fn stream_pair() -> (mpsc::Sender<Msg>, mpsc::Receiver<Msg>) {
    mpsc::channel(STREAM_INBOX)
}

/// Сессия yamux над одним underlying-соединением.
pub struct YamuxSession {
    inner: Arc<Inner>,
}

impl YamuxSession {
    /// Клиент-сессия (нечётные ID: первый стрим = 1).
    #[must_use]
    pub fn client<S>(conn: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(conn, true)
    }

    /// Сервер-сессия (чётные ID: первый стрим = 2); используется
    /// интероп-фейком тестов.
    #[must_use]
    pub fn server<S>(conn: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(conn, false)
    }

    fn spawn<S>(conn: S, client: bool) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (accept_tx, accept_rx) = mpsc::channel::<Arc<StreamShared>>(ACCEPT_BACKLOG);
        let inner = Arc::new(Inner {
            frame_tx,
            streams: Mutex::new(HashMap::new()),
            count: AtomicUsize::new(0),
            next_id: AtomicU32::new(if client { 1 } else { 2 }),
            client,
            closed: AtomicBool::new(false),
            accept_tx: if client {
                // Клиентская сессия входящие стримы не принимает
                // (паритет: SYN клиенту — нарушение чётности,
                // фатально в диспетчере).
                None
            } else {
                Some(accept_tx)
            },
            accept_rx: AsyncMutex::new(Some(accept_rx)),
        });
        // Writer-таск: цельные закодированные кадры
        // (паритет одного Write на кадр, `session.go:518-521`).
        // Останов — флаг закрытия сессии (отличие 4 док-модуля).
        let (mut reader, mut writer) = tokio::io::split(conn);
        let writer_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Some(frame) = frame_rx.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
                if writer_inner.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        // Reader-таск: кадры → диспетчер.
        let dispatcher = Arc::clone(&inner);
        tokio::spawn(async move {
            dispatch_loop(&mut reader, dispatcher).await;
        });
        // Пинг-таск: keepalive 30s (паритет `mux.go:73-74`;
        // отличие 3 — таймаут не принуждается). Первый пинг —
        // через интервал (паритет Go `time.After`).
        let pinger = Arc::clone(&inner);
        tokio::spawn(async move {
            let mut id = 1u32;
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + KEEPALIVE_INTERVAL,
                KEEPALIVE_INTERVAL,
            );
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if pinger.closed.load(Ordering::Relaxed) {
                    break;
                }
                let frame = encode_header(TYPE_PING, FLAG_SYN, 0, id);
                id = id.wrapping_add(1);
                if pinger.frame_tx.send(frame).is_err() {
                    break;
                }
            }
        });
        YamuxSession { inner }
    }

    /// Входящий стрим (только серверная сторона; паритет
    /// `session.go:261-277` — accept шлёт ACK window update).
    pub async fn accept(&self) -> io::Result<YamuxStream> {
        let shared = {
            let mut guard = self.inner.accept_rx.lock().await;
            let rx = guard
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session closed"))?;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the session closed"))?
        };
        // ACK при приёмке (паритет session.go:267); unbounded —
        // send синхронен.
        let ack = encode_header(TYPE_WINDOW_UPDATE, FLAG_ACK, shared.id, 0);
        let _ = self.inner.frame_tx.send(ack);
        Ok(YamuxStream::attach(Arc::clone(&self.inner), shared))
    }
}

/// Disпетчер-луп: 12B-заголовок → тело → маршрутизация.
async fn dispatch_loop<R>(reader: &mut R, inner: Arc<Inner>)
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 12];
    loop {
        if reader.read_exact(&mut header).await.is_err() {
            break;
        }
        // Version-байт: ≠ 0 → сессия мертва (паритет
        // session.go:734-743).
        if header[0] != VERSION {
            break;
        }
        let mtype = header[1];
        let flags = u16::from_be_bytes([header[2], header[3]]);
        let sid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
        match mtype {
            TYPE_DATA => {
                let mut payload = vec![0u8; length as usize];
                if length > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let shared = {
                    let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                    streams.get(&sid).cloned()
                };
                let Some(shared) = shared else {
                    continue; // неизвестный стрим — пропуск.
                };
                if flags & FLAG_RST != 0 {
                    // RST: код в Length (паритет stream.go:435-438).
                    let _ = shared.tx.send(Msg::Reset(length)).await;
                } else {
                    if !payload.is_empty() && shared.tx.send(Msg::Data(payload)).await.is_err() {
                        continue;
                    }
                    if flags & FLAG_FIN != 0 {
                        let _ = shared.tx.send(Msg::Fin).await;
                    }
                }
            }
            TYPE_WINDOW_UPDATE => {
                if flags & FLAG_SYN != 0 {
                    // Входящее открытие (паритет
                    // session.go:842-901): чужая чётность →
                    // фатально.
                    let parity_clashes = if inner.client {
                        sid % 2 == 1 // клиент ждёт чётные
                    } else {
                        sid % 2 == 0 // сервер ждёт нечётные
                    };
                    if parity_clashes || inner.closed.load(Ordering::Relaxed) {
                        let go_away = encode_header(TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTO_ERR);
                        let _ = inner.frame_tx.send(go_away);
                        break;
                    }
                    let created = {
                        let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                        match streams.entry(sid) {
                            Entry::Occupied(_) => None,
                            Entry::Vacant(slot) => {
                                let (tx, rx) = stream_pair();
                                let shared = Arc::new(StreamShared {
                                    id: sid,
                                    tx,
                                    rx: Mutex::new(Some(rx)),
                                    send_window: AtomicU32::new(INITIAL_WINDOW),
                                    since_update: AtomicUsize::new(0),
                                });
                                slot.insert(Arc::clone(&shared));
                                inner.count.fetch_add(1, Ordering::Relaxed);
                                Some(shared)
                            }
                        }
                    };
                    if let (Some(shared), Some(accept_tx)) = (created, inner.accept_tx.as_ref()) {
                        // Переполнение backlog блокирует луп
                        // (паритет session.go:889-900 — там RST;
                        // блокировка проще и стрим не теряем).
                        if accept_tx.send(Arc::clone(&shared)).await.is_err() {
                            break;
                        }
                    }
                } else {
                    // WINDOW_UPDATE-кадр с флагами FIN/RST —
                    // полузакрытие/сброс: в форке `sendClose` /
                    // `sendReset` шлют ИМЕННО window-update с
                    // флагом (`stream.go:247-259`), дельта в
                    // Length (у RST — код ошибки).
                    let shared = {
                        let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                        streams.get(&sid).cloned()
                    };
                    if let Some(shared) = shared {
                        if flags & FLAG_RST != 0 {
                            // RST: жёсткий сброс (код в Length —
                            // паритет stream.go:435-438).
                            let _ = shared.tx.send(Msg::Reset(length)).await;
                        } else {
                            if flags & FLAG_FIN != 0 {
                                let _ = shared.tx.send(Msg::Fin).await;
                            }
                            if length > 0 {
                                // Дельта окна отправки
                                // (паритет stream.go:460-466; кап
                                // на MAX_WINDOW).
                                let current = shared.send_window.load(Ordering::Relaxed);
                                let grown = current.saturating_add(length).min(MAX_WINDOW);
                                shared.send_window.store(grown, Ordering::Relaxed);
                                // Msg::Window в inbox — хендл может
                                // быть запаркован на записи
                                // (waker-источник).
                                let _ = shared.tx.send(Msg::Window(length)).await;
                            }
                        }
                    }
                }
            }
            TYPE_PING => {
                // Запрос (SYN) — ответить ACK с тем же id;
                // ответ (ACK) — пропуск (измерение RTT отложено).
                if flags & FLAG_SYN != 0 {
                    let pong = encode_header(TYPE_PING, FLAG_ACK, 0, length);
                    let _ = inner.frame_tx.send(pong);
                }
            }
            TYPE_GO_AWAY => {
                // Удалённый GoAway: сессия мертва
                // (паритет session.go:826-840).
                break;
            }
            _ => break, // неизвестный тип — сессия мертва.
        }
    }
    // Сессия мертва: EOF всем стримам + writer.
    inner.closed.store(true, Ordering::Relaxed);
    let victims: Vec<Arc<StreamShared>> = {
        let mut streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
        streams.drain().map(|(_, v)| v).collect()
    };
    inner.count.store(0, Ordering::Relaxed);
    for shared in victims {
        let _ = shared.tx.send(Msg::Fin).await;
    }
}

impl Session for YamuxSession {
    fn open(&self) -> BoxStreamFuture<'_> {
        Box::pin(async move {
            let stream = self.open_stream().await?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }

    fn num_streams(&self) -> usize {
        self.inner.count.load(Ordering::Relaxed)
    }

    fn close(&self) {
        if self.inner.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        // Паритет Close() форка: GoAway НЕ шлётся
        // (session.go:279-283); FIN-кадры стримам + writer.
        let frames: Vec<Vec<u8>> = {
            let streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams
                .keys()
                .map(|&sid| encode_header(TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0))
                .collect()
        };
        for frame in frames {
            let _ = self.inner.frame_tx.send(frame);
        }
    }

    fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }
}

impl YamuxSession {
    /// Открыть стрим (SYN window-update; паритет
    /// `session.go:197-249` — своего таймаута открытия у форка
    /// нет, дедлайн живёт в пуле).
    async fn open_stream(&self) -> io::Result<YamuxStream> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the yamux session is closed",
            ));
        }
        let sid = self.inner.next_id.fetch_add(2, Ordering::Relaxed);
        if sid > u32::MAX - 2 {
            return Err(io::Error::other("streams exhausted"));
        }
        let (tx, rx) = stream_pair();
        let shared = Arc::new(StreamShared {
            id: sid,
            tx,
            rx: Mutex::new(Some(rx)),
            send_window: AtomicU32::new(INITIAL_WINDOW),
            since_update: AtomicUsize::new(0),
        });
        {
            let mut streams = self.inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.insert(sid, Arc::clone(&shared));
        }
        self.inner.count.fetch_add(1, Ordering::Relaxed);
        // SYN window-update (паритет session.go:238-239);
        // unbounded — send синхронен.
        let syn = encode_header(TYPE_WINDOW_UPDATE, FLAG_SYN, sid, 0);
        let _ = self.inner.frame_tx.send(syn);
        Ok(YamuxStream::attach(Arc::clone(&self.inner), shared))
    }
}

/// Хендл стрима yamux (AsyncRead+AsyncWrite; FIN-полузакрытие —
/// паритет `CloseWrite` форка).
pub struct YamuxStream {
    inner: Arc<Inner>,
    shared: Arc<StreamShared>,
    inbox: mpsc::Receiver<Msg>,
    /// Буфер чтения (позиция `read_pos`).
    read_buf: Vec<u8>,
    read_pos: usize,
    remote_fin: bool,
    fin_sent: bool,
    reset: bool,
}

impl YamuxStream {
    /// Собрать хендл: receiver забирается из `StreamShared`
    /// (жив до первого хендла — док модуля).
    fn attach(inner: Arc<Inner>, shared: Arc<StreamShared>) -> YamuxStream {
        let inbox = shared
            .rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .expect("стрим регистрируется с живым receiver'ом");
        YamuxStream {
            inner,
            shared,
            inbox,
            read_buf: Vec::new(),
            read_pos: 0,
            remote_fin: false,
            fin_sent: false,
            reset: false,
        }
    }

    /// Применить дельту окна отправки (паритет
    /// `stream.go:460-466`).
    fn grow_window(&self, delta: u32) {
        let current = self.shared.send_window.load(Ordering::Relaxed);
        let grown = current.saturating_add(delta).min(MAX_WINDOW);
        self.shared.send_window.store(grown, Ordering::Relaxed);
    }

    /// Обработать входящее сообщение вне основного пути чтения
    /// (запись/чтение — один хендл, гонки нет).
    fn absorb(&mut self, msg: Msg) {
        match msg {
            Msg::Data(payload) => self.read_buf.extend(payload),
            Msg::Fin => self.remote_fin = true,
            Msg::Reset(code) => {
                self.reset = true;
                let _ = code;
            }
            Msg::Window(delta) => self.grow_window(delta),
        }
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "the stream was reset by peer",
                )));
            }
            // 1. Готовые данные.
            if self.read_pos < self.read_buf.len() {
                let available = self.read_buf.len() - self.read_pos;
                let take = available.min(buf.remaining());
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                // Окно-апдейт при накоплении (отличие 1).
                self.shared.since_update.fetch_add(take, Ordering::Relaxed);
                if self.shared.since_update.load(Ordering::Relaxed) >= UPDATE_THRESHOLD {
                    let delta = self.shared.since_update.swap(0, Ordering::Relaxed) as u32;
                    if delta > 0 {
                        let frame = encode_header(TYPE_WINDOW_UPDATE, 0, self.shared.id, delta);
                        let _ = self.inner.frame_tx.send(frame);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            // 2. Удалённый FIN: EOF после досчёта буфера
            //    (паритет stream.go:99-104, 415-431).
            if self.remote_fin {
                return Poll::Ready(Ok(()));
            }
            // 3.Incoming-сообщение.
            match self.inbox.poll_recv(cx) {
                Poll::Ready(Some(msg)) => self.absorb(msg),
                Poll::Ready(None) => {
                    // Kanal закрыт без FIN — сессия мертва.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "the stream ended",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the yamux session is closed",
            )));
        }
        if self.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "the stream was reset",
            )));
        }
        if self.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the stream is closed for writing",
            )));
        }
        // Входящие сообщения (в т.ч. WINDOW_UPDATE) — первыми:
        // inbox — waker-источник для запаркованной записи.
        while let Ok(msg) = self.inbox.try_recv() {
            self.absorb(msg);
        }
        // Stateless-обход `buf`: контракт AsyncWrite — вызывающая
        // сторона повторит `poll_write` с остатком (так делает
        // `write_all`); внутренняя копия хвоста дублировала бы
        // байты при ретраях.
        let mut offset = 0usize;
        loop {
            if offset == buf.len() {
                break;
            }
            let window = self.shared.send_window.load(Ordering::Relaxed);
            if window == 0 {
                // Окно исчерпано: ждём WINDOW_UPDATE (waker —
                // poll_recv ниже; сообщение применится витком).
                match self.inbox.poll_recv(cx) {
                    Poll::Ready(Some(msg)) => {
                        self.absorb(msg);
                        continue;
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "the stream ended",
                        )));
                    }
                    Poll::Pending => {
                        // Частичное потребление УЖЕ в очереди:
                        // возвращаем счётчик — вызывающая сторона
                        // повторит с остатком. `Pending` после
                        // частичного потребления дало бы `write_all`
                        // повторный проход по тем же байтам
                        // (дублирование wire).
                        if offset > 0 {
                            return Poll::Ready(Ok(offset));
                        }
                        return Poll::Pending;
                    }
                }
            }
            let chunk_len = (buf.len() - offset).min(DATA_LIMIT).min(window as usize);
            let mut payload = encode_header(TYPE_DATA, 0, self.shared.id, chunk_len as u32);
            payload.extend_from_slice(&buf[offset..offset + chunk_len]);
            // Очередь unbounded (отличие 6): Full невозможен.
            match self.inner.frame_tx.send(payload) {
                Ok(()) => {
                    self.shared
                        .send_window
                        .fetch_sub(chunk_len as u32, Ordering::Relaxed);
                    offset += chunk_len;
                }
                Err(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "the session writer is closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(offset))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // FIN — полузакрытие записи (паритет CloseWrite форка,
        // stream.go:302-332; чтение остаётся открытым).
        if self.fin_sent || self.inner.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let frame = encode_header(TYPE_WINDOW_UPDATE, FLAG_FIN, self.shared.id, 0);
        match self.inner.frame_tx.send(frame) {
            Ok(()) => {
                self.fin_sent = true;
                Poll::Ready(Ok(()))
            }
            // Сессия мертва — стрим уже закрыт.
            Err(_) => Poll::Ready(Ok(())),
        }
    }
}
