//! Персистентная XHTTP-сессия (XHTTP-2 — находка-фикс «чини», срез 15):
//! семантика mihomo `Client.Dial` @ `transport/xhttp/client.go:316` —
//! ОДИН session-id на туннель (1:1), диспетч по режиму,
//! AsyncRead/AsyncWrite-поверхность (дуALlex-стрим, семастика
//! `TransportStream`-доков — VLESS-слой садится СВЕРХУ без изменений:
//! заголовок запроса/ответа пишет VLESS-клиент, сессия — сырой
//! дуплекс).
//!
//! Топологии режимов (паритет эталона):
//! - **stream-one** (`client.go:343`): один full-duplex запрос, тело —
//!   канал uplink, ответ — инкрементальный downlink того же обмена;
//!   session-id ПУСТОЙ (эталон `client.go:389`);
//! - **stream-up** (`client.go:435`): GET-downlink сначала,
//!   POST-uplink fire-and-forget на НОВОМ соединении, общий
//!   session-id; отказы uplink всплывают на downlink (эталонная
//!   дисциплина — Xray не флашит uplink-ответ promptly);
//! - **packet-up** (`client.go:578`): GET-downlink параллельно +
//!   POST-цикл с `seq++` на весь lifetime туннеля и пейсингом
//!   `scMinPostsIntervalMs` (аналог `PacketUpWriter` @
//!   `client.go:41-156`: буфер до `scMaxEachPostBytes`).
//!
//! Close-семантика (паритет `Conn.Close` @ `conn.go:11-58`): дроп
//! сессии отменяет запросы/транспорты (abort задач-помп;
//! `UplinkGuard` stream-up отменяет uplink-задачу своим дропом).
//!
//! Границы (документированные, XHTTP-2):
//! - REALITY-персистентность — НЕ воткнута: рекорд-слой `aeris-reality`
//!   доказан в single-exchange форме (`connect_xhttp_reality*`);
//!   персистентный рекорд-памп — отдельный фоллоу-аут. REALITY-нода →
//!   честный `Unsupported` на конструкторе (до сети).
//! - XMUX `reuse-settings` — XMUX-развилка (решение владельца 01.01
//!   «2а сейчас, развилка позже»): блок отклоняется на разборе
//!   `parse_xhttp_opts` (честный — молчаливый игнор солгал бы о
//!   поведении).
//! - Download-стриминг (`download-settings`) — ВОТКНУТ (паритет-
//!   фоллоу-аут 2а): нисходящий GET сессии уходит на download-адрес,
//!   аплинк (POST stream-up / POST-цикл packet-up) — на основной
//!   адрес ноды (паритет `DialStreamUp`/`DialPacketUp` @
//!   `transport/xhttp/client.go`); session-id — ОДИН на диал
//!   (`client.go:461`/`:588`). Границы блока (вложенный
//!   `reuse-settings`/security-аддоны/`tls: false`) — док модуля
//!   [`crate::xhttp_download`].
//! - VLESS-фрейминг — СВЕРХУ сессии (вызывающая сторона: XHTTP-3
//!   диспетч `dial_transport`).
//!
//! Шов резолва нод-сервера (M-15б-2 паритет: XHTTP-транспорт — один
//! из ЧЕТЫРЁХ сайтов резолва): `resolve_server_with` (литерал →
//! short-circuit; шов → `spawn_blocking`; семья — `prefer.select` НАД
//! всеми ветвями); выбран ПЕРВЫЙ адрес после селекции (паритет
//! одноадресного диала эталона; HE-гонка по списку — вызывающая
//! сторона при желании ретраит конструктор).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::PollSender;

use aeris_xhttp::mode::{Mode, effective_mode};
use aeris_xhttp::range::Range;
use aeris_xhttp::request::{
    prepare_download_request, prepare_packet_request, prepare_stream_request,
};
use aeris_xhttp::{RequestTarget, SystemRng, XHttpOptions, XHttpSettings};
use aeris_xhttp_transport::h2_chromium::H2Downlink;
use aeris_xhttp_transport::stream::UplinkGuard;
use aeris_xhttp_transport::{HttpClient, HttpClientConfig};

use crate::{ConnectError, NodeResolver, NodeSpec};

/// Дедлайн открытия сессии (ответ-заголовки) — паритет
/// `connect_xhttp` (30 с на установление).
const SESSION_OPEN_DEADLINE: Duration = Duration::from_secs(30);
/// Дедлайн одного packet-up POST — паритет `connect_xhttp` (15 с).
const POST_DEADLINE: Duration = Duration::from_secs(15);
/// Глубина очереди uplink (ограниченная — AGENTS §4; бэкпрешн
/// честный: `poll_reserve` дожидается слота).
const UPLINK_QUEUE_DEPTH: usize = 64;
/// Глубина очереди downlink-помпы (кадры — рёвкий поток; та же
/// дисциплина ограниченных очередей).
const DOWNLINK_QUEUE_DEPTH: usize = 64;

// ===================== сессия =====================

/// Персистентная VLESS-over-XHTTP сессия (сырой дуплекс: VLESS-
/// фрейминг — СВЕРХУ, вызывающая сторона). [`AsyncRead`] —
/// downlink (инкрементальные кадры сессии), [`AsyncWrite`] — uplink
/// (канальная семантика: flush = слот забронирован).
pub struct XhttpSession {
    /// Разрешённый режим диспетча (диагностика/тесты).
    mode: Mode,
    /// Downlink-сторона (помпа-задача → очередь → буфер).
    reader: DownlinkReader,
    /// Uplink-сторона (тип канала — по режиму).
    writer: UplinkSink,
    /// stream-up: guard uplink-задачи (его дроп отменяет задачу —
    /// паритет `Conn.Close`: `UplinkGuard::drop` = abort).
    _uplink_guard: Option<UplinkGuard>,
    /// Задачи-помпы/POST-цикл (дроп сессии — abort: паритет
    /// `Conn.Close` = отмена запросов).
    tasks: Vec<JoinHandle<()>>,
}

impl XhttpSession {
    /// Разрешённый режим сессии (паритет-диспетч `Client.Dial`).
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }
}

impl Drop for XhttpSession {
    fn drop(&mut self) {
        // Close-семантика (паритет `Conn.Close`): отмена задач-помп;
        // дроп `uplink_tx` закрывает канал (помпа downlink дропает
        // `H2Downlink` → h2-стрим ресетится).
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl AsyncRead for XhttpSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

// ===================== uplink-сторона =====================

/// Кодировка uplink-чанела под режим (тип канала различается:
/// транспортные помпы stream-режимов консумируют
/// `Result<Bytes, io::Error>`, POST-цикл packet-up — чистые `Bytes`).
trait UplinkChunk: Send + 'static {
    fn from_slice(data: &[u8]) -> Self;
}

impl UplinkChunk for Bytes {
    fn from_slice(data: &[u8]) -> Self {
        Bytes::copy_from_slice(data)
    }
}

impl UplinkChunk for io::Result<Bytes> {
    fn from_slice(data: &[u8]) -> Self {
        Ok(Bytes::copy_from_slice(data))
    }
}

/// Uplink-писатель поверх ограниченного канала (бэкпрешн честный:
/// [`PollSender::poll_reserve`] дожидается слота с регистрацией
/// вейкера — без busy-spin; закрытый писатель — `BrokenPipe`).
struct UplinkWriter<T: UplinkChunk> {
    tx: Option<PollSender<T>>,
}

impl<T: UplinkChunk> AsyncWrite for UplinkWriter<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let tx = match this.tx.as_mut() {
            Some(tx) => tx,
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xhttp session: uplink is closed",
                )));
            }
        };
        // Бронь слота (бэкпрешн): очередь полна → Pending (вейкер
        // зарегистрирован — пробуждение при освобождении слота).
        match tx.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xhttp session: uplink is closed",
                )));
            }
            Poll::Pending => return Poll::Pending,
        }
        // Слот забронирован — `send_item` синхронен и гарантирован.
        match tx.send_item(T::from_slice(data)) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp session: uplink is closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Канальная семантика: flush = слот забронирован/принят.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Закрытие писателя → помпа завершается EOS (паритет
        // `Conn.Close`: writer закрывается, транспорты отменяются).
        self.get_mut().tx = None;
        Poll::Ready(Ok(()))
    }
}

/// Uplink-сторона сессии (тип канала — по режиму диспетча).
enum UplinkSink {
    /// stream-one / stream-up: транспортная помпа
    /// (`Result<Bytes, io::Error>` — errored-чанел убивает стрим
    /// fail-closed: сервер видит ресет, сессия падает на downlink).
    Stream(UplinkWriter<io::Result<Bytes>>),
    /// packet-up: POST-цикл (чистые `Bytes`; буферизация/пейсинг —
    /// [`PacketUpAccumulator`] + [`packet_up_post_loop`]).
    Packet(UplinkWriter<Bytes>),
}

impl AsyncWrite for UplinkSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UplinkSink::Stream(writer) => Pin::new(writer).poll_write(cx, data),
            UplinkSink::Packet(writer) => Pin::new(writer).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UplinkSink::Stream(writer) => Pin::new(writer).poll_flush(cx),
            UplinkSink::Packet(writer) => Pin::new(writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UplinkSink::Stream(writer) => Pin::new(writer).poll_shutdown(cx),
            UplinkSink::Packet(writer) => Pin::new(writer).poll_shutdown(cx),
        }
    }
}

// ===================== downlink-сторона =====================

/// Downlink-читалка: очередь помпы → буфер → [`AsyncRead`]
/// (EOF = канал закрыт помпой; ошибка помпы — честный `Err`).
struct DownlinkReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Vec<u8>,
    eof: bool,
}

impl AsyncRead for DownlinkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.buf.is_empty() && !this.eof {
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => this.buf.extend_from_slice(&chunk),
                Poll::Ready(Some(Err(err))) => {
                    this.eof = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.buf.is_empty() {
            // EOF: заполнитель не тронут — `Ok` с нулём = конец потока.
            return Poll::Ready(Ok(()));
        }
        let n = usize::min(buf.remaining(), this.buf.len());
        buf.put_slice(&this.buf[..n]);
        this.buf.drain(..n);
        Poll::Ready(Ok(()))
    }
}

/// Помпа downlink: кадры `H2Downlink` → очередь (ошибка кадра —
/// errored-токен + завершение; закрытие канала — помпа дропает
/// `H2Downlink` → h2-стрим ресетится). Приёмник — внутри
/// [`DownlinkReader`] (отдельно не возвращается).
fn spawn_downlink_pump(mut downlink: H2Downlink) -> (DownlinkReader, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(DOWNLINK_QUEUE_DEPTH);
    let handle = tokio::spawn(async move {
        loop {
            // `h2::RecvStream::data` — `Option<Result<Bytes, Error>>`:
            // `None` = EOS (поток закрыт cleanly), кадр-ошибка —
            // честный `Err` в очередь.
            match downlink.recv_mut().data().await {
                Some(Ok(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Some(Err(err)) => {
                    let _ = tx
                        .send(Err(io::Error::other(format!(
                            "xhttp session: downlink frame: {err}"
                        ))))
                        .await;
                    break;
                }
                None => break,
            }
        }
    });
    let reader = DownlinkReader {
        rx,
        buf: Vec::new(),
        eof: false,
    };
    (reader, handle)
}

// ===================== packet-up: аккумулятор POST-цикла =====================

/// Аккумулятор packet-up POST-цикла (чистая логика — юнит-тестируема;
/// паритет `PacketUpWriter` @ `transport/xhttp/client.go:41-156`:
/// буфер до `scMaxEachPostBytes`, `seq++` на каждый POST, остаток
/// флашится при закрытии канала).
struct PacketUpAccumulator {
    buf: Vec<u8>,
    max_each: usize,
    seq: u64,
}

impl PacketUpAccumulator {
    fn new(max_each: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_each: usize::max(max_each, 1),
            seq: 0,
        }
    }

    /// Пополнить буфер (чанел-приём).
    fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Взять следующий POST (до `max_each` байт; `None` — буфер пуст
    /// ИЛИ `seq` исчерпан — fail-closed, паритет `InvalidRange`
    /// `connect_xhttp`; при исчерпании буфер НЕ дренируется —
    /// следующий вызов повторит попытку честно).
    fn take_post(&mut self) -> Option<(u64, Vec<u8>)> {
        if self.buf.is_empty() {
            return None;
        }
        let seq = self.seq;
        self.seq = self.seq.checked_add(1)?;
        let n = usize::min(self.buf.len(), self.max_each);
        let chunk = self.buf.drain(..n).collect();
        Some((seq, chunk))
    }

    /// Пуст ли буфер (условие флаша при закрытии канала).
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// POST-цикл packet-up (фон): чанел → аккумулятор → POST с
/// `seq++` и пейсингом `scMinPostsIntervalMs` (паритет seq-цикла
/// `connect_xhttp`: интервал рандомизируется НА каждый POST, зазор
/// отсчитывается от времени прошлого POST). Ошибка POST —
/// завершение цикла (честный сигнал всплывает на downlink: сессия
/// сервера умирает — эталонная дисциплина stream/packet-режимов).
async fn packet_up_post_loop(
    client: HttpClient,
    settings: XHttpSettings,
    target: RequestTarget,
    session_id: String,
    mut rx: mpsc::Receiver<Bytes>,
    max_each: usize,
    min_interval: Range,
) {
    let mut acc = PacketUpAccumulator::new(max_each);
    let mut ctx = PostContext {
        settings: &settings,
        target: &target,
        session_id: &session_id,
        rng: SystemRng,
        min_interval,
        last_write: None,
    };
    loop {
        match rx.recv().await {
            Some(chunk) => acc.push(&chunk),
            None => {
                // Канал закрыт: флаш остатка (эталон: POST-ы
                // неограниченны — весь lifetime туннеля).
                while !acc.is_empty() {
                    match acc.take_post() {
                        Some((seq, chunk)) => {
                            if ctx.post(&client, seq, &chunk).await.is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                return;
            }
        }
        while let Some((seq, chunk)) = acc.take_post() {
            if ctx.post(&client, seq, &chunk).await.is_err() {
                return;
            }
        }
    }
}

/// Контекст packet-up POST-цикла (идентичность запроса + состояние
/// пейсинга — сгруппировано: лимит аргументов; семантика — та же,
/// что у отдельный аргументов).
struct PostContext<'a> {
    settings: &'a XHttpSettings,
    target: &'a RequestTarget,
    session_id: &'a str,
    rng: SystemRng,
    min_interval: Range,
    last_write: Option<tokio::time::Instant>,
}

impl PostContext<'_> {
    /// Один POST packet-up (пейсинг + подготовка + исполнение).
    /// Пейсинг: интервал рандомизируется НА каждый POST, зазор
    /// отсчитывается от времени прошлого POST (паритет seq-цикла
    /// `connect_xhttp`).
    async fn post(
        &mut self,
        client: &HttpClient,
        seq: u64,
        chunk: &[u8],
    ) -> Result<(), ConnectError> {
        if self.min_interval.from > 0 {
            let interval_ms = self
                .min_interval
                .rand(&mut self.rng)
                .map_err(ConnectError::XHttp)?;
            let target_gap = Duration::from_millis(u64::from(interval_ms));
            if let Some(lw) = self.last_write.as_ref() {
                let elapsed = lw.elapsed();
                if elapsed < target_gap {
                    tokio::time::sleep(target_gap - elapsed).await;
                }
            }
        }
        let post_req = prepare_packet_request(
            self.settings,
            self.target,
            self.session_id,
            seq,
            chunk,
            &mut self.rng,
        )
        .map_err(ConnectError::XHttp)?;
        client
            .execute_chromium_h2(&post_req, self.target, 0, POST_DEADLINE)
            .await
            .map_err(ConnectError::XHttp)?;
        self.last_write = Some(tokio::time::Instant::now());
        Ok(())
    }
}

// ===================== конструктор сессии =====================

/// Собрать session-id по опциям НОДЫ (паритет-фикс: прежний
/// `connect_xhttp` хардкодил `SessionIdGenerator::new("","")` —
/// конфиг ноды `session-table`/`session-length` игнорировался).
/// stream-one — ПУСТОЙ id (эталон `client.go:389`: у режима нет
/// сессионной меты); иначе — генератор из опций ноды.
fn build_session_id(mode: Mode, settings: &XHttpSettings) -> Result<String, ConnectError> {
    if mode == Mode::StreamOne {
        return Ok(String::new());
    }
    let mut rng = SystemRng;
    // Генератор — из валидированных settings (таблица/длина уже
    // проверены `XHttpSettings::try_new`; хардкод прежнего
    // `connect_xhttp` `("","")` больше не повторяется).
    settings
        .session_generator()
        .generate(&mut rng)
        .map_err(ConnectError::XHttp)
}

/// Установить персистентную XHTTP-сессию (семантика mihomo
/// `Client.Dial`: диспетч по режиму, один session-id на туннель).
///
/// Порядок гейтов (fail-closed ДО сети): валидация опций
/// (`XHttpSettings::try_new`) → REALITY-граница (`Unsupported`) →
/// download-граница `tls: false` (`Unsupported`) → диспетч режима →
/// режим-гейт stream-one+download (`vless.go:728-730`) → session-id →
/// резолв сервера (шов — [`crate::NodeResolver`]) → открытие обмена.
/// Download-сторона (паритет-фоллоу-аут 2а): блок → отдельный
/// таргет/настройки/клиент для нисходящего GET; аплинк — на основной
/// стороне (топологии — док модуля).
///
/// # Errors
/// [`ConnectError::XHttp`] — валидация опций/wire-формат/открытие
/// обмена; [`ConnectError::Unsupported`] — REALITY-персистентность
/// (граница XHTTP-2), stream-one+download, download `tls: false`;
/// [`ConnectError::Resolve`] — резолв сервера (шов/система, семья —
/// `prefer.select`).
pub async fn connect_xhttp_session(
    spec: &NodeSpec,
    tls: Arc<ClientConfig>,
    options: &XHttpOptions,
    node_resolver: Option<&NodeResolver>,
) -> Result<XhttpSession, ConnectError> {
    // 1. Валидация опций ДО сети (мусор конфига не долбит сервер).
    let settings = XHttpSettings::try_new(options).map_err(ConnectError::XHttp)?;
    // 2. REALITY-персистентность — граница XHTTP-2 (рекорд-памп —
    //    фоллоу-аут; single-exchange форма доказана
    //    `connect_xhttp_reality*`).
    if spec.reality.is_some() {
        return Err(ConnectError::Unsupported(
            "xhttp persistent over reality (record-layer pump — follow-up)",
        ));
    }
    // 3. Download-сторона (паритет-фоллоу-аут 2а): присутствие блока →
    //    download-таргет/настройки/клиент (границы — док модуля
    //    [`crate::xhttp_download`]). Граница: download-`tls: false` —
    //    прод-путь сессии TLS-only (`HttpClient` https-only +
    //    `connect_tls`): честный Unsupported (нодовый `tls: false`
    //    отклоняется на разборе — гейт `from_proxy_json`).
    let ds = spec.xhttp_download.as_deref();
    if ds.is_some_and(|ds| ds.tls == Some(false)) {
        return Err(ConnectError::Unsupported(
            "xhttp download-settings tls=false (session path is TLS-only)",
        ));
    }
    // 4. Диспетч режима (контекст: reality — гейт выше (до сюда не
    //    доходит с Some); флаг download — паритет `EffectiveMode` @
    //    `transport/xhttp/config.go:77-89`).
    let mode = effective_mode(&options.mode, spec.reality.is_some(), ds.is_some())
        .map_err(ConnectError::XHttp)?;
    // 5. Режим-гейт: stream-one + download → отказ (паритет
    //    `vless.go:728-730`; эталон проверяет сырую строку ДО
    //    NewClient — здесь после диспатча: эквивалентно, т.к. `auto`
    //    БЕЗ reality резолвится в packet-up, явный stream-one —
    //    проходит сквозь).
    if mode == Mode::StreamOne && ds.is_some() {
        return Err(ConnectError::Unsupported(
            "xhttp mode stream-one with download-settings",
        ));
    }
    // 6. Session-id по опциям ноды (паритет-фикс хардкода). ОБЩИЙ для
    //    обеих сторон (паритет `client.go:461`/`:588`: один
    //    `generateSessionID` на основных настройках).
    let session_id = build_session_id(mode, &settings)?;
    // 7. Резолв основного сервера — ШОВ (M-15б-2: XHTTP-транспорт —
    //    один из четырёх сайтов резолва); первый адрес после селекции
    //    семьи.
    let addrs =
        crate::resolve_server_with(&spec.server, spec.port, spec.dial.ip_version, node_resolver)
            .await?;
    let addr = addrs
        .first()
        .copied()
        .ok_or(ConnectError::Resolve(io::ErrorKind::NotFound))?;
    let target = RequestTarget {
        scheme: "https".to_owned(),
        host: addr.to_string(),
    };
    // 8. Клиент основной стороны (паритет `connect_xhttp`:
    //    alpn/fingerprint/SNI).
    let config = HttpClientConfig {
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        server_name: spec.server_name.clone(),
        timeout_secs: Some(30),
        fingerprint: spec.fingerprint.clone(),
    };
    let client =
        HttpClient::with_tls_config(config, (*tls).clone()).map_err(ConnectError::XHttp)?;
    // 9. Download-сторона (2а): таргет + настройки + клиент — `None` →
    //    обе стороны на основном адресе (форма прежняя).
    let download = match ds {
        None => None,
        Some(ds) => {
            // Адрес: дефолты от родителя (паритет `lo.FromPtrOr`
            // `vless.go:732-733`); резолв — ТОТ ЖЕ шов (download-
            // таргет — адрес сервера).
            let server = crate::xhttp_download::download_server(ds, spec);
            let port = crate::xhttp_download::download_port(ds, spec)?;
            let daddrs =
                crate::resolve_server_with(server, port, spec.dial.ip_version, node_resolver)
                    .await?;
            let daddr = daddrs
                .first()
                .copied()
                .ok_or(ConnectError::Resolve(io::ErrorKind::NotFound))?;
            let download_target = RequestTarget {
                scheme: "https".to_owned(),
                host: daddr.to_string(),
            };
            // Настройки: клон основных опций с переопределениями
            // (паритет `vless.go:822-825`: Host/Path/Headers — ЗАМЕНА
            // целиком, не слияние — семантика `lo.FromPtrOr`; пустая
            // строка = отсутствие — задокументировано в доке модуля).
            // `host`/`max-receive-buffer-per-stream` ДОРМАНТНЫ в
            // сессионном пути (как у основного блока — док модуля).
            let download_opts = XHttpOptions {
                path: ds.path.clone().unwrap_or_else(|| options.path.clone()),
                host: ds.host.clone().unwrap_or_else(|| options.host.clone()),
                headers: ds
                    .headers
                    .clone()
                    .unwrap_or_else(|| options.headers.clone()),
                ..options.clone()
            };
            let download_settings =
                XHttpSettings::try_new(&download_opts).map_err(ConnectError::XHttp)?;
            // TLS: композиция родительских ECH/shadow-tls (паритет
            // `vless.go:743-756`: родитель — дефолт; вложенные
            // аддоны — Unsupported на разборе) + download trust-поля
            // (пер-поле дефолты от родителя, паритет `vless.go:736-740`).
            // Профиль-резолв пропускается (прецедент: прод-вызывающий
            // `vless_client_tls(spec, None, false)`; `with_tls_config`
            // profile=None — док сессии).
            let trust = crate::xhttp_download::download_trust(ds, spec);
            let download_sni = crate::xhttp_download::download_servername(ds, spec);
            let fallback = download_sni
                .clone()
                .unwrap_or_else(|| crate::xhttp_download::download_server(ds, spec).to_owned());
            let download_tls = crate::addon_client_tls(
                spec.ech.as_ref(),
                spec.shadow_tls.as_ref(),
                &trust,
                &fallback,
                None,
                false,
            )
            .await?;
            // Клиент: ALPN из блока (дефолт — текущий хардкод
            // сессионного пути: нодный alpn в сессионном пути
            // дормантен); SNI — download-servername (дефолт от
            // родителя); client-fingerprint — из блока (дефолт от
            // родителя; конвенция A1: `"none"`/пусто = отсутствие).
            let download_config = HttpClientConfig {
                alpn: ds
                    .alpn
                    .clone()
                    .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]),
                server_name: download_sni,
                timeout_secs: Some(30),
                fingerprint: ds
                    .client_fingerprint
                    .clone()
                    .or_else(|| spec.fingerprint.clone()),
            };
            let download_client =
                HttpClient::with_tls_config(download_config, (*download_tls).clone())
                    .map_err(ConnectError::XHttp)?;
            Some((download_target, download_settings, download_client))
        }
    };
    // 10. Ветви режимов (топологии — док модуля; download: GET
    //     downlink — на download-стороне, аплинк — на основной
    //     (паритет `DialStreamUp`/`DialPacketUp`)).
    let mut rng = SystemRng;
    // Задачи-помпы/POST-цикл (дроп сессии — abort: паритет
    // `Conn.Close` = отмена запросов).
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let (reader, writer, stream_up) = match mode {
        Mode::StreamOne => {
            let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE_DEPTH);
            let prepared = prepare_stream_request(&settings, &target, &session_id, &mut rng)
                .map_err(ConnectError::XHttp)?;
            let (_status, downlink, pump_guard) = client
                .execute_stream_one_chromium(&prepared, &target, up_rx, SESSION_OPEN_DEADLINE)
                .await
                .map_err(ConnectError::XHttp)?;
            let (reader, pump) = spawn_downlink_pump(downlink);
            tasks.push(pump);
            if let Some(guard) = pump_guard {
                tasks.push(guard);
            }
            let writer = UplinkWriter {
                tx: Some(PollSender::new(up_tx)),
            };
            (reader, UplinkSink::Stream(writer), None)
        }
        Mode::StreamUp => {
            let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE_DEPTH);
            let post = prepare_stream_request(&settings, &target, &session_id, &mut rng)
                .map_err(ConnectError::XHttp)?;
            // Разбиение сессии: downlink — в помпу; guard — в
            // сессию (его дроп отменяет uplink-задачу — паритет
            // `Conn.Close`).
            let (downlink, uplink_guard) = match download.as_ref() {
                // Download-разделение (2а): GET-downlink — на
                // download-стороне (таргет + настройки + клиент),
                // POST-uplink — на основной (паритет `DialStreamUp` @
                // `client.go:446-456`: streamURL/downloadURL).
                // Статус GET ожидается ДО старта POST (эталонная
                // дисциплина `client.go:550-552`: сервер уже
                // обработал GET — сессия создана).
                Some((dtarget, dsettings, dclient)) => {
                    let get = prepare_download_request(dsettings, dtarget, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    let (_status, downlink) = dclient
                        .execute_downlink_open(&get, dtarget, SESSION_OPEN_DEADLINE)
                        .await
                        .map_err(ConnectError::XHttp)?;
                    let guard = client
                        .spawn_uplink_fire_and_forget(&post, &target, up_rx)
                        .map_err(ConnectError::XHttp)?;
                    (downlink, guard)
                }
                None => {
                    let get = prepare_download_request(&settings, &target, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    let session_h2 = client
                        .execute_stream_up_chromium(
                            &get,
                            &post,
                            &target,
                            up_rx,
                            SESSION_OPEN_DEADLINE,
                        )
                        .await
                        .map_err(ConnectError::XHttp)?;
                    let (downlink, guard) = session_h2.into_parts();
                    (downlink, guard)
                }
            };
            let (reader, pump) = spawn_downlink_pump(downlink);
            tasks.push(pump);
            let writer = UplinkWriter {
                tx: Some(PollSender::new(up_tx)),
            };
            (reader, UplinkSink::Stream(writer), Some(uplink_guard))
        }
        Mode::PacketUp => {
            let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE_DEPTH);
            // GET-downlink: download-сторона (2а — паритет
            // `DialPacketUp` @ `client.go:584-594`: downloadURL/
            // downloadCfg) или основная (форма прежняя).
            let (_status, downlink) = match download.as_ref() {
                Some((dtarget, dsettings, dclient)) => {
                    let get = prepare_download_request(dsettings, dtarget, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    dclient
                        .execute_downlink_open(&get, dtarget, SESSION_OPEN_DEADLINE)
                        .await
                        .map_err(ConnectError::XHttp)?
                }
                None => {
                    let get = prepare_download_request(&settings, &target, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    client
                        .execute_downlink_open(&get, &target, SESSION_OPEN_DEADLINE)
                        .await
                        .map_err(ConnectError::XHttp)?
                }
            };
            let (reader, pump) = spawn_downlink_pump(downlink);
            tasks.push(pump);
            let max_each = usize::try_from(
                settings
                    .sc_max_each_post_bytes()
                    .rand(&mut rng)
                    .map_err(ConnectError::XHttp)?,
            )
            .unwrap_or(usize::MAX);
            let min_interval = *settings.sc_min_posts_interval_ms();
            // POST-цикл — ОСНОВНАЯ сторона (uplink): паритет
            // `PacketUpWriter` @ `client.go:597-606` (writer несёт
            // `c.cfg`/`uploadTransport` — основные настройки/адрес).
            let post_loop = tokio::spawn(packet_up_post_loop(
                client,
                settings,
                target,
                session_id,
                up_rx,
                max_each,
                min_interval,
            ));
            tasks.push(post_loop);
            let writer = UplinkWriter {
                tx: Some(PollSender::new(up_tx)),
            };
            (reader, UplinkSink::Packet(writer), None)
        }
    };
    Ok(XhttpSession {
        mode,
        reader,
        writer,
        _uplink_guard: stream_up,
        tasks,
    })
}

// ===================== тесты =====================

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Минимальная vless-спека без REALITY (гейты XHTTP-2).
    fn plain_spec() -> NodeSpec {
        NodeSpec::from_proxy_json(
            &serde_json::json!({
                "uuid": "11223344-5566-7788-9900-aabbccddeeff",
                "server": "127.0.0.1",
                "port": 443,
                "tls": true,
                "network": "xhttp",
            }),
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека")
    }

    fn inert_tls() -> Arc<ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        )
    }

    // -- диспетч режима (контекст XHTTP-2: без REALITY/download) ----

    #[test]
    fn mode_dispatch_context_table() {
        // auto без REALITY/download → packet-up (эталон
        // `effective_mode`: иначе — stream-one/stream-up).
        let opts = XHttpOptions::default();
        assert_eq!(
            effective_mode(&opts.mode, false, false).unwrap(),
            Mode::PacketUp
        );
        // Явные режимы — сквозь.
        for (spec_mode, expected) in [
            ("packet-up", Mode::PacketUp),
            ("stream-up", Mode::StreamUp),
            ("stream-one", Mode::StreamOne),
        ] {
            let opts = XHttpOptions {
                mode: spec_mode.to_owned(),
                ..Default::default()
            };
            assert_eq!(effective_mode(&opts.mode, false, false).unwrap(), expected);
        }
        // Мусор — отказ.
        let opts = XHttpOptions {
            mode: "bogus".to_owned(),
            ..Default::default()
        };
        assert!(effective_mode(&opts.mode, false, false).is_err());
    }

    // -- session-id по опциям ноды (паритет-фикс хардкода) ----------

    #[test]
    fn session_id_stream_one_is_empty() {
        // Эталон `client.go:389`: у stream-one нет сессионной меты.
        let settings = XHttpSettings::try_new(&XHttpOptions::default()).expect("валидные опции");
        assert_eq!(build_session_id(Mode::StreamOne, &settings).unwrap(), "");
    }

    #[test]
    fn session_id_respects_node_options() {
        // Конфиг ноды `session-table: number` + `session-length: 16`
        // → id из 16 цифр (прежний хардкод `("","")` игнорировал опции;
        // длина 8 не проходит гейт комнаты `ROOM_MIN` — 10^8 < 2^31).
        let opts = XHttpOptions {
            session_table: "number".to_owned(),
            session_length: "16".to_owned(),
            ..Default::default()
        };
        let settings = XHttpSettings::try_new(&opts).expect("валидные опции");
        let id = build_session_id(Mode::PacketUp, &settings).unwrap();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_digit()), "{id}");
    }

    #[test]
    fn session_id_junk_table_refuses_before_network() {
        // Мусорная таблица (не-ASCII) → отказ валидации (гейт ДО сети:
        // `XHttpSettings::try_new` строит генератор fail-closed).
        let opts = XHttpOptions {
            session_table: "таблица".to_owned(),
            ..Default::default()
        };
        let err = match XHttpSettings::try_new(&opts) {
            Ok(_) => panic!("мусорная таблица отклоняется"),
            Err(err) => err,
        };
        assert!(
            matches!(err, aeris_xhttp::Error::SessionTableNonAscii),
            "{err}"
        );
    }

    // -- гейты ДО сети ----------------------------------------------

    #[tokio::test]
    async fn reality_persistent_refuses_before_network() {
        // REALITY-нода + персистентная сессия → честный Unsupported
        // (граница XHTTP-2) ДО резолва (хост — несуществующий).
        let mut spec = plain_spec();
        spec.server = "aeris-xhttp2-reality.invalid".to_owned();
        spec.reality = Some(crate::RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None).await {
                Ok(_) => panic!("REALITY-граница отклоняет"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn junk_options_refuse_before_network() {
        // Мусорный режим → отказ валидации ДО резолва (хост —
        // несуществующий: сеть не долбилась бы).
        let mut spec = plain_spec();
        spec.server = "aeris-xhttp2-junk.invalid".to_owned();
        let opts = XHttpOptions {
            mode: "bogus".to_owned(),
            ..Default::default()
        };
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None).await {
            Ok(_) => panic!("валидация опций отклоняет"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::XHttp(_)), "{err}");
    }

    // -- download-settings (паритет-фоллоу-аут 2а) ---------------------

    /// Спека с произвольным `xhttp-opts` блоком (для download-гейтов).
    fn spec_with_xhttp_opts(opts: serde_json::Value) -> NodeSpec {
        let mut card = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1",
            "port": 443,
            "tls": true,
            "network": "xhttp",
        });
        card["xhttp-opts"] = opts;
        NodeSpec::from_proxy_json(
            &card,
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека")
    }

    #[tokio::test]
    async fn stream_one_with_download_refuses_before_network() {
        // Паритет `vless.go:728-730`: stream-one + download-settings →
        // отказ. Гейт ДО резолва (хост — несуществующий: до сети дело
        // не доходит).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "mode": "stream-one",
            "download-settings": { "path": "/dl" },
        }));
        spec.server = "aeris-xhttp2-dl.invalid".to_owned();
        let opts = XHttpOptions {
            mode: "stream-one".to_owned(),
            ..Default::default()
        };
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None).await {
            Ok(_) => panic!("stream-one + download отклоняется"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn download_tls_false_refuses_before_network() {
        // Граница download-стороны: `tls: false` — прод-путь сессии
        // TLS-only (`HttpClient` https-only): честный Unsupported ДО
        // резолва (нодовый `tls: false` отклоняется на разборе —
        // гейт `from_proxy_json`).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "download-settings": { "tls": false },
        }));
        spec.server = "aeris-xhttp2-dl.invalid".to_owned();
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None).await {
                Ok(_) => panic!("download tls=false отклоняется"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn auto_with_download_does_not_hit_stream_one_gate() {
        // `auto` + download БЕЗ reality → packet-up (паритет
        // `EffectiveMode` @ `config.go:77-89`: флаг download влияет
        // на диспетч только при reality — гейт reality выше).
        // Диспетч без сети не наблюдаем — но гейты НЕ должны
        // сработать (иначе — Unsupported ДО резолва).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "download-settings": { "path": "/dl" },
        }));
        spec.server = "aeris-xhttp2-dl.invalid".to_owned();
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None).await {
                Ok(_) => panic!("несуществующий хост отклоняется"),
                Err(err) => err,
            };
        assert!(
            !matches!(err, ConnectError::Unsupported(_)),
            "гейты не сработали: {err}"
        );
    }

    // -- uplink-писатель (канальная семантика) -----------------------

    #[tokio::test]
    async fn uplink_writer_round_trip_and_closed_pipe() {
        let (tx, mut rx) = mpsc::channel::<io::Result<Bytes>>(2);
        let mut writer = UplinkWriter {
            tx: Some(PollSender::new(tx)),
        };
        writer.write_all(b"hello").await.expect("запись");
        let chunk = rx.recv().await.expect("чанел жив");
        assert_eq!(&chunk.expect("ок")[..], b"hello");
        // Shutdown закрывает писателя → запись честно падает.
        writer.shutdown().await.expect("shutdown");
        let err = writer.write_all(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        // Закрытие доходит до приёмника (помпа завершилась бы EOS).
        assert!(rx.recv().await.is_none());
    }

    // -- downlink-читалка (помпа → буфер → EOF/ошибка) ---------------

    #[tokio::test]
    async fn downlink_reader_round_trip_eof_and_error() {
        // Round-trip + EOF.
        let (tx, rx) = mpsc::channel(DOWNLINK_QUEUE_DEPTH);
        tokio::spawn(async move {
            tx.send(Ok(Bytes::from_static(b"ab")))
                .await
                .expect("слот 1");
            tx.send(Ok(Bytes::from_static(b"cd")))
                .await
                .expect("слот 2");
        });
        let mut reader = DownlinkReader {
            rx,
            buf: Vec::new(),
            eof: false,
        };
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.expect("чтение");
        assert_eq!(out, b"abcd");
        // Ошибка помпы — честный `Err` (эталонная дисциплина:
        // отказ сессии виден на чтении).
        let (tx, rx) = mpsc::channel(DOWNLINK_QUEUE_DEPTH);
        tx.send(Err(io::Error::other("кадр мёртв")))
            .await
            .expect("слот");
        let mut reader = DownlinkReader {
            rx,
            buf: Vec::new(),
            eof: false,
        };
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).await.is_err());
    }

    // -- аккумулятор packet-up (чистая логика) ----------------------

    #[test]
    fn packet_up_accumulator_chunks_seqs_and_flush() {
        let mut acc = PacketUpAccumulator::new(4);
        acc.push(b"abcdef");
        // Буфер 6 > max 4: POST-ы режутся по max_each, seq++.
        let (seq0, chunk0) = acc.take_post().expect("POST 0");
        assert_eq!((seq0, &chunk0[..]), (0, &b"abcd"[..]));
        let (seq1, chunk1) = acc.take_post().expect("POST 1");
        assert_eq!((seq1, &chunk1[..]), (1, &b"ef"[..]));
        // Пусто → None (условие флаша при закрытии канала).
        assert!(acc.take_post().is_none());
        assert!(acc.is_empty());
        // Одиночный чанел-приём < max: берётся ЦЕЛИКОМ (флаш).
        let mut acc = PacketUpAccumulator::new(1024);
        acc.push(b"tail");
        let (_, chunk) = acc.take_post().expect("хвост");
        assert_eq!(&chunk[..], b"tail");
    }

    #[test]
    fn packet_up_accumulator_seq_exhaustion_fails_closed() {
        // seq-исчерпание (u64::MAX) → честный None (паритет
        // `InvalidRange` `connect_xhttp`).
        let mut acc = PacketUpAccumulator::new(1);
        acc.seq = u64::MAX;
        acc.push(b"x");
        assert!(acc.take_post().is_none(), "исчерпание — отказ");
    }
}
