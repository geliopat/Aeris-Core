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
//! - REALITY-персистентность — ВОТКНУТА (паритет-фоллоу-аут 3; дизайн
//!   утверждён владельцем 01.01): каждая нога сессии — рекорд-памп
//!   `aeris-reality` (`reality_dial` → owned-туннель
//!   [`aeris_reality::RealityTunnel`] → те же h2-драйверы). Сессионная композиция (транспортный крейт не
//!   тронут — паритет слоёв эталона: xhttp-клиент reality-агностичен,
//!   обёртка живёт на слое композиции `vless.go:674-724`/`308-340`);
//!   ограничение режимов — [`effective_mode`] (паритет `EffectiveMode` @
//!   `transport/xhttp/config.go:77-89`: явные режимы насквозь;
//!   auto+reality → stream-one/stream-up). Download-сторона —
//!   РОДИТЕЛЬСКАЯ конфигурация (паритет `downloadRealityCfg :=
//!   v.realityConfig` @ `vless.go:771`; `RealityOpts`-переопределение —
//!   `Unsupported` на разборе, долг 2а). Дедлайн ноги ограничивает
//!   ТОЛЬКО хендшейк (семантика `reality_dial`); туннель живёт до дропа
//!   хендла. Профиль h2 — текущая дисциплина сессионного пути
//!   (`with_tls_config` → профиль не резолвится; расхождение с
//!   single-exchange формами — существующее, вне scope среза).
//! - XMUX `reuse-settings` — проведён (паритет-фоллоу-ауты 4а+4б —
//!   решение владельца 01.01 «A — полный паритет»): пул ног ноды
//!   ([`crate::xhttp_pool`], семантика mihomo `ReuseManager`)
//!   передаётся в сессию опциональным параметром (владение —
//!   вызывающая сторона; TUN-мост — пер-нодовый). Аренда ноги — на
//!   время жизни сессии (дроп сессии = release записи — паритет
//!   `ReuseTransport.Close` @ `reuse.go:45-51`: возврат, НЕ
//!   закрытие). Reality-нога (4б): запись пула —
//!   [`crate::xhttp_pool::RealityLeg`] — ПЕРСИСТЕНТНЫЙ рекорд-
//!   туннель + h2-мультиплексия (все обмены сессии — стримы одного
//!   соединения; механика эталона: запись = персистентный
//!   транспорт); сессии БЕЗ `reuse-settings` — дисциплина 3/4а
//!   (свежий туннель на операцию — строгий паритет);
//!   `h-keep-alive-period` ПРОВОЖЁН (паритет-фоллоу-аут 5а —
//!   [`crate::xhttp_pool`]: PING-луп долгоживущих h2-ног сессии +
//!   записей пула; дефолт 45s без блока — [`crate::xhttp_pool::keepalive_period`]);
//!   при отсутствии вложенного
//!   `reuse-settings` download-сторона едет на upload-аренде
//!   (`onlyRoundTripper`-семантика @ `client.go:336`).
//! - Download-стриминг (`download-settings`) — ВОТКНУТ (паритет-
//!   фоллоу-аут 2а): нисходящий GET сессии уходит на download-адрес,
//!   аплинк (POST stream-up / POST-цикл packet-up) — на основной
//!   адрес ноды (паритет `DialStreamUp`/`DialPacketUp` @
//!   `transport/xhttp/client.go`); session-id — ОДИН на диал
//!   (`client.go:461`/`:588`). Границы блока (вложенный
//!   `reuse-settings`/security-аддоны/`tls: false`) — док модуля
//!   [`crate::xhttp_download`].
//! - ALPN-селектор транспорта ноды (T3B-05 — паритет mihomo
//!   `xhttp.NewTransport` @ `transport/xhttp/client.go:158-195`):
//!   нодный `alpn` СТРОГО выбирает версию транспорта — `["h3"]` →
//!   QUIC-ноги ([`aeris_xhttp_transport::H3Client`]; режимы
//!   stream-one/stream-up), `["http/1.1"]` → честный `Unsupported`
//!   (HTTP/1.1-путь сессии не реализован — дисциплина D-32: «не
//!   молча понижать версию»), иначе → H2 (ноги chromium; строгий
//!   оффер `["h2"]` — паритет isH2-перекрытия @ `vless.go:328-330`).
//!   Границы h3 (честный `Unsupported` — долги T3B-05): REALITY/
//!   ShadowTLS (паритет `vless.go:699-704`), `reuse-settings` (h3-
//!   ноги — QUIC-на-вызов, пул — TCP-слой), `download-settings` и
//!   packet-up (персистентный h3-downlink не проведён). Download-
//!   сторона — тот же селектор для `ds.alpn ?? spec.alpn` (паритет
//!   `downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)` @
//!   `vless.go:735`).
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
use aeris_xhttp::{PreparedRequest, RequestTarget, SystemRng, XHttpOptions, XHttpSettings};
use aeris_xhttp_transport::HttpClient;
use aeris_xhttp_transport::client::build_h2_request;
use aeris_xhttp_transport::h2_chromium::{
    H2Downlink, h2_exchange_with_profile, h2_open_with_profile,
    h2_uplink_fire_and_forget_with_profile, prepared_body,
};
// h3-ветка сессии (T3B-05 — паритет `NewTransport` h3-ветки @
// `transport/xhttp/client.go:159-176`).
use aeris_xhttp_transport::stream::UplinkGuard;
use aeris_xhttp_transport::{H3Client, H3ClientConfig, H3Downlink, H3SessionKeepAlive};

use crate::xhttp_pool::{PoolGuard, PooledLeg, RealityLeg, XhttpPool};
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

// ===================== ALPN-селектор транспорта (T3B-05) =====================

/// Версия транспорта XHTTP, выбранная нодным ALPN (паритет mihomo
/// `xhttp.NewTransport` @ `transport/xhttp/client.go:158-195`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XhttpTransportVersion {
    /// QUIC/HTTP-3 — `alpn: ["h3"]` (строгое совпадение единственного
    /// элемента; ветка `dialQUIC` @ `client.go:159-176`).
    H3,
    /// HTTP/1.1 — `alpn: ["http/1.1"]` (ветка @ `client.go:177-196`).
    H1,
    /// HTTP/2 — все прочие ALPN, включая пустые (ветка @
    /// `client.go:197-229`; эталон ПЕРЕКРЫВАЕТ `NextProtos` в `["h2"]`
    /// — `vless.go:328-330`).
    H2,
}

/// ALPN-селектор (чистая функция — юнит-тестируема): СТРОГОЕ
/// совпадение единственного элемента — `["h3"]` → H3,
/// `["http/1.1"]` → H1, иначе → H2 (семантика `NewTransport`:
/// `len(alpn) == 1 && alpn[0] == ...`). Download-сторона консумирует
/// тот же селектор для `ds.alpn ?? spec.alpn` (паритет
/// `downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)` @
/// `vless.go:735`).
pub(crate) fn xhttp_transport_version(alpn: Option<&[String]>) -> XhttpTransportVersion {
    match alpn {
        Some([one]) if one.as_str() == "h3" => XhttpTransportVersion::H3,
        Some([one]) if one.as_str() == "http/1.1" => XhttpTransportVersion::H1,
        _ => XhttpTransportVersion::H2,
    }
}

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
    /// Пул-аренда основной ноги (паритет-фоллоу-аут 4а): дроп
    /// сессии = release записи ([`PoolGuard`]; возврат, НЕ
    /// закрытие — `ReuseTransport.Close` @ `reuse.go:45-51`).
    /// `None` — пул не запрошен (дисциплина прежняя).
    _pool_guard: Option<PoolGuard>,
    /// Пул-аренда download-ядра (4а): `None` — вложенного пула нет
    /// (download-сторона на upload-аренде — отдельной аренды нет;
    /// `onlyRoundTripper`-семантика @ `client.go:336`).
    _download_guard: Option<PoolGuard>,
    /// h3-живучесть ноги (T3B-05): sender-хендл + guard фоновых задач
    /// h3-сессии ([`H3SessionKeepAlive`]). Дроп сессии = закрытие
    /// QUIC-соединения (паритет `Conn.Close`). `None` — сессия на
    /// h2/рекорд-ногах (дисциплина прежняя).
    _h3_alive: Option<H3SessionKeepAlive>,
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

/// Помпа downlink h3-ноги (T3B-05): чанки [`H3Downlink`] → очередь —
/// зеркало [`spawn_downlink_pump`]. Живучесть h3-сессии
/// ([`H3SessionKeepAlive`]) держится потребителем: его дроп абортит
/// форвардер h3 → sender очереди закрывается → помпа завершается EOS
/// (каскад без утечки задач).
fn spawn_downlink_pump_h3(mut downlink: H3Downlink) -> (DownlinkReader, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(DOWNLINK_QUEUE_DEPTH);
    let handle = tokio::spawn(async move {
        loop {
            // `H3Downlink::next`: `None` — форвардер завершён (поток
            // закончился либо guard абортил задачу) — EOF для читалки.
            match downlink.next().await {
                Some(Ok(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Some(Err(err)) => {
                    let _ = tx
                        .send(Err(io::Error::other(format!(
                            "xhttp session: h3 downlink frame: {err}"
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

// ===================== исполнитель ног =====================

/// Исполнитель ног сессии (паритет-фоллоу-аут 3): все режимы
/// диспетчатся через один интерфейс, различие — транспорт каждой
/// ноги:
/// - [`LegBackend::Rustls`] — rustls-клиент сессионной дисциплины
///   (`with_tls_config`: профиль не резолвится — дефолтные Chromium
///   h2 SETTINGS);
/// - [`LegBackend::Reality`] — рекорд-памп `aeris-reality`: КАЖДАЯ
///   операция-нога поднимает НОВОЕ TCP-соединение к таргету и
///   оборачивает его туннелем [`aeris_reality::reality_dial`]
///   (паритет обёртки на уровне соединения эталона:
///   `makeTransport`/`streamTLSConn` @ `vless.go:674-724`/`:308-340`;
///   xhttp-клиент reality-агностичен — обёртка живёт на слое
///   композиции); дисциплина БЕЗ пула (строгий паритет: mihomo без
///   `reuse-settings` создаёт НОВЫЙ транспорт на каждый `Dial*` @
///   `client.go:334-341`);
/// - [`LegBackend::RealityPooled`] — пулируемая нога (паритет-
///   фоллоу-аут 4б): [`RealityLeg`] — ПЕРСИСТЕНТНЫЙ рекорд-туннель +
///   h2-сессия поверх; все обмены сессии — НОВЫЕ стримы на ОДНОМ
///   соединении (механика эталона: запись пула = персистентный
///   транспорт, сессии шарят его @ `client.go:334-341`).
///
/// Дедлайн ноги ограничивает ТОЛЬКО хендшейк рекорда (семантика
/// [`aeris_reality::reality_dial`]); туннель живёт до дропа хендла
/// вызывающей стороной. Профиль h2 — `None` (дисциплина сессионного
/// пути: `with_tls_config` профиль не резолвится — расхождение с
/// single-exchange формами существующее, вне scope среза).
/// `Rustls`/`RealityPooled` — в `Arc`: пулируемая нога (паритет-
/// фоллоу-ауты 4а/4б) — запись пула держит исполнителя; сессия/
/// POST-цикл клонируют ссылку (аренда пула — до дропа сессии; гонка
/// «освободили запись, а исполнитель ещё жив» безопасна: `Arc`
/// держит исполнителя).
enum LegBackend {
    Rustls(Arc<HttpClient>),
    /// `(рекорд-материалы, PING-период, окно приёма стрима)`.
    /// `stream_window` — AUD-T3B-06: проводка
    /// `max-receive-buffer-per-stream` в h2-ноги рекорда (`None` —
    /// окно отпечатка).
    Reality(aeris_reality::RealityConfig, Option<Duration>, Option<u32>),
    RealityPooled(Arc<RealityLeg>),
}

impl LegBackend {
    /// ONE reality-нога: TCP к таргету (дисциплина авторити — паритет
    /// `connect_tls` @ `client.rs:485-491`: "host:port", порт после
    /// последнего двоеточия — IPv6-литералы корректно; голый хост →
    /// 443) → рекорд-памп ([`aeris_reality::reality_dial`]).
    ///
    /// Адрес сессионного шва — ЛИТЕРАЛ (шов M-15б-2 резолвит ДО ног),
    /// повторный lookup не требуется; дисциплина отказа — паритет
    /// `connect_tls` (ошибка транспорта на TCP-фазе, рекордная —
    /// [`ConnectError::Reality`] на хендшейке).
    async fn reality_leg(
        target: &RequestTarget,
        config: &aeris_reality::RealityConfig,
        handshake_deadline: std::time::Instant,
    ) -> Result<aeris_reality::RealityTunnel, ConnectError> {
        // Единый источник диала ноги (таргет/авторити-дисциплина):
        // [`crate::xhttp_pool::dial_reality_tunnel`] — тот же хелпер
        // у пулируемого исполнителя ([`RealityLeg`], 4б).
        crate::xhttp_pool::dial_reality_tunnel(target, config, handshake_deadline).await
    }

    /// ONE full-duplex обмен stream-one: тело — канал uplink, ответ —
    /// инкрементальный downlink того же обмена (паритет
    /// `execute_stream_one_chromium` @ `client.rs:247-272`).
    async fn stream_one(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: mpsc::Receiver<io::Result<Bytes>>,
        deadline: Duration,
    ) -> Result<(u16, H2Downlink, Option<JoinHandle<()>>), ConnectError> {
        match self {
            Self::Rustls(client) => client
                .execute_stream_one_chromium(prepared, target, body_rx, deadline)
                .await
                .map_err(ConnectError::XHttp),
            Self::Reality(config, keepalive, stream_window) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let tunnel =
                    Self::reality_leg(target, config, std::time::Instant::now() + deadline).await?;
                // PING-луп долгоживущего стрим-он-соединения (5а —
                // h-keep-alive-period): луп привязан к downlink-у.
                h2_open_with_profile(
                    tunnel,
                    request,
                    Some(body_rx),
                    deadline,
                    None,
                    *keepalive,
                    // AUD-T3B-06: окно приёма стрима.
                    *stream_window,
                )
                .await
                .map_err(ConnectError::XHttp)
            }
            // 4б: стрим на ШАРОЙ персистентной сессии записи пула
            // (соединение — одно на все обмены сессии).
            Self::RealityPooled(leg) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let session = leg
                    .session(target, std::time::Instant::now() + deadline)
                    .await?;
                session
                    .open_stream(request, Some(body_rx), deadline)
                    .await
                    .map_err(ConnectError::XHttp)
            }
        }
    }

    /// ONE persistent GET-downlink: статус-гейт, без тела запроса;
    /// downlink живёт весь lifetime сессии (паритет
    /// `execute_downlink_open` @ `client.rs:339-352`).
    async fn downlink_open(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        deadline: Duration,
    ) -> Result<(u16, H2Downlink), ConnectError> {
        match self {
            Self::Rustls(client) => client
                .execute_downlink_open(prepared, target, deadline)
                .await
                .map_err(ConnectError::XHttp),
            Self::Reality(config, keepalive, stream_window) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let tunnel =
                    Self::reality_leg(target, config, std::time::Instant::now() + deadline).await?;
                // PING-луп долгоживущего GET-даунлинка (5а —
                // h-keep-alive-period): луп привязан к downlink-у.
                let (status, downlink, _no_uplink) = h2_open_with_profile(
                    tunnel,
                    request,
                    None,
                    deadline,
                    None,
                    *keepalive,
                    // AUD-T3B-06: окно приёма стрима.
                    *stream_window,
                )
                .await
                .map_err(ConnectError::XHttp)?;
                Ok((status, downlink))
            }
            // 4б: GET-стрим на ШАРОЙ персистентной сессии записи.
            Self::RealityPooled(leg) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let session = leg
                    .session(target, std::time::Instant::now() + deadline)
                    .await?;
                let (status, downlink, _no_uplink) = session
                    .open_stream(request, None, deadline)
                    .await
                    .map_err(ConnectError::XHttp)?;
                Ok((status, downlink))
            }
        }
    }

    /// stream-up БЕЗ download: GET-downlink + POST-uplink
    /// fire-and-forget на НОВОМ соединении (паритет
    /// `execute_stream_up_chromium` @ `client.rs:279-298`: статус GET
    /// ожидается ДО старта POST).
    async fn stream_up(
        &self,
        get_prepared: &PreparedRequest,
        post_prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: mpsc::Receiver<io::Result<Bytes>>,
        deadline: Duration,
    ) -> Result<(H2Downlink, UplinkGuard), ConnectError> {
        match self {
            Self::Rustls(client) => {
                let session = client
                    .execute_stream_up_chromium(
                        get_prepared,
                        post_prepared,
                        target,
                        body_rx,
                        deadline,
                    )
                    .await
                    .map_err(ConnectError::XHttp)?;
                Ok(session.into_parts())
            }
            Self::Reality(..) | Self::RealityPooled(_) => {
                // Reality (4а): обе ноги — РАЗДЕЛЬНЫЕ рекорд-туннели
                // (паритет эталона: два независимых DialContext;
                // дисциплина — та же, что у download-разделения:
                // GET-статус до старта POST). RealityPooled (4б): обе
                // ноги — СТРИМЫ ОДНОГО шаринг-соединения (механика
                // эталона: `onlyRoundTripper` @ `client.go:336` —
                // один транспорт на обе стороны); дисциплина — та же.
                let (_status, downlink) =
                    self.downlink_open(get_prepared, target, deadline).await?;
                let guard = self.spawn_uplink(post_prepared, target, body_rx)?;
                Ok((downlink, guard))
            }
        }
    }

    /// Uplink POST fire-and-forget (stream-up): НОВОЕ соединение;
    /// ошибки соединения НЕ всплывают (всплывают на downlink —
    /// эталонная дисциплина: Xray не флашит uplink-ответ promptly);
    /// дроп guard отменяет задачу (паритет `Conn.Close`).
    fn spawn_uplink(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        body_rx: mpsc::Receiver<io::Result<Bytes>>,
    ) -> Result<UplinkGuard, ConnectError> {
        match self {
            Self::Rustls(client) => client
                .spawn_uplink_fire_and_forget(prepared, target, body_rx)
                .map_err(ConnectError::XHttp),
            Self::Reality(config, keepalive, stream_window) => {
                let up_req = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let config = config.clone();
                let target = target.clone();
                // PING-период (5а) — значением (задача `move`).
                let keepalive = *keepalive;
                // AUD-T3B-06: окно приёма стрима — значением (задача
                // `move`).
                let stream_window = *stream_window;
                // Дисциплина fire-and-forget — паритет
                // `spawn_uplink_fire_and_forget` @ `client.rs:311-331`
                // (задача глотает ошибки; хендшейк-дедлайн — бюджет
                // установки сессии). PING-луп UPlink-соединения (5а —
                // h-keep-alive-period): RAII-гард внутри future гасит
                // его выходом/абортом задачи.
                let handle = tokio::spawn(async move {
                    let deadline = std::time::Instant::now() + SESSION_OPEN_DEADLINE;
                    if let Ok(tunnel) = Self::reality_leg(&target, &config, deadline).await {
                        let _ = h2_uplink_fire_and_forget_with_profile(
                            tunnel,
                            up_req,
                            body_rx,
                            None,
                            keepalive,
                            stream_window,
                        )
                        .await;
                    }
                });
                Ok(UplinkGuard::new(handle))
            }
            // 4б: аплинк — СТРИМ на шаринг-персистентной сессии
            // записи пула; соединение держит драйв-задача сессии
            // (не эта задача). Дисциплина fire-and-forget — та же
            // (задача глотает ошибки; аборт гварда = RST_STREAM
            // стрима — соединение живо).
            Self::RealityPooled(leg) => {
                let up_req = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let leg = Arc::clone(leg);
                let target = target.clone();
                let handle = tokio::spawn(async move {
                    let deadline = std::time::Instant::now() + SESSION_OPEN_DEADLINE;
                    if let Ok(session) = leg.session(&target, deadline).await {
                        let _ = session.uplink_fire_and_forget(up_req, body_rx).await;
                    }
                });
                Ok(UplinkGuard::new(handle))
            }
        }
    }

    /// ONE packet-up POST: буферизованное тело, ответ — статус + хвост
    /// (паритет `execute_chromium_h2` @ `client.rs:215-233`).
    async fn exchange(
        &self,
        prepared: &PreparedRequest,
        target: &RequestTarget,
        min_bytes: usize,
        deadline: Duration,
    ) -> Result<(), ConnectError> {
        match self {
            Self::Rustls(client) => {
                client
                    .execute_chromium_h2(prepared, target, min_bytes, deadline)
                    .await
                    .map_err(ConnectError::XHttp)?;
                Ok(())
            }
            // Короткоживущий буферизованный обмен (5а — решение
            // владельца, узел 3: время жизни < периода — PING-луп
            // не заводится).
            Self::Reality(config, _, stream_window) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let body = prepared_body(prepared).map_err(ConnectError::XHttp)?;
                let tunnel =
                    Self::reality_leg(target, config, std::time::Instant::now() + deadline).await?;
                h2_exchange_with_profile(
                    tunnel,
                    request,
                    body,
                    min_bytes,
                    deadline,
                    None,
                    // AUD-T3B-06: окно приёма стрима.
                    *stream_window,
                )
                .await
                .map_err(ConnectError::XHttp)?;
                Ok(())
            }
            // 4б: POST — НОВЫЙ стрим на шаринг-персистентной сессии
            // записи пула (каждая итерация POST-цикла — стрим, а не
            // соединение; мёртвая сессия переустанавливается
            // следующим консументом — [`RealityLeg`]).
            Self::RealityPooled(leg) => {
                let request = build_h2_request(prepared, target).map_err(ConnectError::XHttp)?;
                let body = prepared_body(prepared).map_err(ConnectError::XHttp)?;
                let session = leg
                    .session(target, std::time::Instant::now() + deadline)
                    .await?;
                session
                    .exchange(request, body, min_bytes, deadline)
                    .await
                    .map_err(ConnectError::XHttp)?;
                Ok(())
            }
        }
    }
}

/// POST-цикл packet-up (фон): чанел → аккумулятор → POST с
/// `seq++` и пейсингом `scMinPostsIntervalMs` (паритет seq-цикла
/// `connect_xhttp`: интервал рандомизируется НА каждый POST, зазор
/// отсчитывается от времени прошлого POST). Логика пейсинга —
/// ЕДИНАЯ для обоих исполнителей ([`LegBackend`]: каждая нога
/// POST-цикла — новое соединение, рекорд-памп — на нём). Ошибка
/// POST — завершение цикла (честный сигнал всплывает на downlink:
/// сессия сервера умирает — эталонная дисциплина stream/packet-
/// режимов).
async fn packet_up_post_loop(
    backend: LegBackend,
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
        backend: &backend,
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
                            if ctx.post(seq, &chunk).await.is_err() {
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
            if ctx.post(seq, &chunk).await.is_err() {
                return;
            }
        }
    }
}

/// Контекст packet-up POST-цикла (идентичность запроса, исполнитель
/// и состояние пейсинга — сгруппировано: лимит аргументов; семантика
/// та же, что у отдельных аргументов).
struct PostContext<'a> {
    settings: &'a XHttpSettings,
    target: &'a RequestTarget,
    session_id: &'a str,
    backend: &'a LegBackend,
    rng: SystemRng,
    min_interval: Range,
    last_write: Option<tokio::time::Instant>,
}

impl PostContext<'_> {
    /// Один POST packet-up (пейсинг + подготовка + исполнение).
    /// Пейсинг: интервал рандомизируется НА каждый POST, зазор
    /// отсчитывается от времени прошлого POST (паритет seq-цикла
    /// `connect_xhttp`).
    async fn post(&mut self, seq: u64, chunk: &[u8]) -> Result<(), ConnectError> {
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
        self.backend
            .exchange(&post_req, self.target, 0, POST_DEADLINE)
            .await?;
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
/// (`XHttpSettings::try_new`) → download-граница `tls: false`
/// (`Unsupported`) → диспетч режима (REALITY-контекст —
/// [`effective_mode`] @ `config.go:77-89`) → режим-гейт
/// stream-one+download (`vless.go:728-730`) → session-id → резолв
/// сервера (шов — [`crate::NodeResolver`]) → открытие обмена.
/// REALITY (паритет-фоллоу-аут 3): каждая нога сессии — рекорд-
/// памп [`aeris_reality::reality_dial`] (исполнитель — приватный
/// `LegBackend` модуля); download-сторона — РОДИТЕЛЬСКАЯ конфигурация
/// рекорда (паритет `downloadRealityCfg := v.realityConfig` @
/// `vless.go:771`). Download-блок (паритет-фоллоу-аут 2а): блок →
/// отдельный таргет/настройки/исполнитель для нисходящего GET;
/// аплинк — на основной стороне (топологии — док модуля).
///
/// `pool` — пул ног ноды (паритет-фоллоу-ауты 4а+4б — mihomo
/// `NewClient` @ `vless.go:923`): сессия берёт АРЕНДУ записи на
/// время жизни (дроп сессии = release — паритет
/// `ReuseTransport.Close` @ `reuse.go:45-51`). Rustls-нога —
/// `HttpClient` из записи пула (переиспользование соединений
/// между сессиями — механика hyper-пула); REALITY-нога (4б) —
/// [`crate::xhttp_pool::RealityLeg`]: персистентный туннель +
/// h2-мультиплексия (обмены сессии — стримы одного соединения;
/// док модуля [`crate::xhttp_pool`]). Download-сторона: вложенное
/// ядро пула — отдельная аренда; ИНАЧЕ — разделение upload-аренды
/// без права закрытия (`onlyRoundTripper`-семантика `getTransport`
/// @ `client.go:336`). `None` — пул не запрошен (дисциплина
/// прежняя: свежие исполнители — строгий паритет: mihomo без
/// `reuse-settings` создаёт НОВЫЙ транспорт на каждый `Dial*`).
///
/// # Errors
/// [`ConnectError::XHttp`] — валидация опций/wire-формат/открытие
/// обмена; [`ConnectError::Unsupported`] — stream-one+download,
/// download `tls: false`; [`ConnectError::Resolve`] — резолв
/// сервера (шов/система, семья — `prefer.select`);
/// [`ConnectError::Reality`] — хендшейк рекорд-ноги (паритет-
/// фоллоу-аут 3); [`ConnectError::XHttp`] — фабрика записей пула
/// (паритет-фоллоу-аут 4а).
pub async fn connect_xhttp_session(
    spec: &NodeSpec,
    tls: Arc<ClientConfig>,
    options: &XHttpOptions,
    node_resolver: Option<&NodeResolver>,
    pool: Option<Arc<XhttpPool>>,
) -> Result<XhttpSession, ConnectError> {
    // 1. Валидация опций ДО сети (мусор конфига не долбит сервер).
    let settings = XHttpSettings::try_new(options).map_err(ConnectError::XHttp)?;
    // 2. REALITY (паритет-фоллоу-аут 3): единая конструкция A1
    //    ([`crate::build_reality_config`]; SNI/fingerprint/шифры — та
    //    же дисциплина, что у single-exchange форм и A1-композиций).
    //    Клон — на КАЖДУЮ ногу (пумп-задача владеет своим экз.).
    //    Download-сторона — РОДИТЕЛЬСКАЯ конфигурация (паритет
    //    `downloadRealityCfg := v.realityConfig` @ `vless.go:771`;
    //    `RealityOpts`-переопределение — `Unsupported` на разборе,
    //    долг 2а).
    let reality_config = spec.reality.as_ref().map(|reality| {
        crate::build_reality_config(
            reality,
            &spec.server,
            spec.server_name.as_deref(),
            spec.fingerprint.as_deref(),
        )
    });
    // 3. Download-сторона (паритет-фоллоу-аут 2а): присутствие блока →
    //    download-таргет/настройки/исполнитель (границы — док модуля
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
    // 4. Диспетч режима (контекст: REALITY — флаг ноды; флаг
    //    download — паритет `EffectiveMode` @
    //    `transport/xhttp/config.go:77-89`: явные режимы насквозь;
    //    auto+reality → stream-one/stream-up; auto без reality →
    //    packet-up).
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
    // 5b. ALPN-селектор транспорта ноды (T3B-05 — паритет mihomo
    //     `NewTransport` @ `transport/xhttp/client.go:158-195`).
    //     Гейты — ДО сети (дисциплина п.1: конфигурационный отказ не
    //     резолвит и не долбит сервер).
    let version = xhttp_transport_version(spec.alpn.as_deref());
    if version == XhttpTransportVersion::H1 {
        // HTTP/1.1-путь сессии не реализован — честный отказ вместо
        // молчаливого понижения до H2 (дисциплина D-32: «не молча
        // понижать версию» — та же, что рантайм применял к `alpn: [h3]`
        // до реализации h3-подпункта).
        return Err(ConnectError::Unsupported(
            "xhttp alpn [http/1.1] (HTTP/1.1 session path not implemented)",
        ));
    }
    if version == XhttpTransportVersion::H3 {
        // Паритет mihomo `vless.go:699-704`: h3 требует TLS (прод-путь
        // сессии TLS-only — гейт разбора `from_proxy_json`) и НЕ
        // поддерживает security-аддоны.
        if reality_config.is_some() {
            return Err(ConnectError::Unsupported(
                "xhttp HTTP/3 does not support REALITY",
            ));
        }
        if spec.shadow_tls.is_some() {
            return Err(ConnectError::Unsupported(
                "xhttp HTTP/3 does not support ShadowTLS",
            ));
        }
        // h3-ноги — QUIC-на-вызов (пул — TCP-слой; отложен — док
        // [`crate::xhttp_pool`]).
        if pool.is_some() {
            return Err(ConnectError::Unsupported(
                "xhttp alpn [h3] with reuse-settings (h3 pooling deferred)",
            ));
        }
        // Download-сторона на h3 не проведена (персистентный h3-GET —
        // долг T3B-05).
        if ds.is_some() {
            return Err(ConnectError::Unsupported(
                "xhttp alpn [h3] with download-settings (h3 download side not wired)",
            ));
        }
        // Пакетный режим на h3: персистентный h3-downlink не проведён
        // (долг T3B-05).
        if mode == Mode::PacketUp {
            return Err(ConnectError::Unsupported(
                "xhttp alpn [h3] with packet-up mode (persistent h3 downlink not wired)",
            ));
        }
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
    // 7a. h3-ветка (T3B-05 — паритет h3-ветки `NewTransport` @
    //     `client.go:159-176`): гейт 5b отсеял всё, кроме стрим-режимов
    //     (packet-up/download/пул/reality/ShadowTLS — честный
    //     `Unsupported`). rustls-исполнитель шага 8 НЕ строится — h3-
    //     ноги его не консумируют (прецедент ресурсной дисциплины:
    //     reality-ветка тоже не строит rustls-клиент).
    if version == XhttpTransportVersion::H3 {
        let h3 = H3Client::with_tls_config(
            H3ClientConfig {
                timeout_secs: Some(30),
                server_name: spec.server_name.clone(),
            },
            (*tls).clone(),
        )
        .map_err(ConnectError::XHttp)?;
        return connect_h3_stream_session(&h3, mode, &settings, &target, &session_id).await;
    }
    // 8. Исполнитель основной стороны. Пул-аренда (паритет-
    //    фоллоу-ауты 4а/4б): запись пула — на время жизни сессии
    //    (дроп = release — паритет `ReuseTransport.Close` @
    //    `reuse.go:45-51`). REALITY без пула — дисциплина 3/4а:
    //    КАЖДАЯ нога поднимает НОВОЕ TCP-соединение к таргету и
    //    оборачивает туннелем рекорд-слоя (паритет обёртки на уровне
    //    соединения эталона); строгий паритет — mihomo без
    //    `reuse-settings` создаёт НОВЫЙ транспорт на каждый `Dial*`
    //    @ `client.go:334-341`. rustls-клиент НЕ строится — ноги его
    //    не используют (честная ресурсная дисциплина; публичная
    //    сигнатура не меняется — `tls` инертен для reality-сессий).
    //    REALITY С пулом (4б) — [`LegBackend::RealityPooled`]:
    //    персистентный туннель + h2-мультиплексия записи пула
    //    (механика эталона: запись = персистентный транспорт, сессии
    //    шарят его @ `client.go:334-341`); пре-установка при
    //    конструировании (таргет известен — шов резолвит ДО ног;
    //    ошибка установки = отказ конструирования сессии — тот же
    //    класс, что и отказ ноги в первой операции). Иначе — аренда
    //    rustls-ноги из записи (гипер мультиплексит h2-стримы
    //    по пулу соединений — механика переиспользования эталона).
    let mut pool_guard: Option<PoolGuard> = None;
    // Клиент rustls-основной ноги (если нога — rustls): источник
    // РАЗДЕЛЯЕМОЙ аренды download-стороны (`onlyRoundTripper` @
    // `client.go:336` — тот же исполнитель без права закрытия).
    let mut upload_client: Option<Arc<HttpClient>> = None;
    // 4б: reality-нога пула — источник разделения download-стороны
    // без вложенного блока (`onlyRoundTripper`-семантика).
    let mut upload_leg: Option<Arc<RealityLeg>> = None;
    // PING-период основной стороны (5а — h-keep-alive-period): из
    // блока ноды (дефолт 45s без блока — эталонный H2-транспорт
    // пингует ВСЕГДА, решение владельца 01.01, узел 4).
    let upload_keepalive = crate::xhttp_pool::keepalive_period(spec.xhttp_reuse.as_deref());
    // AUD-T3B-06: окно приёма h2-стрима основной стороны (значение
    // ноды `max-receive-buffer-per-stream`; дефолт/0 — окно
    // отпечатка). Консумируется reality-ногой ниже (rustls-нога —
    // через `xhttp_upload_http_config`).
    let upload_stream_window =
        crate::xhttp_h2_stream_window(settings.max_receive_buffer_per_stream());
    let backend = match reality_config.as_ref() {
        Some(config) => {
            if let Some(p) = pool.as_ref() {
                let guard = XhttpPool::acquire_upload(p)?;
                let leg = match guard.leg() {
                    PooledLeg::Reality(leg) => Arc::clone(leg),
                    // Пул строится ИЗ ТОЙ ЖЕ спеки
                    // (`xhttp_pool_for_node`): reality-флаг совпадает
                    // — ветка недостижима (защитная — fail-closed).
                    PooledLeg::Rustls(_) => {
                        return Err(ConnectError::InvalidField(
                            "xhttp pool leg type (pool built from the same node spec)",
                        ));
                    }
                };
                // Пре-установка: таргет — основной (шов M-15б-2
                // резолвит ДО ног); ленивая установка — внутри
                // [`RealityLeg::session`].
                leg.session(&target, std::time::Instant::now() + SESSION_OPEN_DEADLINE)
                    .await?;
                upload_leg = Some(Arc::clone(&leg));
                pool_guard = Some(guard);
                LegBackend::RealityPooled(leg)
            } else {
                LegBackend::Reality(config.clone(), upload_keepalive, upload_stream_window)
            }
        }
        None => match pool.as_ref() {
            Some(p) => {
                let guard = XhttpPool::acquire_upload(p)?;
                match guard.leg() {
                    PooledLeg::Rustls(client) => {
                        // Клон — ДО передачи гварда в сессию
                        // (аренда держится гвардом; клиент живёт
                        // на `Arc` до его дропа).
                        let client = Arc::clone(client);
                        upload_client = Some(Arc::clone(&client));
                        pool_guard = Some(guard);
                        LegBackend::Rustls(client)
                    }
                    // Пул строится ИЗ ТОЙ ЖЕ спеки
                    // (`xhttp_pool_for_node`): reality-флаг совпадает
                    // — ветка недостижима (защитная — fail-closed).
                    PooledLeg::Reality(_) => {
                        return Err(ConnectError::InvalidField(
                            "xhttp pool leg type (pool built from the same node spec)",
                        ));
                    }
                }
            }
            None => {
                let config = crate::xhttp_upload_http_config(spec);
                let client = Arc::new(
                    HttpClient::with_tls_config(config, (*tls).clone())
                        .map_err(ConnectError::XHttp)?,
                );
                upload_client = Some(Arc::clone(&client));
                LegBackend::Rustls(client)
            }
        },
    };
    // 9. Download-сторона (2а): таргет + настройки + исполнитель —
    //    `None` → обе стороны на основном адресе (форма прежняя).
    //    REALITY: исполнитель — РОДИТЕЛЬСКАЯ конфигурация рекорда
    //    (паритет `downloadRealityCfg := v.realityConfig` @
    //    `vless.go:771`); rustls-клиент download-стороны НЕ строится
    //    (ноги — рекорд-памп; trust-поля/SNI — поверхность
    //    rustls-хендшейка, рекорд-хендшейк их не использует).
    //    Пул-аренда вложенного ядра (4а) — до дропа сессии.
    let mut download_guard: Option<PoolGuard> = None;
    let download = match ds {
        None => None,
        Some(ds) => {
            // ALPN-селектор download-стороны (T3B-05 — паритет
            // `downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)` @
            // `vless.go:735`): версия — по ЭФФЕКТИВНОМУ ALPN (блок →
            // нода). h1/h3-путь download-стороны не проведён — честный
            // отказ ДО сети (основной таргет резолвётся шагом 7;
            // download-таргет — здесь).
            match xhttp_transport_version(ds.alpn.as_deref().or(spec.alpn.as_deref())) {
                XhttpTransportVersion::H2 => {}
                XhttpTransportVersion::H1 => {
                    return Err(ConnectError::Unsupported(
                        "xhttp download-settings alpn [http/1.1] (HTTP/1.1 session path not implemented)",
                    ));
                }
                XhttpTransportVersion::H3 => {
                    return Err(ConnectError::Unsupported(
                        "xhttp download-settings alpn [h3] (h3 download side not wired)",
                    ));
                }
            }
            // PING-период download-стороны (5а — h-keep-alive-period):
            // вложенный `reuse-settings` ПЕРЕКРЫВАЕТ родительский
            // (паритет `downloadHKeepAlivePeriod` @ `vless.go:816/:827-836`).
            let download_keepalive = crate::xhttp_pool::keepalive_period(
                ds.reuse.as_deref().or(spec.xhttp_reuse.as_deref()),
            );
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
            // `host` ДОРМАНТЕН в сессионном пути (цель — резолв-адрес;
            // док модуля). `max-receive-buffer-per-stream` — AUD-T3B-06:
            // переопределение блока ПЕРЕКРЫВАЕТ значение ноды
            // (паритет `downloadH2ReceiveWindow :=
            // lo.FromPtrOr(ds.MaxReceiveBufferPerStream,
            // h2ReceiveWindow)` @ `vless.go:817`).
            let download_opts = XHttpOptions {
                path: ds.path.clone().unwrap_or_else(|| options.path.clone()),
                host: ds.host.clone().unwrap_or_else(|| options.host.clone()),
                headers: ds
                    .headers
                    .clone()
                    .unwrap_or_else(|| options.headers.clone()),
                max_receive_buffer_per_stream: ds
                    .max_receive_buffer_per_stream
                    .or(options.max_receive_buffer_per_stream),
                ..options.clone()
            };
            let download_settings =
                XHttpSettings::try_new(&download_opts).map_err(ConnectError::XHttp)?;
            // AUD-T3B-06: окно приёма h2-стрима download-стороны
            // (переопределение уже применено в `download_opts`).
            let download_stream_window =
                crate::xhttp_h2_stream_window(download_settings.max_receive_buffer_per_stream());
            // Исполнитель: пул (паритет-фоллоу-аут 4а) — аренда
            // вложенного ядра download-стороны, ИНАЧЕ разделение
            // upload-аренды (`onlyRoundTripper`-семантика
            // `getTransport` @ `client.go:336`: при отсутствии
            // downloadManager download-сторона едет на (upload)-
            // транспорте БЕЗ права закрытия — разрешение эталонного
            // edge-кейса, док [`crate::xhttp_pool`]). Пул НЕ
            // запрошен — текущая дисциплина: REALITY — РОДИТЕЛЬСКАЯ
            // конфигурация рекорда (паритет `downloadRealityCfg :=
            // v.realityConfig` @ `vless.go:771`); иначе — композиция
            // родительских ECH/shadow-tls + download trust-полей
            // (паритет `vless.go:743-756`: родитель — дефолт;
            // вложенные аддоны — Unsupported на разборе, пер-поле
            // дефолты от родителя, паритет `vless.go:736-740`;
            // профиль-резолв пропускается — прецедент прод-
            // вызывающего `vless_client_tls(spec, None, false)`;
            // `with_tls_config` profile=None — док сессии).
            let download_backend = match pool.as_ref() {
                Some(p) => match XhttpPool::acquire_download(p)? {
                    Some(g) => {
                        // Вложенное ядро: нога — из записи пула.
                        let backend = match (g.leg(), reality_config.as_ref()) {
                            (PooledLeg::Rustls(client), None) => {
                                LegBackend::Rustls(Arc::clone(client))
                            }
                            // 4б: пулируемая reality-нога — пре-
                            // установка с download-таргетом (таргет
                            // установки фиксируется ПЕРВЫМ
                            // консументом — [`RealityLeg`]).
                            (PooledLeg::Reality(leg), Some(_)) => {
                                let leg = Arc::clone(leg);
                                leg.session(
                                    &download_target,
                                    std::time::Instant::now() + SESSION_OPEN_DEADLINE,
                                )
                                .await?;
                                LegBackend::RealityPooled(leg)
                            }
                            (PooledLeg::Reality(_), None) => {
                                return Err(ConnectError::InvalidField(
                                    "xhttp pool leg type (pool built from the same node spec)",
                                ));
                            }
                            // Пул строится ИЗ ТОЙ ЖЕ спеки: ветка
                            // недостижима (защитная — fail-closed).
                            (PooledLeg::Rustls(_), Some(_)) => {
                                return Err(ConnectError::InvalidField(
                                    "xhttp pool leg type (pool built from the same node spec)",
                                ));
                            }
                        };
                        download_guard = Some(g);
                        backend
                    }
                    None => {
                        // Вложенного пула НЕТ — download-сторона на
                        // upload-аренде (тот же исполнитель, что у
                        // основной стороны; отдельной аренды нет).
                        match (
                            upload_client.as_ref(),
                            upload_leg.as_ref(),
                            reality_config.as_ref(),
                        ) {
                            (Some(client), None, None) => LegBackend::Rustls(Arc::clone(client)),
                            // 4б: пулируемая reality-нога upload-
                            // аренды — download-сторона на шаринг-
                            // туннеле (`onlyRoundTripper`-семантика:
                            // один транспорт на обе стороны @
                            // `client.go:336`).
                            (None, Some(leg), Some(_)) => {
                                LegBackend::RealityPooled(Arc::clone(leg))
                            }
                            (None, None, Some(config)) => LegBackend::Reality(
                                config.clone(),
                                download_keepalive,
                                download_stream_window,
                            ),
                            _ => {
                                return Err(ConnectError::InvalidField(
                                    "xhttp pool upload leg (pool built from the same node spec)",
                                ));
                            }
                        }
                    }
                },
                None => match reality_config.as_ref() {
                    Some(config) => LegBackend::Reality(
                        config.clone(),
                        download_keepalive,
                        download_stream_window,
                    ),
                    None => {
                        let download_tls = crate::xhttp_download_tls_config(spec, ds).await?;
                        let download_config = crate::xhttp_download_http_config(spec, ds);
                        LegBackend::Rustls(Arc::new(
                            HttpClient::with_tls_config(download_config, (*download_tls).clone())
                                .map_err(ConnectError::XHttp)?,
                        ))
                    }
                },
            };
            Some((download_target, download_settings, download_backend))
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
            let (_status, downlink, pump_guard) = backend
                .stream_one(&prepared, &target, up_rx, SESSION_OPEN_DEADLINE)
                .await?;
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
                // download-стороне (таргет + настройки + исполнитель),
                // POST-uplink — на основной (паритет `DialStreamUp` @
                // `client.go:446-456`: streamURL/downloadURL).
                // Статус GET ожидается ДО старта POST (эталонная
                // дисциплина `client.go:550-552`: сервер уже
                // обработал GET — сессия создана).
                Some((dtarget, dsettings, dbackend)) => {
                    let get = prepare_download_request(dsettings, dtarget, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    let (_status, downlink) = dbackend
                        .downlink_open(&get, dtarget, SESSION_OPEN_DEADLINE)
                        .await?;
                    let guard = backend.spawn_uplink(&post, &target, up_rx)?;
                    (downlink, guard)
                }
                None => {
                    let get = prepare_download_request(&settings, &target, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    let (downlink, guard) = backend
                        .stream_up(&get, &post, &target, up_rx, SESSION_OPEN_DEADLINE)
                        .await?;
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
                Some((dtarget, dsettings, dbackend)) => {
                    let get = prepare_download_request(dsettings, dtarget, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    dbackend
                        .downlink_open(&get, dtarget, SESSION_OPEN_DEADLINE)
                        .await?
                }
                None => {
                    let get = prepare_download_request(&settings, &target, &session_id, &mut rng)
                        .map_err(ConnectError::XHttp)?;
                    backend
                        .downlink_open(&get, &target, SESSION_OPEN_DEADLINE)
                        .await?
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
            // Исполнитель — ОСНОВНОЙ ([`LegBackend`]: каждая итерация
            // POST-цикла — новое соединение; рекорд-памп — на нём).
            let post_loop = tokio::spawn(packet_up_post_loop(
                backend,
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
        _pool_guard: pool_guard,
        _download_guard: download_guard,
        // h3-живучесть — только h3-ветка (шаг 7a; ранний возврат).
        _h3_alive: None,
    })
}

/// h3-ветка сессии (T3B-05 — паритет h3-ветки mihomo `NewTransport` @
/// `transport/xhttp/client.go:159-176`): топологии stream-one/stream-
/// up поверх QUIC-клиента ([`H3Client`]; ALPN форсируется в `["h3"]`
/// — [`aeris_xhttp_transport::H3Client::with_tls_config`]).
/// packet-up/download/пул/reality/ShadowTLS отсеяны гейтом 5b — здесь
/// остаются только стрим-режимы (защитный отказ packet-up —
/// fail-closed при изменении порядка гейтов).
async fn connect_h3_stream_session(
    h3: &H3Client,
    mode: Mode,
    settings: &XHttpSettings,
    target: &RequestTarget,
    session_id: &str,
) -> Result<XhttpSession, ConnectError> {
    let mut rng = SystemRng;
    // Задачи-помпы (дроп сессии — каскад через живучесть: guard
    // абортит форвардер h3 → канал помпы закрывается → помпа
    // завершается).
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let (reader, writer, keepalive) = match mode {
        Mode::StreamOne => {
            // ONE полный дуплексный обмен: тело — канал uplink, ответ
            // — инкрементальный downlink того же QUIC-стрима (дисциплина
            // — зеркало `execute_stream_one_chromium`).
            let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE_DEPTH);
            let prepared = prepare_stream_request(settings, target, session_id, &mut rng)
                .map_err(ConnectError::XHttp)?;
            let h3_session = h3
                .execute_stream_one_h3(&prepared, target, up_rx, SESSION_OPEN_DEADLINE)
                .await
                .map_err(ConnectError::XHttp)?;
            let (_status, downlink, keepalive) = h3_session.into_parts();
            let (reader, pump) = spawn_downlink_pump_h3(downlink);
            tasks.push(pump);
            let writer = UplinkWriter {
                tx: Some(PollSender::new(up_tx)),
            };
            (reader, UplinkSink::Stream(writer), keepalive)
        }
        Mode::StreamUp => {
            // GET-downlink + POST-uplink НА ОДНОМ QUIC-соединении (h3-
            // мультиплексия; uplink-памп — ВНУТРИ h3-сессии, покрыт
            // живучесть-гардом: отдельного uplink-хендла нет). GET —
            // `prepare_download_request` (дисциплина основной ветки:
            // GET-запрос сессионной формы).
            let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE_DEPTH);
            let get = prepare_download_request(settings, target, session_id, &mut rng)
                .map_err(ConnectError::XHttp)?;
            let post = prepare_stream_request(settings, target, session_id, &mut rng)
                .map_err(ConnectError::XHttp)?;
            let h3_session = h3
                .execute_stream_up_h3(&get, &post, target, up_rx, SESSION_OPEN_DEADLINE)
                .await
                .map_err(ConnectError::XHttp)?;
            let (downlink, keepalive) = h3_session.into_parts();
            let (reader, pump) = spawn_downlink_pump_h3(downlink);
            tasks.push(pump);
            let writer = UplinkWriter {
                tx: Some(PollSender::new(up_tx)),
            };
            (reader, UplinkSink::Stream(writer), keepalive)
        }
        // Пакетный режим на h3 отсеян гейтом 5b (персистентный h3-
        // downlink не проведён); защитный отказ — честная ошибка
        // (не паника) при изменении порядка гейтов.
        Mode::PacketUp => {
            return Err(ConnectError::Unsupported(
                "xhttp alpn [h3] with packet-up mode (persistent h3 downlink not wired)",
            ));
        }
    };
    Ok(XhttpSession {
        mode,
        reader,
        writer,
        // h3 stream-up: uplink-памп внутри h3-сессии (покрыт живучесть-
        // гардом) — отдельного uplink-гарда нет.
        _uplink_guard: None,
        tasks,
        // h3-ветка: пул не консумируется (гейт 5b) — аренды нет.
        _pool_guard: None,
        _download_guard: None,
        _h3_alive: Some(keepalive),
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

    // -- диспетч режима (контекст XHTTP-2/паритет-фоллоу-аут 3:
    //    REALITY-гейт снят — контексты без и с реальи/download) ----

    #[test]
    fn mode_dispatch_context_table() {
        // auto без REALITY/download → packet-up (эталон
        // `effective_mode`: иначе — stream-one/stream-up).
        let opts = XHttpOptions::default();
        assert_eq!(
            effective_mode(&opts.mode, false, false).unwrap(),
            Mode::PacketUp
        );
        // REALITY-контекст (эталон `EffectiveMode` @ `config.go:77-89`):
        // auto+reality → stream-one (без download) / stream-up (с
        // download); явные режимы — сквозь, вне зависимости от
        // reality/download.
        let auto = XHttpOptions {
            mode: "auto".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            effective_mode(&auto.mode, true, false).unwrap(),
            Mode::StreamOne
        );
        assert_eq!(
            effective_mode(&auto.mode, true, true).unwrap(),
            Mode::StreamUp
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
            assert_eq!(effective_mode(&opts.mode, true, false).unwrap(), expected);
        }
        // Мусор — отказ.
        let opts = XHttpOptions {
            mode: "bogus".to_owned(),
            ..Default::default()
        };
        assert!(effective_mode(&opts.mode, false, false).is_err());
        assert!(effective_mode(&opts.mode, true, false).is_err());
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

    // -- REALITY (паритет-фоллоу-аут 3: гейт снят — рекорд-памп ног) --

    /// REALITY-спека поверх [`plain_spec`] (гейты ДО сети: хост —
    /// несуществующий).
    fn reality_spec() -> NodeSpec {
        let mut spec = plain_spec();
        spec.server = "aeris-xhttp3-reality.invalid".to_owned();
        spec.reality = Some(crate::RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        spec
    }

    #[tokio::test]
    async fn reality_auto_dispatch_reaches_resolve() {
        // auto + reality → stream-one (эталон `EffectiveMode` @
        // `config.go:77-89`): гейты пройдены, конструктор доходит до
        // резолва — хост несуществующий → честный Resolve (не
        // Unsupported: граница XHTTP-2 снята, рекорд-памп — на ногах;
        // до сети дело не доходит — резолв падает первым).
        let err = match connect_xhttp_session(
            &reality_spec(),
            inert_tls(),
            &XHttpOptions::default(),
            None,
            None,
        )
        .await
        {
            Ok(_) => panic!("несуществующий хост отклоняется"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err}");
    }

    #[tokio::test]
    async fn pool_factory_error_propagates_before_network() {
        // Пул-аренда на сессионном пути (паритет-фоллоу-аут 4а):
        // literal-адрес — резолв short-circuit (шаг 7); АРЕНДА (шаг
        // 8) — ДО открытия обмена (шаг 10); отказ фабрики записей —
        // честная проводка (до сети дело не доходит).
        let spec = plain_spec();
        let settings = crate::xhttp_pool::XmuxSettings {
            max_concurrency: Range { from: 0, to: 0 },
            max_connections: Range { from: 0, to: 0 },
            c_max_reuse_times: Range { from: 0, to: 0 },
            h_max_request_times: Range { from: 0, to: 0 },
            h_max_reusable_secs: Range { from: 0, to: 0 },
            h_keep_alive_period: 0,
        };
        let maker: crate::xhttp_pool::PoolMaker =
            Arc::new(|| Err(ConnectError::InvalidField("pool factory probe")));
        let pool =
            Arc::new(crate::xhttp_pool::XhttpPool::new(&settings, maker, None).expect("пул"));
        let err = match connect_xhttp_session(
            &spec,
            inert_tls(),
            &XHttpOptions::default(),
            None,
            Some(pool),
        )
        .await
        {
            Ok(_) => panic!("отказ фабрики пула должен всплыть"),
            Err(err) => err,
        };
        assert!(
            matches!(err, ConnectError::InvalidField("pool factory probe")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn reality_stream_one_with_download_refuses_before_network() {
        // Паритет `vless.go:728-730`: stream-one + download-settings →
        // отказ — режим-гейт срабатывает И под reality (гейт ДО резолва:
        // хост несуществующий, до сети дело не доходит).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "mode": "stream-one",
            "download-settings": { "path": "/dl" },
        }));
        spec.server = "aeris-xhttp3-reality.invalid".to_owned();
        spec.reality = Some(crate::RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        let opts = XHttpOptions {
            mode: "stream-one".to_owned(),
            ..Default::default()
        };
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None, None).await {
            Ok(_) => panic!("stream-one + download отклоняется"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn reality_auto_with_download_dispatches_stream_up() {
        // auto + reality + download → stream-up (эталон `EffectiveMode`:
        // флаг download под reality выбирает stream-up): гейты пройдены
        // (диспетч не режет) — резолв основного сервера падает честно
        // (не Unsupported).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "download-settings": { "path": "/dl" },
        }));
        spec.server = "aeris-xhttp3-reality.invalid".to_owned();
        spec.reality = Some(crate::RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("несуществующий хост отклоняется"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err}");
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
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None, None).await {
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
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None, None).await {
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
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("download tls=false отклоняется"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn auto_with_download_does_not_hit_stream_one_gate() {
        // `auto` + download БЕЗ reality → packet-up (паритет
        // `EffectiveMode` @ `config.go:77-89`: флаг download влияет
        // на диспетч только при reality — без reality диспетч
        // packet-up; гейты НЕ должны сработать — иначе Unsupported
        // ДО резолва).
        let mut spec = spec_with_xhttp_opts(serde_json::json!({
            "download-settings": { "path": "/dl" },
        }));
        spec.server = "aeris-xhttp2-dl.invalid".to_owned();
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("несуществующий хост отклоняется"),
                Err(err) => err,
            };
        assert!(
            !matches!(err, ConnectError::Unsupported(_)),
            "гейты не сработали: {err}"
        );
    }

    // -- ALPN-селектор транспорта (T3B-05) ----------------------------

    #[test]
    fn alpn_selector_matches_reference_strictly() {
        // Паритет `NewTransport` @ `client.go:158-195`: СТРОГОЕ
        // совпадение единственного элемента; всё прочее — H2.
        assert_eq!(
            xhttp_transport_version(Some(&["h3".to_owned()])),
            XhttpTransportVersion::H3
        );
        assert_eq!(
            xhttp_transport_version(Some(&["http/1.1".to_owned()])),
            XhttpTransportVersion::H1
        );
        for alpn in [
            None,
            Some(vec![]),
            Some(vec!["h2".to_owned()]),
            Some(vec!["h2".to_owned(), "http/1.1".to_owned()]),
            Some(vec!["h3".to_owned(), "h2".to_owned()]),
            Some(vec!["h3".to_owned(), "http/1.1".to_owned()]),
            // Регистр и пробелы — не совпадение (эталон — строковое
            // равенство Go-ветки `alpn[0] == "h3"`).
            Some(vec!["HTTP/1.1".to_owned()]),
            Some(vec!["h3 ".to_owned()]),
        ] {
            assert_eq!(
                xhttp_transport_version(alpn.as_deref()),
                XhttpTransportVersion::H2,
                "{alpn:?}"
            );
        }
    }

    /// Спека с нодным `alpn` (T3B-05): хост — несуществующий (гейты
    /// ДО сети недолбятся).
    fn spec_with_alpn(alpn: &[&str]) -> NodeSpec {
        let card = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "aeris-xhttp-alpn.invalid",
            "port": 443,
            "tls": true,
            "network": "xhttp",
        });
        let mut card = card;
        card.as_object_mut().expect("карта").insert(
            "alpn".into(),
            serde_json::to_value(alpn).expect("alpn → JSON"),
        );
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
    async fn alpn_h1_refuses_before_network() {
        // HTTP/1.1-путь сессии не реализован — честный отказ вместо
        // молчаливого понижения до H2 (дисциплина D-32).
        let spec = spec_with_alpn(&["http/1.1"]);
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("alpn [http/1.1] отклоняется"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");
    }

    #[tokio::test]
    async fn alpn_h3_with_security_addons_refuse() {
        // Паритет `vless.go:699-704`: h3 не поддерживает security-
        // аддоны (REALITY/ShadowTLS).
        let mut spec = spec_with_alpn(&["h3"]);
        spec.reality = Some(crate::RealityOpts {
            public_key: [0u8; 32],
            short_id: [0u8; 8],
        });
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("h3 + REALITY отклоняется"),
                Err(err) => err,
            };
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("xhttp HTTP/3 does not support REALITY")
            ),
            "{err}"
        );

        let mut spec = spec_with_alpn(&["h3"]);
        spec.shadow_tls = Some(aeris_shadowtls_core::Spec::new(
            aeris_shadowtls_core::Version::V1,
            "t3b05",
        ));
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("h3 + ShadowTLS отклоняется"),
                Err(err) => err,
            };
        assert!(
            matches!(
                err,
                ConnectError::Unsupported("xhttp HTTP/3 does not support ShadowTLS")
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn alpn_h3_with_pool_refuses_before_lease() {
        // h3-ноги — QUIC-на-вызов (пул — TCP-слой; отложен): отказ ДО
        // аренды записи (фабрика-проба НЕ вызывается).
        let settings = crate::xhttp_pool::XmuxSettings {
            max_concurrency: Range { from: 0, to: 0 },
            max_connections: Range { from: 0, to: 0 },
            c_max_reuse_times: Range { from: 0, to: 0 },
            h_max_request_times: Range { from: 0, to: 0 },
            h_max_reusable_secs: Range { from: 0, to: 0 },
            h_keep_alive_period: 0,
        };
        let maker: crate::xhttp_pool::PoolMaker =
            Arc::new(|| Err(ConnectError::InvalidField("pool factory probe")));
        let pool =
            Arc::new(crate::xhttp_pool::XhttpPool::new(&settings, maker, None).expect("пул"));
        let spec = spec_with_alpn(&["h3"]);
        let err = match connect_xhttp_session(
            &spec,
            inert_tls(),
            &XHttpOptions::default(),
            None,
            Some(pool),
        )
        .await
        {
            Ok(_) => panic!("h3 + reuse-settings отклоняется"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                ConnectError::Unsupported(
                    "xhttp alpn [h3] with reuse-settings (h3 pooling deferred)"
                )
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn alpn_h3_with_download_or_packet_up_refuse() {
        // Границы h3-проводки (долги T3B-05): download-сторона и
        // packet-up (персистентный h3-downlink не проведён).
        // Download-блок — вложенный в `xhttp-opts` (схема mihomo).
        let card = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "aeris-xhttp-alpn.invalid",
            "port": 443,
            "tls": true,
            "network": "xhttp",
            "alpn": ["h3"],
            "xhttp-opts": { "download-settings": { "path": "/dl" } },
        });
        let spec = NodeSpec::from_proxy_json(
            &card,
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека");
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("h3 + download-settings отклоняется"),
                Err(err) => err,
            };
        assert!(matches!(err, ConnectError::Unsupported(_)), "{err}");

        // packet-up: явный режим И auto (эффективный packet-up без
        // reality/download).
        for mode in ["packet-up", "auto"] {
            let spec = spec_with_alpn(&["h3"]);
            let opts = XHttpOptions {
                mode: mode.to_owned(),
                ..Default::default()
            };
            let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None, None).await {
                Ok(_) => panic!("h3 + packet-up отклоняется (mode={mode})"),
                Err(err) => err,
            };
            assert!(
                matches!(err, ConnectError::Unsupported(_)),
                "mode={mode}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn alpn_h3_stream_one_passes_gates_to_resolve() {
        // Гейты НЕ переотказывают: h3 + stream-one (без аддонов/пула/
        // download) — гейты пройдены, конструктор доходит до резолва
        // (хост несуществующий → честный Resolve).
        let spec = spec_with_alpn(&["h3"]);
        let opts = XHttpOptions {
            mode: "stream-one".to_owned(),
            ..Default::default()
        };
        let err = match connect_xhttp_session(&spec, inert_tls(), &opts, None, None).await {
            Ok(_) => panic!("несуществующий хост отклоняется"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::Resolve(_)), "{err}");
    }

    #[tokio::test]
    async fn download_alpn_selector_refuses_h1_h3_before_network() {
        // Паритет `downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)`
        // @ `vless.go:735`: версия download-стороны — по эффективному
        // ALPN (блок → нода; нода без ALPN — H2, гейт молчит).
        // Основной хост — литерал (резолв шага 7 — short-circuit, сети
        // нет); гейт download-ветки — ДО резолва download-таргета.
        let card = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1",
            "port": 443,
            "tls": true,
            "network": "xhttp",
            "xhttp-opts": { "download-settings": { "alpn": ["h3"] } },
        });
        let spec = NodeSpec::from_proxy_json(
            &card,
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека");
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("download alpn [h3] отклоняется"),
                Err(err) => err,
            };
        assert!(
            matches!(
                err,
                ConnectError::Unsupported(
                    "xhttp download-settings alpn [h3] (h3 download side not wired)"
                )
            ),
            "{err}"
        );

        let card = serde_json::json!({
            "uuid": "11223344-5566-7788-9900-aabbccddeeff",
            "server": "127.0.0.1",
            "port": 443,
            "tls": true,
            "network": "xhttp",
            "xhttp-opts": { "download-settings": { "alpn": ["http/1.1"] } },
        });
        let spec = NodeSpec::from_proxy_json(
            &card,
            crate::TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        )
        .expect("спека");
        let err =
            match connect_xhttp_session(&spec, inert_tls(), &XHttpOptions::default(), None, None)
                .await
            {
                Ok(_) => panic!("download alpn [http/1.1] отклоняется"),
                Err(err) => err,
            };
        assert!(
            matches!(
                err,
                ConnectError::Unsupported(
                    "xhttp download-settings alpn [http/1.1] (HTTP/1.1 session path not implemented)"
                )
            ),
            "{err}"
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
