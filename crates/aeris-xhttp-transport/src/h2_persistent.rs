//! Персистентная h2-сессия поверх долгоживущего дуплекса —
//! паритет-фоллоу-аут 4б (решение владельца 01.01: узел 1 — (а)
//! `aeris-xhttp-transport`; дополнительный публичный API одобрен).
//!
//! ## Семантика эталона (mihomo `af0c8cd6`)
//!
//! Запись пула `ReuseManager` — ПЕРСИСТЕНТНЫЙ транспорт
//! (`http.RoundTripper`): сессии шарят транспорт записи
//! (@ `client.go:334-341` `getTransport`), h2-мультиплексия стримов
//! по одному соединению — механика Go-транспорта.REALITY-обёртка
//! (@ `vless.go:674-724` `makeTransport`/`wrapTLS`) живёт на уровне
//! СОЕДИНЕНИЯ → пулируемая запись reality-ноги эталона =
//! reality-обёрнутое персистентное соединение, поверх которого
//! xhttp-клиент открывает стримы на каждый обмен.
//!
//! ## Модель сессии
//!
//! [`H2PersistentSession`] — один h2-сеанс на дуплексе
//! (реальность: рекорд-туннель [`aeris_reality::RealityTunnel`]):
//!
//! - хендшейк — ОДИН раз (`Builder::handshake` — профиль SETTINGS —
//!   тот же [`crate::h2_chromium`] источник);
//! - [`h2::client::Connection`] драйвится фоновой задачей; завершение
//!   задачи (GOAWAY / EOF / ошибка фрейма / смерть дуплекса) =
//!   сессия МЁРТВА ([`H2PersistentSession::is_dead`]);
//! - каждый обмен = НОВЫЙ стрим на том же соединении
//!   (`SendRequest::send_request` @ `third_party/h2/src/client.rs`:
//!   «initializes a new HTTP/2 stream on the associated connection»;
//!   `SendRequest: Clone` — хендлы на одно соединение);
//! - дроп-дисциплина (h2 `share.rs:24-26`): дроп `SendStream` без
//!   EOS = RST_STREAM СТРИМА — соединение живёт; смерть
//!   соединения — только драйв-задачей;
//! - keep-alive PING-луп (паритет-фоллоу-аут 5а —
//!   `h-keep-alive-period`; решение владельца 01.01, узлы 3/4 —
//!   строгий паритет): `open` с `Some(period)` — ОТДЕЛЬНАЯ задача
//!   владеет хендлом `PingPong` соединения (PING каждый период,
//!   первый — через полный период; PONG ожидается — семантика форка
//!   `proto/ping_pong.rs`); дроп сессии абортит луп; смерть
//!   соединения гасит его естественно (`UserPingsRx` → `CLOSED`).
//!
//! ## Отличия от per-exchange драйверов ([`crate::h2_chromium`])
//!
//! Там — «a FRESH TCP+TLS+h2 exchange per request» (соединение на
//! обмен, хендшейк на каждый вызов). Здесь — соединение переиспользуется
//! всеми обменах сессии; хендшейк — на установку (ленивая —
//! [`crate`]: `aeris_connect::xhttp_pool::RealityLeg`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
// Счётчик PING-наблюдаемости (5а) — только тест-сборка (прод-сборка
// счётчика не имеет: `#[cfg(test)]`-поле сессии).
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use aeris_xhttp::Error;

use crate::h2_chromium::{H2Downlink, expect_success_h2, h2_builder_for_profile};

/// Персистентная h2-сессия: один h2-сеанс на долгоживущем дуплексе,
/// стримы-обмены мультиплексируются по соединению.
///
/// Владение: дроп сессии разрушает соединение (драйв-задача
/// абортится — она владеет [`h2::client::Connection`], который
/// владеет дуплексом: для рекорд-туннеля — его пумп-задачи
/// завершаются).
pub struct H2PersistentSession {
    /// Хендл открытия стримов (`Clone` — по клону на обмен;
    /// паритет: один `SendRequest` на соединение в h2).
    send_request: h2::client::SendRequest<Bytes>,
    /// Флаг смерти: драйв-задача ставит при завершении
    /// `Connection` (GOAWAY / EOF / ошибка фрейма / смерть дуплекса).
    dead: Arc<AtomicBool>,
    /// Драйв-задача соединения (владеет `Connection` + дуплексом);
    /// `None` после дропа (аборт).
    driver: Option<tokio::task::JoinHandle<()>>,
    /// PING-луп keep-alive (паритет-фоллоу-аут 5а —
    /// `h-keep-alive-period`): `None` — не запрошен (короткоживущие
    /// соединения / без периода). Abort-ится дропом сессии.
    ping: Option<tokio::task::JoinHandle<()>>,
    /// Счётчик успешных PING-циклов (прямая наблюдаемость интервала —
    /// тесты 5а; публичной поверхности нет; ПРОД-сборка счётчика не
    /// имеет — `#[cfg(test)]`).
    #[cfg(test)]
    ping_ticks: Arc<AtomicUsize>,
}

impl H2PersistentSession {
    /// Установка сессии: h2-хендшейк на дуплексе + фоновой драйв
    /// соединения. Профиль SETTINGS — [`h2_builder_for_profile`]
    /// (тот же источник, что у per-exchange драйверов).
    ///
    /// `keepalive` — период PING-лупа keep-alive (паритет-фоллоу-аут
    /// 5а — `h-keep-alive-period`; решение владельца 01.01: узлы 3/4):
    /// `Some(period)` — PING каждый период (первый — через полный
    /// период); `None` — без PING (короткоживущие соединения;
    /// семантика эталона: дефолт 45s вычисляется ПРОВОДКОЙ —
    /// `aeris-connect`).
    ///
    /// # Errors
    /// [`Error::Transport`] — отказ хендшейка (ALPN/фреймы).
    pub async fn open<S>(
        stream: S,
        profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
        keepalive: Option<Duration>,
        stream_window: Option<u32>,
    ) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send_request, mut connection) = h2_builder_for_profile(profile, stream_window)
            .handshake(stream)
            .await
            .map_err(|_| Error::Transport)?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_flag = Arc::clone(&dead);
        // Keep-alive PING-луп (5а): хендл PING-пары берётся ДО передачи
        // соединения в драйв-задачу (`ping_pong` — ОДИН раз на
        // соединение; [`crate::h2_chromium::spawn_keepalive_ping`]).
        #[cfg(test)]
        let ping_ticks = Arc::new(AtomicUsize::new(0));
        let ping = match keepalive {
            Some(period) => connection.ping_pong().map(|pp| {
                // Счётчик — только тест-сборка (прямая наблюдаемость
                // интервала 5а); прод-сборка — без счётчика.
                #[cfg(test)]
                let ticks = Some(Arc::clone(&ping_ticks));
                #[cfg(not(test))]
                let ticks = None;
                crate::h2_chromium::spawn_keepalive_ping(pp, period, ticks)
            }),
            None => None,
        };
        // `Connection` — фьюча, завершающаяся на shutdown: после
        // завершения соединение мертво (флаг виден всем хендлам).
        let driver = tokio::spawn(async move {
            let _ = connection.await;
            dead_flag.store(true, Ordering::Release);
        });
        Ok(Self {
            send_request,
            dead,
            driver: Some(driver),
            ping,
            #[cfg(test)]
            ping_ticks,
        })
    }

    /// Счётчик успешных PING-циклов (тестовая наблюдаемость интервала
    /// 5а — прямое доказательство срабатывания PING-лупа).
    #[cfg(test)]
    pub(crate) fn keepalive_ticks(&self) -> usize {
        self.ping_ticks.load(Ordering::SeqCst)
    }

    /// Сессия мертва (драйв-задача завершилась: GOAWAY / EOF /
    /// ошибка фрейма / смерть дуплекса).
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// Один стрим на общем соединении: голова запроса (+ живый
    /// памп тела из канала, если задан), голова ответа в пределах
    /// `deadline`, статус-гейт 2xx.
    ///
    /// Форма возврата — паритет [`crate::h2_chromium::h2_open_with_profile`]:
    /// `(статус, downlink, guard пампа)`; дроп гварда абортит памп
    /// (дроп `SendStream` без EOS = RST_STREAM стрима — соединение
    /// живо).
    ///
    /// # Errors
    /// [`Error::Transport`] — сессия мертва / отказ открытия стрима /
    /// дедлайн головы ответа; [`Error::UnexpectedStatus`] — не-2xx.
    pub async fn open_stream(
        &self,
        request: hyper::http::Request<()>,
        body_rx: Option<tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>>,
        deadline: Duration,
    ) -> Result<(u16, H2Downlink, Option<tokio::task::JoinHandle<()>>), Error> {
        if self.is_dead() {
            return Err(Error::Transport);
        }
        let send_request = self.send_request.clone();
        let streaming = body_rx.is_some();
        let (response_future, mut send_stream) = send_request
            .ready()
            .await
            .map_err(|_| Error::Transport)?
            .send_request(request, !streaming)
            .map_err(|_| Error::Transport)?;
        // Памп аплинка — та же дисциплина, что у `h2_open_with_profile`
        // (закрытие канала = EOS стрима; ошибка продюсера рвёт стрим —
        // fail-closed).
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
            H2Downlink::from_recv(response.into_body()),
            uplink_guard,
        ))
    }

    /// Буферизованный обмен (packet-up POST): тело — байты, ответ —
    /// статус + хвост до `min_bytes` или EOF.
    ///
    /// Форма — паритет [`crate::h2_chromium::h2_exchange_with_profile`]
    /// (дедлайн головы + 5-секундный бюджет на фрейм + дисциплина
    /// возврата ёмкости flow-control).
    ///
    /// # Errors
    /// [`Error::Transport`] — сессия мертва / отказ открытия стрима /
    /// дедлайн; [`Error::UnexpectedStatus`] — не-2xx.
    pub async fn exchange(
        &self,
        request: hyper::http::Request<()>,
        body: Option<Bytes>,
        min_bytes: usize,
        deadline: Duration,
    ) -> Result<(u16, Vec<u8>), Error> {
        if self.is_dead() {
            return Err(Error::Transport);
        }
        let send_request = self.send_request.clone();
        let end_of_stream = body.is_none();
        let (response_future, mut send_stream) = send_request
            .ready()
            .await
            .map_err(|_| Error::Transport)?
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
        expect_success_h2(status)?;
        // Тело: до `min_bytes` или EOF, бюджет — дедлайн + 5 секунд
        // на фрейм (та же дисциплина, что у `h2_exchange_with_profile`).
        let mut recv_stream = response.into_body();
        let mut buf: Vec<u8> = Vec::new();
        let limit = tokio::time::Instant::now() + deadline;
        while buf.len() < min_bytes && tokio::time::Instant::now() < limit {
            match tokio::time::timeout(Duration::from_secs(5), recv_stream.data()).await {
                Ok(Some(Ok(frame))) => {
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

    /// Аплинк fire-and-forget (stream-up POST): голова запроса без
    /// EOS, памп тела из канала ИНЛАЙН (документированная дисциплина
    /// `h2_uplink_fire_and_forget_with_profile` — вызывающая сторона
    /// владеет `SendStream` своим фреймом задачи: аборт задачи =
    /// дроп `SendStream` = RST_STREAM стрима, соединение живо), EOS
    /// на закрытии канала; ответ НЕ инспектируется (Xray не флашит
    /// uplink-ответ promptly — ошибки всплывают на downlink).
    ///
    /// # Errors
    /// [`Error::Transport`] — сессия мертва / отказ открытия стрима.
    pub async fn uplink_fire_and_forget(
        &self,
        request: hyper::http::Request<()>,
        mut body_rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    ) -> Result<(), Error> {
        if self.is_dead() {
            return Err(Error::Transport);
        }
        let send_request = self.send_request.clone();
        let (response_future, mut send_stream) = send_request
            .ready()
            .await
            .map_err(|_| Error::Transport)?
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
        // Ограниченное ожидание ответа (та же дисциплина, что у
        // `h2_uplink_fire_and_forget_with_profile`): соединение
        // держит драйв-задача сессии — это ожидание лишь даёт
        // ответу сервера завершиться.
        let _ = tokio::time::timeout(Duration::from_secs(120), response_future).await;
        Ok(())
    }
}

impl Drop for H2PersistentSession {
    fn drop(&mut self) {
        // Дроп сессии разрушает соединение: аборт драйв-задачи
        // (владеет `Connection` + дуплексом — для рекорд-туннеля его
        // пумп-задачи завершаются вместе с туннелем) + PING-лупа
        // (5а — обе задачи сессии умирают с сессией).
        self.dead.store(true, Ordering::Release);
        if let Some(ping) = self.ping.take() {
            ping.abort();
        }
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Минимальная h2-сервер-фикстура (форковое API:
    /// `handshake` → `Connection`, `accept`-цикл, `data()` →
    /// `Option<Result<Bytes, Error>>` — share.rs): считает
    /// «соединения» (хендшейков) и стримы; отвечает 200 + `body`
    /// на каждый стрим (тело запроса — в пустоту).
    async fn spawn_mock_server(
        io: tokio::io::DuplexStream,
        body: Bytes,
        conns: Arc<AtomicUsize>,
        streams: Arc<AtomicUsize>,
    ) {
        conns.fetch_add(1, Ordering::SeqCst);
        let Ok(mut connection) = h2::server::handshake(io).await else {
            return;
        };
        while let Some(Ok((request, mut response))) = connection.accept().await {
            streams.fetch_add(1, Ordering::SeqCst);
            let mut request = request.into_body();
            while let Some(Ok(_)) = request.data().await {}
            let body = body.clone();
            tokio::spawn(async move {
                let head = hyper::http::Response::builder()
                    .status(200)
                    .body(())
                    .expect("response head");
                if let Ok(mut send) = response.send_response(head, false) {
                    let _ = send.send_data(body, true);
                }
            });
        }
    }

    /// Два последовательных обмена — ОДНО соединение (счётчик
    /// хендшейков = 1, стримов = 2): механика переиспользования
    /// эталона на уровне сессии.
    #[tokio::test]
    async fn persistent_session_multiplexes_exchanges() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"ping"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));

        let session = H2PersistentSession::open(client_io, None, None, None)
            .await
            .expect("session open");
        for i in 0..2u8 {
            let request = hyper::http::Request::builder()
                .method("GET")
                .uri(format!("https://a./{i}"))
                .body(())
                .expect("request");
            let (status, mut downlink, _guard) = session
                .open_stream(request, None, Duration::from_secs(5))
                .await
                .expect("exchange");
            assert_eq!(status, 200);
            let frame = downlink
                .recv_mut()
                .data()
                .await
                .expect("data")
                .expect("frame");
            assert_eq!(&frame[..], b"ping");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "ОДИН хендшейк");
        assert_eq!(streams.load(Ordering::SeqCst), 2, "два стрима");
        drop(session);
        let _ = server.await;
    }

    /// Дроп стрима посреди обмена = RST_STREAM стрима — соединение
    /// живо: следующий обмен на том же соединении успешен.
    #[tokio::test]
    async fn stream_drop_keeps_connection_alive() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"data"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));

        let session = H2PersistentSession::open(client_io, None, None, None)
            .await
            .expect("session open");
        // Первый обмен: ответ получен, downlink дропается НЕ дочитанным
        // (эмуляция «сессия отменила обмен» — h2 дроп RecvStream
        // сбрасывает стрим).
        {
            let request = hyper::http::Request::builder()
                .method("GET")
                .uri("https://a./first")
                .body(())
                .expect("request");
            let (_status, downlink, _guard) = session
                .open_stream(request, None, Duration::from_secs(5))
                .await
                .expect("first exchange");
            drop(downlink);
        }
        // Соединение живо — второй обмен успешен.
        let request = hyper::http::Request::builder()
            .method("GET")
            .uri("https://a./second")
            .body(())
            .expect("request");
        let (status, _downlink, _guard) = session
            .open_stream(request, None, Duration::from_secs(5))
            .await
            .expect("second exchange (connection alive)");
        assert_eq!(status, 200);
        assert!(!session.is_dead());
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        drop(session);
        let _ = server.await;
    }

    /// Смерть соединения (сервер закрыл дуплекс) → `is_dead` →
    /// следующий обмен отказывает (fail-closed).
    #[tokio::test]
    async fn dead_connection_detected() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        // Сервер: хендшейк + немедленное закрытие (EOF для клиента).
        let server = tokio::spawn(async move {
            let connection = h2::server::handshake(server_io)
                .await
                .expect("server handshake");
            drop(connection);
        });
        let session = H2PersistentSession::open(client_io, None, None, None)
            .await
            .expect("session open");
        // Драйв-задача завершается на EOF — флаг смерти.
        for _ in 0..100 {
            if session.is_dead() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(session.is_dead(), "смерть соединения детектирована");
        let request = hyper::http::Request::builder()
            .method("GET")
            .uri("https://a./after-death")
            .body(())
            .expect("request");
        assert!(
            session
                .open_stream(request, None, Duration::from_secs(1))
                .await
                .is_err(),
            "обмен на мёртвой сессии отказывает"
        );
        drop(session);
        let _ = server.await;
    }

    /// Буферизованный обмен (`exchange`-форма — packet-up POST):
    /// два последовательных POST на одном соединении.
    #[tokio::test]
    async fn buffered_exchange_multiplexes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"tail"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));

        let session = H2PersistentSession::open(client_io, None, None, None)
            .await
            .expect("session open");
        for i in 0..2u8 {
            let request = hyper::http::Request::builder()
                .method("POST")
                .uri(format!("https://a./post{i}"))
                .body(())
                .expect("request");
            let (status, tail) = session
                .exchange(
                    request,
                    Some(Bytes::from_static(b"payload")),
                    4,
                    Duration::from_secs(5),
                )
                .await
                .expect("exchange");
            assert_eq!(status, 200);
            assert_eq!(&tail[..], b"tail");
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        assert_eq!(streams.load(Ordering::SeqCst), 2);
        drop(session);
        let _ = server.await;
    }

    // ===================== keep-alive PING-луп (5а) =====================

    /// PING-луп жив: обмены между PING-циклами успешны, соединение —
    /// ОДИН хендшейк, интервал СРАБАТЫВАЕТ (прямое доказательство —
    /// счётчик успешных PING-циклов; сервер-фикстура автоматически
    /// PONG-ит — форк h2: `recv_ping` → `MustAck` → `send_pending_pong`).
    #[tokio::test]
    async fn keepalive_ping_loop_alive() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"pong-body"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));

        let session =
            H2PersistentSession::open(client_io, None, Some(Duration::from_millis(30)), None)
                .await
                .expect("session open");
        // 3 обмена растянуты на ~5 PING-периодов: обмены ЖИВЫ между
        // PING-циклами (соединение не ломается лупом).
        for i in 0..3u8 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let request = hyper::http::Request::builder()
                .method("GET")
                .uri(format!("https://a./ka{i}"))
                .body(())
                .expect("request");
            let (status, _downlink, _guard) = session
                .open_stream(request, None, Duration::from_secs(5))
                .await
                .expect("exchange between pings");
            assert_eq!(status, 200);
        }
        assert!(!session.is_dead(), "сессия жива между PING-ами");
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "PING не создаёт соединений"
        );
        assert_eq!(streams.load(Ordering::SeqCst), 3, "PING не создаёт стримов");
        // Интервал срабатывает: за ~150ms при периоде 30ms — >= 2
        // успешных PING-циклов (запас на планировщик).
        assert!(
            session.keepalive_ticks() >= 2,
            "PING-интервал срабатывает: ticks={}",
            session.keepalive_ticks()
        );
        drop(session);
        let _ = server.await;
    }

    /// Смерть соединения гасит PING-луп: драйв-задача завершилась
    /// (`is_dead`) — PING-задача освобождается (не висит вечно).
    #[tokio::test]
    async fn keepalive_ping_stops_on_connection_death() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        // Сервер: хендшейк + немедленное закрытие (EOF для клиента).
        let server = tokio::spawn(async move {
            let connection = h2::server::handshake(server_io)
                .await
                .expect("server handshake");
            drop(connection);
        });
        let mut session =
            H2PersistentSession::open(client_io, None, Some(Duration::from_millis(30)), None)
                .await
                .expect("session open");
        // Смерть соединения детектирована.
        for _ in 0..100 {
            if session.is_dead() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(session.is_dead());
        // PING-задача освободилась ЕСТЕСТВЕННО (дроп сессии ещё не
        // был): `UserPingsRx` мёртвого соединения ставит `CLOSED` +
        // будит `pong_task` — join с запасом на период.
        let ping = session.ping.take().expect("ping task");
        tokio::time::timeout(Duration::from_millis(500), ping)
            .await
            .expect("PING-луп гаснет при смерти соединения")
            .expect("PING-задача завершилась без паники");
        drop(session);
        let _ = server.await;
    }

    /// `None` — PING-луп не создаётся (короткоживущие соединения):
    /// обмены работают (регрессия дисциплины 4б).
    #[tokio::test]
    async fn keepalive_none_no_ping_task() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"x"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));
        let session = H2PersistentSession::open(client_io, None, None, None)
            .await
            .expect("session open");
        assert!(session.ping.is_none(), "PING-луп не создан");
        let request = hyper::http::Request::builder()
            .method("GET")
            .uri("https://a./no-ka")
            .body(())
            .expect("request");
        let (status, _downlink, _guard) = session
            .open_stream(request, None, Duration::from_secs(5))
            .await
            .expect("exchange");
        assert_eq!(status, 200);
        drop(session);
        let _ = server.await;
    }

    /// Дроп сессии абортит PING-луп (дисциплина: обе задачи сессии
    /// умирают с сессией): счётчик не растёт после дропа.
    #[tokio::test]
    async fn drop_aborts_ping_task() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let conns = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn(spawn_mock_server(
            server_io,
            Bytes::from_static(b"y"),
            Arc::clone(&conns),
            Arc::clone(&streams),
        ));
        let session =
            H2PersistentSession::open(client_io, None, Some(Duration::from_millis(30)), None)
                .await
                .expect("session open");
        // Ждём первый успешный PING-цикл.
        for _ in 0..100 {
            if session.keepalive_ticks() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(session.keepalive_ticks() >= 1, "PING-луп тикает");
        // Снимок счётчика ДО дропа; после дропа луп абортит — счётчик
        // не растёт.
        let before = session.keepalive_ticks();
        let ticks = Arc::clone(&session.ping_ticks);
        drop(session);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            ticks.load(Ordering::SeqCst),
            before,
            "PING-луп абортится дропом сессии"
        );
        let _ = server.await;
    }
}
