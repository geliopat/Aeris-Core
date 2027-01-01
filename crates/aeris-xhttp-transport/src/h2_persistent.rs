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
//!   соединения — только драйв-задачей.
//!
//! ## Отличия от per-exchange драйверов ([`crate::h2_chromium`])
//!
//! Там — «a FRESH TCP+TLS+h2 exchange per request» (соединение на
//! обмен, хендшейк на каждый вызов). Здесь — соединение переиспользуется
//! всеми обменах сессии; хендшейк — на установку (ленивая —
//! [`crate`]: `aeris_connect::xhttp_pool::RealityLeg`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

impl H2PersistentSession {
    /// Установка сессии: h2-хендшейк на дуплексе + фоновой драйв
    /// соединения. Профиль SETTINGS — [`h2_builder_for_profile`]
    /// (тот же источник, что у per-exchange драйверов).
    ///
    /// # Errors
    /// [`Error::Transport`] — отказ хендшейка (ALPN/фреймы).
    pub async fn open<S>(
        stream: S,
        profile: Option<&aeris_tls::fingerprints::BrowserProfile>,
    ) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send_request, connection) = h2_builder_for_profile(profile)
            .handshake(stream)
            .await
            .map_err(|_| Error::Transport)?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_flag = Arc::clone(&dead);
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
        })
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
        // пумп-задачи завершаются вместе с туннелем).
        self.dead.store(true, Ordering::Release);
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

        let session = H2PersistentSession::open(client_io, None)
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

        let session = H2PersistentSession::open(client_io, None)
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
        let session = H2PersistentSession::open(client_io, None)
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

        let session = H2PersistentSession::open(client_io, None)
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
}
