//! H2 transport — Mihomo `network: h2` (PROTO-02, P2 срез J).
//!
//! # Provenance (D-26)
//!
//! Clean-room паритет с mihomo `transport/vmess/h2.go` @ `af0c8cd6`
//! (референс GPL-3.0 — код не копировался; поведенческая спецификация
//! wire-протокола выведена из чтения оркл-исходников и зафиксирована в
//! тестах; лицензионный перенос отсутствует — семантика протокола не
//! есть защищаемое выражение, AGENTS §2). Оркл HTTP/2-кодировки —
//! форк [`metacubex/http`] v0.1.8 (`3ffb994`), которым пользуется mihomo
//! (зеркало net/http + h2c-расширение `UnencryptedHTTP2`); проводные
//! факты сверены по исходникам форка (`h2_bundle.go`,
//! `internal/httpcommon/httpcommon.go`, `transport.go`).
//!
//! # Wire-спецификация (оркл)
//!
//! ОДИН h2-стрим на соединение: PUT-запрос (`h2.go establishConn`):
//!
//! * `:authority` — СЛУЧАЙНЫЙ элемент `h2-opts.host` (`randv2.IntN`);
//!   пустой список → литерал `www.example.com` (кривая mihomo
//!   `Default()` — дефолт применяется connect-слоем; здесь пустой
//!   список отклоняется — паритет ветки ошибки `establishConn`
//!   `errors.New("hosts is empty")`);
//! * `:path` — `h2-opts.path`; пустой → `/` (Go `URL.RequestURI()`);
//! * `:scheme` — `https`;
//! * заголовки: `accept-encoding: identity` (явный) и
//!   `user-agent: Go-http-client/2.0` (АВТОМАТИЧЕСКИЙ — оркл-запрос не
//!   содержит UA, форк добавляет `http2defaultUserAgent`,
//!   `h2_bundle.go:7365` + `httpcommon.EncodeHeaders` `didUA`-ветка);
//! * БЕЗ `content-length`: тело — pipe неизвестной длины
//!   (Go `ActualContentLength = -1` → `shouldSendReqContentLength`
//!   (`httpcommon.go:517-531`) → false).
//!
//! Тело — потоковые DATA-фреймы (оркл: `io.Pipe` без Content-Length);
//! `Close` → END_STREAM (паритет [`H2Stream`] `poll_shutdown`).
//!
//! Ответ: оркл `:status` НЕ проверяет (`h2.go`: результат `RoundTrip`
//! используется как есть). Отклонение: Aeris fail-closed при
//! `:status != 200` (прецедент [`aeris_gun`]).
//!
//! Реконнект: ветка реконнекта `h2Conn.Read` — МЁРТВЫЙ КОД на h2-пути:
//! форк никогда не устанавливает `Response.Close` в h2-ответах
//! (`h2_bundle.go handleResponse` ~9718: поле остаётся=false;
//! `Close = true` встречается только в HTTP/1.x-путях `transfer.go`).
//! Факт оркл: один PUT-стрим на коннект, после END_STREAM ответа
//! `Body.Read` возвращает EOF повторно. Здесь — то же поведение
//! (EOF → 0 байт; реконнект не выполняется).
//!
//! Порядок заголовков: h2-крейт кодирует псевдозаголовки в фиксированном
//! порядке (`:method`, `:scheme`, `:authority`, `:path` — `third_party/h2`
//! `frame/headers.rs` `Iter`); оркл — в порядке собственного перечисления
//! (`httpcommon.EncodeHeaders`: `:authority`, `:method`, `:path`,
//! `:scheme`). Порядок полей HPACK-блока не несёт семантической нагрузки
//! (серверы не зависят от порядка); паритет — СЕМАНТИЧЕСКИЙ (множество
//! полей + значения), что фиксируют оракул-векторы
//! `tests/h2_stream.rs`.
//!
//! SETTINGS-набор: стоковые дефолты h2 + push disabled (оркл-форк
//! Go-стека тоже запрещает push — `transport.go` форка; точная
//! сигнатура SETTINGS Go-форка — предмет частичной верности, не
//! wire-совместимости: серверу безразлично — прецедент среза I).
//!
//! TLS обязателен на поверхности Aeris (`tls: false`/h2c отклоняется на
//! connect-слое — прецедент vmess/vless-диспетчей); ALPN `["h2"]`
//! хардкод (оркл `streamTLSConn(isH2)`: `NextProtos = []string{"h2"}`,
//! нодный `alpn` игнорируется). SNI = `servername ?? хост узла` —
//! забота connect-слоя (оркл `streamTLSConn`: `Host` =
//! `SplitHostPort(addr).host`, переопределяется `ServerName`).
//!
//! # Flow control
//!
//! h2-дисциплина: после потребления DATA-фрейма приложение ОБЯЗАНО
//! выразить `release_capacity` (прецедент [`aeris_gun`]) — иначе окно
//! пира не восстанавливается и передача встаёт после исчерпания
//! стартового окна (65535).
//!
//! [`metacubex/http`]: https://github.com/metacubex/http
//! [`aeris_gun`]: ../aeris_gun/index.html

#![forbid(unsafe_code)]

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Значение `user-agent`, которое форк-стек добавляет автоматически
/// (оркл-запрос не содержит UA; `h2_bundle.go:7365`
/// `http2defaultUserAgent`). Паритет имитации — константа wire-уровня.
const DEFAULT_USER_AGENT: &str = "Go-http-client/2.0";

/// Явный `accept-encoding` оркл-запроса (`h2.go establishConn`).
const ACCEPT_ENCODING: &str = "identity";

/// Параметры h2-транспорта (паритет оркл `H2Config`: `Hosts`/`Path`).
///
/// Разбирает connect-слой (`h2-opts` узла); дефолт списка хостов
/// (`www.example.com` — кривая mihomo `Default()`) применяется там же,
/// здесь пустой список отклоняется (паритет ветки ошибки `establishConn`).
#[derive(Clone, Debug, Default)]
pub struct H2Config {
    /// Кандидаты `:authority` (оркл: случайный выбор на каждый стрим;
    /// здесь — один стрим на коннект, выбор при [`h2_connect`]).
    pub hosts: Vec<String>,
    /// `:path` (пустой → `/`).
    pub path: String,
}

/// Ошибки h2-транспорта. Диагностика несёт пути полей / коды статуса,
/// никогда — секреты (AGENTS §2).
#[derive(Debug)]
pub enum Error {
    /// Хендшейк h2 (обмен PREFACE/SETTINGS) не прошёл.
    Handshake(h2::Error),
    /// Ошибка h2-стрима/соединения в рантайме.
    H2(h2::Error),
    /// Неконфигурируемое состояние (пустой список хостов, невалидный
    /// `:authority`/`:path`).
    InvalidConfig(&'static str),
    /// Ответ с `:status` != 200 (отклонение от оркл — fail-closed).
    UnexpectedStatus(u16),
    /// Соединение завершено до конца стрима.
    ConnectionClosed,
    /// Отказ CSPRNG при случайном выборе `:authority`; fail-closed.
    Random,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(_) => write!(f, "h2: handshake failed"),
            Self::H2(_) => write!(f, "h2: stream error"),
            Self::InvalidConfig(what) => write!(f, "h2: invalid config: {what}"),
            Self::UnexpectedStatus(code) => write!(f, "h2: unexpected HTTP status {code}"),
            Self::ConnectionClosed => write!(f, "h2: connection closed"),
            Self::Random => write!(f, "h2: random authority selection failed (CSPRNG)"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Handshake(e) | Self::H2(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    fn into_io(self) -> std::io::Error {
        std::io::Error::other(self)
    }
}

/// Случайный выбор `:authority` из списка (оркл `randv2.IntN` —
/// распределение равновесное; CSPRNG aws-lc-rs, D-30). Смещение остатка
/// от деления 2^64 пренебрежимо для списков размера конфигурации
/// (прецедент `random_index` connect-слоя).
fn pick_host(hosts: &[String]) -> Result<String, Error> {
    debug_assert!(!hosts.is_empty());
    let mut bytes = [0u8; 8];
    // J (D-54): отказ CSPRNG недостижим в тестах (без unsafe не
    // внедряется); fail-closed через Error::Random.
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| Error::Random)?;
    let idx = u64::from_le_bytes(bytes) as usize % hosts.len();
    Ok(hosts[idx].clone())
}

/// `:path` оркл-семантики: пустой → `/` (Go `URL.RequestURI()`);
/// непустой — как есть (валидация wire-чистоты — на разборе
/// connect-слоя; здесь повторная проверка через парс URI в
/// [`h2_connect`]).
fn resolve_path(path: &str) -> &str {
    if path.is_empty() { "/" } else { path }
}

/// Дуплекс-стрим h2-транспорта поверх одного PUT-стрима (паритет оркл
/// `h2Conn`: `Read`/`Write`/`Close`; дедлайны — забота вызывающей
/// стороны, как и в рантайме Aeris).
///
/// h2-соединение драйвится инлайн: каждый `poll_*` дополнительно
/// продвигает [`h2::client::Connection`] (обработка WINDOW_UPDATE/
/// фреймов), поэтому стрим не требует фоновой задачи и `'static`
/// (прецедент `aeris_gun::GunStream`).
pub struct H2Stream<S> {
    send: h2::SendStream<Bytes>,
    /// Отложенная голова ответа (оркл `RoundTrip` ждёт заголовки;
    /// статус проверяется лениво на первом `Read` — fail-closed).
    head: Option<h2::client::ResponseFuture>,
    /// Тело ответа после проверки заголовка.
    recv: Option<h2::RecvStream>,
    connection: h2::client::Connection<S>,
    connection_done: bool,
    /// Ошибка завершения соединения (для диагностики последующих
    /// операций; `None` — чистое завершение).
    connection_err: Option<h2::Error>,
    /// Непотреблённый остаток DATA-фрейма (частичный `Read`).
    pending: Vec<u8>,
}

// Ручной Debug: derive потребовал бы `S: Debug`, а
// `h2::client::Connection<S>: Debug` тянет за собой
// `S: AsyncRead + AsyncWrite` — печатаем только состояние стрима.
impl<S> fmt::Debug for H2Stream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2Stream")
            .field("connection_done", &self.connection_done)
            .field("pending_len", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> H2Stream<S> {
    /// Продвинуть h2-соединение на один poll (инлайн-драйв).
    /// `true` — соединение завершено.
    fn drive_connection(&mut self, cx: &mut Context<'_>) -> bool {
        if self.connection_done {
            return true;
        }
        match Pin::new(&mut self.connection).poll(cx) {
            Poll::Ready(Ok(())) => {
                self.connection_done = true;
                true
            }
            Poll::Ready(Err(err)) => {
                self.connection_done = true;
                self.connection_err = Some(err);
                true
            }
            Poll::Pending => false,
        }
    }

    /// Ошибка (fail-closed) для операций после завершения соединения:
    /// сохранённая ошибка h2-слоя, либо чистое завершение.
    fn closed_error(&mut self) -> Error {
        match self.connection_err.take() {
            Some(err) => Error::H2(err),
            None => Error::ConnectionClosed,
        }
    }

    /// Дождаться головы ответа (ленивая фаза первого `Read`) и проверить
    /// статус (fail-closed; отклонение от оркл, который `:status` не
    /// сверяет).
    fn poll_head(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let Some(head) = self.head.as_mut() else {
            // Заголовок уже обработан.
            return Poll::Ready(Ok(()));
        };
        match Pin::new(head).poll(cx) {
            Poll::Ready(Ok(response)) => {
                let status = response.status().as_u16();
                if status != 200 {
                    return Poll::Ready(Err(Error::UnexpectedStatus(status)));
                }
                self.recv = Some(response.into_body());
                self.head = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.head = None;
                Poll::Ready(Err(Error::H2(err)))
            }
            Poll::Pending => {
                if self.drive_connection(cx) {
                    // Соединение умерло до головы — fail-closed.
                    Poll::Ready(Err(self.closed_error()))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    /// Выгрузить накопленный остаток DATA в `buf` (частичная выгрузка
    /// допустима — паритет `h2Conn.Read`/`res.Body.Read`).
    fn drain_pending(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let n = self.pending.len().min(buf.remaining());
        buf.put_slice(&self.pending[..n]);
        self.pending.drain(..n);
        true
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for H2Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Нулевая ёмкость буфера — валидный холостой read (прецедент
        // RawStream/GunStream, срезы H/I); состояние не трогаем.
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 1. Ленивая голова ответа (оркл `RoundTrip` на первом
        //    Read; статус проверяется — fail-closed).
        match this.poll_head(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into_io())),
            Poll::Pending => return Poll::Pending,
        }
        // 2. Наполнение buf: остаток DATA → чтение следующих DATA-фреймов
        //    (инлайн-драйв соединения).
        loop {
            if this.drain_pending(buf) {
                return Poll::Ready(Ok(()));
            }
            let Some(recv) = this.recv.as_mut() else {
                // J-class defensive: `poll_head` above either resolves the
                // head (which sets `recv`) or returns an error, and the
                // initial state always carries a head - so `recv == None`
                // here is unreachable through the public surface. Fail
                // closed anyway.
                return Poll::Ready(Err(this.closed_error().into_io()));
            };
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    // h2-дисциплина flow control: явный возврат ёмкости
                    // после потребления фрейма (прецедент GunStream) —
                    // иначе окно пира не восстанавливается.
                    let len = chunk.len();
                    this.pending.extend_from_slice(&chunk);
                    if let Err(err) = recv.flow_control().release_capacity(len) {
                        // J-class defensive: releasing exactly the length
                        // of the chunk just received cannot overflow the
                        // capacity accounting (the chunk was accounted
                        // when received). Fail closed anyway.
                        return Poll::Ready(Err(Error::H2(err).into_io()));
                    }
                    // Цикл: выгрузим накопленное выше.
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(Error::H2(err).into_io()));
                }
                Poll::Ready(None) => {
                    // EOF стрима (END_STREAM сервера): оркл-семантика —
                    // `Body.Read` возвращает EOF; реконнекта у оркл нет
                    // (ветка мертва — см. модульный док). 0 байт = EOF.
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if this.drive_connection(cx) {
                        // Соединение завершено, но poll_data ещё
                        // Pending — недостижимое состояние; fail-closed.
                        return Poll::Ready(Err(this.closed_error().into_io()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for H2Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.connection_done {
            return Poll::Ready(Err(this.closed_error().into_io()));
        }
        // Оркл `h2Conn.Write`: запись в pipe (неограниченная буферизация
        // h2-слоя); флеш — инлайн-драйвом соединения (гарантий
        // wire-флеша у оркл нет — паритет).
        match this.send.send_data(Bytes::copy_from_slice(buf), false) {
            Ok(()) => {}
            Err(err) => {
                // J-class: the `connection_done` re-check is belt-and-
                // braces - nothing between the early return above and
                // here can set the flag - so the closed_error arm is
                // unreachable today; kept so a future refactor that moves
                // the check still reports the closed-state error rather
                // than a raw h2 error.
                let mapped = if this.connection_done {
                    this.closed_error()
                } else {
                    Error::H2(err)
                };
                return Poll::Ready(Err(mapped.into_io()));
            }
        }
        // Best-effort флеш (один прогон драйва; паритет pipe-буферизации
        // оркл).
        this.drive_connection(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.drive_connection(cx);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Полу-закрытие: END_STREAM на пустом DATA (оркл `Close`:
        // `pwriter.Close()` → EOF pipe → конец запроса).
        if !this.connection_done {
            let _ = this.send.send_data(Bytes::new(), true);
            this.drive_connection(cx);
        }
        Poll::Ready(Ok(()))
    }
}

/// Установить h2-соединение: h2-хендшейк + PUT-голова запроса (паритет
/// оркл `StreamH2Conn` + `h2Conn.establishConn`).
///
/// Заголовок ответа НЕ ожидается здесь (ленивая фаза статуса на первом
/// [`AsyncRead`] — прецедент `aeris_gun::gun_connect`). Ошибки
/// хендшейка/постановки запроса/конфигурации — немедленные.
///
/// `config.hosts` обязан быть непустым (пустой список — отклонение,
/// паритет ветки ошибки `establishConn`; дефолт `www.example.com` —
/// забота connect-слоя, кривая mihomo `Default()`).
pub async fn h2_connect<S>(stream: S, config: &H2Config) -> Result<H2Stream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Fail-closed: пустой список хостов — неопределённое поведение оркл
    // (ветка `errors.New("hosts is empty")`); дефолт применяется
    // connect-слоем.
    if config.hosts.is_empty() {
        return Err(Error::InvalidConfig("hosts (:authority) must not be empty"));
    }
    // :authority — случайный элемент списка (оркл randv2.IntN).
    // J (D-54): ошибка pick_host — только отказ CSPRNG (см. выше);
    // ветка защитная.
    let host = pick_host(&config.hosts)?;
    // Валидный URI (повторная wire-проверка поверх разбора connect-слоя).
    let uri = http::uri::Builder::new()
        .scheme(http::uri::Scheme::HTTPS)
        .authority(
            host.parse::<http::uri::Authority>()
                .map_err(|_| Error::InvalidConfig("host (:authority)"))?,
        )
        .path_and_query(
            resolve_path(&config.path)
                .parse::<http::uri::PathAndQuery>()
                .map_err(|_| Error::InvalidConfig("path"))?,
        )
        // J-class defensive: scheme + authority + path_and_query are all
        // set and individually validated above, so `build` cannot fail.
        .build()
        .map_err(|_| Error::InvalidConfig("request uri"))?;

    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static(ACCEPT_ENCODING),
    );
    headers.insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_static(DEFAULT_USER_AGENT),
    );
    // Content-Length НЕ ставится: оркл-тело — pipe неизвестной длины
    // (Go ActualContentLength = -1 → заголовок не отправляется).

    // SETTINGS-набор: стоковые дефолты h2 + push disabled (оркл-форк
    // Go-стека push не использует; см. модульный док).
    let mut builder = h2::client::Builder::new();
    builder.enable_push(false);
    let (mut send_request, connection) =
        builder.handshake(stream).await.map_err(Error::Handshake)?;

    // PUT-запрос (оркл `h2.go establishConn`: Method PUT + заголовки
    // выше; тело потоковое — end_of_stream = false).
    // J-class defensive: method + uri are set and the uri passed the
    // `build` validation above, so the request builder cannot fail.
    let mut request = http::Request::builder()
        .method(http::Method::PUT)
        .uri(uri)
        .body(())
        .map_err(|_| Error::InvalidConfig("request"))?;
    *request.headers_mut() = headers;

    // J (D-54): send_request сразу после успешного хендшейка не
    // отбрасывает — ветка защитная (fail-closed).
    let (head, send) = send_request
        .send_request(request, false)
        .map_err(Error::H2)?;

    Ok(H2Stream {
        send,
        head: Some(head),
        recv: None,
        connection,
        connection_done: false,
        connection_err: None,
        pending: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_path_parity() {
        // Пустой путь → `/` (оркл: Go URL.RequestURI()).
        assert_eq!(resolve_path(""), "/");
        // Непустой — как есть (валидация wire-чистоты — на разборе).
        assert_eq!(resolve_path("/tunnel"), "/tunnel");
        assert_eq!(resolve_path("/a/b?c=d"), "/a/b?c=d");
    }

    #[test]
    fn h2_config_default_is_empty_hosts() {
        // Default крейта: пустой список (дефолт www.example.com —
        // забота connect-слоя; здесь пустой список отклоняется).
        let config = H2Config::default();
        assert!(config.hosts.is_empty());
        assert!(config.path.is_empty());
    }

    #[test]
    fn pick_host_within_bounds() {
        let hosts: Vec<String> = (0..8).map(|i| format!("h{i}.invalid")).collect();
        for _ in 0..256 {
            let picked = pick_host(&hosts).unwrap();
            assert!(hosts.contains(&picked), "picked {picked} outside hosts");
        }
    }

    #[test]
    fn pick_host_covers_all_hosts() {
        // Статистика распределения (быстро, без серверов): 4096 выборк
        // из 4 хостов — все кандидаты должны попасться (вероятность
        // пропуска ~ 4×(3/4)^4096 ≈ 0) и каждая выборка ≥ 100 раз
        // (ожидание 1024; хвосты биномиального распределения не
        // достают порога).
        let hosts: Vec<String> = (0..4).map(|i| format!("h{i}.invalid")).collect();
        let mut counts = [0usize; 4];
        for _ in 0..4096 {
            let picked = pick_host(&hosts).unwrap();
            let idx = hosts.iter().position(|h| *h == picked).unwrap();
            counts[idx] += 1;
        }
        for (host, count) in hosts.iter().zip(counts) {
            assert!(count >= 100, "{host} выбран только {count} раз: {counts:?}");
        }
    }

    #[test]
    fn pick_host_single_is_deterministic() {
        let hosts = vec!["only.invalid".to_owned()];
        for _ in 0..16 {
            assert_eq!(pick_host(&hosts).unwrap(), "only.invalid");
        }
    }

    #[test]
    fn error_display_and_source() {
        use std::error::Error as _;
        // Display не раскрывает секреты (только пути/коды).
        let err = Error::UnexpectedStatus(404);
        assert_eq!(err.to_string(), "h2: unexpected HTTP status 404");
        assert!(err.source().is_none());
        assert!(Error::InvalidConfig("path").to_string().contains("path"));
        assert!(
            Error::ConnectionClosed
                .to_string()
                .contains("connection closed")
        );
        assert!(Error::Random.to_string().contains("CSPRNG"));
    }

    /// Поток с всегда отказывающей ЗАПИСЬЮ — гонит h2-хендшейк в ветку
    /// ошибки: клиентский хендшейк ленив (единственный I/O на нём —
    /// запись префикса `bind_connection`), серверы и сокеты не нужны
    /// (D-54 батч 3 срез 1).
    struct FailingWrite;

    impl AsyncRead for FailingWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "probe",
            )))
        }
    }

    impl AsyncWrite for FailingWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "probe",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Отказ хендшейка → `Error::Handshake`; Display-ветка и `source()`
    /// (цепочка к h2-ошибке) — D-54 батч 3 срез 1.
    #[tokio::test]
    async fn handshake_failure_maps_and_displays() {
        use std::error::Error as _;
        let config = H2Config {
            hosts: vec!["probe.invalid".to_owned()],
            path: String::new(),
        };
        let err = h2_connect(FailingWrite, &config).await.unwrap_err();
        assert!(matches!(err, Error::Handshake(_)), "получено: {err:?}");
        assert_eq!(err.to_string(), "h2: handshake failed");
        assert!(err.source().is_some(), "h2-ошибка должна цепочиться");
    }

    /// Невалидный `:authority` отклоняется до хендшейка (повторная
    /// wire-проверка; D-54 батч 3 срез 1). Единственный хост в списке —
    /// выбор детерминирован; кандидаты — запрещанные символы URI.
    #[tokio::test]
    async fn invalid_authority_rejected() {
        for host in ["host with space", "host\u{1}x"] {
            let config = H2Config {
                hosts: vec![host.to_owned()],
                path: String::new(),
            };
            let err = h2_connect(FailingWrite, &config).await.unwrap_err();
            assert!(
                matches!(&err, Error::InvalidConfig(what) if *what == "host (:authority)"),
                "{host:?}: получено {err:?}"
            );
        }
    }

    /// Невалидный `:path` отклоняется до хендшейка (повторная
    /// wire-проверка; D-54 батч 3 срез 1).
    #[tokio::test]
    async fn invalid_path_rejected() {
        for path in ["/bad\u{0}path", "/bad\u{1}path"] {
            let config = H2Config {
                hosts: vec!["probe.invalid".to_owned()],
                path: path.to_owned(),
            };
            let err = h2_connect(FailingWrite, &config).await.unwrap_err();
            assert!(
                matches!(&err, Error::InvalidConfig(what) if *what == "path"),
                "{path:?}: получено {err:?}"
            );
        }
    }

    /// Контракт проб-заглушки `FailingWrite`: хендшейк-тесты достигают
    /// только записи, но остальная поверхность трейта закреплена здесь
    /// — чтение отказывает `ConnectionReset`, flush/shutdown — `Ok(())`
    /// (D-54 батч 3 срез 1).
    #[test]
    fn failing_write_probe_contract() {
        // Пустой waker: стабы контекст не используют (Rust 1.85+).
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

        let mut io = FailingWrite;
        let mut buf = [0u8; 4];
        let mut rb = tokio::io::ReadBuf::new(&mut buf);
        assert!(
            matches!(
                Pin::new(&mut io).poll_read(&mut cx, &mut rb),
                Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset
            ),
            "чтение проб-заглушки должно отказывать"
        );
        assert!(matches!(
            Pin::new(&mut io).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut io).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}
