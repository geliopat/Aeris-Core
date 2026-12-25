//! Plain HTTP transport — Mihomo `StreamHTTPConn` semantics (P2 срез H).
//!
//! Транспортная обёртка поверх уже установленного TCP+TLS-стрима для
//! `network: http` (VLESS/VMess): **не** WebSocket-фрейминг, а «первый Write =
//! полный HTTP-запрос, далее сырые байты; первый Read пропускает status line +
//! MIME-заголовки ответа». Чистая комната по D-26: наблюдение mihomo
//! `transport/vmess/http.go` @ `af0c8cd6` + форк `metacubex/http`
//! `Request.Write` (`request.go`/`transfer.go`/`header.go` v0.1.8).
//!
//! # Wire-формат первого запроса (побайтовый паритет с оркл-чеком)
//!
//! ```text
//! {method} {path} HTTP/1.1\r\n      # method: пустой → GET (valueOrDefault)
//! Host: {host}\r\n                  # хост узла ИЛИ случайное значение
//!                                   # headers["Host"] (ЛИТЕРАЛЬНЫЙ ключ —
//!                                   # http.go ищет до канониклизации)
//! User-Agent: {ua}\r\n              # дефолт Go-http-client/1.1; пустое
//!                                   # переопределение → заголовок опущен
//! Content-Length: {n}\r\n           # n = длина первого Write; пустое тело
//!                                   # → outgoingLength()=-1 → заголовок
//!                                   # отсутствует (см. ниже)
//! {Key}: {value}\r\n ...            # остаток: канонические ключи, байтовая
//!                                   # сортировка, controlled-ключи исключены
//! \r\n                              # терминатор (одна пустая строка)
//! {bytes первого Write}             # тело
//! ```
//!
//! Порядок слотов — паритет с Go `Request.Write`: start-line → `Host` →
//! `User-Agent` → transfer-заголовки (`writeHeader`) → `writeSubset` →
//! `\r\n` → тело. Ключи батча канониклизуются (`Header.Set` →
//! `textproto.CanonicalMIMEHeaderKey`) и сортируются по ним
//! (`sortedKeyValues`); controlled-ключи (`Host`, `User-Agent`,
//! `Content-Length`, `Transfer-Encoding`, `Trailer` — `reqWriteExcludeHeader`)
//! исключены. Канониклизация/валидация — в `crate` (разбор спека и
//! `resolve_http_params`); этот модуль собирает байты из уже разрешённых
//! параметров.
//!
//! # Content-Length и пустое тело (edge-кейс)
//!
//! `http.go` всегда передаёт непустой-читалку тела (`io.NopCloser`), поэтому
//! `outgoingLength()` при `len(body) == 0` возвращает **-1** (не 0):
//! `shouldSendContentLength` ложен при любой метод-группе, `Transfer-Encoding`
//! не выставляется (пробное чтение пустого тела пусто → не chunked). Итог:
//! первый пустой Write → запрос без `Content-Length` и без тела. Это
//! патологический путь (первый Write сессии протокола — всегда непустой
//! заголовок запроса VLESS/VMess); для него нет паритетного chunked-кейса Go
//! (документированное отклонение).
//!
//! # Чтение ответа
//!
//! Первый Read пропускает status line + заголовки (паритет с Go
//! `textproto.Reader.ReadLine` + `ReadMIMEHeader`), «хвост» байтов после
//! `\r\n\r\n` становится началом потока данных. **Строже Go (fail-closed)**:
//! формат status line (`HTTP/1.x NNN [reason]`) и наличие `:` в каждой
//! заголовочной строке проверяются явно (Go `textproto` мягче); код статуса
//! НЕ проверяется (паритет: `http.go` его не смотрит).
//!
//! # Отклонения (задокументированы)
//!
//! * Путь/метод/Host: управляющие байты и пробелы отклоняются явной ошибкой
//!   на разборе (строго чем Go: `writeSubset`/`ValidHostHeader` молча
//!   санитизируют/обнуляют).
//! * `?` в пути отправляется как есть (готовый request-target); Go
//!   `url.URL{Path: …}.RequestURI()` экранирует `?` в `%3F` (курёзность
//!   mihomo) — Aeris трактует путь как готовый request-target (паритет с
//!   WS-транспортом).
//! * Путь обязан начинаться с `/` (иначе start-line невалиден; Go отправил
//!   бы битую строку — Aeris отклоняет на разборе).
//! * Значения заголовков: управляющие байты отклоняются (Go санитизирует
//!   newline→space + `TrimString`); пробелы по краям значения сохраняются
//!   (косметика, как в WS-хендшейке).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `User-Agent` по умолчанию (Go `metacubex/http` `defaultUserAgent` —
/// значение на проводе, когда `http-opts.headers` его не переопределяет;
/// паритет с WS-хендшейком, `aeris-websocket/src/handshake.rs`).
pub(crate) const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";

/// Размер чанка чтения ответа.
const READ_CHUNK: usize = 8192;

/// Разделитель конца HTTP-заголовков.
const HEADER_END: &[u8] = b"\r\n\r\n";

/// Разрешённые (на каждое соединение) параметры первого HTTP-запроса.
///
/// Строит слой подключения (`crate::resolve_http_params`) из спека узла:
/// случайный выбор (путь/хост/значения заголовков) уже сделан, батч ключей
/// каноникализован и отсортирован, вся wire-валидация пройдена — поток
/// собирает только байты и не отказывает на валидации.
#[derive(Clone, Debug)]
pub struct ResolvedHttpParams {
    /// Метод запроса (пустой уже приведён к `GET`).
    pub method: String,
    /// Значение заголовка `Host` (хост узла или кастомный `Host`).
    pub host: String,
    /// Request-target (путь [+ query]); гарантированно начинается с `/`.
    pub path: String,
    /// Значение `User-Agent`; `None` — заголовок опускается (пустое
    /// переопределение, семантика Go `request.Write`).
    pub user_agent: Option<String>,
    /// Остальные заголовки: канонические ключи, байтовая сортировка,
    /// controlled-ключи исключены (паритет `writeSubset`).
    pub headers: Vec<(String, String)>,
}

/// Write-машина: первый Write = полный HTTP-запрос, далее сырые байты.
enum WriteState {
    /// Первый Write ещё не собран.
    Fresh,
    /// Собранный `запрос + первый чанк` выталкивается в нижележащий стрим
    /// (данные могут не помещаться в send-buffer → состояние переживает
    /// `Pending`).
    Sending { buf: Vec<u8>, pos: usize },
    /// Запрос отправлен: сырой passthrough.
    Done,
}

/// Read-машина: первый Read пропускает status line + заголовки ответа.
enum ReadState {
    /// Накапливаем байты ответа до `\r\n\r\n`.
    Headers(Vec<u8>),
    /// Отдаём байты, пришедшие вместе с заголовками («хвост»).
    Draining { buf: Vec<u8>, pos: usize },
    /// Сырой passthrough.
    Raw,
}

/// Дуплекс-поток plain-HTTP-транспорта поверх установленного стрима `S`
/// (обычно TCP+TLS). Generic-поток: сессии протокола (VLESS/VMess) принимают
/// его без изменений ([`tokio::io::AsyncRead`] / [`AsyncWrite`] делегируются,
/// `Unpin` автоматически при `S: Unpin`).
///
/// Жизненный цикл: запрос отправляется лениво (первый Write), заголовки
/// ответа пропускаются лениво (первый Read) — как в Go `httpConn`
/// (`whandshake` / `reader`).
pub struct PlainHttpStream<S> {
    inner: S,
    params: ResolvedHttpParams,
    write_state: WriteState,
    read_state: ReadState,
}

impl<S> PlainHttpStream<S> {
    /// Создать поток поверх `inner` с разрешёнными параметрами запроса.
    pub fn new(inner: S, params: ResolvedHttpParams) -> Self {
        Self {
            inner,
            params,
            write_state: WriteState::Fresh,
            read_state: ReadState::Headers(Vec::new()),
        }
    }

    /// Borrow the inner stream (для владения/диагностики).
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PlainHttpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            // Снимаем состояние из структуры, чтобы свободно заимствовать
            // `inner` (непересекающиеся заимствования полей).
            let state = std::mem::replace(&mut this.write_state, WriteState::Done);
            match state {
                WriteState::Fresh => {
                    let mut req = Vec::with_capacity(256 + buf.len());
                    build_request(&this.params, buf, &mut req);
                    this.write_state = WriteState::Sending { buf: req, pos: 0 };
                    // Следующая итерация: выталкиваем собранный буфер.
                }
                WriteState::Sending {
                    buf: pending,
                    mut pos,
                } => {
                    let outcome = Pin::new(&mut this.inner).poll_write(cx, &pending[pos..]);
                    match outcome {
                        Poll::Ready(Ok(n)) => {
                            if n == 0 {
                                // Токio: Ok(0) = «было бы блокировать».
                                this.write_state = WriteState::Sending { buf: pending, pos };
                                return Poll::Pending;
                            }
                            pos += n;
                            if pos >= pending.len() {
                                this.write_state = WriteState::Done;
                                // poll_write потребляет весь `buf` вызывающего.
                                return Poll::Ready(Ok(buf.len()));
                            }
                            this.write_state = WriteState::Sending { buf: pending, pos };
                            // Продолжаем выталкивание (цикл).
                        }
                        Poll::Ready(Err(err)) => {
                            this.write_state = WriteState::Sending { buf: pending, pos };
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => {
                            this.write_state = WriteState::Sending { buf: pending, pos };
                            return Poll::Pending;
                        }
                    }
                }
                WriteState::Done => {
                    this.write_state = WriteState::Done;
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PlainHttpStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let state = std::mem::replace(&mut this.read_state, ReadState::Raw);
            match state {
                ReadState::Raw => {
                    this.read_state = ReadState::Raw;
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadState::Draining {
                    buf: leftover,
                    mut pos,
                } => {
                    if pos >= leftover.len() {
                        // J (D-54 б4): защитный страж — `Draining`
                        // создаётся только с непустым хвостом и pos=0
                        // (288-291) и исчерпанный хвост переводит в `Raw`
                        // (269-270), поэтому повторный вход с
                        // `pos >= len` недостижим по конструкции;
                        // ветка — дешёвая проверка инварианта.
                        this.read_state = ReadState::Raw;
                        continue;
                    }
                    let take = {
                        let unfilled = buf.initialize_unfilled();
                        let take = (leftover.len() - pos).min(unfilled.len());
                        unfilled[..take].copy_from_slice(&leftover[pos..pos + take]);
                        take
                    };
                    if take == 0 {
                        // У вызывающего нет ёмкости — валидный холостой read
                        // (состояние сохраняется, «хвост» не теряется).
                        this.read_state = ReadState::Draining { buf: leftover, pos };
                        return Poll::Ready(Ok(()));
                    }
                    buf.advance(take);
                    pos += take;
                    if pos >= leftover.len() {
                        this.read_state = ReadState::Raw;
                    } else {
                        this.read_state = ReadState::Draining { buf: leftover, pos };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Headers(mut acc) => {
                    // Найден конец заголовков? → валидация + переход.
                    if let Some(end) = find_header_end(&acc) {
                        let head = &acc[..end - HEADER_END.len()];
                        let leftover = acc[end..].to_vec();
                        if let Err(err) = parse_response_head(head) {
                            this.read_state = ReadState::Headers(acc);
                            return Poll::Ready(Err(err));
                        }
                        this.read_state = if leftover.is_empty() {
                            ReadState::Raw
                        } else {
                            ReadState::Draining {
                                buf: leftover,
                                pos: 0,
                            }
                        };
                        continue;
                    }
                    // Needed more bytes: читаем чанк из нижележащего стрима.
                    let mut scratch = [0u8; READ_CHUNK];
                    let mut read_buf = ReadBuf::new(&mut scratch);
                    let outcome = Pin::new(&mut this.inner).poll_read(cx, &mut read_buf);
                    match outcome {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                // EOF до конца заголовков — пир закрыл
                                // соединение (fail-closed).
                                this.read_state = ReadState::Headers(acc);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "plain http: connection closed before response headers completed",
                                )));
                            }
                            acc.extend_from_slice(read_buf.filled());
                            this.read_state = ReadState::Headers(acc);
                            // Цикл: снова ищем терминатор.
                        }
                        Poll::Ready(Err(err)) => {
                            this.read_state = ReadState::Headers(acc);
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => {
                            this.read_state = ReadState::Headers(acc);
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }
}

/// Собрать первый запрос: start-line → Host → User-Agent → Content-Length →
/// отсортированный батч → пустая строка → байты тела. Порядок слотов —
/// паритет с Go `metacubex/http` `Request.Write` (см. шапку модуля).
fn build_request(params: &ResolvedHttpParams, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(params.method.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(params.path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(params.host.as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some(ua) = &params.user_agent {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(ua.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    // Content-Length: тело непустое → явная длина (паритет:
    // `shouldSendContentLength` ложен при CL<=0, где CL = outgoingLength =
    // -1 для пустого тела с непустой-читалкой).
    if !body.is_empty() {
        out.extend_from_slice(b"Content-Length: ");
        out.extend_from_slice(body.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for (key, value) in &params.headers {
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    // Терминатор: одна пустая строка (паритет с `io.WriteString(w, "\r\n")`).
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
}

/// Найти позицию **после** `\r\n\r\n` в `buf`, либо `None`.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(HEADER_END.len())
        .position(|w| w == HEADER_END)
        .map(|p| p + HEADER_END.len())
}

/// Провалидировать голову ответа: status line `HTTP/1.x NNN [reason]` +
/// заголовочные строки с `:` (терминатор вызывающим уже отсечён). Строже Go
/// `textproto` (явная валидация вместо мягкого разбора); код статуса не
/// проверяется (паритет: `http.go` его не смотрит).
fn parse_response_head(head: &[u8]) -> Result<(), io::Error> {
    let invalid = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("plain http: invalid response {what}"),
        )
    };
    let text = std::str::from_utf8(head).map_err(|_| invalid("headers are not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| invalid("status line is empty"))?;
    let mut parts = status.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| invalid("status line is empty"))?;
    if !proto.starts_with("HTTP/") {
        return Err(invalid("status line does not start with HTTP/"));
    }
    let code = parts
        .next()
        .ok_or_else(|| invalid("status line has no status code"))?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("status code is not three digits"));
    }
    for line in lines {
        if !line.contains(':') {
            return Err(invalid("header line has no colon"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::task::Waker;

    use super::*;

    // --- mock-стримы -------------------------------------------------------

    /// Sink: все записи в Vec.
    #[derive(Default)]
    struct VecSink(Vec<u8>);

    impl AsyncWrite for VecSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Source: заданные байты порциями (по `chunk` за poll_read).
    struct ChunkedSource {
        data: Vec<u8>,
        pos: usize,
        chunk: usize,
    }

    impl ChunkedSource {
        fn new(data: &[u8], chunk: usize) -> Self {
            Self {
                data: data.to_vec(),
                pos: 0,
                chunk,
            }
        }
    }

    impl AsyncRead for ChunkedSource {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pos >= this.data.len() {
                return Poll::Ready(Ok(())); // EOF
            }
            let take = (this.data.len() - this.pos)
                .min(this.chunk)
                .min(buf.remaining());
            buf.put_slice(&this.data[this.pos..this.pos + take]);
            this.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    fn params() -> ResolvedHttpParams {
        ResolvedHttpParams {
            method: "GET".to_owned(),
            host: "node.example".to_owned(),
            path: "/ray".to_owned(),
            user_agent: Some(DEFAULT_USER_AGENT.to_owned()),
            headers: vec![
                ("Accept".to_owned(), "*/*".to_owned()),
                ("X-Custom".to_owned(), "v".to_owned()),
            ],
        }
    }

    #[tokio::test]
    async fn first_request_byte_layout() {
        // Побайтовый паритет с Go Request.Write: start-line → Host → UA →
        // Content-Length → батч (сортировка) → пустая строка → тело.
        let mut sink = VecSink::default();
        let mut stream = PlainHttpStream::new(&mut sink, params());
        let n = tokio::io::AsyncWriteExt::write(&mut stream, b"BODY")
            .await
            .unwrap();
        assert_eq!(n, 4);
        let expected = "GET /ray HTTP/1.1\r\n\
                        Host: node.example\r\n\
                        User-Agent: Go-http-client/1.1\r\n\
                        Content-Length: 4\r\n\
                        Accept: */*\r\n\
                        X-Custom: v\r\n\
                        \r\n\
                        BODY";
        assert_eq!(String::from_utf8(sink.0.clone()).unwrap(), expected);
    }

    #[tokio::test]
    async fn subsequent_writes_are_raw() {
        let mut sink = VecSink::default();
        let mut stream = PlainHttpStream::new(&mut sink, params());
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"REQ")
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"RAW1")
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"RAW2")
            .await
            .unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        // После первого запроса — только сырые байты (никаких заголовков).
        assert!(out.ends_with("REQRAW1RAW2"));
        assert_eq!(out.matches("GET ").count(), 1);
        assert_eq!(out.matches("Host:").count(), 1);
    }

    #[tokio::test]
    async fn empty_first_write_has_no_content_length() {
        // outgoingLength()=-1 для пустого тела → без Content-Length и без
        // тела (патологический путь, задокументированное отклонение).
        let mut sink = VecSink::default();
        let mut stream = PlainHttpStream::new(&mut sink, params());
        let n = tokio::io::AsyncWriteExt::write(&mut stream, b"")
            .await
            .unwrap();
        assert_eq!(n, 0);
        // Состояние: запрос «отправлен», следующий write — сырой.
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"X")
            .await
            .unwrap();
        drop(stream); // конец мутабельного заимствования sink.
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(!out.contains("Content-Length"));
        assert!(out.ends_with("\r\n\r\nX"));
    }

    #[tokio::test]
    async fn read_skips_response_head() {
        // HEAD + тело одним чанком: данные отдаются сразу.
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nBODYDATA", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 32];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"BODYDATA");
    }

    #[tokio::test]
    async fn read_head_across_chunks_with_leftover() {
        // Заголовки разбиты на мелкие чанки; «хвост» (BODY) приходит в том
        // же чанке, что и терминатор → Draining → Raw.
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\nA: 1\r\n\r\nBODY", 5);
        let mut stream = PlainHttpStream::new(source, params());
        let mut out = Vec::new();
        let mut buf = [0u8; 4];
        while out.len() < 4 {
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();
            assert!(n > 0);
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"BODY");
        // Следующий read — EOF (источник исчерпан), сырой режим.
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn read_raw_after_head() {
        // Заголовки точно до терминатора (хвост не приходит в том же
        // чанке: chunk=19 = длина головы) → переход в Raw; следующий
        // read — сырые данные источника (AsyncReadExt::read лупит до
        // непустого результата).
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\n\r\nSTREAMED", 19);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 32];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"STREAMED");
    }

    #[tokio::test]
    async fn malformed_status_line_rejected() {
        let heads: [&[u8]; 4] = [
            b"gARBAGE\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 xx\r\n\r\n",
            b"HTTP/1.1 12345\r\n\r\n",
        ];
        for head in heads {
            let source = ChunkedSource::new(head, 64);
            let mut stream = PlainHttpStream::new(source, params());
            let mut buf = [0u8; 8];
            let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "head={head:?}");
        }
    }

    #[tokio::test]
    async fn header_line_without_colon_rejected() {
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\nbroken line\r\n\r\n", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 8];
        let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn eof_before_headers_rejected() {
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\npartial", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 8];
        let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn valid_non_2xx_status_accepted() {
        // Паритет: http.go не проверяет код статуса — валидный формат
        // проходит (не 2xx тоже).
        let source = ChunkedSource::new(b"HTTP/1.1 404 Not Found\r\n\r\nX", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 8];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"X");
    }

    #[test]
    fn stream_is_unpin_and_delegates() {
        // Статическая проверка: PlainHttpStream<TcpStreamHandle>-подобный
        // стрим — Unpin (требуется сессиями протокола).
        fn assert_unpin<T: Unpin>() {}
        assert_unpin::<PlainHttpStream<VecSink>>();
        assert_unpin::<PlainHttpStream<ChunkedSource>>();
    }

    #[test]
    fn find_header_end_locates_terminator() {
        assert_eq!(find_header_end(b"HTTP/1.1 200\r\n\r\ndata"), Some(16));
        assert_eq!(find_header_end(b"partial\r\n"), None);
    }

    // --- D-54 б4: покрытие веток выталкивания/чтения ------------------------
    // (Векер ручных poll — `Waker::noop()`: моки-стримы отвечают Ready
    // сразу; Pending-моки не пробуждают — проверяется состояние, а не
    // планировщик.)

    /// Sink: пока `release == false` — `Ok(0)` («было бы блокировать»,
    /// семантика tokio); после — пишет всё. `Rc<Cell<..>>` — доступ к
    /// гейту, пока стрим держит `&mut sink` (тест однопоточный).
    struct GatedOkZeroSink {
        written: Vec<u8>,
        release: Rc<Cell<bool>>,
    }

    impl AsyncWrite for GatedOkZeroSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.release.get() {
                return Poll::Ready(Ok(0));
            }
            this.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_ok_zero_is_pending_and_state_survives() {
        // Ветка `Ok(0)` → `Poll::Pending` с сохранением `Sending{pos}`:
        // после разблокировки повторный poll дописывает тот же буфер.
        let release = Rc::new(Cell::new(false));
        let mut sink = GatedOkZeroSink {
            written: Vec::new(),
            release: release.clone(),
        };
        let mut stream = PlainHttpStream::new(&mut sink, params());
        let mut cx = Context::from_waker(Waker::noop());
        let mut pin = Pin::new(&mut stream);
        assert!(pin.as_mut().poll_write(&mut cx, b"BODY").is_pending());
        // Состояние `Sending` сохранено (pos=0): разблокируем и продолжаем.
        release.set(true);
        let out = pin.as_mut().poll_write(&mut cx, b"BODY");
        let n = match out {
            Poll::Ready(res) => res.expect("write ok"),
            Poll::Pending => panic!("expected ready poll after release"),
        };
        assert_eq!(n, 4);
        let text = String::from_utf8(sink.written.clone()).unwrap();
        // Запрос собран ровно один раз и заканчивается телом.
        assert_eq!(text.matches("GET ").count(), 1);
        assert!(text.ends_with("BODY"));
    }

    /// Sink: пишет не более `chunk` байт за один `poll_write` —
    /// выталкивание собранного запроса идёт порциями (ветка частичной
    /// записи `pos < pending.len()` → сохранение `Sending` + цикл).
    struct ChunkySink {
        written: Vec<u8>,
        chunk: usize,
    }

    impl AsyncWrite for ChunkySink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let take = this.chunk.min(buf.len());
            this.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_survives_partial_inner_writes() {
        // chunk=2 < длина собранного запроса: промежуточные итерации
        // цикла сохраняют `Sending{pos}` и продолжают выталкивание.
        let mut sink = ChunkySink {
            written: Vec::new(),
            chunk: 2,
        };
        let mut stream = PlainHttpStream::new(&mut sink, params());
        let n = tokio::io::AsyncWriteExt::write(&mut stream, b"BODY")
            .await
            .unwrap();
        assert_eq!(n, 4);
        let text = String::from_utf8(sink.written.clone()).unwrap();
        assert_eq!(text.matches("GET ").count(), 1);
        assert!(text.ends_with("BODY"));
    }

    /// Sink: все записи падают (ошибка нижележащего стрима).
    struct FailingWriteSink;

    impl AsyncWrite for FailingWriteSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sink broken",
            )))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_error_propagates_and_preserves_sending_state() {
        // Ветка `Poll::Ready(Err)` → ошибка наружу + `Sending` сохранено:
        // повторная попытка снова выталкивает тот же буфер (и снова падает).
        let mut stream = PlainHttpStream::new(FailingWriteSink, params());
        let err = tokio::io::AsyncWriteExt::write(&mut stream, b"BODY")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err2 = tokio::io::AsyncWriteExt::write(&mut stream, b"MORE")
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Sink: пока `release == false` — `Poll::Pending` без пробуждения.
    struct GatedPendingSink {
        written: Vec<u8>,
        release: Rc<Cell<bool>>,
    }

    impl AsyncWrite for GatedPendingSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.release.get() {
                return Poll::Pending;
            }
            this.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_inner_pending_is_forwarded_with_state_preserved() {
        // Ветка `Poll::Pending` от нижележащего стрима → Pending наружу,
        // `Sending{pos}` сохранено; после разблокировки запись завершается.
        let release = Rc::new(Cell::new(false));
        let mut sink = GatedPendingSink {
            written: Vec::new(),
            release: release.clone(),
        };
        let mut stream = PlainHttpStream::new(&mut sink, params());
        let mut cx = Context::from_waker(Waker::noop());
        let mut pin = Pin::new(&mut stream);
        assert!(pin.as_mut().poll_write(&mut cx, b"BODY").is_pending());
        release.set(true);
        let out = pin.as_mut().poll_write(&mut cx, b"BODY");
        let n = match out {
            Poll::Ready(res) => res.expect("write ok"),
            Poll::Pending => panic!("expected ready poll after release"),
        };
        assert_eq!(n, 4);
        let text = String::from_utf8(sink.written.clone()).unwrap();
        assert_eq!(text.matches("GET ").count(), 1);
        assert!(text.ends_with("BODY"));
    }

    #[tokio::test]
    async fn flush_and_shutdown_delegate_to_inner() {
        // Делегирование `poll_flush`/`poll_shutdown` нижележащему стриму.
        let mut sink = VecSink::default();
        {
            let mut stream = PlainHttpStream::new(&mut sink, params());
            tokio::io::AsyncWriteExt::write_all(&mut stream, b"X")
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut stream).await.unwrap();
            tokio::io::AsyncWriteExt::shutdown(&mut stream)
                .await
                .unwrap();
        }
        let text = String::from_utf8(sink.0.clone()).unwrap();
        assert!(text.ends_with("X"));
    }

    /// Source: все чтения падают (ошибка нижележащего стрима в Headers).
    struct FailingReadSource;

    impl AsyncRead for FailingReadSource {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "reset by peer",
            )))
        }
    }

    #[tokio::test]
    async fn read_error_during_headers_propagates() {
        // Ветка `Poll::Ready(Err)` при накоплении заголовков → ошибка
        // наружу, состояние `Headers` сохранено.
        let mut stream = PlainHttpStream::new(FailingReadSource, params());
        let mut buf = [0u8; 8];
        let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn draining_zero_capacity_read_is_noop_and_keeps_leftover() {
        // Ветка `take == 0` (у вызывающего нулевая ёмкость): холостой
        // `Ready(Ok(()))`, `Draining{buf,pos}` сохранено — следующий poll
        // с реальной ёмкостью отдаёт тот же хвост.
        let source = ChunkedSource::new(b"HTTP/1.1 200 OK\r\n\r\nTAIL", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut cx = Context::from_waker(Waker::noop());
        let mut empty = [0u8; 0];
        {
            let mut rb = ReadBuf::new(&mut empty);
            let out = Pin::new(&mut stream).poll_read(&mut cx, &mut rb);
            assert!(out.is_ready());
            assert_eq!(rb.filled().len(), 0);
        }
        let mut buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut buf);
        let out = Pin::new(&mut stream).poll_read(&mut cx, &mut rb);
        assert!(out.is_ready());
        assert_eq!(rb.filled(), b"TAIL");
    }

    #[tokio::test]
    async fn user_agent_none_omits_header() {
        // `user_agent == None` (пустое переопределение) → заголовок
        // опускается (семантика Go `request.Write`).
        let p = ResolvedHttpParams {
            user_agent: None,
            ..params()
        };
        let mut sink = VecSink::default();
        let mut stream = PlainHttpStream::new(&mut sink, p);
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"X")
            .await
            .unwrap();
        drop(stream);
        let text = String::from_utf8(sink.0.clone()).unwrap();
        assert!(!text.contains("User-Agent"));
        assert!(text.contains("Host: node.example"));
        assert!(text.ends_with("\r\n\r\nX"));
    }

    #[tokio::test]
    async fn empty_status_line_rejected() {
        // Пустая status line (`filter` отбрасывает пустую строку) →
        // явная ошибка «status line is empty».
        let source = ChunkedSource::new(b"\r\n\r\n", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 8];
        let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("status line is empty"));
    }

    #[tokio::test]
    async fn whitespace_only_status_line_rejected() {
        // Строка непустая, но `split_whitespace` пуста → `proto` отсутствует
        // → «status line is empty» (вторая ok_or_else-ветка разбора).
        let source = ChunkedSource::new(b"   \t \r\n\r\n", 64);
        let mut stream = PlainHttpStream::new(source, params());
        let mut buf = [0u8; 8];
        let err = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("status line is empty"));
    }

    #[test]
    fn inner_accessor_returns_inner() {
        // Аксессор `inner()` отдаёт нижележащий стрим (тот же объект).
        let sink = VecSink::default();
        let stream = PlainHttpStream::new(&sink, params());
        assert!(std::ptr::eq(*stream.inner(), &sink));
    }
}
