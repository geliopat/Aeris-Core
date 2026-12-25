//! HTTP Upgrade-хендшейк WebSocket (чистая комната).
//!
//! Wire-наблюдение: mihomo `transport/vmess/websocket.go` @ `af0c8cd6`
//! (`streamWebsocketConn`: GET + `Connection: Upgrade` + `Upgrade:
//! websocket` + `Sec-WebSocket-Key/Version`; валидация 101 +
//! `Connection`/`Upgrade`; v2ray-http-upgrade без `Sec-WebSocket-Key` и без
//! фрейминга) + RFC 6455 §1.2/§1.3.
//!
//! # Порядок и состав заголовков запроса (побайтовый паритет с оркл-чеком)
//!
//! mihomo пишет запрос через `metacubex/http` `Request.Write` (форк Go
//! `net/http`): start-line → `Host` → `User-Agent` → остальные заголовки
//! **отсортированные по нормализованному ключу** (`writeSubset` →
//! `sortedKeyValues`, сортировка по байтам ключа). Ключи нормализуются
//! (`Add`/`Set` → `CanonicalMIMEHeaderKey`: первая буква и буквы после `-`
//! в верхний регистр, остальные в нижний). `User-Agent` — семантика Go
//! `request.Write`: значение из `ws-opts.headers` (если задано), пустое
//! значение — заголовок опускается, по умолчанию
//! `Go-http-client/1.1` (`defaultUserAgent`).
//!
//! Строже Go (fail-closed, документированные отклонения): ключ с байтами
//! вне набора токена RFC 9110 (tchar) отклоняется (Go оставляет как есть,
//! `writeSubset` пропускает); пробел в пути/Host отклоняется (целостность
//! start-line/заголовочной строки; Go молча экранирует путь / санитизирует
//! Host).
//!
//! Чтение ответа побайтово-экономно: читаем чанками, пока не найдём
//! `\r\n\r\n`; всё, что лежит **после** заголовков, — «хвост» (начало WS-
//! потока), возвращается вызывающему и становится первыми байтами стрима.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::frame;
use crate::{Error, UpgradeOptions};

/// Размер чанка чтения ответа хендшейка.
const READ_CHUNK: usize = 8192;
/// Разделитель конца HTTP-заголовков.
const HEADER_END: &[u8] = b"\r\n\r\n";
/// `User-Agent` по умолчанию (Go `net/http` `defaultUserAgent` — значение,
/// которое mihomo ставит на провод, когда `ws-opts.headers` его не
/// переопределяет; паритет с оркл-чеком, см. шапку модуля).
const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";

/// Сгенерировать `Sec-WebSocket-Key` (16 случайных байт → base64 std) и
/// записать GET Upgrade-запрос в `stream`.
///
/// Возвращает base64-ключ (для последующей валидации `Sec-WebSocket-Accept`)
/// либо `None` в режиме v2ray-http-upgrade (ключ не отправляется).
///
/// # Errors
///
/// [`Error::InvalidPath`] — путь с управляющими символами; [`Error::
/// InvalidHeader`] — CR/LF/управляющие в кастомном заголовке; [`Error::Io`] /
/// [`Error::Csprng`] — ошибки стрима/ГСЧ.
pub async fn write_upgrade_request<S>(
    stream: &mut S,
    opts: &UpgradeOptions,
) -> Result<Option<String>, Error>
where
    S: AsyncWrite + Unpin,
{
    // 1. Нормализация пути: отделить query, гарантировать ведущий '/'.
    let target = normalize_target(&opts.path)?;

    // 2. Sec-WebSocket-Key (только для стандартного WS).
    let sec_key_b64 = if opts.v2ray_http_upgrade {
        None
    } else {
        // J (D-54): отказ CSPRNG недостижим в тестах (без unsafe не
        // внедряется); ветка защитная.
        let raw = frame::random_key_16()?;
        Some(STANDARD.encode(raw))
    };

    // 3. Значение заголовка Host: кастомный "Host" (регистронезависимо),
    //    если он непустой, иначе хост узла. Точная семантика mihomo
    //    (websocket.go:404-411): `if host := Get("Host"); host != "" {
    //    request.Host = host }` — пустое значение НЕ переопределяет; затем
    //    `Del("Host")` убирает ключ из общего набора (кастомный Host не
    //    дублируется в отсортированных полях).
    let host_header = opts
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .and_then(|(_, v)| if v.is_empty() { None } else { Some(v.clone()) })
        .unwrap_or_else(|| opts.host.clone());
    if contains_control(host_header.as_bytes()) || host_header.contains(' ') {
        return Err(Error::InvalidHeader("host"));
    }

    // 4. User-Agent (семантика Go `request.Write`): значение из
    //    ws-opts.headers (регистронезависимый поиск канонического ключа);
    //    пустое значение — заголовок опускается; по умолчанию —
    //    `Go-http-client/1.1`.
    let user_agent = match opts
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        Some((_, value)) if !value.is_empty() => Some(value.clone()),
        Some(_) => None,
        None => Some(DEFAULT_USER_AGENT.to_owned()),
    };
    if let Some(ua) = &user_agent
        && contains_control(ua.as_bytes())
    {
        return Err(Error::InvalidHeader("user-agent"));
    }

    // 5. Общий набор заголовков: управляемые (литералы, как в mihomo
    //    `Header.Set`) + кастомные из ws-opts.headers. Ключи канониклизуются
    //    (как `Header.Set`/`Add` → `CanonicalMIMEHeaderKey`), затем байтовая
    //    сортировка по ключу (как Go `writeSubset`/`sortedKeyValues` — один
    //    отсортированный проход).
    let mut fields: Vec<(String, String)> = Vec::new();
    fields.push(("Connection".to_owned(), "Upgrade".to_owned()));
    fields.push(("Upgrade".to_owned(), "websocket".to_owned()));
    if let Some(key) = &sec_key_b64 {
        fields.push(("Sec-WebSocket-Key".to_owned(), key.clone()));
        fields.push(("Sec-WebSocket-Version".to_owned(), "13".to_owned()));
    }
    for (k, v) in &opts.headers {
        // Управляемые ключи переопределены Set-семантикой (Host/UA —
        // раздельными слотами выше; transfer-ключи Go исключает из
        // writeSubset — молча отбрасываются).
        if is_controlled_header(k) {
            continue;
        }
        // Значение: управляющие байты отклоняются (защита от инъекции в
        // заголовочную строку). Ключ валидируется канониклизацией ниже.
        if contains_control(v.as_bytes()) {
            return Err(Error::InvalidHeader("header value"));
        }
        fields.push((k.clone(), v.clone()));
    }
    // Канониклизация ключей + сортировка (паритет с оркл: `Set`/`Add`
    // канониклизует ключ, `writeSubset` сортирует по нему). Важно: литерал
    // "Sec-WebSocket-Key" канониклизруется в "Sec-Websocket-Key" — буква
    // 'S' в середине "WebSocket" не стоит после дефиса, значит нижний
    // регистр; это точный регистр на проводе у mihomo (эмпирически сверено
    // с `textproto.CanonicalMIMEHeaderKey`).
    let mut canon: Vec<(String, String)> = Vec::with_capacity(fields.len());
    for (k, v) in fields {
        canon.push((normalize_header_key(&k)?, v));
    }
    canon.sort_by(|a, b| a.0.cmp(&b.0));

    // 6. Сборка запроса: start-line → Host → User-Agent → отсортированный
    //    набор → пустая строка (порядок полей — паритет с Go
    //    `Request.Write`, см. шапку модуля).
    let mut req: Vec<u8> = Vec::with_capacity(256);
    req.extend_from_slice(b"GET ");
    req.extend_from_slice(target.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\n");
    req.extend_from_slice(b"Host: ");
    req.extend_from_slice(host_header.as_bytes());
    req.extend_from_slice(b"\r\n");
    if let Some(ua) = &user_agent {
        req.extend_from_slice(b"User-Agent: ");
        req.extend_from_slice(ua.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    for (k, v) in &canon {
        req.extend_from_slice(k.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(v.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    // terminate: одна пустая строка (каждая строка заголовка уже завершена
    // CRLF; паритет с Go `io.WriteString(w, "\r\n")`).
    req.extend_from_slice(b"\r\n");

    stream.write_all(&req).await?;
    stream.flush().await?;
    Ok(sec_key_b64)
}

/// Прочитать и провалидировать ответ Upgrade-хендшейка; вернуть «хвост» байт
/// после заголовков (начало WS-потока).
///
/// `sec_key_b64` — ключ, отправленный в запросе (для валидации
/// `Sec-WebSocket-Accept`); `None` в режиме v2ray-http-upgrade (валидация
/// accept пропускается).
///
/// # Errors
///
/// [`Error::UnexpectedStatus`] — не 101; [`Error::BadUpgradeHeaders`] —
/// отсутствует/неверен `Connection`/`Upgrade` или обрезанный ответ;
/// [`Error::BadAccept`] — несовпадение `Sec-WebSocket-Accept`; [`Error::Io`] /
/// [`Error::Closed`] — ошибки стрима.
pub async fn read_upgrade_response<S>(
    stream: &mut S,
    opts: &UpgradeOptions,
    sec_key_b64: Option<&str>,
) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + Unpin,
{
    // 1. Читать чанками, пока не найдём конец заголовков.
    let mut buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut chunk = [0u8; READ_CHUNK];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            // EOF до конца заголовков — пир закрыл соединение.
            return Err(Error::BadUpgradeHeaders("response truncated"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = &buf[..header_end];
    let leftover = buf[header_end..].to_vec();

    // 2. Парсинг status line + заголовков.
    let head_str = std::str::from_utf8(head)
        .map_err(|_| Error::BadUpgradeHeaders("non-UTF8 response headers"))?;
    let mut lines = head_str.split("\r\n");
    // J (D-54): `split` всегда даёт хотя бы один элемент — `.next()` не
    // возвращает None; ветка защитная.
    let status_line = lines
        .next()
        .ok_or(Error::BadUpgradeHeaders("empty response"))?;
    let status = parse_status_code(status_line)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // 3. Валидация: 101 + Connection: upgrade + Upgrade: websocket.
    if status != 101 {
        return Err(Error::UnexpectedStatus(status));
    }
    let connection = find_header(&headers, "connection").unwrap_or_default();
    if !connection.to_ascii_lowercase().contains("upgrade") {
        return Err(Error::BadUpgradeHeaders("Connection != upgrade"));
    }
    let upgrade = find_header(&headers, "upgrade").unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Err(Error::BadUpgradeHeaders("Upgrade != websocket"));
    }

    // 4. Sec-WebSocket-Accept (всегда, для стандартного WS; пропуск для
    //    v2ray-http-upgrade, где ключ не отправлялся).
    if let Some(key) = sec_key_b64 {
        let accept = find_header(&headers, "sec-websocket-accept").unwrap_or_default();
        // J (D-54): compute_accept тотальна (SHA1 + base64 не отбрасывают);
        // ветка защитная.
        let expect = frame::compute_accept(key.as_bytes())?;
        if accept != expect {
            return Err(Error::BadAccept);
        }
    }

    let _ = opts; // параметры формы transport на этот момент не влияют
    Ok(leftover)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Найти позицию **после** `\r\n\r\n` в `buf`, либо `None`.
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == HEADER_END).map(|p| p + 4)
}

/// Найти заголовок (регистронезависимо) → значение.
fn find_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// Разобрать число статуса из status line (`HTTP/1.1 101 ...`).
fn parse_status_code(status_line: &str) -> Result<u16, Error> {
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next();
    let code = parts
        .next()
        .ok_or(Error::BadUpgradeHeaders("malformed status line"))?;
    code.parse::<u16>()
        .map_err(|_| Error::BadUpgradeHeaders("malformed status code"))
}

/// Нормализовать путь запроса: отделить query, гарантировать ведущий '/'.
///
/// Семантика mihomo `streamWebsocketConn`: `url.Parse(path)` → `u.Path` /
/// `u.RawQuery`; если путь не начинается с '/' — префикс '/'. Пустой путь →
/// "/".
///
/// Строже Go (fail-closed): пробел отклоняется наравне с управляющими
/// символами — пробел в target ломает разбор start-line сервером (Go молча
/// экранирует путь через `EscapedPath`; Aeris требует wire-чистый путь).
fn normalize_target(path: &str) -> Result<String, Error> {
    if contains_control(path.as_bytes()) || path.contains(' ') {
        return Err(Error::InvalidPath);
    }
    let (path_part, query_part) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let mut target = String::with_capacity(path.len() + 1);
    if path_part.is_empty() {
        target.push('/');
    } else if path_part.starts_with('/') {
        target.push_str(path_part);
    } else {
        target.push('/');
        target.push_str(path_part);
    }
    if let Some(q) = query_part {
        target.push('?');
        target.push_str(q);
    }
    Ok(target)
}

/// Есть ли управляющие символы (CR/LF/прочий control) — защита от инъекций в
/// строку запроса / заголовки.
fn contains_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| b.is_ascii_control())
}

/// Заголовки, управляемые крипто-транспортом (переопределяются Set-
/// семантикой mihomo; кастомные значения игнорируются).
///
/// `user-agent` — отдельный слот (семантика Go `request.Write`: значение из
/// конфига / опускание при пустом / дефолт); `content-length`,
/// `transfer-encoding`, `trailer` — исключены Go `writeSubset`
/// (`reqWriteExcludeHeader`) и для WS-запроса без тела отбрасываются.
fn is_controlled_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
        || name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("trailer")
}

/// Байт допустимого имени поля заголовка (RFC 9110 `tchar`: DIGIT / ALPHA /
/// `!#$%&'*+-.^_`|~`) — паритет с Go `validHeaderFieldByte`
/// (`net/textproto`).
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// MIME-каноникл ключа заголовка (семантика Go `CanonicalMIMEHeaderKey`:
/// первая буква и буквы после `-` — в верхний регистр, остальные — в нижний;
/// ключи, состоящие из tchar).
///
/// Строже Go (fail-closed): ключ с байтами вне набора токена (пробел, `:`,
/// управляющие, не-ASCII) отклоняется — Go оставляет такой ключ без
/// изменений, а `writeSubset` молча пропускает его (потеря заголовка);
/// Aeris отклоняет явной ошибкой конфигурации.
fn normalize_header_key(key: &str) -> Result<String, Error> {
    if key.is_empty() || !key.bytes().all(is_token_char) {
        return Err(Error::InvalidHeader("key"));
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = true;
    for b in key.bytes() {
        let c = if upper {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        out.push(c as char);
        upper = b == b'-';
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_target_cases() {
        assert_eq!(normalize_target("").unwrap(), "/");
        assert_eq!(normalize_target("/foo").unwrap(), "/foo");
        assert_eq!(normalize_target("foo").unwrap(), "/foo");
        assert_eq!(normalize_target("/foo?a=1").unwrap(), "/foo?a=1");
        assert_eq!(normalize_target("foo?a=1").unwrap(), "/foo?a=1");
    }

    #[test]
    fn normalize_target_rejects_control() {
        assert!(matches!(
            normalize_target("/foo\r\nX: y"),
            Err(Error::InvalidPath)
        ));
    }

    #[test]
    fn find_header_end_locates_terminator() {
        // "HTTP/1.1 101" (12) + CRLF (2) + "X: y" (4) + CRLFCRLF (4) = 22.
        assert_eq!(
            find_header_end(b"HTTP/1.1 101\r\nX: y\r\n\r\ndata"),
            Some(22)
        );
        assert_eq!(find_header_end(b"partial\r\n"), None);
    }

    #[test]
    fn parse_status_code_ok() {
        assert_eq!(
            parse_status_code("HTTP/1.1 101 Switching Protocols").unwrap(),
            101
        );
        assert!(parse_status_code("garbage").is_err());
        assert!(parse_status_code("HTTP/1.1 xyz").is_err());
    }

    #[test]
    fn controlled_headers_detected() {
        assert!(is_controlled_header("Host"));
        assert!(is_controlled_header("connection"));
        assert!(is_controlled_header("SEC-WEBSOCKET-KEY"));
        // Go `request.Write`/`reqWriteExcludeHeader` слоты.
        assert!(is_controlled_header("user-agent"));
        assert!(is_controlled_header("content-length"));
        assert!(is_controlled_header("transfer-encoding"));
        assert!(is_controlled_header("trailer"));
        assert!(!is_controlled_header("x-custom"));
    }

    #[test]
    fn header_key_canonicalization_matches_go() {
        // Go CanonicalMIMEHeaderKey: первая буква + буквы после '-' вверх,
        // остальные вниз; tchar-набор.
        assert_eq!(
            normalize_header_key("accept-encoding").unwrap(),
            "Accept-Encoding"
        );
        assert_eq!(normalize_header_key("X-CUSTOM").unwrap(), "X-Custom");
        assert_eq!(normalize_header_key("x-sec").unwrap(), "X-Sec");
        // Только первая буква слова (после дефиса/начала) вверх, остальные
        // вниз — даже если ввод был полностью в верхнем регистре.
        // Значения эмпирически сверены с textproto.CanonicalMIMEHeaderKey.
        assert_eq!(
            normalize_header_key("SEC-WEBSOCKET-KEY").unwrap(),
            "Sec-Websocket-Key"
        );
        assert_eq!(
            normalize_header_key("Sec-WebSocket-Key").unwrap(),
            "Sec-Websocket-Key"
        );
        // Цифры/прочие tchar не прерывают канониклизацию (не сбрасывая
        // флаг «следующая буква вверх» после дефиса).
        assert_eq!(normalize_header_key("X-HTTP2").unwrap(), "X-Http2");
        assert_eq!(
            normalize_header_key("X-HTTP2Server").unwrap(),
            "X-Http2server"
        );
        assert_eq!(
            normalize_header_key("X-Custom2-Value").unwrap(),
            "X-Custom2-Value"
        );
        // Invalid keys (space, colon, control, non-ASCII) are rejected —
        // stricter than Go (which passes them through and writeSubset drops).
        assert!(normalize_header_key("bad key").is_err());
        assert!(normalize_header_key("bad:key").is_err());
        assert!(normalize_header_key("bad\x01key").is_err());
        assert!(normalize_header_key("ключ").is_err());
        assert!(normalize_header_key("").is_err());
    }

    #[tokio::test]
    async fn write_request_emits_expected_bytes() {
        // Простейший mock: AsyncWrite, пишущий в Vec.
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/ws".into(),
            headers: vec![],
            ..Default::default()
        };
        let key = write_upgrade_request(&mut sink, &opts).await.unwrap();
        let key = key.unwrap(); // стандартный WS → ключ есть
        assert_eq!(STANDARD.decode(&key).unwrap().len(), 16);
        let out = String::from_utf8(sink.0.clone()).unwrap();
        // Побайтовый паритет с Go Request.Write: start-line → Host →
        // User-Agent → отсортированный набор → пустая строка. Sec-ключи —
        // в каноническом регистре mihomo ("Sec-Websocket-*", нижняя 's'):
        // Header.Set канониклизует ключ, GET без тела не даёт
        // Content-Length (shouldSendContentLength=false).
        let expected = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: example.com\r\n\
             User-Agent: Go-http-client/1.1\r\n\
             Connection: Upgrade\r\n\
             Sec-Websocket-Key: {key}\r\n\
             Sec-Websocket-Version: 13\r\n\
             Upgrade: websocket\r\n\
             \r\n"
        );
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn http_upgrade_omits_sec_key() {
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            v2ray_http_upgrade: true,
            ..Default::default()
        };
        let key = write_upgrade_request(&mut sink, &opts).await.unwrap();
        assert!(key.is_none());
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(!out.contains("Sec-WebSocket-Key"));
        assert!(!out.contains("Sec-WebSocket-Version"));
        // User-Agent отправляется в обоих режимах (семантика Go Write).
        assert!(out.contains("User-Agent: Go-http-client/1.1\r\n"));
        let expected = "GET / HTTP/1.1\r\n\
                        Host: example.com\r\n\
                        User-Agent: Go-http-client/1.1\r\n\
                        Connection: Upgrade\r\n\
                        Upgrade: websocket\r\n\
                        \r\n";
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn user_agent_semantics() {
        // Дефолт — Go-http-client/1.1 (покрыт выше); переопределение:
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![("user-agent".into(), "Mozilla/5.0".into())],
            ..Default::default()
        };
        write_upgrade_request(&mut sink, &opts).await.unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(out.contains("User-Agent: Mozilla/5.0\r\n"));
        assert!(!out.contains("Go-http-client"));
        // Пустое значение — заголовок опущен (семантика Go: UA == "" → skip).
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![("User-Agent".into(), String::new())],
            ..Default::default()
        };
        write_upgrade_request(&mut sink, &opts).await.unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(!out.contains("User-Agent"));
    }

    #[tokio::test]
    async fn custom_headers_normalized_and_sorted() {
        // Кастомные ключи нормализуются и сортируются вместе с управляемыми
        // (паритет с Go writeSubset — один отсортированный проход).
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![
                ("x-custom".into(), "v".into()),
                ("Aaa".into(), "b".into()),
                // Управляемые кастомные значения игнорируются (Set-семантика).
                ("connection".into(), "keep-alive".into()),
                ("content-length".into(), "999".into()),
            ],
            ..Default::default()
        };
        write_upgrade_request(&mut sink, &opts).await.unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        // Порядок: Aaa < Connection < Sec-Websocket-Key < Sec-Websocket-Version
        // < Upgrade < X-Custom (байтовая сортировка канонических ключей).
        let pos_aaa = out.find("Aaa: b\r\n").expect("Aaa");
        let pos_conn = out.find("Connection: Upgrade\r\n").expect("Connection");
        let pos_key = out.find("Sec-Websocket-Key: ").expect("Key");
        let pos_ver = out.find("Sec-Websocket-Version: 13\r\n").expect("Version");
        let pos_upg = out.find("Upgrade: websocket\r\n").expect("Upgrade");
        let pos_custom = out.find("X-Custom: v\r\n").expect("X-Custom");
        assert!(pos_aaa < pos_conn && pos_conn < pos_key && pos_key < pos_ver);
        assert!(pos_ver < pos_upg && pos_upg < pos_custom);
        // CONTROLLED-ключи не продублированы кастомными значениями.
        assert!(!out.contains("keep-alive"));
        assert!(!out.contains("999"));
    }

    #[tokio::test]
    async fn host_header_override() {
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "node.example".into(),
            path: "/".into(),
            headers: vec![("Host".into(), "virt.example".into())],
            ..Default::default()
        };
        write_upgrade_request(&mut sink, &opts).await.unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(out.contains("Host: virt.example\r\n"));
        // Кастомный Host не дублируется в общем наборе.
        assert_eq!(out.matches("Host:").count(), 1);
    }

    #[tokio::test]
    async fn empty_custom_host_falls_back_to_node() {
        // mihomo (websocket.go:404-410): `if host := Get("Host"); host != ""`
        // — пустое кастомное значение НЕ переопределяет request.Host →
        // fallback на хост узла (не на пустую строку).
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "node.example".into(),
            path: "/".into(),
            headers: vec![("Host".into(), String::new())],
            ..Default::default()
        };
        write_upgrade_request(&mut sink, &opts).await.unwrap();
        let out = String::from_utf8(sink.0.clone()).unwrap();
        assert!(out.contains("Host: node.example\r\n"));
        // Пустой кастомный Host отсечён (не дублируется в наборе).
        assert_eq!(out.matches("Host:").count(), 1);
    }

    #[tokio::test]
    async fn host_with_space_rejected() {
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "bad host".into(),
            path: "/".into(),
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut sink, &opts).await,
            Err(Error::InvalidHeader("host"))
        ));
    }

    #[tokio::test]
    async fn path_with_space_rejected() {
        // Пробел в target ломает разбор start-line — fail-closed (строго
        // чем Go, который экранирует путь молча).
        assert!(matches!(normalize_target("/a b"), Err(Error::InvalidPath)));
        assert!(matches!(
            normalize_target("/a?b c"),
            Err(Error::InvalidPath)
        ));
    }

    #[tokio::test]
    async fn invalid_custom_header_key_rejected() {
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![("bad key".into(), "v".into())],
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut sink, &opts).await,
            Err(Error::InvalidHeader("key"))
        ));
    }

    // --- mock стримов ---

    #[derive(Default)]
    struct VecSink(Vec<u8>);
    impl AsyncWrite for VecSink {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.get_mut().0.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn contains_control_detects() {
        assert!(contains_control(b"a\r\nb"));
        assert!(contains_control(b"a\x00b"));
        assert!(!contains_control(b"normal/path-1_2"));
    }

    #[tokio::test]
    async fn user_agent_with_control_rejected() {
        // Значение User-Agent с управляющими байтами — отклонение (строка
        // заголовка ломается) (D-54 б3 с1).
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![("user-agent".into(), "bad\r\nvalue".into())],
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut sink, &opts).await,
            Err(Error::InvalidHeader("user-agent"))
        ));
    }

    #[tokio::test]
    async fn custom_header_value_control_rejected() {
        // Значение кастомного заголовка с управляющими байтами — отклонение
        // (защита от инъекции в заголовочную строку).
        let mut sink = VecSink::default();
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            headers: vec![("x-custom".into(), "bad\x01value".into())],
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut sink, &opts).await,
            Err(Error::InvalidHeader("header value"))
        ));
    }

    #[tokio::test]
    async fn vec_sink_supports_shutdown() {
        // Mock-стек поддерживает весь AsyncWrite-поверхность (включая
        // shutdown) — регрессия на полноту трейта.
        let mut sink = VecSink::default();
        sink.write_all(b"x").await.unwrap();
        sink.flush().await.unwrap();
        sink.shutdown().await.unwrap();
        assert_eq!(sink.0, b"x");
    }

    // --- read_upgrade_response (парсинг/валидация 101-ответа) ---

    /// Каноничный ключ/accept из RFC 6455 §1.3 (сверено с
    /// `accept_matches_rfc_example`).
    const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    /// Собрать HTTP-ответ: status line + заголовки + CRLFCRLF + leftover.
    fn response_bytes(status_line: &str, headers: &[(&str, &str)], leftover: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(status_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        for (k, v) in headers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(leftover);
        out
    }

    /// Прогнать `read_upgrade_response` поверх duplex-стрима с заданным
    /// ответом; вернуть результат.
    async fn read_response(response: Vec<u8>, sec_key: Option<&str>) -> Result<Vec<u8>, Error> {
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        // Ответ небольшой — буфер duplex вмещает целиком (без дедлока).
        writer.write_all(&response).await.unwrap();
        drop(writer); // EOF после ответа
        let opts = UpgradeOptions::default();
        read_upgrade_response(&mut reader, &opts, sec_key).await
    }

    #[tokio::test]
    async fn read_upgrade_response_valid_and_leftover() {
        let resp = response_bytes(
            "HTTP/1.1 101 Switching Protocols",
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Accept", RFC_ACCEPT),
            ],
            b"tail-bytes",
        );
        let leftover = read_response(resp, Some(RFC_KEY)).await.unwrap();
        assert_eq!(&leftover, b"tail-bytes");
    }

    #[tokio::test]
    async fn read_upgrade_response_skips_colonless_header_lines() {
        // Строка заголовка без ':' — пропускается молча (терпимость к
        // повреждённым заголовкам; валидация идёт по найденным парам).
        let mut resp = Vec::new();
        resp.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
        resp.extend_from_slice(b"Connection: upgrade\r\n");
        resp.extend_from_slice(b"malformed-line-no-colon\r\n");
        resp.extend_from_slice(b"Upgrade: websocket\r\n");
        resp.extend_from_slice(format!("Sec-WebSocket-Accept: {RFC_ACCEPT}\r\n").as_bytes());
        resp.extend_from_slice(b"\r\n");
        let leftover = read_response(resp, Some(RFC_KEY)).await.unwrap();
        assert!(leftover.is_empty());
    }

    #[tokio::test]
    async fn read_upgrade_response_unexpected_status() {
        let resp = response_bytes("HTTP/1.1 403 Forbidden", &[], b"");
        assert!(matches!(
            read_response(resp, None).await,
            Err(Error::UnexpectedStatus(403))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_bad_connection() {
        let resp = response_bytes(
            "HTTP/1.1 101 Switching Protocols",
            &[("Connection", "keep-alive"), ("Upgrade", "websocket")],
            b"",
        );
        assert!(matches!(
            read_response(resp, None).await,
            Err(Error::BadUpgradeHeaders("Connection != upgrade"))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_bad_upgrade() {
        let resp = response_bytes(
            "HTTP/1.1 101 Switching Protocols",
            &[("Connection", "upgrade"), ("Upgrade", "http/1.1")],
            b"",
        );
        assert!(matches!(
            read_response(resp, None).await,
            Err(Error::BadUpgradeHeaders("Upgrade != websocket"))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_bad_accept() {
        let resp = response_bytes(
            "HTTP/1.1 101 Switching Protocols",
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Accept", "wrong-accept"),
            ],
            b"",
        );
        assert!(matches!(
            read_response(resp, Some(RFC_KEY)).await,
            Err(Error::BadAccept)
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_http_upgrade_skips_accept() {
        // v2ray-http-upgrade: ключ не отправлялся (sec_key=None) →
        // валидация accept пропускается даже без Sec-WebSocket-Accept.
        let resp = response_bytes(
            "HTTP/1.1 101 Switching Protocols",
            &[("Connection", "upgrade"), ("Upgrade", "websocket")],
            b"",
        );
        assert!(read_response(resp, None).await.is_ok());
    }

    #[tokio::test]
    async fn read_upgrade_response_truncated() {
        // EOF до конца заголовков — пир закрыл соединение.
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        writer.write_all(b"HTTP/1.1 101 partial\r\n").await.unwrap();
        drop(writer);
        let opts = UpgradeOptions::default();
        assert!(matches!(
            read_upgrade_response(&mut reader, &opts, None).await,
            Err(Error::BadUpgradeHeaders("response truncated"))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_non_utf8_headers() {
        // Не-UTF8 байты в заголовочной области — отклонение.
        let mut resp = b"HTTP/1.1 101 x\r\nX: ".to_vec();
        resp.extend_from_slice(&[0xFF, 0xFE]);
        resp.extend_from_slice(b"\r\n\r\n");
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        writer.write_all(&resp).await.unwrap();
        drop(writer);
        let opts = UpgradeOptions::default();
        assert!(matches!(
            read_upgrade_response(&mut reader, &opts, None).await,
            Err(Error::BadUpgradeHeaders("non-UTF8 response headers"))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_malformed_status_code() {
        // Status line без числового кода — отклонение разбора статуса.
        let resp = b"HTTP/1.1 xyz\r\n\r\n".to_vec();
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        writer.write_all(&resp).await.unwrap();
        drop(writer);
        let opts = UpgradeOptions::default();
        assert!(matches!(
            read_upgrade_response(&mut reader, &opts, None).await,
            Err(Error::BadUpgradeHeaders("malformed status code"))
        ));
    }

    #[tokio::test]
    async fn find_header_case_insensitive() {
        // Регистронезависимый поиск заголовка (прямая проверка helper'а).
        let headers = vec![
            ("Connection".to_string(), "upgrade".to_string()),
            ("X-Custom".to_string(), "v".to_string()),
        ];
        assert_eq!(
            find_header(&headers, "connection").as_deref(),
            Some("upgrade")
        );
        assert_eq!(
            find_header(&headers, "CONNECTION").as_deref(),
            Some("upgrade")
        );
        assert_eq!(find_header(&headers, "x-custom").as_deref(), Some("v"));
        assert_eq!(find_header(&headers, "missing"), None);
    }

    // --- D-54 б3 с1: фикстуры отказов I/O (региональные `?`-ветки) ---

    /// AsyncWrite, всегда отбрасывающий запись.
    struct FailWriteStream;

    impl AsyncWrite for FailWriteStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::other("write fail")))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// AsyncWrite: запись успешна, flush отбрасывается.
    struct FailFlushStream;

    impl AsyncWrite for FailFlushStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("flush fail")))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// AsyncRead, всегда отбрасывающий чтение.
    struct FailReadStream;

    impl AsyncRead for FailReadStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("read fail")))
        }
    }

    #[tokio::test]
    async fn write_upgrade_request_write_error_propagates() {
        // Ошибка записи — прокидывается из write_all (D-54 б3 с1).
        let mut stream = FailWriteStream;
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut stream, &opts).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn write_upgrade_request_flush_error_propagates() {
        // Ошибка flush — прокидывается после успешной записи (D-54 б3 с1).
        let mut stream = FailFlushStream;
        let opts = UpgradeOptions {
            host: "example.com".into(),
            path: "/".into(),
            ..Default::default()
        };
        assert!(matches!(
            write_upgrade_request(&mut stream, &opts).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn read_upgrade_response_read_error_propagates() {
        // Ошибка чтения — прокидывается из stream.read (D-54 б3 с1).
        let mut stream = FailReadStream;
        let opts = UpgradeOptions::default();
        assert!(matches!(
            read_upgrade_response(&mut stream, &opts, Some(RFC_KEY)).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn fail_fixtures_complete_async_write_surface() {
        // Фикстуры реализуют полную AsyncWrite-поверхность: методы
        // отказа (poll_flush/poll_shutdown) в сценариях выше не
        // достигаются — прогоняем их напрямую (прецедент:
        // `write_fixtures_delegate_flush_and_shutdown` в stream.rs).
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut write_fail = FailWriteStream;
        assert!(matches!(
            std::pin::Pin::new(&mut write_fail).poll_flush(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            std::pin::Pin::new(&mut write_fail).poll_shutdown(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        let mut flush_fail = FailFlushStream;
        assert!(matches!(
            std::pin::Pin::new(&mut flush_fail).poll_shutdown(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
    }
}
