//! HTTP Upgrade-хендшейк WebSocket (чистая комната).
//!
//! Wire-наблюдение: mihomo `transport/vmess/websocket.go` @ `af0c8cd6`
//! (`streamWebsocketConn`: GET + `Connection: Upgrade` + `Upgrade:
//! websocket` + `Sec-WebSocket-Key/Version`; валидация 101 +
//! `Connection`/`Upgrade`; v2ray-http-upgrade без `Sec-WebSocket-Key` и без
//! фрейминга) + RFC 6455 §1.2/§1.3.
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
        let raw = frame::random_key_16()?;
        Some(STANDARD.encode(raw))
    };

    // 3. Значение заголовка Host: кастомный "Host" (регистронезависимо) или
    //    хост узла (семантика Go `request.Host`).
    let host_header = opts
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| opts.host.clone());
    if contains_control(host_header.as_bytes()) {
        return Err(Error::InvalidHeader("host"));
    }

    // 4. Сборка запроса.
    let mut req: Vec<u8> = Vec::with_capacity(256);
    req.extend_from_slice(b"GET ");
    req.extend_from_slice(target.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\n");
    req.extend_from_slice(b"Host: ");
    req.extend_from_slice(host_header.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(b"Upgrade: websocket\r\n");
    req.extend_from_slice(b"Connection: Upgrade\r\n");
    if let Some(key) = &sec_key_b64 {
        req.extend_from_slice(b"Sec-WebSocket-Key: ");
        req.extend_from_slice(key.as_bytes());
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(b"Sec-WebSocket-Version: 13\r\n");
    }
    // Кастомные заголовки (кроме управляемых выше — они переопределены Set-
    // семантикой mihomo).
    for (k, v) in &opts.headers {
        if is_controlled_header(k) {
            continue;
        }
        if contains_control(k.as_bytes()) || contains_control(v.as_bytes()) {
            return Err(Error::InvalidHeader("header key or value"));
        }
        req.extend_from_slice(k.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(v.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(HEADER_END);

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
fn normalize_target(path: &str) -> Result<String, Error> {
    if contains_control(path.as_bytes()) {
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
fn is_controlled_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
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
        assert!(!is_controlled_header("user-agent"));
        assert!(!is_controlled_header("x-custom"));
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
        assert!(out.starts_with("GET /ws HTTP/1.1\r\n"));
        assert!(out.contains("Host: example.com\r\n"));
        assert!(out.contains("Upgrade: websocket\r\n"));
        assert!(out.contains("Connection: Upgrade\r\n"));
        assert!(out.contains(&format!("Sec-WebSocket-Key: {key}\r\n")));
        assert!(out.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(out.ends_with("\r\n\r\n"));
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
}
