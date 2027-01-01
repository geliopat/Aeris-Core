//! CONNECT response grammar (паритет mihomo `shakeHandContext` @
//! `af0c8cd6` adapter/outbound/http.go:126-148 — `http.ReadResponse` +
//! классификация статуса).
//!
//! Побайточная точность: парсер консумирует РОВНО байты статус-лайна и
//! заголовков — хвостовые байты цели (пернные байты прокси-сервера за
//! ответом, комментарий эталона http.go:56-57 + `WarpConnWithBioReader`)
//! остаются читаемыми на стриме.

use crate::{Error, ErrorKind, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Лимиты парсера (задокументированное расхождение: эталон безлимитен —
/// модуль-док крейта). Реальные прокси на порядки ниже.
const MAX_STATUS_LINE: usize = 4096;
const MAX_HEADER_LINE: usize = 8192;
const MAX_HEADER_BLOCK: usize = 65536;

/// Разобранный ответ CONNECT-хендшейка (тело НЕ консумируется —
/// байтовый контракт модуля-дока; причина фразы намеренно НЕ хранится:
/// DIAGNOSTICS — текст, управляемый прокси, не рендерится).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    /// Трёхзначный код статуса (200/407/405/5xx/…).
    pub status_code: u16,
}

/// Прочитать одну CRLF-терминированную строку с лимитом.
///
/// Линия ДОЛЖНА заканчиваться CRLF (RFC 7230 §2.1): голый LF — отказ
/// (задокументированная строгость: эталон-Go терпел устаревшие LF-only
/// окончания; реальными прокси CRLF — RFC-обязателен).
async fn read_line_bounded<S>(stream: &mut S, limit: usize) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut line: Vec<u8> = Vec::with_capacity(64);
    let mut one = [0u8; 1];
    loop {
        let read = stream
            .read(&mut one)
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "stream read failed"))?;
        if read == 0 {
            // EOF: пусто — чистое закрытие до поля; непусто — обрыв.
            return Err(if line.is_empty() {
                Error::new(ErrorKind::Eof, "stream ended before the field")
            } else {
                Error::new(ErrorKind::Truncated, "stream ended inside a frame field")
            });
        }
        let byte = one[0];
        if byte == b'\n' {
            // Терминатор строки: требуется CRLF.
            if line.last() != Some(&b'\r') {
                return Err(Error::new(
                    ErrorKind::BadStatusLine,
                    "line ending is not CRLF (RFC 7230)",
                ));
            }
            line.pop(); // снять CR
            return Ok(line);
        }
        line.push(byte);
        if line.len() > limit {
            return Err(Error::new(
                ErrorKind::TooLarge,
                "parser limit exceeded while reading a line",
            ));
        }
    }
}

/// Разобрать статус-лайн: `HTTP/<digits>.<digits> SP <3 цифры> [SP
/// причина]` (строгая грамматика — задокументированное расхождение с
/// мягким `Sscanf` эталона).
fn parse_status_line(line: &[u8]) -> Result<u16> {
    const PREFIX: &[u8] = b"HTTP/";
    if line.len() <= PREFIX.len() || !line.starts_with(PREFIX) {
        return Err(Error::new(
            ErrorKind::BadStatusLine,
            "status line does not start with HTTP/",
        ));
    }
    let rest = &line[PREFIX.len()..];
    // Версия: цифры '.' цифры.
    let dot = rest
        .iter()
        .position(|b| *b == b'.')
        .ok_or_else(|| Error::new(ErrorKind::BadStatusLine, "status line version malformed"))?;
    if dot == 0 || !rest[..dot].iter().all(u8::is_ascii_digit) {
        return Err(Error::new(
            ErrorKind::BadStatusLine,
            "status line version malformed",
        ));
    }
    let after_dot = &rest[dot + 1..];
    let space = after_dot
        .iter()
        .position(|b| *b == b' ')
        .ok_or_else(|| Error::new(ErrorKind::BadStatusLine, "status line code missing"))?;
    if space == 0 || !after_dot[..space].iter().all(u8::is_ascii_digit) {
        return Err(Error::new(
            ErrorKind::BadStatusLine,
            "status line version minor malformed",
        ));
    }
    let code_bytes = &after_dot[space + 1..];
    // Код: РОВНО три ASCII-цифры; далее — конец строки или `SP` + причина.
    if code_bytes.len() < 3 || !code_bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(Error::new(
            ErrorKind::BadStatusLine,
            "status code is not exactly three digits",
        ));
    }
    let tail = &code_bytes[3..];
    if !tail.is_empty() && tail[0] != b' ' {
        return Err(Error::new(
            ErrorKind::BadStatusLine,
            "status line malformed after the code",
        ));
    }
    // Причина фразы — НЕ валидируется и НЕ консумируется семантически:
    // байты невидимы для нас (линия уже ограничена CRLF); рендеринга нет
    // (DIAGNOSTICS).
    Ok(std::str::from_utf8(&code_bytes[..3])
        .expect("ascii digits")
        .parse::<u16>()
        .expect("three ascii digits fit u16"))
}

/// Валидация строки заголовка: `token: значение` (имя — нетокен-отказ;
/// obs-fold — отказ; значение — SP/HTAB + видимый ASCII — паритет
/// read-грамматики эталона `textproto`).
fn validate_header_line(line: &[u8]) -> Result<()> {
    // Obs-fold (продолжение с SP/HTAB) — отказ (задокументированная
    // строгость: эталон-Go терпел устаревший фолдинг).
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        return Err(Error::new(
            ErrorKind::BadHeaderLine,
            "obsolete line folding in the header block",
        ));
    }
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or_else(|| Error::new(ErrorKind::BadHeaderLine, "header line without colon"))?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|b| crate::request::is_token_byte(*b)) {
        return Err(Error::new(
            ErrorKind::BadHeaderLine,
            "header name is not an RFC 7230 token",
        ));
    }
    // Значение: грамматика как у кастомных значений запроса.
    crate::request::validate_header_value(
        std::str::from_utf8(&line[colon + 1..])
            .map_err(|_| Error::new(ErrorKind::BadHeaderLine, "header value is not UTF-8"))?,
    )
}

/// Прочитать и разобрать ответ CONNECT-хендшейка из `stream` (побайточно
/// — хвостовые байты цели остаются на стриме).
///
/// # Errors
///
/// [`ErrorKind::BadStatusLine`] / [`ErrorKind::BadHeaderLine`] /
/// [`ErrorKind::TooLarge`] / [`ErrorKind::Truncated`] / [`ErrorKind::Eof`]
/// / [`ErrorKind::Io`] — грамматика и лимиты выше.
pub async fn parse_connect_response<S>(stream: &mut S) -> Result<Response>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let status_line = read_line_bounded(stream, MAX_STATUS_LINE).await?;
    let status_code = parse_status_line(&status_line)?;
    // Блок заголовков до пустой строки (лимит блока — суммарно).
    let mut block_len = 0usize;
    loop {
        let line = read_line_bounded(stream, MAX_HEADER_LINE).await?;
        block_len += line.len() + 2; // CRLF
        if block_len > MAX_HEADER_BLOCK {
            return Err(Error::new(
                ErrorKind::TooLarge,
                "header block limit exceeded",
            ));
        }
        if line.is_empty() {
            break;
        }
        validate_header_line(&line)?;
    }
    Ok(Response { status_code })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_line_grammar() {
        assert_eq!(parse_status_line(b"HTTP/1.1 200 OK").expect("ok"), 200);
        assert_eq!(parse_status_line(b"HTTP/1.0 407 ").expect("ok"), 407);
        assert_eq!(
            parse_status_line(b"HTTP/1.1 502 Bad Gateway").expect("ok"),
            502
        );
        // Версия БЕЗ точки — отказ (паритет грамматики эталона
        // `Sscanf "HTTP/%d.%d %d"`).
        assert!(parse_status_line(b"HTTP/2 502 Bad Gateway").is_err());
        // Строгая грамматика — отказы.
        assert!(parse_status_line(b"1.1 200 OK").is_err()); // нет HTTP/
        assert!(parse_status_line(b"HTTP/1.1 20 OK").is_err()); // код < 3 цифр
        assert!(parse_status_line(b"HTTP/1.1 2000 OK").is_err()); // код > 3 цифр
        assert!(parse_status_line(b"HTTP/1.1 20a OK").is_err()); // не цифры
        assert!(parse_status_line(b"HTTP/1 200 OK").is_err()); // версия без точки
        assert!(parse_status_line(b"HTTP/ 200 OK").is_err()); // пустой major
        assert!(parse_status_line(b"HTTP/1.1200 OK").is_err()); // нет пробела
        assert!(parse_status_line(b"HTTP/1.1 200x OK").is_err()); // мусор после кода
        assert!(parse_status_line(b"HTTP/1.1").is_err()); // кода нет
    }

    #[test]
    fn header_line_grammar() {
        validate_header_line(b"Host: example.com").expect("ok");
        validate_header_line(b"X-Custom: value with spaces").expect("ok");
        // Obs-fold — отказ.
        assert!(validate_header_line(b" folded continuation").is_err());
        assert!(validate_header_line(b"\ttab fold").is_err());
        // Без двоеточия / пустое имя / не-токен — отказ.
        assert!(validate_header_line(b"no colon here").is_err());
        assert!(validate_header_line(b": empty name").is_err());
        assert!(validate_header_line(b"Bad Name: v").is_err());
        // CRLF-инъекция в значении — отказ.
        assert!(validate_header_line(b"X: v\r").is_err());
        // DEL/управляющие — отказ.
        assert!(validate_header_line(b"X: v\x00").is_err());
        assert!(validate_header_line(b"X: v\x7f").is_err());
    }

    #[tokio::test]
    async fn parse_reads_exactly_the_frame() {
        // Стрим: ответ + ХВОСТОВЫЕ байты цели (контракт модуля-дока).
        let mut stream: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\nTARGET-BYTES";
        let response = parse_connect_response(&mut stream).await.expect("parse");
        assert_eq!(response.status_code, 200);
        // Хвост НЕ консумирован — читаем остаток.
        let mut rest = Vec::new();
        use tokio::io::AsyncReadExt;
        stream.read_to_end(&mut rest).await.expect("read");
        assert_eq!(rest, b"TARGET-BYTES");
    }

    #[tokio::test]
    async fn parse_gates_error_kinds() {
        // Пустой стрим — Eof.
        let mut empty: &[u8] = b"";
        assert_eq!(
            parse_connect_response(&mut empty)
                .await
                .expect_err("eof")
                .kind(),
            ErrorKind::Eof
        );
        // Обрыв внутри статус-лайна — Truncated.
        let mut partial: &[u8] = b"HTTP/1.1 20";
        assert_eq!(
            parse_connect_response(&mut partial)
                .await
                .expect_err("truncated")
                .kind(),
            ErrorKind::Truncated
        );
        // Голый LF — отказ (строгая грамматика).
        let mut bare_lf: &[u8] = b"HTTP/1.1 200 OK\n\r\n";
        assert_eq!(
            parse_connect_response(&mut bare_lf)
                .await
                .expect_err("bare lf")
                .kind(),
            ErrorKind::BadStatusLine
        );
        // Мусорный статус-лайн.
        let mut garbage: &[u8] = b"NOT-HTTP 200 OK\r\n\r\n";
        assert_eq!(
            parse_connect_response(&mut garbage)
                .await
                .expect_err("garbage")
                .kind(),
            ErrorKind::BadStatusLine
        );
        // Превышение лимита строки заголовка.
        let mut huge_line: Vec<u8> = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        huge_line.extend(std::iter::repeat_n(b'a', MAX_HEADER_LINE + 1));
        huge_line.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            parse_connect_response(&mut huge_line.as_slice())
                .await
                .expect_err("too large")
                .kind(),
            ErrorKind::TooLarge
        );
    }
}
