//! CONNECT handshake: запрос → ответ → классификация статуса (паритет
//! mihomo `Http.shakeHandContext` @ `af0c8cd6` http.go:91-149).

use crate::request::{BasicAuth, build_connect_request};
use crate::response::{Response, parse_connect_response};
use crate::{Error, ErrorKind, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Классификация статуса по паритету эталона (http.go:132-148):
/// 200 → принят; 407 → «HTTP need auth»; 405 → «CONNECT method not
/// allowed by proxy»; >= 500 → статус сервера (эталон рендерит
/// `resp.Status` — Aeris несёт код, DIAGNOSTICS); иное → отказ с кодом
/// («can not connect remote err code: %d»). 1xx — ОТКАЗ (задокументированное
/// расхождение: Go-цикл по 1xx не воспроизводится — CONNECT+1xx немыслим,
/// fail-closed).
fn classify(status_code: u16) -> Result<Response> {
    match status_code {
        200 => Ok(Response { status_code }),
        407 => Err(Error::new(
            ErrorKind::AuthRequired,
            "proxy requires authentication",
        )),
        405 => Err(Error::new(
            ErrorKind::MethodNotAllowed,
            "CONNECT method not allowed by proxy",
        )),
        500..=999 => Err(Error::new(
            ErrorKind::ServerStatus(status_code),
            "server status",
        )),
        _ => Err(Error::new(
            ErrorKind::UnexpectedStatus(status_code),
            "connect refused by proxy",
        )),
    }
}

/// Провести CONNECT-хендшейк по `stream`: записать запрос, разобрать
/// ответ, классифицировать статус.
///
/// Байтовый контракт (модуль-док крейта): после успешного хендшейка на
/// стриме остаются ВСЕ байты, отправленные прокси сверх ответа (первые
/// байты цели) — паритет observable-поведения эталона
/// (`WarpConnWithBioReader`, http.go:56-62).
///
/// # Errors
///
/// [`crate::ErrorKind`] — грамматика запроса/ответа, лимиты парсера,
/// классификация статуса (см. [`classify`]).
pub async fn handshake_connect<S>(
    stream: &mut S,
    target: &str,
    auth: Option<&BasicAuth>,
    headers: &[(String, String)],
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let request = build_connect_request(target, auth, headers)?;
    stream
        .write_all(&request)
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "stream write failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| Error::new(ErrorKind::Io, "stream flush failed"))?;
    let response = parse_connect_response(stream).await?;
    classify(response.status_code).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Сервер-заглушка: читает запрос до терминатора заголовков, пишет
    /// заданный ответ (+ хвост).
    async fn serve(response: &'static [u8], client: tokio::io::DuplexStream) {
        let (mut source, mut sink) = tokio::io::split(client);
        // Запрос консумируется до CRLFCRLF (иначе запись клиента
        // зависла бы — хвост стрима не закрывается).
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            let read = source.read(&mut byte).await.expect("read");
            if read == 0 {
                break;
            }
            buf.extend_from_slice(&byte);
            if buf.len() > 65536 || buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let _ = sink.write_all(response).await;
        let _ = sink.flush().await;
    }

    #[tokio::test]
    async fn handshake_ok_leaves_trailing_bytes() {
        // Ответ 200 + ХВОСТОВЫЕ байты цели (контракт).
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(
            b"HTTP/1.1 200 Connection established\r\n\r\nTRAILING",
            server,
        ));
        handshake_connect(&mut client, "example.com:443", None, &[])
            .await
            .expect("handshake");
        // Хвост читаем на том же стриме.
        let mut rest = Vec::new();
        use tokio::io::AsyncReadExt;
        client.read_to_end(&mut rest).await.expect("read");
        assert_eq!(rest, b"TRAILING");
        handle.await.expect("server task");
    }

    #[tokio::test]
    async fn handshake_classification_parity() {
        // 407 — «HTTP need auth».
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            server,
        ));
        let err = handshake_connect(&mut client, "h:1", None, &[])
            .await
            .expect_err("407");
        assert_eq!(err.kind(), ErrorKind::AuthRequired);
        handle.await.expect("server task");

        // 405 — метод не разрешён.
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n", server));
        let err = handshake_connect(&mut client, "h:1", None, &[])
            .await
            .expect_err("405");
        assert_eq!(err.kind(), ErrorKind::MethodNotAllowed);
        handle.await.expect("server task");

        // 502 — статус сервера (код, НЕ текст прокси).
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(b"HTTP/1.1 502 Bad Gateway\r\n\r\n", server));
        let err = handshake_connect(&mut client, "h:1", None, &[])
            .await
            .expect_err("502");
        assert_eq!(err.kind(), ErrorKind::ServerStatus(502));
        handle.await.expect("server task");

        // 403 — иной не-200 (паритет «err code: %d»).
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(b"HTTP/1.1 403 Forbidden\r\n\r\n", server));
        let err = handshake_connect(&mut client, "h:1", None, &[])
            .await
            .expect_err("403");
        assert_eq!(err.kind(), ErrorKind::UnexpectedStatus(403));
        handle.await.expect("server task");

        // 100 — ОТКАЗ (задокументированное расхождение: не цикл).
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(serve(b"HTTP/1.1 100 Continue\r\n\r\n", server));
        let err = handshake_connect(&mut client, "h:1", None, &[])
            .await
            .expect_err("100");
        assert_eq!(err.kind(), ErrorKind::UnexpectedStatus(100));
        handle.await.expect("server task");
    }

    #[tokio::test]
    async fn handshake_with_credentials_sends_authorization() {
        // Учётные данные: сервер проверяет заголовок авторизации.
        let auth = BasicAuth::new("alice", "s3cret").expect("auth");
        // Ожидание сервера фиксируется ДО перемещения в задачу
        // (задача владеет своей копией).
        let expected_header = format!("Proxy-Authorization: Basic {}", auth.encoded_value());
        let (mut client, server) = duplex(4096);
        let handle = tokio::spawn(async move {
            let (mut source, mut sink) = tokio::io::split(server);
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = Vec::new();
            // Читаем до пустой строки (конец заголовков).
            loop {
                let mut byte = [0u8; 1];
                let read = source.read(&mut byte).await.expect("read");
                if read == 0 {
                    break;
                }
                buf.extend_from_slice(&byte);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(buf).expect("utf8");
            let status = if request.contains(&expected_header) {
                "HTTP/1.1 200 OK\r\n\r\n"
            } else {
                "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"
            };
            let _ = sink.write_all(status.as_bytes()).await;
            let _ = sink.flush().await;
        });
        handshake_connect(&mut client, "h:1", Some(&auth), &[])
            .await
            .expect("handshake with auth");
        handle.await.expect("server task");
    }
}
