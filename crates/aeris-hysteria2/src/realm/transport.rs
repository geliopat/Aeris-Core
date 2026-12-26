//! Транспорт control-канала Hysteria2 Realms (срез A4.3): HTTP/1.1
//! поверх ПРЕД-РЕЗОЛВНУТОГО TCP/TLS (паттерн `doh_h2.rs` — но БЕЗ
//! hyper-rustls: он форсирует ALPN из включённых схем и паникует на
//! пред-заданном списке; прямой стек `tokio-rustls` даёт точный
//! контроль ServerName/ALPN/верификатора — решения дизайна A4.3
//! D-A4.3-2…4).
//!
//! * Итерация по пред-резолвнутым адресам (порядок диспетчера;
//!   Happy-Eye-Balls стиль — прецедент `resolve_server`).
//! * TLS: `tokio_rustls::TlsConnector` из конфигурации диспетчера;
//!   согласованный ALPN ≠ `http/1.1` → fail-closed `Unsupported`
//!   (отсутствие согласования = неявный HTTP/1.1 — паритет Go TLS
//!   без ALPN).
//! * `hyper::client::conn::http1::handshake` поверх `TokioIo`;
//!   `Connection` драйвится отдельной задачей.
//! * Тело ответа: `Limited` кап [`MAX_RESPONSE_BODY`] (отклонение:
//!   AGENTS §4 bounded memory; см. [`crate::realm::control`]
//!   модуль-док).
//!
//! Отклонения (задокументированы):
//! * pooling-соединения Go `http.Transport` отсутствуют: КАЖДЫЙ
//!   запрос — новое соединение (после ответа — abort). Наблюдаемое
//!   поведение сервера идентично; TCP-churn выше (control-плоскость
//!   realm: единицы запросов на подключение).
//! * Общий таймаут ответа отсутствует (паритет: Go `http.Client`
//!   без `Timeout`); таймаут — только dial/TLS
//!   ([`HttpControlTransport::connect_timeout`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;

use crate::{Error, ErrorKind, Result};

/// Тип тела запроса control-канала (полное тело в памяти — запросы
/// малые: метаданные punch / адреса).
type ControlBody = Full<Bytes>;
/// Установленное соединение: sender + драйв-задача `Connection`.
type Established = (SendRequest<ControlBody>, tokio::task::JoinHandle<()>);

/// Кап тела ответа (см. модуль-док / control модуль-док).
const MAX_RESPONSE_BODY: usize = 1024 * 1024;

/// Ответ control-канала: статус + полное тело.
#[derive(Clone, Debug)]
pub(crate) struct ControlReply {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// HTTP-транспорт control-канала (конструкция — диспетчер из
/// realm-opts: адреса пред-резолвнуты, TLS-конфиг собран там же).
#[derive(Debug)]
pub(crate) struct HttpControlTransport {
    /// Пред-резолвнутые адреса (итерируются по порядку).
    addresses: Vec<SocketAddr>,
    /// TLS-конфигурация control-канала (`None` = plain HTTP).
    tls: Option<Arc<rustls::ClientConfig>>,
    /// ServerName для TLS (SNI; `None` при plain HTTP).
    server_name: Option<rustls::pki_types::ServerName<'static>>,
    /// Значение заголовка `Host` (host[:port] из serverURL — паритет
    /// Go `req.URL.Host`).
    host_header: String,
    /// Таймаут TCP+TLS dial на адрес (mihomo `TLSHandshakeTimeout`
    /// 10s — установка диспетчера).
    connect_timeout: Duration,
}

impl HttpControlTransport {
    /// Production-конструкция (диспетчер).
    #[must_use]
    pub(crate) fn new(
        addresses: Vec<SocketAddr>,
        tls: Option<Arc<rustls::ClientConfig>>,
        server_name: Option<rustls::pki_types::ServerName<'static>>,
        host_header: String,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            addresses,
            tls,
            server_name,
            host_header,
            connect_timeout,
        }
    }

    /// Конструкция для юнит-тестов wire-логики (никогда не доит).
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            addresses: Vec::new(),
            tls: None,
            server_name: None,
            host_header: "test".to_string(),
            connect_timeout: Duration::from_secs(5),
        }
    }

    /// Dial: итерация по адресам; ошибка последнего — итоговая
    /// (паритет Go: одна попытка; наши адреса — эквивалент
    /// Happy-Eye-Balls прецедента `resolve_server`).
    async fn dial(&self) -> Result<Established> {
        if self.addresses.is_empty() {
            return Err(Error::new(ErrorKind::Io, "no control addresses"));
        }
        let mut last_err = None;
        for addr in &self.addresses {
            match self.dial_one(*addr).await {
                Ok(v) => return Ok(v),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.expect("цикл ≥ 1 итерации"))
    }

    /// Dial одного адреса: TCP (+TLS) с таймаутом → ALPN-гейт →
    /// hyper handshake → драйв-задача.
    async fn dial_one(&self, addr: SocketAddr) -> Result<Established> {
        let tcp = tokio::time::timeout(self.connect_timeout, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| Error::new(ErrorKind::Io, "control dial timed out"))?
            .map_err(|e| Error::with_context(ErrorKind::Io, "control dial", e.to_string()))?;
        // Ветки РАЗНЫХ типов IO → handshake в каждой (типы
        // sender/задачи унифицируются анонсом [`Established`]).
        if let (Some(tls), Some(name)) = (&self.tls, &self.server_name) {
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
            let stream =
                tokio::time::timeout(self.connect_timeout, connector.connect(name.clone(), tcp))
                    .await
                    .map_err(|_| Error::new(ErrorKind::Io, "control tls timed out"))?
                    .map_err(|e| {
                        Error::with_context(ErrorKind::Io, "control tls", e.to_string())
                    })?;
            // ALPN-гейт (дизайн A4.3): согласованный ≠ http/1.1 →
            // fail-closed; отсутствие согласования = неявный 1.1.
            // (tokio-rustls: `get_ref().1` — CommonState с alpn_protocol.)
            if let Some(alpn) = stream.get_ref().1.alpn_protocol()
                && alpn != b"http/1.1".as_slice()
            {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "control channel ALPN is not http/1.1",
                ));
            }
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| {
                    Error::with_context(ErrorKind::Io, "control handshake", e.to_string())
                })?;
            let conn_task = tokio::spawn(async move {
                let _ = connection.await;
            });
            return Ok((sender, conn_task));
        }
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| Error::with_context(ErrorKind::Io, "control handshake", e.to_string()))?;
        let conn_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok((sender, conn_task))
    }

    /// Запрос-ответ (паритет `doJSON`-транспорта): тело собирается
    /// с капом; соединение закрывается после ответа (отклонение:
    /// pooling Go — см. модуль-док).
    pub(crate) async fn request(
        &self,
        method: hyper::Method,
        path: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<ControlReply> {
        let (mut sender, conn_task) = self.dial().await?;
        let reply = self
            .send_and_collect(&mut sender, method, path, headers, body)
            .await;
        conn_task.abort();
        reply
    }

    /// Сборка запроса: origin-form URI + явный `Host` (паритет Go
    /// `req.URL.Host`); заголовки — валидация имён/значений
    /// fail-closed.
    fn build_request(
        &self,
        method: hyper::Method,
        path: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<hyper::Request<ControlBody>> {
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, self.host_header.as_str());
        for (name, value) in headers {
            let header_name =
                hyper::header::HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                    Error::with_context(
                        ErrorKind::InvalidConfig,
                        "control header name",
                        e.to_string(),
                    )
                })?;
            let header_value = hyper::header::HeaderValue::from_str(&value).map_err(|e| {
                Error::with_context(
                    ErrorKind::InvalidConfig,
                    "control header value",
                    e.to_string(),
                )
            })?;
            builder = builder.header(header_name, header_value);
        }
        let body_bytes = body.unwrap_or_default();
        builder
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| Error::with_context(ErrorKind::Io, "control request build", e.to_string()))
    }

    /// Отправка + сборка тела с капом.
    async fn send_and_collect(
        &self,
        sender: &mut SendRequest<ControlBody>,
        method: hyper::Method,
        path: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<ControlReply> {
        let request = self.build_request(method, path, headers, body)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| Error::with_context(ErrorKind::Io, "control request", e.to_string()))?;
        let status = response.status().as_u16();
        let limited = Limited::new(response.into_body(), MAX_RESPONSE_BODY);
        let collected = BodyExt::collect(limited).await.map_err(|e| {
            Error::with_context(ErrorKind::Io, "control response body", e.to_string())
        })?;
        Ok(ControlReply {
            status,
            body: collected.to_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- build_request (origin-form + Host + заголовки) ---------------------

    #[test]
    fn build_request_origin_form_and_host() {
        let transport = HttpControlTransport::for_test();
        let req = transport
            .build_request(
                hyper::Method::POST,
                "/v1/realm%20id/connect",
                vec![("authorization".to_string(), "Bearer tok".to_string())],
                Some(b"{}".to_vec()),
            )
            .expect("сборка");
        assert_eq!(req.method(), hyper::Method::POST);
        // origin-form URI (паритет Go: RequestURI = путь+query).
        assert_eq!(req.uri().to_string(), "/v1/realm%20id/connect");
        // Явный Host из конструкции (паритет req.URL.Host).
        assert_eq!(req.headers().get(hyper::header::HOST).unwrap(), "test");
        assert_eq!(req.headers().get("authorization").unwrap(), "Bearer tok");
    }

    #[test]
    fn build_request_rejects_bad_header_name() {
        let transport = HttpControlTransport::for_test();
        // Имя с пробелом — невалидно (валидация fail-closed).
        let err = transport
            .build_request(
                hyper::Method::GET,
                "/x",
                vec![("bad name".to_string(), "v".to_string())],
                None,
            )
            .expect_err("имя с пробелом");
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "control header name");
    }

    #[test]
    fn build_request_rejects_bad_header_value() {
        let transport = HttpControlTransport::for_test();
        // '\n' в значении — попытка инъекции → отклонение.
        let err = transport
            .build_request(
                hyper::Method::GET,
                "/x",
                vec![("ok".to_string(), "bad\nvalue".to_string())],
                None,
            )
            .expect_err("значение с '\\n'");
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(err.detail(), "control header value");
    }

    #[test]
    fn build_request_without_body_builds() {
        let transport = HttpControlTransport::for_test();
        // Тела нет → пустое тело (паритет Go: requestBody == nil);
        // Host присутствует ВСЕГДА.
        let req = transport
            .build_request(hyper::Method::DELETE, "/v1/r", vec![], None)
            .expect("сборка без тела");
        assert_eq!(req.method(), hyper::Method::DELETE);
        assert_eq!(req.headers().get(hyper::header::HOST).unwrap(), "test");
        assert!(req.headers().get("content-type").is_none());
    }

    // -- dial ---------------------------------------------------------------

    #[tokio::test]
    async fn dial_without_addresses_fails() {
        let transport = HttpControlTransport::for_test();
        // Пустой список адресов → ошибка до всякого IO.
        let err = transport.dial().await.expect_err("пустые адреса");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "no control addresses");
    }
}
