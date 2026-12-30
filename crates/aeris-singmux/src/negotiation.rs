//! Переговорный префикс сессии (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12/protocol_conn.go:11-51`
//! (`protocolConn`): заголовок [`Request`](crate::protocol::Request)
//! ПРЕФИКСУЕТ ПЕРВУЮ запись сессии (флаг `requestWritten`;
//! последующие записи — прозрачные). Серверная сторона читает его
//! [`ReadRequest`](crate::protocol::Request) — здесь только
//! клиентская запись (Aeris — клиент-обёртка; сервер sing-mux в
//! ядре нет).
//!
//! # Отличие от эталона (задокументировано)
//!
//! Эталон склеивает заголовок и payload ОДНИМ `Write`
//! (`protocol_conn.go:43-44`); здесь — `write_all` заголовка, затем
//! форвард записи: на TCP-потоке граница записей не наблюдаема
//! пиром (нулевое wire-расхождение).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `ready!`-эквивалент: Poll→значение или ранний возврат Pending.
macro_rules! ready {
    ($expr:expr) => {
        match $expr {
            Poll::Ready(value) => value,
            Poll::Pending => return Poll::Pending,
        }
    };
}

/// Стрим с переговорным заголовком к первой записи.
pub struct NegotiatedStream<S> {
    inner: S,
    /// Скодированный заголовок (опорожняется после первой записи).
    header: Vec<u8>,
}

impl<S> NegotiatedStream<S> {
    /// Obёрнуть `inner` заголовком [`Request`](crate::protocol::Request).
    #[must_use]
    pub fn new(inner: S, header: Vec<u8>) -> Self {
        NegotiatedStream { inner, header }
    }

    ///BORROW доступ к внутреннему стриму (для обёрток поверх).
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    ///BORROW изменяемый доступ к внутреннему стриму.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NegotiatedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NegotiatedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.header.is_empty() {
            // Первая запись: заголовок ЦЕЛИКОМ, затем payload
            // (граница не наблюдаема — док модуля).
            let written = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.header))?;
            debug_assert_eq!(written, this.header.len());
            this.header.clear();
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
