//! Абстракция сессии мультиплексора (clean-room порт).
//!
//! # Parity target
//!
//! `metacubex/sing-mux@v0.3.12/session.go:14-21` (`abstractSession`):
//! `Open(tcpTimeout)` / `Accept` / `NumStreams` / `Close` /
//! `IsClosed` / `CanTakeNewRequest`. Реализации: [`crate::smux`]
//! (протокол smux v1), [`crate::yamux`], [`crate::h2mux`].
//!
//! # Отличие от эталона (задокументировано)
//!
//! `Accept` в трейте ОТСУТСТВУЕТ: Aeris — клиент-обёртка
//! (`parser.go:234-248` оборачивает исходящий адаптер), входящих
//! сессий не бывает. Серверная сторона для интероп-тестов живёт в
//! [`crate::tests`] и работает с wire-грамматикой напрямую.
//! `Open(tcpTimeout)` в эталоне — дедлайн на установку TCP-
//! соединения (для yamux — и на ACK стрима, `session.go:91-95`);
//! здесь дедлайн применяется пулом к диалу underlying-соединения;
//! smux/yamux-стрим открывается немедленно (паритет v1-без-
//! хендшейка), h2mux-`open` ждёт `:status 200` с дедлайном
//! сессии (паритет `Open(tcpTimeout)` → RoundTrip, `h2mux.go:212-
//! 231`).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Дуплекс-стрим сессии (объектная поверхность пула: пул знает
/// только про чтение/запись; `Send` — таск-дисциплина диалера).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Адаптер `Box<dyn Stream>` → `AsyncRead + AsyncWrite` (делегирование;
/// `Box<dyn Stream>` сам по себе эти трейты не реализует).
pub struct BoxedStream(Box<dyn Stream>);

impl BoxedStream {
    /// Obёрнуть boxed-стрим.
    #[must_use]
    pub const fn new(inner: Box<dyn Stream>) -> Self {
        BoxedStream(inner)
    }
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// boxed future открытия стрима.
pub type BoxStreamFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = io::Result<Box<dyn Stream>>> + Send + 'a>>;

/// Сессия мультиплекс-протокола: пул стримов над одним
/// underlying-соединением (паритет `abstractSession` без `Accept`,
/// док модуля).
pub trait Session: Send + Sync + 'static {
    /// Открыть исходящий стрим.
    fn open(&self) -> BoxStreamFuture<'_>;

    ///Aktивные стримы сессии (пороги пула — паритет
    /// `client.go:172-189`).
    fn num_streams(&self) -> usize;

    ///Закрыть сессию (FIN-кадры + writer; стримы получают EOF).
    fn close(&self);

    ///Сессия закрыта (вытеснение из пула — паритет `IsClosed`).
    fn is_closed(&self) -> bool;

    ///Может ли сессия принять новые запросы (паритет
    /// `CanTakeNewRequest`: smux/yamux — всегда `true`).
    fn can_take_new_request(&self) -> bool {
        true
    }
}
