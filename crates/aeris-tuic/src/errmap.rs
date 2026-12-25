//! Mapping helpers: quinn transport errors → crate [`Error`] (internal).
//!
//! quinn error `Display` strings are peer/transport diagnostics — never
//! secrets — so they travel in [`Error::context`] for operator visibility.

use quinn::{ConnectionError, ReadError, SendDatagramError, WriteError};

use crate::{Error, ErrorKind};

/// Map a [`ConnectionError`] (handshake / open_bi / connection state).
pub(crate) fn map_conn_error(e: ConnectionError) -> Error {
    match e {
        ConnectionError::LocallyClosed => {
            Error::new(ErrorKind::Closed, "connection closed locally")
        }
        ConnectionError::ConnectionClosed(_) => {
            Error::new(ErrorKind::Closed, "connection closed by peer")
        }
        other => Error::with_context(ErrorKind::Io, "quinn connection error", other.to_string()),
    }
}

/// Map a [`ReadError`] from a receive stream.
///
/// Note: a CLEAN peer finish is not an error — `RecvStream::read` yields
/// `Ok(None)` (handled by callers as EOF); only abnormal ends map here.
pub(crate) fn map_read_error(e: ReadError) -> Error {
    match e {
        ReadError::Reset(code) => Error::with_context(
            ErrorKind::Closed,
            "stream reset by peer",
            format!("error code {code}"),
        ),
        ReadError::ConnectionLost(c) => map_conn_error(c),
        ReadError::ClosedStream => Error::new(ErrorKind::Closed, "stream closed"),
        ReadError::IllegalOrderedRead => {
            Error::new(ErrorKind::InvalidFrame, "ordered read after unordered read")
        }
        ReadError::ZeroRttRejected => Error::new(ErrorKind::Io, "0-RTT rejected"),
    }
}

/// Map a [`WriteError`] from a send stream.
pub(crate) fn map_write_error(e: WriteError) -> Error {
    match e {
        WriteError::Stopped(code) => Error::with_context(
            ErrorKind::Closed,
            "sending stopped by peer",
            format!("error code {code}"),
        ),
        WriteError::ConnectionLost(c) => map_conn_error(c),
        WriteError::ClosedStream => Error::new(ErrorKind::Closed, "stream closed"),
        WriteError::ZeroRttRejected => Error::new(ErrorKind::Io, "0-RTT rejected"),
    }
}

/// Map a [`SendDatagramError`] from a QUIC datagram send.
pub(crate) fn map_send_error(e: SendDatagramError) -> Error {
    match e {
        SendDatagramError::UnsupportedByPeer => {
            Error::new(ErrorKind::Unsupported, "datagrams not supported by peer")
        }
        SendDatagramError::Disabled => {
            Error::new(ErrorKind::Unsupported, "datagram support disabled locally")
        }
        SendDatagramError::TooLarge => Error::new(ErrorKind::InvalidFrame, "datagram too large"),
        SendDatagramError::ConnectionLost(c) => map_conn_error(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use quinn::{ConnectionClose, TransportErrorCode, VarInt};

    /// `ConnectionError::ConnectionClosed` с конструируемым payload
    /// (все поля публичны — харнес не нужен).
    fn conn_closed() -> ConnectionError {
        ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: TransportErrorCode::INTERNAL_ERROR,
            frame_type: None,
            reason: Bytes::new(),
        })
    }

    #[test]
    fn map_conn_error_all_arms() {
        let e = map_conn_error(ConnectionError::LocallyClosed);
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "connection closed locally");
        assert_eq!(e.context(), None);

        let e = map_conn_error(conn_closed());
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "connection closed by peer");

        // Прочие варианты — диагностика quinn travelling в context
        // (не секрет: транспортные ошибки пира).
        for other in [
            ConnectionError::VersionMismatch,
            ConnectionError::Reset,
            ConnectionError::TimedOut,
            ConnectionError::CidsExhausted,
        ] {
            let e = map_conn_error(other);
            assert_eq!(e.kind(), ErrorKind::Io);
            assert_eq!(e.detail(), "quinn connection error");
            assert!(e.context().is_some());
            // Секретов в контексте нет — это Display исходной ошибки.
            assert!(!e.context().unwrap().is_empty());
        }
    }

    #[test]
    fn map_read_error_all_arms() {
        let e = map_read_error(ReadError::Reset(VarInt::from_u32(42)));
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "stream reset by peer");
        assert_eq!(e.context().unwrap(), "error code 42");

        let e = map_read_error(ReadError::ConnectionLost(ConnectionError::LocallyClosed));
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "connection closed locally");

        let e = map_read_error(ReadError::ClosedStream);
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "stream closed");

        let e = map_read_error(ReadError::IllegalOrderedRead);
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "ordered read after unordered read");

        let e = map_read_error(ReadError::ZeroRttRejected);
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "0-RTT rejected");
    }

    #[test]
    fn map_write_error_all_arms() {
        let e = map_write_error(WriteError::Stopped(VarInt::from_u32(7)));
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "sending stopped by peer");
        assert_eq!(e.context().unwrap(), "error code 7");

        let e = map_write_error(WriteError::ConnectionLost(conn_closed()));
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "connection closed by peer");

        let e = map_write_error(WriteError::ClosedStream);
        assert_eq!(e.kind(), ErrorKind::Closed);
        assert_eq!(e.detail(), "stream closed");

        let e = map_write_error(WriteError::ZeroRttRejected);
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "0-RTT rejected");
    }

    #[test]
    fn map_send_error_all_arms() {
        let e = map_send_error(SendDatagramError::UnsupportedByPeer);
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert_eq!(e.detail(), "datagrams not supported by peer");

        let e = map_send_error(SendDatagramError::Disabled);
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert_eq!(e.detail(), "datagram support disabled locally");

        let e = map_send_error(SendDatagramError::TooLarge);
        assert_eq!(e.kind(), ErrorKind::InvalidFrame);
        assert_eq!(e.detail(), "datagram too large");

        let e = map_send_error(SendDatagramError::ConnectionLost(ConnectionError::Reset));
        assert_eq!(e.kind(), ErrorKind::Io);
        assert_eq!(e.detail(), "quinn connection error");
    }
}
