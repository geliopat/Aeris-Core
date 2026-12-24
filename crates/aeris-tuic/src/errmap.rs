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
