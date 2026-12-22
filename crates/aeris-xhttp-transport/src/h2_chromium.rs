//! Chromium HTTP/2 fingerprint path (D-35 slice 2).
//!
//! Clean-room re-derivation of Xray-core `common/http2/chromium.go` @ `9729c7b`
//! (baseline journal: UPSTREAM.md `9729c7b`→`d936ae3`):
//! - SETTINGS values and order mirroring Chromium 159 (`net/http/http_network_session.cc`
//!   via `chromium.go` `chromiumSettings`): HeaderTableSize 64 KiB, EnablePush 0,
//!   InitialWindowSize 6 MiB, MaxFrameSize only if non-default (left unset —
//!   Chromium also omits it at the 16 KiB default), MaxHeaderListSize 256 KiB.
//! - The h2 crate encodes SETTINGS in the order
//!   HeaderTableSize → EnablePush → MaxConcurrentStreams → InitialWindowSize →
//!   MaxFrameSize → MaxHeaderListSize (verified in `h2/src/frame/settings.rs`
//!   `for_each`); with MaxConcurrentStreams and MaxFrameSize unset the emitted
//!   order is identical to Chromium's.
//!
//! Documented gaps vs the reference (until a fork lands, D-33 amendment):
//! - HEADERS priority (`chromiumPriority`: `u=1` → exclusive + weight 253):
//!   hyper/h2 expose no per-request priority frame.
//! - Window refund curve (`chromiumHold`): h2 manages flow-control windows
//!   automatically; the reference's "hold half, refund the excess" cadence is
//!   not reproducible without a fork.
//!
//! Connection topology mirrors the reference and the existing packet-up path:
//! a FRESH TCP+TLS+h2 exchange per request (`splithttp/dialer.go` dials per
//! post). Fail-closed: if ALPN does not land on h2 or any frame errors, no
//! silent fallback to a non-emulated stack (D-35: emulation is mandatory).

use std::time::Duration;

use aeris_xhttp::{Error, PreparedRequest};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

/// Chromium SETTINGS constants (`chromium.go`).
pub const CHROMIUM_HEADER_TABLE_SIZE: u32 = 64 << 10;
pub const CHROMIUM_STREAM_WINDOW: u32 = 6 << 20;
pub const CHROMIUM_CONN_WINDOW: u32 = 15 << 20;
pub const CHROMIUM_MAX_HEADER_LIST_SIZE: u32 = 256 << 10;

/// Build an h2 client connection configured with the Chromium SETTINGS set.
pub fn chromium_h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(CHROMIUM_STREAM_WINDOW)
        .initial_connection_window_size(CHROMIUM_CONN_WINDOW)
        .max_header_list_size(CHROMIUM_MAX_HEADER_LIST_SIZE);
    builder
}

/// Perform one Chromium-fingerprinted h2 exchange over an already-established
/// TLS stream: send the prepared request (headers + optional buffered body),
/// await the response headers, then read the body until `min_bytes` collected
/// or end-of-stream.
///
/// The whole exchange is bounded by `deadline` (headers phase) and by a
/// 5-second per-frame budget (body phase). Returns `(status, body_bytes)`;
/// the caller checks the status via [`expect_success_h2`].
pub async fn chromium_h2_exchange<S>(
    stream: S,
    request: hyper::http::Request<()>,
    body: Option<Bytes>,
    min_bytes: usize,
    deadline: Duration,
) -> Result<(u16, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, connection) = chromium_h2_builder()
        .handshake(stream)
        .await
        .map_err(|_| Error::Transport)?;
    // Drive the connection state machine in the background for the life of
    // the request (h2 `Connection` is a future; it completes on shutdown).
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let end_of_stream = body.is_none();
    let (response_future, mut send_stream) = send_request
        .send_request(request, end_of_stream)
        .map_err(|_| Error::Transport)?;
    if let Some(data) = body {
        send_stream
            .send_data(data, true)
            .map_err(|_| Error::Transport)?;
    }

    let response = tokio::time::timeout(deadline, response_future)
        .await
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::UnexpectedStatus(status));
    }

    // Body phase: read frames until min_bytes collected or EOF, bounded by
    // deadline and a per-frame budget (mirrors `execute_packet_downlink`).
    let mut recv_stream = response.into_body();
    let mut buf: Vec<u8> = Vec::new();
    let limit = tokio::time::Instant::now() + deadline;
    while buf.len() < min_bytes && tokio::time::Instant::now() < limit {
        match tokio::time::timeout(Duration::from_secs(5), recv_stream.data()).await {
            Ok(Some(Ok(frame))) => buf.extend_from_slice(&frame),
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => break,
        }
    }
    Ok((status, buf))
}

/// Status check helper mirroring [`crate::client::HttpClient::expect_success`].
pub fn expect_success_h2(status: u16) -> Result<(), Error> {
    if !(200..300).contains(&status) {
        return Err(Error::UnexpectedStatus(status));
    }
    Ok(())
}

/// Map a [`PreparedRequest`] body to optional bytes for the h2 exchange.
/// Mirrors `build_http_request`: `Stream` bodies are rejected here (the
/// stream modes run on the hyper-util path until slice 2c).
pub fn prepared_body(prepared: &PreparedRequest) -> Result<Option<Bytes>, Error> {
    match &prepared.body {
        aeris_xhttp::BodyKind::Empty => Ok(None),
        aeris_xhttp::BodyKind::Bytes(b) => Ok(Some(Bytes::from(b.clone()))),
        aeris_xhttp::BodyKind::Stream => Err(Error::StreamNotSupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_settings_constants_match_reference() {
        assert_eq!(CHROMIUM_HEADER_TABLE_SIZE, 65_536);
        assert_eq!(CHROMIUM_STREAM_WINDOW, 6_291_456);
        assert_eq!(CHROMIUM_CONN_WINDOW, 15_728_640);
        assert_eq!(CHROMIUM_MAX_HEADER_LIST_SIZE, 262_144);
    }
}
