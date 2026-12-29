//! One SNTP exchange over UDP — parity `metacubex/sing/common/ntp::Exchange`
//! (clean room, semantics from the reference):
//!
//! - bound socket → 5-second deadline covering the exchange (the reference
//!   sets one absolute socket deadline `time.Now()+5s` for write+read);
//! - request via [`crate::sntp::build_request`]: 8 random bytes fill the
//!   `TransmitTime` quirk field; on CSPRNG failure the reference falls back
//!   to the real send time — mirrored exactly;
//! - the real send wall time is recorded just before the write and the
//!   elapsed time is measured after the read (reference: `time.Now()` +
//!   `time.Since` monotonic delta);
//! - response parsed with the local send time overwriting the echoed
//!   `OriginTime` (the reference's OriginTime-overwrite quirk).

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::error::NtpError;
use crate::offset;
use crate::path::NtpPath;
use crate::sntp::{self, Response};

/// Exchange deadline (parity: reference `defaultTimeout = 5 * time.Second`).
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Perform one SNTP exchange against `server` over the bound `socket`.
///
/// `socket` must be bound (the reference dials a UDP connection; callers
/// own the socket — test-friendly and reusable across updates). The
/// public socket API is unchanged (the pre-12-6c shape); the exchange
/// core rides the [`NtpPath`] seam underneath (12-6c — one mechanics
/// source for the plain and the injected paths).
///
/// # Errors
///
/// [`NtpError::Io`] on UDP send/receive failure, [`NtpError::Timeout`]
/// when the exchange exceeds the 5-second deadline, [`NtpError::ShortResponse`]
/// when the server answers with fewer than 48 bytes.
pub async fn exchange(socket: &UdpSocket, server: SocketAddr) -> Result<Response, NtpError> {
    exchange_with(&mut SocketPath(socket), server).await
}

/// One SNTP exchange over an injected path (the 12-6c seam core): the
/// deadline/quirk/parse semantics identical to [`exchange`] (the
/// timeout wraps the whole exchange — the reference's one absolute
/// socket deadline).
///
/// # Errors
///
/// The same as [`exchange`] (`Io` / `Timeout` / `ShortResponse`).
pub async fn exchange_with<P: NtpPath>(
    path: &mut P,
    server: SocketAddr,
) -> Result<Response, NtpError> {
    timeout(EXCHANGE_TIMEOUT, exchange_with_inner(path, server))
        .await
        .map_err(|_| NtpError::Timeout)?
}

/// The borrowing adapter: the public [`exchange`] keeps its socket API
/// over the path core (one mechanics source).
struct SocketPath<'a>(&'a UdpSocket);

impl NtpPath for SocketPath<'_> {
    async fn send_request(&mut self, server: SocketAddr, request: &[u8]) -> io::Result<()> {
        // The send count is not part of the seam contract (see
        // `UdpPath` — the trait Output is `()`).
        self.0.send_to(request, server).await?;
        Ok(())
    }

    async fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf).await
    }
}

async fn exchange_with_inner<P: NtpPath>(
    path: &mut P,
    server: SocketAddr,
) -> Result<Response, NtpError> {
    // 8 random bytes for the TransmitTime quirk field; on CSPRNG failure
    // fall back to the real send time encoded as Q32.32 (reference parity).
    let mut rnd = [0u8; 8];
    let rnd_ok = aws_lc_rs::rand::fill(&mut rnd).is_ok();

    // Wall-clock send time BEFORE the write (parity: `xmitTime = time.Now()`
    // immediately after building the request — the BARE system clock, never
    // the offset-adjusted one); the elapsed measure is monotonic (parity:
    // `time.Since(xmitTime)`).
    let send_unix_nanos = offset::system_unix_nanos();
    let send_instant = std::time::Instant::now();

    // The request encodes either the random quirk bytes or the fallback
    // send time (reference: `toNtpTime(xmitTime)` on rand failure). The
    // fallback value is only observable on the wire in the failure path.
    let request = if rnd_ok {
        sntp::build_request(&rnd)
    } else {
        // Encode the send time as Q32.32 (the fallback path); exact byte
        // content does not matter beyond being a valid timestamp.
        let mut fallback = [0u8; 8];
        fallback.copy_from_slice(&sntp::send_time_q32(send_unix_nanos).to_be_bytes());
        sntp::build_request(&fallback)
    };

    path.send_request(server, &request)
        .await
        .map_err(NtpError::io)?;

    let mut buf = [0u8; sntp::MSG_LEN];
    let n = path.recv_response(&mut buf).await.map_err(NtpError::io)?;
    let elapsed = send_instant.elapsed();

    if n < sntp::MSG_LEN {
        return Err(NtpError::ShortResponse { len: n });
    }

    let recv_unix_nanos = send_unix_nanos + i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX);
    Ok(sntp::parse_response(
        &buf,
        i64::try_from(send_unix_nanos).unwrap_or(i64::MAX),
        i64::try_from(recv_unix_nanos).unwrap_or(i64::MAX),
    ))
}
