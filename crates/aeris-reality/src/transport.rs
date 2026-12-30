//! Async REALITY client transport: handshake drive + application-data path.
//!
//! Wires the proven REALITY pieces (`handshake::build_reality_client_hello`
//! for the sealed `ClientHello`, `verify::verify_cert_hmac` for the live
//! certificate check) onto a caller-supplied byte stream (generic — the
//! plain tokio socket or the lazy TFO wrapper, C7 tfo срез 12-40d),
//! mirroring the reference `UClient` loop (clean room, D-26/D-29). Proven end-to-end
//! against a real Xray server by `tests/xray_reality_server.rs`.
//!
//! # TLS stack boundary (D-33)
//!
//! This module is the sanctioned `torajs-tls` exception: REALITY needs raw
//! pre-encryption record access (session-ID slot patch), which `rustls`
//! structurally cannot expose. Everything else stays on the audited rustls
//! stack.
//!
//! # Verification semantics
//!
//! [`RealityVerifier`] applies the REALITY certificate check only: HMAC-SHA512
//! over the certificate's raw ed25519 public key, keyed by the handshake auth
//! key. A match proves the peer holds the REALITY private key. Ordinary
//! chain/name/time checks are deliberately skipped — the certificate is
//! synthetic (self-signed, pre-epoch dated) by protocol design, and the
//! reference client does not run chain validation either.
//!
//! # Lifetimes
//!
//! The TLS connection borrows the `ClientHello` (which borrows the config's
//! SNI) and the codec buffers, so it cannot outlive this module's frame.
//! [`reality_exchange`] therefore hands the caller the live connection and
//! stream to its closure (`send_record`/`recv_records` drive the data path).

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use torajs_crypto::cpu::CpuFeatures;
use torajs_crypto::sha2::Sha256;
use torajs_tls::AlertDescription;
use torajs_tls::client::{
    Connection, RECOMMENDED_BUFFER_LEN, ServerCheck, ServerFlight, ServerHelloMessage,
};
use torajs_tls::key_schedule::Transcript;
use torajs_tls::torajs_x509::{Cert, ServerName, UnixTime};

use crate::config::RealityConfig;
use crate::error::Error;
use crate::handshake::build_reality_client_hello;
use crate::verify::verify_cert_hmac;

/// REALITY certificate check: HMAC-SHA512(auth_key, cert SPKI) compared
/// against the certificate's signature field (constant time, `verify.rs`).
/// Implements the reference `VerifyPeerCertificate` semantics; see the module
/// docs for why chain/name/time checks are skipped.
pub struct RealityVerifier {
    auth_key: [u8; 32],
}

impl RealityVerifier {
    /// Build a verifier from the handshake auth key.
    #[must_use]
    pub fn new(auth_key: [u8; 32]) -> Self {
        Self { auth_key }
    }
}

impl torajs_tls::client::ServerCertVerifier for RealityVerifier {
    fn verify_server_cert<'a>(
        &self,
        end_entity: &Cert<'a>,
        _intermediates: &[&'a [u8]],
        _server_name: &ServerName<'_>,
        _now: UnixTime,
    ) -> Result<(), torajs_tls::Rejection> {
        // Xray's VerifyPeerCertificate HMACs the RAW ed25519 key bytes
        // (Go `x509.Certificate.PublicKey`), not the SPKI DER. Extract the
        // raw key from the fixed-layout SPKI; fail closed on any mismatch.
        let raw_key = crate::verify::ed25519_spki_raw_key(end_entity.spki()).ok_or_else(|| {
            torajs_tls::Rejection::with_alert(AlertDescription::AccessDenied)
                .expect("AccessDenied is an error-level alert")
        })?;
        verify_cert_hmac(&self.auth_key, raw_key, end_entity.signature()).map_err(|_| {
            torajs_tls::Rejection::with_alert(AlertDescription::AccessDenied)
                .expect("AccessDenied is an error-level alert")
        })
    }
}

/// Send one protected application-data record over the live connection.
///
/// Generic over the byte stream (C7 tfo — срез 12-40d: the lazy TFO
/// wrapper rides the record layer without the crate knowing about it).
///
/// # Errors
///
/// [`Error::RecordTooLarge`] when the payload exceeds one record's room,
/// [`Error::Handshake`] on a codec failure, [`Error::Io`] on socket failure.
pub async fn send_record<S>(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut S,
    payload: &[u8],
) -> Result<(), Error>
where
    S: AsyncWrite + Unpin,
{
    let room = conn.write_plain().map_err(|_| Error::Handshake)?;
    if room.len() < payload.len() {
        return Err(Error::RecordTooLarge);
    }
    room[..payload.len()].copy_from_slice(payload);
    conn.encrypt_in_place(payload.len())
        .map_err(|_| Error::Handshake)?;
    let out = conn.send_buf();
    let n = out.len();
    stream.write_all(&out[..n]).await.map_err(|e| io_kind(&e))?;
    conn.send_ack(n).map_err(|_| Error::Handshake)?;
    Ok(())
}

/// Read decrypted records until at least `min_bytes` bytes accumulate, the
/// deadline passes, or the peer closes. Returns what accumulated; the caller
/// checks the length.
///
/// # Errors
///
/// [`Error::Timeout`] when a single read exceeds the 8 s step limit,
/// [`Error::Handshake`] on a codec failure, [`Error::Io`] on socket failure.
pub async fn recv_records<S>(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut S,
    min_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + Unpin,
{
    let mut acc: Vec<u8> = Vec::new();
    while acc.len() < min_bytes {
        if Instant::now() >= deadline {
            break;
        }
        let space = conn.recv_buf();
        let k = timeout(Duration::from_secs(8), stream.read(space))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| io_kind(&e))?;
        if k == 0 {
            break; // peer closed
        }
        conn.recv_ack(k).map_err(|_| Error::Handshake)?;
        loop {
            let plain = conn.read_plain();
            if plain.is_empty() {
                break;
            }
            acc.extend_from_slice(plain);
            conn.read_ack(plain.len()).map_err(|_| Error::Handshake)?;
        }
    }
    Ok(acc)
}

fn io_kind(err: &std::io::Error) -> Error {
    Error::Io(err.kind())
}

/// Reads TLS records until the `ServerHello` (record type `0x16`, handshake
/// type `0x02`) is found. Returns the receive buffer, filled byte count, and
/// the byte range of the `ServerHello` message.
async fn read_server_hello<S>(
    stream: &mut S,
    deadline: Instant,
) -> Result<(Vec<u8>, usize, usize, usize), Error>
where
    S: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; RECOMMENDED_BUFFER_LEN];
    let mut filled = 0usize;
    let mut sh_start = 0usize;
    let mut sh_end = 0usize;
    loop {
        let mut off = 0usize;
        let mut found = false;
        while off + 5 <= filled {
            match buf[off] {
                0x16 => {
                    let rlen = usize::from(u16::from_be_bytes([buf[off + 3], buf[off + 4]]));
                    if off + 5 + rlen > filled {
                        break; // record not fully buffered yet
                    }
                    if buf[off + 5] == 0x02 {
                        sh_start = off + 5;
                        sh_end = off + 5 + rlen;
                        found = true;
                        break;
                    }
                    off += 5 + rlen;
                }
                0x15 => {
                    let alert_len = usize::from(buf[off + 4]);
                    let alert = buf.get(off + 5..off + 5 + alert_len).unwrap_or(&[]);
                    let (level, description) = match alert {
                        [l, d] => (*l, *d),
                        _ => (0, 0),
                    };
                    return Err(Error::ServerAlert { level, description });
                }
                _ => off += 1,
            }
        }
        if found {
            return Ok((buf, filled, sh_start, sh_end));
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        let space = &mut buf[filled..];
        let k = timeout(Duration::from_secs(8), stream.read(space))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| io_kind(&e))?;
        if k == 0 {
            return Err(Error::Handshake); // peer closed without ServerHello
        }
        filled += k;
    }
}

/// Drives the TLS 1.3 handshake to completion over `stream`.
async fn drive_handshake<S>(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut S,
    deadline: Instant,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for _ in 0..32 {
        if !conn.is_handshaking() {
            break;
        }
        let out = conn.send_buf();
        if !out.is_empty() {
            let n = out.len();
            stream.write_all(&out[..n]).await.map_err(|e| io_kind(&e))?;
            conn.send_ack(n).map_err(|_| Error::Handshake)?;
        }
        let space = conn.recv_buf();
        if !space.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let step = remaining.min(Duration::from_secs(5));
            let k = timeout(step, stream.read(space))
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|e| io_kind(&e))?;
            if k > 0 {
                conn.recv_ack(k).map_err(|_| Error::Handshake)?;
            }
        }
        if conn.error().is_some() {
            return Err(Error::Handshake);
        }
    }
    if conn.is_handshaking() {
        return Err(Error::Timeout);
    }
    if conn.error().is_some() {
        return Err(Error::Handshake);
    }
    Ok(())
}

/// Runs the full REALITY client flow over `stream`: sealed `ClientHello`
/// (single source: `build_reality_client_hello`), TLS 1.3 handshake with live
/// HMAC certificate verification, then the caller's exchange closure on the
/// live connection via [`RealityData`].
///
/// The exchange future is boxed: the closure's future borrows the
/// `RealityData<'a>` argument, so the bound must be higher-ranked over `'a`
/// — type erasure is the expressible form (see `RealityData` docs).
///
/// Clean-room mirror of the reference `UClient` loop; proven end-to-end
/// against a real Xray server by the crate's interop tests.
///
/// # Errors
///
/// [`Error::Handshake`] on any protocol-level failure (including a refused
/// certificate HMAC), [`Error::Io`] on socket failures, [`Error::Timeout`]
/// when the deadline passes, [`Error::ServerAlert`] when the server alerts
/// before the handshake completes, plus the config/seal errors from
/// [`build_reality_client_hello`].
pub async fn reality_exchange<S, T, F>(
    stream: &mut S,
    config: &RealityConfig,
    deadline: Instant,
    exchange: F,
) -> Result<T, Error>
where
    // Generic byte stream (C7 tfo — срез 12-40d: the lazy TFO wrapper
    // and the plain tokio stream ride the same exchange; the bounds
    // are the I/O surface the drive uses — no socket-specific calls).
    S: AsyncRead + AsyncWrite + Unpin,
    // The exchange future is boxed and bounded by the borrow lifetime `'d`
    // only — NOT by `Connection`'s own lifetime parameters, which are
    // invariant and would force the future to outlive `conn`'s entire
    // scope. `'d` is an independent borrow region: the future is dropped
    // at the end of the await expression, before `conn` drops.
    //
    // `+ Send`: the box crosses await points inside this function, so a
    // non-Send exchange would make the whole future non-Send and
    // un-spawnable. The A1 pump tunnel ([`crate::dial::reality_dial`])
    // runs the exchange on a `tokio::spawn`ed task, which requires
    // `Send + 'static`; every in-repo caller's closure future is Send
    // (byte vectors, `Bytes`, hyper requests, borrowed record streams).
    F: for<'a, 'b, 'd> FnOnce(
        &'d mut Connection<'a, 'b, RealityVerifier>,
        &'d mut S,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<T, Error>> + Send + 'd>,
    >,
{
    // 1. Sealed ClientHello (crypto + record framing, single source).
    let prepared = build_reality_client_hello(config)?;
    stream
        .write_all(&prepared.record[..prepared.rec_len])
        .await
        .map_err(|e| io_kind(&e))?;

    // 2. Read until ServerHello.
    let (buf, filled, sh_start, sh_end) = read_server_hello(stream, deadline).await?;
    let sh_message = &buf[sh_start..sh_end];

    // 3. Transcript over on-wire bytes (post-patch ClientHello + ServerHello).
    let mut transcript = Transcript::<Sha256>::new();
    transcript.update(&prepared.buffer);
    transcript.update(sh_message);
    let ServerHelloMessage::ServerHello(server_hello) =
        ServerHelloMessage::parse(sh_message).map_err(|_| Error::Handshake)?
    else {
        return Err(Error::Handshake);
    };

    // 4. Live HMAC certificate verification + flight + connection.
    let check = ServerCheck::new(
        RealityVerifier::new(*prepared.auth_key.as_bytes()),
        UnixTime::from_secs(i64::from(prepared.timestamp)),
    );
    let flight = ServerFlight::new(&prepared.hello, &server_hello, transcript, check)
        .map_err(|_| Error::Handshake)?;
    let mut recv = vec![0u8; RECOMMENDED_BUFFER_LEN].into_boxed_slice();
    let mut send = vec![0u8; torajs_tls::MIN_BUFFER_LEN].into_boxed_slice();
    let mut conn =
        Connection::from_flight(flight, CpuFeatures::compile_time(), &mut recv, &mut send)
            .map_err(|_| Error::Handshake)?;
    let tail = &buf[sh_end..filled];
    if !tail.is_empty() {
        conn.recv_buf()[..tail.len()].copy_from_slice(tail);
        conn.recv_ack(tail.len()).map_err(|_| Error::Handshake)?;
    }

    // 5. Drive the handshake to completion.
    drive_handshake(&mut conn, stream, deadline).await?;

    // 6. Caller's exchange on the live connection.
    exchange(&mut conn, stream).await
}
