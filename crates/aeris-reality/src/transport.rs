//! Async REALITY client transport: handshake drive + application-data path.
//!
//! Wires the proven REALITY pieces (`handshake::build_reality_client_hello`
//! for the sealed `ClientHello`, `verify::verify_cert_hmac` for the live
//! certificate check) onto a caller-supplied TCP stream, mirroring the
//! reference `UClient` loop (clean room, D-26/D-29). Proven end-to-end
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

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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
            // J (D-54 б3 с2): `Rejection::with_alert` yields `Some` for
            // error-level alerts; `AccessDenied` is one, so the `None`
            // arm behind the `expect` cannot happen.
            torajs_tls::Rejection::with_alert(AlertDescription::AccessDenied)
                .expect("AccessDenied is an error-level alert")
        })?;
        verify_cert_hmac(&self.auth_key, raw_key, end_entity.signature()).map_err(|_| {
            // J (D-54 б3 с2): same reasoning as the `ok_or_else` above —
            // `AccessDenied` is an error-level alert, never `None`.
            torajs_tls::Rejection::with_alert(AlertDescription::AccessDenied)
                .expect("AccessDenied is an error-level alert")
        })
    }
}

/// Send one protected application-data record over the live connection.
///
/// # Errors
///
/// [`Error::RecordTooLarge`] when the payload exceeds one record's room,
/// [`Error::Handshake`] on a codec failure, [`Error::Io`] on socket failure.
pub async fn send_record(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut TcpStream,
    payload: &[u8],
) -> Result<(), Error> {
    let room = conn.write_plain().map_err(|_| Error::Handshake)?;
    if room.len() < payload.len() {
        return Err(Error::RecordTooLarge);
    }
    room[..payload.len()].copy_from_slice(payload);
    conn.encrypt_in_place(payload.len())
        // J (D-54 б3 с2): `payload.len()` never exceeds the room
        // `write_plain` just offered, and nothing between these
        // synchronous calls can fail the connection or withdraw the tx
        // cipher; the seal cannot fail on a correctly sized record
        // buffer. Defensive only.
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
pub async fn recv_records(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut TcpStream,
    min_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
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
async fn read_server_hello(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<(Vec<u8>, usize, usize, usize), Error> {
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
async fn drive_handshake(
    conn: &mut Connection<'_, '_, RealityVerifier>,
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<(), Error> {
    for _ in 0..32 {
        if !conn.is_handshaking() {
            break;
        }
        let out = conn.send_buf();
        if !out.is_empty() {
            // J (D-54 б3 с2): dead branch — the client never owes bytes
            // mid-drive: the sealed ClientHello was written before the
            // Connection existed, and the client's CCS + Finished are
            // queued only when the server's Finished is processed, which
            // also ends handshaking, so the loop breaks on the next
            // iteration before reaching this write.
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
            // J (D-54 б3 с2): unreachable — torajs-tls `fail()` always
            // returns the error, and every ack call above maps it to an
            // early `Err` return, so a failed state cannot coexist with
            // reaching this check.
            return Err(Error::Handshake);
        }
    }
    if conn.is_handshaking() {
        return Err(Error::Timeout);
    }
    if conn.error().is_some() {
        // J (D-54 б3 с2): unreachable — same reasoning as the in-loop
        // check: codec failures leave via the ack calls above, never via
        // a silently failed state.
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
pub async fn reality_exchange<T, F>(
    stream: &mut TcpStream,
    config: &RealityConfig,
    deadline: Instant,
    exchange: F,
) -> Result<T, Error>
where
    // The exchange future is boxed and bounded by the borrow lifetime `'d`
    // only — NOT by `Connection`'s own lifetime parameters, which are
    // invariant and would force the future to outlive `conn`'s entire
    // scope. `'d` is an independent borrow region: the future is dropped
    // at the end of the await expression, before `conn` drops.
    F: for<'a, 'b, 'd> FnOnce(
        &'d mut Connection<'a, 'b, RealityVerifier>,
        &'d mut TcpStream,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<T, Error>> + 'd>,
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
            // J (D-54 б3 с2): `from_flight` fails only on an already-read
            // flight (impossible synchronously after `ServerFlight::new`)
            // or buffers below `MIN_BUFFER_LEN`; both buffers are this
            // crate's compile-time constants and satisfy that bound.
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use torajs_tls::client::ServerCertVerifier;
    use torajs_tls::torajs_x509::{Cert, ServerName, UnixTime};

    use crate::handshake::XRAY_VERSION;
    use crate::testing::{
        PeerHandle, PeerMode, SHORT_ID, cert_der_with_raw_spki, ed25519_spki_der,
        spawn_reality_peer, synthetic_cert_der, test_config,
    };
    use crate::verify::compute_cert_hmac;

    use super::*;

    /// A payload larger than any single record's room (the send fragment
    /// caps well below this).
    static HUGE: [u8; 100_000] = [0u8; 100_000];

    /// Generous handshake budget for the happy-path tests; the peer never
    /// needs more than a few hundred ms on loopback.
    fn far_deadline() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    async fn connect(peer: &PeerHandle) -> TcpStream {
        TcpStream::connect(peer.addr())
            .await
            .expect("connect to harness peer")
    }

    // ------------------------------------------------------------------
    // Happy paths
    // ------------------------------------------------------------------

    /// Coalesced flight: the whole server reply lands in one read, the
    /// handshake completes through the tail shortcut, and the data path
    /// echoes a record end to end (CCS + client Finished included).
    #[tokio::test]
    async fn exchange_echo_happy_path() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let result: Result<Vec<u8>, Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    send_record(conn, tcp, b"ping").await?;
                    recv_records(conn, tcp, 4, far_deadline()).await
                })
            })
            .await;
        drop(stream);
        let outcome = peer.finish().await;
        let got = result.expect("exchange failed");
        assert_eq!(got, b"ping");
        assert_eq!(outcome.session_version, Some(XRAY_VERSION));
        assert_eq!(outcome.session_short_id, Some(SHORT_ID));
        assert!(outcome.session_timestamp.is_some());
        assert!(outcome.client_fin_verified, "client Finished must verify");
        assert_eq!(outcome.received_app, b"ping");
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    /// Staged delivery: the `ServerHello` arrives alone, the encrypted
    /// flight later — the handshake loop must read it instead of taking
    /// the tail shortcut. The client owes nothing after the flight, so
    /// the handshake-only exchange never flushes the CCS + Finished.
    #[tokio::test]
    async fn exchange_staged_handshake_only() {
        let peer = spawn_reality_peer(PeerMode::EchoStaged).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        peer.abort();
    }

    /// The `ServerHello` record split across two TCP writes: the scanner
    /// must wait for the rest instead of misparsing the prefix.
    #[tokio::test]
    async fn exchange_split_server_hello() {
        let peer = spawn_reality_peer(PeerMode::SplitHello).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    send_record(conn, tcp, b"split").await?;
                    let got = recv_records(conn, tcp, 5, far_deadline()).await?;
                    assert_eq!(got, b"split");
                    Ok(())
                })
            })
            .await;
        assert!(result.is_ok(), "exchange failed: {result:?}");
        drop(stream);
        let outcome = peer.finish().await;
        assert_eq!(outcome.received_app, b"split");
        assert!(outcome.client_fin_verified);
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    // ------------------------------------------------------------------
    // Server alerts and malformed replies
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn exchange_server_alert_is_surfaced() {
        let peer = spawn_reality_peer(PeerMode::AlertReply).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(
                result,
                Err(Error::ServerAlert {
                    level: 2,
                    description: 70
                })
            ),
            "expected fatal internal_error alert, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// An alert whose length byte does not encode a two-byte payload:
    /// the scanner cannot map it to (level, description) and reports
    /// zeros rather than panicking or hanging.
    #[tokio::test]
    async fn exchange_malformed_alert_reports_zeros() {
        let peer = spawn_reality_peer(PeerMode::BadAlert).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(
                result,
                Err(Error::ServerAlert {
                    level: 0,
                    description: 0
                })
            ),
            "expected zero-filled alert, got {result:?}"
        );
        peer.finish().await;
    }

    /// The peer drops without any reply: a closed socket before the
    /// `ServerHello` is a handshake failure, not a hang.
    #[tokio::test]
    async fn exchange_peer_closes_without_hello() {
        let peer = spawn_reality_peer(PeerMode::DropSilent).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on EOF, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// A `ServerHello` whose body is truncated: the parser must fail
    /// closed.
    #[tokio::test]
    async fn exchange_rejects_garbled_server_hello() {
        let peer = spawn_reality_peer(PeerMode::GarbledBody).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on garbled SH, got {result:?}"
        );
        peer.finish().await;
    }

    /// A `HelloRetryRequest` before the flight: the client does not
    /// retry (the reference does not either) and fails closed.
    #[tokio::test]
    async fn exchange_rejects_hello_retry() {
        let peer = spawn_reality_peer(PeerMode::RetryRequest).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on HRR, got {result:?}"
        );
        peer.finish().await;
    }

    /// A `ServerHello` echoing the wrong session ID must be rejected
    /// before any certificate work.
    #[tokio::test]
    async fn exchange_rejects_wrong_sid_echo() {
        let peer = spawn_reality_peer(PeerMode::WrongSidEcho).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on wrong sid echo, got {result:?}"
        );
        peer.finish().await;
    }

    /// The certificate stamped with a wrong-key HMAC: the live verifier
    /// must refuse it (fail closed on MITM).
    #[tokio::test]
    async fn exchange_rejects_bad_cert_hmac() {
        let peer = spawn_reality_peer(PeerMode::BadStamp).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on bad cert HMAC, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none(), "peer completed its flight");
    }

    // ------------------------------------------------------------------
    // REALITY auth failures (server-side checks mirrored by the harness)
    // ------------------------------------------------------------------

    /// A short id the harness does not carry: the reference server alerts
    /// and the client surfaces it.
    #[tokio::test]
    async fn exchange_wrong_short_id_server_alerts() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let mut config = test_config();
        config.short_id = [0xff; 8];
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &config, far_deadline(), |_conn, _tcp| {
                Box::pin(async { Ok(()) })
            })
            .await;
        assert!(
            matches!(result, Err(Error::ServerAlert { .. })),
            "expected an alert for the short-id mismatch, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert_eq!(outcome.failed.as_deref(), Some("short id mismatch"));
    }

    /// A configured public key the harness does not hold: the auth keys
    /// diverge, the sealed session ID fails to open server-side, and the
    /// client sees the rejection alert.
    #[tokio::test]
    async fn exchange_wrong_public_key_server_alerts() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let other = torajs_crypto::x25519::SecretKey::from_bytes([0x33u8; 32]);
        let mut config = test_config();
        config.public_key = *other.public_key().as_bytes();
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &config, far_deadline(), |_conn, _tcp| {
                Box::pin(async { Ok(()) })
            })
            .await;
        assert!(
            matches!(result, Err(Error::ServerAlert { .. })),
            "expected an alert for the auth mismatch, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(
            outcome
                .failed
                .as_deref()
                .is_some_and(|f| f.starts_with("server auth failed")),
            "harness must report the auth failure, got {:?}",
            outcome.failed
        );
    }

    /// A zero (low-order) configured public key: the client's own ECDH
    /// fails before any byte hits the wire.
    #[tokio::test]
    async fn exchange_invalid_config_key_fails_locally() {
        let peer = spawn_reality_peer(PeerMode::SilentPeer).await;
        let mut stream = connect(&peer).await;
        let mut config = test_config();
        config.public_key = [0x00; 32];
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &config, far_deadline(), |_conn, _tcp| {
                Box::pin(async { Ok(()) })
            })
            .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake for the low-order key, got {result:?}"
        );
        peer.abort();
    }

    // ------------------------------------------------------------------
    // Timeouts and deadlines
    // ------------------------------------------------------------------

    /// A silent peer before the `ServerHello`: the 8 s step limit fires.
    #[tokio::test]
    async fn read_server_hello_step_timeout() {
        let peer = spawn_reality_peer(PeerMode::SilentPeer).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            Instant::now() + Duration::from_secs(60),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Timeout)),
            "expected Timeout from the silent peer, got {result:?}"
        );
        peer.abort();
    }

    /// Junk trickling in but no `ServerHello` ever: the overall deadline
    /// fires even though every individual read succeeds.
    #[tokio::test]
    async fn read_server_hello_deadline_with_junk() {
        let peer = spawn_reality_peer(PeerMode::DripJunk).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            Instant::now() + Duration::from_millis(250),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Timeout)),
            "expected Timeout at the deadline, got {result:?}"
        );
        peer.abort();
    }

    /// The data-phase step timeout: a peer that completes the handshake
    /// then goes silent must not hang the reader forever.
    #[tokio::test]
    async fn recv_records_step_timeout() {
        let peer = spawn_reality_peer(PeerMode::ParkAfter).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            Instant::now() + Duration::from_secs(60),
            |conn, tcp| {
                Box::pin(async move {
                    recv_records(conn, tcp, 1, Instant::now() + Duration::from_secs(60))
                        .await
                        .map(|_| ())
                })
            },
        )
        .await;
        assert!(
            matches!(result, Err(Error::Timeout)),
            "expected Timeout in the data phase, got {result:?}"
        );
        peer.abort();
    }

    /// A deadline already in the past: `recv_records` returns immediately
    /// with what it has (nothing).
    #[tokio::test]
    async fn recv_records_past_deadline_returns_empty() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let result: Result<Vec<u8>, Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    let past = Instant::now()
                        .checked_sub(Duration::from_secs(1))
                        .expect("monotonic clock spans a second");
                    recv_records(conn, tcp, 1, past).await
                })
            })
            .await;
        let got = result.expect("past-deadline read must not fail");
        assert_eq!(got, Vec::<u8>::new());
        peer.abort();
    }

    /// The peer closes after the flight: `recv_records` stops at EOF and
    /// returns what accumulated (nothing here), not an error.
    #[tokio::test]
    async fn recv_records_peer_close_returns_partial() {
        let peer = spawn_reality_peer(PeerMode::CloseAfter { staged: false }).await;
        let mut stream = connect(&peer).await;
        let result: Result<Vec<u8>, Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    recv_records(conn, tcp, 1, Instant::now() + Duration::from_secs(5)).await
                })
            })
            .await;
        let got = result.expect("peer close must not fail");
        assert_eq!(got, Vec::<u8>::new());
        peer.abort();
    }

    /// A record that cannot authenticate under the application key fails
    /// the read closed.
    #[tokio::test]
    async fn recv_records_corrupt_record_fails() {
        let peer = spawn_reality_peer(PeerMode::GarbageRecord).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    recv_records(conn, tcp, 1, Instant::now() + Duration::from_secs(5))
                        .await
                        .map(|_| ())
                })
            })
            .await;
        assert!(
            matches!(result, Err(Error::Handshake)),
            "expected Handshake on the corrupt record, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// The handshake loop exhausts when the peer closes after the
    /// `ServerHello` but never sends the flight: EOF reads spin the loop
    /// to its bound, then the bound itself is the timeout.
    #[tokio::test]
    async fn drive_handshake_exhausts_on_eof() {
        let peer = spawn_reality_peer(PeerMode::HelloOnly { close: true }).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            Instant::now() + Duration::from_secs(60),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Timeout)),
            "expected Timeout after loop exhaustion, got {result:?}"
        );
        peer.abort();
    }

    /// The handshake loop's step limit is deadline-relative: a short
    /// deadline caps the read step and fires quickly against a parked
    /// peer.
    #[tokio::test]
    async fn drive_handshake_step_timeout() {
        let peer = spawn_reality_peer(PeerMode::HelloOnly { close: false }).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            Instant::now() + Duration::from_millis(250),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Timeout)),
            "expected Timeout from the step limit, got {result:?}"
        );
        peer.abort();
    }

    // ------------------------------------------------------------------
    // Socket fault paths (RST injection through the harness peers)
    // ------------------------------------------------------------------

    /// The peer eats one byte of the `ClientHello` and drops with the
    /// rest unread: the close becomes an RST, and the scanner's read
    /// surfaces it as `Error::Io` instead of EOF or a hang.
    #[tokio::test]
    async fn read_server_hello_socket_reset_maps_to_io() {
        let peer = spawn_reality_peer(PeerMode::ResetAfterFirstByte).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(
                result,
                Err(Error::Io(kind))
                    if kind == std::io::ErrorKind::ConnectionReset
            ),
            "expected ConnectionReset while waiting for the ServerHello, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// A socket already reset before the exchange starts: the sealed
    /// `ClientHello` write itself fails with `Error::Io`.
    #[tokio::test]
    async fn reality_exchange_ch_write_to_reset_socket_maps_to_io() {
        let peer = spawn_reality_peer(PeerMode::ResetAfterFirstByte).await;
        let mut stream = connect(&peer).await;
        // The junk byte synchronises the peer (it eats one byte and
        // drops); the RST then has time to land before the exchange
        // writes the ClientHello.
        stream.write_all(&[0xaa]).await.expect("junk write");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        // A write into an already reset socket surfaces as
        // `ConnectionReset` (WSAECONNRESET) or, when the local stack
        // aborts first, `ConnectionAborted` (WSAECONNABORTED); both map
        // to `Error::Io`.
        assert!(
            matches!(
                result,
                Err(Error::Io(kind))
                    if kind == std::io::ErrorKind::ConnectionReset
                        || kind == std::io::ErrorKind::ConnectionAborted
            ),
            "expected a reset-family io error on the ClientHello write, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// A locally shut-down send side: the stack refuses the `ClientHello`
    /// write immediately, with no peer timing involved - the
    /// deterministic counterpart of the reset-socket test (whose RST
    /// may land only after the write, surfacing in the read instead).
    /// Covers the `io_kind` map on the CH write of `reality_exchange`.
    #[tokio::test]
    async fn reality_exchange_ch_write_after_local_shutdown_maps_to_io() {
        // Bare sink: the protocol is irrelevant here - the test is
        // about the client-side write failing after a local shutdown.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let sink = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                // EOF (the shutdown's FIN) or data - either way done.
                let _ = sock.read(&mut buf).await;
            }
        });
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        // Shut both directions down locally: the next send is refused
        // by the stack without waiting for anything from the peer.
        stream.shutdown().await.expect("local shutdown");
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        // Windows refuses sends on a locally shut-down socket; std
        // surfaces the refusal as BrokenPipe (empirically pinned on
        // the Windows dev host). The typed Io mapping is the contract;
        // Aeris targets Windows only.
        let Err(Error::Io(kind)) = result else {
            panic!("expected Error::Io on the ClientHello write, got {result:?}");
        };
        assert_eq!(
            kind,
            std::io::ErrorKind::BrokenPipe,
            "unexpected refusal kind for send after local shutdown"
        );
        let _ = sink.await;
    }

    /// A lone `ServerHello` followed by an RST while the handshake read
    /// waits for the rest of the flight: the drive loop surfaces the
    /// socket error as `Error::Io`.
    #[tokio::test]
    async fn drive_handshake_socket_reset_maps_to_io() {
        let peer = spawn_reality_peer(PeerMode::ResetMidHandshake).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> = reality_exchange(
            &mut stream,
            &test_config(),
            far_deadline(),
            |_conn, _tcp| Box::pin(async { Ok(()) }),
        )
        .await;
        assert!(
            matches!(
                result,
                Err(Error::Io(kind))
                    if kind == std::io::ErrorKind::ConnectionReset
            ),
            "expected ConnectionReset mid-handshake, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// The peer drops with the client's first record half-read: the data
    /// phase read surfaces the RST as `Error::Io`.
    #[tokio::test]
    async fn recv_records_socket_reset_maps_to_io() {
        let peer = spawn_reality_peer(PeerMode::ResetAfterAppByte).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    send_record(conn, tcp, b"m").await?;
                    recv_records(conn, tcp, 1, Instant::now() + Duration::from_secs(5))
                        .await
                        .map(|_| ())
                })
            })
            .await;
        assert!(
            matches!(
                result,
                Err(Error::Io(kind))
                    if kind == std::io::ErrorKind::ConnectionReset
            ),
            "expected ConnectionReset in the data phase, got {result:?}"
        );
        let outcome = peer.finish().await;
        assert!(outcome.failed.is_none());
    }

    /// A non-`ServerHello` handshake record before the flight: the
    /// scanner skips it, finds the real `ServerHello`, and the handshake
    /// + echo complete normally.
    #[tokio::test]
    async fn exchange_skips_non_sh_record_before_server_hello() {
        let peer = spawn_reality_peer(PeerMode::CamouflagePreEcho).await;
        let mut stream = connect(&peer).await;
        let result: Result<Vec<u8>, Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move {
                    send_record(conn, tcp, b"camo").await?;
                    recv_records(conn, tcp, 4, far_deadline()).await
                })
            })
            .await;
        drop(stream);
        let outcome = peer.finish().await;
        let got = result.expect("exchange failed");
        assert_eq!(got, b"camo");
        assert_eq!(outcome.received_app, b"camo");
        assert!(outcome.client_fin_verified);
        assert!(
            outcome.failed.is_none(),
            "peer failed: {:?}",
            outcome.failed
        );
    }

    // ------------------------------------------------------------------
    // send_record bound
    // ------------------------------------------------------------------

    /// A payload larger than one record's room must be rejected before
    /// anything touches the wire.
    #[tokio::test]
    async fn send_record_rejects_oversized_payload() {
        let peer = spawn_reality_peer(PeerMode::Echo).await;
        let mut stream = connect(&peer).await;
        let result: Result<(), Error> =
            reality_exchange(&mut stream, &test_config(), far_deadline(), |conn, tcp| {
                Box::pin(async move { send_record(conn, tcp, &HUGE).await })
            })
            .await;
        assert!(
            matches!(result, Err(Error::RecordTooLarge)),
            "expected RecordTooLarge, got {result:?}"
        );
        peer.abort();
    }

    // ------------------------------------------------------------------
    // RealityVerifier (direct calls)
    // ------------------------------------------------------------------

    fn verifier_name() -> ServerName<'static> {
        ServerName::try_from("localhost").expect("dns name")
    }

    /// The live verifier accepts the certificate whose signature field
    /// carries the matching HMAC.
    #[test]
    fn verifier_accepts_matching_hmac() {
        let auth_key = [0x11u8; 32];
        let pub_key = [0x22u8; 32];
        let stamp = compute_cert_hmac(&auth_key, &pub_key);
        let der = synthetic_cert_der(&pub_key, stamp.as_ref());
        let cert = Cert::parse(&der).expect("synthetic cert parses");
        let verifier = RealityVerifier::new(auth_key);
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &verifier_name(), UnixTime::from_secs(0))
                .is_ok()
        );
    }

    /// A stamp from a different auth key must be refused with the
    /// access-denied alert.
    #[test]
    fn verifier_rejects_mismatched_hmac() {
        let auth_key = [0x11u8; 32];
        let wrong_key = [0x99u8; 32];
        let pub_key = [0x22u8; 32];
        let stamp = compute_cert_hmac(&wrong_key, &pub_key);
        let der = synthetic_cert_der(&pub_key, stamp.as_ref());
        let cert = Cert::parse(&der).expect("synthetic cert parses");
        let verifier = RealityVerifier::new(auth_key);
        let rejection = verifier
            .verify_server_cert(&cert, &[], &verifier_name(), UnixTime::from_secs(0))
            .expect_err("mismatched HMAC must be rejected");
        assert_eq!(rejection.alert(), AlertDescription::AccessDenied);
    }

    /// A certificate whose SPKI is well-formed DER but not the canonical
    /// ed25519 layout must be refused before any HMAC comparison (the
    /// raw-key extraction fails closed).
    #[test]
    fn verifier_rejects_non_ed25519_spki() {
        let auth_key = [0x11u8; 32];
        let pub_key = [0x22u8; 32];
        let mut spki = ed25519_spki_der(&pub_key);
        spki[8] = 0x71; // break the OID arc: no longer ed25519
        let der = cert_der_with_raw_spki(&spki, &[0u8; 64]);
        let cert = Cert::parse(&der).expect("odd SPKI still parses");
        let verifier = RealityVerifier::new(auth_key);
        let rejection = verifier
            .verify_server_cert(&cert, &[], &verifier_name(), UnixTime::from_secs(0))
            .expect_err("non-ed25519 SPKI must be rejected");
        assert_eq!(rejection.alert(), AlertDescription::AccessDenied);
    }
}
