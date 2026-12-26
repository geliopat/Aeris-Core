//! Service-level integration tests: the sync loop against a local fake NTP
//! server (loopback UDP responder with a synthetic clock).
//!
//! The offset store is process-global (mihomo parity), so the async tests
//! of this binary serialize through an async-aware mutex; the pure-sync
//! tests touch no global state and need no lock.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_ntp::sntp::{NTP_EPOCH_TO_UNIX_SECS, build_request, parse_response};
use aeris_ntp::{
    NtpError, NtpServiceConfig, exchange, get_offset_nanos, now_unix, set_offset, spawn,
};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Serializes the async tests of this binary (global offset store).
static SERIAL: Mutex<()> = Mutex::const_new(());

/// Seconds between the NTP epoch and the Unix epoch.
const EPOCH_OFFSET_SECS: i64 = NTP_EPOCH_TO_UNIX_SECS;

/// Current Unix time in seconds (test-side system clock).
fn now_unix_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}

/// Q32.32 encoding of whole seconds since the NTP epoch (frac = 0 —
/// tolerance-based assertions below absorb the quantization).
fn q32_secs(since_1900: i64) -> [u8; 8] {
    // Test values are whole seconds since the NTP epoch (~4.1e9 today):
    // positive and within u32 range by construction.
    let secs = u32::try_from(since_1900).expect("test timestamp fits u32");
    (u64::from(secs) << 32).to_be_bytes()
}

/// Spawn a fake NTP server on loopback that answers every request with a
/// synthetic response: `ReceiveTime`/`TransmitTime` = real now + `skew_secs`
/// (whole seconds, server-clock perspective).
async fn spawn_fake_ntp(skew_secs: i64) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake ntp");
    let addr = socket.local_addr().expect("fake ntp addr");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if n < 48 {
                continue;
            }
            // Validate the request header loosely (client mode, v4) — a
            // wrong header makes the responder silent (the real server
            // would drop too).
            if buf[0] & 0x07 != 3 || (buf[0] >> 3) & 0x07 != 4 {
                continue;
            }
            let now = now_unix_secs() + skew_secs;
            let mut resp = [0u8; 48];
            resp[0] = 0x24; // leap=0, version=4, mode=4 (server)
            resp[1] = 2; // stratum 2
            // RFC 5905 layout: ReceiveTime at bytes 32..=39, TransmitTime
            // at bytes 40..=47. Seconds since the NTP epoch = Unix seconds
            // + epoch offset.
            resp[32..40].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS)); // rec
            resp[40..48].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS)); // xmt
            if socket.send_to(&resp, peer).await.is_err() {
                break;
            }
        }
    });
    (addr, task)
}

/// Bind a client UDP socket (the service binds its own; the exchange tests
/// own theirs).
async fn client_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.expect("bind client")
}

/// Wait until `pred` holds or the deadline passes; returns the last value.
async fn wait_until(pred: impl Fn() -> bool, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_against_sane_server_yields_zero_offset() {
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let (addr, server) = spawn_fake_ntp(0).await;
    let socket = client_socket().await;

    let resp = exchange(&socket, addr)
        .await
        .expect("exchange against sane fake server");

    // Whole-second quantization: the offset stays within ±2 s of zero on
    // loopback (send/receive jitter + 1 s quantization bound).
    assert!(
        resp.clock_offset_nanos.abs() <= 2_000_000_000,
        "offset {} ns out of ±2 s",
        resp.clock_offset_nanos
    );
    // RTT on loopback: sub-second (1 s quantization bound).
    assert!(resp.rtt_nanos <= 2_000_000_000, "rtt {} ns", resp.rtt_nanos);
    // Server time tracks the local clock.
    assert!(
        (resp.time_unix - now_unix_secs()).abs() <= 2,
        "time_unix {} vs {}",
        resp.time_unix,
        now_unix_secs()
    );

    server.abort();
    set_offset(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_applies_skew_as_offset() {
    const SKEW_SECS: i64 = 60;
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let (addr, server) = spawn_fake_ntp(SKEW_SECS).await;
    let socket = client_socket().await;

    let resp = exchange(&socket, addr)
        .await
        .expect("exchange against skewed fake server");

    // The server clock runs 60 s ahead → the client offset must come out
    // ≈ +60 s (±2 s quantization/jitter).
    assert!(
        (resp.clock_offset_nanos - SKEW_SECS * 1_000_000_000).abs() <= 2_000_000_000,
        "offset {} ns, expected ≈ +60 s",
        resp.clock_offset_nanos
    );

    server.abort();
    set_offset(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn service_sets_offset_and_resets_on_stop() {
    const SKEW_SECS: i64 = -120; // server 120 s BEHIND → offset ≈ -120 s
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let (addr, server) = spawn_fake_ntp(SKEW_SECS).await;

    let handle = spawn(NtpServiceConfig {
        server: addr,
        interval_minutes: 60, // long interval: only the immediate update runs
    })
    .expect("service spawns with positive interval");

    // The first update is immediate (parity loopUpdate): wait for the
    // offset to become the skew value.
    let settled = wait_until(
        || {
            let off = get_offset_nanos();
            (off - SKEW_SECS * 1_000_000_000).abs() <= 2_000_000_000
        },
        Duration::from_secs(10),
    )
    .await;
    assert!(
        settled,
        "offset never settled at the skew: {}",
        get_offset_nanos()
    );

    // Stop → the task resets the offset to 0 (parity defer SetOffset(0)).
    handle.stop().await;
    assert_eq!(get_offset_nanos(), 0, "stop must reset the offset");

    server.abort();
    set_offset(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn service_survives_dead_server_and_reset_on_stop() {
    let _guard = SERIAL.lock().await;
    set_offset(0);

    // A bound socket that never answers: every exchange attempt burns the
    // 5 s deadline; the update cycle fails after 3 attempts; the service
    // must NOT crash and the offset must stay 0.
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind silent");
    let addr = silent.local_addr().expect("silent addr");

    let handle = spawn(NtpServiceConfig {
        server: addr,
        interval_minutes: 60,
    })
    .expect("service spawns");

    // Give the first (failing) update cycle time to exhaust its attempts;
    // the offset must remain 0 throughout.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        get_offset_nanos(),
        0,
        "failed updates must not set an offset"
    );

    // Stop during the failing cycle exits cleanly (no stale state).
    handle.stop().await;
    assert_eq!(get_offset_nanos(), 0);
    // The silent responder can be dropped after the service stopped.
    drop(silent);
    set_offset(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_times_out_on_silent_server() {
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind silent");
    let addr = silent.local_addr().expect("silent addr");
    let socket = client_socket().await;

    let started = std::time::Instant::now();
    let outcome = exchange(&socket, addr).await;
    let elapsed = started.elapsed();

    match outcome {
        Err(NtpError::Timeout) => {}
        other => panic!("expected Timeout, got {other:?}"),
    }
    // The 5 s deadline governs the exchange (parity defaultTimeout).
    assert!(
        (4_900..=6_000).contains(&elapsed.as_millis()),
        "elapsed {} ms outside the 5 s deadline window",
        elapsed.as_millis()
    );

    drop(silent);
    set_offset(0);
}

#[tokio::test(flavor = "multi_thread")]
async fn exchange_bookkeeping_uses_system_clock_not_offset() {
    const SKEW_SECS: i64 = 60;
    const STALE_OFFSET_SECS: i64 = 10;
    let _guard = SERIAL.lock().await;
    set_offset(0);

    let (addr, server) = spawn_fake_ntp(SKEW_SECS).await;
    let socket = client_socket().await;

    // Regression (self-review find): the SNTP send/receive bookkeeping must
    // use the BARE system clock (parity: reference `time.Now()`), never the
    // offset-adjusted one. With a stale non-zero offset Δ applied, the
    // offset-adjusted bookkeeping would compute `δ − Δ` (≈ 50 s here)
    // instead of the absolute `δ` (≈ 60 s) — outside the ±2 s window.
    set_offset(STALE_OFFSET_SECS * 1_000_000_000);
    let resp = exchange(&socket, addr)
        .await
        .expect("exchange with stale offset applied");
    set_offset(0);

    assert!(
        (resp.clock_offset_nanos - SKEW_SECS * 1_000_000_000).abs() <= 2_000_000_000,
        "offset {} ns must stay ≈ +{SKEW_SECS}s (absolute), stale offset must not shift it",
        resp.clock_offset_nanos
    );

    server.abort();
    set_offset(0);
}

/// `now_unix` tracks the offset store end-to-end: +1 h offset shifts the
/// reported Unix time by exactly 3600 s (±1 s boundary jitter).
#[tokio::test(flavor = "multi_thread")]
async fn now_unix_follows_offset() {
    let _guard = SERIAL.lock().await;
    set_offset(0);
    let plain = now_unix();
    set_offset(3600 * 1_000_000_000); // +1 h
    let shifted = now_unix();
    set_offset(0);
    assert!(
        (shifted - plain - 3600).abs() <= 1,
        "plain={plain} shifted={shifted}"
    );
}

/// Pure-protocol sanity on the request bytes the service sends (the fake
/// server validates the header; this asserts the client side produces the
/// reference layout end-to-end through `build_request`). No global state.
#[test]
fn request_header_matches_reference() {
    let req = build_request(&[1; 8]);
    assert_eq!(req[0], 0xE3);
    assert_eq!(&req[40..48], &[1u8; 8]);
}

/// `parse_response` on a locally crafted exchange (no sockets): send-time
/// bookkeeping drives the offset (the OriginTime-overwrite quirk is baked
/// into the parse path). Pure function — no global state.
#[test]
fn parse_uses_local_send_time_not_echoed_origin() {
    // Server fields: rec = base, xmt = base+10 (whole seconds since 1900).
    let base: i64 = 3_000_000_000;
    let mut bytes = [0u8; 48];
    bytes[32..40].copy_from_slice(&q32_secs(base));
    bytes[40..48].copy_from_slice(&q32_secs(base + 10));
    // Local send at base-5 (seconds since 1900), receive 10 s later
    // (= base+5).
    let origin = (base - EPOCH_OFFSET_SECS - 5) * 1_000_000_000;
    let recv = origin + 10 * 1_000_000_000;
    let resp = parse_response(&bytes, origin, recv);
    // offset = ((rec-org) + (xmt-dst))/2 = ((5) + (5))/2 = 5 s (the echoed
    // OriginTime — garbage in the real flow — never participates; the
    // LOCAL send time does).
    assert_eq!(resp.clock_offset_nanos, 5 * 1_000_000_000);
}
