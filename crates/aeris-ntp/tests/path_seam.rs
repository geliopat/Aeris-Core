//! 12-6c — the seam integration tests: `spawn_with_path` over an
//! injected path (the synthetic fake — hermetic, NO sockets) + the
//! interval guard + the `UdpPath::from_socket` composition over a
//! loopback fake server. The plain-path regression rides the
//! `service_loop` binary (the `spawn`/`exchange` semantics identical
//! to the pre-12-6c service).
//!
//! The offset store is process-global (mihomo parity), so the async
//! tests serialize through an async-aware mutex (the `service_loop`
//! discipline).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aeris_ntp::sntp::NTP_EPOCH_TO_UNIX_SECS;
use aeris_ntp::{NtpPath, NtpServiceConfig, UdpPath, get_offset_nanos, spawn_with_path};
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
/// the tolerance-based assertions absorb the quantization).
fn q32_secs(since_1900: i64) -> [u8; 8] {
    // Test values are whole seconds since the NTP epoch (~4.1e9 today):
    // positive and within u32 range by construction.
    let secs = u32::try_from(since_1900).expect("test timestamp fits u32");
    (u64::from(secs) << 32).to_be_bytes()
}

/// The synthetic fake path (12-6c seam mechanics): every request is
/// answered with a canned 48-byte response whose `ReceiveTime` /
/// `TransmitTime` = the recorded send time + `skew_secs`. Hermetic (NO
/// sockets): the seam mechanics (send in, response out) are the
/// assertion target — the wire semantics ride the `service_loop`
/// binary.
struct FakePath {
    skew_secs: i64,
    /// The bare send wall time in nanoseconds (the same clock domain
    /// the exchange measures — `offset::system_unix_nanos`).
    send_unix_nanos: Arc<AtomicI64>,
}

impl FakePath {
    fn new(skew_secs: i64) -> Self {
        Self {
            skew_secs,
            send_unix_nanos: Arc::new(AtomicI64::new(0)),
        }
    }
}

impl NtpPath for FakePath {
    // The fake is synchronous (no I/O): the ready-form futures (the
    // `unused_async_trait_impl` discipline — an async fn without
    // `.await` would be dead weight).
    fn send_request(
        &mut self,
        _server: SocketAddr,
        request: &[u8],
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        // Loose request validation (the responder silence discipline of
        // the `service_loop` fake server): client mode, version 4.
        self.send_unix_nanos
            .store(now_unix_secs(), Ordering::SeqCst);
        if request.len() < 48 || request[0] & 0x07 != 3 || (request[0] >> 3) & 0x07 != 4 {
            return std::future::ready(Err(std::io::Error::other("bad request shape")));
        }
        std::future::ready(Ok(()))
    }

    fn recv_response(
        &mut self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = std::io::Result<usize>> + Send {
        let send_secs = self.send_unix_nanos.load(Ordering::SeqCst);
        let now = send_secs + self.skew_secs;
        let mut resp = [0u8; 48];
        resp[0] = 0x24; // leap=0, version=4, mode=4 (server)
        resp[1] = 2; // stratum 2
        // RFC 5905 layout: ReceiveTime at bytes 32..=39, TransmitTime at
        // bytes 40..=47 (the `service_loop` fixture layout).
        resp[32..40].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS));
        resp[40..48].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS));
        if buf.len() < 48 {
            return std::future::ready(Err(std::io::Error::other("buffer too short")));
        }
        buf[..48].copy_from_slice(&resp);
        std::future::ready(Ok(48))
    }
}

/// Spawn a fake NTP server on loopback (the `service_loop` fixture —
/// answers every request with a synthetic clock response).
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
            if buf[0] & 0x07 != 3 || (buf[0] >> 3) & 0x07 != 4 {
                continue;
            }
            let now = now_unix_secs() + skew_secs;
            let mut resp = [0u8; 48];
            resp[0] = 0x24;
            resp[1] = 2;
            resp[32..40].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS));
            resp[40..48].copy_from_slice(&q32_secs(now + EPOCH_OFFSET_SECS));
            if socket.send_to(&resp, peer).await.is_err() {
                break;
            }
        }
    });
    (addr, task)
}

/// Wait until `pred` holds or the deadline passes.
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

fn config(server: SocketAddr) -> NtpServiceConfig {
    NtpServiceConfig {
        server,
        interval_minutes: 1,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn spawn_with_path_sets_the_offset_over_the_fake_path() {
    let _guard = SERIAL.lock().await;
    // The full cycle over the injected path: the first update is
    // immediate; the offset lands at the synthetic skew (the Q32.32
    // whole-second quantization + the zero-RTT path — a generous
    // tolerance absorbs both).
    let skew_secs = 123i64;
    let server: SocketAddr = "192.0.2.1:123".parse().expect("addr");
    let handle =
        spawn_with_path(config(server), FakePath::new(skew_secs)).expect("the fake path spawns");
    assert!(
        wait_until(|| get_offset_nanos() != 0, Duration::from_secs(10)).await,
        "the first update never landed"
    );
    let offset = get_offset_nanos();
    let expected = skew_secs * 1_000_000_000;
    assert!(
        (offset - expected).abs() < 5_000_000_000,
        "offset {offset} vs expected ~{expected}"
    );
    // Stop resets the offset (the parity deferred SetOffset(0)).
    handle.stop().await;
    assert_eq!(get_offset_nanos(), 0);
}

#[test]
fn zero_interval_disables_with_an_injected_path() {
    // The interval guard precedes the path consumption (the spawn
    // guard parity — hermetic, no runtime needed).
    let server: SocketAddr = "192.0.2.1:123".parse().expect("addr");
    let cfg = NtpServiceConfig {
        server,
        interval_minutes: 0,
    };
    assert!(spawn_with_path(cfg, FakePath::new(0)).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_path_from_socket_composes_over_a_loopback_server() {
    let _guard = SERIAL.lock().await;
    // The `from_socket` composition over a REAL loopback exchange: the
    // caller owns the bind (the exchange docstring precedent), the
    // seam carries it into the service.
    let skew_secs = -45i64;
    let (server_addr, server_task) = spawn_fake_ntp(skew_secs).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    let handle = spawn_with_path(config(server_addr), UdpPath::from_socket(client))
        .expect("the udp path spawns");
    assert!(
        wait_until(|| get_offset_nanos() != 0, Duration::from_secs(10)).await,
        "the first update never landed"
    );
    let offset = get_offset_nanos();
    let expected = skew_secs * 1_000_000_000;
    assert!(
        (offset - expected).abs() < 5_000_000_000,
        "offset {offset} vs expected ~{expected}"
    );
    handle.stop().await;
    assert_eq!(get_offset_nanos(), 0);
    server_task.abort();
}
