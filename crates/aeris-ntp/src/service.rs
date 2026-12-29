//! Sync service — parity mihomo `ntp/ntp/service.go` (clean room):
//!
//! - spawn semantics (parity `ReCreateNTPService`): `interval_minutes == 0`
//!   → no service (the reference stops and resets for empty server /
//!   non-positive interval — Aeris callers pass a parsed address, so the
//!   guard here is the interval);
//! - loop (parity `loopUpdate`): IMMEDIATE first update, then a tick every
//!   `interval` minutes; each update makes up to 3 exchange attempts
//!   (parity `for i := 0; i < 3; i++`); a stop while in flight exits
//!   cleanly WITHOUT touching the offset (parity: cancelled context →
//!   `return nil`);
//! - success (parity `update`): set the global offset to the response
//!   `ClockOffset`; the deferred `WriteToSystem` branch is OUT OF SCOPE of
//!   this slice (elevation + system state — documented follow-up);
//! - stop (parity `defer SetOffset(0)`): dropping the handle signals the
//!   task; the task resets the offset to 0 before finishing (awaiting the
//!   task after the signal makes the reset observable).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::NtpError;
use crate::exchange::exchange_with;
use crate::offset;
use crate::path::{NtpPath, UdpPath};

/// Attempts per update cycle (parity: reference loop `0..3`).
const UPDATE_ATTEMPTS: usize = 3;

/// Service configuration (parity fields: `Server`+`Port` → `server`,
/// `Interval` in minutes → `interval_minutes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtpServiceConfig {
    /// NTP server address (host:port).
    pub server: SocketAddr,
    /// Sync interval in MINUTES (parity: `time.Duration(c.Interval) *
    /// time.Minute`); 0 disables the service at spawn.
    pub interval_minutes: u64,
}

/// Outcome of one successful update (what the reference logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateInfo {
    /// The clock offset applied, in nanoseconds.
    pub offset_nanos: i64,
    /// Round-trip delay estimate in nanoseconds.
    pub rtt_nanos: i64,
    /// Server transmit time in Unix seconds.
    pub time_unix: i64,
}

/// Running sync service handle. Dropping (or [`NtpHandle::stop`]) cancels
/// the loop; the task resets the global offset to 0 before finishing
/// (parity `defer SetOffset(0)`).
pub struct NtpHandle {
    stop_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

impl NtpHandle {
    /// Signal the service to stop and await the offset reset. Returns
    /// immediately if the task already finished.
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for NtpHandle {
    fn drop(&mut self) {
        // Fire-and-forget signal: the task resets the offset when it
        // observes the stop (observable via `stop().await`).
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
    }
}

/// Spawn the sync service (parity `ReCreateNTPService` + `Start`).
///
/// Returns `None` when `interval_minutes == 0` (service disabled — the
/// reference stops any previous service in that case; callers manage
/// recreation by dropping the previous handle).
///
/// The plain path (12-6c): the service binds its own UDP socket inside
/// the task (the pre-12-6c semantics — bind failure exits cleanly
/// without touching the offset). The injected path rides
/// [`spawn_with_path`].
#[must_use = "the handle owns the service lifetime; dropping it stops the service"]
pub fn spawn(config: NtpServiceConfig) -> Option<NtpHandle> {
    if config.interval_minutes == 0 {
        return None;
    }
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        // Bind failure: the reference would fail dialing per attempt; exit
        // cleanly (no offset was ever set).
        let Ok(path) = UdpPath::bind().await else {
            offset::set_offset(0);
            return;
        };
        run_service(config, path, &mut stop_rx).await;
    });
    Some(NtpHandle {
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}

/// Spawn the sync service over an INJECTED exchange path (the 12-6c
/// seam: «принять чужой UDP-сокет/дайлер вместо собственного bind»).
///
/// The plain path rides [`UdpPath`] (via [`spawn`]); the chained
/// path (`dialer-proxy`) rides the future composition injection point
/// (the P3-E boundary — the `path` module docs). The interval guard
/// and the stop semantics are identical to [`spawn`].
#[must_use = "the handle owns the service lifetime; dropping it stops the service"]
pub fn spawn_with_path<P: NtpPath + 'static>(
    config: NtpServiceConfig,
    path: P,
) -> Option<NtpHandle> {
    if config.interval_minutes == 0 {
        return None;
    }
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        run_service(config, path, &mut stop_rx).await;
    });
    Some(NtpHandle {
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}

/// The shared service body (one mechanics source for both spawn forms).
async fn run_service<P: NtpPath>(
    config: NtpServiceConfig,
    path: P,
    stop_rx: &mut watch::Receiver<bool>,
) {
    let service = Service {
        config,
        path,
        stop_rx,
    };
    service.run().await;
}

struct Service<'a, P: NtpPath> {
    config: NtpServiceConfig,
    path: P,
    stop_rx: &'a mut watch::Receiver<bool>,
}

impl<P: NtpPath> Service<'_, P> {
    /// Loop body (parity `loopUpdate`): immediate update, then interval
    /// ticks; stop → offset reset.
    async fn run(mut self) {
        // First update is immediate; failures are tolerated (the reference
        // only logs a warning and keeps ticking). A stop DURING the first
        // update exits through the same reset path.
        let _ = self.update_once().await;
        let interval = Duration::from_secs(self.config.interval_minutes.saturating_mul(60));
        loop {
            // `watch::Receiver::changed` is repeatedly pollable and the
            // stop branch is biased: a pending stop never waits for the
            // tick.
            tokio::select! {
                biased;
                changed = self.stop_rx.changed() => {
                    // Sender dropped without a stop signal (handle taken
                    // apart): treat as stop.
                    if changed.is_err() || *self.stop_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(interval) => {}
            }
            // A stop that lands during the update wins at the next select.
            let _ = self.update_once().await;
            if *self.stop_rx.borrow() {
                break;
            }
        }
        // Parity: `defer SetOffset(0)` — the service never leaves a stale
        // offset behind.
        offset::set_offset(0);
    }

    /// One update cycle: up to 3 attempts; success sets the offset and
    /// returns the applied info. Errors are tolerated by the loop (parity:
    /// the reference only logs a warning and keeps ticking).
    async fn update_once(&mut self) -> Result<UpdateInfo, NtpError> {
        let mut last_err = None;
        for _ in 0..UPDATE_ATTEMPTS {
            // Stop check between attempts (parity: `srv.ctx.Err() != nil`
            // → clean return without touching the offset).
            if *self.stop_rx.borrow() {
                return Err(NtpError::Stopped);
            }
            match exchange_with(&mut self.path, self.config.server).await {
                Ok(resp) => {
                    offset::set_offset(resp.clock_offset_nanos);
                    return Ok(UpdateInfo {
                        offset_nanos: resp.clock_offset_nanos,
                        rtt_nanos: resp.rtt_nanos,
                        time_unix: resp.time_unix,
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or(NtpError::Stopped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `interval_minutes == 0` → no service (parity guard).
    #[test]
    fn zero_interval_disables() {
        let cfg = NtpServiceConfig {
            server: "127.0.0.1:123".parse().expect("addr"),
            interval_minutes: 0,
        };
        assert!(spawn(cfg).is_none());
    }
}
