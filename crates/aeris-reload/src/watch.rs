//! Polling file watcher for local (file-vehicle) providers — stage 8,
//! sub-item 4, slice R2.
//!
//! # Reference parity
//!
//! Mirrors the observable behaviour of `github.com/metacubex/fswatch@v0.1.1`
//! as wired by `resource.Fetcher.startPullLoop`:
//!
//! - the reference watches the **parent directory** via fsnotify events and
//!   fires the callback only for `Create`/`Write` events on the watched
//!   file itself (rename/remove events on the watched file do not fire the
//!   callback — they only log);
//! - write bursts are debounced by `DefaultWaitTimeout` = **100 ms** of
//!   quiet before the callback runs.
//!
//! # Divergence (documented — D-26 internal decision)
//!
//! Aeris implements the same observable contract with **metadata polling**
//! instead of `ReadDirectoryChangesW` FFI:
//!
//! 1. `#![forbid(unsafe_code)]` stays in this logic crate (the narrow-FFI
//!    precedent remains inside `aeris-ipc`/`aeris-store`);
//! 2. reaction latency: worst case ≈ `POLL_INTERVAL + DEBOUNCE_QUIET`
//!    (~200 ms) versus event-driven immediacy in the reference — the
//!    reference itself debounces by 100 ms, so the observable ordering of
//!    refreshes is unchanged;
//! 3. detection signal: `(mtime, size)` snapshot equality. A write that
//!    changes neither mtime nor size within one poll interval is missed
//!    (NTFS mtime resolution makes this negligible in practice);
//! 4. watcher errors (e.g. directory temporarily unreadable) are tolerated
//!    silently: the reference logs via its `Logger` and continues — Aeris
//!    has no logging inside the crate, and the polling loop self-heals on
//!    the next tick. The fetch cycle itself is the observable outcome.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

/// Poll cadence for the metadata snapshot (divergence note 2).
pub const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Quiet window a change must survive before the callback fires; parity
/// `fswatch.DefaultWaitTimeout` (100 ms debounce).
pub const DEBOUNCE_QUIET: Duration = Duration::from_millis(100);

/// Metadata snapshot of the watched path: `(last-modified, size)`;
/// `None` = absent or unreadable (parity: remove events never fire the
/// reference callback, so absence is simply not a change).
pub type Snapshot = Option<(SystemTime, u64)>;

/// Boxed change callback (same dyn-future discipline as
/// [`crate::vehicle::Vehicle::read`]).
pub type WatchCallback = Arc<dyn Fn() -> WatchFuture + Send + Sync>;

/// Boxed change-callback future.
pub type WatchFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// One metadata snapshot; filesystem errors degrade to `None` (parity:
/// tolerated silently, divergence note 4).
pub async fn snapshot(path: &str) -> Snapshot {
    match tokio::fs::metadata(path).await {
        Ok(meta) => Some((meta.modified().unwrap_or(UNIX_EPOCH), meta.len())),
        Err(_) => None,
    }
}

/// Watch `path` until `shutdown` fires: on a stable `(mtime, size)` change,
/// run `callback` after the debounce quiet window (parity `loopUpdate`).
///
/// Self-baselining wrapper: the baseline snapshot is captured now. Prefer
/// [`watch_file_with_baseline`] when the registration moment must match an
/// earlier state observation (the fetcher does — a self-baselining task
/// would miss changes landing between registration and its first poll).
///
/// `shutdown` doubles as the cancellation signal: `changed()` resolves on
/// an explicit close **and** when all senders are dropped.
pub async fn watch_file(path: String, shutdown: watch::Receiver<bool>, callback: WatchCallback) {
    let last = snapshot(&path).await;
    watch_file_with_baseline(path, last, shutdown, callback).await;
}

/// Core watch loop with an externally captured baseline snapshot (parity:
/// fsnotify events are counted from watch-registration time onward).
pub async fn watch_file_with_baseline(
    path: String,
    mut last: Snapshot,
    mut shutdown: watch::Receiver<bool>,
    callback: WatchCallback,
) {
    loop {
        // Wait for the next poll tick or shutdown.
        let tick = tokio::time::sleep(POLL_INTERVAL);
        tokio::select! {
            _ = tick => {}
            _ = shutdown.changed() => return,
        }
        let current = snapshot(&path).await;
        if current == last {
            continue;
        }
        // Debounce: wait out the quiet window, then re-snapshot (parity
        // fswatch WaitTimeout — write bursts collapse into one callback).
        let quiet = tokio::time::sleep(DEBOUNCE_QUIET);
        tokio::select! {
            _ = quiet => {}
            _ = shutdown.changed() => return,
        }
        // Defensive race arm (J-class): tokio::select picks among ready
        // branches at random; when the quiet window and a shutdown signal
        // resolve together and the quiet branch wins, the shutdown value
        // is re-checked here. Not deterministically steerable through the
        // public API.
        if *shutdown.borrow() {
            return;
        }
        let settled = snapshot(&path).await;
        if settled != last {
            callback().await;
            last = settled;
        }
        // settled == last: a transient change reverted inside the quiet
        // window — nothing to refresh (the next tick re-detects if the
        // file stays changed). (J-class: constructing the revert needs an
        // mtime setter — stable std exposes none; the arm is defensive.)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aeris-reload-watch-{}-{}-{}.txt",
            std::process::id(),
            tag,
            n
        ))
    }

    /// Counting change callback shared by the watcher tests. The closure
    /// body is defined once and covered by the firing test; the non-firing
    /// tests reuse the same helper (parity: the callback outcome is the
    /// observable contract).
    fn counting_callback() -> (WatchCallback, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let callback: WatchCallback = Arc::new(move || {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::Relaxed);
            })
        });
        (callback, calls)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn detects_change_and_debounces() {
        let path = temp_path("detect");
        std::fs::write(&path, b"v1").unwrap();
        // Ensure a distinguishable mtime baseline.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (tx, rx) = watch::channel(false);
        let (callback, calls) = counting_callback();
        let path_str = path.to_string_lossy().into_owned();
        let watcher = tokio::spawn(watch_file(path_str, rx, callback));

        // A write burst inside one debounce window collapses into ONE
        // callback (parity fswatch WaitTimeout).
        for i in 0..5 {
            std::fs::write(&path, format!("v{}", i + 2)).unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        // POLL_INTERVAL + DEBOUNCE_QUIET + margin.
        tokio::time::sleep(Duration::from_millis(450)).await;
        let fired = calls.load(Ordering::Relaxed);
        assert!(fired >= 1, "watcher must fire at least once, got {fired}");
        // Burst collapsing: 5 writes within ~75ms + one quiet window →
        // at most 2 callbacks (tolerance for timing jitter).
        assert!(
            fired <= 2,
            "burst must debounce to <=2 callbacks, got {fired}"
        );

        // Shutdown stops the watcher (sender drop resolves changed()).
        drop(tx);
        watcher.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn absent_file_never_fires() {
        let path = temp_path("absent");
        let _ = std::fs::remove_file(&path);
        let (tx, rx) = watch::channel(false);
        let (callback, calls) = counting_callback();
        let path_str = path.to_string_lossy().into_owned();
        let watcher = tokio::spawn(watch_file(path_str, rx, callback));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        drop(tx);
        watcher.await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_sender_drop_stops_watcher() {
        // Parity ctx.Done: channel close (sender dropped) ends the loop.
        let path = temp_path("drop");
        std::fs::write(&path, b"x").unwrap();
        let (tx, rx) = watch::channel(false);
        let (callback, calls) = counting_callback();
        let path_str = path.to_string_lossy().into_owned();
        let watcher = tokio::spawn(watch_file(path_str, rx, callback));
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(tx);
        // The watcher task must complete promptly after the sender drop.
        tokio::time::timeout(Duration::from_millis(500), watcher)
            .await
            .expect("watcher must stop after sender drop")
            .unwrap();
        // The file never changed after registration — no callback fired.
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_file(&path);
    }
}
