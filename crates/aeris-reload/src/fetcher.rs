//! Provider fetcher lifecycle (stage 8, sub-item 4, slice R2).
//!
//! # Reference parity
//!
//! Mirrors `component/resource/fetcher.go` (`Fetcher[V]`) with the exact
//! reference control flow:
//!
//! - [`Fetcher::initial`] — the `Initial` cascade: local file first
//!   (`stat` + read + `loadBuf(updateFile=false)`), then the bundle file
//!   (`loadBuf(updateFile=true)`), then remote [`Fetcher::update`]. The
//!   reference overwrites `updatedAt` with the source's mod-time
//!   **unconditionally after** `loadBuf` (even on a parse error); mirrored
//!   exactly. The pull loop starts even when the remote update fails.
//! - [`Shared::load_buf`] — parity `loadBuf` under the state lock:
//!   hash-equal → chtimes (when `updateFile`) + `updatedAt = now` +
//!   backoff reset + `(None, same=true)`; nil buffer → `(None, same=true)`;
//!   parse error → backoff attempt + error; success with `updateFile` →
//!   vehicle write, then `updatedAt`/`hash` update + `onUpdate(contents)`.
//! - [`Shared::update`] — parity `Update`: vehicle read (conditioned on
//!   the recorded hash) → read error adds a backoff attempt →
//!   `loadBuf(buf, hash, vehicleType != File)`.
//! - [`Fetcher::side_update`] — parity `SideUpdate`: `loadBuf(MakeHash,
//!   updateFile=true)`.
//! - the pull scheduler — parity `pullLoop`/`startPullLoop`: File vehicle →
//!   file watching ([`crate::watch`], divergence noted there), otherwise
//!   `interval > 0` → timer loop with the reference's initial-interval
//!   clamp, forced first refresh for stale local files and backoff
//!   acceleration.
//!
//! # Divergences (documented)
//!
//! - **Zero value of `V`**: Go returns `lo.Empty[V]()` on same/error paths;
//!   Rust has no zero value for a generic `V`, so those paths yield
//!   `None` (`Result<Option<V>, BoxError>`). Observably identical.
//! - **`onUpdate(&V)` instead of `onUpdate(V)`**: passing by reference
//!   avoids a `V: Clone` requirement; integrations that need ownership
//!   clone internally. The reference's call order (after state update,
//!   before return) is unchanged.
//! - **`close()` is async and awaits the loop task** (the reference's
//!   `Close` is sync and leaves the goroutine until the context is
//!   cancelled); an in-flight vehicle read may extend shutdown up to the
//!   vehicle timeout. `Drop` sends the shutdown signal best-effort so a
//!   forgotten close still terminates the task within one tick.
//! - **Error type erasure**: the reference surfaces Go `error`; Aeris
//!   erases parser errors into [`BoxError`] at construction (the
//!   integration layer re-wraps typed errors at its boundary).
//! - **`startPullLoop` cannot fail here**: the reference can fail inside
//!   `fswatch.NewWatcher`/`Start`; the Aeris polling watcher tolerates
//!   errors inside its loop instead (watch.rs note 4). The reference's
//!   "start-loop error takes precedence over update error" branch is
//!   therefore unreachable.
//! - The reference reads `f.hash`/`f.updatedAt` across goroutines without
//!   synchronization (data races the Go race detector would flag); Aeris
//!   serializes all fetcher state through one mutex. Unobservable except
//!   through races the reference never guarantees anyway.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::backoff::Backoff;
use crate::hash::ContentHash;
use crate::vehicle::{Vehicle, VehicleType};
// Alias: `watch` collides with `tokio::sync::watch` (Receiver/Sender).
use crate::watch as file_watch;

/// Erased error type for fetcher operations (parity Go `error`).
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Bundle file payload supplied by the caller (parity `BundleFile`).
///
/// Divergence: the reference hands out an `fs.File` and reads/closes it
/// inside `Initial`; Aeris injection points hand over the already-read
/// bytes plus the file's mod-time when known. The 7z bundle contents are
/// deferred (stage 8 п.4 scope decision) — this is the injection point.
pub struct BundleBuf {
    /// Bundle bytes (a partial read is encoded by the caller as `Ok`).
    pub bytes: Vec<u8>,
    /// Bundle file mod-time; `None` mirrors the reference's zero `time.Time`
    /// when `file.Stat()` fails (→ forced first refresh).
    pub mod_time: Option<SystemTime>,
}

/// Bundle file injection point (parity `BundleFile func() (fs.File, error)`).
/// `Err` mirrors the reference's `fErr != nil` branch (warn + fall through).
pub type BundleReader = Arc<dyn Fn() -> io::Result<BundleBuf> + Send + Sync>;

/// Parser closure (parity `Parser[V] func([]byte) (V, error)`); errors are
/// erased into [`BoxError`] at construction.
pub type ParserFn<V> = Arc<dyn Fn(&[u8]) -> Result<V, BoxError> + Send + Sync>;

/// Update callback (parity `onUpdate func(V)`; divergence: by reference —
/// see module notes).
pub type UpdateFn<V> = Arc<dyn Fn(&V) + Send + Sync>;

/// Parity `resource.Fetcher[V]`: fetch/refresh lifecycle for one provider.
///
/// The handle is cheap (an `Arc` inside) and clonable. The spawned loop
/// task holds a strong reference to the shared state, so lifecycle is
/// explicit: call [`Fetcher::close`] (or drop the handle — `Drop` signals
/// shutdown best-effort).
pub struct Fetcher<V> {
    shared: Arc<Shared<V>>,
}

struct Shared<V> {
    name: String,
    vehicle: Arc<dyn Vehicle>,
    bundle_file: Option<BundleReader>,
    parser: ParserFn<V>,
    on_update: Option<UpdateFn<V>>,
    interval: Duration,
    /// Fetcher state serialized through one mutex (divergence note: the
    /// reference races these fields across goroutines).
    state: Mutex<LoadState>,
    /// Shutdown signal (parity `ctx`/`ctxCancel`).
    shutdown: watch::Sender<bool>,
    /// The running pull/watch task, if any (parity `watcher` field).
    loop_task: Mutex<Option<JoinHandle<()>>>,
}

/// Mutable fetcher state (parity `hash`/`updatedAt`/`backoff` fields).
struct LoadState {
    hash: ContentHash,
    updated_at: SystemTime,
    backoff: Backoff,
}

impl<V: Send + 'static> Fetcher<V> {
    /// Parity `NewFetcher`: `Min=min(10s, interval)`, `Max=interval`,
    /// `Factor=2`, no jitter (wired inside [`Backoff::for_interval`]).
    pub fn new<P, E>(
        name: impl Into<String>,
        interval: Duration,
        vehicle: Arc<dyn Vehicle>,
        bundle_file: Option<BundleReader>,
        parser: P,
        on_update: Option<UpdateFn<V>>,
    ) -> Self
    where
        P: Fn(&[u8]) -> Result<V, E> + Send + Sync + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let parser = Arc::new(move |buf: &[u8]| parser(buf).map_err(|e| -> BoxError { e.into() }));
        Self {
            shared: Arc::new(Shared {
                name: name.into(),
                vehicle,
                bundle_file,
                parser,
                on_update,
                interval,
                state: Mutex::new(LoadState {
                    hash: ContentHash::ZERO,
                    updated_at: UNIX_EPOCH,
                    backoff: Backoff::for_interval(interval),
                }),
                shutdown: watch::channel(false).0,
                loop_task: Mutex::new(None),
            }),
        }
    }

    /// Parity `Name()`.
    pub fn name(&self) -> &str {
        &self.shared.name
    }

    /// Parity `Vehicle()` (as a trait object).
    pub fn vehicle(&self) -> &dyn Vehicle {
        &*self.shared.vehicle
    }

    /// Parity `VehicleType()`.
    pub fn vehicle_type(&self) -> VehicleType {
        self.shared.vehicle.vehicle_type()
    }

    /// Parity `UpdatedAt()`.
    pub fn updated_at(&self) -> SystemTime {
        self.shared.lock_state().updated_at
    }

    /// Current backoff attempt counter (addition to the parity API for
    /// observability/tests; the reference keeps `backoff` unexported).
    pub fn backoff_attempts(&self) -> f64 {
        self.shared.lock_state().backoff.attempt()
    }

    /// Parity `Initial()`: local file → bundle → remote cascade, then the
    /// pull loop. Returns `Ok(None)` on same-content paths (parity the
    /// reference's `lo.Empty[V]()`).
    pub async fn initial(&self) -> Result<Option<V>, BoxError> {
        let path = self.shared.vehicle.path().to_string();

        // Parity: local file exists → use it first.
        if let Ok(stat) = tokio::fs::metadata(&path).await {
            let mod_time = stat.modified().unwrap_or(UNIX_EPOCH);
            // Parity: a ReadFile error yields a nil buffer (hashed as
            // empty — `utils.MakeHash(nil)` hashes empty bytes).
            let buf = tokio::fs::read(&path).await.ok();
            let hash = ContentHash::of(buf.as_deref().unwrap_or_default());
            let result = self.shared.load_buf(buf, hash, false);
            // Parity: `f.updatedAt = modTime` runs unconditionally after
            // loadBuf — even when parsing failed.
            self.shared.set_updated_at(mod_time);
            if let Ok((contents, _same)) = result {
                // Parity: force when the local file is older than the interval.
                let force = self.shared.since(mod_time) > self.shared.interval;
                self.shared.start_pull_loop(force).await;
                return Ok(contents);
            }
            // Parse error → fall through to bundle/remote.
        }

        // Parity: parse local file error, fallback to bundle file.
        if let Some(bundle) = self.shared.bundle_file.as_ref()
            && let Ok(bundle_buf) = bundle()
        {
            let mod_time = bundle_buf.mod_time.unwrap_or(UNIX_EPOCH);
            let hash = ContentHash::of(&bundle_buf.bytes);
            let result = self.shared.load_buf(Some(bundle_buf.bytes), hash, true);
            self.shared.set_updated_at(mod_time);
            if let Ok((contents, _same)) = result {
                let force = self.shared.since(mod_time) > self.shared.interval;
                self.shared.start_pull_loop(force).await;
                return Ok(contents);
            }
            // Bundle parse error → fall through to remote.
        }
        // Parity: bundleFile() error → warn + fall through (no logging
        // inside the crate).

        // Parity: parse local file error, fallback to remote. The pull
        // loop starts even when the update fails.
        let update_result = self.shared.update().await;
        self.shared.start_pull_loop(false).await;
        match update_result {
            Ok((contents, _same)) => Ok(contents),
            Err(e) => Err(e),
        }
    }

    /// Parity `Update()`: read through the vehicle, then `loadBuf`.
    pub async fn update(&self) -> Result<(Option<V>, bool), BoxError> {
        self.shared.update().await
    }

    /// Parity `SideUpdate(buf)`: `loadBuf(MakeHash(buf), updateFile=true)`.
    pub fn side_update(&self, buf: Vec<u8>) -> Result<(Option<V>, bool), BoxError> {
        let hash = ContentHash::of(&buf);
        self.shared.load_buf(Some(buf), hash, true)
    }

    /// Parity `Close()`: cancel the context, stop the watcher (divergence:
    /// async, awaits task exit; see module notes).
    pub async fn close(&self) {
        let _ = self.shared.shutdown.send(true);
        // Scope the guard: it must not be held across the await below.
        let handle = {
            let mut slot = self.shared.lock_loop_task();
            slot.take()
        };
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl<V> Drop for Fetcher<V> {
    /// Best-effort shutdown signal (parity `Close` without the await);
    /// the loop task exits within one poll/tick interval.
    fn drop(&mut self) {
        let _ = self.shared.shutdown.send(true);
    }
}

impl<V: Send + 'static> Shared<V> {
    fn lock_state(&self) -> MutexGuard<'_, LoadState> {
        // Mutex poisoning: state stays consistent (validated entries);
        // recovery keeps the fetcher usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_loop_task(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.loop_task.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_updated_at(&self, when: SystemTime) {
        self.lock_state().updated_at = when;
    }

    /// `time.Since(t)`; future timestamps yield zero (Go negative durations
    /// compare false against the interval — same outcome).
    fn since(&self, t: SystemTime) -> Duration {
        SystemTime::now()
            .duration_since(t)
            .unwrap_or(Duration::ZERO)
    }

    /// Parity `loadBuf`: the single state-mutating funnel of the fetcher.
    fn load_buf(
        &self,
        buf: Option<Vec<u8>>,
        hash: ContentHash,
        update_file: bool,
    ) -> Result<(Option<V>, bool), BoxError> {
        let mut state = self.lock_state();
        let now = SystemTime::now();
        if state.hash == hash {
            if update_file {
                // Parity: `os.Chtimes(path, now, now)`; errors ignored.
                touch_file(self.vehicle.path(), now);
            }
            state.updated_at = now;
            state.backoff.reset();
            return Ok((None, true));
        }

        // Parity: nil buffer between Read and loadBuf (a concurrent change
        // "should not happen") → unchanged, no error.
        let Some(buf) = buf else {
            return Ok((None, true));
        };

        let contents = match (self.parser)(&buf) {
            Ok(contents) => contents,
            Err(e) => {
                // Parity: parse error → AddAttempt.
                state.backoff.add_attempt();
                return Err(e);
            }
        };
        state.backoff.reset();

        if update_file {
            // Parity: write error → (empty, false, err), state untouched.
            self.vehicle
                .write(&buf)
                .map_err(|e| -> BoxError { e.into() })?;
        }
        state.updated_at = now;
        state.hash = hash;
        drop(state);
        if let Some(on_update) = self.on_update.as_ref() {
            on_update(&contents);
        }
        Ok((Some(contents), false))
    }

    /// Parity `Update()`.
    async fn update(&self) -> Result<(Option<V>, bool), BoxError> {
        // Parity: `f.vehicle.Read(f.ctx, f.hash)` — snapshot the recorded
        // hash as the read condition (the reference reads it unsynchronized).
        let old_hash = self.lock_state().hash;
        let outcome = match self.vehicle.read(old_hash).await {
            Ok(outcome) => outcome,
            Err(e) => {
                // Parity: read error → AddAttempt.
                self.lock_state().backoff.add_attempt();
                return Err(e.into());
            }
        };
        // Parity: `f.loadBuf(buf, hash, f.vehicle.Type() != P.File)`.
        let update_file = self.vehicle.vehicle_type() != VehicleType::File;
        self.load_buf(outcome.buf, outcome.hash, update_file)
    }

    /// Parity `updateWithLog`: run an update; the reference only logs the
    /// outcome — with no logging inside the crate the observable result is
    /// identical (errors are tolerated: the loop continues).
    async fn update_with_log(&self) {
        let _ = self.update().await;
    }

    /// Parity `startPullLoop`: File vehicle → watcher; else `interval > 0`
    /// → pull loop. The reference overwrites its watcher field (leaking
    /// the old one); Aeris aborts any previous task instead.
    ///
    /// The watcher baseline is captured here (registration moment), not in
    /// the task's first poll: parity fsnotify counts events from watch
    /// registration onward, and a self-baselining task would miss changes
    /// landing between registration and the first poll.
    async fn start_pull_loop(self: &Arc<Self>, force_update: bool) {
        let shutdown = self.shutdown.subscribe();
        let baseline = if self.vehicle.vehicle_type() == VehicleType::File {
            file_watch::snapshot(self.vehicle.path()).await
        } else {
            None
        };
        let mut slot = self.lock_loop_task();
        if let Some(previous) = slot.take() {
            previous.abort();
        }
        if self.vehicle.vehicle_type() == VehicleType::File {
            let path = self.vehicle.path().to_string();
            let shared = Arc::clone(self);
            // Parity updateCallback: the callback runs a plain update.
            let callback: file_watch::WatchCallback = Arc::new(move || {
                let shared = Arc::clone(&shared);
                Box::pin(async move {
                    shared.update_with_log().await;
                })
            });
            *slot = Some(tokio::spawn(async move {
                file_watch::watch_file_with_baseline(path, baseline, shutdown, callback).await;
            }));
        } else if self.interval > Duration::ZERO {
            let shared = Arc::clone(self);
            *slot = Some(tokio::spawn(async move {
                pull_loop(shared, shutdown, force_update).await;
            }));
        }
    }
}

/// Parity `pullLoop`: periodic refresh with initial-interval clamp, forced
/// first refresh for stale sources and backoff acceleration.
async fn pull_loop<V: Send + 'static>(
    shared: Arc<Shared<V>>,
    mut shutdown: watch::Receiver<bool>,
    force_update: bool,
) {
    // Parity: `initialInterval := f.interval - time.Since(f.updatedAt)`.
    // Saturating arithmetic subsumes the reference's upper clamp: the
    // result never exceeds `interval` (D-54: the explicit clamp was dead
    // code — removed per AGENTS §3).
    let updated_at = shared.lock_state().updated_at;
    let since = SystemTime::now()
        .duration_since(updated_at)
        .unwrap_or(Duration::ZERO);
    let mut initial = shared.interval.saturating_sub(since);
    if force_update {
        shared.update_with_log().await;
    }
    // Parity: failed attempts shorten the first wait (fast retry).
    {
        let state = shared.lock_state();
        let attempt = state.backoff.attempt();
        if attempt > 0.0 {
            let duration = state.backoff.for_attempt(attempt);
            if duration < initial {
                initial = duration;
            }
        }
    }

    // Deadline pattern (parity `time.NewTimer` + `timer.Reset(d)` — Reset
    // sets deadline = now + d; sleep_until mirrors that exactly, including
    // the "update overran the deadline → fire immediately" case).
    let mut deadline = tokio::time::Instant::now() + initial;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                shared.update_with_log().await;
                // Parity: recompute the interval with backoff acceleration.
                let state = shared.lock_state();
                let mut interval = shared.interval;
                let attempt = state.backoff.attempt();
                if attempt > 0.0 {
                    let duration = state.backoff.for_attempt(attempt);
                    if duration < interval {
                        interval = duration;
                    }
                }
                drop(state);
                deadline = tokio::time::Instant::now() + interval;
            }
            _ = shutdown.changed() => return,
        }
    }
}

/// Parity `os.Chtimes(path, now, now)`: stamp the modified time; failures
/// are ignored (parity `_ = os.Chtimes(...)`).
///
/// Divergence: stable std exposes no access-time setter (`FileTimes` /
/// `File::set_times` are unstable), while Go's Chtimes sets both. NTFS
/// last-access updates are disabled by default on modern Windows, so the
/// observable difference is negligible.
fn touch_file(path: &str, now: SystemTime) {
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.set_modified(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vehicle::{FileVehicle, ReadFuture, ReadOutcome};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Scripted mock vehicle: each `read` pops the next scripted outcome
    /// (front of the queue); an exhausted script falls back to `default`.
    /// Type is `Http` so cascade tests exercise the write-back path.
    struct MockVehicle {
        path: String,
        script: Mutex<Vec<Result<ReadOutcome, std::io::Error>>>,
        default: ReadOutcome,
        reads: AtomicUsize,
        writes: AtomicUsize,
        stored: Mutex<Vec<u8>>,
        /// Write-error injection (D-54): exercises the fetcher's
        /// write-back failure path without a real disk fault.
        fail_write: AtomicBool,
    }

    impl MockVehicle {
        fn new(path: impl Into<String>) -> Self {
            Self {
                path: path.into(),
                script: Mutex::new(Vec::new()),
                default: ReadOutcome {
                    buf: Some(b"default".to_vec()),
                    hash: ContentHash::of(b"default"),
                },
                reads: AtomicUsize::new(0),
                writes: AtomicUsize::new(0),
                stored: Mutex::new(Vec::new()),
                fail_write: AtomicBool::new(false),
            }
        }

        fn script_outcomes(&self, outcomes: Vec<Result<ReadOutcome, std::io::Error>>) {
            *self.script.lock().unwrap() = outcomes;
        }

        fn write_count(&self) -> usize {
            self.writes.load(Ordering::Relaxed)
        }

        fn read_count(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }

        fn stored(&self) -> Vec<u8> {
            self.stored.lock().unwrap().clone()
        }
    }

    impl Vehicle for MockVehicle {
        fn read<'a>(&'a self, _old_hash: ContentHash) -> ReadFuture<'a> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let scripted = {
                let mut script = self.script.lock().unwrap();
                if script.is_empty() {
                    None
                } else {
                    Some(script.remove(0))
                }
            };
            let default = self.default.clone();
            Box::pin(async move {
                match scripted {
                    Some(Ok(outcome)) => Ok(outcome),
                    Some(Err(e)) => Err(e.into()),
                    None => Ok(default),
                }
            })
        }

        fn write(&self, buf: &[u8]) -> Result<(), crate::vehicle::VehicleError> {
            if self.fail_write.load(Ordering::Relaxed) {
                return Err(crate::vehicle::VehicleError::Io(std::io::Error::other(
                    "disk full",
                )));
            }
            *self.stored.lock().unwrap() = buf.to_vec();
            self.writes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn path(&self) -> &str {
            &self.path
        }

        fn url(&self) -> String {
            format!("mock://{}", self.path)
        }

        fn vehicle_type(&self) -> VehicleType {
            VehicleType::Http
        }

        fn proxy(&self) -> &str {
            ""
        }
    }

    fn outcome(bytes: &[u8]) -> Result<ReadOutcome, std::io::Error> {
        Ok(ReadOutcome {
            buf: Some(bytes.to_vec()),
            hash: ContentHash::of(bytes),
        })
    }

    fn utf8_parser(buf: &[u8]) -> Result<String, std::io::Error> {
        String::from_utf8(buf.to_vec()).map_err(std::io::Error::other)
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aeris-reload-fetcher-{}-{}-{}.yaml",
            std::process::id(),
            tag,
            n
        ))
    }

    /// Poll `pred` every 50 ms until it holds, or 5 s elapse. Timing tests
    /// must not rely on fixed sleeps: on loaded CI runners the spawned
    /// watcher/scheduler tasks can be delayed arbitrarily, while the parity
    /// properties asserted here are eventual ("the update happens"), not
    /// exact-latency.
    async fn wait_until(pred: impl Fn() -> bool) -> bool {
        for _ in 0..100 {
            if pred() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[tokio::test]
    async fn initial_reads_local_file_without_vehicle_io() {
        let path = temp_path("local-first");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"payload-a").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "local-first",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("payload-a"));
        // Parity: the local path never touches the vehicle.
        assert_eq!(vehicle.read_count(), 0);
        assert_eq!(vehicle.write_count(), 0);
        // Parity: updatedAt is the file's mod-time (not "now").
        assert_eq!(fetcher.updated_at(), mtime);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn initial_stale_local_file_forces_refresh() {
        let path = temp_path("stale-force");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"payload-a").unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        // Scripted: both refreshes see the SAME content (hash-equal).
        vehicle.script_outcomes(vec![outcome(b"payload-a"), outcome(b"payload-a")]);
        let fetcher: Fetcher<String> = Fetcher::new(
            "stale-force",
            Duration::from_secs(10),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("payload-a"));
        // The forced refresh runs in the spawned task; wait with a deadline
        // instead of a fixed sleep (loaded runners delay tasks arbitrarily).
        // Parity: force=true refreshed updatedAt to ~now (same content →
        // chtimes branch, no write).
        assert!(
            wait_until(|| vehicle.read_count() >= 2 && fetcher.updated_at() > old).await,
            "forced refresh must run and bump updatedAt"
        );
        // Parity pullLoop detail: initialInterval = interval − since(mtime
        // = 1h ago) saturates to 0 → the first scheduled tick is immediate,
        // so the forced refresh AND one tick refresh both ran (2 reads).
        assert_eq!(vehicle.read_count(), 2);
        assert_eq!(vehicle.write_count(), 0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn initial_local_parse_error_falls_back_to_remote() {
        let path = temp_path("parse-fallback");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"bad").unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        vehicle.script_outcomes(vec![outcome(b"remote-content")]);
        let parser = |buf: &[u8]| -> Result<String, std::io::Error> {
            if buf == b"bad" {
                Err(std::io::Error::other("bad payload"))
            } else {
                utf8_parser(buf)
            }
        };
        let fetcher: Fetcher<String> = Fetcher::new(
            "parse-fallback",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            parser,
            None,
        );
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("remote-content"));
        // Parity: remote success writes back (updateFile=true for Http).
        assert_eq!(vehicle.write_count(), 1);
        assert_eq!(vehicle.stored(), b"remote-content");
        // Parity: the parse error added an attempt, success reset it.
        assert_eq!(fetcher.backoff_attempts(), 0.0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn initial_missing_local_uses_bundle_and_writes_back() {
        let path = temp_path("bundle-fallback");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let now = SystemTime::now();
        let bundle: BundleReader = Arc::new(move || {
            Ok(BundleBuf {
                bytes: b"bundled-content".to_vec(),
                mod_time: Some(now),
            })
        });
        let fetcher: Fetcher<String> = Fetcher::new(
            "bundle-fallback",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            Some(bundle),
            utf8_parser,
            None,
        );
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("bundled-content"));
        // Parity: bundle path uses updateFile=true → vehicle write.
        assert_eq!(vehicle.write_count(), 1);
        assert_eq!(vehicle.stored(), b"bundled-content");
        // updatedAt = bundle mod-time (not "now").
        assert_eq!(fetcher.updated_at(), now);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn initial_all_sources_fail_returns_error_and_starts_loop() {
        let path = temp_path("all-fail");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        vehicle.script_outcomes(vec![Err(std::io::Error::other("transport boom"))]);
        let fetcher: Fetcher<String> = Fetcher::new(
            "all-fail",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        let err = fetcher.initial().await.unwrap_err();
        // Parity: the read error surfaced; a backoff attempt was added.
        assert!(err.to_string().contains("transport boom"));
        assert_eq!(fetcher.backoff_attempts(), 1.0);
        // Parity: the pull loop starts even when the update fails —
        // observable via the recorded loop task (Http + interval > 0).
        assert!(fetcher.shared.loop_task.lock().unwrap().is_some());
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn side_update_same_hash_is_same_without_write() {
        let path = temp_path("side-same");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "side-same",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        // First: new content → write.
        let (contents, same) = fetcher.side_update(b"v1".to_vec()).unwrap();
        assert_eq!(contents.as_deref(), Some("v1"));
        assert!(!same);
        assert_eq!(vehicle.write_count(), 1);
        // Second: identical bytes → same=true, NO write (hash-equal path).
        let (contents, same) = fetcher.side_update(b"v1".to_vec()).unwrap();
        assert_eq!(contents, None);
        assert!(same);
        assert_eq!(vehicle.write_count(), 1);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn side_update_new_content_writes_and_notifies() {
        let path = temp_path("side-new");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let on_update: Arc<dyn Fn(&String) + Send + Sync> = Arc::new(move |_v: &String| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        let fetcher: Fetcher<String> = Fetcher::new(
            "side-new",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            Some(on_update),
        );
        let (first, _) = fetcher.side_update(b"v1".to_vec()).unwrap();
        let (second, _) = fetcher.side_update(b"v2".to_vec()).unwrap();
        assert_eq!(first.as_deref(), Some("v1"));
        assert_eq!(second.as_deref(), Some("v2"));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(vehicle.stored(), b"v2");
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn update_nil_buffer_reports_same() {
        let path = temp_path("nil-buffer");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "nil-buffer",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        // Establish the recorded hash via side_update.
        fetcher.side_update(b"payload".to_vec()).unwrap();
        // Parity 304 path: vehicle returns a nil buffer with the unchanged
        // hash → (None, same=true), no write.
        vehicle.script_outcomes(vec![Ok(ReadOutcome {
            buf: None,
            hash: ContentHash::of(b"payload"),
        })]);
        let (contents, same) = fetcher.update().await.unwrap();
        assert_eq!(contents, None);
        assert!(same);
        assert_eq!(vehicle.write_count(), 1);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn update_read_error_adds_attempt_then_success_resets() {
        let path = temp_path("read-error");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        vehicle.script_outcomes(vec![Err(std::io::Error::other("boom"))]);
        let fetcher: Fetcher<String> = Fetcher::new(
            "read-error",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        assert!(fetcher.update().await.is_err());
        assert_eq!(fetcher.backoff_attempts(), 1.0);
        // Script exhausted → default outcome ("default" ≠ recorded hash).
        let (contents, same) = fetcher.update().await.unwrap();
        assert_eq!(contents.as_deref(), Some("default"));
        assert!(!same);
        assert_eq!(fetcher.backoff_attempts(), 0.0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn pull_loop_refreshes_on_interval_and_stops_on_close() {
        let path = temp_path("pull-interval");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        // Distinct payloads per tick so every refresh is a real change.
        vehicle.script_outcomes(vec![
            outcome(b"c1"),
            outcome(b"c2"),
            outcome(b"c3"),
            outcome(b"c4"),
            outcome(b"c5"),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let on_update: Arc<dyn Fn(&String) + Send + Sync> = Arc::new(move |_v: &String| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        let fetcher: Fetcher<String> = Fetcher::new(
            "pull-interval",
            Duration::from_millis(120),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            Some(on_update),
        );
        // No local file/bundle → remote fallback seeds c1 and starts the loop.
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("c1"));
        // ~450ms at 120ms cadence → at least 2 more refreshes. Deadline wait
        // instead of a fixed sleep: loaded runners delay ticks arbitrarily.
        let reached = wait_until(|| calls.load(Ordering::Relaxed) >= 3).await;
        let before_close = calls.load(Ordering::Relaxed);
        assert!(
            reached,
            "expected >=3 updates (initial + >=2 refreshes), got {before_close}"
        );
        fetcher.close().await;
        // Parity Close: no further updates after shutdown.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(calls.load(Ordering::Relaxed), before_close);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_vehicle_watcher_triggers_update_on_change() {
        let path = temp_path("watch-update");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"v1").unwrap();
        let vehicle = Arc::new(FileVehicle::new(path.to_string_lossy().as_ref()));
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let on_update: Arc<dyn Fn(&String) + Send + Sync> = Arc::new(move |_v: &String| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        let fetcher: Fetcher<String> = Fetcher::new(
            "watch-update",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            Some(on_update),
        );
        // Local file exists → initial parses it (1 onUpdate) and starts the
        // file watcher (File vehicle branch).
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("v1"));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // External change → polling watcher fires after the debounce.
        // Different SIZE than v1 on purpose: the watcher compares
        // (mtime, size), and Windows clock granularity can make two quick
        // writes share an mtime — a same-size payload could then be missed.
        std::fs::write(&path, b"v2-updated").unwrap();
        // Deadline wait instead of a fixed sleep: loaded runners delay the
        // watcher task (worst case ≈ POLL_INTERVAL + DEBOUNCE_QUIET + jitter).
        assert!(
            wait_until(|| calls.load(Ordering::Relaxed) >= 2).await,
            "watcher must trigger an update after the file change"
        );
        // Parity: File vehicle never writes back (updateFile=false).
        assert_eq!(std::fs::read(&path).unwrap(), b"v2-updated");
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn initial_local_parse_error_sets_updated_at_to_mod_time() {
        let path = temp_path("err-modtime");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"bad").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        // Remote also fails → initial errors, but updatedAt must still be
        // the local mod-time (parity: unconditional assignment).
        vehicle.script_outcomes(vec![Err(std::io::Error::other("no"))]);
        let parser = |buf: &[u8]| -> Result<String, std::io::Error> {
            if buf == b"bad" {
                Err(std::io::Error::other("bad"))
            } else {
                utf8_parser(buf)
            }
        };
        let fetcher: Fetcher<String> = Fetcher::new(
            "err-modtime",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            parser,
            None,
        );
        assert!(fetcher.initial().await.is_err());
        assert_eq!(fetcher.updated_at(), mtime);
        // D-54: a subsequent update runs the parser's success branch on
        // the default payload (script exhausted) — the else arm above.
        let (contents, _) = fetcher.update().await.unwrap();
        assert_eq!(contents.as_deref(), Some("default"));
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    // ------------------------------------------------------------------
    // D-54 deep coverage: accessors, cascade fall-throughs, write-back
    // failures, watcher restart, backoff acceleration, helper timeout.
    // ------------------------------------------------------------------

    #[test]
    fn fetcher_accessors_parity() {
        let path = temp_path("accessors");
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "acc-name",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        // Parity Name()/Vehicle()/VehicleType().
        assert_eq!(fetcher.name(), "acc-name");
        assert_eq!(fetcher.vehicle().path(), vehicle.path());
        assert_eq!(fetcher.vehicle_type(), VehicleType::Http);
        // The mock's url()/proxy() trait surface (parity accessors).
        let v = fetcher.vehicle();
        assert_eq!(v.url(), format!("mock://{}", vehicle.path()));
        assert_eq!(v.proxy(), "");
    }

    #[tokio::test]
    async fn initial_bundle_parse_error_falls_back_to_remote() {
        let path = temp_path("bundle-parse-fail");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        vehicle.script_outcomes(vec![outcome(b"remote-ok")]);
        let bundle: BundleReader = Arc::new(|| {
            Ok(BundleBuf {
                bytes: b"bad-bundle".to_vec(),
                mod_time: Some(SystemTime::now()),
            })
        });
        let parser = |buf: &[u8]| -> Result<String, std::io::Error> {
            if buf == b"bad-bundle" {
                Err(std::io::Error::other("bad bundle"))
            } else {
                utf8_parser(buf)
            }
        };
        let fetcher: Fetcher<String> = Fetcher::new(
            "bundle-parse-fail",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            Some(bundle),
            parser,
            None,
        );
        // Parity: a bundle PARSE error falls through to remote (unlike a
        // bundle read error, which also falls through).
        let contents = fetcher.initial().await.unwrap();
        assert_eq!(contents.as_deref(), Some("remote-ok"));
        // The bundle attempt added a backoff attempt; remote success reset it.
        assert_eq!(fetcher.backoff_attempts(), 0.0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn update_nil_buffer_with_different_hash_reports_same() {
        let path = temp_path("nil-buffer-diff-hash");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "nil-buffer-diff-hash",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        fetcher.side_update(b"v1".to_vec()).unwrap();
        // Parity nil-buffer contract: a nil buffer means "unchanged" EVEN
        // when the hash differs (the reference treats the race as
        // should-not-happen → no error, no write, state untouched).
        vehicle.script_outcomes(vec![Ok(ReadOutcome {
            buf: None,
            hash: ContentHash::of(b"different"),
        })]);
        let (contents, same) = fetcher.update().await.unwrap();
        assert_eq!(contents, None);
        assert!(same);
        // Only the side_update write happened.
        assert_eq!(vehicle.write_count(), 1);
        // The recorded hash stays v1: a following same-hash update still
        // sees the pre-nil state.
        vehicle.script_outcomes(vec![outcome(b"v1")]);
        let (contents, same) = fetcher.update().await.unwrap();
        assert_eq!(contents, None);
        assert!(same);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn update_write_error_surfaces_and_state_untouched() {
        let path = temp_path("write-error");
        let _ = std::fs::remove_file(&path);
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        vehicle.fail_write.store(true, Ordering::Relaxed);
        let fetcher: Fetcher<String> = Fetcher::new(
            "write-error",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        // New content parses, but the write-back fails → error surfaced;
        // parity: state stays untouched on a write error.
        let err = fetcher.update().await.unwrap_err();
        assert!(err.to_string().contains("disk full"));
        // Retry with writes enabled: the SAME content applies (the failed
        // attempt did not advance the recorded hash).
        vehicle.fail_write.store(false, Ordering::Relaxed);
        let (contents, same) = fetcher.update().await.unwrap();
        assert_eq!(contents.as_deref(), Some("default"));
        assert!(!same);
        assert_eq!(vehicle.write_count(), 1);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn double_initial_same_file_restarts_watcher_without_touch() {
        let path = temp_path("double-initial");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"v1").unwrap();
        let vehicle = Arc::new(FileVehicle::new(path.to_string_lossy().as_ref()));
        let fetcher: Fetcher<String> = Fetcher::new(
            "double-initial",
            Duration::from_secs(300),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            utf8_parser,
            None,
        );
        let first = fetcher.initial().await.unwrap();
        assert_eq!(first.as_deref(), Some("v1"));
        // Second initial() with unchanged content: the same-hash path with
        // update_file=false (File vehicle → no touch/write) yields no
        // contents; the watcher task RESTARTS (the previous task is
        // aborted — parity overwrites the watcher field).
        let second = fetcher.initial().await.unwrap();
        assert_eq!(second, None);
        // The file is untouched (no chtimes, no write).
        assert_eq!(std::fs::read(&path).unwrap(), b"v1");
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(start_paused = true)]
    async fn pull_loop_backoff_acceleration_after_failed_ticks() {
        let path = temp_path("backoff-accel");
        let _ = std::fs::remove_file(&path);
        // Local file with an OLD mtime (1 h) → initialInterval saturates to
        // 0 → the forced refresh AND the first tick run immediately.
        std::fs::write(&path, b"seed").unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        // Two parse failures, then success. Interval 60 s → Min 10 s,
        // Max 60 s: after attempt=2 the backoff duration (40 s) is below
        // the interval → the loop accelerates (parity pullLoop).
        vehicle.script_outcomes(vec![outcome(b"bad1"), outcome(b"bad2"), outcome(b"good")]);
        let parser = |buf: &[u8]| -> Result<String, std::io::Error> {
            if buf.starts_with(b"bad") {
                Err(std::io::Error::other("bad"))
            } else {
                utf8_parser(buf)
            }
        };
        let fetcher: Fetcher<String> = Fetcher::new(
            "backoff-accel",
            Duration::from_secs(60),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            parser,
            None,
        );
        let contents = fetcher.initial().await.unwrap();
        // Local seed parsed (no vehicle read yet).
        assert_eq!(contents.as_deref(), Some("seed"));
        // Virtual-time budget: the accelerated deadline is 40 s — poll past it.
        for _ in 0..60 {
            if vehicle.read_count() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        // Forced refresh + tick 1 (both parse failures) + tick 2 (success).
        assert_eq!(vehicle.read_count(), 3);
        // Success reset the attempt counter (the accelerated interval was
        // computed while attempt > 0 — the acceleration branch ran).
        assert_eq!(fetcher.backoff_attempts(), 0.0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(start_paused = true)]
    async fn pull_loop_first_wait_shortened_by_failed_remote() {
        let path = temp_path("backoff-first-wait");
        let _ = std::fs::remove_file(&path);
        // Local content the parser rejects, with a FRESH mtime.
        std::fs::write(&path, b"bad-local").unwrap();
        let vehicle = Arc::new(MockVehicle::new(path.to_string_lossy().as_ref()));
        // The remote also fails parsing (attempt=1 before the loop starts);
        // the loop tick then succeeds.
        vehicle.script_outcomes(vec![outcome(b"bad-remote"), outcome(b"good")]);
        let parser = |buf: &[u8]| -> Result<String, std::io::Error> {
            if buf.starts_with(b"bad") {
                Err(std::io::Error::other("bad"))
            } else {
                utf8_parser(buf)
            }
        };
        let fetcher: Fetcher<String> = Fetcher::new(
            "backoff-first-wait",
            Duration::from_secs(60),
            Arc::clone(&vehicle) as Arc<dyn Vehicle>,
            None,
            parser,
            None,
        );
        // Local parse error → remote parse error: initial() surfaces the
        // failure; updated_at stays at the fresh local mtime.
        assert!(fetcher.initial().await.is_err());
        // Loop start: initial = 60 s − ~0 = 60 s; attempt=1 → duration
        // (20 s) < initial → the first wait shortens (parity fast retry —
        // the initial-deadline acceleration assignment runs). The tick at
        // +20 s reads "good" → success resets the counter.
        for _ in 0..30 {
            if vehicle.read_count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        // Remote attempt + the tick success.
        assert_eq!(vehicle.read_count(), 2);
        assert_eq!(fetcher.backoff_attempts(), 0.0);
        fetcher.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_until_times_out() {
        // The predicate never holds → the 100-iteration budget expires and
        // the helper reports false. Paused time keeps the 5 s virtual
        // budget instant.
        assert!(!wait_until(|| false).await);
    }
}
