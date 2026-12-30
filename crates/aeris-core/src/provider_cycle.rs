//! Этап 12 (срез 12-9a) — `provider_cycle`: the provider update-cycle
//! owner machine over the п.4 handles and the 11-4a rebuild surface.
//!
//! # Shape
//!
//! [`ProviderCycleOwner`] is the cycle owner the 11-4a boundaries
//! deferred here (`provider_runtime`: "The runtime update cycle
//! (timer/event → rebuild → pipeline hot-swap under serialization) is
//! the этап-12 boundary"):
//!
//! 1. **[`ProviderCycleOwner::apply_document`] — the ReCreate cycle:**
//!    bind → initial cascade → rebuild → publish. A failed apply leaves
//!    the PREVIOUS snapshot untouched (the `RuntimeHost` discipline;
//!    SPECIFICATION: "рабочая версия при ошибке"); the doomed runtime's
//!    pull loops close honestly before the error surfaces.
//! 2. **[`ProviderCycleOwner::refresh`] — one update cycle:** п.4
//!    `update()` per provider (the fetcher refreshes the bound
//!    strategies) → rebuild over the stored outcomes → publish.
//!    Change-detection is deliberately ABSENT (the `HealthOwner`
//!    precedent: the snapshot carries runtime state — a comparison
//!    would be meaningless).
//! 3. **The snapshot container:** `Mutex<Option<Arc<BoundRouting>>>`
//!    with poison-tolerant reads (the `CoreRoot::states()` discipline:
//!    "the state machine is the truth, never the lock"). The published
//!    snapshot is IMMUTABLE after publication (ARCHITECTURE:
//!    "атомарно публикуемые неизменяемые снимки") — replacement is a
//!    full-snapshot swap serialized by the mutex; `arc-swap` is NOT
//!    introduced (zero-new-node discipline — the 12-8b precedent).
//! 4. **[`spawn_geo_auto_update`] — the geo scheduler composition:**
//!    the `auto_update` gate rides the INTEGRATION layer (п.4
//!    `spawn_scheduler` does not carry the gate; parity default
//!    **false**), the single-flight stays inside the п.4 `GeoUpdater`.
//!    [`ProviderCycleOwner::refresh_geo`] is the cycle's geo STEP:
//!    п.4 file refresh → `load_geo_bundle` → rebuild → publish (the
//!    `UpdateSkip` outcome is tolerated — the in-flight caller owns
//!    that refresh; the next driver tick retries).
//! 5. **[`ProviderCycleOwner::load_initial_geo`] — the INITIAL geo
//!    consumption (срез C):** the bundle over п.4 files ALREADY on
//!    disk — WITHOUT the forced update (the download phase is owned
//!    by the scheduler). The driver calls it right after a successful
//!    `apply_document`: the consumer's first driver tick fires one
//!    interval AFTER the generation — without this step the geo rules
//!    stay inert behind `RequiresResource` for the whole interval.
//!
//! # Boundaries
//!
//! - The live pipeline CONSUMPTION of the snapshot (hot-swap into the
//!   assembled `Pipeline`/session) IS wired (12-23 — B-проводка:
//!   `provider_wiring`'s `ProviderRoutingRouter` carries the
//!   publications to the CURRENT session generation; the session
//!   consumes on the tick grid). The machine itself stays consumer-
//!   agnostic: it publishes, the wiring routes.
//! - The live wiring in `service_mode` (owner thread, config-sync
//!   trigger, refresh driver) rides `provider_wiring` (12-9b — the
//!   12-6b `spawn_owner_thread` precedent). The machine exposes the
//!   consumption seams the wiring drives: [`ProviderCycleOwner::republish`]
//!   (the п.4 onUpdate ping consumer — rebuild WITHOUT the п.4
//!   `update()`; the pull loops own freshness) + the ReCreate input
//!   setters ([`ProviderCycleOwner::set_wiring`] /
//!   [`ProviderCycleOwner::set_geo_updater`]).
//! - Reports are COUNTS/FLAGS only — the DIAGNOSTICS discipline
//!   (`HealthApplyReport`/`HealthTickReport` precedent): provider names
//!   and URLs never ride reports (they live in the snapshot data).
//! - `updated_at`-surface stays an explicit PARITY remainder (D-45
//!   раздал её по стадиям — вне скоупа 12-9).
//! - No new external dependencies: std `Mutex` + п.4 handles (the
//!   `CoreRoot`/`RuntimeHost` serialization precedents).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use aeris_config::{ConfigDocument, UserRules};
use aeris_reload::{GeoError, GeoSettings, GeoUpdater, HttpWiring, PathLayout};
use aeris_routing::GeoData;
use tokio::task::JoinHandle;

use crate::provider_runtime::{
    BoundRouting, GeoBundleError, ProviderOutcome, ProviderRuntime, ProviderRuntimeError,
    RuntimeWiring, load_geo_bundle,
};

/// Poison-tolerant snapshot lock (the crate-wide pattern — `CoreRoot::
/// lock_ops`/`provider_runtime::lock`: a panicked writer must not brick
/// the consumer; the state machine is the truth).
fn lock_snapshot(
    mutex: &Mutex<Option<Arc<BoundRouting>>>,
) -> MutexGuard<'_, Option<Arc<BoundRouting>>> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

// ---------------------------------------------------------------------------
// errors (typed, values-free)
// ---------------------------------------------------------------------------

/// Provider-cycle failure — typed and values-free: the variants carry
/// the underlying class only (the `ProviderRuntimeError` discipline).
#[derive(Debug)]
pub enum ProviderCycleError {
    /// The runtime composition failed (bind/initial/rebuild — the
    /// 11-4a error classes).
    Runtime(ProviderRuntimeError),
    /// The п.4 geo refresh failed (the `GeoError` classes; the URLs/
    /// paths never ride).
    Geo(GeoError),
    /// The geo bundle reload failed (kind identifiers only — the file
    /// paths never ride).
    GeoBundle(GeoBundleError),
}

impl fmt::Display for ProviderCycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(error) => write!(f, "provider cycle: {error}"),
            Self::Geo(error) => write!(f, "provider cycle geo: {error}"),
            Self::GeoBundle(error) => write!(f, "provider cycle geo bundle: {error}"),
        }
    }
}

impl std::error::Error for ProviderCycleError {}

impl From<ProviderRuntimeError> for ProviderCycleError {
    fn from(error: ProviderRuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl From<GeoError> for ProviderCycleError {
    fn from(error: GeoError) -> Self {
        Self::Geo(error)
    }
}

impl From<GeoBundleError> for ProviderCycleError {
    fn from(error: GeoBundleError) -> Self {
        Self::GeoBundle(error)
    }
}

// ---------------------------------------------------------------------------
// the reports (COUNTS/FLAGS only — the DIAGNOSTICS discipline)
// ---------------------------------------------------------------------------

/// The apply report: what ReCreate replaced (COUNTS only — the provider
/// names and URLs never ride; they live in the snapshot data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCycleApplyReport {
    providers: usize,
    loaded: usize,
    warnings: usize,
}

impl ProviderCycleApplyReport {
    /// The bound providers (rules + proxies, sorted section order).
    #[must_use]
    pub fn providers(&self) -> usize {
        self.providers
    }

    /// The providers whose initial cascade succeeded (the honest
    /// `loaded` attribution — the failures stay as deferral warnings).
    #[must_use]
    pub fn loaded(&self) -> usize {
        self.loaded
    }

    /// The assembly warnings on the published snapshot (the ordering
    /// discipline: vehicle deferrals, chain warnings, group fields).
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.warnings
    }
}

/// The refresh report: what one update cycle published (COUNTS/FLAGS
/// only; `published = false` — the honest empty state, no document
/// applied yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCycleRefreshReport {
    providers: usize,
    loaded: usize,
    warnings: usize,
    published: bool,
}

impl ProviderCycleRefreshReport {
    /// The providers over the refreshed strategies.
    #[must_use]
    pub fn providers(&self) -> usize {
        self.providers
    }

    /// The providers whose п.4 cascade state is loaded (the initial
    /// attribution — п.4 refresh tolerates errors, the reference loop
    /// continues).
    #[must_use]
    pub fn loaded(&self) -> usize {
        self.loaded
    }

    /// The assembly warnings on the published snapshot.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.warnings
    }

    /// Whether a snapshot was published (false — the honest empty
    /// state: no document applied yet).
    #[must_use]
    pub fn published(&self) -> bool {
        self.published
    }
}

/// The geo-step report: what one geo refresh published (COUNTS/FLAGS
/// only; `refreshed = false` — the п.4 refresh was skipped (single-
/// flight `UpdateSkip` — the in-flight caller owns that refresh) or no
/// updater is wired; `published = false` — nothing to rebuild yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCycleGeoReport {
    refreshed: bool,
    published: bool,
    providers: usize,
    warnings: usize,
}

impl ProviderCycleGeoReport {
    /// Whether the п.4 file refresh ran (false — skipped/absent).
    #[must_use]
    pub fn refreshed(&self) -> bool {
        self.refreshed
    }

    /// Whether a snapshot was published over the reloaded geo bundle.
    #[must_use]
    pub fn published(&self) -> bool {
        self.published
    }

    /// The providers over the rebuilt surfaces.
    #[must_use]
    pub fn providers(&self) -> usize {
        self.providers
    }

    /// The assembly warnings on the published snapshot.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.warnings
    }
}

// ---------------------------------------------------------------------------
// the geo scheduler composition (the auto_update gate)
// ---------------------------------------------------------------------------

/// The geo auto-update composition: the shared п.4 `GeoUpdater` (the
/// cycle's geo step consumes it — the single-flight guard lives inside
/// the п.4 instance) + the spawned scheduler task (`None` — the
/// `auto_update` gate is off: the honest parity default).
pub struct GeoAutoUpdate {
    updater: Arc<GeoUpdater>,
    scheduler: Option<JoinHandle<()>>,
}

impl fmt::Debug for GeoAutoUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The п.4 handle Debug pattern: identities + flags (the URLs
        // are DATA — they never ride diagnostics).
        f.debug_struct("GeoAutoUpdate")
            .field("scheduler_spawned", &self.scheduler.is_some())
            .finish()
    }
}

impl GeoAutoUpdate {
    /// The shared updater (the owner's geo step and the scheduler share
    /// the single-flight guard — one instance, one CAS).
    #[must_use]
    pub fn updater(&self) -> Arc<GeoUpdater> {
        Arc::clone(&self.updater)
    }

    /// The spawned scheduler task (the immediate-update phase + the
    /// periodic loop); `None` — the gate is off (no task spawned — the
    /// parity `RegisterGeoUpdater` early return).
    #[must_use]
    pub fn scheduler(&self) -> Option<&JoinHandle<()>> {
        self.scheduler.as_ref()
    }

    /// Takes the spawned scheduler task (этап 12, срез 12-9b — the
    /// wiring layer ReCreates the scheduler per generation: the
    /// previous handle is aborted + awaited BEFORE the next
    /// composition). `None` — the gate is off (no task spawned).
    pub fn take_scheduler(&mut self) -> Option<JoinHandle<()>> {
        self.scheduler.take()
    }
}

/// The geo scheduler composition (паритет `RegisterGeoUpdater`): the
/// `auto_update` gate rides the INTEGRATION layer (п.4
/// `spawn_scheduler` does not carry the gate — the разведка fact;
/// parity default **false** → no task spawned, the updater stays for
/// the cycle's manual geo step). An invalid interval (`<= 0`) fails
/// honestly (`GeoError::InvalidInterval` — the п.4 synchronous
/// validation, no task spawned).
pub fn spawn_geo_auto_update(
    settings: GeoSettings,
    layout: &PathLayout,
    wiring: &HttpWiring,
) -> Result<GeoAutoUpdate, GeoError> {
    let auto_update = settings.auto_update;
    let updater = Arc::new(GeoUpdater::new(settings, layout.clone(), wiring.clone()));
    if !auto_update {
        return Ok(GeoAutoUpdate {
            updater,
            scheduler: None,
        });
    }
    // The п.4 validation (interval <= 0 → Err, no task).
    let scheduler = updater.clone().spawn_scheduler()?;
    Ok(GeoAutoUpdate {
        updater,
        scheduler: Some(scheduler),
    })
}

// ---------------------------------------------------------------------------
// the owner machine
// ---------------------------------------------------------------------------

/// The provider update-cycle owner: the ReCreate document cycle + the
/// refresh cycle + the geo step over the п.4 handles, publishing the
/// immutable snapshot for the stage-4 consumer (the module Boundaries).
///
/// The driver calls the cycles from its owner thread (12-9b — the
/// 12-6b `spawn_owner_thread` precedent); the machine itself holds no
/// background tasks of its own (the п.4 fetcher loops are owned by the
/// bound runtime; `close` awaits their exit).
pub struct ProviderCycleOwner {
    /// The composition wiring (layout/http + the D-54 seams); the
    /// wiring layer ReCreates it per generation (12-9b).
    wiring: RuntimeWiring,
    /// The shared п.4 geo updater (`None` — no geo auto-update wired;
    /// the honest empty state for the geo step); the wiring layer
    /// swaps it per generation (12-9b).
    geo_updater: Option<Arc<GeoUpdater>>,
    /// The currently applied document (ReCreate state); shared `Arc`
    /// with the config host (immutable — the 12-9b wiring carries the
    /// host snapshot over the channel).
    doc: Option<Arc<ConfigDocument>>,
    /// The user rules over which the chain rebuilds (priority: the
    /// YAML подписка immutable, пользовательские правила отдельно).
    user_rules: Option<UserRules>,
    /// The last initial-cascade outcomes (the honest attribution rides
    /// every rebuild — п.4 parity: init errors never fail composition).
    outcomes: Vec<ProviderOutcome>,
    /// The long-lived п.4 runtime (the pull loops; `None` — no document
    /// applied yet).
    runtime: Option<ProviderRuntime>,
    /// The current geo bundle (the rebuild input; the geo step replaces
    /// it after the п.4 file refresh).
    geo: GeoData,
    /// The published snapshot container (the serialization point —
    /// ARCHITECTURE "атомарно публикуемые неизменяемые снимки").
    snapshot: Mutex<Option<Arc<BoundRouting>>>,
}

impl ProviderCycleOwner {
    /// An empty owner: no document applied, no snapshot published (the
    /// honest `None` state — the `RuntimeHost`/`HealthOwner` precedent).
    /// `geo_updater` — the shared п.4 updater from
    /// [`spawn_geo_auto_update`] (`None` — the geo step stays inert).
    #[must_use]
    pub fn new(wiring: RuntimeWiring, geo_updater: Option<Arc<GeoUpdater>>) -> Self {
        Self {
            wiring,
            geo_updater,
            doc: None,
            user_rules: None,
            outcomes: Vec::new(),
            runtime: None,
            geo: GeoData::new(),
            snapshot: Mutex::new(None),
        }
    }

    /// The composition inputs ReCreate (этап 12, срез 12-9b — the
    /// `provider_wiring` layer replaces the wiring per generation:
    /// layout is session-fixed, http parameters are document-derived).
    /// The published snapshot stays (the ReCreate discipline — only
    /// the NEXT cycle replaces it).
    pub fn set_wiring(&mut self, wiring: RuntimeWiring) {
        self.wiring = wiring;
    }

    /// The geo updater ReCreate (этап 12, срез 12-9b — the wiring layer
    /// swaps the shared п.4 updater per generation; `None` — the geo
    /// step stays inert until the next composition).
    pub fn set_geo_updater(&mut self, updater: Option<Arc<GeoUpdater>>) {
        self.geo_updater = updater;
    }

    /// The ReCreate document cycle: bind → initial cascade → rebuild →
    /// publish. The previous state (document, runtime, snapshot) stays
    /// UNTOUCHED on any failure — the doomed runtime's pull loops close
    /// honestly first (`RuntimeHost` discipline: "a failed apply leaves
    /// the PREVIOUS snapshot untouched"; SPECIFICATION: "рабочая версия
    /// при ошибке"). The previous runtime closes only AFTER the new
    /// snapshot is proven rebuildable.
    pub async fn apply_document(
        &mut self,
        doc: Arc<ConfigDocument>,
        user_rules: Option<UserRules>,
    ) -> Result<ProviderCycleApplyReport, ProviderCycleError> {
        // The new runtime over the new document (fail-closed on
        // construction — the 11-4a bind discipline).
        let runtime = ProviderRuntime::bind(&doc, &self.wiring)?;
        let outcomes = runtime.initial().await;
        let bound = match runtime.rebuild(&doc, user_rules.as_ref(), &self.geo, &outcomes) {
            Ok(bound) => bound,
            Err(error) => {
                // The doomed runtime's loops close honestly (п.4
                // `Close()` parity: awaits task exit) — the previous
                // state never rides the failure path.
                runtime.close().await;
                return Err(ProviderCycleError::Runtime(error));
            }
        };
        // The previous runtime closes only after the successor is proven.
        if let Some(previous) = self.runtime.take() {
            previous.close().await;
        }
        let report = ProviderCycleApplyReport {
            providers: outcomes.len(),
            loaded: outcomes.iter().filter(|outcome| outcome.loaded).count(),
            warnings: bound.warnings().len(),
        };
        self.doc = Some(doc);
        self.user_rules = user_rules;
        self.outcomes = outcomes;
        self.runtime = Some(runtime);
        publish(&self.snapshot, Arc::new(bound));
        Ok(report)
    }

    /// One update cycle: п.4 `update()` per provider (the fetchers
    /// refresh the bound strategies — errors tolerated, the reference
    /// loop continues) → rebuild over the stored outcomes → publish.
    /// `published = false` — the honest empty state (no document
    /// applied yet); the previous snapshot stays untouched on a rebuild
    /// failure.
    pub async fn refresh(&mut self) -> Result<ProviderCycleRefreshReport, ProviderCycleError> {
        // The honest empty state before any п.4 work (the invariant:
        // doc/runtime/outcomes land together — the ReCreate cycle
        // stores them as one unit).
        if self.doc.is_none() || self.runtime.is_none() {
            return Ok(empty_refresh_report());
        }
        if let Some(runtime) = self.runtime.as_ref() {
            runtime.update().await;
        }
        self.rebuild_and_publish().await
    }

    /// The event consumption (этап 12, срез 12-9b — the `provider_wiring`
    /// ping consumer): rebuild over the CURRENT binding state + publish
    /// — WITHOUT the п.4 `update()` (the п.4 pull loops own freshness;
    /// the п.4 onUpdate ping fires AFTER the strategy swap, so the
    /// rebuild reads the new state — parity: the reference consumes the
    /// swapped strategy at the next dial, no forced re-read). The
    /// previous snapshot stays untouched on a rebuild failure.
    pub async fn republish(&mut self) -> Result<ProviderCycleRefreshReport, ProviderCycleError> {
        self.rebuild_and_publish().await
    }

    /// The cycle's geo step: п.4 file refresh → geo bundle reload →
    /// rebuild → publish over the RELOADED bundle. The single-flight
    /// `UpdateSkip` is tolerated (the in-flight caller owns that
    /// refresh — the next driver tick retries); a refresh error fails
    /// honestly (the previous geo/snapshot stay untouched). No updater
    /// wired / no document applied — the honest flags (the machine
    /// state never hides the absence).
    pub async fn refresh_geo(&mut self) -> Result<ProviderCycleGeoReport, ProviderCycleError> {
        let Some(updater) = self.geo_updater.as_ref() else {
            return Ok(ProviderCycleGeoReport {
                refreshed: false,
                published: false,
                providers: 0,
                warnings: 0,
            });
        };
        // The п.4 single-flight guard: skip is TOLERATED (honest),
        // other errors fail the step (the files stay as they are).
        let mut refreshed = true;
        if let Err(error) = updater.update_databases().await {
            if !matches!(error, GeoError::UpdateSkip) {
                return Err(ProviderCycleError::Geo(error));
            }
            refreshed = false;
        }
        if !refreshed {
            return Ok(ProviderCycleGeoReport {
                refreshed: false,
                published: false,
                providers: 0,
                warnings: 0,
            });
        }
        // The bundle reload over the п.4 files: absent files skip (the
        // engine's documented no-geo behavior); corrupt files fail
        // closed (the previous geo/snapshot stay untouched).
        self.geo = load_geo_bundle(&self.wiring.layout)?;
        let core = self.rebuild_and_publish().await?;
        Ok(ProviderCycleGeoReport {
            refreshed: true,
            published: core.published(),
            providers: core.providers(),
            warnings: core.warnings(),
        })
    }

    /// The INITIAL geo consumption (срез C): the bundle over п.4 files
    /// ALREADY on disk — WITHOUT the forced update (the download phase
    /// is owned by the scheduler; the consumer's first driver tick
    /// fires one interval AFTER the generation). Absent files skip
    /// honestly (the empty bundle — the engine's documented no-geo
    /// behavior); a corrupt file fails the STEP BEFORE any state
    /// mutation (the previous geo/snapshot stay untouched — the
    /// `refresh_geo` discipline). The rebuild + publish ride the
    /// shared core (the honest empty state before any document — the
    /// step is a no-op then); `refreshed` stays false (no п.4 file
    /// refresh ran).
    pub async fn load_initial_geo(&mut self) -> Result<ProviderCycleGeoReport, ProviderCycleError> {
        // The bundle load happens BEFORE any state mutation: a corrupt
        // file leaves the previous geo untouched (fail-closed parity).
        let geo = load_geo_bundle(&self.wiring.layout)?;
        self.geo = geo;
        let core = self.rebuild_and_publish().await?;
        Ok(ProviderCycleGeoReport {
            refreshed: false,
            published: core.published(),
            providers: core.providers(),
            warnings: core.warnings(),
        })
    }

    /// The rebuild + publish core shared by `refresh`/`republish`/the
    /// geo step (the honest empty state when no document is applied —
    /// the geo bundle still lands for the next `apply_document`).
    async fn rebuild_and_publish(
        &mut self,
    ) -> Result<ProviderCycleRefreshReport, ProviderCycleError> {
        let Some(doc) = self.doc.as_deref() else {
            return Ok(empty_refresh_report());
        };
        let Some(runtime) = self.runtime.as_ref() else {
            return Ok(empty_refresh_report());
        };
        let bound = runtime.rebuild(doc, self.user_rules.as_ref(), &self.geo, &self.outcomes)?;
        let report = ProviderCycleRefreshReport {
            providers: self.outcomes.len(),
            loaded: self
                .outcomes
                .iter()
                .filter(|outcome| outcome.loaded)
                .count(),
            warnings: bound.warnings().len(),
            published: true,
        };
        publish(&self.snapshot, Arc::new(bound));
        Ok(report)
    }

    /// The published snapshot handle (the stage-4 consumer seam —
    /// `None`: the honest empty state; poison-tolerant read). The
    /// snapshot stays published after `close` (immutable data — the
    /// consumer may keep draining it).
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<BoundRouting>> {
        lock_snapshot(&self.snapshot).clone()
    }

    /// Whether a snapshot is published (the cheap consumer gate).
    #[must_use]
    pub fn published(&self) -> bool {
        lock_snapshot(&self.snapshot).is_some()
    }

    /// Stops the п.4 pull loops (awaits task exit — п.4 `Close()`
    /// parity). The snapshot stays published; the document state stays
    /// (a future cycle may re-apply — the ReCreate discipline). The
    /// driver owns the call (12-9b); `Drop` is best-effort only (the
    /// п.4 fetcher Drop precedent).
    pub async fn close(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.close().await;
        }
    }
}

/// The serialized snapshot publication (the mutex is the serialization
/// point — ARCHITECTURE "атомарно публикуемые неизменяемые снимки";
/// poison-tolerant: the state machine is the truth).
fn publish(snapshot: &Mutex<Option<Arc<BoundRouting>>>, bound: Arc<BoundRouting>) {
    *lock_snapshot(snapshot) = Some(bound);
}

/// The honest empty-state report (no document applied yet — the
/// machine never fabricates counts).
fn empty_refresh_report() -> ProviderCycleRefreshReport {
    ProviderCycleRefreshReport {
        providers: 0,
        loaded: 0,
        warnings: 0,
        published: false,
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_config::ConfigDocument;
    use aeris_reload::vehicle::ReadFuture;
    use aeris_reload::{ContentHash, ReadOutcome, Vehicle, VehicleError, VehicleType};
    use aeris_routing::Metadata;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn document(yaml: &str) -> ConfigDocument {
        ConfigDocument::parse(yaml.to_owned()).expect("fixture document parses")
    }

    /// Unique temp root (house pattern: pid + counter); removed on drop
    /// of the test.
    fn temp_root(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aeris-core-provider-cycle-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn cleanup(root: &Path) {
        let _ = std::fs::remove_dir_all(root);
    }

    fn wiring(root: &Path) -> RuntimeWiring {
        let mut layout = PathLayout::new(root.to_string_lossy().to_string());
        layout.set_allow_unsafe_path(true);
        RuntimeWiring::new(layout, HttpWiring::defaults())
    }

    /// Fake vehicle serving a shared mutable payload (the
    /// `SharedPayloadVehicle` precedent — the update-cycle tests mutate
    /// the payload between cycles).
    struct SharedPayloadVehicle {
        url: String,
        reads: Arc<AtomicUsize>,
        payload: Arc<Mutex<Vec<u8>>>,
    }

    impl Vehicle for SharedPayloadVehicle {
        fn read<'a>(&'a self, _old_hash: ContentHash) -> ReadFuture<'a> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::Relaxed);
                let payload = lock_payload(&self.payload).clone();
                Ok(ReadOutcome {
                    hash: ContentHash::of(&payload),
                    buf: Some(payload),
                })
            })
        }

        fn write(&self, _buf: &[u8]) -> Result<(), VehicleError> {
            Ok(())
        }

        fn path(&self) -> &str {
            ""
        }

        fn url(&self) -> String {
            self.url.clone()
        }

        fn vehicle_type(&self) -> VehicleType {
            VehicleType::Http
        }

        fn proxy(&self) -> &str {
            ""
        }
    }

    fn lock_payload(payload: &Mutex<Vec<u8>>) -> std::sync::MutexGuard<'_, Vec<u8>> {
        payload.lock().unwrap_or_else(|error| error.into_inner())
    }

    // -- (1) ReCreate apply publishes the snapshot --------------------------

    #[tokio::test]
    async fn apply_publishes_the_snapshot_and_counts() {
        let root = temp_root("apply");
        let doc = document(
            "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
             rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        );
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        assert!(!owner.published());
        let report = owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        assert_eq!(report.providers(), 1);
        assert_eq!(report.loaded(), 1); // inline — the strategy compiled at bind
        assert!(owner.published());
        let snapshot = owner.snapshot().expect("published");
        let mut md = Metadata::new().with_domain("sub.set.example");
        assert!(snapshot.chain().first_match(&mut md, None).is_some());
        owner.close().await;
        cleanup(&root);
    }

    // -- (2) ReCreate: a failed apply leaves the previous snapshot ----------

    #[tokio::test]
    async fn failed_apply_leaves_the_previous_snapshot() {
        let root = temp_root("failed");
        let good = document(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        );
        // The SUB-RULE reference to a missing set → the chain compile
        // fails closed (SubRuleSetMissing — the rebuild class, AFTER
        // the initial cascade; the unknown-sub-rule precedent —
        // assembly::unknown_sub_rule_reference_fails_closed).
        let bad = document(
            "sub-rules:\n  a:\n    - DOMAIN,a.org,FINAL\n\
             rules:\n  - SUB-RULE,(DOMAIN,a.org),missing\n",
        );
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        owner
            .apply_document(Arc::new(good), None)
            .await
            .expect("applies");
        let first = owner.snapshot().expect("published");
        let first_chain_len = first.chain().len();
        let error = owner
            .apply_document(Arc::new(bad), None)
            .await
            .expect_err("fails");
        assert!(matches!(error, ProviderCycleError::Runtime(_)));
        // The previous snapshot is UNTOUCHED (RuntimeHost discipline).
        let second = owner.snapshot().expect("still published");
        assert_eq!(second.chain().len(), first_chain_len);
        let mut md = Metadata::new().with_domain("sub.set.example");
        assert!(second.chain().first_match(&mut md, None).is_some());
        owner.close().await;
        cleanup(&root);
    }

    // -- (3) refresh republishes after the payload change -------------------

    #[tokio::test]
    async fn refresh_republishes_after_payload_change() {
        let root = temp_root("refresh");
        let doc = document(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    url: http://127.0.0.1:1/rules.yaml\n\
             rules:\n  - RULE-SET,remote,FINAL\n",
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let payload = Arc::new(Mutex::new(b"example.com\n".to_vec()));
        let payload_clone = Arc::clone(&payload);
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(
            move |request: &crate::provider_runtime::VehicleRequest| {
                let reads = Arc::clone(&reads_clone);
                let payload = Arc::clone(&payload_clone);
                Ok(Some(Arc::new(SharedPayloadVehicle {
                    url: request.url.clone(),
                    reads,
                    payload,
                })))
            },
        ));
        let mut owner = ProviderCycleOwner::new(wiring, None);
        owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        assert_eq!(reads.load(Ordering::Relaxed), 1); // the initial read
        // The payload changes; the refresh cycle republishes.
        *lock_payload(&payload) = b"other.org\n".to_vec();
        let report = owner.refresh().await.expect("refreshes");
        assert!(report.published());
        assert_eq!(reads.load(Ordering::Relaxed), 2); // the update read
        let snapshot = owner.snapshot().expect("published");
        let mut md = Metadata::new().with_domain("other.org");
        assert!(snapshot.chain().first_match(&mut md, None).is_some());
        let mut md = Metadata::new().with_domain("example.com");
        assert!(snapshot.chain().first_match(&mut md, None).is_none());
        owner.close().await;
        cleanup(&root);
    }

    // -- (4) the honest empty state -----------------------------------------

    #[tokio::test]
    async fn empty_owner_is_honest() {
        let root = temp_root("empty");
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        let report = owner.refresh().await.expect("refreshes");
        assert!(!report.published());
        assert_eq!(report.providers(), 0);
        let geo = owner.refresh_geo().await.expect("geo step");
        assert!(!geo.refreshed());
        assert!(!geo.published());
        assert!(!owner.published());
        assert!(owner.snapshot().is_none());
        owner.close().await;
        cleanup(&root);
    }

    // -- (5) the geo gate rides the integration layer -----------------------

    #[test]
    fn geo_gate_off_spawns_no_scheduler() {
        let root = temp_root("geo");
        // The parity default: auto_update = false.
        let settings = GeoSettings::default();
        assert!(!settings.auto_update);
        let composition =
            spawn_geo_auto_update(settings, &wiring(&root).layout, &HttpWiring::defaults())
                .expect("composes");
        assert!(composition.scheduler().is_none());
        // The updater stays for the cycle's manual geo step.
        let _ = composition.updater();
        cleanup(&root);
    }

    #[test]
    fn geo_gate_on_rejects_invalid_interval() {
        let root = temp_root("geo-interval");
        // Struct-update over the parity defaults (the clippy discipline:
        // no field reassignment outside the initializer).
        let settings = GeoSettings {
            auto_update: true,
            update_interval_hours: 0,
            ..GeoSettings::default()
        };
        let error = spawn_geo_auto_update(settings, &wiring(&root).layout, &HttpWiring::defaults())
            .expect_err("rejects");
        assert!(matches!(error, GeoError::InvalidInterval));
        cleanup(&root);
    }

    // -- (6) the poisoned snapshot lock never bricks the reader --------------

    #[test]
    fn poisoned_snapshot_lock_never_bricks_the_reader() {
        let root = temp_root("poison");
        let owner = ProviderCycleOwner::new(wiring(&root), None);
        // A panicking writer poisons the mutex (the CoreRoot discipline:
        // "the state machine is the truth, never the lock").
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = owner.snapshot.lock().unwrap();
            panic!("poison");
        }));
        std::panic::set_hook(previous);
        assert!(result.is_err());
        // The reader still works (poison-tolerant).
        assert!(owner.snapshot().is_none());
        assert!(!owner.published());
        cleanup(&root);
    }

    // -- (7) the snapshot crosses threads behind the mutex ------------------

    #[tokio::test]
    async fn snapshot_survives_owner_handoff() {
        let root = temp_root("handoff");
        let doc = document(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,FINAL\n\
             rules:\n  - RULE-SET,myset,FINAL\n",
        );
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        // The consumer seam: the snapshot handle outlives any consumer
        // usage pattern (immutable data — ARCHITECTURE "атомарно
        // публикуемые неизменяемые снимки").
        let snapshot = owner.snapshot().expect("published");
        let first = owner.snapshot().expect("still published");
        assert_eq!(snapshot.chain().len(), first.chain().len());
        owner.close().await;
        // The snapshot stays published after close (immutable data).
        assert!(owner.published());
        cleanup(&root);
    }

    // -- (8) the initial geo consumption (срез C) ---------------------------

    /// Protobuf helpers (the `geodata/proto.rs` test precedent —
    /// `GeoIP.dat` rides a GeoIPList payload).
    fn put_varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    /// Emit a length-delimited field (tag = field<<3|2).
    fn put_bytes(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        put_varint(out, (u64::from(field) << 3) | 2);
        put_varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    /// Emit a varint field (tag = field<<3|0).
    fn put_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
        put_varint(out, u64::from(field) << 3);
        put_varint(out, value);
    }

    /// The GeoIP.dat fixture: RU covers 1.2.3.0/24.
    fn geoip_dat_fixture() -> Vec<u8> {
        // CIDR { ip = 4 bytes 1.2.3.0, prefix = 24 }
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3, 0]);
        put_varint_field(&mut cidr, 2, 24);
        // GeoIP { country_code = "RU", cidr = [cidr] }
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"RU");
        put_bytes(&mut geoip, 2, &cidr);
        // GeoIPList { entry = [geoip] }
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);
        list
    }

    #[tokio::test]
    async fn initial_geo_load_consumes_files_on_disk() {
        let root = temp_root("geo-initial");
        // The п.4 file layout (discovery: GeoIP.dat in home_dir).
        std::fs::write(root.join("GeoIP.dat"), geoip_dat_fixture()).expect("write");
        let doc = document("rules:\n  - GEOIP,RU,FINAL\n");
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        // BEFORE the initial consumption the geo rule stays inert
        // (empty bundle — the RequiresResource class).
        {
            let snapshot = owner.snapshot().expect("published");
            let mut md = Metadata::new().with_dst_ip("1.2.3.4".parse().expect("ip"));
            assert!(snapshot.chain().first_match(&mut md, None).is_none());
        }
        let report = owner.load_initial_geo().await.expect("initial geo");
        assert!(!report.refreshed()); // no п.4 file refresh ran
        assert!(report.published());
        // AFTER: the RU rule activates over the on-disk bundle.
        let snapshot = owner.snapshot().expect("published");
        let mut md = Metadata::new().with_dst_ip("1.2.3.4".parse().expect("ip"));
        let decision = snapshot
            .chain()
            .first_match(&mut md, None)
            .expect("the geo rule matches");
        assert_eq!(decision.target, "FINAL");
        owner.close().await;
        cleanup(&root);
    }

    #[tokio::test]
    async fn initial_geo_load_corrupt_file_fails_the_step_honestly() {
        let root = temp_root("geo-corrupt");
        // Invalid protobuf payload (wire-type error at the first tag).
        std::fs::write(root.join("GeoIP.dat"), b"not-a-geoiplist").expect("write");
        let doc = document("rules:\n  - DOMAIN,set.example,FINAL\n");
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        let before = owner.snapshot().expect("published");
        let error = owner.load_initial_geo().await.expect_err("fails closed");
        assert!(matches!(error, ProviderCycleError::GeoBundle(_)));
        // The previous snapshot stays untouched (fail-closed parity —
        // a corrupt OPTIONAL geo file never bricks the applied profile).
        let after = owner.snapshot().expect("still published");
        assert!(Arc::ptr_eq(&before, &after));
        owner.close().await;
        cleanup(&root);
    }

    #[tokio::test]
    async fn initial_geo_load_absent_files_skip_honestly() {
        let root = temp_root("geo-absent");
        let doc = document("rules:\n  - DOMAIN,set.example,FINAL\n");
        let mut owner = ProviderCycleOwner::new(wiring(&root), None);
        owner
            .apply_document(Arc::new(doc), None)
            .await
            .expect("applies");
        // No п.4 files on disk → the empty bundle (the engine's
        // documented no-geo behavior); the step stays honest.
        let report = owner.load_initial_geo().await.expect("ok");
        assert!(!report.refreshed());
        assert!(report.published());
        owner.close().await;
        cleanup(&root);
    }
}
