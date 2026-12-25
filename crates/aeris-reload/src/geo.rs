//! Geo database refresh + scheduler (stage 8, sub-item 4, slice R4).
//!
//! # Reference parity
//!
//! Mirrors the Mihomo geo refresh surfaces (reference Mihomo v1.19.35,
//! `af0c8cd6`):
//!
//! - `component/geodata/init.go` `downloadToPath` — the bootstrap download:
//!   a bare `HttpRequest` GET (90 s, **no status check** — a 500 body is
//!   written as-is), `O_CREATE|O_WRONLY` **without `O_TRUNC`** (the tail of
//!   a longer existing file survives), and **no parent-directory creation**.
//! - `component/updater/update_geo.go` `UpdateMMDB`/`UpdateASN`/
//!   `UpdateGeoIp`/`UpdateGeoSite` — the periodic refresh: read the old
//!   file hash → `HTTPVehicle.Read` (90 s) → hash-equal skip → empty-payload
//!   "no data" → validate (`maxminddb.FromBytes` / `LoadIPByBytes` /
//!   `LoadSiteByBytes`) → `vehicle.Write`.
//! - `updateGeoDatabases`/`UpdateGeoDatabases` — the single-flight
//!   `updatingGeo` guard + the parallel errgroup over the enabled databases.
//! - `getUpdateTime`/`RegisterGeoUpdater` — the scheduler: interval check,
//!   first-existing-file mtime, stale → immediate update (error → no loop),
//!   then the phase-preserving periodic ticker.
//! - `config/config.go` `DefaultRawConfig` — the geox-url defaults
//!   (MetaCubeX/meta-rules-dat latest) and `geo-update-interval` = 24.
//!
//! # Divergences (documented per AGENTS §3)
//!
//! - **Validation surface**: the reference loads via the geodata loader
//!   (`LoadIPByBytes(data, "cn")`); Aeris validates with the audited
//!   `aeris-routing` decoders (`GeoIpIndexSet::from_list_bytes` /
//!   `GeoSiteIndexSet::from_list_bytes`), which decode the *whole* list — a
//!   strict superset of the country-filtered load, so a payload that fails
//!   Aeris validation also fails the reference. The "cn" filter is a runtime
//!   matcher concern (out of scope).
//! - **Single-flight guard**: the reference races `updatingGeo.Load()` then
//!   `Store(true)`; Aeris uses an atomic compare-and-swap — the same
//!   single-flight intent without the load/store race.
//! - **Parallel error order**: the reference errgroup returns the first error
//!   in *completion* order (nondeterministic); Aeris runs the same updates in
//!   parallel but reports the first error in *reference order* (GeoIP/MMDB,
//!   ASN, GeoSite) — deterministic.
//! - **downloadToPath buffering**: the reference streams via `io.Copy`; Aeris
//!   buffers the whole body (the locked hyper vehicle reads it whole) then
//!   writes. A mid-stream network failure therefore leaves the reference with
//!   a partial file but leaves the Aeris target untouched (strictly safer).
//!   The no-truncate / no-parent / no-status quirks are preserved exactly.
//! - **Runtime side effects deferred**: `mmdb.ReloadIP`,
//!   `geodata.ClearGeoIPCache`/`ClearGeoSiteCache` and the mmap-close dance
//!   are runtime reload concerns owned by the integrating stage; this module
//!   refreshes the files only.
//! - **Error text**: typed errors carry the error *class*, not the reference
//!   prose (AGENTS §2; no input values embedded).
//! - **Scheduler ticker**: the reference `time.Ticker` maps to a
//!   phase-preserving `sleep_until` loop anchored to the first tick; an
//!   update overrunning its interval produces an immediate catch-up tick
//!   (parity: Go drops/coalesces missed ticks).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use aeris_routing::geodata::{GeoIpIndexSet, GeoSiteIndexSet, GeodataError, Mmdb, MmdbError};

use crate::hash::ContentHash;
use crate::paths::PathLayout;
use crate::provider::HttpWiring;
use crate::vehicle::{Vehicle, VehicleError};

/// Reference geox-url base (MetaCubeX/meta-rules-dat `latest` release).
const GEOX_BASE: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/";

/// Reference default `geo-update-interval` (hours).
pub const DEFAULT_GEO_UPDATE_INTERVAL_HOURS: i64 = 24;

/// Geo refresh parameters (parity `RawConfig` geo fields + the geodata
/// enable flags the updater consults). Built by the integrating layer from
/// the config accessors; this crate owns no globals.
#[derive(Debug, Clone)]
pub struct GeoSettings {
    /// `geox-url.geoip` (GeoIP.dat source).
    pub geo_ip_url: String,
    /// `geox-url.mmdb` (MMDB source).
    pub mmdb_url: String,
    /// `geox-url.asn` (ASN.mmdb source).
    pub asn_url: String,
    /// `geox-url.geosite` (GeoSite.dat source).
    pub geo_site_url: String,
    /// `geo-auto-update` (parity default false).
    pub auto_update: bool,
    /// `geo-update-interval` in hours (parity default 24).
    pub update_interval_hours: i64,
    /// `geodata-mode`: true → GeoIP.dat, false → MMDB (parity default
    /// false).
    pub geodata_mode: bool,
    /// Runtime enable flag (parity `geodata.GeoIpEnable`, set during
    /// geodata init).
    pub geo_ip_enable: bool,
    /// Runtime enable flag (parity `geodata.ASNEnable`).
    pub asn_enable: bool,
    /// Runtime enable flag (parity `geodata.GeoSiteEnable`).
    pub geo_site_enable: bool,
}

impl Default for GeoSettings {
    fn default() -> Self {
        Self {
            geo_ip_url: format!("{GEOX_BASE}geoip.dat"),
            mmdb_url: format!("{GEOX_BASE}geoip.metadb"),
            asn_url: format!("{GEOX_BASE}GeoLite2-ASN.mmdb"),
            geo_site_url: format!("{GEOX_BASE}geosite.dat"),
            auto_update: false,
            update_interval_hours: DEFAULT_GEO_UPDATE_INTERVAL_HOURS,
            geodata_mode: false,
            geo_ip_enable: false,
            asn_enable: false,
            geo_site_enable: false,
        }
    }
}

/// Geo refresh failure. Variants mirror the reference error classes; input
/// values (URLs/paths) are never embedded (AGENTS §2).
#[derive(Debug, thiserror::Error)]
pub enum GeoError {
    /// HTTP fetch / vehicle write failure (parity `can't download …` /
    /// `can't save …`).
    #[error("geo vehicle: {0}")]
    Vehicle(#[from] VehicleError),
    /// Parity `…: no data` (empty payload after a successful read).
    #[error("geo: no data")]
    NoData,
    /// MMDB/ASN validation failure (parity `invalid … database file`).
    #[error("geo mmdb: {0}")]
    Mmdb(#[from] MmdbError),
    /// GeoIP/GeoSite validation failure (parity `invalid … database file`).
    #[error("geo: {0}")]
    Geodata(#[from] GeodataError),
    /// Local file I/O (old-hash read, no-truncate download write).
    #[error("geo io: {0}")]
    Io(#[from] std::io::Error),
    /// Parity `ErrGetDatabaseUpdateSkip` (single-flight guard).
    #[error("GEO database is updating, skip")]
    UpdateSkip,
    /// Parity `RegisterGeoUpdater` invalid interval (<= 0).
    #[error("invalid geo update interval")]
    InvalidInterval,
    /// Parity `getUpdateTime` stat failure: no geo database file exists.
    #[error("no geo database file found")]
    NoGeoFiles,
}

// ---------------------------------------------------------------------------
// Bootstrap download (parity geodata.downloadToPath)
// ---------------------------------------------------------------------------

/// Parity `geodata.downloadToPath`: fetch `url` and write the body to
/// `path` with the reference's exact file quirks — 90 s timeout, **no
/// status check** (a non-2xx body is written as-is), **no truncation** (the
/// tail of a longer existing file survives), **no parent-directory
/// creation**. The global UA is applied (parity: `HttpRequest` injects it);
/// ETag logic is absent (parity: downloadToPath never touches the cache).
pub async fn download_to_path(url: &str, path: &str, wiring: &HttpWiring) -> Result<(), GeoError> {
    let mut config = crate::http_vehicle::HttpVehicleConfig::new(url, path);
    // Parity: downloadToPath uses a 90 s deadline (not the 20 s vehicle
    // default).
    config.timeout = Duration::from_secs(90);
    // Parity divergence: bare HttpRequest — no status gate.
    config.check_status = false;
    // Parity: no ETag/cache interaction in downloadToPath.
    config.etag_support = false;
    // Parity: the global UA is applied by HttpRequest.
    config.user_agent = wiring.user_agent.clone();
    let vehicle = crate::http_vehicle::HttpVehicle::new(config, None)?;
    let outcome = vehicle.read(ContentHash::ZERO).await?;
    // Parity: O_CREATE|O_WRONLY without O_TRUNC; parents NOT created.
    write_no_truncate(path, &outcome.buf.unwrap_or_default())?;
    Ok(())
}

/// Write `data` to `path` with parity `os.OpenFile(O_CREATE|O_WRONLY)`:
/// create-if-missing, write from offset 0, **no truncation** (a longer
/// existing file keeps its tail), and **no parent-directory creation** (the
/// open fails when the parent is missing).
fn write_no_truncate(path: &str, data: &[u8]) -> Result<(), GeoError> {
    use std::io::Write;
    // Parity: O_CREATE|O_WRONLY — create-if-missing, write from offset 0,
    // explicitly NO truncation (`.truncate(false)`; a longer existing file
    // keeps its tail).
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.write_all(data)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Periodic refresh (parity updater.UpdateMMDB/ASN/GeoIp/GeoSite)
// ---------------------------------------------------------------------------

/// The shared refresh pipeline: old-hash read → HTTP read (90 s) →
/// hash-equal skip → no-data → `validate` → vehicle write. The four public
/// `update_*` functions differ only in path, URL and validator.
async fn update_database(
    wiring: &HttpWiring,
    url: &str,
    path: String,
    validate: impl FnOnce(&[u8]) -> Result<(), GeoError>,
) -> Result<(), GeoError> {
    // Parity: oldHash = MakeHash(existing file) or the zero sentinel.
    let old_hash = match std::fs::read(&path) {
        Ok(buf) => ContentHash::of(&buf),
        Err(_) => ContentHash::ZERO,
    };
    let mut config = crate::http_vehicle::HttpVehicleConfig::new(url, path);
    // Parity: defaultHttpTimeout = 90 s in the updater context.
    config.timeout = Duration::from_secs(90);
    config.etag_support = wiring.etag_support;
    config.user_agent = wiring.user_agent.clone();
    let vehicle = crate::http_vehicle::HttpVehicle::new(config, wiring.etag_cache.clone())?;
    let outcome = vehicle.read(old_hash).await?;
    // Parity: same hash → ignored.
    if old_hash == outcome.hash {
        return Ok(());
    }
    let buf = outcome.buf.unwrap_or_default();
    // Parity: empty payload → "no data".
    if buf.is_empty() {
        return Err(GeoError::NoData);
    }
    // Parity: validate before writing (fail closed).
    validate(&buf)?;
    // Parity: vehicle.Write = safeWrite (creates parents, truncates).
    vehicle.write(&buf)?;
    Ok(())
}

/// Parity `UpdateMMDB`: refresh the MMDB (GeoIP country) database.
pub async fn update_mmdb(
    layout: &PathLayout,
    wiring: &HttpWiring,
    url: &str,
) -> Result<(), GeoError> {
    update_database(wiring, url, layout.mmdb(), |buf| {
        Mmdb::parse(buf).map(|_| ()).map_err(GeoError::Mmdb)
    })
    .await
}

/// Parity `UpdateASN`: refresh the ASN database.
pub async fn update_asn(
    layout: &PathLayout,
    wiring: &HttpWiring,
    url: &str,
) -> Result<(), GeoError> {
    update_database(wiring, url, layout.asn(), |buf| {
        Mmdb::parse(buf).map(|_| ()).map_err(GeoError::Mmdb)
    })
    .await
}

/// Parity `UpdateGeoIp`: refresh the GeoIP.dat database.
pub async fn update_geoip(
    layout: &PathLayout,
    wiring: &HttpWiring,
    url: &str,
) -> Result<(), GeoError> {
    update_database(wiring, url, layout.geo_ip(), |buf| {
        GeoIpIndexSet::from_list_bytes(buf)
            .map(|_| ())
            .map_err(GeoError::Geodata)
    })
    .await
}

/// Parity `UpdateGeoSite`: refresh the GeoSite.dat database.
pub async fn update_geosite(
    layout: &PathLayout,
    wiring: &HttpWiring,
    url: &str,
) -> Result<(), GeoError> {
    update_database(wiring, url, layout.geo_site(), |buf| {
        GeoSiteIndexSet::from_list_bytes(buf)
            .map(|_| ())
            .map_err(GeoError::Geodata)
    })
    .await
}

// ---------------------------------------------------------------------------
// Scheduler helpers (parity updater.getUpdateTime / staleness)
// ---------------------------------------------------------------------------

/// Parity `getUpdateTime`: the mtime of the **first existing** file in the
/// order `[GeoIP, MMDB, ASN, GeoSite]`; `NoGeoFiles` when none exists (the
/// reference returns the last stat error → the caller skips the update).
fn get_update_time(layout: &PathLayout) -> Result<SystemTime, GeoError> {
    for path in [
        layout.geo_ip(),
        layout.mmdb(),
        layout.asn(),
        layout.geo_site(),
    ] {
        if let Ok(meta) = std::fs::metadata(&path) {
            // Parity: os.Stat success → ModTime (Rust reports the mtime
            // separately; a metadata read failure falls through).
            // Defensive arm (J-class, D-54): `metadata()` already
            // succeeded, so `modified()` fails only on platforms without
            // mtime support — unreachable on the supported Windows targets.
            if let Ok(mtime) = meta.modified() {
                return Ok(mtime);
            }
        }
    }
    Err(GeoError::NoGeoFiles)
}

/// Parity `lastUpdate.Add(interval).Before(now)`: stale when the deadline
/// passed. An overflowing deadline (a near-`SystemTime::MAX` mtime) counts
/// as stale.
fn is_stale(last: SystemTime, interval: Duration, now: SystemTime) -> bool {
    last.checked_add(interval)
        .is_none_or(|deadline| deadline < now)
}

// ---------------------------------------------------------------------------
// GeoUpdater (parity updater.UpdateGeoDatabases + RegisterGeoUpdater)
// ---------------------------------------------------------------------------

/// Geo refresh orchestrator: the single-flight guard, the parallel enabled
/// set and the periodic scheduler. Cheap to share behind an `Arc`.
pub struct GeoUpdater {
    settings: GeoSettings,
    layout: PathLayout,
    wiring: HttpWiring,
    /// Parity `updatingGeo` single-flight flag.
    updating: AtomicBool,
}

impl GeoUpdater {
    pub fn new(settings: GeoSettings, layout: PathLayout, wiring: HttpWiring) -> Self {
        Self {
            settings,
            layout,
            wiring,
            updating: AtomicBool::new(false),
        }
    }

    /// Parity `UpdateGeoDatabases`: the single-flight guard wrapping the
    /// parallel enabled-set refresh. A concurrent call gets
    /// [`GeoError::UpdateSkip`].
    pub async fn update_databases(&self) -> Result<(), GeoError> {
        // Parity updatingGeo skip flag (atomic CAS vs the reference's
        // Load/Store race — same single-flight intent, no race).
        if self
            .updating
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(GeoError::UpdateSkip);
        }
        let result = self.run_updates().await;
        self.updating.store(false, Ordering::Release);
        result
    }

    /// Parity `updateGeoDatabases`: the enabled databases refreshed in
    /// parallel; the first error is reported in reference order
    /// (documented divergence from the errgroup completion order).
    async fn run_updates(&self) -> Result<(), GeoError> {
        let s = &self.settings;
        let layout = &self.layout;
        let wiring = &self.wiring;
        let (geo, asn, geosite) = tokio::join!(
            async {
                if s.geo_ip_enable {
                    if s.geodata_mode {
                        update_geoip(layout, wiring, &s.geo_ip_url).await
                    } else {
                        update_mmdb(layout, wiring, &s.mmdb_url).await
                    }
                } else {
                    Ok(())
                }
            },
            async {
                if s.asn_enable {
                    update_asn(layout, wiring, &s.asn_url).await
                } else {
                    Ok(())
                }
            },
            async {
                if s.geo_site_enable {
                    update_geosite(layout, wiring, &s.geo_site_url).await
                } else {
                    Ok(())
                }
            },
        );
        // Deterministic reference order: GeoIP/MMDB, ASN, GeoSite.
        geo?;
        asn?;
        geosite?;
        Ok(())
    }

    /// The immediate-update decision (parity `RegisterGeoUpdater` lines
    /// 244–257): interval check → first-existing-file mtime → staleness →
    /// immediate update. `Ok(())` means "proceed to the periodic loop"; the
    /// parity early-exit conditions surface as `Err`. Split from the loop so
    /// tests exercise the decision without an endless ticker. The `now`
    /// parameter is injectable for deterministic staleness tests.
    async fn immediate_update_phase_at(&self, now: SystemTime) -> Result<(), GeoError> {
        // Parity: interval <= 0 → error, no update.
        if self.settings.update_interval_hours <= 0 {
            return Err(GeoError::InvalidInterval);
        }
        // Parity: getUpdateTime error → return (no update).
        let last = get_update_time(&self.layout)?;
        let interval =
            Duration::from_secs((self.settings.update_interval_hours as u64).saturating_mul(3600));
        // Parity: stale → update now; an update error aborts (no loop).
        if is_stale(last, interval, now) {
            self.update_databases().await?;
        }
        Ok(())
    }

    /// The immediate-update phase at the current time (production entry).
    async fn immediate_update_phase(&self) -> Result<(), GeoError> {
        self.immediate_update_phase_at(SystemTime::now()).await
    }

    /// The periodic loop (parity `for range ticker.C`): phase-preserving
    /// ticks anchored to the first interval; update errors are tolerated
    /// (the loop continues). Diverges (runs until the task is aborted).
    async fn periodic_loop(&self) {
        let interval =
            Duration::from_secs((self.settings.update_interval_hours as u64).saturating_mul(3600));
        let mut next = tokio::time::Instant::now() + interval;
        loop {
            tokio::time::sleep_until(next).await;
            // Parity: the loop logs and continues on error.
            let _ = self.update_databases().await;
            // Re-anchor the phase to the fixed schedule.
            next += interval;
        }
    }

    /// Parity `RegisterGeoUpdater`: validate the interval synchronously
    /// (no task spawned when invalid), then spawn the refresh task. The
    /// task runs the immediate-update phase (early-exit conditions abort
    /// without the loop) followed by the periodic loop.
    pub fn spawn_scheduler(self: Arc<Self>) -> Result<tokio::task::JoinHandle<()>, GeoError> {
        // Parity: interval <= 0 → log + return (no goroutine).
        if self.settings.update_interval_hours <= 0 {
            return Err(GeoError::InvalidInterval);
        }
        Ok(tokio::spawn(async move {
            // Parity: getUpdateTime / immediate-update error → return.
            if self.immediate_update_phase().await.is_err() {
                return;
            }
            self.periodic_loop().await;
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Scripted, spawn_server};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    // ------------------------------------------------------------------
    // Fixture builders (replicated from the aeris-routing geodata tests).
    // ------------------------------------------------------------------

    const MARKER: &[u8] = &[
        0xAB, 0xCD, 0xEF, b'M', b'a', b'x', b'M', b'i', b'n', b'd', b'.', b'c', b'o', b'm',
    ];
    const SEPARATOR_SIZE: usize = 16;

    fn enc_string(text: &str) -> Vec<u8> {
        let len = text.len();
        let mut out = Vec::with_capacity(len + 4);
        if len < 29 {
            out.push(0x40 | len as u8);
        } else {
            out.push(0x40 | 29);
            out.push((len - 29) as u8);
        }
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn enc_uint32(value: u32) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let width = if value == 0 {
            0
        } else {
            4 - value.leading_zeros() / 8
        } as usize;
        let mut out = vec![0xC0 | width as u8];
        out.extend_from_slice(&bytes[4 - width..]);
        out
    }

    fn enc_uint64(value: u64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let width = if value == 0 {
            0
        } else {
            8 - value.leading_zeros() / 8
        } as usize;
        let mut out = vec![width as u8, 0x02];
        out.extend_from_slice(&bytes[8 - width..]);
        out
    }

    fn enc_map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0xE0 | pairs.len() as u8];
        for (key, value) in pairs {
            out.extend_from_slice(&enc_string(key));
            out.extend_from_slice(value);
        }
        out
    }

    /// Minimal valid MMDB (IPv4, 2 nodes, 24-bit records): the same shape
    /// as the aeris-routing `build_country_db` fixture.
    fn build_minimal_mmdb() -> Vec<u8> {
        let node_count = 2u32;
        let data_pointer = node_count + SEPARATOR_SIZE as u32;
        let mut tree = Vec::new();
        tree.extend_from_slice(&data_pointer.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        tree.extend_from_slice(&node_count.to_be_bytes()[1..]);
        let data = enc_map(&[("country", enc_map(&[("iso_code", enc_string("US"))]))]);
        let mut db = tree;
        db.extend_from_slice(&[0u8; SEPARATOR_SIZE]);
        db.extend_from_slice(&data);
        db.extend_from_slice(MARKER);
        db.extend_from_slice(&enc_map(&[
            ("database_type", enc_string("GeoIP2-Country")),
            ("ip_version", enc_uint32(4)),
            ("node_count", enc_uint32(node_count)),
            ("record_size", enc_uint32(24)),
            ("build_epoch", enc_uint64(1_700_000_000)),
        ]));
        db
    }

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

    fn put_bytes(out: &mut Vec<u8>, field: u32, payload: &[u8]) {
        put_varint(out, (u64::from(field) << 3) | 2);
        put_varint(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn put_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
        put_varint(out, u64::from(field) << 3);
        put_varint(out, value);
    }

    /// Minimal valid GeoIP.dat list (one RU / 1.2.3.0/24 entry).
    fn build_minimal_geoip() -> Vec<u8> {
        let mut cidr = Vec::new();
        put_bytes(&mut cidr, 1, &[1, 2, 3, 0]);
        put_varint_field(&mut cidr, 2, 24);
        let mut geoip = Vec::new();
        put_bytes(&mut geoip, 1, b"RU");
        put_bytes(&mut geoip, 2, &cidr);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &geoip);
        list
    }

    /// Minimal valid GeoSite.dat list (one google / example.com entry).
    fn build_minimal_geosite() -> Vec<u8> {
        let mut domain = Vec::new();
        put_varint_field(&mut domain, 1, 2);
        put_bytes(&mut domain, 2, b"example.com");
        let mut site = Vec::new();
        put_bytes(&mut site, 1, b"google");
        put_bytes(&mut site, 2, &domain);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &site);
        list
    }

    // ------------------------------------------------------------------
    // Test helpers.
    // ------------------------------------------------------------------

    fn temp_home(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aeris-reload-geo-{}-{}-{}.d",
            tag,
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn layout_in(dir: &std::path::Path) -> PathLayout {
        let mut layout = PathLayout::new(dir.to_str().unwrap());
        layout.set_allow_unsafe_path(true);
        layout
    }

    // ------------------------------------------------------------------
    // GeoSettings defaults.
    // ------------------------------------------------------------------

    #[test]
    fn geo_settings_parity_defaults() {
        let s = GeoSettings::default();
        assert_eq!(
            s.geo_ip_url,
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
        );
        assert_eq!(
            s.mmdb_url,
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
        );
        assert_eq!(
            s.asn_url,
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
        );
        assert_eq!(
            s.geo_site_url,
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
        );
        assert_eq!(s.update_interval_hours, 24);
        assert!(!s.auto_update);
        assert!(!s.geodata_mode);
        assert!(!s.geo_ip_enable && !s.asn_enable && !s.geo_site_enable);
    }

    // ------------------------------------------------------------------
    // download_to_path quirks.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn download_to_path_keeps_old_tail_no_truncate() {
        // Parity pin: O_CREATE|O_WRONLY without O_TRUNC — a shorter new
        // payload leaves the tail of the longer existing file.
        let dir = temp_home("tail");
        let path = dir.join("out.bin");
        std::fs::write(&path, b"0123456789AAAAAAAAAA").unwrap(); // 20 bytes
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(b"XY")]).await; // 2-byte payload
        download_to_path(&url, path.to_str().unwrap(), &HttpWiring::defaults())
            .await
            .unwrap();
        let after = std::fs::read(&path).unwrap();
        assert_eq!(after.len(), 20, "tail preserved (no truncation)");
        assert_eq!(&after[..2], b"XY", "new payload at offset 0");
        // The old file was "0123456789AAAAAAAAAA"; bytes from offset 2
        // onward ("23456789" + the A-run) survive untouched.
        assert_eq!(&after[2..], b"23456789AAAAAAAAAA", "old tail intact");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_to_path_ignores_status() {
        // Parity: bare HttpRequest — a 500 body is written as-is.
        let dir = temp_home("status");
        let path = dir.join("out.bin");
        let (url, _rec, server) =
            spawn_server(vec![Scripted::status(500).with_body(b"error body")]).await;
        download_to_path(&url, path.to_str().unwrap(), &HttpWiring::defaults())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"error body");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_to_path_does_not_create_parents() {
        // Parity: os.OpenFile fails when the parent directory is missing.
        let dir = temp_home("noparents");
        let path = dir.join("missing").join("out.bin");
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(b"data")]).await;
        let result = download_to_path(&url, path.to_str().unwrap(), &HttpWiring::defaults()).await;
        assert!(matches!(result, Err(GeoError::Io(_))));
        assert!(!path.exists());
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // update_* pipelines.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn update_mmdb_happy_path_writes_file() {
        let dir = temp_home("mmdb-ok");
        let layout = layout_in(&dir);
        let mmdb = build_minimal_mmdb();
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(&mmdb)]).await;
        update_mmdb(&layout, &HttpWiring::defaults(), &url)
            .await
            .unwrap();
        assert_eq!(std::fs::read(layout.mmdb()).unwrap(), mmdb);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_mmdb_rejects_invalid_payload() {
        let dir = temp_home("mmdb-bad");
        let layout = layout_in(&dir);
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(b"not an mmdb")]).await;
        let result = update_mmdb(&layout, &HttpWiring::defaults(), &url).await;
        assert!(matches!(result, Err(GeoError::Mmdb(_))));
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_mmdb_skips_when_hash_unchanged() {
        let dir = temp_home("mmdb-skip");
        let layout = layout_in(&dir);
        let mmdb = build_minimal_mmdb();
        // Pre-seed the exact served content → oldHash == new hash → skip.
        std::fs::write(layout.mmdb(), &mmdb).unwrap();
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(&mmdb)]).await;
        update_mmdb(&layout, &HttpWiring::defaults(), &url)
            .await
            .unwrap();
        assert_eq!(std::fs::read(layout.mmdb()).unwrap(), mmdb);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_mmdb_no_data_on_empty_body() {
        let dir = temp_home("mmdb-empty");
        let layout = layout_in(&dir);
        let (url, _rec, server) = spawn_server(vec![Scripted {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            delay: None,
        }])
        .await;
        let result = update_mmdb(&layout, &HttpWiring::defaults(), &url).await;
        assert!(matches!(result, Err(GeoError::NoData)));
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_asn_uses_mmdb_validation() {
        let dir = temp_home("asn-ok");
        let layout = layout_in(&dir);
        let mmdb = build_minimal_mmdb();
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(&mmdb)]).await;
        update_asn(&layout, &HttpWiring::defaults(), &url)
            .await
            .unwrap();
        assert_eq!(std::fs::read(layout.asn()).unwrap(), mmdb);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_geoip_and_geosite_happy_paths() {
        let dir = temp_home("geoip-geosite");
        let layout = layout_in(&dir);
        let geoip = build_minimal_geoip();
        let geosite = build_minimal_geosite();
        let (geoip_url, _r1, s1) = spawn_server(vec![Scripted::ok(&geoip)]).await;
        let (geosite_url, _r2, s2) = spawn_server(vec![Scripted::ok(&geosite)]).await;
        update_geoip(&layout, &HttpWiring::defaults(), &geoip_url)
            .await
            .unwrap();
        update_geosite(&layout, &HttpWiring::defaults(), &geosite_url)
            .await
            .unwrap();
        assert_eq!(std::fs::read(layout.geo_ip()).unwrap(), geoip);
        assert_eq!(std::fs::read(layout.geo_site()).unwrap(), geosite);
        s1.abort();
        s2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_geoip_rejects_invalid_payload() {
        let dir = temp_home("geoip-bad");
        let layout = layout_in(&dir);
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(b"\xff\xff\xff")]).await;
        let result = update_geoip(&layout, &HttpWiring::defaults(), &url).await;
        assert!(matches!(result, Err(GeoError::Geodata(_))));
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // Scheduler helpers.
    // ------------------------------------------------------------------

    #[test]
    fn get_update_time_first_existing_wins() {
        let dir = temp_home("updtime");
        let layout = layout_in(&dir);
        // None exist → error.
        assert!(matches!(
            get_update_time(&layout),
            Err(GeoError::NoGeoFiles)
        ));
        // ASN only → ASN mtime.
        std::fs::write(layout.asn(), b"x").unwrap();
        assert!(get_update_time(&layout).is_ok());
        // GeoIP takes precedence over ASN (reference order).
        std::fs::write(layout.geo_ip(), b"y").unwrap();
        let geo_ip_mtime = std::fs::metadata(layout.geo_ip())
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(get_update_time(&layout).unwrap(), geo_ip_mtime);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_stale_vectors() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let hour = Duration::from_secs(3600);
        // deadline = base + 2h; the reference `Before` is strict.
        // now before the deadline → fresh.
        assert!(!is_stale(base, 2 * hour, base + hour));
        // now exactly at the deadline → fresh (strict less-than).
        assert!(!is_stale(base, 2 * hour, base + 2 * hour));
        // now past the deadline → stale.
        assert!(is_stale(
            base,
            2 * hour,
            base + 2 * hour + Duration::from_secs(1)
        ));
        assert!(is_stale(base, 2 * hour, base + 3 * hour));
    }

    #[tokio::test]
    async fn update_databases_single_flight() {
        let dir = temp_home("single-flight");
        let layout = layout_in(&dir);
        let mmdb = build_minimal_mmdb();
        // Delayed server: the first update holds the flag across both calls.
        let (url, _rec, server) =
            spawn_server(vec![Scripted::ok(&mmdb).delay(Duration::from_millis(300))]).await;
        let settings = GeoSettings {
            geo_ip_enable: true, // geodata_mode=false → update_mmdb
            mmdb_url: url,
            ..Default::default()
        };
        let updater = GeoUpdater::new(settings, layout, HttpWiring::defaults());
        let (a, b) = tokio::join!(updater.update_databases(), updater.update_databases());
        let ok = [&a, &b].iter().filter(|r| r.is_ok()).count();
        let skip = [&a, &b]
            .iter()
            .filter(|r| matches!(r, Err(GeoError::UpdateSkip)))
            .count();
        assert_eq!(ok, 1, "exactly one update proceeds");
        assert_eq!(skip, 1, "exactly one is skipped");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn immediate_phase_invalid_interval() {
        let dir = temp_home("sched-interval");
        let layout = layout_in(&dir);
        let settings = GeoSettings {
            update_interval_hours: 0,
            ..Default::default()
        };
        let updater = GeoUpdater::new(settings, layout, HttpWiring::defaults());
        assert!(matches!(
            updater.immediate_update_phase().await,
            Err(GeoError::InvalidInterval)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn immediate_phase_no_files() {
        let dir = temp_home("sched-nofiles");
        let layout = layout_in(&dir);
        let updater = GeoUpdater::new(GeoSettings::default(), layout, HttpWiring::defaults());
        assert!(matches!(
            updater.immediate_update_phase().await,
            Err(GeoError::NoGeoFiles)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn immediate_phase_stale_triggers_update() {
        let dir = temp_home("sched-stale");
        let layout = layout_in(&dir);
        let geoip = build_minimal_geoip();
        let (url, _rec, server) = spawn_server(vec![Scripted::ok(&geoip)]).await;
        // Seed a placeholder GeoIP.dat; its mtime ≈ t0.
        let t0 = SystemTime::now();
        std::fs::write(layout.geo_ip(), b"placeholder").unwrap();
        let settings = GeoSettings {
            geo_ip_enable: true,
            geodata_mode: true, // → update_geoip
            geo_ip_url: url,
            update_interval_hours: 24,
            ..Default::default()
        };
        let updater = GeoUpdater::new(settings, layout.clone(), HttpWiring::defaults());
        // A "now" a day past the deadline → stale → immediate update runs.
        let future = t0 + Duration::from_secs(24 * 3600 + 5);
        updater.immediate_update_phase_at(future).await.unwrap();
        assert_eq!(std::fs::read(layout.geo_ip()).unwrap(), geoip);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn immediate_phase_fresh_skips_update() {
        let dir = temp_home("sched-fresh");
        let layout = layout_in(&dir);
        // Seed a placeholder; "now" ≈ its mtime → fresh → no update.
        let t0 = SystemTime::now();
        std::fs::write(layout.geo_ip(), b"placeholder").unwrap();
        let settings = GeoSettings {
            geo_ip_enable: true,
            geodata_mode: true,
            update_interval_hours: 24,
            ..Default::default()
        };
        let updater = GeoUpdater::new(settings, layout.clone(), HttpWiring::defaults());
        updater.immediate_update_phase_at(t0).await.unwrap();
        // Unchanged: the immediate update did not run.
        assert_eq!(std::fs::read(layout.geo_ip()).unwrap(), b"placeholder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn spawn_scheduler_rejects_invalid_interval() {
        let dir = temp_home("sched-spawn");
        let layout = layout_in(&dir);
        let settings = GeoSettings {
            update_interval_hours: -1,
            ..Default::default()
        };
        let updater = Arc::new(GeoUpdater::new(settings, layout, HttpWiring::defaults()));
        assert!(matches!(
            updater.spawn_scheduler(),
            Err(GeoError::InvalidInterval)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------
    // D-54 deep coverage: enabled-set branches, encoder edge vectors,
    // task early exit, periodic loop under paused time.
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn update_databases_all_disabled_noop() {
        // Every enable flag off → nothing fetched, home stays empty.
        let dir = temp_home("all-disabled");
        let layout = layout_in(&dir);
        let updater = GeoUpdater::new(GeoSettings::default(), layout, HttpWiring::defaults());
        updater.update_databases().await.unwrap();
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert!(entries.is_empty(), "no geo file may be created");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_databases_asn_and_geosite_enabled() {
        let dir = temp_home("asn-geosite");
        let layout = layout_in(&dir);
        let mmdb = build_minimal_mmdb();
        let geosite = build_minimal_geosite();
        let (asn_url, _r1, s1) = spawn_server(vec![Scripted::ok(&mmdb)]).await;
        let (geosite_url, _r2, s2) = spawn_server(vec![Scripted::ok(&geosite)]).await;
        let settings = GeoSettings {
            asn_enable: true,
            asn_url,
            geo_site_enable: true,
            geo_site_url: geosite_url,
            ..Default::default()
        };
        let updater = GeoUpdater::new(settings, layout.clone(), HttpWiring::defaults());
        updater.update_databases().await.unwrap();
        assert_eq!(std::fs::read(layout.asn()).unwrap(), mmdb);
        assert_eq!(std::fs::read(layout.geo_site()).unwrap(), geosite);
        s1.abort();
        s2.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encoder_edge_vectors() {
        // enc_string: len >= 29 switches to the two-byte type-size form.
        let long = "a".repeat(30);
        let enc = enc_string(&long);
        assert_eq!(enc[0], 0x40 | 29);
        assert_eq!(enc[1], 1); // 30 - 29
        assert_eq!(&enc[2..], long.as_bytes());
        // Short form stays single-byte (fixture shapes rely on it).
        let short = enc_string("US");
        assert_eq!(short[0], 0x40 | 2);
        // enc_uint32/enc_uint64: zero takes the zero-width form.
        assert_eq!(enc_uint32(0), vec![0xC0]);
        assert_eq!(enc_uint64(0), vec![0, 2]);
        // Non-zero widths: type marker + minimal big-endian payload.
        assert_eq!(enc_uint32(255), vec![0xC1, 255]);
        assert_eq!(enc_uint32(256), vec![0xC2, 1, 0]);
        let enc = enc_uint64(1_700_000_000);
        assert_eq!(enc[0], 4); // width byte
        assert_eq!(enc[1], 2); // fixed type marker
        assert_eq!(&enc[2..], &1_700_000_000u64.to_be_bytes()[4..]);
        // put_varint: single-byte for < 128, multi-byte LEB128 beyond.
        let mut out = Vec::new();
        put_varint(&mut out, 0);
        assert_eq!(out, vec![0]);
        let mut out = Vec::new();
        put_varint(&mut out, 300);
        assert_eq!(out, vec![0xAC, 0x02]);
    }

    #[tokio::test]
    async fn spawn_scheduler_task_exits_without_geo_files() {
        let dir = temp_home("sched-noexit");
        let layout = layout_in(&dir);
        let updater = Arc::new(GeoUpdater::new(
            GeoSettings::default(),
            layout,
            HttpWiring::defaults(),
        ));
        // Interval valid (24 h) but NO geo files exist → the task's
        // immediate phase errors (NoGeoFiles) → early return, no loop.
        let handle = updater.spawn_scheduler().unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("task must exit without geo files")
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_loop_ticks_on_interval_phase() {
        let dir = temp_home("sched-periodic");
        let layout = layout_in(&dir);
        let geoip = build_minimal_geoip();
        let (url, recorded, server) =
            spawn_server(vec![Scripted::ok(&geoip), Scripted::ok(&geoip)]).await;
        // Seed a placeholder: mtime ≈ now → the immediate phase is FRESH
        // (no update there); the periodic loop owns the ticks.
        std::fs::write(layout.geo_ip(), b"placeholder").unwrap();
        let settings = GeoSettings {
            geo_ip_enable: true,
            geodata_mode: true, // → update_geoip
            geo_ip_url: url,
            update_interval_hours: 1,
            ..Default::default()
        };
        let updater = Arc::new(GeoUpdater::new(
            settings,
            layout.clone(),
            HttpWiring::defaults(),
        ));
        let handle = updater.spawn_scheduler().unwrap();
        // 2.5 h of virtual time → ticks anchored at +1 h and +2 h.
        tokio::time::sleep(Duration::from_secs(2 * 3600 + 1800)).await;
        // The ticks hit a REAL localhost socket: their responses complete
        // in real time, so poll (virtual-time slices) until both hits are
        // recorded instead of asserting at the wake instant. The script
        // holds exactly two entries — a third connection is never
        // recorded (the server stops accepting), so the count is capped.
        // The sleep line below runs only when a response lags the virtual
        // wake (timing-dependent scaffolding, D-54 J-class).
        let mut hits = 0;
        for _ in 0..200 {
            hits = recorded.lock().unwrap().len();
            if hits >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(hits, 2, "both interval ticks must hit the server");
        // Tick 1 replaced the placeholder; tick 2 read the unchanged file
        // (hash-equal skip) — the file content is the served payload.
        assert_eq!(std::fs::read(layout.geo_ip()).unwrap(), geoip);
        handle.abort();
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
