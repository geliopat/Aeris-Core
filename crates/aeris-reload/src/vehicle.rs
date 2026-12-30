//! Delivery vehicles for provider/geo payloads (stage 8, sub-item 4).
//!
//! # Reference parity
//!
//! Mirrors `component/resource/vehicle.go` + `constant/provider.Vehicle`:
//! a [`Vehicle`] reads a payload (optionally conditioned on the previous
//! content hash) and writes refreshed payloads back; [`FileVehicle`] is the
//! local-file variant. Slice R1 delivers the trait, the error/outcome
//! types and [`FileVehicle`]; the HTTP vehicle (hyper stack, 20 s timeout,
//! ETag conditional requests) lands in slice R3.
//!
//! The reference gates ETag usage behind a package-global flag set from
//! `general.etag-support` (default true, `config.go`). Aeris carries that
//! as HTTP-vehicle configuration in slice R3 — no globals.
//!
//! # Design notes (D-26 internal)
//!
//! - `read` returns a boxed future: the HTTP vehicle needs network I/O
//!   with the reference timeout, and the R2 scheduler is tokio-based.
//!   `dyn`-compatibility is required (vehicles are heterogeneous per
//!   provider), so the future is boxed manually — `async-trait` is not in
//!   the locked dependency graph (docs/DEPENDENCY-POLICY.md).
//! - `write` stays synchronous: the reference performs `os.WriteFile`
//!   synchronously inside `loadBuf` under a mutex, and provider files are
//!   small. The R2 fetcher mirrors that structure.
//! - `ReadOutcome::buf = None` mirrors the reference's nil buffer: the
//!   payload is unchanged (HTTP 304 with a matching ETag) and `hash`
//!   then equals the passed `old_hash`.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::hash::ContentHash;
use crate::paths;

/// Default HTTP read timeout; parity `resource.DefaultHttpTimeout` (20 s).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// Parity `resource.fileMode` (0o666). Windows ignores POSIX mode bits
/// (`std::fs` mode arguments are no-ops there); kept for the record.
pub const FILE_MODE: u32 = 0o666;

/// Parity `resource.dirMode` (0o755); see [`FILE_MODE`].
pub const DIR_MODE: u32 = 0o755;

/// Vehicle kind; parity `P.VehicleType` (constant/provider/interface.go).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VehicleType {
    File,
    Http,
    Compatible,
    Inline,
}

impl VehicleType {
    /// Parity `VehicleType.String()`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Http => "HTTP",
            Self::Compatible => "Compatible",
            Self::Inline => "Inline",
        }
    }
}

/// Vehicle failures; the reference surfaces `HttpRequest` errors, the
/// status text for non-2xx responses, and the context deadline.
#[derive(Debug, thiserror::Error)]
pub enum VehicleError {
    /// Filesystem or transport failure.
    #[error("vehicle I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Response status outside 200–299 (parity: `errors.New(resp.Status)`;
    /// the reference carries the status text, Aeris the numeric status).
    #[error("unexpected HTTP status {status}")]
    HttpStatus { status: u16 },
    /// Read exceeded the vehicle timeout (parity: context deadline on the
    /// reference's 20 s default).
    #[error("vehicle read timed out")]
    Timeout,
    /// TLS configuration failure (parity: `ca.GetTLSConfig` error; Aeris
    /// fails closed when the system trust store yields no roots —
    /// `aeris_tls::system_client_config`).
    #[error("TLS configuration error: {0}")]
    Tls(String),
    /// URL rejected by the parser (parity: `url.Parse` / `http.NewRequest`
    /// errors; Aeris restricts provider URLs to the http/https schemes).
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Header name or value rejected (divergence: `hyper` validates header
    /// syntax strictly at build time; Go's `http.Header.Add` accepts
    /// arbitrary strings and fails at write time).
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// Redirect chain exceeded the reference's default limit (parity: Go
    /// `http.Client` default `CheckRedirect` policy — ten redirects, then
    /// an error).
    #[error("too many redirects")]
    TooManyRedirects,
    /// The vehicle config names a proxy but no fetch dial seam is wired
    /// (срез 12-46 P12): the reference resolves the name through the inner
    /// tunnel and fails the read when unknown (tunnel.go:324-331); Aeris
    /// fails closed with a typed error instead of silently dialing direct
    /// (AGENTS §2: no hidden fallbacks).
    #[error("fetch dial seam unavailable (proxy '{proxy}' not routable)")]
    FetchDialUnavailable { proxy: String },
}

/// Result of a vehicle read; parity `Read(ctx, oldHash)` named returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOutcome {
    /// `None` mirrors the reference nil buffer (payload unchanged, e.g.
    /// HTTP 304): `hash` then equals the `old_hash` passed to `read`.
    pub buf: Option<Vec<u8>>,
    /// Content hash of the payload (`None` buffer → the unchanged hash).
    pub hash: ContentHash,
}

/// Boxed read future (see module design notes).
pub type ReadFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ReadOutcome, VehicleError>> + Send + 'a>>;

/// Parity `P.Vehicle` (constant/provider/interface.go).
pub trait Vehicle: Send + Sync {
    /// Read the payload, conditioned on `old_hash` (ETag vehicles use it
    /// for `If-None-Match`; file vehicles ignore it).
    fn read<'a>(&'a self, old_hash: ContentHash) -> ReadFuture<'a>;

    /// Write refreshed payload bytes to the vehicle location.
    fn write(&self, buf: &[u8]) -> Result<(), VehicleError>;

    /// Local file path (parity `Path()`).
    fn path(&self) -> &str;

    /// Source URL (parity `Url()`).
    fn url(&self) -> String;

    /// Vehicle kind (parity `Type()`).
    fn vehicle_type(&self) -> VehicleType;

    /// Proxy used for the fetch (parity `Proxy()`; empty when direct).
    fn proxy(&self) -> &str;
}

/// Parity `resource.FileVehicle`: reads/writes a local file.
#[derive(Debug, Clone)]
pub struct FileVehicle {
    path: String,
}

impl FileVehicle {
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }
}

impl Vehicle for FileVehicle {
    fn read<'a>(&'a self, _old_hash: ContentHash) -> ReadFuture<'a> {
        // Parity `FileVehicle.Read`: os.ReadFile + MakeHash. tokio::fs
        // keeps the read off the executor thread (R2 scheduler is tokio).
        let path = self.path.clone();
        Box::pin(async move {
            let buf = tokio::fs::read(&path).await?;
            let hash = ContentHash::of(&buf);
            Ok(ReadOutcome {
                buf: Some(buf),
                hash,
            })
        })
    }

    fn write(&self, buf: &[u8]) -> Result<(), VehicleError> {
        safe_write(&self.path, buf)
    }

    fn path(&self) -> &str {
        &self.path
    }

    fn url(&self) -> String {
        // Parity: `"file://" + path` — the reference concatenates without
        // URI encoding; kept byte-identical.
        format!("file://{}", self.path)
    }

    fn vehicle_type(&self) -> VehicleType {
        VehicleType::File
    }

    fn proxy(&self) -> &str {
        ""
    }
}

/// Parity `resource.safeWrite`: create the parent directory when missing,
/// then write the file ATOMICALLY (AGENTS §4 «atomic replace»; owner
/// decision 27.12 — RELOAD-ATOMIC-1): [`aeris_store::write_file_atomic`]
/// writes a uniquely named temporary sibling, flushes it (`sync_all`) and
/// moves it over the target (`MoveFileExW` + `MOVEFILE_REPLACE_EXISTING`),
/// so readers see either the old or the new file, never a partial write;
/// any failure removes the temporary file and leaves the target intact.
/// `create_dir_all` is idempotent, collapsing the reference's `os.Stat`
/// pre-check to the same outcome. Shared by the file and HTTP vehicles
/// (parity: both call `safeWrite`).
///
/// Parity note: the Go reference `safeWrite` is NOT atomic (direct
/// create/truncate/write — a crash mid-write leaves a truncated file).
/// This is a deliberate, owner-approved deviation: AGENTS §4 outranks the
/// parity position here; the reload path gains crash safety with no
/// wire-format or content impact (same bytes, same path semantics).
pub(crate) fn safe_write(path: &str, buf: &[u8]) -> Result<(), VehicleError> {
    let parent = paths::dir(path);
    std::fs::create_dir_all(&parent)?;
    aeris_store::write_file_atomic(std::path::Path::new(path), buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aeris-reload-vehicle-{}-{}-{}.yaml",
            std::process::id(),
            tag,
            n
        ))
    }

    #[test]
    fn vehicle_type_names() {
        assert_eq!(VehicleType::File.as_str(), "File");
        assert_eq!(VehicleType::Http.as_str(), "HTTP");
        assert_eq!(VehicleType::Compatible.as_str(), "Compatible");
        assert_eq!(VehicleType::Inline.as_str(), "Inline");
    }

    #[tokio::test]
    async fn file_vehicle_roundtrip() {
        let path = temp_path("roundtrip");
        let _ = std::fs::remove_file(&path);
        let vehicle = FileVehicle::new(path.to_str().unwrap());
        assert_eq!(vehicle.vehicle_type(), VehicleType::File);
        assert_eq!(vehicle.proxy(), "");
        assert_eq!(vehicle.url(), format!("file://{}", path.to_string_lossy()));
        assert_eq!(vehicle.path(), path.to_string_lossy().as_ref());

        // Write creates the file with exact bytes (parent exists here).
        let payload = b"proxies: []\n";
        vehicle.write(payload).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), payload);

        // Read returns the buffer + its content hash.
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&payload[..]));
        assert_eq!(outcome.hash, ContentHash::of(payload));

        // Overwrite replaces the whole file.
        vehicle.write(b"short").unwrap();
        let outcome = vehicle.read(ContentHash::ZERO).await.unwrap();
        assert_eq!(outcome.buf.as_deref(), Some(&b"short"[..]));
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn file_vehicle_write_creates_parents() {
        // Parity safeWrite: missing parent directories are created.
        let root = temp_path("parents");
        let dir = root.with_extension("");
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("rule-sets").join("deep").join("x.mrs");
        let vehicle = FileVehicle::new(nested.to_str().unwrap());
        vehicle.write(b"data").unwrap();
        assert_eq!(std::fs::read(&nested).unwrap(), b"data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_vehicle_read_missing_is_io_error() {
        let path = temp_path("missing");
        let _ = std::fs::remove_file(&path);
        let vehicle = FileVehicle::new(path.to_str().unwrap());
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        assert!(matches!(err, VehicleError::Io(_)));
    }

    #[test]
    fn default_timeout_is_twenty_seconds() {
        // Parity pin: DefaultHttpTimeout = 20s.
        assert_eq!(DEFAULT_HTTP_TIMEOUT, Duration::from_secs(20));
    }

    /// Temporary siblings left by `write_file_atomic`
    /// (`<name>.tmp-<pid>-<counter>`); a successful or failed atomic
    /// write must leave none behind.
    fn temp_leftovers(path: &std::path::Path) -> Vec<String> {
        let stem = path
            .file_name()
            .map(|n| format!("{}.tmp-", n.to_string_lossy()))
            .unwrap_or_default();
        std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&stem))
            .collect()
    }

    #[test]
    fn safe_write_is_atomic_and_leaves_no_temp_files() {
        // AGENTS §4 «atomic replace» (owner decision 27.12 —
        // RELOAD-ATOMIC-1): replace is whole-file (temp + move), success
        // leaves no temporary siblings, content is exact.
        let path = temp_path("atomic");
        let _ = std::fs::remove_file(&path);
        safe_write(path.to_str().unwrap(), b"first").unwrap();
        safe_write(path.to_str().unwrap(), b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(
            temp_leftovers(&path).is_empty(),
            "temp leftovers: {:?}",
            temp_leftovers(&path)
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn safe_write_cleans_temp_when_replace_fails() {
        // Move over a DIRECTORY fails (MoveFileEx refuses): the temp file
        // is removed, the error is typed, nothing leaks. (The crash-
        // atomicity itself — readers never see a partial file — is the
        // documented property of write_file_atomic; here we test the
        // failure-path cleanup that keeps the temp directory clean.)
        let path = temp_path("atomic-fail");
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir_all(&path).unwrap(); // target = directory
        let err = safe_write(path.to_str().unwrap(), b"data").unwrap_err();
        assert!(matches!(err, VehicleError::Io(_)));
        assert!(
            temp_leftovers(&path).is_empty(),
            "temp leftovers: {:?}",
            temp_leftovers(&path)
        );
        std::fs::remove_dir_all(&path).unwrap();
    }
}
