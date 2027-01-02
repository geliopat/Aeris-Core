//! Sandboxed Lua runtime — parity zapret2 `lua.c` (slice 10c).
//!
//! Clean room (D-26/D-40): semantics were read from the pinned
//! reference sources — [bol-van/zapret2] `b2be05b5b98`
//! (`nfq2/lua.c`, `nfq2/helpers.c`, `nfq2/helpers.h`,
//! `nfq2/params.c`, `nfq2/darkmagic.h`) — no upstream code is ported
//! or copied. The engine is `mlua` 0.12.3 with the vendored PUC-Rio
//! Lua 5.4 sources (owner decision R10-D1, 27.12).
//!
//! ## Parity surface
//!
//! - `LuaRuntime::new` — parity `lua_basic_init` + `lua_sec_harden`
//!   (whitelist form, divergence 16) + `lua_setwarnf` wiring.
//! - `LuaRuntime::init` — parity `lua_init`: blobs to globals,
//!   constants, the host-function registry, init scripts
//!   (`@file`/`.gz`/inline with exact chunk names), then the
//!   `--lua-desync` function existence check.
//! - `LuaRuntime::test_script_files` — parity
//!   `lua_test_init_script_files` (the upfront accessibility check
//!   `nfqws.c` runs before `lua_init`).
//! - `LuaRuntime::maybe_gc` — parity `lua_do_gc` (interval from
//!   `--lua-gc`, ms; 0 disables; `last_gc` starts at 0 so the first
//!   due call collects). Packet-loop binding is slice 10e.
//!
//! ## Sandbox (divergence 16 — stricter than upstream)
//!
//! The reference blacklists `os.execute`/`io.popen`/`debug`/
//! `package.loaded.debug`; Aeris uses a whitelist: after
//! `StdLib::ALL_SAFE & !StdLib::PACKAGE` (so `debug`/`ffi` are never
//! loaded and `package`/`require` do not exist), the `os` table is
//! pruned to `{getenv, time}` and the `io` table to `{stderr}` plus a
//! guarded `open`. `dofile`/`loadfile` globals are removed. The pure
//! libraries (base minus the removed globals, coroutine, string,
//! table, math, utf8) and `load` (pure compilation) stay. File-handle
//! methods live on the io metatable and remain available on opened
//! handles — parity with the reference, which also keeps them.
//!
//! The `io.open` guard accepts modes `"rb"`/`"wb"` only; relative
//! paths join onto the writable dir, absolute paths must stay inside
//! it (lexical normalization; `..` above the root is rejected;
//! containment is component-wise and case-insensitive on Windows).
//! Symlinks are NOT resolved (no portable std API without unsafe); a
//! symlink inside the writable dir pointing outside is not detected —
//! the reference has no confinement at all, so this is strictly
//! stronger. Sandbox violations surface to Lua as string errors whose
//! text is the [`DpiError`] variant display (single source of truth).
//!
//! ## Host-function registry (parity `lua_init_functions`)
//!
//! Real in 10c (owner decision, journal «10c — ПЛАН» п.8): DLOG
//! family (injectable sink, default no-op; 10g binds
//! `aeris-core::log`), ntop/pton, the full bit family, u*/bu*/swap*/
//! divint, brandom family, parse_hex, bxor/bor/band, uname (compat
//! shim, divergence 18), clock_gettime/clock_getfloattime
//! (CLOCK_REALTIME parity via `SystemTime`), getpid, gettid
//! (divergence 21), the zstream family (flate2 engines from
//! [`crate::zstream`]), stat (confined to the writable dir), and
//! localtime/gmtime/timelocal/timegm (pure calendar arithmetic with
//! an injected UTC offset, default 0 — std has no tz database and
//! unsafe/Win32 FFI are forbidden).
//!
//! The stub surface is EMPTY since 10g-5б — the registry surface is
//! fully real and parity-complete. The packet/timer families landed
//! in 10e (6б-6д); the crypto family in 10g-5а (D-g6, `lua_crypto`);
//! `get_ifaddrs` in 10g-5б (D-g7, `lua_ifaddrs` — the raw enumeration
//! rides the aeris-iphlpapi boundary).
//!
//! ## Documented divergences (beyond lib.rs notes 16–21)
//!
//! - **Type-error texts**: PUC `luaL_check*` raises positioned
//!   messages ("bad argument #1 to 'f' (integer expected, got
//!   string)"); mlua-native extraction differs. Aeris raises
//!   unpositioned equivalents ("integer expected, got string",
//!   "number has no integer representation"). Value-level parity
//!   (results, value errors, argc messages) is exact; type-error
//!   wording is not.
//! - **`lua_atpanic` parity**: the reference installs a panic
//!   handler that exits(100); mlua reports Lua-internal failures as
//!   `Err` values instead. No process exit is ever attempted.
//! - **zstream `__close`**: the reference metatable carries `__gc`
//!   AND `__close` (Lua 5.5 to-be-closed). mlua owns `__gc` (Rust
//!   `Drop` on collection — parity for the free) and restricts
//!   manual `__gc`/`__metatable`; `__close` is not reproduced. The
//!   reference scripts never use `<close>` (verified).
//! - **PRNG class**: upstream `brandom*` uses non-crypto `random()`
//!   seeded `srandom(time(NULL))`; Aeris uses xoshiro256** seeded
//!   from `SystemTime` + pid + stack address. Same class (time-
//!   seeded, non-crypto), byte-level parity impossible by design.
//!   `bcryptorandom` (crypto) is REAL since 10g-5а — the aws-lc-rs
//!   CSPRNG (the Windows OS class: BCryptGenRandom — parity the
//!   reference Cygwin getrandom source; helpers.c fill_crypto_
//!   random_bytes).
//! - **ntop IPv6 formatting**: RFC 5952 compression (longest zero
//!   run ≥ 2, leftmost on ties, lowercase, no leading zeros) plus
//!   the `::ffff:a.b.c.d` v4-mapped form; the reference uses the
//!   platform `inet_ntop`. pton is strict (`inet_pton` semantics,
//!   leading-zero v4 octets rejected).
//! - **`stat` fields**: `dev`/`inode` are 0 (no portable std API);
//!   `type` is file/dir/unknown (symlinks are followed, parity
//!   `stat()` vs `lstat()`); `mtime` is a float seconds value; the
//!   failure tuple carries the io message + raw OS error code
//!   instead of `strerror(errno)`.
//! - **`divint` overflow**: `i64::MIN / -1` is UB in C; Aeris raises
//!   the family-typed "out of range" error instead.
//! - **time functions**: `localtime`/`timelocal` apply the injected
//!   UTC offset (default 0 — they equal gmtime/timegm by default);
//!   `isdst` is 0 and `zone` is "UTC" (or a signed ±HHMM form) since
//!   no tz database is available. `timelocal`/`timegm` normalize
//!   out-of-range fields (parity `mktime`/`timegm`) and return nil
//!   on i64 overflow (parity -1).
//! - **chunk names** (verified against vendored lua-src 551.1.1,
//!   lua-5.4.9 `lauxlib.c`/`lauxlib.h`/`lobject.c`): plain file →
//!   `@path` (`luaL_dofile`); gzip file → the bare resolved path
//!   (`luaL_loadbuffer(..., fname)`, renders as `[string "path"]`);
//!   inline → the script text itself (`luaL_dostring` →
//!   `luaL_loadstring` uses `s` as the chunk name, renders as
//!   `[string "..."]`). Error positions in script errors match.
//! - **init-constant enumeration DLOGs**: the reference logs each
//!   constant name during `lua_init_const`; the sink contract covers
//!   behavioural lines only (lifecycle/errors/blobs/gc/warnings).
//!
//! [bol-van/zapret2]: https://github.com/bol-van/zapret2

use std::cell::{Cell, RefCell};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::desync_lua;
use crate::lua_crypto;
use crate::lua_ifaddrs;
use crate::timer;

use mlua::{
    AnyUserData, Error as LuaError, FromLua, Function, HookTriggers, Lua, LuaOptions, LuaString,
    MultiValue, Result as LuaResult, StdLib, Table, UserData, Value, Variadic,
};

use crate::blobs::BlobCollection;
use crate::conntrack;
use crate::error::DpiError;
use crate::lua::{LuaDesyncCall, LuaInitSource};
use crate::packet_queue::RawSink;
use crate::zstream::{DeflateEngine, InflateEngine};

// ---------------------------------------------------------------------------
// logging sink (parity DLOG/DLOG_ERR/DLOG_CONDUP, params.c:222-248)
// ---------------------------------------------------------------------------

/// Severity of a sink line (parity syslog levels used by the
/// reference DLOG macros: DLOG/DLOG_CONDUP are `LOG_DEBUG`,
/// DLOG_ERR is `LOG_ERR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlogLevel {
    Debug,
    Error,
}

/// Injected logging sink. The crate stays dependency-free; the
/// default is [`NoopDlogSink`], slice 10g binds `aeris-core::log`.
///
/// Contract: exactly one line per call; `msg` arrives pre-formatted
/// by the caller (parity format strings, including the trailing
/// `\n` where the reference has one). `condup` mirrors the
/// `DLOG_CONDUP`/`DLOG_ERR` "condup" flag (params.c).
pub trait DlogSink: Send + Sync + 'static {
    fn log(&self, level: DlogLevel, condup: bool, msg: &str);
}

/// Default sink: discards everything (parity: logging off).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDlogSink;

impl DlogSink for NoopDlogSink {
    fn log(&self, _level: DlogLevel, _condup: bool, _msg: &str) {}
}

/// Recording sink for tests (unit + integration): keeps every line.
#[derive(Clone, Default)]
pub struct RecordingDlogSink {
    lines: Arc<Mutex<Vec<(DlogLevel, bool, String)>>>,
}

impl RecordingDlogSink {
    pub fn new() -> Self {
        Self::default()
    }
    /// Snapshot of the recorded lines.
    pub fn lines(&self) -> Vec<(DlogLevel, bool, String)> {
        self.lines.lock().expect("recording sink poisoned").clone()
    }
    /// Number of recorded lines.
    pub fn len(&self) -> usize {
        self.lines.lock().expect("recording sink poisoned").len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Clears the recorded lines.
    pub fn clear(&self) {
        self.lines.lock().expect("recording sink poisoned").clear();
    }
}

impl DlogSink for RecordingDlogSink {
    fn log(&self, level: DlogLevel, condup: bool, msg: &str) {
        self.lines
            .lock()
            .expect("recording sink poisoned")
            .push((level, condup, msg.to_string()));
    }
}

// ---------------------------------------------------------------------------
// runtime configuration
// ---------------------------------------------------------------------------

/// Runtime configuration (the reference reads these from `params`).
///
/// Field naming parity: `b_debug`/`b_daemon`/`b_server`/
/// `b_ipcache_hostname`/`b_ctrack_disable` are the Lua-visible
/// constant names (lua.c `cbool`); the slice-10e caller maps
/// [`crate::args::EngineArgs`] fields onto them.
#[derive(Clone)]
pub struct LuaRuntimeConfig {
    /// `--writable` dir: the io.open/stat confinement root. `None`
    /// confines everything (any io.open fails).
    pub writable_dir: Option<PathBuf>,
    /// `--lua-gc` interval in ms; 0 disables (parity `lua_do_gc`).
    pub gc_interval_ms: u64,
    /// Lua global `b_debug` (parity `params.debug`).
    pub b_debug: bool,
    /// Lua global `b_daemon`.
    pub b_daemon: bool,
    /// Lua global `b_server`.
    pub b_server: bool,
    /// Lua global `b_ipcache_hostname` (parity `params.cache_hostname`).
    pub b_ipcache_hostname: bool,
    /// Lua global `b_ctrack_disable`.
    pub b_ctrack_disable: bool,
    /// Lua global `desync_fwmark`. Windows parity: the reference
    /// `#else` branch (neither `__linux__` nor `SO_USER_COOKIE`)
    /// yields `DPI_DESYNC_FWMARK_DEFAULT` = 0.
    pub desync_fwmark: i64,
    /// Injected UTC offset in seconds for localtime/timelocal
    /// (default 0; std has no tz database — divergence note).
    pub utc_offset_secs: i64,
    /// Logging sink (parity DLOG family).
    pub dlog_sink: Arc<dyn DlogSink>,
}

impl Default for LuaRuntimeConfig {
    fn default() -> Self {
        Self {
            writable_dir: None,
            // parity: nfqws.c parses --lua-gc with default 60000
            gc_interval_ms: 60_000,
            b_debug: false,
            b_daemon: false,
            b_server: false,
            b_ipcache_hostname: false,
            b_ctrack_disable: false,
            desync_fwmark: 0,
            utc_offset_secs: 0,
            dlog_sink: Arc::new(NoopDlogSink),
        }
    }
}

impl std::fmt::Debug for LuaRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LuaRuntimeConfig")
            .field("writable_dir", &self.writable_dir)
            .field("gc_interval_ms", &self.gc_interval_ms)
            .field("b_debug", &self.b_debug)
            .field("b_daemon", &self.b_daemon)
            .field("b_server", &self.b_server)
            .field("b_ipcache_hostname", &self.b_ipcache_hostname)
            .field("b_ctrack_disable", &self.b_ctrack_disable)
            .field("desync_fwmark", &self.desync_fwmark)
            .field("utc_offset_secs", &self.utc_offset_secs)
            .field("dlog_sink", &"DlogSink")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// PRNG (xoshiro256**, non-crypto — parity class of upstream random())
// ---------------------------------------------------------------------------

/// xoshiro256** seeded via splitmix64 from SystemTime + pid + a stack
/// address. Non-crypto by design (divergence note): the upstream
/// `brandom*` family uses `random()`/`srandom(time(NULL))`.
///
/// `pub(crate)` (6г(ii-a)): the `tls_mod` host functions share this
/// instance — the reference fills them from the same process-global
/// `random()` (protocol.c:872-897 via helpers.c:468-494).
pub(crate) struct Rng {
    s: [u64; 4],
}

impl Rng {
    /// `pub(crate)` (6г(ii-a)): the test fixtures build their own
    /// instance for the `tls_mod` family.
    pub(crate) fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        // address of a stack local — cheap per-instance entropy
        let stack = (&nanos as *const u64).cast::<u8>() as usize as u64;
        let mut seed = nanos ^ pid.rotate_left(32) ^ stack.rotate_left(17);
        let mut s = [0u64; 4];
        for slot in &mut s {
            // splitmix64
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *slot = z ^ (z >> 31);
        }
        Self { s }
    }

    /// Test-only (D5 регрессии): наблюдение состояния для проверки
    /// канонического перехода и вырожденности орбит. Продакшн-
    /// трассировка tls_mod (TEMP-PROBE c4e9a3e) СНЯТА после
    /// локализации корня (журнал 10g-19…10g-23).
    #[cfg(test)]
    pub(crate) fn state_peek(&self) -> [u64; 4] {
        self.s
    }

    /// Test-only (D5 регрессии): детерминированный старт — вектора и
    /// проверки орбит требуют ИЗВЕСТНОГО начального состояния, тогда
    /// как [`Rng::new`] сеется от времени/pid/стека.
    #[cfg(test)]
    pub(crate) fn from_state(s: [u64; 4]) -> Self {
        Self { s }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        // xoshiro256** (D5 fix: канонический шаг семейства xoshiro256+/**
        // включает `s[0] ^= s[3]` между `s[1] ^= s[2]` и `s[2] ^= t`;
        // без него отображение вырождено — орбиты схлопываются в цикл
        // длины 128 при любых сидах, клавиатура конечна. Сверено с
        // тест-векторами Blackman/Vigna (крийт rand, xoshiro256++).
        let result = (self.s[1].wrapping_mul(5).rotate_left(7)).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Parity `fill_random_bytes`: len bytes from the stream.
    pub(crate) fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// Parity `fill_random_az`: 'a' + random() % 26.
    pub(crate) fn fill_az(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| b'a' + (self.next_u64() % 26) as u8)
            .collect()
    }

    /// Parity `fill_random_az09`: rnd = random() % 36;
    /// rnd < 10 → '0' + rnd, else 'a' + rnd - 10.
    pub(crate) fn fill_az09(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                let rnd = self.next_u64() % 36;
                if rnd < 10 {
                    b'0' + rnd as u8
                } else {
                    b'a' + (rnd - 10) as u8
                }
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// gettid shim (divergence 21)
// ---------------------------------------------------------------------------

static NEXT_TID: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static TID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Per-thread stable id (parity `GetCurrentThreadId` on Cygwin).
/// A numeric OS tid needs Win32 FFI (forbidden: `forbid(unsafe_code)`,
/// divergence 21), so each thread gets a stable distinct counter id
/// on first use.
fn current_tid() -> u64 {
    TID.with(|c| {
        let v = c.get();
        if v == 0 {
            let v = NEXT_TID.fetch_add(1, AtomicOrdering::Relaxed) + 1;
            c.set(v);
            v
        } else {
            v
        }
    })
}

// ---------------------------------------------------------------------------
// zstream userdata (parity struct userdata_zs + metatable)
// ---------------------------------------------------------------------------

enum ZEngine {
    Inflate(InflateEngine),
    Deflate(DeflateEngine),
}

/// Parity `struct userdata_zs`: a gzip stream handle. mlua owns the
/// metatable with `__gc` (Rust `Drop` on collection — parity
/// `lua_cfunc_zstream_gc` frees the z_stream); `valid` gates the
/// operations after `*_end` (parity "gzip stream is not valid").
pub struct Zstream {
    valid: bool,
    /// `None` after `gunzip_end`/`gzip_end` (parity: inflateEnd/
    /// deflateEnd free the z_stream immediately).
    engine: Option<ZEngine>,
}

impl UserData for Zstream {}

impl Zstream {
    fn new_inflate(engine: InflateEngine) -> Self {
        Self {
            valid: true,
            engine: Some(ZEngine::Inflate(engine)),
        }
    }
    fn new_deflate(engine: DeflateEngine) -> Self {
        Self {
            valid: true,
            engine: Some(ZEngine::Deflate(engine)),
        }
    }
    fn is_inflate(&self) -> bool {
        matches!(self.engine, Some(ZEngine::Inflate(_)))
    }
    fn end(&mut self) {
        self.valid = false;
        self.engine = None;
    }
}

// ---------------------------------------------------------------------------
// sandbox path confinement
// ---------------------------------------------------------------------------

/// Lexical normalization: `.` components dropped, `..` pops; a `..`
/// above the root yields `None` (rejected). Symlinks are NOT resolved
/// (divergence note — the reference has no confinement at all).
fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut depth = 0usize; // components below the root/prefix
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::Normal(c) => {
                out.push(c);
                depth += 1;
            }
            Component::ParentDir => {
                if depth == 0 {
                    return None;
                }
                out.pop();
                depth -= 1;
            }
        }
    }
    Some(out)
}

/// Component-wise containment; case-insensitive on Windows.
fn path_contains(dir: &Path, candidate: &Path) -> bool {
    let mut d = dir.components();
    let mut c = candidate.components();
    loop {
        match (d.next(), c.next()) {
            (None, None) => return true,
            // candidate exhausted first → it is shorter (or diverged
            // earlier) → outside
            (Some(_), None) => return false,
            // dir exhausted → the remaining candidate components are
            // INSIDE the dir (dir/f.bin containment)
            (None, Some(_)) => return true,
            (Some(x), Some(y)) => {
                let xs = x.as_os_str().to_string_lossy();
                let ys = y.as_os_str().to_string_lossy();
                #[cfg(windows)]
                let eq = xs.to_lowercase() == ys.to_lowercase();
                #[cfg(not(windows))]
                let eq = xs == ys;
                if !eq {
                    return false;
                }
            }
        }
    }
}

/// Absolute-path classification (the reference `is_absolute_path`
/// semantics on Cygwin: '/'-prefix or a drive letter).
fn is_abs_raw(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let mut chars = raw.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(a), Some(b)) if a.is_ascii_alphabetic() && b == ':'
    )
}

/// Resolve a script-supplied path against the writable dir.
///
/// - `writable_dir` None → everything is rejected (no boundary).
/// - relative → join onto the (absolutized) writable dir.
/// - absolute → lexical normalization; containment is checked
///   component-wise (case-insensitive on Windows).
///
/// Errors carry [`DpiError::SandboxPathOutside`]; the Lua layer
/// raises its display text (single source of truth).
fn resolve_guarded(raw: &str, writable_dir: Option<&Path>) -> Result<PathBuf, DpiError> {
    let outside = || DpiError::SandboxPathOutside(raw.to_string());
    let dir = writable_dir.ok_or_else(outside)?;
    let dir_abs = if dir.is_absolute() {
        lexical_normalize(dir).ok_or_else(outside)?
    } else {
        let cwd = std::env::current_dir().map_err(|_| outside())?;
        lexical_normalize(&cwd.join(dir)).ok_or_else(outside)?
    };
    let raw_path = Path::new(raw);
    let candidate = if is_abs_raw(raw) {
        lexical_normalize(raw_path).ok_or_else(outside)?
    } else {
        lexical_normalize(&dir_abs.join(raw_path)).ok_or_else(outside)?
    };
    if path_contains(&dir_abs, &candidate) {
        Ok(candidate)
    } else {
        Err(outside())
    }
}

// ---------------------------------------------------------------------------
// value helpers (PUC luaL_check* parity, divergence note: texts)
// ---------------------------------------------------------------------------

/// Parity bit mask `0xFFFFFFFFFFFF` (48 bits — the family bound of
/// the reference bit/u*/swap* functions).
const BIT_MASK_48: i64 = 0xFFFF_FFFF_FFFF;

/// Parity `luaL_checkinteger`: integers pass; floats with an exact
/// integer value convert; NUMERIC STRINGS coerce (10g-16ж parity
/// fix — see [`str2int_coerce`]); everything else raises.
/// Non-integral, non-finite, or out-of-range numbers raise the PUC
/// `interror` text (divergence note: wrong-TYPE wording is mlua's —
/// lib.rs 21). `pub(crate)`: the 10g-5а crypto host functions
/// (lua_crypto.rs) share the coercion grammar.
pub(crate) fn as_integer(v: &Value) -> LuaResult<i64> {
    match v {
        Value::Integer(i) => Ok(*i),
        Value::Number(n) => {
            if !n.is_finite()
                || n.fract() != 0.0
                || *n >= 9223372036854775808.0
                || *n < -9223372036854775808.0
            {
                Err(LuaError::RuntimeError(
                    "number has no integer representation".to_string(),
                ))
            } else {
                Ok(*n as i64)
            }
        }
        // 10g-16ж: PUC `luaL_checkinteger` → `lua_tointegerx` →
        // `tointeger` → `luaV_tointeger` → `l_strton` converts
        // NUMERIC STRINGS (luaO_str2num). The reference proved it
        // live: the `--lua-desync` arg values are strings
        // (lua.c:1814-1840), so `tcp_ts=-600000` rides into
        // `u32add` as a string — the strict extraction rejected it
        // and the silent Err→PASS (desync.rs:4013) broke the whole
        // fake→multisplit chain (the ALT15 youtube parity gap).
        Value::String(s) => str2int_coerce(&s.as_bytes()[..]).ok_or_else(|| {
            LuaError::RuntimeError(format!("integer expected, got {}", v.type_name()))
        }),
        other => Err(LuaError::RuntimeError(format!(
            "integer expected, got {}",
            other.type_name()
        ))),
    }
}

/// The PUC string-coercion grammar behind [`as_integer`] (10g-16ж):
/// `luaO_str2num` (lobject.c) = `l_str2int` first, the float path
/// (`l_str2d`) on overflow/failure, then `luaV_flttointeger` floor
/// (`LUA_FLOORN2I`) with the `lua_numbertointeger` range check.
///
/// Documented approximations (the arg-table values are plain decimal
/// tokens in practice — lua.c:1814-1840 pushes the raw token text):
/// - `l_str2int`: leading spaces, sign, decimal (u64 overflow → the
///   float path, parity `MAXBY10`/`MAXLASTD`) or `0x`/`0X` hex
///   (the C unsigned accumulation wraps silently — parity); trailing
///   spaces skipped; full consumption required.
/// - `l_str2d`: a string carrying 'n'/'N' anywhere is rejected
///   (parity — kills inf/nan); the decimal float (sign/digits/
///   fraction/exponent) parses; hex floats and the locale decimal
///   comma are NOT reproduced (divergence — unreachable from the
///   arg tokens); trailing characters reject (the parity quirk:
///   strtod's endptr does not skip trailing spaces on the float
///   path, unlike `l_str2int`).
/// - the float result floors toward -inf and must fit `i64`
///   (`lua_numbertointeger` range check).
fn str2int_coerce(bytes: &[u8]) -> Option<i64> {
    // parity lisspace: ' ', \t, \n, \v (0x0B), \f (0x0C), \r
    let is_space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\x0B' | b'\x0C' | b'\r');
    let mut i = 0;
    while i < bytes.len() && is_space(bytes[i]) {
        i += 1;
    }
    // parity: l_str2d receives the string WITH the sign (strtod parses
    // it) — the float token must keep it
    let body_start = i;
    let mut neg = false;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    // -- l_str2int ------------------------------------------------------
    if i + 1 < bytes.len() && bytes[i] == b'0' && matches!(bytes[i + 1], b'x' | b'X') {
        i += 2;
        let start = i;
        let mut acc: u64 = 0;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            // parity: the C unsigned accumulation wraps silently
            acc = acc
                .wrapping_mul(16)
                .wrapping_add(u64::from(if bytes[i].is_ascii_digit() {
                    bytes[i] - b'0'
                } else {
                    (bytes[i] | 0x20) - b'a' + 10
                }));
            i += 1;
        }
        if i != start {
            while i < bytes.len() && is_space(bytes[i]) {
                i += 1;
            }
            if i == bytes.len() {
                let mag = if neg { acc.wrapping_neg() } else { acc };
                return Some(mag as i64);
            }
        }
    } else {
        // decimal
        const MAXBY10: u64 = 922_337_203_685_477_580; // i64::MAX / 10
        const MAXLASTD: u64 = 7; // i64::MAX % 10
        let start = i;
        let mut acc: u64 = 0;
        let mut overflow = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            let d = u64::from(bytes[i] - b'0');
            // parity: the overflow gate (MAXBY10/MAXLASTD + neg bound)
            if acc >= MAXBY10 && (acc > MAXBY10 || d > MAXLASTD + u64::from(neg)) {
                overflow = true;
            }
            acc = acc.wrapping_mul(10).wrapping_add(d);
            i += 1;
        }
        if i != start && !overflow {
            while i < bytes.len() && is_space(bytes[i]) {
                i += 1;
            }
            if i == bytes.len() {
                let mag = if neg { acc.wrapping_neg() } else { acc };
                return Some(mag as i64);
            }
        }
    }
    // -- l_str2d (float path) + floor ------------------------------------
    // parity: 'n'/'N' anywhere rejects (inf/nan)
    if bytes.iter().any(|c| *c == b'n' || *c == b'N') {
        return None;
    }
    let start = body_start;
    // grammar gate: sign, digits, optional fraction, optional exponent
    let mut j = start;
    if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
        j += 1;
    }
    let mut digits = false;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
        digits = true;
    }
    if j < bytes.len() && bytes[j] == b'.' {
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
            digits = true;
        }
    }
    if !digits {
        return None;
    }
    if j < bytes.len() && matches!(bytes[j], b'e' | b'E') {
        let mut k = j + 1;
        if k < bytes.len() && matches!(bytes[k], b'+' | b'-') {
            k += 1;
        }
        let mut edigits = false;
        while k < bytes.len() && bytes[k].is_ascii_digit() {
            k += 1;
            edigits = true;
        }
        if edigits {
            j = k;
        }
    }
    // parity quirk: the float path requires FULL consumption (the
    // strtod endptr does not skip trailing spaces)
    if j != bytes.len() {
        return None;
    }
    let token = std::str::from_utf8(&bytes[start..j]).ok()?;
    let n: f64 = token.parse().ok()?;
    if !n.is_finite() {
        return None;
    }
    // luaV_flttointeger: LUA_FLOORN2I floors toward -inf
    let f = n.floor();
    // lua_numbertointeger: [-2^63, 2^63)
    if f < i64::MIN as f64 || f >= (i64::MAX as f64) + 1.0 {
        return None;
    }
    Some(f as i64)
}

/// Number rendering for coerced strings (parity `lua_tolstring` on
/// numbers; PUC uses "%.14g" — Rust's shortest repr diverges on
/// non-integral floats, documented).
fn number_to_lua_string(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 9223372036854775808.0 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// Parity `luaL_checkstring`/`lua_tolstring`: strings pass, numbers
/// coerce, everything else raises. `pub(crate)`: the 6д(i) timer
/// host functions (timer.rs) share the coercion grammar.
pub(crate) fn as_coerced_bytes(v: &Value) -> LuaResult<Vec<u8>> {
    match v {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Integer(i) => Ok(i.to_string().into_bytes()),
        Value::Number(n) => Ok(number_to_lua_string(*n).into_bytes()),
        other => Err(LuaError::RuntimeError(format!(
            "string expected, got {}",
            other.type_name()
        ))),
    }
}

/// Parity `lua_reqlstring`/`lua_reqstring`: strict LUA_TSTRING.
/// The bytes are copied out: LuaString borrows from the Lua state,
/// and a borrowed view would dangle across state operations.
/// `pub(crate)`: the 10g-5а crypto host functions (lua_crypto.rs)
/// share the strict grammar.
pub(crate) fn as_strict_bytes(v: &Value) -> LuaResult<Vec<u8>> {
    match v {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        other => Err(LuaError::RuntimeError(format!(
            "string expected, got {}",
            other.type_name()
        ))),
    }
}

/// Parity `lua_toboolean` (lua.c:3901 timer family, lua.c:654/682
/// crypto family): nil/false → false; everything else (including 0
/// and "") → true. `pub(crate)`: the 6д(i) timer family (timer.rs)
/// and the 10g-5а crypto family share the coercion grammar.
pub(crate) fn lua_toboolean(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Nil) => false,
        Some(Value::Boolean(b)) => *b,
        Some(_) => true,
    }
}

/// Parity `lua_check_argc` (lua.c:55-62): the reference grammar says
/// "arguments" even for 1 — kept verbatim. `pub(crate)`: the 6б
/// desync host functions (desync_lua.rs) share the grammar errors.
pub(crate) fn check_argc(name: &str, argc: usize, expect: usize) -> LuaResult<()> {
    if argc != expect {
        Err(LuaError::RuntimeError(format!(
            "{name} expect exactly {expect} arguments, got {argc}"
        )))
    } else {
        Ok(())
    }
}

/// Parity `lua_check_argc_range` (lua.c:63-68). `pub(crate)`: the 6б
/// desync host functions (desync_lua.rs) share the grammar errors.
pub(crate) fn check_argc_range(name: &str, argc: usize, min: usize, max: usize) -> LuaResult<()> {
    if argc < min || argc > max {
        Err(LuaError::RuntimeError(format!(
            "{name} expect from {min} to {max} arguments, got {argc}"
        )))
    } else {
        Ok(())
    }
}

fn out_of_range() -> LuaError {
    LuaError::RuntimeError("out of range".to_string())
}

fn bit_range_invalid() -> LuaError {
    LuaError::RuntimeError("bit range invalid".to_string())
}

/// Bit-width range check (parity `v>max || v<-max` → "out of range").
fn check_bit_range(v: i64, max: i64) -> LuaResult<()> {
    if v > max || v < -max {
        Err(out_of_range())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// time helpers (Hinnant civil calendar arithmetic)
// ---------------------------------------------------------------------------

/// Days from the Unix epoch for a civil date (m is 1-based).
/// Howard Hinnant's algorithm — total for out-of-range fields
/// (parity `mktime`/`timegm` normalization).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Civil date (y, m 1-based, d) from days since the Unix epoch.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parity `struct tm` fields exposed to Lua (lua.c `lua_xtime`).
struct TmFields {
    sec: i64,
    min: i64,
    hour: i64,
    mday: i64,
    mon: i64,  // 0-based (parity tm_mon)
    year: i64, // full year (parity tm_year+1900)
    wday: i64, // Sunday=0
    yday: i64, // Jan 1 = 0
}

fn tm_from_unix(unixtime: i64, offset_secs: i64) -> TmFields {
    let local = unixtime.wrapping_add(offset_secs);
    let z = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400);
    let (year, m, mday) = civil_from_days(z);
    TmFields {
        sec: rem % 60,
        min: (rem / 60) % 60,
        hour: rem / 3600,
        mday,
        mon: m - 1,
        year,
        // 1970-01-01 was a Thursday; C tm_wday has Sunday=0
        wday: ((z + 4).rem_euclid(7)),
        yday: z - days_from_civil(year, 1, 1),
    }
}

/// Parity `lua_xtime` table rendering (lua.c:3804-3831).
fn tm_to_lua(lua: &Lua, t: &TmFields, offset_secs: i64) -> LuaResult<Value> {
    let tbl = lua.create_table()?;
    tbl.set("sec", t.sec)?;
    tbl.set("min", t.min)?;
    tbl.set("hour", t.hour)?;
    tbl.set("mday", t.mday)?;
    tbl.set("mon", t.mon)?;
    tbl.set("year", t.year)?;
    tbl.set("wday", t.wday)?;
    tbl.set("yday", t.yday)?;
    tbl.set("isdst", 0)?;
    // zone: no tz database (divergence note) — UTC or ±HHMM
    let zone = if offset_secs == 0 {
        "UTC".to_string()
    } else {
        let sign = if offset_secs < 0 { '-' } else { '+' };
        let abs = offset_secs.unsigned_abs();
        format!("{sign}{:02}{:02}", abs / 3600, (abs % 3600) / 60)
    };
    tbl.set("zone", zone)?;
    // parity snprintf "%02d.%02d.%04d %02d:%02d:%02d"
    tbl.set(
        "str",
        format!(
            "{:02}.{:02}.{:04} {:02}:{:02}:{:02}",
            t.mday,
            t.mon + 1,
            t.year,
            t.hour,
            t.min,
            t.sec
        ),
    )?;
    Ok(Value::Table(tbl))
}

/// Parity `TIMEX_VAL` extraction order: sec, min, hour, mday, mon,
/// year (-1900), isdst. Non-table → "invalid tm structure"; a
/// non-number field → "invalid tm.<field>".
fn extract_tm(v: &Value) -> LuaResult<TmFields> {
    let tbl = match v {
        Value::Table(t) => t.clone(),
        _ => return Err(LuaError::RuntimeError("invalid tm structure".to_string())),
    };
    let field = |name: &str| -> LuaResult<i64> {
        let fv: Value = tbl.get(name)?;
        // parity TIMEX_VAL: LUA_TNUMBER gate first ("invalid tm.X"),
        // then the integer conversion. Divergence (recorded): a
        // non-integral number keeps the PUC `interror` text instead
        // of the reference's silent lua_tointeger→0.
        match fv {
            Value::Integer(i) => Ok(i),
            Value::Number(_) => as_integer(&fv),
            _ => Err(LuaError::RuntimeError(format!("invalid tm.{name}"))),
        }
    };
    let sec = field("sec")?;
    let min = field("min")?;
    let hour = field("hour")?;
    let mday = field("mday")?;
    let mon = field("mon")?;
    // parity TIMEX_VAL: the Lua-side `year` is the FULL year (the
    // reference subtracts 1900 for the C tm_year only; our calendar
    // arithmetic takes the full year directly)
    let year = field("year")?;
    let _isdst = field("isdst")?;
    Ok(TmFields {
        sec,
        min,
        hour,
        mday,
        mon,
        year,
        wday: 0,
        yday: 0,
    })
}

/// Parity `mktime`/`timegm`: unixtime or nil on i64 overflow.
fn tm_to_unix(t: &TmFields, offset_secs: i64, local: bool) -> LuaResult<Value> {
    let z = days_from_civil(t.year, t.mon + 1, t.mday);
    let day_secs = (z as i128)
        .checked_mul(86_400)
        .and_then(|d| d.checked_add((t.hour as i128) * 3600))
        .and_then(|d| d.checked_add((t.min as i128) * 60))
        .and_then(|d| d.checked_add(t.sec as i128));
    let unix = match day_secs {
        None => return Ok(Value::Nil),
        Some(d) => {
            let d = if local { d - offset_secs as i128 } else { d };
            match i64::try_from(d) {
                Ok(v) => v,
                Err(_) => return Ok(Value::Nil),
            }
        }
    };
    Ok(Value::Integer(unix))
}

// ---------------------------------------------------------------------------
// inet helpers (parity inet_pton/inet_ntop semantics)
// ---------------------------------------------------------------------------

/// Strict dotted-quad (parity `inet_pton(AF_INET)`: leading-zero
/// octets rejected).
fn pton_v4(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None; // parity: no leading zeros in inet_pton
        }
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        *slot = v as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Strict IPv6 (parity `inet_pton(AF_INET6)`): RFC 4291 presentation
/// with one optional `::` and an optional strict trailing embedded
/// IPv4.
fn pton_v6(s: &str) -> Option<[u8; 16]> {
    let (head, tail) = match s.find("::") {
        Some(idx) => {
            // at most one "::"
            if s[idx + 2..].contains("::") {
                return None;
            }
            (&s[..idx], &s[idx + 2..])
        }
        None => (s, ""),
    };
    let has_compression = s.contains("::");

    let parse_groups = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        let mut groups = Vec::new();
        for g in part.split(':') {
            if g.is_empty() {
                return None;
            }
            if g.len() > 4 {
                return None;
            }
            if !g.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            groups.push(u16::from_str_radix(g, 16).ok()?);
        }
        Some(groups)
    };

    // Embedded v4: allowed ONLY as the LAST colon-separated piece of
    // the whole address (parity inet_pton: "::1.2.3.4" and
    // "1:2:3:4:5:6:1.2.3.4" parse; "1.2.3.4::" is rejected because
    // the piece is not last).
    let mut v4_bytes: Option<[u8; 4]> = None;
    let mut head_src = head;
    let mut tail_src = tail;
    let v4_in_tail = !tail.is_empty() && tail.contains('.');
    let v4_in_head = tail.is_empty() && head.contains('.') && !has_compression;
    if v4_in_tail || v4_in_head {
        let (groups_part, v4_str) = if v4_in_tail {
            match tail.rfind(':') {
                Some(i) => (&tail[..i], &tail[i + 1..]),
                None => ("", tail),
            }
        } else {
            match head.rfind(':') {
                Some(i) => (&head[..i], &head[i + 1..]),
                None => ("", head),
            }
        };
        v4_bytes = Some(pton_v4(v4_str)?);
        if v4_in_tail {
            tail_src = groups_part;
        } else {
            head_src = groups_part;
        }
    }

    let head_groups = parse_groups(head_src)?;
    let tail_groups = parse_groups(tail_src)?;

    let explicit = head_groups.len() + tail_groups.len() + if v4_bytes.is_some() { 2 } else { 0 };
    if has_compression {
        // "::" stands for one or more zero groups
        if explicit > 7 {
            return None;
        }
    } else if explicit != 8 {
        return None;
    }

    let mut out = [0u8; 16];
    let mut pos = 0usize;
    for g in &head_groups {
        out[pos] = (g >> 8) as u8;
        out[pos + 1] = (*g & 0xFF) as u8;
        pos += 2;
    }
    if has_compression {
        // the zero gap is (8 - explicit) GROUPS = twice that many BYTES
        pos += (8 - explicit) * 2;
    }
    for g in &tail_groups {
        out[pos] = (g >> 8) as u8;
        out[pos + 1] = (*g & 0xFF) as u8;
        pos += 2;
    }
    if let Some(v4) = v4_bytes {
        out[pos..pos + 4].copy_from_slice(&v4);
    }
    Some(out)
}

/// Parity `inet_ntop(AF_INET)`.
fn ntop_v4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Parity `inet_ntop(AF_INET6)`: RFC 5952 compression (longest zero
/// run ≥ 2, leftmost on ties) + the v4-mapped `::ffff:a.b.c.d` form.
fn ntop_v6(b: &[u8]) -> String {
    // v4-mapped: 10 zero bytes + ff ff
    if b[..10].iter().all(|&x| x == 0) && b[10] == 0xFF && b[11] == 0xFF {
        return format!("::ffff:{}", ntop_v4(&b[12..]));
    }
    let mut groups = [0u16; 8];
    for i in 0..8 {
        groups[i] = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
    }
    // RFC 5952: longest run of zero groups >= 2; leftmost on ties
    let mut best: Option<(usize, usize)> = None; // (start, len)
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (i, g) in groups.iter().enumerate() {
        if *g == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            // strict `>` keeps the leftmost maximal run
            if cur_len >= 2 && best.is_none_or(|(_, len)| cur_len > len) {
                best = Some((cur_start, cur_len));
            }
        } else {
            cur_len = 0;
        }
    }
    ntop_v6_emit(&groups, best)
}

/// Straightforward RFC 5952 emitter: one `::` at the compression
/// point (or none). The `::` replaces the run AND the separator
/// before it — head and tail are joined independently, so a run
/// after a leading group renders `head::tail`, never `head:::tail`.
fn ntop_v6_emit(groups: &[u16; 8], compress: Option<(usize, usize)>) -> String {
    let join = |range: std::ops::Range<usize>| -> String {
        groups[range]
            .iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match compress {
        Some((start, len)) => {
            let head = join(0..start);
            let tail = join(start + len..8);
            if head.is_empty() {
                format!("::{tail}")
            } else if tail.is_empty() {
                format!("{head}::")
            } else {
                format!("{head}::{tail}")
            }
        }
        None => join(0..8),
    }
}

/// Strip the traceback mlua's `error_traceback` message handler
/// appends to runtime errors raised inside a called chunk (see
/// `LuaRuntime::script_error`). The reference logs the raw error
/// object only (`lua_pcall(..., 0)`).
fn strip_mlua_traceback(s: &str) -> String {
    match s.find("\nstack traceback:\n") {
        Some(i) => s[..i].to_string(),
        None => s.to_string(),
    }
}

/// Bare error text for the "LUA ERROR: %s" sink line (parity
/// `lua_perror`). Unwraps the mlua `CallbackError` wrapper (host
/// errors) down to the cause, which carries the bare text.
fn bare_script_error_text(e: &LuaError) -> String {
    match e {
        LuaError::RuntimeError(s) => strip_mlua_traceback(s),
        LuaError::CallbackError { cause, .. } => bare_script_error_text(cause),
        LuaError::SyntaxError { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// the runtime
// ---------------------------------------------------------------------------

/// Stub registry surface (parity names from `lua_init_functions`);
/// calling one raises an honest "not bound in this slice" error
/// (owner decision, journal «10c — ПЛАН» п.8; implementation lands
/// with the packet path, slices 10e/10f).
const STUB_FUNCTIONS: &[&str] = &[
    // NOTE (10g-5а, D-g6): the crypto family (`bcryptorandom`/`hash`/
    // `aes`/`aes_gcm`/`aes_ctr`/`hkdf` — 6 names) LEFT this list —
    // the real implementations landed in `lua_crypto::register_
    // crypto_functions`.
    // NOTE (10e-единца 6б): the packet-control family (`instance_cutoff`/
    // `lua_cutoff`/`execution_plan`/`execution_plan_cancel`/`raw_packet`)
    // LEFT this list — the real implementations landed in
    // `desync_lua::register_desync_functions`.
    // NOTE (10e-единца 6в): the packet-conversion family (the
    // `dissect_*` parsers + `dissect`, the `reconstruct_*` builders +
    // `reconstruct_dissect`, the `csum_*` family — 16 names) LEFT
    // this list — the real implementations landed in
    // `desync_lua::register_packet_functions`.
    // NOTE (10e-единца 6г(i)): the position-marker family
    // (`resolve_pos`/`resolve_multi_pos`/`resolve_range` — 3 names)
    // LEFT this list — the real implementations landed in
    // `desync_lua::register_resolve_functions`.
    // NOTE (10e-единца 6г(ii-a)): the send/info/tls family
    // (`rawsend`/`rawsend_dissect`/`get_source_ip`/`tls_mod` —
    // 4 names) LEFT this list — the real implementations landed in
    // `desync_lua::register_send_functions`.
    // NOTE (10e-единца 6д(i)): the timer family (`timer_set`/
    // `timer_del`/`timer_info`/`timer_enum` — 4 names) LEFT this
    // list — the real implementations landed in
    // `timer::register_timer_functions`.
    // NOTE (10e-единца 6д(iii-b)): `conntrack_feed` LEFT this list —
    // the real implementation landed in
    // `desync_lua::register_conntrack_functions`.
    // NOTE (10g-5б, D-g7): `get_ifaddrs` LEFT this list — the real
    // implementation landed in `lua_ifaddrs::register_ifaddrs_
    // functions` (the aeris-iphlpapi boundary rides the raw walk).
    // The registry surface is FULLY REAL since 10g-5б — this list is
    // empty; new stub entries require a new owner decision.
];

/// The sandboxed Lua runtime. Single-threaded ownership (the slice
/// 10e packet loop owns it); `Lua` itself is movable across threads
/// but the runtime is not `Sync`.
pub struct LuaRuntime {
    lua: Lua,
    config: LuaRuntimeConfig,
    /// `Mutex` (not `RefCell`): the brandom closures share it behind
    /// an `Arc`, and `Arc<T>` demands `T: Send + Sync` — `RefCell` is
    /// never `Sync`. The runtime stays single-threaded by design;
    /// the lock is uncontended in practice.
    rng: Arc<Mutex<Rng>>,
    /// parity `gc_time` (starts at 0: the first due call collects)
    last_gc: u64,
    /// 10e-единца 6б: the per-run desync session shared with the
    /// registered host closures (`Rc<RefCell<..>>` — the runtime is
    /// single-threaded; the mlua `send` feature is NOT enabled, so
    /// the closures need `'static` only).
    desync_session: Rc<RefCell<desync_lua::DesyncSession>>,
    /// 10e-единца 6б: the per-track `lua_state` table registry
    /// (divergence 2 on `desync_lua`).
    lua_states: Rc<RefCell<desync_lua::LuaStateRegistry>>,
    /// 10e-единца 6г(ii-a): the raw packet sink holder (design
    /// decision 1, journal «6г(ii): ДИЗАЙН-РЕШЕНИЯ»). The registered
    /// `rawsend`/`rawsend_dissect` closures hold a clone of this
    /// holder, so [`LuaRuntime::set_raw_sink`] (the WinDivert unit
    /// lands the concrete sink) takes effect regardless of the
    /// registration order. `None` → the send functions return the
    /// honest `false` (parity: `rawsend` returns false on a sendto
    /// failure; without a driver delivery is impossible).
    raw_sink: Rc<RefCell<Option<Box<dyn RawSink>>>>,
    /// 10e-единца 6д(i): the timer pool + its boot-clock holder
    /// (parity `params.timers` + `boottime_ms()`). The registered
    /// `timer_*` closures hold clones of both holders; the engine
    /// wiring (6д(ii)) injects the real clock via
    /// [`LuaRuntime::set_timer_clock`] — `None` → `timer_set` raises
    /// the honest "timer clock is not bound" error (the `raw_sink`
    /// holder discipline).
    timers: timer::TimerHolder,
    timer_clock: timer::ClockHolder,
    /// 10e-единца 6д(iii): the conntrack binding holder (parity the
    /// global `params.conntrack`/`params.ctrack_disable`/
    /// `params.server`/`boottime()`). The registered `conntrack_*`
    /// closures (6д(iii-b)) hold a clone; the engine wiring (10g)
    /// injects the clock/flags and the pipeline shares the pool
    /// through [`LuaRuntime::conntrack_binding`] — the soundness
    /// invariant lives in the `pipeline` module header.
    conntrack: conntrack::ConntrackHandle,
    /// 10e-единца 6д(i): the `bQuit` shield (parity nfqws.c:58 —
    /// `volatile sig_atomic_t`; the signal handler sets it before
    /// [`LuaRuntime::lua_req_quit`], nfqws.c:118-131). The driver
    /// loop checks [`LuaRuntime::quit_requested`] at its wait points
    /// (6д(ii)/10g).
    quit_requested: Cell<bool>,
}

impl LuaRuntime {
    /// Parity `lua_basic_init` + sandbox (divergence 16) + warn hook.
    ///
    /// Errors are mlua-level (state creation/hardening failure —
    /// practically OOM-only); script-level failures are typed
    /// [`DpiError`]s from [`LuaRuntime::init`].
    pub fn new(config: LuaRuntimeConfig) -> LuaResult<Self> {
        // ALL_SAFE excludes DEBUG (1<<31) and FFI (1<<30); PACKAGE
        // (1<<8) is cut so `require`/`package` never exist.
        let libs = StdLib::ALL_SAFE & !StdLib::PACKAGE;
        let lua = Lua::new_with(libs, LuaOptions::default())?;
        let rt = Self {
            lua,
            config,
            rng: Arc::new(Mutex::new(Rng::new())),
            last_gc: 0,
            desync_session: Rc::new(RefCell::new(desync_lua::DesyncSession::new())),
            lua_states: Rc::new(RefCell::new(desync_lua::LuaStateRegistry::default())),
            raw_sink: Rc::new(RefCell::new(None)),
            timers: Rc::new(RefCell::new(timer::TimerPool::new())),
            timer_clock: Rc::new(RefCell::new(None)),
            conntrack: Rc::new(RefCell::new(conntrack::ConntrackBinding::default())),
            quit_requested: Cell::new(false),
        };
        rt.harden()?;
        // parity lua_setwarnf → lua_warn → DLOG_CONDUP("LUA WARNING: %s\n")
        let sink = rt.config.dlog_sink.clone();
        rt.lua.set_warning_function(move |_lua, msg, _tocont| {
            sink.log(DlogLevel::Debug, true, &format!("LUA WARNING: {msg}\n"));
            Ok(())
        });
        Ok(rt)
    }

    /// The underlying Lua state (tests/slice 10e wiring).
    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    pub fn config(&self) -> &LuaRuntimeConfig {
        &self.config
    }

    /// A per-run desync backend ([`DesyncBackend`](crate::desync::DesyncBackend)
    /// impl over this runtime's mlua state — 10e-единца 6б). One
    /// instance per `desync()` run; the engine wiring (6д) creates it
    /// at the pipeline call site, tests create it directly.
    pub fn desync_backend(&self) -> desync_lua::LuaDesyncBackend {
        desync_lua::LuaDesyncBackend::new(
            &self.lua,
            self.desync_session.clone(),
            self.lua_states.clone(),
        )
    }

    /// The shared desync session handle (tests/wiring — 6б).
    pub fn desync_session(&self) -> Rc<RefCell<desync_lua::DesyncSession>> {
        self.desync_session.clone()
    }

    /// The per-track `lua_state` registry (engine purge cleanup — 6д;
    /// tests — 6б).
    pub fn lua_state_registry(&self) -> Rc<RefCell<desync_lua::LuaStateRegistry>> {
        self.lua_states.clone()
    }

    /// 10e-единца 6г(ii-a): inject the raw packet sink (the
    /// WinDivert unit lands the concrete [`RawSink`]; tests use a
    /// mock). Takes effect for every `rawsend`/`rawsend_dissect`
    /// call — the closures read the holder at call time.
    pub fn set_raw_sink(&self, sink: Box<dyn RawSink>) {
        *self.raw_sink.borrow_mut() = Some(sink);
    }

    /// The raw sink holder handle (tests/wiring — 6г(ii-a)).
    pub fn raw_sink(&self) -> Rc<RefCell<Option<Box<dyn RawSink>>>> {
        self.raw_sink.clone()
    }

    /// 10e-единца 6д(i): the shared timer pool handle (the engine
    /// loop drives [`timer::run`] over it — 6д(ii); tests — direct).
    pub fn timer_pool(&self) -> timer::TimerHolder {
        self.timers.clone()
    }

    /// 10e-единца 6д(i): inject the boot-time clock source (the
    /// engine wiring lands the real `boottime_ms()` equivalent;
    /// tests use a fake — divergence 1). Takes effect for every
    /// `timer_set` call — the closures read the holder at call time
    /// (the `set_raw_sink` pattern).
    pub fn set_timer_clock(&self, clock: timer::TimerClock) {
        *self.timer_clock.borrow_mut() = Some(clock);
    }

    /// 10e-единца 6д(iii): the shared conntrack binding handle — the
    /// engine wiring (10g) injects the clock/flags; the pipeline
    /// shares the pool through it (the soundness invariant lives in
    /// the `pipeline` module header).
    pub fn conntrack_binding(&self) -> conntrack::ConntrackHandle {
        self.conntrack.clone()
    }

    /// 10e-единца 6д(iii): inject the boot clock (seconds — the
    /// pool-time unit, NOT the millisecond timer clock). `None` →
    /// `conntrack_feed` raises the honest "conntrack clock is not
    /// bound" error (the `set_timer_clock` discipline).
    pub fn set_conntrack_clock(&self, clock: conntrack::ConntrackClock) {
        self.conntrack.borrow_mut().clock = Some(clock);
    }

    /// 10e-единца 6д(iii): inject the engine flags (parity
    /// `params.ctrack_disable` / `params.server`).
    pub fn set_conntrack_flags(&self, disable: bool, server: bool) {
        let mut b = self.conntrack.borrow_mut();
        b.disable = disable;
        b.server = server;
    }

    /// Parity `lua_req_quit` (lua.c:4773-4776) + the interrupt hook
    /// (:4767-4772): arm the one-shot VM interrupt — the next hook
    /// point raises "INTERRUPT", unwinding whatever Lua code is
    /// running (the driver's stop path; parity the signal handler
    /// nfqws.c:118-131). The `bQuit` shield makes repeat calls
    /// no-ops (parity nfqws.c:118 `if (bQuit) return`); the hook
    /// removes itself on firing (parity `lua_sethook(L, NULL)` —
    /// the error below runs Lua error handling, which would
    /// re-trigger the hook otherwise, lua.c:4769-4770).
    pub fn lua_req_quit(&self) {
        if self.quit_requested.get() {
            return;
        }
        self.quit_requested.set(true);
        // parity lua.c:4775: MASKCALL|MASKRET|MASKCOUNT|MASKLINE,
        // count=1 — the hook fires at the very next VM instruction
        self.lua
            .set_hook(
                HookTriggers {
                    on_calls: true,
                    on_returns: true,
                    every_line: true,
                    every_nth_instruction: Some(1),
                },
                |lua, _debug| {
                    // parity lua_interrupt_hook (lua.c:4767-4772):
                    // remove the hook FIRST, then raise
                    lua.remove_hook();
                    Err(LuaError::RuntimeError("INTERRUPT".to_string()))
                },
            )
            .expect("set interrupt hook");
    }

    /// The `bQuit` flag (parity nfqws.c:58) — the driver loop checks
    /// it at its wait points (nfqws.c:551/:565/:576; 6д(ii)/10g).
    pub fn quit_requested(&self) -> bool {
        self.quit_requested.get()
    }

    fn dlog(&self, level: DlogLevel, condup: bool, msg: &str) {
        self.config.dlog_sink.log(level, condup, msg);
    }

    /// Parity `lua_sec_harden`, whitelist form (divergence 16).
    fn harden(&self) -> LuaResult<()> {
        let globals = self.lua.globals();
        // base-library file loaders: removed (dofile/loadfile)
        globals.set("dofile", Value::Nil)?;
        globals.set("loadfile", Value::Nil)?;
        // defensive: DEBUG/FFI are not loaded by ALL_SAFE, PACKAGE is
        // cut — but the reference sec_harden removes them explicitly
        globals.set("debug", Value::Nil)?;
        globals.set("package", Value::Nil)?;

        // os → {getenv, time}
        let os = globals.get::<Table>("os")?;
        prune_table(&os, &["getenv", "time"])?;

        // io → {stderr, guarded open}
        let io = globals.get::<Table>("io")?;
        let orig_open = io.get::<Function>("open")?;
        prune_table(&io, &["stderr"])?;
        let guarded = self.io_open_guard(orig_open)?;
        io.set("open", guarded)?;
        Ok(())
    }

    /// The guarded `io.open` wrapper (divergence 16): modes "rb"/"wb"
    /// only; paths confined to the writable dir. Sandbox violations
    /// raise the typed error's display text.
    ///
    /// AUD-T5-05: возврат — `MultiValue`, оба значения нативного
    /// `io.open` (`file` + `err`) проходят скрипту без потерь:
    /// `call::<Value>` брал бы только первый ретёрн, и `nil, err`
    /// схлопывалось в `nil` (загрузчик `blobs.lua` терял текст
    /// ошибки чтения ресурса).
    fn io_open_guard(&self, orig_open: Function) -> LuaResult<Function> {
        let writable_dir = self.config.writable_dir.clone();
        self.lua
            .create_function(move |_lua, args: Variadic<Value>| {
                check_argc_range("io.open", args.len(), 1, 2)?;
                // mode: exactly "rb" or "wb"
                let mode_str = match args.get(1) {
                    None | Some(Value::Nil) => {
                        return Err(LuaError::RuntimeError(
                            "io.open: mode must be \"rb\" or \"wb\"".to_string(),
                        ));
                    }
                    Some(Value::String(s)) => s.to_str()?.to_string(),
                    Some(other) => {
                        return Err(LuaError::RuntimeError(format!(
                            "io.open: mode must be \"rb\" or \"wb\", got {}",
                            other.type_name()
                        )));
                    }
                };
                if mode_str != "rb" && mode_str != "wb" {
                    return Err(LuaError::RuntimeError(
                        "io.open: mode must be \"rb\" or \"wb\"".to_string(),
                    ));
                }
                // path: coerced string (parity luaL_checkstring), then confinement
                let raw = as_coerced_bytes(&args[0])?;
                let raw_str = String::from_utf8_lossy(&raw).into_owned();
                let resolved = resolve_guarded(&raw_str, writable_dir.as_deref())
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
                let path_lua =
                    _lua.create_string(resolved.as_os_str().to_string_lossy().as_bytes())?;
                let mode_lua = _lua.create_string(mode_str.as_bytes())?;
                // AUD-T5-05: MultiValue — паритет (file, err) нативного
                // io.open (прецедент: stat_fn/clock_gettime_fn).
                orig_open.call::<MultiValue>((path_lua, mode_lua))
            })
    }

    /// Parity `lua_test_init_script_files`: every `@`-source must be
    /// accessible (plain path or `.gz` variant).
    pub fn test_script_files(&self, scripts: &[LuaInitSource]) -> Result<(), DpiError> {
        for src in scripts {
            if !src.is_file_ref() {
                continue;
            }
            let path = &src.raw[1..];
            let plain = std::fs::metadata(path).is_ok();
            let gz = !plain && std::fs::metadata(format!("{path}.gz")).is_ok();
            if !plain && !gz {
                // parity DLOG_ERR("LUA file '%s' or '%s.gz' not accessible\n")
                self.dlog(
                    DlogLevel::Error,
                    true,
                    &format!("LUA file '{path}' or '{path}.gz' not accessible\n"),
                );
                return Err(DpiError::LuaScriptFileMissing(path.to_string()));
            }
        }
        Ok(())
    }

    /// Parity `lua_init`: blobs → constants → functions → scripts →
    /// desync-function existence check. The upfront accessibility
    /// check runs first (parity `nfqws.c` ordering: the test precedes
    /// `lua_init`).
    ///
    /// On failure the runtime must be discarded (parity
    /// `lua_shutdown`). Returns typed errors; script failures carry
    /// the mlua error source.
    pub fn init(
        &self,
        blobs: &BlobCollection,
        scripts: &[LuaInitSource],
        desync_calls: &[LuaDesyncCall],
    ) -> Result<(), DpiError> {
        // parity ordering: the file test happens BEFORE the INIT log
        self.test_script_files(scripts)?;
        self.dlog(DlogLevel::Debug, false, "\nLUA INIT\n");

        self.register_blobs(blobs);
        self.register_constants();
        self.register_functions();
        // 10e-единца 6б: the REAL desync host-function family
        // (`instance_cutoff`/`lua_cutoff`/`execution_plan`/
        // `execution_plan_cancel`/`raw_packet`) — the five names left
        // the stub list; registration failures are OOM-only (the same
        // contract as register_functions). 10g-34: the cutoff pair
        // gained the parity traces (lua.c:926/:1003) — the shared
        // DLOG sink + b_debug gate ride along (same wiring as the
        // 6г(ii-a) send family below).
        desync_lua::register_desync_functions(
            &self.lua,
            self.desync_session.clone(),
            self.config.dlog_sink.clone(),
            self.config.b_debug,
        )
        .expect("desync host functions");
        // 10e-единца 6в: the packet-conversion family (dissect/reconstruct/csum)
        desync_lua::register_packet_functions(&self.lua).expect("packet functions");
        // 10e-единца 6г(i): the position-marker family (resolve_*)
        desync_lua::register_resolve_functions(&self.lua).expect("resolve functions");
        // 10e-единца 6г(ii-a): the send/info/tls family (rawsend/
        // rawsend_dissect/get_source_ip/tls_mod) — the sink holder +
        // the shared RNG + the fwmark base (parity params.
        // desync_fwmark, the rawsend options OR it in — lua.c:2991).
        desync_lua::register_send_functions(
            &self.lua,
            self.raw_sink.clone(),
            self.rng.clone(),
            self.config.desync_fwmark as u32,
            self.config.dlog_sink.clone(),
            self.config.b_debug,
        )
        .expect("send host functions");
        // 10e-единца 6д(i): the timer family (timer_set/timer_del/
        // timer_info/timer_enum) — the pool holder + the clock holder
        // (unbound until the engine wiring injects it — divergence 1)
        timer::register_timer_functions(&self.lua, self.timers.clone(), self.timer_clock.clone())
            .expect("timer host functions");
        // 10e-единца 6д(iii-b): the conntrack host family
        // (conntrack_feed — parity lua.c:3064-3125): the run session
        // (the adoption gate) + the binding holder (the pool + the
        // disable/server flags + the clock) + the `lua_state`
        // registry (the purge report drops the stale tables). The
        // clock stays unbound until the engine wiring (10g) injects
        // it — the honest-error discipline (the timer clock).
        desync_lua::register_conntrack_functions(
            &self.lua,
            self.desync_session.clone(),
            self.conntrack.clone(),
            self.lua_states.clone(),
        )
        .expect("conntrack host functions");
        // 10g-5а (D-g6): the residual crypto family (`bcryptorandom`/
        // `hash`/`aes`/`aes_gcm`/`aes_ctr`/`hkdf` — parity lua.c:
        // 558-775) — the six names left the stub list; the stateless
        // family needs no holders.
        lua_crypto::register_crypto_functions(&self.lua).expect("crypto host functions");
        // 10g-5б (D-g7): `get_ifaddrs` (parity lua.c:3163-3330) — the
        // LAST stub name left the list (the registry surface is fully
        // real); the raw enumeration rides the aeris-iphlpapi
        // boundary (additive `adapters_full`), the byte-shaping lives
        // in `lua_ifaddrs`.
        lua_ifaddrs::register_ifaddrs_functions(&self.lua).expect("ifaddrs host functions");
        // parity lua_init_static_modules: NEVER (no interpreter mode,
        // divergence 17). Metatables: mlua userdata __gc is automatic.

        for src in scripts {
            // parity lua.c:4225: a quit request (signal) aborts the
            // remaining init scripts — the same LuaScript shape as a
            // chunk error, INTERRUPT source
            if self.quit_requested.get() {
                let path = if src.is_file_ref() {
                    &src.raw[1..]
                } else {
                    &src.raw
                };
                return Err(
                    self.script_error(path, LuaError::RuntimeError("INTERRUPT".to_string()))
                );
            }
            if src.is_file_ref() {
                self.run_script_file(&src.raw[1..])?;
            } else {
                self.run_script_inline(&src.raw)?;
            }
        }

        self.check_desync_functions(desync_calls)?;
        self.dlog(DlogLevel::Debug, false, "LUA INIT DONE\n\n");
        Ok(())
    }

    /// Parity `lua_init_blobs`: each blob becomes a global string.
    fn register_blobs(&self, blobs: &BlobCollection) {
        let globals = self.lua.globals();
        for blob in blobs.iter() {
            // parity DLOG("LUA BLOB: %s (size=%zu)\n", ...)
            self.dlog(
                DlogLevel::Debug,
                false,
                &format!("LUA BLOB: {} (size={})\n", blob.name(), blob.len()),
            );
            let s = self
                .lua
                .create_string(blob.data())
                .expect("blob to lua string");
            globals
                .set(blob.name(), Value::String(s))
                .expect("blob global set");
        }
    }

    /// Parity `lua_init_const` (Windows build: no `qnum`/`divert_port`).
    fn register_constants(&self) {
        let globals = self.lua.globals();
        let set = |name: &str, v: i64| {
            globals.set(name, v).expect("const set");
        };
        // string constant (parity cstr)
        globals
            .set("NFQWS2_VER", env!("CARGO_PKG_VERSION"))
            .expect("NFQWS2_VER set");
        // integer constants (parity cuint; qnum/divert_port excluded —
        // Windows build)
        set("desync_fwmark", self.config.desync_fwmark);
        set("NFQWS2_COMPAT_VER", 6); // LUA_COMPAT_VER (nfqws.h:25)
        set("VERDICT_PASS", 0);
        set("VERDICT_MODIFY", 1);
        set("VERDICT_DROP", 2);
        set("VERDICT_MASK", 3);
        set("VERDICT_PRESERVE_NEXT", 4);
        set("DEFAULT_MSS", 1220);
        set("IP_BASE_LEN", 20);
        set("IP6_BASE_LEN", 40);
        set("TCP_BASE_LEN", 20);
        set("UDP_BASE_LEN", 8);
        set("ICMP_BASE_LEN", 8);
        set("TCP_KIND_END", 0);
        set("TCP_KIND_NOOP", 1);
        set("TCP_KIND_MSS", 2);
        set("TCP_KIND_SCALE", 3);
        set("TCP_KIND_SACK_PERM", 4);
        set("TCP_KIND_SACK", 5);
        set("TCP_KIND_TS", 8);
        set("TCP_KIND_MD5", 19);
        set("TCP_KIND_AO", 29);
        set("TCP_KIND_FASTOPEN", 34);
        set("TH_FIN", 0x01);
        set("TH_SYN", 0x02);
        set("TH_RST", 0x04);
        set("TH_PUSH", 0x08);
        set("TH_ACK", 0x10);
        set("TH_URG", 0x20);
        set("TH_ECE", 0x40);
        set("TH_CWR", 0x80);
        set("IP_RF", 0x8000);
        set("IP_DF", 0x4000);
        set("IP_MF", 0x2000);
        set("IP_OFFMASK", 0x1FFF);
        set("IP_FLAGMASK", 0xE000);
        set("IPTOS_ECN_MASK", 0x03);
        set("IPTOS_ECN_NOT_ECT", 0);
        set("IPTOS_ECN_ECT1", 0x01);
        set("IPTOS_ECN_ECT0", 0x02);
        set("IPTOS_ECN_CE", 0x03);
        set("IPTOS_DSCP_MASK", 0xFC);
        set("IP6F_MORE_FRAG", 0x0001);
        set("IPV6_FLOWLABEL_MASK", 0x000F_FFFF);
        set("IPV6_FLOWINFO_MASK", 0x0FFF_FFFF);
        set("IPPROTO_IP", 0);
        set("IPPROTO_IPIP", 4);
        set("IPPROTO_IPV6", 41);
        set("IPPROTO_ICMP", 1);
        set("IPPROTO_TCP", 6);
        set("IPPROTO_UDP", 17);
        set("IPPROTO_ICMPV6", 58);
        set("IPPROTO_SCTP", 132);
        set("IPPROTO_HOPOPTS", 0);
        set("IPPROTO_ROUTING", 43);
        set("IPPROTO_FRAGMENT", 44);
        set("IPPROTO_AH", 51);
        set("IPPROTO_ESP", 50);
        set("IPPROTO_DSTOPTS", 60);
        set("IPPROTO_MH", 135);
        set("IPPROTO_HIP", 139);
        set("IPPROTO_SHIM6", 140);
        set("IPPROTO_NONE", 59);
        // icmp types
        set("ICMP_ECHOREPLY", 0);
        set("ICMP_DEST_UNREACH", 3);
        set("ICMP_REDIRECT", 5);
        set("ICMP_ECHO", 8);
        set("ICMP_TIME_EXCEEDED", 11);
        set("ICMP_PARAMETERPROB", 12);
        set("ICMP_TIMESTAMP", 13);
        set("ICMP_TIMESTAMPREPLY", 14);
        set("ICMP_INFO_REQUEST", 15);
        set("ICMP_INFO_REPLY", 16);
        // icmp codes for UNREACH (ISOLATED=8 NOT exposed — parity)
        set("ICMP_UNREACH_NET", 0);
        set("ICMP_UNREACH_HOST", 1);
        set("ICMP_UNREACH_PROTOCOL", 2);
        set("ICMP_UNREACH_PORT", 3);
        set("ICMP_UNREACH_NEEDFRAG", 4);
        set("ICMP_UNREACH_SRCFAIL", 5);
        set("ICMP_UNREACH_NET_UNKNOWN", 6);
        set("ICMP_UNREACH_HOST_UNKNOWN", 7);
        set("ICMP_UNREACH_NET_PROHIB", 9);
        set("ICMP_UNREACH_HOST_PROHIB", 10);
        set("ICMP_UNREACH_TOSNET", 11);
        set("ICMP_UNREACH_TOSHOST", 12);
        set("ICMP_UNREACH_FILTER_PROHIB", 13);
        set("ICMP_UNREACH_HOST_PRECEDENCE", 14);
        set("ICMP_UNREACH_PRECEDENCE_CUTOFF", 15);
        // icmp codes for REDIRECT
        set("ICMP_REDIRECT_NET", 0);
        set("ICMP_REDIRECT_HOST", 1);
        set("ICMP_REDIRECT_TOSNET", 2);
        set("ICMP_REDIRECT_TOSHOST", 3);
        // icmp codes for TIME_EXCEEDED
        set("ICMP_TIMXCEED_INTRANS", 0);
        set("ICMP_TIMXCEED_REASS", 1);
        // icmp6 types
        set("ICMP6_ECHO_REQUEST", 128);
        set("ICMP6_ECHO_REPLY", 129);
        set("ICMP6_DST_UNREACH", 1);
        set("ICMP6_PACKET_TOO_BIG", 2);
        set("ICMP6_TIME_EXCEEDED", 3);
        set("ICMP6_PARAM_PROB", 4);
        set("MLD_LISTENER_QUERY", 130);
        set("MLD_LISTENER_REPORT", 131);
        set("MLD_LISTENER_REDUCTION", 132);
        set("ND_ROUTER_SOLICIT", 133);
        set("ND_ROUTER_ADVERT", 134);
        set("ND_NEIGHBOR_SOLICIT", 135);
        set("ND_NEIGHBOR_ADVERT", 136);
        set("ND_REDIRECT", 137);
        // icmp6 codes for ICMP6_DST_UNREACH
        set("ICMP6_DST_UNREACH_NOROUTE", 0);
        set("ICMP6_DST_UNREACH_ADMIN", 1);
        set("ICMP6_DST_UNREACH_BEYONDSCOPE", 2);
        set("ICMP6_DST_UNREACH_ADDR", 3);
        set("ICMP6_DST_UNREACH_NOPORT", 4);
        // icmp6 codes for ICMP6_TIME_EXCEEDED
        set("ICMP6_TIME_EXCEED_TRANSIT", 0);
        set("ICMP6_TIME_EXCEED_REASSEMBLY", 1);
        // icmp6 codes for ICMP6_PARAM_PROB
        set("ICMP6_PARAMPROB_HEADER", 0);
        set("ICMP6_PARAMPROB_NEXTHEADER", 1);
        set("ICMP6_PARAMPROB_OPTION", 2);
        // booleans (parity cbool)
        globals
            .set("b_debug", self.config.b_debug)
            .expect("b_debug");
        globals
            .set("b_daemon", self.config.b_daemon)
            .expect("b_daemon");
        globals
            .set("b_server", self.config.b_server)
            .expect("b_server");
        globals
            .set("b_ipcache_hostname", self.config.b_ipcache_hostname)
            .expect("b_ipcache_hostname");
        globals
            .set("b_ctrack_disable", self.config.b_ctrack_disable)
            .expect("b_ctrack_disable");
    }

    /// Parity `lua_init_functions`: real implementations + typed
    /// stubs for the packet/crypto/timer family.
    fn register_functions(&self) {
        let globals = self.lua.globals();
        let reg = |name: &str, f: Function| {
            globals
                .set(name, f)
                .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
        };

        // -- logging (parity luacall_DLOG family) --
        let sink = self.config.dlog_sink.clone();
        reg(
            "DLOG",
            self.lua
                .create_function(move |_lua, args: Variadic<Value>| {
                    check_argc("DLOG", args.len(), 1)?;
                    let msg = as_coerced_bytes(&args[0])?;
                    sink.log(
                        DlogLevel::Debug,
                        false,
                        &format!("LUA: {}\n", String::from_utf8_lossy(&msg)),
                    );
                    Ok(())
                })
                .expect("DLOG"),
        );
        let sink = self.config.dlog_sink.clone();
        reg(
            "DLOG_ERR",
            self.lua
                .create_function(move |_lua, args: Variadic<Value>| {
                    check_argc("DLOG_ERR", args.len(), 1)?;
                    let msg = as_coerced_bytes(&args[0])?;
                    sink.log(
                        DlogLevel::Error,
                        true,
                        &format!("LUA: {}\n", String::from_utf8_lossy(&msg)),
                    );
                    Ok(())
                })
                .expect("DLOG_ERR"),
        );
        let sink = self.config.dlog_sink.clone();
        reg(
            "DLOG_CONDUP",
            self.lua
                .create_function(move |_lua, args: Variadic<Value>| {
                    check_argc("DLOG_CONDUP", args.len(), 1)?;
                    let msg = as_coerced_bytes(&args[0])?;
                    sink.log(
                        DlogLevel::Debug,
                        true,
                        &format!("LUA: {}\n", String::from_utf8_lossy(&msg)),
                    );
                    Ok(())
                })
                .expect("DLOG_CONDUP"),
        );

        // -- ntop/pton --
        reg(
            "ntop",
            self.lua
                .create_function(|lua, a: Variadic<Value>| ntop_fn(lua, a))
                .expect("ntop"),
        );
        reg(
            "pton",
            self.lua
                .create_function(|lua, a: Variadic<Value>| pton_fn(lua, a))
                .expect("pton"),
        );

        // -- bit family --
        reg(
            "bitlshift",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitlshift_fn(a))
                .expect("bitlshift"),
        );
        reg(
            "bitrshift",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitrshift_fn(a))
                .expect("bitrshift"),
        );
        reg(
            "bitand",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitand_fn(a))
                .expect("bitand"),
        );
        reg(
            "bitor",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitor_fn(a))
                .expect("bitor"),
        );
        reg(
            "bitxor",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitxor_fn(a))
                .expect("bitxor"),
        );
        reg(
            "bitget",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitget_fn(a))
                .expect("bitget"),
        );
        reg(
            "bitset",
            self.lua
                .create_function(|_, a: Variadic<Value>| bitset_fn(a))
                .expect("bitset"),
        );
        // bitnot IS bitnot48 (parity registration); the shared
        // lua_bitnotx argc check names "bitnot" — but each bitnotN
        // does its own check first, so the effective messages carry
        // the function's own name.
        reg(
            "bitnot",
            self.lua
                .create_function(move |_, a: Variadic<Value>| bitnot_impl(a, "bitnot", BIT_MASK_48))
                .expect("bitnot"),
        );
        reg(
            "bitnot8",
            self.lua
                .create_function(move |_, a: Variadic<Value>| bitnot_impl(a, "bitnot8", 0xFF))
                .expect("bitnot8"),
        );
        reg(
            "bitnot16",
            self.lua
                .create_function(move |_, a: Variadic<Value>| bitnot_impl(a, "bitnot16", 0xFFFF))
                .expect("bitnot16"),
        );
        reg(
            "bitnot24",
            self.lua
                .create_function(move |_, a: Variadic<Value>| bitnot_impl(a, "bitnot24", 0xFFFFFF))
                .expect("bitnot24"),
        );
        reg(
            "bitnot32",
            self.lua
                .create_function(move |_, a: Variadic<Value>| {
                    bitnot_impl(a, "bitnot32", 0xFFFFFFFF)
                })
                .expect("bitnot32"),
        );
        reg(
            "bitnot48",
            self.lua
                .create_function(move |_, a: Variadic<Value>| {
                    bitnot_impl(a, "bitnot48", BIT_MASK_48)
                })
                .expect("bitnot48"),
        );

        // -- u8..u48 (string → integer, big endian, optional offset) --
        for (name, size) in [
            ("u8", 1usize),
            ("u16", 2),
            ("u24", 3),
            ("u32", 4),
            ("u48", 6),
        ] {
            reg(
                name,
                self.lua
                    .create_function(move |_, a: Variadic<Value>| u_read_fn(a, name, size))
                    .expect(name),
            );
        }
        // -- u*add (variadic sum masked) --
        for (name, max) in [
            ("u8add", 0xFFi64),
            ("u16add", 0xFFFF),
            ("u24add", 0xFFFFFF),
            ("u32add", 0xFFFFFFFF),
            ("u48add", BIT_MASK_48),
        ] {
            reg(
                name,
                self.lua
                    .create_function(move |_, a: Variadic<Value>| uadd_fn(a, name, max))
                    .expect(name),
            );
        }
        // -- bu8..bu48 (integer → big-endian bytes) --
        for (name, size) in [
            ("bu8", 1usize),
            ("bu16", 2),
            ("bu24", 3),
            ("bu32", 4),
            ("bu48", 6),
        ] {
            reg(
                name,
                self.lua
                    .create_function(move |lua, a: Variadic<Value>| bu_write_fn(lua, a, name, size))
                    .expect(name),
            );
        }
        // -- swap16/24/32/48 --
        reg(
            "swap16",
            self.lua
                .create_function(|_, a: Variadic<Value>| swap16_fn(a))
                .expect("swap16"),
        );
        reg(
            "swap24",
            self.lua
                .create_function(|_, a: Variadic<Value>| swap24_fn(a))
                .expect("swap24"),
        );
        reg(
            "swap32",
            self.lua
                .create_function(|_, a: Variadic<Value>| swap32_fn(a))
                .expect("swap32"),
        );
        reg(
            "swap48",
            self.lua
                .create_function(|_, a: Variadic<Value>| swap48_fn(a))
                .expect("swap48"),
        );
        // -- divint --
        reg(
            "divint",
            self.lua
                .create_function(|_, a: Variadic<Value>| divint_fn(a))
                .expect("divint"),
        );

        // -- brandom family --
        let rng = self.rng.clone();
        reg(
            "brandom",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    brandom_fn(lua, a, "brandom", rng.clone(), BrandomKind::Bytes)
                })
                .expect("brandom"),
        );
        let rng = self.rng.clone();
        reg(
            "brandom_az",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    brandom_fn(lua, a, "brandom_az", rng.clone(), BrandomKind::Az)
                })
                .expect("brandom_az"),
        );
        let rng = self.rng.clone();
        reg(
            "brandom_az09",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    brandom_fn(lua, a, "brandom_az09", rng.clone(), BrandomKind::Az09)
                })
                .expect("brandom_az09"),
        );

        // -- parse_hex --
        reg(
            "parse_hex",
            self.lua
                .create_function(|lua, a: Variadic<Value>| parse_hex_fn(lua, a))
                .expect("parse_hex"),
        );

        // -- bxor/bor/band --
        reg(
            "bxor",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| bop_fn(lua, a, "bxor", Bop::Xor))
                .expect("bxor"),
        );
        reg(
            "bor",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| bop_fn(lua, a, "bor", Bop::Or))
                .expect("bor"),
        );
        reg(
            "band",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| bop_fn(lua, a, "band", Bop::And))
                .expect("band"),
        );

        // -- system --
        reg(
            "uname",
            self.lua
                .create_function(|lua, a: Variadic<Value>| uname_fn(lua, a))
                .expect("uname"),
        );
        reg(
            "clock_gettime",
            self.lua
                .create_function(|_, a: Variadic<Value>| clock_gettime_fn(a))
                .expect("clock_gettime"),
        );
        reg(
            "clock_getfloattime",
            self.lua
                .create_function(|_, a: Variadic<Value>| clock_getfloattime_fn(a))
                .expect("clock_getfloattime"),
        );
        reg(
            "getpid",
            self.lua
                .create_function(|_, a: Variadic<Value>| getpid_fn(a))
                .expect("getpid"),
        );
        reg(
            "gettid",
            self.lua
                .create_function(|_, a: Variadic<Value>| gettid_fn(a))
                .expect("gettid"),
        );

        // -- zstream family --
        reg(
            "gunzip_init",
            self.lua
                .create_function(gunzip_init_fn)
                .expect("gunzip_init"),
        );
        reg(
            "gunzip_end",
            self.lua.create_function(gunzip_end_fn).expect("gunzip_end"),
        );
        reg(
            "gunzip_inflate",
            self.lua
                .create_function(gunzip_inflate_fn)
                .expect("gunzip_inflate"),
        );
        reg(
            "gzip_init",
            self.lua.create_function(gzip_init_fn).expect("gzip_init"),
        );
        reg(
            "gzip_end",
            self.lua.create_function(gzip_end_fn).expect("gzip_end"),
        );
        reg(
            "gzip_deflate",
            self.lua
                .create_function(gzip_deflate_fn)
                .expect("gzip_deflate"),
        );

        // -- stat (confined to the writable dir) --
        let writable_dir = self.config.writable_dir.clone();
        reg(
            "stat",
            self.lua
                .create_function(move |_lua, a: Variadic<Value>| {
                    stat_fn(_lua, a, writable_dir.clone())
                })
                .expect("stat"),
        );

        // -- time --
        let offset = self.config.utc_offset_secs;
        reg(
            "localtime",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    xtime_fn(lua, a, "localtime", offset)
                })
                .expect("localtime"),
        );
        reg(
            "gmtime",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| xtime_fn(lua, a, "gmtime", 0))
                .expect("gmtime"),
        );
        let offset = self.config.utc_offset_secs;
        reg(
            "timelocal",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    timex_fn(lua, a, "timelocal", offset, true)
                })
                .expect("timelocal"),
        );
        reg(
            "timegm",
            self.lua
                .create_function(move |lua, a: Variadic<Value>| {
                    timex_fn(lua, a, "timegm", 0, false)
                })
                .expect("timegm"),
        );

        // -- typed stubs (registry surface parity; honest call error) --
        for name in STUB_FUNCTIONS {
            let name = *name;
            reg(
                name,
                self.lua
                    .create_function(move |_, _args: Variadic<Value>| -> LuaResult<Value> {
                        Err(LuaError::RuntimeError(format!(
                            "{name}: not bound in this slice"
                        )))
                    })
                    .unwrap_or_else(|e| panic!("register stub {name}: {e}")),
            );
        }
    }

    /// Parity `lua_init_scripts` — one `@file` source (plain or
    /// `.gz`), with exact chunk names and error texts.
    fn run_script_file(&self, path: &str) -> Result<(), DpiError> {
        // parity lua_file_open_test: plain path, else path+".gz"
        let plain_ok = std::fs::metadata(path).is_ok();
        let fname = if plain_ok {
            path.to_string()
        } else {
            let gz_path = format!("{path}.gz");
            if std::fs::metadata(&gz_path).is_ok() {
                gz_path
            } else {
                // parity doZfile luaL_error (race after the upfront
                // test; the upfront test already covers the common case)
                return Err(self.script_error(
                    path,
                    LuaError::RuntimeError(format!(
                        "could not open lua file '{path}' or '{path}.gz'"
                    )),
                ));
            }
        };
        let bytes = match std::fs::read(&fname) {
            Ok(b) => b,
            Err(_) => {
                // parity doZfile: fopen(fname) failure
                return Err(self.script_error(
                    path,
                    LuaError::RuntimeError(format!("could not open lua file '{fname}'")),
                ));
            }
        };
        // parity: gzip detection is the is_gzip MAGIC probe on the
        // opened file (lua_file_open_test), regardless of the suffix
        let is_gz = crate::sources::looks_gzip(&bytes);
        let source: Vec<u8> = if is_gz {
            // parity z_readfile; MultiGzDecoder superset (divergence 14)
            use std::io::Read;
            let mut decoder = flate2::read::MultiGzDecoder::new(bytes.as_slice());
            let mut decoded = Vec::new();
            match decoder.read_to_end(&mut decoded) {
                Ok(_) => decoded,
                Err(_) => {
                    // parity "could not unzip lua file '%s'"
                    return Err(self.script_error(
                        path,
                        LuaError::RuntimeError(format!("could not unzip lua file '{fname}'")),
                    ));
                }
            }
        } else {
            bytes
        };
        // parity chunk names: gzip → bare fname (luaL_loadbuffer);
        // plain → "@fname" (luaL_dofile)
        let chunk_name = if is_gz {
            fname.clone()
        } else {
            format!("@{fname}")
        };
        if self.config.b_debug {
            // parity DLOG("LUA RUN FILE: %s\n", str+1)
            self.dlog(DlogLevel::Debug, false, &format!("LUA RUN FILE: {path}\n"));
        }
        let chunk = self.lua.load(source.as_slice()).set_name(chunk_name);
        match chunk.exec() {
            Ok(()) => Ok(()),
            Err(e) => Err(self.script_error(path, e)),
        }
    }

    /// Parity `lua_init_scripts` — one inline source
    /// (`luaL_dostring`; chunk name = the script text itself).
    fn run_script_inline(&self, raw: &str) -> Result<(), DpiError> {
        if self.config.b_debug {
            // parity: snprintf s[128] truncates to 127 chars
            let truncated: String = raw.chars().take(127).collect();
            self.dlog(
                DlogLevel::Debug,
                false,
                &format!("LUA RUN STR: {truncated}\n"),
            );
        }
        let chunk = self.lua.load(raw).set_name(raw.to_string());
        match chunk.exec() {
            Ok(()) => Ok(()),
            Err(e) => Err(self.script_error(raw, e)),
        }
    }

    /// Parity `lua_perror`: DLOG_ERR("LUA ERROR: %s\n") + typed
    /// error carrying the mlua source.
    ///
    /// mlua's `Function::call` installs an `error_traceback` message
    /// handler that appends "\nstack traceback:\n..." to runtime
    /// errors raised inside the chunk; the reference runs
    /// `lua_pcall(..., 0)` and logs the raw error object only
    /// (lua.c:4210 + `lua_perror` lua.c:4046-4054). Strip the
    /// appended traceback for parity (divergence note 21). Host
    /// errors arrive wrapped in `CallbackError { traceback, cause }`
    /// — the handler skips WrappedFailure payloads, so the cause
    /// carries the bare text; unwrap to it.
    fn script_error(&self, path: &str, e: LuaError) -> DpiError {
        let msg = bare_script_error_text(&e);
        self.dlog(DlogLevel::Error, true, &format!("LUA ERROR: {msg}\n"));
        let source = match &e {
            LuaError::RuntimeError(s) => LuaError::RuntimeError(strip_mlua_traceback(s)),
            other => other.clone(),
        };
        DpiError::LuaScript {
            path: path.to_string(),
            source,
        }
    }

    /// Parity `lua_desync_functions_exist`.
    fn check_desync_functions(&self, calls: &[LuaDesyncCall]) -> Result<(), DpiError> {
        let globals = self.lua.globals();
        for call in calls {
            let v: Value = globals.get(call.func.as_str()).unwrap_or(Value::Nil);
            if !matches!(v, Value::Function(_)) {
                // parity DLOG_ERR("desync function '%s' does not exist\n")
                self.dlog(
                    DlogLevel::Error,
                    true,
                    &format!("desync function '{}' does not exist\n", call.func),
                );
                return Err(DpiError::LuaFunctionMissing(call.func.clone()));
            }
        }
        Ok(())
    }

    /// Parity `lua_do_gc`: collect when `now_ms - last_gc >=
    /// interval` (interval 0 disables; `last_gc` starts at 0).
    /// Returns whether a collection happened. Packet-loop binding is
    /// slice 10e; gc errors are ignored (parity: the reference reads
    /// counts and never fails).
    pub fn maybe_gc(&mut self, now_ms: u64) -> bool {
        if self.config.gc_interval_ms == 0 {
            return false;
        }
        if now_ms.wrapping_sub(self.last_gc) >= self.config.gc_interval_ms {
            let kb1 = (self.lua.used_memory() / 1024) as i64;
            let _ = self.lua.gc_collect();
            let kb2 = (self.lua.used_memory() / 1024) as i64;
            // parity DLOG("\nLUA GARBAGE COLLECT: %dK => %dK\n", kb1, kb2)
            self.dlog(
                DlogLevel::Debug,
                false,
                &format!("\nLUA GARBAGE COLLECT: {kb1}K => {kb2}K\n"),
            );
            self.last_gc = now_ms;
            true
        } else {
            false
        }
    }
}

/// Prune a table to a whitelist of keys (parity `lua_sec_harden`
/// intent, whitelist form — divergence 16).
fn prune_table(table: &Table, keep: &[&str]) -> LuaResult<()> {
    // collect keys first: pairs() is a lazy iterator, mutating during
    // iteration is not safe
    let keys: Vec<LuaString> = table
        .pairs::<LuaString, Value>()
        .filter_map(|r| r.ok())
        .map(|(k, _)| k)
        .collect();
    for k in keys {
        let key = k.to_str()?.to_string();
        if !keep.contains(&key.as_str()) {
            table.raw_set(k, Value::Nil)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// host function implementations
// ---------------------------------------------------------------------------

fn bitnot_impl(args: Variadic<Value>, name: &str, max: i64) -> LuaResult<Value> {
    check_argc(name, args.len(), 1)?;
    let v = as_integer(&args[0])?;
    check_bit_range(v, max)?;
    // parity lua_bitnotx: ~(uint64_t)v & max (explicit parens: `as`
    // binds tighter than `&`)
    Ok(Value::Integer(((!(v as u64)) & (max as u64)) as i64))
}

fn bitlshift_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("bitlshift", args.len(), 2)?;
    let v = as_integer(&args[0])?;
    let shift = as_integer(&args[1])?;
    check_bit_range(v, BIT_MASK_48)?;
    if !(0..=48).contains(&shift) {
        return Err(out_of_range());
    }
    let u = v as u64 & (BIT_MASK_48 as u64);
    Ok(Value::Integer(((u << shift) & (BIT_MASK_48 as u64)) as i64))
}

fn bitrshift_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("bitrshift", args.len(), 2)?;
    let v = as_integer(&args[0])?;
    let shift = as_integer(&args[1])?;
    check_bit_range(v, BIT_MASK_48)?;
    if !(0..=48).contains(&shift) {
        return Err(out_of_range());
    }
    let u = v as u64 & (BIT_MASK_48 as u64);
    Ok(Value::Integer((u >> shift) as i64))
}

fn bitand_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc_range("bitand", args.len(), 2, 100)?;
    // parity: sum starts at MASK; negative v sign-extends but the
    // upper bits are masked by the start value
    let mut sum: u64 = BIT_MASK_48 as u64;
    for v in args.iter() {
        let v = as_integer(v)?;
        check_bit_range(v, BIT_MASK_48)?;
        sum &= v as u64;
    }
    Ok(Value::Integer(sum as i64))
}

fn bitor_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc_range("bitor", args.len(), 1, 100)?;
    let mut sum: u64 = 0;
    for v in args.iter() {
        let v = as_integer(v)?;
        check_bit_range(v, BIT_MASK_48)?;
        sum |= (v & BIT_MASK_48) as u64;
    }
    Ok(Value::Integer(sum as i64))
}

fn bitxor_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc_range("bitxor", args.len(), 1, 100)?;
    let mut sum: u64 = 0;
    for v in args.iter() {
        let v = as_integer(v)?;
        check_bit_range(v, BIT_MASK_48)?;
        sum ^= (v & BIT_MASK_48) as u64;
    }
    Ok(Value::Integer(sum as i64))
}

fn bitget_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("bitget", args.len(), 3)?;
    let iwhat = as_integer(&args[0])?;
    check_bit_range(iwhat, BIT_MASK_48)?;
    let from = as_integer(&args[1])?;
    let to = as_integer(&args[2])?;
    if from < 0 || to < 0 || from > to || from > 47 || to > 47 {
        return Err(bit_range_invalid());
    }
    let what = iwhat as u64;
    let mask = !((!0u64) << (to - from + 1));
    Ok(Value::Integer(((what >> from) & mask) as i64))
}

fn bitset_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("bitset", args.len(), 4)?;
    // parity error precedence: what range → set range → bit range
    let iwhat = as_integer(&args[0])?;
    check_bit_range(iwhat, BIT_MASK_48)?;
    let from = as_integer(&args[1])?;
    let to = as_integer(&args[2])?;
    let iset = as_integer(&args[3])?;
    check_bit_range(iset, BIT_MASK_48)?;
    if from < 0 || to < 0 || from > to || from > 47 || to > 47 {
        return Err(bit_range_invalid());
    }
    let mut what = iwhat as u64;
    let mask = !((!0u64) << (to - from + 1));
    let set = ((iset as u64) & mask) << from;
    let mask_shifted = mask << from;
    what = what & !mask_shifted | set;
    Ok(Value::Integer(what as i64))
}

fn u_read_fn(args: Variadic<Value>, name: &str, size: usize) -> LuaResult<Value> {
    check_argc_range(name, args.len(), 1, 2)?;
    let data = as_strict_bytes(&args[0])?;
    // parity: offset = (argc>=2 && type != nil) ? checkinteger(arg2)-1 : 0
    // (checked_sub: i64::MIN-1 wraps in C; both land on "out of range")
    let offset = if args.len() >= 2 && !matches!(args[1], Value::Nil) {
        as_integer(&args[1])?
            .checked_sub(1)
            .ok_or_else(out_of_range)?
    } else {
        0
    };
    if offset < 0 || (offset as usize) + size > data.len() {
        return Err(out_of_range());
    }
    let mut val: u64 = 0;
    for i in 0..size {
        val = (val << 8) | data[offset as usize + i] as u64;
    }
    Ok(Value::Integer(val as i64))
}

fn uadd_fn(args: Variadic<Value>, name: &str, max: i64) -> LuaResult<Value> {
    check_argc_range(name, args.len(), 1, 100)?;
    let mut sum: u64 = 0;
    for v in args.iter() {
        let v = as_integer(v)?;
        check_bit_range(v, max)?;
        sum = sum.wrapping_add(v as u64);
    }
    Ok(Value::Integer((sum & (max as u64)) as i64))
}

fn bu_write_fn(lua: &Lua, args: Variadic<Value>, name: &str, size: usize) -> LuaResult<Value> {
    check_argc(name, args.len(), 1)?;
    let max = match size {
        1 => 0xFFi64,
        2 => 0xFFFF,
        3 => 0xFFFFFF,
        4 => 0xFFFFFFFF,
        _ => BIT_MASK_48,
    };
    let i = as_integer(&args[0])?;
    check_bit_range(i, max)?;
    let mut bytes = [0u8; 6];
    let mut val = (i as u64) & ((1u64 << (size * 8)) - 1);
    for idx in (0..size).rev() {
        bytes[idx] = (val & 0xFF) as u8;
        val >>= 8;
    }
    Ok(Value::String(lua.create_string(&bytes[..size])?))
}

fn swap16_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("swap16", args.len(), 1)?;
    let i = as_integer(&args[0])?;
    check_bit_range(i, 0xFFFF)?;
    let u = i as u16; // wrapping cast (parity (uint16_t)i)
    // parity: bswap16 returns uint16_t, widened (zero-extended) to
    // the pushed integer — NOT sign-extended
    Ok(Value::Integer(((u >> 8) | ((u & 0xFF) << 8)) as i64))
}

fn swap24_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("swap24", args.len(), 1)?;
    let i = as_integer(&args[0])?;
    check_bit_range(i, 0xFFFFFF)?;
    let u = i as u32; // wrapping cast
    // parity bswap24: (u >> 16) & 0xFF | u & 0xFF00 | (u << 16) & 0xFF0000
    // (C uint32 shift wraps; wrapping_shl keeps debug builds honest)
    let r = ((u >> 16) & 0xFF) | (u & 0xFF00) | ((u.wrapping_shl(16)) & 0xFF0000);
    Ok(Value::Integer(r as i64))
}

fn swap32_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("swap32", args.len(), 1)?;
    let i = as_integer(&args[0])?;
    check_bit_range(i, 0xFFFFFFFF)?;
    let u = i as u32; // wrapping cast
    Ok(Value::Integer(u.swap_bytes() as i64))
}

fn swap48_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("swap48", args.len(), 1)?;
    let i = as_integer(&args[0])?;
    check_bit_range(i, BIT_MASK_48)?;
    let u = i as u64; // wrapping cast
    // parity bswap48 (helpers.c:382-385): reverse the low 6 bytes.
    // Result byte k (bits 8k..8k+7) = the ORIGINAL byte at bits
    // 40-8k..47-8k+7, i.e. b[2+k] from the BE view; assembled big-
    // endian the result is [0, 0, b7, b6, b5, b4, b3, b2].
    let b = u.to_be_bytes(); // b[0] = bits 56-63 ... b[7] = bits 0-7
    Ok(Value::Integer(
        u64::from_be_bytes([0, 0, b[7], b[6], b[5], b[4], b[3], b[2]]) as i64,
    ))
}

fn divint_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("divint", args.len(), 2)?;
    let v1 = as_integer(&args[0])?;
    let v2 = as_integer(&args[1])?;
    if v2 == 0 {
        return Ok(Value::Nil);
    }
    // parity C truncation; i64::MIN / -1 is UB in C — typed error here
    match v1.checked_div(v2) {
        Some(q) => Ok(Value::Integer(q)),
        None => Err(out_of_range()),
    }
}

enum BrandomKind {
    Bytes,
    Az,
    Az09,
}

fn brandom_fn(
    lua: &Lua,
    args: Variadic<Value>,
    name: &str,
    rng: Arc<Mutex<Rng>>,
    kind: BrandomKind,
) -> LuaResult<Value> {
    check_argc(name, args.len(), 1)?;
    let len = as_integer(&args[0])?;
    if len < 0 {
        return Err(LuaError::RuntimeError("brandom: invalid arg".to_string()));
    }
    let len = usize::try_from(len)
        .map_err(|_| LuaError::RuntimeError("brandom: invalid arg".to_string()))?;
    // poisoning requires a panic while holding the lock; the body
    // below is allocation-only, so an explicit panic is honest
    let mut rng = rng.lock().expect("rng mutex poisoned");
    let bytes = match kind {
        BrandomKind::Bytes => rng.fill_bytes(len),
        BrandomKind::Az => rng.fill_az(len),
        BrandomKind::Az09 => rng.fill_az09(len),
    };
    Ok(Value::String(lua.create_string(bytes)?))
}

fn parse_hex_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("parse_hex", args.len(), 1)?;
    let hex = as_strict_bytes(&args[0])?;
    if hex.len() % 2 != 0 {
        return Ok(Value::Nil);
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut pair = [0u8; 2];
    for chunk in hex.chunks(2) {
        pair.copy_from_slice(chunk);
        let s = String::from_utf8_lossy(&pair);
        match parse_hex_str(&s) {
            Some(b) => out.push(b),
            None => return Ok(Value::Nil),
        }
    }
    Ok(Value::String(lua.create_string(out)?))
}

/// Parity `parse_hex_digit` (helpers.c:389-391): hex digits only.
fn parse_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_str(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.len() != 2 {
        return None;
    }
    let h = parse_hex_digit(b[0])?;
    let l = parse_hex_digit(b[1])?;
    Some((h << 4) | l)
}

enum Bop {
    Xor,
    Or,
    And,
}

fn bop_fn(lua: &Lua, args: Variadic<Value>, name: &str, op: Bop) -> LuaResult<Value> {
    check_argc(name, args.len(), 2)?;
    let d1 = as_strict_bytes(&args[0])?;
    let d2 = as_strict_bytes(&args[1])?;
    if d1.len() != d2.len() {
        // parity: trailing \n included
        return Err(LuaError::RuntimeError(
            "string lengths must be the same\n".to_string(),
        ));
    }
    let out: Vec<u8> = d1
        .iter()
        .zip(d2.iter())
        .map(|(a, b)| match op {
            Bop::Xor => a ^ b,
            Bop::Or => a | b,
            Bop::And => a & b,
        })
        .collect();
    Ok(Value::String(lua.create_string(out)?))
}

fn ntop_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("ntop", args.len(), 1)?;
    let b = as_strict_bytes(&args[0])?;
    match b.len() {
        4 => Ok(Value::String(lua.create_string(ntop_v4(&b))?)),
        16 => Ok(Value::String(lua.create_string(ntop_v6(&b))?)),
        _ => Ok(Value::Nil),
    }
}

fn pton_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("pton", args.len(), 1)?;
    let bytes = as_strict_bytes(&args[0])?;
    let s = String::from_utf8_lossy(&bytes);
    if let Some(v4) = pton_v4(&s) {
        return Ok(Value::String(lua.create_string(v4)?));
    }
    if let Some(v6) = pton_v6(&s) {
        return Ok(Value::String(lua.create_string(v6)?));
    }
    Ok(Value::Nil)
}

/// Parity `luacall_uname` (lua.c:805-824) with the compat shim
/// (divergence 18): sysname "CYGWIN" (the reference Windows build
/// reports exactly that), nodename = COMPUTERNAME (Cygwin uname
/// reports the host name), release/version/machine honest values.
fn uname_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("uname", args.len(), 0)?;
    let tbl = lua.create_table()?;
    tbl.set("sysname", "CYGWIN")?;
    tbl.set(
        "nodename",
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".to_string()),
    )?;
    tbl.set("release", env!("CARGO_PKG_VERSION"))?;
    tbl.set("version", "windows")?;
    tbl.set("machine", std::env::consts::ARCH)?;
    Ok(Value::Table(tbl))
}

fn clock_gettime_fn(args: Variadic<Value>) -> LuaResult<MultiValue> {
    check_argc("clock_gettime", args.len(), 0)?;
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => Ok(MultiValue::from_vec(vec![
            Value::Integer(d.as_secs() as i64),
            Value::Integer(d.subsec_nanos() as i64),
        ])),
        // parity: clock_gettime failure → (nil, nil)
        Err(_) => Ok(MultiValue::from_vec(vec![Value::Nil, Value::Nil])),
    }
}

fn clock_getfloattime_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("clock_getfloattime", args.len(), 0)?;
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => Ok(Value::Number(
            d.as_secs() as f64 + f64::from(d.subsec_nanos()) / 1e9,
        )),
        Err(_) => Ok(Value::Nil),
    }
}

fn getpid_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("getpid", args.len(), 0)?;
    Ok(Value::Integer(std::process::id() as i64))
}

fn gettid_fn(args: Variadic<Value>) -> LuaResult<Value> {
    check_argc("gettid", args.len(), 0)?;
    Ok(Value::Integer(current_tid() as i64))
}

// -- zstream host functions --

fn zstream_arg(lua: &Lua, args: &Variadic<Value>, idx: usize) -> LuaResult<AnyUserData> {
    let val = args
        .get(idx)
        .cloned()
        .ok_or_else(|| LuaError::RuntimeError("userdata expected".to_string()))?;
    // parity luaL_checkudata: a non-userdata argument raises here
    AnyUserData::from_lua(val, lua)
}

fn gunzip_init_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc_range("gunzip_init", args.len(), 0, 1)?;
    // parity: windowBits = (argc>=1 && !nil) ? checkinteger : 47
    let wb = match args.first() {
        None | Some(Value::Nil) => None,
        Some(v) => Some(as_integer(v)?),
    };
    match InflateEngine::new(wb) {
        Some(engine) => Ok(Value::UserData(
            lua.create_userdata(Zstream::new_inflate(engine))?,
        )),
        // parity: init failure pushes nil (NOT a lua error)
        None => Ok(Value::Nil),
    }
}

fn gunzip_end_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<()> {
    check_argc("gunzip_end", args.len(), 1)?;
    let ud = zstream_arg(lua, &args, 0)?;
    let mut zs = ud.borrow_mut::<Zstream>()?;
    if !zs.valid {
        return Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        ));
    }
    if !zs.is_inflate() {
        return Err(LuaError::RuntimeError(
            "gzip stream role mismatch".to_string(),
        ));
    }
    zs.end();
    Ok(())
}

fn gunzip_inflate_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<MultiValue> {
    check_argc_range("gunzip_inflate", args.len(), 2, 3)?;
    // parity lua_uzs order: validity + role BEFORE argument parsing
    let ud = zstream_arg(lua, &args, 0)?;
    let mut zs = ud.borrow_mut::<Zstream>()?;
    if !zs.valid {
        return Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        ));
    }
    if !zs.is_inflate() {
        return Err(LuaError::RuntimeError(
            "gzip stream role mismatch".to_string(),
        ));
    }
    // parity: luaL_checklstring on arg 2 (numbers coerce)
    let data = as_coerced_bytes(&args[1])?;
    // parity: argc>=3 → luaL_checkinteger (NO nil tolerance)
    let expected = if args.len() >= 3 {
        Some(usize::try_from(as_integer(&args[2])?).map_err(|_| out_of_range())?)
    } else {
        None
    };
    match &mut zs.engine {
        Some(ZEngine::Inflate(eng)) => match eng.inflate(&data, expected) {
            Ok((out, eof)) => Ok(MultiValue::from_vec(vec![
                Value::String(lua.create_string(out)?),
                Value::Boolean(eof),
            ])),
            // parity zerr: (nil, nil)
            Err(_) => Ok(MultiValue::from_vec(vec![Value::Nil, Value::Nil])),
        },
        // total fallback: the role check above guarantees the engine
        // variant; None would mean an ended stream (unreachable here)
        _ => Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        )),
    }
}

fn gzip_init_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    check_argc_range("gzip_init", args.len(), 0, 3)?;
    // parity: nil-tolerant defaults wb=31, level=9, memlevel=8
    let opt = |i: usize| -> LuaResult<Option<i64>> {
        match args.get(i) {
            None | Some(Value::Nil) => Ok(None),
            Some(v) => Ok(Some(as_integer(v)?)),
        }
    };
    let wb = opt(0)?;
    let level = opt(1)?;
    let memlevel = opt(2)?;
    match DeflateEngine::new(wb, level, memlevel) {
        Some(engine) => Ok(Value::UserData(
            lua.create_userdata(Zstream::new_deflate(engine))?,
        )),
        None => Ok(Value::Nil),
    }
}

fn gzip_end_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<()> {
    check_argc("gzip_end", args.len(), 1)?;
    let ud = zstream_arg(lua, &args, 0)?;
    let mut zs = ud.borrow_mut::<Zstream>()?;
    if !zs.valid {
        return Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        ));
    }
    if zs.is_inflate() {
        return Err(LuaError::RuntimeError(
            "gzip stream role mismatch".to_string(),
        ));
    }
    zs.end();
    Ok(())
}

fn gzip_deflate_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<MultiValue> {
    check_argc_range("gzip_deflate", args.len(), 1, 3)?;
    // parity lua_uzs order: validity + role BEFORE argument parsing
    let ud = zstream_arg(lua, &args, 0)?;
    let mut zs = ud.borrow_mut::<Zstream>()?;
    if !zs.valid {
        return Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        ));
    }
    if zs.is_inflate() {
        return Err(LuaError::RuntimeError(
            "gzip stream role mismatch".to_string(),
        ));
    }
    // parity: data = (argc>=2 && !nil) ? checklstring : none
    let data = match args.get(1) {
        None | Some(Value::Nil) => None,
        Some(v) => Some(as_coerced_bytes(v)?),
    };
    // parity: argc>=3 → luaL_checkinteger (NO nil tolerance)
    let expected = if args.len() >= 3 {
        Some(usize::try_from(as_integer(&args[2])?).map_err(|_| out_of_range())?)
    } else {
        None
    };
    match &mut zs.engine {
        Some(ZEngine::Deflate(eng)) => match eng.deflate(data.as_deref(), expected) {
            Ok((out, eof)) => Ok(MultiValue::from_vec(vec![
                Value::String(lua.create_string(out)?),
                Value::Boolean(eof),
            ])),
            Err(_) => Ok(MultiValue::from_vec(vec![Value::Nil, Value::Nil])),
        },
        // total fallback: the role check above guarantees the engine
        // variant; None would mean an ended stream (unreachable here)
        _ => Err(LuaError::RuntimeError(
            "gzip stream is not valid".to_string(),
        )),
    }
}

// -- stat --

fn stat_fn(
    lua: &Lua,
    args: Variadic<Value>,
    writable_dir: Option<PathBuf>,
) -> LuaResult<MultiValue> {
    check_argc("stat", args.len(), 1)?;
    // parity: luaL_checkstring (coerces numbers)
    let raw = as_coerced_bytes(&args[0])?;
    let raw_str = String::from_utf8_lossy(&raw).into_owned();
    // confinement: sandbox violation raises (io.open-guard parity)
    let path = resolve_guarded(&raw_str, writable_dir.as_deref())
        .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
    match std::fs::metadata(&path) {
        Err(e) => {
            // parity: (nil, strerror(errno), errno)
            let code = e.raw_os_error().unwrap_or(-1) as i64;
            Ok(MultiValue::from_vec(vec![
                Value::Nil,
                Value::String(lua.create_string(e.to_string())?),
                Value::Integer(code),
            ]))
        }
        Ok(md) => {
            let ftype = if md.is_file() {
                "file"
            } else if md.is_dir() {
                "dir"
            } else {
                "unknown"
            };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as f64 + f64::from(d.subsec_nanos()) / 1e9)
                .unwrap_or(0.0);
            let tbl = lua.create_table()?;
            // dev/inode: 0 — no portable std API (divergence note)
            tbl.set("dev", 0i64)?;
            tbl.set("inode", 0i64)?;
            tbl.set("size", md.len() as i64)?;
            tbl.set("mtime", mtime)?;
            tbl.set("type", ftype)?;
            Ok(MultiValue::from_vec(vec![Value::Table(tbl)]))
        }
    }
}

// -- time --

fn xtime_fn(lua: &Lua, args: Variadic<Value>, name: &str, offset: i64) -> LuaResult<Value> {
    check_argc(name, args.len(), 1)?;
    let unixtime = as_integer(&args[0])?;
    // parity: timefunc failure → nil; our arithmetic is total
    let t = tm_from_unix(unixtime, offset);
    tm_to_lua(lua, &t, offset)
}

fn timex_fn(
    _lua: &Lua,
    args: Variadic<Value>,
    name: &str,
    offset: i64,
    local: bool,
) -> LuaResult<Value> {
    check_argc(name, args.len(), 1)?;
    let t = extract_tm(&args[0])?;
    tm_to_unix(&t, offset, local)
}

#[cfg(test)]
mod tests;
