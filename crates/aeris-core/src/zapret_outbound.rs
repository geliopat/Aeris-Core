//! ZAPRET-outbound bridge (10g-2, decision D-g1): the core→dpi edge —
//! the engine assembly from the D-55 `zapret:` schema, the RawSink
//! implementation (verdict → injection), the engine loop and the
//! DlogSink→log binding (D2).
//!
//! Architecture (ARCHITECTURE:53; D-31; D-g2/D-g3):
//! - ZAPRET is a FULL core outbound — the «dialer + packet processing»
//!   pipeline. The bridge owns the PACKET plane (the engine loop over
//!   an injected transport); the dialer leg rides the payload pipeline
//!   (`tun_pipeline` — the `RouteOutcome::Zapret` branch, direct-dial
//!   is a separate slice).
//! - DIRECT-only by default (D-g3/D-06): the bridge never modifies the
//!   proxy transport; the ZAPRET target dials directly, the DPI
//!   desynchronizes the connection's packets.
//! - The concrete WinDivert adapter (the FFI edge, the loop
//!   protection, the VPN-transport/service-traffic exclusions, the
//!   WFP/TUN coordination) lands in 10g-3; THIS module stays FFI-free
//!   over an injected [`PacketTransport`] seam (D-g2a) — the tests
//!   drive mocks (D-54 determinism).
//!
//! Design decisions (subunit-local numbering; the journal «10g-2»
//! CLOSED entry records them):
//!
//! D-g2a — TRANSPORT SEAM: [`PacketTransport`] (recv/send) +
//! [`PacketMeta`] (the length + the ifin/ifout interface spelling).
//! The bridge owns the transport handle behind
//! `Rc<RefCell<dyn PacketTransport>>` (the single-threaded Rc
//! discipline, the `TimerClock` precedent); the injection sink clones
//! the handle (the `LuaRuntime` raw-sink holder pattern). The loop
//! holds NO transport borrow across processing (the sink re-borrows
//! at send time).
//!
//! D-g2b — TOKEN COMPOSITION: the `strategies[].args` token lists are
//! CONCATENATED in declaration order into ONE stream parsed by a
//! single [`StrategySet::from_tokens`] pass (the 10a grammar): getopt
//! parity (last-wins per option), ONE `no_action` default profile,
//! natural profile numbering. The error path bisects per strategy for
//! attribution (the grammar is context-free per token). Parity note:
//! the `@file`/`$file` FIRST-token mode belongs to the whole stream
//! (parity the argv[1] check) — a first-position config-file reference
//! REPLACES the concatenated stream (the remaining tokens are ignored
//! by the grammar, parity `argv[1]`). The schema
//! `engine.ctrack-timeouts` is the OPERATOR surface and WINS over
//! strategy tokens (applied after the parse — a documented divergence
//! from pure last-wins: explicit operator config outranks imported
//! strategy content).
//!
//! D-g2c — LIST RESOLUTION: the schema `lists` references are FILE
//! paths (the D-55 example shape; inline content flows through the
//! strategy tokens — the profile collections). Registration rides the
//! 10b [`ListRegistry`]: include/exclude → hostlists
//! (`Origin::User`), auto → hostlists with the autolist flag
//! (`Origin::Auto` — parity `HostlistCheck_` EXCEMPT-as-exclusion);
//! per-profile collections resolve the same way (hostlist kind for
//! the hl collections, ipset kind for the ips collections). The
//! per-profile [`ProfileLists`] COMBINE the profile's own resolved
//! lists with the schema lists (the profile's own first —
//! registration order); the within-collection duplicate rejection
//! rides [`add_to_collection`] (parity: one file cannot appear twice
//! within ONE collection). An inline ipset's bad tokens skip with
//! collected diagnostics (parity `DLOG_ERR` + continue).
//!
//! D-g2d — ENGINE LOOP STEP: [`ZapretEngine::engine_step`] mirrors the
//! nfqws.c:549-615 packet loop ORDER: `maybe_gc` (parity lua_do_gc
//! :579) → the list reload (parity ReloadCheck :580 — a failed reload
//! logs + continues, the parity `bres` accumulation; the lists stay
//! as loaded) → `TimerPoolRun` (:599-606 — the product `next_due_ms`
//! drives the recv-slicing discipline, which is the transport
//! adapter's, 10g-3) → the bQuit shield check (:551/:565/:576) → ONE
//! packet (recv → process → verdict). The runtime composition drives
//! the step grid (the tick discipline, D-g5); the engine reads its
//! OWN injected clock (`TimerClock` — ms boot epoch) for the gc/timer
//! points (one clock source, no parameter drift).
//!
//! D-g2e — VERDICT PATH (10g-3а amendment — D-g17): `VERDICT_MASK`
//! action dispatch — PASS (without NOCSUM) → the csum-fix wrapper
//! fixes the L4 checksum IN the original buffer (pipeline note 5 /
//! darkmagic.c:2424-2480: the OS can hand a wrong checksum to the
//! queue) → RE-INJECT; PASS+NOCSUM → re-inject the original
//! (unreachable on the Windows surface — pipeline note 5); MODIFY →
//! re-inject the reconstruction as-is (it produces correct
//! checksums — note 5); DROP → drop. The re-injection round-trips
//! the RECEIVED capture address byte-exact (parity nfqws.c:1037/
//! :1042 — `windivert_send(packet, len, wa+n)`; the seam method
//! [`PacketTransport::reinject`] ties to the last recv). An
//! undissectable packet (the pipeline family gate passes it through)
//! re-injects by the capture address too — the reference re-injects
//! regardless of dissectability (the 10g-2 «undeliverable» anomaly
//! path is RESOLVED by D-g17: the address comes from the capture,
//! never from the dissect). A re-injection failure is HONEST (logged
//! via the DlogSink, counted; the loop continues).
//! `fwmark`/`ifout` are NOT transcribed on the send: the Windows
//! surface carries the parity constants (fwmark =
//! `DPI_DESYNC_FWMARK_DEFAULT` = 0; the reference `#else` branch).
//!
//! D-g2f — DLOG SINK BINDING (D2): [`CoreLogSink`] maps
//! `DlogLevel::Error` → `log::Level::Error`, `DlogLevel::Debug` →
//! `log::Level::Debug`; the channel's level filter governs delivery
//! (the `DLOG_CONDUP` intent is covered by the Debug mapping —
//! `condup` itself is NOT transcribed, a documented divergence). The
//! trailing newline is stripped (the channel stores line-oriented
//! records; the DlogSink contract delivers pre-formatted parity
//! strings).
//!
//! D-g2g — CLOCKS INJECTED AT BUILD (the D-54 discipline): the timer
//! clock (ms boot — `timer_set`/gc/`timer::run`), the conntrack clock
//! (SECONDS — the pool-time unit, NOT the ms timer clock), the wall
//! clock (`SystemTime` — the fail-pool expiry model). The production
//! composition supplies the real sources (the boottime equivalent);
//! this module invents NO FFI clock.
//!
//! Deferred to the runtime family (10g-3/11, recorded): the
//! `--version`/`--nlm-list` request flags stay inert in the engine
//! build (the reference exits/acts during parsing — the composition
//! layer owns them); AUD-T5-11 wired `--dry-run` (the validation
//! short-cycle rides the composition — zapret_runtime) and
//! `--chdir` (the effect rides the build below — BEFORE ANY file
//! resolution). The blob CONTENT loading is wired
//! (10g-6в: the user specs load into the defaults collection —
//! [`ZapretError::Blob`] carries the typed source failure).
//!
//! Performance note: the per-packet context assembly builds the
//! profile-entry vectors + the applist reference layers (small N —
//! the profile count); the measurement axis is the stage-10 MIPS
//! option (TBD №5, owner's call).

use std::cell::RefCell;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::SystemTime;

use aeris_config::ConfigDocument;
use aeris_dpi::applist::ApplistRegistry;
use aeris_dpi::args::{Chdir, EngineArgs, StrategySet};
use aeris_dpi::auto::HostFailPool;
use aeris_dpi::blobs::BlobCollection;
use aeris_dpi::capture::CaptureParams;
use aeris_dpi::checksum::{
    icmp_fix_checksum, tcp4_fix_checksum, tcp6_fix_checksum, udp4_fix_checksum, udp6_fix_checksum,
};
use aeris_dpi::conntrack::ConntrackClock;
use aeris_dpi::desync::{
    AutoHostlistOutcome, L3PROTO_ICMP, L3PROTO_ICMPV6, L3PROTO_TCP, L3PROTO_UDP, PlayParams,
    ProfileEntry, ProfileLists, PrologParams, VERDICT_DROP, VERDICT_MASK, VERDICT_MODIFY,
    VERDICT_NOCSUM, VERDICT_PASS,
};
use aeris_dpi::desync_lua::LuaDesyncBackend;
use aeris_dpi::dissect::{Dissect, Family, IpAddrView};
use aeris_dpi::error::DpiError;
use aeris_dpi::ipcache::IpCache;
use aeris_dpi::lists::ListSource;
use aeris_dpi::lua_runtime::{DlogLevel, DlogSink, LuaRuntime, LuaRuntimeConfig};
use aeris_dpi::packet_queue::RawSink;
use aeris_dpi::pipeline::{PipelineCtx, dpi_desync_packet};
use aeris_dpi::profile::DesyncProfile;
use aeris_dpi::sources::{
    ListKind, ListRegistry, Origin, RegisteredList, SharedListFile, add_to_collection,
    register_auto_hostlist,
};
use aeris_dpi::timer::{self, TimerClock};
use serde_json::{Map, Value};

/// The receive buffer bound (the WinDivert MTU_MAX class — 40 +
/// 0xFFFF, the largest capturable packet; the bridge stays FFI-free,
/// the bound mirrors the transport's max frame).
const RECV_BUF: usize = 40 + 0xFFFF;
/// The modify buffer bound (parity RECONSTRUCT_MAX_SIZE, params.h:49
/// — 65536; the reconstruction contract: `modlen <= mod_buf.len()`).
const MOD_BUF: usize = 65_536;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// The bridge error surface (fail-closed; diagnostics carry field
/// paths / strategy ids / token text only — token text is
/// operator-declared config, never a runtime secret).
#[derive(Debug)]
pub enum ZapretError {
    /// A `zapret:` section value failed the semantic mapping (the
    /// structural gate validates the shape; the mapping is fail-closed
    /// ON ITS OWN — the tun_command precedent — and carries the field
    /// path only, never the value).
    Config {
        /// The YAML field path (e.g. `zapret.strategies[0].id`).
        path: String,
    },
    /// A strategy token failed the 10a grammar (attribution: the
    /// strategy id + the source error; `#stream` when no single
    /// strategy owns the failure standalone).
    StrategyTokens {
        /// The strategy id (or `#stream`).
        strategy: String,
        /// The source grammar error.
        source: DpiError,
    },
    /// A `--blob` spec failed to load (the typed source error — the
    /// path diagnostics only; parity `load_blob_to_collection`
    /// failures: unreadable file / offset bound / hex literal /
    /// duplicate name against the defaults).
    Blob(DpiError),
    /// A list source failed to load (the typed source error — path
    /// diagnostics only).
    List(DpiError),
    /// An applist spec failed to load (the typed error).
    Applist(DpiError),
    /// The Lua init failed (the typed error; the runtime is discarded
    /// — parity `lua_shutdown`).
    Lua(DpiError),
    /// The Lua runtime failed to CONSTRUCT (mlua-level — OOM-only per
    /// the runtime contract; the text rides for diagnostics).
    Runtime(String),
    /// AUD-T5-11: the `--chdir` effect failed at the composition
    /// chain (the reference changes dir at parse time — before ANY
    /// file resolution; Aeris defers the side effect to the runtime,
    /// lib.rs divergence note 6 — so the build applies it HERE). The
    /// text carries the honest diagnostic: the unresolved `EXEDIR`
    /// fallback ([`DpiError::ChdirUnknown`]) or the refused directory
    /// change (the OS error text). The directory path rides — it is
    /// operator-declared config, never a runtime secret.
    Chdir(String),
}

impl fmt::Display for ZapretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config { path } => write!(f, "zapret config: invalid value at {path}"),
            Self::StrategyTokens { strategy, source } => {
                write!(f, "strategy '{strategy}': {source}")
            }
            Self::Blob(err) => write!(f, "blob: {err}"),
            Self::List(err) => write!(f, "list source: {err}"),
            Self::Applist(err) => write!(f, "applist: {err}"),
            Self::Lua(err) => write!(f, "lua init: {err}"),
            Self::Runtime(text) => write!(f, "lua runtime: {text}"),
            // The text is already self-describing (the parity
            // "chdir: directory unknown" or "chdir <dir>: <OS text>").
            Self::Chdir(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for ZapretError {}

/// AUD-T5-11: the `--chdir` resolution core (PURE — the env read
/// only; the process-wide CWD change rides the build below). Parity:
/// the reference resolves the `EXEDIR` fallback during parsing (Aeris
/// defers it to the runtime — lib.rs divergence note 6); an
/// unresolved fallback is [`DpiError::ChdirUnknown`] ("chdir:
/// directory unknown").
fn resolve_chdir(chdir: &Chdir) -> Result<PathBuf, DpiError> {
    match chdir {
        Chdir::Value(dir) => Ok(PathBuf::from(dir)),
        Chdir::FromEnv => std::env::var_os("EXEDIR")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .ok_or(DpiError::ChdirUnknown),
    }
}

// ---------------------------------------------------------------------------
// the DlogSink binding (D2 — D-g2f)
// ---------------------------------------------------------------------------

/// Map a DPI log level onto the core channel level (pure — the
/// testable core of the binding).
fn map_dlog_level(level: DlogLevel) -> crate::log::Level {
    match level {
        DlogLevel::Debug => crate::log::Level::Debug,
        DlogLevel::Error => crate::log::Level::Error,
    }
}

/// The DlogSink binding (D2): the engine's log lines ride the core
/// log channel. The level mapping lives in [`map_dlog_level`]; the
/// trailing newline is stripped (the channel stores line-oriented
/// records). The channel global governs delivery — the sink stays
/// stateless (`Send + Sync + 'static` trivially).
#[derive(Clone, Copy, Debug, Default)]
pub struct CoreLogSink;

impl CoreLogSink {
    /// A new sink (stateless).
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DlogSink for CoreLogSink {
    fn log(&self, level: DlogLevel, _condup: bool, msg: &str) {
        crate::log::log(map_dlog_level(level), msg.trim_end_matches(['\n', '\r']));
    }
}

// ---------------------------------------------------------------------------
// the semantic settings layer (D-55)
// ---------------------------------------------------------------------------

/// The ZAPRET-outbound processing scope (D-55 `mode`). The axis is
/// CONSUMED at the engine build (AUD-T5-02 — D-74 п.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZapretMode {
    /// Process DIRECT-marked flows by default (the D-06 default).
    /// The composition consequence (D-74 п.1): NO list-source
    /// requirement — the DIRECT-flow scope rides the packet-plane
    /// composition (the VPN-transport boundary stays fixed).
    #[default]
    DirectOnly,
    /// Process the list-matching traffic. The capture surface is
    /// determined by the declared lists (include/exclude/auto).
    /// The composition consequence (D-74 п.1): the declared scope
    /// needs a source — an all-empty list surface refuses the build
    /// (fail-closed `zapret.lists`).
    ListBased,
}

/// The strategy application mode (D-55 `strategy-mode`). The axis is
/// CONSUMED at the engine build (AUD-T5-02 — D-74 п.2-3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StrategyMode {
    /// Apply compatible strategies to the list-matching traffic only.
    /// The composition consequence (D-74 п.2): the schema include/auto
    /// lists compose as the restriction surface (the D-g14 list
    /// gating restricts the application); exclude stays
    /// exclusion-first (DPI-03).
    #[default]
    StrictSplit,
    /// Apply a strategy on its hijacked ports WITHOUT cancelling the
    /// VPN-transport boundary (DIRECT-NO-ZAPRET, REJECT, Kill Switch).
    /// The composition consequence (D-74 п.3): the schema include/auto
    /// surfaces do NOT restrict the application (they stay
    /// uncomposed AND unresolved — the hijacked ports govern); the
    /// exclude surface IS a boundary and composes.
    FullBypass,
}

/// One declared strategy (the D-55 `strategies[]` record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZapretStrategy {
    /// The strategy id (the namespace; provenance metadata).
    pub id: String,
    /// The provenance source (DPI-02 — imported checked strategies).
    pub source: Option<String>,
    /// The declarative winws2-grammar tokens (D-31 — NEVER executed;
    /// the 10a grammar validates them at the engine build).
    pub args: Vec<String>,
}

/// The engine-level list references (the D-55 `lists`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZapretLists {
    /// The include list references (file paths — D-g2c).
    pub include: Vec<String>,
    /// The exclude list references (the separate key area — DPI-03).
    pub exclude: Vec<String>,
    /// The auto list references (the autolist semantics — D-g2c).
    /// AUD-T5-07 (уточнение — санкционированное разрешение находки):
    /// схема-поверхность `auto` — ПАССИВНЫЙ источник совпадения:
    /// записи включаются в коллекции с флагом `b_autolist`
    /// (совпадение считается исключением), файл ДОЛЖЕН уже
    /// существовать (создающая проба `fopen "a+b"` — только у
    /// профильного `--hostlist-auto`). Цикл обучения (негчек-гейт
    /// пайплайна + запись выученных хостов) — только у профильного
    /// `--hostlist-auto`: слот записи пер-профильный (10g-13),
    /// глобальный schema-список аппендов НЕ получает.
    pub auto: Vec<String>,
}

/// The resolved ZAPRET-outbound settings — the D-55 semantic layer:
/// the defaults resolve HERE (the structural layer stays values-
/// neutral; the journal D-55 «дефолты подставляет семантический
/// слой»). The mapping is fail-closed on its own (it never assumes
/// `check` ran — the tun_command precedent); unknown keys are ignored
/// (the house section semantics — tun/dns/kill-switch).
// All fields carry their D-55 parity default (the enums carry
// #[default]; `cadence_minutes` rides the MANUAL `Default` impl —
// the parity default is the escalation constant, NOT the `u64`
// zero; the doc on each field states the parity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZapretSettings {
    /// The processing scope (`mode`). Consumed at the engine build
    /// (D-74 п.1: `list-based` requires a non-empty list surface).
    pub mode: ZapretMode,
    /// The strategy application mode (`strategy-mode`). Consumed at
    /// the engine build (D-74 п.2-3: the schema list composition
    /// depends on the mode).
    pub strategy_mode: StrategyMode,
    /// The standalone deployment flag (no VPN capture —
    /// ARCHITECTURE:53).
    pub standalone: bool,
    /// The declared strategies (declaration order).
    pub strategies: Vec<ZapretStrategy>,
    /// The engine-level list references.
    pub lists: ZapretLists,
    /// The connection-tracking timeouts (the parity defaults 60/300/
    /// 60/60 — the schema surface overrides them).
    pub ctrack_timeouts: aeris_dpi::args::CtrackTimeouts,
    /// The watchdog-cycle cadence in minutes (`cadence-minutes`;
    /// AUD-T5-13 — [D-75](../../docs/DECISIONS.md)). The parity
    /// default is 15 (zapret2-gui@78bc61e useWatchdog.ts —
    /// [`aeris_dpi::escalation::TICK_INTERVAL_DEFAULT_MINUTES`]);
    /// the semantic layer clamps to the parity bounds 5..=120
    /// ([`aeris_dpi::escalation::clamp_tick_interval`] — gui
    /// `Math.min(120, Math.max(5, ...))`). Consumed by the watchdog
    /// scheduling bridge ([`crate::zapret_watchdog::ZapretWatchdog`]).
    /// Observation/auto stays OPTIONAL (DEFAULTS:32 — ручной выбор
    /// по умолчанию): the cadence configures the schedule; the
    /// activation surface rides the service/API stage.
    pub cadence_minutes: u64,
}

/// The manual `Default` (the `u64` zero is NOT the parity default —
/// the cadence default rides the escalation constant; every other
/// field keeps its derived parity value).
impl Default for ZapretSettings {
    fn default() -> Self {
        Self {
            mode: ZapretMode::default(),
            strategy_mode: StrategyMode::default(),
            standalone: false,
            strategies: Vec::new(),
            lists: ZapretLists::default(),
            ctrack_timeouts: aeris_dpi::args::CtrackTimeouts::default(),
            cadence_minutes: aeris_dpi::escalation::TICK_INTERVAL_DEFAULT_MINUTES,
        }
    }
}

/// The case-insensitive enum read (the structural layer accepted CI
/// spellings — `enum_field_ci`; the semantic layer mirrors them).
fn enum_ci(value: &str, allowed: &[&str]) -> Option<usize> {
    allowed
        .iter()
        .position(|candidate| value.eq_ignore_ascii_case(candidate))
}

fn config_error(path: &str) -> ZapretError {
    ZapretError::Config {
        path: path.to_owned(),
    }
}

/// Read one optional string-list field (every member non-empty after
/// trim — the structural `nonempty` parity; the values stay verbatim).
/// An absent or explicit null field reads as empty (the FlClashX
/// emission parity of `string_list`); a null LIST ELEMENT skips
/// silently (D-66 п.1, D4 — the reference drops null elements:
/// experiment `[null, "a"]` → `["a"]`).
fn string_members(
    map: &Map<String, Value>,
    field: &str,
    path: &str,
) -> Result<Vec<String>, ZapretError> {
    let Some(value) = map.get(field).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(config_error(path));
    };
    let mut items = Vec::with_capacity(array.len());
    for item in array {
        if item.is_null() {
            continue;
        }
        let Some(text) = item.as_str().filter(|s| !s.trim().is_empty()) else {
            return Err(config_error(path));
        };
        items.push(text.to_owned());
    }
    Ok(items)
}

impl ZapretSettings {
    /// The semantic mapping of a parsed `zapret:` section (the D-55
    /// defaults resolve here). Fail-closed on its own: a wrong-typed
    /// value refuses with the field path (never the value). An absent
    /// section is the caller's `None` (the section is not set — the
    /// kill-switch precedent); this function maps a PRESENT section.
    pub fn from_section(section: &Map<String, Value>) -> Result<Self, ZapretError> {
        // mode/strategy-mode (D-66 п.1, owner 30.12): the structural
        // enum_field_ci reads null as NOT SET — the semantic layer
        // mirrors that discipline (null → default; an UNKNOWN
        // spelling still refuses, D-35).
        let mode = match section.get("mode") {
            None | Some(Value::Null) => ZapretMode::default(),
            Some(Value::String(text)) => match enum_ci(text, &["direct-only", "list-based"]) {
                Some(0) => ZapretMode::DirectOnly,
                Some(_) => ZapretMode::ListBased,
                None => return Err(config_error("zapret.mode")),
            },
            Some(_) => return Err(config_error("zapret.mode")),
        };
        let strategy_mode = match section.get("strategy-mode") {
            None | Some(Value::Null) => StrategyMode::default(),
            Some(Value::String(text)) => match enum_ci(text, &["strict-split", "full-bypass"]) {
                Some(0) => StrategyMode::StrictSplit,
                Some(_) => StrategyMode::FullBypass,
                None => return Err(config_error("zapret.strategy-mode")),
            },
            Some(_) => return Err(config_error("zapret.strategy-mode")),
        };
        // standalone: the optional_bool_field parity — null/absent is
        // not set (the default false).
        let standalone = match section.get("standalone") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(config_error("zapret.standalone")),
        };
        let mut strategies = Vec::new();
        if let Some(value) = section.get("strategies").filter(|v| !v.is_null()) {
            let Some(array) = value.as_array() else {
                return Err(config_error("zapret.strategies"));
            };
            for (index, item) in array.iter().enumerate() {
                let Some(record) = item.as_object() else {
                    return Err(config_error("zapret.strategies"));
                };
                let id = match record.get("id") {
                    Some(Value::String(text)) if !text.is_empty() => text,
                    _ => {
                        return Err(config_error(&format!("zapret.strategies[{index}].id")));
                    }
                };
                let source = match record.get("source") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(text)) => Some(text.clone()),
                    Some(_) => {
                        return Err(config_error(&format!("zapret.strategies[{index}].source")));
                    }
                };
                let args =
                    string_members(record, "args", &format!("zapret.strategies[{index}].args"))?;
                strategies.push(ZapretStrategy {
                    id: id.clone(),
                    source,
                    args,
                });
            }
        }
        let lists = match section.get("lists").filter(|v| !v.is_null()) {
            None => ZapretLists::default(),
            Some(value) => {
                let Some(map) = value.as_object() else {
                    return Err(config_error("zapret.lists"));
                };
                ZapretLists {
                    include: string_members(map, "include", "zapret.lists.include")?,
                    exclude: string_members(map, "exclude", "zapret.lists.exclude")?,
                    auto: string_members(map, "auto", "zapret.lists.auto")?,
                }
            }
        };
        let ctrack_timeouts = match section
            .get("engine")
            .filter(|v| !v.is_null())
            .and_then(|engine| engine.as_object())
            .and_then(|engine| engine.get("ctrack-timeouts"))
            .filter(|v| !v.is_null())
        {
            None => aeris_dpi::args::CtrackTimeouts::default(),
            Some(value) => {
                let Some(map) = value.as_object() else {
                    return Err(config_error("zapret.engine.ctrack-timeouts"));
                };
                // An absent member keeps the parity default; a present
                // non-u32 member (null included — the structural layer
                // refuses it) fails closed. An explicit zero stays
                // zero (the timeout semantics own zero).
                let read = |field: &str, default: u32| -> Result<u32, ZapretError> {
                    match map.get(field) {
                        None => Ok(default),
                        Some(number) => number
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| {
                                config_error(&format!("zapret.engine.ctrack-timeouts.{field}"))
                            }),
                    }
                };
                let defaults = aeris_dpi::args::CtrackTimeouts::default();
                aeris_dpi::args::CtrackTimeouts {
                    syn: read("syn", defaults.syn)?,
                    est: read("est", defaults.est)?,
                    fin: read("fin", defaults.fin)?,
                    udp: read("udp", defaults.udp)?,
                }
            }
        };
        // cadence-minutes (AUD-T5-13 — D-75): the optional integer —
        // absent/null is the parity default (15 — useWatchdog.ts);
        // a present non-integer refuses (the field path only — the
        // structural layer type-checked it already, the semantic
        // layer mirrors the discipline); the CLAMP rides the
        // semantic layer (the parity bounds 5..=120 — the structural
        // layer never normalizes, D-55).
        let cadence_minutes = match section.get("cadence-minutes") {
            None | Some(Value::Null) => aeris_dpi::escalation::TICK_INTERVAL_DEFAULT_MINUTES,
            Some(value) => {
                let minutes = value
                    .as_u64()
                    .ok_or_else(|| config_error("zapret.cadence-minutes"))?;
                aeris_dpi::escalation::clamp_tick_interval(minutes)
            }
        };
        Ok(Self {
            mode,
            strategy_mode,
            standalone,
            strategies,
            lists,
            ctrack_timeouts,
            cadence_minutes,
        })
    }

    /// The settings from a config document: `Ok(None)` when the
    /// section is absent or null (the section is not set — the
    /// semantic defaults never resolve for an unset section; the
    /// composition decides). The structural gate must have run (the
    /// mapping is fail-closed on its own regardless).
    pub fn from_document(document: &ConfigDocument) -> Result<Option<Self>, ZapretError> {
        match document.zapret_section() {
            None => Ok(None),
            Some(section) => Ok(Some(Self::from_section(section)?)),
        }
    }
}

// ---------------------------------------------------------------------------
// the transport seam (D-g2a)
// ---------------------------------------------------------------------------

/// One received packet: its length + interface metadata (the loop
/// feeds ifin/ifout to `dpi_desync_packet` — parity the reference
/// interface spelling; the WinDivert adapter fills them from the
/// capture address in 10g-3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketMeta {
    /// The received packet length in bytes.
    pub len: usize,
    /// The input interface spelling (or `None`).
    pub if_in: Option<String>,
    /// The output interface spelling (or `None`).
    pub if_out: Option<String>,
}

/// The receive outcome of one seam call (10g-3б-1 — D-g19): the
/// packet arrived, the slice budget expired (the runtime re-steps —
/// the timer points re-run ≈ parity the reference `TimerPoolRun` at
/// the slice expiry, darkmagic.c:1715-1720), or the transport
/// quiesced/closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecvOutcome {
    /// A packet arrived (the step processes it).
    Packet(PacketMeta),
    /// The slice budget expired with no packet (the runtime re-steps;
    /// the stop-flag cadence rides the slice granularity).
    SliceExpired,
    /// The transport quiesced/closed (the step ends — parity the
    /// `ESHUTDOWN` class).
    Quiesced,
}

/// The packet transport seam (D-g2a; the verdict-path re-injection
/// extended in 10g-3а — D-g17): the bridge stays FFI-free — the
/// concrete WinDivert adapter lands in 10g-3 (the FFI edge + the loop
/// protection); the tests drive mocks (D-54).
///
/// Borrow discipline: the engine holds the handle behind
/// `Rc<RefCell<..>>` (the single-threaded Rc discipline — the
/// `TimerClock` precedent); the loop holds NO borrow across the
/// processing phase (the injection sink re-borrows at send time).
pub trait PacketTransport {
    /// Receive one packet into `buf` within the slice budget
    /// (10g-3б-1 — D-g19): `slice_budget_ms` the timer budget the
    /// engine computed from its timer pool (0 = none — the adapter
    /// rides its own cap, parity the reference fixed `twait`).
    /// [`RecvOutcome::Quiesced`] = quiesced/closed (the step ends
    /// without processing); [`RecvOutcome::SliceExpired`] = the
    /// budget expired (the runtime re-steps); `Err` = a transport
    /// failure (the loop counts it — the parity error mapping lives
    /// in the adapter, darkmagic.c:1658-1749).
    fn recv(&mut self, buf: &mut [u8], slice_budget_ms: u64) -> io::Result<RecvOutcome>;
    /// Inject one NEW packet (the rawsend product — parity
    /// darkmagic.c:2066-2085 / rawsend :1762-1794): `dst` the
    /// destination address view, `data` the packet bytes. The Windows
    /// adapter assembles the WinDivert address natively (parity
    /// rawsend :1762 — Outbound=1, the checksum-offload flags;
    /// 10g-3а D-g12). D3: `ifout` is the reference interface spelling
    /// (`"IfIdx.SubIfIdx"` — parity :1768-1775, the dynamic branch);
    /// empty/absent rides the loopback branch (:1776-1781); a
    /// malformed spelling is an honest error (parity the EINVAL
    /// :1770-1774 → rawsend false).
    fn send(&mut self, dst: IpAddrView, ifout: Option<&str>, data: &[u8]) -> io::Result<()>;
    /// Re-inject the LAST received packet with its capture address
    /// (D-g17 — the verdict-path parity, nfqws.c:1037/:1042: PASS/
    /// MODIFY re-injection round-trips the RECEIVED address byte-
    /// exact; the fresh-address rawsend build is the Lua `rawsend()`
    /// path — [`Self::send`]). The step discipline ties the call to
    /// the last `recv` (the single-threaded loop: recv → process →
    /// verdict; no recv between — the adapter stores the capture
    /// address at recv time).
    fn reinject(&mut self, data: &[u8]) -> io::Result<()>;
}

/// The RawSink implementation (verdict → injection — D-g2e): the
/// engine's injection surface over the shared transport handle.
/// `fwmark` is NOT transcribed (the Windows surface carries the
/// parity constant fwmark = 0; the reference `#else` branch — the
/// `LuaRuntimeConfig` doc). D3: `ifout` IS transcribed — the
/// reference spelling decides the injection interface
/// (darkmagic.c:1768-1781: the dynamic branch for a present
/// spelling, the loopback branch for the empty/absent one).
pub struct DivertSink {
    transport: Rc<RefCell<dyn PacketTransport>>,
}

impl DivertSink {
    /// A new sink over the shared transport handle.
    pub fn new(transport: Rc<RefCell<dyn PacketTransport>>) -> Self {
        Self { transport }
    }
}

impl RawSink for DivertSink {
    fn rawsend(&mut self, dst: IpAddrView, _fwmark: u32, ifout: Option<&str>, data: &[u8]) -> bool {
        match self.transport.borrow_mut().send(dst, ifout, data) {
            Ok(()) => true,
            // parity: rawsend returns false on a sendto failure (and
            // on the EINVAL class — the malformed ifout spelling,
            // darkmagic.c:1770-1774).
            Err(_) => false,
        }
    }
}

// ---------------------------------------------------------------------------
// the engine stats + step outcome
// ---------------------------------------------------------------------------

/// The cumulative engine diagnostics (every drop/error rides a
/// counter — AGENTS §2 no silent drops).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Packets received from the transport.
    pub packets_received: u64,
    /// Packets re-injected as PASS (the original, csum-fixed —
    /// re-injection round-trips the capture address, D-g17).
    pub packets_passed: u64,
    /// Packets re-injected as MODIFY (the reconstruction).
    pub packets_modified: u64,
    /// Packets dropped by a DROP verdict.
    pub packets_dropped: u64,
    /// Invalid verdict actions (fail-closed drop — should never
    /// occur; the desync driver aggregates within the valid mask).
    pub invalid_verdicts: u64,
    /// Injection failures (re-injection of verdicts + rawsend).
    pub send_errors: u64,
    /// Transport receive failures.
    pub recv_errors: u64,
    /// csum-fix wrapper failures (the packet still sends — parity).
    pub csum_fix_errors: u64,
    /// Lua GC runs fired by `maybe_gc`.
    pub gc_runs: u64,
    /// List reload failures (logged + continued — parity accumulation).
    pub reload_errors: u64,
}

/// 10g-14б: one profile's attribution counters (the parallel slice of
/// [`ZapretEngine::profile_attribution`]). `n`/`name` carry the
/// profile identity (parity `dp->n`/PROFILE_NAME — the 1-based
/// number, nfqws.c:2364).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileAttribution {
    /// The profile number (1-based; parity `dp->n`).
    pub n: u32,
    /// The profile name (`--name`, `noname` when absent — the
    /// engine-log discipline).
    pub name: String,
    /// Technique-chain invocations attributed to the profile (the
    /// pipeline out-slot fires when a technique APPLIED — the
    /// pre-pass early exits do not count).
    pub desync_fires: u64,
    /// DROP verdicts on the packets attributed to the profile.
    pub desync_drops: u64,
}

/// One engine loop step's outcome (the runtime drives the step grid —
/// D-g2d).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStepOutcome {
    /// A packet was received and processed (the verdict applied).
    pub packet_processed: bool,
    /// The bQuit shield fired (the runtime ends the loop — parity
    /// the nfqws.c bQuit discipline).
    pub quit_requested: bool,
    /// The transport reported closure/quiescence (recv `Ok(None)`).
    pub transport_closed: bool,
    /// The next timer deadline in ms (the `TimerPoolRun` product —
    /// the recv-slicing discipline is the transport adapter's,
    /// 10g-3).
    pub next_due_ms: u64,
}

// ---------------------------------------------------------------------------
// the engine
// ---------------------------------------------------------------------------

/// The per-profile combined list collections (D-g2c): the profile's
/// own resolved lists first, then the schema tail.
struct CombinedLists {
    hl_include: Vec<RegisteredList>,
    hl_exclude: Vec<RegisteredList>,
    ips_include: Vec<RegisteredList>,
    ips_exclude: Vec<RegisteredList>,
}

/// The assembled ZAPRET engine (the 10g-2 bridge product): the parsed
/// strategy set + the resolved lists + the Lua runtime (clocks + sink
/// injected) + the transport handle. The D-55 settings are CONSUMED at
/// build and NOT retained (AUD-T5-02 — CLOSED 02.01, D-74: the policy
/// axes `mode` / `strategy-mode` ride the composition — the list-based
/// source gate + the strict-split/full-bypass list composition; the
/// dead `settings()` accessor stays removed). The runtime composition
/// drives [`ZapretEngine::engine_step`] on its tick grid; the
/// production WinDivert adapter lands in 10g-3.
pub struct ZapretEngine {
    args: EngineArgs,
    profiles: Vec<DesyncProfile>,
    combined: Vec<CombinedLists>,
    /// Per-profile auto-hostlist shared file handles (10g-13 — the
    /// runtime append surface, parallel to `profiles`; `None` when the
    /// profile carries no `--hostlist-auto` or an inline one). The
    /// matching path reads the SAME shared content live
    /// (`RegisteredList::search_hostlist` → `SharedListFile::snapshot`),
    /// so an append takes effect on the very next packet — parity the
    /// reference in-place `HostlistPoolAddStr` (desync.c:519).
    auto_files: Vec<Option<Arc<SharedListFile>>>,
    /// Per-profile resolved applist contents: `[profile][applist
    /// name][process]` (the `dp.filter_applist` NAME order; a missing
    /// name resolves to an empty list — parity `strpool_search` on an
    /// absent pool).
    applist_contents: Vec<Vec<Vec<String>>>,
    registry: ListRegistry,
    lua: LuaRuntime,
    ipcache: IpCache,
    fail_pools: Vec<HostFailPool>,
    last_purge: Vec<u64>,
    /// 10g-14б: per-profile attribution counters (parallel to
    /// `profiles`) — the «какая стратегия сработала» answer surface:
    /// technique-chain invocations attributed via the pipeline
    /// out-slot + the DROP verdicts on the attributed packets.
    profile_desync_fires: Vec<u64>,
    profile_desync_drops: Vec<u64>,
    transport: Rc<RefCell<dyn PacketTransport>>,
    sink: DivertSink,
    timer_clock: TimerClock,
    dlog: Arc<dyn DlogSink>,
    now: SystemTime,
    recv_buf: Vec<u8>,
    mod_buf: Vec<u8>,
    stats: EngineStats,
}
impl ZapretEngine {
    /// Assemble the engine (the build procedure — D-g2b/c/g):
    ///
    /// 0. the axis consumption gate (AUD-T5-02 — D-74 п.1: the
    ///    list-based scope requires a list source — fail-closed
    ///    BEFORE any side effect);
    /// 1. the strategy token lists concatenate into ONE stream (the
    ///    declaration order);
    /// 2. the 10a grammar validates the stream (the error path bisects
    ///    per strategy);
    /// 3. the schema `engine.ctrack-timeouts` overrides the parsed
    ///    engine args (the operator surface wins — D-g2b);
    /// 4. the blob content loads into the defaults collection (the
    ///    user specs ride [`ZapretError::Blob`] fail-closed);
    /// 5. the Lua runtime constructs (the clocks + the sink injected),
    ///    the conntrack binding flags ride the engine args, the init
    ///    runs (blobs → constants → functions → scripts → the
    ///    desync-call existence check);
    /// 6. the lists resolve (the schema + the per-profile collections
    ///    — D-g2c; the schema include/auto composition rides the
    ///    strategy-mode axis — AUD-T5-02, D-74 п.2-3); the applist
    ///    specs resolve;
    /// 7. the per-profile fail pools + the purge state size to the
    ///    profile count.
    pub fn build(
        settings: &ZapretSettings,
        dlog: Arc<dyn DlogSink>,
        timer_clock: TimerClock,
        conntrack_clock: ConntrackClock,
        now: SystemTime,
        transport: Rc<RefCell<dyn PacketTransport>>,
    ) -> Result<Self, ZapretError> {
        // AUD-T5-02 (D-74 п.1): the axis consumption — the build IS
        // the composition surface (D-55/§7). `mode: list-based`
        // declares the list-driven processing scope: the scope needs
        // a source — an all-empty list surface refuses fail-closed.
        // The gate lands BEFORE any side effect (the chdir block
        // below mutates the process CWD; the list resolution reads
        // the file surface).
        if settings.mode == ZapretMode::ListBased
            && settings.lists.include.is_empty()
            && settings.lists.exclude.is_empty()
            && settings.lists.auto.is_empty()
        {
            return Err(config_error("zapret.lists"));
        }
        // 1. the token stream (D-g2b).
        let mut stream: Vec<String> = Vec::new();
        for strategy in &settings.strategies {
            stream.extend(strategy.args.iter().cloned());
        }
        // 2. the grammar validation (one pass; the error path bisects).
        let set = match StrategySet::from_tokens(&stream) {
            Ok(set) => set,
            Err(err) => return Err(enumerate_failure(&settings.strategies, err)),
        };
        let mut args = set.engine;
        // 3. the operator surface wins (D-g2b).
        args.ctrack_timeouts = settings.ctrack_timeouts;
        // 3a. 10g-6б: the no-intercept applist reset (parity
        // nfqws.c:3439 — «no applists in no intercept mode»; the
        // gate derivation itself is the declaration-driven superset
        // — the divergence is documented in the journal, D-g36).
        if !args.intercept {
            args.applist_present = false;
        }
        // AUD-T5-11: the `--chdir` effect (parity: the reference
        // changes the working dir during parsing — BEFORE ANY file
        // resolution; Aeris defers the side effect to the runtime,
        // lib.rs divergence note 6 — so the build applies it HERE,
        // before the blob/list/lua path resolution below: those ride
        // relative paths against the CWD). The CWD change is
        // process-wide BY DESIGN (the reference semantics — the
        // operator-declared effect; the runtime thread owns the
        // composition, the CWD is the process surface the reference
        // mutates the same way).
        if let Some(chdir) = &args.chdir {
            let dir = resolve_chdir(chdir).map_err(|err| ZapretError::Chdir(err.to_string()))?;
            std::env::set_current_dir(&dir)
                .map_err(|err| ZapretError::Chdir(format!("chdir {}: {err}", dir.display())))?;
        }
        // 4. the blob content loading (parity ordering: ApplyDefaultBlobs
        // runs BEFORE the option loop — nfqws.c:2351 — so the defaults
        // register first and a user `--blob` colliding with a default
        // name is a duplicate error; the collection feeds lua.init).
        let mut blobs = BlobCollection::with_defaults();
        for spec in &args.blobs {
            blobs.load_user_spec(spec).map_err(ZapretError::Blob)?;
        }
        // 5. the Lua runtime (the clocks + the sink injected — D-g2g).
        let writable_dir = if args.writable_enable {
            args.writable_dir.as_deref().map(PathBuf::from)
        } else {
            None
        };
        let config = LuaRuntimeConfig {
            writable_dir,
            gc_interval_ms: args.lua_gc,
            b_debug: args.debug,
            b_daemon: args.daemon,
            b_server: args.server,
            b_ipcache_hostname: args.cache_hostname,
            b_ctrack_disable: args.ctrack_disable,
            // Windows parity: DPI_DESYNC_FWMARK_DEFAULT = 0 (the
            // reference #else branch — the LuaRuntimeConfig doc).
            desync_fwmark: 0,
            // std has no tz database (the config doc divergence).
            utc_offset_secs: 0,
            dlog_sink: dlog.clone(),
        };
        let lua = LuaRuntime::new(config).map_err(|err| ZapretError::Runtime(err.to_string()))?;
        lua.set_timer_clock(timer_clock.clone());
        lua.set_conntrack_clock(conntrack_clock);
        lua.set_conntrack_flags(args.ctrack_disable, args.server);
        let sink = DivertSink {
            transport: transport.clone(),
        };
        lua.set_raw_sink(Box::new(sink));
        // The init: blobs → constants → functions → scripts → the
        // desync-call existence check (the calls collect from every
        // profile).
        // 10g-16н (LUA_ANTIDPI parity fix): the collection carries the
        // three built-in defaults (ApplyDefaultBlobs parity,
        // nfqws.c:2015 — fake_default_tls/http/quic, registered as lua
        // globals BEFORE the init scripts) PLUS the user `--blob`
        // content loaded above (step 4 — the defaults are engine
        // built-ins, the user specs are operator content). WHY: the
        // reference engine always resolves blob=fake_default_* (its
        // «blobs summary» lists them); our live path passed an EMPTY
        // collection → the lua blob() threw «blob 'fake_default_tls'
        // unavailable» → the parity err→PASS (desync.rs:4013) cut the
        // chain tail silently (ZERO dlog lines) → the Discord
        // update-check CH passed unmodified and hung (the ref engine +
        // the EXACT same tokens works). The blobs.lua fixture globals
        // do not collide (distinct names).
        let desync_calls: Vec<_> = set
            .profiles
            .iter()
            .flat_map(|profile| profile.lua_desync.iter().cloned())
            .collect();
        lua.init(&blobs, &args.lua_init_scripts, &desync_calls)
            .map_err(ZapretError::Lua)?;
        // 5a. 10g-6б: the live-applist resolver wiring (D-g36) — the
        // gate rides args.applist_present (post-reset); the resolver
        // presence IS the injection gate (parity conntrack.c:123-129
        // «do not waste cpu if not», D-g35).
        if args.applist_present {
            lua.conntrack_binding().borrow_mut().enable_applist();
        }
        // 6. the list resolution (D-g2c) + the applists.
        let mut registry = ListRegistry::new();
        let mut schema_include: Vec<RegisteredList> = Vec::new();
        let mut schema_exclude: Vec<RegisteredList> = Vec::new();
        let mut schema_auto: Vec<RegisteredList> = Vec::new();
        // AUD-T5-02 (D-74 п.2-3): the strategy-mode composition —
        // strict-split (default): the schema include/auto surfaces
        // compose as the restriction surface (the D-g14 list gating
        // restricts the application). full-bypass: the application
        // scope is the strategy's hijacked ports — the include/auto
        // surfaces do NOT restrict: they stay UNCOMPOSED AND
        // UNRESOLVED (a declared-but-inert surface never reads the
        // file); the exclude surface IS a boundary and resolves
        // (D-55 уточнение 2 — FULL BYPASS invariants: DIRECT-NO-
        // ZAPRET/REJECT/Kill Switch/VPN-transport stay fixed OUTSIDE
        // the engine).
        let compose_include_auto = settings.strategy_mode != StrategyMode::FullBypass;
        if !compose_include_auto
            && (!settings.lists.include.is_empty() || !settings.lists.auto.is_empty())
        {
            // AUD-T5-11 discipline: the partial-effect visibility
            // rides an honest line (Error — the default log level
            // warn keeps Debug invisible).
            dlog.log(
                DlogLevel::Error,
                false,
                "zapret: strategy-mode full-bypass — the declared include/auto lists do not restrict the application (the hijacked ports govern); they stay unresolved; the exclude surface still composes (a boundary)\n",
            );
        }
        if compose_include_auto {
            for reference in &settings.lists.include {
                schema_include.push(
                    registry
                        .register(ListKind::Hostlist, reference, Origin::User, false)
                        .map_err(ZapretError::List)?,
                );
            }
        }
        for reference in &settings.lists.exclude {
            schema_exclude.push(
                registry
                    .register(ListKind::Hostlist, reference, Origin::User, false)
                    .map_err(ZapretError::List)?,
            );
        }
        // AUD-T5-07 (уточнение): схема-поверхность `lists.auto` —
        // ПАССИВНЫЙ источник совпадения: `b_autolist`-флаг (исключение-
        // через-совпадение) + обязательное существование файла
        // (регистрация — read-only, создающая проба НЕ входит в
        // схему-поверхность). Слот записи (auto_files) — пер-
        // профильный (10g-13), цикл обучения — только у профильного
        // `--hostlist-auto`; см. [`ZapretLists::auto`].
        if compose_include_auto {
            for reference in &settings.lists.auto {
                schema_auto.push(
                    registry
                        .register(ListKind::Hostlist, reference, Origin::Auto, true)
                        .map_err(ZapretError::List)?,
                );
            }
        }
        let profiles = set.profiles;
        let mut combined: Vec<CombinedLists> = Vec::with_capacity(profiles.len());
        // 10g-13: per-profile auto-hostlist shared handles (parallel to
        // `profiles` — the runtime append surface).
        let mut auto_files: Vec<Option<Arc<SharedListFile>>> = Vec::with_capacity(profiles.len());
        for profile in &profiles {
            // 10g-13 assembly order (documented divergence — the
            // reference order is the argument order, hostlist.c:344-347;
            // Aeris splits the sources into fields): the profile's own
            // hostlist sources → the profile's own auto hostlist → the
            // schema tails (include, then auto).
            let mut hl_include = resolve_collection(
                &mut registry,
                &*dlog,
                ListKind::Hostlist,
                &profile.hl_collection,
                &[],
            )?;
            // parity `RegisterHostlist(dp, false, optarg, true)`
            // (hostlist.c:337-348): the auto file joins the INCLUDE
            // collection flagged `b_autolist` (an excempt match counts
            // as exclusion, `HostlistCheck_`); the startup probe
            // (fopen "a+b" create + gzip rejection) rides
            // `register_auto_hostlist` (nfqws.c:2710-2737).
            let mut auto_shared: Option<Arc<SharedListFile>> = None;
            if let Some(source) = &profile.hostlist_auto {
                match source {
                    ListSource::File(path) => {
                        let list = register_auto_hostlist(&mut registry, path)
                            .map_err(ZapretError::List)?;
                        auto_shared = list.shared_file().cloned();
                        add_to_collection(&mut hl_include, list).map_err(ZapretError::List)?;
                    }
                    ListSource::Inline(items) => {
                        // the args grammar never produces an inline
                        // auto list (args.rs «hostlist-auto»);
                        // defensive — the schema surface could.
                        let mut list = registry.register_inline_hostlist(items);
                        list.is_autolist = true;
                        add_to_collection(&mut hl_include, list).map_err(ZapretError::List)?;
                    }
                }
            }
            auto_files.push(auto_shared);
            for list in schema_include.iter().chain(schema_auto.iter()) {
                add_to_collection(&mut hl_include, list.clone()).map_err(ZapretError::List)?;
            }
            combined.push(CombinedLists {
                hl_include,
                hl_exclude: resolve_collection(
                    &mut registry,
                    &*dlog,
                    ListKind::Hostlist,
                    &profile.hl_collection_exclude,
                    &schema_exclude,
                )?,
                ips_include: resolve_collection(
                    &mut registry,
                    &*dlog,
                    ListKind::Ipset,
                    &profile.ips_collection,
                    &[],
                )?,
                ips_exclude: resolve_collection(
                    &mut registry,
                    &*dlog,
                    ListKind::Ipset,
                    &profile.ips_collection_exclude,
                    &[],
                )?,
            });
        }
        let mut applist_registry = ApplistRegistry::new();
        for spec in &args.applists {
            applist_registry
                .add_spec(spec)
                .map_err(ZapretError::Applist)?;
        }
        let applist_contents: Vec<Vec<Vec<String>>> = profiles
            .iter()
            .map(|profile| {
                profile
                    .filter_applist
                    .iter()
                    .map(|name| {
                        applist_registry
                            .search(name)
                            .map(|applist| applist.processes().to_vec())
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .collect();
        // 7. the per-profile parallel state.
        let fail_pools = vec![HostFailPool::new(); profiles.len()];
        let last_purge = vec![0u64; profiles.len()];
        // 10g-14б: the per-profile attribution counters.
        let profile_desync_fires = vec![0u64; profiles.len()];
        let profile_desync_drops = vec![0u64; profiles.len()];
        Ok(Self {
            args,
            profiles,
            combined,
            auto_files,
            applist_contents,
            registry,
            lua,
            ipcache: IpCache::new(),
            fail_pools,
            last_purge,
            profile_desync_fires,
            profile_desync_drops,
            sink: DivertSink {
                transport: transport.clone(),
            },
            transport,
            timer_clock,
            dlog,
            now,
            recv_buf: vec![0; RECV_BUF],
            mod_buf: vec![0; MOD_BUF],
            stats: EngineStats::default(),
        })
    }

    /// The parsed engine args (the schema overrides applied).
    #[must_use]
    pub fn args(&self) -> &EngineArgs {
        &self.args
    }

    /// The parsed profiles (declaration order + the `no_action`
    /// default — diagnostics).
    #[must_use]
    pub fn profiles(&self) -> &[DesyncProfile] {
        &self.profiles
    }

    /// The capture parameters (the transport adapter builds the
    /// WinDivert filter string from them — 10g-3).
    #[must_use]
    pub fn capture_params(&self) -> &CaptureParams {
        &self.args.capture
    }

    /// The cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// 10g-14б: the per-profile attribution counters (parallel to the
    /// engine profile list) — the «какая стратегия сработала» answer
    /// surface for the live runs. The counters read the pipeline
    /// attribution out-slot: a technique chain APPLIED under the
    /// profile ([`desync_fires`]) + the DROP verdicts on the
    /// attributed packets ([`desync_drops`]).
    #[must_use]
    pub fn profile_attribution(&self) -> Vec<ProfileAttribution> {
        self.profiles
            .iter()
            .zip(self.profile_desync_fires.iter())
            .zip(self.profile_desync_drops.iter())
            .map(|((profile, fires), drops)| ProfileAttribution {
                n: profile.n,
                name: profile.name.clone().unwrap_or_else(|| "noname".to_owned()),
                desync_fires: *fires,
                desync_drops: *drops,
            })
            .collect()
    }

    /// One engine loop step (D-g2d — the nfqws.c:549-615 order):
    /// `maybe_gc` → the list reload → `TimerPoolRun` → the bQuit
    /// shield → ONE packet (recv → process → verdict).
    pub fn engine_step(&mut self) -> EngineStepOutcome {
        let mut outcome = EngineStepOutcome::default();
        // 1. the gc point (parity lua_do_gc, nfqws.c:579 — the engine
        // reads its OWN injected clock — one source, no drift).
        let now_ms = (self.timer_clock)();
        if self.lua.maybe_gc(now_ms) {
            self.stats.gc_runs += 1;
        }
        // 2. the list reload (parity ReloadCheck, nfqws.c:580 — a
        // failed reload logs + continues, the parity bres
        // accumulation — the lists stay as loaded).
        if let Err(err) = self.registry.reload_all() {
            self.stats.reload_errors += 1;
            self.dlog.log(
                DlogLevel::Error,
                false,
                &format!("list reload failed: {err}\n"),
            );
        }
        // 3. the timer pool run (parity TimerPoolRun, nfqws.c:599-
        // 606 — the product drives the recv-slicing discipline, which
        // is the transport adapter's, 10g-3).
        outcome.next_due_ms = timer::run(self.lua.lua(), &self.lua.timer_pool(), now_ms);
        // 4. the bQuit shield (parity nfqws.c:551/:565/:576).
        if self.lua.quit_requested() {
            outcome.quit_requested = true;
            return outcome;
        }
        // 5. ONE packet (the runtime drives the step grid; the
        // adapter owns the recv wait + the slicing discipline —
        // D-g19: the timer budget from THIS step's TimerPoolRun
        // product caps the wait; the adapter rides its own cap,
        // parity the reference fixed `twait`). The borrow dies
        // with the call: the processing phase holds none (the
        // injection sink re-borrows at send time).
        let budget = outcome.next_due_ms.saturating_sub(now_ms);
        let recv_result = self.transport.borrow_mut().recv(&mut self.recv_buf, budget);
        match recv_result {
            Ok(RecvOutcome::Packet(meta)) => {
                outcome.packet_processed = true;
                self.stats.packets_received += 1;
                // 6. process + verdict.
                self.process_packet(&meta);
            }
            Ok(RecvOutcome::SliceExpired) => {
                // The budget expired: the runtime re-steps (the
                // timer points re-run ≈ parity the reference
                // TimerPoolRun at the slice expiry,
                // darkmagic.c:1715-1720).
            }
            Ok(RecvOutcome::Quiesced) => {
                outcome.transport_closed = true;
            }
            Err(_) => {
                self.stats.recv_errors += 1;
            }
        }
        outcome
    }

    /// The processing phase of one received packet: the context
    /// assembly + [`dpi_desync_packet`] + the verdict dispatch
    /// (D-g2e).
    fn process_packet(&mut self, meta: &PacketMeta) {
        // One clock source for the step (the prolog + the play share
        // it — no parameter drift within one packet).
        let now_boot = (self.timer_clock)();
        // The per-profile applist reference layers (NAME order —
        // parity; the slices borrow `applist_contents`).
        let applist_refs: Vec<Vec<&[String]>> = self
            .applist_contents
            .iter()
            .map(|v| v.iter().map(Vec::as_slice).collect())
            .collect();
        let entries: Vec<ProfileEntry<'_>> = self
            .profiles
            .iter()
            .zip(self.combined.iter())
            .zip(applist_refs.iter())
            .map(|((profile, lists), applists)| ProfileEntry {
                profile,
                lists: ProfileLists {
                    hl_include: &lists.hl_include,
                    hl_exclude: &lists.hl_exclude,
                    ips_include: &lists.ips_include,
                    ips_exclude: &lists.ips_exclude,
                    applists: applists.as_slice(),
                },
            })
            .collect();
        // One backend per desync() run (the runtime contract).
        let mut backend: LuaDesyncBackend = self.lua.desync_backend();
        // 10g-13: the auto-hostlist event out-slot (AT MOST ONE per
        // packet — the pipeline contract).
        let mut auto_out = Option::<AutoHostlistOutcome>::None;
        // 10g-14б: the desync attribution out-slot (AT MOST ONE per
        // packet — the same discipline).
        let mut desync_attr = None;
        let mut ctx = PipelineCtx {
            // The shared conntrack pool (the Lua host family + the
            // pipeline share it through the binding — pipeline header
            // note 11).
            binding: self.lua.conntrack_binding(),
            ipcache: &mut self.ipcache,
            entries: &entries,
            fail_pools: &mut self.fail_pools,
            last_purge: &mut self.last_purge,
            backend: &mut backend,
            prolog: PrologParams {
                server: self.args.server,
                ctrack_disable: self.args.ctrack_disable,
                cache_hostname: self.args.cache_hostname,
                now_boot,
            },
            play_params: PlayParams {
                server: self.args.server,
                // Windows parity: DPI_DESYNC_FWMARK_DEFAULT = 0.
                desync_fwmark: 0,
                payload_disable: self.args.payload_disable,
                reasm_payload_disable: self.args.reasm_payload_disable,
                now_boot,
            },
            ipcache_lifetime: u64::from(self.args.ipcache_lifetime),
            now: self.now,
            auto_hostlist_out: &mut auto_out,
            desync_attribution_out: &mut desync_attr,
        };
        let (verdict, modlen) = dpi_desync_packet(
            &mut ctx,
            &mut self.sink,
            // Windows parity: fwmark = 0 (the reference #else branch).
            0,
            meta.if_in.as_deref(),
            meta.if_out.as_deref(),
            &self.recv_buf[..meta.len],
            &mut self.mod_buf,
        );
        // 10g-13: consume the learning event (the reference performs
        // the append inside `auto_hostlist_failed`, desync.c:506-535 —
        // the engine-side registry integration lands here, after the
        // play; the verdict is unaffected either way).
        self.consume_auto_hostlist(auto_out);
        // 10g-14б: consume the attribution event — the technique
        // chain applied under the reported profile; the DROP verdict
        // on the attributed packet counts towards the profile too.
        if let Some(idx) = desync_attr {
            if let Some(slot) = self.profile_desync_fires.get_mut(idx) {
                *slot += 1;
            }
            if (verdict & VERDICT_MASK) == VERDICT_DROP
                && let Some(slot) = self.profile_desync_drops.get_mut(idx)
            {
                *slot += 1;
            }
        }
        self.apply_verdict(verdict, modlen, meta.len);
    }

    /// Consume one auto-hostlist learning event (10g-13 — parity the
    /// observable effects of `auto_hostlist_failed`, desync.c:491-538):
    ///
    /// - the parity DLOG lines through the engine sink (:506 «fail
    ///   counter %d/%d», :510 «fail threshold reached. about to add
    ///   %s», :513 «rechecking %s to avoid duplicates», :517 «adding
    ///   %s to %s», :526 PERROR «write to auto hostlist», :534 «NOT
    ///   adding %s»); the profile identity is the entries index —
    ///   logged as `profile.n` + name (parity `dp->n`/PROFILE_NAME,
    ///   nfqws.c:2364);
    /// - on [`AutoHostlistOutcome::Add`]: the in-memory pool add +
    ///   the file append + the signature refresh through
    ///   [`SharedListFile::append_auto_host`] (the reference order,
    ///   desync.c:519-530). The in-memory add is visible on the very
    ///   next packet — the matching path snapshots the shared content
    ///   live.
    ///
    /// Divergences (documented):
    ///
    /// 1. the `hostlist_auto_debuglog` appends (HOSTLIST_DEBUGLOG_
    ///    APPEND, :507/:518/:535) are DEFERRED: their parity format
    ///    carries `client_ip_port` + `l7proto`, which the event channel
    ///    does not carry (widening it would couple the outcome to the
    ///    dissect — a separate unit).
    /// 2. the «fail counter reset» log (:405-406) lives INSIDE the dpi
    ///    crate's `auto_hostlist_reset_fail_counter` — it is not
    ///    surfaced through the event channel (the reset has no
    ///    registry-side effect).
    fn consume_auto_hostlist(&mut self, outcome: Option<AutoHostlistOutcome>) {
        // destructure FIRST: the fields ride the variants, and the
        // entry lookup borrows `self.profiles` immutably while the log
        // calls borrow `self.dlog` — the event fields are owned values.
        let (kind, host, profile_idx, counter) = match outcome {
            Some(AutoHostlistOutcome::Counted {
                host,
                profile,
                counter,
            }) => ('c', host, profile, counter),
            Some(AutoHostlistOutcome::Duplicate {
                host,
                profile,
                counter,
            }) => ('d', host, profile, counter),
            Some(AutoHostlistOutcome::Add {
                host,
                profile,
                counter,
            }) => ('a', host, profile, counter),
            None => return,
        };
        let is_add = kind == 'a';
        let is_duplicate = kind == 'd';
        // structural identity: the entries index the event carries.
        let entry = match self.profiles.get(profile_idx as usize) {
            Some(entry) => entry,
            None => return, // defensive: the index is engine-built
        };
        let name = entry.name.as_deref().unwrap_or("noname");
        let n = entry.n;
        let threshold = entry.hostlist_auto_fail_threshold_or_default();
        let shared = self
            .auto_files
            .get(profile_idx as usize)
            .and_then(|slot| slot.as_ref())
            .cloned();
        // parity :506 — every note logs the counter.
        if !is_add && !is_duplicate {
            self.dlog.log(
                DlogLevel::Debug,
                false,
                &format!(
                    "auto hostlist (profile {n} ({name})) : {host} : fail counter {counter}/{threshold}\n"
                ),
            );
            return;
        }
        // parity :510 + :513 — the threshold branch preamble.
        self.dlog.log(
            DlogLevel::Debug,
            false,
            &format!(
                "auto hostlist (profile {n} ({name})) : fail threshold reached. about to add {host} to auto hostlist\n"
            ),
        );
        self.dlog.log(
            DlogLevel::Debug,
            false,
            &format!(
                "auto hostlist (profile {n} ({name})) : rechecking {host} to avoid duplicates\n"
            ),
        );
        if is_duplicate {
            // parity :534 (the reference omits the name here).
            self.dlog.log(
                DlogLevel::Debug,
                false,
                &format!("auto hostlist (profile {}) : NOT adding {host}\n", entry.n),
            );
            return;
        }
        // parity :517 (the reference omits the name here) — emitted
        // BEFORE the write, mirroring the reference order (:517 → :524
        // → :526 PERROR on failure).
        let file_name = shared.as_ref().map(|s| s.given_path()).unwrap_or_default();
        self.dlog.log(
            DlogLevel::Debug,
            false,
            &format!(
                "auto hostlist (profile {}) : adding {host} to {file_name}\n",
                entry.n
            ),
        );
        // the registry-side mutation (parity :519-530). A missing
        // shared handle means the profile's auto list is inline (the
        // args grammar never produces one — defensive).
        if let Some(shared) = shared
            && let Err(err) = shared.append_auto_host(&host)
        {
            // parity :526 DLOG_PERROR «write to auto hostlist»
            // (the in-memory add already happened — retained).
            self.dlog.log(
                DlogLevel::Error,
                false,
                &format!("write to auto hostlist: {err}\n"),
            );
        }
    }

    /// The verdict dispatch (D-g2e; D-g17 amendment — re-injection
    /// by the capture address): PASS → the csum-fix wrapper in the
    /// ORIGINAL buffer → re-inject; MODIFY → re-inject the
    /// reconstruction; DROP → drop; an invalid action fails closed.
    /// The re-injection needs NO dissected dst — the adapter
    /// round-trips the capture address stored at recv time
    /// (nfqws.c:1037/:1042); the dissect only feeds the csum-fix
    /// inputs.
    fn apply_verdict(&mut self, verdict: u8, modlen: usize, recv_len: usize) {
        let action = verdict & VERDICT_MASK;
        // Dissect the original ONCE for the csum-fix inputs; the
        // scalars are Copy — the dissect borrow dies here.
        let dis = Dissect::parse(&self.recv_buf[..recv_len], false);
        let inputs = (dis.family(), dis.proto(), dis.l3_len(), dis.transport_len());
        match action {
            VERDICT_PASS => {
                if verdict & VERDICT_NOCSUM == 0 {
                    // parity darkmagic.c:2424-2480: a PASS without
                    // NOCSUM gets its L4 checksum fixed IN the
                    // original buffer (the OS can hand a wrong
                    // checksum to the queue — pipeline note 5).
                    self.fix_l4_checksum(inputs, recv_len);
                }
                // parity nfqws.c:1037: re-inject the ORIGINAL with
                // the capture address (undissectable packets too —
                // the reference never gates re-injection on the
                // dissect, D-g17).
                re_inject(
                    &self.transport,
                    &mut self.stats,
                    &self.dlog,
                    &self.recv_buf[..recv_len],
                );
                self.stats.packets_passed += 1;
            }
            VERDICT_MODIFY => {
                // the reconstruction produces correct checksums
                // (pipeline note 5) — re-inject as-is. The modlen
                // contract: `modlen <= mod_buf.len()` — the
                // pipeline enforces it.
                re_inject(
                    &self.transport,
                    &mut self.stats,
                    &self.dlog,
                    &self.mod_buf[..modlen],
                );
                self.stats.packets_modified += 1;
            }
            VERDICT_DROP => {
                self.stats.packets_dropped += 1;
            }
            _ => {
                // invalid action — fail-closed drop (should never
                // occur: the desync driver aggregates within the
                // valid mask).
                self.stats.invalid_verdicts += 1;
            }
        }
    }

    /// The csum-fix wrapper over the original buffer (D-g2e): a
    /// failure is honest (counted + logged; the packet still sends —
    /// parity: the reference never fails here).
    fn fix_l4_checksum(&mut self, inputs: (Family, u8, usize, usize), recv_len: usize) {
        let buf = &mut self.recv_buf[..recv_len];
        match fix_l4_checksum(buf, inputs.0, inputs.1, inputs.2, inputs.3) {
            Ok(()) => {}
            Err(err) => {
                self.stats.csum_fix_errors += 1;
                self.dlog.log(
                    DlogLevel::Error,
                    false,
                    &format!("csum fix failed: {err}\n"),
                );
            }
        }
    }
}

/// Re-inject one verdict packet through the transport by the capture
/// address (D-g17 — parity nfqws.c:1037/:1042: `windivert_send(
/// packet, len, wa+n)` round-trips the RECEIVED address; the adapter
/// stores it at recv time). A failure is honest — counted + logged;
/// the loop continues. A free function over disjoint field borrows
/// (the buffer slice borrows the engine's receive/modify buffer while
/// the stats/diagnostic surfaces mutate — the method form cannot
/// express the split).
fn re_inject(
    transport: &Rc<RefCell<dyn PacketTransport>>,
    stats: &mut EngineStats,
    dlog: &Arc<dyn DlogSink>,
    data: &[u8],
) {
    if let Err(err) = transport.borrow_mut().reinject(data) {
        stats.send_errors += 1;
        dlog.log(
            DlogLevel::Error,
            false,
            &format!("verdict re-injection failed: {err}\n"),
        );
    }
}

/// The L4 csum-fix wrapper (D-g2e / pipeline note 5): the parity
/// `verdict_*_csum_fix` dispatch over the [`crate::checksum`]
/// primitives. Fragments carry no full L4 header (the dissect skips
/// the L4 parse) — nothing to fix; an L4 protocol without a
/// checksum field (GRE/SCTP/...) — nothing to fix.
fn fix_l4_checksum(
    buf: &mut [u8],
    family: Family,
    proto: u8,
    l3_len: usize,
    transport_len: usize,
) -> Result<(), DpiError> {
    if transport_len == 0 || l3_len + transport_len > buf.len() {
        return Ok(());
    }
    let l = l3_len + transport_len;
    if matches!(family, Family::V4) {
        // The address snapshot (the desync_lua borrow pattern): the
        // checksum functions take the addresses by value while the
        // L4 slice borrows the buffer mutably. The v4 header spans
        // bytes 0..l3_len (l3_len >= 20 by the dissect contract).
        let mut src = [0u8; 4];
        let mut dst = [0u8; 4];
        src.copy_from_slice(&buf[12..16]);
        dst.copy_from_slice(&buf[16..20]);
        match proto {
            L3PROTO_TCP => tcp4_fix_checksum(&mut buf[l3_len..l], &src, &dst),
            L3PROTO_UDP => udp4_fix_checksum(&mut buf[l3_len..l], &src, &dst),
            L3PROTO_ICMP | L3PROTO_ICMPV6 => {
                icmp_fix_checksum(&mut buf[l3_len..l], transport_len, None)
            }
            _ => Ok(()),
        }
    } else if matches!(family, Family::V6) {
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&buf[8..24]);
        dst.copy_from_slice(&buf[24..40]);
        match proto {
            L3PROTO_TCP => tcp6_fix_checksum(&mut buf[l3_len..l], &src, &dst),
            L3PROTO_UDP => udp6_fix_checksum(&mut buf[l3_len..l], &src, &dst),
            L3PROTO_ICMP | L3PROTO_ICMPV6 => {
                // parity desync_lua: the v6 header copies out (the
                // pseudo-header source — the slice borrows).
                let mut ip6hdr = [0u8; 40];
                ip6hdr.copy_from_slice(&buf[..40]);
                icmp_fix_checksum(&mut buf[l3_len..l], transport_len, Some(&ip6hdr))
            }
            _ => Ok(()),
        }
    } else {
        // Family::None — the pipeline family gate passed the packet
        // through; nothing to fix.
        Ok(())
    }
}

/// Resolve one list collection (the profile's own sources first, then
/// the schema tail — D-g2c registration order; the within-collection
/// duplicate rejection rides [`add_to_collection`], parity: one file
/// cannot appear twice within ONE collection).
fn resolve_collection(
    registry: &mut ListRegistry,
    dlog: &dyn DlogSink,
    kind: ListKind,
    sources: &[ListSource],
    schema_tail: &[RegisteredList],
) -> Result<Vec<RegisteredList>, ZapretError> {
    let mut resolved: Vec<RegisteredList> = Vec::with_capacity(sources.len() + schema_tail.len());
    for source in sources {
        match source {
            ListSource::File(path) => {
                let list = registry
                    .register(kind, path, Origin::User, false)
                    .map_err(ZapretError::List)?;
                add_to_collection(&mut resolved, list).map_err(ZapretError::List)?;
            }
            ListSource::Inline(items) => match kind {
                ListKind::Hostlist => {
                    let list = registry.register_inline_hostlist(items);
                    add_to_collection(&mut resolved, list).map_err(ZapretError::List)?;
                }
                ListKind::Ipset => {
                    let (list, bad_tokens) = registry.register_inline_ipset(items);
                    for token in bad_tokens {
                        // parity DLOG_ERR + continue (the sources.rs
                        // contract — the bad token rides the
                        // diagnostics).
                        dlog.log(
                            DlogLevel::Error,
                            false,
                            &format!("inline ipset: skipped bad token '{token}'\n"),
                        );
                    }
                    add_to_collection(&mut resolved, list).map_err(ZapretError::List)?;
                }
            },
        }
    }
    for list in schema_tail {
        add_to_collection(&mut resolved, list.clone()).map_err(ZapretError::List)?;
    }
    Ok(resolved)
}

/// The error-path attribution bisect (D-g2b): the strategy whose own
/// tokens fail standalone gets the blame; when no single strategy
/// owns the failure (the context-dependent shapes), the stream takes
/// it (`#stream`).
fn enumerate_failure(strategies: &[ZapretStrategy], err: DpiError) -> ZapretError {
    for strategy in strategies {
        if StrategySet::from_tokens(&strategy.args).is_err() {
            return ZapretError::StrategyTokens {
                strategy: strategy.id.clone(),
                source: err,
            };
        }
    }
    ZapretError::StrategyTokens {
        strategy: "#stream".to_owned(),
        source: err,
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: the mocks drive the loop; the real runtime stays real)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_config::ConfigDocument;
    use aeris_dpi::lua_runtime::RecordingDlogSink;
    use std::collections::VecDeque;
    use std::time::Duration;

    /// The mock transport (D-54): a queued receive side + the
    /// recorded send side. `recv_error`/`send_error` flip the honest
    /// failure paths.
    #[derive(Default)]
    struct MockTransport {
        queue: VecDeque<(Vec<u8>, PacketMeta)>,
        sent: Vec<(IpAddrView, Vec<u8>)>,
        /// D3: the ifout spelling each fresh-address send carried
        /// (the transport-seam transcription check).
        sent_ifouts: Vec<Option<String>>,
        /// The re-injection side (D-g17): the verdict path rides
        /// `reinject` — the captured address lives in the adapter,
        /// the mock records the bytes only.
        reinjects: Vec<Vec<u8>>,
        /// Scripted slice expiry (D-g19): when set, the NEXT recv
        /// returns `SliceExpired` once (the re-step discipline).
        expire_next: bool,
        recv_error: bool,
        send_error: bool,
        reinject_error: bool,
    }

    impl MockTransport {
        fn push(&mut self, data: Vec<u8>, meta: PacketMeta) {
            self.queue.push_back((data, meta));
        }
    }

    impl PacketTransport for MockTransport {
        fn recv(&mut self, buf: &mut [u8], _slice_budget_ms: u64) -> io::Result<RecvOutcome> {
            if self.recv_error {
                return Err(io::Error::other("mock recv failure"));
            }
            if self.expire_next {
                self.expire_next = false;
                return Ok(RecvOutcome::SliceExpired);
            }
            match self.queue.pop_front() {
                None => Ok(RecvOutcome::Quiesced),
                Some((data, meta)) => {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    Ok(RecvOutcome::Packet(PacketMeta {
                        len,
                        if_in: meta.if_in,
                        if_out: meta.if_out,
                    }))
                }
            }
        }

        fn send(&mut self, dst: IpAddrView, ifout: Option<&str>, data: &[u8]) -> io::Result<()> {
            if self.send_error {
                return Err(io::Error::other("mock send failure"));
            }
            self.sent.push((dst, data.to_vec()));
            self.sent_ifouts.push(ifout.map(str::to_owned));
            Ok(())
        }

        fn reinject(&mut self, data: &[u8]) -> io::Result<()> {
            if self.reinject_error {
                return Err(io::Error::other("mock reinject failure"));
            }
            self.reinjects.push(data.to_vec());
            Ok(())
        }
    }

    fn mock_transport() -> Rc<RefCell<MockTransport>> {
        Rc::new(RefCell::new(MockTransport::default()))
    }

    fn fake_clock(ms: u64) -> TimerClock {
        Rc::new(move || ms)
    }

    fn fake_ctrack_clock() -> ConntrackClock {
        Rc::new(|| 50)
    }

    fn fake_now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000)
    }

    fn build(
        settings: &ZapretSettings,
        transport: Rc<RefCell<MockTransport>>,
    ) -> Result<ZapretEngine, ZapretError> {
        let widened: Rc<RefCell<dyn PacketTransport>> = transport;
        ZapretEngine::build(
            settings,
            Arc::new(RecordingDlogSink::new()),
            fake_clock(1000),
            fake_ctrack_clock(),
            fake_now(),
            widened,
        )
    }

    fn settings_with_args(args: &[&str]) -> ZapretSettings {
        ZapretSettings {
            strategies: vec![ZapretStrategy {
                id: "s".to_owned(),
                source: None,
                args: args.iter().map(|s| (*s).to_owned()).collect(),
            }],
            ..Default::default()
        }
    }

    /// A minimal valid IPv4/TCP packet (40 bytes: the 20-byte header
    /// plus the 20-byte SYN header; the checksums stay zero — the
    /// PASS verdict's csum wrapper repairs them).
    fn v4_tcp_packet() -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // version 4, IHL 5
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]); // src
        pkt[16..20].copy_from_slice(&[198, 51, 100, 2]); // dst
        pkt[20..22].copy_from_slice(&1111u16.to_be_bytes()); // sport
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dport
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[32] = 0x50; // data offset 5 << 4
        pkt[33] = 0x02; // SYN
        pkt
    }

    fn v4_tcp_meta() -> PacketMeta {
        PacketMeta {
            len: 40,
            if_in: Some("\\Device\\NPF_{mock}".to_owned()),
            if_out: None,
        }
    }

    // ===== the semantic settings layer =====

    #[test]
    fn settings_absent_section_is_not_set() {
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        assert_eq!(ZapretSettings::from_document(&doc).expect("ok"), None);
        let doc = ConfigDocument::parse("mode: rule\n\nzapret: null\n".to_owned()).expect("parse");
        assert_eq!(ZapretSettings::from_document(&doc).expect("ok"), None);
    }

    #[test]
    fn settings_defaults_resolve_in_the_semantic_layer() {
        // The D-55 defaults: the semantic layer owns them.
        let doc = ConfigDocument::parse("mode: rule\n\nzapret: {}\n".to_owned()).expect("parse");
        let settings = ZapretSettings::from_document(&doc)
            .expect("ok")
            .expect("present");
        assert_eq!(settings.mode, ZapretMode::DirectOnly);
        assert_eq!(settings.strategy_mode, StrategyMode::StrictSplit);
        assert!(!settings.standalone);
        assert!(settings.strategies.is_empty());
        assert_eq!(settings.lists, ZapretLists::default());
        assert_eq!(
            settings.ctrack_timeouts,
            aeris_dpi::args::CtrackTimeouts::default()
        );
        // AUD-T5-13 (D-75): the cadence default is the parity 15
        // (useWatchdog.ts) — NOT the `u64` zero.
        assert_eq!(
            settings.cadence_minutes,
            aeris_dpi::escalation::TICK_INTERVAL_DEFAULT_MINUTES
        );
    }

    #[test]
    fn settings_cadence_reads_default_explicit_and_clamped() {
        // AUD-T5-13 (D-75): `cadence-minutes` — опциональный int;
        // absent/null → паритет-дефолт 15; явное значение — кламп
        // 5..=120 на СЕМАНТИЧЕСКОМ слое (структурный не нормализует,
        // D-55).
        let absent = ConfigDocument::parse("mode: rule\n\nzapret: {}\n".to_owned()).expect("parse");
        assert_eq!(
            ZapretSettings::from_document(&absent)
                .expect("ok")
                .expect("present")
                .cadence_minutes,
            15
        );
        let explicit =
            ConfigDocument::parse("mode: rule\n\nzapret:\n  cadence-minutes: 30\n".to_owned())
                .expect("parse");
        assert_eq!(
            ZapretSettings::from_document(&explicit)
                .expect("ok")
                .expect("present")
                .cadence_minutes,
            30
        );
        // The parity bounds (gui `Math.min(120, Math.max(5, ...))`).
        for (raw, clamped) in [
            (0u64, 5u64),
            (4, 5),
            (5, 5),
            (120, 120),
            (200, 120),
            (u64::MAX, 120),
        ] {
            let source = format!("mode: rule\n\nzapret:\n  cadence-minutes: {raw}\n");
            let doc = ConfigDocument::parse(source).expect("parse");
            assert_eq!(
                ZapretSettings::from_document(&doc)
                    .expect("ok")
                    .expect("present")
                    .cadence_minutes,
                clamped,
                "raw {raw}"
            );
        }
        // Null — НЕ задано (дом-дисциплина null-equals-unset).
        let null =
            ConfigDocument::parse("mode: rule\n\nzapret:\n  cadence-minutes: null\n".to_owned())
                .expect("parse");
        assert_eq!(
            ZapretSettings::from_document(&null)
                .expect("ok")
                .expect("present")
                .cadence_minutes,
            15
        );
    }

    #[test]
    fn settings_map_the_full_section() {
        // The YAML indentation rides explicit escapes (a `\` line
        // continuation would STRIP the structural indent).
        let source = concat!(
            "mode: rule\n",
            "\n",
            "zapret:\n",
            "  mode: LIST-BASED\n",
            "  strategy-mode: Full-Bypass\n",
            "  standalone: true\n",
            "  cadence-minutes: 20\n",
            "  strategies:\n",
            "    - id: youtube\n",
            "      source: flowseal@25e5ea9\n",
            "      args: [\"--filter-tcp=443\"]\n",
            "  lists:\n",
            "    include: [\"split.txt\"]\n",
            "    exclude: null\n",
            "    auto: [\"auto.txt\"]\n",
            "  engine:\n",
            "    ctrack-timeouts: { syn: 30, est: 120, fin: 15, udp: 20 }\n",
        );
        let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
        let settings = ZapretSettings::from_document(&doc)
            .expect("ok")
            .expect("present");
        assert_eq!(settings.mode, ZapretMode::ListBased);
        assert_eq!(settings.strategy_mode, StrategyMode::FullBypass);
        assert!(settings.standalone);
        assert_eq!(settings.strategies.len(), 1);
        assert_eq!(settings.strategies[0].id, "youtube");
        assert_eq!(
            settings.strategies[0].source.as_deref(),
            Some("flowseal@25e5ea9")
        );
        assert_eq!(settings.strategies[0].args, vec!["--filter-tcp=443"]);
        assert_eq!(settings.lists.include, vec!["split.txt"]);
        assert!(settings.lists.exclude.is_empty());
        assert_eq!(settings.lists.auto, vec!["auto.txt"]);
        assert_eq!(settings.ctrack_timeouts.syn, 30);
        assert_eq!(settings.ctrack_timeouts.est, 120);
        assert_eq!(settings.ctrack_timeouts.fin, 15);
        assert_eq!(settings.ctrack_timeouts.udp, 20);
        // AUD-T5-13 (D-75): the explicit cadence rides through.
        assert_eq!(settings.cadence_minutes, 20);
    }

    #[test]
    fn settings_refuse_wrong_shapes_fail_closed() {
        // The mapping is fail-closed ON ITS OWN (the tun_command
        // precedent): wrong-typed values refuse with the field path.
        // D-66 п.1: null в ENUM-полях — НЕ задано (дефолт), поэтому
        // `mode: null` больше не отказ (проверка — в
        // settings_read_null_enums_as_unset ниже).
        let cases = [
            ("mode: rule\n\nzapret:\n  mode: 42\n", "zapret.mode"),
            (
                "mode: rule\n\nzapret:\n  strategy-mode: [x]\n",
                "zapret.strategy-mode",
            ),
            (
                "mode: rule\n\nzapret:\n  standalone: \"yes\"\n",
                "zapret.standalone",
            ),
            (
                "mode: rule\n\nzapret:\n  strategies:\n    - source: x\n",
                "zapret.strategies[0].id",
            ),
            (
                "mode: rule\n\nzapret:\n  strategies:\n    - id: x\n      args: [\"\"]\n",
                "zapret.strategies[0].args",
            ),
            (
                "mode: rule\n\nzapret:\n  lists:\n    include: 5\n",
                "zapret.lists.include",
            ),
            (
                "mode: rule\n\nzapret:\n  engine:\n    ctrack-timeouts:\n      syn: \"x\"\n",
                "zapret.engine.ctrack-timeouts.syn",
            ),
            // AUD-T5-13 (D-75): автономная строгость — не-целый
            // каденс отклоняется (структурный слой гейт не валидирует
            // этот кейс: строка/дробь проходят структурно, но
            // семантический слой отказывает).
            (
                "mode: rule\n\nzapret:\n  cadence-minutes: \"x\"\n",
                "zapret.cadence-minutes",
            ),
            (
                "mode: rule\n\nzapret:\n  cadence-minutes: 15.5\n",
                "zapret.cadence-minutes",
            ),
            // Aeris-расширение (гейт ключ не валидирует): автономная
            // строгость — явный нулл в целый таймаут отклоняется.
            (
                "mode: rule\n\nzapret:\n  engine:\n    ctrack-timeouts:\n      syn: null\n",
                "zapret.engine.ctrack-timeouts.syn",
            ),
        ];
        for (source, path) in cases {
            let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
            match ZapretSettings::from_document(&doc) {
                Err(ZapretError::Config { path: got }) => assert_eq!(got, path, "{source}"),
                other => panic!("expected Config({path}), got {other:?}"),
            }
        }
    }

    #[test]
    fn settings_read_null_enums_as_unset() {
        // D-66 п.1 (owner 30.12 «паритет: мягко»): null в
        // ENUM-полях — НЕ задано (структурный enum_field_ci
        // принимает нулл как не-заданное; семантический слой
        // зеркалит — дефолт).
        let source = "mode: rule\n\nzapret:\n  mode: null\n  strategy-mode: null\n";
        let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
        let settings = ZapretSettings::from_document(&doc)
            .expect("ok")
            .expect("present");
        assert_eq!(settings.mode, ZapretMode::default());
        assert_eq!(settings.strategy_mode, StrategyMode::default());
    }

    #[test]
    fn settings_lists_skip_null_elements() {
        // D-66 п.1 (D4): null-элементы списков — пропуск
        // (паритет: эталон бросает их — эксперимент
        // `[null, "a"]` → `["a"]`).
        let source = "mode: rule\n\nzapret:\n  lists:\n    include: [null, split.txt]\n";
        let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
        let settings = ZapretSettings::from_document(&doc)
            .expect("ok")
            .expect("present");
        assert_eq!(settings.lists.include, vec!["split.txt"]);
    }

    #[test]
    fn settings_timeout_absent_member_keeps_the_parity_default() {
        let source = "mode: rule\n\nzapret:\n  engine:\n    ctrack-timeouts:\n      est: 99\n";
        let doc = ConfigDocument::parse(source.to_owned()).expect("parse");
        let settings = ZapretSettings::from_document(&doc)
            .expect("ok")
            .expect("present");
        assert_eq!(settings.ctrack_timeouts.syn, 60);
        assert_eq!(settings.ctrack_timeouts.est, 99);
        assert_eq!(settings.ctrack_timeouts.fin, 60);
        assert_eq!(settings.ctrack_timeouts.udp, 60);
    }

    // ===== the engine build =====

    #[test]
    fn engine_build_composes_profiles_and_applies_the_override() {
        let transport = mock_transport();
        let settings = settings_with_args(&["--filter-tcp=443"]);
        let engine = build(&settings, transport).expect("build");
        // The grammar adds the `no_action` default profile after the
        // declared one.
        assert_eq!(engine.profiles().len(), 2);
        assert_eq!(engine.profiles()[0].n, 1);
        assert_eq!(engine.profiles()[1].n, 0);
        // The schema surface wins over the parse (D-g2b): the default
        // settings carry the parity timeouts.
        assert_eq!(engine.args().ctrack_timeouts.syn, 60);
        assert!(engine.capture_params().ipv4);
    }

    #[test]
    fn engine_build_ctrack_override_applies() {
        let transport = mock_transport();
        let settings = ZapretSettings {
            ctrack_timeouts: aeris_dpi::args::CtrackTimeouts {
                syn: 11,
                est: 22,
                fin: 33,
                udp: 44,
            },
            ..Default::default()
        };
        let engine = build(&settings, transport).expect("build");
        assert_eq!(engine.args().ctrack_timeouts.syn, 11);
        assert_eq!(engine.args().ctrack_timeouts.est, 22);
        assert_eq!(engine.args().ctrack_timeouts.fin, 33);
        assert_eq!(engine.args().ctrack_timeouts.udp, 44);
    }

    #[test]
    fn engine_build_attributes_strategy_errors() {
        let transport = mock_transport();
        let settings = ZapretSettings {
            strategies: vec![
                ZapretStrategy {
                    id: "good".to_owned(),
                    source: None,
                    args: vec!["--filter-tcp=443".to_owned()],
                },
                ZapretStrategy {
                    id: "bad".to_owned(),
                    source: None,
                    args: vec!["--definitely-not-an-option".to_owned()],
                },
            ],
            ..Default::default()
        };
        match build(&settings, transport) {
            Err(ZapretError::StrategyTokens { strategy, .. }) => {
                assert_eq!(strategy, "bad");
            }
            Ok(_) => panic!("expected StrategyTokens(bad), got Ok"),
            Err(other) => panic!("expected StrategyTokens(bad), got {other:?}"),
        }
    }

    #[test]
    fn engine_build_blob_hex_content_loads() {
        // parity lua_init_blobs: each blob becomes a global string
        // (the hex source branch — the Flowseal ALT11 inline form).
        let transport = mock_transport();
        let settings = settings_with_args(&["--blob=x:0x0102"]);
        let engine = build(&settings, transport).expect("build");
        let globals = engine.lua.lua().globals();
        let value: String = globals.get("x").expect("blob global");
        assert_eq!(value.as_bytes(), &[0x01, 0x02]);
    }

    #[test]
    fn engine_build_blob_file_content_loads() {
        // parity load_blob_to_collection: the file source reads the
        // content at build (the GUI card form: --blob=NAME:@FILE).
        let file = std::env::temp_dir().join("aeris_blob_parity_test.bin");
        std::fs::write(&file, b"hello blobs").expect("write blob file");
        let transport = mock_transport();
        let spec = format!("--blob=hello:@{}", file.display());
        let settings = settings_with_args(&[spec.as_str()]);
        let engine = build(&settings, transport).expect("build");
        let globals = engine.lua.lua().globals();
        let value: String = globals.get("hello").expect("blob global");
        assert_eq!(value.as_bytes(), b"hello blobs");
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn engine_build_blob_file_unreadable_fails() {
        // fail-closed: an unreadable file source is a typed error
        // (parity load_blob_to_collection: the fopen failure).
        let transport = mock_transport();
        let settings = settings_with_args(&["--blob=x:@Z:/no/such/blob.bin"]);
        match build(&settings, transport) {
            Err(ZapretError::Blob(DpiError::BlobFileUnreadable { .. })) => {}
            Ok(_) => panic!("expected BlobFileUnreadable, got Ok"),
            Err(other) => panic!("expected BlobFileUnreadable, got {other:?}"),
        }
    }

    #[test]
    fn engine_build_blob_colliding_with_default_fails() {
        // parity ordering: ApplyDefaultBlobs runs BEFORE the user
        // specs (nfqws.c:2351) — a collision with a default name is
        // a duplicate error (the blobs.rs module docs).
        let transport = mock_transport();
        let settings = settings_with_args(&["--blob=fake_default_tls:0x00"]);
        match build(&settings, transport) {
            Err(ZapretError::Blob(DpiError::DuplicateBlob(name))) => {
                assert_eq!(name, "fake_default_tls");
            }
            Ok(_) => panic!("expected DuplicateBlob, got Ok"),
            Err(other) => panic!("expected DuplicateBlob, got {other:?}"),
        }
    }

    #[test]
    fn engine_build_missing_lua_function_fails() {
        let transport = mock_transport();
        // The desync-call existence check (parity init ordering): a
        // strategy declaring a function no script defines fails the
        // build (the runtime is discarded — parity lua_shutdown).
        let settings = settings_with_args(&["--lua-desync=no_such_function"]);
        match build(&settings, transport) {
            Err(ZapretError::Lua(_)) => {}
            Ok(_) => panic!("expected a Lua error, got Ok"),
            Err(other) => panic!("expected a Lua error, got {other:?}"),
        }
    }

    // ===== 10g-6б: the live-applist wiring (D-g36) =====

    #[test]
    fn engine_build_applist_declaration_enables_the_resolver() {
        // parity nfqws.c:3405-3413/:3439 (the declaration gate, the
        // superset derivation — D-g36 divergence (a)): an `--applist`
        // declaration attaches the live resolver to the pool; the
        // resolver presence IS the injection gate (D-g35).
        let transport = mock_transport();
        let settings = settings_with_args(&["--applist=games:game.exe", "--filter-tcp=443"]);
        let engine = build(&settings, transport).expect("build");
        assert!(engine.args().applist_present);
        assert!(
            engine.lua.conntrack_binding().borrow().pool.has_applist(),
            "the declaration wires the resolver"
        );
    }

    #[test]
    fn engine_build_applist_no_intercept_resets_the_gate() {
        // parity nfqws.c:3439 — «no applists in no intercept mode»:
        // the gate resets BEFORE the wiring, so the resolver stays
        // detached even with the declaration present.
        let transport = mock_transport();
        let settings = settings_with_args(&[
            "--applist=games:game.exe",
            "--intercept=0",
            "--filter-tcp=443",
        ]);
        let engine = build(&settings, transport).expect("build");
        assert!(!engine.args().applist_present, "the reset lands");
        assert!(
            !engine.lua.conntrack_binding().borrow().pool.has_applist(),
            "the no-intercept mode keeps the gate closed"
        );
    }

    #[test]
    fn engine_build_without_applist_declaration_keeps_the_gate_closed() {
        // parity «do not waste cpu if not» (conntrack.c:124): no
        // declaration — no resolver, no injection lookups.
        let transport = mock_transport();
        let settings = settings_with_args(&["--filter-tcp=443"]);
        let engine = build(&settings, transport).expect("build");
        assert!(!engine.args().applist_present);
        assert!(!engine.lua.conntrack_binding().borrow().pool.has_applist());
    }

    // ===== AUD-T5-02 (D-74): the axis consumption =====

    /// A temp hostlist file for the composition tests (the schema
    /// registration reads the surface — AUD-T5-07: the file MUST
    /// exist); the caller deletes it after the build.
    fn temp_list_file(tag: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("aeris_t5_02_{tag}_{}.txt", std::process::id()));
        std::fs::write(&path, "example.com\n").expect("write the temp list");
        path.display().to_string()
    }

    #[test]
    fn engine_build_list_based_requires_a_list_source() {
        // D-74 п.1: the list-based scope needs a source — an
        // all-empty list surface refuses fail-closed (the field
        // path only — the house diagnostics discipline).
        let transport = mock_transport();
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.mode = ZapretMode::ListBased;
        match build(&settings, transport) {
            Err(ZapretError::Config { path }) => assert_eq!(path, "zapret.lists"),
            Ok(_) => panic!("expected the Config(zapret.lists) refusal, got Ok"),
            Err(other) => panic!("expected Config(zapret.lists), got {other:?}"),
        }
    }

    #[test]
    fn engine_build_list_based_with_a_source_builds() {
        // The declared scope rides the lists (strict-split default —
        // D-74 п.2: the schema surface composes).
        let transport = mock_transport();
        let list = temp_list_file("list_based");
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.mode = ZapretMode::ListBased;
        settings.lists.include = vec![list.clone()];
        let engine = build(&settings, transport).expect("build");
        assert_eq!(engine.combined[0].hl_include.len(), 1);
        let _ = std::fs::remove_file(&list);
    }

    #[test]
    fn engine_build_direct_only_empty_lists_builds() {
        // The default path stays parity-permissive (D-74 п.1: no
        // list-source requirement under direct-only — the scope
        // rides the packet plane).
        let transport = mock_transport();
        let settings = settings_with_args(&["--filter-tcp=443"]);
        assert!(build(&settings, transport).is_ok());
    }

    #[test]
    fn engine_build_strict_split_composes_the_schema_lists() {
        // D-74 п.2: the schema include/auto compose as the
        // restriction surface; exclude stays exclusion-first. The
        // test profile carries NO own lists — the combined
        // collections are the schema surface alone.
        let transport = mock_transport();
        let include = temp_list_file("strict_include");
        let exclude = temp_list_file("strict_exclude");
        let auto = temp_list_file("strict_auto");
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.lists.include = vec![include.clone()];
        settings.lists.exclude = vec![exclude.clone()];
        settings.lists.auto = vec![auto.clone()];
        let engine = build(&settings, transport).expect("build");
        assert_eq!(engine.combined[0].hl_include.len(), 2, "include + auto");
        assert_eq!(engine.combined[0].hl_exclude.len(), 1);
        let _ = std::fs::remove_file(&include);
        let _ = std::fs::remove_file(&exclude);
        let _ = std::fs::remove_file(&auto);
    }

    #[test]
    fn engine_build_full_bypass_composes_the_exclude_boundary_only() {
        // D-74 п.3: the include/auto surfaces do NOT restrict the
        // application (the hijacked ports govern); the exclude
        // boundary composes. The honest visibility line rides the
        // dlog (AUD-T5-11 discipline — Error level).
        let transport = mock_transport();
        let include = temp_list_file("bypass_include");
        let exclude = temp_list_file("bypass_exclude");
        let auto = temp_list_file("bypass_auto");
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.strategy_mode = StrategyMode::FullBypass;
        settings.lists.include = vec![include.clone()];
        settings.lists.exclude = vec![exclude.clone()];
        settings.lists.auto = vec![auto.clone()];
        let sink = RecordingDlogSink::new();
        let widened: Rc<RefCell<dyn PacketTransport>> = transport;
        let engine = ZapretEngine::build(
            &settings,
            Arc::new(sink.clone()),
            fake_clock(1000),
            fake_ctrack_clock(),
            fake_now(),
            widened,
        )
        .expect("build");
        assert!(engine.combined[0].hl_include.is_empty(), "ports govern");
        assert_eq!(engine.combined[0].hl_exclude.len(), 1, "the boundary");
        assert!(
            sink.lines()
                .iter()
                .any(|(level, _, msg)| *level == DlogLevel::Error && msg.contains("full-bypass")),
            "the visibility line rides"
        );
        let _ = std::fs::remove_file(&include);
        let _ = std::fs::remove_file(&exclude);
        let _ = std::fs::remove_file(&auto);
    }

    #[test]
    fn engine_build_full_bypass_leaves_unconsumed_surfaces_unresolved() {
        // D-74 п.3: the declared-but-inert include surface does NOT
        // ride — a missing file does not refuse the build (the
        // surface stays unresolved).
        let transport = mock_transport();
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.strategy_mode = StrategyMode::FullBypass;
        settings.lists.include = vec!["Z:/no/such/aeris_t5_02_list.txt".to_owned()];
        assert!(build(&settings, transport).is_ok());
    }

    // ===== the engine loop =====

    #[test]
    fn engine_step_processes_one_packet_to_pass() {
        let transport = mock_transport();
        transport.borrow_mut().push(v4_tcp_packet(), v4_tcp_meta());
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        let outcome = engine.engine_step();
        assert!(outcome.packet_processed);
        assert!(!outcome.quit_requested);
        assert!(!outcome.transport_closed);
        assert_eq!(outcome.next_due_ms, 0, "the empty timer pool");
        let stats = engine.stats();
        assert_eq!(stats.packets_received, 1);
        assert_eq!(stats.packets_passed, 1);
        assert_eq!(stats.packets_dropped, 0);
        assert_eq!(stats.send_errors, 0);
        // The PASS rode the re-injection seam (D-g17 — the capture
        // address lives in the adapter, the mock records bytes): the
        // original bytes with the csum wrapper repaired in place.
        assert!(transport.borrow().sent.is_empty(), "no fresh-address send");
        let reinjects_seen = &transport.borrow().reinjects;
        assert_eq!(reinjects_seen.len(), 1);
        assert_eq!(reinjects_seen[0].len(), 40);
        assert_eq!(
            reinjects_seen[0][..20],
            v4_tcp_packet()[..20],
            "the L3 header unchanged"
        );
        // The TCP checksum field (segment bytes 16..18) was repaired
        // from zero — the wrapper ran.
        assert_ne!(&reinjects_seen[0][36..38], &[0u8, 0]);
    }

    #[test]
    fn engine_step_gc_and_reload_counters() {
        let transport = mock_transport();
        let widened: Rc<RefCell<dyn PacketTransport>> = transport;
        // The clock past the gc interval (60000 ms default): the
        // maybe_gc point fires (parity lua_do_gc).
        let mut engine = ZapretEngine::build(
            &ZapretSettings::default(),
            Arc::new(RecordingDlogSink::new()),
            fake_clock(70_000),
            fake_ctrack_clock(),
            fake_now(),
            widened,
        )
        .expect("build");
        let outcome = engine.engine_step();
        // The empty queue: the step ends transport-closed AFTER the
        // gc/reload/timer points ran.
        assert!(outcome.transport_closed);
        assert!(!outcome.packet_processed);
        assert_eq!(engine.stats().gc_runs, 1);
        assert_eq!(engine.stats().reload_errors, 0);
    }

    #[test]
    fn engine_step_quit_shield() {
        let transport = mock_transport();
        transport.borrow_mut().push(v4_tcp_packet(), v4_tcp_meta());
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        engine.lua.lua_req_quit();
        let outcome = engine.engine_step();
        assert!(outcome.quit_requested);
        assert!(!outcome.packet_processed);
        assert_eq!(engine.stats().packets_received, 0);
        assert!(transport.borrow().sent.is_empty());
    }

    #[test]
    fn engine_step_transport_failures_are_honest() {
        // recv error: counted, no processing.
        let transport = mock_transport();
        transport.borrow_mut().recv_error = true;
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        let outcome = engine.engine_step();
        assert!(!outcome.packet_processed);
        assert!(!outcome.transport_closed);
        assert_eq!(engine.stats().recv_errors, 1);
        // re-injection error: the PASS verdict still counts the
        // failure (D-g17 — the verdict path rides `reinject`).
        let transport = mock_transport();
        transport.borrow_mut().push(v4_tcp_packet(), v4_tcp_meta());
        transport.borrow_mut().reinject_error = true;
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        engine.engine_step();
        assert_eq!(engine.stats().packets_passed, 1);
        assert_eq!(engine.stats().send_errors, 1);
    }

    #[test]
    fn apply_verdict_paths() {
        let transport = mock_transport();
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        // The verdict dispatch over synthetic verdicts (the packet
        // sits in the receive buffer).
        let pkt = v4_tcp_packet();
        engine.recv_buf[..pkt.len()].copy_from_slice(&pkt);
        // DROP: counted, nothing re-injects.
        engine.apply_verdict(VERDICT_DROP, 0, pkt.len());
        assert_eq!(engine.stats().packets_dropped, 1);
        // MODIFY: the reconstruction re-injects from the mod buffer.
        let mut modded = pkt.clone();
        modded[33] = 0x12; // a distinct marker byte
        engine.mod_buf[..modded.len()].copy_from_slice(&modded);
        engine.apply_verdict(VERDICT_MODIFY, modded.len(), pkt.len());
        assert_eq!(engine.stats().packets_modified, 1);
        // An invalid action fails closed.
        engine.apply_verdict(0x0B, 0, pkt.len()); // action bits = 3
        assert_eq!(engine.stats().invalid_verdicts, 1);
        let seen = transport.borrow().reinjects.clone();
        assert_eq!(seen.len(), 1, "only the MODIFY re-injects");
        assert_eq!(seen[0][33], 0x12);
    }

    #[test]
    fn apply_verdict_nocsum_skips_the_fix() {
        let transport = mock_transport();
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        let pkt = v4_tcp_packet();
        engine.recv_buf[..pkt.len()].copy_from_slice(&pkt);
        // PASS | NOCSUM: the original re-injects WITHOUT the csum
        // repair (the checksum field stays zero — the wrapper
        // skipped).
        engine.apply_verdict(VERDICT_PASS | VERDICT_NOCSUM, 0, pkt.len());
        assert_eq!(engine.stats().packets_passed, 1);
        let seen = transport.borrow().reinjects.clone();
        assert_eq!(seen[0][36..38], [0u8, 0]);
    }

    #[test]
    fn apply_verdict_undissectable_reinjects_by_capture() {
        // D-g17: the re-injection does NOT depend on the dissect —
        // garbage re-injects by the capture address (parity
        // nfqws.c:1037: the reference re-injects regardless of
        // dissectability; the 10g-2 «undeliverable» anomaly path is
        // resolved).
        let transport = mock_transport();
        let mut engine = build(&ZapretSettings::default(), Rc::clone(&transport)).expect("build");
        let garbage = [0xFFu8; 40];
        engine.recv_buf[..garbage.len()].copy_from_slice(&garbage);
        engine.apply_verdict(VERDICT_PASS, 0, garbage.len());
        assert_eq!(engine.stats().packets_passed, 1);
        let seen = transport.borrow().reinjects.clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], garbage.to_vec());
    }

    // ===== the csum wrapper =====

    /// The independent oracle: the straightforward one's-complement
    /// sum (the checksum.rs test discipline).
    fn oracle(data: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        for pair in data.chunks(2) {
            let word = match pair {
                [a, b] => u16::from_be_bytes([*a, *b]),
                [a] => u16::from_be_bytes([*a, 0]),
                _ => unreachable!("chunks(2) yields 1..=2 bytes"),
            };
            acc = acc.wrapping_add(word as u32);
        }
        while acc >> 16 != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        !acc as u16
    }

    #[test]
    fn fix_l4_checksum_repairs_udp_v4() {
        // A minimal v4/UDP packet: 20-byte header + 8-byte UDP header
        // + 4-byte payload; the UDP checksum deliberately wrong.
        let mut pkt = vec![0u8; 32];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&32u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&1111u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&12u16.to_be_bytes()); // udp length
        pkt[28..32].copy_from_slice(b"data");
        pkt[26..28].copy_from_slice(&0xDEADu16.to_be_bytes()); // wrong csum
        fix_l4_checksum(&mut pkt, Family::V4, L3PROTO_UDP, 20, 12).expect("fix");
        // The repaired checksum matches the independent oracle over
        // the pseudo-header + the segment (the checksum field ZEROED
        // — the primitive recomputes it from the zeroed field).
        let mut expected_input = Vec::new();
        expected_input.extend_from_slice(&pkt[12..16]);
        expected_input.extend_from_slice(&pkt[16..20]);
        expected_input.extend_from_slice(&[0u8, 17]); // proto + zero
        expected_input.extend_from_slice(&12u16.to_be_bytes());
        let mut segment = pkt[20..32].to_vec();
        segment[6..8].copy_from_slice(&[0, 0]);
        expected_input.extend_from_slice(&segment);
        let expected = oracle(&expected_input);
        let got = u16::from_be_bytes([pkt[26], pkt[27]]);
        assert_eq!(got, expected);
    }

    #[test]
    fn fix_l4_checksum_fragments_and_garbage_skip() {
        let mut pkt = vec![0u8; 40];
        // A fragment: transport_len 0 — nothing to fix.
        fix_l4_checksum(&mut pkt, Family::V4, L3PROTO_TCP, 20, 0).expect("ok");
        // Family::None — the pipeline family gate passed it through.
        fix_l4_checksum(&mut pkt, Family::None, 0, 0, 0).expect("ok");
        // A protocol without an L4 checksum field — nothing to fix.
        pkt[0] = 0x45;
        fix_l4_checksum(&mut pkt, Family::V4, 47, 20, 20).expect("ok"); // GRE
    }

    // ===== the DlogSink binding (D2) =====

    #[test]
    fn core_log_sink_maps_the_levels() {
        assert_eq!(map_dlog_level(DlogLevel::Error), crate::log::Level::Error);
        assert_eq!(map_dlog_level(DlogLevel::Debug), crate::log::Level::Debug);
    }

    #[test]
    fn core_log_sink_rides_the_channel() {
        // The channel global is shared by every test thread: the
        // log.rs serialization discipline (the shared guard — one
        // channel global, one lock across log.rs AND this module).
        let _guard = crate::log::test_guard();
        crate::log::set_level(crate::log::Level::Debug);
        let _ = crate::log::drain();
        let sink = CoreLogSink::new();
        sink.log(DlogLevel::Error, false, "engine failure\n");
        sink.log(DlogLevel::Debug, true, "debug line\r\n");
        let records = crate::log::drain();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].level, crate::log::Level::Error);
        assert_eq!(records[0].message, "engine failure", "the newline strips");
        assert_eq!(records[1].level, crate::log::Level::Debug);
        assert_eq!(records[1].message, "debug line");
        crate::log::set_level(crate::log::Level::default());
        let _ = crate::log::drain();
    }

    // ===== the DivertSink =====

    #[test]
    fn divert_sink_reports_the_honest_result() {
        let transport = mock_transport();
        // The clone stays concrete; the unsize coercion rides the
        // annotated binding (`Rc::clone` infers from its argument
        // instead — the coercion never reaches the generic call).
        let cloned = Rc::clone(&transport);
        let widened: Rc<RefCell<dyn PacketTransport>> = cloned;
        let mut sink = DivertSink::new(widened);
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        assert!(sink.rawsend(dst, 0, None, b"packet"));
        assert_eq!(transport.borrow().sent.len(), 1);
        transport.borrow_mut().send_error = true;
        // parity: rawsend returns false on a sendto failure.
        assert!(!sink.rawsend(dst, 0, None, b"packet"));
        assert_eq!(transport.borrow().sent.len(), 1);
    }

    #[test]
    fn divert_sink_transcribes_ifout() {
        // D3: the engine's ifout spelling reaches the transport seam
        // verbatim (the reference rawsend consumes it —
        // darkmagic.c:1762-1781: the dynamic branch for a present
        // spelling, the loopback one for the empty/absent).
        let transport = mock_transport();
        let cloned = Rc::clone(&transport);
        let widened: Rc<RefCell<dyn PacketTransport>> = cloned;
        let mut sink = DivertSink::new(widened);
        let dst = IpAddrView::V4([198, 51, 100, 2]);
        assert!(sink.rawsend(dst, 0, Some("15.0"), b"dyn"));
        assert!(sink.rawsend(dst, 0, None, b"loopback"));
        let t = transport.borrow();
        assert_eq!(t.sent.len(), 2);
        assert_eq!(
            t.sent_ifouts,
            vec![Some("15.0".to_owned()), None],
            "the ifout spelling must ride the seam verbatim"
        );
    }

    // ===== 10g-13: the auto-hostlist learning wiring =====

    /// Temp dir helper for the 10g-13 tests.
    fn temp_dir_10g13(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("aeris-core-10g13-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// The profile's own `--hostlist-auto` weaves into the INCLUDE
    /// collection flagged `b_autolist` (parity `RegisterHostlist(dp,
    /// false, optarg, true)` — hostlist.c:337-348); the startup probe
    /// CREATES a missing file (parity fopen "a+b", nfqws.c:2710-2737).
    #[test]
    fn engine_weaves_profile_auto_hostlist() {
        let dir = temp_dir_10g13("weave");
        let auto_path = dir.join("auto.txt");
        let settings = settings_with_args(&[
            "--filter-tcp=443",
            &format!("--hostlist-auto={}", auto_path.display()),
        ]);
        let engine = build(&settings, mock_transport()).unwrap();
        // the probe created the file
        assert!(auto_path.exists());
        // the auto list is woven into include, flagged as auto
        let inc = &engine.combined[0].hl_include;
        assert_eq!(inc.len(), 1);
        assert!(inc[0].is_autolist, "parity b_autolist");
        assert_eq!(inc[0].origin, Origin::Auto);
        // the runtime append handle is captured
        assert!(engine.auto_files[0].is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The schema `lists.auto` tail weaves into EVERY profile's
    /// include (the Aeris schema extension over the reference global
    /// semantics — documented divergence).
    #[test]
    fn engine_weaves_schema_auto_hostlist() {
        let dir = temp_dir_10g13("weave-schema");
        let auto_path = dir.join("schema-auto.txt");
        std::fs::write(&auto_path, "baseline.example\n").unwrap();
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.lists.auto = vec![auto_path.display().to_string()];
        let engine = build(&settings, mock_transport()).unwrap();
        let inc = &engine.combined[0].hl_include;
        assert_eq!(inc.len(), 1);
        assert!(inc[0].is_autolist);
        assert_eq!(inc[0].origin, Origin::Auto);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// AUD-T5-07 (офлайн-assert порядка): схема-поверхность
    /// `lists.auto` — ПАССИВНЫЙ источник совпадения: (1) b_autolist-
    /// флаг + слот записи НЕ создан (цикл обучения — только у
    /// профильного `--hostlist-auto`); (2) файл ДОЛЖЕН существовать
    /// (регистрация read-only — создающая проба в схему не входит).
    #[test]
    fn schema_auto_hostlist_is_passive_and_requires_existing_file() {
        let dir = temp_dir_10g13("passive-auto");
        let auto_path = dir.join("passive.txt");
        std::fs::write(&auto_path, "baseline.example\n").unwrap();

        // 1. существующий файл: b_autolist + ВЕДЁТ слота записи.
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.lists.auto = vec![auto_path.display().to_string()];
        let engine = build(&settings, mock_transport()).unwrap();
        let inc = &engine.combined[0].hl_include;
        assert_eq!(inc.len(), 1);
        assert!(inc[0].is_autolist);
        assert_eq!(inc[0].origin, Origin::Auto);
        assert!(
            engine.auto_files[0].is_none(),
            "AUD-T5-07: the schema auto list is passive — no write slot"
        );

        // 2. отсутствующий файл: честный отказ (класс —
        //    недоступный файл списка; создание НЕ происходит).
        let missing = dir.join("missing.txt");
        let mut settings = settings_with_args(&["--filter-tcp=443"]);
        settings.lists.auto = vec![missing.display().to_string()];
        match build(&settings, mock_transport()) {
            Ok(_) => panic!("expected the passive-auto refusal"),
            Err(ZapretError::List(err)) => {
                assert!(
                    matches!(err, DpiError::ListFileInaccessible(_)),
                    "honest inaccessibility class, got: {err}"
                );
            }
            Err(other) => panic!("unexpected error class: {other}"),
        }
        assert!(!missing.exists(), "the probe must NOT create the file");
        std::fs::remove_dir_all(&dir).ok();
    }

    // -- AUD-T5-11: the --chdir effect (resolution core + the build
    // wiring). The SUCCESS path mutates the process CWD (the
    // reference semantics) — racy against parallel tests, so the
    // tests ride the FAILURE paths only (they leave the CWD
    // untouched: a refused change never lands). --

    #[test]
    fn chdir_resolution_value_passes_through() {
        // Прямое значение — чистый резолв без изменений.
        assert_eq!(
            resolve_chdir(&Chdir::Value("some\\dir".to_owned())).unwrap(),
            PathBuf::from("some\\dir")
        );
    }

    #[test]
    fn chdir_resolution_env_fallback_unknown_fails_closed() {
        // EXEDIR — дистрибутивная переменная (ставит Flowseal BAT-
        // слой, не система); в тестовом окружении считается
        // НЕзаданной (прецедент lua_fixtures::blobs_lua_
        // distribution_loader).
        if std::env::var_os("EXEDIR").is_some() {
            // Окружение с EXEDIR: фолбэк резолвится — гейт неприменим.
            return;
        }
        let err = resolve_chdir(&Chdir::FromEnv).unwrap_err();
        // Честный паритетный текст (DpiError::ChdirUnknown).
        assert_eq!(err.to_string(), "chdir: directory unknown");
    }

    #[test]
    fn engine_build_chdir_refused_directory_fails_closed() {
        // --chdir с несуществующим каталогом: build отказывает
        // (CWD НЕ меняется — отказ ставит CWD до изменений).
        let cwd_before = std::env::current_dir().unwrap();
        let settings =
            settings_with_args(&["--filter-tcp=443", "--chdir=__aeris_t5_11_no_such_dir__"]);
        let err = match build(&settings, mock_transport()) {
            Ok(_) => panic!("expected the chdir refusal"),
            Err(err) => err,
        };
        assert!(
            matches!(err, ZapretError::Chdir(_)),
            "honest chdir refusal, got: {err}"
        );
        assert_eq!(std::env::current_dir().unwrap(), cwd_before);
    }

    /// Build with an OWN sink so the parity DLOG lines are
    /// inspectable (the `build` helper hides its sink).
    fn build_with_sink(settings: &ZapretSettings, sink: Arc<RecordingDlogSink>) -> ZapretEngine {
        let widened: Rc<RefCell<dyn PacketTransport>> = mock_transport();
        ZapretEngine::build(
            settings,
            sink,
            fake_clock(1000),
            fake_ctrack_clock(),
            fake_now(),
            widened,
        )
        .unwrap()
    }

    /// 10g-13: the `Add` event — parity logs (:510/:513/:517) + the
    /// file append in parity format.
    #[test]
    fn engine_consume_auto_hostlist_add_parity() {
        let dir = temp_dir_10g13("consume-add");
        let auto_path = dir.join("auto.txt");
        std::fs::write(&auto_path, "existing.com\n").unwrap();
        let settings = settings_with_args(&[
            "--filter-tcp=443",
            &format!("--hostlist-auto={}", auto_path.display()),
        ]);
        let sink = Arc::new(RecordingDlogSink::new());
        let mut engine = build_with_sink(&settings, sink.clone());
        engine.consume_auto_hostlist(Some(AutoHostlistOutcome::Add {
            host: "blocked.example".to_owned(),
            profile: 0,
            counter: 3,
        }));
        // the file append (parity :524 format)
        assert_eq!(
            std::fs::read_to_string(&auto_path).unwrap(),
            "existing.com\nblocked.example\n"
        );
        // the parity DLOG lines (:510/:513/:517)
        let lines = sink.lines();
        let texts: Vec<&str> = lines.iter().map(|(_, _, m)| m.as_str()).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.contains("fail threshold reached. about to add blocked.example")),
            "parity :510 — got {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("rechecking blocked.example to avoid duplicates")),
            "parity :513 — got {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("adding blocked.example to ")),
            "parity :517 — got {texts:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 10g-13: the `Counted`/`Duplicate` events — parity logs (:506 /
    /// :510+:513+:534); NO file append.
    #[test]
    fn engine_consume_auto_hostlist_counted_and_duplicate() {
        let dir = temp_dir_10g13("consume-counted");
        let auto_path = dir.join("auto.txt");
        std::fs::write(&auto_path, "").unwrap();
        let settings = settings_with_args(&[
            "--filter-tcp=443",
            &format!("--hostlist-auto={}", auto_path.display()),
        ]);
        let sink = Arc::new(RecordingDlogSink::new());
        let mut engine = build_with_sink(&settings, sink.clone());
        // Counted — parity :506 (threshold 3 = default).
        engine.consume_auto_hostlist(Some(AutoHostlistOutcome::Counted {
            host: "c.example".to_owned(),
            profile: 0,
            counter: 1,
        }));
        // Duplicate — parity :510 + :513 + :534.
        engine.consume_auto_hostlist(Some(AutoHostlistOutcome::Duplicate {
            host: "d.example".to_owned(),
            profile: 0,
            counter: 3,
        }));
        // no file mutation on either path
        assert_eq!(std::fs::read_to_string(&auto_path).unwrap(), "");
        let texts: Vec<String> = sink.lines().into_iter().map(|(_, _, m)| m).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.contains("c.example : fail counter 1/3")),
            "parity :506 — got {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("about to add d.example to auto hostlist")),
            "parity :510 — got {texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("rechecking d.example to avoid duplicates")),
            "parity :513 — got {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.contains("NOT adding d.example")),
            "parity :534 — got {texts:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 10g-13: a packet without any learning event leaves the out-slot
    /// empty (the wiring must not fire spuriously).
    #[test]
    fn engine_plain_packet_no_auto_event() {
        let dir = temp_dir_10g13("plain");
        let auto_path = dir.join("auto.txt");
        let settings = settings_with_args(&[
            "--filter-tcp=443",
            &format!("--hostlist-auto={}", auto_path.display()),
        ]);
        let transport = mock_transport();
        transport.borrow_mut().push(v4_tcp_packet(), v4_tcp_meta());
        let engine = build(&settings, transport.clone());
        let mut engine = engine.unwrap();
        engine.engine_step();
        // the auto file stays untouched (no hostname tracking without
        // the DPI detection conditions — a bare SYN learns nothing)
        assert_eq!(std::fs::read_to_string(&auto_path).unwrap(), "");
        std::fs::remove_dir_all(&dir).ok();
    }
}
