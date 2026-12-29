//! Engine arguments and the winws2 strategy-set parser — parity with
//! the `__CYGWIN__` option catalog of `nfqws.c` (`long_options`
//! table, getopt dispatch loop, profile lifecycle, post-loop final
//! block) and the global defaults of `init_params` @ `b2be05b5b98`.
//!
//! ## Option catalog scope
//!
//! Windows build only (lib.rs divergence note 1): Linux/BSD-only
//! options (`--qnum`, `--bind-fix4/6`, `--port`, `--user`, `--uid`,
//! `--fwmark`, `--sockarg`, `--filter-mark`) and the Linux-only
//! per-profile `--filter-ssid*` (`HAS_FILTER_SSID` is `__linux__`-
//! only) are rejected as unknown options.
//!
//! ## Value extraction discipline (lib.rs divergence note 5)
//!
//! - optional-argument booleans use the reference `!optarg ||
//!   atoi(optarg)` semantics via [`bool_arg`] / [`atoi_like`];
//! - required integers use leading-number extraction (leading
//!   whitespace + digits, trailing junk ignored — parity
//!   `sscanf("%u")`), signs rejected (tightened);
//! - [`atoi_like`] mirrors C `atoi` exactly (whitespace, optional
//!   sign, digits, zero when no digits) for the options where the
//!   reference uses bare `atoi`;
//! - per-option range checks match the reference messages' bounds.
//!
//! ## Deferred side effects (lib.rs divergence note 6)
//!
//! File creation (`--pidfile`, `--hostlist-auto-debug`,
//! `--debug=@file`, `--writable` dir), `--hostlist-auto` fopen/gzip
//! checks, file accessibility/dedup for lists, blob content loading,
//! `--version`/`--nlm-list` exits and `EXEDIR` resolution belong to
//! the runtime slices (10b/10c/10d/10g); the parser records the
//! configuration only.

use crate::capture::{self, CaptureParams};
use crate::error::DpiError;
use crate::filters::{IcmpFilter, IppFilter, PortFilter};
use crate::l7::{L7Mask, L7PMask};
use crate::lists::{ListSource, split_list_items};
use crate::lua::{BlobSpec, LuaInitSource, parse_blob_spec, parse_lua_call};
use crate::profile::{AppStatus, DesyncProfile};
use crate::ranges::{PacketRange, RANGE_ALWAYS, RANGE_NEVER};
use crate::tokenizer;

/// Option argument kinds (parity `no_argument`/`optional_argument`/
/// `required_argument` of the getopt table).
// Variant names intentionally mirror the reference getopt kinds.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptKind {
    NoArgument,
    OptionalArgument,
    RequiredArgument,
}

/// The Windows option catalog, parity `long_options[]` order.
const OPTION_CATALOG: &[(&str, OptKind)] = &[
    ("debug", OptKind::OptionalArgument),
    ("dry-run", OptKind::NoArgument),
    ("intercept", OptKind::OptionalArgument),
    ("interpreter", OptKind::NoArgument),
    ("lua-mods", OptKind::RequiredArgument),
    ("fuzz", OptKind::RequiredArgument),
    ("version", OptKind::NoArgument),
    ("comment", OptKind::OptionalArgument),
    ("daemon", OptKind::NoArgument),
    ("chdir", OptKind::OptionalArgument),
    ("pidfile", OptKind::RequiredArgument),
    ("ctrack-timeouts", OptKind::RequiredArgument),
    ("ctrack-disable", OptKind::OptionalArgument),
    ("payload-disable", OptKind::OptionalArgument),
    ("server", OptKind::OptionalArgument),
    ("ipcache-lifetime", OptKind::RequiredArgument),
    ("ipcache-hostname", OptKind::OptionalArgument),
    ("reasm-disable", OptKind::OptionalArgument),
    ("writable", OptKind::OptionalArgument),
    ("blob", OptKind::RequiredArgument),
    ("lua-init", OptKind::RequiredArgument),
    ("lua-gc", OptKind::RequiredArgument),
    ("hostlist", OptKind::RequiredArgument),
    ("hostlist-domains", OptKind::RequiredArgument),
    ("hostlist-exclude", OptKind::RequiredArgument),
    ("hostlist-exclude-domains", OptKind::RequiredArgument),
    ("hostlist-auto", OptKind::RequiredArgument),
    ("hostlist-auto-fail-threshold", OptKind::RequiredArgument),
    ("hostlist-auto-fail-time", OptKind::RequiredArgument),
    ("hostlist-auto-retrans-threshold", OptKind::RequiredArgument),
    ("hostlist-auto-retrans-maxseq", OptKind::RequiredArgument),
    ("hostlist-auto-retrans-reset", OptKind::OptionalArgument),
    ("hostlist-auto-incoming-maxseq", OptKind::RequiredArgument),
    ("hostlist-auto-udp-in", OptKind::RequiredArgument),
    ("hostlist-auto-udp-out", OptKind::RequiredArgument),
    ("hostlist-auto-debug", OptKind::RequiredArgument),
    ("new", OptKind::OptionalArgument),
    ("skip", OptKind::NoArgument),
    ("name", OptKind::RequiredArgument),
    ("template", OptKind::OptionalArgument),
    ("import", OptKind::RequiredArgument),
    ("cookie", OptKind::RequiredArgument),
    ("filter-l3", OptKind::RequiredArgument),
    ("filter-tcp", OptKind::RequiredArgument),
    ("filter-udp", OptKind::RequiredArgument),
    ("filter-icmp", OptKind::RequiredArgument),
    ("filter-ipp", OptKind::RequiredArgument),
    ("filter-l7", OptKind::RequiredArgument),
    ("filter-applist", OptKind::RequiredArgument),
    ("filter-applist-neg", OptKind::OptionalArgument),
    ("filter-app-status", OptKind::RequiredArgument),
    ("ipset", OptKind::RequiredArgument),
    ("ipset-ip", OptKind::RequiredArgument),
    ("ipset-exclude", OptKind::RequiredArgument),
    ("ipset-exclude-ip", OptKind::RequiredArgument),
    ("payload", OptKind::RequiredArgument),
    ("in-range", OptKind::RequiredArgument),
    ("out-range", OptKind::RequiredArgument),
    ("lua-desync", OptKind::RequiredArgument),
    ("wf-iface", OptKind::RequiredArgument),
    ("wf-l3", OptKind::RequiredArgument),
    ("wf-tcp-in", OptKind::RequiredArgument),
    ("wf-tcp-out", OptKind::RequiredArgument),
    ("wf-udp-in", OptKind::RequiredArgument),
    ("wf-udp-out", OptKind::RequiredArgument),
    ("wf-tcp-empty", OptKind::OptionalArgument),
    ("wf-icmp-in", OptKind::RequiredArgument),
    ("wf-icmp-out", OptKind::RequiredArgument),
    ("wf-ipp-in", OptKind::RequiredArgument),
    ("wf-ipp-out", OptKind::RequiredArgument),
    ("wf-raw", OptKind::RequiredArgument),
    ("wf-raw-part", OptKind::RequiredArgument),
    ("wf-raw-filter", OptKind::RequiredArgument),
    ("wf-filter-lan", OptKind::RequiredArgument),
    ("wf-filter-loopback", OptKind::RequiredArgument),
    ("wf-priority", OptKind::RequiredArgument),
    ("wf-save", OptKind::RequiredArgument),
    ("wf-dup-check", OptKind::OptionalArgument),
    ("ssid-filter", OptKind::RequiredArgument),
    ("ssid-filter-neg", OptKind::OptionalArgument),
    ("nlm-filter", OptKind::RequiredArgument),
    ("nlm-filter-neg", OptKind::OptionalArgument),
    ("nlm-list", OptKind::OptionalArgument),
    ("applist", OptKind::RequiredArgument),
];

fn lookup_option(name: &str) -> Option<OptKind> {
    OPTION_CATALOG
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, k)| *k)
}

/// Parity C `atoi`: skip leading ASCII whitespace, optional sign,
/// digits; stop at the first non-digit; zero when no digits. Used
/// only where the reference uses bare `atoi` (lib.rs divergence
/// note 5); saturating on overflow (reference is UB there).
fn atoi_like(s: &str) -> i64 {
    let mut chars = s.char_indices().peekable();
    while let Some(&(_, c)) = chars.peek() {
        if c.is_ascii_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
    let mut neg = false;
    if let Some(&(_, c)) = chars.peek()
        && (c == '+' || c == '-')
    {
        neg = c == '-';
        chars.next();
    }
    let mut acc: i64 = 0;
    while let Some(&(_, c)) = chars.peek() {
        if c.is_ascii_digit() {
            acc = acc
                .saturating_mul(10)
                .saturating_add(i64::from(c as u8 - b'0'));
            chars.next();
        } else {
            break;
        }
    }
    if neg { -acc } else { acc }
}

/// Parity `!optarg || atoi(optarg)` (the reference's optional-bool
/// idiom): absent argument is true, present uses [`atoi_like`].
fn bool_arg(v: Option<&str>) -> bool {
    match v {
        None => true,
        Some(s) => atoi_like(s) != 0,
    }
}

/// Required-integer extraction: leading whitespace + digits,
/// trailing junk ignored (parity `sscanf("%u")` conversion), signs
/// rejected (tightened — lib.rs divergence note 5).
fn uint_leading(option: &'static str, s: &str) -> Result<u64, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option,
        value: s.to_owned(),
        reason: "expected unsigned integer",
    };
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(invalid());
    }
    digits.parse().map_err(|_| invalid())
}

/// Signed variant of [`uint_leading`] for the reference's `atoi`-
/// based options with range checks (sign accepted — parity).
fn int_leading(option: &'static str, s: &str) -> Result<i64, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option,
        value: s.to_owned(),
        reason: "expected integer",
    };
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (neg, rest) = match trimmed.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(invalid());
    }
    let v: i64 = digits.parse().map_err(|_| invalid())?;
    Ok(if neg { -v } else { v })
}

/// Parity `--ctrack-timeouts` (`sscanf("%u:%u:%u:%u")` with a
/// minimum of 3 conversions): exactly 3 or 4 components, each a
/// leading unsigned integer (tightened against sscanf's junk
/// tolerance — lib.rs divergence note 5). With 3 components the udp
/// timeout keeps its current value (parity: the 4th conversion does
/// not fire).
fn parse_ctrack_timeouts(s: &str) -> Result<Vec<u32>, DpiError> {
    let parts: Vec<&str> = s.split(':').collect();
    if !(3..=4).contains(&parts.len()) {
        return Err(DpiError::InvalidValue {
            option: "--ctrack-timeouts",
            value: s.to_owned(),
            reason: "expected syn:est:fin[:udp]",
        });
    }
    parts
        .iter()
        .map(|p| {
            let v = uint_leading("--ctrack-timeouts", p)?;
            u32::try_from(v).map_err(|_| DpiError::InvalidValue {
                option: "--ctrack-timeouts",
                value: s.to_owned(),
                reason: "component out of u32 range",
            })
        })
        .collect()
}

/// `--chdir` value (parity `IDX_CHDIR`: explicit argument or the
/// `EXEDIR` env fallback; env resolution is deferred to the runtime
/// — lib.rs divergence note 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chdir {
    Value(String),
    FromEnv,
}

/// `--applist` spec (parity `applist_add_spec`: `name:spec` where
/// spec is `@file` or a comma-separated trimmed process list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplSource {
    File(String),
    Processes(Vec<String>),
}

/// A declared `--applist` collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplSpec {
    pub name: String,
    pub source: ApplSource,
}

/// Parity `applist_add_spec` grammar. The reference merges a
/// repeated name into the existing collection (`applist_add_checked`
/// is idempotent); the engine parser keeps specs in declaration
/// order and merging is a runtime concern (slice 10c).
fn parse_appl_spec(spec: &str) -> Result<ApplSpec, DpiError> {
    let invalid = || DpiError::InvalidValue {
        option: "--applist",
        value: spec.to_owned(),
        reason: "applist grammar: name:@file|proc1,proc2",
    };
    let Some(sep) = spec.find(':') else {
        return Err(invalid()); // parity: !sep
    };
    if sep == 0 {
        return Err(invalid()); // parity: sep == copy (empty name)
    }
    let (name, rest) = spec.split_at(sep);
    let name = name.trim();
    if name.is_empty() {
        return Err(invalid()); // parity: trim(empty)
    }
    // parity: !sep[1] — empty spec body
    let Some(body) = rest.strip_prefix(':') else {
        return Err(invalid());
    };
    if body.is_empty() {
        return Err(invalid());
    }
    let source = if let Some(file) = body.strip_prefix('@') {
        if file.is_empty() {
            return Err(invalid()); // parity: sep[1] check
        }
        ApplSource::File(file.to_owned())
    } else {
        let mut procs = Vec::new();
        for p in body.split(',') {
            let p = p.trim();
            if p.is_empty() {
                return Err(invalid()); // parity: !*p
            }
            procs.push(p.to_owned());
        }
        ApplSource::Processes(procs)
    };
    Ok(ApplSpec {
        name: name.to_owned(),
        source,
    })
}

/// Debug log target (parity `enum log_target`, non-Android subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DebugTarget {
    #[default]
    Console,
    File,
    Syslog,
}

/// Connection-tracking timeouts (parity `ctrack_t_*`; defaults from
/// `conntrack_base.h`: SYN 60, EST 300, FIN 60, UDP 60).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtrackTimeouts {
    pub syn: u32,
    pub est: u32,
    pub fin: u32,
    pub udp: u32,
}

impl Default for CtrackTimeouts {
    fn default() -> Self {
        Self {
            syn: 60,
            est: 300,
            fin: 60,
            udp: 60,
        }
    }
}

/// Global engine arguments (parity `struct params_s`, `__CYGWIN__`
/// subset; defaults from `init_params`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineArgs {
    /// `--debug` on/off (parity `debug`).
    pub debug: bool,
    /// `--debug` target (parity `debug_target`).
    pub debug_target: DebugTarget,
    /// `--debug=@file` path (parity `debug_logfile`; file creation
    /// deferred).
    pub debug_logfile: Option<String>,
    /// `--dry-run` (parity `bDry`).
    pub dry_run: bool,
    /// `--intercept` (parity `intercept`, default true).
    pub intercept: bool,
    /// `--interpreter` (parity `no_sandbox`).
    pub no_sandbox: bool,
    /// `--lua-mods=N` (parity `no_lua_mods = !atoi`).
    pub no_lua_mods: bool,
    /// `--fuzz=N` (parity `fuzz`).
    pub fuzz: u32,
    /// `--version` requested (parity: the reference exits during
    /// parsing; deferred to the runtime — lib.rs note 6).
    pub version_requested: bool,
    /// `--comment` value (parity: the reference ignores it).
    pub comment: Option<String>,
    /// `--daemon` (parity `daemon`).
    pub daemon: bool,
    /// `--chdir` (parity `chdir`; the reference changes dir at parse
    /// time, Aeris defers).
    pub chdir: Option<Chdir>,
    /// `--pidfile` path (parity `pidfile`; creation deferred).
    pub pidfile: Option<String>,
    /// `--ctrack-timeouts` (parity `ctrack_t_*`).
    pub ctrack_timeouts: CtrackTimeouts,
    /// `--ctrack-disable` (parity `ctrack_disable`).
    pub ctrack_disable: bool,
    /// `--server` (parity `server`).
    pub server: bool,
    /// `--ipcache-lifetime` (parity `ipcache_lifetime`, default
    /// 7200 — `IPCACHE_LIFETIME`).
    pub ipcache_lifetime: u32,
    /// `--ipcache-hostname` (parity `cache_hostname`).
    pub cache_hostname: bool,
    /// `--payload-disable` (parity `payload_disable`; default
    /// `1 << L7P_NONE`).
    pub payload_disable: L7PMask,
    /// `--reasm-disable` (parity `reasm_payload_disable`).
    pub reasm_payload_disable: L7PMask,
    /// `--writable` enable (parity `writable_dir_enable`).
    pub writable_enable: bool,
    /// `--writable[=dir]` path (parity `writable_dir`; empty when
    /// the option has no argument).
    pub writable_dir: Option<String>,
    /// `--blob` specs (parity `blobs`; the content loading rides the
    /// engine build — 10g-6в).
    pub blobs: Vec<BlobSpec>,
    /// `--lua-init` sources (parity `lua_init_scripts`).
    pub lua_init_scripts: Vec<LuaInitSource>,
    /// `--lua-gc` in milliseconds (parity `lua_gc`; default
    /// `LUA_GC_INTERVAL * 1000` = 60000).
    pub lua_gc: u64,
    /// `--hostlist-auto-debug` path (parity
    /// `hostlist_auto_debuglog`; creation deferred).
    pub hostlist_auto_debuglog: Option<String>,
    /// WinDivert capture parameters (parity `__CYGWIN__` fields).
    pub capture: CaptureParams,
    /// `--applist` collections (parity `applists`).
    pub applists: Vec<ApplSpec>,
    /// parity `applist_present`.
    pub applist_present: bool,
    /// `--nlm-list` request (parity: the reference lists NLM
    /// networks and exits; deferred to the runtime).
    pub nlm_list_requested: Option<bool>,
}

impl Default for EngineArgs {
    /// Parity `init_params` (Windows subset).
    fn default() -> Self {
        Self {
            debug: false,
            debug_target: DebugTarget::Console,
            debug_logfile: None,
            dry_run: false,
            intercept: true,
            no_sandbox: false,
            no_lua_mods: false,
            fuzz: 0,
            version_requested: false,
            comment: None,
            daemon: false,
            chdir: None,
            pidfile: None,
            ctrack_timeouts: CtrackTimeouts::default(),
            ctrack_disable: false,
            server: false,
            ipcache_lifetime: 7200,
            cache_hostname: false,
            payload_disable: L7PMask(crate::l7::PAYLOAD_DISABLE_DEFAULT),
            reasm_payload_disable: L7PMask(crate::l7::PAYLOAD_DISABLE_DEFAULT),
            writable_enable: false,
            writable_dir: None,
            blobs: Vec::new(),
            lua_init_scripts: Vec::new(),
            lua_gc: 60_000,
            hostlist_auto_debuglog: None,
            capture: CaptureParams::default(),
            applists: Vec::new(),
            applist_present: false,
            nlm_list_requested: None,
        }
    }
}

/// The parsed strategy set: engine arguments plus profiles and
/// templates plus parity warnings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrategySet {
    pub engine: EngineArgs,
    /// User profiles in declaration order, followed by the
    /// `no_action` default profile (parity: added unconditionally
    /// after the getopt loop).
    pub profiles: Vec<DesyncProfile>,
    /// Templates in declaration order (parity `desync_templates`).
    pub templates: Vec<DesyncProfile>,
    /// Parity warnings (empty-filter profiles).
    pub warnings: Vec<String>,
}

impl StrategySet {
    /// Parse a winws2-style token list. Tokens are expected
    /// pre-split and quote-stripped (BAT/CRT layer); `@file`/`$file`
    /// as the FIRST token switches to config-file mode (the file is
    /// read and tokenized, replacing the whole list — parity
    /// `argv[1]` check; remaining arguments ignored).
    pub fn from_tokens(tokens: &[String]) -> Result<StrategySet, DpiError> {
        let owned;
        let tokens = if let Some(resolved) = tokenizer::resolve_config_file(tokens)? {
            owned = resolved;
            &owned
        } else {
            tokens
        };
        Parser::new().run(tokens)
    }
}

/// Which profile collection a list option targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListKind {
    Hl,
    HlExclude,
    Ips,
    IpsExclude,
}

/// Which anonymous pointer a list option accumulates into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnonKind {
    Hl,
    HlExclude,
    Ips,
    IpsExclude,
}

/// Parser state machine (parity: `main()` locals `bSkip`,
/// `bTemplate`, `payload_type`, `range_in`, `range_out`, anon list
/// pointers, profile/template counters).
struct Parser {
    engine: EngineArgs,
    profiles: Vec<DesyncProfile>,
    templates: Vec<DesyncProfile>,
    /// parity `desync_profile_count`.
    count: u32,
    /// parity `desync_template_count`.
    tpl_count: u32,
    b_skip: bool,
    b_template: bool,
    payload_type: L7PMask,
    range_in: PacketRange,
    range_out: PacketRange,
    /// indices into the current profile's collections (parity anon
    /// pointers; reset on `--new`).
    anon_hl: Option<usize>,
    anon_hl_exclude: Option<usize>,
    anon_ips: Option<usize>,
    anon_ips_exclude: Option<usize>,
}

impl Parser {
    fn new() -> Self {
        // parity: the initial anonymous profile is created BEFORE
        // the getopt loop with n = ++desync_profile_count = 1.
        let initial = DesyncProfile {
            n: 1,
            ..DesyncProfile::default()
        };
        Self {
            engine: EngineArgs::default(),
            profiles: vec![initial],
            templates: Vec::new(),
            count: 1,
            tpl_count: 0,
            b_skip: false,
            b_template: false,
            payload_type: L7PMask::ALL,
            range_in: RANGE_NEVER,
            range_out: RANGE_ALWAYS,
            anon_hl: None,
            anon_hl_exclude: None,
            anon_ips: None,
            anon_ips_exclude: None,
        }
    }

    fn current(&mut self) -> &mut DesyncProfile {
        self.profiles.last_mut().expect("profile list never empty")
    }

    fn run(mut self, tokens: &[String]) -> Result<StrategySet, DpiError> {
        let mut i = 0;
        while i < tokens.len() {
            let tok = &tokens[i];
            // strict `--name[=value]` (lib.rs divergence note 2: no
            // single-dash / abbreviation forms).
            let Some(body) = tok.strip_prefix("--") else {
                return Err(DpiError::UnexpectedToken(tok.clone()));
            };
            let (name, inline_val) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_owned())),
                None => (body, None),
            };
            let kind =
                lookup_option(name).ok_or_else(|| DpiError::UnknownOption(format!("--{name}")))?;
            let value = match kind {
                OptKind::NoArgument => {
                    if inline_val.is_some() {
                        return Err(DpiError::UnexpectedArgument(format!("--{name}")));
                    }
                    None
                }
                // getopt: an optional argument is only accepted in
                // the `--name=value` form, never as the next token.
                OptKind::OptionalArgument => inline_val,
                OptKind::RequiredArgument => match inline_val {
                    Some(v) => Some(v),
                    None => {
                        i += 1;
                        match tokens.get(i) {
                            Some(v) => Some(v.clone()),
                            None => {
                                return Err(DpiError::MissingArgument(format!("--{name}")));
                            }
                        }
                    }
                },
            };
            i += 1;
            self.dispatch(name, value.as_deref())?;
        }
        self.finish()
    }

    /// Register a file list reference into one of the current
    /// profile's collections with the parity per-profile duplicate
    /// check (realpath dedup is a slice-10b runtime concern).
    /// Parity: a file registration does NOT touch the anon pointer
    /// (`RegisterHostlist`/`RegisterIpset` with a filename never
    /// reuses it).
    fn register_file_list(
        &mut self,
        option: &'static str,
        value: &str,
        kind: ListKind,
    ) -> Result<(), DpiError> {
        let dp = self.profiles.last_mut().expect("profile list never empty");
        let collection = match kind {
            ListKind::Hl => &mut dp.hl_collection,
            ListKind::HlExclude => &mut dp.hl_collection_exclude,
            ListKind::Ips => &mut dp.ips_collection,
            ListKind::IpsExclude => &mut dp.ips_collection_exclude,
        };
        if collection
            .iter()
            .any(|s| *s == ListSource::File(value.to_owned()))
        {
            return Err(DpiError::InvalidValue {
                option,
                value: value.to_owned(),
                reason: "duplicate registration within profile",
            });
        }
        collection.push(ListSource::File(value.to_owned()));
        Ok(())
    }

    /// Append inline items to the anonymous list reference of the
    /// current profile (parity: repeated `--hostlist-domains` /
    /// `--ipset-ip` accumulate into one anon reference per profile;
    /// the anon pointer is reset only on `--new`).
    fn append_anon_items(&mut self, items: &[String], kind: AnonKind) {
        let dp = self.profiles.last_mut().expect("profile list never empty");
        let anon = match kind {
            AnonKind::Hl => &mut self.anon_hl,
            AnonKind::HlExclude => &mut self.anon_hl_exclude,
            AnonKind::Ips => &mut self.anon_ips,
            AnonKind::IpsExclude => &mut self.anon_ips_exclude,
        };
        let idx = match *anon {
            Some(idx) => idx,
            None => {
                let collection = match kind {
                    AnonKind::Hl => &mut dp.hl_collection,
                    AnonKind::HlExclude => &mut dp.hl_collection_exclude,
                    AnonKind::Ips => &mut dp.ips_collection,
                    AnonKind::IpsExclude => &mut dp.ips_collection_exclude,
                };
                collection.push(ListSource::Inline(Vec::new()));
                let idx = collection.len() - 1;
                *anon = Some(idx);
                idx
            }
        };
        let collection = match kind {
            AnonKind::Hl => &mut dp.hl_collection,
            AnonKind::HlExclude => &mut dp.hl_collection_exclude,
            AnonKind::Ips => &mut dp.ips_collection,
            AnonKind::IpsExclude => &mut dp.ips_collection_exclude,
        };
        if let Some(ListSource::Inline(v)) = collection.get_mut(idx) {
            v.extend(items.iter().cloned());
        }
    }

    fn dispatch(&mut self, name: &str, v: Option<&str>) -> Result<(), DpiError> {
        match name {
            // -- global options --
            "debug" => {
                // parity IDX_DEBUG: @file / syslog / 0|1 first-char
                // check; tightened to exactly "0"/"1".
                match v {
                    None => {
                        self.engine.debug = true;
                        self.engine.debug_target = DebugTarget::Console;
                    }
                    Some(s) => {
                        if let Some(path) = s.strip_prefix('@') {
                            self.engine.debug = true;
                            self.engine.debug_target = DebugTarget::File;
                            self.engine.debug_logfile = Some(path.to_owned());
                        } else if s == "syslog" {
                            self.engine.debug = true;
                            self.engine.debug_target = DebugTarget::Syslog;
                        } else if s == "0" || s == "1" {
                            self.engine.debug = s == "1";
                            self.engine.debug_target = DebugTarget::Console;
                        } else {
                            return Err(DpiError::InvalidValue {
                                option: "--debug",
                                value: s.to_owned(),
                                reason: "expected @file, syslog, 0 or 1",
                            });
                        }
                    }
                }
            }
            "dry-run" => self.engine.dry_run = true,
            "intercept" => self.engine.intercept = bool_arg(v),
            "interpreter" => self.engine.no_sandbox = true,
            "lua-mods" => {
                // parity: no_lua_mods = !atoi(optarg)
                let n = int_leading("--lua-mods", v.unwrap_or(""))?;
                self.engine.no_lua_mods = n == 0;
            }
            "fuzz" => {
                let n = uint_leading("--fuzz", v.unwrap_or(""))?;
                self.engine.fuzz = u32::try_from(n).map_err(|_| DpiError::InvalidValue {
                    option: "--fuzz",
                    value: v.unwrap_or("").to_owned(),
                    reason: "out of u32 range",
                })?;
            }
            "version" => self.engine.version_requested = true,
            "comment" => self.engine.comment = v.map(|s| s.to_owned()),
            "daemon" => self.engine.daemon = true,
            "chdir" => {
                self.engine.chdir = Some(match v {
                    Some(d) => Chdir::Value(d.to_owned()),
                    None => Chdir::FromEnv,
                });
            }
            "pidfile" => self.engine.pidfile = Some(v.unwrap_or("").to_owned()),
            "ctrack-timeouts" => {
                let vals = parse_ctrack_timeouts(v.unwrap_or(""))?;
                self.engine.ctrack_timeouts.syn = vals[0];
                self.engine.ctrack_timeouts.est = vals[1];
                self.engine.ctrack_timeouts.fin = vals[2];
                if vals.len() == 4 {
                    self.engine.ctrack_timeouts.udp = vals[3];
                }
            }
            "ctrack-disable" => self.engine.ctrack_disable = bool_arg(v),
            "server" => self.engine.server = bool_arg(v),
            "ipcache-lifetime" => {
                let n = uint_leading("--ipcache-lifetime", v.unwrap_or(""))?;
                self.engine.ipcache_lifetime =
                    u32::try_from(n).map_err(|_| DpiError::InvalidValue {
                        option: "--ipcache-lifetime",
                        value: v.unwrap_or("").to_owned(),
                        reason: "out of u32 range",
                    })?;
            }
            "ipcache-hostname" => self.engine.cache_hostname = bool_arg(v),
            "payload-disable" => {
                // parity: no argument -> L7P_ALL (0); argument -> list
                self.engine.payload_disable = match v {
                    None => L7PMask::ALL,
                    Some(s) => L7PMask::parse_list("--payload-disable", s)?,
                };
            }
            "reasm-disable" => {
                self.engine.reasm_payload_disable = match v {
                    None => L7PMask::ALL,
                    Some(s) => L7PMask::parse_list("--reasm-disable", s)?,
                };
            }
            "writable" => {
                self.engine.writable_enable = true;
                self.engine.writable_dir = v.map(|s| s.to_owned());
            }
            "blob" => {
                let spec = parse_blob_spec(v.unwrap_or(""))?;
                if self.engine.blobs.iter().any(|b| b.name == spec.name) {
                    return Err(DpiError::DuplicateBlob(spec.name.clone()));
                }
                self.engine.blobs.push(spec);
            }
            "lua-init" => self
                .engine
                .lua_init_scripts
                .push(LuaInitSource::parse(v.unwrap_or(""))),
            "lua-gc" => {
                // parity: atoi, must be >= 0, stored as i * 1000 msec
                let i = int_leading("--lua-gc", v.unwrap_or(""))?;
                if i < 0 {
                    return Err(DpiError::InvalidValue {
                        option: "--lua-gc",
                        value: v.unwrap_or("").to_owned(),
                        reason: "must be >=0",
                    });
                }
                self.engine.lua_gc = (i as u64) * 1000;
            }
            "hostlist-auto-debug" => {
                self.engine.hostlist_auto_debuglog = Some(v.unwrap_or("").to_owned());
            }

            // -- capture (wf-*) options --
            "wf-iface" => {
                self.engine.capture.iface = Some(capture::parse_iface(v.unwrap_or(""))?);
            }
            "wf-l3" => {
                capture::merge_l3(
                    v.unwrap_or(""),
                    &mut self.engine.capture.ipv4,
                    &mut self.engine.capture.ipv6,
                )?;
            }
            "wf-tcp-in" => {
                self.engine.capture.tcp_in = capture::wf_list(v.unwrap_or(""), PortFilter::parse)?;
            }
            "wf-tcp-out" => {
                self.engine.capture.tcp_out = capture::wf_list(v.unwrap_or(""), PortFilter::parse)?;
            }
            "wf-udp-in" => {
                self.engine.capture.udp_in = capture::wf_list(v.unwrap_or(""), PortFilter::parse)?;
            }
            "wf-udp-out" => {
                self.engine.capture.udp_out = capture::wf_list(v.unwrap_or(""), PortFilter::parse)?;
            }
            "wf-icmp-in" => {
                self.engine.capture.icmp_in = capture::wf_list(v.unwrap_or(""), IcmpFilter::parse)?;
            }
            "wf-icmp-out" => {
                self.engine.capture.icmp_out =
                    capture::wf_list(v.unwrap_or(""), IcmpFilter::parse)?;
            }
            "wf-ipp-in" => {
                self.engine.capture.ipp_in = capture::wf_list(v.unwrap_or(""), IppFilter::parse)?;
            }
            "wf-ipp-out" => {
                self.engine.capture.ipp_out = capture::wf_list(v.unwrap_or(""), IppFilter::parse)?;
            }
            "wf-raw" => self.engine.capture.raw = Some(v.unwrap_or("").to_owned()),
            "wf-raw-part" => self
                .engine
                .capture
                .raw_part
                .push(v.unwrap_or("").to_owned()),
            "wf-raw-filter" => self.engine.capture.raw_filter = Some(v.unwrap_or("").to_owned()),
            "wf-tcp-empty" => self.engine.capture.tcp_empty = bool_arg(v),
            "wf-filter-lan" => {
                // parity: required argument, !!atoi
                let n = int_leading("--wf-filter-lan", v.unwrap_or(""))?;
                self.engine.capture.filter_lan = n != 0;
            }
            "wf-filter-loopback" => {
                let n = int_leading("--wf-filter-loopback", v.unwrap_or(""))?;
                self.engine.capture.filter_loopback = n != 0;
            }
            "wf-priority" => {
                self.engine.capture.priority = capture::parse_priority(v.unwrap_or(""))?;
            }
            "wf-save" => self.engine.capture.save = Some(v.unwrap_or("").to_owned()),
            "wf-dup-check" => self.engine.capture.dup_check = bool_arg(v),
            "ssid-filter" => {
                // parity parse_strlist: appends to the existing list
                self.engine
                    .capture
                    .ssid_filter
                    .extend(split_list_items(v.unwrap_or("")));
            }
            "ssid-filter-neg" => self.engine.capture.ssid_filter_neg = bool_arg(v),
            "nlm-filter" => {
                self.engine
                    .capture
                    .nlm_filter
                    .extend(split_list_items(v.unwrap_or("")));
            }
            "nlm-filter-neg" => self.engine.capture.nlm_filter_neg = bool_arg(v),
            "nlm-list" => {
                // parity: nlm_list(optarg && !strcmp(optarg, "all"))
                // then exit — deferred to the runtime.
                self.engine.nlm_list_requested = Some(v == Some("all"));
            }

            // -- applist declarations --
            "applist" => {
                self.engine.applists.push(parse_appl_spec(v.unwrap_or(""))?);
                self.engine.applist_present = true;
            }

            // -- profile lifecycle --
            "new" => self.handle_new(v)?,
            "skip" => self.b_skip = true,
            "template" => {
                // parity: IDX_TEMPLATE falls through to IDX_NAME
                self.b_template = true;
                if let Some(n) = v {
                    self.current().name = Some(n.to_owned());
                }
            }
            "name" => {
                // required argument: getopt guarantees a value
                self.current().name = Some(v.unwrap_or("").to_owned());
            }
            "import" => {
                let tpl_name = v.unwrap_or("");
                let tpl = self
                    .templates
                    .iter()
                    .find(|t| t.name.as_deref() == Some(tpl_name))
                    .ok_or_else(|| DpiError::TemplateNotFound(tpl_name.to_owned()))?;
                // parity dp_copy into the current profile; clone-then-
                // copy avoids borrowing the template while mutating.
                let tpl = tpl.clone();
                self.current().copy_from(&tpl)?;
                // parity: dp->n = desync_profile_count
                let n = self.count;
                self.current().n = n;
            }
            "cookie" => {
                // parity: no bSkip guard
                self.current().cookie = Some(v.unwrap_or("").to_owned());
            }

            // -- profile filters --
            "filter-l3" => self.current().set_filter_l3(v.unwrap_or(""))?,
            "filter-tcp" => {
                let list = PortFilter::parse_list(v.unwrap_or(""))?;
                self.current().pf_tcp.extend(list);
            }
            "filter-udp" => {
                let list = PortFilter::parse_list(v.unwrap_or(""))?;
                self.current().pf_udp.extend(list);
            }
            "filter-icmp" => {
                let list = IcmpFilter::parse_list(v.unwrap_or(""))?;
                self.current().icf.extend(list);
            }
            "filter-ipp" => {
                let list = IppFilter::parse_list(v.unwrap_or(""))?;
                self.current().ipf.extend(list);
            }
            "filter-l7" => {
                // parity parse_l7_list: resets the mask, then sets
                let mask = L7Mask::parse_list("--filter-l7", v.unwrap_or(""))?;
                let dp = self.current();
                dp.filter_l7 = mask;
                dp.b_filter_l7 = true;
            }
            "filter-applist" => {
                // parity: names must be already declared via --applist
                for item in split_list_items(v.unwrap_or("")) {
                    if !self.engine.applists.iter().any(|a| a.name == item) {
                        return Err(DpiError::ApplistNotFound(item));
                    }
                    self.current().filter_applist.push(item);
                }
            }
            "filter-applist-neg" => {
                self.current().filter_applist_neg = Some(bool_arg(v));
            }
            "filter-app-status" => {
                let status = AppStatus::parse(v.unwrap_or(""))?;
                self.current().filter_app_status = status;
            }

            // -- profile list collections --
            "hostlist" => {
                if self.b_skip {
                    return Ok(());
                }
                self.register_file_list("--hostlist", v.unwrap_or(""), ListKind::Hl)?;
            }
            "hostlist-exclude" => {
                if self.b_skip {
                    return Ok(());
                }
                self.register_file_list(
                    "--hostlist-exclude",
                    v.unwrap_or(""),
                    ListKind::HlExclude,
                )?;
            }
            "hostlist-domains" => {
                if self.b_skip {
                    return Ok(());
                }
                let items = split_list_items(v.unwrap_or(""));
                self.append_anon_items(&items, AnonKind::Hl);
            }
            "hostlist-exclude-domains" => {
                if self.b_skip {
                    return Ok(());
                }
                let items = split_list_items(v.unwrap_or(""));
                self.append_anon_items(&items, AnonKind::HlExclude);
            }
            "hostlist-auto" => {
                if self.b_skip {
                    return Ok(());
                }
                // parity: one auto hostlist per profile; fopen/gzip
                // checks deferred (lib.rs divergence note 6).
                if self.current().hostlist_auto.is_some() {
                    return Err(DpiError::InvalidValue {
                        option: "--hostlist-auto",
                        value: v.unwrap_or("").to_owned(),
                        reason: "only one auto hostlist per profile is supported",
                    });
                }
                self.current().hostlist_auto = Some(ListSource::File(v.unwrap_or("").to_owned()));
            }
            "hostlist-auto-fail-threshold" => {
                // parity: no bSkip guard
                let n = int_leading("--hostlist-auto-fail-threshold", v.unwrap_or(""))?;
                if !(1..=20).contains(&n) {
                    return Err(DpiError::InvalidValue {
                        option: "--hostlist-auto-fail-threshold",
                        value: v.unwrap_or("").to_owned(),
                        reason: "must be within 1..20",
                    });
                }
                self.current().hostlist_auto_fail_threshold = Some(n as i32);
            }
            "hostlist-auto-fail-time" => {
                let n = int_leading("--hostlist-auto-fail-time", v.unwrap_or(""))?;
                if n < 1 {
                    return Err(DpiError::InvalidValue {
                        option: "--hostlist-auto-fail-time",
                        value: v.unwrap_or("").to_owned(),
                        reason: "must be >= 1",
                    });
                }
                self.current().hostlist_auto_fail_time = Some(n as i32);
            }
            "hostlist-auto-retrans-threshold" => {
                let n = int_leading("--hostlist-auto-retrans-threshold", v.unwrap_or(""))?;
                if !(2..=10).contains(&n) {
                    return Err(DpiError::InvalidValue {
                        option: "--hostlist-auto-retrans-threshold",
                        value: v.unwrap_or("").to_owned(),
                        reason: "must be within 2..10",
                    });
                }
                self.current().hostlist_auto_retrans_threshold = Some(n as i32);
            }
            "hostlist-auto-retrans-maxseq" => {
                let n = uint_leading("--hostlist-auto-retrans-maxseq", v.unwrap_or(""))?;
                self.current().hostlist_auto_retrans_maxseq =
                    Some(u32::try_from(n).map_err(|_| DpiError::InvalidValue {
                        option: "--hostlist-auto-retrans-maxseq",
                        value: v.unwrap_or("").to_owned(),
                        reason: "out of u32 range",
                    })?);
            }
            "hostlist-auto-incoming-maxseq" => {
                let n = uint_leading("--hostlist-auto-incoming-maxseq", v.unwrap_or(""))?;
                self.current().hostlist_auto_incoming_maxseq =
                    Some(u32::try_from(n).map_err(|_| DpiError::InvalidValue {
                        option: "--hostlist-auto-incoming-maxseq",
                        value: v.unwrap_or("").to_owned(),
                        reason: "out of u32 range",
                    })?);
            }
            "hostlist-auto-retrans-reset" => {
                self.current().hostlist_auto_retrans_reset = Some(bool_arg(v));
            }
            "hostlist-auto-udp-out" => {
                let n = int_leading("--hostlist-auto-udp-out", v.unwrap_or(""))?;
                self.current().hostlist_auto_udp_out =
                    Some(i32::try_from(n).map_err(|_| DpiError::InvalidValue {
                        option: "--hostlist-auto-udp-out",
                        value: v.unwrap_or("").to_owned(),
                        reason: "out of i32 range",
                    })?);
            }
            "hostlist-auto-udp-in" => {
                let n = int_leading("--hostlist-auto-udp-in", v.unwrap_or(""))?;
                self.current().hostlist_auto_udp_in =
                    Some(i32::try_from(n).map_err(|_| DpiError::InvalidValue {
                        option: "--hostlist-auto-udp-in",
                        value: v.unwrap_or("").to_owned(),
                        reason: "out of i32 range",
                    })?);
            }

            // -- ipset collections --
            "ipset" => {
                if self.b_skip {
                    return Ok(());
                }
                self.register_file_list("--ipset", v.unwrap_or(""), ListKind::Ips)?;
            }
            "ipset-exclude" => {
                if self.b_skip {
                    return Ok(());
                }
                self.register_file_list("--ipset-exclude", v.unwrap_or(""), ListKind::IpsExclude)?;
            }
            "ipset-ip" => {
                if self.b_skip {
                    return Ok(());
                }
                let items = split_list_items(v.unwrap_or(""));
                self.append_anon_items(&items, AnonKind::Ips);
            }
            "ipset-exclude-ip" => {
                if self.b_skip {
                    return Ok(());
                }
                let items = split_list_items(v.unwrap_or(""));
                self.append_anon_items(&items, AnonKind::IpsExclude);
            }

            // -- lua-desync modifiers (parser-level, reset on --new) --
            "payload" => {
                self.payload_type = L7PMask::parse_list("--payload", v.unwrap_or(""))?;
            }
            "in-range" => {
                self.range_in = PacketRange::parse(v.unwrap_or(""))?;
            }
            "out-range" => {
                self.range_out = PacketRange::parse(v.unwrap_or(""))?;
            }
            "lua-desync" => {
                // parity: the call captures the CURRENT modifiers;
                // they persist across calls until --new resets them.
                let call = parse_lua_call(
                    v.unwrap_or(""),
                    self.payload_type,
                    self.range_in,
                    self.range_out,
                )?;
                self.current().lua_desync.push(call);
            }

            _ => {
                // catalog and dispatch must stay in sync; a gap here
                // is a build-time logic error.
                unreachable!("option {name} missing from dispatch")
            }
        }
        Ok(())
    }

    /// Parity `IDX_NEW` lifecycle.
    fn handle_new(&mut self, v: Option<&str>) -> Result<(), DpiError> {
        if self.b_skip {
            // parity: clear+reinit in place, n unchanged
            *self.current() = DesyncProfile {
                n: self.count,
                ..DesyncProfile::default()
            };
            self.b_skip = false;
        } else {
            if self.b_template {
                // parity: duplicate-name check, move to templates
                let cur = self.profiles.last().expect("non-empty");
                if let Some(name) = &cur.name
                    && self
                        .templates
                        .iter()
                        .any(|t| t.name.as_deref() == Some(name.as_str()))
                {
                    return Err(DpiError::TemplateDuplicate(name.clone()));
                }
                self.tpl_count += 1;
                let mut moved = self.profiles.pop().expect("non-empty");
                moved.n = self.tpl_count;
                self.templates.push(moved);
            } else {
                self.count += 1;
            }
            self.profiles.push(DesyncProfile {
                n: self.count,
                ..DesyncProfile::default()
            });
        }
        // parity: name from optarg on the (new) current profile
        if let Some(name) = v {
            self.current().name = Some(name.to_owned());
        }
        // parity: anon lists + modifiers reset
        self.anon_hl = None;
        self.anon_hl_exclude = None;
        self.anon_ips = None;
        self.anon_ips_exclude = None;
        self.payload_type = L7PMask::ALL;
        self.range_in = RANGE_NEVER;
        self.range_out = RANGE_ALWAYS;
        self.b_template = false;
        Ok(())
    }

    /// Parity post-loop final block.
    fn finish(mut self) -> Result<StrategySet, DpiError> {
        if self.b_skip {
            // parity: LIST_REMOVE + destroy, count--
            self.profiles.pop();
            self.count = self.count.saturating_sub(1);
        } else if self.b_template {
            // parity: duplicate check, move to templates, count--
            let cur = self.profiles.last().expect("non-empty");
            if let Some(name) = &cur.name
                && self
                    .templates
                    .iter()
                    .any(|t| t.name.as_deref() == Some(name.as_str()))
            {
                return Err(DpiError::TemplateDuplicate(name.clone()));
            }
            self.tpl_count += 1;
            let mut moved = self.profiles.pop().expect("non-empty");
            moved.n = self.tpl_count;
            self.templates.push(moved);
            self.count = self.count.saturating_sub(1);
        }
        // parity: the no_action default profile is added
        // unconditionally after the getopt loop.
        self.profiles.push(DesyncProfile {
            name: Some("no_action".to_owned()),
            ..DesyncProfile::default()
        });
        // parity warnings: profiles with n != 0, n < count and an
        // empty filter are unreachable.
        let mut warnings = Vec::new();
        for p in &self.profiles {
            if p.n != 0 && p.n < self.count && p.is_empty_filter() {
                warnings.push(format!(
                    "Profile {} ({}) has empty filter. Everything after this profile is unreachable.",
                    p.n,
                    p.name.as_deref().unwrap_or("noname")
                ));
            }
        }
        Ok(StrategySet {
            engine: self.engine,
            profiles: self.profiles,
            templates: self.templates,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn parse(items: &[&str]) -> Result<StrategySet, DpiError> {
        StrategySet::from_tokens(&toks(items))
    }

    #[test]
    fn engine_defaults_parity() {
        let s = parse(&[]).unwrap();
        assert!(s.engine.intercept); // init_params: intercept = true
        assert_eq!(s.engine.ctrack_timeouts.syn, 60);
        assert_eq!(s.engine.ctrack_timeouts.est, 300);
        assert_eq!(s.engine.ctrack_timeouts.fin, 60);
        assert_eq!(s.engine.ctrack_timeouts.udp, 60);
        assert_eq!(s.engine.ipcache_lifetime, 7200);
        assert_eq!(s.engine.lua_gc, 60_000);
        assert_eq!(s.engine.payload_disable.0, 1 << 31);
        assert_eq!(s.engine.reasm_payload_disable.0, 1 << 31);
        // the no_action default profile is always present
        let last = s.profiles.last().unwrap();
        assert_eq!(last.name.as_deref(), Some("no_action"));
        assert_eq!(last.n, 0);
    }

    #[test]
    fn unknown_and_malformed_options() {
        // Linux-only options are unknown in the Windows catalog
        assert!(matches!(
            parse(&["--qnum=3"]),
            Err(DpiError::UnknownOption(_))
        ));
        assert!(matches!(
            parse(&["--filter-ssid=x"]),
            Err(DpiError::UnknownOption(_))
        ));
        assert!(matches!(
            parse(&["--nosuchopt"]),
            Err(DpiError::UnknownOption(_))
        ));
        // no-argument option with a value
        assert!(matches!(
            parse(&["--skip=1"]),
            Err(DpiError::UnexpectedArgument(_))
        ));
        // required argument missing
        assert!(matches!(
            parse(&["--name"]),
            Err(DpiError::MissingArgument(_))
        ));
        // positional token rejected (parity: help+exit)
        assert!(matches!(
            parse(&["garbage"]),
            Err(DpiError::UnexpectedToken(_))
        ));
        // single-dash form rejected (divergence note 2)
        assert!(matches!(
            parse(&["-name=x"]),
            Err(DpiError::UnexpectedToken(_))
        ));
    }

    #[test]
    fn optional_argument_only_via_equals() {
        // getopt semantics: `--intercept 0` leaves intercept at the
        // default (true) and "0" becomes a positional -> error
        assert!(parse(&["--intercept", "0"]).is_err());
        let s = parse(&["--intercept=0"]).unwrap();
        assert!(!s.engine.intercept);
        let s = parse(&["--intercept"]).unwrap();
        assert!(s.engine.intercept);
    }

    #[test]
    fn required_argument_next_token() {
        let s = parse(&["--name", "MyProfile", "--skip"]).unwrap();
        // initial profile named, then skipped -> discarded at finish
        assert!(s.profiles.is_empty() || s.profiles.len() == 1);
        let last = s.profiles.last().unwrap();
        assert_eq!(last.name.as_deref(), Some("no_action"));
    }

    #[test]
    fn ctrack_timeouts_grammar() {
        let s = parse(&["--ctrack-timeouts=1:2:3:4"]).unwrap();
        assert_eq!(s.engine.ctrack_timeouts.syn, 1);
        assert_eq!(s.engine.ctrack_timeouts.est, 2);
        assert_eq!(s.engine.ctrack_timeouts.fin, 3);
        assert_eq!(s.engine.ctrack_timeouts.udp, 4);
        // 3 components: udp keeps the default
        let s = parse(&["--ctrack-timeouts=1:2:3"]).unwrap();
        assert_eq!(s.engine.ctrack_timeouts.udp, 60);
        // invalid forms
        assert!(parse(&["--ctrack-timeouts=1:2"]).is_err());
        assert!(parse(&["--ctrack-timeouts=1:2:3:4:5"]).is_err());
        assert!(parse(&["--ctrack-timeouts=1:x:3"]).is_err());
    }

    #[test]
    fn profile_lifecycle_basic() {
        // parity trace: the initial anonymous profile P0 (n=1) stays
        // in the list; each non-template --new appends with n=++count
        let s = parse(&[
            "--new=A",
            "--filter-tcp=443",
            "--lua-desync=fake",
            "--new=B",
            "--filter-udp=443",
            "--lua-desync=multisplit",
        ])
        .unwrap();
        // P0(n=1) + A(n=2) + B(n=3) + no_action(n=0)
        assert_eq!(s.profiles.len(), 4);
        assert_eq!(s.profiles[0].n, 1);
        assert_eq!(s.profiles[0].name, None); // P0 anonymous
        assert!(s.profiles[0].is_empty_filter());
        assert_eq!(s.profiles[1].n, 2);
        assert_eq!(s.profiles[1].name.as_deref(), Some("A"));
        assert_eq!(s.profiles[2].n, 3);
        assert_eq!(s.profiles[2].name.as_deref(), Some("B"));
        assert_eq!(s.profiles[3].n, 0);
        assert_eq!(s.profiles[3].name.as_deref(), Some("no_action"));
        assert_eq!(s.profiles[1].pf_tcp.len(), 1);
        assert_eq!(s.profiles[1].lua_desync.len(), 1);
        assert_eq!(s.profiles[2].pf_udp.len(), 1);
        // P0 empty and not last -> parity warning
        assert_eq!(s.warnings.len(), 1);
        assert!(s.warnings[0].contains("Profile 1 (noname)"));
    }

    #[test]
    fn template_import_flowseal_pattern() {
        // parity trace of the Flowseal template i/h pattern
        let s = parse(&[
            "--template=i",
            "--ipset-exclude=ex1.txt",
            "--new",
            "--template=h",
            "--hostlist-exclude=ex2.txt",
            "--import=i",
            "--new",
            "--name=Domain Quic",
            "--filter-udp=443",
            "--import=h",
            "--lua-desync=fake",
        ])
        .unwrap();
        assert_eq!(s.templates.len(), 2);
        assert_eq!(s.templates[0].name.as_deref(), Some("i"));
        assert_eq!(s.templates[0].n, 1);
        assert_eq!(s.templates[1].name.as_deref(), Some("h"));
        assert_eq!(s.templates[1].n, 2);
        // template h imported template i's ipset-exclude (APPEND)
        assert_eq!(s.templates[1].ips_collection_exclude.len(), 1);
        // user profiles: initial anonymous (n=1, moved? no — template
        // moves happened, so profiles are: P1 after first --new
        // (n=1), then "Domain Quic" reuses it) + no_action
        assert_eq!(s.profiles.len(), 2);
        let dp = &s.profiles[0];
        assert_eq!(dp.name.as_deref(), Some("Domain Quic"));
        assert_eq!(dp.n, 1);
        // imported h's hostlist-exclude + i's ipset-exclude (via h)
        assert_eq!(dp.hl_collection_exclude.len(), 1);
        assert_eq!(dp.ips_collection_exclude.len(), 1);
        assert_eq!(dp.lua_desync.len(), 1);
    }

    #[test]
    fn template_duplicate_error() {
        // mid-loop duplicate
        assert!(matches!(
            parse(&["--template=i", "--new", "--template=i", "--new",]),
            Err(DpiError::TemplateDuplicate(_))
        ));
        // trailing duplicate (finish block)
        assert!(matches!(
            parse(&["--template=i", "--new", "--template=i"]),
            Err(DpiError::TemplateDuplicate(_))
        ));
    }

    #[test]
    fn import_missing_template() {
        assert!(matches!(
            parse(&["--name=x", "--import=nope"]),
            Err(DpiError::TemplateNotFound(_))
        ));
    }

    #[test]
    fn skip_semantics() {
        // --skip makes list options no-ops; --new recovers in place
        let s = parse(&[
            "--filter-tcp=443",
            "--skip",
            "--hostlist=ignored.txt",
            "--new=A",
        ])
        .unwrap();
        // the pre-skip filter was cleared by the skip recovery
        assert_eq!(s.profiles[0].name.as_deref(), Some("A"));
        assert!(s.profiles[0].pf_tcp.is_empty());
        assert!(s.profiles[0].hl_collection.is_empty());
        // trailing skip discards the current profile (A); the initial
        // anonymous P0 remains (parity: it is a real list entry)
        let s = parse(&["--new=A", "--filter-tcp=443", "--skip", "--hostlist=x.txt"]).unwrap();
        assert_eq!(s.profiles.len(), 2); // P0 + no_action
        assert_eq!(s.profiles[0].n, 1);
        assert!(s.profiles[0].is_empty_filter());
        assert_eq!(s.profiles[1].name.as_deref(), Some("no_action"));
    }

    #[test]
    fn lua_desync_modifiers_reset_on_new() {
        let s = parse(&[
            "--payload=quic_initial",
            "--lua-desync=fake",
            "--new=A",
            "--lua-desync=multisplit",
        ])
        .unwrap();
        // first call captured the payload modifier; after --new the
        // mask resets to ALL
        let c0 = &s.profiles[0].lua_desync[0];
        assert_eq!(c0.payload_type.0, 1 << 13); // quic_initial
        let c1 = &s.profiles[1].lua_desync[0];
        assert_eq!(c1.payload_type, L7PMask::ALL);
        // modifiers persist across calls within a profile
        let s = parse(&[
            "--new=A",
            "--payload=tls_client_hello",
            "--lua-desync=fake",
            "--lua-desync=multisplit",
        ])
        .unwrap();
        // P0 is profiles[0]; A (created by --new) is profiles[1]
        assert_eq!(s.profiles[1].lua_desync.len(), 2);
        let tls = L7PMask::parse_list("--payload", "tls_client_hello").unwrap();
        assert!(
            s.profiles[1]
                .lua_desync
                .iter()
                .all(|c| c.payload_type == tls)
        );
    }

    #[test]
    fn hostlist_auto_single_per_profile() {
        assert!(matches!(
            parse(&["--hostlist-auto=a.txt", "--hostlist-auto=b.txt"]),
            Err(DpiError::InvalidValue { .. })
        ));
    }

    #[test]
    fn auto_param_ranges() {
        assert!(parse(&["--hostlist-auto-fail-threshold=0"]).is_err());
        assert!(parse(&["--hostlist-auto-fail-threshold=21"]).is_err());
        assert!(parse(&["--hostlist-auto-fail-threshold=5"]).is_ok());
        assert!(parse(&["--hostlist-auto-fail-time=0"]).is_err());
        assert!(parse(&["--hostlist-auto-retrans-threshold=1"]).is_err());
        assert!(parse(&["--hostlist-auto-retrans-threshold=11"]).is_err());
        let s = parse(&["--hostlist-auto-retrans-reset=0"]).unwrap();
        assert_eq!(s.profiles[0].hostlist_auto_retrans_reset, Some(false));
    }

    #[test]
    fn applist_resolution() {
        // undeclared name rejected
        assert!(matches!(
            parse(&["--filter-applist=games"]),
            Err(DpiError::ApplistNotFound(_))
        ));
        // declared -> ok; order matters (declaration first)
        let s = parse(&["--applist=games:@games.txt", "--filter-applist=games"]).unwrap();
        assert_eq!(s.profiles[0].filter_applist, vec!["games".to_owned()]);
        assert!(s.engine.applist_present);
        // applist spec grammar errors
        assert!(parse(&["--applist=nocolon"]).is_err());
        assert!(parse(&["--applist=:x"]).is_err());
        assert!(parse(&["--applist=name:"]).is_err());
        assert!(parse(&["--applist=name:@"]).is_err());
        assert!(parse(&["--applist=name:proc,"]).is_err());
        // process list form
        let s = parse(&["--applist=games:game.exe,other.exe"]).unwrap();
        assert_eq!(
            s.engine.applists[0].source,
            crate::args::ApplSource::Processes(vec!["game.exe".to_owned(), "other.exe".to_owned()])
        );
    }

    #[test]
    fn empty_filter_warning() {
        // parity trace: P0(n=1, anonymous, empty) + A(n=2, empty) +
        // B(n=3, has a filter); count=3 -> P0 and A warn, B is last
        let s = parse(&["--new=A", "--new=B", "--filter-tcp=443"]).unwrap();
        assert_eq!(s.warnings.len(), 2);
        assert!(s.warnings[0].contains("Profile 1 (noname)"));
        assert!(s.warnings[1].contains("Profile 2 (A)"));
    }

    #[test]
    fn blob_duplicate() {
        assert!(matches!(
            parse(&["--blob=x:0x00", "--blob=x:0x01"]),
            Err(DpiError::DuplicateBlob(_))
        ));
    }

    #[test]
    fn wf_options_capture() {
        let s = parse(&[
            "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,12",
            "--wf-udp-out=443,19294-19344,50000-50100,12",
            "--wf-tcp-empty=1",
            "--wf-priority=10",
        ])
        .unwrap();
        let cap = &s.engine.capture;
        assert_eq!(cap.tcp_out.len(), 8);
        assert_eq!(cap.udp_out.len(), 4);
        assert!(cap.tcp_empty);
        assert_eq!(cap.priority, 10);
        assert!(parse(&["--wf-priority=30001"]).is_err());
        assert!(parse(&["--wf-iface=5"]).is_err());
        assert!(parse(&["--wf-tcp-out=80,"]).is_err());
    }

    #[test]
    fn atoi_like_parity() {
        assert_eq!(atoi_like(""), 0);
        assert_eq!(atoi_like("abc"), 0);
        assert_eq!(atoi_like("12abc"), 12);
        assert_eq!(atoi_like("  42"), 42);
        assert_eq!(atoi_like("-7"), -7);
        assert_eq!(atoi_like("+7"), 7);
        assert!(bool_arg(None));
        assert!(!bool_arg(Some(""))); // atoi("") = 0
        assert!(!bool_arg(Some("0")));
        assert!(bool_arg(Some("1")));
        assert!(bool_arg(Some("2")));
    }
}
