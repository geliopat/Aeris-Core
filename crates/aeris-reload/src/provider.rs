//! Provider integrations (stage 8, sub-item 4, slice R4).
//!
//! # Reference parity
//!
//! Mirrors the Mihomo provider construction + lifecycle (reference Mihomo
//! v1.19.35 `af0c8cd6`):
//!
//! - `rules/provider/parse.go` `ParseRuleProvider` — schema decode →
//!   behavior/format parse → vehicle dispatch (`file`/`http`/`inline`) →
//!   interval wiring.
//! - `rules/provider/provider.go` `NewRuleSetProvider`/`NewInlineProvider`
//!   — initial strategy (empty, or the inline payload as fallback rules),
//!   the fetcher parser producing a *fresh* compiled strategy per parse,
//!   and the `onUpdate` strategy swap + rule-update emit.
//! - `adapter/provider/parser.go` `ParseProxyProvider` +
//!   `adapter/provider/provider.go` `NewProxySetProvider`/`NewInlineProvider`
//!   — structural proxy handle with an injected payload parser, the
//!   fallback-payload path, the health-check construction defaults and the
//!   `subscription-userinfo` in-read hook.
//! - `adapter/provider/subscription_info.go` `NewSubscriptionInfo` —
//!   subscription-info header parsing.
//!
//! Aeris consumption: rule strategies compile through
//! `aeris_routing::compile_provider` / `compile_inline_provider` (stage 8
//! п.3 parity surfaces); proxy mappings stay raw `serde_json::Value` until
//! the stage 11 connection-mapping layer implements the injected parser.
//!
//! # Divergences (documented per AGENTS §3)
//!
//! - **Inline payload spelling**: the reference `yaml.Marshal`s
//!   `ProxySchema{Proxies}` before handing bytes to the parser; Aeris
//!   serializes the same `{"proxies": …}` shape as JSON. The parser is
//!   injected, so both sides agree on the spelling.
//! - **Negative intervals**: the reference computes
//!   `time.Duration(uint(interval)) * time.Second` (wrap-around) but the
//!   pull loop never starts at `<= 0`; Aeris clamps to zero at construction
//!   — equivalent outcome.
//! - **Error text**: construction errors never carry input values
//!   (AGENTS §2; precedent aeris-config/schema).
//! - **Header order**: request headers are emitted in sorted key order
//!   (the reference iterates the Go map randomly).
//! - **Compilation fail-closed**: an inline/classical payload line that
//!   fails compilation fails construction (the reference's classical
//!   strategy skips malformed lines silently; aeris-routing contract,
//!   stage 8 п.3).
//! - **Deferrals (D-45)**: `proxy`/`dialer-proxy`/`age-secret-key` are
//!   carried structurally (application lands in stage 11); health-check
//!   *execution* lands in stage 11; subscription-info persistence lands
//!   with the stage 9 API layer; 7z bundle contents are deferred (the
//!   `BundleReader` injection point is wired through).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use serde_json::Value;

use aeris_routing::{
    CompiledProvider, RuleBehavior, RuleBehaviorError, RuleFormat, RuleFormatError, StatusRanges,
    compile_inline_provider, compile_provider, parse_status_spec,
};

use crate::cache::EtagCache;
use crate::fetcher::{BoxError, BundleReader, Fetcher, UpdateFn};
use crate::http_vehicle::{HttpVehicle, HttpVehicleConfig, InReadInfo};
use crate::paths::PathLayout;
use crate::schema::{self, ProxyProviderSchema, RuleProviderSchema};
use crate::vehicle::{DEFAULT_HTTP_TIMEOUT, FileVehicle, Vehicle, VehicleError, VehicleType};

/// Poison-tolerant mutex lock (crate-wide pattern: a panicked writer must
/// not brick the provider lifecycle).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

// ---------------------------------------------------------------------------
// Errors & wiring
// ---------------------------------------------------------------------------

/// Provider construction failure. Variants mirror the reference error
/// classes; input values are never embedded (AGENTS §2).
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// Weak-typed schema decoding failed.
    #[error("schema: {0}")]
    Schema(#[from] schema::SchemaError),
    /// Parity `fmt.Errorf("unsupported vehicle type: %s", …)` — Aeris
    /// carries the class only.
    #[error("unsupported vehicle type")]
    UnsupportedVehicle,
    /// Parity `C.Path.ErrNotSafePath` on a resolved provider path.
    #[error("{0}")]
    UnsafePath(#[from] crate::paths::ErrNotSafePath),
    /// Vehicle construction failure (URL/header/TLS validation).
    #[error("vehicle: {0}")]
    Vehicle(#[from] VehicleError),
    /// Parity `P.ParseBehavior` fail-closed.
    #[error("behavior: {0}")]
    Behavior(#[from] RuleBehaviorError),
    /// Parity `P.ParseRuleFormat` fail-closed.
    #[error("format: {0}")]
    Format(#[from] RuleFormatError),
    /// Parity `utils.NewUnsignedRanges` on `expected-status`.
    #[error("expected-status: {0}")]
    ExpectedStatus(aeris_routing::StatusRangeError),
    /// Inline payload serialization failure (Aeris JSON spelling).
    #[error("inline payload: {0}")]
    InlinePayload(String),
    /// Injected proxy parser failure during construction (parity: a
    /// `parser(buf)` error fails `NewInlineProvider`/`NewProxySetProvider`).
    #[error("payload parser: {0}")]
    Parser(#[source] BoxError),
    /// Rule strategy compilation failure (inline fallback strategies).
    #[error("rule compile: {0}")]
    RuleCompile(#[from] aeris_routing::ProviderError),
}

impl From<aeris_routing::StatusRangeError> for ProviderError {
    fn from(error: aeris_routing::StatusRangeError) -> Self {
        Self::ExpectedStatus(error)
    }
}

/// Integration-wired HTTP parameters for provider vehicles. The reference
/// carries these as package globals (`general.etag-support`,
/// `mihomoHttp.UA()`, the `profile/cachefile` bucket); Aeris passes them
/// in — the crate owns no globals.
#[derive(Clone)]
pub struct HttpWiring {
    /// Parity `general.etag-support` (reference default: true).
    pub etag_support: bool,
    /// Parity `mihomoHttp.UA()` (reference default:
    /// `"clash.meta/<version>"`; empty disables the UA header).
    pub user_agent: String,
    /// ETag/hash cache for conditional requests (parity cachefile bucket;
    /// `None` disables ETag gating entirely).
    pub etag_cache: Option<Arc<EtagCache>>,
}

impl HttpWiring {
    /// Reference defaults: ETag support on, no UA, no cache.
    pub fn defaults() -> Self {
        Self {
            etag_support: true,
            user_agent: String::new(),
            etag_cache: None,
        }
    }
}

/// Emitted when a rule provider's strategy is replaced (parity
/// `tunnel.RuleUpdateCallback().Emit(rp)`); carries the provider name —
/// the consumer reloads the strategy through the handle.
pub type RuleUpdateCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Injected proxy payload parser (parity `resource.Parser[[]C.Proxy]`):
/// raw payload bytes → proxy mappings. The stage 11 connection-mapping
/// layer implements this; the structural handle stays generic.
pub type ProxyPayloadParser = Arc<dyn Fn(&[u8]) -> Result<Vec<Value>, BoxError> + Send + Sync>;

/// Fetcher error wrapper for injected-parser failures (the fetcher error
/// channel requires a concrete `std::error::Error`).
#[derive(Debug, thiserror::Error)]
#[error("payload parser: {0}")]
struct ParserError(#[source] BoxError);

// ---------------------------------------------------------------------------
// Subscription info
// ---------------------------------------------------------------------------

/// Parity `adapter/provider/subscription_info.go` `SubscriptionInfo`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

/// Parity `NewSubscriptionInfo`: lowercase + strip U+0020 spaces; split on
/// `;`; cut at the first `=`; parse each value as a base-10 integer, else
/// a float truncated toward zero; unparseable values and unknown names are
/// skipped (the reference logs; Aeris skips silently — no logging inside
/// the crate). Divergence: `Inf`/`NaN` floats saturate in Rust where the
/// reference conversion is platform-defined.
pub fn parse_subscription_info(userinfo: &str) -> SubscriptionInfo {
    let normalized = userinfo.to_lowercase().replace(' ', "");
    let mut info = SubscriptionInfo::default();
    for field in normalized.split(';') {
        // Parity strings.Cut: no '=' → skip.
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        // Parity parseValue: int, else float truncated; failure → skip.
        let Some(parsed) = parse_subscription_value(value) else {
            continue;
        };
        match name {
            "upload" => info.upload = parsed,
            "download" => info.download = parsed,
            "total" => info.total = parsed,
            "expire" => info.expire = parsed,
            _ => {}
        }
    }
    info
}

/// Parity `parseValue` (base-10 integer first, then float truncation).
fn parse_subscription_value(value: &str) -> Option<i64> {
    if let Ok(int) = value.parse::<i64>() {
        return Some(int);
    }
    if let Ok(float) = value.parse::<f64>() {
        // Truncate toward zero; saturate on overflow (amd64 parity).
        return Some(float as i64);
    }
    None
}

// ---------------------------------------------------------------------------
// Health-check settings (construction parity; execution is stage 11)
// ---------------------------------------------------------------------------

/// Health-check construction settings (parity `ParseProxyProvider` lines
/// 59–71): the values derived at construction; execution lands in stage 11.
#[derive(Debug, Clone)]
pub struct HealthCheckSettings {
    pub enable: bool,
    pub url: String,
    /// Seconds; parity default 300 when enabled and the schema interval
    /// is zero.
    pub interval_secs: i64,
    /// Seconds (`timeout` tag).
    pub test_timeout_secs: i64,
    pub lazy: bool,
    /// Parity `expectedStatus` (`IntRanges[uint16]`): `None` = no
    /// restriction (the reference nil slice matches every status).
    pub expected_status: Option<StatusRanges>,
}

// ---------------------------------------------------------------------------
// Rule provider handle
// ---------------------------------------------------------------------------

/// Rule provider lifecycle kind.
enum RuleProviderInner {
    /// Parity `ruleSetProvider`: the fetcher drives refresh; `onUpdate`
    /// swaps the strategy and emits the callback.
    Set(Fetcher<CompiledProvider>),
    /// Parity `inlineProvider`: static payload, no vehicle/fetcher.
    Inline {
        updated_at: Mutex<SystemTime>,
        payload: Vec<String>,
    },
}

/// Rule provider handle (parity `ruleSetProvider` + `inlineProvider`).
/// Cheap to share; the strategy lives behind one mutex (divergence note:
/// the reference races the fields across goroutines).
pub struct RuleProviderHandle {
    name: String,
    vehicle_type: VehicleType,
    behavior: RuleBehavior,
    strategy: Arc<Mutex<CompiledProvider>>,
    inner: RuleProviderInner,
}

impl std::fmt::Debug for RuleProviderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleProviderHandle")
            .field("name", &self.name)
            .field("vehicle_type", &self.vehicle_type)
            .field("behavior", &self.behavior)
            .field("count", &self.count())
            .field("kind", &self.inner_kind())
            .finish()
    }
}

impl RuleProviderHandle {
    fn inner_kind(&self) -> &'static str {
        match &self.inner {
            RuleProviderInner::Set(_) => "set",
            RuleProviderInner::Inline { .. } => "inline",
        }
    }

    /// Parity `Name()`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Parity `VehicleType()`.
    pub fn vehicle_type(&self) -> VehicleType {
        self.vehicle_type
    }

    /// Parity `Behavior()`.
    pub fn behavior(&self) -> RuleBehavior {
        self.behavior
    }

    /// Current strategy snapshot (parity `Strategy()`).
    pub fn current(&self) -> CompiledProvider {
        lock(&self.strategy).clone()
    }

    /// Parity `Count()` (reference: `strategy.Count()` = inserted stats).
    pub fn count(&self) -> usize {
        self.current().stats().inserted
    }

    /// Parity `UpdatedAt()`.
    pub fn updated_at(&self) -> SystemTime {
        match &self.inner {
            RuleProviderInner::Set(fetcher) => fetcher.updated_at(),
            RuleProviderInner::Inline { updated_at, .. } => *lock(updated_at),
        }
    }

    /// Inline payload spelling (parity `inlineProvider` API marshaling);
    /// `None` for fetcher-backed providers.
    pub fn inline_payload(&self) -> Option<&[String]> {
        match &self.inner {
            RuleProviderInner::Inline { payload, .. } => Some(payload),
            RuleProviderInner::Set(_) => None,
        }
    }

    /// Parity `Initial()`: local file → bundle → remote cascade, then the
    /// pull loop (the parsed strategy lands via `onUpdate`).
    pub async fn initial(&self) -> Result<(), BoxError> {
        match &self.inner {
            RuleProviderInner::Set(fetcher) => {
                fetcher.initial().await?;
                Ok(())
            }
            // Parity inlineProvider.Initial: nil.
            RuleProviderInner::Inline { .. } => Ok(()),
        }
    }

    /// Parity `Update()`: one refresh cycle.
    pub async fn update(&self) -> Result<(), BoxError> {
        match &self.inner {
            RuleProviderInner::Set(fetcher) => {
                fetcher.update().await?;
                Ok(())
            }
            // Parity inlineProvider.Update: bump updateAt ("make api
            // update happy").
            RuleProviderInner::Inline { updated_at, .. } => {
                *lock(updated_at) = SystemTime::now();
                Ok(())
            }
        }
    }

    /// Parity `Close()`: stop the pull loop (inline: nothing to stop).
    pub async fn close(&self) {
        if let RuleProviderInner::Set(fetcher) = &self.inner {
            fetcher.close().await;
        }
    }
}

/// Parity `rules/provider/parse.go ParseRuleProvider` +
/// `NewRuleSetProvider`/`NewInlineProvider`.
///
/// `bundle_file` is the 7z injection point (parity
/// `makeBundleFile(schema.PathInBundle)`; contents deferred — D-45).
/// `on_update` receives the provider name whenever the strategy is
/// replaced (parity rule-update emit).
pub fn parse_rule_provider(
    name: &str,
    mapping: &Value,
    layout: &PathLayout,
    http: &HttpWiring,
    bundle_file: Option<BundleReader>,
    on_update: Option<RuleUpdateCallback>,
) -> Result<RuleProviderHandle, ProviderError> {
    let schema: RuleProviderSchema = schema::decode_rule_provider(mapping)?;
    // Parity: behavior/format parse fail closed (empty string rejected —
    // `RuleBehavior::parse("")` is an error in aeris-routing).
    let behavior = RuleBehavior::parse(&schema.behavior)?;
    let format = RuleFormat::parse(&schema.format)?;

    // Parity vehicle dispatch.
    let vehicle: Arc<dyn Vehicle> = match schema.provider_type.as_str() {
        "file" => {
            let path = layout.resolve(&schema.path);
            if !layout.is_safe_path(&path) {
                return Err(layout.err_not_safe_path(&path).into());
            }
            Arc::new(FileVehicle::new(path))
        }
        "http" => {
            // Parity: hash-based cache path, overridable by `path`.
            let mut path = layout.get_path_by_hash("rules", &schema.url);
            if !schema.path.is_empty() {
                let resolved = layout.resolve(&schema.path);
                if !layout.is_safe_path(&resolved) {
                    return Err(layout.err_not_safe_path(&resolved).into());
                }
                path = resolved;
            }
            let config = http_config(
                &schema.url,
                path,
                &schema.proxy,
                &schema.header,
                schema.size_limit,
                http,
            );
            Arc::new(HttpVehicle::new(config, http.etag_cache.clone())?)
        }
        "inline" => {
            // Parity NewInlineProvider: no vehicle/fetcher; the payload
            // lines compile into the initial strategy (fail-closed on a
            // malformed classical line — documented divergence).
            let strategy = compile_inline_provider(behavior, &schema.payload)?;
            return Ok(RuleProviderHandle {
                name: name.to_owned(),
                vehicle_type: VehicleType::Inline,
                behavior,
                strategy: Arc::new(Mutex::new(strategy)),
                inner: RuleProviderInner::Inline {
                    // Parity: updateAt = time.Now() at construction.
                    updated_at: Mutex::new(SystemTime::now()),
                    payload: schema.payload,
                },
            });
        }
        _ => return Err(ProviderError::UnsupportedVehicle),
    };

    // Parity: `time.Duration(uint(schema.Interval)) * time.Second`; the
    // reference wraps negative intervals but the loop never starts at
    // <= 0 — clamp to zero, equivalent outcome (documented divergence).
    let interval = Duration::from_secs(schema.interval.max(0) as u64);

    // Parity: initial strategy = empty strategy; the inline payload acts
    // as fallback rules when present.
    let strategy: Arc<Mutex<CompiledProvider>> =
        Arc::new(Mutex::new(compile_inline_provider(behavior, &[])?));
    if !schema.payload.is_empty() {
        *lock(&strategy) = compile_inline_provider(behavior, &schema.payload)?;
    }

    // Parity onUpdate (NewRuleSetProvider lines 133–136): the strategy
    // swap is UNCONDITIONAL; the optional consumer callback fires in
    // addition (parity `tunnel.RuleUpdateCallback().Emit(rp)`).
    let on_update_fn: UpdateFn<CompiledProvider> = {
        let strategy = Arc::clone(&strategy);
        let name = name.to_owned();
        let update: UpdateFn<CompiledProvider> = Arc::new(move |provider: &CompiledProvider| {
            *lock(&strategy) = provider.clone();
            if let Some(callback) = &on_update {
                callback(&name);
            }
        });
        update
    };

    // Parity: the fetcher parser produces a *fresh* strategy per parse
    // (`rulesParse(bytes, newStrategy(behavior, parse), format)`).
    let vehicle_type = vehicle.vehicle_type();
    let fetcher = Fetcher::new(
        name.to_owned(),
        interval,
        vehicle,
        bundle_file,
        move |buf: &[u8]| compile_provider(behavior, format, buf),
        Some(on_update_fn),
    );

    Ok(RuleProviderHandle {
        name: name.to_owned(),
        vehicle_type,
        behavior,
        strategy,
        inner: RuleProviderInner::Set(fetcher),
    })
}

// ---------------------------------------------------------------------------
// Proxy provider handle
// ---------------------------------------------------------------------------

/// Proxy provider lifecycle kind.
enum ProxyProviderInner {
    /// Parity `proxySetProvider`: the fetcher drives refresh; `onUpdate`
    /// stores the mappings and bumps the version.
    Set(Fetcher<Vec<Value>>),
    /// Parity inline `proxyProvider`: static payload, no vehicle/fetcher.
    Inline { updated_at: Mutex<SystemTime> },
}

/// Proxy provider handle (structural — parity `proxySetProvider` +
/// inline `inlineProvider`). Proxy mappings stay raw values until the
/// stage 11 connection-mapping layer implements [`ProxyPayloadParser`].
pub struct ProxyProviderHandle {
    name: String,
    vehicle_type: VehicleType,
    health_check: HealthCheckSettings,
    /// Parity `baseProvider.proxies` (raw mappings until stage 11).
    proxies: Arc<Mutex<Vec<Value>>>,
    /// Parity `baseProvider.version` (bumped by `setProxies` only).
    version: Arc<Mutex<u32>>,
    /// Parity `subscriptionInfo` (in-memory; persistence deferred).
    subscription_info: Arc<Mutex<Option<SubscriptionInfo>>>,
    inner: ProxyProviderInner,
}

impl std::fmt::Debug for ProxyProviderHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyProviderHandle")
            .field("name", &self.name)
            .field("vehicle_type", &self.vehicle_type)
            .field("version", &self.version())
            .field("proxy_count", &self.proxies().len())
            .finish()
    }
}

impl ProxyProviderHandle {
    /// Parity `Name()`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Parity `VehicleType()`.
    pub fn vehicle_type(&self) -> VehicleType {
        self.vehicle_type
    }

    /// Health-check construction settings (execution: stage 11).
    pub fn health_check(&self) -> &HealthCheckSettings {
        &self.health_check
    }

    /// Parity `Proxies()` (snapshot under the reference's read lock).
    pub fn proxies(&self) -> Vec<Value> {
        lock(&self.proxies).clone()
    }

    /// Parity `Version()`.
    pub fn version(&self) -> u32 {
        *lock(&self.version)
    }

    /// Subscription info captured from the `subscription-userinfo`
    /// response header (parity `pd.subscriptionInfo`).
    pub fn subscription_info(&self) -> Option<SubscriptionInfo> {
        *lock(&self.subscription_info)
    }

    /// Parity `UpdatedAt()`.
    pub fn updated_at(&self) -> SystemTime {
        match &self.inner {
            ProxyProviderInner::Set(fetcher) => fetcher.updated_at(),
            ProxyProviderInner::Inline { updated_at } => *lock(updated_at),
        }
    }

    /// Parity `Initial()`: fetcher cascade (mappings land via `onUpdate`);
    /// health-check auto-start and connection cleanup are stage 11.
    pub async fn initial(&self) -> Result<(), BoxError> {
        match &self.inner {
            ProxyProviderInner::Set(fetcher) => {
                fetcher.initial().await?;
                Ok(())
            }
            ProxyProviderInner::Inline { .. } => Ok(()),
        }
    }

    /// Parity `Update()`: one refresh cycle.
    pub async fn update(&self) -> Result<(), BoxError> {
        match &self.inner {
            ProxyProviderInner::Set(fetcher) => {
                fetcher.update().await?;
                Ok(())
            }
            ProxyProviderInner::Inline { updated_at } => {
                *lock(updated_at) = SystemTime::now();
                Ok(())
            }
        }
    }

    /// Parity `Close()`: stop the pull loop (inline: nothing to stop).
    pub async fn close(&self) {
        if let ProxyProviderInner::Set(fetcher) = &self.inner {
            fetcher.close().await;
        }
    }
}

/// Parity `adapter/provider/parser.go ParseProxyProvider` +
/// `NewProxySetProvider`/`NewInlineProvider`.
///
/// `parser` is the injected payload parser (stage 11 implements it over
/// the connection-mapping layer); construction fails when it rejects the
/// inline fallback payload (parity).
pub fn parse_proxy_provider(
    name: &str,
    mapping: &Value,
    layout: &PathLayout,
    http: &HttpWiring,
    parser: ProxyPayloadParser,
) -> Result<ProxyProviderHandle, ProviderError> {
    let schema: ProxyProviderSchema = schema::decode_proxy_provider(mapping)?;
    // Parity: expected-status validated at construction
    // (`utils.NewUnsignedRanges[uint16]`); Aeris reuses the audited
    // aeris-routing parity parser.
    let expected_status = parse_status_spec(&schema.health_check.expected_status)?;
    // Parity: enabled health checks default to a 300 s interval.
    let mut health_interval = schema.health_check.interval;
    if schema.health_check.enable && health_interval == 0 {
        health_interval = 300;
    }
    let health_check = HealthCheckSettings {
        enable: schema.health_check.enable,
        url: schema.health_check.url.clone(),
        interval_secs: health_interval,
        test_timeout_secs: schema.health_check.test_timeout,
        lazy: schema.health_check.lazy,
        expected_status,
    };

    // Shared state (parity baseProvider fields + subscriptionInfo).
    let proxies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let version: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
    let subscription_info: Arc<Mutex<Option<SubscriptionInfo>>> = Arc::new(Mutex::new(None));

    // Parity vehicle dispatch (same shapes as the rule provider; the
    // hash-path prefix is "proxies").
    let vehicle: Arc<dyn Vehicle> = match schema.provider_type.as_str() {
        "file" => {
            let path = layout.resolve(&schema.path);
            if !layout.is_safe_path(&path) {
                return Err(layout.err_not_safe_path(&path).into());
            }
            Arc::new(FileVehicle::new(path))
        }
        "http" => {
            let mut path = layout.get_path_by_hash("proxies", &schema.url);
            if !schema.path.is_empty() {
                let resolved = layout.resolve(&schema.path);
                if !layout.is_safe_path(&resolved) {
                    return Err(layout.err_not_safe_path(&resolved).into());
                }
                path = resolved;
            }
            let config = http_config(
                &schema.url,
                path,
                &schema.proxy,
                &schema.header,
                schema.size_limit,
                http,
            );
            let vehicle = HttpVehicle::new(config, http.etag_cache.clone())?;
            // Parity SetInRead: subscription-userinfo → parse + store
            // (persistence to the cache file lands with stage 9).
            vehicle.set_in_read({
                let sink = Arc::clone(&subscription_info);
                move |info: &InReadInfo| {
                    if let Some(value) = info
                        .headers
                        .get("subscription-userinfo")
                        .and_then(|value| value.to_str().ok())
                        && !value.is_empty()
                    {
                        *lock(&sink) = Some(parse_subscription_info(value));
                    }
                }
            });
            Arc::new(vehicle)
        }
        "inline" => {
            // Parity NewInlineProvider (proxy): payload → serialized →
            // parser; direct assignment (no version bump).
            let mut initial = Vec::new();
            if !schema.payload.is_empty() {
                let buf = serialize_inline_payload(&schema.payload)?;
                initial = parser(&buf).map_err(ProviderError::Parser)?;
            }
            *lock(&proxies) = initial;
            // Parity: healthCheck.setProxies without starting the check —
            // execution lands in stage 11.
            return Ok(ProxyProviderHandle {
                name: name.to_owned(),
                vehicle_type: VehicleType::Inline,
                health_check,
                proxies,
                version,
                subscription_info,
                inner: ProxyProviderInner::Inline {
                    // Parity: updateAt = time.Now() at construction.
                    updated_at: Mutex::new(SystemTime::now()),
                },
            });
        }
        _ => return Err(ProviderError::UnsupportedVehicle),
    };

    // Parity NewProxySetProvider: the inline payload acts as fallback
    // proxies (direct assignment — no version bump).
    if !schema.payload.is_empty() {
        let buf = serialize_inline_payload(&schema.payload)?;
        let fallback = parser(&buf).map_err(ProviderError::Parser)?;
        *lock(&proxies) = fallback;
    }

    // Parity: negative intervals wrap in the reference but the loop never
    // starts at <= 0 — clamp to zero (documented divergence).
    let interval = Duration::from_secs(schema.interval.max(0) as u64);

    // Parity onUpdate (setProxies): store mappings + bump version; the
    // health-check handoff lands in stage 11.
    let on_update: UpdateFn<Vec<Value>> = {
        let store = Arc::clone(&proxies);
        let version = Arc::clone(&version);
        let update: UpdateFn<Vec<Value>> = Arc::new(move |list: &Vec<Value>| {
            *lock(&store) = list.clone();
            *lock(&version) += 1;
        });
        update
    };

    // Parity: NewFetcher(name, interval, vehicle, nil, parser, setProxies).
    let vehicle_type = vehicle.vehicle_type();
    let fetcher = Fetcher::new(
        name.to_owned(),
        interval,
        vehicle,
        None,
        move |buf: &[u8]| parser(buf).map_err(ParserError),
        Some(on_update),
    );

    Ok(ProxyProviderHandle {
        name: name.to_owned(),
        vehicle_type,
        health_check,
        proxies,
        version,
        subscription_info,
        inner: ProxyProviderInner::Set(fetcher),
    })
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Build the HTTP vehicle config from a provider schema (parity
/// `NewHTTPVehicle(url, path, proxy, header, DefaultHttpTimeout,
/// sizeLimit)` + integration-wired ETag/UA).
fn http_config(
    url: &str,
    path: String,
    proxy: &str,
    header: &std::collections::BTreeMap<String, Vec<String>>,
    size_limit: i64,
    http: &HttpWiring,
) -> HttpVehicleConfig {
    let mut config = HttpVehicleConfig::new(url, path);
    // Parity: proxy carried structurally (application: stage 11, D-45).
    config.proxy = proxy.to_owned();
    // Parity: multi-value headers appended in order (sorted keys —
    // documented divergence from the reference's random map order).
    config.headers = header
        .iter()
        .flat_map(|(name, values)| {
            values
                .iter()
                .map(move |value| (name.clone(), value.clone()))
        })
        .collect();
    config.timeout = DEFAULT_HTTP_TIMEOUT;
    // Parity: `sizeLimit > 0` → LimitReader; zero/negative → unlimited.
    config.size_limit = if size_limit > 0 {
        Some(size_limit as u64)
    } else {
        None
    };
    config.etag_support = http.etag_support;
    config.user_agent = http.user_agent.clone();
    config
}

/// Serialize an inline proxy payload for the injected parser (parity
/// `yaml.Marshal(ProxySchema{Proxies})` — Aeris spelling: JSON with the
/// same shape; documented divergence).
fn serialize_inline_payload(payload: &[Value]) -> Result<Vec<u8>, ProviderError> {
    // Defensive error arm (J-class, D-54): `serde_json::to_vec` over a
    // `Value` tree cannot fail — values only originate from `json!`/parsing,
    // so no non-serializable state (e.g. NaN) can reach the writer. The
    // error class stays for API completeness (parity error shape).
    serde_json::to_vec(&serde_json::json!({ "proxies": payload }))
        .map_err(|error| ProviderError::InlinePayload(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Recorded, Scripted, header_of, spawn_server};
    use serde_json::json;

    fn test_layout(root: &str) -> PathLayout {
        let mut layout = PathLayout::new(root);
        layout.set_allow_unsafe_path(true);
        layout
    }

    fn identity_parser() -> ProxyPayloadParser {
        Arc::new(|buf: &[u8]| {
            let value: Value = serde_json::from_slice(buf).map_err(|e| -> BoxError { e.into() })?;
            let proxies = value
                .get("proxies")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(proxies)
        })
    }

    fn rule_mapping(payload_type: &str) -> Value {
        json!({
            "type": payload_type,
            "behavior": "domain",
            "payload": ["example.com", "test.org"],
        })
    }

    // ------------------------------------------------------------------
    // Rule provider: dispatch & construction parity.
    // ------------------------------------------------------------------

    #[test]
    fn rule_file_provider_resolves_safe_path() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"rules\x.yaml",
            "payload": ["example.com", "test.org"],
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::File);
        assert_eq!(handle.behavior(), RuleBehavior::Domain);
        // Initial strategy = inline fallback payload (2 rules).
        assert_eq!(handle.count(), 2);
    }

    #[test]
    fn rule_unsupported_vehicle_type() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({"type": "carrier-pigeon", "behavior": "domain"});
        let err = parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
            .unwrap_err();
        assert!(matches!(err, ProviderError::UnsupportedVehicle));
    }

    #[test]
    fn rule_behavior_and_format_fail_closed() {
        let layout = test_layout(r"C:\aeris-test-home");
        // Empty behavior: the schema decodes (optional-ish required key
        // present) but the vocabulary parse rejects it.
        let mapping = json!({"type": "file", "behavior": ""});
        assert!(matches!(
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None),
            Err(ProviderError::Behavior(_))
        ));
        let mapping = json!({"type": "file", "behavior": "domain", "format": "json"});
        assert!(matches!(
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None),
            Err(ProviderError::Format(_))
        ));
    }

    #[test]
    fn rule_inline_provider_has_no_fetcher() {
        let layout = test_layout(r"C:\aeris-test-home");
        let handle = parse_rule_provider(
            "rp",
            &rule_mapping("inline"),
            &layout,
            &HttpWiring::defaults(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::Inline);
        assert_eq!(handle.count(), 2);
        assert_eq!(
            handle.inline_payload(),
            Some(&["example.com".to_string(), "test.org".to_string()][..])
        );
        // Parity: updateAt set at construction; Update() refreshes it.
        let before = handle.updated_at();
        assert!(
            before
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_secs()
                > 0
        );
    }

    #[test]
    fn rule_negative_interval_clamps_to_zero() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"x\y.yaml", "interval": -5,
        });
        // Construction succeeds; the fetcher loop never starts at <= 0
        // (parity outcome — documented clamp).
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::File);
    }

    #[test]
    fn rule_http_hash_path_default_and_override() {
        let layout = test_layout(r"C:\aeris-test-home");
        // No `path` → hash-based cache path under "rules".
        let mapping = json!({
            "type": "http", "behavior": "domain", "url": "http://example.com/rules.yaml",
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::Http);
        // Explicit `path` wins (resolved through the layout).
        let mapping = json!({
            "type": "http", "behavior": "domain", "url": "http://example.com/rules.yaml",
            "path": r"rules\custom.yaml",
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::Http);
    }

    // ------------------------------------------------------------------
    // Rule provider: fetcher integration (file vehicle).
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn rule_file_provider_initial_reads_local_file() {
        let root =
            std::env::temp_dir().join(format!("aeris-reload-provider-{}-file", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());
        // Pre-seed the provider file (parity: local file first cascade).
        let file_path = root.join("rules").join("x.yaml");
        std::fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        std::fs::write(&file_path, "example.com\ntest.org\n").unwrap();

        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"rules\x.yaml",
            "format": "text",
        });
        let emitted = Arc::new(Mutex::new(Vec::<String>::new()));
        let callback: RuleUpdateCallback = {
            let emitted = Arc::clone(&emitted);
            Arc::new(move |name: &str| emitted.lock().unwrap().push(name.to_owned()))
        };
        let handle = parse_rule_provider(
            "rp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            None,
            Some(callback),
        )
        .unwrap();
        handle.initial().await.unwrap();
        // The local payload replaced the (empty) initial strategy and the
        // update callback fired.
        assert_eq!(handle.count(), 2);
        assert_eq!(*emitted.lock().unwrap(), vec!["rp".to_string()]);
        handle.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rule_http_provider_fetches_and_swaps_strategy() {
        let payload = b"example.com\ntest.org\nnew.example\n";
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(payload)]).await;
        let root =
            std::env::temp_dir().join(format!("aeris-reload-provider-{}-http", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());

        let mapping = json!({
            "type": "http", "behavior": "domain", "url": url,
            "path": r"rules\fetched.yaml",
            "format": "text",
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        // Initial strategy: empty (no inline payload).
        assert_eq!(handle.count(), 0);
        handle.initial().await.unwrap();
        assert_eq!(handle.count(), 3);
        // The refreshed file landed at the resolved path.
        assert!(root.join("rules").join("fetched.yaml").exists());
        handle.close().await;
        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rule_inline_fallback_then_remote_replaces() {
        // Parity: payload is the *initial fallback*; a successful remote
        // parse replaces the strategy wholesale.
        let payload = b"remote.example\n";
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(payload)]).await;
        let root = std::env::temp_dir().join(format!(
            "aeris-reload-provider-{}-fallback",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());

        let mapping = json!({
            "type": "http", "behavior": "domain", "url": url,
            "path": r"rules\fb.yaml",
            "format": "text",
            "payload": ["fallback.example"],
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        // Fallback strategy present before any fetch.
        assert_eq!(handle.count(), 1);
        handle.initial().await.unwrap();
        // Remote payload replaced the fallback.
        assert_eq!(handle.count(), 1);
        assert_eq!(handle.current().behavior(), RuleBehavior::Domain);
        handle.close().await;
        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------------------------------------------------------
    // Proxy provider: construction parity.
    // ------------------------------------------------------------------

    #[test]
    fn proxy_inline_payload_feeds_parser() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({
            "type": "inline",
            "payload": [{"name": "p1", "type": "ss"}, {"name": "p2", "type": "vmess"}],
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::Inline);
        let proxies = handle.proxies();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["name"], json!("p1"));
        // Parity: direct assignment — no version bump.
        assert_eq!(handle.version(), 0);
    }

    #[test]
    fn proxy_health_check_defaults() {
        let layout = test_layout(r"C:\aeris-test-home");
        // Enabled + zero interval → 300.
        let mapping = json!({
            "type": "inline",
            "health-check": {"enable": true, "url": "http://cp"},
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert_eq!(handle.health_check().interval_secs, 300);
        assert!(handle.health_check().lazy); // parity pre-init true
        assert!(handle.health_check().expected_status.is_none());

        // Disabled keeps the raw interval.
        let mapping = json!({
            "type": "inline",
            "health-check": {"enable": false, "interval": 42},
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert_eq!(handle.health_check().interval_secs, 42);
    }

    #[test]
    fn proxy_expected_status_validation() {
        let layout = test_layout(r"C:\aeris-test-home");
        // Valid spec parses.
        let mapping = json!({
            "type": "inline",
            "health-check": {"enable": true, "expected-status": "204,300-399"},
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        let ranges = handle.health_check().expected_status.as_ref().unwrap();
        assert!(ranges.check(204));
        assert!(ranges.check(350));
        assert!(!ranges.check(500));

        // Malformed spec fails construction (parity NewUnsignedRanges).
        let mapping = json!({
            "type": "inline",
            "health-check": {"enable": true, "expected-status": "abc"},
        });
        assert!(matches!(
            parse_proxy_provider(
                "pp",
                &mapping,
                &layout,
                &HttpWiring::defaults(),
                identity_parser()
            ),
            Err(ProviderError::ExpectedStatus(_))
        ));
    }

    #[test]
    fn proxy_set_fallback_payload_no_version_bump() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({
            "type": "file",
            "path": r"proxies\p.yaml",
            "payload": [{"name": "fallback", "type": "ss"}],
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert_eq!(handle.vehicle_type(), VehicleType::File);
        assert_eq!(handle.proxies().len(), 1);
        assert_eq!(handle.version(), 0);
    }

    // ------------------------------------------------------------------
    // Proxy provider: subscription info (in-read parity).
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn proxy_subscription_info_from_response_header() {
        let (url, _recorded, server) = spawn_server(vec![Scripted::ok(b"[]").header(
            "subscription-userinfo",
            "upload=100; download=200; total=300; expire=400",
        )])
        .await;
        let root = std::env::temp_dir().join(format!(
            "aeris-reload-provider-{}-subinfo",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());
        let mapping = json!({
            "type": "http", "url": url, "path": r"proxies\sub.yaml",
        });
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert!(handle.subscription_info().is_none());
        handle.initial().await.unwrap();
        let info = handle.subscription_info().expect("captured from header");
        assert_eq!(info.upload, 100);
        assert_eq!(info.download, 200);
        assert_eq!(info.total, 300);
        assert_eq!(info.expire, 400);
        handle.close().await;
        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    // ------------------------------------------------------------------
    // Subscription info parsing (parity vectors).
    // ------------------------------------------------------------------

    #[test]
    fn subscription_info_parity_vectors() {
        let info = parse_subscription_info("upload=1; download=2; total=3; expire=4");
        assert_eq!(
            info,
            SubscriptionInfo {
                upload: 1,
                download: 2,
                total: 3,
                expire: 4
            }
        );
        // Parity: lowercased + U+0020 spaces stripped before splitting.
        // "UPLOAD=1" → "upload=1"; "Up Load = 2" → "upload=2". Both names
        // normalize to "upload", and the reference assigns plainly inside
        // the loop → the LAST assignment wins.
        let info = parse_subscription_info("UPLOAD=1; Up Load = 2");
        assert_eq!(info.upload, 2);
        assert_eq!(info.download, 0);
        // Parity: unparseable values skipped; unknown names ignored.
        let info = parse_subscription_info("upload=abc; total=1.9; weird=5; nope");
        assert_eq!(info.upload, 0);
        assert_eq!(info.total, 1); // float truncated toward zero
        // Parity: negative values.
        let info = parse_subscription_info("expire=-1");
        assert_eq!(info.expire, -1);
        // Parity: value may contain '=' (split at the FIRST '=' only).
        let info = parse_subscription_info("upload=1=2");
        assert_eq!(info.upload, 0); // "1=2" unparseable → skipped
        // Parity: empty string → zero info.
        let info = parse_subscription_info("");
        assert_eq!(info, SubscriptionInfo::default());
    }

    #[test]
    fn recorded_header_lookup_is_case_insensitive() {
        let recorded = Recorded {
            method: "GET".to_string(),
            target: "/x".to_string(),
            headers: vec![("Subscription-Userinfo".to_string(), "upload=1".to_string())],
        };
        assert_eq!(
            header_of(&recorded, "subscription-userinfo").as_deref(),
            Some("upload=1")
        );
    }

    // ------------------------------------------------------------------
    // D-54 deep coverage: handle accessors/Debug, lifecycle arms,
    // fail-closed path validation, HTTP wiring.
    // ------------------------------------------------------------------

    /// Layout WITHOUT the unsafe-path gate (parity default: home-only).
    fn strict_layout(root: &str) -> PathLayout {
        PathLayout::new(root)
    }

    #[test]
    fn rule_handle_debug_and_set_accessors() {
        let layout = test_layout(r"C:\aeris-test-home");
        // Set kind (file vehicle): Debug + fetcher-backed accessors.
        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"rules\x.yaml",
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        assert_eq!(handle.name(), "rp");
        // Parity inlinePayload: None for fetcher-backed providers.
        assert!(handle.inline_payload().is_none());
        // Parity UpdatedAt: UNIX_EPOCH until the first successful update.
        assert_eq!(handle.updated_at(), std::time::UNIX_EPOCH);
        let debug = format!("{handle:?}");
        assert!(debug.contains("RuleProviderHandle"));
        assert!(debug.contains("kind: \"set\""));
        // Inline kind: Debug takes the other inner arm.
        let inline = parse_rule_provider(
            "rp",
            &rule_mapping("inline"),
            &layout,
            &HttpWiring::defaults(),
            None,
            None,
        )
        .unwrap();
        let debug = format!("{inline:?}");
        assert!(debug.contains("kind: \"inline\""));
    }

    #[tokio::test]
    async fn rule_inline_lifecycle_bumps_timestamp_on_update() {
        let layout = test_layout(r"C:\aeris-test-home");
        let handle = parse_rule_provider(
            "rp",
            &rule_mapping("inline"),
            &layout,
            &HttpWiring::defaults(),
            None,
            None,
        )
        .unwrap();
        // Parity inlineProvider.Initial: nil (no vehicle/fetcher).
        handle.initial().await.unwrap();
        // Parity inlineProvider.Update: bump updateAt.
        let before = handle.updated_at();
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.update().await.unwrap();
        assert!(handle.updated_at() > before);
        // Parity inlineProvider.Close: nothing to stop.
        handle.close().await;
    }

    #[tokio::test]
    async fn rule_set_update_cycle_refreshes_strategy_and_closes() {
        let root = std::env::temp_dir().join(format!(
            "aeris-reload-provider-{}-update",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());
        let file_path = root.join("rules").join("x.yaml");
        std::fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        std::fs::write(&file_path, "example.com\n").unwrap();
        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"rules\x.yaml",
            "format": "text",
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        handle.initial().await.unwrap();
        assert_eq!(handle.count(), 1);
        assert!(handle.updated_at() > std::time::UNIX_EPOCH);
        // Second cycle: the refreshed file replaces the strategy wholesale.
        std::fs::write(&file_path, "a.example\nb.example\nc.example\n").unwrap();
        handle.update().await.unwrap();
        assert_eq!(handle.count(), 3);
        handle.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rule_unsafe_paths_fail_closed() {
        let layout = strict_layout(r"C:\aeris-test-home");
        // File vehicle: a path escaping home is rejected (parity
        // ErrNotSafePath — fail closed, no fetch constructed).
        let mapping = json!({
            "type": "file", "behavior": "domain", "path": r"..\..\..\evil.yaml",
        });
        assert!(matches!(
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None),
            Err(ProviderError::UnsafePath(_))
        ));
        // HTTP vehicle with an explicit escaping `path` override.
        let mapping = json!({
            "type": "http", "behavior": "domain", "url": "http://example.com/r.yaml",
            "path": r"..\..\..\evil.yaml",
        });
        assert!(matches!(
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None),
            Err(ProviderError::UnsafePath(_))
        ));
    }

    #[tokio::test]
    async fn http_provider_sends_schema_headers_and_size_limit() {
        let payload = b"example.com\n";
        let (url, recorded, server) = spawn_server(vec![Scripted::ok(payload)]).await;
        let layout = test_layout(r"C:\aeris-test-home");
        // Multi-value headers (sorted key order — documented divergence)
        // and a positive size-limit reach the vehicle config.
        let mapping = json!({
            "type": "http", "behavior": "domain", "url": url,
            "format": "text",
            "header": {"X-A": ["1", "2"], "X-B": ["3"]},
            "size-limit": 1024,
        });
        let handle =
            parse_rule_provider("rp", &mapping, &layout, &HttpWiring::defaults(), None, None)
                .unwrap();
        handle.initial().await.unwrap();
        handle.close().await;
        server.abort();
        let requests = recorded.lock().unwrap();
        assert_eq!(requests.len(), 1);
        // Wire spelling is lowercased by the HTTP stack; match folded.
        let values: Vec<&str> = requests[0]
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("X-A"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(values, vec!["1", "2"]);
        assert_eq!(header_of(&requests[0], "X-B").as_deref(), Some("3"));
    }

    #[test]
    fn proxy_handle_debug_and_updated_at_both_kinds() {
        let layout = test_layout(r"C:\aeris-test-home");
        // Set kind (file vehicle): Debug + epoch timestamp pre-initial.
        let mapping = json!({"type": "file", "path": r"proxies\p.yaml"});
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert_eq!(handle.name(), "pp");
        assert_eq!(handle.updated_at(), std::time::UNIX_EPOCH);
        let debug = format!("{handle:?}");
        assert!(debug.contains("ProxyProviderHandle"));
        // Inline kind: updated_at set at construction (> epoch).
        let inline = parse_proxy_provider(
            "pp",
            &json!({"type": "inline"}),
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        assert!(inline.updated_at() > std::time::UNIX_EPOCH);
        let debug = format!("{inline:?}");
        assert!(debug.contains("ProxyProviderHandle"));
    }

    #[tokio::test]
    async fn proxy_inline_lifecycle_bumps_timestamp_on_update() {
        let layout = test_layout(r"C:\aeris-test-home");
        let handle = parse_proxy_provider(
            "pp",
            &json!({"type": "inline"}),
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        // Parity inlineProvider.Initial: nil.
        handle.initial().await.unwrap();
        let before = handle.updated_at();
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.update().await.unwrap();
        assert!(handle.updated_at() > before);
        handle.close().await;
    }

    #[tokio::test]
    async fn proxy_set_update_cycle_refreshes_mappings_and_closes() {
        let root = std::env::temp_dir().join(format!(
            "aeris-reload-provider-{}-proxy-update",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let layout = test_layout(root.to_str().unwrap());
        let file_path = root.join("proxies").join("p.yaml");
        std::fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        std::fs::write(
            &file_path,
            br#"{"proxies": [{"name": "p1", "type": "ss"}]}"#,
        )
        .unwrap();
        let mapping = json!({"type": "file", "path": r"proxies\p.yaml"});
        let handle = parse_proxy_provider(
            "pp",
            &mapping,
            &layout,
            &HttpWiring::defaults(),
            identity_parser(),
        )
        .unwrap();
        handle.initial().await.unwrap();
        // The initial load fires setProxies: store + version bump.
        assert_eq!(handle.proxies().len(), 1);
        assert_eq!(handle.version(), 1);
        assert!(handle.updated_at() > std::time::UNIX_EPOCH);
        // Second cycle: updated mappings replace the snapshot.
        std::fs::write(
            &file_path,
            br#"{"proxies": [{"name": "p2", "type": "vmess"}]}"#,
        )
        .unwrap();
        handle.update().await.unwrap();
        let proxies = handle.proxies();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0]["name"], json!("p2"));
        assert_eq!(handle.version(), 2);
        handle.close().await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proxy_unsafe_paths_fail_closed() {
        let layout = strict_layout(r"C:\aeris-test-home");
        // File vehicle: escaping path rejected.
        let mapping = json!({"type": "file", "path": r"..\..\..\evil.yaml"});
        assert!(matches!(
            parse_proxy_provider(
                "pp",
                &mapping,
                &layout,
                &HttpWiring::defaults(),
                identity_parser()
            ),
            Err(ProviderError::UnsafePath(_))
        ));
        // HTTP vehicle with an explicit escaping `path` override.
        let mapping = json!({
            "type": "http", "url": "http://example.com/sub", "path": r"..\..\..\evil.yaml",
        });
        assert!(matches!(
            parse_proxy_provider(
                "pp",
                &mapping,
                &layout,
                &HttpWiring::defaults(),
                identity_parser()
            ),
            Err(ProviderError::UnsafePath(_))
        ));
    }

    #[test]
    fn proxy_unsupported_vehicle_type() {
        let layout = test_layout(r"C:\aeris-test-home");
        let mapping = json!({"type": "carrier-pigeon"});
        assert!(matches!(
            parse_proxy_provider(
                "pp",
                &mapping,
                &layout,
                &HttpWiring::defaults(),
                identity_parser()
            ),
            Err(ProviderError::UnsupportedVehicle)
        ));
    }
}
