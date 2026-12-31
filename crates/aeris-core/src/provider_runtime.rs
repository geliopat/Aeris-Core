//! 11-4a — `provider_runtime`: runtime provider binding + strategy swap
//! (этап 11; D-45 п.4 рантайм-применение).
//!
//! # Shape
//!
//! The composition path (D-45 п.4 рантайм-применение):
//! **документ → провайдеры → загруженные стратегии → маршрутная
//! поверхность**. Three surfaces:
//!
//! 1. **[`ProviderRuntime::bind`] — the vehicle binding.** Every
//!    `rule-providers`/`proxy-providers` entry of the document binds a
//!    vehicle by type (D-45 п.1): `inline` — no vehicle (the payload
//!    compiles into the strategy directly), `file` — [`FileVehicle`],
//!    `http` — [`HttpVehicle`] over the integration-wired ETag/UA. The
//!    dispatch rides the injectable [`VehicleDispatch`] seam (D-54): the
//!    production mirror is `production_vehicle` (п.4 dispatch parity —
//!    п.4 encapsulates dispatch inside the handle constructors, so the
//!    composition-level mirror is the D-54 seam requirement made
//!    concrete; the heavy lifecycle — fetcher cascade, backoff, watcher,
//!    HTTP transport — stays п.4 ([`Fetcher`])). The lifecycle handles
//!    (`initial`/`update`/`close`) mirror the п.4 handle contract: the
//!    initial cascade is п.4 `Initial()` (local file → bundle → remote +
//!    the pull loop), the update cycle is п.4 `Update()`, the shutdown
//!    is п.4 `Close()`.
//! 2. **The strategy swap — rebuild, not hot-patch.** The engine evidence
//!    decides the honest form: [`RuleChain`] bakes its
//!    [`RuleProviderSet`] at compile time (no hot-swap surface; the
//!    reference swaps the strategy *inside* the provider and the chain
//!    resolves dynamically — Aeris compiles the set into the chain), and
//!    [`GroupSet`] is not cloneable (the pipeline consumes both via
//!    [`AssembledRouting::into_parts`](crate::assembly::AssembledRouting::into_parts)).
//!    So the swap rebuilds fresh surfaces from the loaded strategies:
//!    the same chain lines (the assembly extraction reused, not
//!    duplicated), the same sub-rule sets, the loaded provider set, the
//!    injected geo bundle → [`BoundRouting`]. The runtime update cycle
//!    (timer/event → rebuild → pipeline hot-swap under serialization) is
//!    the этап-12 boundary (documented below — the п.4 pull loop/watcher
//!    keeps the binding strategies fresh; consuming them into the live
//!    pipeline is the cycle owner's job).
//! 3. **The geo cache reload** — [`load_geo_bundle`]: the local geo
//!    database files (the п.4 refresh surface writes them) → validated
//!    [`GeoData`] → the [`assemble_with_geo`](crate::assembly::assemble_with_geo)
//!    injection point. Validation rides the п.4 update-path decoders
//!    (MMDB/ASN → `Mmdb::parse`, GeoIP/GeoSite → the list decoders);
//!    absent files skip (the geo rules stay inert behind
//!    `RequiresResource` — the engine's documented no-geo behavior),
//!    corrupt files fail closed. The [`load_geo_bundle_with`] seam
//!    (D-54) injects reads + validation decoders (the tests fake
//!    validation without real `.dat`/`.mmdb` fixtures). The auto-update
//!    scheduler is the этап-12 boundary (п.4 `GeoUpdater` surface; the
//!    refresh → reload → rebuild cycle is the этап-12 wiring).
//!
//! The [`BundleReader`] injection point (D-45 п.4) is wired through: a
//! provider with `path-in-bundle` consults the caller-provided seam in
//! the п.4 cascade position (local file → bundle → remote). The 7z
//! contents stay deferred (the production default is no seam until the
//! 7z integration slice — no real 7z integration without a mandate).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **The «живой движок» form**: the rebuild is the honest swap for the
//!   compile-time-baked engine shape. The pipeline hot-swap (mutex/
//!   ArcSwap serialization over the live chain) + the timer/event
//!   refresh cycle are этап 12 — this slice delivers the composition
//!   functions + the binding lifecycle, not the background loop.
//! - **Proxy providers stay structural**: the loaded mappings ride as
//!   raw values (п.4 discipline); the connection-mapping layer (node
//!   parsing into the connect layer, `use:` group-member expansion, the
//!   `proxy`/`dialer-proxy`/`age-secret-key` application) is вне этого
//!   среза (D-45 п.2/п.3; the group fields ride 11-4b).
//! - **`override` провайдера — НЕ вводится** (D-45 п.2, P15): the
//!   weak-typed schema ignores the key as unknown (п.4 parity); the
//!   runtime application would be connection-mapping — вне этого среза.
//! - **Health-check execution is 11-4b**: this slice does not construct
//!   the п.4 `HealthCheckSettings` (the п.4 handle remains the
//!   health-check construction surface; our binding is the structural
//!   binding).
//! - **`updated_at` tracking**: the п.4 handles expose it (API surface);
//!   the binding does not track it (the API slice adds it).
//! - **Geo mode selection** (`geodata-mode`: GeoIP.dat vs MMDB source)
//!   is the refresh-side concern (п.4 `GeoSettings`); the cache loader
//!   injects every validated database found (the engine precedence:
//!   the geodata index wins over the mmdb at match time).
//! - **The structural proxy parser** decodes the `{"proxies": [...]}`
//!   JSON spelling (п.4 inline serialization parity); node-shape
//!   validation is the connection-mapping slice.
//!
//! # Failure discipline
//!
//! - Typed, value-free errors: field identities and structured
//!   values-free sources only — never profile values (URLs, paths,
//!   payload text; the [`AssemblyError`]
//!   format is the pattern). The deliberate exception shape: the vehicle
//!   construction failure carries the CLASS only — the upstream
//!   `VehicleError` text may carry the URL, so it never rides our
//!   diagnostics (the DIAGNOSTICS discipline).
//! - A failed initial cascade is an honest OUTCOME, not a failure (п.4
//!   parity: provider init errors never fail the composition): the
//!   strategy stays on the initial fallback + the
//!   [`ProviderVehicleDeferred`](crate::assembly::AssemblyWarning::ProviderVehicleDeferred)
//!   warning stays for that provider (honest attribution —
//!   [`BoundRouting::vehicle_deferrals`]).
//! - Determinism (D-54): BTreeMap iteration everywhere (sorted provider
//!   names), no randomness, no clock in the composition logic.
//! - No panics on input data: every failure path is typed.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aeris_config::{ConfigDocument, UserRules};
use aeris_reload::{
    BundleReader, FetchDialer, Fetcher, FileVehicle, HttpVehicle, HttpVehicleConfig, HttpWiring,
    PathLayout, ProxyPayloadParser, UpdateFn, Vehicle, VehicleType, schema,
};
use aeris_routing::geodata::{GeoIpIndexSet, GeoSiteIndexSet, Mmdb};
use aeris_routing::{
    CompiledProvider, GeoData, GroupSet, ProviderHealth, RuleBehavior, RuleChain, RuleFormat,
    RuleProviderSet, compile_inline_provider, compile_provider,
};
use serde_json::Value;

use crate::assembly::{self, AssemblyError, AssemblyWarning, DeferredGroupField};

/// Poison-tolerant mutex lock (п.4 crate-wide pattern: a panicked writer
/// must not brick the provider lifecycle).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Provider runtime failure — typed and value-free: the variants carry
/// field identities and structured values-free sources only, never
/// profile values (URLs, paths, payload text; the
/// [`AssemblyError`] format is the
/// pattern). The vehicle construction failure is the deliberate
/// exception shape: the upstream `VehicleError` text may carry the URL,
/// so the variant carries the CLASS only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderRuntimeError {
    /// A `rule-providers` entry failed the weak-typed schema decode
    /// (п.4 `SchemaError` — values-free: field names + classes).
    RuleSchema(schema::SchemaError),
    /// A `proxy-providers` entry failed the weak-typed schema decode.
    ProxySchema(schema::SchemaError),
    /// The rule-provider behavior vocabulary rejected the value
    /// (ParseBehavior parity: the empty spelling fails).
    Behavior,
    /// The rule-provider format vocabulary rejected the value.
    Format,
    /// The vehicle type is outside {file, http, inline}.
    VehicleType,
    /// The resolved provider path failed the safe-path policy (the path
    /// itself never rides diagnostics).
    UnsafePath,
    /// Vehicle construction failed (class only — the upstream vehicle
    /// error text, which may carry the URL, never surfaces).
    Vehicle,
    /// The inline payload failed strategy compilation.
    RuleCompile(aeris_routing::ProviderError),
    /// The inline proxy payload failed serialization or the structural
    /// parser rejected it.
    ProxyPayload,
    /// The routing surfaces failed rebuild (assembly discipline: chain
    /// compile, sub-rule shapes, group specs).
    Rebuild(AssemblyError),
}

impl fmt::Display for ProviderRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RuleSchema(error) => write!(f, "rule-provider schema: {error}"),
            Self::ProxySchema(error) => write!(f, "proxy-provider schema: {error}"),
            Self::Behavior => f.write_str("rule-provider behavior missing or unsupported"),
            Self::Format => f.write_str("rule-provider format unsupported"),
            Self::VehicleType => f.write_str("rule-provider type missing or unsupported"),
            Self::UnsafePath => f.write_str("provider path rejected by the safe-path policy"),
            Self::Vehicle => f.write_str("provider vehicle construction failed"),
            Self::RuleCompile(error) => write!(f, "{error}"),
            Self::ProxyPayload => f.write_str("proxy-provider payload rejected"),
            Self::Rebuild(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ProviderRuntimeError {}

/// Vehicle dispatch failure (values-free: the rejected path/URL never
/// ride diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VehicleDispatchError {
    /// The resolved provider path failed the safe-path policy.
    UnsafePath,
    /// Vehicle construction failed (the upstream `VehicleError` text may
    /// carry the URL — the class rides, the text never surfaces in our
    /// diagnostics).
    Vehicle,
}

impl fmt::Display for VehicleDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafePath => f.write_str("vehicle path rejected by the safe-path policy"),
            Self::Vehicle => f.write_str("vehicle construction failed"),
        }
    }
}

impl std::error::Error for VehicleDispatchError {}

impl From<VehicleDispatchError> for ProviderRuntimeError {
    fn from(error: VehicleDispatchError) -> Self {
        match error {
            VehicleDispatchError::UnsafePath => Self::UnsafePath,
            VehicleDispatchError::Vehicle => Self::Vehicle,
        }
    }
}

/// The structural proxy payload decoder failure (values-free classes;
/// the reference embeds the offending value — Aeris carries the class,
/// п.4 schema precedent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyPayloadError {
    /// The payload is not valid JSON.
    Json,
    /// The payload is not a `{"proxies": [...]}` mapping.
    Shape,
}

impl fmt::Display for ProxyPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => f.write_str("proxy payload is not valid JSON"),
            Self::Shape => f.write_str("proxy payload is not a proxies mapping"),
        }
    }
}

impl std::error::Error for ProxyPayloadError {}

/// Fetcher error wrapper for injected-parser failures (the п.4
/// `ParserError` pattern: the fetcher channel requires a concrete
/// `std::error::Error`). The boxed text is the parser's own diagnostics
/// policy (our structural parser is values-free).
#[derive(Debug)]
struct ParserError(aeris_reload::BoxError);

impl fmt::Display for ParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "payload parser: {}", self.0)
    }
}

impl std::error::Error for ParserError {}

// ---------------------------------------------------------------------------
// the vehicle dispatch seam (D-54)
// ---------------------------------------------------------------------------

/// The dispatched vehicle kinds (`inline` never dispatches — the binding
/// compiles the payload directly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchKind {
    /// The local-file vehicle.
    File,
    /// The HTTP vehicle.
    Http,
}

/// One vehicle construction request (DATA — the path/URL never ride
/// diagnostics; the structure exists for the dispatch only).
pub struct VehicleRequest {
    /// The dispatched kind.
    pub provider_type: DispatchKind,
    /// The schema `path` field (resolved through the layout).
    pub path: String,
    /// The schema `url` field.
    pub url: String,
    /// The schema `proxy` field (structural — the application is the
    /// connection-mapping slice).
    pub proxy: String,
    /// The schema `header` map (flattened in sorted key order — п.4
    /// parity: the reference iterates the Go map randomly).
    pub header: BTreeMap<String, Vec<String>>,
    /// The schema `size-limit` field (`<= 0` = unlimited).
    pub size_limit: i64,
    /// The hash-path prefix ("rules"/"proxies" — п.4 dispatch parity).
    pub hash_prefix: &'static str,
}

/// The injectable vehicle dispatch (D-54): request → vehicle. The
/// production dispatch is `production_vehicle`; the tests inject
/// recording fakes (the `DirectDialer` seam precedent — the п.4 handles
/// encapsulate dispatch, so the composition owns the seam).
pub type VehicleDispatch = Arc<
    dyn Fn(&VehicleRequest) -> Result<Option<Arc<dyn Vehicle>>, VehicleDispatchError> + Send + Sync,
>;

/// The п.4 onUpdate change ping (этап 12, срез 12-9b — the D-54 seam
/// pattern): invoked AFTER every strategy/mappings swap (the п.4
/// `onUpdate` seam — swap happens-before ping; п.4 parity: the swap is
/// unconditional, the ping rides the same funnel). The cycle owner
/// consumes the change (republish); `None` = no consumer (the
/// composition default — the machine tests and the one-shot
/// `bind_and_load`).
pub type ProviderUpdateSink = Arc<dyn Fn() + Send + Sync>;

/// The production vehicle dispatch — п.4 dispatch parity mirror
/// (`parse_rule_provider`/`parse_proxy_provider` vehicle arms): file →
/// [`FileVehicle`] over the resolved safe path; http → [`HttpVehicle`]
/// over the hash-path/explicit-path config with the integration-wired
/// ETag/UA. The mirror exists because п.4 encapsulates dispatch inside
/// the handle constructors (no injection seam); the D-54 seam requirement
/// (recording fakes) justifies the composition-level mirror — the heavy
/// lifecycle stays п.4 ([`Fetcher`]).
///
/// `fetch_dialer` — the named-proxy fetch seam (срез 12-46 P12): a named
/// `request.proxy` rides it into the vehicle; `None` + named proxy → the
/// vehicle fails reads typed (no hidden direct fallback — AGENTS §2).
fn production_vehicle(
    request: &VehicleRequest,
    layout: &PathLayout,
    http: &HttpWiring,
    fetch_dialer: Option<&Arc<dyn FetchDialer>>,
) -> Result<Option<Arc<dyn Vehicle>>, VehicleDispatchError> {
    match request.provider_type {
        DispatchKind::File => {
            let path = layout.resolve(&request.path);
            if !layout.is_safe_path(&path) {
                return Err(VehicleDispatchError::UnsafePath);
            }
            Ok(Some(Arc::new(FileVehicle::new(path))))
        }
        DispatchKind::Http => {
            // Parity: hash-based cache path, overridable by `path`.
            let mut path = layout.get_path_by_hash(request.hash_prefix, &request.url);
            if !request.path.is_empty() {
                let resolved = layout.resolve(&request.path);
                if !layout.is_safe_path(&resolved) {
                    return Err(VehicleDispatchError::UnsafePath);
                }
                path = resolved;
            }
            let config = http_config(request, path, http);
            // Срез 12-46 P12: единая точка сборки — пустой `proxy`
            // инертирует прокси-клиент (прямой диал), именованный
            // `proxy` едет через шов (или типизированный отказ на
            // чтении — скрытых фолбэков нет, AGENTS §2).
            match HttpVehicle::with_fetch_dialer(
                config,
                http.etag_cache.clone(),
                fetch_dialer.cloned(),
            ) {
                Ok(vehicle) => Ok(Some(Arc::new(vehicle))),
                // The upstream error text may carry the URL — the class
                // rides, the text never surfaces (DIAGNOSTICS discipline).
                Err(_) => Err(VehicleDispatchError::Vehicle),
            }
        }
    }
}

/// Build the HTTP vehicle config from the dispatch request (п.4
/// `http_config` parity: proxy structural, headers in sorted key order,
/// 20 s timeout, size-limit gate, integration-wired ETag/UA).
fn http_config(request: &VehicleRequest, path: String, http: &HttpWiring) -> HttpVehicleConfig {
    let mut config = HttpVehicleConfig::new(&request.url, path);
    config.proxy = request.proxy.clone();
    config.headers = request
        .header
        .iter()
        .flat_map(|(name, values)| {
            values
                .iter()
                .map(move |value| (name.clone(), value.clone()))
        })
        .collect();
    config.timeout = aeris_reload::DEFAULT_HTTP_TIMEOUT;
    // Parity: `sizeLimit > 0` → LimitReader; zero/negative → unlimited.
    config.size_limit = if request.size_limit > 0 {
        Some(request.size_limit as u64)
    } else {
        None
    };
    config.etag_support = http.etag_support;
    config.user_agent = http.user_agent.clone();
    config
}

// ---------------------------------------------------------------------------
// the runtime wiring
// ---------------------------------------------------------------------------

/// The runtime wiring inputs (the caller owns the layout/wiring; the
/// seams default to production).
pub struct RuntimeWiring {
    /// The home-directory layout (path resolution + safe-path policy +
    /// geo file locations).
    pub layout: PathLayout,
    /// The integration-wired HTTP parameters (ETag gate, UA, cache).
    pub http: HttpWiring,
    /// The injectable vehicle dispatch (D-54); `None` = production.
    pub vehicles: Option<VehicleDispatch>,
    /// The 7z bundle injection point (D-45 п.4; contents deferred — the
    /// production default stays `None` until the 7z integration slice).
    pub bundle: Option<BundleReader>,
    /// The injected proxy payload parser; `None` = the structural JSON
    /// decoder (connection-mapping replaces it — stage 11).
    pub proxy_parser: Option<ProxyPayloadParser>,
    /// The п.4 onUpdate change ping (этап 12, срез 12-9b): `None` = no
    /// consumer (the composition default — the D-54 seam discipline).
    pub on_update: Option<ProviderUpdateSink>,
    /// The named-proxy fetch dial seam (срез 12-46 P12, D-54): `None` =
    /// the seam is not wired (a named-proxy vehicle fails reads typed —
    /// no hidden direct fallback; the owner loop wires the composition
    /// seam per generation).
    pub fetch_dialer: Option<Arc<dyn FetchDialer>>,
}

impl RuntimeWiring {
    /// Production wiring: п.4 dispatch default, no bundle seam (7z
    /// contents deferred — D-45 п.4), structural proxy parser.
    pub fn new(layout: PathLayout, http: HttpWiring) -> Self {
        Self {
            layout,
            http,
            vehicles: None,
            bundle: None,
            proxy_parser: None,
            on_update: None,
            fetch_dialer: None,
        }
    }

    fn vehicle_for(
        &self,
        request: &VehicleRequest,
    ) -> Result<Option<Arc<dyn Vehicle>>, VehicleDispatchError> {
        match &self.vehicles {
            Some(dispatch) => dispatch(request),
            None => production_vehicle(
                request,
                &self.layout,
                &self.http,
                self.fetch_dialer.as_ref(),
            ),
        }
    }

    fn proxy_parser(&self) -> ProxyPayloadParser {
        self.proxy_parser
            .clone()
            .unwrap_or_else(structural_proxy_parser)
    }
}

/// The structural default proxy parser (п.4 `ProxyPayloadParser` shape):
/// the `{"proxies": [...]}` JSON spelling → raw mappings. Node-shape
/// validation is the connection-mapping slice (stage 11); the elements
/// pass through as raw values.
fn structural_proxy_parser() -> ProxyPayloadParser {
    Arc::new(|buf: &[u8]| -> Result<Vec<Value>, aeris_reload::BoxError> {
        let value: Value = serde_json::from_slice(buf).map_err(|_| ProxyPayloadError::Json)?;
        let proxies = value
            .get("proxies")
            .and_then(Value::as_array)
            .ok_or(ProxyPayloadError::Shape)?;
        Ok(proxies.clone())
    })
}

/// Serialize an inline proxy payload for the parser (п.4 parity: the
/// `{"proxies": …}` JSON spelling — the documented divergence from the
/// reference's YAML marshaling).
fn serialize_inline_payload(payload: &[Value]) -> Result<Vec<u8>, ProviderRuntimeError> {
    serde_json::to_vec(&serde_json::json!({ "proxies": payload }))
        .map_err(|_| ProviderRuntimeError::ProxyPayload)
}

// ---------------------------------------------------------------------------
// the bindings
// ---------------------------------------------------------------------------

/// One bound rule provider: the п.4 handle lifecycle over the п.4
/// surfaces (strategy behind one mutex — the п.4 onUpdate swap target).
/// The provider name rides the owning BTreeMap key.
struct RuleBinding {
    /// `None` = inline (no vehicle — п.4 parity).
    vehicle: Option<VehicleType>,
    /// The current strategy (п.4 parity: `Strategy()` snapshot target).
    strategy: Arc<Mutex<CompiledProvider>>,
    /// `None` = inline (no fetcher — п.4 parity).
    fetcher: Option<Fetcher<CompiledProvider>>,
    /// `path-in-bundle` present → the BundleReader seam was consulted.
    bundle_requested: bool,
}

impl RuleBinding {
    /// The current strategy snapshot (п.4 `Strategy()` parity).
    fn current(&self) -> CompiledProvider {
        lock(&self.strategy).clone()
    }
}

/// One bound proxy provider (п.4 structural handle parity: the mappings
/// stay raw values until the connection-mapping layer). The provider
/// name rides the owning BTreeMap key.
struct ProxyBinding {
    /// `None` = inline (no vehicle — п.4 parity).
    vehicle: Option<VehicleType>,
    /// Parity `baseProvider.proxies` (raw mappings until connection-mapping).
    mappings: Arc<Mutex<Vec<Value>>>,
    /// Parity `baseProvider.version` (bumped by the onUpdate store only).
    version: Arc<Mutex<u32>>,
    /// `None` = inline (no fetcher — п.4 parity).
    fetcher: Option<Fetcher<Vec<Value>>>,
}

/// The bound provider set: the п.4 lifecycle handles over the document
/// providers. Cheap snapshot accessors; the strategies refresh through
/// the п.4 fetcher surfaces.
pub struct ProviderRuntime {
    rules: BTreeMap<String, RuleBinding>,
    proxies: BTreeMap<String, ProxyBinding>,
}

impl fmt::Debug for ProviderRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The п.4 handle Debug pattern: identities + counts (the names
        // are data — they never ride warnings/errors).
        f.debug_struct("ProviderRuntime")
            .field("rules", &self.rules.len())
            .field("proxies", &self.proxies.len())
            .finish()
    }
}

impl ProviderRuntime {
    /// Binds every document provider (fail-closed on construction:
    /// schema/vocabulary/vehicle errors are typed; the fetch failures
    /// are outcomes, not construction failures). Sorted iteration
    /// (BTreeMap) — determinism (D-54).
    pub fn bind(
        doc: &ConfigDocument,
        wiring: &RuntimeWiring,
    ) -> Result<Self, ProviderRuntimeError> {
        let mut rules = BTreeMap::new();
        if let Some(section) = doc.rule_providers() {
            for (name, body) in section {
                let schema =
                    schema::decode_rule_provider(body).map_err(ProviderRuntimeError::RuleSchema)?;
                let binding = bind_rule(name, &schema, wiring)?;
                rules.insert(name.clone(), binding);
            }
        }
        let mut proxies = BTreeMap::new();
        if let Some(section) = doc.proxy_providers() {
            for (name, body) in section {
                let schema = schema::decode_proxy_provider(body)
                    .map_err(ProviderRuntimeError::ProxySchema)?;
                let binding = bind_proxy(name, &schema, wiring)?;
                proxies.insert(name.clone(), binding);
            }
        }
        Ok(Self { rules, proxies })
    }

    /// Runs the п.4 initial cascade per provider (sorted order —
    /// determinism): local file → bundle → remote, then the pull loop.
    /// A failure is an honest outcome (п.4 parity: provider init errors
    /// never fail the composition): the strategy stays on the initial
    /// fallback + the deferral warning stays for that provider.
    pub async fn initial(&self) -> Vec<ProviderOutcome> {
        let mut outcomes = Vec::new();
        for (name, binding) in &self.rules {
            // п.4 parity: inline Initial = nil (the strategy compiled at
            // bind); the fetcher cascade lands via onUpdate.
            let loaded = match &binding.fetcher {
                Some(fetcher) => fetcher.initial().await.is_ok(),
                None => true,
            };
            outcomes.push(ProviderOutcome {
                section: ProviderSection::Rule,
                name: name.clone(),
                vehicle: binding.vehicle,
                loaded,
                bundle_requested: binding.bundle_requested,
            });
        }
        for (name, binding) in &self.proxies {
            let loaded = match &binding.fetcher {
                Some(fetcher) => fetcher.initial().await.is_ok(),
                None => true,
            };
            outcomes.push(ProviderOutcome {
                section: ProviderSection::Proxy,
                name: name.clone(),
                vehicle: binding.vehicle,
                loaded,
                // п.4 parity: proxy providers never bundle
                // (NewFetcher(name, interval, vehicle, nil, ...)).
                bundle_requested: false,
            });
        }
        outcomes
    }

    /// One refresh cycle per provider (п.4 parity: errors tolerated —
    /// the reference loop continues; the strategies refresh in the
    /// bindings). The consumption into the live pipeline is the этап-12
    /// update cycle (documented boundary).
    pub async fn update(&self) {
        for binding in self.rules.values() {
            if let Some(fetcher) = &binding.fetcher {
                let _ = fetcher.update().await;
            }
        }
        for binding in self.proxies.values() {
            if let Some(fetcher) = &binding.fetcher {
                let _ = fetcher.update().await;
            }
        }
    }

    /// Stops every pull/watch loop (п.4 `Close()` parity: awaits task
    /// exit; inline providers have nothing to stop).
    pub async fn close(&self) {
        for binding in self.rules.values() {
            if let Some(fetcher) = &binding.fetcher {
                fetcher.close().await;
            }
        }
        for binding in self.proxies.values() {
            if let Some(fetcher) = &binding.fetcher {
                fetcher.close().await;
            }
        }
    }

    /// The current rule strategy snapshot (п.4 `Strategy()` parity).
    pub fn rule_strategy(&self, name: &str) -> Option<CompiledProvider> {
        self.rules.get(name).map(RuleBinding::current)
    }

    /// The loaded proxy mappings snapshot (п.4 `Proxies()` parity).
    pub fn proxy_mappings(&self, name: &str) -> Option<Vec<Value>> {
        self.proxies
            .get(name)
            .map(|binding| lock(&binding.mappings).clone())
    }

    /// The proxy version counter (п.4 `Version()` parity; bumped by the
    /// update store only — inline stays 0).
    pub fn proxy_version(&self, name: &str) -> Option<u32> {
        self.proxies
            .get(name)
            .map(|binding| *lock(&binding.version))
    }

    /// Rebuilds the routing surfaces over the loaded strategies + the
    /// outcome attribution (the assembly warning ordering discipline:
    /// remaining vehicle deferrals, chain compile warnings, group field
    /// deferrals). See the module docs for the rebuild-form evidence.
    /// Crate-visible (этап 12, срез 12-9a): the cycle owner machine
    /// (`provider_cycle`) drives the rebuild; the public API stays the
    /// 11-4a surface (the `build_groups` pub(crate) precedent — 12-7).
    pub(crate) fn rebuild(
        &self,
        doc: &ConfigDocument,
        user_rules: Option<&UserRules>,
        geo: &GeoData,
        outcomes: &[ProviderOutcome],
    ) -> Result<BoundRouting, ProviderRuntimeError> {
        // The loaded provider set (sorted names — BTreeMap iteration).
        let mut providers = RuleProviderSet::new();
        for (name, binding) in &self.rules {
            providers.insert(name.clone(), binding.current());
        }
        // The assembly extraction reused, not duplicated (the 11-1a
        // discipline): the same chain lines, sub-rule sets and group
        // specs the base assembly built.
        let chain_rules =
            assembly::build_chain(doc, user_rules).map_err(ProviderRuntimeError::Rebuild)?;
        let sub_rules = assembly::build_sub_rules(doc).map_err(ProviderRuntimeError::Rebuild)?;
        let chain = RuleChain::compile_with_geo(&chain_rules, &sub_rules, &providers, geo)
            .map_err(|error| ProviderRuntimeError::Rebuild(AssemblyError::Chain(error)))?;
        // The warning ordering discipline (11-1a): remaining vehicle
        // deferrals first — honest attribution: one report per vehicle
        // provider whose initial cascade failed.
        let mut warnings = Vec::new();
        let deferred = outcomes
            .iter()
            .filter(|outcome| {
                outcome.section == ProviderSection::Rule
                    && outcome.vehicle.is_some()
                    && !outcome.loaded
            })
            .count();
        warnings.extend(std::iter::repeat_n(
            AssemblyWarning::ProviderVehicleDeferred,
            deferred,
        ));
        warnings.extend(chain.warnings().iter().cloned().map(AssemblyWarning::Rule));
        let (mut specs, deferred_fields) =
            assembly::build_groups(doc, &mut warnings).map_err(ProviderRuntimeError::Rebuild)?;
        // Срез 12-46 P13: разворачивание членства `use` по загруженным
        // маппингам провайдеров (паритет `GetProxies` @ groupbase.go:
        // 122-235 — эталон ходит динамически; членство Aeris статично
        // на снимок → обход на rebuild; окно старта — `use`-only группы
        // компилируются пустыми до первого rebuild).
        let mut mappings = BTreeMap::new();
        for (name, binding) in &self.proxies {
            mappings.insert(name.clone(), lock(&binding.mappings).clone());
        }
        assembly::expand_use_members(&mut specs, doc, &mappings);
        let groups = GroupSet::compile(&specs)
            .map_err(|error| ProviderRuntimeError::Rebuild(AssemblyError::GroupCompile(error)))?;
        // M-11 (срез 13): планы хелсчека провайдеров — ПОСЛЕ
        // компиляции (expected-status групп провалидирован).
        let provider_health =
            assembly::build_provider_health(doc, &specs).map_err(ProviderRuntimeError::Rebuild)?;
        Ok(BoundRouting {
            chain,
            groups,
            provider_health,
            warnings,
            deferred_group_fields: deferred_fields,
            outcomes: outcomes.to_vec(),
        })
    }
}

/// The composition entry: bind → initial cascade → rebuild (one-shot).
/// The runtime closes before returning (deterministic shutdown — no
/// lingering loops); the этап-12 update cycle owns a long-lived runtime
/// ([`ProviderRuntime::bind`] + [`ProviderRuntime::update`] + rebuild).
pub async fn bind_and_load(
    doc: &ConfigDocument,
    user_rules: Option<&UserRules>,
    geo: &GeoData,
    wiring: &RuntimeWiring,
) -> Result<BoundRouting, ProviderRuntimeError> {
    let runtime = ProviderRuntime::bind(doc, wiring)?;
    let outcomes = runtime.initial().await;
    let bound = runtime.rebuild(doc, user_rules, geo, &outcomes)?;
    runtime.close().await;
    Ok(bound)
}

// ---------------------------------------------------------------------------
// outcomes and the bound result
// ---------------------------------------------------------------------------

/// The provider section an outcome attributes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderSection {
    /// A `rule-providers` entry.
    Rule,
    /// A `proxy-providers` entry.
    Proxy,
}

/// One provider binding outcome (DATA — the provider name never rides
/// diagnostics; the [`DeferredGroupField`] discipline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderOutcome {
    /// Which section the provider lives in.
    pub section: ProviderSection,
    /// The provider name (data — never logged).
    pub name: String,
    /// The bound vehicle kind; `None` = inline (no vehicle — п.4 parity).
    pub vehicle: Option<VehicleType>,
    /// Whether the initial cascade succeeded (the strategy/mappings
    /// reflect the vehicle payload). `false` = the initial fallback
    /// stays + the deferral warning remains (honest attribution).
    pub loaded: bool,
    /// Whether `path-in-bundle` was present (the BundleReader seam was
    /// consulted — D-45 п.4; the 7z contents stay deferred).
    pub bundle_requested: bool,
}

/// The bound routing surfaces: the rebuilt chain + group set over the
/// loaded strategies, the warnings in the assembly ordering discipline
/// (honest vehicle attribution) and the per-provider outcomes.
#[derive(Debug)]
pub struct BoundRouting {
    chain: RuleChain,
    groups: GroupSet,
    /// M-11 (срез 13): планы хелсчека провайдеров (собственные
    /// настройки + реестры протакированных задач; [`BoundRouting::
    /// provider_health`]).
    provider_health: BTreeMap<String, ProviderHealth>,
    warnings: Vec<AssemblyWarning>,
    deferred_group_fields: Vec<DeferredGroupField>,
    outcomes: Vec<ProviderOutcome>,
}

impl BoundRouting {
    /// The срез 12-11 конструктор (внутри крейта): тесты/композиция
    /// владельца собирают снимок из скомпилированных поверхностей.
    /// ПРОД-путь — только `rebuild` (честная атрибуция warnings/
    /// outcomes rides каждый rebuild — п.4-дисциплина); этот
    /// конструктор НЕ делает продовый (пустые атрибуции были бы
    /// неправдой о загрузке).
    #[cfg(test)]
    pub(crate) fn from_compiled(chain: RuleChain, groups: GroupSet) -> Self {
        Self {
            chain,
            groups,
            provider_health: BTreeMap::new(),
            warnings: Vec::new(),
            deferred_group_fields: Vec::new(),
            outcomes: Vec::new(),
        }
    }

    /// The rebuilt rule chain (the loaded strategies baked in).
    pub fn chain(&self) -> &RuleChain {
        &self.chain
    }

    /// The rebuilt group set (identical surfaces — the vehicle binding
    /// does not alter groups; the `use:`-expansion is the
    /// connection-mapping boundary).
    pub fn groups(&self) -> &GroupSet {
        &self.groups
    }

    /// The provider health-check plans (M-11, срез 13): own settings +
    /// pass-through task registries (aeris-core
    /// `assembly::build_provider_health`), keyed by sorted provider
    /// name.
    pub fn provider_health(&self) -> &BTreeMap<String, ProviderHealth> {
        &self.provider_health
    }

    /// The warnings in deterministic order: remaining vehicle deferrals
    /// (count attribution), chain compile warnings, group field
    /// deferrals (document order).
    pub fn warnings(&self) -> &[AssemblyWarning] {
        &self.warnings
    }

    /// The deferred group fields in document order (the 11-4b data).
    pub fn deferred_group_fields(&self) -> &[DeferredGroupField] {
        &self.deferred_group_fields
    }

    /// The per-provider outcomes (rules first, then proxies — BTreeMap
    /// order within each section).
    pub fn outcomes(&self) -> &[ProviderOutcome] {
        &self.outcomes
    }

    /// The remaining vehicle deferral reports (honest attribution: one
    /// per vehicle-backed rule provider whose initial cascade failed).
    pub fn vehicle_deferrals(&self) -> usize {
        self.warnings
            .iter()
            .filter(|warning| matches!(warning, AssemblyWarning::ProviderVehicleDeferred))
            .count()
    }
}

// ---------------------------------------------------------------------------
// the rule-provider binding
// ---------------------------------------------------------------------------

/// Bind one rule provider (п.4 `parse_rule_provider` parity: schema →
/// behavior/format vocabulary → vehicle dispatch → initial strategy →
/// fetcher with the onUpdate strategy swap).
fn bind_rule(
    name: &str,
    schema: &schema::RuleProviderSchema,
    wiring: &RuntimeWiring,
) -> Result<RuleBinding, ProviderRuntimeError> {
    let behavior =
        RuleBehavior::parse(&schema.behavior).map_err(|_| ProviderRuntimeError::Behavior)?;
    let format = RuleFormat::parse(&schema.format).map_err(|_| ProviderRuntimeError::Format)?;
    match schema.provider_type.as_str() {
        "inline" => {
            // п.4 parity NewInlineProvider: no vehicle/fetcher; the
            // payload lines compile into the strategy (fail-closed on a
            // malformed classical line — documented п.4 divergence).
            let strategy = compile_inline_provider(behavior, &schema.payload)
                .map_err(ProviderRuntimeError::RuleCompile)?;
            Ok(RuleBinding {
                vehicle: None,
                strategy: Arc::new(Mutex::new(strategy)),
                fetcher: None,
                bundle_requested: false,
            })
        }
        "file" | "http" => {
            let kind = match schema.provider_type.as_str() {
                "file" => DispatchKind::File,
                _ => DispatchKind::Http,
            };
            let request = VehicleRequest {
                provider_type: kind,
                path: schema.path.clone(),
                url: schema.url.clone(),
                proxy: schema.proxy.clone(),
                header: schema.header.clone(),
                size_limit: schema.size_limit,
                hash_prefix: "rules",
            };
            let vehicle = match wiring.vehicle_for(&request)? {
                Some(vehicle) => vehicle,
                None => return Err(VehicleDispatchError::Vehicle.into()),
            };
            // п.4 parity: the initial strategy = empty; the payload acts
            // as fallback rules when present.
            let strategy = Arc::new(Mutex::new(
                compile_inline_provider(behavior, &[])
                    .map_err(ProviderRuntimeError::RuleCompile)?,
            ));
            if !schema.payload.is_empty() {
                *lock(&strategy) = compile_inline_provider(behavior, &schema.payload)
                    .map_err(ProviderRuntimeError::RuleCompile)?;
            }
            // п.4 parity: negative intervals clamp to zero (the pull loop
            // never starts at <= 0 — documented divergence).
            let interval = Duration::from_secs(schema.interval.max(0) as u64);
            // п.4 injection point: `path-in-bundle` → the caller-provided
            // BundleReader (the 7z contents deferred — D-45 п.4).
            let bundle_requested = !schema.path_in_bundle.is_empty();
            let bundle = bundle_requested.then_some(wiring.bundle.clone()).flatten();
            // п.4 parity onUpdate: the strategy swap is UNCONDITIONAL;
            // the 12-9b change ping rides the SAME funnel (swap
            // happens-before ping — the cycle owner consumes the
            // change through `ProviderUpdateSink`).
            let strategy_store = Arc::clone(&strategy);
            let ping = wiring.on_update.clone();
            let on_update: UpdateFn<CompiledProvider> =
                Arc::new(move |provider: &CompiledProvider| {
                    *lock(&strategy_store) = provider.clone();
                    if let Some(ping) = &ping {
                        ping();
                    }
                });
            let vehicle_type = vehicle.vehicle_type();
            let fetcher = Fetcher::new(
                name.to_owned(),
                interval,
                vehicle,
                bundle,
                move |buf: &[u8]| compile_provider(behavior, format, buf),
                Some(on_update),
            );
            Ok(RuleBinding {
                vehicle: Some(vehicle_type),
                strategy,
                fetcher: Some(fetcher),
                bundle_requested,
            })
        }
        _ => Err(ProviderRuntimeError::VehicleType),
    }
}

// ---------------------------------------------------------------------------
// the proxy-provider binding
// ---------------------------------------------------------------------------

/// Bind one proxy provider (п.4 `parse_proxy_provider` parity: schema →
/// vehicle dispatch → fallback payload → fetcher with the onUpdate
/// store + version bump). The health-check construction is 11-4b (not
/// this slice); the mappings stay structural (connection-mapping).
fn bind_proxy(
    name: &str,
    schema: &schema::ProxyProviderSchema,
    wiring: &RuntimeWiring,
) -> Result<ProxyBinding, ProviderRuntimeError> {
    let mappings = Arc::new(Mutex::new(Vec::new()));
    let version = Arc::new(Mutex::new(0u32));
    let parser = wiring.proxy_parser();
    match schema.provider_type.as_str() {
        "inline" => {
            // п.4 parity NewInlineProvider (proxy): payload → serialized
            // → parser; direct assignment (no version bump).
            if !schema.payload.is_empty() {
                let buf = serialize_inline_payload(&schema.payload)?;
                let initial = (parser)(&buf).map_err(|_| ProviderRuntimeError::ProxyPayload)?;
                *lock(&mappings) = initial;
            }
            Ok(ProxyBinding {
                vehicle: None,
                mappings,
                version,
                fetcher: None,
            })
        }
        "file" | "http" => {
            let kind = match schema.provider_type.as_str() {
                "file" => DispatchKind::File,
                _ => DispatchKind::Http,
            };
            let request = VehicleRequest {
                provider_type: kind,
                path: schema.path.clone(),
                url: schema.url.clone(),
                proxy: schema.proxy.clone(),
                header: schema.header.clone(),
                size_limit: schema.size_limit,
                hash_prefix: "proxies",
            };
            let vehicle = match wiring.vehicle_for(&request)? {
                Some(vehicle) => vehicle,
                None => return Err(VehicleDispatchError::Vehicle.into()),
            };
            // п.4 parity: the inline payload acts as fallback proxies.
            if !schema.payload.is_empty() {
                let buf = serialize_inline_payload(&schema.payload)?;
                let fallback = (parser)(&buf).map_err(|_| ProviderRuntimeError::ProxyPayload)?;
                *lock(&mappings) = fallback;
            }
            // п.4 parity: negative intervals clamp to zero.
            let interval = Duration::from_secs(schema.interval.max(0) as u64);
            // п.4 parity onUpdate (setProxies): store + bump version;
            // the 12-9b change ping rides the SAME funnel (swap
            // happens-before ping).
            let store = Arc::clone(&mappings);
            let version_store = Arc::clone(&version);
            let ping = wiring.on_update.clone();
            let on_update: UpdateFn<Vec<Value>> = Arc::new(move |list: &Vec<Value>| {
                *lock(&store) = list.clone();
                *lock(&version_store) += 1;
                if let Some(ping) = &ping {
                    ping();
                }
            });
            let vehicle_type = vehicle.vehicle_type();
            // п.4 parity: proxy providers never bundle (NewFetcher(name,
            // interval, vehicle, nil, ...)).
            let fetcher = Fetcher::new(
                name.to_owned(),
                interval,
                vehicle,
                None,
                move |buf: &[u8]| (parser)(buf).map_err(ParserError),
                Some(on_update),
            );
            Ok(ProxyBinding {
                vehicle: Some(vehicle_type),
                mappings,
                version,
                fetcher: Some(fetcher),
            })
        }
        _ => Err(ProviderRuntimeError::VehicleType),
    }
}

// ---------------------------------------------------------------------------
// the geo cache reload (D-45 п.4 рантайм-применение)
// ---------------------------------------------------------------------------

/// The geo database kinds (diagnostics carry the KIND identifier only —
/// the file path never rides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoFileKind {
    /// `GeoIP.dat` (geodata mode).
    GeoIp,
    /// `geoip.metadb`/`Country.mmdb` (MMDB mode).
    Mmdb,
    /// `ASN.mmdb`.
    Asn,
    /// `GeoSite.dat`.
    GeoSite,
}

impl GeoFileKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::GeoIp => "geoip",
            Self::Mmdb => "mmdb",
            Self::Asn => "asn",
            Self::GeoSite => "geosite",
        }
    }

    /// The deterministic load order (the engine precedence is independent:
    /// the geodata index wins over the mmdb at match time).
    fn all() -> [Self; 4] {
        [Self::GeoIp, Self::Mmdb, Self::Asn, Self::GeoSite]
    }
}

impl fmt::Display for GeoFileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Geo bundle load failure (kind identifiers only — the file path never
/// rides diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoBundleError {
    /// The file read failed (error class only).
    Io(GeoFileKind, io::ErrorKind),
    /// The payload failed validation (п.4 update-path decoders: MMDB/ASN
    /// → `Mmdb::parse`, GeoIP/GeoSite → the list decoders).
    Invalid(GeoFileKind),
}

impl fmt::Display for GeoBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind, class) => write!(f, "geo {kind} file read failed ({class:?})"),
            Self::Invalid(kind) => write!(f, "geo {kind} database failed validation"),
        }
    }
}

impl std::error::Error for GeoBundleError {}

/// One validated geo contribution to the bundle.
pub enum GeoContribution {
    /// `GeoIP.dat` → the compiled index (geodata mode).
    GeoIp(GeoIpIndexSet),
    /// `geoip.metadb`/`Country.mmdb` → the mmdb database.
    GeoIpMmdb(Mmdb),
    /// `ASN.mmdb` → the ASN database.
    Asn(Mmdb),
    /// `GeoSite.dat` → the compiled index.
    GeoSite(GeoSiteIndexSet),
}

impl GeoContribution {
    fn apply(self, geo: GeoData) -> GeoData {
        match self {
            Self::GeoIp(index) => geo.with_geoip(index),
            Self::GeoIpMmdb(db) => geo.with_geoip_mmdb(db),
            Self::Asn(db) => geo.with_asn_db(db),
            Self::GeoSite(index) => geo.with_geosite(index),
        }
    }
}

/// The production composition: the layout geo files → validated
/// [`GeoData`]. Absent files skip (the rules stay inert behind
/// `RequiresResource` — the engine's documented no-geo behavior);
/// corrupt files fail closed (the caller composes the degradation).
pub fn load_geo_bundle(layout: &PathLayout) -> Result<GeoData, GeoBundleError> {
    let read = |kind: GeoFileKind| -> io::Result<Option<Vec<u8>>> {
        let path = match kind {
            GeoFileKind::GeoIp => layout.geo_ip(),
            GeoFileKind::Mmdb => layout.mmdb(),
            GeoFileKind::Asn => layout.asn(),
            GeoFileKind::GeoSite => layout.geo_site(),
        };
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            // Absent file → skip (the resource class stays inert).
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    };
    load_geo_bundle_with(&read, &decode_geo_payload)
}

/// The injected geo file read seam shape (kind → payload; absent file =
/// `Ok(None)` — the inert class skip).
pub type GeoRead<'a> = dyn Fn(GeoFileKind) -> io::Result<Option<Vec<u8>>> + 'a;

/// The injected geo validation decoder seam shape (kind + payload →
/// validated contribution; п.4 update-path decoders in production).
pub type GeoDecoder<'a> =
    dyn Fn(GeoFileKind, &[u8]) -> Result<GeoContribution, GeoBundleError> + 'a;

/// The seam composition (D-54): injected reads + injected validation
/// decoders (the tests fake validation without real `.dat`/`.mmdb`
/// fixtures; production rides the п.4 update-path decoders via
/// [`load_geo_bundle`]).
pub fn load_geo_bundle_with(
    read: &GeoRead<'_>,
    decode: &GeoDecoder<'_>,
) -> Result<GeoData, GeoBundleError> {
    let mut geo = GeoData::new();
    for kind in GeoFileKind::all() {
        let bytes = match read(kind) {
            Ok(Some(bytes)) => bytes,
            // Absent file → skip (inert resource class).
            Ok(None) => continue,
            Err(error) => return Err(GeoBundleError::Io(kind, error.kind())),
        };
        geo = decode(kind, &bytes)?.apply(geo);
    }
    Ok(geo)
}

/// The production validation decoder (п.4 update-path parity: MMDB/ASN →
/// `Mmdb::parse`, GeoIP/GeoSite → the list decoders); the upstream error
/// classes are values-free but stay behind the kind identifier (the
/// diagnostics discipline).
fn decode_geo_payload(kind: GeoFileKind, bytes: &[u8]) -> Result<GeoContribution, GeoBundleError> {
    let invalid = || GeoBundleError::Invalid(kind);
    match kind {
        GeoFileKind::GeoIp => GeoIpIndexSet::from_list_bytes(bytes)
            .map(GeoContribution::GeoIp)
            .map_err(|_| invalid()),
        GeoFileKind::Mmdb => Mmdb::parse(bytes)
            .map(GeoContribution::GeoIpMmdb)
            .map_err(|_| invalid()),
        GeoFileKind::Asn => Mmdb::parse(bytes)
            .map(GeoContribution::Asn)
            .map_err(|_| invalid()),
        GeoFileKind::GeoSite => GeoSiteIndexSet::from_list_bytes(bytes)
            .map(GeoContribution::GeoSite)
            .map_err(|_| invalid()),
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
    use aeris_reload::{BundleBuf, ContentHash, ReadOutcome, VehicleError};
    use aeris_routing::geodata::{
        GeoIpCidr, GeoIpEntry, GeoSiteDomain, GeoSiteDomainKind, GeoSiteEntry,
    };
    use aeris_routing::{Metadata, WarningKind};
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
            "aeris-core-provider-runtime-{tag}-{}-{n}",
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

    /// The recording fake HTTP vehicle (D-54): records reads; the URL it
    /// was dispatched with is DATA — it never surfaces in our
    /// diagnostics (the test asserts the hygiene).
    struct RecordingVehicle {
        url: String,
        reads: Arc<AtomicUsize>,
        /// The payload the next read serves (mutable for update tests).
        payload: Mutex<Vec<u8>>,
        /// Fail mode: the read returns a values-free status error.
        fail_read: bool,
    }

    impl RecordingVehicle {
        fn new(url: String, reads: Arc<AtomicUsize>, payload: Vec<u8>) -> Self {
            Self {
                url,
                reads,
                payload: Mutex::new(payload),
                fail_read: false,
            }
        }
    }

    impl Vehicle for RecordingVehicle {
        fn read<'a>(&'a self, _old_hash: ContentHash) -> ReadFuture<'a> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::Relaxed);
                if self.fail_read {
                    // A values-free failure class (the status text
                    // carries no profile value).
                    return Err(VehicleError::HttpStatus { status: 503 });
                }
                let payload = lock(&self.payload).clone();
                Ok(ReadOutcome {
                    hash: ContentHash::of(&payload),
                    buf: Some(payload),
                })
            })
        }

        fn write(&self, buf: &[u8]) -> Result<(), VehicleError> {
            *lock(&self.payload) = buf.to_vec();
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

    // -- (1) inline provider: no vehicle, strategy compiles ---------------

    #[tokio::test]
    async fn inline_provider_binds_without_vehicle_and_compiles() {
        let root = temp_root("inline");
        let doc = document(
            "rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,Final\n\
             rules:\n  - RULE-SET,myset,Final\n  - DOMAIN,plain.example,DIRECT\n",
        );
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        let outcome = &bound.outcomes()[0];
        assert_eq!(outcome.section, ProviderSection::Rule);
        assert_eq!(outcome.name, "myset");
        assert_eq!(outcome.vehicle, None); // no vehicle (п.4 parity)
        assert!(outcome.loaded); // the strategy compiled at bind
        assert!(!outcome.bundle_requested);
        // Inline never defers.
        assert_eq!(bound.vehicle_deferrals(), 0);
        // The strategy resolves through the rebuilt chain.
        let mut md = Metadata::new().with_domain("a.set.example");
        let decision = bound.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "Final");
        cleanup(&root);
    }

    // -- (2) file provider: vehicle binding + payload load + swap ---------

    #[tokio::test]
    async fn file_provider_binds_vehicle_and_loads_payload() {
        let root = temp_root("file");
        // Fixture file: text-format domain payload.
        std::fs::write(root.join("rules.yaml"), b"example.com\ntest.org\n").unwrap();
        let doc = document(
            "rule-providers:\n  remote:\n    type: file\n    behavior: domain\n    format: text\n    path: rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        let outcome = &bound.outcomes()[0];
        assert_eq!(outcome.vehicle, Some(VehicleType::File));
        assert!(outcome.loaded);
        assert_eq!(bound.vehicle_deferrals(), 0);
        // The loaded strategy matches (domain behavior, text payload).
        let mut md = Metadata::new().with_domain("example.com");
        let decision = bound.chain().first_match(&mut md, None).expect("match");
        assert_eq!(decision.target, "Final");
        // A domain outside the payload does not match through the set.
        let mut md = Metadata::new().with_domain("other.org");
        assert!(bound.chain().first_match(&mut md, None).is_none());
        cleanup(&root);
    }

    #[tokio::test]
    async fn file_provider_payload_fallback_is_the_initial_strategy() {
        // п.4 parity: the `payload:` lines act as fallback rules when
        // present — before the vehicle cascade lands.
        let root = temp_root("file-fallback");
        let doc = document(
            "rule-providers:\n  remote:\n    type: file\n    behavior: domain\n    format: text\n    path: missing.yaml\n    payload:\n      - fallback.example\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        // The fetch fails (missing file, no bundle, no remote) — the
        // fallback stays, the deferral warning stays (honest outcome).
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        assert!(!bound.outcomes()[0].loaded);
        assert_eq!(bound.vehicle_deferrals(), 1);
        let mut md = Metadata::new().with_domain("fallback.example");
        let decision = bound
            .chain()
            .first_match(&mut md, None)
            .expect("fallback match");
        assert_eq!(decision.target, "Final");
        cleanup(&root);
    }

    // -- (3) http provider: fake recording vehicle, URL hygiene -----------

    #[tokio::test]
    async fn http_provider_fake_vehicle_loads_and_never_echoes_url() {
        let root = temp_root("http");
        let url = "http://secret-marker.invalid/rules.yaml";
        let doc = document(&format!(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    url: {url}\n\
             rules:\n  - RULE-SET,remote,Final\n",
        ));
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(move |request: &VehicleRequest| {
            // The fake records the dispatched URL (DATA — never
            // diagnostics).
            let reads = Arc::clone(&reads_clone);
            Ok(Some(Arc::new(RecordingVehicle::new(
                request.url.clone(),
                reads,
                b"example.com\n".to_vec(),
            ))))
        }));
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring)
            .await
            .expect("binds");
        assert!(bound.outcomes()[0].loaded);
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        // URL hygiene: no formatted surface carries the URL.
        let mut surfaces = String::new();
        for outcome in bound.outcomes() {
            surfaces.push_str(&format!("{outcome:?}"));
        }
        for warning in bound.warnings() {
            surfaces.push_str(&format!("{warning:?}"));
        }
        assert!(!surfaces.contains("secret-marker"));
        // The strategy loaded through the fake vehicle.
        let mut md = Metadata::new().with_domain("example.com");
        assert!(bound.chain().first_match(&mut md, None).is_some());
        cleanup(&root);
    }

    #[tokio::test]
    async fn http_provider_read_failure_is_an_honest_outcome() {
        let root = temp_root("http-fail");
        let doc = document(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    url: http://127.0.0.1:1/rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(move |request: &VehicleRequest| {
            let reads = Arc::clone(&reads_clone);
            let mut vehicle =
                RecordingVehicle::new(request.url.clone(), reads, b"example.com\n".to_vec());
            vehicle.fail_read = true;
            Ok(Some(Arc::new(vehicle)))
        }));
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring)
            .await
            .expect("binds");
        // The failure is an outcome, not a composition failure: the
        // deferral warning stays (honest attribution).
        assert!(!bound.outcomes()[0].loaded);
        assert_eq!(bound.vehicle_deferrals(), 1);
        cleanup(&root);
    }

    // -- (4) deferral attribution after binding ----------------------------

    #[tokio::test]
    async fn deferral_warning_attribution_after_binding() {
        let root = temp_root("attribution");
        std::fs::write(root.join("good.yaml"), b"example.com\n").unwrap();
        let doc = document(
            "rule-providers:\n  bad:\n    type: http\n    behavior: domain\n    format: text\n    url: http://127.0.0.1:1/x.yaml\n  good:\n    type: file\n    behavior: domain\n    format: text\n    path: good.yaml\nrules:\n  - RULE-SET,bad,Final\n  - RULE-SET,good,Final\n",
        );
        // The base assembly attributes TWO vehicle deferrals...
        let base = crate::assembly::assemble(&doc, None).expect("assembles");
        let base_deferrals = base
            .warnings()
            .iter()
            .filter(|warning| matches!(warning, AssemblyWarning::ProviderVehicleDeferred))
            .count();
        assert_eq!(base_deferrals, 2);
        // ... after binding: ONE remains (the failed one — sorted names:
        // bad loads nothing, good loads the fixture).
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let root_clone = root.clone();
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(move |request: &VehicleRequest| {
            match request.provider_type {
                // The file provider rides the production-shape vehicle
                // over the fixture (the fake covers the http arm only).
                DispatchKind::File => Ok(Some(Arc::new(FileVehicle::new(
                    root_clone.join(&request.path).to_string_lossy().to_string(),
                )))),
                // The http provider fails its read (honest outcome).
                DispatchKind::Http => {
                    let reads = Arc::clone(&reads_clone);
                    let mut vehicle = RecordingVehicle::new(request.url.clone(), reads, Vec::new());
                    vehicle.fail_read = true;
                    Ok(Some(Arc::new(vehicle)))
                }
            }
        }));
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring)
            .await
            .expect("binds");
        assert_eq!(bound.vehicle_deferrals(), 1);
        let outcomes = bound.outcomes();
        assert_eq!(outcomes.len(), 2);
        // Sorted order: bad (failed) then good (loaded).
        assert_eq!(outcomes[0].name, "bad");
        assert!(!outcomes[0].loaded);
        assert_eq!(outcomes[1].name, "good");
        assert!(outcomes[1].loaded);
        cleanup(&root);
    }

    // -- (5) geo injection: fake validation → GeoData → compilation -------

    #[test]
    fn geo_bundle_fake_validation_injects_into_compilation() {
        let read = |kind: GeoFileKind| -> io::Result<Option<Vec<u8>>> {
            // Fake reads: the injectable kinds present with fixture
            // bytes; the mmdb kinds absent (the fake decoder cannot
            // fabricate an `Mmdb` — absent skips, the inert class).
            match kind {
                GeoFileKind::Mmdb | GeoFileKind::Asn => Ok(None),
                _ => Ok(Some(b"fixture".to_vec())),
            }
        };
        let decode =
            |kind: GeoFileKind, _bytes: &[u8]| -> Result<GeoContribution, GeoBundleError> {
                // Fake validation: accept everything; synthetic indexes.
                match kind {
                    GeoFileKind::GeoIp => {
                        Ok(GeoContribution::GeoIp(GeoIpIndexSet::from_entries(vec![
                            GeoIpEntry {
                                country_code: "ru".to_owned(),
                                cidrs: vec![GeoIpCidr {
                                    addr: "192.0.2.0".parse().expect("fixture addr"),
                                    prefix: 24,
                                }],
                                reverse_match: false,
                            },
                        ])))
                    }
                    GeoFileKind::GeoSite => Ok(GeoContribution::GeoSite(
                        GeoSiteIndexSet::from_entries(vec![GeoSiteEntry {
                            list_name: "example".to_owned(),
                            domains: vec![GeoSiteDomain {
                                kind: GeoSiteDomainKind::Domain,
                                value: "example.com".to_owned(),
                                attrs: Vec::new(),
                            }],
                        }]),
                    )),
                    _ => Err(GeoBundleError::Invalid(kind)),
                }
            };
        let geo = load_geo_bundle_with(&read, &decode).expect("composes");
        // The composed bundle activates the geo rules through
        // assemble_with_geo (the injection point).
        let doc = document(
            "rules:\n  - GEOIP,RU,Geo\n  - GEOSITE,example,Geo\n  - DOMAIN,ok.example,DIRECT\n",
        );
        let routing = crate::assembly::assemble_with_geo(&doc, None, &geo).expect("assembles");
        // No RequiresResource warnings (both classes injected).
        assert!(
            !routing.warnings().iter().any(
                |warning| matches!(warning, AssemblyWarning::Rule(rule) if rule.kind == WarningKind::RequiresResource)
            )
        );
        // GEOIP matches the injected CIDR.
        let mut md = Metadata::new().with_dst_ip("192.0.2.5".parse().expect("fixture addr"));
        let decision = routing
            .chain()
            .first_match(&mut md, None)
            .expect("geoip match");
        assert_eq!(decision.target, "Geo");
        // GEOSITE matches the injected list.
        let mut md = Metadata::new().with_domain("www.example.com");
        let decision = routing
            .chain()
            .first_match(&mut md, None)
            .expect("geosite match");
        assert_eq!(decision.target, "Geo");
    }

    #[test]
    fn production_geo_loader_skips_absent_files() {
        let root = temp_root("geo-absent");
        let mut layout = PathLayout::new(root.to_string_lossy().to_string());
        layout.set_allow_unsafe_path(true);
        // No geo files → empty bundle → the geo rules stay inert (the
        // engine's documented no-geo behavior).
        let geo = load_geo_bundle(&layout).expect("absent files skip");
        let doc = document("rules:\n  - GEOIP,RU,Geo\n");
        let routing = crate::assembly::assemble_with_geo(&doc, None, &geo).expect("assembles");
        assert!(routing.warnings().iter().any(
            |warning| matches!(warning, AssemblyWarning::Rule(rule) if rule.kind == WarningKind::RequiresResource)
        ));
        cleanup(&root);
    }

    #[test]
    fn geo_loader_fails_closed_on_corrupt_payload() {
        // The real decoder (п.4 update-path parity) rejects garbage; the
        // kind identifier rides, the bytes never do.
        let read = |_kind: GeoFileKind| -> io::Result<Option<Vec<u8>>> {
            Ok(Some(b"garbage-not-a-database".to_vec()))
        };
        let error = load_geo_bundle_with(&read, &decode_geo_payload)
            .expect_err("corrupt payload fails closed");
        assert_eq!(error, GeoBundleError::Invalid(GeoFileKind::GeoIp));
        assert!(!error.to_string().contains("garbage"));
    }

    #[test]
    fn geo_loader_reports_io_error_class() {
        let read = |_kind: GeoFileKind| -> io::Result<Option<Vec<u8>>> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "fixture"))
        };
        let decode =
            |_kind: GeoFileKind, _bytes: &[u8]| -> Result<GeoContribution, GeoBundleError> {
                unreachable!("the read fails first")
            };
        let error = load_geo_bundle_with(&read, &decode).expect_err("io failure surfaces");
        assert_eq!(
            error,
            GeoBundleError::Io(GeoFileKind::GeoIp, io::ErrorKind::PermissionDenied)
        );
    }

    // -- (6) BundleReader seam --------------------------------------------

    #[tokio::test]
    async fn bundle_reader_seam_is_requested_for_path_in_bundle() {
        let root = temp_root("bundle");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let bundle: BundleReader = Arc::new(move || {
            calls_clone.fetch_add(1, Ordering::Relaxed);
            Ok(BundleBuf {
                bytes: b"example.com\n".to_vec(),
                mod_time: None,
            })
        });
        // Provider: file type, missing local file, path-in-bundle set —
        // the п.4 cascade consults the bundle seam.
        let doc = document(
            "rule-providers:\n  bundled:\n    type: file\n    behavior: domain\n    format: text\n    path: missing.yaml\n    path-in-bundle: BundleMRS.7z\n\
             rules:\n  - RULE-SET,bundled,Final\n",
        );
        let mut wiring = wiring(&root);
        wiring.bundle = Some(bundle);
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring)
            .await
            .expect("binds");
        let outcome = &bound.outcomes()[0];
        assert!(outcome.bundle_requested);
        assert!(outcome.loaded); // the bundle payload landed
        assert!(calls.load(Ordering::Relaxed) >= 1);
        assert_eq!(bound.vehicle_deferrals(), 0);
        // The loaded strategy matches.
        let mut md = Metadata::new().with_domain("example.com");
        assert!(bound.chain().first_match(&mut md, None).is_some());
        cleanup(&root);
    }

    // -- proxy providers ---------------------------------------------------

    #[tokio::test]
    async fn file_proxy_provider_loads_structural_mappings() {
        let root = temp_root("proxy-file");
        std::fs::write(
            root.join("pv.json"),
            br#"{"proxies":[{"name":"node-a","type":"ss","server":"192.0.2.10","port":1080}]}"#,
        )
        .unwrap();
        let doc = document(
            "proxy-providers:\n  pv:\n    type: file\n    path: pv.json\n\
             rules:\n  - DOMAIN,ok.example,DIRECT\n",
        );
        let runtime = ProviderRuntime::bind(&doc, &wiring(&root)).expect("binds");
        let outcomes = runtime.initial().await;
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].section, ProviderSection::Proxy);
        assert_eq!(outcomes[0].vehicle, Some(VehicleType::File));
        assert!(outcomes[0].loaded);
        // The mappings loaded (raw values — connection-mapping slice).
        let mappings = runtime.proxy_mappings("pv").expect("mappings");
        assert_eq!(mappings.len(), 1);
        // п.4 parity: the update store bumps the version.
        assert_eq!(runtime.proxy_version("pv"), Some(1));
        runtime.close().await;
        cleanup(&root);
    }

    #[tokio::test]
    async fn inline_proxy_provider_parses_payload_without_version_bump() {
        let root = temp_root("proxy-inline");
        let doc = document(
            "proxy-providers:\n  pv:\n    type: inline\n    payload:\n      - {name: node-a, type: ss, server: 192.0.2.10, port: 1080}\n",
        );
        let runtime = ProviderRuntime::bind(&doc, &wiring(&root)).expect("binds");
        let outcomes = runtime.initial().await;
        assert!(outcomes[0].loaded);
        assert_eq!(outcomes[0].vehicle, None); // inline: no vehicle
        assert_eq!(runtime.proxy_mappings("pv").expect("mappings").len(), 1);
        // п.4 parity: inline direct assignment — no version bump.
        assert_eq!(runtime.proxy_version("pv"), Some(0));
        runtime.close().await;
        cleanup(&root);
    }

    // -- срез 12-46 P13: `use`-разворачивание на rebuild ----------------------

    #[tokio::test]
    async fn rebuild_expands_use_membership_over_loaded_mappings() {
        // Паритет `GetProxies` @ groupbase.go:122-235: эталон ходит
        // динамически; Aeris разворачивает членство на rebuild по
        // загруженным маппингам (порядок `use` → порядок маппингов).
        let root = temp_root("use-expand");
        std::fs::write(
            root.join("pv.json"),
            br#"{"proxies":[
                {"name":"node-a","type":"vless","server":"192.0.2.10","port":443},
                {"name":"node-b","type":"ss","server":"192.0.2.11","port":1080}
            ]}"#,
        )
        .unwrap();
        let doc = document(
            "proxy-providers:\n  pv:\n    type: file\n    path: pv.json\n\
             proxy-groups:\n  - {name: Auto, type: select, use: [pv]}\n\
             rules:\n  - DOMAIN,ok.example,DIRECT\n",
        );
        let runtime = ProviderRuntime::bind(&doc, &wiring(&root)).expect("binds");
        let outcomes = runtime.initial().await;
        assert!(outcomes[0].loaded);
        let bound = runtime
            .rebuild(&doc, None, &GeoData::new(), &outcomes)
            .expect("rebuilds");
        let members: Vec<String> = bound
            .groups()
            .get("Auto")
            .expect("группа скомпилирована")
            .members()
            .to_vec();
        assert_eq!(
            members,
            ["node-a".to_owned(), "node-b".to_owned()],
            "членство развернуто по загруженным маппингам"
        );
        runtime.close().await;
        cleanup(&root);
    }

    #[tokio::test]
    async fn rebuild_empty_expansion_takes_the_fallback_member() {
        // Паритет groupbase.go:226-228: пустой результат обхода →
        // empty-fallback (дефолт COMPATIBLE — BUILTIN-цель).
        let root = temp_root("use-empty");
        std::fs::write(root.join("pv.json"), br#"{"proxies":[]}"#).unwrap();
        let doc = document(
            "proxy-providers:\n  pv:\n    type: file\n    path: pv.json\n\
             proxy-groups:\n  - {name: Auto, type: select, use: [pv]}\n",
        );
        let runtime = ProviderRuntime::bind(&doc, &wiring(&root)).expect("binds");
        let outcomes = runtime.initial().await;
        let bound = runtime
            .rebuild(&doc, None, &GeoData::new(), &outcomes)
            .expect("rebuilds");
        let members: Vec<String> = bound
            .groups()
            .get("Auto")
            .expect("группа скомпилирована")
            .members()
            .to_vec();
        assert_eq!(members, ["COMPATIBLE".to_owned()]);
        runtime.close().await;
        cleanup(&root);
    }

    // -- (7) diagnostics without values ------------------------------------

    #[test]
    fn errors_carry_no_profile_values() {
        let root = temp_root("diagnostics");
        // ftp scheme: the production dispatch fails construction; the
        // URL never rides (the upstream text may carry it — the class
        // only).
        let doc = document(
            "rule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: ftp://secret-marker.invalid/x\n",
        );
        let err = ProviderRuntime::bind(&doc, &wiring(&root)).expect_err("fails closed");
        assert_eq!(err, ProviderRuntimeError::Vehicle);
        let text = format!("{err} {err:?}");
        assert!(!text.contains("secret-marker"));
        assert!(!text.contains("ftp"));
        // Schema failure: a non-scalar `type` is unconvertible — the
        // weak-typed decoder carries field names + classes only (п.4
        // discipline).
        let doc = document("rule-providers:\n  p:\n    type: {a: 1}\n    behavior: domain\n");
        let err = ProviderRuntime::bind(&doc, &wiring(&root)).expect_err("fails closed");
        assert!(matches!(err, ProviderRuntimeError::RuleSchema(_)));
        // Weak-conversion parity pin (п.4 `decodeString`): a numeric
        // `type` converts to its decimal spelling — "7" then fails the
        // vehicle vocabulary (the conversion itself never errors).
        let doc = document("rule-providers:\n  p:\n    type: 7\n    behavior: domain\n");
        let err = ProviderRuntime::bind(&doc, &wiring(&root)).expect_err("fails closed");
        assert_eq!(err, ProviderRuntimeError::VehicleType);
        // Unknown vehicle type: the class only.
        let doc =
            document("rule-providers:\n  p:\n    type: carrier-pigeon\n    behavior: domain\n");
        let err = ProviderRuntime::bind(&doc, &wiring(&root)).expect_err("fails closed");
        assert_eq!(err, ProviderRuntimeError::VehicleType);
        // Safe-path policy: the rejected path never rides.
        let layout = PathLayout::new(root.to_string_lossy().to_string());
        let strict = RuntimeWiring::new(layout, HttpWiring::defaults());
        let doc = document(
            "rule-providers:\n  p:\n    type: file\n    behavior: domain\n    path: ..\\escape.yaml\n",
        );
        let err = ProviderRuntime::bind(&doc, &strict).expect_err("fails closed");
        assert_eq!(err, ProviderRuntimeError::UnsafePath);
        assert!(!err.to_string().contains("escape"));
        cleanup(&root);
    }

    // -- (8) determinism ----------------------------------------------------

    #[tokio::test]
    async fn binding_is_deterministic() {
        let root = temp_root("determinism");
        std::fs::write(root.join("rules.yaml"), b"example.com\ntest.org\n").unwrap();
        let doc = document(
            "rule-providers:\n  remote:\n    type: file\n    behavior: domain\n    format: text\n    path: rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let first = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        let second = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        // Identical outcomes + warnings (PartialEq surfaces).
        assert_eq!(first.outcomes(), second.outcomes());
        assert_eq!(first.warnings(), second.warnings());
        assert_eq!(
            first.deferred_group_fields(),
            second.deferred_group_fields()
        );
        // Identical chain surfaces + decisions.
        assert_eq!(first.chain().len(), second.chain().len());
        let mut md = Metadata::new().with_domain("example.com");
        assert_eq!(
            first.chain().first_match(&mut md, None).map(|d| d.index),
            second.chain().first_match(&mut md, None).map(|d| d.index),
        );
        cleanup(&root);
    }

    // -- (9) assembly regression pins ---------------------------------------

    #[tokio::test]
    async fn bound_surfaces_match_the_base_assembly_without_vehicles() {
        // An inline-only document: the bound surfaces are identical to
        // the base assembly (the rebuild preserves the 11-1a contract).
        let root = temp_root("pins");
        let doc = document(
            "proxies:\n  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}\n\
             proxy-groups:\n  - {name: Final, type: select, proxies: [node-a], dialer-proxy: node-a}\n\
             rule-providers:\n  myset:\n    type: inline\n    behavior: classical\n    payload:\n      - DOMAIN-SUFFIX,set.example,Final\n\
             rules:\n  - RULE-SET,myset,Final\n",
        );
        let base = crate::assembly::assemble(&doc, None).expect("assembles");
        let bound = bind_and_load(&doc, None, &GeoData::new(), &wiring(&root))
            .await
            .expect("binds");
        assert_eq!(bound.chain().len(), base.chain().len());
        assert_eq!(bound.groups().len(), base.groups().len());
        assert_eq!(bound.deferred_group_fields(), base.deferred_group_fields());
        assert_eq!(bound.warnings(), base.warnings());
        assert_eq!(bound.vehicle_deferrals(), 0);
        cleanup(&root);
    }

    // -- update cycle (п.4 Update parity) -----------------------------------

    #[tokio::test]
    async fn update_cycle_refreshes_the_strategy() {
        let root = temp_root("update");
        let doc = document(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    url: http://127.0.0.1:1/rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let payload = Arc::new(Mutex::new(b"example.com\n".to_vec()));
        let payload_clone = Arc::clone(&payload);
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(move |request: &VehicleRequest| {
            let reads = Arc::clone(&reads_clone);
            let payload = Arc::clone(&payload_clone);
            // The fake serves the shared payload (mutable per cycle).
            Ok(Some(Arc::new(SharedPayloadVehicle {
                url: request.url.clone(),
                reads,
                payload,
            })))
        }));
        let runtime = ProviderRuntime::bind(&doc, &wiring).expect("binds");
        let outcomes = runtime.initial().await;
        assert!(outcomes[0].loaded);
        assert_eq!(reads.load(Ordering::Relaxed), 1); // the initial read
        // The payload changes; the update cycle refreshes the strategy.
        *lock(&payload) = b"other.org\n".to_vec();
        runtime.update().await;
        assert_eq!(reads.load(Ordering::Relaxed), 2); // the update read
        // The swap is honest: the rebuilt surfaces over the refreshed
        // strategy match the NEW payload and drop the old one.
        let bound = runtime
            .rebuild(&doc, None, &GeoData::new(), &outcomes)
            .expect("rebuilds");
        let mut md = Metadata::new().with_domain("other.org");
        assert!(bound.chain().first_match(&mut md, None).is_some());
        let mut md = Metadata::new().with_domain("example.com");
        assert!(bound.chain().first_match(&mut md, None).is_none());
        runtime.close().await;
        cleanup(&root);
    }

    /// Fake vehicle serving a shared mutable payload (update-cycle test).
    struct SharedPayloadVehicle {
        url: String,
        reads: Arc<AtomicUsize>,
        payload: Arc<Mutex<Vec<u8>>>,
    }

    impl Vehicle for SharedPayloadVehicle {
        fn read<'a>(&'a self, _old_hash: ContentHash) -> ReadFuture<'a> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::Relaxed);
                let payload = lock(&self.payload).clone();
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

    // -- (10) the onUpdate change ping (12-9b seam) -------------------------

    #[tokio::test]
    async fn on_update_sink_pings_after_every_swap() {
        // The п.4 onUpdate funnel pings the 12-9b sink: the initial
        // load swaps + pings; an unchanged refresh swaps NOTHING (п.4
        // hash-equal skip — `fetcher.rs:313-321`) → no ping; a changed
        // payload swaps + pings.
        let root = temp_root("ping");
        let doc = document(
            "rule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: text\n    url: http://127.0.0.1:1/rules.yaml\n\
             rules:\n  - RULE-SET,remote,Final\n",
        );
        let pings = Arc::new(AtomicUsize::new(0));
        let pings_clone = Arc::clone(&pings);
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_clone = Arc::clone(&reads);
        let payload = Arc::new(Mutex::new(b"example.com\n".to_vec()));
        let payload_clone = Arc::clone(&payload);
        let mut wiring = wiring(&root);
        wiring.vehicles = Some(Arc::new(move |request: &VehicleRequest| {
            let reads = Arc::clone(&reads_clone);
            let payload = Arc::clone(&payload_clone);
            Ok(Some(Arc::new(SharedPayloadVehicle {
                url: request.url.clone(),
                reads,
                payload,
            })))
        }));
        wiring.on_update = Some(Arc::new(move || {
            pings_clone.fetch_add(1, Ordering::Relaxed);
        }));
        let runtime = ProviderRuntime::bind(&doc, &wiring).expect("binds");
        let outcomes = runtime.initial().await;
        assert!(outcomes[0].loaded);
        assert_eq!(pings.load(Ordering::Relaxed), 1); // the initial swap
        // An unchanged refresh reads again but swaps nothing — no ping.
        runtime.update().await;
        assert_eq!(reads.load(Ordering::Relaxed), 2); // the update read
        assert_eq!(pings.load(Ordering::Relaxed), 1); // hash equal → skip
        // A changed payload swaps + pings.
        *lock(&payload) = b"other.org\n".to_vec();
        runtime.update().await;
        assert_eq!(pings.load(Ordering::Relaxed), 2);
        runtime.close().await;
        cleanup(&root);
    }

    // -- (N) срез 12-46 P12: named-proxy dispatch over the seam -----------

    /// The failing seam: the dial coordinates never ride further — the
    /// read fails with an I/O error (the seam failure propagates through
    /// the vehicle transport wrap).
    struct FailingSeam;

    impl aeris_reload::FetchDialer for FailingSeam {
        fn dial(
            &self,
            _proxy: &str,
            _host: &str,
            _port: u16,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = std::io::Result<aeris_reload::FetchStream>> + Send,
            >,
        > {
            Box::pin(async { Err(std::io::Error::other("seam refused")) })
        }
    }

    /// The http dispatch request fixture (URL coordinates never reach
    /// diagnostics — the tests assert the hygiene elsewhere).
    fn http_request(url: &str, proxy: &str) -> VehicleRequest {
        VehicleRequest {
            provider_type: DispatchKind::Http,
            path: String::new(),
            url: url.to_owned(),
            proxy: proxy.to_owned(),
            header: BTreeMap::new(),
            size_limit: 0,
            hash_prefix: "rules",
        }
    }

    /// The error-chain walk (hyper wraps the connector failure — the
    /// seam diagnostic rides the SOURCE chain, parity the reference's
    /// wrapped dial errors).
    fn chain_has(err: &(dyn std::error::Error + 'static), needle: &str) -> bool {
        let mut current = Some(err as &dyn std::error::Error);
        while let Some(e) = current {
            if e.to_string().contains(needle) {
                return true;
            }
            current = e.source();
        }
        false
    }

    #[tokio::test]
    async fn production_dispatch_named_proxy_without_seam_fails_typed() {
        // AGENTS §2: no hidden direct fallback — a named proxy without a
        // wired seam fails the read typed (the reference fails inside the
        // tunnel instead: tunnel.go:324-331 — same honest outcome).
        let root = temp_root("seam-none");
        let wiring = wiring(&root);
        // fetch_dialer — None (the wiring default).
        let request = http_request("http://127.0.0.1:1/r", "node-x");
        let vehicle = wiring
            .vehicle_for(&request)
            .expect("dispatch")
            .expect("vehicle");
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        assert!(
            matches!(err, VehicleError::FetchDialUnavailable { ref proxy } if proxy.as_str() == "node-x"),
            "typed refusal expected, got {err:?}"
        );
        cleanup(&root);
    }

    #[tokio::test]
    async fn production_dispatch_named_proxy_with_seam_rides_it() {
        // The named proxy rides the seam: the seam failure propagates as
        // the vehicle I/O error (the transport wrap).
        let root = temp_root("seam-riding");
        let mut wiring = wiring(&root);
        wiring.fetch_dialer = Some(Arc::new(FailingSeam));
        let request = http_request("http://127.0.0.1:1/r", "node-x");
        let vehicle = wiring
            .vehicle_for(&request)
            .expect("dispatch")
            .expect("vehicle");
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        match err {
            VehicleError::Io(ref io) => assert!(
                chain_has(io, "seam refused"),
                "the seam failure rides the chain: {io}"
            ),
            other => panic!("expected the seam failure, got {other:?}"),
        }
        cleanup(&root);
    }

    #[tokio::test]
    async fn production_dispatch_empty_proxy_stays_direct_with_seam_present() {
        // An unnamed proxy keeps the direct dial (the seam stays
        // untouched — parity divergence boundary, журнал 12-46).
        let root = temp_root("seam-direct");
        let mut wiring = wiring(&root);
        wiring.fetch_dialer = Some(Arc::new(FailingSeam));
        let request = http_request("http://127.0.0.1:1/r", "");
        let vehicle = wiring
            .vehicle_for(&request)
            .expect("dispatch")
            .expect("vehicle");
        let err = vehicle.read(ContentHash::ZERO).await.unwrap_err();
        // The direct dial fails (connection refused) — the seam stays
        // untouched (its diagnostic never rides the chain).
        match err {
            VehicleError::Io(ref io) => assert!(
                !chain_has(io, "seam refused"),
                "the seam must stay untouched: {io}"
            ),
            other => panic!("expected the direct dial failure, got {other:?}"),
        }
        cleanup(&root);
    }
}
