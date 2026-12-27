//! Probe model + history — DPI-04 (stage 10, slice 10f-1).
//!
//! Clean room (D-26/D-40): the model is an independent transcription
//! of the pinned requirement surface and the reference diagnostics
//! shapes — no upstream code is copied.
//!
//! ## Requirement facts (pinned docs)
//!
//! - DPI-04 (REQUIREMENTS:35): quick/standard/extended/custom
//!   autoselect, history, manual apply default, four HTTPS probes,
//!   configurable tests;
//! - **D-16** (DECISIONS:22): the four HTTPS probes are YouTube,
//!   GoogleVideo, Discord Gateway, Discord Voice API. The pinned
//!   anti-pattern: подмена HTTPS Voice API фактическим UDP voice
//!   тестом — a successful QUIC/UDP probe against the voice endpoint
//!   is NEVER evidence of HTTPS Voice availability (and vice versa:
//!   ARCHITECTURE:81 — HTTPS Voice is not proof of UDP voice
//!   availability either). The kinds stay separate records end to
//!   end (decision D7, journal «10f — ПЛАН»);
//! - ARCHITECTURE:81: заданные цели + историю СОХРАНЯТЬ; результат
//!   применяется ВРУЧНУЮ по умолчанию («не менять стратегию молча»);
//!   QUIC — отдельно и опционально; «все через нужный DIRECT-путь и
//!   DNS ядра»; наблюдение/авто — опционально;
//! - TESTING:35: четыре HTTPS-проверки + опциональные ОТДЕЛЬНЫЕ
//!   UDP/QUIC проверки.
//!
//! ## Reference parity facts
//!
//! - `zapret-auto.lua` (zapret2@b2be05b): `standard_hostkey` (:9-23)
//!   and `dissect_nld` (zapret-lib.lua) — the per-host storage key
//!   shape (nld trimming with fallback, `reqhost` gate) modelled by
//!   [`standard_hostkey`]/[`dissect_nld`];
//! - zapret2-gui@78bc61e `engine/probes.rs`: the [`ProbeStatus`]
//!   quartet (Operational/Degraded/Blocked/Checking), the deep-body
//!   probe shape ([`BodyVerdict`] Passed/ShortBody/Stalled, the
//!   48 KiB target / 32 KiB pass / 5 s chunk / 10 s deadline
//!   constants), the classification mapping (DNS failure and
//!   connection failure → Blocked; non-ok HTTP and latency above the
//!   RTT threshold → Degraded; body stall → Degraded; short body
//!   keeps the header verdict) and the thresholds
//!   ([`defaults`]: RTT 450 ms, request 3500 ms, DNS phase 2000 ms);
//! - the concrete probe URLs (generate_204, gateway/voice API
//!   endpoints) belong to the TRANSPORT implementation (slice 10g —
//!   decision D1: probes run «через нужный DIRECT-путь и DNS ядра»,
//!   which only the core context can provide); this module carries
//!   the target identity + default hosts, never the request building.
//!
//! ## Divergences (documented, D-36 discipline)
//!
//! 1. **Synchronous transport seam.** [`ProbeTransport`] is a sync
//!    trait: `aeris-dpi` has no async runtime dependency, and the
//!    packet pipeline is synchronous. The core side (tokio-based)
//!    bridges the seam in slice 10g (probe worker / blocking bridge)
//!    — the trait shape stays stable for that wiring.
//! 2. **Bounded history retention** (decision D9, journal «10f —
//!    ПЛАН»): the reference gui keeps only the latest report; Aeris
//!    additionally keeps a bounded per-host history (DPI-04
//!    «история», ARCHITECTURE:81 «историю сохранять») — drop-oldest
//!    beyond [`defaults::HISTORY_PER_HOST`]. The bound is an Aeris
//!    decision (AGENTS §4 — bounded memory), not a reference fact.
//! 3. **No packet-loss percentage.** The gui metric carries a
//!    coarse `packet_loss_pct` derived from the probe shape; Aeris
//!    keeps the measured facts (latency phases, http status, body
//!    sample) and lets the classification rules speak — no derived
//!    pseudo-metric in the model.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

// ---------------------------------------------------------------------------
// kinds + targets
// ---------------------------------------------------------------------------

/// Probe protocol class (DPI-04 «four HTTPS probes» + TESTING:35
/// «опциональные отдельные UDP/QUIC проверки»). The classes are kept
/// as SEPARATE records end to end: the D-16 anti-pattern guard —
/// nothing in this module merges a [`ProbeKind::Quic`]/
/// [`ProbeKind::Udp`] result into an HTTPS verdict (decision D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    /// One of the four D-16 HTTPS checks (the primary set).
    Https,
    /// Optional separate QUIC check (never merged with HTTPS).
    Quic,
    /// Optional separate UDP check (never merged with HTTPS).
    Udp,
}

/// A probed endpoint. The four fixed variants are the D-16 set;
/// [`ProbeTarget::Custom`] carries a user-specified target
/// (ARCHITECTURE:81 «заданные цели», DPI-04 custom autoselect).
///
/// The default hosts are the reference endpoints of the pinned gui
/// diagnostics (probes.rs: www.youtube.com / googlevideo.com /
/// gateway.discord.gg / discord.media); the concrete probe URLs are
/// the transport implementation's concern (divergence note above).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProbeTarget {
    /// D-16 #1: YouTube.
    YouTube,
    /// D-16 #2: GoogleVideo.
    GoogleVideo,
    /// D-16 #3: Discord Gateway.
    DiscordGateway,
    /// D-16 #4: Discord Voice API (ALWAYS the HTTPS check — D-16;
    /// a QUIC/UDP voice probe is a separate record, decision D7).
    DiscordVoice,
    /// User-specified target (domain or URL text — the transport
    /// normalises; the custom-target guards of the reference gui —
    /// HTTPS-only, no private/loopback/link-local — are transport
    /// concerns, slice 10g).
    Custom(String),
}

impl ProbeTarget {
    /// Stable identifier (fixed variants; the custom text for
    /// [`ProbeTarget::Custom`]).
    pub fn id(&self) -> &str {
        match self {
            Self::YouTube => "youtube",
            Self::GoogleVideo => "googlevideo",
            Self::DiscordGateway => "discord-gateway",
            Self::DiscordVoice => "discord-voice",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// The default probe host (reference endpoint metadata; see the
    /// module header). `None` is never returned: the custom target
    /// text doubles as its host placeholder (the transport owns the
    /// normalisation).
    pub fn default_host(&self) -> &str {
        match self {
            Self::YouTube => "www.youtube.com",
            Self::GoogleVideo => "googlevideo.com",
            Self::DiscordGateway => "gateway.discord.gg",
            Self::DiscordVoice => "discord.media",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// The four D-16 targets in the pinned order (the default set —
    /// [`ProbeConfig::default`]).
    pub fn d16_set() -> [ProbeTarget; 4] {
        [
            ProbeTarget::YouTube,
            ProbeTarget::GoogleVideo,
            ProbeTarget::DiscordGateway,
            ProbeTarget::DiscordVoice,
        ]
    }
}

// ---------------------------------------------------------------------------
// statuses + outcomes + classification
// ---------------------------------------------------------------------------

/// Availability status of a probed endpoint (parity the gui
/// `ProbeStatus` quartet). [`ProbeStatus::Checking`] is the
/// in-flight runtime state — [`classify`] never produces it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProbeStatus {
    /// Reachable and fast enough.
    #[default]
    Operational,
    /// Reachable but slow/unstable (latency above the threshold,
    /// non-ok HTTP, stalled body).
    Degraded,
    /// Unreachable (DNS failure, connection failure, timeout).
    Blocked,
    /// Probe in flight (runtime state; never a classification
    /// result).
    Checking,
}

/// Deep-body verdict (parity the gui `BodyVerdict`): the body phase
/// reads past the ~16 KB TCP freeze zone before the endpoint is
/// called healthy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyVerdict {
    /// At least the pass threshold arrived: the flow survives the
    /// freeze zone.
    Passed,
    /// The server closed the body cleanly below the pass threshold:
    /// a short body, not a stall — the check cannot judge this URL
    /// (the header verdict stands).
    ShortBody,
    /// No data (stall, error, or deadline) before the pass
    /// threshold — a fail-closed stall.
    Stalled,
}

/// The phase a failure/timeout occurred in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePhase {
    /// DNS resolution.
    Dns,
    /// TCP connection.
    Tcp,
    /// TLS handshake.
    Tls,
    /// HTTP request/response.
    Http,
}

/// Measured facts of one probe (the transport fills what it
/// measured; absent phases stay `None`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeMetrics {
    /// DNS resolution time, ms.
    pub dns_ms: Option<u64>,
    /// Total HTTP-phase latency, ms (parity the gui `latency_ms`).
    pub latency_ms: Option<u64>,
    /// HTTP response status code.
    pub http_status: Option<u16>,
    /// Body bytes read (deep-body probes).
    pub body_bytes: Option<u64>,
    /// Deep-body verdict (deep-body probes).
    pub body_verdict: Option<BodyVerdict>,
}

/// The raw observation of one probe attempt (the transport seam
/// returns this; the classification is pure and separate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// A response arrived (the status code may still classify as
    /// Degraded — parity the gui mapping).
    Success {
        /// The measured facts.
        metrics: ProbeMetrics,
    },
    /// The probe failed in `phase` (`detail` — honest text; the
    /// transport never puts secrets in it — AGENTS §2).
    Failure {
        /// Failure phase.
        phase: ProbePhase,
        /// Honest failure detail.
        detail: String,
    },
    /// The probe timed out in `phase`.
    Timeout {
        /// Timeout phase.
        phase: ProbePhase,
    },
}

impl ProbeOutcome {
    /// Whether the outcome is a success (a response arrived).
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success { .. })
    }

    /// The HTTP status code of a success outcome.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Self::Success { metrics } => metrics.http_status,
            _ => None,
        }
    }
}

/// Whether an HTTP status code counts as a reaching response
/// (parity the gui `is_ok`: success class + 204 + 301 + 302 — the
/// redirect codes stay «reachable» here; the DPI-redirect detection
/// of a reply is the packet-path concern, already implemented in
/// `desync`/`l7` — different layer, do not conflate).
fn http_status_is_ok(code: u16) -> bool {
    code / 100 == 2 || code == 204 || code == 301 || code == 302
}

/// Pure classification of one outcome (parity the gui mapping):
///
/// - `Success`: stalled body → Degraded; non-ok HTTP → Degraded;
///   latency above `rtt_degraded_ms` → Degraded; otherwise
///   Operational. A `ShortBody` sample does NOT change the header
///   verdict (a clean short body cannot judge the path);
/// - `Failure`/`Timeout` → Blocked (parity: DNS failure and
///   connection rejection both classify Blocked in the gui).
///
/// `latency_ms` absent on a success → Operational (nothing measured
/// to judge; the transport always reports it on success in practice).
pub fn classify(outcome: &ProbeOutcome, rtt_degraded_ms: u64) -> ProbeStatus {
    match outcome {
        ProbeOutcome::Success { metrics } => {
            if metrics.body_verdict == Some(BodyVerdict::Stalled) {
                return ProbeStatus::Degraded;
            }
            match metrics.http_status {
                Some(code) if !http_status_is_ok(code) => ProbeStatus::Degraded,
                _ => match metrics.latency_ms {
                    Some(ms) if ms > rtt_degraded_ms => ProbeStatus::Degraded,
                    _ => ProbeStatus::Operational,
                },
            }
        }
        ProbeOutcome::Failure { .. } | ProbeOutcome::Timeout { .. } => ProbeStatus::Blocked,
    }
}

// ---------------------------------------------------------------------------
// transport seam (decision D1)
// ---------------------------------------------------------------------------

/// One probe attempt request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    /// Target endpoint.
    pub target: ProbeTarget,
    /// Protocol class (HTTPS primary; QUIC/UDP optional separate).
    pub kind: ProbeKind,
    /// Whether to run the deep-body phase (freeze-zone check).
    pub deep_body: bool,
    /// Per-attempt budget (the transport honours it; parity the gui
    /// request timeout — [`defaults::TIMEOUT_MS`], deep probes get
    /// their own budget — [`defaults::DEEP_PROBE_DEADLINE_MS`]).
    pub timeout: Duration,
}

/// The probe transport seam (decision D1, journal «10f — ПЛАН»):
/// the concrete implementation (HTTPS через DIRECT-путь ядра и DNS
/// ядра — D-38/ARCHITECTURE:81) lands in slice 10g. This crate
/// stays free of HTTP/TLS dependencies; the core side bridges the
/// sync seam (divergence note 1).
///
/// Bound note (10f-2а refinement): NO `'static` supertrait — the
/// autoselect engine reuses the seam through a BORROWED candidate
/// context (`CandidateShim<'a>`); the trait object only needs to
/// outlive the call reference. `Send + Sync` stays (the core bridge
/// shares the implementation across threads — 10g).
pub trait ProbeTransport: Send + Sync {
    /// Run one probe attempt. Implementations return honest
    /// observations — [`ProbeOutcome::Failure`] detail text carries
    /// no secrets (AGENTS §2).
    fn probe(&self, request: &ProbeRequest) -> ProbeOutcome;
}

// ---------------------------------------------------------------------------
// defaults (Aeris decisions + reference thresholds)
// ---------------------------------------------------------------------------

/// Modelled defaults. The threshold constants are the pinned gui
/// diagnostics values (probes.rs@78bc61e); the retention bound is an
/// Aeris decision (divergence note 2).
pub mod defaults {
    /// RTT above which a reaching response is Degraded (parity the
    /// gui `total_rtt > 450` rule).
    pub const RTT_DEGRADED_MS: u64 = 450;
    /// Per-attempt request budget (parity the gui client timeout).
    pub const TIMEOUT_MS: u64 = 3500;
    /// DNS-phase budget (parity the gui DNS timeout — a transport-
    /// side fact kept here for the request shape).
    pub const DNS_TIMEOUT_MS: u64 = 2000;
    /// Deep-body target bytes (parity `DEEP_PROBE_TARGET_BYTES`).
    pub const DEEP_PROBE_TARGET_BYTES: u64 = 48 * 1024;
    /// Deep-body pass threshold (parity `DEEP_PROBE_PASS_BYTES`).
    pub const DEEP_PROBE_PASS_BYTES: u64 = 32 * 1024;
    /// Deep-body chunk timeout (parity `DEEP_PROBE_CHUNK_TIMEOUT`).
    pub const DEEP_PROBE_CHUNK_TIMEOUT_MS: u64 = 5000;
    /// Deep-body HTTP deadline (parity `DEEP_PROBE_DEADLINE`).
    pub const DEEP_PROBE_DEADLINE_MS: u64 = 10_000;
    /// Attempts per probe in the default (quick-shaped) config —
    /// the mode presets (10f-2) override.
    pub const ATTEMPTS: u32 = 1;
    /// History retention per host key (Aeris decision D9 — bounded
    /// memory, AGENTS §4; drop-oldest beyond the bound).
    pub const HISTORY_PER_HOST: usize = 32;
}

// ---------------------------------------------------------------------------
// config (configurable tests — DPI-04)
// ---------------------------------------------------------------------------

/// The configurable probe test set (DPI-04 «configurable tests»;
/// ARCHITECTURE:81 «заданные цели»). The mode presets (quick/
/// standard/extended/custom — slice 10f-2) are builders over this
/// config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Targets to probe, in order (default: the four D-16).
    pub targets: Vec<ProbeTarget>,
    /// Protocol classes to run per target (default: HTTPS only —
    /// the D-16 set; QUIC/UDP added only when explicitly
    /// configured, and always as separate records — decision D7).
    pub kinds: Vec<ProbeKind>,
    /// Attempts per (target, kind) pair (multiple attempts — the
    /// blockcheck2 stability shape; default 1).
    pub attempts: u32,
    /// Stop the whole suite after the first non-Operational record
    /// (parity the blockcheck2 `quick` level: «прекращение
    /// тестирования после первой неудачи»; `standard` keeps testing
    /// — default false = the standard shape).
    pub early_stop_on_failure: bool,
    /// Whether the success probes run the deep-body phase (the
    /// freeze-zone check — extended shape).
    pub deep_body: bool,
    /// RTT threshold for the Degraded classification
    /// ([`defaults::RTT_DEGRADED_MS`]).
    pub rtt_degraded_ms: u64,
    /// Per-attempt budget ([`defaults::TIMEOUT_MS`]).
    pub timeout_ms: u64,
}

impl Default for ProbeConfig {
    /// The four D-16 HTTPS targets, one attempt, no early stop, no
    /// deep body (the standard shape — the quick/extended presets
    /// are 10f-2 builders).
    fn default() -> Self {
        Self {
            targets: ProbeTarget::d16_set().to_vec(),
            kinds: vec![ProbeKind::Https],
            attempts: defaults::ATTEMPTS,
            early_stop_on_failure: false,
            deep_body: false,
            rtt_degraded_ms: defaults::RTT_DEGRADED_MS,
            timeout_ms: defaults::TIMEOUT_MS,
        }
    }
}

// ---------------------------------------------------------------------------
// records + history (D5)
// ---------------------------------------------------------------------------

/// One classified probe result (the runtime record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRecord {
    /// Target endpoint.
    pub target: ProbeTarget,
    /// Protocol class.
    pub kind: ProbeKind,
    /// Classified status.
    pub status: ProbeStatus,
    /// Measured facts.
    pub metrics: ProbeMetrics,
    /// Honest failure/timeout detail (success records: `None`).
    pub detail: Option<String>,
    /// Observation stamp, ns since the UNIX epoch (injected clock —
    /// the determinism discipline of the crate).
    pub observed_at_ns: u64,
}

/// The per-host storage key shape (parity `standard_hostkey`,
/// zapret-auto.lua:9-23): the hostname when tracked; with `nld > 0`
/// and a non-IP hostname the key is cut to NLD levels, falling back
/// to the original hostname when the domain has fewer levels
/// (`dissect_nld` → nil); without a tracked hostname the target IP
/// text is used unless `reqhost` forbids it.
pub fn standard_hostkey(
    hostname: Option<&str>,
    hostname_is_ip: bool,
    ip_text: Option<&str>,
    nld: Option<i32>,
    reqhost: bool,
) -> Option<String> {
    if let Some(host) = hostname {
        // parity: `if desync.arg.nld and tonumber(...) > 0 and not
        // (desync.track and desync.track.hostname_is_ip)` — the trim
        // applies to domain hostnames only.
        if let Some(level) = nld
            && level > 0
            && !hostname_is_ip
        {
            // parity: «fall back to original hostkey if it fails».
            return Some(dissect_nld(host, level as u32).unwrap_or_else(|| host.to_owned()));
        }
        return Some(host.to_owned());
    }
    // parity: `elseif not desync.arg.reqhost then hostkey = host_ip(desync)`.
    if reqhost {
        return None;
    }
    ip_text.map(str::to_owned)
}

/// Parity `dissect_nld` (zapret-lib.lua): cut `domain` to its last
/// `level` labels (NLD=2: static.intranet.microsoft.com →
/// microsoft.com). Byte-based iteration (Lua `string.sub` semantics).
/// `None` when the domain has fewer labels than `level` (the caller
/// falls back — parity `standard_hostkey`).
pub fn dissect_nld(domain: &str, level: u32) -> Option<String> {
    let bytes = domain.as_bytes();
    let mut n = 1u32;
    let mut pos = bytes.len();
    while pos > 0 {
        pos -= 1;
        if bytes[pos] == b'.' {
            if n == level {
                return Some(domain[pos + 1..].to_owned());
            }
            n += 1;
        }
    }
    if n == level {
        return Some(domain.to_owned());
    }
    None
}

/// Whether a host string is an IP literal (the `hostname_is_ip`
/// shape of the tracked-host fact).
pub fn host_is_ip(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// Bounded per-host probe history (DPI-04 «история»; decision D9 —
/// drop-oldest retention). `BTreeMap` for deterministic iteration.
#[derive(Clone, Debug)]
pub struct ProbeHistory {
    per_host: BTreeMap<String, VecDeque<HistoryEntry>>,
    max_per_host: usize,
}

/// One history entry (the compact shape — the full metrics live in
/// the current report; the history carries the decision context).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Per-host key ([`standard_hostkey`] shape).
    pub host_key: String,
    /// Target identifier ([`ProbeTarget::id`]).
    pub target_id: String,
    /// Protocol class.
    pub kind: ProbeKind,
    /// Classified status.
    pub status: ProbeStatus,
    /// Measured latency (when present).
    pub latency_ms: Option<u64>,
    /// Observation stamp, ns since the UNIX epoch.
    pub observed_at_ns: u64,
}

impl ProbeHistory {
    /// Empty history with the given per-host bound (0 = no entries
    /// are kept — the caller disables history by not recording).
    pub fn new(max_per_host: usize) -> Self {
        Self {
            per_host: BTreeMap::new(),
            max_per_host,
        }
    }

    /// Record one entry under its host key; drop-oldest beyond the
    /// bound (a `max_per_host` of 0 records nothing).
    pub fn record(&mut self, entry: HistoryEntry) {
        if self.max_per_host == 0 {
            return;
        }
        let lane = self.per_host.entry(entry.host_key.clone()).or_default();
        lane.push_back(entry);
        while lane.len() > self.max_per_host {
            lane.pop_front();
        }
    }

    /// The entries of one host key (oldest first; `None` when the
    /// key was never recorded).
    pub fn entries(&self, host_key: &str) -> Option<&VecDeque<HistoryEntry>> {
        self.per_host.get(host_key)
    }

    /// Total recorded entries across all host keys.
    pub fn len(&self) -> usize {
        self.per_host.values().map(VecDeque::len).sum()
    }

    /// Whether no entry was recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The recorded host keys (deterministic order).
    pub fn host_keys(&self) -> impl Iterator<Item = &str> {
        self.per_host.keys().map(String::as_str)
    }
}

// ---------------------------------------------------------------------------
// proposal + manual apply (D4)
// ---------------------------------------------------------------------------

/// An autoselect proposal (D4, journal «10f — ПЛАН»): the engine
/// OUTPUT is a proposal — applying it is an explicit operation
/// («не менять стратегию молча», ARCHITECTURE:81). The candidate
/// semantics land with the autoselect engine (slice 10f-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The proposed strategy candidate identifier.
    pub candidate_id: String,
    /// Human-readable rationale (the probe summary behind it).
    pub rationale: String,
    /// The supporting probe records.
    pub supporting_records: Vec<ProbeRecord>,
    /// Proposal stamp, ns since the UNIX epoch.
    pub created_at_ns: u64,
}

/// The explicit apply decision (D4 — manual apply by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyDecision {
    /// Whether the proposal was applied.
    pub applied: bool,
    /// Decision stamp, ns since the UNIX epoch.
    pub decided_at_ns: u64,
}

/// The autoselect policy (D4): auto-apply is OFF by default —
/// «применение результата вручную по умолчанию» (ARCHITECTURE:81);
/// automatic application is an explicit opt-in mode only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoselectPolicy {
    /// Whether proposals are applied automatically (default false).
    pub auto_apply: bool,
}

impl Default for AutoselectPolicy {
    /// Manual apply by default (D4).
    fn default() -> Self {
        Self { auto_apply: false }
    }
}

// ---------------------------------------------------------------------------
// suite runner (pure over the transport seam)
// ---------------------------------------------------------------------------

/// The result of one suite run: the classified records in run order
/// + whether the early-stop rule cut the suite short.
#[derive(Clone, Debug, PartialEq)]
pub struct SuiteReport {
    /// The records, in run order (target × kind × attempt).
    pub records: Vec<ProbeRecord>,
    /// Whether [`ProbeConfig::early_stop_on_failure`] stopped the
    /// suite before all pairs/attempts ran.
    pub stopped_early: bool,
}

impl SuiteReport {
    /// The HTTPS-kind records only (decision D7: the D-16 verdict
    /// speaks for HTTPS results exclusively — a QUIC/UDP success
    /// never enters this view).
    pub fn https_records(&self) -> impl Iterator<Item = &ProbeRecord> {
        self.records.iter().filter(|r| r.kind == ProbeKind::Https)
    }

    /// The latest record per (target id, kind) — the current-state
    /// view over the run (later attempts overwrite earlier ones).
    pub fn latest_view(&self) -> Vec<&ProbeRecord> {
        let mut latest: Vec<&ProbeRecord> = Vec::new();
        for record in &self.records {
            match latest
                .iter()
                .position(|r| r.target == record.target && r.kind == record.kind)
            {
                Some(idx) => latest[idx] = record,
                None => latest.push(record),
            }
        }
        latest
    }
}

/// Run the configured probe suite over the transport seam. Pure
/// over the seam + the injected clock stamp (`now_ns` — the caller
/// supplies it per attempt or per run; the crate keeps the clock
/// discipline). History recording is optional (D5).
pub fn run_suite(
    config: &ProbeConfig,
    transport: &dyn ProbeTransport,
    now_ns: u64,
    mut history: Option<&mut ProbeHistory>,
) -> SuiteReport {
    let timeout = Duration::from_millis(config.timeout_ms);
    let mut records = Vec::new();
    let mut stopped_early = false;

    'targets: for target in &config.targets {
        for kind in &config.kinds {
            for _attempt in 0..config.attempts.max(1) {
                let request = ProbeRequest {
                    target: target.clone(),
                    kind: *kind,
                    deep_body: config.deep_body,
                    timeout,
                };
                let outcome = transport.probe(&request);
                let status = classify(&outcome, config.rtt_degraded_ms);
                let detail = match &outcome {
                    ProbeOutcome::Failure { detail, .. } => Some(detail.clone()),
                    ProbeOutcome::Timeout { phase } => Some(format!("timeout in {:?}", phase)),
                    ProbeOutcome::Success { .. } => None,
                };
                let metrics = match &outcome {
                    ProbeOutcome::Success { metrics } => *metrics,
                    _ => ProbeMetrics::default(),
                };
                let record = ProbeRecord {
                    target: target.clone(),
                    kind: *kind,
                    status,
                    metrics,
                    detail,
                    observed_at_ns: now_ns,
                };
                if let Some(hist) = history.as_deref_mut() {
                    hist.record(HistoryEntry {
                        host_key: target.default_host().to_owned(),
                        target_id: target.id().to_owned(),
                        kind: *kind,
                        status,
                        latency_ms: metrics.latency_ms,
                        observed_at_ns: now_ns,
                    });
                }
                let failed = status != ProbeStatus::Operational;
                records.push(record);
                if failed && config.early_stop_on_failure {
                    // parity the blockcheck2 quick level: testing
                    // stops after the first failure.
                    stopped_early = true;
                    break 'targets;
                }
            }
        }
    }

    SuiteReport {
        records,
        stopped_early,
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Scriptable mock transport (decision D1 — unit tests run over
    /// the seam, never over the network).
    struct MockTransport {
        /// Outcomes keyed by (target id, kind); a missing key is an
        /// honest failure (the mock never guesses).
        script: Vec<(String, ProbeKind, ProbeOutcome)>,
    }

    impl MockTransport {
        fn new(script: Vec<(String, ProbeKind, ProbeOutcome)>) -> Self {
            Self { script }
        }

        fn outcome_for(&self, target_id: &str, kind: ProbeKind) -> ProbeOutcome {
            self.script
                .iter()
                .find(|(id, k, _)| id == target_id && *k == kind)
                .map(|(_, _, o)| o.clone())
                .unwrap_or(ProbeOutcome::Failure {
                    phase: ProbePhase::Http,
                    detail: format!("mock: no scripted outcome for {target_id}/{kind:?}"),
                })
        }
    }

    impl ProbeTransport for MockTransport {
        fn probe(&self, request: &ProbeRequest) -> ProbeOutcome {
            self.outcome_for(request.target.id(), request.kind)
        }
    }

    fn success(status: u16, latency_ms: u64) -> ProbeOutcome {
        ProbeOutcome::Success {
            metrics: ProbeMetrics {
                dns_ms: Some(10),
                latency_ms: Some(latency_ms),
                http_status: Some(status),
                ..ProbeMetrics::default()
            },
        }
    }

    // -- dissect_nld parity (zapret-lib.lua) --------------------------------

    #[test]
    fn dissect_nld_parity_vectors() {
        // NLD=2: «static.intranet.microsoft.com => microsoft.com»
        // (the zapret-auto.lua header example).
        assert_eq!(
            dissect_nld("static.intranet.microsoft.com", 2).as_deref(),
            Some("microsoft.com")
        );
        // exact-level domain: the whole domain is the key.
        assert_eq!(
            dissect_nld("microsoft.com", 2).as_deref(),
            Some("microsoft.com")
        );
        // fewer labels than the level → None (caller falls back).
        assert_eq!(dissect_nld("com", 2), None);
        assert_eq!(dissect_nld("microsoft.com", 3), None);
        // NLD=1: the last label.
        assert_eq!(dissect_nld("a.b.c", 1).as_deref(), Some("c"));
        // NLD=3 over 4 labels: the last three.
        assert_eq!(dissect_nld("a.b.c.d", 3).as_deref(), Some("b.c.d"));
        // NLD=3 over exactly 3 labels: the whole domain.
        assert_eq!(dissect_nld("a.b.c", 3).as_deref(), Some("a.b.c"));
        // level 0 never matches (n starts at 1, only grows).
        assert_eq!(dissect_nld("a.b.c", 0), None);
    }

    // -- standard_hostkey parity (zapret-auto.lua:9-23) --------------------

    #[test]
    fn standard_hostkey_hostname_without_nld() {
        assert_eq!(
            standard_hostkey(Some("Video.googleapis.com"), false, None, None, false).as_deref(),
            Some("Video.googleapis.com")
        );
    }

    #[test]
    fn standard_hostkey_nld_trim_with_fallback() {
        // trim applies
        assert_eq!(
            standard_hostkey(
                Some("static.intranet.microsoft.com"),
                false,
                None,
                Some(2),
                false
            )
            .as_deref(),
            Some("microsoft.com")
        );
        // fewer levels → fallback to the ORIGINAL key (parity :13-18)
        assert_eq!(
            standard_hostkey(Some("com"), false, None, Some(2), false).as_deref(),
            Some("com")
        );
        // nld <= 0 → no trim (parity: the `tonumber > 0` gate)
        assert_eq!(
            standard_hostkey(Some("a.b.c"), false, None, Some(0), false).as_deref(),
            Some("a.b.c")
        );
        assert_eq!(
            standard_hostkey(Some("a.b.c"), false, None, Some(-1), false).as_deref(),
            Some("a.b.c")
        );
    }

    #[test]
    fn standard_hostkey_ip_hostname_never_trimmed() {
        // parity: the trim gate excludes hostname_is_ip.
        assert_eq!(
            standard_hostkey(Some("1.2.3.4"), true, None, Some(2), false).as_deref(),
            Some("1.2.3.4")
        );
        assert!(host_is_ip("1.2.3.4"));
        assert!(host_is_ip("::1"));
        assert!(!host_is_ip("example.com"));
    }

    #[test]
    fn standard_hostkey_ip_fallback_and_reqhost() {
        // no tracked hostname + no reqhost → the IP text (host_ip parity)
        assert_eq!(
            standard_hostkey(None, false, Some("93.184.216.34"), None, false).as_deref(),
            Some("93.184.216.34")
        );
        // reqhost forbids the IP fallback
        assert_eq!(
            standard_hostkey(None, false, Some("93.184.216.34"), None, true),
            None
        );
        // no hostname, no IP text → None
        assert_eq!(standard_hostkey(None, false, None, None, false), None);
    }

    // -- classify (gui mapping parity) --------------------------------------

    #[test]
    fn classify_fast_success_operational() {
        let ok = success(200, 100);
        assert_eq!(classify(&ok, 450), ProbeStatus::Operational);
        // boundary: exactly the threshold is still Operational.
        assert_eq!(classify(&success(200, 450), 450), ProbeStatus::Operational);
    }

    #[test]
    fn classify_slow_success_degraded() {
        assert_eq!(classify(&success(200, 451), 450), ProbeStatus::Degraded);
    }

    #[test]
    fn classify_http_status_mapping() {
        // ok class + the pinned extras (204/301/302) stay reachable.
        for code in [200u16, 204, 301, 302] {
            assert_eq!(
                classify(&success(code, 100), 450),
                ProbeStatus::Operational,
                "code {code}"
            );
        }
        // everything else → Degraded (parity: «Ответ HTTP N»): 300/303
        // are outside the pinned ok set (2xx + 204 + 301 + 302).
        for code in [300u16, 303, 400, 403, 404, 500, 503] {
            assert_eq!(
                classify(&success(code, 100), 450),
                ProbeStatus::Degraded,
                "code {code}"
            );
        }
    }

    #[test]
    fn classify_deep_body_verdicts() {
        // stall → Degraded regardless of the status code.
        let stalled = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                http_status: Some(200),
                latency_ms: Some(100),
                body_bytes: Some(16 * 1024),
                body_verdict: Some(BodyVerdict::Stalled),
                ..ProbeMetrics::default()
            },
        };
        assert_eq!(classify(&stalled, 450), ProbeStatus::Degraded);
        // passed body → the header verdict stands (Operational).
        let passed = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                body_verdict: Some(BodyVerdict::Passed),
                ..ProbeMetrics::default()
            },
        };
        // NOTE: no http_status/latency in this sample → the default
        // branch (nothing measured) stays Operational.
        assert_eq!(classify(&passed, 450), ProbeStatus::Operational);
        // short body keeps the header verdict (parity: a clean short
        // body cannot judge the path).
        let short = ProbeOutcome::Success {
            metrics: ProbeMetrics {
                http_status: Some(200),
                latency_ms: Some(100),
                body_verdict: Some(BodyVerdict::ShortBody),
                ..ProbeMetrics::default()
            },
        };
        assert_eq!(classify(&short, 450), ProbeStatus::Operational);
    }

    #[test]
    fn classify_failures_blocked() {
        // parity: DNS failure → Blocked.
        let dns = ProbeOutcome::Failure {
            phase: ProbePhase::Dns,
            detail: "не резолвится".to_owned(),
        };
        assert_eq!(classify(&dns, 450), ProbeStatus::Blocked);
        // connection rejection → Blocked.
        let conn = ProbeOutcome::Failure {
            phase: ProbePhase::Tcp,
            detail: "отклонено".to_owned(),
        };
        assert_eq!(classify(&conn, 450), ProbeStatus::Blocked);
        // timeout → Blocked.
        let tmo = ProbeOutcome::Timeout {
            phase: ProbePhase::Http,
        };
        assert_eq!(classify(&tmo, 450), ProbeStatus::Blocked);
    }

    // -- D-16 anti-pattern guard --------------------------------------------

    #[test]
    fn udp_voice_success_never_flips_https_verdict() {
        // The pinned D-16 anti-pattern: a successful QUIC/UDP probe
        // against the voice endpoint is NOT evidence of HTTPS Voice
        // availability. The kinds stay separate records; the HTTPS
        // view filters by kind.
        let transport = MockTransport::new(vec![
            (
                "discord-voice".to_owned(),
                ProbeKind::Https,
                ProbeOutcome::Failure {
                    phase: ProbePhase::Tcp,
                    detail: "blocked".to_owned(),
                },
            ),
            ("discord-voice".to_owned(), ProbeKind::Udp, success(200, 50)),
        ]);
        let config = ProbeConfig {
            targets: vec![ProbeTarget::DiscordVoice],
            kinds: vec![ProbeKind::Https, ProbeKind::Udp],
            ..ProbeConfig::default()
        };
        let report = run_suite(&config, &transport, 1_000, None);
        // both records exist, separately classified
        assert_eq!(report.records.len(), 2);
        let https: Vec<_> = report.https_records().collect();
        assert_eq!(https.len(), 1);
        assert_eq!(https[0].status, ProbeStatus::Blocked);
        // the UDP success is recorded but never enters the HTTPS view
        let udp = report
            .records
            .iter()
            .find(|r| r.kind == ProbeKind::Udp)
            .expect("udp record");
        assert_eq!(udp.status, ProbeStatus::Operational);
    }

    // -- suite runner ---------------------------------------------------------

    #[test]
    fn suite_run_order_and_default_config() {
        // default config = the four D-16 targets, HTTPS, 1 attempt.
        let config = ProbeConfig::default();
        assert_eq!(config.targets, ProbeTarget::d16_set().to_vec());
        assert_eq!(config.kinds, vec![ProbeKind::Https]);
        assert_eq!(config.attempts, 1);
        assert!(!config.early_stop_on_failure);
        assert!(!config.deep_body);

        let transport = MockTransport::new(vec![
            ("youtube".to_owned(), ProbeKind::Https, success(200, 100)),
            (
                "googlevideo".to_owned(),
                ProbeKind::Https,
                success(200, 120),
            ),
            (
                "discord-gateway".to_owned(),
                ProbeKind::Https,
                success(200, 130),
            ),
            (
                "discord-voice".to_owned(),
                ProbeKind::Https,
                success(200, 140),
            ),
        ]);
        let report = run_suite(&config, &transport, 42, None);
        assert!(!report.stopped_early);
        let ids: Vec<_> = report.records.iter().map(|r| r.target.id()).collect();
        // the pinned D-16 order
        assert_eq!(
            ids,
            vec!["youtube", "googlevideo", "discord-gateway", "discord-voice"]
        );
        assert!(
            report
                .records
                .iter()
                .all(|r| r.status == ProbeStatus::Operational)
        );
        assert!(report.records.iter().all(|r| r.observed_at_ns == 42));
    }

    #[test]
    fn suite_early_stop_quick_shape() {
        // parity the blockcheck2 quick level: the first failure ends
        // the testing (remaining targets do NOT run).
        let transport = MockTransport::new(vec![
            ("youtube".to_owned(), ProbeKind::Https, success(200, 100)),
            (
                "googlevideo".to_owned(),
                ProbeKind::Https,
                ProbeOutcome::Failure {
                    phase: ProbePhase::Tcp,
                    detail: "blocked".to_owned(),
                },
            ),
            (
                "discord-gateway".to_owned(),
                ProbeKind::Https,
                success(200, 130),
            ),
        ]);
        let config = ProbeConfig {
            early_stop_on_failure: true,
            ..ProbeConfig::default()
        };
        let report = run_suite(&config, &transport, 7, None);
        assert!(report.stopped_early);
        // youtube + the failed googlevideo; discord-gateway never ran
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.records[1].status, ProbeStatus::Blocked);
        assert_eq!(report.records[1].detail.as_deref(), Some("blocked"));
    }

    #[test]
    fn suite_standard_shape_keeps_testing_after_failure() {
        // parity the blockcheck2 standard level: testing does NOT
        // stop on failure.
        let transport = MockTransport::new(vec![
            ("youtube".to_owned(), ProbeKind::Https, success(200, 100)),
            (
                "googlevideo".to_owned(),
                ProbeKind::Https,
                ProbeOutcome::Failure {
                    phase: ProbePhase::Tcp,
                    detail: "blocked".to_owned(),
                },
            ),
            (
                "discord-gateway".to_owned(),
                ProbeKind::Https,
                success(200, 130),
            ),
            (
                "discord-voice".to_owned(),
                ProbeKind::Https,
                success(200, 140),
            ),
        ]);
        let report = run_suite(&ProbeConfig::default(), &transport, 7, None);
        assert!(!report.stopped_early);
        assert_eq!(report.records.len(), 4);
        assert_eq!(report.records[1].status, ProbeStatus::Blocked);
    }

    #[test]
    fn suite_attempts_repeat_pairs() {
        // multiple attempts (the blockcheck2 stability shape): every
        // attempt runs; the latest view keeps the last record.
        let transport = MockTransport::new(vec![]); // all fail (mock default)
        let config = ProbeConfig {
            attempts: 3,
            targets: vec![ProbeTarget::YouTube],
            ..ProbeConfig::default()
        };
        let report = run_suite(&config, &transport, 9, None);
        assert_eq!(report.records.len(), 3);
        let latest = report.latest_view();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].target.id(), "youtube");
    }

    #[test]
    fn suite_timeout_detail_is_honest() {
        let transport = MockTransport::new(vec![(
            "youtube".to_owned(),
            ProbeKind::Https,
            ProbeOutcome::Timeout {
                phase: ProbePhase::Dns,
            },
        )]);
        let config = ProbeConfig {
            targets: vec![ProbeTarget::YouTube],
            ..ProbeConfig::default()
        };
        let report = run_suite(&config, &transport, 1, None);
        assert_eq!(report.records[0].status, ProbeStatus::Blocked);
        assert_eq!(report.records[0].detail.as_deref(), Some("timeout in Dns"));
    }

    // -- history (D5, decision D9) -------------------------------------------

    #[test]
    fn suite_records_history_per_host() {
        let transport = MockTransport::new(vec![
            ("youtube".to_owned(), ProbeKind::Https, success(200, 100)),
            (
                "googlevideo".to_owned(),
                ProbeKind::Https,
                success(200, 120),
            ),
            (
                "discord-gateway".to_owned(),
                ProbeKind::Https,
                success(200, 130),
            ),
            (
                "discord-voice".to_owned(),
                ProbeKind::Https,
                success(200, 140),
            ),
        ]);
        let mut history = ProbeHistory::new(defaults::HISTORY_PER_HOST);
        let report = run_suite(&ProbeConfig::default(), &transport, 5, Some(&mut history));
        assert_eq!(report.records.len(), 4);
        // one lane per distinct host key, deterministic (BTreeMap)
        // order: lexicographic over the default hosts.
        let keys: Vec<_> = history.host_keys().collect();
        assert_eq!(
            keys,
            vec![
                "discord.media",
                "gateway.discord.gg",
                "googlevideo.com",
                "www.youtube.com",
            ]
        );
        let yt = history.entries("www.youtube.com").expect("youtube lane");
        assert_eq!(yt.len(), 1);
        assert_eq!(yt[0].target_id, "youtube");
        assert_eq!(yt[0].status, ProbeStatus::Operational);
        assert_eq!(yt[0].latency_ms, Some(100));
        assert_eq!(yt[0].observed_at_ns, 5);
    }

    #[test]
    fn history_retention_drop_oldest() {
        // decision D9: bounded retention, drop-oldest.
        let mut history = ProbeHistory::new(2);
        for i in 0..5u64 {
            history.record(HistoryEntry {
                host_key: "h".to_owned(),
                target_id: "t".to_owned(),
                kind: ProbeKind::Https,
                status: ProbeStatus::Operational,
                latency_ms: Some(i),
                observed_at_ns: i,
            });
        }
        let lane = history.entries("h").expect("lane");
        assert_eq!(lane.len(), 2);
        // the two NEWEST survive (oldest dropped)
        assert_eq!(lane[0].observed_at_ns, 3);
        assert_eq!(lane[1].observed_at_ns, 4);
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn history_zero_bound_records_nothing() {
        let mut history = ProbeHistory::new(0);
        history.record(HistoryEntry {
            host_key: "h".to_owned(),
            target_id: "t".to_owned(),
            kind: ProbeKind::Https,
            status: ProbeStatus::Blocked,
            latency_ms: None,
            observed_at_ns: 1,
        });
        assert!(history.is_empty());
    }

    // -- policy + proposal (D4) ------------------------------------------------

    #[test]
    fn autoselect_policy_manual_apply_default() {
        // D4: manual apply by default — the engine output is a
        // proposal, applying is explicit.
        let policy = AutoselectPolicy::default();
        assert!(!policy.auto_apply);
        let proposal = Proposal {
            candidate_id: "cand-1".to_owned(),
            rationale: "test".to_owned(),
            supporting_records: vec![],
            created_at_ns: 1,
        };
        assert_eq!(proposal.candidate_id, "cand-1");
        let decision = ApplyDecision {
            applied: true,
            decided_at_ns: 2,
        };
        assert!(decision.applied);
    }

    // -- target metadata --------------------------------------------------------

    #[test]
    fn target_ids_and_hosts() {
        assert_eq!(ProbeTarget::YouTube.id(), "youtube");
        assert_eq!(ProbeTarget::YouTube.default_host(), "www.youtube.com");
        assert_eq!(ProbeTarget::GoogleVideo.default_host(), "googlevideo.com");
        assert_eq!(
            ProbeTarget::DiscordGateway.default_host(),
            "gateway.discord.gg"
        );
        assert_eq!(ProbeTarget::DiscordVoice.default_host(), "discord.media");
        let custom = ProbeTarget::Custom("example.com".to_owned());
        assert_eq!(custom.id(), "example.com");
        assert_eq!(custom.default_host(), "example.com");
        // the D-16 set is exactly four, in the pinned order
        let set = ProbeTarget::d16_set();
        assert_eq!(set.len(), 4);
        assert_eq!(set[0], ProbeTarget::YouTube);
        assert_eq!(set[3], ProbeTarget::DiscordVoice);
    }
}
