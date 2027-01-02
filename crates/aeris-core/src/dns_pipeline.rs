//! 11-2c — `dns_pipeline`: the DNS ↔ TUN payload pipeline integration
//! (этап 11, DNS-проводка). The slice closes the loop the earlier
//! slices left open: the 11-2a mapper types the `dns:` section, the
//! 11-2b factory builds the resolver handle, and THIS module wires the
//! resolver into the payload pipeline (`tun_pipeline`) and the config
//! document into the runtime assembly.
//!
//! # Shape
//!
//! Four surfaces — each a closed puzzle wired, not rebuilt:
//!
//! 1. **Host feed** — [`DnsHostLookup`] is the injectable pipeline seam
//!    (D-54): a fake-IP destination recovers its original name through
//!    the lookup and rides [`aeris_routing::Metadata::with_domain`]
//!    into the routing decision (reference parity: `tunnel.go`
//!    `preHandleMetadata` — `FindHostByIP` fills `metadata.Host`
//!    before the route). The production adapter [`ResolverHostLookup`]
//!    rides the SHARED relay slot ([`DnsRelaySlot`] — стадия 4, срез
//!    12-14-ii: тот же инстанс резолвера, что обслуживает реле;
//!    таблица fake-IP НЕ расходится); the default [`NoHostLookup`]
//!    answers `None` — the pipeline behavior without the injection is
//!    UNCHANGED.
//! 2. **dns-hijack application** — [`parse_dns_hijack`] +
//!    [`DnsHijackPlan::covers`] implement the reference normalization
//!    and match (pins below); the pipeline classifies hijacked
//!    destinations BEFORE routing and never dials them (the honest
//!    form — see Boundaries).
//! 3. **Separate cleaning** — [`purge_dns_cache`] /
//!    [`purge_fake_ip_table`] over the aeris-dns resolver passthroughs:
//!    the two DNS state stores purge independently (separate
//!    lifetimes, separate calls — the scheduling decision below).
//! 4. **Composition binding** — [`assemble_dns`] is the one production
//!    assembly path (document → 11-2a mapper → 11-2b factory → the
//!    handle, the hijack plan and the enable-gate report), ready for
//!    the runtime wiring (NO CLI — этап 12).
//!
//! # Parity pins (mihomo `af0c8cd6`, local sources `handoff-A43\mihomo-src`)
//!
//! - dns-hijack entry normalization: listener/sing_tun/server.go:286-297
//!   (`strings.Cut` at the first `"://"`; `strings.Replace(d, "any",
//!   "0.0.0.0", 1)`; `netip.ParseAddrPort` — both halves required,
//!   port-only forms refuse).
//! - Hijack match: listener/sing_tun/dns.go:21-28 `ShouldHijackDns` —
//!   exact (addr, port) OR the configured address unspecified
//!   (0.0.0.0/::) AND the target port 53 (the configured port is
//!   IGNORED in the unspecified arm; family-agnostic).
//! - Reference default list: `0.0.0.0:53` (aeris-tun config.rs:437;
//!   mihomo config.go:551) — an absent `tun.dns-hijack` hijacks every
//!   :53 destination.
//! - Host feed: tunnel/tunnel.go:292-310 (`needLookupIP` →
//!   `FindHostByIP` → `metadata.Host`; the fake-ip confirmation sets
//!   the DNS mode). Divergence (documented): Aeris ADDS the domain and
//!   KEEPS the destination address (the Aeris chain matches IP rules
//!   and DOMAIN rules on the same metadata; the reference clears
//!   DstIP for its dialer-resolution path).
//! - redir-host: tunnel/tunnel.go:282-294 — a hostname is unavailable
//!   from a bare IP destination without the mapping layer; `Host`
//!   stays empty (Aeris: `Metadata.domain` stays `None` — the domain
//!   is NEVER invented; the sniffer rides 11-3, D-38).
//! - `dns.enable` gate: hub/executor/executor.go:506-510 — the
//!   reference reads it for the iptables DNS-redirect listener; the
//!   SECOND consumption site (AUD-T2-04) is `updateDNS`
//!   (executor.go:238-246 — при `false` `DefaultService` обнуляется →
//!   реле эхоит `ServerFailure`; см. нижний bullet про манифестацию).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - **No socket listener**: the reference hijack RELAYS the flow to
//!   the internal DNS server (dns.go:30-51 `RelayDnsConn` /
//!   `relayDnsPacket`). стадия 4, срез 12-14-ii закрыл реле-половину
//!   для UDP: реле-машина
//!   ([`crate::dns_relay`](crate::dns_relay), срез 12-10-ii) едет
//!   швом в пайплайн ([`crate::tun_pipeline`](crate::tun_pipeline) —
//!   `with_dns_relay`): перехваченный :53-путь ОБСЛУЖИВАЕТСЯ
//!   ин-процессным резолвером, ответ пишется обратно во фрейм.
//!   Границы (задокументированы, НЕ выдуманы): сокет-слушатель/таймауты
//!   10с/5с — под-срез 12-14-iii; TCP-фрейминг в pump-гриде —
//!   под-срез 12-14-iii; форма БЕЗ реле-шва честно дропает со
//!   счётчиками (AGENTS §2 no silent drops).
//! - **Interface-derived hijack entries**: the reference appends
//!   `ifaceAddr.Next():53` entries from the device addresses
//!   (server.go:299-309) — a device-layer composition concern; the
//!   Aeris plan builds from the `tun.dns-hijack` list ONLY.
//! - **IPv6 zone forms fail closed**: Rust `IpAddr` parsing rejects
//!   zones (Go `netip` accepts them); a zone-qualified hijack entry
//!   refuses (the reference never produces one — the derived entries
//!   are zone-free). Documented divergence.
//! - **`dns.enable` manifestation** (AUD-T2-04 — паритет
//!   `executor.go:238-246` + `service.go:16-21` + `relay.go:94-98`):
//!   гейт НЕ управляет установкой шва — реле ставится безусловно при
//!   включённом TUN-листенере + совпадении назначения со списком
//!   `tun.dns-hijack` (`sing_tun/dns.go:21-28` `ShouldHijackDns` гейт
//!   не читает); НО при `false` эталон обнуляет `DefaultService` →
//!   `ServeMsg` отказывает → реле эхоит `ServerFailure`. Реализация:
//!   [`assemble_dns`] собирает слот через
//!   [`DnsRelaySlot::new_with_service`] (SERVICE-гейт внутри машины
//!   реле — [`crate::dns_relay`](crate::dns_relay),
//!   [`DnsRelay::new_disabled`]); [`DnsAssembly::enabled`] REPORT'ит
//!   то же значение. Прежняя формулировка «report/flag — едиственное
//!   потребление executor.go:506-510» ОТМЕНЕНА находкой AUD-T2-04
//!   (потребление #2 — `updateDNS`).
//! - **Cleaning scheduling**: ON-DEMAND — the synchronous resolver
//!   layer owns no background timer; the runtime caller decides the
//!   cadence and the two stores purge through separate calls.
//! - **CLI/service wiring**: этап 12 (this module is the composition
//!   binding only — no command surface, no CoreRoot state change).
//!
//! # Failure discipline
//!
//! - Fail-closed on malformed hijack entries with typed errors
//!   carrying the list INDEX + static reason vocabulary ONLY — never
//!   the entry text (the DIAGNOSTICS discipline — the dns_config /
//!   tun_command precedent).
//! - Determinism (D-54): the parse order rides the list order; no
//!   randomness, no clock in the parse/match surfaces; the plan
//!   equality is structural.
//! - The lookups never panic on input data (the table answers `None`
//!   for unknown addresses; the composition errors are typed).

use std::fmt;
use std::net::IpAddr;

use aeris_config::ConfigDocument;
use aeris_tun::{RawTunConfig, TunError};

use crate::dns_config::{DnsConfigError, DnsWarning, map_from_document};
use crate::dns_runtime::{
    DnsRelaySlot, ResolverBuildError, ResolverInjections, build_relay_resolver,
};
use crate::tun_command::map_raw_tun;

// ---------------------------------------------------------------------------
// the dns-hijack plan
// ---------------------------------------------------------------------------

/// Hijack-entry parse failure — typed and value-free: the variant
/// carries the list INDEX and the static reason vocabulary only, never
/// the entry text (the DIAGNOSTICS discipline — the dns_config /
/// tun_command precedent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsHijackError {
    /// One `tun.dns-hijack` entry failed its shape.
    InvalidEntry {
        /// The list position (0-based, the document order).
        index: usize,
        /// The deterministic failure description (static vocabulary —
        /// never a profile value).
        reason: &'static str,
    },
}

impl fmt::Display for DnsHijackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntry { index, reason } => {
                write!(f, "invalid tun.dns-hijack entry [{index}]: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsHijackError {}

/// One normalized hijack entry (the reference `netip.AddrPort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HijackEntry {
    /// The configured address (0.0.0.0/:: = the unspecified wildcard).
    addr: IpAddr,
    /// The configured port (IGNORED in the unspecified match arm —
    /// the dns.go:21-28 pin).
    port: u16,
}

/// The parsed `tun.dns-hijack` classification plan: the owned entry
/// list the pipeline consults BEFORE routing (the reference
/// `DnsAddrPorts` — server.go:284-297). The default plan is EMPTY
/// (inert — the composition builds it from the document; the pipeline
/// behavior without the injection is unchanged).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsHijackPlan {
    entries: Vec<HijackEntry>,
}

impl DnsHijackPlan {
    /// Whether a destination falls under the hijack classification
    /// (dns.go:21-28 parity): the EXACT (addr, port) match OR the
    /// configured address unspecified (0.0.0.0/::) AND the target
    /// port 53 — the configured port is ignored in the unspecified
    /// arm and the match is family-agnostic (the reference
    /// `IsUnspecified` crosses the v4/v6 boundary).
    #[must_use]
    pub fn covers(&self, dst_ip: IpAddr, dst_port: u16) -> bool {
        self.entries.iter().any(|entry| {
            (entry.addr == dst_ip && entry.port == dst_port)
                || (entry.addr.is_unspecified() && dst_port == 53)
        })
    }

    /// The entry count (observability).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the plan holds no entries (the inert state).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parses the `tun.dns-hijack` string list onto the classification
/// plan (the reference normalization — server.go:286-297): the scheme
/// prefix rides `Cut` at the first `"://"`, the FIRST `any` becomes
/// `0.0.0.0`, then the `addr:port` pair parses (both halves required;
/// port-only forms refuse). Fail-closed with the value-free index
/// error on the first malformed entry; the parse order rides the list
/// order (D-54 determinism).
pub fn parse_dns_hijack(entries: &[String]) -> Result<DnsHijackPlan, DnsHijackError> {
    let mut parsed = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry = parse_hijack_entry(entry)
            .map_err(|reason| DnsHijackError::InvalidEntry { index, reason })?;
        parsed.push(entry);
    }
    Ok(DnsHijackPlan { entries: parsed })
}

/// One entry through the reference normalization + parse (the static
/// reason vocabulary — never the entry text).
fn parse_hijack_entry(entry: &str) -> Result<HijackEntry, &'static str> {
    // The scheme prefix rides Cut at the FIRST "://" (server.go:287-289).
    let entry = match entry.find("://") {
        Some(pos) => &entry[pos + 3..],
        None => entry,
    };
    // The FIRST "any" becomes "0.0.0.0" (server.go:290 — Replace
    // count 1; later occurrences stay literal).
    let entry = entry.replacen("any", "0.0.0.0", 1);
    // netip.ParseAddrPort parity: BOTH halves required. The bracketed
    // form is "[addr]:port"; the unbracketed form splits at the LAST
    // colon (the port carries none). Documented divergence: a
    // zone-qualified IPv6 address refuses (Rust IpAddr parsing rejects
    // zones; Go netip accepts them — the reference never produces a
    // zone-qualified hijack entry).
    let (addr_text, port_text) = if let Some(rest) = entry.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or("the bracketed address half is not closed")?;
        let after = &rest[end + 1..];
        let port_text = after
            .strip_prefix(':')
            .ok_or("the entry has no port half")?;
        (&rest[..end], port_text)
    } else {
        let colon = entry.rfind(':').ok_or("the entry has no port half")?;
        (&entry[..colon], &entry[colon + 1..])
    };
    if addr_text.is_empty() {
        return Err("the entry has no address half");
    }
    if port_text.is_empty() {
        return Err("the entry has no port half");
    }
    let addr: IpAddr = addr_text
        .parse()
        .map_err(|_| "the address half is not a valid IP address")?;
    let port: u16 = port_text
        .parse()
        .map_err(|_| "the port half is not a valid port number")?;
    Ok(HijackEntry { addr, port })
}

// ---------------------------------------------------------------------------
// the host feed (the pipeline injection seam)
// ---------------------------------------------------------------------------

/// The DNS host feed of the payload pipeline (D-54 injection): maps a
/// destination address to its original hostname when the address
/// carries one (the fake-ip table). The pipeline feeds the answer into
/// [`aeris_routing::Metadata::with_domain`] before the route; the
/// default [`NoHostLookup`] answers `None` (the behavior without the
/// injection is unchanged).
pub trait DnsHostLookup {
    /// The original hostname of `ip`, when the address carries one
    /// (fake-ip table hit). Never invents a name (redir-host parity —
    /// tunnel.go:282-294: `Host` stays empty without the mapping).
    fn host_for(&self, ip: IpAddr) -> Option<String>;
}

/// The default feed: answers `None` for every address (the pipeline
/// behavior without the DNS injection — the existing tests pin it).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHostLookup;

impl DnsHostLookup for NoHostLookup {
    fn host_for(&self, _ip: IpAddr) -> Option<String> {
        None
    }
}

/// Шов резолва DIRECT-цели (срез 12-43d DNS-1 — паритет mihomo
/// `resolver.DirectHostResolver` @ component/resolver/resolver.go:24-25,
/// `hub/executor/executor.go:296-300`,
/// `adapter/outbound/direct.go:70-71`): когда вердикт маршрутизации —
/// DIRECT и metadata несёт домен, имя резолвится СПЕЦИАЛИЗИРОВАННЫМ
/// резолвером ПЕРЕД ногой (паритет: выделенный
/// `dns.direct-nameserver`; ПУСТОЙ — ОСНОВНОЙ резолвер ЦЕЛИКОМ:
/// правила nameserver-policy + fallback — AUD-T2-21; развилка —
/// ловушка `Resolver.Invalid()` = «пригоден» —
/// executor.go:296-300, resolver.go:386-391).
///
/// Синхронная поверхность: пайплайн — синхронный памп (прецедент
/// [`RelayResolver`](crate::dns_relay::RelayResolver)); нога пайплайна
/// остаётся IP-ONLY (дизайн ноги НЕ меняется — решение владельца
/// 31.12: резолвит DNS-слой/шов, не нога).
///
/// `dns.direct-nameserver-follow-policy` — КОНСУМИРУЕТСЯ
/// ([`PolicyDirectResolver`](crate::dns_runtime::PolicyDirectResolver)
/// · `direct_plan_for`): при `true` + непустом `direct-nameserver`
/// выделенный резолвер FOLLOW-ит nameserver-policy (паритет
/// resolver.go:631-633); дефолт `false` — «не следует»
/// (config.yaml:345).
pub trait DirectTargetResolver: Send + Sync {
    /// Разрешить `host` в один адрес. Ошибка — fail-closed: вызывающая
    /// сторона дропает со счётчиком ([`PipelineStats`]-домен —
    /// тихого фолбэка на адрес датаграммы НЕТ при АКТИВНОМ шве).
    fn resolve_direct(&self, host: &str) -> std::io::Result<IpAddr>;
}

/// The production feed adapter (стадия 4, срез 12-14-ii: адаптер едет
/// через ОБЩИЙ реле-слот — ЕДИНСТВЕННЫЙ инстанс резолвера живого
/// объёма; таблицы НЕ расходятся: реле аллоцирует, фид читает
/// обратно — [`DnsRelaySlot::host_for`]: СНАЧАЛА таблица fake-IP,
/// затем выученная таблица реальных IP→домен — AUD-T2-14, паритет
/// `FindHostByIP` enhancer.go:92-112). Имена НИКОГДА не
/// выдумываются: в таблицах живут только записи, выученные из
/// реальных DNS-ответов и hosts-слоя (редирект-хост пин
/// сохраняется во всех режимах).
#[derive(Clone)]
pub struct ResolverHostLookup {
    slot: DnsRelaySlot,
}

impl ResolverHostLookup {
    /// The adapter over the shared relay slot (клон слота —
    /// [`DnsRelaySlot::clone`] клонирует ОБЩЕГО владельца).
    #[must_use]
    pub fn new(slot: DnsRelaySlot) -> Self {
        Self { slot }
    }
}

impl DnsHostLookup for ResolverHostLookup {
    fn host_for(&self, ip: IpAddr) -> Option<String> {
        self.slot.host_for(ip)
    }
}

// ---------------------------------------------------------------------------
// the separate cleaning surfaces
// ---------------------------------------------------------------------------

/// Purge expired answer-cache entries (11-2c separate cleaning — the
/// thin core surface over the resolver passthrough;стадия 4, срез
/// 12-14-ii: очистка едет через ОБЩИЙ реле-слот — тот же инстанс,
/// что обслуживает реле и хост-фид). The cache and the fake-ip table
/// are SEPARATE stores with separate lifetimes (cache entries expire
/// by their answer TTL; bindings by the engine TTL) and each purges
/// through its own call — one purge never touches the other store.
/// Scheduling is ON-DEMAND: the runtime caller decides the cadence
/// (the synchronous layer owns no background timer).
pub fn purge_dns_cache(relay: &DnsRelaySlot) -> usize {
    relay.purge_cache()
}

/// Purge expired fake-ip bindings (11-2c separate cleaning — the
/// mirror of [`purge_dns_cache`]: a resolver without a fake-ip engine
/// purges zero and the answer cache stays untouched).
pub fn purge_fake_ip_table(relay: &DnsRelaySlot) -> usize {
    relay.purge_fake_ips()
}

/// AUD-T2-22 (DNS-04 «очистка» + паритет флеш-эндпоинтов эталона —
/// `hub/route/cache.go:11-30`): ПОЛНЫЙ флеш кэша ответов (зеркало
/// [`purge_dns_cache`] — та чистит ТОЛЬКО истёкшее; паритет
/// `/dns/flush`).
pub fn flush_dns_cache(relay: &DnsRelaySlot) -> usize {
    relay.flush_cache()
}

/// AUD-T2-22: ПОЛНЫЙ флеш таблицы fake-IP (зеркало
/// [`flush_dns_cache`] — паритет `/fakeip/flush`; раздельные
/// хранилища, раздельные вызовы).
pub fn flush_fake_ip_table(relay: &DnsRelaySlot) -> usize {
    relay.flush_fake_ips()
}

// ---------------------------------------------------------------------------
// the composition binding
// ---------------------------------------------------------------------------

/// Assembly failure — typed, wrapping the value-free error classes of
/// the closed slices (the mapper, the factory, the tun mapper, the
/// hijack parser); the composition adds no new reason vocabulary.
#[derive(Debug, Clone)]
pub enum DnsAssemblyError {
    /// The 11-2a mapper rejected the document sections.
    Config(DnsConfigError),
    /// The 11-2b factory rejected the raw config or the fake-ip build.
    Build(ResolverBuildError),
    /// The tun section shape refused (the `tun.dns-hijack` list read).
    Tun(TunError),
    /// A `tun.dns-hijack` entry failed its address:port shape.
    Hijack(DnsHijackError),
}

impl fmt::Display for DnsAssemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "dns assembly: {error}"),
            Self::Build(error) => write!(f, "dns assembly: {error}"),
            Self::Tun(error) => write!(f, "dns assembly: {error}"),
            Self::Hijack(error) => write!(f, "dns assembly: {error}"),
        }
    }
}

impl std::error::Error for DnsAssemblyError {}

/// The assembled DNS runtime bundle (the production assembly report):
/// the relay slot (стадия 4, срез 12-14-ii — ЕДИНСТВЕННЫЙ владелец
/// резолвера живого объёма; SERVICE-гейт `dns.enable` встроен в
/// машину реле — AUD-T2-04), the `dns.enable` gate REPORT (the flag
/// doubles as the relay SERVICE gate), the mapper deferral warnings
/// (deterministic order) and the parsed hijack plan (ready for the
/// pipeline injection).
pub struct DnsAssembly {
    /// The shared relay handle (12-14-ii): владеет ЕДИНСТВЕННЫМ
    /// [`OrchestratedResolver`](aeris_dns::OrchestratedResolver) +
    /// [`DnsPolicy`] парой (фабрика [`build_relay_resolver`]); хост-фид
    /// и реле-шов пайплайна читают тот же инстанс через слот —
    /// таблица fake-IP НЕ расходится (решение оркестратора 12-14-ii).
    pub relay: DnsRelaySlot,
    /// The `dns.enable` gate as written (reference default false —
    /// the Go zero value). REPORTED и применён как SERVICE-гейт реле
    /// (AUD-T2-04): шов/классификация ставятся безусловно
    /// (`ShouldHijackDns` — `sing_tun/dns.go:21-28` гейт не читает),
    /// но при `false` эталон обнуляет `DefaultService`
    /// (`executor.go:238-246`) → `ServeMsg` отказывает
    /// (`service.go:16-21`) → реле эхоит `ServerFailure`
    /// (`relay.go:94-98`) — слот собран через
    /// [`DnsRelaySlot::new_with_service`]. Второе потребление гейта
    /// в эталоне — iptables DNS-redirect (`executor.go:506-510`).
    pub enabled: bool,
    /// The mapper deferral warnings in sorted key order.
    pub warnings: Vec<DnsWarning>,
    /// The parsed `tun.dns-hijack` classification plan (the reference
    /// default list when the section is absent — hijack every :53).
    pub hijack: DnsHijackPlan,
}

// The manual Debug keeps the closure/provider surface out of the
// rendered form (the ResolverInjections precedent — the resolver
// carries the TLS provider closure; слот рендерится классом).
impl std::fmt::Debug for DnsAssembly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsAssembly")
            .field("relay", &"<the dns relay slot>")
            .field("enabled", &self.enabled)
            .field("warnings", &self.warnings)
            .field("hijack", &self.hijack)
            .finish()
    }
}

/// The production DNS assembly path (the minimal composition binding —
/// NO CLI, этап 12): one document in, the runtime-ready bundle out.
/// The chain: [`map_from_document`] (11-2a) → [`build_relay_resolver`]
/// (12-14-i фабрика: резолвер + политика) → реле-слот + отчёт; the
/// hijack plan rides `tun_command::map_raw_tun` for the list extraction
/// (the absent section keeps the reference default —
/// [`RawTunConfig::default`]). The structural gate
/// ([`ConfigDocument::check`]) stays the caller's (the
/// fail-closed-standalone mapper precedent); `lan_addresses` injects
/// the hosts `lan` marker addresses (D-54 — the production probe rides
/// the composition slice).
pub fn assemble_dns(
    doc: &ConfigDocument,
    injections: ResolverInjections,
    lan_addresses: &[IpAddr],
) -> Result<DnsAssembly, DnsAssemblyError> {
    let mapping = map_from_document(doc, lan_addresses).map_err(DnsAssemblyError::Config)?;
    let hijack = hijack_plan_from_document(doc)?;
    let adapter =
        build_relay_resolver(&mapping.raw, injections).map_err(DnsAssemblyError::Build)?;
    Ok(DnsAssembly {
        // AUD-T2-04: слот получает SERVICE-гейт `dns.enable` — шов
        // ставится безусловно (классификация), но при `false` реле
        // НЕ консумирует резолвер (честный SERVFAIL-эхо).
        relay: DnsRelaySlot::new_with_service(adapter, mapping.enabled),
        enabled: mapping.enabled,
        warnings: mapping.warnings,
        hijack,
    })
}

/// The hijack plan from the document: the tun section through the
/// production tun mapper (the absent section keeps the reference
/// default list), then the address:port parse (fail-closed).
fn hijack_plan_from_document(doc: &ConfigDocument) -> Result<DnsHijackPlan, DnsAssemblyError> {
    let raw = match doc.tun_section() {
        Some(section) => map_raw_tun(section).map_err(DnsAssemblyError::Tun)?,
        None => RawTunConfig::default(),
    };
    parse_dns_hijack(&raw.dns_hijack).map_err(DnsAssemblyError::Hijack)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_relay::RelayResolver;
    use crate::dns_runtime::build_resolver;
    use aeris_dns::{
        BootstrapResolver, DnsCache, DnsPolicy, FakeIpEngine, HostValue, OrchestratorError, Qtype,
        RawDnsConfig, RecordData, TlsConfigProvider,
    };
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// The unit-test injection bundle (D-54): an empty bootstrap chain
    /// (no sockets — an IP-literal endpoint host short-circuits it
    /// anyway), a refusing TLS provider and a fresh cache.
    fn injections() -> ResolverInjections {
        ResolverInjections {
            bootstrap: BootstrapResolver::new(vec![]),
            tls: Arc::new(|| Err("no tls in unit test".to_owned())),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        }
    }

    // ===== the parse normalization =====

    #[test]
    fn parse_normalizes_the_reference_forms() {
        // The reference default list normalizes to the unspecified arm.
        let default_plan = parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        // "any" → "0.0.0.0" (the FIRST occurrence — server.go:290).
        let any_plan = parse_dns_hijack(&["any:53".to_owned()]).expect("parse");
        assert_eq!(any_plan, default_plan);
        // The scheme prefix rides Cut at the FIRST "://" (server.go:287-289).
        let tcp_any = parse_dns_hijack(&["tcp://any:53".to_owned()]).expect("parse");
        assert_eq!(tcp_any, default_plan);
        let udp_literal = parse_dns_hijack(&["udp://0.0.0.0:53".to_owned()]).expect("parse");
        assert_eq!(udp_literal, default_plan);
        // The exact pair arm stays distinct.
        let exact = parse_dns_hijack(&["203.0.113.2:5353".to_owned()]).expect("parse");
        assert_ne!(exact, default_plan);
        // The bracketed IPv6 form (the netip grammar).
        let v6 = parse_dns_hijack(&["[2001:db8::1]:53".to_owned()]).expect("parse");
        assert!(v6.covers("2001:db8::1".parse().expect("ip"), 53));
    }

    #[test]
    fn parse_refuses_malformed_entries() {
        // Port-only forms refuse (netip.ParseAddrPort requires both
        // halves), as do the empty/malformed/zone forms.
        for bad in [
            ":53",
            "53",
            "0.0.0.0",
            "0.0.0.0:",
            "0.0.0.0:notaport",
            "0.0.0.0:99999",
            "",
            "tcp://",
            "fe80::1%eth0:53",
            "0.0.0.0:53:53",
        ] {
            let err = parse_dns_hijack(&[bad.to_owned()]).expect_err("refuses");
            assert!(
                matches!(err, DnsHijackError::InvalidEntry { index: 0, .. }),
                "{bad:?} must refuse with the index error"
            );
        }
        // The list position rides the FIRST malformed entry.
        let err = parse_dns_hijack(&[
            "0.0.0.0:53".to_owned(),
            "203.0.113.2:5353".to_owned(),
            "not-a-pair".to_owned(),
        ])
        .expect_err("refuses");
        assert!(matches!(err, DnsHijackError::InvalidEntry { index: 2, .. }));
    }

    #[test]
    fn parse_errors_never_carry_entry_values() {
        // The DIAGNOSTICS discipline: the index + the static reason
        // vocabulary ONLY — the entry text stays out (a fixture value
        // must not ride the rendered form).
        let err = parse_dns_hijack(&["203.0.113.9:notaport".to_owned()]).expect_err("refuses");
        let message = err.to_string();
        assert!(
            !message.contains("203.0.113.9"),
            "the address half must not ride the diagnostics"
        );
        assert!(
            !message.contains("notaport"),
            "the port half must not ride the diagnostics"
        );
        assert!(message.contains("[0]"), "the list position rides");
    }

    // ===== the match semantics =====

    #[test]
    fn covers_exact_and_unspecified_arms() {
        // dns.go:21-28 parity: the exact (addr, port) OR the
        // unspecified address + the target port 53.
        let any53 = parse_dns_hijack(&["0.0.0.0:53".to_owned()]).expect("parse");
        assert!(any53.covers("198.18.0.9".parse().expect("ip"), 53));
        assert!(
            any53.covers("2001:db8::1".parse().expect("ip"), 53),
            "the unspecified arm is family-agnostic"
        );
        assert!(!any53.covers("198.18.0.9".parse().expect("ip"), 5353));
        // The configured port is IGNORED in the unspecified arm (the
        // pin: the arm keys the TARGET port).
        let any5353 = parse_dns_hijack(&["0.0.0.0:5353".to_owned()]).expect("parse");
        assert!(any5353.covers("1.2.3.4".parse().expect("ip"), 53));
        assert!(!any5353.covers("1.2.3.4".parse().expect("ip"), 5353));
        // The exact arm.
        let exact = parse_dns_hijack(&["192.0.2.1:5353".to_owned()]).expect("parse");
        assert!(exact.covers("192.0.2.1".parse().expect("ip"), 5353));
        assert!(!exact.covers("192.0.2.1".parse().expect("ip"), 53));
        assert!(!exact.covers("192.0.2.2".parse().expect("ip"), 5353));
        // The empty (default) plan covers nothing.
        let empty = DnsHijackPlan::default();
        assert!(empty.is_empty());
        assert!(!empty.covers("0.0.0.0".parse().expect("ip"), 53));
    }

    #[test]
    fn parse_and_match_are_deterministic() {
        // D-54: the parse order rides the list order; the decisions
        // are stable across repeated calls (no randomness, no clock).
        let input = vec![
            "any:53".to_owned(),
            "203.0.113.2:5353".to_owned(),
            "udp://0.0.0.0:53".to_owned(),
        ];
        let first = parse_dns_hijack(&input).expect("parse");
        let second = parse_dns_hijack(&input).expect("parse");
        assert_eq!(first, second, "the parse is order-stable");
        for _ in 0..3 {
            assert!(first.covers("198.18.0.1".parse().expect("ip"), 53));
            assert!(first.covers("203.0.113.2".parse().expect("ip"), 5353));
            assert!(!first.covers("198.18.0.1".parse().expect("ip"), 443));
        }
    }

    // ===== the host feed adapter =====

    #[test]
    fn redir_host_lookup_never_invents_a_domain() {
        // The reference redir-host keeps Host == "" WITHOUT a learned
        // mapping entry (tunnel.go needLookupIP/MappingEnabled —
        // D-38: the sniffer rides 11-3): НЕвыученный адрес
        // остаётся безымянным — имя НИКОГДА не выдумывается.
        // Извлечение ВЫУЧЕННОГО имени — сцена
        // `redir_host_extracts_a_learned_domain` (AUD-T2-14).
        let raw = RawDnsConfig::default(); // the reference redir-host default
        let adapter = build_relay_resolver(&raw, injections()).expect("build");
        let lookup = ResolverHostLookup::new(DnsRelaySlot::new(adapter));
        assert_eq!(
            lookup.host_for("198.18.0.2".parse().expect("ip")),
            None,
            "redir-host answers no domain"
        );
        assert_eq!(lookup.host_for("203.0.113.2".parse().expect("ip")), None);
    }

    #[test]
    fn redir_host_extracts_a_learned_domain() {
        // AUD-T2-14 (DNS-03): редирект-хост даёт IP→домен по
        // реальным DNS-ответам (паритет эталона: `withMapping`
        // пишет таблицу — middleware.go:99-147; хост-фид читает —
        // tunnel.go:299 `FindHostByIP`): IP-поток получает имя БЕЗ
        // сниффера. Выучка — через hosts-слой (паритет `withHosts`:
        // middleware.go:64-66, TTL записи 10).
        let raw = RawDnsConfig {
            hosts: HashMap::from([(
                "host.test".to_owned(),
                HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
            )]),
            ..RawDnsConfig::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("build");
        // Живая выучка через полный порядок (hosts-план →
        // синтетический ответ → запись таблицы).
        adapter
            .resolve("host.test", Qtype::A)
            .expect("hosts answer");
        let lookup = ResolverHostLookup::new(DnsRelaySlot::new(adapter));
        assert_eq!(
            lookup
                .host_for(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
                .as_deref(),
            Some("host.test"),
            "выученное имя извлекается"
        );
        // Неученый адрес остаётся безымянным (выдумки нет).
        assert_eq!(
            lookup.host_for("203.0.113.2".parse().expect("ip")),
            None,
            "a never-learned address stays nameless"
        );
    }

    #[test]
    fn fake_ip_adapter_reads_the_table_only() {
        // The fake-ip mode: the adapter answers the TABLE name after
        // the synthetic allocation and None for every other address
        // (no invention — the redir-host pin holds across modes).
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            ..RawDnsConfig::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("build");
        // Allocate through the adapter's FULL order (план политики →
        // fake-ip front — пустая цепь остаётся нетронутой: синтетика
        // отвечает первой).
        let resp = adapter
            .resolve("www.example.org", Qtype::A)
            .expect("synthetic answer");
        let RecordData::A(ip) = resp.answers[0].data else {
            panic!("expected an A record");
        };
        // The feed reads the SAME instance (слот — общий владелец;
        // таблица не расходится — решение оркестратора 12-14-ii).
        let lookup = ResolverHostLookup::new(DnsRelaySlot::new(adapter));
        assert_eq!(
            lookup.host_for(IpAddr::V4(ip)).as_deref(),
            Some("www.example.org")
        );
        assert_eq!(
            lookup.host_for("203.0.113.2".parse().expect("ip")),
            None,
            "a non-fake address stays nameless"
        );
    }

    // ===== the oracle (task item: no external requests) =====

    #[test]
    fn oracle_fake_answers_never_reach_the_nameservers() {
        // The oracle: under fake-ip mode the synthetic answers NEVER
        // produce an external nameserver request — the recording TLS
        // provider (the transport seam) stays untouched for the
        // unfiltered name and the bootstrap chain stays empty (an
        // IP-literal endpoint host short-circuits it anyway). The
        // FILTERED name proves the real path: it reaches the
        // recording seam (the attempt recorded) and fails closed —
        // the query never leaves the process (no socket anywhere).
        let calls = Arc::new(AtomicUsize::new(0));
        let tls: TlsConfigProvider = Arc::new({
            let calls = Arc::clone(&calls);
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("the recording fake refuses".to_owned())
            }
        });
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            fake_ip_filter: vec!["+filtered.test".to_owned()],
            nameserver: vec!["tls://1.1.1.1".to_owned()],
            ..RawDnsConfig::default()
        };
        let mut resolver = build_resolver(
            &raw,
            ResolverInjections {
                bootstrap: BootstrapResolver::new(vec![]),
                tls,
                cache: DnsCache::new(),
                system_hosts: None,
                endpoint_router: None,
            },
        )
        .expect("build");
        let policy = DnsPolicy::from_config(&raw).expect("policy");
        // The unfiltered name: the synthetic fake-ip answer, ZERO
        // seam calls (the empty chain would fail if reached).
        let plan = policy.chain_for("www.example.org", Qtype::A);
        let resp = resolver
            .resolve_entry(&plan, "www.example.org", Qtype::A)
            .expect("synthetic answer");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the fake-ip answer must not touch the transport seam"
        );
        let RecordData::A(ip) = resp.answers[0].data else {
            panic!("expected an A record");
        };
        assert_eq!(&ip.octets()[..2], &[198, 18], "the answer stays in range");
        // The filtered name: the real path reaches the recording seam
        // (the attempt recorded) and fails closed.
        let plan = policy.chain_for("api.filtered.test", Qtype::A);
        let err = resolver
            .resolve_entry(&plan, "api.filtered.test", Qtype::A)
            .expect_err("the recording fake fails closed");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
        assert!(
            calls.load(Ordering::SeqCst) >= 1,
            "the real-path attempt is recorded"
        );
        // The reverse lookup reads the TABLE only.
        assert_eq!(
            resolver.fake_reverse(IpAddr::V4(ip)).as_deref(),
            Some("www.example.org")
        );
    }

    // ===== the composition assembly =====

    #[test]
    fn assembly_reports_the_enable_gate() {
        // enable: true — the flag reports.
        let doc = ConfigDocument::parse("dns:\n  enable: true\n".to_owned()).expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert!(assembly.enabled);
        // The cleaning surface answers through the shared slot.
        assert_eq!(purge_dns_cache(&assembly.relay), 0);
        // enable: false — AUD-T2-04: гейт — SERVICE-гейт реле (НЕ
        // установка шва): слот жив (чистящие поверхности отвечают),
        // но резолвер НЕ консумируется — разобранный запрос получает
        // честный SERVFAIL-эхо + счётчик `disabled` (паритет
        // executor.go:238-246 → service.go:16-21 → relay.go:94-98).
        let doc = ConfigDocument::parse("dns:\n  enable: false\n".to_owned()).expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert!(!assembly.enabled);
        assert_eq!(purge_dns_cache(&assembly.relay), 0, "the slot stays alive");
        let query =
            aeris_dns::encode_query(0x1234, "example.com", aeris_dns::Qtype::A).expect("encode");
        let response = assembly
            .relay
            .accept_datagram(&query)
            .expect("the SERVFAIL echo");
        let parsed = aeris_dns::parse_response(&response).expect("parse");
        assert_eq!(parsed.rcode, 2, "the service is off");
        let counters = assembly.relay.counters();
        assert_eq!(counters.disabled, 1);
        assert_eq!(counters.relayed, 0, "the resolver never ran");
        // The absent section: the reference default (false — the Go
        // zero value) and no warnings.
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert!(!assembly.enabled);
        assert!(assembly.warnings.is_empty());
    }

    #[test]
    fn assembly_reports_deferral_warnings_deterministically() {
        // The sorted key order (the mapper discipline — dns_config).
        let doc = ConfigDocument::parse(
            "dns:\n  enable: true\n  prefer-h3: true\n  ipv6: true\n".to_owned(),
        )
        .expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert_eq!(
            assembly.warnings,
            vec![
                DnsWarning::KeyDeferred { key: "dns.ipv6" },
                DnsWarning::KeyDeferred {
                    key: "dns.prefer-h3"
                },
            ]
        );
        // Determinism: the same document assembles identically.
        let again = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert_eq!(assembly.warnings, again.warnings);
        assert_eq!(assembly.enabled, again.enabled);
    }

    #[test]
    fn assembly_reads_the_hijack_list_from_the_tun_section() {
        let doc = ConfigDocument::parse(
            "tun:\n  dns-hijack:\n    - any:53\n    - 203.0.113.2:5353\n".to_owned(),
        )
        .expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        // The "any:53" entry: the unspecified arm covers EVERY :53
        // destination (the configured port is ignored — the pin).
        assert!(
            assembly
                .hijack
                .covers("198.18.0.1".parse().expect("ip"), 53)
        );
        // The exact pair arm.
        assert!(
            assembly
                .hijack
                .covers("203.0.113.2".parse().expect("ip"), 5353)
        );
        // Neither arm: a non-:53 port on the exact address, and a
        // :5353 port elsewhere.
        assert!(
            !assembly
                .hijack
                .covers("203.0.113.2".parse().expect("ip"), 80)
        );
        assert!(
            !assembly
                .hijack
                .covers("198.18.0.1".parse().expect("ip"), 5353)
        );
        // The absent tun section: the reference default list (hijack
        // every :53 — aeris-tun config.rs:437; mihomo config.go:551).
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        let assembly = assemble_dns(&doc, injections(), &[]).expect("assemble");
        assert!(assembly.hijack.covers("1.2.3.4".parse().expect("ip"), 53));
        // A malformed entry refuses fail-closed (the value-free error).
        let doc =
            ConfigDocument::parse("tun:\n  dns-hijack:\n    - ':53'\n".to_owned()).expect("parse");
        let err = assemble_dns(&doc, injections(), &[]).expect_err("refuses fail-closed");
        assert!(matches!(err, DnsAssemblyError::Hijack(_)));
    }

    // ===== the separate cleaning =====

    #[test]
    fn separate_cleaning_wrappers_stay_independent() {
        // The two stores purge through SEPARATE calls: the cache purge
        // leaves the tabled binding alone; the table purge drops the
        // expired binding (the synthetic answers bypass the cache —
        // the cache count stays 0). The expiry needs the injected
        // short-TTL engine (the policy-built engine keeps the default
        // TTL — the fakeip.rs expired_binding_replaced precedent;
        // стадия 4, срез 12-14-ii: движок attach'ится к адаптеру
        // фабрики — мутабельная поверхность слота).
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            ..RawDnsConfig::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("build");
        let engine =
            FakeIpEngine::new("198.18.0.1/16", &[], Some(Duration::from_millis(1))).expect("range");
        adapter.set_fake_ip_engine(engine);
        // Allocate through the adapter (полный порядок: план политики
        // → fake-ip front).
        let resp = adapter
            .resolve("sep.test", Qtype::A)
            .expect("synthetic answer");
        let RecordData::A(ip) = resp.answers[0].data else {
            panic!("expected an A record");
        };
        let slot = DnsRelaySlot::new(adapter);
        std::thread::sleep(Duration::from_millis(5));
        // The cache purge leaves the (expired but still tabled)
        // binding alone.
        assert_eq!(purge_dns_cache(&slot), 0);
        // The table purge drops the expired binding.
        assert_eq!(purge_fake_ip_table(&slot), 1);
        assert_eq!(slot.fake_reverse(IpAddr::V4(ip)), None);
    }
}
