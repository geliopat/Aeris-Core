//! 11-2b — `dns_runtime`: the resolver factory + the production
//! `DnsModule` handle (этап 11, DNS-проводка; the 11-1b skeleton seam
//! [`DnsModule`](crate::core_root::DnsModule) filled in — the skeleton
//! stays for the tests that need an infallible module).
//!
//! # Shape
//!
//! [`build_resolver`] is the pure factory: [`RawDnsConfig`] mirror →
//! [`OrchestratedResolver`] (the D-54 injection point — the bootstrap
//! chain, the TLS provider and the cache ride
//! [`ResolverInjections`]; the factory NEVER builds them itself). The
//! wiring from the mirror:
//!
//! - [`DnsPolicy::from_config`] — the typed policy (endpoints, hosts,
//!   policy rules, fallback-filter);
//! - `with_fakeip` — the engine from `policy.fake_ip_engine()` (only
//!   under enhanced-mode fake-ip; the range/filter ride the mirror);
//! - `with_host_mapping` — AUD-T2-14 (DNS-03): таблица IP→домен
//!   при режимах НЕ `normal` (`fake-ip` И `redir-host`, паритет
//!   `NewEnhancer` enhancer.go:180-192): реальные ответы ПИШУТ
//!   имена, хост-фид читает ([`OrchestratedResolver::host_for`]);
//! - `with_fake_ip_ttl` — the mirror TTL (the policy layer clamps to
//!   the reference minimum);
//! - `with_dnssec` — the D-51 wiring: the YAML `dnssec:` key → the
//!   orchestrator gate (opt-in, default off — CONFIGURATION.md §5;
//!   THIS factory is the «YAML → оркестратор» production path the
//!   plan stage-11 contract tracks);
//! - `with_system_hosts` — the OS hosts file layer, gated by
//!   `policy.use_system_hosts` AND the injected layer (the caller
//!   makes the `DISABLE_SYSTEM_HOSTS` env decision via
//!   [`aeris_dns::system_hosts_enabled`] — the factory stays pure).
//!
//! [`OrchestratedDnsModule`] is the production lifecycle handle: it
//! holds the ready resolver and switches the state machine.
//!
//! # Evidence: the resolver is a synchronous service (no background
//! loop)
//!
//! `OrchestratedResolver` exposes NO spawn/thread/loop surface —
//! `resolve`/`resolve_entry`/`fake_reverse` are synchronous calls (the
//! crate API audit at 11-2b). The handle therefore carries NO thread
//! and NO OS effect: `start`/`stop` only switch the lifecycle states
//! (the [`SkeletonDnsModule`](crate::core_root::SkeletonDnsModule)
//! precedent — transient states ride implementations with asynchronous
//! boundaries; this one has none). The handle exists for the
//! independent-cycles contract (SPEC §4:43 — DNS carries its own
//! lifecycle) and as the attachment point for the 11-2c hijack
//! listener; query resolution rides the synchronous service surface
//! ([`OrchestratedDnsModule::resolver`]).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - The pipeline integration is slice 11-2c: the dns-hijack listener
//!   attachment, the Fake-IP table in the TUN metadata and the cache
//!   cleaning. The redir-host connection-metadata mapping закрыт
//!   AUD-T2-14 (таблица IP→домен выучена внутри крейта, хост-фид
//!   читает её). The hostname routing metadata is 11-3.
//! - The LAN-address probe for the hosts `lan` marker rides the
//!   composition slice (the mapper takes the injection —
//!   [`map_dns_config`](crate::dns_config::map_dns_config)).
//! - The `enable` gate decision (module installation) rides the
//!   composition (the mapper reports
//!   [`DnsMapping::enabled`](crate::dns_config::DnsMapping::enabled)).
//!
//! # Failure discipline
//!
//! - [`build_resolver`] errors are typed and value-free: the
//!   aeris-dns policy error class carries endpoint text (its crate
//!   owns that layer's diagnostics); the factory strips the values and
//!   keeps the variant-class identity (the mapper validates shapes
//!   upstream — reaching a policy rejection here is the defect class).
//! - The handle operations refuse per the [`DnsModule`] state
//!   contract (double start refuses; the stop on stopped is the
//!   idempotent no-op class). The handle is infallible otherwise —
//!   nothing OS-owned to fail (the honest surface).

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};

use aeris_dns::{
    BootstrapResolver, DnsCache, DnsMode, DnsPolicy, DnsResponse, FakeIpEngine, FallbackPolicy,
    HostMapping, HostsFile, OrchestratedResolver, PolicyError, Qtype, RawDnsConfig, Record,
    RecordData, ResolutionPlan, ResolverEndpoint, TlsConfigProvider,
};

use crate::core_root::{DnsModule, ModuleState};
use crate::dns_relay::{DnsRelay, DnsRelayCounters, RelayResolver};

// ---------------------------------------------------------------------------
// the injections (D-54)
// ---------------------------------------------------------------------------

/// The resolver runtime injections (D-54 — the factory consumes them,
/// never builds them): the bootstrap chain (plain DNS for the endpoint
/// hostnames — the three-layer model forbids the bootstrap cycle), the
/// TLS config provider (system roots in prod — the
/// `aeris resolve` command precedent) and the answer cache.
pub struct ResolverInjections {
    /// The bootstrap resolver (the `default-nameserver` layer as
    /// socket addresses — the composition parses the mirror list).
    pub bootstrap: BootstrapResolver,
    /// The TLS config provider for the encrypted endpoints.
    pub tls: TlsConfigProvider,
    /// The DNS answer cache.
    pub cache: DnsCache,
    /// The OS hosts file layer (`None` — the layer stays detached;
    /// the caller makes the `use-system-hosts` + `DISABLE_SYSTEM_HOSTS`
    /// gate decision via [`aeris_dns::system_hosts_enabled`]).
    pub system_hosts: Option<HostsFile>,
    /// The DNS endpoint-router seam (D13, срез 12-38b): grouped /
    /// rule-routed endpoints dial through it (`aeris-core::
    /// dns_endpoint_router` — прод-реализация); `None` — routed
    /// endpoints fail closed (the routing intent is never silently
    /// dropped to a direct dial).
    pub endpoint_router: Option<Arc<dyn aeris_dns::EndpointRouter>>,
}

// The manual Debug keeps the closure/provider surface out of the
// rendered form (the VpnStartInputs precedent).
impl std::fmt::Debug for ResolverInjections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolverInjections")
            .field("bootstrap", &"<the bootstrap chain>")
            .field("tls", &"<the TLS provider>")
            .field("cache", &self.cache.len())
            .field("system_hosts", &self.system_hosts.is_some())
            .field("endpoint_router", &self.endpoint_router.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// the errors
// ---------------------------------------------------------------------------

/// Factory failure — typed and value-free (the DIAGNOSTICS discipline:
/// the aeris-dns policy error class carries endpoint text; this
/// surface keeps the variant-class identity only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverBuildError {
    /// The policy layer rejected the raw config (the variant-class
    /// reason rides; the mapper validates shapes upstream — reaching
    /// here is the defect class).
    PolicyRejected {
        /// The static reason vocabulary (the rejected variant class).
        reason: &'static str,
    },
    /// The Fake-IP engine build failed (the range/filter defect —
    /// same value-free discipline).
    FakeIpRejected {
        /// The static reason vocabulary.
        reason: &'static str,
    },
}

impl std::fmt::Display for ResolverBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyRejected { reason } => write!(
                f,
                "dns resolver build: the policy layer rejected the raw config: {reason}"
            ),
            Self::FakeIpRejected { reason } => {
                write!(
                    f,
                    "dns resolver build: the fake-ip engine build failed: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for ResolverBuildError {}

/// The policy rejection → value-free reason mapping (the variant
/// class identity only — the endpoint/pattern/mode text stays inside
/// the aeris-dns layer that owns its diagnostics).
///
/// `pub(crate)` (AUD-T2-16): переиспользуется apply-валидацией
/// [`RuntimeHost::apply_config`](crate::runtime_host::RuntimeHost::apply_config)
/// — тот же беззначковый маппинг на BOTH-точках отказа политики.
pub(crate) fn policy_rejection(error: PolicyError) -> ResolverBuildError {
    let reason = match error {
        PolicyError::BadEndpoint(_) => "a resolver endpoint entry is malformed",
        PolicyError::BadDomainPattern(_) => "a nameserver-policy pattern is malformed",
        PolicyError::BadEnhancedMode(_) => "the enhanced-mode value is outside the reference set",
        PolicyError::BadFakeIpRange(_) => "the fake-ip-range value is not a valid IPv4 prefix",
        PolicyError::BadIpCidr(_) => "a fallback-filter.ipcidr entry is not a strict CIDR",
    };
    ResolverBuildError::PolicyRejected { reason }
}

/// The fake-ip engine rejection → value-free reason mapping (the
/// engine build rejects the range class today; the exhaustive arm
/// keeps the mapping honest if the class widens).
fn fake_ip_rejection(error: PolicyError) -> ResolverBuildError {
    match error {
        PolicyError::BadFakeIpRange(_) => ResolverBuildError::FakeIpRejected {
            reason: "the fake-ip range or a filter entry is malformed",
        },
        _ => ResolverBuildError::FakeIpRejected {
            reason: "the fake-ip engine build failed",
        },
    }
}

// ---------------------------------------------------------------------------
// the factory
// ---------------------------------------------------------------------------

/// Builds the orchestrated resolver from the [`RawDnsConfig`] mirror
/// over the injected runtime surfaces (D-54). Pure: no sockets, no OS
/// effects (the transports ride the resolver lazily). See the module
/// docs for the wiring list and the failure policy.
pub fn build_resolver(
    raw: &RawDnsConfig,
    injections: ResolverInjections,
) -> Result<OrchestratedResolver, ResolverBuildError> {
    build_parts(raw, injections).map(|(resolver, _)| resolver)
}

/// Builds the production relay adapter (стадия 4, срез 12-14-i —
/// «территория dns_runtime-фабрики», задекларированная граница
/// `dns_relay.rs:40-43`): тот же конвейер, что [`build_resolver`],
/// но политика НЕ выбрасывается — [`PolicyRelayResolver`] держит
/// [`DnsPolicy`] рядом с резолвером (план на каждый запрос —
/// `chain_for`).
pub fn build_relay_resolver(
    raw: &RawDnsConfig,
    injections: ResolverInjections,
) -> Result<PolicyRelayResolver, ResolverBuildError> {
    let (resolver, policy) = build_parts(raw, injections)?;
    Ok(PolicyRelayResolver::new(resolver, policy))
}

/// The shared build (резолвер + политика — оба потребителя:
/// [`build_resolver`] берёт резолвер, [`build_relay_resolver`] —
/// пару; конвейер НЕ дублируется).
fn build_parts(
    raw: &RawDnsConfig,
    injections: ResolverInjections,
) -> Result<(OrchestratedResolver, DnsPolicy), ResolverBuildError> {
    let policy = DnsPolicy::from_config(raw).map_err(policy_rejection)?;
    let ResolverInjections {
        bootstrap,
        tls,
        cache,
        system_hosts,
        endpoint_router,
    } = injections;
    // AUD-T2-23 (D13 parity): ТОТ ЖЕ роутер-шов едет в бутстрап-
    // цепь — group-routed записи `default-nameserver` (`#GROUP`)
    // диалятся через него; БЕЗ шва они fail closed (намеренность
    // маршрута НИКОГДА не отбрасывается в прямой диал). Слот — тот
    // же `Arc`-экземпляр, что взводится позже (хот-своп переживает).
    let bootstrap = match &endpoint_router {
        Some(router) => bootstrap.with_endpoint_router(Arc::clone(router)),
        None => bootstrap,
    };
    let mut resolver = OrchestratedResolver::new(bootstrap, tls, cache)
        // The mirror TTL (the policy layer clamped to the reference
        // minimum; the orchestrator re-clamps — harmless).
        .with_fake_ip_ttl(policy.fake_ip_ttl)
        // The D-51 wiring: the YAML `dnssec:` key → the orchestrator
        // gate (the «YAML → оркестратор» production path).
        .with_dnssec(raw.dnssec);
    // The D13 router seam (срез 12-38b): grouped/rule-routed
    // endpoints dial through it; без шва они fail-closed.
    if let Some(router) = endpoint_router {
        resolver = resolver.with_endpoint_router(router);
    }
    // The Fake-IP front (only under enhanced-mode fake-ip — the
    // policy layer decides).
    if let Some(engine) = policy.fake_ip_engine().map_err(fake_ip_rejection)? {
        resolver = resolver.with_fakeip(engine);
    }
    // AUD-T2-14 (DNS-03 паритет `NewEnhancer` — enhancer.go:180-192):
    // таблица IP→домен создаётся при режиме НЕ `normal` (И
    // `fake-ip`, И `redir-host`); в `normal` таблицы нет (выучать
    // нечего — IP-поток имени не восстанавливает).
    if policy.enhanced_mode != DnsMode::Normal {
        resolver = resolver.with_host_mapping();
    }
    // The OS hosts file layer (the use-system-hosts gate AND the
    // injected layer — the caller owns the env decision).
    if policy.use_system_hosts
        && let Some(hosts) = system_hosts
    {
        resolver = resolver.with_system_hosts(hosts);
    }
    Ok((resolver, policy))
}

// ---------------------------------------------------------------------------
// the production relay adapter (стадия 4, срез 12-14-i)
// ---------------------------------------------------------------------------

/// The production [`RelayResolver`] adapter (граница
/// `dns_relay.rs:40-43` — «прод-адаптер — территория
/// dns_runtime-фабрики»): [`OrchestratedResolver`] + [`DnsPolicy`].
/// Each query rides the full reference order: план из политики
/// (`chain_for` — hosts → policy rules → nameserver → fallback) →
/// полная входная точка резолвера (`resolve_entry` — hosts →
/// fake-ip → реальная нога).
pub struct PolicyRelayResolver {
    resolver: OrchestratedResolver,
    policy: DnsPolicy,
}

impl PolicyRelayResolver {
    /// A fresh adapter over the built pair (фабрика
    /// [`build_relay_resolver`] — конвейер тот же, что у
    /// [`build_resolver`]).
    #[must_use]
    pub fn new(resolver: OrchestratedResolver, policy: DnsPolicy) -> Self {
        Self { resolver, policy }
    }

    /// The resolver surface (диагностика/будущие потребители —
    /// например, PTR-шов 12-14-iii читает `fake_reverse` отсюда).
    #[must_use]
    pub fn resolver(&mut self) -> &mut OrchestratedResolver {
        &mut self.resolver
    }

    /// The fake-IP reverse read (стадия 4, срез 12-14-ii — хост-фид
    /// живого объёма читает таблицу ЕДИНСТВЕННОГО резолвера через
    /// слот [`DnsRelaySlot`]; вне fake-ip-режима таблица отсутствует —
    /// `None` (контракт [`OrchestratedResolver::fake_reverse`])).
    #[must_use]
    pub fn fake_reverse(&self, ip: IpAddr) -> Option<String> {
        self.resolver.fake_reverse(ip)
    }

    /// AUD-T2-14 (DNS-03): чтение имени по IP для хост-фида —
    /// делегат [`OrchestratedResolver::host_for`] (паритет
    /// `FindHostByIP`: fake-таблица → выученная таблица реальных
    /// IP→домен).
    #[must_use]
    pub fn host_for(&mut self, ip: IpAddr) -> Option<String> {
        self.resolver.host_for(ip)
    }

    /// AUD-T2-14: перенос ЖИВОЙ таблицы IP→домен (recovery-ребинд —
    /// паритет `PatchFrom` enhancer.go:138-141: таблица НЕ теряется
    /// при пересборке пары).
    pub fn set_host_mapping(&mut self, mapping: HostMapping) {
        self.resolver.set_host_mapping(mapping);
    }

    /// The fake-ip engine attach (стадия 4, срез 12-14-ii —
    /// поверхность слота: замена движка без консюма; тестовая/
    /// диагностическая — короткая TTL-политика).
    pub fn set_fake_ip_engine(&mut self, engine: FakeIpEngine) {
        self.resolver.set_fakeip(engine);
    }
}

/// Hosts domain→domain depth guard (срез 12-32): циклы отсекает
/// маппер (детект по цепочкам — dns_config), страж — защита от
/// повреждённой сборки зеркала в рантайме. 16 — с запасом над
/// разумными цепочками; превышение — честный отказ.
const MAX_HOSTS_DOMAIN_DEPTH: usize = 16;

/// CNAME TTL на швах domain→domain (паритет `handleCName`
/// `dns/middleware.go:35` — Ttl: 10). DNS-3 (срез 12-43 — исправление
/// устаревшего комментария): прежняя пометка «A/AAAA-синтетика
/// hosts-слоя оставляет свой ttl=0 — задокументированная
/// дивергенция» УСТАРЕЛА — конвенция ttl=0 ОТМЕНЕНА D-64 п.5
/// (DECISIONS.md), TTL hosts-ответов = 10 (PARITY §4;
/// `synthetic_hosts` цитирует то же решение); `ttl: 0` в крейтах
/// остался только в тест-фикстурах.
const HOSTS_DOMAIN_CNAME_TTL: u32 = 10;

impl RelayResolver for PolicyRelayResolver {
    fn resolve(&mut self, name: &str, qtype: Qtype) -> Result<DnsResponse, String> {
        // План на имя — политика решает слой (hosts/policy/
        // nameserver/fallback); резолвер исполняет полный порядок.
        // Ошибка — отрисованный текст (контракт шва: НИКОГДА
        // значения входного запроса beyond the name).
        //
        // срез 12-32 (hosts паритет): план `HostsDomain(target)` —
        // CNAME-размотка по образцу эталона (`dns/middleware.go`
        // handleCName): имя цели резолвится СНОВА политиками+
        // резолвером (полный порядок, включая fake-ip-фронт —
        // эталонная цепочка middleware), а оригинальному имени
        // ПРЕПОДНИКАЕТСЯ CNAME-запись на цель. Циклы исключены
        // маппером; страж глубины — защита от повреждённой
        // сборки. Multi-IP план едет целиком (фильтр по семейству
        // — внутри оркестратора).
        //
        // AUD-T2-25 (паритет handleCName — middleware.go:84-85 +
        // :33-38): CNAME-запрос на доменную hosts-запись —
        // эталон отвечает НЕМЕДЛЕННО CNAME→цель (ОДИН уровень:
        // `Search(..., isDomain=true)` возвращает найденную
        // доменную запись), НЕ резолвя цель; CNAME на IP-запись и
        // не-IP qtype приходят уже отфильтрованными политикой
        // (гейт `chain_for` — pass-through в цепь).
        let mut plan = self.policy.chain_for(name, qtype);
        let mut prefix: Vec<Record> = Vec::new();
        let mut current = name.to_owned();
        let mut depth = 0usize;
        if qtype == Qtype::Cname
            && let ResolutionPlan::HostsDomain(target) = &plan
        {
            prefix.push(Record {
                name: current.clone(),
                qtype: Qtype::Cname,
                ttl: HOSTS_DOMAIN_CNAME_TTL,
                data: RecordData::Cname(target.clone()),
            });
            return Ok(DnsResponse {
                id: 0,
                rcode: 0,
                truncated: false,
                answers: prefix,
            });
        }
        while let ResolutionPlan::HostsDomain(target) = &plan {
            depth += 1;
            if depth > MAX_HOSTS_DOMAIN_DEPTH {
                return Err(
                    "dns runtime: hosts domain mapping chain exceeds the depth guard".to_owned(),
                );
            }
            prefix.push(Record {
                name: current.clone(),
                qtype: Qtype::Cname,
                ttl: HOSTS_DOMAIN_CNAME_TTL,
                data: RecordData::Cname(target.clone()),
            });
            current = target.clone();
            plan = self.policy.chain_for(&current, qtype);
        }
        let mut response = self
            .resolver
            .resolve_entry(&plan, &current, qtype)
            .map_err(|error| error.to_string())?;
        if !prefix.is_empty() {
            response.answers.splice(0..0, prefix);
        }
        Ok(response)
    }
}

// ---------------------------------------------------------------------------
// DIRECT-target resolver (срез 12-43d DNS-1 — паритет
// `DirectHostResolver`)
// ---------------------------------------------------------------------------

/// Прод-адаптер шва резолва DIRECT-цели (срез 12-43d DNS-1 — паритет
/// mihomo `hub/executor/executor.go:296-300` +
/// `adapter/outbound/direct.go:70-71`): [`OrchestratedResolver`] над
/// ВЫБРАННОЙ цепочкой эндпоинтов.
///
/// Выбор цепочки (ловушка паритета: `Resolver.Invalid()` = «пригоден»
/// — `dns/resolver.go:386-391`): НЕпустой `direct_nameserver` —
/// выделенная цепочка; ПУСТОЙ — основная `nameserver`
/// (executor.go:296-300: невалидный (пустой) direct-резолвер →
/// основной).
///
/// `dns.direct-nameserver-follow-policy` — КОНСУМИРУЕТСЯ (паритет
/// `dns/resolver.go:624-634`): при `true` + непустом
/// `direct-nameserver` direct-резолвер FOLLOW-ит nameserver-policy
/// (домен под правило резолвится эндпоинтами правила — ТОТ ЖЕ
/// трие-поиск, что и [`DnsPolicy::chain_for`]); промах правила →
/// выделенная цепь; fallback-слоя НЕТ (у DirectResolver эталона его
/// нет). `false` (дефолт — «не следует», config.yaml:345) →
/// выделенная цепь БЕЗ policy-слоя. ПУСТОЙ `direct-nameserver`
/// (эталонный DirectResolver не существует) → ОСНОВНОЙ резолвер
/// ЦЕЛИКОМ (AUD-T2-21 — executor.go:296-300:
/// `DirectHostResolver = r.Resolver`: правила nameserver-policy +
/// fallback-слой — [`DnsPolicy::main_plan_for`]).
pub struct PolicyDirectResolver {
    /// Резолвер под замком (требование `Sync` шва; живой объём
    /// однопоточен — замок инструмент заимствования, прецедент
    /// [`DnsRelaySlot`]-дисциплины).
    resolver: Mutex<OrchestratedResolver>,
    /// Выбранная цепочка эндпоинтов (решение — на ФАБРИКЕ, на резолв
    /// не пересчитывается).
    endpoints: Vec<ResolverEndpoint>,
    /// Политика для follow-policy-трие-поиска (follow-policy —
    /// [`Self::direct_plan_for`]).
    policy: DnsPolicy,
    /// `direct-nameserver-follow-policy` (парсинг — `dns_config`).
    follow_policy: bool,
    /// `direct-nameserver` НЕпуст (условие действия follow-policy —
    /// эталонный DirectResolver существует лишь при непустом
    /// `DirectServer`, resolver.go:624).
    dedicated: bool,
}

/// Выбор DIRECT-цепочки (чистая функция — паритет
/// executor.go:296-300): непустой `direct_nameserver` → выделенная;
/// пустой → основная `nameserver`.
fn chosen_direct_endpoints(policy: &DnsPolicy) -> Vec<ResolverEndpoint> {
    if policy.direct_nameserver.is_empty() {
        policy.nameserver.clone()
    } else {
        policy.direct_nameserver.clone()
    }
}

/// Фабрика прод-адаптера (территория фабрики — прецедент
/// [`build_relay_resolver`]): конвейер тот же, что у [`build_resolver`];
/// политика едет в резолвер TWO ways — выбор цепочки
/// ([`chosen_direct_endpoints`]) + follow-policy-трие
/// ([`PolicyDirectResolver::direct_plan_for`], паритет
/// resolver.go:631-633).
///
/// # Errors
/// [`ResolverBuildError`] — отказ политика/сборки (тот же класс, что у
/// соседних фабрик; значения профиля в текст НЕ попадают).
pub fn build_direct_resolver(
    raw: &RawDnsConfig,
    injections: ResolverInjections,
) -> Result<PolicyDirectResolver, ResolverBuildError> {
    let (resolver, policy) = build_parts(raw, injections)?;
    Ok(PolicyDirectResolver {
        resolver: Mutex::new(resolver),
        endpoints: chosen_direct_endpoints(&policy),
        dedicated: !policy.direct_nameserver.is_empty(),
        follow_policy: raw.direct_nameserver_follow_policy,
        policy,
    })
}

impl PolicyDirectResolver {
    /// Выбранная цепочка (диагностика/тесты — форма выбора, БЕЗ
    /// сетевых эффектов).
    #[must_use]
    pub fn endpoints(&self) -> &[ResolverEndpoint] {
        &self.endpoints
    }

    /// План для одного имени (чистая функция — БЕЗ сетевых эффектов).
    ///
    /// ВЫДЕЛЕННАЯ цепь (`direct-nameserver` непуст): follow-policy
    /// (паритет `DirectResolver.policy = r.policy` @
    /// resolver.go:631-633): `true` → трие-поиск NAMESERVER-POLICY
    /// ([`DnsPolicy::rule_endpoints_for`] — ТОТ ЖЕ матчер, что и
    /// [`DnsPolicy::chain_for`]); промах → выделенная цепь.
    /// `false` → выбранная цепь (эталонный дефолт «не следует» —
    /// config.yaml:345). Fallback-слоя НЕТ (у эталонного
    /// DirectResolver его нет — resolver.go:624-634).
    ///
    /// БЕЗ выделенной цепи (AUD-T2-21 — паритет `executor.go:296-
    /// 300`: `DirectHostResolver = r.Resolver`): ОСНОВНОЙ резолвер
    /// ЦЕЛИКОМ — [`DnsPolicy::main_plan_for`] (правила
    /// nameserver-policy + fallback-слой), НЕ только main-цепь.
    /// hosts-слой — НЕ здесь (эталонный direct-путь резолвит
    /// ЧЕРЕЗ сам Resolver: `direct.go:70-71` → `ipExchange`;
    /// hosts — middleware серверного слоя).
    #[must_use]
    pub fn direct_plan_for(&self, name: &str) -> ResolutionPlan {
        if self.dedicated {
            let endpoints = if self.follow_policy {
                self.policy
                    .rule_endpoints_for(name)
                    .unwrap_or_else(|| self.endpoints.clone())
            } else {
                self.endpoints.clone()
            };
            ResolutionPlan::Chain(endpoints, Vec::new(), FallbackPolicy::Never)
        } else {
            self.policy.main_plan_for(name)
        }
    }
}

impl crate::dns_pipeline::DirectTargetResolver for PolicyDirectResolver {
    fn resolve_direct(&self, host: &str) -> io::Result<IpAddr> {
        let mut guard = self
            .resolver
            .lock()
            .map_err(|_| io::Error::other("the direct resolver lock is poisoned"))?;
        // IP-литерал — без сети (семантика ноги: адрес уже есть).
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let plan = self.direct_plan_for(host);
        // A — прежде (предпочитаемое семейство датаграммы TUN); при
        // NODATA — AAAA (документированная аппроксимация: эталон
        // резолвит ПРЕДПОЧТЕННОЕ семейство соединения).
        for qtype in [Qtype::A, Qtype::Aaaa] {
            let Ok(response) = guard.resolve(&plan, host, qtype) else {
                continue;
            };
            if let Some(ip) = response
                .answers
                .iter()
                .filter_map(|record| match (&record.data, qtype) {
                    (RecordData::A(v4), Qtype::A) => Some(IpAddr::V4(*v4)),
                    (RecordData::Aaaa(v6), Qtype::Aaaa) => Some(IpAddr::V6(*v6)),
                    _ => None,
                })
                .next()
            {
                return Ok(ip);
            }
        }
        Err(io::Error::other("the direct resolver answered no address"))
    }
}

// ---------------------------------------------------------------------------
// NODE-endpoint resolver (M-15б-2a, срез 15 — паритет
// `ProxyServerHostResolver`)
// ---------------------------------------------------------------------------

/// Шов резолва нод-эндпоинтов (M-15б-2a): сайты, превращающие хост
/// СЕРВЕРА ноды в адрес, вызывают его (проводка 2а — `carrier_dialer`
/// и `wg_leg` пере-резолв; шов-замыкание в aeris-connect (vless-
/// семейство) — M-15б-2b).
///
/// IPv4-приоритет — прецедент ног 12-17-i (`resolve_peer_ip` /
/// `resolve_refresh_target`); выбор семейства с параметром —
/// поверхность M-15б-2b.
pub trait NodeResolver: Send + Sync {
    /// Адрес нод-эндпоинта (хост + порт).
    fn resolve_node_addr(&self, host: &str, port: u16) -> io::Result<SocketAddr>;
    /// Полный список адресов хоста (M-15б-2б — поверхность шва
    /// vless-семейства: выбор семейства/гонка — на стороне вызывающего).
    /// Дефолт — обёртка одиночного адреса (для имплементаторов с
    /// детерминированной одиночной семантикой); [`PolicyProxyResolver`]
    /// оверрайдит честным списком (hosts → A + AAAA — слияние ОБЕИХ
    /// семей, AUD-T2-24).
    fn resolve_node_addrs(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.resolve_node_addr(host, port).map(|addr| vec![addr])
    }
}

/// Лимит раскрутки hosts domain→domain (честный отказ на циклы —
/// договорная граница шва, не тихий no-op).
const HOSTS_UNWIND_LIMIT: usize = 8;

/// Системный путь (ПОЛНЫЙ список; паритет resolver.go:165-174:
/// резолвер непригоден → литерал → SYSTEM). Блокирующий std IO —
/// легален только на потоке вызывающей стороны (прецедент
/// `carrier_dialer::resolve_peer_ip`).
fn system_node_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "the node endpoint host resolved to nothing",
        ));
    }
    Ok(addrs)
}

/// Прод-адаптер нодного резолвера (M-15б-2a — паритет
/// mihomo `hub/executor/executor.go:290-294` + `dns/resolver.go:
/// 614-622`): [`OrchestratedResolver`] над ВЫБРАННОЙ цепочкой.
///
/// Выбор цепочки (ловушка паритета: `Resolver.Invalid()` = «пригоден»
/// — dns/resolver.go:386-391):
/// - непустой `proxy-server-nameserver` — ВЫДЕЛЕННАЯ цепь (эталонный
///   `ProxyResolver`: свой кэш + свой полиси-трие из
///   `proxy-server-nameserver-policy`; БЕЗ fallback-слоя —
///   resolver.go:614-622);
/// - ПУСТОЙ — главная политика (`r.Resolver`-паритет: hosts → правила
///   → nameserver → fallback).
///
/// Сенинал-дисциплина: синтезированная прокси-политика строится с
/// `respect_rules = false` — эталонный вызов `parseNameServer/Policy`
/// передаёт `respectRules=FALSE` (config.go:1453/1457): сенинал RULES
/// на прокси-эндпоинты НЕ штампуется (долг M-15б-1 закрыт здесь).
///
/// Дом-приближение (документировано): пустая выбранная цепь (главная
/// политика без эндпоинтов) = «непригодный» резолвер эталона →
/// системный путь (resolver.go:160-174), не отказ.
pub struct PolicyProxyResolver {
    /// Резолвер под замком (требование `Sync` шва; живой объём
    /// однопоточен — замок инструмент заимствования, прецедент
    /// [`PolicyDirectResolver`]-дисциплины).
    resolver: Mutex<OrchestratedResolver>,
    /// Главная политика (фолбэк-выбор — паритет `r.Resolver`).
    main_policy: DnsPolicy,
    /// Выделенная прокси-политика (`None` — пустой
    /// `proxy-server-nameserver`).
    proxy_policy: Option<DnsPolicy>,
}

/// Фабрика прод-адаптера (территория фабрики — прецедент
/// [`build_direct_resolver`]): конвейер тот же; полиси-слой — ДВА
/// (главная + синтезированная прокси-политика).
///
/// # Errors
/// [`ResolverBuildError`] — отказ политика/сборки (тот же класс, что у
/// соседних фабрик; значения профиля в текст НЕ попадают).
pub fn build_proxy_resolver(
    raw: &RawDnsConfig,
    injections: ResolverInjections,
) -> Result<PolicyProxyResolver, ResolverBuildError> {
    let (resolver, main_policy) = build_parts(raw, injections)?;
    let proxy_policy = if raw.proxy_server_nameserver.is_empty() {
        // Пустой список — паритет executor.go:290-294: фолбэк на
        // главную политику (выделенной цепи нет).
        None
    } else {
        // Синтез: прокси-список → nameserver, прокси-пары → правила
        // (та же грамматика срезов 14/15-б-1 — `DnsPolicy::from_config`
        // валидирует); fallback ПУСТ (паритет resolver.go:614-622 —
        // у ProxyResolver fallback-слоя нет); сенинал-дисциплина —
        // `respect_rules = false` (config.go:1453/1457).
        let mut proxy_raw = raw.clone();
        proxy_raw.nameserver = raw.proxy_server_nameserver.clone();
        proxy_raw.policy_pairs = raw.proxy_server_policy_pairs.clone();
        proxy_raw.fallback = Vec::new();
        proxy_raw.respect_rules = false;
        Some(DnsPolicy::from_config(&proxy_raw).map_err(policy_rejection)?)
    };
    Ok(PolicyProxyResolver {
        resolver: Mutex::new(resolver),
        main_policy,
        proxy_policy,
    })
}

impl PolicyProxyResolver {
    /// Выделенная цепь (диагностика/тесты — форма выбора, БЕЗ
    /// сетевых эффектов): `None` — главная политика (фолбэк-выбор).
    #[must_use]
    pub fn dedicated_endpoints(&self) -> Option<&[ResolverEndpoint]> {
        self.proxy_policy
            .as_ref()
            .map(|policy| policy.nameserver.as_slice())
    }

    /// План для одного имени (чистая функция — выбор политики +
    /// `chain_for`: hosts → правила → цепь → fallback). QTYPE —
    /// [`Qtype::A`]: выбор предназначен резолву адресов НОД
    /// ([`NodeResolver`], семантика A/AAAA — эталонный node
    /// resolver работает адресами, не qtype-матрицей; AUD-T2-25
    /// гейт `chain_for` при A/AAAA не ограничивает hosts-слой).
    #[must_use]
    pub fn plan_for(&self, name: &str) -> ResolutionPlan {
        let policy = self.proxy_policy.as_ref().unwrap_or(&self.main_policy);
        policy.chain_for(name, Qtype::A)
    }
}

impl NodeResolver for PolicyProxyResolver {
    fn resolve_node_addr(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        // Полный список + IPv4-приоритет (прецедент ног 12-17-i) — DRY:
        // единственный источник истины — [`Self::resolve_node_addrs`].
        let addrs = self.resolve_node_addrs(host, port)?;
        addrs
            .iter()
            .find(|addr| addr.is_ipv4())
            .copied()
            .or_else(|| addrs.first().copied())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "the node endpoint host resolved to nothing",
                )
            })
    }

    fn resolve_node_addrs(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        // Литерал — без сети (паритет resolver.go:169-172).
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let mut guard = self
            .resolver
            .lock()
            .map_err(|_| io::Error::other("the node resolver lock is poisoned"))?;
        // hosts-слой ПЕРВЫМ (паритет resolver.go:156-158 —
        // `DefaultHosts.Search` до резолвера): IP-значения — ответ
        // ЦЕЛИКОМ (полный список); domain→domain — раскрутка (лимит
        // хопов — честный отказ на циклы).
        let mut name = host.to_owned();
        let mut hops = 0usize;
        let plan = loop {
            match self.plan_for(&name) {
                ResolutionPlan::Hosts(ips) => {
                    if ips.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "the node resolver: the hosts entry carried no address",
                        ));
                    }
                    return Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
                }
                ResolutionPlan::HostsDomain(target) => {
                    hops += 1;
                    if hops > HOSTS_UNWIND_LIMIT {
                        return Err(io::Error::other(
                            "the node resolver: the hosts unwinding loop exceeded the limit",
                        ));
                    }
                    name = target;
                }
                plan => break plan,
            }
        };
        // Пустая цепь — системный путь (паритет resolver.go:160-174:
        // резолвер непригоден → SYSTEM; дом-приближение — доке
        // [`PolicyProxyResolver`]).
        if let ResolutionPlan::Chain(endpoints, fallback, _) = &plan
            && endpoints.is_empty()
            && fallback.is_empty()
        {
            return system_node_addrs(&name, port);
        }
        // A + AAAA — ОБЕ семьи, списки ОБЪЕДИНЯЮТСЯ (паритет
        // `LookupIP`, resolver.go:77-108: A и AAAA запрашиваются,
        // A-список — прежде, AAAA-хвост; ранний возврат на успехе A
        // терял AAAA — dual-stack имя в IPv6-приоритете вызывающего
        // давало NotFound при существующем AAAA (AUD-T2-24); выбор
        // семейства — НА стороне вызывающего, M-15б-2б). Timeout-
        // гонка эталона (ipv6Timeout) — ОТЛОЖЕНА (D12 Q5: ключ
        // парсится, применение — с предупреждением): последовательный
        // запрос обеих семей.
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for qtype in [Qtype::A, Qtype::Aaaa] {
            let Ok(response) = guard.resolve(&plan, &name, qtype) else {
                continue;
            };
            addrs.extend(response.answers.iter().filter_map(|record| {
                match (&record.data, qtype) {
                    (RecordData::A(v4), Qtype::A) => Some(SocketAddr::new(IpAddr::V4(*v4), port)),
                    (RecordData::Aaaa(v6), Qtype::Aaaa) => {
                        Some(SocketAddr::new(IpAddr::V6(*v6), port))
                    }
                    _ => None,
                }
            }));
        }
        if addrs.is_empty() {
            return Err(io::Error::other("the node resolver answered no address"));
        }
        Ok(addrs)
    }
}

// ---------------------------------------------------------------------------
// the relay slot (стадия 4, срез 12-14-ii — живой объём)
// ---------------------------------------------------------------------------

/// The shared relay handle (срез 12-14-ii): a CLONEABLE handle over
/// the ONE resolver instance of the live volume — [`DnsRelay`]
/// (реле-машина 12-10-ii) над [`PolicyRelayResolver`] (прод-адаптер
/// фабрики), под замком.
///
/// # Why shared (решение оркестратора 12-14-ii)
///
/// Таблица fake-IP ДОЛЖНА быть единой: реле аллоцирует адрес
/// (режим fake-ip), хост-фид пайплайна восстанавливает имя по нему —
/// два экземпляра резолвера развели бы таблицы, и домен потерялся
/// бы тихонько (скрытая регрессия — AGENTS §2). Слот — единственный
/// владелец; хост-фид и реле читают ОДИН инстанс последовательно.
///
/// # Concurrency discipline
///
/// Замок — инструмент правил заимствования, НЕ гонка: живой объём
/// однопоточен (pump-грид сессии), вложенных блокировок нет
/// (каждый метод берёт и отпускает). [`DnsRelaySlot::clone`] —
/// клон ОБЩЕГО владельца (Arc), не второй машины.
#[derive(Clone)]
pub struct DnsRelaySlot {
    inner: Arc<Mutex<DnsRelay<PolicyRelayResolver>>>,
}

impl DnsRelaySlot {
    /// A fresh slot over the built adapter (фабрика
    /// [`build_relay_resolver`] — тот же конвейер, что
    /// [`build_resolver`]), `dns.enable: true` (обслуживание
    /// включено).
    #[must_use]
    pub fn new(adapter: PolicyRelayResolver) -> Self {
        Self::new_with_service(adapter, true)
    }

    /// A fresh slot с SERVICE-гейтом `dns.enable` (AUD-T2-04 —
    /// паритет `executor.go:238-246` + `service.go:16-21` +
    /// `relay.go:94-98`): `enabled: false` — шов/классификация
    /// живы (реле ставится безусловно), но резолвер НЕ
    /// консумируется — разобранные запросы получают честный
    /// `ServerFailure`-эхо (делегат [`DnsRelay::new_disabled`]).
    #[must_use]
    pub fn new_with_service(adapter: PolicyRelayResolver, enabled: bool) -> Self {
        Self {
            inner: Arc::new(Mutex::new(if enabled {
                DnsRelay::new(adapter)
            } else {
                DnsRelay::new_disabled(adapter)
            })),
        }
    }

    /// One UDP datagram through the relay (делегат
    /// [`DnsRelay::accept_datagram`] — паритет `relayDnsPacket`;
    /// `None` — честный дроп, счётчики машины атрибутируют).
    pub fn accept_datagram(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .accept_datagram(bytes)
    }

    /// AUD-Q11-a: один TCP-стрим через реле (делегат
    /// [`DnsRelay::serve_tcp`] — внешний слушатель `dns.listen`
    /// консумирует ту же машину поколения; длина-префикс + цикл
    /// сообщений до EOF — грамматика [`crate::dns_relay::TcpFraming`]).
    pub fn serve_tcp<R: std::io::Read, W: std::io::Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), crate::dns_relay::DnsRelayError> {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .serve_tcp(reader, writer)
    }

    /// The fake-IP reverse read (хост-фид живого объёма — ЕДИНСТВЕННАЯ
    /// таблица; делегат [`PolicyRelayResolver::fake_reverse`]).
    #[must_use]
    pub fn fake_reverse(&self, ip: IpAddr) -> Option<String> {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .fake_reverse(ip)
    }

    /// AUD-T2-14 (DNS-03): чтение имени по IP для хост-фида —
    /// делегат [`PolicyRelayResolver::host_for`] (паритет
    /// `FindHostByIP`: fake-таблица → выученная таблица реальных
    /// IP→домен; хост-фид пайплайна — потребитель).
    pub fn host_for(&self, ip: IpAddr) -> Option<String> {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .host_for(ip)
    }

    /// The counters snapshot (честная атрибуция — отчёт драйвера;
    /// клон, машина не блокируется дольше снимка).
    #[must_use]
    pub fn counters(&self) -> DnsRelayCounters {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .counters()
            .clone()
    }

    /// Purge expired answer-cache entries (делегат
    /// [`crate::dns_pipeline::purge_dns_cache`] — отдельная
    /// очистка 11-2c; каденция — на вызывающей стороне).
    pub fn purge_cache(&self) -> usize {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .resolver()
            .purge_expired_cache()
    }

    /// Purge expired fake-ip bindings (делегат
    /// [`crate::dns_pipeline::purge_fake_ip_table`] — зеркало
    /// [`Self::purge_cache`]: раздельные хранилища, раздельные
    /// вызовы).
    pub fn purge_fake_ips(&self) -> usize {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .resolver()
            .purge_expired_fake_ips()
    }

    /// AUD-T2-22 (DNS-04 «независимая очистка» + паритет флеш-
    /// эндпоинтов эталона — `hub/route/cache.go:11-30`): ПОЛНЫЙ
    /// флеш кэша ответов (зеркало [`Self::purge_cache`] — та чистит
    /// ТОЛЬКО истёкшее; паритет `/dns/flush`).
    pub fn flush_cache(&self) -> usize {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .resolver()
            .flush_cache()
    }

    /// AUD-T2-22: ПОЛНЫЙ флеш таблицы fake-IP (зеркало
    /// [`Self::purge_fake_ips`] — паритет `/fakeip/flush`).
    pub fn flush_fake_ips(&self) -> usize {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .resolver()
            .flush_fake_ips()
    }

    /// AUD-T2-15 (`dns restart` — ReCreate-паритет `executor.go:283-
    /// 304`): ЗАМЕНА машины под замком слота — ВСЕ клоны слота видят
    /// новую машину (кэш/таблицы/счётчики свежие; ЕДИНСТВЕННЫЙ
    /// владелец сохранён — дисциплина 12-14-ii: клон слота — Arc, не
    /// вторая машина). Замок последовательный (дисциплина слота:
    /// «взял-отпустил»); ПЕРЕСБОРКА едет ВНЕ замка (pump-грид сессии
    /// не блокируется) — под замком только своп.
    pub fn replace_machine(&self, relay: DnsRelay<PolicyRelayResolver>) {
        *self.inner.lock().expect("the dns relay slot lock") = relay;
    }

    /// The fake-ip engine attach (делегат
    /// [`PolicyRelayResolver::set_fake_ip_engine`] — тестовая/
    /// диагностическая поверхность: короткая TTL-политика).
    pub fn set_fake_ip_engine(&self, engine: FakeIpEngine) {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .set_fake_ip_engine(engine);
    }

    /// The adapter replacement KEEPING the counters (этап 12, срез
    /// 12-15 — recovery-ребинд: фабрика пересобирает пару над
    /// CONFIGURED-зеркалом, слот подменяет носитель; счётчики
    /// честной атрибуции непрерывны — делегат
    /// [`DnsRelay::replace_resolver`]).
    pub fn replace_adapter(&self, adapter: PolicyRelayResolver) {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .replace_resolver(adapter);
    }

    /// The retention snapshot (этап 12, срез 12-15): клон живого
    /// fake-IP движка + клон кэша ответов + клон выученной таблицы
    /// IP→домен (AUD-T2-14 — паритет `PatchFrom` enhancer.go:138-
    /// 141: таблица переносится через пересборку) — поверхности
    /// 11-5 (пины :573-577: сетевое событие НЕ трогает ни таблицу
    /// соответствий, ни кэш, ни выученные имена); recovery-ребинд
    /// переносит их через пересборку фабрики (иначе таблица бы
    /// разошлась — докс слота «Why shared» :325-331).
    #[must_use]
    pub fn retention_snapshot(&self) -> (Option<FakeIpEngine>, DnsCache, Option<HostMapping>) {
        let mut guard = self.inner.lock().expect("the dns relay slot lock");
        let resolver = guard.resolver_mut().resolver();
        (
            resolver.fakeip_engine().cloned(),
            resolver.cache().clone(),
            resolver.host_mapping().cloned(),
        )
    }

    /// The router-seam state (AUD-T2-02 observability delegate): the
    /// recovery rebind carries the live [`EndpointRouter`] through the
    /// rebuild; this surface verifies the carried seam on the slot
    /// (routed endpoints — `#группа`/RULES — must survive the event).
    #[must_use]
    pub fn has_endpoint_router(&self) -> bool {
        self.inner
            .lock()
            .expect("the dns relay slot lock")
            .resolver_mut()
            .resolver()
            .endpoint_router()
            .is_some()
    }
}

// ---------------------------------------------------------------------------
// the production DnsModule handle
// ---------------------------------------------------------------------------

/// The production DNS lifecycle handle (11-2b): the ready
/// [`OrchestratedResolver`] behind the [`DnsModule`] state machine.
///
/// The resolver is a SYNCHRONOUS request-response service (no owning
/// thread, no background loop — the module docs carry the evidence);
/// `start`/`stop` switch the states only. The handle is infallible
/// beyond the state contract (nothing OS-owned to fail — the honest
/// surface; the `Failed` state rides implementations with fallible
/// operations, e.g. the 11-2c hijack listener).
pub struct OrchestratedDnsModule {
    resolver: OrchestratedResolver,
    state: ModuleState,
}

impl OrchestratedDnsModule {
    /// A fresh handle over the built resolver (Stopped — the start
    /// operation switches the state).
    #[must_use]
    pub fn new(resolver: OrchestratedResolver) -> Self {
        Self {
            resolver,
            state: ModuleState::Stopped,
        }
    }

    /// The synchronous service surface (the 11-2c pipeline consumer —
    /// the resolve calls ride it; the handle owns the lifecycle).
    pub fn resolver(&mut self) -> &mut OrchestratedResolver {
        &mut self.resolver
    }
}

impl DnsModule for OrchestratedDnsModule {
    fn start(&mut self) -> Result<(), String> {
        match self.state {
            ModuleState::Running | ModuleState::Starting | ModuleState::Stopping => {
                return Err("the dns module is already running (no double start)".to_owned());
            }
            ModuleState::Stopped | ModuleState::Failed => {}
        }
        // No background effect to raise: the resolver is a synchronous
        // service (the module docs carry the evidence). The state
        // lands Running directly (the SkeletonDnsModule precedent).
        self.state = ModuleState::Running;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), String> {
        // The idempotent no-op class from Stopped; from any other
        // state the state lands Stopped — there is NOTHING to drain:
        // no owning thread, no OS objects (the cache/fake tables die
        // with the handle).
        self.state = ModuleState::Stopped;
        Ok(())
    }

    fn state(&self) -> ModuleState {
        self.state
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: the fake injections drive the factory without the
// OS/network; the lattice test mirrors the 11-1b fake pattern)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_root::{CoreError, CoreRoot, ModuleKind, ModuleStates};
    use aeris_dns::{Qtype, RawDnsConfig};
    use std::sync::Arc;

    /// The fake bootstrap: an empty chain (no server answers — the
    /// factory never resolves through it; the tests avoid the network
    /// entirely).
    fn fake_bootstrap() -> BootstrapResolver {
        BootstrapResolver::new(Vec::new())
    }

    /// The fake TLS provider: the factory stores it, never calls it
    /// (the encrypted endpoints ride the network — outside the unit
    /// tests).
    fn fake_tls() -> TlsConfigProvider {
        Arc::new(|| {
            Err::<Arc<rustls::ClientConfig>, String>(
                "the fake TLS provider is never used in the factory tests".to_owned(),
            )
        })
    }

    fn injections() -> ResolverInjections {
        ResolverInjections {
            bootstrap: fake_bootstrap(),
            tls: fake_tls(),
            cache: DnsCache::new(),
            system_hosts: None,
            endpoint_router: None,
        }
    }

    // ===== (DNS-1, срез 12-43d) выбор DIRECT-цепочки =====

    #[test]
    fn dns1_empty_direct_chain_falls_back_to_the_main_nameserver() {
        // Паритет executor.go:296-300 (ловушка `Resolver.Invalid()` =
        // «пригоден»): пустой `direct-nameserver` → основная цепочка.
        let main = vec![aeris_dns::parse_endpoint("223.5.5.5").expect("endpoint")];
        let policy = DnsPolicy {
            nameserver: main.clone(),
            ..Default::default()
        };
        assert_eq!(chosen_direct_endpoints(&policy), main);
    }

    #[test]
    fn dns1_dedicated_direct_chain_wins() {
        // Непустой `direct-nameserver` → выделенная цепочка.
        let dedicated = vec![aeris_dns::parse_endpoint("119.29.29.29").expect("endpoint")];
        let policy = DnsPolicy {
            nameserver: vec![aeris_dns::parse_endpoint("223.5.5.5").expect("endpoint")],
            direct_nameserver: dedicated.clone(),
            ..Default::default()
        };
        assert_eq!(chosen_direct_endpoints(&policy), dedicated);
    }

    // ===== (01.01 паритет-раунд, указание владельца) консумпция
    // ===== `direct-nameserver-follow-policy` (паритет
    // ===== resolver.go:624-634)

    /// Raw-фикстура: главная + выделенная цепи + одно правило
    /// nameserver-policy (`+.` — вершина+поддомены, формы среза 14).
    fn follow_policy_raw(follow: bool) -> RawDnsConfig {
        RawDnsConfig {
            nameserver: vec!["223.5.5.5".to_owned()],
            direct_nameserver: vec!["119.29.29.29".to_owned()],
            policy_pairs: vec![("+.svc.example".to_owned(), vec!["1.1.1.1".to_owned()])],
            direct_nameserver_follow_policy: follow,
            ..Default::default()
        }
    }

    /// Хосты цепи плана (fallback-слой у direct-резолвера ОТСУТСТВУЕТ —
    /// паритет resolver.go:624-634).
    fn chain_hosts(plan: ResolutionPlan) -> Vec<String> {
        match plan {
            ResolutionPlan::Chain(eps, fb, _) => {
                assert!(fb.is_empty(), "у direct-резолвера нет fallback-слоя");
                eps.iter().map(|e| e.host.clone()).collect()
            }
            other => panic!("expected a chain: {other:?}"),
        }
    }

    #[test]
    fn follow_policy_true_match_uses_the_rule_endpoints() {
        // Матч правила → эндпоинты правила (ТОТ ЖЕ трие-поиск, что у
        // `chain_for` — `DnsPolicy::rule_endpoints_for`).
        let resolver =
            build_direct_resolver(&follow_policy_raw(true), injections()).expect("builds");
        assert_eq!(
            chain_hosts(resolver.direct_plan_for("a.svc.example")),
            vec!["1.1.1.1".to_owned()]
        );
    }

    #[test]
    fn follow_policy_true_miss_uses_the_dedicated_chain() {
        // Промах правила → выделенная цепь.
        let resolver =
            build_direct_resolver(&follow_policy_raw(true), injections()).expect("builds");
        assert_eq!(
            chain_hosts(resolver.direct_plan_for("other.example")),
            vec!["119.29.29.29".to_owned()]
        );
    }

    #[test]
    fn follow_policy_false_keeps_the_dedicated_chain() {
        // Дефолт «не следует» (config.yaml:345) — прежняя форма.
        let resolver =
            build_direct_resolver(&follow_policy_raw(false), injections()).expect("builds");
        assert_eq!(
            chain_hosts(resolver.direct_plan_for("a.svc.example")),
            vec!["119.29.29.29".to_owned()]
        );
    }

    #[test]
    fn no_dedicated_chain_takes_the_whole_main_resolver() {
        // AUD-T2-21 (паритет executor.go:296-300:
        // `DirectHostResolver = r.Resolver`): без `direct-nameserver`
        // DIRECT — ОСНОВНОЙ резолвер ЦЕЛИКОМ (правила
        // nameserver-policy + fallback-слой), а НЕ только main-
        // цепь (прежняя форма теряла оба: `Chain(main, [], false)`
        // при совпадающем policy). `direct-nameserver-follow-
        // policy` формы НЕ меняет: эталонная выдача policy — ЛИШЬ
        // в ветке DirectServer (resolver.go:631-633), а не-
        // выделенный путь ЕСТЬ сама политика.
        let mut raw = follow_policy_raw(true);
        raw.direct_nameserver = Vec::new();
        raw.fallback = vec!["8.8.8.8".to_owned()];
        let resolver = build_direct_resolver(&raw, injections()).expect("builds");
        // Совпадающее правило → ТОЛЬКО эндпоинты правила,
        // глобальный фолбэк НЕ срабатывает (AUD-T2-05 — ответ
        // правила не дополняется).
        match resolver.direct_plan_for("a.svc.example") {
            ResolutionPlan::Chain(eps, fb, FallbackPolicy::Never) => {
                assert_eq!(
                    hosts_of(&eps),
                    vec!["1.1.1.1".to_owned()],
                    "правило nameserver-policy"
                );
                assert!(fb.is_empty());
            }
            other => panic!("expected a rule chain: {other:?}"),
        }
        // Промах → основная цепь + fallback-слой (AUD-T2-21:
        // раньше терялся).
        match resolver.direct_plan_for("other.example") {
            ResolutionPlan::Chain(eps, fb, _) => {
                assert_eq!(hosts_of(&eps), vec!["223.5.5.5".to_owned()]);
                assert_eq!(hosts_of(&fb), vec!["8.8.8.8".to_owned()]);
            }
            other => panic!("expected a chain: {other:?}"),
        }
    }

    /// Хосты списка эндпоинтов (БЕЗ гейта fallback-пустоты —
    /// не-выделенная DIRECT-форма несёт fallback-слой).
    fn hosts_of(endpoints: &[aeris_dns::ResolverEndpoint]) -> Vec<String> {
        endpoints.iter().map(|e| e.host.clone()).collect()
    }

    // ===== (M-15б-2a, срез 15) выбор НОДНОЙ цепи =====

    #[test]
    fn m15b2_proxy_chain_dedicated_and_sentinel_free() {
        // Непустой `proxy-server-nameserver` → выделенная цепь
        // (паритет resolver.go:614-622); сенинал RULES НЕ штампуется
        // (эталон `respectRules=FALSE` — config.go:1453/1457).
        let raw = RawDnsConfig {
            nameserver: vec!["223.5.5.5".to_owned()],
            respect_rules: true,
            proxy_server_nameserver: vec!["119.29.29.29".to_owned()],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        let dedicated = resolver.dedicated_endpoints().expect("dedicated");
        assert_eq!(dedicated.len(), 1);
        assert_eq!(dedicated[0].host, "119.29.29.29");
        // Сенинал-дисциплина: у прокси-эндпоинта группы НЕТ (контраст:
        // главная политика при respect_rules=true — со сениналом).
        assert!(dedicated[0].group.is_none());
        let main_policy = DnsPolicy::from_config(&raw).expect("policy");
        assert!(main_policy.nameserver[0].group.is_some());
    }

    // ===== (AUD-T2-24) слияние A + AAAA в полном нодном резолве =====

    /// Офлайн DNS-респондер (AUD-T2-24): один UDP-адрес отвечает на
    /// A-запрос A-записью (`v4`) и AAAA-запрос AAAA-записью (`v6`) —
    /// `None` для семьи = NODATA (ancount=0, rcode 3); прочие qtypes —
    /// NODATA. ID + вопрос эхо-ятся (гейты оркестратора). Выходит
    /// после бюджета запросов (поток не утекает).
    fn dns_responder(v4: Option<[u8; 4]>, v6: Option<[u8; 16]>) -> std::net::SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..8 {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    break;
                };
                if n < 14 {
                    continue;
                }
                // Имя вопроса (не-сжатая форма запроса) + qtype.
                let mut pos = 12;
                while pos < n && buf[pos] != 0 {
                    pos += 1 + (buf[pos] & 0x3F) as usize;
                }
                pos += 1; // root-метка
                if pos + 4 > n {
                    continue;
                }
                let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
                let question_end = pos + 4;
                let answer: &[u8] = match qtype {
                    1 => match v4.as_ref() {
                        Some(bytes) => bytes.as_slice(),
                        None => &[],
                    },
                    28 => match v6.as_ref() {
                        Some(bytes) => bytes.as_slice(),
                        None => &[],
                    },
                    _ => &[],
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&buf[..2]); // ID эхо
                if answer.is_empty() {
                    // NODATA: rcode 3, только вопрос.
                    resp.extend_from_slice(&[
                        0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ]);
                    resp.extend_from_slice(&buf[12..question_end]);
                } else {
                    resp.extend_from_slice(&[
                        0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    ]);
                    resp.extend_from_slice(&buf[12..question_end]);
                    let (rtype, rdlen): (u16, u16) = if qtype == 1 {
                        (0x0001, 4)
                    } else {
                        (0x001C, 16)
                    };
                    resp.extend_from_slice(&[0xC0, 0x0C]); // указатель на имя вопроса
                    resp.extend_from_slice(&rtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes()); // класс IN
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&rdlen.to_be_bytes());
                    resp.extend_from_slice(answer);
                }
                if sock.send_to(&resp, peer).is_err() {
                    break;
                }
            }
        });
        addr
    }

    #[test]
    fn node_addrs_merge_both_families() {
        // AUD-T2-24 (паритет `LookupIP`, resolver.go:77-108):
        // dual-stack имя — ПОЛНЫЙ список (A прежде, AAAA-хвост).
        // Ранний возврат на успехе A терял AAAA — вызывающий
        // IPv6-приоритет (aeris-connect `prefer.select`, M-15б-2б)
        // фильтровал один v4-список → NotFound при существующем AAAA.
        let server = dns_responder(
            Some([93, 184, 216, 34]),
            Some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        );
        let raw = RawDnsConfig {
            nameserver: vec![format!("udp://{server}")],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        let addrs = resolver
            .resolve_node_addrs("dual.example", 443)
            .expect("dual-stack answer");
        assert_eq!(
            addrs,
            vec![
                "93.184.216.34:443".parse().expect("v4"),
                "[2001:db8::1]:443".parse().expect("v6"),
            ]
        );
    }

    #[test]
    fn node_addrs_single_family_answers_and_nodata_stays_honest() {
        // A-only: v4-список прежний; AAAA NODATA цепь НЕ ломает.
        // v6-only: AAAA-хвост выживает (семья отвечает).
        let v4_only = dns_responder(Some([1, 1, 1, 1]), None);
        let raw = RawDnsConfig {
            nameserver: vec![format!("udp://{v4_only}")],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        let addrs = resolver
            .resolve_node_addrs("v4.example", 853)
            .expect("v4 answer");
        assert_eq!(addrs, vec!["1.1.1.1:853".parse().expect("v4")]);

        let v6_only = dns_responder(
            None,
            Some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        );
        let raw = RawDnsConfig {
            nameserver: vec![format!("udp://{v6_only}")],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        let addrs = resolver
            .resolve_node_addrs("v6.example", 853)
            .expect("v6 answer");
        assert_eq!(addrs, vec!["[2001:db8::2]:853".parse().expect("v6")]);
    }

    #[test]
    fn m15b2_proxy_chain_trie_routes_and_falls_back() {
        // Полиси-трие прокси-пары (формы среза 14) + фолбэк на главную
        // политику при пустом списке (паритет executor.go:290-294).
        let raw = RawDnsConfig {
            nameserver: vec!["223.5.5.5".to_owned()],
            proxy_server_nameserver: vec!["119.29.29.29".to_owned()],
            proxy_server_policy_pairs: vec![(
                "+.svc.example".to_owned(),
                vec!["1.1.1.1".to_owned()],
            )],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        // Матч правила (`+.` — вершина+поддомены, срез 14) → эндпоинт
        // правила; fallback ПУСТ (у ProxyResolver fallback-слоя нет).
        match resolver.plan_for("a.svc.example") {
            ResolutionPlan::Chain(eps, fb, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "1.1.1.1");
                assert!(fb.is_empty());
            }
            other => panic!("expected a chain: {other:?}"),
        }
        // Nicht-матч → прокси-цепь (НЕ главная).
        match resolver.plan_for("other.example") {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "119.29.29.29");
            }
            other => panic!("expected a chain: {other:?}"),
        }
        // Пустой прокси-список → главная политика (фолбэк-выбор).
        let raw = RawDnsConfig {
            nameserver: vec!["223.5.5.5".to_owned()],
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        assert!(resolver.dedicated_endpoints().is_none());
        match resolver.plan_for("x.example") {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "223.5.5.5");
            }
            other => panic!("expected a chain: {other:?}"),
        }
    }

    #[test]
    fn m15b2_proxy_chain_hosts_first() {
        // hosts-слой ПЕРВЫМ (паритет resolver.go:156-158 —
        // `DefaultHosts.Search` до резолвера): выделенная прокси-
        // политика наследует hosts-таблицу сыра.
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "node.example".to_owned(),
            aeris_dns::HostValue::Ips(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                9, 9, 9, 9,
            ))]),
        );
        let raw = RawDnsConfig {
            nameserver: vec!["223.5.5.5".to_owned()],
            proxy_server_nameserver: vec!["119.29.29.29".to_owned()],
            hosts,
            ..Default::default()
        };
        let resolver = build_proxy_resolver(&raw, injections()).expect("builds");
        match resolver.plan_for("node.example") {
            ResolutionPlan::Hosts(ips) => assert_eq!(ips.len(), 1),
            other => panic!("expected hosts: {other:?}"),
        }
    }

    // ===== (7) the build with the injections =====

    #[test]
    fn build_with_injections_defaults() {
        let resolver = build_resolver(&RawDnsConfig::default(), injections())
            .expect("the default mirror builds");
        // The defaults: dnssec off (D-51), no fake-ip front.
        assert!(!resolver.dnssec_enabled());
        assert_eq!(
            resolver.fake_reverse(std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 2))),
            None
        );
    }

    // ===== (8) the DNSSEC gate wiring (D-51) =====

    #[test]
    fn dnssec_gate_wiring() {
        let on = build_resolver(
            &RawDnsConfig {
                dnssec: true,
                ..Default::default()
            },
            injections(),
        )
        .expect("builds");
        assert!(on.dnssec_enabled());
        let off = build_resolver(
            &RawDnsConfig {
                dnssec: false,
                ..Default::default()
            },
            injections(),
        )
        .expect("builds");
        assert!(!off.dnssec_enabled());
    }

    // ===== (9) the fake-ip engine from the policy =====

    #[test]
    fn fake_ip_engine_from_policy() {
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            fake_ip_filter: vec!["filtered.example".to_owned()],
            ..Default::default()
        };
        let mut resolver = build_resolver(&raw, injections()).expect("builds");
        let policy = DnsPolicy::from_config(&raw).expect("policy");
        // The unfiltered name gets the synthetic front answer (no
        // network — the fake-ip layer short-circuits before the chain;
        // the empty chains would fail without sockets anyway).
        let plan = policy.chain_for("test.example", Qtype::A);
        let answer = resolver
            .resolve_entry(&plan, "test.example", Qtype::A)
            .expect("the synthetic fake-ip answer");
        assert_eq!(answer.rcode, 0);
        let record = &answer.answers[0];
        let ip = match &record.data {
            aeris_dns::RecordData::A(v4) => std::net::IpAddr::V4(*v4),
            other => panic!("expected an A record: {other:?}"),
        };
        // The answer rides the configured range.
        let v4 = match ip {
            std::net::IpAddr::V4(v4) => v4,
            other => panic!("expected an IPv4 fake address: {other}"),
        };
        assert_eq!(
            (v4.octets()[0], v4.octets()[1]),
            (198, 18),
            "the fake address rides the range"
        );
        // The TTL stamps the mirror value.
        assert_eq!(record.ttl, policy.fake_ip_ttl);
        // The reverse lookup round-trips (the routing layer input).
        assert_eq!(resolver.fake_reverse(ip).as_deref(), Some("test.example"));
        // The filtered name skips the front: the empty chain fails
        // closed WITHOUT a synthetic answer (the filter discipline).
        let filtered_plan = policy.chain_for("filtered.example", Qtype::A);
        let err = resolver
            .resolve_entry(&filtered_plan, "filtered.example", Qtype::A)
            .expect_err("the filtered name resolves for real (empty chain fails)");
        assert!(
            !format!("{err}").contains("198.18"),
            "no fake address rides: {err}"
        );
    }

    #[test]
    fn redir_host_mode_has_no_fake_front() {
        // The reference default mode (redir-host): no engine — the
        // reverse lookup stays empty (the runtime mapping is 11-2c).
        let raw = RawDnsConfig {
            nameserver: vec!["rcode://success".to_owned()],
            ..Default::default()
        };
        let mut resolver = build_resolver(&raw, injections()).expect("builds");
        let policy = DnsPolicy::from_config(&raw).expect("policy");
        assert_eq!(policy.enhanced_mode, aeris_dns::DnsMode::RedirHost);
        let plan = policy.chain_for("test.example", Qtype::A);
        assert_eq!(
            resolver.fake_reverse(std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 2))),
            None
        );
        // The rcode endpoint short-circuits synthetically (no network).
        let answer = resolver
            .resolve_entry(&plan, "test.example", Qtype::A)
            .expect("the synthetic rcode answer");
        assert_eq!(answer.rcode, 0);
    }

    // ===== the system hosts gate =====

    #[test]
    fn system_hosts_gate_builds_both_ways() {
        // The gate decision rides the injection presence + the policy
        // flag; both ways build (the attachment is observable only
        // through the hosts layer hits — the file layer silent on a
        // missing path, the hosts_file.rs discipline).
        let with_layer = || ResolverInjections {
            system_hosts: Some(HostsFile::with_path("aeris-test-missing-hosts-file")),
            endpoint_router: None,
            ..injections()
        };
        assert!(build_resolver(&RawDnsConfig::default(), with_layer()).is_ok());
        let without_layer = injections();
        assert!(build_resolver(&RawDnsConfig::default(), without_layer).is_ok());
        // use-system-hosts off: the layer stays detached (build ok).
        let raw_off = RawDnsConfig {
            use_system_hosts: false,
            ..Default::default()
        };
        assert!(build_resolver(&raw_off, with_layer()).is_ok());
    }

    // ===== the value-free error surfaces =====

    #[test]
    fn build_errors_carry_no_values() {
        // The policy rejection: the enhanced-mode text stays inside
        // the aeris-dns layer.
        let raw = RawDnsConfig {
            enhanced_mode: "secret-mode".to_owned(),
            ..Default::default()
        };
        let err = build_resolver(&raw, injections())
            .err()
            .expect("the factory refuses");
        assert!(matches!(err, ResolverBuildError::PolicyRejected { .. }));
        assert!(!err.to_string().contains("secret-mode"), "{err}");
        // The endpoint rejection surface (the defect class — the
        // mapper validates upstream; the factory still refuses).
        let raw = RawDnsConfig {
            nameserver: vec!["ftp://secret-resolver.example".to_owned()],
            ..Default::default()
        };
        let err = build_resolver(&raw, injections())
            .err()
            .expect("the factory refuses");
        assert!(
            !err.to_string().contains("secret-resolver.example"),
            "{err}"
        );
    }

    // ===== the mapper → factory chain (11-2a → 11-2b) =====

    #[test]
    fn mapped_fixture_feeds_the_factory() {
        let doc = aeris_config::ConfigDocument::parse(
            r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - rcode://success
  dnssec: true
  fake-ip-range: 198.18.0.0/16
"#
            .to_owned(),
        )
        .expect("the fixture parses");
        let mapping = crate::dns_config::map_from_document(&doc, &[]).expect("maps");
        let mut resolver = build_resolver(&mapping.raw, injections()).expect("builds");
        // The D-51 key rode the chain.
        assert!(resolver.dnssec_enabled());
        // The fake-ip front rides the mapped range.
        let policy = DnsPolicy::from_config(&mapping.raw).expect("policy");
        let plan = policy.chain_for("chain.example", Qtype::A);
        let answer = resolver
            .resolve_entry(&plan, "chain.example", Qtype::A)
            .expect("the synthetic answer");
        match &answer.answers[0].data {
            aeris_dns::RecordData::A(v4) => {
                assert_eq!((v4.octets()[0], v4.octets()[1]), (198, 18));
            }
            other => panic!("expected an A record: {other:?}"),
        }
    }

    // ===== (10) the DnsModule state lattice + idempotent stop =====
    // (the 11-1b pattern: the lattice directly + the root-level
    // integration)

    fn handle() -> OrchestratedDnsModule {
        OrchestratedDnsModule::new(
            build_resolver(&RawDnsConfig::default(), injections()).expect("builds"),
        )
    }

    #[test]
    fn module_state_lattice() {
        let mut module = handle();
        // The initial state: Stopped.
        assert_eq!(module.state(), ModuleState::Stopped);
        // Start from Stopped lands Running (synchronous — no
        // asynchronous boundary to traverse).
        module.start().expect("the start lands");
        assert_eq!(module.state(), ModuleState::Running);
        // The double start refuses.
        assert!(module.start().is_err());
        assert_eq!(module.state(), ModuleState::Running);
        // Stop lands Stopped; the repeat is the idempotent no-op.
        module.stop().expect("the stop lands");
        assert_eq!(module.state(), ModuleState::Stopped);
        module.stop().expect("the repeat stop is the no-op class");
        assert_eq!(module.state(), ModuleState::Stopped);
        // The restart after stop works (the independent cycles).
        module.start().expect("the restart lands");
        assert_eq!(module.state(), ModuleState::Running);
        // The service surface stays reachable (the resolver handle).
        assert!(!module.resolver().dnssec_enabled());
    }

    #[test]
    fn module_rides_the_core_root_lifecycle() {
        // The production handle installs into the root (the Send
        // bound compiles — the resolver carries no !Send surface).
        let mut root = CoreRoot::new(
            None,
            None,
            Some(Box::new(handle()) as Box<dyn DnsModule + Send>),
        );
        assert_eq!(
            root.states(),
            ModuleStates {
                vpn: None,
                dpi: None,
                dns: Some(ModuleState::Stopped),
            }
        );
        root.dns_start().expect("the dns starts");
        assert_eq!(root.states().dns, Some(ModuleState::Running));
        // The double start refuses through the root (Busy).
        assert_eq!(root.dns_start(), Err(CoreError::Busy(ModuleKind::Dns)));
        // The stop lands Stopped; the repeat is the no-op class.
        root.dns_stop().expect("the dns stops");
        assert_eq!(root.states().dns, Some(ModuleState::Stopped));
        root.dns_stop().expect("the repeat stop is the no-op class");
        // The shutdown skips the stopped module (the report class).
        let report = root.shutdown_all();
        assert_eq!(report.dns, crate::core_root::ShutdownOutcome::Skipped);
    }

    // ===== The production relay adapter (стадия 4, срез 12-14-i —
    // «территория dns_runtime-фабрики»; OFFLINE: hosts/fake-ip
    // слои НЕ трогают сеть) =====

    /// The hosts layer answers synthetically (полный порядок
    /// `resolve_entry`: план политики → hosts-слой).
    #[test]
    fn the_relay_adapter_answers_hosts_synthetically() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "example.test".to_owned(),
            aeris_dns::HostValue::Ips(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                10, 0, 0, 1,
            ))]),
        );
        let raw = RawDnsConfig {
            hosts,
            ..Default::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("builds");
        let response = adapter
            .resolve("example.test", Qtype::A)
            .expect("the hosts layer answers");
        assert_eq!(response.rcode, 0);
        assert_eq!(response.answers.len(), 1);
    }

    /// Срез 12-32 (hosts паритет): domain→domain размотка —
    /// оригинальному имени ПРЕПОДНИКАЕТСЯ CNAME на цель, ответы
    /// цели едут следом (паритет `handleCName`
    /// `dns/middleware.go:33-52`). OFFLINE: цель — hosts-IP.
    #[test]
    fn the_relay_adapter_unwinds_hosts_domain_mappings() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "alias.test".to_owned(),
            aeris_dns::HostValue::Domain("target.test".to_owned()),
        );
        hosts.insert(
            "target.test".to_owned(),
            aeris_dns::HostValue::Ips(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                10, 0, 0, 2,
            ))]),
        );
        let raw = RawDnsConfig {
            hosts,
            ..Default::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("builds");
        let response = adapter
            .resolve("alias.test", Qtype::A)
            .expect("the unwinding answers");
        assert_eq!(response.rcode, 0);
        assert_eq!(response.answers.len(), 2, "CNAME + the target A");
        match &response.answers[0].data {
            aeris_dns::RecordData::Cname(target) => {
                assert_eq!(target, "target.test");
            }
            other => panic!("the CNAME expected first, got {other:?}"),
        }
        assert_eq!(response.answers[0].name, "alias.test");
        assert_eq!(response.answers[0].ttl, 10, "handleCName TTL parity");
        match &response.answers[1].data {
            aeris_dns::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(10, 0, 0, 2));
            }
            other => panic!("the target A expected, got {other:?}"),
        }
    }

    /// AUD-T2-25 (паритет handleCName — `dns/middleware.go:84-85` +
    /// :33-38): CNAME-запрос на доменную hosts-запись — НЕМЕДЛЕННЫЙ
    /// CNAME→цель (ОДИН уровень), без резолва цели. Мёртвый резолвер
    /// служит доказательством: если бы код шёл резвить цель, resolve
    /// упал бы; эталон отвечает CNAME напрямую.
    #[test]
    fn cname_query_on_hosts_domain_answers_immediately() {
        let mut hosts = std::collections::HashMap::new();
        hosts.insert(
            "alias.test".to_owned(),
            aeris_dns::HostValue::Domain("target.test".to_owned()),
        );
        // Цели НЕТ в hosts и она не резолвится (мёртвый TLS): если бы
        // код шёл резвить цель — тест упал бы на expect; эталон же
        // отвечает CNAME и на цель не идёт.
        let raw = RawDnsConfig {
            hosts,
            ..Default::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("builds");
        let response = adapter
            .resolve("alias.test", Qtype::Cname)
            .expect("the immediate CNAME — no target resolution");
        assert_eq!(response.rcode, 0);
        assert_eq!(response.answers.len(), 1, "один уровень — handleCName");
        match &response.answers[0].data {
            aeris_dns::RecordData::Cname(target) => {
                assert_eq!(target, "target.test");
            }
            other => panic!("the CNAME expected, got {other:?}"),
        }
        assert_eq!(response.answers[0].name, "alias.test");
        assert_eq!(response.answers[0].ttl, 10, "handleCName TTL parity");
    }

    /// The fake-ip front allocates under enhanced-mode (A-запросы —
    /// синтетика из диапазона; сеть не трогается).
    #[test]
    fn the_relay_adapter_allocates_fake_ips() {
        let raw = RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            ..Default::default()
        };
        let mut adapter = build_relay_resolver(&raw, injections()).expect("builds");
        let response = adapter
            .resolve("video.test", Qtype::A)
            .expect("the fake-ip front answers");
        assert_eq!(response.rcode, 0);
        // Диапазон эталона — 198.18.0.0/16 (policy-дефолт).
        match &response.answers[0].data {
            aeris_dns::RecordData::A(ip) => {
                assert!(
                    ip.octets()[0] == 198 && ip.octets()[1] == 18,
                    "the allocation rides the reference range: {ip}"
                );
            }
            other => panic!("the A record expected, got {other:?}"),
        }
    }

    /// The failure shape rides the seam contract (отрисованный
    /// текст; пустая политика — сеть не трогается: цепь пуста).
    #[test]
    fn the_relay_adapter_refuses_honestly_without_endpoints() {
        let raw = RawDnsConfig::default();
        let mut adapter = build_relay_resolver(&raw, injections()).expect("builds");
        let error = adapter
            .resolve("nowhere.test", Qtype::A)
            .expect_err("the empty policy refuses");
        assert!(!error.is_empty(), "the refusal carries rendered text");
    }

    /// The adapter mirrors the factory pipeline (тот же конвейер,
    /// что `build_resolver`: политика досталась адаптеру).
    #[test]
    fn the_relay_adapter_resolver_surface_stays_reachable() {
        let mut adapter =
            build_relay_resolver(&RawDnsConfig::default(), injections()).expect("builds");
        // Дефолты фабрики: dnssec off; fake_reverse без движка —
        // None (тот же контракт, что у build_resolver-формы).
        assert!(!adapter.resolver().dnssec_enabled());
        assert_eq!(
            adapter
                .resolver()
                .fake_reverse(std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 2))),
            None
        );
    }
}
