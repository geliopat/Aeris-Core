//! Policy-driven resolution orchestrator (DNS-02, stage 7): executes a
//! [`ResolutionPlan`] end-to-end — hosts shortcut (config + OS hosts
//! file), policy endpoint chain (plain/DoH/DoT/DoQ/system/dhcp/rcode),
//! bootstrap resolution of named DoH/DoT endpoints, cache, and
//! fallback chain ([`FallbackPolicy`]: на провал + проверка IP ответа
//! — AUD-T2-05, паритет resolver.go:299-343).
//!
//! Layer order parity with the reference middleware chain
//! (`dns/middleware.go` `newHandler`): hosts → fake-ip → mapping →
//! resolver. AUD-T2-14 (DNS-03): ВЫУЧЕНИЕ таблицы IP→домен живёт
//! здесь — паритет `withMapping` (реальные A/AAAA-ответы, глобальный
//! unicast) и `withHosts` (hosts-записи, TTL 10); ПРИМЕНЕНИЕ —
//! на уровне connection-metadata (туннельный хост-фид
//! `aeris-core::dns_pipeline` читает [`Self::host_for`], паритет
//! `tunnel.go preHandleMetadata` → `FindHostByIP`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::bootstrap::{BootstrapError, BootstrapResolver};
use crate::cache::{DnsCache, PREFETCH_WINDOW_SECS, STALE_WINDOW_SECS};
use crate::dhcp::DhcpResolver;
use crate::dnssec::{ChainVerdict, DnssecFetchError, DnssecFetcher, Sections};
use crate::hosts_file::HostsFile;
use crate::mapping::HostMapping;
use crate::policy::{
    EndpointKind, FallbackIpMatcher, FallbackPolicy, PolicyError, ResolutionPlan, ResolverEndpoint,
};
use crate::system::SystemResolver;
use crate::transports::{
    DnsTransport, DohPlainTransport, DohTransport, DotTransport, TcpTransport, UdpTransport,
};
use crate::wire::{self, DnsResponse, Qtype, RecordData};

/// Transaction id for locally synthesized answers (rcode short-circuit):
/// the bytes never cross the wire, so no randomness is needed there.
/// Every NETWORK query gets a fresh CSPRNG id instead (audit DNS-SEC-1,
/// RFC 5452 §11) — see [`query_id`] and [`parse_verified`].
const LOCAL_SYNTH_ID: u16 = 0x5566;

/// Randomized transaction id for one network query (audit DNS-SEC-1):
/// the crate-wide CSPRNG generator (fail-closed on entropy error).
fn query_id() -> Result<u16, String> {
    crate::client::rand_id().map_err(|e| e.to_string())
}

/// AUD-T2-12 (RFC 9250 §4.2.1, mihomo `dns/doq.go:94-106`): DNS
/// message id the DoQ wire carries. A QUIC stream preserves ordering
/// and integrity and the exchange is identified by the stream itself
/// — the normative DoQ wire id is ZERO (mihomo: «the DNS Message ID
/// MUST be set to zero»); the server echoes it back, и
/// [`restore_transaction_id`] возвращает исходный id в разобранном
/// ответе. Прочие kinds держат CSPRNG id с обеих сторон.
fn wire_id_for(kind: &EndpointKind, qid: u16) -> u16 {
    match kind {
        EndpointKind::Doq => 0,
        _ => qid,
    }
}

/// AUD-T2-12 (паритет defer'а mihomo `dns/doq.go:100-106` — «Restore
/// the original ID to not break compatibility with proxies»): после
/// сверки с wire-id (для DoQ — нормативного нуля) вернуть исходный
/// transaction id в разобранном ответе, чтобы downstream-потребители
/// видели его. Для не-DoQ kinds — no-op (wire id == qid).
fn restore_transaction_id(resp: &mut DnsResponse, qid: u16) {
    resp.id = qid;
}

/// TLS config provider for encrypted endpoints (system roots in prod).
pub type TlsConfigProvider =
    Arc<dyn Fn() -> Result<Arc<rustls::ClientConfig>, String> + Send + Sync>;

/// Routing seam for grouped/rule-routed endpoints (D13, срез 12-38;
/// parity tunnel/dns_dialer.go `DNSDialer`): the composition injects
/// a router that builds the transport of an endpoint whose EFFECTIVE
/// routing target ([`ResolverEndpoint::group`]) is a proxy-group
/// name, a network-interface name or the respect-rules sentinel
/// (`crate::policy::RESPECT_RULES_SENTINEL`, rule-chain routing).
/// WITHOUT a router such endpoints fail closed — the routing intent
/// is NEVER silently dropped to a direct dial (the reference dials
/// through the adapter/interface/rules, never direct:
/// dns_dialer.go:56-79).
pub trait EndpointRouter: Send + Sync {
    /// Build the transport for `ep` routed through `target` (a
    /// group/interface name or the RULES sentinel). Fail closed on
    /// anything the seam cannot route (e.g. QUIC over a session that
    /// cannot carry datagrams) — the plan fails over.
    fn transport_for(
        &self,
        ep: &ResolverEndpoint,
        target: &str,
    ) -> Result<Arc<dyn DnsTransport>, String>;
}

/// DNSSEC validation inputs for one answer (P3-B wiring): the raw wire
/// image of the final message plus the off-path fetch endpoint. Both
/// are required together — the pair is either present or absent, so an
/// active gate can never see half the inputs.
type DnssecInputs<'a> = Option<(&'a [u8], &'a dyn DnssecFetcher)>;

/// Errors of the orchestrated resolve path.
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    /// Bootstrap resolution of an endpoint host failed.
    #[error("dns orchestrator: {0}")]
    Bootstrap(#[from] BootstrapError),
    /// Policy parsing defect reached at resolve time.
    #[error("dns orchestrator: {0}")]
    Policy(#[from] PolicyError),
    /// TLS config construction failed.
    #[error("dns orchestrator tls: {0}")]
    Tls(String),
    /// Every endpoint in the plan failed.
    #[error("dns orchestrator: all endpoints failed: {0}")]
    AllEndpointsFailed(String),
    /// A hosts domain→domain plan reached the orchestrator directly
    /// (срез 12-32): the CNAME-style unwinding (resolve the target
    /// through the policy layers, prepend the CNAME) lives in the
    /// POLICY HOLDER — the orchestrator alone holds no policy.
    #[error("dns orchestrator: hosts domain mapping requires the policy-holder unwinding")]
    HostsDomainUnwinding,
    /// AUD-T2-25: hosts-план достиг оркестратора с qtype, который
    /// hosts-слой никогда не обслуживает (эталонный гейт
    /// `isIPRequest` — `dns/util.go:112-114`: такие запросы
    /// проходят дальше, к реальной резолв-цепи; оркестратор цепи
    /// не держит — план должен прийти уже отфильтрованным
    /// политикой [`crate::policy::DnsPolicy::chain_for`]).
    #[error(
        "dns orchestrator: hosts layer does not serve qtype {0:?} (pass-through belongs to the policy gate)"
    )]
    HostsUnsupportedQtype(Qtype),
}

/// Orchestrated resolver: policy plan → transports → cache, with an
/// optional Fake-IP front layer (DNS-03), OS hosts file layer and the
/// system/dhcp/rcode endpoint kinds (stage 7 remainder).
pub struct OrchestratedResolver {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    cache: DnsCache,
    fakeip: Option<crate::fakeip::FakeIpEngine>,
    system: SystemResolver,
    dhcp: DhcpResolver,
    hosts_file: Option<HostsFile>,
    /// TTL (seconds) stamped on synthetic fake-ip answers (reference
    /// `FakeIPTTL`, minimum 1).
    fake_ip_ttl: u32,
    /// DNSSEC validation gate (config `dnssec`, default off — D-51). When
    /// on, network answers are queried with the DO bit and validated up
    /// to the IANA root anchors through the answering endpoint (off-path
    /// DS/DNSKEY fetching); Bogus/Indeterminate answers are rejected
    /// (fail-closed) so the plan fails over. Synthetic layers (hosts,
    /// fake-ip, rcode) are config-driven and never validated.
    dnssec: bool,
    /// Routing seam for grouped/rule-routed endpoints (D13, срез
    /// 12-38): `None` — routed endpoints fail closed (the routing
    /// intent is never silently dropped to a direct dial).
    router: Option<Arc<dyn EndpointRouter>>,
    /// AUD-T2-14 (DNS-03 Redir-Host): таблица IP→домен, выученная
    /// из реальных DNS-ответов (паритет `ResolverEnhancer.mapping` —
    /// enhancer.go:20,191: создаётся при режиме НЕ normal).
    /// `None` — режим normal (таблица не нужна) или слой ещё не
    /// подключён (тестовые/диагностические сборки).
    mapping: Option<HostMapping>,
}

impl OrchestratedResolver {
    /// Build from bootstrap chain, TLS provider and cache.
    pub fn new(bootstrap: BootstrapResolver, tls: TlsConfigProvider, cache: DnsCache) -> Self {
        Self {
            bootstrap,
            tls,
            cache,
            fakeip: None,
            system: SystemResolver::new(),
            dhcp: DhcpResolver::new(),
            hosts_file: None,
            fake_ip_ttl: 1,
            dnssec: false,
            router: None,
            mapping: None,
        }
    }

    /// Attach the routing seam for grouped/rule-routed endpoints
    /// (D13, срез 12-38 — parity tunnel/dns_dialer.go): endpoints with
    /// an effective routing target (a `#Группа` name or the
    /// respect-rules sentinel) dial through it. Without the seam such
    /// endpoints fail closed.
    pub fn with_endpoint_router(mut self, router: Arc<dyn EndpointRouter>) -> Self {
        self.router = Some(router);
        self
    }

    /// AUD-T2-14 (DNS-03): подключить таблицу IP→домен — паритет
    /// `NewEnhancer` (enhancer.go:180-192): таблица создаётся при
    /// режиме НЕ `normal` (и `fake-ip`, и `redir-host`). Решение о
    /// подключении — на фабрике (`dns_runtime::build_parts`): без
    /// таблицы выучить нечего, запись — no-op.
    pub fn with_host_mapping(mut self) -> Self {
        self.mapping = Some(HostMapping::new());
        self
    }

    /// Attach a Fake-IP engine (owner prod: enhanced-mode fake-ip,
    /// range from `dns.fake-ip-range`).
    pub fn with_fakeip(mut self, engine: crate::fakeip::FakeIpEngine) -> Self {
        self.fakeip = Some(engine);
        self
    }

    /// Mutable fake-ip engine attach (стадия 4, срез 12-14-ii —
    /// поверхность реле-слота: замена движка БЕЗ консюма
    /// (`with_fakeip` — builder-форма, консюмит; слот держит
    /// резолвер под замком). Семантика идентична билдеру).
    pub fn set_fakeip(&mut self, engine: crate::fakeip::FakeIpEngine) {
        self.fakeip = Some(engine);
    }

    /// AUD-T2-14: мутабельная поверхность таблицы IP→домен (та же
    /// дисциплина, что у [`Self::set_fakeip`]: recovery-ребинд
    /// переносит ЖИВУЮ таблицу через пересборку пары — паритет
    /// `PatchFrom` enhancer.go:138-141).
    pub fn set_host_mapping(&mut self, mapping: HostMapping) {
        self.mapping = Some(mapping);
    }

    /// The attached Fake-IP engine (этап 12, срез 12-15 — retention
    /// snapshot: the recovery rebind transplants the live mappings
    /// across the factory rebuild — the 11-5 pin «a network event
    /// does NOT drop the Fake-IP mappings»). `None` — the policy is
    /// not in fake-ip mode (the engine absent by construction).
    #[must_use]
    pub fn fakeip_engine(&self) -> Option<&crate::fakeip::FakeIpEngine> {
        self.fakeip.as_ref()
    }

    /// The answer cache (этап 12, срез 12-15 — retention snapshot:
    /// the recovery rebind transplants the cache across the factory
    /// rebuild — the 11-5 pin «a network event does NOT clear the
    /// cache»; re-resolution stays the resolver's own TTL discipline).
    #[must_use]
    pub fn cache(&self) -> &DnsCache {
        &self.cache
    }

    /// Attach the OS hosts file layer (gate decision — config
    /// `use-system-hosts` + env `DISABLE_SYSTEM_HOSTS` — is made by the
    /// caller via [`crate::hosts_file::system_hosts_enabled`]).
    pub fn with_system_hosts(mut self, hosts: HostsFile) -> Self {
        self.hosts_file = Some(hosts);
        self
    }

    /// Override the synthetic fake-ip answer TTL (reference
    /// `dns.fake-ip-ttl`, clamped to the reference minimum of 1).
    pub fn with_fake_ip_ttl(mut self, ttl: u32) -> Self {
        self.fake_ip_ttl = ttl.max(1);
        self
    }

    /// Enable the DNSSEC validation gate (config `dnssec`, opt-in —
    /// D-51). Network answers then carry the DO bit and are validated
    /// up to the IANA root anchors; Bogus/Indeterminate answers are
    /// rejected (fail-closed) and the plan fails over. Default off.
    pub fn with_dnssec(mut self, enabled: bool) -> Self {
        self.dnssec = enabled;
        self
    }

    /// Entry point honoring the reference middleware order
    /// (`dns/middleware.go`): hosts (config plan → OS hosts file) →
    /// fake-ip front → real resolution. Only Qtype::A gets a synthetic
    /// fake-ip answer (Mihomo fake-ip semantics for A; AAAA falls
    /// through to real resolution — documented deviation, stage 7
    /// scope). Filtered names always resolve for real.
    pub fn resolve_entry(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        // 1a. Config hosts layer (plan already resolved by policy).
        // срез 12-32: the whole IP list answers (family-filtered);
        // a domain→domain plan unwinds at the policy holder.
        // AUD-T2-25: hosts-слой отвечает ТОЛЬКО A/AAAA (паритет
        // handleIPs — middleware.go:57-77); прочие qtype эталон
        // пропускает дальше, к реальной цепи (isIPRequest —
        // util.go:112-114): план должен прийти уже отфильтрованным
        // политикой (гейт chain_for), прямой вызов с чужим qtype —
        // отказ.
        match plan {
            ResolutionPlan::Hosts(ips) => {
                if !matches!(qtype, Qtype::A | Qtype::Aaaa) {
                    return Err(OrchestratorError::HostsUnsupportedQtype(qtype));
                }
                return Ok(self.synthetic_hosts(name, qtype, ips));
            }
            ResolutionPlan::HostsDomain(_) => {
                return Err(OrchestratorError::HostsDomainUnwinding);
            }
            ResolutionPlan::Chain(..) => {}
        }
        // 1b. OS hosts file layer (attached by the caller when gated on).
        // AUD-T2-25: hosts-слой (конфиг И OS-файл) отвечает ТОЛЬКО
        // A/AAAA (паритет `isIPRequest` — util.go:112-114). Для
        // прочих qtype OS-файл НЕ консультируется: запрос проходит
        // ДАЛЬШЕ к реальной резолв-цепи (этап 3), а не отказывает и
        // не порождает богвую пару (прежний баг: OS-hosts + CNAME →
        // запись «Type 5 + адресные октеты»).
        if let Some(hf) = self.hosts_file.as_mut()
            && matches!(qtype, Qtype::A | Qtype::Aaaa)
            && let Some(ip) = hf.lookup(name)
        {
            return Ok(self.synthetic_hosts(name, qtype, std::slice::from_ref(&ip)));
        }
        // 2. Fake-IP front.
        if let Some(engine) = self.fakeip.as_mut()
            && qtype == Qtype::A
            && let Some(ip) = engine.allocate(name)
        {
            return Ok(DnsResponse {
                id: 0,
                rcode: 0,
                truncated: false,
                answers: vec![wire::Record {
                    name: name.to_owned(),
                    qtype,
                    ttl: self.fake_ip_ttl,
                    data: wire::RecordData::A(ip),
                }],
            });
        }
        // 3. Real resolution through the plan.
        self.resolve(plan, name, qtype)
    }

    /// Synthetic hosts answer (config or OS hosts file layer).
    /// срез 12-32: a MULTI-IP hosts entry answers with EVERY IP of
    /// the query family (the reference handleIPs filters by qtype —
    /// A gets IPv4 only, AAAA IPv6 only; a missing family is
    /// NOERROR/NODATA). TTL 10 — D-64 п.5 (решение владельца 30.12):
    /// паритет handleIPs (middleware.go:61) и handleCName (:35).
    ///
    /// AUD-T2-25: функция обслуживает ТОЛЬКО A/AAAA — входной гейт
    /// стоит в `resolve_entry` (паритет `isIPRequest` —
    /// util.go:112-114: CNAME и прочие qtype эталон ведёт в реальную
    /// цепь, а НЕ в hosts-синтетикой). Прежняя «legacy
    /// single-record shape» для прочих qtype выдавала некорректную
    /// пару (qtype, RDATA) — аудиторская форма «Type 65 с четырьмя
    /// октетами адреса»; `_`-ветка теперь защитная (достижима лишь
    /// при прямом вызове в обход гейта) и пуста — некорректная
    /// форма хуже пустой.
    fn synthetic_hosts(
        &mut self,
        name: &str,
        qtype: Qtype,
        ips: &[std::net::IpAddr],
    ) -> DnsResponse {
        let answers = match qtype {
            Qtype::A => ips
                .iter()
                .filter_map(|ip| match ip {
                    std::net::IpAddr::V4(v4) => Some(wire::Record {
                        name: name.to_owned(),
                        qtype,
                        ttl: 10,
                        data: wire::RecordData::A(*v4),
                    }),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect(),
            Qtype::Aaaa => ips
                .iter()
                .filter_map(|ip| match ip {
                    std::net::IpAddr::V6(v6) => Some(wire::Record {
                        name: name.to_owned(),
                        qtype,
                        ttl: 10,
                        data: wire::RecordData::Aaaa(*v6),
                    }),
                    std::net::IpAddr::V4(_) => None,
                })
                .collect(),
            // AUD-T2-25: защитная ветка — входной гейт (resolve_entry)
            // отсекает не-IP qtype раньше.
            _ => Vec::new(),
        };
        let resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers,
        };
        // AUD-T2-14: hosts-слой ПИШЕТ в таблицу ip→host (паритет
        // `withHosts` — middleware.go:64-66,72-74: TTL записи = 10;
        // гейта глобального unicast НЕТ — приватные hosts-записи в
        // таблице живут, паритет).
        self.record_mapping(&resp, name, false);
        resp
    }

    /// AUD-T2-14 (DNS-03 Redir-Host паритет `withMapping` —
    /// `dns/middleware.go:99-147`): выучить IP→домен из принятого
    /// ответа — каждый A/AAAA-ответ пишет `ip → name` с TTL записи
    /// (минимум 1 секунда — middleware.go:137-139).
    ///
    /// `global_only` — гейт ГЛОБАЛЬНОГО UNICAST-а по пути ЗАПИСИ
    /// (паритет: `withMapping` проверяет `IsGlobalUnicast` —
    /// middleware.go:132-134; `withHosts` НЕ проверяет —
    /// middleware.go:64-66): сетевой путь — `true` (приватные
    /// адреса в таблицу не попадают), hosts-путь — `false`
    /// (приватные hosts-записи в таблице ЖИВУТ, паритет).
    /// Классификатор — `rebind::is_private_addr` (DNS-06,
    /// стабильный): строгий комплемент ≈ Go `IsGlobalUnicast`
    /// (IANA special-purpose регистр); `IpAddr::is_global` —
    /// нестабилен (недоступен на MSRV).
    ///
    /// Граница (документировано): запись сетевого пути — на
    /// ПОЗИТИВНОМ пути [`Self::accept_response`]; негативные
    /// ответы (NXDOMAIN/NODATA) секций ответов не несут — запись
    /// была бы no-op. Гейт `global_only` сетевого пути —
    /// defense-in-depth за DNS-06 rebinding guard (приватный
    /// ответ для имени отклоняется РАНО — до записи).
    /// Таблица отсутствует (режим normal) — no-op.
    fn record_mapping(&mut self, resp: &DnsResponse, name: &str, global_only: bool) {
        let Some(mapping) = self.mapping.as_mut() else {
            return;
        };
        for record in &resp.answers {
            let ip = match record.data {
                wire::RecordData::A(v4) => std::net::IpAddr::V4(v4),
                wire::RecordData::Aaaa(v6) => std::net::IpAddr::V6(v6),
                _ => continue,
            };
            if !global_only || !crate::rebind::is_private_addr(ip) {
                mapping.set(ip, name, record.ttl);
            }
        }
    }

    /// Reverse lookup: fake IP → original name (routing layer input).
    pub fn fake_reverse(&self, ip: std::net::IpAddr) -> Option<String> {
        self.fakeip.as_ref()?.reverse(ip)
    }

    /// AUD-T2-14 (DNS-03): поиск имени по IP для хост-фида — паритет
    /// `ResolverEnhancer.FindHostByIP` (enhancer.go:92-112): СНАЧАЛА
    /// таблица fake-IP (синтетические адреса), затем выученная
    /// таблица реальных IP→домен (чтение туннельным хост-фидом —
    /// паритет `tunnel.go:299`). Имена НИКОГДА не выдумываются: в
    /// таблице живут только записи, выученные из реальных DNS-
    /// ответов и hosts-слоя.
    pub fn host_for(&mut self, ip: std::net::IpAddr) -> Option<String> {
        if let Some(name) = self.fakeip.as_ref().and_then(|engine| engine.reverse(ip)) {
            return Some(name);
        }
        self.mapping.as_mut().and_then(|mapping| mapping.get(ip))
    }

    /// AUD-T2-14: таблица IP→домен (наблюдаемость/тестовый хук —
    /// `None` в режиме normal, паритет `NewEnhancer`
    /// enhancer.go:180-192).
    #[must_use]
    pub fn host_mapping(&self) -> Option<&HostMapping> {
        self.mapping.as_ref()
    }

    /// AUD-T2-14: мутабельный доступ к таблице IP→домен (поверхность
    /// очистки/тестовые сценарии — та же дисциплина, что у
    /// [`Self::fakeip_engine`]).
    #[must_use]
    pub fn host_mapping_mut(&mut self) -> Option<&mut HostMapping> {
        self.mapping.as_mut()
    }

    /// Purge expired answer-cache entries (11-2c separate cleaning):
    /// the cache and the Fake-IP table are SEPARATE stores with
    /// separate lifetimes (cache entries expire by their answer TTL;
    /// fake-ip bindings by the engine TTL) and each purges through
    /// its own surface — one purge never touches the other store.
    /// Scheduling is ON-DEMAND: this synchronous layer owns no
    /// background timer; the runtime caller decides the cadence (the
    /// 11-2c documented decision).
    pub fn purge_expired_cache(&mut self) -> usize {
        self.cache.purge_expired()
    }

    /// Purge expired fake-ip bindings (11-2c separate cleaning — the
    /// mirror of [`OrchestratedResolver::purge_expired_cache`]: a
    /// resolver without a fake-ip engine purges zero and the answer
    /// cache stays untouched).
    pub fn purge_expired_fake_ips(&mut self) -> usize {
        self.fakeip
            .as_mut()
            .map_or(0, |engine| engine.purge_expired())
    }

    /// AUD-T2-22 (DNS-04 «независимая очистка» + паритет флеш-
    /// эндпоинтов эталона — `hub/route/cache.go:11-30`): ПОЛНЫЙ
    /// флеш кэша ответов (зеркало [`Self::purge_expired_cache`] —
    /// та чистит ТОЛЬКО истёкшее; эталонный `/dns/flush` стирает
    /// всё). Потребители — поверхности слота/пайплайна (раздельные
    /// вызовы: кэш и таблица fake-IP не пересекаются).
    pub fn flush_cache(&mut self) -> usize {
        self.cache.clear()
    }

    /// AUD-T2-22: ПОЛНЫЙ флеш таблицы fake-IP (зеркало
    /// [`Self::purge_expired_fake_ips`] — паритет `/fakeip/flush`,
    /// `hub/route/cache.go:13,18-24`).
    pub fn flush_fake_ips(&mut self) -> usize {
        self.fakeip.as_mut().map_or(0, |engine| engine.clear())
    }

    /// The DNSSEC gate state (observability hook — the stage-11
    /// factory wiring report surface; mirrors the DnsCache len/is_empty
    /// test-hook precedent).
    #[must_use]
    pub fn dnssec_enabled(&self) -> bool {
        self.dnssec
    }

    /// The router seam state (AUD-T2-02 observability hook — same
    /// precedent as [`Self::dnssec_enabled`]): the composition layer
    /// verifies that a recovery rebind CARRIED the live router through
    /// the rebuild (routed endpoints must survive the recovery event).
    #[must_use]
    pub fn endpoint_router(&self) -> Option<&Arc<dyn EndpointRouter>> {
        self.router.as_ref()
    }

    /// Resolve one name through a policy plan (hosts shortcut included;
    /// [`OrchestratedResolver::resolve_entry`] is the full entry point
    /// adding the fake-ip front and OS hosts file layers).
    pub fn resolve(
        &mut self,
        plan: &ResolutionPlan,
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, OrchestratorError> {
        // Layer 0: hosts shortcut — synthesize an A/AAAA response
        // (срез 12-32: whole IP list, family-filtered; a domain
        // plan unwinds at the policy holder).
        match plan {
            ResolutionPlan::Hosts(ips) => {
                return Ok(self.synthetic_hosts(name, qtype, ips));
            }
            ResolutionPlan::HostsDomain(_) => {
                return Err(OrchestratorError::HostsDomainUnwinding);
            }
            ResolutionPlan::Chain(..) => {}
        }
        let ResolutionPlan::Chain(endpoints, fallback, fallback_policy) = plan else {
            return Err(OrchestratorError::AllEndpointsFailed(
                "hosts plan already handled".into(),
            ));
        };
        // Cache-first (audit DNS-CACHE-2 / DNS-04 + AUD-T2-22
        // проводка): ответ кэша выдаётся ПЕРЕД сетью. AUD-T2-22
        // (свойства DNS-04 в синхронной семантике — D-26):
        // - свежая запись с остатком БОЛЬШЕ окна prefetch → выдаётся
        //   сразу (быстрый путь прежний);
        // - свежая запись В окне prefetch → синхронное обновление
        //   перед выдачей; при провале выдаётся существующая
        //   (свойство prefetch: околоистекающая запись обновляется
        //   на доступе, а не после истечения);
        // - истёкшая запись В окне stale → обновление; при провале
        //   выдаётся stale (TTL 0 — AUD-T2-09); эталон выдаёт stale
        //   НЕМЕДЛЕННО + фоновое обновление (resolver.go:170-180) —
        //   у синхронного слоя потоков НЕТ, обновление
        //   синхронное (документированная дивергенция);
        // - планы с `rcode://`-эндпоинтом кэш ПРОПУСКАЮТ: блокирующая
        //   политика не должна затеняться кэшированным реальным
        //   ответом раннего плана того же имени;
        // - записи пишутся ТОЛЬКО верифицированными сетевыми ответами
        //   (см. `accept_response`) — кэш-хиты наследуют гарантии
        //   DNS-SEC-1 своей записи.
        //
        // Coalescing (AUD-T2-22 — эталонный singleflight
        // resolver.go:223): эталон объединяет одинаковые КОНКУРЕНТНЫЕ
        // запросы в один uplink-фетч. Архитектура Aeris сохраняет
        // свойство СТРУКТУРНО, без таблицы singleflight: резолвер
        // берёт `&mut self` (сериализация на уровне типов — два
        // вызывающих одновременно внутри НЕ могут), прод-потребители
        // оборачивают инстанс замком слота (DnsRelaySlot — живой
        // объём однопоточен), а cache-first обслуживает второй и
        // последующие запросы одинакового всплеска из кэша после
        // завершения первого фетча (один uplink-фетч на всплеск).
        let policy_shortcircuit = endpoints
            .iter()
            .chain(fallback)
            .any(|ep| matches!(ep.kind, EndpointKind::Rcode(_)));
        // Ответ, выдаваемый при ПРОВАЛЕ обновления (prefetch —
        // существующая свежая запись; stale — устаревшее значение).
        // `None` — промах / истечение вне окна: обычный вердикт фетча.
        let mut refresh_fallback: Option<DnsResponse> = None;
        if !policy_shortcircuit {
            let (fresh, stale) =
                self.cache
                    .get_stale(name, qtype, Duration::from_secs(STALE_WINDOW_SECS));
            if let Some(hit) = fresh {
                let near_expiry = self.cache.needs_prefetch(
                    name,
                    qtype,
                    Duration::from_secs(PREFETCH_WINDOW_SECS),
                );
                if !near_expiry {
                    return Ok(hit);
                }
                refresh_fallback = Some(hit);
            } else {
                refresh_fallback = stale;
            }
        }
        let mut errors = Vec::new();

        // Primary chain.
        if let Some(resp) = self.try_chain(endpoints, name, qtype, &mut errors) {
            // AUD-T2-05 (паритет resolver.go:324-342): при установленной
            // фолбэк-цепи успешный ответ основной цепи ПРОВЕРЯЕТСЯ —
            // ответ БЕЗ IP-записей (NODATA/CNAME-only) или ответ с IP,
            // совпавшим с ipcidr-фильтром → ответ фолбэка ЗАМЕЩАЕТ
            // основной. [`FallbackPolicy::Never`] (policy-совпадение —
            // паритет ipExchange:300-303) проверки не проходит.
            let triggered = match fallback_policy {
                FallbackPolicy::Never => false,
                FallbackPolicy::OnFailureOrIpMatch(filter) => {
                    Self::answer_triggers_fallback(&resp, filter)
                }
            };
            if !triggered || fallback.is_empty() {
                // Паритет: r.fallback == nil → основной ответ
                // (resolver.go:314-318); триггер без фолбэк-цепи —
                // замещать нечем (скрытых фолбэков нет — AGENTS §2).
                return Ok(resp);
            }
            if let Some(fb) = self.try_chain(fallback, name, qtype, &mut errors) {
                return Ok(fb);
            }
            // Провал фолбэка ПОСЛЕ триггера — честный отказ (паритет:
            // ошибка фолбэка замещает основной ответ —
            // resolver.go:340-341; основной ответ НЕ тихо сохраняется).
            // AUD-T2-22: если обновление шло при наличии
            // существующего ответа (prefetch/stale) — выдаётся он
            // (живучесть DNS-04 при мёртвом апстриме).
            if let Some(hit) = refresh_fallback {
                return Ok(hit);
            }
            return Err(OrchestratorError::AllEndpointsFailed(errors.join("; ")));
        }
        // Fallback chain (на провал основной — паритет
        // ipExchange:337-341; [`FallbackPolicy::Never`] — БЕЗ фолбэка).
        if matches!(fallback_policy, FallbackPolicy::OnFailureOrIpMatch(_))
            && !fallback.is_empty()
            && let Some(resp) = self.try_chain(fallback, name, qtype, &mut errors)
        {
            return Ok(resp);
        }
        // AUD-T2-22: живучесть DNS-04 — провал цепи при обновлении
        // существующего ответа (prefetch/stale) выдаёт его.
        if let Some(hit) = refresh_fallback {
            return Ok(hit);
        }
        Err(OrchestratorError::AllEndpointsFailed(errors.join("; ")))
    }

    /// Ответ-триггер фолбэка (AUD-T2-05 — паритет `msgToIP` @
    /// util.go:304-322 + `resolver.go:325-335`): ответ секции ANSWER
    /// БЕЗ IP-записей (A/AAAA — NODATA/CNAME-only) → фолбэк-запрос
    /// (эталоновский fall-through `len(ips)==0`); ЛЮБОЙ IP ответа,
    /// совпавший с ipcidr-фильтром → фолбэк-запрос (его ответ
    /// замещает основной). Пустой фильтр — действует только правило
    /// «ноль IP» (паритет: `shouldIPFallback` при пустом списке —
    /// false, resolver.go:120-127).
    fn answer_triggers_fallback(resp: &DnsResponse, filter: &FallbackIpMatcher) -> bool {
        let mut has_ip = false;
        for record in &resp.answers {
            let ip = match &record.data {
                RecordData::A(ip) => IpAddr::V4(*ip),
                RecordData::Aaaa(ip) => IpAddr::V6(*ip),
                // Прочие типы (CNAME/HTTPS/…) IP не дают — паритет
                // msgToIP (`default: continue`).
                _ => continue,
            };
            has_ip = true;
            if filter.contains(ip) {
                return true;
            }
        }
        !has_ip
    }

    /// Try endpoints in order. Per-kind handling (stage 7 remainder):
    /// - `rcode://` short-circuits with a synthesized answer (no
    ///   network, no cache — the reference `batchExchange` returns the
    ///   rcode client's answer directly);
    /// - `system`/`dhcp` expand to server lists and fail over
    ///   sequentially (the reference races them in parallel —
    ///   documented deviation);
    /// - plain UDP retries over TCP on TC=1 (reference `dns/client.go`);
    /// - other kinds build their transport as before.
    ///
    /// Well-formed rcode-0 answers with data pass the rebinding guard
    /// and are cached; everything else moves to the next endpoint.
    fn try_chain(
        &mut self,
        endpoints: &[ResolverEndpoint],
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        for ep in endpoints {
            match &ep.kind {
                EndpointKind::Rcode(code) => {
                    // Synthesize from the query wire; short-circuit.
                    // LOCAL_SYNTH_ID: this answer never crosses the wire.
                    let wire = match wire::encode_query_plain(LOCAL_SYNTH_ID, name, qtype) {
                        Ok(w) => w,
                        Err(e) => {
                            errors.push(format!("rcode: encode: {e}"));
                            continue;
                        }
                    };
                    match wire::encode_rcode_response(&wire, *code)
                        .and_then(|raw| wire::parse_response(&raw))
                    {
                        Ok(resp) => return Some(resp),
                        Err(e) => {
                            errors.push(format!("rcode: {e}"));
                            continue;
                        }
                    }
                }
                EndpointKind::System => {
                    let servers = match self.system.refresh() {
                        Ok(s) if !s.is_empty() => s.to_vec(),
                        Ok(_) => {
                            // Fail closed: no undeclared public fallback
                            // (module docs of `crate::system`).
                            errors.push("system: no OS resolvers (fail-closed)".to_owned());
                            continue;
                        }
                        Err(e) => {
                            errors.push(format!("system: {e}"));
                            continue;
                        }
                    };
                    if let Some(resp) = self.try_servers(&servers, name, qtype, "system", errors) {
                        return Some(resp);
                    }
                }
                EndpointKind::Dhcp(iface) => {
                    let servers = match self.dhcp.servers(iface) {
                        Ok(s) if !s.is_empty() => s,
                        Ok(_) => {
                            errors.push(format!("dhcp://{iface}: no DNS servers"));
                            continue;
                        }
                        Err(e) => {
                            errors.push(format!("dhcp://{iface}: {e}"));
                            continue;
                        }
                    };
                    let label = format!("dhcp://{iface}");
                    if let Some(resp) = self.try_servers(&servers, name, qtype, &label, errors) {
                        return Some(resp);
                    }
                }
                _ => {
                    if let Some(resp) = self.try_transport_endpoint(ep, name, qtype, errors) {
                        return Some(resp);
                    }
                }
            }
        }
        None
    }

    /// Sequential failover over an expanded server list (system/dhcp
    /// endpoints), UDP-first with the TC=1 → TCP retry rule.
    fn try_servers(
        &mut self,
        servers: &[std::net::IpAddr],
        name: &str,
        qtype: Qtype,
        label: &str,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        for addr in servers {
            let socket = std::net::SocketAddr::new(*addr, 53);
            match self.query_plain_udp(socket, name, qtype) {
                Ok((resp, raw)) => {
                    // DNSSEC off-path fetching goes back to the same
                    // server that answered (gated on `dnssec`).
                    let fetcher = self.dnssec_fetcher_plain(*addr, 53);
                    let inputs = fetcher
                        .as_ref()
                        .map(|f| (raw.as_slice(), f as &dyn DnssecFetcher));
                    if let Some(resp) =
                        self.accept_response(resp, inputs, name, qtype, label, errors)
                    {
                        return Some(resp);
                    }
                }
                Err(e) => errors.push(format!("{label} {addr}: {e}")),
            }
        }
        None
    }

    /// Transport-kind endpoint execution (plain/tcp/encrypted).
    fn try_transport_endpoint(
        &mut self,
        ep: &ResolverEndpoint,
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        // D13 routed endpoint (срез 12-38): the effective routing
        // target rides the injected seam — the routing intent is
        // never silently dropped to a direct dial.
        if let Some(target) = ep.group.as_deref() {
            return self.try_routed_endpoint(ep, target, name, qtype, errors);
        }
        // Plain: UDP-first with TC=1 → TCP retry (reference parity).
        if ep.kind == EndpointKind::Plain {
            let ip: std::net::IpAddr = match ep.host.parse() {
                Ok(ip) => ip,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            };
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            return match self.query_plain_udp(addr, name, qtype) {
                Ok((resp, raw)) => {
                    let fetcher = self.dnssec_fetcher(ep);
                    let inputs = fetcher
                        .as_ref()
                        .map(|f| (raw.as_slice(), f as &dyn DnssecFetcher));
                    self.accept_response(resp, inputs, name, qtype, "plain", errors)
                }
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    None
                }
            };
        }
        // Tcp: TCP only, no UDP downgrade (reference tcp schema).
        if ep.kind == EndpointKind::Tcp {
            let ip: std::net::IpAddr = match ep.host.parse() {
                Ok(ip) => ip,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            };
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            // DNSSEC on: request RRSIGs in-band (DO bit); otherwise keep
            // the reference plain encoding (EDNS0 4096, no DO).
            // DNS-SEC-1: fresh CSPRNG id per query, verified on arrival.
            let qid = match query_id() {
                Ok(id) => id,
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            };
            let wire = match if self.dnssec {
                wire::encode_query_do(qid, name, qtype)
            } else {
                wire::encode_query_plain(qid, name, qtype)
            } {
                Ok(w) => w,
                Err(e) => {
                    errors.push(format!("encode: {e}"));
                    return None;
                }
            };
            let result: Result<(DnsResponse, Vec<u8>), String> = TcpTransport { addr }
                .query(&wire)
                .map_err(|e| e.to_string())
                .and_then(|raw| {
                    Self::parse_verified(&raw, &wire, name, qtype).map(|resp| (resp, raw))
                });
            return match result {
                Ok((resp, raw)) => {
                    let fetcher = self.dnssec_fetcher(ep);
                    let inputs = fetcher
                        .as_ref()
                        .map(|f| (raw.as_slice(), f as &dyn DnssecFetcher));
                    self.accept_response(resp, inputs, name, qtype, "tcp", errors)
                }
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    None
                }
            };
        }
        // Encrypted kinds via build_transport.
        let transport = match self.build_transport(ep) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        // DNSSEC on: request RRSIGs in-band (DO bit); otherwise the
        // reference no-EDNS encoding (mihomo encrypted queries).
        // DNS-SEC-1: fresh CSPRNG id per query, verified on arrival.
        // AUD-T2-12: DoQ-провод несёт нормативный нулевой id.
        let qid = match query_id() {
            Ok(id) => id,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        let wire_id = wire_id_for(&ep.kind, qid);
        let wire = match if self.dnssec {
            wire::encode_query_do(wire_id, name, qtype)
        } else {
            wire::encode_query(wire_id, name, qtype)
        } {
            Ok(w) => w,
            Err(e) => {
                errors.push(format!("encode: {e}"));
                return None;
            }
        };
        let result = match transport.query(&wire) {
            Ok(raw) => Self::parse_verified(&raw, &wire, name, qtype).map(|mut resp| {
                // AUD-T2-12: исходный transaction id — обратно в ответ
                // (для DoQ сверка шла с нормативным нулём).
                restore_transaction_id(&mut resp, qid);
                (resp, raw)
            }),
            Err(e) => Err(e.to_string()),
        };
        match result {
            Ok((resp, raw)) => {
                let fetcher = self.dnssec_fetcher(ep);
                let inputs = fetcher
                    .as_ref()
                    .map(|f| (raw.as_slice(), f as &dyn DnssecFetcher));
                self.accept_response(resp, inputs, name, qtype, &ep.host, errors)
            }
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                None
            }
        }
    }

    /// One routed endpoint execution (D13, срез 12-38): the transport
    /// comes from the seam ([`EndpointRouter`]); the Plain kind keeps
    /// the UDP-first TC=1 → TCP retry rule THROUGH THE SAME SEAM
    /// (reference parity: dns/client.go truncation rule +
    /// dns_dialer.go reuses one adapter for both legs). The encoding
    /// discipline mirrors the direct paths (DO bit under the DNSSEC
    /// gate; the plain EDNS0 encoding for Plain/Tcp).
    fn try_routed_endpoint(
        &mut self,
        ep: &ResolverEndpoint,
        target: &str,
        name: &str,
        qtype: Qtype,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        let router = match self.router.as_ref() {
            Some(router) => router,
            None => {
                // Fail closed: the routing intent is never silently
                // dropped to a direct dial.
                errors.push(format!(
                    "{}: routed endpoint requires the router seam (fail-closed)",
                    ep.host
                ));
                return None;
            }
        };
        // DNS-SEC-1: fresh CSPRNG id; the TC retry reuses the same
        // wire (and therefore the same id) — both legs verify against it.
        // AUD-T2-12: DoQ-провод несёт нормативный нулевой id.
        let qid = match query_id() {
            Ok(id) => id,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        let wire_id = wire_id_for(&ep.kind, qid);
        let wire = match if self.dnssec {
            wire::encode_query_do(wire_id, name, qtype)
        } else if ep.kind == EndpointKind::Plain || ep.kind == EndpointKind::Tcp {
            wire::encode_query_plain(wire_id, name, qtype)
        } else {
            wire::encode_query(wire_id, name, qtype)
        } {
            Ok(w) => w,
            Err(e) => {
                errors.push(format!("encode: {e}"));
                return None;
            }
        };
        let transport = match router.transport_for(ep, target) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        let mut raw = match transport.query(&wire) {
            Ok(raw) => raw,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        let mut resp = match Self::parse_verified(&raw, &wire, name, qtype) {
            Ok(resp) => resp,
            Err(e) => {
                errors.push(format!("{}: {e}", ep.host));
                return None;
            }
        };
        // Plain over the seam: TC=1 → TCP retry through the same seam.
        if resp.truncated && ep.kind == EndpointKind::Plain {
            let tcp_ep = ResolverEndpoint {
                kind: EndpointKind::Tcp,
                host: ep.host.clone(),
                port: Some(ep.port.unwrap_or(53)),
                path: None, // TCP-фрейминг без URL-пути (AUD-T2-07).
                group: ep.group.clone(),
                params: ep.params.clone(),
            };
            let retried = router
                .transport_for(&tcp_ep, target)
                .and_then(|tcp| tcp.query(&wire).map_err(|e| e.to_string()))
                .and_then(|final_raw| {
                    Self::parse_verified(&final_raw, &wire, name, qtype).map(|r| (final_raw, r))
                });
            match retried {
                Ok((final_raw, retried_resp)) => {
                    raw = final_raw;
                    resp = retried_resp;
                }
                Err(e) => {
                    errors.push(format!("{}: {e}", ep.host));
                    return None;
                }
            }
        }
        // AUD-T2-12 (паритет defer'а mihomo doq.go): ответ DoQ прошёл
        // сверку с нормативным нулём — восстановить исходный
        // transaction id для downstream (для прочих kinds — no-op).
        restore_transaction_id(&mut resp, qid);
        let fetcher = self.dnssec_fetcher(ep);
        let inputs = fetcher
            .as_ref()
            .map(|f| (raw.as_slice(), f as &dyn DnssecFetcher));
        match ep.kind {
            EndpointKind::Plain => self.accept_response(resp, inputs, name, qtype, "plain", errors),
            EndpointKind::Tcp => self.accept_response(resp, inputs, name, qtype, "tcp", errors),
            _ => self.accept_response(resp, inputs, name, qtype, &ep.host, errors),
        }
    }

    /// Plain UDP query with EDNS0 and the reference TC=1 → TCP retry
    /// rule (`dns/client.go`: truncated UDP answers are retried over
    /// TCP). Returns the parsed response AND the raw wire of the final
    /// message — DNSSEC validation works on the raw sections because
    /// [`DnsResponse`] drops RRSIG/DNSKEY/DS carriers. With the DNSSEC
    /// gate on, the query carries the DO bit (RRSIGs in-band).
    fn query_plain_udp(
        &self,
        addr: std::net::SocketAddr,
        name: &str,
        qtype: Qtype,
    ) -> Result<(DnsResponse, Vec<u8>), String> {
        // DNS-SEC-1: fresh CSPRNG id per query; the TC=1 → TCP retry
        // reuses the same wire (and therefore the same id), so both
        // legs are verified against it.
        let qid = query_id()?;
        let wire = if self.dnssec {
            wire::encode_query_do(qid, name, qtype)
        } else {
            wire::encode_query_plain(qid, name, qtype)
        }
        .map_err(|e| e.to_string())?;
        let udp = UdpTransport { addr };
        let raw = udp.query(&wire).map_err(|e| e.to_string())?;
        let mut resp = Self::parse_verified(&raw, &wire, name, qtype)?;
        let mut final_raw = raw;
        if resp.truncated {
            let tcp = TcpTransport { addr };
            final_raw = tcp.query(&wire).map_err(|e| e.to_string())?;
            resp = Self::parse_verified(&final_raw, &wire, name, qtype)?;
        }
        Ok((resp, final_raw))
    }

    /// Parse one network response and verify it against the query that
    /// was sent (audit DNS-SEC-1, RFC 5452 §11 defense in depth):
    /// - the transaction id must echo the query id;
    /// - the question section must echo the queried name/qtype.
    ///
    /// A mismatch is a spoofing indicator: reject (fail-closed) so the
    /// plan fails over to the next endpoint. The kernel-level source
    /// filter in [`crate::transports::UdpTransport`] is the first line;
    /// these checks cover every transport kind (including source-
    /// spoofed packets that pass the filter).
    fn parse_verified(
        raw: &[u8],
        wire: &[u8],
        name: &str,
        qtype: Qtype,
    ) -> Result<DnsResponse, String> {
        let resp = wire::parse_response(raw).map_err(|e| e.to_string())?;
        // `wire` is always a query we encoded (≥ 12 bytes by contract
        // of `encode_query*`), so the id slice is in bounds.
        let expected_id = u16::from_be_bytes([wire[0], wire[1]]);
        if resp.id != expected_id {
            return Err(format!(
                "transaction id mismatch (got {:04x}, want {expected_id:04x})",
                resp.id
            ));
        }
        match wire::question_matches(raw, name, qtype) {
            Ok(true) => Ok(resp),
            Ok(false) => Err("question section does not echo the query".to_owned()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Accept-or-reject one real-resolution answer: rebinding guard,
    /// optional DNSSEC gate, cache on success, typed error accumulation
    /// otherwise. `dnssec_inputs` carries the raw wire image of the
    /// final message (parsed [`DnsResponse`] drops the RRSIG carriers)
    /// and the off-path fetch endpoint; an active gate without inputs
    /// fails closed (Indeterminate → reject).
    fn accept_response(
        &mut self,
        resp: DnsResponse,
        dnssec_inputs: DnssecInputs<'_>,
        name: &str,
        qtype: Qtype,
        label: &str,
        errors: &mut Vec<String>,
    ) -> Option<DnsResponse> {
        if resp.rcode == 0 && !resp.answers.is_empty() {
            // DNS-06 rebinding guard: private-space answers for a
            // public name reject the response (fail-closed).
            if let crate::rebind::RebindGuard::Rejected(private) =
                crate::rebind::guard_response(&resp, name)
            {
                errors.push(format!("{label}: rebinding guard rejected ({private:?})"));
                return None;
            }
            // DNSSEC gate (D-51, opt-in `dnssec`): validate the answer
            // chain to the IANA root anchors. Bogus/Indeterminate reject
            // (fail-closed) so the plan fails over to the next endpoint;
            // the rejected answer is never cached.
            if self.dnssec {
                let verdict = match dnssec_inputs {
                    Some((raw, fetcher)) => self.validate_answer(raw, fetcher, name, qtype),
                    // Unreachable from the try_chain paths (an active
                    // gate always builds both pieces); fail closed as a
                    // security invariant (D-35).
                    None => ChainVerdict::Indeterminate("dnssec inputs unavailable".into()),
                };
                if !verdict.is_acceptable() {
                    errors.push(format!("{label}: dnssec {verdict:?}"));
                    return None;
                }
            }
            self.cache.put(name, qtype, resp.clone());
            // AUD-T2-14: реальный ответ ПИШЕТ в таблицу IP→домен
            // (паритет `withMapping` — middleware.go:99-147):
            // выученное имя читает туннельный хост-фид
            // ([`Self::host_for`]) — редирект-хост-режим
            // восстанавливает домен IP-потока БЕЗ сниффера.
            self.record_mapping(&resp, name, true);
            return Some(resp);
        }
        // AUD-T2-06 fix (DNS-04 parity): authoritative NEGATIVE answers
        // are valid results, not failures. The reference turns into an
        // error ONLY the transport failure and the SERVFAIL/REFUSED
        // rcodes (`batchExchange`, dns/util.go:415-439); a well-formed
        // NXDOMAIN or NOERROR/NODATA is returned to the caller and
        // cached (`putMsgToCache`, dns/util.go:60-86 — negative TTL).
        // Previously such answers fell through to the error push here →
        // a single-upstream plan answered SERVFAIL for names that simply
        // do not exist (the relay echoed ServerFailure, dns_relay.rs).
        if resp.rcode == 3 || resp.rcode == 0 {
            // rcode 3 = NXDOMAIN; rcode 0 with zero answers = NODATA.
            // Boundaries (documented, honest scope):
            // (1) the DNSSEC gate stays on the positive path — negative
            //     validation (NSEC/NSEC3 proofs) is not implemented and
            //     the reference does not do it either (dnssec opt-in,
            //     D-51); the DNS-SEC-1 structural checks still applied —
            //     `parse_verified` (id + question echo) ran BEFORE this
            //     function, and the kernel source filter guards the
            //     datagram origin;
            // (2) the rebinding guard has nothing to guard — the answer
            //     set is empty;
            // (3) the cache stores the negative under the bounded
            //     [`DnsCache`] negative TTL (cache.rs — existing shape).
            self.cache.put(name, qtype, resp.clone());
            return Some(resp);
        }
        errors.push(format!("{label}: rcode={}", resp.rcode));
        None
    }

    /// Validate one network answer up to the root anchors (P3-B). Raw
    /// wire in → [`ChainVerdict`] out; structural defects (parse
    /// failure) map to [`ChainVerdict::Indeterminate`] — fail closed
    /// (D-35).
    fn validate_answer(
        &self,
        raw: &[u8],
        fetcher: &dyn DnssecFetcher,
        name: &str,
        qtype: Qtype,
    ) -> ChainVerdict {
        let secs = match crate::dnssec::parse_sections(raw) {
            Ok(s) => s,
            Err(e) => {
                return ChainVerdict::Indeterminate(format!("parse answer sections: {e}"));
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        crate::dnssec::validate_chain_to_root(
            &secs,
            &crate::dnssec::root_anchors(),
            now,
            fetcher,
            name,
            qtype as u16,
        )
    }

    /// Off-path DNSSEC fetch endpoint for a configured resolver
    /// endpoint. `None` when the gate is off (no fetcher is ever built,
    /// so no off-path traffic when `dnssec` is disabled).
    fn dnssec_fetcher(&self, ep: &ResolverEndpoint) -> Option<EndpointFetcher> {
        if !self.dnssec {
            return None;
        }
        Some(EndpointFetcher {
            bootstrap: self.bootstrap.clone(),
            tls: self.tls.clone(),
            endpoint: ep.clone(),
            router: self.router.clone(),
        })
    }

    /// Off-path DNSSEC fetch endpoint for a bare server address — the
    /// system/dhcp kinds expand to IP lists without a configured
    /// endpoint, so the answering server itself is the fetch target.
    fn dnssec_fetcher_plain(&self, addr: std::net::IpAddr, port: u16) -> Option<EndpointFetcher> {
        if !self.dnssec {
            return None;
        }
        Some(EndpointFetcher {
            bootstrap: self.bootstrap.clone(),
            tls: self.tls.clone(),
            endpoint: ResolverEndpoint {
                kind: EndpointKind::Plain,
                host: addr.to_string(),
                port: Some(port),
                path: None, // system/dhcp-разворачивание без пути.
                group: None,
                params: std::collections::BTreeMap::new(),
            },
            // The system/dhcp expansion never carries a routing target
            // (D13): the seam is irrelevant for the plain fetch.
            router: None,
        })
    }

    /// Build one transport for an endpoint (see [`build_transport_for`]).
    fn build_transport(
        &self,
        ep: &ResolverEndpoint,
    ) -> Result<Arc<dyn DnsTransport>, OrchestratorError> {
        build_transport_for(&self.bootstrap, &self.tls, ep)
    }
}

/// Build one transport for an endpoint (shared by the resolver and the
/// DNSSEC off-path fetcher): named hosts resolve through `bootstrap`,
/// encrypted kinds through the TLS provider. System/dhcp/rcode kinds
/// never build transports (callers handle them); fail closed if reached.
fn build_transport_for(
    bootstrap: &BootstrapResolver,
    tls: &TlsConfigProvider,
    ep: &ResolverEndpoint,
) -> Result<Arc<dyn DnsTransport>, OrchestratorError> {
    // Routed endpoints never build direct transports (D13, срез
    // 12-38): the router seam owns their transport construction;
    // fail closed if ever reached.
    if ep.group.is_some() {
        return Err(OrchestratorError::AllEndpointsFailed(
            "routed endpoint requires the router seam".into(),
        ));
    }
    match &ep.kind {
        EndpointKind::Plain => {
            let ip: std::net::IpAddr = ep
                .host
                .parse::<std::net::IpAddr>()
                .map_err(|e| OrchestratorError::Tls(e.to_string()))?;
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            Ok(Arc::new(UdpTransport { addr }))
        }
        EndpointKind::Tcp => {
            let ip: std::net::IpAddr = ep
                .host
                .parse::<std::net::IpAddr>()
                .map_err(|e| OrchestratorError::Tls(e.to_string()))?;
            let addr = std::net::SocketAddr::new(ip, ep.port.unwrap_or(53));
            Ok(Arc::new(TcpTransport { addr }))
        }
        EndpointKind::Doh => {
            let resolved = bootstrap.resolve(&ep.host, ep.port.unwrap_or(443))?;
            let config = (tls)().map_err(OrchestratorError::Tls)?;
            Ok(Arc::new(DohTransport {
                addr: resolved.addr,
                // AUD-T2-07 (паритет config.go:1244-1247): явный
                // путь эндпоинта едет в GET; дефолт —
                // `DEFAULT_DOH_PATH`.
                path: ep
                    .path
                    .clone()
                    .unwrap_or_else(|| crate::transports::DEFAULT_DOH_PATH.to_owned()),
                server_name: ep.host.clone(),
                config,
            }))
        }
        EndpointKind::DohPlain => {
            let resolved = bootstrap.resolve(&ep.host, ep.port.unwrap_or(80))?;
            Ok(Arc::new(DohPlainTransport {
                addr: resolved.addr,
                // AUD-T2-07: явный путь эндпоинта (см. выше).
                path: ep
                    .path
                    .clone()
                    .unwrap_or_else(|| crate::transports::DEFAULT_DOH_PATH.to_owned()),
                server_name: ep.host.clone(),
            }))
        }
        EndpointKind::Dot => {
            let resolved = bootstrap.resolve(&ep.host, ep.port.unwrap_or(853))?;
            let config = (tls)().map_err(OrchestratorError::Tls)?;
            Ok(Arc::new(DotTransport {
                addr: resolved.addr,
                server_name: ep.host.clone(),
                config,
            }))
        }
        EndpointKind::Doq => {
            let resolved = bootstrap.resolve(&ep.host, ep.port.unwrap_or(853))?;
            let config = (tls)().map_err(OrchestratorError::Tls)?;
            Ok(Arc::new(crate::doq::DoqTransport {
                addr: resolved.addr,
                server_name: ep.host.clone(),
                config,
            }))
        }
        // Unreachable: try_chain handles these kinds before
        // transport construction; fail closed if ever reached.
        EndpointKind::System | EndpointKind::Dhcp(_) | EndpointKind::Rcode(_) => {
            Err(OrchestratorError::AllEndpointsFailed(
                "system/dhcp/rcode kinds do not build transports".into(),
            ))
        }
    }
}

/// Transport-backed off-path DNSSEC fetcher (D-51): issues DS/DNSKEY
/// queries with the DO bit to the endpoint that answered the primary
/// query, returning the full parsed sections so RRSIG carriers come
/// along. Owns clones of the bootstrap chain and TLS provider, so it
/// never borrows the resolver (fetch happens while the resolver is
/// mutably borrowed for caching).
struct EndpointFetcher {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    endpoint: ResolverEndpoint,
    /// Routing seam clone (D13, срез 12-38): a grouped endpoint routes
    /// its off-path fetch through the seam; `None` — a grouped fetch
    /// fails closed.
    router: Option<Arc<dyn EndpointRouter>>,
}

impl EndpointFetcher {
    /// One query round-trip: transport query with TC=1 → TCP retry for
    /// plain UDP endpoints (the reference parity rule; encrypted and
    /// TCP transports never truncate).
    fn query_roundtrip(&self, wire: &[u8]) -> Result<Vec<u8>, DnssecFetchError> {
        // D13: grouped endpoints route through the seam; direct
        // endpoints build their transport as before.
        let transport: Arc<dyn DnsTransport> = match self.endpoint.group.as_deref() {
            Some(target) => {
                let router = self.router.as_ref().ok_or_else(|| {
                    DnssecFetchError(
                        "routed endpoint requires the router seam (fail-closed)".to_owned(),
                    )
                })?;
                router
                    .transport_for(&self.endpoint, target)
                    .map_err(DnssecFetchError)?
            }
            None => build_transport_for(&self.bootstrap, &self.tls, &self.endpoint)
                .map_err(|e| DnssecFetchError(e.to_string()))?,
        };
        let mut raw = transport
            .query(wire)
            .map_err(|e| DnssecFetchError(e.to_string()))?;
        // TC bit (RFC 1035 §4.1.1): flags byte 2, bit 0x02.
        let truncated = raw.len() >= 4 && raw[2] & 0x02 != 0;
        if truncated && self.endpoint.kind == EndpointKind::Plain {
            // The retry leg mirrors the primary routing (D13): grouped
            // → through the seam (Tcp clone), direct → TcpTransport.
            match self.endpoint.group.as_deref() {
                Some(target) => {
                    let router = self.router.as_ref().ok_or_else(|| {
                        DnssecFetchError(
                            "routed endpoint requires the router seam (fail-closed)".to_owned(),
                        )
                    })?;
                    let tcp_ep = ResolverEndpoint {
                        kind: EndpointKind::Tcp,
                        host: self.endpoint.host.clone(),
                        port: Some(self.endpoint.port.unwrap_or(53)),
                        path: None, // TCP-фрейминг без URL-пути (AUD-T2-07).
                        group: self.endpoint.group.clone(),
                        params: self.endpoint.params.clone(),
                    };
                    raw = router
                        .transport_for(&tcp_ep, target)
                        .map_err(DnssecFetchError)?
                        .query(wire)
                        .map_err(|e| DnssecFetchError(e.to_string()))?;
                }
                None => {
                    let ip: std::net::IpAddr = self
                        .endpoint
                        .host
                        .parse::<std::net::IpAddr>()
                        .map_err(|e| DnssecFetchError(e.to_string()))?;
                    let addr = std::net::SocketAddr::new(ip, self.endpoint.port.unwrap_or(53));
                    raw = TcpTransport { addr }
                        .query(wire)
                        .map_err(|e| DnssecFetchError(e.to_string()))?;
                }
            }
        }
        Ok(raw)
    }
}

impl DnssecFetcher for EndpointFetcher {
    fn fetch(&self, name: &str, rtype: u16) -> Result<Sections, DnssecFetchError> {
        // Only the DNSSEC record types the chain walk requests are
        // encodable; anything else fails closed.
        let qtype = Qtype::from_u16(rtype)
            .ok_or_else(|| DnssecFetchError(format!("unsupported rtype {rtype}")))?;
        // DNS-SEC-1: fresh CSPRNG id per off-path fetch; the response
        // must echo it (fetch answers parse through `parse_sections`,
        // which does not surface the id — verify on the raw bytes).
        let qid = query_id().map_err(DnssecFetchError)?;
        let wire =
            wire::encode_query_do(qid, name, qtype).map_err(|e| DnssecFetchError(e.to_string()))?;
        let raw = self.query_roundtrip(&wire)?;
        if raw.len() < 2 || raw[..2] != wire[..2] {
            let got = if raw.len() >= 2 {
                format!("{:04x}", u16::from_be_bytes([raw[0], raw[1]]))
            } else {
                "short".to_owned()
            };
            return Err(DnssecFetchError(format!(
                "transaction id mismatch (got {got}, want {:04x})",
                u16::from_be_bytes([wire[0], wire[1]])
            )));
        }
        // NXDOMAIN/NODATA parse to empty sections — the validator reads
        // that as "record absent" (insecure delegation / no DNSKEY), and
        // structural defects fail closed as fetch errors.
        crate::dnssec::parse_sections(&raw).map_err(|e| DnssecFetchError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DnsPolicy, RESPECT_RULES_SENTINEL, RawDnsConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dead_tls() -> TlsConfigProvider {
        Arc::new(|| Err("no tls in unit test".into()))
    }

    /// Build a raw DNS response with one A record for `ip`.
    fn raw_a_response(ip: std::net::Ipv4Addr) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xABCDu16.to_be_bytes()); // id
        out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&[
            0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
        ]);
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // qtype A, qclass IN
        // Answer: pointer to question name (0xC00C), type A, class IN, ttl 60, rdlen 4.
        out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
        out
    }

    /// Wire-level rebinding guard: private-space answer rejected, public
    /// accepted, and the orchestrator still fails closed on empty chains.
    #[test]
    fn rebind_guard_rejects_private_answer() {
        let bad = crate::wire::parse_response(&raw_a_response(std::net::Ipv4Addr::LOCALHOST))
            .expect("parse fixture");
        assert!(matches!(
            crate::rebind::guard_response(&bad, "www.example"),
            crate::rebind::RebindGuard::Rejected(_)
        ));
        let good =
            crate::wire::parse_response(&raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1)))
                .expect("parse fixture");
        assert_eq!(
            crate::rebind::guard_response(&good, "www.example"),
            crate::rebind::RebindGuard::Accept
        );
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let err = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect_err("must fail closed");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn fakeip_front_layer_allocates_and_filters() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new())
                .with_fakeip(
                    crate::fakeip::FakeIpEngine::new(
                        crate::fakeip::OWNER_FAKE_IP_RANGE,
                        &["+dns.sweetyyoba.com".to_string()],
                        None,
                    )
                    .expect("range"),
                );
        // Unfiltered name → synthetic fake IP, no network touched.
        let resp = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "www.youtube.com",
                Qtype::A,
            )
            .expect("fake answer");
        assert_eq!(resp.rcode, 0);
        let wire::RecordData::A(ip) = &resp.answers[0].data else {
            panic!("expected A");
        };
        // AUD-T2-26: первая аллокация — СЕТЕВОЙ адрес + 1
        // (198.18.0.1/16 → база 198.18.0.0).
        assert!(ip.octets() >= [198, 18, 0, 1]);
        // Reverse lookup works for the routing layer.
        assert_eq!(
            res.fake_reverse(std::net::IpAddr::V4(*ip)).as_deref(),
            Some("www.youtube.com")
        );
        // Filtered name → falls through to the empty chain → typed error
        // (proves it did NOT get a fake answer).
        let err = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "x.dns.sweetyyoba.com",
                Qtype::A,
            )
            .expect_err("filtered must not fake");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn hosts_plan_short_circuits() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::Hosts(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            10, 0, 0, 1,
        ))]);
        let resp = res
            .resolve(&plan, "static.test", Qtype::A)
            .expect("hosts hit");
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers.len(), 1);
    }

    // ===== hosts паритет (срез 12-32) =====

    #[test]
    fn hosts_multi_ip_answers_every_ip_of_the_family() {
        // Reference handleIPs: an A query gets EVERY IPv4 of the
        // entry (IPv6 filtered out), an AAAA query every IPv6.
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let ips = vec![
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            std::net::IpAddr::V6("2001:db8::1".parse().unwrap()),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
        ];
        let plan = ResolutionPlan::Hosts(ips);
        let resp = res
            .resolve(&plan, "multi.test", Qtype::A)
            .expect("A answer");
        assert_eq!(resp.answers.len(), 2, "A gets the IPv4 pair only");
        assert_eq!(resp.answers[0].ttl, 10, "D-64 п.5: TTL-паритет");
        for record in &resp.answers {
            assert!(matches!(record.data, wire::RecordData::A(_)));
        }
        let resp = res
            .resolve(&plan, "multi.test", Qtype::Aaaa)
            .expect("AAAA answer");
        assert_eq!(resp.answers.len(), 1, "AAAA gets the IPv6 only");
        assert!(matches!(resp.answers[0].data, wire::RecordData::Aaaa(_)));
    }

    #[test]
    fn hosts_family_mismatch_is_nodata_not_error() {
        // NOERROR/NODATA (the reference answers with an empty A list
        // when the entry carries IPv6 only).
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::Hosts(vec!["2001:db8::1".parse().unwrap()]);
        let resp = res.resolve(&plan, "v6only.test", Qtype::A).expect("nodata");
        assert_eq!(resp.rcode, 0);
        assert!(resp.answers.is_empty());
    }

    #[test]
    fn hosts_domain_plan_refused_at_the_orchestrator() {
        // The unwinding lives in the policy holder (срез 12-32).
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::HostsDomain("target.test".to_owned());
        let err = res
            .resolve(&plan, "alias.test", Qtype::A)
            .expect_err("unwinding required");
        assert!(matches!(err, OrchestratorError::HostsDomainUnwinding));
        let err = res
            .resolve_entry(&plan, "alias.test", Qtype::Aaaa)
            .expect_err("unwinding required");
        assert!(matches!(err, OrchestratorError::HostsDomainUnwinding));
    }

    #[test]
    fn hosts_layer_refuses_non_ip_qtypes_fail_closed() {
        // AUD-T2-25: hosts-план с qtype вне IP-гейта (isIPRequest —
        // util.go:112-114) НЕ должен порождать некорректную пару
        // (qtype, RDATA): эталон такие запросы пропускает дальше, в
        // реальную цепь; оркестратор цепи не держит — прямой вызов
        // отказывает (план приходит уже отфильтрованным политикой).
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::Hosts(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            192, 0, 2, 42,
        ))]);
        // Аудиторская форма T2-25: HTTPS-запрос → прежняя
        // синтетика давала «Type 65 + четыре октета адреса».
        let err = res
            .resolve_entry(&plan, "example.test", Qtype::Https)
            .expect_err("hosts does not serve HTTPS");
        assert!(matches!(
            err,
            OrchestratorError::HostsUnsupportedQtype(Qtype::Https)
        ));
        // CNAME на IP-запись: эталон — Search(..., true) → !ok при
        // !IsDomain → next (реальный резолв), НЕ hosts-синтетика.
        let err = res
            .resolve_entry(&plan, "example.test", Qtype::Cname)
            .expect_err("CNAME on an IP entry passes through");
        assert!(matches!(
            err,
            OrchestratorError::HostsUnsupportedQtype(Qtype::Cname)
        ));
        // A/AAAA — по-прежнему обслуживаются (страж регрессии).
        let resp = res
            .resolve_entry(&plan, "example.test", Qtype::A)
            .expect("A answer");
        assert_eq!(resp.answers.len(), 1);
    }

    #[test]
    fn empty_chain_errors_typed() {
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let err = res
            .resolve(&plan, "x.example", Qtype::A)
            .expect_err("empty chain must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn doh_endpoint_bootstrap_failure_propagates() {
        // Named DoH endpoint with empty bootstrap chain: build fails,
        // chain exhausts, typed error surfaces.
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new());
        let ep = ResolverEndpoint {
            kind: EndpointKind::Doh,
            host: "dns.example".to_owned(),
            port: None,
            group: None,
            params: Default::default(),
            path: None,
        };
        let plan = ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never);
        let err = res
            .resolve(&plan, "x.example", Qtype::A)
            .expect_err("bootstrap must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
        let msg = err.to_string();
        assert!(msg.contains("dns.example"));
    }

    #[test]
    fn doh_plain_transport_uses_the_endpoint_path() {
        // AUD-T2-07 (прямая DoH-нога): явный путь эндпоинта едет в
        // GET-запрос; не задан — DEFAULT_DOH_PATH. Loopback-сервер
        // пишет заголовок запроса в поток и отдаёт тело.
        for (path, expected) in [
            (Some("/one".to_owned()), "GET /one?dns="),
            (None, "GET /dns-query?dns="),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = std::io::Read::read(&mut stream, &mut chunk).expect("read");
                    assert_ne!(n, 0, "caller closed before the head");
                    head.extend_from_slice(&chunk[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut response =
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".to_vec();
                response.extend_from_slice(b"RESP");
                std::io::Write::write_all(&mut stream, &response).expect("write");
                text
            });
            let ep = ResolverEndpoint {
                kind: EndpointKind::DohPlain,
                host: addr.ip().to_string(),
                port: Some(addr.port()),
                path,
                group: None,
                params: Default::default(),
            };
            let transport = build_transport_for(&BootstrapResolver::new(vec![]), &dead_tls(), &ep)
                .expect("build");
            let raw = transport.query(&[0u8; 12]).expect("query");
            assert_eq!(&raw[..4], b"RESP");
            let text = server.join().expect("join");
            assert!(text.starts_with(expected), "{text}");
        }
    }

    // ---- AUD-T2-22: проводка stale/prefetch (DNS-04) ----------------

    /// Разобранный A-ответ для засевки кэша (TTL — секунды).
    fn cached_a(name: &str, ttl: u32) -> DnsResponse {
        DnsResponse {
            id: 0x3344,
            rcode: 0,
            truncated: false,
            answers: vec![wire::Record {
                name: name.to_owned(),
                qtype: Qtype::A,
                ttl,
                data: wire::RecordData::A(std::net::Ipv4Addr::new(93, 184, 216, 34)),
            }],
        }
    }

    /// Одноразовый UDP DNS-респондер (офлайн loopback): один запрос
    /// — полный A-ответ 93.184.216.34 (TTL 60); ID + вопрос эхо
    /// (гейты оркестратора).
    fn udp_responder() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        udp_responder_with(std::net::Ipv4Addr::new(93, 184, 216, 34))
    }

    /// Вариант с произвольным ответным адресом (гейт глобального
    /// unicast — сцены приватных ответов AUD-T2-14).
    fn udp_responder_with(
        answer_ip: std::net::Ipv4Addr,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = sock.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // Конец секции вопроса: скан меток до root.
            if let Ok((n, peer)) = sock.recv_from(&mut buf)
                && n >= 12
            {
                let mut pos = 12usize;
                while pos < n && buf[pos] != 0 {
                    pos += 1 + (buf[pos] & 0x3F) as usize;
                }
                pos += 1; // root
                let mut resp = buf[..pos + 4].to_vec(); // заголовок + вопрос-эхо
                resp[2] = 0x81; // QR | RD, без TC
                resp[3] = 0x80; // RA, rcode 0
                resp[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT
                resp[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT
                resp[8..10].copy_from_slice(&[0x00, 0x00]); // NSCOUNT
                resp[10..12].copy_from_slice(&[0x00, 0x00]); // ARCOUNT
                // Ответ: указатель на offset 12, тип A, класс IN, TTL 60.
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&answer_ip.octets());
                let _ = sock.send_to(&resp, peer);
            }
        });
        (addr, handle)
    }

    #[test]
    fn stale_hit_survives_a_dead_upstream() {
        // DNS-04 stale: истёкшая В окне запись выдаётся при провале
        // обновления (TTL 0 — AUD-T2-09). Пустая цепь — детерминированный
        // мёртвый апстрим (try_chain отказывает мгновенно, БЕЗ I/O —
        // механизм провала неважен проводке кэша).
        let mut res = dead_resolver();
        res.cache
            .put("stale.example", Qtype::A, cached_a("stale.example", 60));
        res.cache.advance(Duration::from_secs(70)); // истекла 10 с назад (≤ 30)
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve(&plan, "stale.example", Qtype::A)
            .expect("stale served");
        assert_eq!(resp.rcode, 0);
        assert_eq!(resp.answers[0].ttl, 0, "stale не заявляет срок жизни");
        match &resp.answers[0].data {
            RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(93, 184, 216, 34))
            }
            other => panic!("expected an A record: {other:?}"),
        }
    }

    #[test]
    fn prefetch_hit_serves_the_existing_entry_when_refresh_fails() {
        // DNS-04 prefetch: остаток ниже окна — обновление перед
        // выдачей; при провале выдаётся существующая запись (TTL —
        // остаток жизни, AUD-T2-09).
        let mut res = dead_resolver();
        res.cache
            .put("pre.example", Qtype::A, cached_a("pre.example", 60));
        res.cache.advance(Duration::from_secs(55)); // остаток ~5 с (< 10)
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve(&plan, "pre.example", Qtype::A)
            .expect("existing served");
        let ttl = resp.answers[0].ttl;
        assert!(ttl > 0 && ttl <= 5, "остаток жизни едет: {ttl}");
    }

    #[test]
    fn expired_beyond_the_window_fails_honestly() {
        // Истечение ВНЕ окна stale — НЕ stale: честный отказ (молчливой
        // выдаче произвольно старых данных нет — док `get_stale`).
        let mut res = dead_resolver();
        res.cache
            .put("old.example", Qtype::A, cached_a("old.example", 60));
        res.cache.advance(Duration::from_secs(100)); // истекла 40 с назад (> 30)
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let err = res
            .resolve(&plan, "old.example", Qtype::A)
            .expect_err("fail closed");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    #[test]
    fn fresh_fast_path_never_touches_the_network() {
        // Свежая запись с остатком ВЫШЕ окна prefetch — выдаётся
        // сразу (мёртвая пустая цепь доказывает: обновления на
        // быстром пути НЕТ).
        let mut res = dead_resolver();
        res.cache
            .put("fast.example", Qtype::A, cached_a("fast.example", 60));
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve(&plan, "fast.example", Qtype::A)
            .expect("fresh served");
        assert!(resp.answers[0].ttl > 0 && resp.answers[0].ttl <= 60);
    }

    #[test]
    fn prefetch_refresh_success_serves_the_fresh_answer() {
        // Prefetch с ЖИВЫМ апстримом (loopback UDP-респондер):
        // выдаётся ответ обновления — свежий результат фетча (TTL
        // респондера 60), а не зажатая существующая запись.
        let (addr, responder) = udp_responder();
        let mut res = dead_resolver();
        res.cache
            .put("dual.example", Qtype::A, cached_a("dual.example", 60));
        res.cache.advance(Duration::from_secs(55)); // остаток ниже окна
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "127.0.0.1".to_owned(),
            port: Some(addr.port()),
            path: None,
            group: None,
            params: Default::default(),
        };
        let plan = ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve(&plan, "dual.example", Qtype::A)
            .expect("refreshed answer");
        responder.join().expect("responder");
        assert_eq!(resp.answers[0].ttl, 60, "свежий фетч, не остаток");
        match &resp.answers[0].data {
            RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(93, 184, 216, 34))
            }
            other => panic!("expected an A record: {other:?}"),
        }
    }

    // ---- AUD-T2-14: таблица IP→домен (DNS-03 Redir-Host) ----------

    /// Plain-эндпоинт на живом loopback-респондере (сцены выучки).
    fn loopback_endpoint(port: u16) -> ResolverEndpoint {
        ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            path: None,
            group: None,
            params: Default::default(),
        }
    }

    #[test]
    fn network_answers_learn_the_ip_domain_mapping() {
        // Паритет `withMapping` (middleware.go:99-147): реальный
        // A-ответ ВЫУЧИВАЕТ ip→имя; хост-фид читает его обратно
        // ([`OrchestratedResolver::host_for`] — паритет
        // `FindHostByIP`, tunnel.go:299): редирект-хост IP-поток
        // получает домен БЕЗ сниффера.
        let (addr, responder) = udp_responder();
        let mut res = dead_resolver().with_host_mapping();
        let plan = ResolutionPlan::Chain(
            vec![loopback_endpoint(addr.port())],
            vec![],
            FallbackPolicy::Never,
        );
        res.resolve_entry(&plan, "learn.example", Qtype::A)
            .expect("real answer");
        responder.join().expect("responder");
        assert_eq!(
            res.host_for(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                93, 184, 216, 34
            )))
            .as_deref(),
            Some("learn.example"),
            "выученное имя извлекается"
        );
    }

    #[test]
    fn hosts_layer_writes_the_mapping_without_a_global_gate() {
        // Паритет `withHosts` (middleware.go:64-66): hosts-записи
        // ПИШУТ в таблицу БЕЗ гейта глобального unicast —
        // приватный hosts-адрес живёт в таблице (внутренние имена
        // легитимны — докс hosts-слоя).
        let mut res = dead_resolver().with_host_mapping();
        let global = std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));
        let private = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 5));
        let plan = ResolutionPlan::Hosts(vec![global, private]);
        res.resolve_entry(&plan, "internal.example", Qtype::A)
            .expect("hosts answer");
        assert_eq!(res.host_for(global).as_deref(), Some("internal.example"));
        assert_eq!(
            res.host_for(private).as_deref(),
            Some("internal.example"),
            "приватный hosts-адрес выучен (гейта нет — паритет)"
        );
    }

    #[test]
    fn fake_ip_synthetic_answers_do_not_learn() {
        // Паритет цепочки (middleware.go:241-248): fake-ip-слой
        // СРАБАТЫВАЕТ РАНЬШЕ withMapping — синтетический ответ
        // fake-таблицу НЕ учит (обратный поиск обслуживает сама
        // таблица — `host_for` читает ЕЁ первой).
        let engine =
            crate::fakeip::FakeIpEngine::new("198.18.0.1/16", &[], Some(Duration::from_secs(1)))
                .expect("range");
        let mut res = dead_resolver().with_fakeip(engine).with_host_mapping();
        let plan = ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve_entry(&plan, "front.example", Qtype::A)
            .expect("fake answer");
        let RecordData::A(fake) = resp.answers[0].data else {
            panic!("expected a fake A record");
        };
        let fake = std::net::IpAddr::V4(fake);
        // reverse читается из fake-таблицы (не из выученной).
        assert_eq!(res.host_for(fake).as_deref(), Some("front.example"));
        // Таблица выучки ПУСТА: синтетика её не засоряет.
        assert_eq!(
            res.host_mapping().map_or(0, |m| m.len()),
            0,
            "fake-синтетика не учит таблицу"
        );
    }

    #[test]
    fn without_the_mapping_table_reads_stay_nameless() {
        // Режим normal (таблица не подключена — паритет
        // `NewEnhancer` enhancer.go:180-192): запись — no-op,
        // чтение — `None` (имена не выдумываются).
        let (addr, responder) = udp_responder();
        let mut res = dead_resolver();
        let plan = ResolutionPlan::Chain(
            vec![loopback_endpoint(addr.port())],
            vec![],
            FallbackPolicy::Never,
        );
        res.resolve_entry(&plan, "plain.example", Qtype::A)
            .expect("real answer");
        responder.join().expect("responder");
        assert!(res.host_mapping().is_none(), "таблица не подключена");
        assert_eq!(
            res.host_for(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                93, 184, 216, 34
            ))),
            None,
            "чтение без таблицы — честно `None`"
        );
    }

    #[test]
    fn policy_from_owner_shape_drives_plan() {
        // End-to-end wiring check: owner config shape produces a chain
        // whose first endpoint is the owner's DoH host.
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["https://dns.sweetyyoba.com/dns-query#RU".to_string()],
            ..Default::default()
        })
        .expect("parse");
        match policy.chain_for("www.youtube.com", Qtype::A) {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps[0].host, "dns.sweetyyoba.com");
                assert_eq!(eps[0].kind, EndpointKind::Doh);
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    // ---- stage 7 remainder (P3-A) ------------------------------------

    fn dead_resolver() -> OrchestratedResolver {
        OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new())
    }

    #[test]
    fn rcode_endpoints_short_circuit() {
        // rcode://name_error synthesizes RCODE=3 without touching the
        // network and returns immediately (reference batchExchange
        // short-circuit semantics).
        let mut res = dead_resolver();
        let ep = ResolverEndpoint {
            kind: EndpointKind::Rcode(3),
            host: String::new(),
            port: None,
            group: None,
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("rcode synth");
        assert_eq!(resp.rcode, 3);
        assert!(resp.answers.is_empty());
        // rcode://success also returns immediately (rcode 0, empty
        // answers) instead of falling through as a failed endpoint.
        let mut res2 = dead_resolver();
        let ep_ok = ResolverEndpoint {
            kind: EndpointKind::Rcode(0),
            host: String::new(),
            port: None,
            group: None,
            params: Default::default(),
            path: None,
        };
        let resp2 = res2
            .resolve(
                &ResolutionPlan::Chain(vec![ep_ok], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("rcode success synth");
        assert_eq!(resp2.rcode, 0);
    }

    #[test]
    fn plain_udp_tc_bit_triggers_tcp_retry() {
        // Local stand-in for the reference TC=1 → TCP rule: a UDP
        // responder answers every query truncated, a TCP responder on
        // the SAME port answers with a full A record. Both sockets bind
        // 127.0.0.1:<port> (different protocols — Windows allows the
        // double bind). The orchestrator must return the TCP answer.
        //
        // The retry loop walks fresh ephemeral ports: Windows reserves
        // dynamic ranges (Hyper-V/WSL excludedportrange) where a bind
        // fails with WSAEACCES (10013) even though the other protocol's
        // bind on the same number succeeded (CI flake fix, 73fc797).
        let (udp, tcp, port) = {
            let mut attempts = 0;
            loop {
                attempts += 1;
                assert!(attempts <= 64, "no free dual-bind port in 64 attempts");
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp bind");
                let port = udp.local_addr().expect("addr").port();
                match std::net::TcpListener::bind(("127.0.0.1", port)) {
                    Ok(tcp) => break (udp, tcp, port),
                    // Reserved-range port: drop both halves, try again.
                    Err(_) => drop(udp),
                }
            }
        };

        let udp_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // One query is enough for the assertion window.
            if let Ok((_n, peer)) = udp.recv_from(&mut buf) {
                let mut resp = vec![0u8; 12];
                resp[0..2].copy_from_slice(&buf[0..2]); // echo id
                resp[2] = 0x83; // QR | TC | RD
                resp[3] = 0x80; // RA, rcode 0
                resp[4..6].copy_from_slice(&[0x00, 0x01]); // QDCOUNT
                // Question echo (copy from the query).
                let mut pos = 12usize;
                while buf[pos] != 0 {
                    pos += 1 + buf[pos] as usize;
                }
                pos += 1;
                resp.extend_from_slice(&buf[12..pos + 4]);
                let _ = udp.send_to(&resp, peer);
            }
        });
        let tcp_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _peer)) = tcp.accept() {
                use std::io::{Read, Write};
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut q = vec![0u8; len];
                    if stream.read_exact(&mut q).is_ok() {
                        // Question section end: scan labels to the root.
                        let mut pos = 12usize;
                        while q[pos] != 0 {
                            pos += 1 + q[pos] as usize;
                        }
                        pos += 1 + 4; // root label + QTYPE/QCLASS
                        // Full A-record answer: 93.184.216.34.
                        let mut resp = q[..pos].to_vec();
                        resp[2] = 0x81; // QR | RD, no TC
                        resp[3] = 0x80;
                        resp[6..8].copy_from_slice(&[0x00, 0x01]); // ANCOUNT
                        resp[10..12].copy_from_slice(&[0x00, 0x00]); // ARCOUNT (no OPT echo)
                        resp.extend_from_slice(&[0xC0, 0x0C]); // name ptr → offset 12
                        resp.extend_from_slice(&[0x00, 0x01]); // TYPE A
                        resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&4u16.to_be_bytes());
                        resp.extend_from_slice(&[93, 184, 216, 34]);
                        let mut framed = vec![0u8; 2 + resp.len()];
                        framed[..2].copy_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed[2..].copy_from_slice(&resp);
                        let _ = stream.write_all(&framed);
                    }
                }
            }
        });

        let mut res = dead_resolver();
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            group: None,
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("TCP retry must succeed");
        udp_handle.join().unwrap();
        tcp_handle.join().unwrap();
        // The answer came from the TCP responder (full record), proving
        // the UDP TC=1 response triggered the retry.
        assert!(!resp.truncated);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(93, 184, 216, 34));
            }
            other => panic!("expected A, got {other:?}"),
        }
    }

    #[test]
    fn hosts_layer_beats_fakeip_front() {
        // Reference middleware order: hosts BEFORE fake-ip. A name in
        // both layers must get the hosts answer.
        let mut res = dead_resolver().with_fakeip(
            crate::fakeip::FakeIpEngine::new(crate::fakeip::OWNER_FAKE_IP_RANGE, &[], None)
                .expect("range"),
        );
        let plan = ResolutionPlan::Hosts(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            10, 0, 0, 1,
        ))]);
        let resp = res
            .resolve_entry(&plan, "dual.test", Qtype::A)
            .expect("hosts wins");
        match &resp.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(10, 0, 0, 1));
            }
            other => panic!("expected hosts answer, got {other:?}"),
        }
    }

    #[test]
    fn system_hosts_file_layer_in_resolve_entry() {
        // OS hosts file layer (attached): hit synthesizes before the
        // chain; miss falls through.
        let dir = std::env::temp_dir();
        let path = dir.join("aeris-orchestrator-hosts-test");
        std::fs::write(&path, "192.0.2.50 file-hosts.test\n").expect("fixture");
        let mut res =
            dead_resolver().with_system_hosts(crate::hosts_file::HostsFile::with_path(&path));
        let hit = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "FILE-HOSTS.test",
                Qtype::A,
            )
            .expect("hosts file hit");
        match &hit.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(192, 0, 2, 50));
            }
            other => panic!("expected A, got {other:?}"),
        }
        // Miss → empty chain → typed error (layer did not fabricate).
        let miss = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "absent.test",
                Qtype::A,
            )
            .expect_err("miss must fail closed");
        assert!(matches!(miss, OrchestratorError::AllEndpointsFailed(_)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn os_hosts_file_passes_non_ip_qtypes_through() {
        // AUD-T2-25 (паритет `isIPRequest` — util.go:112-114): OS-файл
        // hosts отвечает ТОЛЬКО A/AAAA. Для прочих qtype файл НЕ
        // консультируется — запрос уходит дальше в реальную резолв-
        // цепь (этап 3), а НЕ отвечает синтетикой с богвой парой
        // (прежний баг: OS-hosts + CNAME → «Type 5 + адресные октеты»)
        // и НЕ отказывает.
        let dir = std::env::temp_dir();
        let path = dir.join("aeris-orchestrator-hosts-qtype-test");
        std::fs::write(&path, "192.0.2.50 file-hosts.test\n").expect("fixture");
        let mut res =
            dead_resolver().with_system_hosts(crate::hosts_file::HostsFile::with_path(&path));
        // CNAME на имя, присутствующее в OS-файле: pass-through в
        // реальную цепь (пустая цепь dead_resolver →
        // AllEndpointsFailed), а НЕ синтетический hosts-ответ.
        let err = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "file-hosts.test",
                Qtype::Cname,
            )
            .expect_err("the OS hosts layer does not serve CNAME");
        assert!(
            matches!(err, OrchestratorError::AllEndpointsFailed(_)),
            "pass-through к реальной цепи, не hosts-синтетика: {err}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn fake_ip_ttl_from_config_stamps_answers() {
        // dns.fake-ip-ttl parity: synthetic answers carry the configured
        // TTL (reference FakeIPTTL, minimum 1).
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            enhanced_mode: "fake-ip".to_owned(),
            fake_ip_ttl: 7,
            ..Default::default()
        })
        .expect("policy");
        let engine = policy.fake_ip_engine().expect("engine").expect("fake mode");
        let mut res = dead_resolver()
            .with_fakeip(engine)
            .with_fake_ip_ttl(policy.fake_ip_ttl);
        let resp = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "ttl.test",
                Qtype::A,
            )
            .expect("fake answer");
        assert_eq!(resp.answers[0].ttl, 7);
        // Normal mode → no engine (front layer absent).
        let policy2 = DnsPolicy::from_config(&RawDnsConfig::default()).expect("default");
        assert!(policy2.fake_ip_engine().expect("normal").is_none());
    }

    #[test]
    fn tcp_kind_uses_tcp_only() {
        // tcp:// endpoint against a closed port fails typed (no UDP
        // downgrade attempted — reference tcp schema semantics).
        let mut res = dead_resolver();
        // Port 1 (discard) is closed in practice on the test machine;
        // connect fails fast regardless of network state.
        let ep = ResolverEndpoint {
            kind: EndpointKind::Tcp,
            host: "127.0.0.1".to_owned(),
            port: Some(1),
            group: None,
            params: Default::default(),
            path: None,
        };
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "x.example",
                Qtype::A,
            )
            .expect_err("closed port must fail");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
    }

    // --- D13 routing seam (срез 12-38) --------------------------------

    /// Seam transport mock: answers every query with an A record echoed
    /// from the query wire (id/question parity); optionally sets the TC
    /// bit (RFC 1035 §4.1.1) to exercise the TCP retry leg.
    struct SeamTransport {
        truncate: bool,
    }

    impl DnsTransport for SeamTransport {
        fn query(&self, wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            let mut resp =
                mock_a_response(wire, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1));
            if self.truncate {
                // Flags byte 2, bit 0x02 — TC set.
                resp[2] |= 0x02;
            }
            Ok(resp)
        }

        fn describe(&self) -> String {
            "seam-mock".to_owned()
        }
    }

    /// Seam router mock: records every (target, kind) request and hands
    /// out `SeamTransport`s. With `truncate_first` the FIRST transport
    /// truncates (the retry leg then asks again with a Tcp clone).
    struct SeamRouter {
        log: Arc<std::sync::Mutex<Vec<(String, EndpointKind)>>>,
        calls: Arc<std::sync::Mutex<usize>>,
        truncate_first: bool,
    }

    impl EndpointRouter for SeamRouter {
        fn transport_for(
            &self,
            ep: &ResolverEndpoint,
            target: &str,
        ) -> Result<Arc<dyn DnsTransport>, String> {
            self.log
                .lock()
                .expect("seam log")
                .push((target.to_owned(), ep.kind.clone()));
            let n = {
                let mut c = self.calls.lock().expect("seam calls");
                *c += 1;
                *c
            };
            Ok(Arc::new(SeamTransport {
                truncate: self.truncate_first && n == 1,
            }))
        }
    }

    /// D13 invariant: a routing target is NEVER silently dropped to a
    /// direct dial — without the seam the endpoint fails closed.
    #[test]
    fn routed_endpoint_fails_closed_without_router() {
        let mut res = dead_resolver();
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "1.1.1.1".to_owned(),
            port: Some(53),
            group: Some(RESPECT_RULES_SENTINEL.to_owned()),
            params: Default::default(),
            path: None,
        };
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect_err("fail-closed without the seam");
        match err {
            OrchestratorError::AllEndpointsFailed(msg) => {
                assert!(msg.contains("router seam"), "{msg}");
            }
            other => panic!("unexpected error shape: {other:?}"),
        }
    }

    /// The seam answers a grouped endpoint: the transport comes from
    /// the router, the target is the effective routing name.
    #[test]
    fn routed_endpoint_answers_through_seam() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let router = SeamRouter {
            log: Arc::clone(&log),
            calls: Arc::new(std::sync::Mutex::new(0)),
            truncate_first: false,
        };
        let mut res = dead_resolver().with_endpoint_router(Arc::new(router));
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "1.1.1.1".to_owned(),
            port: Some(53),
            group: Some("RU".to_owned()),
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("seam answer");
        assert_eq!(resp.answers.len(), 1);
        let log = log.lock().expect("seam log");
        assert_eq!(log.as_slice(), &[("RU".to_owned(), EndpointKind::Plain)]);
    }

    // ----- AUD-T2-12: дисциплина DoQ id (RFC 9250 §4.2.1) ----------

    #[test]
    fn doq_wire_id_is_normative_zero_other_kinds_keep_qid() {
        // mihomo dns/doq.go:94-106: «the DNS Message ID MUST be set
        // to zero» поверх QUIC; прочие kinds держат CSPRNG id.
        assert_eq!(wire_id_for(&EndpointKind::Doq, 0x1234), 0);
        for kind in [
            EndpointKind::Doh,
            EndpointKind::Dot,
            EndpointKind::Plain,
            EndpointKind::Tcp,
        ] {
            assert_eq!(wire_id_for(&kind, 0x1234), 0x1234, "{kind:?} keeps qid");
        }
    }

    #[test]
    fn restore_transaction_id_puts_the_original_id_back() {
        // Паритет defer'а mihomo: после сверки с нормативным нулём
        // DoQ исходный transaction id возвращается в ответ
        // (для не-DoQ kinds — no-op: wire id == qid).
        let mut resp = DnsResponse {
            id: 0,
            rcode: 0,
            truncated: false,
            answers: vec![],
        };
        restore_transaction_id(&mut resp, 0x1234);
        assert_eq!(resp.id, 0x1234);
    }

    /// Transport-приёмник (seam-мок): пишет каждый wire и отвечает
    /// нормативным эхом сервера (`mock_a_response` эхо-ит полученный
    /// id — для DoQ это ноль).
    struct DoqCapturingTransport {
        captured: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl DnsTransport for DoqCapturingTransport {
        fn query(&self, wire: &[u8]) -> Result<Vec<u8>, crate::transports::DnsTransportError> {
            self.captured
                .lock()
                .expect("doq capture")
                .push(wire.to_vec());
            Ok(mock_a_response(
                wire,
                None,
                None,
                std::net::Ipv4Addr::new(142, 250, 10, 1),
            ))
        }

        fn describe(&self) -> String {
            "doq-capture".to_owned()
        }
    }

    struct DoqCapturingRouter {
        captured: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl EndpointRouter for DoqCapturingRouter {
        fn transport_for(
            &self,
            _ep: &ResolverEndpoint,
            _target: &str,
        ) -> Result<Arc<dyn DnsTransport>, String> {
            Ok(Arc::new(DoqCapturingTransport {
                captured: Arc::clone(&self.captured),
            }))
        }
    }

    #[test]
    fn doq_over_seam_carries_zero_id_and_accepts_the_zero_echo() {
        // AUD-T2-12: прежний код отправлял на DoQ-проводе исходный
        // id, а нормативный нулевой ответ не проходил сверку;
        // теперь: wire несёт ноль, нулевое эхо верифицируется,
        // ответ проходит через accept.
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut res = dead_resolver().with_endpoint_router(Arc::new(DoqCapturingRouter {
            captured: Arc::clone(&captured),
        }));
        let ep = ResolverEndpoint {
            kind: EndpointKind::Doq,
            host: "1.1.1.1".to_owned(),
            port: Some(853),
            group: Some("RU".to_owned()),
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("zero-id DoQ exchange verifies");
        assert_eq!(resp.answers.len(), 1);
        let wires = captured.lock().expect("doq capture");
        assert_eq!(wires.len(), 1, "one query — one exchange");
        assert_eq!(
            &wires[0][0..2],
            &[0x00, 0x00],
            "the DoQ wire carries the normative zero id"
        );
    }

    /// Plain-over-seam keeps the TC=1 → TCP retry rule THROUGH THE SAME
    /// SEAM (reference parity: dns_dialer.go reuses one adapter for both
    /// legs; the retry leg rides a Tcp clone of the same target).
    #[test]
    fn routed_plain_tc_retry_through_seam() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let router = SeamRouter {
            log: Arc::clone(&log),
            calls: Arc::new(std::sync::Mutex::new(0)),
            truncate_first: true,
        };
        let mut res = dead_resolver().with_endpoint_router(Arc::new(router));
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "1.1.1.1".to_owned(),
            port: Some(53),
            group: Some(RESPECT_RULES_SENTINEL.to_owned()),
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("retry answer");
        assert_eq!(resp.answers.len(), 1);
        let log = log.lock().expect("seam log");
        assert_eq!(
            log.as_slice(),
            &[
                (RESPECT_RULES_SENTINEL.to_owned(), EndpointKind::Plain),
                (RESPECT_RULES_SENTINEL.to_owned(), EndpointKind::Tcp),
            ]
        );
    }

    /// Regression: direct endpoints (no routing target) NEVER touch the
    /// seam — the injected router must not intercept plain dials.
    #[test]
    fn direct_endpoint_bypasses_seam() {
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let router = SeamRouter {
            log: Arc::clone(&log),
            calls: Arc::new(std::sync::Mutex::new(0)),
            truncate_first: false,
        };
        let mut res = dead_resolver().with_endpoint_router(Arc::new(router));
        // Tcp on the closed discard port fails fast; the seam must stay
        // untouched (the failure comes from the direct path).
        let ep = ResolverEndpoint {
            kind: EndpointKind::Tcp,
            host: "127.0.0.1".to_owned(),
            port: Some(1),
            group: None,
            params: Default::default(),
            path: None,
        };
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![ep], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect_err("closed port fails");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
        assert!(log.lock().expect("seam log").is_empty());
    }

    // --- P3-B dnssec gate wiring (D-51) ---

    /// Never-fetch off-path source: every fetch comes back empty
    /// (NXDOMAIN/NODATA semantics). The gate tests below only need the
    /// fetcher to EXIST; unsigned answers never trigger a fetch.
    struct NullFetcher;

    impl DnssecFetcher for NullFetcher {
        fn fetch(&self, _name: &str, _rtype: u16) -> Result<Sections, DnssecFetchError> {
            Ok(Sections::default())
        }
    }

    fn parsed_a(raw: &[u8]) -> DnsResponse {
        crate::wire::parse_response(raw).expect("parse fixture")
    }

    /// Gate OFF (default): the accept path is unchanged — no validation
    /// inputs, answer cached.
    #[test]
    fn dnssec_gate_off_accepts_without_validation() {
        let mut res = dead_resolver();
        let raw = raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1));
        let resp = parsed_a(&raw);
        let mut errors = Vec::new();
        let out = res.accept_response(resp, None, "www.example", Qtype::A, "test", &mut errors);
        assert!(out.is_some(), "gate off must accept: {errors:?}");
        assert!(errors.is_empty());
        assert!(res.cache.get("www.example", Qtype::A).is_some());
    }

    /// Gate ON without validation inputs: the security invariant fails
    /// closed (Indeterminate → reject) — an unverifiable answer is
    /// never cached.
    #[test]
    fn dnssec_gate_on_missing_inputs_rejects() {
        let mut res = dead_resolver().with_dnssec(true);
        let resp = parsed_a(&raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1)));
        let mut errors = Vec::new();
        let out = res.accept_response(resp, None, "www.example", Qtype::A, "test", &mut errors);
        assert!(out.is_none(), "missing inputs must reject");
        assert!(errors.iter().any(|e| e.contains("dnssec")), "{errors:?}");
        assert!(res.cache.get("www.example", Qtype::A).is_none());
    }

    /// Gate ON, unsigned answer (no RRSIG anywhere): the chain walk has
    /// no signature candidate → Insecure → accepted (not proven, but a
    /// security failure is not reported — D-51 scope decision).
    #[test]
    fn dnssec_gate_on_unsigned_answer_accepted_insecure() {
        let mut res = dead_resolver().with_dnssec(true);
        let raw = raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1));
        let resp = parsed_a(&raw);
        let fetcher = NullFetcher;
        let inputs = Some((raw.as_slice(), &fetcher as &dyn DnssecFetcher));
        let mut errors = Vec::new();
        let out = res.accept_response(resp, inputs, "www.example", Qtype::A, "test", &mut errors);
        assert!(out.is_some(), "unsigned must pass as Insecure: {errors:?}");
        assert!(errors.is_empty());
    }

    /// Gate ON, answer carrying a malformed RRSIG (unparseable signer
    /// name): the chain walk fails closed (Indeterminate/Bogus) → the
    /// answer is rejected and never cached.
    #[test]
    fn dnssec_gate_on_broken_rrsig_rejects() {
        // raw_a_response fixture + one extra answer record: an RRSIG
        // (type 46) over the A RRset whose signer name is truncated
        // garbage → validate_candidate cannot parse it → reject.
        let mut raw = raw_a_response(std::net::Ipv4Addr::new(142, 250, 10, 1));
        raw[7] = 2; // ANCOUNT 1 → 2
        // RRSIG rdata: type_covered A, alg 13, labels 3, ttl/expiry/
        // inception, keytag, then a 1-byte "name" 0x03 (length 3
        // label with no bytes left) → read_name fails closed.
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // type covered = A
        rdata.push(13); // alg ECDSA P-256
        rdata.push(3); // labels
        rdata.extend_from_slice(&60u32.to_be_bytes()); // original ttl
        rdata.extend_from_slice(&0u32.to_be_bytes()); // expiration
        rdata.extend_from_slice(&0u32.to_be_bytes()); // inception
        rdata.extend_from_slice(&1u16.to_be_bytes()); // keytag
        rdata.push(3); // truncated label length → parse fails
        raw.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x2E, 0x00, 0x01]); // owner ptr, type 46, IN
        raw.extend_from_slice(&60u32.to_be_bytes()); // ttl
        raw.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        raw.extend_from_slice(&rdata);

        let mut res = dead_resolver().with_dnssec(true);
        let resp = parsed_a(&raw);
        let fetcher = NullFetcher;
        let inputs = Some((raw.as_slice(), &fetcher as &dyn DnssecFetcher));
        let mut errors = Vec::new();
        let out = res.accept_response(resp, inputs, "www.example", Qtype::A, "test", &mut errors);
        assert!(out.is_none(), "broken RRSIG must reject");
        assert!(errors.iter().any(|e| e.contains("dnssec")), "{errors:?}");
        assert!(res.cache.get("www.example", Qtype::A).is_none());
    }

    // --- DNS-SEC-1 / DNS-CACHE-2 (audit triage, owner-approved) -------

    /// Local UDP DNS mock: answers up to `queries` datagrams with
    /// `respond(query)` and counts the queries it served. Returns
    /// `(port, hits, handle)`.
    fn spawn_udp_mock(
        queries: usize,
        respond: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (u16, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("mock bind");
        let port = sock.local_addr().expect("mock addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_t = Arc::clone(&hits);
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            // Bounded wait: when a test sends FEWER queries than the
            // mock's capacity (the cache-first path serves the second
            // resolve without a query), `join` must not block forever.
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_millis(250)));
            for _ in 0..queries {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    break;
                };
                hits_t.fetch_add(1, Ordering::SeqCst);
                let resp = respond(&buf[..n]);
                let _ = sock.send_to(&resp, peer);
            }
        });
        (port, hits, handle)
    }

    /// Build a DNS response with one A record. The question section is
    /// copied verbatim from `query` unless `question` overrides it; the
    /// echoed transaction id is the query's unless `id` overrides it
    /// (the spoofing fixtures).
    fn mock_a_response(
        query: &[u8],
        id: Option<u16>,
        question: Option<&[u8]>,
        ip: std::net::Ipv4Addr,
    ) -> Vec<u8> {
        // Question section of the query: labels + 0x00 + qtype + qclass.
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos = (pos + 5).min(query.len()); // 0x00 + qtype(2) + qclass(2)
        let echoed: &[u8] = question.unwrap_or(&query[12..pos]);

        let mut out = Vec::new();
        let rid = id.unwrap_or(u16::from_be_bytes([query[0], query[1]]));
        out.extend_from_slice(&rid.to_be_bytes());
        out.extend_from_slice(&[
            0x81, 0x80, // QR | RD, rcode 0 (TC clear: no TCP retry)
            0x00, 0x01, // QDCOUNT 1
            0x00, 0x01, // ANCOUNT 1
            0x00, 0x00, 0x00, 0x00, // NSCOUNT/ARCOUNT
        ]);
        out.extend_from_slice(echoed);
        // Answer: pointer to the question name, type A, class IN, ttl 60.
        out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
        out
    }

    fn plain_endpoint(port: u16) -> ResolverEndpoint {
        ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            group: None,
            params: Default::default(),
            path: None,
        }
    }

    /// AUD-T2-06 fixture: a well-formed response echoing the query's id
    /// and question with the given rcode and ZERO answer/authority/additional
    /// counts (NXDOMAIN / NODATA / SERVFAIL shapes).
    fn mock_rcode_response(query: &[u8], rcode: u8) -> Vec<u8> {
        // Question section span of the query: labels + 0x00 + qtype + qclass.
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos = (pos + 5).min(query.len());
        let echoed = &query[12..pos];
        let mut out = Vec::new();
        out.extend_from_slice(&query[0..2]); // id echo (DNS-SEC-1)
        out.extend_from_slice(&[
            0x81, // QR | RD
            rcode, 0x00, 0x01, // QDCOUNT 1
            0x00, 0x00, // ANCOUNT 0 (negative)
            0x00, 0x00, 0x00, 0x00, // NSCOUNT/ARCOUNT
        ]);
        out.extend_from_slice(echoed);
        out
    }

    /// Audit DNS-SEC-1 regression: a response echoing a WRONG
    /// transaction id must be rejected fail-closed (previously the
    /// orchestrator accepted the first datagram that parsed).
    #[test]
    fn spoofed_transaction_id_rejected() {
        let (port, _hits, handle) = spawn_udp_mock(1, |q| {
            let wrong = u16::from_be_bytes([q[0], q[1]]) ^ 0xFFFF;
            mock_a_response(
                q,
                Some(wrong),
                None,
                std::net::Ipv4Addr::new(142, 250, 10, 1),
            )
        });
        let mut res = dead_resolver();
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect_err("spoofed id must fail closed");
        assert!(
            err.to_string().contains("transaction id mismatch"),
            "got: {err}"
        );
        // The spoofed answer must never reach the cache.
        assert!(res.cache.get("www.example", Qtype::A).is_none());
        handle.join().unwrap();
    }

    /// Audit DNS-SEC-1 regression: a response with the right id but a
    /// foreign question name (RFC 5452 §11 defense in depth) must be
    /// rejected.
    #[test]
    fn spoofed_question_rejected() {
        let (port, _hits, handle) = spawn_udp_mock(1, |q| {
            let evil = [
                0x04, b'e', b'v', b'i', b'l', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x00,
                0x00, 0x01, 0x00, 0x01, // "evil.example", A, IN
            ];
            mock_a_response(
                q,
                None,
                Some(&evil),
                std::net::Ipv4Addr::new(142, 250, 10, 1),
            )
        });
        let mut res = dead_resolver();
        let err = res
            .resolve(
                &ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect_err("foreign question must fail closed");
        assert!(
            err.to_string().contains("question section does not echo"),
            "got: {err}"
        );
        handle.join().unwrap();
    }

    // ===== AUD-T2-06: негативные ответы — валидный результат =====

    /// NXDOMAIN — валидный NEGATIVE-ответ (паритет `batchExchange`:
    /// ошибкой является только транспортный провал либо SERVFAIL/REFUSED,
    /// dns/util.go:415-439): принимается, НЕ отбрасывается в failover,
    /// попадает в кэш (ограниченный negative TTL) — ранее такой ответ
    /// отбрасывался и реле выдавало SERVFAIL для несуществующих имён.
    #[test]
    fn nxdomain_answer_accepted_and_cached() {
        let (port, hits, handle) = spawn_udp_mock(1, |q| mock_rcode_response(q, 3));
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("NXDOMAIN is a valid answer (AUD-T2-06)");
        assert_eq!(resp.rcode, 3);
        assert!(resp.answers.is_empty());
        // Негативный кэш заполнен; второй резолв НЕ трогает сеть.
        assert!(res.cache.get("www.example", Qtype::A).is_some());
        let again = res
            .resolve(
                &ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("cache hit serves the negative");
        assert_eq!(again.rcode, 3);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        handle.join().unwrap();
    }

    /// NOERROR/NODATA (rcode 0, пустой answer-секции) — тот же класс:
    /// валидный негатив (паритет `putMsgToCache` — кэшируется).
    #[test]
    fn nodata_answer_accepted() {
        let (port, _hits, handle) = spawn_udp_mock(1, |q| mock_rcode_response(q, 0));
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never),
                "www.example",
                Qtype::A,
            )
            .expect("NODATA is a valid answer (AUD-T2-06)");
        assert_eq!(resp.rcode, 0);
        assert!(resp.answers.is_empty());
        handle.join().unwrap();
    }

    /// SERVFAIL (rcode 2) остаётся ОШИБКОЙ (паритет util.go:432-435):
    /// цепь делает failover на следующий эндпоинт — поведение прежнего.
    #[test]
    fn servfail_answer_still_fails_over() {
        let (bad_port, _hits1, h1) = spawn_udp_mock(2, |q| mock_rcode_response(q, 2));
        let (good_port, _hits2, h2) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(bad_port), plain_endpoint(good_port)],
                    vec![],
                    FallbackPolicy::Never,
                ),
                "www.example",
                Qtype::A,
            )
            .expect("failover to the healthy endpoint");
        assert_eq!(resp.answers.len(), 1);
        h1.join().unwrap();
        h2.join().unwrap();
    }

    // ===== AUD-T2-05: fallback-политика ответа (паритет
    // ===== resolver.go:324-342 + msgToIP @ util.go:304-322) ========

    /// Ответ БЕЗ IP (NODATA) при установленной фолбэк-цепи →
    /// фолбэк-запрос, ответ фолбэка ЗАМЕЩАЕТ основной (паритет
    /// fall-through `len(ips)==0` @ resolver.go:325-335). Пустой
    /// ipcidr-фильтр — правило «ноль IP» действует ВСЕГДА (паритет:
    /// `shouldIPFallback` при пустом списке — false).
    #[test]
    fn nodata_answer_triggers_fallback_replacement() {
        let (main_port, main_hits, main_handle) = spawn_udp_mock(1, |q| mock_rcode_response(q, 0)); // NODATA
        let (fb_port, fb_hits, fb_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(main_port)],
                    vec![plain_endpoint(fb_port)],
                    FallbackPolicy::OnFailureOrIpMatch(Arc::new(
                        FallbackIpMatcher::parse(&[]).expect("empty"),
                    )),
                ),
                "www.example",
                Qtype::A,
            )
            .expect("fallback replaces the NODATA answer");
        assert_eq!(resp.answers.len(), 1, "ответ фолбэка");
        assert!(
            matches!(
                &resp.answers[0].data,
                RecordData::A(ip) if *ip == std::net::Ipv4Addr::new(142, 250, 10, 1)
            ),
            "IP фолбэка, не основной"
        );
        assert_eq!(main_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 1);
        main_handle.join().unwrap();
        fb_handle.join().unwrap();
    }

    /// Ответ с IP, совпавшим с ipcidr-фильтром → фолбэк-запрос,
    /// ответ фолбэка ЗАМЕЩАЕТ основной (паритет
    /// `shouldNotFallback == false` @ resolver.go:326-334).
    #[test]
    fn ipcidr_match_answer_triggers_fallback_replacement() {
        let filter =
            Arc::new(FallbackIpMatcher::parse(&["192.0.2.0/24".to_string()]).expect("cidr"));
        // Основной отвечает АДРЕСОМ ВНУТРИ фильтра.
        let (main_port, _main_hits, main_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(192, 0, 2, 17))
        });
        let (fb_port, fb_hits, fb_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(main_port)],
                    vec![plain_endpoint(fb_port)],
                    FallbackPolicy::OnFailureOrIpMatch(Arc::clone(&filter)),
                ),
                "www.example",
                Qtype::A,
            )
            .expect("filter-matched answer is replaced");
        assert!(
            matches!(
                &resp.answers[0].data,
                RecordData::A(ip) if *ip == std::net::Ipv4Addr::new(142, 250, 10, 1)
            ),
            "ответ фолбэка замещает основной"
        );
        assert_eq!(fb_hits.load(Ordering::SeqCst), 1, "фолбэк консумирован");
        main_handle.join().unwrap();
        fb_handle.join().unwrap();
    }

    /// Ответ с IP ВНЕ фильтра → основной ответ принимается,
    /// фолбэк НЕ консумируется (паритет
    /// `shouldNotFallback == true` @ resolver.go:327-333).
    #[test]
    fn answer_ip_outside_filter_keeps_main() {
        let filter =
            Arc::new(FallbackIpMatcher::parse(&["192.0.2.0/24".to_string()]).expect("cidr"));
        let (main_port, main_hits, main_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(93, 184, 216, 34))
        });
        // Фолбэк-мок запущен, но НЕ должен получить запрос.
        let (fb_port, fb_hits, fb_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(main_port)],
                    vec![plain_endpoint(fb_port)],
                    FallbackPolicy::OnFailureOrIpMatch(Arc::clone(&filter)),
                ),
                "www.example",
                Qtype::A,
            )
            .expect("main answer stands");
        assert!(
            matches!(
                &resp.answers[0].data,
                RecordData::A(ip) if *ip == std::net::Ipv4Addr::new(93, 184, 216, 34)
            ),
            "основной ответ (IP вне фильтра)"
        );
        assert_eq!(main_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 0, "фолбэк НЕ консумирован");
        main_handle.join().unwrap();
        fb_handle.join().unwrap();
    }

    /// [`FallbackPolicy::Never`] (policy-совпадение — паритет
    /// `ipExchange:300-303`): успешный основной ответ НЕ
    /// проверяется и НЕ замещается — фолбэк не консумируется.
    #[test]
    fn never_policy_skips_fallback_entirely() {
        let (main_port, main_hits, main_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(192, 0, 2, 17))
        });
        let (fb_port, fb_hits, fb_handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(main_port)],
                    vec![plain_endpoint(fb_port)],
                    FallbackPolicy::Never,
                ),
                "www.example",
                Qtype::A,
            )
            .expect("main answer stands");
        assert!(
            matches!(
                &resp.answers[0].data,
                RecordData::A(ip) if *ip == std::net::Ipv4Addr::new(192, 0, 2, 17)
            ),
            "основной ответ без проверок"
        );
        assert_eq!(main_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fb_hits.load(Ordering::SeqCst), 0);
        main_handle.join().unwrap();
        fb_handle.join().unwrap();
    }

    /// Провал фолбэка ПОСЛЕ триггера — ЧЕСТНЫЙ отказ (паритет:
    /// ошибка фолбэка замещает основной ответ —
    /// resolver.go:340-341; основной ответ НЕ тихо сохраняется —
    /// скрытых фолбэков нет, AGENTS §2).
    #[test]
    fn fallback_failure_after_trigger_is_honest() {
        let (main_port, _main_hits, main_handle) = spawn_udp_mock(1, |q| mock_rcode_response(q, 0)); // NODATA → триггер
        // Фолбэк отвечает SERVFAIL — ошибка (паритет util.go:432-435).
        let (fb_port, fb_hits, fb_handle) = spawn_udp_mock(1, |q| mock_rcode_response(q, 2));
        let mut res = dead_resolver();
        let err = res
            .resolve(
                &ResolutionPlan::Chain(
                    vec![plain_endpoint(main_port)],
                    vec![plain_endpoint(fb_port)],
                    FallbackPolicy::OnFailureOrIpMatch(Arc::new(
                        FallbackIpMatcher::parse(&[]).expect("empty"),
                    )),
                ),
                "www.example",
                Qtype::A,
            )
            .expect_err("фолбэк-провал после триггера — честный отказ");
        assert!(matches!(err, OrchestratorError::AllEndpointsFailed(_)));
        assert_eq!(fb_hits.load(Ordering::SeqCst), 1, "фолбэк консумирован");
        main_handle.join().unwrap();
        fb_handle.join().unwrap();
    }

    /// Happy path through the connected UDP socket plus verification,
    /// then cache-first: the second resolve of the same name must NOT
    /// touch the network (audit DNS-CACHE-2 regression).
    #[test]
    fn genuine_response_accepted_then_cached() {
        let (port, hits, handle) = spawn_udp_mock(2, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        let plan = ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never);
        let resp = res
            .resolve(&plan, "www.example", Qtype::A)
            .expect("genuine answer must be accepted");
        assert_eq!(resp.rcode, 0);
        match &resp.answers[0].data {
            wire::RecordData::A(ip) => {
                assert_eq!(*ip, std::net::Ipv4Addr::new(142, 250, 10, 1));
            }
            other => panic!("expected A, got {other:?}"),
        }
        // Second resolve: served from the cache, zero network queries.
        let resp2 = res
            .resolve(&plan, "www.example", Qtype::A)
            .expect("cache hit");
        assert_eq!(resp2.answers[0].data, resp.answers[0].data);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the second resolve must not hit the network (DNS-CACHE-2)"
        );
        handle.join().unwrap();
    }

    /// DNS-CACHE-2 guard: a cached genuine answer must NOT shadow an
    /// `rcode://` blocking policy for the same name (policy
    /// short-circuit semantics win over the cache).
    #[test]
    fn rcode_plan_not_shadowed_by_cache() {
        let (port, _hits, handle) = spawn_udp_mock(1, |q| {
            mock_a_response(q, None, None, std::net::Ipv4Addr::new(142, 250, 10, 1))
        });
        let mut res = dead_resolver();
        // Warm the cache with a genuine answer for the name.
        let plan = ResolutionPlan::Chain(vec![plain_endpoint(port)], vec![], FallbackPolicy::Never);
        res.resolve(&plan, "blocked.example", Qtype::A)
            .expect("genuine answer");
        // Same name behind an rcode:// blocking policy: the policy wins.
        let rcode_ep = ResolverEndpoint {
            kind: EndpointKind::Rcode(3),
            host: String::new(),
            port: None,
            group: None,
            params: Default::default(),
            path: None,
        };
        let resp = res
            .resolve(
                &ResolutionPlan::Chain(vec![rcode_ep], vec![], FallbackPolicy::Never),
                "blocked.example",
                Qtype::A,
            )
            .expect("rcode synth");
        assert_eq!(
            resp.rcode, 3,
            "rcode policy must not be shadowed by a cached answer"
        );
        handle.join().unwrap();
    }

    /// 11-2c separate cleaning: the two DNS state stores purge through
    /// SEPARATE surfaces — a purge of one store never touches the
    /// other. The fake-ip side runs end to end through the resolver
    /// passthrough (short-TTL engine + sleep — the fakeip.rs
    /// `expired_binding_replaced` precedent); the cache side is proven
    /// at its own store level (the resolver cache is consumed at build
    /// time and carries no seeding surface — the cache.rs
    /// `purge_expired_cleans` test owns the entry-level purge).
    #[test]
    fn purge_surfaces_keep_the_stores_separate() {
        // --- The fake-ip side through the resolver passthrough. ---
        let engine = crate::fakeip::FakeIpEngine::new(
            crate::fakeip::OWNER_FAKE_IP_RANGE,
            &[],
            Some(std::time::Duration::from_millis(1)),
        )
        .expect("owner range parses");
        let mut res =
            OrchestratedResolver::new(BootstrapResolver::new(vec![]), dead_tls(), DnsCache::new())
                .with_fakeip(engine);
        let resp = res
            .resolve_entry(
                &ResolutionPlan::Chain(vec![], vec![], FallbackPolicy::Never),
                "sep.test",
                Qtype::A,
            )
            .expect("synthetic fake-ip answer");
        let wire::RecordData::A(ip) = resp.answers[0].data else {
            panic!("expected an A record");
        };
        std::thread::sleep(std::time::Duration::from_millis(5));
        // The CACHE purge leaves the (expired but still TABLED) binding
        // alone: the surfaces are separate.
        assert_eq!(res.purge_expired_cache(), 0, "the cache is empty");
        assert_eq!(
            res.fake_reverse(std::net::IpAddr::V4(ip)).as_deref(),
            Some("sep.test"),
            "the cache purge must not touch the fake-ip table"
        );
        // The fake-ip purge drops the expired binding — and nothing
        // else.
        assert_eq!(res.purge_expired_fake_ips(), 1);
        assert_eq!(res.fake_reverse(std::net::IpAddr::V4(ip)), None);
        // A second purge is idempotent (no double counting).
        assert_eq!(res.purge_expired_fake_ips(), 0);

        // --- The cache side at its own store level (the resolver
        // cache has no seeding surface — build consumes it). ---
        let mut cache = DnsCache::new();
        cache.put(
            "sep.test",
            Qtype::A,
            wire::DnsResponse {
                id: 0,
                rcode: 0,
                truncated: false,
                answers: vec![wire::Record {
                    name: "sep.test".to_owned(),
                    qtype: Qtype::A,
                    ttl: 1,
                    data: wire::RecordData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                }],
            },
        );
        assert_eq!(cache.len(), 1);
        cache.advance(std::time::Duration::from_secs(2));
        assert_eq!(cache.purge_expired(), 1, "the expired entry purges");
        assert!(cache.is_empty());
    }
}
