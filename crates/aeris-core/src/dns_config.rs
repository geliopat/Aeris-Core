//! 11-2a — `dns_config`: the YAML `dns:` → [`RawDnsConfig`] mapper
//! (этап 11, DNS-проводка; the `tun_command::map_raw_tun` precedent —
//! the structural gate types the section, THIS layer turns the decoded
//! values into the typed mirror, fail-closed standalone).
//!
//! # Shape
//!
//! [`map_dns_config`] maps the decoded `dns:` section PLUS the
//! top-level `hosts:` section (Mihomo keeps hosts top-level —
//! `RawConfig.Hosts`, config.go:461) onto the [`RawDnsConfig`] mirror
//! the stage-11 runtime consumes, plus the `enable` gate report
//! ([`DnsMapping::enabled`] — в эталоне два потребления: iptables
//! DNS-redirect listener (executor.go:506-510) и `updateDNS`
//! (executor.go:238-246 — AUD-T2-04: при `false` `DefaultService`
//! обнуляется → реле эхоит `ServerFailure`); в Aeris гейт
//! применён как SERVICE-гейт реле-слота — `assemble_dns` собирает
//! его через `DnsRelaySlot::new_with_service`, шов/классификация
//! ставятся безусловно) и the deferral warnings
//! ([`DnsMapping::warnings`]).
//! [`map_from_document`] is the [`ConfigDocument`] entry point (the
//! `dns_section()`/`hosts_section()` accessors).
//!
//! The mapped field set is the RawDnsConfig structure: nameserver,
//! fallback, default-nameserver, direct-nameserver, hosts (+ the `lan`
//! marker via the injected address list), nameserver-policy (comma
//! split — the parseNameServerPolicy parity), fallback-filter
//! (geoip/geoip-code/ipcidr/domain), enhanced-mode, fake-ip-range,
//! fake-ip-filter, fake-ip-ttl, respect-rules, use-hosts,
//! use-system-hosts, dnssec (the D-51 Aeris extension key). Endpoint
//! strings validate through [`aeris_dns::parse_endpoint`] AT MAP TIME
//! (fail-closed early with list positions; the policy layer re-parses —
//! dedup/normalisation stay there).
//!
//! # Parity pins (mihomo `af0c8cd6`, local sources `handoff-A43\mihomo-src`)
//!
//! - RawDNS key set (28 keys): config/config.go:222-251; the Aeris
//!   `dnssec` extension — CONFIGURATION.md §5, D-51 (CONFIGURATION.md:77).
//! - RawFallbackFilter: config/config.go:253-259.
//! - hosts parse + `lan` marker + non-loopback/non-link-local filter:
//!   config/config.go:1139-1188 (the filter — :1161).
//! - nameserver scheme set: config/config.go:1205-1311 (the Aeris
//!   parse_endpoint pin — the policy.rs docs).
//! - nameserver-policy comma split: config/config.go:1356-1378.
//! - default-nameserver pure-IP rule: config/config.go:1475-1489.
//! - fake-ip-range IPv4-only: config/config.go:1491-1499.
//! - ToStringSlice tolerance (string-or-list values):
//!   common/utils/slice.go:30-45.
//! - Reference defaults (use-hosts/use-system-hosts on, enhanced-mode
//!   redir-host, fake-ip-ttl 1): config/config.go:508-539 +
//!   `RawDnsConfig::default` (the Aeris anchor).
//!
//! # Boundaries (documented, not silently missing)
//!
//! - Known reference keys WITHOUT a RawDnsConfig slot (prefer-h3,
//!   ipv6, ipv6-timeout, fallback-lazy-query,
//!   listen-routing-mark, fake-ip-range6, fake-ip-filter-mode,
//!   fake-ip-disable-mapping, cache-algorithm, cache-max-size) ride
//!   [`DnsWarning::KeyDeferred`] (the 11-1a deferral discipline: the
//!   key identity is schema vocabulary — never the value); a later
//!   runtime slice consumes them. AUD-Q11-a (02.01.2027): `listen`
//!   СНЯТ с отложенных — применён рантайм-слушателем
//!   ([`crate::dns_listener`], [`DnsMapping::listen`]). TYPE-CHECK
//!   (D12, D-66 п.5, срез 12-38): the nine keys that had no
//!   structural check (prefer-h3, ipv6-timeout, listen,
//!   listen-routing-mark, fallback-lazy-query, cache-algorithm,
//!   cache-max-size, proxy-server-nameserver-policy,
//!   direct-nameserver-follow-policy) now ride the aeris-config gate
//!   type-check — parity with the reference decoder, which types
//!   every RawDNS field (config.go:222-251): a junk shape refuses at
//!   load in both cores instead of riding silently. APPLICATION stays
//!   deferred (Q5 — the interpretation is REPORTED in the slice
//!   record) EXCEPT `proxy-server-nameserver` +
//!   `proxy-server-nameserver-policy` — M-15б-1 (срез 15) закрыл их
//!   применение на слое загрузки: слоты [`RawDnsConfig`], маппер
//!   (общая грамматика с nameserver-policy), кросс-гейт :1460-1462;
//!   рантайм-консумпция нодного резолвера — M-15б-2а (сайты
//!   aeris-core) / M-15б-2б (aeris-connect). ALSO
//!   `direct-nameserver-follow-policy` — консумпция закрыта
//!   (`dns_runtime::build_direct_resolver`: true + непустой
//!   `direct-nameserver` → direct-резолвер FOLLOW-ит nameserver-policy,
//!   паритет resolver.go:631-633). Unknown keys
//!   are ignored (the house schema pattern — the aeris-reload R28
//!   vector; Mihomo yaml parity).
//! - The reference `fallback-filter.geosite` is deprecated upstream
//!   (config.go:1608-1609 logs the replacement warning); Aeris keeps
//!   the gate shape and reports the deferral instead of materialising.
//! - `hosts` паритет (срез 12-32): мульти-IP записи держат ВЕСЬ
//!   список (`HostValue::Ips` — ответ слоя отвечает всеми IP семьи
//!   запроса, паритет handleIPs); domain→domain формы приняты
//!   (`HostValue::Domain`, детект циклов на загрузке —
//!   config.go:1171-1179); `lan` раскрывается ВО ВСЕ подходящие
//!   адреса; дефолт `localhost → 127.0.0.1` инъецируется ВСЕГДА
//!   (config.go:1142-1147 — пользовательский ключ побеждает
//!   детерминированно, эталон — случайным порядком map).
//!
//!   (prod LAN-address probe rides the composition slice — D-54: the
//!   mapper takes the injection only.)
//! - hosts дивергенции — ЗАКРЫТЫ решениями владельца D-64 (30.12):
//!   wildcard-ключи `*.`/`+.`/`.` ПОДДЕРЖАНЫ (суффиксный матчинг —
//!   `aeris-dns::DnsPolicy::hosts_lookup`, приоритет статика > `*` >
//!   `.`; `*` в средних позициях — отказ); нормализация ключей —
//!   ОТКАЗ на ведущий/хвостовой пробел, завершающую точку, пустые
//!   метки (мягкость прежнее trim/срезка ОТМЕНЕНА); дубликаты —
//!   отказ (детерминизм D-54); грамматика домен-значения строже
//!   эталона (пустые метки — отказ, намеренно); TTL hosts-ответов
//!   10 (паритет handleIPs/handleCName).
//! - nameserver-policy order (D11 — срез 12-37, решение владельца
//!   30.12): пары идут в ПОРЯДКЕ ДОКУМЕНТА (эталонный обход
//!   orderedmap, config.go:1345-1346) — порядок извлекает целевой
//!   второй проход aeris-config (`ConfigDocument::
//!   nameserver_policy_pairs()`); сортированный decode остаётся
//!   источником для форм-проверок. D10-грамматика split
//!   (config.go:1355-1387): ветки `geosite:`/`rule-set:` (сегмент
//!   между первым и вторым двоеточием; префикс нормализуется,
//!   суффикс сохраняет написание) либо обычный split по запятой
//!   (субключи доезжают КАК ЕСТЬ — нормализация на слое политики).
//!   `geosite:`/`rule-set:`-паттерны остаются inert (рантайм
//!   матчеров — вне среза; проверка rule-set-провайдеров — срез
//!   12-39).
//! - The reference cross-field validations ride the mapper (D9,
//!   D-66 п.2 — owner 30.12 «дефолты + валидации»): enable+empty
//!   nameserver refusal (config.go:1419-1421) and default-nameserver
//!   ≥1 entry (:1469-1471). The reference defaults inject on ABSENT
//!   keys (nameserver config.go:529-532; default-nameserver
//!   :523-528 — the 12-30 fake-ip-filter precedent); an explicit
//!   null/empty list stays empty and then refuses. The
//!   respect-rules/proxy-server-nameserver validation (:1423-1425 —
//!   срез 12-38b): the EMPTINESS gate is LIVE (respect-rules on +
//!   ключ absent/null/пустой список → отказ); M-15б-1 (срез 15):
//!   значение ключа БОЛЬШЕ не отложено — едет в слот
//!   `RawDnsConfig::proxy_server_nameserver` (гейт пустоты читает
//!   сырую секцию — паритет рантайма :1423-1425 не зависит от слоя).
//!   Кросс-гейт :1460-1462 (непустая политика + пустой
//!   proxy-server-nameserver → отказ) — в маппер (прецедент D9),
//!   M-15б-1.
//!
//! # Failure discipline
//!
//! - Fail-closed on malformed shapes with typed errors carrying the
//!   YAML key path + list positions ONLY — never profile values
//!   (resolver URLs, domains; the DIAGNOSTICS discipline — the
//!   assembly.rs pattern). The aeris-dns policy error class carries
//!   endpoint text (its crate owns that layer's diagnostics); this
//!   mapper strips the values and keeps the field identity.
//! - Null discipline (D-66 п.1, owner 30.12 «паритет: мягко»):
//!   the reference no-ops on null SCALARS (both decoders agree:
//!   go-yaml v3 `d.null` + weak decoder structure.go:54-59 —
//!   experiment-confirmed: a null over a pre-set default keeps the
//!   default), so every null scalar reads as NOT SET (enable,
//!   respect-rules, use-hosts, use-system-hosts, dnssec,
//!   enhanced-mode, fake-ip-range, fake-ip-ttl); list fields read
//!   explicit null as EMPTY (the reference zeroes slices/maps —
//!   experiment-confirmed; the FlClashX emission parity —
//!   `string_list`); null LIST ELEMENTS skip silently (experiment:
//!   `[null, "a"]` → `["a"]` — D4); scalar list elements stringify
//!   (experiment: `[8080]` → `["8080"]` — D5, DNS lists only;
//!   non-DNS lists keep the established string-only shape).
//! - Warnings ride in deterministic order: the sorted key iteration
//!   (the `fallback-filter.geosite` deferral lands at its key's sorted
//!   position).
//! - Determinism (D-54): no randomness, no clock; sorted map
//!   iteration (the nameserver-policy pairs ride the document-order
//!   walk — D11, срез 12-37), document-order lists.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use aeris_config::ConfigDocument;
use aeris_dns::{DnsMode, EndpointKind, HostValue, RawDnsConfig, parse_endpoint, parse_range};

use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Mapper failure — typed and value-free: the variants carry the YAML
/// key path (list positions allowed) and static reason vocabulary only,
/// never profile values (the DIAGNOSTICS discipline — the assembly.rs /
/// tun_command.rs precedent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsConfigError {
    /// A field failed its shape at the given YAML key path.
    InvalidField {
        /// The YAML key path (e.g. `dns.nameserver[2]`).
        field: String,
        /// The deterministic failure description (static vocabulary —
        /// never a profile value).
        reason: &'static str,
    },
}

impl fmt::Display for DnsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, reason } => {
                write!(f, "invalid dns config field {field}: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsConfigError {}

fn invalid(field: impl Into<String>, reason: &'static str) -> DnsConfigError {
    DnsConfigError::InvalidField {
        field: field.into(),
        reason,
    }
}

// ---------------------------------------------------------------------------
// warnings
// ---------------------------------------------------------------------------

/// Mapper warning: a known reference key parsed but NOT applied (no
/// RawDnsConfig slot yet — the 11-1a deferral discipline). Carries the
/// key identity (schema vocabulary) only, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsWarning {
    /// The key is deferred to a later runtime slice.
    KeyDeferred {
        /// The deferred YAML key path (static vocabulary).
        key: &'static str,
    },
}

/// The known reference keys without a RawDnsConfig slot (the RawDNS
/// key set — config.go:222-251, minus the mapped fields and `enable`,
/// which rides [`DnsMapping::enabled`]): (section key, warning path).
/// Sorted for readability; the emission order rides the section
/// iteration (sorted).
const DEFERRED_KEYS: &[(&str, &str)] = &[
    ("cache-algorithm", "dns.cache-algorithm"),
    ("cache-max-size", "dns.cache-max-size"),
    ("fake-ip-disable-mapping", "dns.fake-ip-disable-mapping"),
    ("fake-ip-filter-mode", "dns.fake-ip-filter-mode"),
    ("fake-ip-range6", "dns.fake-ip-range6"),
    ("fallback-lazy-query", "dns.fallback-lazy-query"),
    ("ipv6", "dns.ipv6"),
    ("ipv6-timeout", "dns.ipv6-timeout"),
    ("listen-routing-mark", "dns.listen-routing-mark"),
    ("prefer-h3", "dns.prefer-h3"),
];

// ---------------------------------------------------------------------------
// the mapped result
// ---------------------------------------------------------------------------

/// The mapped DNS surfaces: the RawDnsConfig mirror, the `enable` gate
/// report and the deferral warnings (deterministic order — the sorted
/// key iteration).
#[derive(Debug, PartialEq)]
pub struct DnsMapping {
    /// The typed mirror for the stage-11 runtime (the policy layer
    /// consumes it — `DnsPolicy::from_config`).
    pub raw: RawDnsConfig,
    /// The `dns.enable` gate as written (reference default false — the
    /// Go zero value; в эталоне два потребления: iptables DNS-redirect
    /// listener, executor.go:506-510, и `updateDNS`,
    /// executor.go:238-246 — AUD-T2-04). В Aeris гейт применён как
    /// SERVICE-гейт реле-слота (`assemble_dns` →
    /// [`DnsRelaySlot::new_with_service`](crate::dns_runtime::DnsRelaySlot::new_with_service)):
    /// при `false` резолвер НЕ консумируется — честный
    /// `ServerFailure`-эхо; шов/классификация ставятся безусловно.
    pub enabled: bool,
    /// AUD-Q11-a (D-07, DNS-05): `dns.listen` — адрес ВНЕШНЕГО
    /// DNS-слушателя поколения (UDP+TCP; паритет `RawDNSConfig.Listen`
    /// @ `config.go:234` — эталон консумирует слушателем
    /// `ReCreateServer`/`updateDNS` @ `executor.go:238-305`, НЕ
    /// политикой резолвера). Пустая строка = ключ отсутствует/пуст
    /// (ноль-значение Go — слушателя нет). Грамматика и
    /// рантайм-применение — [`crate::dns_listener`] (Q11-a);
    /// носитель — рантайм-маппинг (слои политики `listen` НЕ
    /// консумируют — в зеркало aeris-dns [`RawDnsConfig`] поле не
    /// едет).
    pub listen: String,
    /// The deferral warnings in sorted key order (the
    /// `fallback-filter.geosite` deferral lands at its key's sorted
    /// position).
    pub warnings: Vec<DnsWarning>,
}

// ---------------------------------------------------------------------------
// apply-валидация (AUD-T2-16)
// ---------------------------------------------------------------------------

/// AUD-T2-16: чисто-семантическая валидация DNS-поверхности ДО своп-а
/// снимка (паритет CFG-03 «last-good on error»: [`RuntimeHost::
/// apply_config`](crate::runtime_host::RuntimeHost::apply_config)
/// консумирует этот вердикт — семантический отказ поколения НЕ должен
/// обнаруживаться уже ПОСЛЕ остановки живой сессии режиссёром).
///
/// Цепочка — три ЧИСТЫХ слоя без I/O и без значений в вердикте
/// (DIAGNOSTICS-дисциплина):
/// 1. [`map_from_document`] — маппинг `dns:`/`hosts:`-секций
///    (enable+пустой nameserver, пустой default-nameserver,
///    грамматика эндпоинтов, кросс-гейты — всё на месте);
/// 2. [`map_bootstrap_servers`](crate::dns_bundle::map_bootstrap_servers)
///    — экспрессивность bootstrap-записей (маппер НЕ проверяет
///    класс вида: `system`/`tcp`/зашифрованные формы проходят
///    маппинг и отваливаются только здесь);
/// 3. `DnsPolicy::from_config` — слой политики (STRICT CIDR
///    fallback-filter, паттерны nameserver-policy, enhanced-mode —
///    маппер грамматику НЕ консумирует).
///
/// `lan_addresses` — ИНЪЕКЦИЯ вызывающей стороны (D-54: проба
/// интерфейсов живёт в [`probe_lan_addresses`](crate::dns_bundle::
/// probe_lan_addresses); apply-путь пробует УСЛОВНО — только при
/// наличии hosts-секции, провал пробы деградирует в пустой
/// список, и вердикт маппинга честен: `lan`-маркер при пустом
/// списке отказывает «the lan marker requires an injected LAN
/// address», без маркера инжект не нужен).
///
/// Вердикт — `Result<(), [`ApplyDnsError`]>` (беззначковый: путь
/// ключа + статическая лексика причины — безопасен для IPC-
/// конверта).
pub fn validate_dns_semantics(
    doc: &ConfigDocument,
    lan_addresses: &[IpAddr],
) -> Result<(), ApplyDnsError> {
    let mapping = map_from_document(doc, lan_addresses).map_err(ApplyDnsError::Mapping)?;
    crate::dns_bundle::map_bootstrap_servers(&mapping.raw.default_nameserver)
        .map_err(ApplyDnsError::Bootstrap)?;
    aeris_dns::DnsPolicy::from_config(&mapping.raw)
        .map_err(|error| ApplyDnsError::Policy(crate::dns_runtime::policy_rejection(error)))?;
    Ok(())
}

/// Apply-вердикт DNS-семантики (AUD-T2-16): типизированный и
/// БЕЗЗНАЧКОВЫЙ — вариант несёт только путь ключа/структурную
/// лексику причины, НИКОГДА значения профиля (дисциплина
/// `DnsConfigError`/`ResolverBundleError`/`ResolverBuildError` —
/// безопасен для IPC-конверта в `service_mode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyDnsError {
    /// Отказ маппинга `dns:`/`hosts:`-секций (путь ключа + позиции
    /// списка — структурная лексика).
    Mapping(DnsConfigError),
    /// Bootstrap-запись невыразима как plain-сокетная цепь /
    /// неисправна (позиция + класс вида — структурная лексика).
    Bootstrap(crate::dns_bundle::ResolverBundleError),
    /// Слой политики отказал (статическая лексика причины).
    Policy(crate::dns_runtime::ResolverBuildError),
}

impl fmt::Display for ApplyDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping(error) => write!(f, "the dns semantics: {error}"),
            Self::Bootstrap(error) => write!(f, "the dns semantics: {error}"),
            Self::Policy(error) => write!(f, "the dns semantics: {error}"),
        }
    }
}

impl std::error::Error for ApplyDnsError {}

// ---------------------------------------------------------------------------
// the entry points
// ---------------------------------------------------------------------------

/// [`map_dns_config`] over the document sections (the production entry
/// point — the `dns_section()`/`hosts_section()` accessors). The
/// structural gate ([`ConfigDocument::check`]) stays the caller's: the
/// mapping is fail-closed ON ITS OWN (the `tun_command` precedent).
/// The policy pair order rides the document-order walk
/// (D11 — срез 12-37): `ConfigDocument::nameserver_policy_pairs()` и
/// `ConfigDocument::proxy_server_policy_pairs()` (M-15б-1).
pub fn map_from_document(
    doc: &ConfigDocument,
    lan_addresses: &[IpAddr],
) -> Result<DnsMapping, DnsConfigError> {
    map_dns_config_with_policy_order(
        doc.dns_section(),
        doc.hosts_section(),
        lan_addresses,
        doc.nameserver_policy_pairs(),
        doc.proxy_server_policy_pairs(),
    )
}

/// [`map_dns_config_with_policy_order`] without the document-order
/// walk — the sorted decode stays the pair source (the pre-12-37
/// behaviour; the test entry point and the shape-error fallback).
pub fn map_dns_config(
    dns: Option<&Map<String, Value>>,
    hosts: Option<&Map<String, Value>>,
    lan_addresses: &[IpAddr],
) -> Result<DnsMapping, DnsConfigError> {
    map_dns_config_with_policy_order(dns, hosts, lan_addresses, None, None)
}

/// Maps the decoded `dns:` section + the top-level `hosts:` section
/// onto the [`RawDnsConfig`] mirror. Both sections optional (absent →
/// the reference defaults — [`RawDnsConfig::default`]).
/// `lan_addresses` injects the host LAN address list for the hosts
/// `lan` marker (D-54 — the production probe rides the composition
/// slice; the tests inject fixtures). `policy_order` /
/// `proxy_policy_order` carry the `dns.nameserver-policy` /
/// `dns.proxy-server-nameserver-policy` pairs in DOCUMENT order (D11 —
/// срез 12-37; M-15б-1; `None` → the sorted decode source). See the
/// module docs for the field set, the null discipline and the failure
/// policy.
pub fn map_dns_config_with_policy_order(
    dns: Option<&Map<String, Value>>,
    hosts: Option<&Map<String, Value>>,
    lan_addresses: &[IpAddr],
    policy_order: Option<&[(String, Value)]>,
    proxy_policy_order: Option<&[(String, Value)]>,
) -> Result<DnsMapping, DnsConfigError> {
    let empty = Map::new();
    let dns = dns.unwrap_or(&empty);
    let mut raw = RawDnsConfig::default();
    let mut warnings = Vec::new();

    // The enable gate (D-66 п.1: null reads as not set — the
    // reference no-ops on null scalars; absent keeps the reference
    // default false).
    let enabled = want_bool(dns, "enable", "dns.enable", false)?;

    // enhanced-mode: empty = the reference default (redir-host) at the
    // policy layer; a present value validates against the reference
    // enum set (case-insensitive — DnsMode::parse).
    raw.enhanced_mode = want_enhanced_mode(dns)?;

    // The endpoint lists (parse_endpoint validation at map time —
    // fail-closed early with positions; the policy layer re-parses).
    // nameserver: ABSENT keeps the reference default (D9 —
    // config.go:529-532); enable+empty refuses (config.go:1419-1421).
    raw.nameserver = want_string_list(dns, "nameserver", "dns.nameserver", &nameserver_default())?;
    if enabled && raw.nameserver.is_empty() {
        return Err(invalid(
            "dns.nameserver",
            "nameserver cannot be empty when DNS is enabled",
        ));
    }
    validate_endpoints(&raw.nameserver, "dns.nameserver")?;
    raw.fallback = want_string_list(dns, "fallback", "dns.fallback", &[])?;
    validate_endpoints(&raw.fallback, "dns.fallback")?;
    // default-nameserver: ABSENT keeps the reference default (D9 —
    // config.go:523-528); an empty resolved list refuses (the
    // reference len-check, config.go:1469-1471) BEFORE the pure-IP
    // rule (:1475-1489).
    raw.default_nameserver = want_string_list(
        dns,
        "default-nameserver",
        "dns.default-nameserver",
        &default_nameserver_default(),
    )?;
    if raw.default_nameserver.is_empty() {
        return Err(invalid(
            "dns.default-nameserver",
            "default-nameserver should have at least one nameserver",
        ));
    }
    validate_bootstrap_endpoints(&raw.default_nameserver)?;
    raw.direct_nameserver =
        want_string_list(dns, "direct-nameserver", "dns.direct-nameserver", &[])?;
    validate_endpoints(&raw.direct_nameserver, "dns.direct-nameserver")?;

    // fake-ip-range: empty = the reference default at the policy
    // layer; a present non-empty value must be an IPv4 CIDR prefix
    // (the mapper validates ALWAYS — the policy layer does too; the
    // gate validates only under fake-ip mode, the mapper is stricter
    // standalone by design).
    raw.fake_ip_range = want_fake_ip_range(dns)?;
    // fake-ip-filter: ABSENT keeps the reference default (three MS
    // NCSI/ConnectTest hosts, config.go:533-537 — срез 12-30) so
    // Windows network detection keeps working under fake-ip mode; an
    // explicit null still reads as empty (the FlClashX string_list
    // parity inside want_string_list).
    raw.fake_ip_filter = want_string_list(
        dns,
        "fake-ip-filter",
        "dns.fake-ip-filter",
        &fake_ip_filter_default(),
    )?;
    raw.fake_ip_ttl = want_u32(dns, "fake-ip-ttl", "dns.fake-ip-ttl", raw.fake_ip_ttl)?;

    // The bool gates (D-66 п.1: null reads as not set uniformly —
    // the reference no-ops on null scalars in both decoders).
    raw.respect_rules = want_bool(dns, "respect-rules", "dns.respect-rules", raw.respect_rules)?;
    raw.use_hosts = want_bool(dns, "use-hosts", "dns.use-hosts", raw.use_hosts)?;
    raw.use_system_hosts = want_bool(
        dns,
        "use-system-hosts",
        "dns.use-system-hosts",
        raw.use_system_hosts,
    )?;
    raw.dnssec = want_bool(dns, "dnssec", "dns.dnssec", raw.dnssec)?;
    // direct-nameserver-follow-policy (паритет config.go:250 +
    // resolver.go:631-633): true → direct-резолвер FOLLOW-ит
    // nameserver-policy; default false («не следует» — config.yaml:345),
    // действует ТОЛЬКО при непустом direct-nameserver (решение —
    // `dns_runtime::build_direct_resolver`).
    raw.direct_nameserver_follow_policy = want_bool(
        dns,
        "direct-nameserver-follow-policy",
        "dns.direct-nameserver-follow-policy",
        raw.direct_nameserver_follow_policy,
    )?;

    // The respect-rules cross-gate (:1423-1425 — D9/D-66 п.2, срез
    // 12-38b): respect-rules ON + proxy-server-nameserver ПУСТОЙ →
    // отказ. Ключ ОТЛОЖЕН (значение в RawDnsConfig не едет), но
    // пустота гейта видна из сырой секции: absent/null/пустой список
    // → отказ; список ≥1 непустого элемента (или голый скаляр —
    // Aeris-терпимость скаляров) → проход (само значение — отложено,
    // дисциплина ключ-идентичности).
    if raw.respect_rules {
        let empty = match dns.get("proxy-server-nameserver") {
            None | Some(Value::Null) => true,
            Some(Value::Array(items)) => items.iter().all(Value::is_null),
            Some(_) => false,
        };
        if empty {
            return Err(invalid(
                "dns.proxy-server-nameserver",
                "proxy-server-nameserver cannot be empty when respect-rules is on",
            ));
        }
    }

    // fallback-filter (the gate shape parity; geosite defers).
    if let Some(filter) = dns.get("fallback-filter").filter(|value| !value.is_null()) {
        let filter = filter
            .as_object()
            .ok_or_else(|| invalid("dns.fallback-filter", "expected a mapping"))?;
        raw.fallback_filter.geoip_enabled = want_bool(
            filter,
            "geoip",
            "dns.fallback-filter.geoip",
            raw.fallback_filter.geoip_enabled,
        )?;
        raw.fallback_filter.geoip_code =
            want_optional_string(filter, "geoip-code", "dns.fallback-filter.geoip-code")?;
        raw.fallback_filter.ipcidr =
            want_string_list(filter, "ipcidr", "dns.fallback-filter.ipcidr", &[])?;
        raw.fallback_filter.domain =
            want_string_list(filter, "domain", "dns.fallback-filter.domain", &[])?;
        // geosite: deprecated upstream (config.go:1608-1609); the gate
        // keeps the shape, the mirror reports the deferral (the value
        // never rides the warning).
        let geosite = want_string_list(filter, "geosite", "dns.fallback-filter.geosite", &[])?;
        let _ = geosite; // shape validated; the emission rides the sorted pass below
    }

    // nameserver-policy (D10 comma split + D11 document order +
    // pattern/endpoint validation).
    raw.policy_pairs = map_policy_pairs(dns, policy_order, "nameserver-policy")?;

    // proxy-server-nameserver + proxy-server-nameserver-policy
    // (M-15б-1, паритет config.go:1453-1462): нодный резолвер и его
    // политика. Грамматика политики — ТА ЖЕ, что у nameserver-policy
    // (D10-сплит, D11-порядок документа, формы среза 14, пост-сплит-
    // валидация); сенинал RULES НЕ запекается — эталонный вызов
    // `parseNameServer/Policy` получает respectRules=FALSE
    // (config.go:1453/1457), консумпция M-15б-2а сохранена (синтез
    // прокси-политики — `dns_runtime::build_proxy_resolver`).
    raw.proxy_server_nameserver = want_string_list(
        dns,
        "proxy-server-nameserver",
        "dns.proxy-server-nameserver",
        &[],
    )?;
    validate_endpoints(&raw.proxy_server_nameserver, "dns.proxy-server-nameserver")?;
    raw.proxy_server_policy_pairs =
        map_policy_pairs(dns, proxy_policy_order, "proxy-server-nameserver-policy")?;
    // Кросс-гейт (:1460-1462): непустая политика + пустой
    // proxy-server-nameserver → отказ загрузки. Пустота — ПОСЛЕ
    // сплита/маппинга (паритет эталонных `len()`-проверок :1460).
    if !raw.proxy_server_policy_pairs.is_empty() && raw.proxy_server_nameserver.is_empty() {
        return Err(invalid(
            "dns.proxy-server-nameserver",
            "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set",
        ));
    }

    // hosts (the top-level section; the lan marker via injection).
    raw.hosts = map_hosts(hosts, lan_addresses)?;

    // AUD-Q11-a: `dns.listen` — адрес внешнего DNS-слушателя
    // (паритет `RawDNSConfig.Listen` @ config.go:234). absent/null →
    // пусто (ноль-значение Go — слушателя нет); строка — как есть
    // (грамматика адреса — рантайм-слой `dns_listener`, честный
    // отказ на старте слушателя); не-строка — отказ (тип-чек
    // aeris-config на загрузке отсекает до маппера — дисциплина
    // fail-closed-standalone маппера).
    let listen = match dns.get("listen") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => {
            return Err(invalid("dns.listen", "expected a string"));
        }
    };

    // The deferral warnings: single sorted pass over the section keys
    // (determinism D-54). Unknown keys are ignored (the house schema
    // pattern — the module docs).
    for (key, value) in dns {
        if key == "fallback-filter" && !value.is_null() {
            // The geosite deferral lands at its key's sorted position.
            if let Some(filter) = value.as_object()
                && let Some(items) = filter
                    .get("geosite")
                    .filter(|item| !item.is_null())
                    .and_then(Value::as_array)
                && !items.is_empty()
            {
                warnings.push(DnsWarning::KeyDeferred {
                    key: "dns.fallback-filter.geosite",
                });
            }
            continue;
        }
        if let Some((_, path)) = DEFERRED_KEYS
            .iter()
            .find(|(key_name, _)| key_name == &key.as_str())
            && !value.is_null()
        {
            // The key identity is static vocabulary — the value (a
            // profile value) never rides the warning.
            warnings.push(DnsWarning::KeyDeferred { key: path });
        }
    }

    Ok(DnsMapping {
        raw,
        enabled,
        listen,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// the field helpers (the tun_command want_* precedent)
// ---------------------------------------------------------------------------

/// A boolean field: absent keeps the default; an explicit null
/// ALSO keeps the default — the reference no-ops on null scalars in
/// both decoders (go-yaml v3 `d.null` + weak decoder structure.go:54-59;
/// experiment-confirmed). D-66 п.1 (D3, owner 30.12 «паритет: мягко»):
/// the former `null_is_absent` split (strict fields refusing null) is
/// RETIRED — the reference never refuses a null scalar.
fn want_bool(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: bool,
) -> Result<bool, DnsConfigError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid(path, "expected a boolean")),
    }
}

/// A string-list field: absent keeps the default; explicit null reads
/// as empty (the FlClashX `string_list` parity); a bare string reads
/// as a one-element list (the Aeris scalar tolerance — the owner
/// instruction 11-2a; the reference `[]string` requires a list).
/// List items (D-66 п.1, D4/D5 — owner 30.12 «паритет: мягко»):
/// null elements skip silently (the reference drops them —
/// experiment: `[null, "a"]` → `["a"]`); scalar elements stringify
/// (go-yaml v3 `out.SetString(n.Value)` — experiment: `[8080]` →
/// `["8080"]`); non-empty strings pass; anything else refuses.
/// The item GRAMMAR (endpoint/prefix validation) stays runtime
/// semantics downstream.
fn want_string_list(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: &[String],
) -> Result<Vec<String>, DnsConfigError> {
    match section.get(key) {
        None => Ok(default.to_vec()),
        Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(vec![text.clone()]),
        Some(Value::String(_)) => Err(invalid(path, "expected a non-empty string")),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::Null => None,
                Value::String(text) if !text.trim().is_empty() => Some(Ok(text.clone())),
                Value::Number(number) => Some(Ok(number.to_string())),
                Value::Bool(flag) => Some(Ok(flag.to_string())),
                _ => Some(Err(invalid(path, "expected a list of non-empty strings"))),
            })
            .collect(),
        Some(_) => Err(invalid(path, "expected a list of strings")),
    }
}

/// Reference `fake-ip-filter` default (mihomo DefaultRawConfig
/// config.go:533-537): the three MS NCSI/ConnectTest hosts. Injected
/// only when the key is ABSENT (срез 12-30); an explicit null reads
/// as empty (the FlClashX string_list parity).
fn fake_ip_filter_default() -> Vec<String> {
    [
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "www.msftconnecttest.com",
    ]
    .iter()
    .map(|host| (*host).to_owned())
    .collect()
}

/// Reference `nameserver` default (mihomo DefaultRawConfig
/// config.go:529-532). Injected only when the key is ABSENT (D9 —
/// срез 12-36); an explicit null/empty list stays empty and then
/// refuses under enable (config.go:1419-1421).
fn nameserver_default() -> Vec<String> {
    ["https://doh.pub/dns-query", "tls://223.5.5.5:853"]
        .iter()
        .map(|server| (*server).to_owned())
        .collect()
}

/// Reference `default-nameserver` default (mihomo DefaultRawConfig
/// config.go:523-528): pure IPs only (the bootstrap rule —
/// validate_bootstrap_endpoints). Injected only when the key is
/// ABSENT (D9 — срез 12-36); an explicit null/empty list stays empty
/// and then refuses (config.go:1469-1471).
fn default_nameserver_default() -> Vec<String> {
    ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]
        .iter()
        .map(|server| (*server).to_owned())
        .collect()
}

/// An optional string field: absent/null reads as `None`; a present
/// non-string refuses (the gate `optional_string_field` parity —
/// fallback-filter.geoip-code).
fn want_optional_string(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
) -> Result<Option<String>, DnsConfigError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(invalid(path, "expected a string")),
    }
}

/// A non-negative integer field: absent/null keeps the default; a
/// present non-integer or out-of-range value refuses (the
/// `want_optional_u32` precedent — null reads as absent because the
/// reference zero value clamps to the same default downstream).
fn want_u32(
    section: &Map<String, Value>,
    key: &'static str,
    path: &'static str,
    default: u32,
) -> Result<u32, DnsConfigError> {
    match section.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| invalid(path, "expected a non-negative integer"))?;
            u32::try_from(raw).map_err(|_| invalid(path, "value outside the u32 range"))
        }
    }
}

/// `enhanced-mode`: absent keeps the reference default (empty =
/// redir-host at the policy layer); an explicit null ALSO keeps the
/// default (D-66 п.1 — the reference no-ops on null scalars); the
/// explicit empty spelling refuses (the gate `nonempty` parity); a
/// present value validates against the reference enum set
/// (case-insensitive — [`DnsMode::parse`]); the stored spelling stays
/// as written (the policy layer lowercases at parse).
fn want_enhanced_mode(section: &Map<String, Value>) -> Result<String, DnsConfigError> {
    match section.get("enhanced-mode") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) if !text.trim().is_empty() => {
            DnsMode::parse(text)
                .map_err(|_| invalid("dns.enhanced-mode", "unsupported enhanced-mode value"))?;
            Ok(text.clone())
        }
        Some(_) => Err(invalid("dns.enhanced-mode", "expected a string")),
    }
}

/// `fake-ip-range`: absent/null keeps the reference default (empty =
/// 198.18.0.1/16 at the policy layer); an empty string is the
/// reference default spelling and reads as absent (the gate parity —
/// the aeris-config fake-ip-range check); a present non-empty value
/// must be an IPv4 CIDR prefix (config.go:1491-1499 — the IPv6
/// refusal; [`parse_range`] rejects non-IPv4 bases). The value never
/// rides the error (the field path only).
fn want_fake_ip_range(section: &Map<String, Value>) -> Result<String, DnsConfigError> {
    match section.get("fake-ip-range") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(String::new()),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            parse_range(trimmed).map_err(|_| {
                invalid(
                    "dns.fake-ip-range",
                    "expected an IPv4 CIDR prefix (addr/bits)",
                )
            })?;
            Ok(trimmed.to_owned())
        }
        Some(_) => Err(invalid("dns.fake-ip-range", "expected a string")),
    }
}

// ---------------------------------------------------------------------------
// the endpoint validation
// ---------------------------------------------------------------------------

/// Every entry of an endpoint list parses through
/// [`aeris_dns::parse_endpoint`] (positions in the error path — the
/// mihomo `DNS NameServer[%d]` parity; the value text never rides —
/// the policy error class carries it, this mapper strips it).
fn validate_endpoints(list: &[String], path: &str) -> Result<(), DnsConfigError> {
    for (idx, entry) in list.iter().enumerate() {
        parse_endpoint(entry).map_err(|_| {
            invalid(
                format!("{path}[{idx}]"),
                "resolver endpoint entry is malformed",
            )
        })?;
    }
    Ok(())
}

/// The bootstrap list carries the mihomo pure-IP rule
/// (config.go:1475-1489): entries are plain IP literals (or
/// `system`) — a named host cannot bootstrap itself (the cycle the
/// three-layer model forbids). The validation rides
/// [`aeris_dns::parse_endpoint`]: scheme forms honour their host rule,
/// the bare form stays strict IP literals (bracketed IPv6 needs the
/// scheme — the reference re-prepends `udp://` via
/// parsePureDNSServer, config.go:1319-1340).
fn validate_bootstrap_endpoints(list: &[String]) -> Result<(), DnsConfigError> {
    for (idx, entry) in list.iter().enumerate() {
        let path = format!("dns.default-nameserver[{idx}]");
        let endpoint = parse_endpoint(entry)
            .map_err(|_| invalid(&path, "resolver endpoint entry is malformed"))?;
        if endpoint.kind != EndpointKind::System && endpoint.host.parse::<IpAddr>().is_err() {
            return Err(invalid(
                &path,
                "bootstrap entries must be pure IP literals (or system)",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// nameserver-policy
// ---------------------------------------------------------------------------

/// The policy pairs of one nameserver-policy-shaped section key:
/// `nameserver-policy` OR `proxy-server-nameserver-policy` (M-15б-1 —
/// грамматика у обоих ключей ТА ЖЕ: эталонный вызов
/// `parseNameServerPolicy` config.go:1449/1457). `section_key` rides
/// the section key; the error paths derive from it
/// (`dns.<section_key>`).
///
/// Pair order (D11 — срез 12-37, решение владельца 30.12): the
/// DOCUMENT key order when the order walk met the mapping (`ordered`;
/// the reference orderedmap walk, config.go:1345-1346); the sorted
/// decode otherwise (the section absent → empty; present but not a
/// mapping → the refusal below — the gate parity).
///
/// The comma split (D10 — config.go:1355-1387): a key containing a
/// comma splits through the prefix branches — `geosite:`/`rule-set:`
/// take the segment between the FIRST and the SECOND colon
/// (`split(":")[1][0]`, config.go:1358-1360 — everything past a
/// further colon drops), each subkey keeps its prefix; any other key
/// splits plainly. A comma-free prefixed key keeps the whole suffix
/// with its spelling (`kLower` prefix check, `k[8:]`/`k[9:]` slice —
/// config.go:1380-1383; the suffix rides `char_indices().nth(8/9)` —
/// panic-free and equal for every input the prefix check accepts).
///
/// Whitespace (M-15а, срез 14 — решение владельца 31.12 «выровнять по
/// эталону»): ведущий/хвостовой пробел субключей (после D10-сплита) и
/// одноключевого ключа — ОТКАЗ загрузки (паритет пост-сплит-
/// валидации эталона config.go:1408 → `ValidAndSplitDomain`
/// domain.go:42-49).
///
/// Every subkey validates through the policy layer normalisation
/// (trim `+`/`.` + lowercase — an empty normalisation refuses,
/// `DnsPolicy::from_config`); the prefixed branches validate the
/// SUFFIX (an empty suffix would build an empty matcher name — the
/// reference refuses the load through the matcher construction).
/// `geosite:`/`rule-set:` prefixed patterns pass through as stored
/// patterns (the matcher runtime is outside this slice — documented
/// inertness; the rule-set provider validation rides срез 12-39).
fn map_policy_pairs(
    section: &Map<String, Value>,
    ordered: Option<&[(String, Value)]>,
    section_key: &'static str,
) -> Result<Vec<(String, Vec<String>)>, DnsConfigError> {
    let policy = section.get(section_key).filter(|value| !value.is_null());
    // The pair source: the document-order walk (D11) when it met the
    // mapping; the sorted decode otherwise (the pre-12-37 source).
    let entries: Vec<(&str, &Value)> = match ordered {
        Some(pairs) => pairs
            .iter()
            .map(|(key, value)| (key.as_str(), value))
            .collect(),
        None => {
            let Some(policy) = policy else {
                return Ok(Vec::new());
            };
            policy
                .as_object()
                .ok_or_else(|| invalid(format!("dns.{section_key}"), "expected a mapping"))?
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect()
        }
    };
    let mut pairs: Vec<(String, Vec<String>)> = Vec::new();
    for (key, value) in entries {
        if key.trim().is_empty() {
            return Err(invalid(format!("dns.{section_key}"), "empty pattern key"));
        }
        let endpoints = match value {
            Value::String(text) if !text.trim().is_empty() => vec![text.clone()],
            // D-66 п.1 (D4/D5 — owner 30.12): null elements skip;
            // scalars stringify (the reference `[]string` tolerance).
            Value::Array(items) => items
                .iter()
                .filter_map(|item| match item {
                    Value::Null => None,
                    Value::String(text) if !text.trim().is_empty() => Some(Ok(text.clone())),
                    Value::Number(number) => Some(Ok(number.to_string())),
                    Value::Bool(flag) => Some(Ok(flag.to_string())),
                    _ => Some(Err(invalid(
                        format!("dns.{section_key}[]"),
                        "expected a list of non-empty strings",
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => {
                return Err(invalid(
                    format!("dns.{section_key}[]"),
                    "expected a string or a list of non-empty strings",
                ));
            }
        };
        // The D10 split (config.go:1355-1387).
        let k_lower = key.to_lowercase();
        if k_lower.contains(',') {
            if k_lower.starts_with("geosite:") {
                let segment = key.split(':').nth(1).unwrap_or_default();
                for subkey in segment.split(',') {
                    push_pattern(&mut pairs, format!("geosite:{subkey}"), subkey, &endpoints)?;
                }
            } else if k_lower.starts_with("rule-set:") {
                let segment = key.split(':').nth(1).unwrap_or_default();
                for subkey in segment.split(',') {
                    push_pattern(&mut pairs, format!("rule-set:{subkey}"), subkey, &endpoints)?;
                }
            } else {
                for subkey in key.split(',') {
                    // M-15а (в, срез 14 — решение владельца 31.12
                    // «выровнять по эталону»): пробельный субключ —
                    // отказ при загрузке (паритет пост-сплит-валидации
                    // эталона config.go:1408 → `ValidAndSplitDomain`
                    // domain.go:42-49 — ведущий/хвостовой пробел). Гейт
                    // (aeris-config) ловит пробел по краям ЦЕЛОГО ключа
                    // до сплита; этот слой — пробел внутри запятых
                    // субключей после D10-сплита. geosite:/rule-set:
                    // ветки не трогаем (эталон их не валидирует трие-
                    // проверкой — они идут в конструктор матчера).
                    if subkey != subkey.trim() {
                        return Err(invalid(
                            format!("dns.{section_key}"),
                            "pattern subkey has leading/trailing whitespace",
                        ));
                    }
                    push_pattern(&mut pairs, subkey.to_owned(), subkey, &endpoints)?;
                }
            }
        } else if k_lower.starts_with("geosite:") {
            let suffix = key.char_indices().nth(8).map_or("", |(idx, _)| &key[idx..]);
            push_pattern(&mut pairs, format!("geosite:{suffix}"), suffix, &endpoints)?;
        } else if k_lower.starts_with("rule-set:") {
            let suffix = key.char_indices().nth(9).map_or("", |(idx, _)| &key[idx..]);
            push_pattern(&mut pairs, format!("rule-set:{suffix}"), suffix, &endpoints)?;
        } else {
            // M-15а (в, срез 14): пробел по краям одноключевого ключа —
            // отказ (паритет пост-сплит-валидации эталона config.go:1408:
            // сплит без запятой даёт сам ключ, и `ValidAndSplitDomain`
            // его отвергает). В продакшн-пути гейт (aeris-config) ловит
            // это раньше, но маппер валидирует сам — паритет при прямом
            // вызове. geosite:/rule-set: ветки выше не трогаем.
            if key != key.trim() {
                return Err(invalid(
                    format!("dns.{section_key}"),
                    "pattern key has leading/trailing whitespace",
                ));
            }
            push_pattern(&mut pairs, key.to_owned(), key, &endpoints)?;
        }
    }
    // Endpoint validation per pair (positions: pair + entry index).
    for (pair_idx, (_, endpoints)) in pairs.iter().enumerate() {
        for (entry_idx, entry) in endpoints.iter().enumerate() {
            parse_endpoint(entry).map_err(|_| {
                invalid(
                    format!("dns.{section_key}[{pair_idx}][]{entry_idx}"),
                    "resolver endpoint entry is malformed",
                )
            })?;
        }
    }
    Ok(pairs)
}

/// One split subkey → a pair: the emptiness guard rides the policy
/// layer normalisation of the SUFFIX (the prefixed branches validate
/// the matcher name, not the whole pattern — an empty suffix would
/// build an empty name; the reference refuses the load there), and
/// the pattern rides RAW (the policy layer normalises at consumption).
fn push_pattern(
    pairs: &mut Vec<(String, Vec<String>)>,
    pattern: String,
    suffix: &str,
    endpoints: &[String],
) -> Result<(), DnsConfigError> {
    let normalized = suffix
        .trim()
        .trim_start_matches('+')
        .trim_start_matches('.')
        .to_lowercase();
    if normalized.is_empty() {
        return Err(invalid("dns.nameserver-policy", "empty pattern key"));
    }
    pairs.push((pattern, endpoints.to_vec()));
    Ok(())
}

// ---------------------------------------------------------------------------
// hosts
// ---------------------------------------------------------------------------

/// The hosts table mapping (the top-level `hosts:` section — Mihomo
/// `RawConfig.Hosts`; паритет-срез 12-32). Values: a string or a
/// list of strings (ToStringSlice parity — slice.go:30-45; the gate
/// `check_hosts` keeps the shape). The value semantics ride the
/// reference `NewHostValue` (host.go:68-97): ONE value is an IP or a
/// domain (≥2 labels — host.go:109-119); MORE values must ALL be IP
/// literals (a non-IP element fails the load — config.go:1167-1170);
/// the `lan` marker (the sole element) expands to EVERY suitable
/// injected LAN address (the reference filter: non-loopback,
/// non-link-local — config.go:1155-1166). The reference ALWAYS
/// inserts `localhost → 127.0.0.1` (config.go:1142-1147 — before the
/// user entries; a duplicate then rides the trie `setData`
/// last-wins with Go's random map order); Aeris is deterministic:
/// the default injects ONLY when the user did not define
/// `localhost` (the user wins). Cycles of domain→domain refuse at
/// load (parity config.go:1171-1179 — the reference walk is
/// order-dependent and spins forever on a→b→c→b; Aeris walks with a
/// visited set: any revisit refuses — a safety superset).
///
/// Keys: грамматика по D-64 п.2 (решение владельца 30.12) —
/// leading/trailing пробел, завершающая точка, пустые метки, `*`
/// в средних позициях — отказ; wildcard-префиксы `*.`/`+.`/`.`
/// сохранены (D-64 п.1 — матчинг на слое политики); дубликаты после
/// нормализации — отказ (детерминизм D-54).
fn map_hosts(
    hosts: Option<&Map<String, Value>>,
    lan_addresses: &[IpAddr],
) -> Result<HashMap<String, HostValue>, DnsConfigError> {
    let mut out: HashMap<String, HostValue> = HashMap::new();
    // The null case rides the accessor (`as_object` on null yields
    // `None` — the hosts_section parity); absent reads as empty —
    // the localhost default rides below REGARDLESS of the section
    // (config.go:1142-1147 inserts it unconditionally).
    if let Some(hosts) = hosts {
        let mut seen: Vec<String> = Vec::new();
        // Sorted iteration (serde_json default) — deterministic.
        for (key, value) in hosts {
            let normalized = normalize_hosts_key(key)?;
            if seen.contains(&normalized) {
                return Err(invalid(
                    "hosts[]",
                    "duplicate hosts entry after name normalisation",
                ));
            }
            seen.push(normalized.clone());
            let items: Vec<String> = match value {
                Value::String(text) if !text.trim().is_empty() => vec![text.trim().to_owned()],
                Value::Array(items) if !items.is_empty() => items
                    .iter()
                    .map(|item| match item {
                        Value::String(text) if !text.trim().is_empty() => {
                            Ok(text.trim().to_owned())
                        }
                        _ => Err(invalid("hosts[][]", "expected a list of non-empty strings")),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                _ => {
                    return Err(invalid(
                        "hosts[]",
                        "expected a string or a list of non-empty strings",
                    ));
                }
            };
            let value = hosts_value(&items, lan_addresses)?;
            out.insert(normalized, value);
        }
    }
    detect_hosts_cycles(&out)?;
    // The reference localhost default (config.go:1142-1147) — injected
    // only when the user did not define the key (deterministic
    // user-wins; the reference is random-order last-wins).
    out.entry("localhost".to_owned())
        .or_insert_with(|| HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    Ok(out)
}

/// One hosts entry value (the reference `NewHostValue` —
/// host.go:68-97): the sole `lan` marker expands to the whole
/// suitable set; ONE value is an IP or a domain; MORE values must
/// ALL be IP literals.
fn hosts_value(items: &[String], lan_addresses: &[IpAddr]) -> Result<HostValue, DnsConfigError> {
    if items.len() == 1 && items[0] == "lan" {
        return Ok(HostValue::Ips(lan_addresses_all(lan_addresses)?));
    }
    if items.len() == 1 {
        let item = &items[0];
        if let Ok(ip) = item.parse::<IpAddr>() {
            return Ok(HostValue::Ips(vec![ip]));
        }
        return Ok(HostValue::Domain(parse_hosts_domain(item)?));
    }
    // >1 element: ALL must be IP literals (host.go:83-92 — a
    // non-IP element fails the load, config.go:1167-1170; the
    // «первый побеждает» loss of the pre-12-32 model is gone).
    let mut ips = Vec::with_capacity(items.len());
    for item in items {
        match item.parse::<IpAddr>() {
            Ok(ip) => ips.push(ip),
            Err(_) => {
                return Err(invalid(
                    "hosts[]",
                    "multi-entry hosts values must all be IP literals",
                ));
            }
        }
    }
    Ok(HostValue::Ips(ips))
}

/// The domain-value grammar (the reference `NewHostValueByDomain` —
/// host.go:109-119: Trim("."), ≥2 labels). Aeris additionally
/// lowercases (the mirror keys and the query names are lowercase —
/// `chain_for` lowercases; the target rides the same layers) and
/// refuses empty labels (a stricter value grammar — the reference
/// counts labels only; PARITY §4).
fn parse_hosts_domain(item: &str) -> Result<String, DnsConfigError> {
    let trimmed = item.trim_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|label| label.is_empty()) {
        return Err(invalid(
            "hosts[]",
            "hosts domain value requires at least two labels",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Cycle detection over domain→domain chains (срез 12-32; parity
/// config.go:1171-1179). The reference walk is map-order dependent
/// (a→b→c→b spins forever there); Aeris walks from EVERY entry with
/// a visited set — any revisit refuses the load (fail-closed).
fn detect_hosts_cycles(hosts: &HashMap<String, HostValue>) -> Result<(), DnsConfigError> {
    for (key, value) in hosts {
        // Wildcard-ключи (D-64 п.1) в обходе НЕ участвуют: цель-домен
        // матчится на них суффиксно в рантайме (chain_for), а не
        // кладётся в зеркало как точный ключ — обход циклов работает
        // по точным ключам (граница задокументирована).
        if key.starts_with("*.") || key.starts_with("+.") || key.starts_with('.') {
            continue;
        }
        let HostValue::Domain(target) = value else {
            continue;
        };
        let mut visited: Vec<String> = vec![key.clone()];
        let mut current = target.clone();
        while let Some(HostValue::Domain(next)) = hosts.get(&current) {
            if next == key || visited.contains(next) {
                return Err(invalid("hosts[]", "cycle in domain name mapping"));
            }
            visited.push(next.clone());
            current = next.clone();
        }
    }
    Ok(())
}

/// Hosts-key нормализация (D-64 п.2, решение владельца 30.12):
/// leading/trailing пробел, завершающая точка, пустые метки (`a..b`)
/// и `*` в средних позициях — ОТКАЗ (мягкость прежней trim/срезки
/// ОТМЕНЕНА). Wildcard-префиксы `*.`/`+.`/`.` сохраняются (D-64 п.1 —
/// поддержка); суффикс после префикса — ≥2 меток без пустых меток.
/// Lowercase сохраняется (слой политик lowercasит query-имена —
/// ключи зеркала обязаны совпадать).
fn normalize_hosts_key(key: &str) -> Result<String, DnsConfigError> {
    let malformed = || invalid("hosts", "malformed hosts domain key");
    if key.trim().is_empty() {
        return Err(malformed());
    }
    if key != key.trim() || key.ends_with('.') {
        return Err(malformed());
    }
    let lower = key.to_ascii_lowercase();
    let suffix = ["*.", "+.", "."]
        .iter()
        .find_map(|prefix| lower.strip_prefix(*prefix));
    let valid = |rest: &str| {
        !rest.is_empty()
            && !rest.contains('*')
            && rest.split('.').count() >= 2
            && rest.split('.').all(|label| !label.is_empty())
    };
    if let Some(rest) = suffix {
        return if valid(rest) {
            Ok(lower)
        } else {
            Err(malformed())
        };
    }
    if !lower.contains('*') && lower.split('.').all(|label| !label.is_empty()) {
        return Ok(lower);
    }
    Err(malformed())
}

/// The `lan` marker expansion: EVERY injected address that is
/// neither loopback nor link-local unicast (the reference filter —
/// config.go:1161; срез 12-32: the whole suitable set rides the
/// value — the reference expands `lan` to all interface addresses,
/// config.go:1155-1166). Fail-closed without a suitable address (the
/// reference degrades to an empty IP list → `NewHostValue` error →
/// the load fails — host.go:99-107; the parity of the outcome).
fn lan_addresses_all(lan_addresses: &[IpAddr]) -> Result<Vec<IpAddr>, DnsConfigError> {
    let suitable: Vec<IpAddr> = lan_addresses
        .iter()
        .copied()
        .filter(|ip| !ip.is_loopback() && !is_link_local(*ip))
        .collect();
    if suitable.is_empty() {
        return Err(invalid(
            "hosts[]",
            "the lan marker requires an injected LAN address",
        ));
    }
    Ok(suitable)
}

/// Link-local unicast test (v4 169.254.0.0/16, v6 fe80::/10 — the
/// `net.IP.IsLinkLocalUnicast` parity).
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

// ---------------------------------------------------------------------------
// tests (D-54: fixtures drive the mapping without the OS/network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aeris_dns::DnsPolicy;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The full-fixture YAML (every mapped key + the hosts section;
    /// reserved `.example` domains — CONFIGURATION.md:45).
    const FULL_FIXTURE: &str = r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.example/dns-query
    - 1.1.1.1
  fallback:
    - tls://8.8.8.8
  default-nameserver:
    - 223.5.5.5
  direct-nameserver:
    - system
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
    domain:
      - "+.example"
  nameserver-policy:
    ".example":
      - https://one.example/dns-query
    "two,three.example": 1.0.0.1
  respect-rules: true
  proxy-server-nameserver:
    - 223.5.5.5
  use-hosts: false
  use-system-hosts: false
  dnssec: true
  direct-nameserver-follow-policy: true
  fake-ip-range: 198.18.0.0/16
  fake-ip-filter:
    - filtered.example
  fake-ip-ttl: 5
hosts:
  static.test: 10.0.0.1
  "Router.Lan": 192.168.1.1
  lan-host.test: lan
"#;

    fn fixture_lan_addresses() -> Vec<IpAddr> {
        vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), // loopback — skipped
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), // link-local — skipped
            IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)), // suitable
            IpAddr::V6(Ipv6Addr::LOCALHOST),         // loopback — skipped
        ]
    }

    fn map_fixture(yaml: &str, lan: &[IpAddr]) -> Result<DnsMapping, DnsConfigError> {
        let doc = ConfigDocument::parse(yaml.to_owned()).expect("the fixture parses");
        map_from_document(&doc, lan)
    }

    fn json_map(text: &str) -> Map<String, Value> {
        let value: Value = serde_json::from_str(text).expect("the json fixture parses");
        value.as_object().cloned().expect("an object")
    }

    // ===== (01.01 паритет-раунд) direct-nameserver-follow-policy =====

    #[test]
    fn follow_policy_parses_bool_defaults_false_and_refuses_junk() {
        let lan = fixture_lan_addresses();
        let base = "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  direct-nameserver:\n    - 119.29.29.29\n";
        // ABSENT → false (эталонный дефолт «не следует», config.yaml:345).
        let mapping = map_fixture(base, &lan).expect("maps");
        assert!(!mapping.raw.direct_nameserver_follow_policy);
        // true → true.
        let mapping = map_fixture(
            &format!("{base}  direct-nameserver-follow-policy: true\n"),
            &lan,
        )
        .expect("maps");
        assert!(mapping.raw.direct_nameserver_follow_policy);
        // null → NOT SET (D-66 п.1) → дефолт.
        let mapping = map_fixture(
            &format!("{base}  direct-nameserver-follow-policy: null\n"),
            &lan,
        )
        .expect("maps");
        assert!(!mapping.raw.direct_nameserver_follow_policy);
        // мусор → отказ (тайп-чейн гейта + маппера).
        assert!(
            map_fixture(
                &format!("{base}  direct-nameserver-follow-policy: 'yes'\n"),
                &lan
            )
            .is_err()
        );
    }

    // ===== (1) the full fixture maps every covered field =====

    #[test]
    fn full_fixture_maps_every_field() {
        let lan = fixture_lan_addresses();
        let mapping = map_fixture(FULL_FIXTURE, &lan).expect("the full fixture maps");
        assert!(mapping.enabled);
        // M-15б-1 (срез 15): `proxy-server-nameserver` БОЛЬШЕ не
        // отложен — слот едет в RawDnsConfig; фикс не содержит
        // прочих отложенных ключей → предупреждений НЕТ.
        assert!(mapping.warnings.is_empty(), "{:?}", mapping.warnings);
        let raw = &mapping.raw;
        assert_eq!(raw.proxy_server_nameserver, vec!["223.5.5.5".to_owned()]);
        assert!(raw.proxy_server_policy_pairs.is_empty());
        assert_eq!(
            raw.nameserver,
            vec![
                "https://doh.example/dns-query".to_owned(),
                "1.1.1.1".to_owned()
            ]
        );
        assert_eq!(raw.fallback, vec!["tls://8.8.8.8".to_owned()]);
        assert_eq!(raw.default_nameserver, vec!["223.5.5.5".to_owned()]);
        assert_eq!(raw.direct_nameserver, vec!["system".to_owned()]);
        assert_eq!(raw.enhanced_mode, "fake-ip");
        assert_eq!(raw.fake_ip_range, "198.18.0.0/16");
        assert_eq!(raw.fake_ip_filter, vec!["filtered.example".to_owned()]);
        assert_eq!(raw.fake_ip_ttl, 5);
        assert!(raw.respect_rules);
        assert!(!raw.use_hosts);
        assert!(!raw.use_system_hosts);
        assert!(raw.dnssec);
        // 01.01 паритет-раунд: follow-policy БОЛЬШЕ не отложен —
        // слот едет в RawDnsConfig (консумпция — dns_runtime).
        assert!(raw.direct_nameserver_follow_policy);
        // fallback-filter
        assert!(raw.fallback_filter.geoip_enabled);
        assert_eq!(raw.fallback_filter.geoip_code.as_deref(), Some("CN"));
        assert_eq!(raw.fallback_filter.ipcidr, vec!["240.0.0.0/4".to_owned()]);
        assert_eq!(raw.fallback_filter.domain, vec!["+.example".to_owned()]);
        // nameserver-policy: document order (D11 — срез 12-37; the
        // fixture keys happen to sort identically) + comma split (D10)
        assert_eq!(raw.policy_pairs.len(), 3);
        assert_eq!(raw.policy_pairs[0].0, ".example");
        assert_eq!(
            raw.policy_pairs[0].1,
            vec!["https://one.example/dns-query".to_owned()]
        );
        assert_eq!(raw.policy_pairs[1].0, "two");
        assert_eq!(raw.policy_pairs[2].0, "three.example");
        // hosts: normalisation + lan expansion (срез 12-32: values
        // ride HostValue; the lan marker carries the whole suitable
        // set; the reference localhost default injects).
        assert_eq!(
            raw.hosts.get("static.test"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 1
            ))]))
        );
        assert_eq!(
            raw.hosts.get("router.lan"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                192, 168, 1, 1
            ))]))
        );
        assert_eq!(
            raw.hosts.get("lan-host.test"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                192, 168, 50, 1
            ))]))
        );
        assert_eq!(
            raw.hosts.get("localhost"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
        );
        // The mirror feeds the policy layer (round trip).
        let policy = DnsPolicy::from_config(raw).expect("the mirror feeds the policy layer");
        assert_eq!(policy.enhanced_mode, aeris_dns::DnsMode::FakeIp);
        assert!(policy.dnssec);
    }

    // ===== (2) defaults at absent sections/keys (Mihomo parity) =====

    #[test]
    fn absent_sections_give_reference_defaults() {
        let mapping = map_dns_config(None, None, &[]).expect("absent sections map");
        // The RawDnsConfig::default anchor (config.go:508-539 parity),
        // срез 12-30 refinement: the reference keeps the three MS
        // fake-ip-filter hosts even with the dns section ABSENT —
        // DefaultRawConfig is filled before the user YAML unmarshals
        // on top; only an explicit null clears the list.
        // Срез 12-32: the hosts localhost default (config.go:1142-1147)
        // injects the same way — even with the hosts section ABSENT.
        // Срез 12-36 (D9): nameserver/default-nameserver defaults
        // (config.go:523-532) inject the same way.
        let mut hosts = HashMap::new();
        hosts.insert(
            "localhost".to_owned(),
            HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let expected = RawDnsConfig {
            nameserver: nameserver_default(),
            default_nameserver: default_nameserver_default(),
            fake_ip_filter: fake_ip_filter_default(),
            hosts,
            ..RawDnsConfig::default()
        };
        assert_eq!(mapping.raw, expected);
        assert!(!mapping.enabled);
        assert!(mapping.warnings.is_empty());
    }

    #[test]
    fn partial_section_keeps_reference_defaults() {
        let section = json_map(r#"{"nameserver": ["1.1.1.1"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.nameserver, vec!["1.1.1.1".to_owned()]);
        // The RawDnsConfig::default anchor (config.go:508-539 parity):
        assert!(mapping.raw.use_hosts);
        assert!(mapping.raw.use_system_hosts);
        assert_eq!(mapping.raw.fake_ip_ttl, 1);
        assert!(!mapping.raw.dnssec);
        assert!(!mapping.raw.respect_rules);
        assert_eq!(mapping.raw.enhanced_mode, "");
        assert_eq!(mapping.raw.fake_ip_range, "");
    }

    // ===== (3) endpoint formats (parse_endpoint parity) =====

    #[test]
    fn endpoint_formats_map_and_round_trip() {
        let section = json_map(
            r#"{
                "nameserver": [
                    "1.1.1.1",
                    "https://doh.example/dns-query",
                    "tls://8.8.8.8:853",
                    "quic://9.9.9.9",
                    "udp://1.0.0.1:5353",
                    "system",
                    "rcode://success",
                    "https://one.example/dns-query#RU group"
                ]
            }"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("formats map");
        let policy = DnsPolicy::from_config(&mapping.raw).expect("round trip");
        let kinds: Vec<EndpointKind> = policy.nameserver.iter().map(|ep| ep.kind.clone()).collect();
        assert_eq!(
            kinds,
            vec![
                EndpointKind::Plain,
                EndpointKind::Doh,
                EndpointKind::Dot,
                EndpointKind::Doq,
                EndpointKind::Plain,
                EndpointKind::System,
                EndpointKind::Rcode(0),
                EndpointKind::Doh,
            ]
        );
        // The group suffix rides the endpoint (DNS-02 `#группа` form).
        assert_eq!(policy.nameserver[7].group.as_deref(), Some("RU group"));
        // The bare system spelling maps to the system resolver.
        assert_eq!(mapping.raw.direct_nameserver, Vec::<String>::new());
    }

    #[test]
    fn bad_endpoint_fails_with_position() {
        let section = json_map(r#"{"nameserver": ["1.1.1.1", "ftp://bad.example/x"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("the bad endpoint refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "dns.nameserver[1]"
        ));
        // The value never rides (DIAGNOSTICS discipline).
        let text = err.to_string();
        assert!(!text.contains("ftp://bad.example"), "{text}");
        assert!(!text.contains("bad.example"), "{text}");
    }

    // ===== (4) fail-closed shapes =====

    #[test]
    fn wrong_shapes_fail_closed() {
        // A number where a string list belongs.
        let section = json_map(r#"{"nameserver": 42}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A nested list inside the list.
        let section = json_map(r#"{"nameserver": [["1.1.1.1"]]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty item.
        let section = json_map(r#"{"nameserver": ["1.1.1.1", ""]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A list where the enhanced-mode string belongs.
        let section = json_map(r#"{"enhanced-mode": ["fake-ip"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An unknown enhanced-mode value.
        let section = json_map(r#"{"enhanced-mode": "hybrid"}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "dns.enhanced-mode"
        ));
        // A non-bool gate.
        let section = json_map(r#"{"use-hosts": "yes"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A negative ttl.
        let section = json_map(r#"{"fake-ip-ttl": -1}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-string fallback-filter field.
        let section = json_map(r#"{"fallback-filter": {"geoip": 1}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-mapping fallback-filter.
        let section = json_map(r#"{"fallback-filter": "geoip"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-mapping nameserver-policy.
        let section = json_map(r#"{"nameserver-policy": ["x"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-string policy value.
        let section = json_map(r#"{"nameserver-policy": {"x.example": 42}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
    }

    #[test]
    fn fake_ip_range_shapes() {
        // IPv6 prefix refuses (config.go:1496-1498 parity).
        let section = json_map(r#"{"fake-ip-range": "2001:db8::/64"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A non-CIDR string refuses.
        let section = json_map(r#"{"fake-ip-range": "not-a-cidr"}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("not-a-cidr"));
        // A number refuses.
        let section = json_map(r#"{"fake-ip-range": 16}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // Empty string = the reference default spelling.
        let section = json_map(r#"{"fake-ip-range": ""}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("empty maps");
        assert_eq!(mapping.raw.fake_ip_range, "");
        // A valid prefix maps (and feeds the policy layer default).
        let section = json_map(r#"{"fake-ip-range": "10.0.0.0/8"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("valid maps");
        assert_eq!(mapping.raw.fake_ip_range, "10.0.0.0/8");
    }

    #[test]
    fn bootstrap_pure_ip_rule() {
        // Named hosts refuse (the bootstrap cycle the three-layer
        // model forbids — config.go:1475-1489).
        let section = json_map(r#"{"default-nameserver": ["dns.google"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. }
                if field == "dns.default-nameserver[0]"
        ));
        assert!(!err.to_string().contains("dns.google"));
        // DoH/DoT URLs with named hosts refuse too (the host is not an IP).
        let section = json_map(r#"{"default-nameserver": ["https://doh.example/dns-query"]}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // IP literals (with schemes/ports) and `system` pass. Bracketed
        // IPv6 rides the scheme form: the bare form follows
        // parse_endpoint's bare-IP rule (brackets are URL syntax —
        // the reference re-prepends udp:// via parsePureDNSServer,
        // config.go:1319-1340; the Aeris bare branch stays strict).
        let section = json_map(
            r#"{"default-nameserver": ["1.1.1.1", "udp://2.2.2.2:5353", "system", "udp://[::1]:5353"]}"#,
        );
        assert!(map_dns_config(Some(&section), None, &[]).is_ok());
    }

    #[test]
    fn policy_pattern_shapes() {
        // An empty key refuses (the gate hosts...key parity).
        let section = json_map(r#"{"nameserver-policy": {"": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // A key that normalises empty refuses.
        let section = json_map(r#"{"nameserver-policy": {".": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty comma subkey refuses.
        let section = json_map(r#"{"nameserver-policy": {"a.example,": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // M-15а (в, срез 14): пробельный субключ после D10-сплита —
        // отказ при загрузке (паритет пост-сплит-валидации эталона
        // config.go:1408 → ValidAndSplitDomain domain.go:42-49).
        let section = json_map(r#"{"nameserver-policy": {"a.example, b.example": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // M-15а (в): пробел по краям одноключевого ключа — отказ
        // (гейт ловит это раньше в продакшн-пути; маппер — при прямом
        // вызове).
        let section = json_map(r#"{"nameserver-policy": {" a.example": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        let section = json_map(r#"{"nameserver-policy": {"a.example ": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // An empty endpoint list is gate-legal (the reference keeps the
        // pair with empty nameservers).
        let section = json_map(r#"{"nameserver-policy": {"a.example": []}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs.len(), 1);
        assert!(mapping.raw.policy_pairs[0].1.is_empty());
        // A scalar string value maps (the gate scalar form).
        let section = json_map(r#"{"nameserver-policy": {"a.example": "1.1.1.1"}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs[0].1, vec!["1.1.1.1".to_owned()]);
    }

    /// The patterns of a single-key policy fixture, through the
    /// PRODUCTION path (the document-order walk rides
    /// `map_from_document`).
    fn patterns_of(policy_key: &str) -> Vec<String> {
        let yaml = format!("dns:\n  nameserver-policy:\n    \"{policy_key}\": 1.1.1.1\n");
        let mapping = map_fixture(&yaml, &[]).expect("the fixture maps");
        mapping
            .raw
            .policy_pairs
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    }

    #[test]
    fn policy_pairs_ride_document_order_d11() {
        // D11 (срез 12-37, решение владельца 30.12): the pair order
        // rides the DOCUMENT key order (the reference orderedmap walk,
        // config.go:1345-1346) — NOT the sorted decode order.
        let yaml = r#"
dns:
  nameserver-policy:
    "z.example": 1.1.1.1
    "a.example": 2.2.2.2
    "m.example": 3.3.3.3
"#;
        let mapping = map_fixture(yaml, &[]).expect("maps");
        let keys: Vec<&str> = mapping
            .raw
            .policy_pairs
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(keys, vec!["z.example", "a.example", "m.example"]);
    }

    #[test]
    fn policy_comma_split_grammar_d10() {
        // The geosite comma branch: every subkey keeps the prefix
        // (config.go:1357-1364).
        assert_eq!(
            patterns_of("geosite:cn,ru"),
            vec!["geosite:cn".to_owned(), "geosite:ru".to_owned()]
        );
        // The rule-set comma branch (config.go:1365-1372).
        assert_eq!(
            patterns_of("rule-set:rs1,rs2"),
            vec!["rule-set:rs1".to_owned(), "rule-set:rs2".to_owned()]
        );
        // The colon quirk: only the segment between the FIRST and the
        // SECOND colon splits (config.go:1358-1360 — `split(":")[1][0]`
        // drops everything past a further colon).
        assert_eq!(patterns_of("geosite:a:b,c"), vec!["geosite:a".to_owned()]);
        // The prefix normalises, the suffix keeps its spelling (the
        // kLower check + the k[8:] slice — config.go:1380-1383).
        assert_eq!(patterns_of("GEOSITE:CN"), vec!["geosite:CN".to_owned()]);
        assert_eq!(
            patterns_of("GeoSite:x,y"),
            vec!["geosite:x".to_owned(), "geosite:y".to_owned()]
        );
        // The comma-free prefixed keys pass through with the prefix.
        assert_eq!(
            patterns_of("rule-set:Office"),
            vec!["rule-set:Office".to_owned()]
        );
        // The plain branch: subkeys ride RAW (the policy layer
        // normalises at consumption). M-15а (в, срез 14 — решение
        // владельца 31.12 «выровнять по эталону»): пробельный субключ
        // ТЕПЕРЬ ОТКАЗЫВАЕТ загрузку (паритет пост-сплит-валидации
        // эталона config.go:1408 → ValidAndSplitDomain domain.go:42-49)
        // — ранее здесь зафиксированная дивергенция закрыта.
        let yaml = "dns:\n  nameserver-policy:\n    \"a.example, b.example\": 1.1.1.1\n";
        assert!(map_fixture(yaml, &[]).is_err());
        // M-15а (в): пробел по краям одноключевого ключа — отказ там же.
        let yaml = "dns:\n  nameserver-policy:\n    \" single.example\": 1.1.1.1\n";
        assert!(map_fixture(yaml, &[]).is_err());
        // A plain comma-free key rides as written.
        assert_eq!(
            patterns_of("single.example"),
            vec!["single.example".to_owned()]
        );
        // Wildcard prefixes ride raw (the matching semantics — a
        // recorded finding rides the journal, not this slice).
        assert_eq!(
            patterns_of("+.services.example"),
            vec!["+.services.example".to_owned()]
        );
    }

    #[test]
    fn policy_shared_endpoint_list_rides_the_split_pairs() {
        // The reference shares ONE nameservers slice across the split
        // pairs (config.go:1363 — `NameServers: nameservers`).
        let yaml = "dns:\n  nameserver-policy:\n    \"geosite:cn,ru\":\n      - 1.1.1.1\n      - 2.2.2.2\n";
        let mapping = map_fixture(yaml, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs.len(), 2);
        assert_eq!(mapping.raw.policy_pairs[0].1, vec!["1.1.1.1", "2.2.2.2"]);
        assert_eq!(mapping.raw.policy_pairs[1].1, vec!["1.1.1.1", "2.2.2.2"]);
    }

    #[test]
    fn policy_empty_subkeys_refuse_all_branches() {
        // The plain branch (the pre-12-37 guard parity).
        let section = json_map(r#"{"nameserver-policy": {"a.example,": ["1.1.1.1"]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // The prefixed branches: an empty suffix would build an empty
        // matcher name (the reference refuses the load through the
        // matcher construction).
        for key in ["geosite:,b", "rule-set: ", "geosite:  "] {
            let yaml = format!("dns:\n  nameserver-policy:\n    \"{key}\": 1.1.1.1\n");
            assert!(map_fixture(&yaml, &[]).is_err(), "{key}");
        }
    }

    #[test]
    fn respect_rules_cross_gate_proxy_nameserver_emptiness() {
        // :1423-1425 (D9/D-66 п.2, срез 12-38b): respect-rules ON +
        // proxy-server-nameserver ПУСТОЙ → отказ. Ключ отложен —
        // значение в RawDnsConfig не едет, но гейт читает сырую
        // секцию.
        // Отказ: absent / явный null / пустой список / список null-ов.
        for raw in [
            r#"{"respect-rules": true}"#,
            r#"{"respect-rules": true, "proxy-server-nameserver": null}"#,
            r#"{"respect-rules": true, "proxy-server-nameserver": []}"#,
            r#"{"respect-rules": true, "proxy-server-nameserver": [null]}"#,
        ] {
            let section = json_map(raw);
            let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
            assert!(
                matches!(
                    &err,
                    DnsConfigError::InvalidField { field, .. }
                        if field == "dns.proxy-server-nameserver"
                ),
                "{raw}: {err:?}"
            );
        }
        // Проход: ≥1 непустой элемент (список).
        let section =
            json_map(r#"{"respect-rules": true, "proxy-server-nameserver": ["223.5.5.5"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        // M-15б-1 (срез 15): значение едет в слот (дисциплина
        // отложенного ключа СНЯТА для этого ключа).
        assert_eq!(
            mapping.raw.proxy_server_nameserver,
            vec!["223.5.5.5".to_owned()]
        );
        assert!(!mapping.warnings.contains(&DnsWarning::KeyDeferred {
            key: "dns.proxy-server-nameserver"
        }));
        // Проход: голый скаляр (Aeris-терпимость скаляров — гейт не
        // различает форму непустоты).
        let section =
            json_map(r#"{"respect-rules": true, "proxy-server-nameserver": "223.5.5.5"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_ok());
        // respect-rules OFF/absent — ключ может отсутствовать (гейт
        // не срабатывает).
        let section = json_map(r#"{"respect-rules": false}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_ok());
        let section = json_map(r#"{}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_ok());
        // DIAGNOSTICS: текст отказа не несёт значений ключа.
        let section = json_map(r#"{"respect-rules": true, "proxy-server-nameserver": null}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret"));
    }

    /// M-15б-1 (срез 15): `proxy-server-nameserver` — слот +
    /// валидация (паритет эталонного `parseNameServer` config.go:1453;
    /// сенинал RULES НЕ запекается — консумпция M-15б-2а).
    #[test]
    fn proxy_server_nameserver_maps_and_validates() {
        let section =
            json_map(r#"{"proxy-server-nameserver": ["223.5.5.5", "tls://8.8.8.8:853"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.proxy_server_nameserver,
            vec!["223.5.5.5".to_owned(), "tls://8.8.8.8:853".to_owned()]
        );
        // KeyDeferred-предупреждение СНЯТО (ключ больше не отложен).
        assert!(mapping.warnings.is_empty(), "{:?}", mapping.warnings);
        // Скаляр-терпимость (D-66 п.1) + null-дисциплина.
        let section = json_map(r#"{"proxy-server-nameserver": "223.5.5.5"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.proxy_server_nameserver,
            vec!["223.5.5.5".to_owned()]
        );
        let section = json_map(r#"{"proxy-server-nameserver": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.proxy_server_nameserver.is_empty());
        // Битый эндпоинт — отказ на маппинге (позиция в пути; рантайм-
        // парсинг эталона :1453 отказывает на загрузке).
        let section = json_map(r#"{"proxy-server-nameserver": ["ftp://bad.example/x"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(
            matches!(
                &err,
                DnsConfigError::InvalidField { field, .. }
                    if field == "dns.proxy-server-nameserver[0]"
            ),
            "{err:?}"
        );
        // DIAGNOSTICS: значение не едет в текст отказа.
        let section = json_map(r#"{"proxy-server-nameserver": ["secret-resolver.example"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret-resolver"), "{err:?}");
    }

    /// M-15б-1 (срез 15): `proxy-server-nameserver-policy` — ТА ЖЕ
    /// грамматика, что у nameserver-policy (паритет эталонного вызова
    /// `parseNameServerPolicy` config.go:1457): D10-сплит, D11-порядок
    /// документа, формы среза 14, пробельный отказ.
    #[test]
    fn proxy_server_policy_pairs_share_the_grammar() {
        //Cross-gate :1460-1462 требует непустой proxy-server-nameserver
        // при непустой политике — фикстуры несут его.
        let yaml = "dns:\n  proxy-server-nameserver: [223.5.5.5]\n  proxy-server-nameserver-policy:\n    \"z.example\": 1.1.1.1\n    \"a.example,b.example\": 2.2.2.2\n";
        let mapping = map_fixture(yaml, &[]).expect("maps");
        // D11: порядок документа (z ПЕРВЫЙ — сортировка потеряла бы).
        assert_eq!(
            mapping.raw.proxy_server_policy_pairs,
            vec![
                ("z.example".to_owned(), vec!["1.1.1.1".to_owned()]),
                ("a.example".to_owned(), vec!["2.2.2.2".to_owned()]),
                ("b.example".to_owned(), vec!["2.2.2.2".to_owned()]),
            ]
        );
        // Формы среза 14 доезжают КАК ЕСТЬ (префиксы нормализует
        // слой политики при консумпции).
        let yaml = "dns:\n  proxy-server-nameserver: [223.5.5.5]\n  proxy-server-nameserver-policy:\n    \"+.svc.example\": 1.1.1.1\n    \"*.dot.example\": 2.2.2.2\n";
        let mapping = map_fixture(yaml, &[]).expect("maps");
        assert_eq!(mapping.raw.proxy_server_policy_pairs.len(), 2);
        assert_eq!(mapping.raw.proxy_server_policy_pairs[0].0, "+.svc.example");
        // Пробельный субключ — отказ (M-15а паритет :1408).
        let yaml = "dns:\n  proxy-server-nameserver: [223.5.5.5]\n  proxy-server-nameserver-policy:\n    \"a.example, b.example\": 1.1.1.1\n";
        assert!(map_fixture(yaml, &[]).is_err());
        // Битый эндпоинт — отказ с путём `dns.proxy-server-nameserver-policy`.
        let section =
            json_map(r#"{"proxy-server-nameserver-policy": {"a.example": "ftp://bad.example/x"}}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(
            matches!(
                &err,
                DnsConfigError::InvalidField { field, .. }
                    if field == "dns.proxy-server-nameserver-policy[0][]0"
            ),
            "{err:?}"
        );
    }

    /// M-15б-1 (срез 15): кросс-гейт :1460-1462 — непустая политика +
    /// пустой `proxy-server-nameserver` → отказ загрузки.
    #[test]
    fn proxy_cross_gate_policy_requires_nameserver() {
        // Отказ: политика задана, неймсервер ABSENT / null / [].
        let yaml = "dns:\n  proxy-server-nameserver-policy:\n    a.example: 1.1.1.1\n";
        let err = map_fixture(yaml, &[]).expect_err("refuses");
        assert!(
            matches!(
                &err,
                DnsConfigError::InvalidField { field, .. }
                    if field == "dns.proxy-server-nameserver"
            ),
            "{err:?}"
        );
        for nameserver in ["null", "[]"] {
            let yaml = format!(
                "dns:\n  proxy-server-nameserver: {nameserver}\n  proxy-server-nameserver-policy:\n    a.example: 1.1.1.1\n"
            );
            assert!(map_fixture(&yaml, &[]).is_err(), "{nameserver}");
        }
        // Проход: оба ключа заданы.
        let yaml = "dns:\n  proxy-server-nameserver: [223.5.5.5]\n  proxy-server-nameserver-policy:\n    a.example: 1.1.1.1\n";
        assert!(map_fixture(yaml, &[]).is_ok());
        // Проход: пустая карта политики ({}) — пары пусты, гейт молчит.
        let yaml = "dns:\n  proxy-server-nameserver-policy: {}\n";
        assert!(map_fixture(yaml, &[]).is_ok());
        // Проход: политика отсутствует, неймсервер задан.
        let yaml = "dns:\n  proxy-server-nameserver: [223.5.5.5]\n";
        assert!(map_fixture(yaml, &[]).is_ok());
    }

    #[test]
    fn hosts_shape_failures() {
        // A domain value refuses (no RawDnsConfig slot).
        let section = json_map(r#"{"static.test": "not-an-ip"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(!err.to_string().contains("not-an-ip"));
        // An empty list refuses (the gate hosts[] parity).
        let section = json_map(r#"{"static.test": []}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // A number value refuses.
        let section = json_map(r#"{"static.test": 42}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // An empty key refuses.
        let section = json_map(r#"{"": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // A key normalising empty refuses.
        let section = json_map(r#"{"..": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn hosts_duplicates_refuse() {
        let section = json_map(r#"{"A.test": "10.0.0.1", "a.test": "10.0.0.2"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
    }

    // ===== the lan branch =====

    #[test]
    fn lan_marker_expands_to_every_suitable_address() {
        // срез 12-32 (паритет config.go:1155-1166): the marker
        // carries EVERY suitable injected address (loopback/link-local
        // skipped) — the «первый» loss is gone.
        let section = json_map(
            r#"{"router.test": "lan", "listed": ["lan"], "mixed": ["10.0.0.1", "10.0.0.2"]}"#,
        );
        let mut lan = fixture_lan_addresses();
        lan.push(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 1))); // второй suitable
        let mapping = map_dns_config(None, Some(&section), &lan).expect("maps");
        let expected = vec![
            IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 51, 1)),
        ];
        assert_eq!(
            mapping.raw.hosts.get("router.test"),
            Some(&HostValue::Ips(expected.clone()))
        );
        // The list form of the marker behaves the same.
        assert_eq!(
            mapping.raw.hosts.get("listed"),
            Some(&HostValue::Ips(expected))
        );
        // Multi-address entries keep the WHOLE IP list (host.go:83-92).
        assert_eq!(
            mapping.raw.hosts.get("mixed"),
            Some(&HostValue::Ips(vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ]))
        );
    }

    // ===== hosts паритет (срез 12-32) =====

    #[test]
    fn hosts_domain_mapping_maps() {
        // The reference allows domain→domain (host.go:109-119) — the
        // pre-12-32 «IP literals only» refusal is gone.
        let section =
            json_map(r#"{"alias.test": "target.test", "dotted": "Deep.Target.Example."}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("alias.test"),
            Some(&HostValue::Domain("target.test".to_owned()))
        );
        // Trailing dots strip, case lowercases (the mirror/query discipline).
        assert_eq!(
            mapping.raw.hosts.get("dotted"),
            Some(&HostValue::Domain("deep.target.example".to_owned()))
        );
    }

    #[test]
    fn hosts_single_label_domain_value_refuses() {
        // host.go:109-119: <2 labels — the load fails.
        let section = json_map(r#"{"alias.test": "nodots"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
        // Empty labels refuse too (the Aeris-strict value grammar —
        // PARITY §4; the reference counts labels only).
        let section = json_map(r#"{"alias.test": "a..b"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn hosts_multi_value_with_domain_refuses() {
        // host.go:83-92: >1 element — ALL must be IP literals; a
        // domain element fails the load (config.go:1167-1170).
        let section = json_map(r#"{"mixed.test": ["10.0.0.1", "target.test"]}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
    }

    #[test]
    fn hosts_domain_cycles_refuse() {
        // config.go:1171-1179 parity (Aeris: deterministic visited
        // walk — the reference order-dependent walk spins on the
        // third form).
        // Self-cycle.
        let section = json_map(r#"{"a.test": "a.test"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
        // Mutual cycle.
        let section = json_map(r#"{"a.test": "b.test", "b.test": "a.test"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // Indirect cycle a→b→c→b.
        let section = json_map(r#"{"a.test": "b.test", "b.test": "c.test", "c.test": "b.test"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // An acyclic chain maps fine (a→b→c→real).
        let section = json_map(r#"{"a.test": "b.test", "b.test": "c.test", "c.test": "10.0.0.1"}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("chain maps");
        assert_eq!(
            mapping.raw.hosts.get("a.test"),
            Some(&HostValue::Domain("b.test".to_owned()))
        );
    }

    #[test]
    fn hosts_localhost_default_injects_and_user_wins() {
        // config.go:1142-1147: the default inserts ALWAYS — even with
        // the section absent (covered by absent_sections_give_reference_defaults).
        let section = json_map(r#"{"static.test": "10.0.0.1"}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("localhost"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
        );
        // A user-defined localhost wins (deterministic user-wins;
        // the reference is random-order last-wins — PARITY §4).
        let section = json_map(r#"{"localhost": "10.9.9.9"}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("localhost"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                10, 9, 9, 9
            ))]))
        );
        assert_eq!(mapping.raw.hosts.len(), 1);
    }

    #[test]
    fn lan_without_addresses_refuses() {
        let section = json_map(r#"{"router.test": "lan"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts[]"
        ));
        // Only loopback/link-local injected: still refuses.
        let lan = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        assert!(map_dns_config(None, Some(&section), &lan).is_err());
    }

    #[test]
    fn link_local_filter_covers_fe80() {
        // fe80::/10 — the v6 link-local prefix (the IsLinkLocalUnicast
        // parity): fe80::1 refuses as unsuitable, the next address wins.
        let section = json_map(r#"{"router.test": "lan"}"#);
        let lan = vec![
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("febf::1".parse().unwrap()), // still link-local (fe80::/10)
            IpAddr::V6("2001:db8::1".parse().unwrap()), // suitable
        ];
        let mapping = map_dns_config(None, Some(&section), &lan).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("router.test"),
            Some(&HostValue::Ips(vec![
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]))
        );
    }

    // ===== (5) diagnostics without values =====

    #[test]
    fn diagnostics_carry_no_profile_values() {
        // Distinctive fixture values in failing positions.
        let section = json_map(
            r#"{
                "enhanced-mode": "secret-mode.example",
                "nameserver": ["https://secret-resolver.example/dns-query"],
                "default-nameserver": ["secret-bootstrap.example"]
            }"#,
        );
        // enhanced-mode fails first (the sorted field order) — but
        // check every surface independently.
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        let text = err.to_string();
        assert!(!text.contains("secret-mode.example"), "{text}");
        assert!(!text.contains("secret-resolver.example"), "{text}");
        assert!(!text.contains("secret-bootstrap.example"), "{text}");
        // The endpoint failure surface (enhanced-mode fixed): a bad
        // scheme refuses without the URL text.
        let section = json_map(r#"{"nameserver": ["ftp://secret-resolver.example"]}"#);
        let err = map_dns_config(Some(&section), None, &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret-resolver.example"));
        // The hosts surface.
        let section = json_map(r#"{"secret.test": "secret-value"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(!err.to_string().contains("secret.test"));
        assert!(!err.to_string().contains("secret-value"));
        // The warnings carry key identities only.
        let section = json_map(r#"{"listen": "secret-listen.example", "prefer-h3": true}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        let rendered = format!("{:?}", mapping.warnings);
        assert!(!rendered.contains("secret-listen.example"), "{rendered}");
    }

    // ===== (6) determinism =====

    #[test]
    fn mapping_is_deterministic() {
        let lan = fixture_lan_addresses();
        let first = map_fixture(FULL_FIXTURE, &lan).expect("maps");
        let second = map_fixture(FULL_FIXTURE, &lan).expect("maps");
        assert_eq!(first, second);
        // The warning order rides the sorted key iteration. AUD-Q11-a:
        // `listen` СНЯТ с отложенных — применён (`DnsMapping::listen`),
        // в warnings не едет.
        let section = json_map(
            r#"{"prefer-h3": true, "cache-max-size": 4096, "listen": ":53", "unknown-key": 1}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.warnings,
            vec![
                DnsWarning::KeyDeferred {
                    key: "dns.cache-max-size"
                },
                DnsWarning::KeyDeferred {
                    key: "dns.prefer-h3"
                },
            ]
        );
        // AUD-Q11-a: значение `listen` применено (не отброшено).
        assert_eq!(mapping.listen, ":53");
    }

    // ===== the scalar tolerance + null discipline =====

    #[test]
    fn scalar_string_reads_as_one_element_list() {
        let section = json_map(r#"{"nameserver": "1.1.1.1", "fallback": "tls://8.8.8.8"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.nameserver, vec!["1.1.1.1".to_owned()]);
        assert_eq!(mapping.raw.fallback, vec!["tls://8.8.8.8".to_owned()]);
        // An empty scalar refuses (the empty-item discipline).
        let section = json_map(r#"{"nameserver": ""}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
    }

    #[test]
    fn null_discipline_mirrors_the_gate() {
        // List fields: null reads as empty (the FlClashX parity).
        let section = json_map(r#"{"nameserver": null, "fallback": null, "fake-ip-filter": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.nameserver.is_empty());
        assert!(mapping.raw.fallback.is_empty());
        assert!(mapping.raw.fake_ip_filter.is_empty());
        // Optional-bool fields: null reads as not set (the defaults).
        let section = json_map(r#"{"use-hosts": null, "use-system-hosts": null, "dnssec": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.use_hosts);
        assert!(mapping.raw.use_system_hosts);
        assert!(!mapping.raw.dnssec);
        // D-66 п.1 (owner 30.12 «паритет: мягко»): null SCALARS
        // read as NOT SET uniformly — the reference no-ops on null
        // scalars (go-yaml v3 `d.null` + weak decoder structure.go:54-59;
        // experiment-confirmed: a null over a pre-set default keeps
        // the default). The former strict-bool/enhanced-mode refusal
        // is RETIRED.
        let section = json_map(r#"{"enable": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(!mapping.enabled, "дефолт — false");
        let section = json_map(r#"{"respect-rules": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(!mapping.raw.respect_rules);
        // enhanced-mode: null keeps the reference default (empty).
        let section = json_map(r#"{"enhanced-mode": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.enhanced_mode, "");
        // A non-boolean scalar STILL refuses (строгость формы —
        // да, но не нулла).
        let section = json_map(r#"{"enable": "x"}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // fake-ip-range/ttl: null reads as absent (the gate skips null).
        let section = json_map(r#"{"fake-ip-range": null, "fake-ip-ttl": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.fake_ip_range, "");
        assert_eq!(mapping.raw.fake_ip_ttl, 1);
        // A null hosts VALUE refuses (the entry shape discipline; the
        // null SECTION case rides the accessor — as_object yields None).
        let section = json_map(r#"{"static.test": null}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn dns_lists_skip_null_items_and_stringify_scalars() {
        // D-66 п.1 (D4/D5, владелец 30.12 «паритет: мягко»):
        // пропуск нулл-элементов + строкификация скаляров (паритет
        // экспериментальной семантики эталона: `[null, "a"]` →
        // `["a"]`; `[8080]` → `["8080"]`).
        let section = json_map(r#"{"fake-ip-filter": [null, 8080, true, "dns.msftncsi.com"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.fake_ip_filter,
            vec![
                "8080".to_owned(),
                "true".to_owned(),
                "dns.msftncsi.com".to_owned()
            ]
        );
        // nameserver-policy: нулл-элементы пропускаются; валидные
        // эндпоинты проходят (грамматику значений валидирует маппер).
        let section = json_map(
            r#"{"nameserver-policy": {"+.example.org": [null, "tls://223.5.5.5:853", "8.8.8.8"]}}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.raw.policy_pairs.len(), 1);
        let (_, endpoints) = &mapping.raw.policy_pairs[0];
        assert_eq!(
            endpoints,
            &vec!["tls://223.5.5.5:853".to_owned(), "8.8.8.8".to_owned()]
        );
        // Скаляр-элемент СТРОКИФИЦИРУЕТСЯ (форма принята), но
        // грамматику эндпоинта не проходит — итог тот же, что у
        // эталона (отказ разбора "53" как резолвера), путь —
        // валидация маппера.
        let section = json_map(r#"{"nameserver-policy": {"+.example.org": [53]}}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
        // Не-DNS-списки (tun/sniffer-формы) строкификацию НЕ
        // получают — установленная строковая форма (покрытие:
        // tun_command `route-address: [42]`-отказ).
    }

    #[test]
    fn fake_ip_filter_absent_keeps_the_reference_default() {
        // Срез 12-30 (паритет-кандидат C6-TUN): ABSENT keeps the
        // reference default (three MS NCSI/ConnectTest hosts,
        // config.go:533-537) — Windows network detection keeps
        // working under fake-ip mode without an explicit filter.
        let section = json_map(r#"{"nameserver": "1.1.1.1"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.fake_ip_filter,
            vec![
                "dns.msftncsi.com".to_owned(),
                "www.msftncsi.com".to_owned(),
                "www.msftconnecttest.com".to_owned()
            ]
        );
        // An explicit null still reads as empty (FlClashX parity).
        let section = json_map(r#"{"nameserver": "1.1.1.1", "fake-ip-filter": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.fake_ip_filter.is_empty());
        // An explicit list is unchanged.
        let section =
            json_map(r#"{"nameserver": "1.1.1.1", "fake-ip-filter": ["filtered.example"]}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.fake_ip_filter,
            vec!["filtered.example".to_owned()]
        );
    }

    #[test]
    fn d9_defaults_inject_and_cross_validations_refuse() {
        // D9 (D-66 п.2, владелец 30.12 «дефолты + валидации»):
        // ABSENT keeps the reference defaults (config.go:523-532).
        let section = json_map(r#"{"nameserver": "1.1.1.1"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(
            mapping.raw.nameserver,
            vec!["1.1.1.1".to_owned()],
            "явный список — без изменений"
        );
        assert_eq!(mapping.raw.default_nameserver, default_nameserver_default());

        // Cross-validation 1 (config.go:1419-1421): enable + пустой
        // nameserver — отказ (явный null/[] обнуляет дефолт).
        for bad in [
            r#"{"enable": true, "nameserver": null}"#,
            r#"{"enable": true, "nameserver": []}"#,
        ] {
            let section = json_map(bad);
            let error = map_dns_config(Some(&section), None, &[])
                .expect_err("enable+empty nameserver refuses");
            assert!(error.to_string().contains("dns.nameserver"), "{error}");
        }
        // Без enable пустой nameserver — НЕ отказ (паритет гейта).
        let section = json_map(r#"{"nameserver": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.raw.nameserver.is_empty());

        // Cross-validation 2 (config.go:1469-1471): пустой
        // default-nameserver — отказ БЕЗЗНАЧНО от enable.
        for bad in [
            r#"{"default-nameserver": null}"#,
            r#"{"default-nameserver": []}"#,
        ] {
            let section = json_map(bad);
            let error = map_dns_config(Some(&section), None, &[])
                .expect_err("empty default-nameserver refuses");
            assert!(
                error.to_string().contains("dns.default-nameserver"),
                "{error}"
            );
        }
        // Значение в ошибку НЕ едет (DIAGNOSTICS-дисциплина).
        let section = json_map(r#"{"default-nameserver": ["secret.example"]}"#);
        let error =
            map_dns_config(Some(&section), None, &[]).expect_err("non-IP bootstrap refuses");
        assert!(!error.to_string().contains("secret.example"), "{error}");
    }

    // ===== the deferral warnings =====

    #[test]
    fn deferred_keys_warn_unknown_keys_ignore() {
        let section = json_map(
            r#"{"prefer-h3": true, "ipv6": false, "listen": ":7874", "cache-algorithm": "x",
                "experimental-key": {"nested": true}}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        // Sorted order; the unknown key is ignored (the house pattern).
        // AUD-Q11-a: `listen` СНЯТ с отложенных (применён —
        // `DnsMapping::listen`).
        assert_eq!(
            mapping.warnings,
            vec![
                DnsWarning::KeyDeferred {
                    key: "dns.cache-algorithm"
                },
                DnsWarning::KeyDeferred { key: "dns.ipv6" },
                DnsWarning::KeyDeferred {
                    key: "dns.prefer-h3"
                },
            ]
        );
        assert_eq!(mapping.listen, ":7874");
        // Null values do not defer (not set).
        let section = json_map(r#"{"prefer-h3": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.warnings.is_empty());
    }

    /// AUD-Q11-a: `dns.listen` — матрица маппинга адреса слушателя
    /// (absent/null → пусто — ноль-значение Go; строка — как есть;
    /// не-строка — отказ, дисциплина fail-closed-standalone).
    #[test]
    fn listen_key_maps_the_address() {
        // Absent → пусто (слушателя нет).
        let mapping = map_dns_config(None, None, &[]).expect("maps");
        assert_eq!(mapping.listen, "");
        // Null → пусто (D-66 п.1 — ноль-значение).
        let section = json_map(r#"{"listen": null}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.listen, "");
        // Строка — как есть (грамматика адреса — рантайм-слой).
        let section = json_map(r#"{"listen": "127.0.0.1:1053"}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert_eq!(mapping.listen, "127.0.0.1:1053");
        // Не-строка — отказ.
        let section = json_map(r#"{"listen": 53}"#);
        assert!(map_dns_config(Some(&section), None, &[]).is_err());
    }

    #[test]
    fn fallback_filter_geosite_defers() {
        let section = json_map(
            r#"{"fallback-filter": {"geosite": ["cn"], "domain": ["+.example"]}, "listen": ":53"}"#,
        );
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        // The geosite deferral lands at its key's sorted position.
        // AUD-Q11-a: `listen` применён (не отложен) — в warnings не
        // едет.
        assert_eq!(
            mapping.warnings,
            vec![DnsWarning::KeyDeferred {
                key: "dns.fallback-filter.geosite"
            }]
        );
        // An empty geosite list does not defer.
        let section = json_map(r#"{"fallback-filter": {"geosite": []}}"#);
        let mapping = map_dns_config(Some(&section), None, &[]).expect("maps");
        assert!(mapping.warnings.is_empty());
    }

    // ===== hosts normalisation =====

    #[test]
    fn hosts_keys_normalise() {
        let section = json_map(r#"{"Static.TEST": "10.0.0.1", "Mixed.Example": "10.0.0.2"}"#);
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("static.test"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 1
            ))]))
        );
        assert_eq!(
            mapping.raw.hosts.get("mixed.example"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 2
            ))]))
        );
        // The policy layer hits the normalised keys (query lowercase).
        let policy = DnsPolicy::from_config(&mapping.raw).expect("policy");
        assert!(matches!(
            policy.chain_for("STATIC.test", aeris_dns::Qtype::A),
            aeris_dns::ResolutionPlan::Hosts(_)
        ));
    }

    // ===== hosts key grammar (D-64 п.2, решение владельца 30.12) =====

    #[test]
    fn hosts_malformed_keys_refuse() {
        // Завершающая точка — отказ (мягкость прежней срезки ОТМЕНЕНА).
        let section = json_map(r#"{"Static.": "10.0.0.1"}"#);
        let err = map_dns_config(None, Some(&section), &[]).expect_err("refuses");
        assert!(matches!(
            err,
            DnsConfigError::InvalidField { ref field, .. } if field == "hosts"
        ));
        // Ведущий/хвостовой пробел.
        let section = json_map(r#"{" lead.test": "10.0.0.1", "trail.test ": "10.0.0.2"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // Пустые метки.
        let section = json_map(r#"{"a..b.test": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // `*` в средних позициях.
        let section = json_map(r#"{"a.*.test": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // Голый `*` и пустой wildcard-суффикс.
        let section = json_map(r#"{"*": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        let section = json_map(r#"{"*.": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
        // Wildcard-суффикс из одной метки.
        let section = json_map(r#"{"*.test": "10.0.0.1"}"#);
        assert!(map_dns_config(None, Some(&section), &[]).is_err());
    }

    #[test]
    fn hosts_wildcard_keys_map_with_prefix() {
        // D-64 п.1: префиксы `*.`/`+.`/`.` сохраняются (суффикс —
        // lowercase); матчинг — на слое политики (тесты policy.rs).
        let section = json_map(
            r#"{"*.Example.COM": "10.0.0.1", "+.plus.test": "10.0.0.2", ".dot.test": "10.0.0.3"}"#,
        );
        let mapping = map_dns_config(None, Some(&section), &[]).expect("maps");
        assert_eq!(
            mapping.raw.hosts.get("*.example.com"),
            Some(&HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 1
            ))]))
        );
        assert!(mapping.raw.hosts.contains_key("+.plus.test"));
        assert!(mapping.raw.hosts.contains_key(".dot.test"));
    }
}
