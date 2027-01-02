//! DNS policy layer (DNS-02, stage 7): typed resolution policies over the
//! three-layer model — hosts → nameserver-policy match → nameserver
//! chain → fallback-filter → fallback. Parsed from Mihomo-style config
//! values (owner's prod shape: `https://host/dns-query#Группа` URLs,
//! ipcidr/domain fallback-filter lists). Fail-closed on malformed policy
//! entries (D-36). DPI uses the same rules per D-38 — no separate contour.
//!
//! AUD-T2-05 (срез A1): fallback-политика плана — типизированная
//! ([`FallbackPolicy`], паритет `ipExchange` @ resolver.go:299-343):
//! policy-совпадение → [`FallbackPolicy::Never`]; доменный
//! fallback-filter + непустой фолбэк + совпадение имени → резолв
//! только через фолбэк (паритет `shouldOnlyQueryFallback`); иначе
//! [`FallbackPolicy::OnFailureOrIpMatch`] (проверка IP ответа — на
//! стороне оркестратора). [`FallbackIpMatcher`] — STRICT CIDR
//! (`netip.ParsePrefix` паритет; голая литерала →
//! [`PolicyError::BadIpCidr`], fail-closed). GeoIP — отложен
//! (D-66 п.3): флаг хранится, рантайм-консумпции нет.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use thiserror::Error;

use crate::wire::Qtype;

/// One resolver endpoint from config (Mihomo nameserver/fallback entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolverEndpoint {
    /// Transport kind inferred from the URL scheme.
    pub kind: EndpointKind,
    /// Hostname or IP literal of the resolver.
    pub host: String,
    /// Optional port (443 for DoH https, 853 for DoT).
    pub port: Option<u16>,
    /// AUD-T2-07 (паритет `config.go:1244-1247`: `clearURL` несёт
    /// `u.Path` — `/one` и `/two` РАЗНЫЕ эндпоинты): явный URL-путь
    /// DoH-семейства (`https://`/`http://`, а также `h3://` в
    /// stamps-форме). `None` — путь не задан, транспорт берёт
    /// `DEFAULT_DOH_PATH`. Прочие виды пути НЕ несут (адрес эталона
    /// = host:port — `hostWithDefaultPort(u.Host, …)`,
    /// config.go:1230-1243); query в путь НЕ входит (`clearURL`
    /// отбрасывает `RawQuery` — doh.go ставит его сам).
    pub path: Option<String>,
    /// The EFFECTIVE routing target (D13, срез 12-38): the explicit
    /// `#Группа` fragment name, or [`RESPECT_RULES_SENTINEL`] when
    /// `respect-rules` is on and no explicit name rides (the reference
    /// bakes the sentinel at parse time, config.go:1293-1295). `None`
    /// — a direct dial. The orchestrator routes `Some` targets through
    /// the injected [`crate::orchestrator::EndpointRouter`] seam (the
    /// reference `DNSDialer` counterpart); WITHOUT the seam such
    /// endpoints fail closed — the routing intent is never silently
    /// dropped to a direct dial.
    pub group: Option<String>,
    /// The `#`-fragment `k=v` parameters (D13, срез 12-38 — parity
    /// `NameServer.Params`, resolver.go:425; grammar config.go:1215-
    /// 1226: `&`-split tokens, `SplitN(s, "=", 2)`). Parsed and kept
    /// on the typed model (the reference dedup compares Params —
    /// resolver.go:438); transport consumption of the parameters is a
    /// later slice (recorded in the срез 12-38 журнал).
    pub params: std::collections::BTreeMap<String, String>,
}

/// The respect-rules routing sentinel (parity tunnel/dns_dialer.go:18
/// `DnsRespectRules = "RULES"`, срез 12-38 / D13): an endpoint whose
/// effective routing target is this sentinel is routed through the
/// rule chain instead of a group/interface name. The reference match
/// is EXACT (`proxyName == DnsRespectRules`) — a group literally
/// named otherwise never rides rules.
pub const RESPECT_RULES_SENTINEL: &str = "RULES";

/// Fragment grammar parity (`parseNameServer`, config.go:1215-1226;
/// срез 12-38 / D13): the `#`-fragment splits on `&`; a bare token (no
/// `=`) sets the routing name — the LAST bare token wins and an empty
/// token resets it (Go string semantics: `#RU&` reads as no group,
/// `#&RU` as `RU`); `k=v` tokens ride as params (`SplitN(s, "=", 2)`
/// parity: `a=b=c` → key `a`, value `b=c`; the last value wins per
/// key). An empty routing name normalizes to `None` — the reference
/// `""` reads as no group (the direct dial or the respect-rules
/// sentinel downstream, config.go:1293-1295).
pub(crate) fn split_fragment(
    fragment: &str,
) -> (Option<String>, std::collections::BTreeMap<String, String>) {
    let mut name: Option<String> = None;
    let mut params = std::collections::BTreeMap::new();
    for token in fragment.split('&') {
        match token.split_once('=') {
            Some((key, value)) => {
                params.insert(key.to_owned(), value.to_owned());
            }
            None => {
                name = if token.is_empty() {
                    None
                } else {
                    Some(token.to_owned())
                }
            }
        }
    }
    (name, params)
}

/// Endpoint transport kind. Mirrors the mihomo `parseNameServer` scheme
/// set (pinned `af0c8cd6`); `ts/tailscale` and `et/easytier` are out of
/// the Aeris parity contract (PARITY §DNS row) and fail closed at parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointKind {
    /// `https://` — DNS-over-HTTPS (RFC 8484 over TLS).
    Doh,
    /// `http://` — DNS-over-HTTPS over plaintext HTTP/1.1 (mihomo
    /// keeps the scheme in the DoH client address; port 80 default).
    DohPlain,
    /// `tls://` or `dot://` — DNS-over-TLS (RFC 7858).
    Dot,
    /// `quic://` — DNS-over-QUIC (RFC 9250).
    Doq,
    /// Bare IP or `udp://` — plain DNS (UDP 53, TC=1 retries over TCP;
    /// mihomo `dns/client.go` semantics).
    Plain,
    /// `tcp://` — plain DNS over TCP 53 only (no UDP fallback).
    Tcp,
    /// `system` / `system://` — OS-configured resolvers
    /// (Windows: GetAdaptersAddresses chain).
    System,
    /// `dhcp://<iface>` — resolvers learned via DHCPv4 option 6 on the
    /// named interface. Legacy `dhcp://system` maps to [`EndpointKind::System`]
    /// (mihomo compatibility alias).
    Dhcp(String),
    /// `rcode://<name>` — synthetic answer with the requested RCODE
    /// (six values, mihomo `dns/rcode.go` parity).
    Rcode(u8),
}

/// Policy parsing errors (typed, no secrets).
#[derive(Debug, Error)]
pub enum PolicyError {
    /// A nameserver/fallback entry has an unsupported shape.
    #[error("dns policy: bad endpoint '{0}'")]
    BadEndpoint(String),
    /// A nameserver-policy domain pattern is malformed.
    #[error("dns policy: bad domain pattern '{0}'")]
    BadDomainPattern(String),
    /// `dns.enhanced-mode` outside the reference enum set.
    #[error("dns policy: bad enhanced-mode '{0}'")]
    BadEnhancedMode(String),
    /// `dns.fake-ip-range` is not a valid IPv4 prefix (mihomo requires
    /// an IPv4 prefix when fake-ip mode is active).
    #[error("dns policy: bad fake-ip-range '{0}'")]
    BadFakeIpRange(String),
    /// `dns.fallback-filter.ipcidr` entry is not a strict CIDR
    /// (AUD-T2-05 — паритет `netip.ParsePrefix` грамматика @
    /// ipcidr_set.go:20-26 + конфиг-отказ config.go:1585-1588:
    /// голой IP-литерал без префикса эталон НЕ принимает).
    #[error("dns policy: bad fallback-filter.ipcidr '{0}'")]
    BadIpCidr(String),
}

/// Parse one Mihomo-style DNS endpoint string. Scheme set mirrors
/// mihomo `config.parseNameServer` (pinned `af0c8cd6`): bare IP gets
/// the implicit `udp://` prefix (`parsePureDNSServer`); `dhcp://` takes
/// the raw suffix (the reference notes some notations cannot survive
/// `url.Parse`); `dhcp://system` is the legacy system alias.
pub fn parse_endpoint(raw: &str) -> Result<ResolverEndpoint, PolicyError> {
    let raw = raw.trim();
    // Strip the `#Группа` routing suffix (D13 fragment grammar —
    // `&`-split, k=v params; срез 12-38).
    let (base, group, params) = match raw.split_once('#') {
        Some((b, g)) => {
            let (group, params) = split_fragment(g.trim());
            (b.trim(), group, params)
        }
        None => (raw, None, std::collections::BTreeMap::new()),
    };
    // Bare `system` (parsePureDNSServer maps it to `system://`).
    if base == "system" || base == "system://" {
        return Ok(ResolverEndpoint {
            kind: EndpointKind::System,
            host: String::new(),
            port: None,
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("https://") {
        // AUD-T2-07 (паритет config.go:1238-1247): DoH-адрес несёт
        // PATH (`clearURL{Path: u.Path}`); query — НЕТ (отброшен).
        let (hostport, path_rest) = rest.split_once('/').unwrap_or((rest, ""));
        let path = doh_path(path_rest);
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Doh,
            host,
            port: Some(port.unwrap_or(443)),
            path,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("http://") {
        let (hostport, path_rest) = rest.split_once('/').unwrap_or((rest, ""));
        let path = doh_path(path_rest);
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::DohPlain,
            host,
            port: Some(port.unwrap_or(80)),
            path,
            group,
            params,
        });
    }
    if let Some(rest) = base
        .strip_prefix("tls://")
        .or_else(|| base.strip_prefix("dot://"))
    {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Dot,
            host,
            port: Some(port.unwrap_or(853)),
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("quic://") {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Doq,
            host,
            port: Some(port.unwrap_or(853)),
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("udp://") {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        // Parity deviation (documented): the reference resolves named
        // udp:// hosts through its internal dialer chain; Aeris fails
        // closed to IP literals only (owner prod uses literals).
        // Bracketed IPv6 literals are stored unbracketed (std parses
        // them without brackets; the reference re-adds them at dial).
        let host = strip_brackets(&host);
        if host.parse::<IpAddr>().is_err() {
            return Err(PolicyError::BadEndpoint(raw.to_owned()));
        }
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Plain,
            host,
            port: Some(port.unwrap_or(53)),
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("tcp://") {
        let (hostport, _) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_hostport(hostport);
        let host = strip_brackets(&host);
        if host.parse::<IpAddr>().is_err() {
            return Err(PolicyError::BadEndpoint(raw.to_owned()));
        }
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Tcp,
            host,
            port: Some(port.unwrap_or(53)),
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("dhcp://") {
        // mihomo takes the raw suffix, not the parsed URL host.
        let iface = rest.trim();
        if iface == "system" {
            // Legacy compatibility alias (`dhcp://system` == system).
            return Ok(ResolverEndpoint {
                kind: EndpointKind::System,
                host: String::new(),
                port: None,
                path: None,
                group,
                params,
            });
        }
        if iface.is_empty() {
            return Err(PolicyError::BadEndpoint(raw.to_owned()));
        }
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Dhcp(iface.to_owned()),
            host: String::new(),
            port: None,
            path: None,
            group,
            params,
        });
    }
    if let Some(rest) = base.strip_prefix("rcode://") {
        let code = match rest.trim() {
            "success" => 0,
            "format_error" => 1,
            "server_failure" => 2,
            "name_error" => 3,
            "not_implemented" => 4,
            "refused" => 5,
            _ => return Err(PolicyError::BadEndpoint(raw.to_owned())),
        };
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Rcode(code),
            host: String::new(),
            port: None,
            path: None,
            group,
            params,
        });
    }
    // ts/tailscale, et/easytier: outside the Aeris parity contract —
    // fail closed rather than silently mis-resolve.
    // Bare IP → plain DNS (implicit udp://, port 53).
    if base.parse::<IpAddr>().is_ok() {
        return Ok(ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: base.to_owned(),
            port: Some(53),
            path: None,
            group,
            params,
        });
    }
    Err(PolicyError::BadEndpoint(raw.to_owned()))
}

/// AUD-T2-07: явный URL-путь DoH-семейства после авторити; query
/// отсекается (паритет: `clearURL` отбрасывает `RawQuery` —
/// config.go:1245-1246; doh.go:218 ставит `dns=` сам). Пустой путь —
/// `None` (транспорт берёт `DEFAULT_DOH_PATH`).
fn doh_path(after_authority: &str) -> Option<String> {
    let path = after_authority.split('?').next().unwrap_or("");
    if path.is_empty() {
        None
    } else {
        Some(format!("/{path}"))
    }
}

/// Strip brackets from an IPv6 literal (`[::1]` → `::1`); other hosts
/// pass through unchanged.
fn strip_brackets(host: &str) -> String {
    if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1].to_owned()
    } else {
        host.to_owned()
    }
}

/// Split `host[:port]`, honouring bracketed IPv6 literals (`[::1]:53`).
fn split_hostport(s: &str) -> (String, Option<u16>) {
    if let Some(rest) = s.strip_prefix('[')
        && let Some((inner, tail)) = rest.split_once(']')
    {
        // Bracketed literal wins; a bracket followed by something other
        // than `:port` (or an unparseable port) keeps the bare literal.
        if let Some(port) = tail.strip_prefix(':')
            && let Ok(p) = port.parse::<u16>()
        {
            return (format!("[{inner}]"), Some(p));
        }
        return (format!("[{inner}]"), None);
    }
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_owned(), Some(port)),
            Err(_) => (s.to_owned(), None),
        },
        None => (s.to_owned(), None),
    }
}

/// Fallback-filter (CONFIGURATION §5 subset): domain list + ipcidr list.
/// geoip policy is stage 8 (GeoData); stored but unused until then.
///
/// AUD-T2-05: сырые списки — конфиг-зеркало; рантайм-матчинг ведёт
/// КОМПИЛИРОВАННЫЙ парой [`DnsPolicy::fallback_domain_rules`] +
/// [`DnsPolicy::fallback_ip`] (валидация — при разборе политики,
/// fail-closed [`PolicyError::BadIpCidr`]/[`PolicyError::BadDomainPattern`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FallbackFilter {
    /// Domains whose answers trigger fallback use (трие-формы
    /// [`PolicyKind`] — паритет `DomainSetBuilder.Insert` @
    /// config.go:1597-1607; классификация —
    /// [`classify_domain_pattern`]).
    pub domain: Vec<String>,
    /// STRICT CIDR-литералы (`a.b.c.d/0..=32`, `::/0..=128`) —
    /// паритет `netip.ParsePrefix` @ ipcidr_set.go:20-26; голая
    /// IP-литерала БЕЗ префикса эталон НЕ принимает (конфиг-отказ
    /// config.go:1585-1588).
    pub ipcidr: Vec<String>,
    /// geoip-code filter (stage 8 wiring).
    pub geoip_code: Option<String>,
    /// geoip enabled flag.
    pub geoip_enabled: bool,
}

/// Компилированный ipcidr-фильтр фолбэка (AUD-T2-05 — паритет
/// `shouldIPFallback` @ resolver.go:120-127 + [`IpCidrSet`] @
/// ipcidr_set.go:45-55). Грамматика — STRICT CIDR (`netip.ParsePrefix`
/// паритет): голой IP-литерал без префикса — ОТКАЗ разбора
/// ([`PolicyError::BadIpCidr`], fail-closed — паритет конфиг-отказа
/// config.go:1585-1588). Матчинг — точное совпадение семейства
/// (Aeris `IpAddr` дисциплина: unmapping/зон нет — `RecordData`
/// даёт честный V4/V6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FallbackIpMatcher {
    /// (сеть, длина префикса) — отсортированности НЕ требуются
    /// (список мал; порядок документа детерминирован — D54).
    entries: Vec<(IpAddr, u32)>,
}

impl FallbackIpMatcher {
    /// STRICT-CIDR разбор списка (паритет `AddIpCidrForString` @
    /// ipcidr_set.go:20-26): каждая запись — `base/prefix`, где
    /// `base` — IP-литерал, `prefix` — ТОЛЬКО десятичные цифры в
    /// 0..=32 (V4) / 0..=128 (V6). Провал ЛЮБОЙ записи —
    /// [`PolicyError::BadIpCidr`] (тихих пропусков нет — AGENTS §3).
    pub fn parse(entries: &[String]) -> Result<Self, PolicyError> {
        let mut parsed = Vec::with_capacity(entries.len());
        for entry in entries {
            let trimmed = entry.trim();
            // STRICT CIDR: `/prefix` обязателен (паритет
            // netip.ParsePrefix — голая литерала не существует).
            let (base, prefix) = trimmed
                .split_once('/')
                .ok_or_else(|| PolicyError::BadIpCidr(entry.clone()))?;
            let prefix = prefix.trim();
            // Префикс — ТОЛЬКО цифры (без знака/пробелов внутри).
            let len: u32 = if !prefix.is_empty()
                && prefix.chars().all(|c| c.is_ascii_digit())
                && let Ok(parsed) = prefix.parse::<u32>()
            {
                parsed
            } else {
                return Err(PolicyError::BadIpCidr(entry.clone()));
            };
            let base: IpAddr = base
                .trim()
                .parse()
                .map_err(|_| PolicyError::BadIpCidr(entry.clone()))?;
            let max = match base {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if len > max {
                return Err(PolicyError::BadIpCidr(entry.clone()));
            }
            parsed.push((base, len));
        }
        Ok(Self { entries: parsed })
    }

    /// Принадлежит ли адрес какому-либо диапазону списка (паритет
    /// `IpCidrSet::MatchIp` — маска-сравнение; семейство строгое).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.entries
            .iter()
            .any(|(net, len)| cidr_contains(*net, *len, ip))
    }

    /// Пустой фильтр (список не задан): [`Self::contains`] — false
    /// для любого адреса (паритет `IpCidrSet::IsEmpty` @
    /// ipcidr_set.go:68-70).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Маска-сравнение адресов (V4/V6 — раздельные семейства).
fn cidr_contains(net: IpAddr, len: u32, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(net) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(net) & mask == u128::from(ip) & mask
        }
        // Семейства РАЗНЫЕ — совпадения нет (Aeris IpAddr дисциплина:
        // эталонный `Unmap` не нужен — RecordData A/AAAA дают честное
        // семейство запроса).
        _ => false,
    }
}

/// Fallback-политика плана (AUD-T2-05 — паритет `ipExchange` @
/// resolver.go:299-343). Прежний инверт-гейт `fallback_filter_gated`
/// (непустой фильтр ОТКЛЮЧАЛ фолбэк вовсе) — ОТМЕНЁН находкой.
#[derive(Clone, Debug)]
pub enum FallbackPolicy {
    /// Фолбэк ЗАПРЕЩЁН (policy-совпадение — паритет
    /// `ipExchange:300-303`: ответ правила НЕ дополняется
    /// глобальным фолбэком).
    Never,
    /// Фолбэк на провал основной цепи; ДОПОЛНИТЕЛЬНО — успешный
    /// ответ основной цепи проверяется (паритет
    /// `resolver.go:324-342`): ответ БЕЗ IP-записей (NODATA/CNAME-
    /// только — паритет `msgToIP` @ util.go:304-322 + fall-through
    /// `len(ips)==0` @ resolver.go:325-335) или ответ с IP,
    /// совпавшим с ipcidr-фильтром → ответ фолбэка ЗАМЕЩАЕТ
    /// основной. Пустой фильтр — действует только правило «ноль IP»
    /// (паритет: `shouldIPFallback` при пустом списке — false,
    /// resolver.go:120-127).
    OnFailureOrIpMatch(Arc<FallbackIpMatcher>),
}

/// The domain pattern kind of a nameserver-policy rule (M-15а, срез
/// 14 — решение владельца 31.12 «выровнять по эталону»; паритет трие-
/// форм @ component/trie/domain.go:106-121).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyKind {
    /// Голый ключ: вершина + поддомены любой глубины. Решение
    /// владельца 31.12 (M-15а, вариант (а)): суффиксная семантика
    /// AERIS сохранена (дивергенция от трие «вершина только» —
    /// domain_test.go:32 — санкционирована; находка была вне объёма
    /// D-66 п.4, вынесена владельцу как TBD и закрыта).
    Plain,
    /// `+.суффикс` — вершина + поддомены любой глубины (паритет
    /// двойной вставки domain.go:112-118: точная запись + dot-
    /// вайлдкард).
    PlusDot,
    /// `*.суффикс` — поддомены ОДНОЙ метки (паритет: domain_test.go:55
    /// — `sub.example.com` матчится; :63 — `foo.sub.example.com` НЕ
    /// матчится; вершина НЕ входит).
    Wildcard,
    /// `.суффикс` — поддомены любой глубины, вершина НЕ входит
    /// (паритет dot-wildcard domain.go:154-172; domain_test.go:88 —
    /// `foo.bar.dev` матчит `.dev`).
    Dot,
}

/// Nameserver-policy entry: domain pattern → endpoint list.
#[derive(Clone, Debug)]
pub struct PolicyRule {
    /// Domain suffix (префиксы `+.`/`*.`/`.` сняты классификацией;
    /// голый ключ — весь домен).
    pub domain: String,
    /// Форма паттерна (паритет трие-форм — [`PolicyKind`]).
    pub kind: PolicyKind,
    /// Endpoints for matching names.
    pub endpoints: Vec<ResolverEndpoint>,
}

/// Классификация формы доменного паттерна (M-15а, срез 14 — паритет
/// трие-форм @ component/trie/domain.go:106-121): префиксы `+.`/`*.`/`.`
/// снимаются, остаток лowercase'ится. Пустой остаток —
/// [`PolicyError::BadDomainPattern`] (fail-closed). ЕДИНСТВЕННЫЙ
/// классификатор (AGENTS §3 — без дублирования): консуммируется
/// nameserver-policy правилами И fallback-filter.domain
/// ([`DnsPolicy::fallback_domain_rules`], AUD-T2-05 — паритет
/// `DomainSetBuilder.Insert` @ config.go:1597-1607).
fn classify_domain_pattern(entry: &str) -> Result<(PolicyKind, String), PolicyError> {
    // Трим (решение владельца 31.12 по (в): отказ на пробелы — на
    // слое загрузки, трим в матчинге — для уже валидных ключей).
    let trimmed = entry.trim();
    let (kind, rest) = if let Some(rest) = trimmed.strip_prefix("+.") {
        (PolicyKind::PlusDot, rest)
    } else if let Some(rest) = trimmed.strip_prefix("*.") {
        (PolicyKind::Wildcard, rest)
    } else if let Some(rest) = trimmed.strip_prefix('.') {
        (PolicyKind::Dot, rest)
    } else {
        (PolicyKind::Plain, trimmed)
    };
    let domain = rest.to_lowercase();
    if domain.is_empty() {
        return Err(PolicyError::BadDomainPattern(entry.to_owned()));
    }
    Ok((kind, domain))
}

/// Kind-aware суффиксный матчинг ОДНОГО паттерна (M-15а): тело
/// [`DnsPolicy::match_policy_rule`] — общий матчер для
/// nameserver-policy правил И fallback-filter.domain
/// (AUD-T2-05 — паритет `DomainSet::MatchDomain` @
/// domain_set.go:295-298).
fn domain_pattern_matches(kind: PolicyKind, domain: &str, name: &str) -> bool {
    let suffix = format!(".{domain}");
    match kind {
        // Plain/PlusDot: вершина + поддомены любой глубины
        // (паритет двойной вставки `+.x`, domain.go:112-118).
        PolicyKind::Plain | PolicyKind::PlusDot => name == domain || name.ends_with(&suffix),
        // Dot: только поддомены, вершина НЕ входит (паритет
        // dot-wildcard, domain.go:154-172; domain_test.go:88).
        PolicyKind::Dot => name.ends_with(&suffix),
        // Wildcard: поддомены ОДНОЙ метки, вершина НЕ входит
        // (паритет domain_test.go:55/63 — `foo.sub.example.com`
        // НЕ матчится).
        PolicyKind::Wildcard => name
            .strip_suffix(&suffix)
            .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.')),
    }
}

/// One hosts entry value (срез 12-32 — паритет `resolver.HostValue`
/// host.go:62-66): a list of IPs (ONE or MANY — the reference keeps
/// the whole list; >1 elements must ALL be IP literals,
/// host.go:83-92) or a domain→domain mapping (the reference allows
/// it with a cycle check at parse time, host.go:109-119). The dial
/// path of the reference picks randomly among the IPs (`RandIP`,
/// host.go:121-126); Aeris consumes hosts at the DNS layer only,
/// where the reference answers with ALL IPs of the query family
/// (`dns/middleware.go` handleIPs) — the random pick has no Aeris
/// consumption point (маршрут выбран адресом — the module-doc
/// boundary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostValue {
    /// One or more IP literals (≥1 — host.go:99-107).
    Ips(Vec<IpAddr>),
    /// A domain target (≥2 labels — host.go:109-119); resolving the
    /// target rides the policy layers again (CNAME-style, срез
    /// 12-32 — the unwinding lives in the policy holder).
    Domain(String),
}

/// Full DNS policy over the three layers.
#[derive(Clone, Debug)]
pub struct DnsPolicy {
    /// Layer 2: primary resolvers (proxy DNS).
    pub nameserver: Vec<ResolverEndpoint>,
    /// Layer 2b: fallback resolvers.
    pub fallback: Vec<ResolverEndpoint>,
    /// Layer 1: bootstrap plain resolvers (default-nameserver).
    pub bootstrap: Vec<String>,
    /// Layer 3: direct resolvers.
    pub direct_nameserver: Vec<ResolverEndpoint>,
    /// Hosts table (use-hosts) — multi-IP values and domain→domain
    /// mappings ride [`HostValue`] (срез 12-32).
    pub hosts: HashMap<String, HostValue>,
    /// Domain → resolver routing rules.
    pub policy_rules: Vec<PolicyRule>,
    /// Fallback answer filter.
    pub fallback_filter: FallbackFilter,
    /// Компилированные паттерны fallback-filter.domain (AUD-T2-05 —
    /// паритет `shouldOnlyQueryFallback` @ resolver.go:279-297:
    /// формы — трие-грамматика [`PolicyKind`], классификатор
    /// [`classify_domain_pattern`]; валидация — при разборе политики,
    /// fail-closed).
    pub fallback_domain_rules: Vec<(PolicyKind, String)>,
    /// Компилированный ipcidr-фильтр fallback-filter.ipcidr
    /// (AUD-T2-05 — паритет `shouldIPFallback` @ resolver.go:120-127;
    /// STRICT CIDR — [`FallbackIpMatcher::parse`], невалидная запись —
    /// конфиг-отказ [`PolicyError::BadIpCidr`]).
    pub fallback_ip: Arc<FallbackIpMatcher>,
    /// respect-rules flag (stage 8 routing integration).
    pub respect_rules: bool,
    /// enhanced-mode (reference default redir-host).
    pub enhanced_mode: DnsMode,
    /// fake-ip-range (empty = reference default 198.18.0.1/16).
    pub fake_ip_range: String,
    /// fake-ip-filter entries.
    pub fake_ip_filter: Vec<String>,
    /// fake-ip-ttl seconds (minimum 1 enforced).
    pub fake_ip_ttl: u32,
    /// use-hosts gate (config hosts layer).
    pub use_hosts: bool,
    /// use-system-hosts gate (OS hosts file layer).
    pub use_system_hosts: bool,
    /// DNSSEC validation gate (opt-in, default off — D-51). When true the
    /// resolver validates answer RRsets up to a trust anchor (off-path
    /// DS/DNSKEY fetching) and rejects Bogus/Indeterminate results
    /// (fail-closed); Secure/Insecure answers pass.
    pub dnssec: bool,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            nameserver: Vec::new(),
            fallback: Vec::new(),
            bootstrap: Vec::new(),
            direct_nameserver: Vec::new(),
            hosts: HashMap::new(),
            policy_rules: Vec::new(),
            fallback_filter: FallbackFilter::default(),
            fallback_domain_rules: Vec::new(),
            fallback_ip: Arc::new(FallbackIpMatcher::default()),
            respect_rules: false,
            enhanced_mode: DnsMode::default(),
            fake_ip_range: String::new(),
            fake_ip_filter: Vec::new(),
            fake_ip_ttl: 1,
            use_hosts: true,
            use_system_hosts: true,
            dnssec: false,
        }
    }
}

/// Reference default fake-ip range (mihomo `FakeIPRange` default).
pub const DEFAULT_FAKE_IP_RANGE: &str = "198.18.0.1/16";

/// Mihomo dedups identical nameserver entries (`slices.ContainsFunc`
/// on `NameServer.Equal`, resolver.go:429-443); Aeris equivalence key:
/// (kind, host, port, group, params). First occurrence wins, order
/// preserved.
fn dedup_endpoints(list: Vec<ResolverEndpoint>) -> Vec<ResolverEndpoint> {
    let mut out: Vec<ResolverEndpoint> = Vec::with_capacity(list.len());
    for ep in list {
        let dup = out.iter().any(|o| {
            o.kind == ep.kind
                && o.host == ep.host
                && o.port == ep.port
                && o.group == ep.group
                && o.params == ep.params
        });
        if !dup {
            out.push(ep);
        }
    }
    out
}

/// `dns.enhanced-mode` typed mode (mihomo `constant.DNSMode` parity;
/// `UnmarshalText` lowercases before mapping).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DnsMode {
    /// `normal` — resolution only, no fake-ip front, no mapping.
    Normal,
    /// `fake-ip` — synthetic fake-IP answers for unfiltered names.
    FakeIp,
    /// `redir-host` (reference default) — реальное разрешение; таблица
    /// IP→домен ВЫУЧАЕТСЯ из реальных ответов внутри этого крейта
    /// (AUD-T2-14 — паритет `dns/middleware.go:99-147` `withMapping`),
    /// ПРИМЕНЕНИЕ — на уровне connection-metadata (туннельный хост-
    /// фид читает `OrchestratedResolver::host_for`).
    #[default]
    RedirHost,
}

impl DnsMode {
    /// Parse the reference enum set case-insensitively (mihomo
    /// `DNSMode.UnmarshalText`). Fail-closed on anything else.
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(DnsMode::Normal),
            "fake-ip" => Ok(DnsMode::FakeIp),
            "redir-host" => Ok(DnsMode::RedirHost),
            other => Err(PolicyError::BadEnhancedMode(other.to_owned())),
        }
    }
}

/// Raw Mihomo-style dns config input for [`DnsPolicy::from_config`].
/// Defaults mirror the reference (`config.go` DNS defaults): use-hosts
/// and use-system-hosts on, enhanced-mode redir-host, fake-ip-range
/// 198.18.0.1/16, fake-ip-ttl 1s (minimum enforced at parse).
#[derive(Clone, Debug, PartialEq)]
pub struct RawDnsConfig {
    /// `nameserver` entries.
    pub nameserver: Vec<String>,
    /// `fallback` entries.
    pub fallback: Vec<String>,
    /// `default-nameserver` (bootstrap) entries.
    pub default_nameserver: Vec<String>,
    /// `direct-nameserver` entries.
    pub direct_nameserver: Vec<String>,
    /// `direct-nameserver-follow-policy` gate (паритет
    /// `RawDNS.DirectNameServerFollowPolicy` config.go:250): true →
    /// direct-резолвер FOLLOW-ит nameserver-policy (домен под правило
    /// резолвится эндпоинтами правила); default false — «не следует»
    /// (config.yaml:345), действует ТОЛЬКО при непустом
    /// `direct-nameserver` (resolver.go:624-634 — DirectResolver
    /// существует лишь при непустом DirectServer).
    pub direct_nameserver_follow_policy: bool,
    /// `hosts` table — [`HostValue`] values (срез 12-32: multi-IP +
    /// domain→domain; the reference `RawConfig.Hosts` keeps the raw
    /// shapes and `parseHosts` produces the typed values).
    pub hosts: HashMap<String, HostValue>,
    /// `nameserver-policy` pairs (pattern → endpoints).
    pub policy_pairs: Vec<(String, Vec<String>)>,
    /// `proxy-server-nameserver` entries (M-15б-1, паритет
    /// `RawDNS.ProxyServerNameserver` config.go:247): нодный
    /// резолвер. Эталонный `parseNameServer(..., false, ...)`
    /// (config.go:1453) НЕ запекает сенинал RULES — консумпция
    /// M-15б-2a РЕАЛИЗОВАНА: синтез прокси-политики
    /// (`aeris-core::dns_runtime::build_proxy_resolver`) ставит
    /// `respect_rules = false` — сенинал на прокси-эндпоинты не
    /// штампуется (прямой список, без respect-rules-сенала).
    pub proxy_server_nameserver: Vec<String>,
    /// `proxy-server-nameserver-policy` pairs (M-15б-1, паритет
    /// `RawDNS.ProxyServerNameserverPolicy` config.go:248): грамматика
    /// ТА ЖЕ, что у [`Self::policy_pairs`] (D10-сплит, формы среза 14,
    /// пост-сплит-валидация; эталонный вызов config.go:1457 —
    /// `respectRules=FALSE`).
    pub proxy_server_policy_pairs: Vec<(String, Vec<String>)>,
    /// `fallback-filter`.
    pub fallback_filter: FallbackFilter,
    /// `respect-rules`.
    pub respect_rules: bool,
    /// `enhanced-mode` (empty string = reference default redir-host).
    pub enhanced_mode: String,
    /// `fake-ip-range` (empty string = reference default 198.18.0.1/16).
    pub fake_ip_range: String,
    /// `fake-ip-filter` entries (the mapping layer injects the
    /// reference default — three MS NCSI/ConnectTest hosts — when the
    /// key is absent; an explicit null reads as empty; срез 12-30).
    pub fake_ip_filter: Vec<String>,
    /// `fake-ip-ttl` seconds for synthetic answers (reference minimum 1).
    pub fake_ip_ttl: u32,
    /// `use-hosts` gate for the config hosts layer.
    pub use_hosts: bool,
    /// `use-system-hosts` gate for the OS hosts file layer.
    pub use_system_hosts: bool,
    /// `dnssec` gate (reference: absent = false). Opt-in DNSSEC validation.
    pub dnssec: bool,
}

impl Default for RawDnsConfig {
    fn default() -> Self {
        Self {
            nameserver: Vec::new(),
            fallback: Vec::new(),
            default_nameserver: Vec::new(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
            hosts: HashMap::new(),
            policy_pairs: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_policy_pairs: Vec::new(),
            fallback_filter: FallbackFilter::default(),
            respect_rules: false,
            enhanced_mode: String::new(),
            fake_ip_range: String::new(),
            fake_ip_filter: Vec::new(),
            fake_ip_ttl: 1,
            use_hosts: true,
            use_system_hosts: true,
            dnssec: false,
        }
    }
}

impl DnsPolicy {
    /// Parse a Mihomo-style dns config into typed policy. Fail-closed
    /// on malformed entries; unknown keys are ignored at THIS layer only
    /// because aeris-config validates the schema upstream (DNS-02 partial
    /// coverage noted in STATUS).
    pub fn from_config(raw: &RawDnsConfig) -> Result<Self, PolicyError> {
        // D13 (срез 12-38): the respect-rules sentinel rides the
        // reference parseNameServer call sites — nameserver/fallback/
        // policy lists pass `cfg.RespectRules` (config.go:1441-1451),
        // the direct/proxy lists pass `false` (config.go:1453-1464).
        let sentinel = |ep: ResolverEndpoint| -> ResolverEndpoint {
            if raw.respect_rules && ep.group.is_none() {
                ResolverEndpoint {
                    group: Some(RESPECT_RULES_SENTINEL.to_owned()),
                    ..ep
                }
            } else {
                ep
            }
        };
        let mut nameserver_vec = Vec::new();
        for e in &raw.nameserver {
            nameserver_vec.push(sentinel(parse_endpoint(e)?));
        }
        let mut fallback_vec = Vec::new();
        for e in &raw.fallback {
            fallback_vec.push(sentinel(parse_endpoint(e)?));
        }
        let mut direct_vec = Vec::new();
        for e in &raw.direct_nameserver {
            direct_vec.push(parse_endpoint(e)?);
        }
        let mut rules = Vec::new();
        for (domain, endpoints) in &raw.policy_pairs {
            // M-15а (срез 14): классификация формы паттерна — паритет
            // трие-форм @ component/trie/domain.go:106-121 (тело —
            // [`classify_domain_pattern`]; ТОТ ЖЕ классификатор
            // консуммируется fallback-filter.domain — AUD-T2-05).
            // Трим остаётся (решение владельца 31.12 по (в): отказ на
            // пробелы — на слое загрузки, трим в матчинге — для уже
            // валидных ключей).
            let (kind, domain) = classify_domain_pattern(domain)?;
            let mut eps = Vec::new();
            for e in endpoints {
                eps.push(sentinel(parse_endpoint(e)?));
            }
            rules.push(PolicyRule {
                domain,
                kind,
                endpoints: eps,
            });
        }
        // enhanced-mode: empty = reference default (redir-host);
        // otherwise the reference enum set, case-insensitive.
        let enhanced_mode = if raw.enhanced_mode.trim().is_empty() {
            DnsMode::default()
        } else {
            DnsMode::parse(&raw.enhanced_mode)?
        };
        // fake-ip-range: empty = reference default; otherwise a valid
        // IPv4 prefix (mihomo rejects non-IPv4 prefixes at config load).
        let fake_ip_range = if raw.fake_ip_range.trim().is_empty() {
            DEFAULT_FAKE_IP_RANGE.to_owned()
        } else {
            crate::fakeip::parse_range(raw.fake_ip_range.trim())
                .map_err(|_| PolicyError::BadFakeIpRange(raw.fake_ip_range.clone()))?;
            raw.fake_ip_range.trim().to_owned()
        };
        // fake-ip-ttl: reference clamps values below 1 up to 1.
        let fake_ip_ttl = raw.fake_ip_ttl.max(1);
        // AUD-T2-05: компиляция fallback-filter (паритет
        // config.go:1574-1607): domain — трие-формы
        // ([`classify_domain_pattern`], общий с nameserver-policy
        // классификатор); ipcidr — STRICT CIDR-набор
        // ([`FallbackIpMatcher::parse`]); невалидная запись —
        // конфиг-отказ (fail-closed, паритет config.go:1585-1588/
        // 1600-1603). GeoIP-матчер — ОТЛОЖЕН (D-66 п.3): флаг
        // хранится, рантайм-консумпции нет (дивергенция
        // задокументирована — CONFIGURATION §5 defaults).
        let fallback_domain_rules = raw
            .fallback_filter
            .domain
            .iter()
            .map(|entry| classify_domain_pattern(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let fallback_ip = Arc::new(FallbackIpMatcher::parse(&raw.fallback_filter.ipcidr)?);
        Ok(Self {
            nameserver: dedup_endpoints(nameserver_vec),
            fallback: dedup_endpoints(fallback_vec),
            bootstrap: raw.default_nameserver.clone(),
            direct_nameserver: dedup_endpoints(direct_vec),
            hosts: raw.hosts.clone(),
            policy_rules: rules,
            fallback_filter: raw.fallback_filter.clone(),
            fallback_domain_rules,
            fallback_ip,
            respect_rules: raw.respect_rules,
            enhanced_mode,
            fake_ip_range,
            fake_ip_filter: raw.fake_ip_filter.clone(),
            fake_ip_ttl,
            use_hosts: raw.use_hosts,
            use_system_hosts: raw.use_system_hosts,
            dnssec: raw.dnssec,
        })
    }

    /// Layer order for one name: hosts → policy rules → nameserver →
    /// fallback. Returns the ordered endpoint chain plus a
    /// synthetic-hosts hit when applicable.
    ///
    /// AUD-T2-25 (паритет гейта `isIPRequest` — `dns/middleware.go:28-30` +
    /// `dns/util.go:112-114`): hosts-слой участвует только в
    /// IP-запросах.
    ///
    /// - IP-запись → [`ResolutionPlan::Hosts`] для A/AAAA (паритет
    ///   `handleIPs` — middleware.go:57-77); CNAME и прочие qtype
    ///   проходят в цепь политики (эталон: `Search(..., true)` →
    ///   `!ok` при `!IsDomain` → `next` — middleware.go:39-53);
    /// - доменная запись → [`ResolutionPlan::HostsDomain`] для
    ///   A/AAAA/CNAME (`isIPRequest`); прочие qtype — hosts НЕ
    ///   консультуется (эталон для не-IP запросов в hosts не
    ///   заходит вовсе).
    ///
    /// AUD-T2-05 (паритет `ipExchange` @ resolver.go:299-343):
    /// - policy-совпадение → ТОЛЬКО эндпоинты правила, глобальный
    ///   фолбэк НЕ срабатывает ([`FallbackPolicy::Never`] —
    ///   паритет `ipExchange:300-303`);
    /// - непустой доменный fallback-filter + непустой фолбэк +
    ///   совпадение имени → имя резолвится ТОЛЬКО через фолбэк
    ///   (паритет `shouldOnlyQueryFallback` @ resolver.go:279-297);
    /// - иначе — основная цепь + [`FallbackPolicy::OnFailureOrIpMatch`]
    ///   (проверка IP ответа — на стороне оркестратора,
    ///   паритет `resolver.go:324-342`).
    ///
    /// GeoIP-фильтр — ОТЛОЖЕН (D-66 п.3): `geoip_enabled`/`geoip_code`
    /// хранятся, рантайм-консумпции нет (дивергенция задокументирована
    /// — CONFIGURATION §5 defaults).
    ///
    ///_hosts-слой — ЕДИНСТВЕННОЕ, что добавляет [`Self::chain_for`]
    /// поверх [`Self::main_plan_for`] (AUD-T2-21: эталонный
    /// direct-путь резолвит вне hosts-слоя — слои политики едет
    /// через [`Self::main_plan_for`]).
    pub fn chain_for(&self, name: &str, qtype: Qtype) -> ResolutionPlan {
        let name = name.to_lowercase();
        // use-hosts gate (mihomo adds the hosts middleware only when on).
        if self.use_hosts
            && let Some(value) = self.hosts_lookup(&name)
        {
            // срез 12-32: IP values answer as a whole list (the
            // reference middleware answers with ALL IPs of the query
            // family); domain values unwind as CNAME-style targets
            // (the policy holder resolves the target — the unwinding
            // loop lives where policy and resolver meet).
            //
            // AUD-T2-25: qtype-гейт (паритет isIPRequest —
            // middleware.go:79-88): IP-запись отвечает A/AAAA;
            // доменная запись — A/AAAA/CNAME; прочее — pass-through
            // в слои политики (эталон `next` — middleware.go:53,
            // :86-87).
            match value {
                HostValue::Ips(ips) if matches!(qtype, Qtype::A | Qtype::Aaaa) => {
                    return ResolutionPlan::Hosts(ips.clone());
                }
                HostValue::Domain(target)
                    if matches!(qtype, Qtype::A | Qtype::Aaaa | Qtype::Cname) =>
                {
                    return ResolutionPlan::HostsDomain(target.clone());
                }
                _ => {}
            }
        }
        self.main_plan_for(&name)
    }

    /// Политические слои БЕЗ hosts-слоя (AUD-T2-21 — паритет
    /// `executor.go:296-300`: без `direct-nameserver` DIRECT-путь
    /// получает ОСНОВНОЙ резолвер ЦЕЛИКОМ — его `ipExchange`-
    /// семантику (правила + fallback), а не только main-цепь;
    /// эталонный direct-аутбаунд резолвит ЧЕРЕЗ сам Resolver
    /// (`direct.go:70-71` → `LookupIP` → `ipExchange`), hosts —
    /// middleware серверного слоя, в этом пути его НЕТ).
    ///
    /// AUD-T2-05 (паритет `ipExchange` @ resolver.go:299-343):
    /// - policy-совпадение → ТОЛЬКО эндпоинты правила, глобальный
    ///   фолбэк НЕ срабатывает ([`FallbackPolicy::Never`] —
    ///   паритет `ipExchange:300-303`);
    /// - непустой доменный fallback-filter + непустой фолбэк +
    ///   совпадение имени → имя резолвится ТОЛЬКО через фолбэк
    ///   (паритет `shouldOnlyQueryFallback` @ resolver.go:279-297);
    /// - иначе — основная цепь + [`FallbackPolicy::OnFailureOrIpMatch`]
    ///   (проверка IP ответа — на стороне оркестратора,
    ///   паритет `resolver.go:324-342`).
    pub fn main_plan_for(&self, name: &str) -> ResolutionPlan {
        let name = name.to_lowercase();
        // AUD-T2-05 (паритет ipExchange:300-303): policy-совпадение →
        // ТОЛЬКО эндпоинты правила; ответ правила НЕ дополняется
        // глобальным фолбэком (эталон возвращает результат
        // asyncExchange(matched) немедленно).
        if let Some(rule) = self.match_policy_rule(&name) {
            return ResolutionPlan::Chain(
                rule.endpoints.clone(),
                Vec::new(),
                FallbackPolicy::Never,
            );
        }
        // AUD-T2-05 (паритет shouldOnlyQueryFallback resolver.go:279-297):
        // непустой доменный фильтр + непустой фолбэк + совпадение имени
        // → имя резолвится ТОЛЬКО через фолбэк (основная цепь
        // пропускается). Фильтр БОЛЬШЕ НЕ отключает фолбэк (инверт-стаб
        // `fallback_filter_gated` — ОТМЕНЁН находкой AUD-T2-05).
        let domain_filter_hit = !self.fallback.is_empty()
            && self
                .fallback_domain_rules
                .iter()
                .any(|(kind, domain)| domain_pattern_matches(*kind, domain, &name));
        let endpoints = if domain_filter_hit {
            Vec::new()
        } else {
            self.nameserver.clone()
        };
        ResolutionPlan::Chain(
            endpoints,
            self.fallback.clone(),
            FallbackPolicy::OnFailureOrIpMatch(Arc::clone(&self.fallback_ip)),
        )
    }

    /// Kind-aware трие-поиск правила для имени (M-15а, срез 14 —
    /// паритет трие-форм @ component/trie/domain.go:139-172).
    /// Longest domain wins; при равенстве длины побеждает первое
    /// правило (порядок документа — D11). Раньше EVERY форма
    /// матчила «вершина + поддомены» (дивергенции (а)/(б)); теперь
    /// форма решает.
    fn match_policy_rule(&self, name: &str) -> Option<&PolicyRule> {
        let mut best: Option<&PolicyRule> = None;
        for rule in &self.policy_rules {
            // Общий матчер форм (AGENTS §3 — без дублирования; тело —
            // [`domain_pattern_matches`], консуммируется также
            // fallback-filter.domain — AUD-T2-05).
            let matched = domain_pattern_matches(rule.kind, &rule.domain, name);
            if matched {
                match best {
                    None => best = Some(rule),
                    Some(b) => {
                        if rule.domain.len() > b.domain.len() {
                            best = Some(rule);
                        }
                    }
                }
            }
        }
        best
    }

    /// Эндпоинты правила nameserver-policy для имени БЕЗ hosts/fallback
    /// слоёв (паритет `DirectResolver.policy = r.policy` @
    /// dns/resolver.go:631-633 — direct-резолвер follow-policy
    /// использует ТОТ ЖЕ трие-поиск, но вне hosts/fallback-контекста
    /// [`Self::chain_for`]). `None` — промах (вызывающая сторона
    /// ведёт свою дефолтную цепь).
    pub fn rule_endpoints_for(&self, name: &str) -> Option<Vec<ResolverEndpoint>> {
        self.match_policy_rule(&name.to_lowercase())
            .map(|rule| rule.endpoints.clone())
    }

    /// The hosts-layer lookup (срез 12-32 модель + срез 12-33
    /// wildcard — D-64 п.1, решение владельца 30.12): точный ключ →
    /// `*.`-паттерн (поддомены, вершина НЕ входит) → `+.`/`.`-паттерн
    /// (вершина+поддомены). Приоритет классов — паритет
    /// трие-поиска эталона (domain.go:134-172: static > wildcard >
    /// dot-wildcard); внутри класса — самый длинный суффикс, при
    /// равенстве — лексикографически меньший ключ (детерминизм
    /// D-54: HashMap-порядок не используется).
    fn hosts_lookup(&self, name: &str) -> Option<&HostValue> {
        if let Some(value) = self.hosts.get(name) {
            return Some(value);
        }
        let mut best: Option<(u8, usize, &str, &HostValue)> = None;
        for (key, value) in &self.hosts {
            let (rank, suffix) = if let Some(suffix) = key.strip_prefix("*.") {
                (1u8, suffix)
            } else if let Some(suffix) = key.strip_prefix("+.").or_else(|| key.strip_prefix('.')) {
                (2u8, suffix)
            } else {
                continue;
            };
            let dot_suffix = format!(".{suffix}");
            let matched = if rank == 1 {
                // `*.s` — поддомены s (вершина НЕ входит).
                name.len() > suffix.len() + 1 && name.ends_with(&dot_suffix)
            } else {
                name == suffix || name.ends_with(&dot_suffix)
            };
            if !matched {
                continue;
            }
            let better = match best {
                Some((best_rank, best_len, best_key, _)) => {
                    // Class priority first (static > wildcard >
                    // dot-wildcard); INSIDE a class the reference
                    // trie prefers the deeper exact-label path —
                    // the LONGEST suffix wins (domain.go:154-172:
                    // the exact-child branch is tried before the
                    // wildcard one, so a more specific pattern
                    // matches first); tie — the lexicographically
                    // smaller key (determinism D-54). HOTFIX: the
                    // former `(rank, len, key) <` tuple minimum
                    // picked the SHORTEST suffix — contradicting
                    // the committed parity test.
                    rank < best_rank
                        || (rank == best_rank
                            && (suffix.len() > best_len
                                || (suffix.len() == best_len && key.as_str() < best_key)))
                }
                None => true,
            };
            if better {
                best = Some((rank, suffix.len(), key.as_str(), value));
            }
        }
        best.map(|(_, _, _, value)| value)
    }

    /// Build the Fake-IP front engine from this policy (stage 7
    /// remainder wiring): `None` unless enhanced-mode is fake-ip. Range
    /// comes from `dns.fake-ip-range` (reference default applied at
    /// parse), filters from `dns.fake-ip-filter`. The reference
    /// `fake-ip-ttl` stamps synthetic answers (orchestrator side), not
    /// the mapping expiry, so the engine keeps its default mapping TTL.
    pub fn fake_ip_engine(&self) -> Result<Option<crate::fakeip::FakeIpEngine>, PolicyError> {
        if self.enhanced_mode != DnsMode::FakeIp {
            return Ok(None);
        }
        crate::fakeip::FakeIpEngine::new(&self.fake_ip_range, &self.fake_ip_filter, None)
            .map(Some)
            .map_err(PolicyError::BadFakeIpRange)
    }
}

/// Ordered resolution plan for one name.
#[derive(Clone, Debug)]
pub enum ResolutionPlan {
    /// Static hosts answer — ALL IPs of the entry (срез 12-32; the
    /// reference middleware answers with every IP of the query
    /// family, `dns/middleware.go` handleIPs).
    Hosts(Vec<IpAddr>),
    /// Hosts domain→domain mapping (срез 12-32): the target name
    /// resolves through the policy layers again; the CNAME-style
    /// unwinding lives in the policy holder (the orchestrator alone
    /// holds no policy — it refuses this variant).
    HostsDomain(String),
    /// Endpoint chain, optional fallback chain, fallback policy
    /// (AUD-T2-05 — паритет `ipExchange` @ resolver.go:299-343:
    /// [`FallbackPolicy`]).
    Chain(Vec<ResolverEndpoint>, Vec<ResolverEndpoint>, FallbackPolicy),
}

/// Convenience for tests: parse a well-known localhost literal.
pub fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_owner_nameserver_shape() {
        // Owner prod: `https://dns.sweetyyoba.com/dns-query#🇷🇺 ...`
        let e = parse_endpoint("https://dns.sweetyyoba.com/dns-query#\u{1F1F7}\u{1F1FA} RU")
            .expect("parse");
        assert_eq!(e.kind, EndpointKind::Doh);
        assert_eq!(e.host, "dns.sweetyyoba.com");
        // Reference parity: hostWithDefaultPort materialises the scheme
        // default port explicitly (443 for https).
        assert_eq!(e.port, Some(443));
        assert!(e.group.is_some());
    }

    #[test]
    fn parse_plain_and_dot() {
        let p = parse_endpoint("1.1.1.1").expect("plain");
        assert_eq!(p.kind, EndpointKind::Plain);
        let d = parse_endpoint("tls://8.8.8.8").expect("dot");
        assert_eq!(d.kind, EndpointKind::Dot);
        assert_eq!(d.port, Some(853));
        let q = parse_endpoint("quic://8.8.8.8:853").expect("doq");
        assert_eq!(q.kind, EndpointKind::Doq);
        assert_eq!(q.port, Some(853));
    }

    #[test]
    fn doh_endpoint_keeps_the_explicit_path() {
        // AUD-T2-07 (паритет config.go:1244-1247 `clearURL{Path:
        // u.Path}`): `/one` и `/two` — РАЗНЫЕ эндпоинты; query в
        // путь НЕ входит (clearURL отбрасывает RawQuery — doh.go:218
        // ставит `dns=` сам).
        let one = parse_endpoint("https://dns.example/one").expect("one");
        let two = parse_endpoint("https://dns.example/two").expect("two");
        assert_eq!(one.path.as_deref(), Some("/one"));
        assert_eq!(two.path.as_deref(), Some("/two"));
        assert_ne!(one, two, "разные пути — разные эндпоинты");
        // Путь не задан — None (транспорт берёт DEFAULT_DOH_PATH).
        let plain = parse_endpoint("https://dns.example").expect("plain");
        assert_eq!(plain.path, None);
        // Query отсекается.
        let with_query = parse_endpoint("https://dns.example/one?name=x").expect("query");
        assert_eq!(with_query.path.as_deref(), Some("/one"));
        // http:// — та же семантика (DohPlain, порт 80).
        let http = parse_endpoint("http://dns.example/two").expect("http");
        assert_eq!(http.kind, EndpointKind::DohPlain);
        assert_eq!(http.path.as_deref(), Some("/two"));
        // Прочие виды пути НЕ несут (адрес эталона = host:port,
        // config.go:1230-1243).
        let dot = parse_endpoint("tls://dns.example/dot-path").expect("dot");
        assert_eq!(dot.path, None);
        let udp = parse_endpoint("udp://192.0.2.1:8853/ignored").expect("udp");
        assert_eq!(udp.path, None);
    }

    #[test]
    fn explicit_port_rides_the_endpoint() {
        // AUD-T2-07: явный порт сохраняется на разборе
        // (`udp://192.0.2.1:8853#DIRECT` — порт 8853, НЕ дефолт
        // вида; паритет `hostWithDefaultPort(u.Host, …)`,
        // config.go:1230-1243 — явный порт выживает).
        let ep = parse_endpoint("udp://192.0.2.1:8853#DIRECT").expect("udp");
        assert_eq!(ep.port, Some(8853));
        assert_eq!(ep.group.as_deref(), Some("DIRECT"));
        let tcp = parse_endpoint("tcp://192.0.2.1:8853").expect("tcp");
        assert_eq!(tcp.port, Some(8853));
        let dot = parse_endpoint("tls://1.1.1.1:8853").expect("dot");
        assert_eq!(dot.port, Some(8853));
        let doh = parse_endpoint("https://dns.example:8443/one").expect("doh");
        assert_eq!(doh.port, Some(8443));
        assert_eq!(doh.path.as_deref(), Some("/one"));
    }

    #[test]
    fn bad_endpoint_fail_closed() {
        assert!(matches!(
            parse_endpoint("ftp://x"),
            Err(PolicyError::BadEndpoint(_))
        ));
        // ts/et schemes: outside the Aeris parity contract.
        assert!(matches!(
            parse_endpoint("ts://mesh-node"),
            Err(PolicyError::BadEndpoint(_))
        ));
        assert!(matches!(
            parse_endpoint("et://overlay"),
            Err(PolicyError::BadEndpoint(_))
        ));
    }

    #[test]
    fn parse_system_schemes() {
        // Bare `system`, `system://`, and the legacy `dhcp://system`
        // alias all map to the system resolver (mihomo parseNameServer).
        for raw in ["system", "system://", "dhcp://system"] {
            let e = parse_endpoint(raw).expect(raw);
            assert_eq!(e.kind, EndpointKind::System, "for {raw}");
        }
    }

    #[test]
    fn parse_dhcp_iface() {
        let e = parse_endpoint("dhcp://Ethernet").expect("dhcp");
        assert_eq!(e.kind, EndpointKind::Dhcp("Ethernet".to_owned()));
        // Raw suffix semantics: spaces preserved as-is (mihomo takes
        // the suffix, not the parsed URL host).
        let e2 = parse_endpoint("dhcp://Wi-Fi 2").expect("dhcp2");
        assert_eq!(e2.kind, EndpointKind::Dhcp("Wi-Fi 2".to_owned()));
        // Empty iface fails closed.
        assert!(matches!(
            parse_endpoint("dhcp://"),
            Err(PolicyError::BadEndpoint(_))
        ));
    }

    #[test]
    fn parse_rcode_values() {
        let cases = [
            ("rcode://success", 0u8),
            ("rcode://format_error", 1),
            ("rcode://server_failure", 2),
            ("rcode://name_error", 3),
            ("rcode://not_implemented", 4),
            ("rcode://refused", 5),
        ];
        for (raw, code) in cases {
            let e = parse_endpoint(raw).expect(raw);
            assert_eq!(e.kind, EndpointKind::Rcode(code), "for {raw}");
        }
        // Unsupported value fails closed (mihomo panics; we type the error).
        assert!(matches!(
            parse_endpoint("rcode://bogus"),
            Err(PolicyError::BadEndpoint(_))
        ));
    }

    #[test]
    fn parse_udp_tcp_schemes() {
        // Bare IP keeps the implicit udp:// default port 53.
        let p = parse_endpoint("1.1.1.1").expect("plain");
        assert_eq!(p.kind, EndpointKind::Plain);
        assert_eq!(p.port, Some(53));
        // Explicit udp:// with custom port.
        let u = parse_endpoint("udp://9.9.9.9:5353").expect("udp");
        assert_eq!(u.kind, EndpointKind::Plain);
        assert_eq!(u.port, Some(5353));
        // tcp:// — no UDP fallback semantics.
        let t = parse_endpoint("tcp://9.9.9.9").expect("tcp");
        assert_eq!(t.kind, EndpointKind::Tcp);
        assert_eq!(t.port, Some(53));
        // Bracketed IPv6 literal (stored unbracketed for std parsing).
        let v6 = parse_endpoint("udp://[::1]:5353").expect("v6");
        assert_eq!(v6.kind, EndpointKind::Plain);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, Some(5353));
        // Named hosts fail closed (documented deviation: reference
        // resolves them through its internal dialer chain).
        assert!(matches!(
            parse_endpoint("udp://dns.google"),
            Err(PolicyError::BadEndpoint(_))
        ));
        assert!(matches!(
            parse_endpoint("tcp://dns.google"),
            Err(PolicyError::BadEndpoint(_))
        ));
    }

    #[test]
    fn parse_http_doh_plaintext() {
        let e = parse_endpoint("http://dns.example/dns-query").expect("http doh");
        assert_eq!(e.kind, EndpointKind::DohPlain);
        assert_eq!(e.port, Some(80));
        let e2 = parse_endpoint("http://127.0.0.1:8053/dns-query").expect("http doh port");
        assert_eq!(e2.port, Some(8053));
    }

    #[test]
    fn enhanced_mode_and_defaults() {
        // Empty mode = reference default redir-host.
        let p = DnsPolicy::from_config(&RawDnsConfig::default()).expect("default");
        assert_eq!(p.enhanced_mode, DnsMode::RedirHost);
        assert_eq!(p.fake_ip_range, DEFAULT_FAKE_IP_RANGE);
        assert_eq!(p.fake_ip_ttl, 1);
        assert!(p.use_hosts && p.use_system_hosts);
        // Case-insensitive enum (mihomo UnmarshalText lowercases).
        let p2 = DnsPolicy::from_config(&RawDnsConfig {
            enhanced_mode: "FAKE-IP".to_owned(),
            ..Default::default()
        })
        .expect("fake-ip");
        assert_eq!(p2.enhanced_mode, DnsMode::FakeIp);
        // Unknown mode fails closed.
        assert!(matches!(
            DnsPolicy::from_config(&RawDnsConfig {
                enhanced_mode: "hybrid".to_owned(),
                ..Default::default()
            }),
            Err(PolicyError::BadEnhancedMode(_))
        ));
        // Bad fake-ip-range fails closed (non-IPv4 prefix).
        assert!(matches!(
            DnsPolicy::from_config(&RawDnsConfig {
                fake_ip_range: "2001:db8::/64".to_owned(),
                ..Default::default()
            }),
            Err(PolicyError::BadFakeIpRange(_))
        ));
        // TTL below the reference minimum clamps up to 1.
        let p3 = DnsPolicy::from_config(&RawDnsConfig {
            fake_ip_ttl: 0,
            ..Default::default()
        })
        .expect("ttl clamp");
        assert_eq!(p3.fake_ip_ttl, 1);
    }

    #[test]
    fn nameserver_dedup_first_wins() {
        // Mihomo skips duplicate nameserver entries; order preserved.
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec![
                "1.1.1.1".to_string(),
                "1.1.1.1".to_string(),
                "udp://1.1.1.1:53".to_string(),
                "9.9.9.9".to_string(),
            ],
            ..Default::default()
        })
        .expect("dedup");
        assert_eq!(p.nameserver.len(), 2);
        assert_eq!(p.nameserver[0].host, "1.1.1.1");
        assert_eq!(p.nameserver[1].host, "9.9.9.9");
    }

    // --- D13 fragment grammar (срез 12-38; parity config.go:1215-1226) --

    #[test]
    fn fragment_grammar_bare_tokens_last_wins() {
        // `#RU` → group RU.
        let e = parse_endpoint("1.1.1.1#RU").expect("plain");
        assert_eq!(e.group.as_deref(), Some("RU"));
        // `#A&B` → the LAST bare token wins (Go string semantics).
        let e = parse_endpoint("1.1.1.1#A&B").expect("plain");
        assert_eq!(e.group.as_deref(), Some("B"));
        // `#A&` → empty trailing token RESETS the name (edge case).
        let e = parse_endpoint("1.1.1.1#A&").expect("plain");
        assert_eq!(e.group, None);
        // `#&A` → leading empty token, then A wins.
        let e = parse_endpoint("1.1.1.1#&A").expect("plain");
        assert_eq!(e.group.as_deref(), Some("A"));
    }

    #[test]
    fn fragment_grammar_kv_params() {
        // `k=v` tokens ride as params; SplitN(s, "=", 2) parity:
        // `a=b=c` → key `a`, value `b=c`; last value per key wins.
        let e =
            parse_endpoint("https://dns.example/dns-query#RU&ip=1.2.3.4&ip=5.6.7.8").expect("doh");
        assert_eq!(e.group.as_deref(), Some("RU"));
        assert_eq!(e.params.get("ip").map(String::as_str), Some("5.6.7.8"));
        let e = parse_endpoint("https://dns.example/dns-query#a=b=c").expect("doh");
        assert_eq!(e.params.get("a").map(String::as_str), Some("b=c"));
        assert_eq!(e.group, None);
    }

    #[test]
    fn fragment_grammar_empty_fragment_is_no_group() {
        // A bare `#` (or an empty fragment) reads as no group.
        let e = parse_endpoint("1.1.1.1#").expect("plain");
        assert_eq!(e.group, None);
        assert!(e.params.is_empty());
    }

    #[test]
    fn respect_rules_sentinel_baked_at_parse() {
        // config.go:1441-1451: nameserver/fallback/policy lists ride
        // the sentinel when respect-rules is on and no name rides.
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            fallback: vec!["8.8.8.8".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        assert_eq!(
            p.nameserver[0].group.as_deref(),
            Some(RESPECT_RULES_SENTINEL)
        );
        assert_eq!(p.fallback[0].group.as_deref(), Some(RESPECT_RULES_SENTINEL));
        // An EXPLICIT `#Группа` name wins over the sentinel.
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1#EU".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        assert_eq!(p.nameserver[0].group.as_deref(), Some("EU"));
        // Respect-rules OFF → no sentinel (plain direct dial).
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            ..Default::default()
        })
        .expect("policy");
        assert_eq!(p.nameserver[0].group, None);
        // The edge case: `#A&` resets the name → the sentinel still
        // applies (the reference reads an empty group as "no name").
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1#A&".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        assert_eq!(
            p.nameserver[0].group.as_deref(),
            Some(RESPECT_RULES_SENTINEL)
        );
    }

    #[test]
    fn direct_nameserver_never_rides_sentinel() {
        // config.go:1453-1464: direct/proxy lists pass `false` —
        // respect-rules does not bake the sentinel there.
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            direct_nameserver: vec!["9.9.9.9".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        // nameserver rides the sentinel; direct_nameserver does not.
        assert_eq!(
            p.nameserver[0].group.as_deref(),
            Some(RESPECT_RULES_SENTINEL)
        );
        assert_eq!(p.direct_nameserver[0].group, None);
    }

    #[test]
    fn dedup_compares_params() {
        // resolver.go:438: NameServer.Equal compares Params — entries
        // differing only in params are NOT duplicates.
        let p = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec![
                "https://dns.example/dns-query#ip=1.1.1.1".to_string(),
                "https://dns.example/dns-query#ip=2.2.2.2".to_string(),
                "https://dns.example/dns-query#ip=1.1.1.1".to_string(),
            ],
            ..Default::default()
        })
        .expect("policy");
        assert_eq!(p.nameserver.len(), 2);
        assert_eq!(
            p.nameserver[0].params.get("ip").map(String::as_str),
            Some("1.1.1.1")
        );
        assert_eq!(
            p.nameserver[1].params.get("ip").map(String::as_str),
            Some("2.2.2.2")
        );
    }

    #[test]
    fn use_hosts_gate_disabled() {
        let mut hosts = HashMap::new();
        hosts.insert("static.test".to_string(), HostValue::Ips(vec![loopback()]));
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            use_hosts: false,
            nameserver: vec!["1.1.1.1".to_string()],
            ..Default::default()
        })
        .expect("policy");
        // use-hosts off → hosts layer skipped, chain used instead.
        match policy.chain_for("static.test", Qtype::A) {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "1.1.1.1");
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    #[test]
    fn policy_longest_suffix_match() {
        let mut hosts = HashMap::new();
        hosts.insert("a.example".to_string(), HostValue::Ips(vec![loopback()]));
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            policy_pairs: vec![
                ("example".to_string(), vec!["1.1.1.1".to_string()]),
                ("a.example".to_string(), vec!["8.8.8.8".to_string()]),
            ],
            hosts,
            respect_rules: true,
            ..Default::default()
        })
        .expect("policy");
        // Longest match wins for a.example.
        match policy.chain_for("a.example", Qtype::A) {
            ResolutionPlan::Hosts(_) => {} // hosts layer first
            other => panic!("hosts should win: {other:?}"),
        }
        // b.example → longest rule "example" chain.
        match policy.chain_for("b.example", Qtype::A) {
            ResolutionPlan::Chain(eps, _, _) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(eps[0].host, "1.1.1.1");
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    /// M-15а (срез 14): паритет форм паттерна с трие @
    /// component/trie/domain_test.go — `*.x` поддомены ОДНОЙ метки без
    /// вершины (:55/:63), `.x` поддомены любой глубины без вершины
    /// (:88), `+.x` вершина + поддомены (:98). Голый ключ сохраняет
    /// суффиксную семантику Aeris (вершина + поддомены) — дивергенция
    /// вне объёма D-66 п.4, вынесена владельцу как TBD.
    #[test]
    fn policy_kind_match_shapes() {
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            policy_pairs: vec![
                ("*.wild.example".to_string(), vec!["8.8.8.8".to_string()]),
                (".dot.example".to_string(), vec!["8.8.4.4".to_string()]),
                ("+.plus.example".to_string(), vec!["9.9.9.9".to_string()]),
                ("plain.example".to_string(), vec!["9.9.9.9".to_string()]),
            ],
            ..Default::default()
        })
        .expect("policy");

        fn chain_host(policy: &DnsPolicy, name: &str) -> String {
            match policy.chain_for(name, Qtype::A) {
                ResolutionPlan::Chain(eps, _, _) => {
                    assert_eq!(eps.len(), 1, "{name}");
                    eps[0].host.clone()
                }
                other => panic!("{name}: expected chain: {other:?}"),
            }
        }

        // `*.x` — поддомены ОДНОЙ метки; вершина и глубокие поддомены мимо.
        assert_eq!(chain_host(&policy, "foo.wild.example"), "8.8.8.8");
        assert_eq!(chain_host(&policy, "wild.example"), "1.1.1.1");
        assert_eq!(chain_host(&policy, "foo.bar.wild.example"), "1.1.1.1");
        // `.x` — поддомены любой глубины; вершина мимо.
        assert_eq!(chain_host(&policy, "foo.dot.example"), "8.8.4.4");
        assert_eq!(chain_host(&policy, "a.b.dot.example"), "8.8.4.4");
        assert_eq!(chain_host(&policy, "dot.example"), "1.1.1.1");
        // `+.x` — вершина + поддомены любой глубины.
        assert_eq!(chain_host(&policy, "plus.example"), "9.9.9.9");
        assert_eq!(chain_host(&policy, "a.b.plus.example"), "9.9.9.9");
        // Голый ключ — вершина + поддомены (семантика Aeris сохранена).
        assert_eq!(chain_host(&policy, "plain.example"), "9.9.9.9");
        assert_eq!(chain_host(&policy, "x.plain.example"), "9.9.9.9");
    }

    /// Owner prod config shape (23.12): nameserver with #Группа suffix,
    /// cloudflare fallback, bootstrap 1.1.1.1/8.8.8.8, respect-rules on.
    #[test]
    fn owner_config_shape_full() {
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec![
                "https://dns.sweetyyoba.com/dns-query#\u{1F1F7}\u{1F1FA} RU".to_string(),
            ],
            fallback: vec!["https://cloudflare-dns.com/dns-query#\u{1F1FA}\u{1F1F8}".to_string()],
            default_nameserver: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            respect_rules: true,
            ..Default::default()
        })
        .expect("owner config must parse");
        assert_eq!(policy.nameserver.len(), 1);
        assert_eq!(policy.nameserver[0].kind, EndpointKind::Doh);
        assert_eq!(policy.fallback.len(), 1);
        assert_eq!(policy.bootstrap, vec!["1.1.1.1", "8.8.8.8"]);
        assert!(policy.respect_rules);
        // Chain for an unrouted name: nameserver first, fallback
        // политика — проверка IP ответа (AUD-T2-05: пустой фильтр —
        // действует только правило «ноль IP»).
        match policy.chain_for("www.youtube.com", Qtype::A) {
            ResolutionPlan::Chain(eps, fb, policy) => {
                assert_eq!(eps.len(), 1);
                assert_eq!(fb.len(), 1);
                assert!(
                    matches!(policy, FallbackPolicy::OnFailureOrIpMatch(ref f) if f.is_empty()),
                    "empty filter → OnFailureOrIpMatch (ноль-IP правило)"
                );
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    // ===== AUD-T2-05: fallback-политика (паритет resolver.go:279-343) =====

    #[test]
    fn policy_match_gets_no_fallback() {
        // Паритет ipExchange:300-303: ответ правила НЕ
        // дополняется глобальным фолбэком.
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            fallback: vec!["8.8.8.8".to_string()],
            policy_pairs: vec![("svc.example".to_string(), vec!["9.9.9.9".to_string()])],
            ..Default::default()
        })
        .expect("policy");
        match policy.chain_for("a.svc.example", Qtype::A) {
            ResolutionPlan::Chain(eps, fb, policy) => {
                assert_eq!(eps.len(), 1, "правило");
                assert_eq!(eps[0].host, "9.9.9.9");
                assert!(fb.is_empty(), "policy-совпадение — БЕЗ фолбэка");
                assert!(matches!(policy, FallbackPolicy::Never));
            }
            other => panic!("expected chain: {other:?}"),
        }
        // Промах правила — обычная цепь + фолбэк-политика.
        match policy.chain_for("other.example", Qtype::A) {
            ResolutionPlan::Chain(eps, fb, policy) => {
                assert_eq!(eps[0].host, "1.1.1.1");
                assert_eq!(fb[0].host, "8.8.8.8");
                assert!(matches!(policy, FallbackPolicy::OnFailureOrIpMatch(_)));
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    #[test]
    fn domain_filter_routes_the_name_to_fallback_only() {
        // Паритет shouldOnlyQueryFallback (resolver.go:279-297):
        // непустой доменный фильтр + непустой фолбэк + совпадение →
        // ТОЛЬКО фолбэк (основная цепь пуста). Фильтр БОЛЬШЕ НЕ
        // отключает фолбэк (инверт-стаб отменён — AUD-T2-05).
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            fallback: vec!["8.8.8.8".to_string()],
            fallback_filter: FallbackFilter {
                domain: vec!["+.service.example".to_string()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("policy");
        // Совпадение (+.форма — вершина + поддомены).
        for name in ["service.example", "deep.service.example"] {
            match policy.chain_for(name, Qtype::A) {
                ResolutionPlan::Chain(eps, fb, _) => {
                    assert!(eps.is_empty(), "{name}: основная цепь пуста");
                    assert_eq!(fb[0].host, "8.8.8.8", "{name}: только фолбэк");
                }
                other => panic!("{name}: expected chain: {other:?}"),
            }
        }
        // Промах — обычная цепь (фильтр НЕ гасит фолбэк и НЕ
        // перенаправляет нематчившиеся имена).
        match policy.chain_for("other.com", Qtype::A) {
            ResolutionPlan::Chain(eps, fb, _) => {
                assert_eq!(eps[0].host, "1.1.1.1");
                assert_eq!(fb[0].host, "8.8.8.8");
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    #[test]
    fn domain_filter_without_fallback_is_inert() {
        // Паритет shouldOnlyQueryFallback:280 — `r.fallback == nil` →
        // фильтр НЕ перенаправляет (фолбэк-цепи нет — совпадение
        // ничего не меняет).
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            nameserver: vec!["1.1.1.1".to_string()],
            fallback_filter: FallbackFilter {
                domain: vec!["+.service.example".to_string()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("policy");
        match policy.chain_for("service.example", Qtype::A) {
            ResolutionPlan::Chain(eps, fb, _) => {
                assert_eq!(
                    eps[0].host, "1.1.1.1",
                    "основная цепь — БЕЗ перенаправления"
                );
                assert!(fb.is_empty());
            }
            other => panic!("expected chain: {other:?}"),
        }
    }

    #[test]
    fn ipcidr_entries_are_validated_fail_closed() {
        // Паритет конфиг-отказа (config.go:1585-1588): голая
        // IP-литерала БЕЗ префикса, не-цифровой префикс, выход за
        // диапазон — ОТКАЗ разбора (тихих пропусков нет).
        for bad in [
            "192.0.2.17".to_string(),       // голая литерала (без /24)
            "192.0.2.17/33".to_string(),    // вне диапазона V4
            "192.0.2.17/xx".to_string(),    // не-цифровой префикс
            "192.0.2.17/".to_string(),      // пустой префикс
            "2001:db8::17/129".to_string(), // вне диапазона V6
            "nonsense".to_string(),         // не IP
        ] {
            let err = DnsPolicy::from_config(&RawDnsConfig {
                fallback_filter: FallbackFilter {
                    ipcidr: vec![bad.clone()],
                    ..Default::default()
                },
                ..Default::default()
            })
            .expect_err("fail-closed");
            assert!(
                matches!(&err, PolicyError::BadIpCidr(e) if e == &bad),
                "{bad}: {err:?}"
            );
        }
        // Валидная пара V4/V6 (фикстура fallback-filter.yaml) — ОК.
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            fallback_filter: FallbackFilter {
                ipcidr: vec!["192.0.2.17/24".to_string(), "2001:db8::17/48".to_string()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("valid cidrs");
        assert!(!policy.fallback_ip.is_empty());
        assert!(
            policy
                .fallback_ip
                .contains("192.0.2.99".parse().expect("ip"))
        );
        assert!(
            policy
                .fallback_ip
                .contains("2001:db8::99".parse().expect("ip"))
        );
        assert!(
            !policy
                .fallback_ip
                .contains("192.0.3.1".parse().expect("ip"))
        );
        // Семейства РАЗНЫЕ — совпадения нет (строгая дисциплина).
        assert!(
            !policy
                .fallback_ip
                .contains("::ffff:192.0.2.5".parse().expect("ip"))
        );
    }

    #[test]
    fn empty_ipcidr_matcher_contains_nothing() {
        // Паритет IpCidrSet::IsEmpty (ipcidr_set.go:51-53): пустой
        // фильтр — false для любого адреса.
        let matcher = FallbackIpMatcher::parse(&[]).expect("empty");
        assert!(matcher.is_empty());
        assert!(!matcher.contains("192.0.2.1".parse().expect("ip")));
        // /0 — весь диапазон семейства.
        let matcher = FallbackIpMatcher::parse(&["0.0.0.0/0".to_string()]).expect("parse");
        assert!(matcher.contains("8.8.8.8".parse().expect("ip")));
        assert!(!matcher.contains("2001:db8::1".parse().expect("ip")));
    }

    #[test]
    fn hosts_hit_first() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "static.test".to_string(),
            HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
        );
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            ..Default::default()
        })
        .expect("policy");
        assert!(matches!(
            policy.chain_for("STATIC.test", Qtype::A),
            ResolutionPlan::Hosts(ref ips) if ips == &vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
        ));
    }

    // ===== hosts паритет (срез 12-32) =====

    #[test]
    fn hosts_multi_ip_plan_carries_the_whole_list() {
        // The reference keeps ALL IPs of the entry and the middleware
        // answers with every IP of the query family — the plan carries
        // the whole list (no «первый побеждает» loss).
        let mut hosts = HashMap::new();
        hosts.insert(
            "multi.test".to_string(),
            HostValue::Ips(vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            ]),
        );
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            ..Default::default()
        })
        .expect("policy");
        match policy.chain_for("multi.test", Qtype::A) {
            ResolutionPlan::Hosts(ips) => assert_eq!(ips.len(), 2),
            other => panic!("expected hosts plan: {other:?}"),
        }
    }

    #[test]
    fn hosts_domain_mapping_plan() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "alias.test".to_string(),
            HostValue::Domain("target.test".to_owned()),
        );
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            ..Default::default()
        })
        .expect("policy");
        assert!(matches!(
            policy.chain_for("alias.test", Qtype::A),
            ResolutionPlan::HostsDomain(ref target) if target == "target.test"
        ));
    }

    // ===== AUD-T2-25: qtype-гейт hosts-слоя (паритет isIPRequest) =====

    #[test]
    fn hosts_qtype_gate_passes_non_ip_requests_to_the_chain() {
        // AUD-T2-25 (паритет isIPRequest — middleware.go:28-30 +
        // util.go:112-114): IP-запись отвечает A/AAAA; CNAME и
        // прочие qtype уходят в цепь (эталон `next`); доменная
        // запись участвует в A/AAAA/CNAME, прочие qtype hosts не
        // консультуют вовсе.
        let mut hosts = HashMap::new();
        hosts.insert("static.test".to_string(), v4(192, 0, 2, 42));
        hosts.insert(
            "alias.test".to_string(),
            HostValue::Domain("target.test".to_owned()),
        );
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            nameserver: vec!["1.1.1.1".to_string()],
            ..Default::default()
        })
        .expect("policy");
        // IP-запись + A/AAAA — hosts.
        assert!(matches!(
            policy.chain_for("static.test", Qtype::A),
            ResolutionPlan::Hosts(_)
        ));
        assert!(matches!(
            policy.chain_for("static.test", Qtype::Aaaa),
            ResolutionPlan::Hosts(_)
        ));
        // IP-запись + CNAME — цепь (эталон: Search(..., true) →
        // !ok при !IsDomain → next — middleware.go:39-53).
        assert!(matches!(
            policy.chain_for("static.test", Qtype::Cname),
            ResolutionPlan::Chain(..)
        ));
        // IP-запись + HTTPS (аудиторская форма T2-25) — цепь, НЕ hosts.
        assert!(matches!(
            policy.chain_for("static.test", Qtype::Https),
            ResolutionPlan::Chain(..)
        ));
        // Доменная запись + A/CNAME — HostsDomain (размотка).
        assert!(matches!(
            policy.chain_for("alias.test", Qtype::A),
            ResolutionPlan::HostsDomain(_)
        ));
        assert!(matches!(
            policy.chain_for("alias.test", Qtype::Cname),
            ResolutionPlan::HostsDomain(_)
        ));
        // Доменная запись + HTTPS — hosts НЕ консультуется.
        assert!(matches!(
            policy.chain_for("alias.test", Qtype::Https),
            ResolutionPlan::Chain(..)
        ));
    }

    // ===== hosts wildcard (D-64 п.1, решение владельца 30.12) =====

    fn v4(o1: u8, o2: u8, o3: u8, o4: u8) -> HostValue {
        HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(o1, o2, o3, o4))])
    }

    #[test]
    fn hosts_wildcard_lookup_parity() {
        // Приоритет классов — паритет трие-поиска эталона
        // (domain.go:134-172): статика > `*` > `.`/`+`.
        let mut hosts = HashMap::new();
        hosts.insert("exact.test".to_string(), v4(127, 0, 0, 1));
        hosts.insert("*.wild.test".to_string(), v4(10, 0, 0, 1));
        hosts.insert("*.sub.wild.test".to_string(), v4(10, 0, 0, 4));
        hosts.insert("+.dotwild.test".to_string(), v4(10, 0, 0, 2));
        hosts.insert(".plainwild.test".to_string(), v4(10, 0, 0, 3));
        hosts.insert("*.both.test".to_string(), v4(10, 0, 0, 5));
        hosts.insert("+.both.test".to_string(), v4(10, 0, 0, 6));
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts: hosts.clone(),
            nameserver: vec!["1.1.1.1".to_string()],
            ..Default::default()
        })
        .expect("policy");
        let hit = |name: &str| match policy.chain_for(name, Qtype::A) {
            ResolutionPlan::Hosts(ips) => ips[0],
            other => panic!("expected a hosts answer for {name}: {other:?}"),
        };
        // Статика приоритетна.
        assert_eq!(hit("exact.test"), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        // `*.s` — вершина НЕ входит (уходит в цепь).
        assert!(matches!(
            policy.chain_for("wild.test", Qtype::A),
            ResolutionPlan::Chain(..)
        ));
        // `*.s` — поддомены; самый длинный суффикс внутри класса.
        assert_eq!(hit("a.wild.test"), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            hit("x.sub.wild.test"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))
        );
        assert_eq!(
            hit("y.wild.test"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "короткий суффикс — для НЕ-поддомена длинного паттерна"
        );
        // `+.s`/`.s` — вершина+поддомены.
        assert_eq!(hit("dotwild.test"), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(
            hit("z.dotwild.test"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
        assert_eq!(
            hit("plainwild.test"),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))
        );
        // `*` приоритетнее `.`/`+` при общем матче.
        assert_eq!(hit("a.both.test"), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        // Тай-брейк `+.s` vs `.s` (один ранг, равный суффикс) —
        // детерминированный: лексикографически меньший ключ ('+' < '.').
        hosts.insert("+.tie.test".to_string(), v4(10, 1, 0, 1));
        hosts.insert(".tie.test".to_string(), v4(10, 1, 0, 2));
        let policy = DnsPolicy::from_config(&RawDnsConfig {
            hosts,
            nameserver: vec!["1.1.1.1".to_string()],
            ..Default::default()
        })
        .expect("policy");
        match policy.chain_for("tie.test", Qtype::A) {
            ResolutionPlan::Hosts(ips) => {
                assert_eq!(ips[0], IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)));
            }
            other => panic!("expected the deterministic tie-break: {other:?}"),
        }
    }
}
