//! Этап 12 (стадия 4, срез 12-16-i) — `sniffer_config`: СЕМАНТИЧЕСКИЙ
//! маппер секции `sniffer:` в тип-план рантайм-контура сниффера
//! (D-38-ссылка → PARITY §Sniffer + DNS-07; PROJECT-план 12-16 в
//! журнале этапа).
//!
//! # Shape
//!
//! - структурная форма секции ЗАКРЫТА в `aeris-config` (паритет
//!   pinned `RawSniffer`, 11-6); комментарий того слоя прямо отводит
//!   рантайм-применение в этап 12 («no runtime hub rides here») —
//!   этот модуль и есть семантический слой маппера (прецеденты
//!   `dns_config`/`ZapretSettings::from_document`);
//! - диагностика — ПУТЬ ПОЛЯ, НИКОГДА значение (запрет эха значения
//!   — дисциплина `ZapretError::Config`);
//! - грамматика элементов (списки протоколов, порты/диапазоны,
//!   доменные образцы, CIDR) — рантайм-семантика, отложенная
//!   структурным слоем (`aeris-config` lib.rs:789-794): исполняется
//!   здесь, fail-closed;
//! - `geoip:`/`rule-set:` формы адресных списков — ЧЕСТНЫЙ перенос
//!   с предупреждением (гео/правило-движков в Aeris нет — граница,
//!   НЕ скрытый no-op);
//! - `override-destination`/`force-dns-mapping`/`parse-pure-ip` —
//!   ИСПОЛНЯЮТСЯ (решение владельца D-65, 30.12): дефолты эталона
//!   TRUE (`config.go:592-601`); `parse-pure-ip` — инспектировать
//!   поток БЕЗ известного домена; `force-dns-mapping` — принудительно
//!   инспектировать DNS-отображённый поток (известный домен из
//!   хост-фида); `override-destination` — подмена назначения после
//!   сниффинга (домен правит маршрутизацией; адрес назначения гаснет
//!   из metadata — паритет `replaceDomain`; payload-нога едет к
//!   исходному пиру потока — граница задокументирована);
//! - серверный QUIC Initial (stateful DCID, D-46) — ОТЛОЖЕН до
//!   закрытия этапа 12 (решение владельца 30.12): скоуп сниффера —
//!   клиентский путь.
//!
//! # Интерпретации (внутренние, зафиксированы ДО кода)
//!
//! - выбор протоколов (D-65 п.2/п.3, паритет `parseSniffer`
//!   `config.go:1785-1841`): карта `sniff:` НЕПУСТА → протоколы =
//!   КЛЮЧИ карты (секционный `sniffing` не влияет); карта ПУСТА →
//!   протоколы = `sniffing`-список; ОБА пусты → НИЧЕГО не
//!   инспектируется («пусто = ничего», прежняя дом-семантика
//!   «пусто = всё» ОТМЕНЕНА — тихое расширение инспекции);
//! - портовые ветви ИСКЛЮЧИТЕЛЬНЫ (D-65 п.4): карта непуста →
//!   пер-протокольные `ports` (пусто = ВСЕ порты — паритет
//!   `Check`: пустые диапазоны → true), секционный
//!   `port-whitelist` ИГНОРИРУЕТСЯ; карта пуста → легаси-ветвь:
//!   секционный `port-whitelist` (пусто = все порты);
//! - доменные образцы: точное имя, `*.domain` (поддомены, ВЕРШИНА
//!   НЕ входит), `+.domain` (вершина + поддомены) — грамматика
//!   DOMAIN-SUFFIX эталона; проверка символов домена — минимальная
//!   (непустой остаток), глубокая грамматика `parseDomain` — при
//!   потребности (консервативный отказ недопустим: фикстура
//!   FlClashX проходит);
//! - DNS-2 (срез 12-43d): пэйлоады-правила `geosite:`/`rule-set:` в
//!   `force-domain`/`skip-domain` — структурный CONFIG-ОТКАЗ
//!   (регистронезависимо). Граница-док: эталон консумирует эти
//!   формы через реестр правил (DNS-провайдеры/rule-set), а рантайм
//!   провайдеров в Aeris ещё НЕ развёрнут — полный консум
//!   запланирован после него; до тех пор тихий `Exact`-матчер
//!   («геosite:apple» как литеральное имя) — скрытая деградация,
//!   запрещена AGENTS §2;
//! - парные порты `N-M` с N>M — МЕНЯЮТСЯ местами, НЕ отказ
//!   (прецедент `aeris_tun::config::parse_unsigned_range` — паритет
//!   `utils.NewRange`);
//! - CIDR-адрес хранится КАК НАПИСАН (маскировка хост-битов — дело
//!   рантайм-проверки членства).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aeris_config::ConfigDocument;
use aeris_tun::TcpSessionKey;
use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// the error surface (путь поля — НИКОГДА значение)
// ---------------------------------------------------------------------------

/// The mapper error (fail-closed ON ITS OWN — прецедент
/// `ZapretError::Config`: структурный гейт проверил ФОРМУ, но
/// семантический маппер отказывает сам; диагностика — путь YAML-
/// поля, НИКОГДА значение элемента).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnifferError {
    /// The YAML field path (e.g. `sniffer.port-whitelist`).
    path: String,
}

impl SnifferError {
    fn config(path: &str) -> Self {
        Self {
            path: path.to_owned(),
        }
    }

    /// The YAML field path (статический словарь — значения NEVER).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for SnifferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the sniffer config: `{}`", self.path)
    }
}

impl std::error::Error for SnifferError {}

// ---------------------------------------------------------------------------
// the warnings (видимые решения маппера — AGENTS §2)
// ---------------------------------------------------------------------------

/// Mapper warning: visible decision about a known reference key
/// (прецедент `DnsWarning`: идентичность ключа — статический
/// словарь, НИКОГДА значение).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnifferWarning {
    /// An address-list entry rides a form Aeris cannot execute yet
    /// (`geoip:`/`rule-set:` — движка нет): честный перенос, НЕ
    /// скрытый пропуск.
    AddressFormDeferred {
        /// The field path (статический словарь).
        field: &'static str,
        /// The deferred form prefix (статический словарь: `geoip:`
        /// / `rule-set:`).
        form: &'static str,
    },
}

// ---------------------------------------------------------------------------
// the parsed surfaces
// ---------------------------------------------------------------------------

/// One domain pattern (паритет доменной грамматики DOMAIN-SUFFIX
/// эталона — модуль-док «Интерпретации»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    /// Точное имя (`www.example.org`).
    Exact(String),
    /// `*.example.org` — поддомены (вершина НЕ входит).
    StarSuffix(String),
    /// `+.example.org` — вершина + поддомены.
    PlusSuffix(String),
}

impl DomainPattern {
    /// The pattern from one list item; `field` — путь поля-источника
    /// для отказа (голый префикс / пустой остаток — fail-closed).
    ///
    /// DNS-2 (срез 12-43d): формы-пэйлоады правила (`geosite:`,
    /// `rule-set:`) ОТКАЗЫВАЮТСЯ структурно — эталон консумирует их
    /// через реестр правил (DNS-провайдеры/наборы), а реестр
    /// провайдеров в Aeris ещё НЕ развёрнут (полный консум — после
    /// рантайма провайдеров). Граница: до тех пор запись с таким
    /// пэйлоадом — CONFIG-отказ, НЕ тихий `Exact`-матчер (иначе
    /// `geosite:apple` ехал бы как литеральное имя «geosite:apple» —
    /// скрытая деградация, запрещена AGENTS §2).
    fn parse(item: &str, field: &'static str) -> Result<Self, SnifferError> {
        // Семантика регистронезависимого префикса — дисциплина P9
        // (strings.EqualFold-эквивалент в aeris-routing).
        let lowered = item.to_ascii_lowercase();
        if lowered.starts_with("geosite:") || lowered.starts_with("rule-set:") {
            return Err(SnifferError::config(field));
        }
        if let Some(rest) = item.strip_prefix('+') {
            let rest = rest.strip_prefix('.').unwrap_or(rest);
            if rest.is_empty() {
                return Err(SnifferError::config(field));
            }
            return Ok(Self::PlusSuffix(rest.to_owned()));
        }
        if let Some(rest) = item.strip_prefix('*') {
            let rest = rest.strip_prefix('.').unwrap_or(rest);
            if rest.is_empty() {
                return Err(SnifferError::config(field));
            }
            return Ok(Self::StarSuffix(rest.to_owned()));
        }
        Ok(Self::Exact(item.to_owned()))
    }

    /// Does the pattern match the domain (регистронезависимо —
    /// дисциплина рантайм-матчинга `aeris-routing::matcher`)?
    #[must_use]
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        match self {
            Self::Exact(name) => domain == name.to_ascii_lowercase(),
            Self::StarSuffix(suffix) => {
                let suffix = suffix.to_ascii_lowercase();
                domain.len() > suffix.len() + 1 && domain.ends_with(&format!(".{suffix}"))
            }
            Self::PlusSuffix(suffix) => {
                let suffix = suffix.to_ascii_lowercase();
                domain == suffix || domain.ends_with(&format!(".{suffix}"))
            }
        }
    }
}

/// One port or port range (`N` / `N-M`; парные N>M меняются —
/// модуль-док «Интерпретации»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// The inclusive start.
    pub start: u16,
    /// The inclusive end.
    pub end: u16,
}

impl PortRange {
    /// Does the port ride the range?
    #[must_use]
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

/// One address-list entry: CIDR-форма (исполняется) либо отложенная
/// форма (`geoip:`/`rule-set:` — честный перенос).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressFilter {
    /// An IP/prefix pair как написан (хост-биты НЕ маскируются —
    /// маскировка — дело рантайм-проверки членства).
    Cidr(IpAddr, u8),
    /// A deferred form (движка в Aeris нет — граница;
    /// [`SnifferWarning::AddressFormDeferred`] видна).
    Deferred {
        /// The form prefix (статический словарь: `geoip:` /
        /// `rule-set:`).
        form: &'static str,
    },
}

/// The pinned protocol set (паритет `constant/sniffer` `List` —
/// регистронезависимо; структурный слой уже отказал неизвестные
/// ключи `sniff:`-карты).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SnifferProtocol {
    /// TLS (SNI из ClientHello).
    Tls,
    /// HTTP/1.x (Host-заголовок).
    Http,
    /// QUIC (клиентский Initial — D-46-хвост отложен).
    Quic,
}

impl SnifferProtocol {
    /// The canonical spelling (статический словарь).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Quic => "quic",
        }
    }

    fn parse_ci(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("tls") {
            Some(Self::Tls)
        } else if name.eq_ignore_ascii_case("http") {
            Some(Self::Http)
        } else if name.eq_ignore_ascii_case("quic") {
            Some(Self::Quic)
        } else {
            None
        }
    }
}

/// One `sniff:` record (пер-протокольная конфигурация).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnifferProtocolConfig {
    /// Per-protocol port list (D-65 п.4: при НЕПУСТОЙ карте
    /// `sniff:` пусто = «ВСЕ порты» — паритет `Check`; секционный
    /// `port-whitelist` в этой ветви ИГНОРИРУЕТСЯ).
    pub ports: Vec<PortRange>,
    /// `None` — наследовать секционное значение (явный null —
    /// семантика эталона `*bool`); `Some` — записано.
    pub override_destination: Option<bool>,
}

/// The mapped `sniffer:` settings (тип-план рантайм-контура
/// 12-16-ii/iii; значения КАК НАПИСАНЫ + честные решения маппера).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnifferSettings {
    /// `enable` — мастер-гейт секции (дефолт false — Go zero value).
    pub enabled: bool,
    /// Секционный `sniffing`-список протоколов (КАК НАПИСАН,
    /// дедуплицирован); влияет ТОЛЬКО при пустой карте `sniff:`
    /// (D-65 п.2/п.3 — модуль-док «Интерпретации»).
    pub sniffing: Vec<SnifferProtocol>,
    /// Пер-протокольные записи `sniff:` (ключи нормализованы,
    /// порядок — канонический tls/http/quic).
    pub per_protocol: Vec<(SnifferProtocol, SnifferProtocolConfig)>,
    /// `force-domain` образцы (КАК НАПИСАНЫ, валидированы).
    pub force_domains: Vec<DomainPattern>,
    /// `skip-domain` образцы (КАК НАПИСАНЫ, валидированы).
    pub skip_domains: Vec<DomainPattern>,
    /// `port-whitelist` диапазоны (элементы — «N»/«N-M»; D-65 п.6:
    /// запятая внутри элемента — ОТКАЗ). Влияет ТОЛЬКО при пустой
    /// карте `sniff:` (D-65 п.4 — исключительные ветви).
    pub port_whitelist: Vec<PortRange>,
    /// `skip-src-address` записи (CIDR исполняются, формы — перенос).
    pub skip_src_addresses: Vec<AddressFilter>,
    /// `skip-dst-address` записи (idem).
    pub skip_dst_addresses: Vec<AddressFilter>,
    /// Секционный `override-destination` (D-65 п.5: дефолт эталона
    /// TRUE — `config.go:592-601`; пер-протокольная запись может
    /// переопределить).
    pub override_destination: bool,
    /// `force-dns-mapping` (D-65 п.5: дефолт TRUE — принудительный
    /// снифф DNS-отображённого потока).
    pub force_dns_mapping: bool,
    /// `parse-pure-ip` (D-65 п.5: дефолт TRUE — инспектировать
    /// поток без известного домена).
    pub parse_pure_ip: bool,
    /// Честные решения маппера (порядок детерминирован — секционное
    /// следование).
    pub warnings: Vec<SnifferWarning>,
}

impl Default for SnifferSettings {
    /// Дефолты — паритет `RawSniffer` эталона (`config.go:592-601`):
    /// `enable` ложен, три операционных поля — ИСТИННЫ (прежняя
    /// дом-семантика «все дефолты false» ОТМЕНЕНА решением D-65).
    fn default() -> Self {
        Self {
            enabled: false,
            sniffing: Vec::new(),
            per_protocol: Vec::new(),
            force_domains: Vec::new(),
            skip_domains: Vec::new(),
            port_whitelist: Vec::new(),
            skip_src_addresses: Vec::new(),
            skip_dst_addresses: Vec::new(),
            override_destination: true,
            force_dns_mapping: true,
            parse_pure_ip: true,
            warnings: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// the mapping helpers (дисциплина: путь поля — НИКОГДА значение)
// ---------------------------------------------------------------------------

/// Read one bool field (`field` — ключ поиска, `path` — путь отказа,
/// `default` — значение при отсутствии/явном null; неверный тип —
/// отказ: структурный слой уже отверг, семантический слой зеркалит —
/// прецедент `ZapretSettings::from_section`). Дефолты — паритет
/// `RawSniffer` эталона (`config.go:592-601`): `enable` — false,
/// операционные три — true (D-65 п.5).
fn bool_field(
    section: &Map<String, Value>,
    field: &str,
    path: &'static str,
    default: bool,
) -> Result<bool, SnifferError> {
    match section.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(SnifferError::config(path)),
    }
}

/// Read one string list (элементы — непустые после трима, значения
/// КАК ЕСТЬ; отсутствие/явный null — пусто — паритет
/// `string_members`). Null-ЭЛЕМЕНТ списка — пропуск (D-66 п.1, D4:
/// эталон бросает null-элементы — эксперимент `[null, "a"]` →
/// `["a"]`).
fn string_list(
    section: &Map<String, Value>,
    field: &str,
    path: &'static str,
) -> Result<Vec<String>, SnifferError> {
    let Some(value) = section.get(field).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(SnifferError::config(path));
    };
    let mut items = Vec::with_capacity(array.len());
    for item in array {
        if item.is_null() {
            continue;
        }
        let Some(text) = item.as_str().filter(|s| !s.trim().is_empty()) else {
            return Err(SnifferError::config(path));
        };
        items.push(text.to_owned());
    }
    Ok(items)
}

/// Read one PORT list — паритет ссылочного конвейера
/// `NewUnsignedRangesFromList` (эталон `common/utils/ranges.go`):
///
/// - ЛЮБОЙ скаляр строкифицируется (go-yaml v3 `[]string`): целое
///   `80` → "80" — находка пред-прогонного разбора реального
///   профиля FlClashX (30.12: прод печатает `- 80`, `- 8080-8880`);
///   дробное/bool — ОТКАЗ здесь (эталон строкифицирует, но разбор
///   порта из "80.5"/"true" не делает — итог тот же, путь тот же);
/// - пустая строка и явный null — ПРОПУСК (паритет
///   `newIntRangesFromList`: `s == ""` → `continue`; yaml null
///   декодируется в "" );
/// - пробельный элемент — отказ в `parse_port_spec` (дивергенция:
///   эталон даёт вырожденный `Range(0,0)`; Aeris — fail-closed);
/// - грамматика `N`/`N-M`/своп — в `parse_port_spec` (разделители
///   `,`/`-`; `*`/`/` в СПИСКОВОМ пути эталона НЕ поддерживаются —
///   сверено по `range.go`/`ranges.go`).
///
/// Дивергенции порт-списка (задокументированы, 30.12):
/// - элемент > 65535: эталон УСЕКАЕТ значение в u16 (ParseUint 64 →
///   cast), Aeris — отказ (fail-closed, D-35-постура);
/// - `N,M` внутри одного элемента: ОТКАЗ (D-65 п.6, решение
///   владельца 30.12 — паритет ссылочного спискового пути: запятая
///   → `/` подставляется ТОЛЬКО в строковом пути `newIntRanges`,
///   списочный путь каждый элемент гоняет через ОДИН `newIntRange`,
///   ranges.go:23-25/33-48); прежняя мягкость ОТМЕНЕНА;
/// - пробельный элемент: см. выше (вырожденный Range(0,0) против
///   отказа).
fn port_scalar_list(
    section: &Map<String, Value>,
    field: &str,
    path: &'static str,
) -> Result<Vec<String>, SnifferError> {
    let Some(value) = section.get(field).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(SnifferError::config(path));
    };
    let mut items = Vec::with_capacity(array.len());
    for item in array {
        let text = match item {
            Value::String(text) => text.clone(),
            Value::Number(number) => {
                // Только БЕЗНАКОВО-целые: дробное/отрицательное —
                // эталон строкифицирует ("80.5"/"-5"), но разбор
                // порта из них не делает (ParseUint) — зеркалим
                // отказ здесь (итог и путь те же).
                let Some(int) = number.as_u64() else {
                    return Err(SnifferError::config(path));
                };
                int.to_string()
            }
            Value::Null => continue,
            // Bool/массив/объект — грамматика порта невозможна
            // (эталон: строкификация "true" → отказ разбора).
            _ => return Err(SnifferError::config(path)),
        };
        if text.is_empty() {
            continue;
        }
        items.push(text);
    }
    Ok(items)
}

/// Parse one port-range element: `N` либо `N-M` (парные N>M —
/// МЕНЯЮТСЯ, прецедент `parse_unsigned_range`; максимум 65535;
/// `path` — путь поля-источника отказа). D-65 п.6 (решение
/// владельца 30.12): элемент — ОДИН диапазон; запятая внутри
/// элемента («80,443») — ОТКАЗ (паритет спискового пути эталона:
/// каждый элемент списка — один `newIntRange`; мягкость прежнего
/// сплита ОТМЕНЕНА).
fn parse_port_spec(spec: &str, path: &'static str) -> Result<Vec<PortRange>, SnifferError> {
    let endpoints: Vec<&str> = spec.split('-').collect();
    let (start_raw, end_raw) = match endpoints.as_slice() {
        [single] => (*single, *single),
        [start, end] => (*start, *end),
        _ => return Err(SnifferError::config(path)),
    };
    let start = parse_port_endpoint(start_raw, path)?;
    let end = parse_port_endpoint(end_raw, path)?;
    Ok(vec![if start > end {
        PortRange {
            start: end,
            end: start,
        }
    } else {
        PortRange { start, end }
    }])
}

fn parse_port_endpoint(raw: &str, path: &'static str) -> Result<u16, SnifferError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SnifferError::config(path));
    }
    raw.parse::<u16>().map_err(|_| SnifferError::config(path))
}

/// Parse one address-list entry (CIDR-форма исполняется;
/// `geoip:`/`rule-set:` — ЧЕСТНЫЙ перенос; прочий мусор — отказ;
/// `field` — путь поля-источника).
fn parse_address_entry(item: &str, field: &'static str) -> Result<AddressFilter, SnifferError> {
    if let Some(rest) = item.strip_prefix("geoip:") {
        if rest.is_empty() {
            return Err(SnifferError::config(field));
        }
        return Ok(AddressFilter::Deferred { form: "geoip:" });
    }
    if let Some(rest) = item.strip_prefix("rule-set:") {
        if rest.is_empty() {
            return Err(SnifferError::config(field));
        }
        return Ok(AddressFilter::Deferred { form: "rule-set:" });
    }
    let (ip_raw, prefix_raw) = match item.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (item, None),
    };
    let ip: IpAddr = ip_raw
        .parse::<Ipv4Addr>()
        .map(IpAddr::V4)
        .or_else(|_| ip_raw.parse::<Ipv6Addr>().map(IpAddr::V6))
        .map_err(|_| SnifferError::config(field))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix = match prefix_raw {
        None => max_prefix,
        Some(text) => {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(SnifferError::config(field));
            }
            let parsed: u32 = text.parse().map_err(|_| SnifferError::config(field))?;
            u8::try_from(parsed)
                .ok()
                .filter(|prefix| u16::from(*prefix) <= u16::from(max_prefix))
                .ok_or_else(|| SnifferError::config(field))?
        }
    };
    Ok(AddressFilter::Cidr(ip, prefix))
}

/// The deferred-form warning for one parsed entry (порядок —
/// секционное следование записи).
fn deferred_warning(field: &'static str, filter: &AddressFilter) -> Option<SnifferWarning> {
    match filter {
        AddressFilter::Deferred { form } => {
            Some(SnifferWarning::AddressFormDeferred { field, form })
        }
        AddressFilter::Cidr(_, _) => None,
    }
}

// ---------------------------------------------------------------------------
// the mapping entry points
// ---------------------------------------------------------------------------

impl SnifferSettings {
    /// The semantic mapping of a parsed `sniffer:` section (модуль-
    /// док «Shape»/«Интерпретации»). Fail-closed ON ITS OWN
    /// (прецедент `ZapretSettings::from_section`): неверный тип/
    /// грамматика — отказ с путём поля, НИКОГДА значением.
    pub fn from_section(section: &Map<String, Value>) -> Result<Self, SnifferError> {
        let enabled = bool_field(section, "enable", "sniffer.enable", false)?;
        // D-65 п.5 (решение владельца 30.12): три операционных поля
        // ИСПОЛНЯЮТСЯ в рантайм-шее; дефолты — паритет RawSniffer
        // эталона (config.go:592-601): TRUE.
        let override_destination = bool_field(
            section,
            "override-destination",
            "sniffer.override-destination",
            true,
        )?;
        let force_dns_mapping = bool_field(
            section,
            "force-dns-mapping",
            "sniffer.force-dns-mapping",
            true,
        )?;
        let parse_pure_ip = bool_field(section, "parse-pure-ip", "sniffer.parse-pure-ip", true)?;
        let mut warnings = Vec::new();
        // `sniffing`-список: протоколы валидируются (рантайм-
        // грамматика — структурный слой отложил, lib.rs:789-794).
        let mut sniffing = Vec::new();
        for item in string_list(section, "sniffing", "sniffer.sniffing")? {
            let protocol = SnifferProtocol::parse_ci(&item)
                .ok_or_else(|| SnifferError::config("sniffer.sniffing"))?;
            if !sniffing.contains(&protocol) {
                sniffing.push(protocol);
            }
        }
        // Доменные образцы (грамматика — модуль-док «Интерпретации»).
        let mut force_domains = Vec::new();
        for item in string_list(section, "force-domain", "sniffer.force-domain")? {
            force_domains.push(DomainPattern::parse(&item, "sniffer.force-domain")?);
        }
        let mut skip_domains = Vec::new();
        for item in string_list(section, "skip-domain", "sniffer.skip-domain")? {
            skip_domains.push(DomainPattern::parse(&item, "sniffer.skip-domain")?);
        }
        // Port-whitelist: элементы — «N»/«N-M» (D-65 п.6: запятая
        // внутри элемента — отказ); список — порт-путь
        // (`port_scalar_list`: скаляр-строкификация паритета).
        let mut port_whitelist = Vec::new();
        for item in port_scalar_list(section, "port-whitelist", "sniffer.port-whitelist")? {
            port_whitelist.extend(parse_port_spec(&item, "sniffer.port-whitelist")?);
        }
        // Адресные списки: CIDR исполняется, формы — ЧЕСТНЫЙ перенос
        // (предупреждение на каждую запись, порядок детерминирован).
        let mut skip_src_addresses = Vec::new();
        for item in string_list(section, "skip-src-address", "sniffer.skip-src-address")? {
            let filter = parse_address_entry(&item, "sniffer.skip-src-address")?;
            if let Some(warning) = deferred_warning("sniffer.skip-src-address", &filter) {
                warnings.push(warning);
            }
            skip_src_addresses.push(filter);
        }
        let mut skip_dst_addresses = Vec::new();
        for item in string_list(section, "skip-dst-address", "sniffer.skip-dst-address")? {
            let filter = parse_address_entry(&item, "sniffer.skip-dst-address")?;
            if let Some(warning) = deferred_warning("sniffer.skip-dst-address", &filter) {
                warnings.push(warning);
            }
            skip_dst_addresses.push(filter);
        }
        // `sniff:` карта протокол→конфиг (ключи валидированы
        // структурным слоем — семантический слой зеркалит CI-разбор;
        // неизвестный протокол здесь НЕДОСТИЖИМ, но защита честна).
        let mut per_protocol = Vec::new();
        if let Some(value) = section.get("sniff").filter(|v| !v.is_null()) {
            let Some(map) = value.as_object() else {
                return Err(SnifferError::config("sniffer.sniff"));
            };
            for (protocol, config) in map {
                let protocol = SnifferProtocol::parse_ci(protocol)
                    .ok_or_else(|| SnifferError::config("sniffer.sniff"))?;
                // D-65 п.4 (решение владельца 30.12): явный null —
                // zero-value запись (протокол ПРИНЯТ: пустые порты =
                // все, override-destination наследуется) — паритет
                // декодера эталона (null в структурное поле → пустой
                // конфиг, config.go:1792-1801).
                if config.is_null() {
                    per_protocol.push((protocol, SnifferProtocolConfig::default()));
                    continue;
                }
                let config_map = config
                    .as_object()
                    .ok_or_else(|| SnifferError::config("sniffer.sniff"))?;
                let mut ports = Vec::new();
                for item in port_scalar_list(config_map, "ports", "sniffer.sniff.ports")? {
                    ports.extend(parse_port_spec(&item, "sniffer.sniff.ports")?);
                }
                let record_override = match config_map
                    .get("override-destination")
                    .filter(|v| !v.is_null())
                {
                    None => None,
                    Some(Value::Bool(flag)) => Some(*flag),
                    Some(_) => {
                        return Err(SnifferError::config("sniffer.sniff.override-destination"));
                    }
                };
                per_protocol.push((
                    protocol,
                    SnifferProtocolConfig {
                        ports,
                        override_destination: record_override,
                    },
                ));
            }
            per_protocol.sort_by_key(|(protocol, _)| *protocol);
        }
        Ok(Self {
            enabled,
            sniffing,
            per_protocol,
            force_domains,
            skip_domains,
            port_whitelist,
            skip_src_addresses,
            skip_dst_addresses,
            override_destination,
            force_dns_mapping,
            parse_pure_ip,
            warnings,
        })
    }

    /// The settings from a config document: `Ok(None)` when the
    /// section is absent or null (секция не задана — прецедент
    /// `ZapretSettings::from_document`: семантические дефолты НЕ
    /// резолвятся для незаданной секции). Структурный гейт
    /// (`ConfigDocument::check`) должен пройти прежде (маппер
    /// отказывает сам — независимо).
    pub fn from_document(document: &ConfigDocument) -> Result<Option<Self>, SnifferError> {
        match document.sniffer_section() {
            None => Ok(None),
            Some(section) => Ok(Some(Self::from_section(section)?)),
        }
    }
}

// ---------------------------------------------------------------------------
// the runtime seam (стадия 4, срез 12-16-ii)
// ---------------------------------------------------------------------------

/// The TCP accumulation budget per flow (bytes): паритет кап-границы
/// [`aeris_dns::sniff_http_host`] (8192) — накопленный буфер НЕ
/// растёт неограниченно (дисциплина пер-флоу состояния — прецедент
/// `dns_tcp_framing`).
pub const SNIFF_TCP_BUDGET: usize = 8192;

/// The honest counters of the seam (AGENTS §2: каждое обнаружение/
/// отсрочка видимы; скрытых пропусков нет).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnifferCounters {
    /// TLS SNI обнаружен (клиентский ClientHello).
    pub sniffed_tls: u64,
    /// HTTP Host обнаружен.
    pub sniffed_http: u64,
    /// QUIC SNI обнаружен (клиентский Initial — D-46-хвост отложен).
    pub sniffed_quic: u64,
    /// Инспекции ПРОПУЩЕННЫЕ гейтами (skip-domain / адресные списки /
    /// пороговый гейт) — видимая отсрочка, НЕ тихий пропуск.
    pub gated_skips: u64,
    /// TCP-потоки, исчерпавшие бюджет накопления без домена (честная
    /// капитуляция — домен НЕ выдумывается).
    pub budget_gives_ups: u64,
}

/// The per-flow TCP accumulation state (пэйлоад может размазаться по
/// итерациям `drain_payloads` — ClientHello/HTTP-голова по сегментам;
/// дисциплина пер-флоу состояния — прецедент `dns_tcp_framing`).
enum TcpSniffState {
    /// Накопление продолжается: буфер байтов (под [`SNIFF_TCP_BUDGET`]),
    /// попытки сниффинга на каждом дополнении.
    Pending(Vec<u8>),
    /// Домен найден (кэш на время жизни потока — хост-фид
    /// перезаливает metadata на КАЖДОМ пэйлоаде; непрерывность потока —
    /// прецедент докс-семантики слота 12-14-ii).
    Resolved(SniffOutcome),
    /// Бюджет исчерпан без домена (честная капитуляция).
    Exhausted,
    /// Сниффнутый домен совпал со `skip-domain` — перезалив НЕ
    /// состоится (D-65, паритет `domainCanReplace`; терминальное
    /// состояние: эталон сниффит коннект ОДИН раз, повторных попыток
    /// нет).
    ReplacementGated,
}

/// The sniffing outcome (D-65 п.5, срез 12-34): обнаруженный домен +
/// политика подмены назначения победившего протокола.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffOutcome {
    /// Обнаруженный домен.
    pub domain: String,
    /// Подмена назначения: пер-протокольная запись `sniff:` или
    /// секционное наследование (дефолт эталона — true,
    /// `config.go:592-601`).
    pub override_destination: bool,
}

/// The runtime inspection seam (проект-план 12-16-ii): гейты +
/// накопление + вызов чистых функций сниффинга `aeris-dns`.
///
/// # Дом-семантика гейтов (D-65, решения владельца 30.12)
///
/// 1. `enabled` — мастер-гейт (ложь — шов инертен);
/// 2. протоколы (п.2/п.3): карта `sniff:` НЕПУСТА → протоколы =
///    КЛЮЧИ карты; карта ПУСТА → `sniffing`-список; ОБА пусты →
///    НИЧЕГО (паритет `loadSniffer`, config.go:1785-1841);
///    TCP-инспекция использует {tls, http} ∩ протоколы, UDP —
///    {quic} ∩ протоколы;
/// 3. `shouldOverride`-гейт (п.5, паритет dispatcher.go:56-74):
///    адресные гейты (`skip-src/dst-address`) — первыми; поток БЕЗ
///    известного домена инспектируется при `parse-pure-ip`;
///    известный домен (хост-фид = DNS-отображение) — при
///    `force-dns-mapping` либо под force-образец;
/// 4. портовая ветвь (п.4, ИСКЛЮЧИТЕЛЬНЫЕ ветви): карта `sniff:`
///    непуста → пер-протокольные `ports` (пусто = ВСЕ порты —
///    паритет `Check`), секционный `port-whitelist`
///    ИГНОРИРУЕТСЯ; карта пуста → секционный `port-whitelist`
///    (пусто = все порты);
/// 5. `skip-domain` гейтит ПЕРЕЗАЛИВ СНИФФНУТОГО домена
///    (паритет `domainCanReplace`, dispatcher.go:186-196) —
///    прежний гейт по известному домену ОТМЕНЁН;
/// 6. домен НИКОГДА не выдумывается: промах/провал функции — честный
///    `None` (пин дисциплины — прецедент
///    `redir_host_lookup_never_invents_a_domain`).
pub struct SnifferSeam {
    settings: SnifferSettings,
    buffers: HashMap<TcpSessionKey, TcpSniffState>,
    counters: SnifferCounters,
}

impl SnifferSeam {
    /// The seam over the mapped settings (маппер 12-16-i — вход).
    #[must_use]
    pub fn new(settings: SnifferSettings) -> Self {
        Self {
            settings,
            buffers: HashMap::new(),
            counters: SnifferCounters::default(),
        }
    }

    /// The mapped settings (диагностика/композиция).
    #[must_use]
    pub fn settings(&self) -> &SnifferSettings {
        &self.settings
    }

    /// The counters snapshot (честная атрибуция — драйвер/диагностика).
    #[must_use]
    pub fn counters(&self) -> SnifferCounters {
        self.counters
    }

    /// The live buffer count (диагностика жизненного цикла —
    /// прецедент `tcp_session_count`).
    #[must_use]
    pub fn buffer_count(&self) -> usize {
        self.buffers.len()
    }

    /// Evict one flow's accumulation state (жизненный цикл — дисциплина
    /// `dns_tcp_framing`: запись при первом пэйлоаде, удаление при
    /// закрытии сессии и при sweep-вытеснении).
    pub fn evict_tcp(&mut self, key: &TcpSessionKey) {
        self.buffers.remove(key);
    }

    /// The effective protocol set (D-65 п.2/п.3, паритет
    /// `parseSniffer` config.go:1785-1841): карта `sniff:` НЕПУСТА →
    /// протоколы = КЛЮЧИ карты (секционный `sniffing` НЕ влияет);
    /// карта ПУСТА → `sniffing`-список; ОБА пусты → ПУСТО
    /// («пусто = ничего» — прежняя дом-семантика «пусто = всё»
    /// ОТМЕНЕНА: тихое расширение инспекции).
    fn effective_protocols(&self) -> Vec<SnifferProtocol> {
        if !self.settings.per_protocol.is_empty() {
            return self
                .settings
                .per_protocol
                .iter()
                .map(|(protocol, _)| *protocol)
                .collect();
        }
        self.settings.sniffing.clone()
    }

    /// The effective TCP protocols (протоколы ∩ {tls, http}; QUIC —
    /// UDP-протокол, в TCP-инспекции НЕ участвует).
    fn tcp_protocols(&self) -> Vec<SnifferProtocol> {
        let all = [SnifferProtocol::Tls, SnifferProtocol::Http];
        let effective = self.effective_protocols();
        all.into_iter()
            .filter(|protocol| effective.contains(protocol))
            .collect()
    }

    /// The QUIC gate (UDP-инспекция — D-65 п.2/п.3: протокол из
    ///effective-набора).
    fn quic_enabled(&self) -> bool {
        self.effective_protocols().contains(&SnifferProtocol::Quic)
    }

    /// The port branch (D-65 п.4 — ИСКЛЮЧИТЕЛЬНЫЕ ветви, паритет
    /// `parseSniffer`/`SupportPort`): карта `sniff:` НЕПУСТА →
    /// пер-протокольные `ports` (пусто = ВСЕ порты — паритет
    /// `Check`: пустые диапазоны → true), секционный
    /// `port-whitelist` ИГНОРИРУЕТСЯ; карта ПУСТА → легаси-ветвь:
    /// секционный `port-whitelist` (пусто = все порты).
    fn port_allowed(&self, protocol: SnifferProtocol, dst_port: u16) -> bool {
        if !self.settings.per_protocol.is_empty() {
            return self
                .settings
                .per_protocol
                .iter()
                .find(|(p, _)| *p == protocol)
                .map(|(_, config)| {
                    config.ports.is_empty()
                        || config.ports.iter().any(|range| range.contains(dst_port))
                })
                .unwrap_or(true);
        }
        self.settings.port_whitelist.is_empty()
            || self
                .settings
                .port_whitelist
                .iter()
                .any(|range| range.contains(dst_port))
    }

    /// The `shouldOverride`-гейт (D-65 п.5, паритет
    /// dispatcher.go:56-74): адресные гейты — первыми; поток БЕЗ
    /// известного домена (хост-фид промахнулся) инспектируется при
    /// `parse-pure-ip`; известный домен (хост-фид = DNS-отображение —
    /// паритет `DNSMode == DNSMapping`) инспектируется при
    /// `force-dns-mapping` либо под force-образец.
    fn should_override(&self, src_ip: IpAddr, dst_ip: IpAddr, known_domain: Option<&str>) -> bool {
        if self.address_gated(src_ip, dst_ip) {
            return false;
        }
        match known_domain {
            None => self.settings.parse_pure_ip,
            Some(domain) => {
                self.settings.force_dns_mapping
                    || self
                        .settings
                        .force_domains
                        .iter()
                        .any(|pattern| pattern.matches(domain))
            }
        }
    }

    /// The `skip-domain` гейт ПЕРЕЗАЛИВА (D-65, паритет
    /// `domainCanReplace` dispatcher.go:186-196): сниффнутый домен
    /// НЕ перезаливается, если совпал со `skip-domain`.
    fn domain_can_replace(&self, domain: &str) -> bool {
        !self
            .settings
            .skip_domains
            .iter()
            .any(|pattern| pattern.matches(domain))
    }

    /// The override-destination политика победившего протокола
    /// (D-65 п.5): пер-протокольная `Some` — записана; `None` —
    /// секционное наследование (дефолт эталона — true).
    fn override_destination_for(&self, protocol: SnifferProtocol) -> bool {
        self.settings
            .per_protocol
            .iter()
            .find(|(p, _)| *p == protocol)
            .and_then(|(_, config)| config.override_destination)
            .unwrap_or(self.settings.override_destination)
    }

    /// The address gates (п.5 дом-семантики): CIDR-формы
    /// `skip-src/dst-address`; отложенные формы НЕ блокируют.
    fn address_gated(&self, src_ip: IpAddr, dst_ip: IpAddr) -> bool {
        addresses_cover(&self.settings.skip_src_addresses, src_ip)
            || addresses_cover(&self.settings.skip_dst_addresses, dst_ip)
    }

    /// TCP-инспекция одного пэйлоада (вызов — пайплайн ДО
    /// маршрутизации; ключ — направленный квадрепл потока).
    /// `None` — честный промах/провал (домен НЕ выдумывается):
    /// буфер накапливается по сегментам (бюджет
    /// [`SNIFF_TCP_BUDGET`]), попытки — TLS SNI, затем HTTP Host;
    /// обнаружение кэшируется до конца жизни потока.
    pub fn inspect_tcp(
        &mut self,
        key: &TcpSessionKey,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        known_domain: Option<&str>,
        payload: &[u8],
    ) -> Option<SniffOutcome> {
        if !self.settings.enabled {
            return None;
        }
        // D-65 п.5: shouldOverride-гейт (паритет порядка эталона:
        // адреса → pure-IP/DNSMapping/force-domain — dispatcher.go
        // :56-74).
        if !self.should_override(src_ip, dst_ip, known_domain) {
            self.counters.gated_skips += 1;
            return None;
        }
        // Протокольный отбор (конфигурационный исход — НЕ гейт-пропуск:
        // D-65 п.2/п.3 — ключи карты/`sniffing`-список; ПУСТО =
        // инертно тихо).
        let candidates = self.tcp_protocols();
        if candidates.is_empty() {
            return None;
        }
        // Портовая ветвь (D-65 п.4 — исключительные ветви): пропуск
        // ВСЕХ протоколов — ВИДИМый гейт-скип (дисциплина счётчиков).
        let protocols: Vec<SnifferProtocol> = candidates
            .into_iter()
            .filter(|protocol| self.port_allowed(*protocol, dst_port))
            .collect();
        if protocols.is_empty() {
            self.counters.gated_skips += 1;
            return None;
        }
        // Накопление + попытки (дисциплина `dns_tcp_framing`: запись
        // при первом пэйлоаде; кэш-домен — на время жизни потока).
        self.buffers.entry(*key).or_insert_with(|| {
            TcpSniffState::Pending(Vec::with_capacity(SNIFF_TCP_BUDGET.min(1024)))
        });
        match self.buffers.get_mut(key) {
            Some(TcpSniffState::Resolved(outcome)) => Some(outcome.clone()),
            Some(TcpSniffState::Exhausted) | Some(TcpSniffState::ReplacementGated) => None,
            Some(TcpSniffState::Pending(buffer)) => {
                let remaining = SNIFF_TCP_BUDGET.saturating_sub(buffer.len());
                buffer.extend_from_slice(&payload[..payload.len().min(remaining)]);
                // Попытки: TLS SNI, затем HTTP Host (первый успех —
                // доминанта; провал разбора НЕ капитуляция — буфер
                // ещё не полон, накопление продолжается).
                let mut resolved: Option<(String, SnifferProtocol)> = None;
                if protocols.contains(&SnifferProtocol::Tls)
                    && let Ok(Some(domain)) = aeris_dns::sniff_tls_sni(buffer)
                {
                    resolved = Some((domain, SnifferProtocol::Tls));
                }
                if resolved.is_none()
                    && protocols.contains(&SnifferProtocol::Http)
                    && let Ok(Some(domain)) = aeris_dns::sniff_http_host(buffer)
                {
                    resolved = Some((domain, SnifferProtocol::Http));
                }
                match resolved {
                    Some((domain, protocol)) => {
                        // D-65 п.5 (паритет `domainCanReplace`):
                        // skip-domain гейтит ПЕРЕЗАЛИВ сниффнутого
                        // домена — промах честный (VIDEN счётчиком);
                        // состояние терминальное (эталон сниффит
                        // коннект ОДИН раз).
                        if !self.domain_can_replace(&domain) {
                            *self.buffers.get_mut(key).expect("the entry is live") =
                                TcpSniffState::ReplacementGated;
                            self.counters.gated_skips += 1;
                            return None;
                        }
                        let outcome = SniffOutcome {
                            domain: domain.clone(),
                            override_destination: self.override_destination_for(protocol),
                        };
                        *self.buffers.get_mut(key).expect("the entry is live") =
                            TcpSniffState::Resolved(outcome.clone());
                        match protocol {
                            SnifferProtocol::Tls => self.counters.sniffed_tls += 1,
                            SnifferProtocol::Http => self.counters.sniffed_http += 1,
                            SnifferProtocol::Quic => {}
                        }
                        Some(outcome)
                    }
                    None => {
                        if buffer.len() >= SNIFF_TCP_BUDGET {
                            // Честная капитуляция (домен НЕ выдумывается).
                            *self.buffers.get_mut(key).expect("the entry is live") =
                                TcpSniffState::Exhausted;
                            self.counters.budget_gives_ups += 1;
                        }
                        None
                    }
                }
            }
            None => None,
        }
    }

    /// UDP-инспекция одной датаграммы (QUIC — клиентский Initial;
    /// фрагментация ClientHello между пакетами — задокументированное
    /// ограничение STATUS.md:692-696, реассемблинг вне словаря
    /// среза).
    pub fn inspect_udp(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        known_domain: Option<&str>,
        payload: &[u8],
    ) -> Option<SniffOutcome> {
        if !self.settings.enabled || !self.quic_enabled() {
            return None;
        }
        // D-65 п.5: shouldOverride-гейт (паритет порядка эталона —
        // dispatcher.go:56-74 + UDPSniff :88-96).
        if !self.should_override(src_ip, dst_ip, known_domain) {
            self.counters.gated_skips += 1;
            return None;
        }
        // D-65 п.4: портовая ветвь (исключительные ветви).
        if !self.port_allowed(SnifferProtocol::Quic, dst_port) {
            self.counters.gated_skips += 1;
            return None;
        }
        match aeris_dns::sniff_quic_initial(payload) {
            Ok(Some(info)) => {
                // SNI отсутствует (ECH/без-SNI ClientHello) — честный
                // промах; обнаруженный — счётчик видим.
                if let Some(domain) = info.sni {
                    // D-65 п.5: skip-domain гейтит ПЕРЕЗАЛИВ
                    // (паритет domainCanReplace).
                    if !self.domain_can_replace(&domain) {
                        self.counters.gated_skips += 1;
                        return None;
                    }
                    self.counters.sniffed_quic += 1;
                    return Some(SniffOutcome {
                        domain,
                        override_destination: self.override_destination_for(SnifferProtocol::Quic),
                    });
                }
                None
            }
            // Ok(None) — не-Initial (честно); Err — провал разбора
            // (типизированная машина; домен НЕ выдумывается).
            Ok(None) | Err(_) => None,
        }
    }
}

/// Does any entry cover the address (отложенные формы НЕ блокируют —
/// движка нет; CIDR-членство — побитовая маскировка, `ipnet`-зависимости
/// в workspace нет).
fn addresses_cover(entries: &[AddressFilter], ip: IpAddr) -> bool {
    entries.iter().any(|entry| match entry {
        AddressFilter::Cidr(network, prefix) => cidr_covers(*network, *prefix, ip),
        AddressFilter::Deferred { .. } => false,
    })
}

fn cidr_covers(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(net) & mask == u32::from(addr) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(net) & mask == u128::from(addr) & mask
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// tests (офлайн, D-54: чистый маппер — ни OS-эффектов)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn settings_from(yaml: &str) -> SnifferSettings {
        let document = ConfigDocument::parse(yaml.to_owned()).expect("the fixture parses");
        document.check().expect("the structural gate passes");
        SnifferSettings::from_document(&document)
            .expect("the mapping succeeds")
            .expect("the section is present")
    }

    fn parse_error(yaml: &str) -> SnifferError {
        let document = ConfigDocument::parse(yaml.to_owned()).expect("the fixture parses");
        document.check().expect("the structural gate passes");
        match SnifferSettings::from_document(&document) {
            Ok(settings) => panic!("the mapping must fail closed: {settings:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn an_absent_section_is_honest_none() {
        let document = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parses");
        document.check().expect("checks");
        assert_eq!(SnifferSettings::from_document(&document), Ok(None));
    }

    #[test]
    fn the_defaults_mirror_the_reference_raw_sniffer() {
        // D-65 п.5 (решение владельца 30.12): дефолты — паритет
        // RawSniffer эталона (config.go:592-601): enable ложен,
        // три операционных поля ИСТИННЫ.
        let settings = settings_from("sniffer:\n  enable: false\n");
        assert!(!settings.enabled);
        assert!(settings.sniffing.is_empty());
        assert!(settings.port_whitelist.is_empty());
        assert!(settings.warnings.is_empty());
        assert!(settings.override_destination);
        assert!(settings.force_dns_mapping);
        assert!(settings.parse_pure_ip);
        // Явный false — записан (не подменяется дефолтом).
        let settings = settings_from(
            "sniffer:\n  enable: true\n  override-destination: false\n  force-dns-mapping: false\n  parse-pure-ip: false\n",
        );
        assert!(!settings.override_destination);
        assert!(!settings.force_dns_mapping);
        assert!(!settings.parse_pure_ip);
    }

    #[test]
    fn the_full_fixture_shape_maps() {
        // Форма фикстуры FlClashX (lan-controller.yaml:37-47) —
        // паритет принятия; D-65 п.6: «80,443» ОТКАЗ — фикстура
        // разделена на отдельные элементы (паритет спискового
        // пути эталона).
        let settings = settings_from(
            "sniffer:\n  enable: true\n  override-destination: false\n  sniffing:\n    - tls\n    - http\n    - quic\n  force-domain:\n    - '+.example.org'\n  skip-domain:\n    - '+.local'\n  port-whitelist:\n    - '80'\n    - '443'\n    - '8000-9000'\n  parse-pure-ip: true\n",
        );
        assert!(settings.enabled);
        assert_eq!(
            settings.sniffing,
            vec![
                SnifferProtocol::Tls,
                SnifferProtocol::Http,
                SnifferProtocol::Quic
            ]
        );
        assert_eq!(
            settings.force_domains,
            vec![DomainPattern::PlusSuffix("example.org".to_owned())]
        );
        assert_eq!(
            settings.skip_domains,
            vec![DomainPattern::PlusSuffix("local".to_owned())]
        );
        assert_eq!(
            settings.port_whitelist,
            vec![
                PortRange { start: 80, end: 80 },
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8000,
                    end: 9000
                },
            ]
        );
        // D-65 п.5: поля ОПЕРАЦИОННЫ (предупреждений REPORTED нет —
        // вариант удалён; значения записаны).
        assert!(settings.parse_pure_ip);
        assert!(!settings.override_destination);
        assert!(settings.force_dns_mapping, "дефолт эталона — true");
        assert!(settings.warnings.is_empty());
    }

    #[test]
    fn a_comma_inside_a_port_element_refuses_per_d65() {
        // D-65 п.6 (решение владельца 30.12): «N,M» внутри одного
        // элемента — ОТКАЗ (паритет спискового пути эталона:
        // ranges.go:23-25 — запятая только в СТРОКОВОМ пути).
        let error = parse_error("sniffer:\n  port-whitelist: ['80,443']\n");
        assert_eq!(error.path(), "sniffer.port-whitelist");
        let error = parse_error("sniffer:\n  sniff:\n    TLS:\n      ports: ['80,443']\n");
        assert_eq!(error.path(), "sniffer.sniff.ports");
    }

    #[test]
    fn a_null_sniff_record_maps_as_a_zero_value_per_d65() {
        // D-65 п.4 (решение владельца 30.12): явный null — протокол
        // ПРИНЯТ с пустым конфигом (порты = все; override —
        // наследуется).
        let settings = settings_from(
            "sniffer:\n  enable: true\n  sniff:\n    TLS:\n    quic:\n      ports: ['443']\n",
        );
        assert_eq!(settings.per_protocol.len(), 2);
        let (tls, tls_config) = &settings.per_protocol[0];
        assert_eq!(*tls, SnifferProtocol::Tls);
        assert!(tls_config.ports.is_empty());
        assert_eq!(tls_config.override_destination, None);
        let (quic, quic_config) = &settings.per_protocol[1];
        assert_eq!(*quic, SnifferProtocol::Quic);
        assert_eq!(
            quic_config.ports,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );
    }

    #[test]
    fn the_sniffing_list_validates_protocols() {
        let settings = settings_from("sniffer:\n  enable: true\n  sniffing: ['TLS', 'Http']\n");
        assert_eq!(
            settings.sniffing,
            vec![SnifferProtocol::Tls, SnifferProtocol::Http]
        );
        // Дубликаты объединяются (порядок — первое вхождение).
        let settings = settings_from("sniffer:\n  sniffing: ['tls', 'TLS']\n");
        assert_eq!(settings.sniffing, vec![SnifferProtocol::Tls]);
    }

    #[test]
    fn domain_patterns_match_with_the_house_grammar() {
        let exact =
            DomainPattern::parse("www.example.org", "sniffer.force-domain").expect("exact parses");
        assert!(exact.matches("WWW.Example.ORG"));
        assert!(!exact.matches("sub.www.example.org"));
        let star =
            DomainPattern::parse("*.example.org", "sniffer.skip-domain").expect("star parses");
        assert!(star.matches("sub.example.org"));
        assert!(!star.matches("example.org"), "вершина НЕ входит");
        assert!(!star.matches("notexample.org"));
        let plus =
            DomainPattern::parse("+.example.org", "sniffer.force-domain").expect("plus parses");
        assert!(plus.matches("example.org"), "вершина ВХОДИТ");
        assert!(plus.matches("a.b.example.org"));
        assert!(!plus.matches("example.org.evil.test"));
    }

    #[test]
    fn a_bare_prefix_pattern_fails_closed() {
        // «+»/«*» без остатка — отказ (путь — поле-источник).
        let error = parse_error("sniffer:\n  force-domain: ['+.']\n");
        assert_eq!(error.path(), "sniffer.force-domain");
        let error = parse_error("sniffer:\n  skip-domain: ['*']\n");
        assert_eq!(error.path(), "sniffer.skip-domain");
    }

    #[test]
    fn dns2_rule_payload_forms_are_refused_structurally() {
        // DNS-2 (срез 12-43d): `geosite:`/`rule-set:` — CONFIG-отказ
        // (полный консум — после рантайма провайдеров); тихий
        // `Exact`-матчер НЕ строится (скрытая деградация запрещена).
        for item in [
            "geosite:apple",
            "GeoSite:apple",
            "rule-set:geoip",
            "RULE-SET:x",
        ] {
            assert!(
                DomainPattern::parse(item, "sniffer.force-domain").is_err(),
                "{item} — структурный отказ"
            );
        }
        let error = parse_error("sniffer:\n  skip-domain: ['geosite:cn']\n");
        assert_eq!(error.path(), "sniffer.skip-domain");
        // Литерал С «гео»-подстрокой НЕ в префиксе — форма прежняя.
        assert!(DomainPattern::parse("not-geosite.org", "sniffer.force-domain").is_ok());
    }

    #[test]
    fn port_specs_parse_lists_ranges_and_swaps() {
        let settings = settings_from(
            "sniffer:\n  port-whitelist:\n    - '80'\n    - '443'\n    - '8000-9000'\n    - '9000-8000'\n    - '0'\n    - '65535'\n",
        );
        assert_eq!(
            settings.port_whitelist,
            vec![
                PortRange { start: 80, end: 80 },
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8000,
                    end: 9000
                },
                // Парная инверсия — МЕНЯЕТСЯ (прецедент NewRange).
                PortRange {
                    start: 8000,
                    end: 9000
                },
                PortRange { start: 0, end: 0 },
                PortRange {
                    start: 65535,
                    end: 65535
                },
            ]
        );
        assert!(settings.port_whitelist[2].contains(8500));
    }

    #[test]
    fn a_broken_port_spec_fails_closed() {
        for spec in ["abc", "80-90-100", "70000", "-80", "80-", "80,443"] {
            let yaml = format!("sniffer:\n  port-whitelist: ['{spec}']\n");
            let error = parse_error(&yaml);
            assert_eq!(error.path(), "sniffer.port-whitelist", "spec: {spec}");
        }
    }

    #[test]
    fn address_entries_parse_or_defer_honestly() {
        let settings = settings_from(
            "sniffer:\n  skip-src-address:\n    - '192.0.2.0/24'\n    - 'geoip:RU'\n    - '2001:db8::/32'\n    - '10.0.0.1'\n  skip-dst-address:\n    - 'rule-set:lan'\n",
        );
        assert_eq!(
            settings.skip_src_addresses,
            vec![
                AddressFilter::Cidr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24),
                AddressFilter::Deferred { form: "geoip:" },
                AddressFilter::Cidr(
                    IpAddr::V6("2001:db8::".parse().expect("the v6 literal parses")),
                    32
                ),
                AddressFilter::Cidr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 32),
            ]
        );
        assert_eq!(
            settings.skip_dst_addresses,
            vec![AddressFilter::Deferred { form: "rule-set:" }]
        );
        // Перенос ВИДИМ (по записи на каждую отложенную форму).
        assert!(
            settings
                .warnings
                .contains(&SnifferWarning::AddressFormDeferred {
                    field: "sniffer.skip-src-address",
                    form: "geoip:",
                })
        );
        assert!(
            settings
                .warnings
                .contains(&SnifferWarning::AddressFormDeferred {
                    field: "sniffer.skip-dst-address",
                    form: "rule-set:",
                })
        );
    }

    #[test]
    fn a_broken_address_entry_fails_closed() {
        for entry in [
            "192.0.2.0/33",
            "192.0.2.0/x",
            "geoip:",
            "2001:db8::/129",
            "meh",
        ] {
            let yaml = format!("sniffer:\n  skip-dst-address: ['{entry}']\n");
            let error = parse_error(&yaml);
            assert_eq!(error.path(), "sniffer.skip-dst-address", "entry: {entry}");
        }
    }

    #[test]
    fn the_sniff_map_maps_per_protocol() {
        let settings = settings_from(
            "sniffer:\n  enable: true\n  sniff:\n    TLS:\n      ports: ['443', '8443-8443']\n      override-destination: null\n    quic:\n      ports: ['443']\n      override-destination: true\n",
        );
        assert_eq!(settings.per_protocol.len(), 2);
        let (tls, tls_config) = &settings.per_protocol[0];
        assert_eq!(*tls, SnifferProtocol::Tls);
        assert_eq!(
            tls_config.ports,
            vec![
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8443,
                    end: 8443
                },
            ]
        );
        // Явный null — наследование секционного значения.
        assert_eq!(tls_config.override_destination, None);
        let (quic, quic_config) = &settings.per_protocol[1];
        assert_eq!(*quic, SnifferProtocol::Quic);
        assert_eq!(quic_config.override_destination, Some(true));
    }

    // -- паритет порт-списков (срез 12-19, находка 30.12) ------------------

    #[test]
    fn integer_port_scalars_ride_the_reference_stringification() {
        // Форма реального профиля FlClashX (30.12): целые порты
        // (`- 80`, `- 8443`) + строковый диапазон — паритет
        // go-yaml v3 `[]string` + `NewUnsignedRangesFromList`.
        let settings = settings_from(
            "sniffer:\n  enable: true\n  sniff:\n    HTTP:\n      ports:\n        - 80\n        - 8080-8880\n    TLS:\n      ports:\n        - 443\n        - 8443\n",
        );
        assert_eq!(settings.per_protocol.len(), 2);
        // Канонический порядок (модуль-док): Tls < Http < Quic.
        let (tls, tls_config) = &settings.per_protocol[0];
        assert_eq!(*tls, SnifferProtocol::Tls);
        assert_eq!(
            tls_config.ports,
            vec![
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8443,
                    end: 8443
                },
            ]
        );
        let (http, http_config) = &settings.per_protocol[1];
        assert_eq!(*http, SnifferProtocol::Http);
        assert_eq!(
            http_config.ports,
            vec![
                PortRange { start: 80, end: 80 },
                PortRange {
                    start: 8080,
                    end: 8880
                },
            ]
        );
        // `port-whitelist` — тот же ссылочный путь.
        let settings =
            settings_from("sniffer:\n  port-whitelist:\n    - 1080\n    - '7000-7100'\n");
        assert_eq!(
            settings.port_whitelist,
            vec![
                PortRange {
                    start: 1080,
                    end: 1080
                },
                PortRange {
                    start: 7000,
                    end: 7100
                },
            ]
        );
    }

    #[test]
    fn empty_and_null_port_items_are_skipped_per_the_reference() {
        // Паритет `newIntRangesFromList`: пустая строка → continue;
        // yaml null декодируется в "" → тоже пропуск.
        let settings =
            settings_from("sniffer:\n  port-whitelist:\n    - ''\n    - ~\n    - '443'\n");
        assert_eq!(
            settings.port_whitelist,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );
        let settings = settings_from(
            "sniffer:\n  sniff:\n    TLS:\n      ports:\n        - ''\n        - 443\n",
        );
        let (_, tls_config) = &settings.per_protocol[0];
        assert_eq!(
            tls_config.ports,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );
    }

    #[test]
    fn non_integer_port_scalars_fail_closed() {
        // Дробное/bool/вложенный список — грамматика порта
        // невозможна (эталон: строкификация + отказ разбора;
        // итог и путь совпадают).
        // (Вложенные списки/объекты — STRUCTURAL-отказ, покрыт в
        // `aeris-config` тесте формы секции; здесь — грамматика.)
        for yaml in [
            "sniffer:\n  port-whitelist: [80.5]\n",
            "sniffer:\n  port-whitelist: [true]\n",
            "sniffer:\n  sniff:\n    TLS:\n      ports: [80.5]\n",
            "sniffer:\n  sniff:\n    TLS:\n      ports: [false]\n",
            "sniffer:\n  sniff:\n    TLS:\n      ports: ['80', 90.25]\n",
        ] {
            let error = parse_error(yaml);
            let expected = if yaml.contains("port-whitelist") {
                "sniffer.port-whitelist"
            } else {
                "sniffer.sniff.ports"
            };
            assert_eq!(error.path(), expected, "yaml: {yaml}");
        }
        // Пробельный элемент — отказ (дивергенция: эталон даёт
        // вырожденный Range(0,0); см. модуль-док `port_scalar_list`).
        let error = parse_error("sniffer:\n  port-whitelist: ['   ']\n");
        assert_eq!(error.path(), "sniffer.port-whitelist");
    }

    // -- шов рантайм-инспекции (12-16-ii) ---------------------------------
    //
    // QUIC-позитив (расшифровка клиентского Initial) покрыт в
    // `aeris-dns` (вектора RFC 9001 + интероп-гейт с quinn) — здесь
    // шов проверяет ГЕЙТЫ/накопление/честный промах; дублирование
    // 1200-байтного вектора в этом crate — шум без новой информации.

    use aeris_tun::{TcpAddr, TcpSessionKey};

    fn flow_key(dst: [u8; 4], dst_port: u16) -> TcpSessionKey {
        TcpSessionKey {
            src: TcpAddr::V4([198, 18, 0, 1]),
            src_port: 51000,
            dst: TcpAddr::V4(dst),
            dst_port,
        }
    }

    const FAKE_DST: [u8; 4] = [198, 18, 0, 7];
    const LOCAL_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
    const FAKE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 7));

    /// Минимальный ClientHello с SNI (форма фикстуры
    /// `aeris-dns::sniffer` — тот же байтовый грамматический
    // контракт: запись TLS + handshake + SNI-расширение).
    fn tls_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_payload = vec![0x00];
        sni_payload.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(sni.as_bytes());
        let mut sni_list = Vec::new();
        sni_list.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(&sni_payload);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_list);
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ext_block.extend_from_slice(&exts);
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]);
        hs_body.extend_from_slice(&[0u8; 32]);
        hs_body.push(0);
        hs_body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        hs_body.extend_from_slice(&[0x01, 0x00]);
        hs_body.extend_from_slice(&ext_block);
        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&hs_body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn enabled_seam(yaml: &str) -> SnifferSeam {
        SnifferSeam::new(settings_from(yaml))
    }

    #[test]
    fn the_seam_disabled_is_inert() {
        // Мастер-гейт ложен — шов НЕ трогает ни буферы, ни счётчики
        // (инерция = форма без шва; регрессионная дисциплина 12-14).
        let mut seam = enabled_seam("sniffer:\n  enable: false\n");
        let key = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            ),
            None
        );
        assert_eq!(seam.counters(), SnifferCounters::default());
        assert_eq!(seam.buffer_count(), 0);
    }

    #[test]
    fn the_seam_resolves_tls_sni_and_caches_it() {
        let mut seam = enabled_seam("sniffer:\n  enable: true\n  sniffing: [tls, http]\n");
        let key = flow_key(FAKE_DST, 443);
        // SNI регистронезависимо нормализован машиной (aeris-dns).
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("Mail.Example.ORG")
            )
            .map(|outcome| outcome.domain),
            Some("mail.example.org".to_owned())
        );
        // Кэш на время жизни потока: следующий пэйлоад — тот же домен
        // (хост-фид перезаливает metadata непрерывно).
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                b"GET /x HTTP/1.1\r\n\r\n"
            )
            .map(|outcome| outcome.domain),
            Some("mail.example.org".to_owned())
        );
        assert_eq!(seam.counters().sniffed_tls, 1);
        assert_eq!(seam.counters().sniffed_http, 0);
        assert_eq!(seam.buffer_count(), 1);
    }

    #[test]
    fn the_seam_empty_selection_inspects_nothing_per_d65() {
        // D-65 п.3 (решение владельца 30.12): пустой `sniffing` +
        // пустая карта — НИЧЕГО не инспектируется (паритет
        // loadSniffer; прежняя дом-семантика «пусто = всё» ОТМЕНЕНА).
        let mut seam = enabled_seam("sniffer:\n  enable: true\n");
        let key = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            ),
            None
        );
        assert_eq!(
            seam.inspect_udp(LOCAL_IP, FAKE_IP, 443, None, &[0xc0]),
            None
        );
        assert_eq!(seam.counters(), SnifferCounters::default());
        assert_eq!(seam.buffer_count(), 0);
    }

    #[test]
    fn the_seam_map_keys_select_the_protocols_per_d65() {
        // D-65 п.2 (решение владельца 30.12): частичная карта —
        // работают ТОЛЬКО протоколы-ключи (секционный `sniffing`
        // не влияет).
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls, http, quic]\n  sniff:\n    TLS:\n      ports: ['443']\n",
        );
        let key = flow_key(FAKE_DST, 443);
        // TLS по карте — работает.
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            )
            .map(|outcome| outcome.domain),
            Some("a.example.org".to_owned())
        );
        // HTTP — НЕ в карте: тот же пэйлоад не инспектируется
        // (буфер копит, но попыток нет).
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls, http]\n  sniff:\n    HTTP:\n      ports: ['80']\n",
        );
        let key_443 = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam2.inspect_tcp(
                &key_443,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                b"GET /x HTTP/1.1\r\nHost: a.example.org\r\n\r\n"
            ),
            None
        );
    }

    #[test]
    fn the_seam_port_branches_are_exclusive_per_d65() {
        // D-65 п.4 (решение владельца 30.12): карта непуста →
        // секционный `port-whitelist` ИГНОРИРУЕТСЯ; пер-протокольные
        // пустые порты = ВСЕ порты (паритет Check).
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniff:\n    TLS:\n      ports: ['443']\n  port-whitelist:\n    - '80'\n",
        );
        let key_443 = flow_key(FAKE_DST, 443);
        // 443 в пер-протокольных портах — работает; 80 из секционного
        // whitelist НЕ помогает (ветви исключительны).
        assert_eq!(
            seam.inspect_tcp(
                &key_443,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            )
            .map(|outcome| outcome.domain),
            Some("a.example.org".to_owned())
        );
        // Пустые пер-протокольные порты = все порты.
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  sniff:\n    TLS:\n  port-whitelist:\n    - '80'\n",
        );
        assert_eq!(
            seam2
                .inspect_tcp(
                    &key_443,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    None,
                    &tls_client_hello("b.example.org")
                )
                .map(|outcome| outcome.domain),
            Some("b.example.org".to_owned())
        );
    }

    #[test]
    fn the_seam_should_override_gates_per_d65() {
        // D-65 п.5 (решение владельца 30.12): parse-pure-ip ложен —
        // поток БЕЗ известного домена НЕ инспектируется.
        let mut seam =
            enabled_seam("sniffer:\n  enable: true\n  sniffing: [tls]\n  parse-pure-ip: false\n");
        let key = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            ),
            None
        );
        assert_eq!(seam.counters().gated_skips, 1);
        // force-dns-mapping ложен — известный домен НЕ инспектируется
        // (без force-domain-совпадения).
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  force-dns-mapping: false\n",
        );
        assert_eq!(
            seam2.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                Some("app.example.org"),
                &tls_client_hello("b.example.org")
            ),
            None
        );
        // ...но force-domain спасает.
        let mut seam3 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  force-dns-mapping: false\n  force-domain:\n    - '+.example.org'\n",
        );
        assert_eq!(
            seam3
                .inspect_tcp(
                    &key,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    Some("www.example.org"),
                    &tls_client_hello("c.example.org")
                )
                .map(|outcome| outcome.domain),
            Some("c.example.org".to_owned())
        );
    }

    #[test]
    fn the_seam_skip_domain_gates_the_replacement_per_d65() {
        // D-65 (паритет domainCanReplace): skip-domain гейтит
        // ПЕРЕЗАЛИВ СНИФФНУТОГО домена.
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  skip-domain:\n    - '+.local'\n",
        );
        let key = flow_key(FAKE_DST, 443);
        let key2 = flow_key([198, 18, 0, 8], 443);
        // Сниффнутый домен под skip-domain — НЕ перезаливается
        // (терминальное состояние потока: повторных попыток нет).
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("app.local")
            ),
            None
        );
        // Повторный пэйлоад того же потока — инертен (счётчик не
        // растёт: гейт сработал ОДИН раз).
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("app.local")
            ),
            None
        );
        // Другой поток: сниффнутый домен ВНЕ skip-domain —
        // перезаливается.
        assert_eq!(
            seam.inspect_tcp(
                &key2,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("sniffed.example.org")
            )
            .map(|outcome| outcome.domain),
            Some("sniffed.example.org".to_owned())
        );
        assert_eq!(seam.counters().gated_skips, 1);
    }

    #[test]
    fn the_seam_override_destination_rides_the_outcome_per_d65() {
        // D-65 п.5: политика подмены — пер-протокольная запись или
        // секционное наследование (дефолт эталона — true).
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniff:\n    TLS:\n      override-destination: false\n",
        );
        let key = flow_key(FAKE_DST, 443);
        let outcome = seam
            .inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org"),
            )
            .expect("the record maps");
        assert!(!outcome.override_destination, "пер-протокольная запись");
        // Секционное наследование (запись без поля).
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  override-destination: false\n  sniff:\n    TLS:\n",
        );
        assert!(
            !seam2
                .inspect_tcp(
                    &key,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    None,
                    &tls_client_hello("b.example.org"),
                )
                .expect("the record maps")
                .override_destination
        );
        // Дефолт эталона — true (секция без полей).
        let mut seam3 = enabled_seam("sniffer:\n  enable: true\n  sniffing: [tls]\n");
        assert!(
            seam3
                .inspect_tcp(
                    &key,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    None,
                    &tls_client_hello("c.example.org"),
                )
                .expect("the default maps")
                .override_destination
        );
    }

    #[test]
    fn the_seam_port_whitelist_gates_unknown_flows() {
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls, http]\n  port-whitelist:\n    - '443'\n",
        );
        let key_80 = flow_key(FAKE_DST, 80);
        // неизвестный домен + порт вне whitelist — пропуск (гейт).
        assert_eq!(
            seam.inspect_tcp(
                &key_80,
                LOCAL_IP,
                FAKE_IP,
                80,
                None,
                &tls_client_hello("a.example.org")
            ),
            None
        );
        assert_eq!(seam.counters().gated_skips, 1);
        // Известный домен под force-domain — инспектируется (DNS-
        // отображение), НО портовая ветвь легаси-ветви гейтит (паритет
        // эталона: вWhitelist проверяется ПОСЛЕ shouldOverride, обхода
        // портов у force нет).
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls, http]\n  port-whitelist:\n    - '443'\n  force-domain:\n    - '+.example.org'\n",
        );
        assert_eq!(
            seam2.inspect_tcp(
                &key_80,
                LOCAL_IP,
                FAKE_IP,
                80,
                Some("www.example.org"),
                &tls_client_hello("b.example.org")
            ),
            None
        );
        // Порт в whitelist — инспектируем.
        let key_443 = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam2
                .inspect_tcp(
                    &key_443,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    Some("www.example.org"),
                    &tls_client_hello("b.example.org")
                )
                .map(|outcome| outcome.domain),
            Some("b.example.org".to_owned())
        );
    }

    #[test]
    fn the_seam_address_cidr_gates_skip() {
        let mut seam = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  skip-dst-address:\n    - '198.18.0.0/16'\n",
        );
        let key = flow_key(FAKE_DST, 443);
        assert_eq!(
            seam.inspect_tcp(
                &key,
                LOCAL_IP,
                FAKE_IP,
                443,
                None,
                &tls_client_hello("a.example.org")
            ),
            None
        );
        assert_eq!(seam.counters().gated_skips, 1);
        // Отложенная форма НЕ блокирует (движка нет — честный перенос;
        // предупреждение маппера видимо, гейт инертен).
        let mut seam2 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing: [tls]\n  skip-dst-address:\n    - 'geoip:RU'\n",
        );
        assert_eq!(
            seam2
                .inspect_tcp(
                    &key,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    None,
                    &tls_client_hello("a.example.org")
                )
                .map(|outcome| outcome.domain),
            Some("a.example.org".to_owned())
        );
    }

    #[test]
    fn the_seam_budget_gives_up_honestly() {
        let mut seam = enabled_seam("sniffer:\n  enable: true\n  sniffing: [tls, http]\n");
        let key = flow_key(FAKE_DST, 443);
        // Мусор без структуры: накопление до бюджета → честная
        // капитуляция (домен НЕ выдумывается), дальше — инертно.
        for _ in 0..2 {
            assert_eq!(
                seam.inspect_tcp(
                    &key,
                    LOCAL_IP,
                    FAKE_IP,
                    443,
                    None,
                    &vec![0u8; SNIFF_TCP_BUDGET]
                ),
                None
            );
        }
        assert_eq!(seam.counters().budget_gives_ups, 1);
        // Вытеснение — жизненный цикл: буфер сброшен, накопление
        // новое (дисциплина sweep-эвикции 12-14-iii).
        seam.evict_tcp(&key);
        assert_eq!(seam.buffer_count(), 0);
    }

    #[test]
    fn the_seam_udp_quic_gates_and_honest_misses() {
        let mut seam = enabled_seam("sniffer:\n  enable: true\n  sniffing:\n    - quic\n");
        // Не-Initial пакет — честный промах (смешанный трафик).
        assert_eq!(
            seam.inspect_udp(LOCAL_IP, FAKE_IP, 443, None, &[0x00, 0x01, 0x02]),
            None
        );
        // QUIC выключен конфигом — инспекция инертна (счётчики целы).
        let mut seam2 = enabled_seam("sniffer:\n  enable: true\n  sniffing:\n    - tls\n");
        assert_eq!(
            seam2.inspect_udp(LOCAL_IP, FAKE_IP, 443, None, &[0xc0]),
            None
        );
        assert_eq!(seam2.counters(), SnifferCounters::default());
        // Пороговый гейт UDP — видимый пропуск.
        let mut seam3 = enabled_seam(
            "sniffer:\n  enable: true\n  sniffing:\n    - quic\n  port-whitelist:\n    - '443'\n",
        );
        assert_eq!(
            seam3.inspect_udp(LOCAL_IP, FAKE_IP, 53, None, &[0xc0]),
            None
        );
        assert_eq!(seam3.counters().gated_skips, 1);
    }

    #[test]
    fn the_error_surface_never_echoes_values() {
        // Диагностика — путь поля; значение элемента в Display
        // НЕ попадает (дисциплина «НИКОГДА значение»).
        let error = parse_error("sniffer:\n  port-whitelist: ['99999']\n");
        let rendered = error.to_string();
        assert!(rendered.contains("sniffer.port-whitelist"));
        assert!(!rendered.contains("99999"));
    }
}
