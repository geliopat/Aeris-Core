//! Этап 12 (стадия 4 — прод-бундл резолвера, синхронно с 12-14) —
//! `dns_bundle`: композиция «документ (сырец) → [`ResolverInjections`]»
//! для фабрики [`build_resolver`](crate::dns_runtime::build_resolver).
//!
//! # Shape
//!
//! Фабрика ИНЪЕКЦИЙ НЕ СТРОИТ («the factory NEVER builds them
//! itself» — dns_runtime.rs:11); этот модуль — недостающий прод-слой
//! сборки (развед-карта 30.12: все четыре компонента имеют прод-
//! конструкторы, сборки «документ → бундл» и НЕ-тестовых вызовов
//! нет вообще):
//!
//! [`compose_resolver_injections`] — бундл из ОТМАПЛЕННОГО сырца
//! ([`RawDnsConfig`](aeris_dns::RawDnsConfig) — результат
//! `map_from_document`, fail-closed сам по себе) + ЗНАЧЕНИЯ env-гейта
//! (`DISABLE_SYSTEM_HOSTS` — чтение `std::env::var` остаётся в
//! проводке `service_mode`; D-54: бундл чист и тестируем):
//!
//! bootstrap: [`map_bootstrap_servers`] — чистая карта списка
//! `default-nameserver` → серверы цепи. Запись выражается только
//! как [`EndpointKind::Plain`] (голый IP / `udp://`): порт из
//! записи, иначе 53 (прецеденты: diagnostics.rs:104,
//! aeris-dns ech.rs:79-88). [`EndpointKind::System`] — ЗАПРЕЩЁН в
//! bootstrap-цепи (D-36: системный резолвер не используется);
//! `Tcp` — цепь BootstrapResolver UDP-first, тихое добавление
//! UDP-попытки = скрытая семантика; зашифрованные и спец-виды —
//! типизированный ОТКАЗ (статическая лексика класса, БЕЗ значений
//! записи). Fail-closed: НЕ тихое сокращение цепи. AUD-T2-23:
//! `#GROUP`-суффикс — маршрутная намеренность записи (паритет
//! `NameServer.ProxyName`, util.go:116-139): едет в
//! [`BootstrapServer::group`](aeris_dns::BootstrapServer::group) и
//! на резолве диалится ЧЕРЕЗ роутер-шов (без шва — fail closed),
//! НИКОГДА не отбрасывается в прямой диал.
//!
//! tls: системный траст Windows (обёртка-прецедент
//! `aeris-dns/tests/dns_live_interop.rs:166-170`). cache:
//! `DnsCache::new()`. system_hosts: чистый гейт
//! [`system_hosts_enabled`](aeris_dns::system_hosts_enabled)
//! (флаг `use-system-hosts` + значение env) → `HostsFile::new()`
//! либо `None`.
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - ПУСТОЙ `default-nameserver` → пустая цепь (fail-closed на
//!   резолве). Дефолты эталона (mihomo config.go:523-528 — публичные
//!   DNS) — скрытый fallback: НЕ переносятся без решения владельца
//!   (наблюдение зафиксировано в журнале этапа 12);
//! - `check()` НЕ предполагается (дисциплина билдеров): маппер
//!   валидирует формы выше, бундл — защитная fail-closed проверка
//!   (неисправная запись — типизированная ошибка, не паника);
//! - второй прод-путь резолвера НЕ создаётся (один путь —
//!   синхронизация с 12-14): проводка `service_mode` (чтение env,
//!   жизненный цикл DNS-модуля) — следующий срез.
//!
//! No new external dependencies; no new graph edges (aeris-dns /
//! aeris-tls предшествовали).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use aeris_dns::{
    BootstrapResolver, BootstrapServer, DnsCache, EndpointKind, HostsFile, RawDnsConfig,
    TlsConfigProvider, parse_endpoint, system_hosts_enabled,
};

use crate::dns_runtime::ResolverInjections;

/// The plain-DNS port (mihomo `parsePureDNSServer` semantics: bare
/// IP → udp://:53; the Aeris precedents — diagnostics.rs:104,
/// aeris-dns ech.rs:79-88).
const DNS_PORT: u16 = 53;

/// The bundle failure (typed, value-free — the dns_runtime error
/// discipline: структурная причина, НИКОГДА значения записи).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolverBundleError {
    /// The bootstrap entry cannot express itself as a plain-socket
    /// bootstrap chain (вид: статическая лексика класса — `system`
    /// запрещён D-36, `tcp` — UDP-first цепь, зашифрованные/спец-
    /// виды — вне bootstrap-слоя).
    BootstrapEntryInexpressible {
        /// The entry position (структурный индекс — не значение).
        index: usize,
        /// The static kind-class vocabulary.
        kind: &'static str,
    },
    /// The entry is malformed (защитная ветвь: маппер валидирует
    /// формы выше — достижима при прямом вызове бундла без маппера).
    BootstrapEntryMalformed {
        /// The entry position (структурный индекс).
        index: usize,
    },
}

impl std::fmt::Display for ResolverBundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BootstrapEntryInexpressible { index, kind } => write!(
                f,
                "dns bundle: the bootstrap entry #{index} cannot express itself as a \
                 plain-socket bootstrap chain (kind class: {kind})"
            ),
            Self::BootstrapEntryMalformed { index } => {
                write!(f, "dns bundle: the bootstrap entry #{index} is malformed")
            }
        }
    }
}

impl std::error::Error for ResolverBundleError {}

/// The static kind-class vocabulary (структурная лексика — НЕ
/// значение записи).
fn kind_class(kind: &EndpointKind) -> &'static str {
    match kind {
        EndpointKind::Doh => "doh",
        EndpointKind::DohPlain => "doh-plain",
        EndpointKind::Dot => "dot",
        EndpointKind::Doq => "doq",
        EndpointKind::Tcp => "tcp",
        EndpointKind::System => "system",
        EndpointKind::Dhcp(_) => "dhcp",
        EndpointKind::Rcode(_) => "rcode",
        EndpointKind::Plain => "plain",
    }
}

/// The pure bootstrap mapping (тестируемая серцевина бундла):
/// список `default-nameserver` → члены цепи. Fail-closed:
/// неисправная запись — [`ResolverBundleError::BootstrapEntryMalformed`];
/// невыразимая как plain-сокетная цепь —
/// [`ResolverBundleError::BootstrapEntryInexpressible`]. Пустой
/// список — пустая цепь (честное состояние: fail-closed на резолве).
///
/// AUD-T2-23: `#GROUP`-суффикс — маршрутная намеренность записи
/// (паритет `NameServer.ProxyName`, util.go:116-139 — адаптер едет
/// в КАЖДЫЙ клиент): цель едет в [`BootstrapServer::group`] и на
/// резолве диалится ЧЕРЕЗ роутер-шов (фабрика инъекций —
/// `build_parts`; без шва — fail closed), НИКОГДА не отбрасывается
/// в прямой диал.
pub fn map_bootstrap_servers(list: &[String]) -> Result<Vec<BootstrapServer>, ResolverBundleError> {
    let mut servers = Vec::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        let endpoint = parse_endpoint(entry)
            .map_err(|_| ResolverBundleError::BootstrapEntryMalformed { index })?;
        match endpoint.kind {
            EndpointKind::Plain => {
                // parse_endpoint гарантирует IP-литерал для Plain —
                // защитная повторная проверка (бундл НЕ предполагает
                // вышестоящий гейт).
                let ip = endpoint
                    .host
                    .parse::<IpAddr>()
                    .map_err(|_| ResolverBundleError::BootstrapEntryMalformed { index })?;
                servers.push(BootstrapServer {
                    addr: SocketAddr::new(ip, endpoint.port.unwrap_or(DNS_PORT)),
                    // AUD-T2-23: маршрутная намеренность (#GROUP)
                    // выживает карту.
                    group: endpoint.group,
                });
            }
            other => {
                return Err(ResolverBundleError::BootstrapEntryInexpressible {
                    index,
                    kind: kind_class(&other),
                });
            }
        }
    }
    Ok(servers)
}

/// The production bundle (срез прод-бундла): ОТМАПЛЕННЫЙ сырец +
/// значение env-гейта → инъекции фабрики. Потребление (прод-путь
/// doc → `map_from_document` → этот бундл → `build_resolver`) —
/// следующий срез (проводка `service_mode`).
pub fn compose_resolver_injections(
    raw: &RawDnsConfig,
    disable_hosts_env: Option<&str>,
) -> Result<ResolverInjections, ResolverBundleError> {
    let bootstrap = BootstrapResolver::new(map_bootstrap_servers(&raw.default_nameserver)?);
    // Системный траст Windows (прод-форма; обёртка — прецедент
    // dns_live_interop.rs:166-170: голый ClientConfig → Arc +
    // String-ошибка).
    let tls: TlsConfigProvider = Arc::new(|| {
        aeris_tls::system_client_config()
            .map(Arc::new)
            .map_err(|err| err.to_string())
    });
    let cache = DnsCache::new();
    // Чистый гейт (значение env — инъекция вызывающей стороны):
    // флаг `use-system-hosts` И НЕ-truthy значение
    // `DISABLE_SYSTEM_HOSTS` (мусор «не отключает» —
    // parse_bool_compat-семантика эталона).
    let system_hosts = if system_hosts_enabled(raw.use_system_hosts, disable_hosts_env) {
        Some(HostsFile::new())
    } else {
        None
    };
    Ok(ResolverInjections {
        bootstrap,
        tls,
        cache,
        system_hosts,
        endpoint_router: None,
    })
}

/// The production LAN-address probe (стадия 4, срез 12-14-i): the
/// hosts `lan`-marker injection source (D-54 — the mapper takes the
/// injection only, dns_config.rs:70-75). The probe enumerates the
/// interface addresses (mihomo parity: `net.InterfaceAddrs` —
/// config.go:1155-1165; the loopback/link-local filter rides the
/// EXPANSION (`lan_ip`, dns_config.rs:719-725) — the probe injects
/// EVERY enumerated unicast address, the expansion decides). The
/// enumeration failure is an honest refusal (прецедент
/// `occupied_adapter_names` в живой проводке); на не-Windows
/// энумерация отказывает fail-closed (стаб крейта).
pub fn probe_lan_addresses() -> Result<Vec<IpAddr>, String> {
    let adapters = aeris_iphlpapi::adapters_full()
        .map_err(|error| format!("the interface enumeration: {error}"))?;
    let mut addresses = Vec::new();
    for adapter in &adapters {
        for record in &adapter.unicast {
            // The winsock family grammar (aeris-iphlpapi раскладка:
            // AF_INET=2 / AF_INET6=23; прочие семьи — мимо).
            match record.family {
                2 if record.addr.len() == 4 => {
                    addresses.push(IpAddr::V4(Ipv4Addr::new(
                        record.addr[0],
                        record.addr[1],
                        record.addr[2],
                        record.addr[3],
                    )));
                }
                23 if record.addr.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.addr);
                    addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_config::map_from_document;
    use crate::dns_runtime::build_resolver;
    use aeris_config::ConfigDocument;

    /// The mapped-сырец-фикстура (маппер fail-closed сам по себе —
    /// валидный dns-маппинг).
    fn mapped(yaml: &str) -> crate::dns_config::DnsMapping {
        let doc = ConfigDocument::parse(yaml.to_owned()).expect("parse");
        map_from_document(&doc, &[]).expect("map")
    }

    // ===== чистая карта записей =====

    #[test]
    fn bare_ip_maps_to_port_53() {
        let list = vec!["223.5.5.5".to_owned()];
        let servers = map_bootstrap_servers(&list).expect("maps");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].addr.port(), DNS_PORT);
        assert_eq!(servers[0].addr.ip().to_string(), "223.5.5.5");
        assert_eq!(servers[0].group, None);
    }

    #[test]
    fn udp_scheme_forms_carry_their_port() {
        let list = vec![
            "udp://1.1.1.1:5353".to_owned(),
            "udp://223.5.5.5".to_owned(),
            "udp://[2001:db8::1]:5353".to_owned(),
        ];
        let servers = map_bootstrap_servers(&list).expect("maps");
        assert_eq!(servers[0].addr.port(), 5353);
        assert_eq!(servers[1].addr.port(), DNS_PORT);
        assert_eq!(servers[2].addr.ip().to_string(), "2001:db8::1");
        assert_eq!(servers[2].addr.port(), 5353);
    }

    #[test]
    fn group_suffix_rides_the_routing_intent() {
        // AUD-T2-23 (паритет `NameServer.ProxyName`,
        // util.go:116-139): `#GROUP`-суффикс НЕ отбрасывается —
        // цель едет в запись цепи (на резолве диалится через шов,
        // БЕЗ шва — fail closed; прямой диал = потеря намеренности).
        let list = vec![
            "udp://192.0.2.53#GROUP".to_owned(),
            "192.0.2.54#DIRECT".to_owned(),
        ];
        let servers = map_bootstrap_servers(&list).expect("maps");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].addr, "192.0.2.53:53".parse().expect("addr"));
        assert_eq!(servers[0].group.as_deref(), Some("GROUP"));
        assert_eq!(servers[1].addr, "192.0.2.54:53".parse().expect("addr"));
        assert_eq!(servers[1].group.as_deref(), Some("DIRECT"));
        // Путь не-Plain видов остаётся отказом (класс вида — без
        // значений записи; суффикс группы класс НЕ меняет).
        let list = vec!["https://1.1.1.1#GROUP".to_owned()];
        assert_eq!(
            map_bootstrap_servers(&list).expect_err("doh refuses"),
            ResolverBundleError::BootstrapEntryInexpressible {
                index: 0,
                kind: "doh"
            }
        );
    }

    #[test]
    fn system_entries_refuse_the_mapping() {
        // D-36: системный резолвер запрещён в bootstrap-цепи —
        // честный ОТКАЗ (тихий пропуск сократил бы цепь).
        let list = vec!["system".to_owned()];
        let err = map_bootstrap_servers(&list).expect_err("system refuses");
        assert_eq!(
            err,
            ResolverBundleError::BootstrapEntryInexpressible {
                index: 0,
                kind: "system"
            }
        );
    }

    #[test]
    fn encrypted_and_special_kinds_refuse() {
        // Зашифрованные формы и TCP-only — вне plain-сокетной цепи
        // (тихое добавление UDP-попытки = скрытая семантика).
        for (entry, kind) in [
            ("https://1.1.1.1", "doh"),
            ("tls://1.1.1.1", "dot"),
            ("quic://1.1.1.1", "doq"),
            ("tcp://1.1.1.1", "tcp"),
            ("dhcp://eth0", "dhcp"),
            ("rcode://refused", "rcode"),
        ] {
            let list = vec![entry.to_owned()];
            let err = map_bootstrap_servers(&list).expect_err("refuses");
            assert_eq!(
                err,
                ResolverBundleError::BootstrapEntryInexpressible { index: 0, kind },
                "запись {entry}"
            );
        }
    }

    #[test]
    fn malformed_entries_refuse_with_positions() {
        // «IP:порт» БЕЗ схемы — BadEndpoint парсера (эталон: чистый
        // IP); произвольный текст — тоже.
        for entry in ["223.5.5.5:5353", "not-an-ip"] {
            let list = vec![entry.to_owned()];
            let err = map_bootstrap_servers(&list).expect_err("malformed");
            assert_eq!(
                err,
                ResolverBundleError::BootstrapEntryMalformed { index: 0 },
                "запись {entry}"
            );
        }
        // Позиция — структурный индекс второй записи.
        let list = vec!["223.5.5.5".to_owned(), "oops".to_owned()];
        assert_eq!(
            map_bootstrap_servers(&list).expect_err("second refuses"),
            ResolverBundleError::BootstrapEntryMalformed { index: 1 }
        );
    }

    #[test]
    fn an_empty_list_composes_an_empty_chain() {
        // Пустой список — пустая цепь (честное состояние:
        // fail-closed на резолве; дефолты эталона — скрытый
        // fallback, не переносятся).
        assert!(map_bootstrap_servers(&[]).expect("empty maps").is_empty());
    }

    // ===== бундл из отмапленного сырца =====

    const DNS_YAML: &str = "mode: rule\ndns:\n  enable: true\n  default-nameserver:\n    - 223.5.5.5\n    - udp://1.1.1.1:5353\n";

    #[test]
    fn the_bundle_composes_from_the_mapped_document() {
        let mapping = mapped(DNS_YAML);
        let bundle = compose_resolver_injections(&mapping.raw, None).expect("compose");
        // Наблюдаемые поверхности бундла (ручной Debug прячет
        // провайдер — dns_runtime.rs:104-113).
        assert!(bundle.cache.is_empty());
        assert!(
            bundle.system_hosts.is_some(),
            "гейт по умолчанию: флаг true + env отсутствует"
        );
        let rendered = format!("{bundle:?}");
        assert!(rendered.contains("<the TLS provider>"));
        assert!(rendered.contains("<the bootstrap chain>"));
    }

    #[test]
    fn the_system_hosts_gate_works_both_ways() {
        let mapping = mapped(DNS_YAML);
        // Env-мусор «не отключает» (parse_bool_compat-семантика
        // эталона: garbage → не disabled).
        assert!(
            compose_resolver_injections(&mapping.raw, Some("x"))
                .expect("compose")
                .system_hosts
                .is_some()
        );
        // Truthy-значения отключают слой.
        for env in ["1", "t", "TRUE", "true", "True"] {
            assert!(
                compose_resolver_injections(&mapping.raw, Some(env))
                    .expect("compose")
                    .system_hosts
                    .is_none(),
                "env {env}"
            );
        }
        // Флаг выключен — слой detached независимо от env.
        let off = mapped(
            "mode: rule\ndns:\n  enable: true\n  use-system-hosts: false\n  \
             default-nameserver:\n    - 223.5.5.5\n",
        );
        assert!(
            compose_resolver_injections(&off.raw, None)
                .expect("compose")
                .system_hosts
                .is_none()
        );
    }

    #[test]
    fn an_inexpressible_entry_refuses_the_whole_bundle() {
        // Fail-closed: одна невыразимая запись — ОТКАЗ композиции
        // (НЕ тихое сокращение цепи).
        let mapping =
            mapped("mode: rule\ndns:\n  enable: true\n  default-nameserver:\n    - system\n");
        assert_eq!(
            compose_resolver_injections(&mapping.raw, None).expect_err("refuses"),
            ResolverBundleError::BootstrapEntryInexpressible {
                index: 0,
                kind: "system"
            }
        );
    }

    #[test]
    fn the_bundle_feeds_the_factory() {
        // Потребляемость: прод-путь doc → map → bundle → factory цел.
        let mapping = mapped(DNS_YAML);
        let injections = compose_resolver_injections(&mapping.raw, None).expect("compose");
        let resolver = build_resolver(&mapping.raw, injections).expect("factory");
        // Честный факт сборки (лестница типов — не паника).
        let _ = resolver;
    }

    #[test]
    fn an_absent_dns_section_composes_an_empty_bootstrap() {
        // Секция отсутствует — дефолты маппера (пустой список):
        // пустая цепь, бундл честен (гейт hosts — дефолт true).
        let mapping = mapped("mode: rule\n");
        let bundle = compose_resolver_injections(&mapping.raw, None).expect("compose");
        assert!(bundle.system_hosts.is_some());
        assert!(bundle.cache.is_empty());
    }

    // ===== LAN-проба (стадия 4, срез 12-14-i) =====

    /// The probe enumerates the host interfaces without error (живой
    /// хост; на не-Windows стаб отказывает fail-closed — честная
    /// ветка вне этого гейта).
    #[cfg(windows)]
    #[test]
    fn the_lan_probe_enumerates_the_host_interfaces() {
        let addresses = probe_lan_addresses().expect("the enumeration resolves");
        // Форма: на любом живом Windows-хосте адаптер с unicast-
        // адресом есть (как минимум loopback — он ИНЖЕКТИРУЕТСЯ:
        // фильтр не-loopback/не-link-local живёт в РАЗВЁРТКЕ
        // `lan_ip`, паритет config.go:1161 — решение пробы НЕ
        // фильтровать).
        assert!(
            !addresses.is_empty(),
            "the host enumerates at least one unicast address"
        );
    }

    /// The probe keeps the loopback (фильтр применения — не её
    /// решение): проба ЗЕРКАЛИТ энумерацию — каждый unicast-адрес
    /// адаптеров присутствует в выводе (фильтр не-loopback/не-
    /// link-local живёт в РАЗВЁРТКЕ `lan_ip`, паритет
    /// config.go:1161).
    #[cfg(windows)]
    #[test]
    fn the_lan_probe_mirrors_the_enumeration_without_a_filter() {
        let addresses = probe_lan_addresses().expect("the enumeration resolves");
        let enumerated: Vec<IpAddr> = aeris_iphlpapi::adapters_full()
            .expect("the enumeration resolves")
            .iter()
            .flat_map(|adapter| adapter.unicast.iter())
            .filter_map(|record| match record.family {
                2 if record.addr.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
                    record.addr[0],
                    record.addr[1],
                    record.addr[2],
                    record.addr[3],
                ))),
                23 if record.addr.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.addr);
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            addresses.len(),
            enumerated.len(),
            "the probe mirrors the enumeration (НИКАКОГО фильтра)"
        );
    }
}
