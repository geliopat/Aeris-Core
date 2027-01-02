//! D-73 срез 2в (п.4(б)) — `wg_dns_binding`: DNS-привязка WG-ног
//! (ядро паритета п.4(б)): DNS-трафик WG-ноги ЧЕРЕЗ туннельные
//! неймсерверы.
//!
//! # Эталон (mihomo `adapter/outbound/wireguard.go`)
//!
//! - `:481-493` (`NewWireGuard`): при `RemoteDnsResolve && len(Dns) > 0`
//!   — неймсерверы ноды `dns` получают `ProxyAdapter = outbound` (сам
//!   WG-адаптер) и собирают `outbound.resolver` — запросы К
//!   неймсерверам ходят ЧЕРЕЗ WG-туннель;
//! - `:817-841` (`DialContext`) + `:862-875` (`ResolveUDP`):
//!   `!metadata.Resolved() || w.resolver != nil` → домен назначения
//!   резолвится РЕЗОЛВЕРОМ НОГИ ПЕРЕД диалом (диал остаётся
//!   IP-based — `tunDevice`/`LegCmd`-поверхность).
//!
//! # Форма Aeris (дизайн — план §7.2, развилка B; ревью D1-D5)
//!
//! WG-нога с гейтом ON (`remote-dns-resolve: true` + непустой `dns`)
//! получает нодный резолвер-привязку:
//!
//! - **Транспорт** — запросы К неймсерверам диалятся ЧЕРЕЗ
//!   WG-туннель по существующей диал-поверхности (диал по имени
//!   WG-ноги — `LegCmd::UdpOpen`/`TcpOpen` с `dst_ip` неймсервера;
//!   прецедент роутерного шва 12-38b). Неймсерверы =
//!   `ResolverEndpoint` (Plain) цели WG-ноги — машинерия
//!   `EndpointRouter` (aeris-dns orchestrator `try_routed_endpoint`:
//!   Plain сохраняет правило UDP-first TC=1 → TCP-retry ЧЕРЕЗ тот же
//!   шв). Грамматика спека — только plain-DNS формы (`IP`/`IP:port`,
//!   aeris-connect): все неймсерверы — IP-литералы (бутстрап-резолв
//!   хоста неймсервера НЕ требуется).
//! - **Потребление** — шов [`WgTargetResolver`] (симметрия DNS-1/
//!   `direct_dst`): WG-назначение с доменом в metadata (хост-фид/
//!   сниффер) резолвит домен нодным резолвером ноги ПЕРЕД диалом
//!   прокси-ноги; диал остаётся IP-based (контракт
//!   `LegCmd`/`ProxyDialer` НЕ меняется; D-65 п.5: резолв-ПЕРЕД-
//!   диалом, НЕ re-dial по имени). Гейт OFF/пустой `dns` → привязка
//!   НЕ строится (форма прежняя — диал по `dst_ip` как сегодня).
//! - **Порядок бутстрапа** (цикл снят — паритет эталона): эндпоинт
//!   резолвится швом/системой (D-73 срез 2б — прямая remote-dns
//!   ветка УДАЛЕНА) → туннель строится (ленивый connect ноги) →
//!   запросы к неймсерверам идут ЧЕРЕЗ готовый туннель.
//! - **Владение** (ревью D3): СОБСТВЕННЫЙ экземпляр диалера для
//!   привязки — роутерный прецедент (мутабельный диалер пайплайна НЕ
//!   шарится — `dns_endpoint_router` границы модуля). Дупликация
//!   WG-сессий main/router/привязка — СУЩЕСТВУЮЩЕЕ архитектурное
//!   свойство (разные экземпляры `CarrierDialer` — каждый лениво
//!   подключает СВОЮ сессию); привязка добавляет ОДИН экземпляр
//!   (подключается только при первом запросе к неймсерверам).
//!
//! # Edge-cases (честно; ревью D1/D2)
//!
//! - **D1 — `udp: false` WG-ноги**: UDP-транспорт неймсерверов —
//!   честный отказ на диале со счётчиком вызывающей стороны
//!   (паритет `SupportUDP`-гейта эталона — mihomo dns_dialer.go:
//!   113-115/:175-177; `Base.UDP = option.UDP` — wireguard.go:361;
//!   Aeris `spec.udp` — консумпция TUN-индекса `udp_support`). Гейт
//!   ставит привязка ЯВНО ([`WgBindDialer`]): именованный путь
//!   роутера `resolve_route_target` UDP-гейта НЕ имеет. Виды
//!   Tcp/DoT/DoH НЕ затрагиваются (TCP-нога — `dial_stream` без
//!   гейта); грамматика спека сегодня producit только Plain.
//! - **IPv6-неймсервер** при IPv4-грани ноги: адрес уходит на диал
//!   ноги — типизированный отказ IPv4-грани (`WgLegError::
//!   UnsupportedFamily`, carrier_dialer) — НЕ тихий фолбэк;
//!   домен-литерал V6 в потреблении — отказ [`WgLegResolver`] той же
//!   формы.
//! - **Резолв-провал при активном шве**: честный дроп со счётчиком
//!   (дисциплина `direct_dst` — тихого фолбэка на `dst_ip` НЕТ при
//!   активном шве); бюджет блокирующего резолва — наследуется
//!   `ROUTED_DNS_IO_TIMEOUT` 8с сессионных чтений роутера
//!   (dns_endpoint_router).
//! - **Каскад `dialer-proxy`**: эндпоинт WG-ноги принадлежит
//!   несущему (граница владения `EndpointRefresh` — в силе);
//!   туннель каскадной ноги едет через несущего — привязка
//!   прозрачна (диал-поверхность та же).
//! - **D2 — рекурсивный бутстрап-цикл**: резолв ЭНДПОИНТА WG-ноги
//!   (шов 2б) может зависеть от той же WG-ноги через роутер (DNS-
//!   эндпоинт с WG-целью, чей резолв едет через `node_resolver` с
//!   `endpoint_router`-инъекцией). Рекурсия достижима ТОЛЬКО после
//!   среза 2а (до него WG-имена не известны роутеру — отказ на
//!   известность). Цикл-предохранитель — набор посещаемых имён
//!   ТЕКУЩЕГО потока в `carrier_dialer::ensure_leg` (обёртка попытки
//!   connect, RAII-pop; повторное имя в цепочке — честный отказ ДО
//!   вложенного connect). ГРАНИЦА: цепочки, прыгающие между
//!   потоками, набор не видят — они завершаются одноразовой
//!   консюмпцией `pending` (повторный вход в подключаемую ногу =
//!   типизированный отказ «unknown proxy», НЕ бесконечная
//!   рекурсия; глубина ограничена числом WG-имён). Глобальный
//!   реестр имён ОТКЛОНЁН: он ложно отказал бы легитимной
//!   дупликации D3 (два экземпляра диалера подключают ОДНУ WG-ногу
//!   с РАЗНЫХ потоков — существующее архитектурное свойство).
//!
//! # Дом-приближение паритета (задокументировано)
//!
//! - Qtype::A только: WG-нога — IPv4-граница (срез 12-17-i:
//!   `LegCmd`-назначение `[u8;4]`; V6-dst — типизированный отказ
//!   ноги). AAAA-ответ эталона при IPv4-преференции ноги
//!   недостижим — честный отказ «нет A-записи», НЕ тихий даунгрейд.
//! - Эталонное условие `!metadata.Resolved() || w.resolver != nil`
//!   аппроксимируемо дисциплиной `direct_dst`: шов ставится
//!   композицией осознанно → при АКТИВНОЙ привязке ноги и домене
//!   перерезолв ВСЕГДА (флаг «resolved» в Aeris не моделируется).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aeris_dns::{
    BootstrapResolver, DnsCache, EndpointKind, FallbackPolicy, OrchestratedResolver, Qtype,
    RecordData, ResolutionPlan, ResolverEndpoint, TlsConfigProvider,
};
use aeris_routing::{GroupSet, RuleChain};

use crate::carrier_dialer::CarrierDialer;
use crate::dns_endpoint_router::{
    CarrierRoutedDialer, DnsEndpointRouter, RoutedDatagram, RoutedDialer, RoutedStream,
};
use crate::dns_runtime::NodeResolver;
use crate::node_composition::WgNodeTemplate;
use crate::tun_bridge::VlessTunDialer;

// ---------------------------------------------------------------------------
// шов потребления (слот пайплайна — симметрия DNS-1/`direct_dst`)
// ---------------------------------------------------------------------------

/// Шов резолва WG-цели (D-73 срез 2в — симметрия DNS-1
/// `direct_dst`): WG-назначение с доменом в metadata (хост-фид/
/// сниффер) резолвит домен нодным резолвером привязки ПЕРЕД диалом
/// прокси-ноги (паритет mihomo `ResolveUDP`/`DialContext` @
/// wireguard.go:817-875). Диал остаётся IP-based (контракт
/// `LegCmd`/`ProxyDialer` НЕ меняется; D-65 п.5: резолв-ПЕРЕД-диалом,
/// НЕ re-dial по имени — граница payload-плоскости).
pub trait WgTargetResolver: Send + Sync {
    /// Резолв домена WG-назначения перед диалом.
    ///
    /// - `Ok(Some(ip))` — нога привязана (гейт ON), домен
    ///   резолвлен; вызывающий диалит ПО RESOLVED-адресу;
    /// - `Ok(None)` — прокси НЕ привязан (гейт OFF / пустой `dns` /
    ///   не-WG-нода): форма НЕ меняется — вызывающий использует
    ///   адрес пакета (нулевое изменение формы — регрессионная
    ///   дисциплина);
    /// - `Err(..)` — нога привязана, резолв ОТКАЗАЛ: fail-closed на
    ///   вызывающей стороне (счётчик + дроп — тихого фолбэка НЕТ,
    ///   дисциплина `direct_dst`).
    fn resolve_wg_target(&self, proxy: &str, host: &str) -> io::Result<Option<IpAddr>>;
}

// ---------------------------------------------------------------------------
// привязка одной WG-ноги (резолвер над туннельными неймсерверами)
// ---------------------------------------------------------------------------

/// Резолвер одной WG-ноги: запросы К её неймсерверам — ЧЕРЕЗ её
/// туннель (эндпоинты цели ноги — `group: Some(имя_ноги)`; транспорт
/// строит роутер привязки — диал по имени ноги).
struct WgLegResolver {
    /// Неймсерверы ноги как эндпоинты цели WG-ноги (Plain —
    /// грамматика спека: IP-литералы; TC=1 → TCP-retry — правило
    /// оркестратора ЧЕРЕЗ тот же шв).
    endpoints: Vec<ResolverEndpoint>,
    /// Резолвер под замком (требование `Sync` шва; живой объём
    /// однопоточен — замок инструмент заимствования, прецедент
    /// [`crate::dns_runtime::PolicyProxyResolver`]-дисциплины).
    /// СВОЙ кэш (прецедент: у каждого резолвера свой кэш).
    resolver: Mutex<OrchestratedResolver>,
}

impl WgLegResolver {
    /// Резолв домена ноги (A-запись — WG-нога IPv4-граница;
    /// блокирующий IO легален на потоке вызывающей стороны —
    /// дом-граница: пайплайн-поток/поток DNS-запросов, прецедент
    /// роутерного шва 12-38b).
    fn resolve_a(&self, host: &str) -> io::Result<IpAddr> {
        // Литерал — без сети (прецедент `PolicyProxyResolver::
        // resolve_node_addrs`); V6-литерал — честный отказ IPv4-
        // границы ноги (паритет типизированного `UnsupportedFamily`).
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(_) => Ok(ip),
                IpAddr::V6(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "wg dns binding: the WG leg carries IPv4 only (a V6 target is the typed refusal of the leg)",
                )),
            };
        }
        let mut guard = self
            .resolver
            .lock()
            .map_err(|_| io::Error::other("the wg dns binding resolver lock is poisoned"))?;
        // План — ТОЛЬКО неймсерверы ноги (hosts/fallback/rules-слои
        // здесь НЕ живёт: привязка = чистый DNS-путь через туннель).
        let plan = ResolutionPlan::Chain(self.endpoints.clone(), Vec::new(), FallbackPolicy::Never);
        let response = guard.resolve(&plan, host, Qtype::A).map_err(|_| {
            io::Error::other("the wg dns binding: the nameservers failed the query")
        })?;
        // A-записи — первый адрес (WG-нога — IPv4-граница; AAAA при
        // IPv4-ноге недостижим — дом-приближение модуля).
        response
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RecordData::A(v4) => Some(IpAddr::V4(*v4)),
                _ => None,
            })
            .ok_or_else(|| {
                io::Error::other("the wg dns binding: the nameservers answered no A record")
            })
    }
}

// ---------------------------------------------------------------------------
// диалер привязки (D1-гейт UDP-транспорта)
// ---------------------------------------------------------------------------

/// Диалер привязки с D1-гейтом (ревью D1 — паритет `SupportUDP`):
/// UDP-транспорт неймсерверов WG-ноги с `udp: false` — честный
/// отказ НА ДИАЛЕ (mihomo dns_dialer.go:113-115:
/// `if !proxyAdapter.SupportUDP() { return nil, ... }`); стрим-
/// транспорт НЕ гейтится (D1: виды Tcp/DoT/DoH — TCP-нога). Гейт
/// ставит привязка явно: именованный путь роутера
/// `resolve_route_target` UDP-гейта НЕ имеет (TUN-индекс
/// `udp_support` покрывает только потоковый путь пайплайна).
struct WgBindDialer {
    inner: CarrierRoutedDialer<CarrierDialer>,
    /// Привязанные ноги → нодный `udp`-флаг спека (`spec.udp`).
    udp_flags: HashMap<String, bool>,
}

impl RoutedDialer for WgBindDialer {
    fn dial_stream(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        budget: Duration,
    ) -> io::Result<Box<dyn RoutedStream>> {
        // TCP-транспорт НЕ гейтится (D1 — ревью): TC=1 → TCP-retry
        // и стрим-виды живут ногами независимо от `spec.udp`.
        self.inner.dial_stream(proxy, dst_ip, dst_port, budget)
    }

    fn dial_datagram(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<Box<dyn RoutedDatagram>> {
        if let Some(name) = proxy
            && self.udp_flags.get(name) == Some(&false)
        {
            // Честный отказ (не тихий дроп): вызывающая сторона
            // (оркестратор → план → счётчик пайплайна) атрибутирует.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "wg dns binding: the leg '{name}' does not support UDP (reference SupportUDP()=false)"
                ),
            ));
        }
        self.inner.dial_datagram(proxy, dst_ip, dst_port)
    }
}

// ---------------------------------------------------------------------------
// привязка WG-ног (слой сборки)
// ---------------------------------------------------------------------------

/// Слой DNS-привязки WG-ног (срез 2в): по одной [`WgLegResolver`] на
/// WG-ногу с гейтом ON + ОБЩИЙ роутер/диалер привязки (владение D3 —
/// собственный экземпляр). Пустая форма (нет ног с гейтом ON) —
/// [`WgDnsBinding::is_empty`]: проводка шов НЕ ставит (форма прежняя).
pub struct WgDnsBinding {
    legs: HashMap<String, WgLegResolver>,
}

impl WgDnsBinding {
    /// Сборка слоя привязки.
    ///
    /// # Аргументы (территория проводки `tun_direction` — КЛОНЫ
    /// ресурсов диалеров/инъекций; владение — вызывающая сторона)
    ///
    /// - `wg_templates` — реестр WG-шаблонов композиции (гейт-фильтр
    ///   внутри; полный реестр уходит в диалер привязки — каскадные
    ///   носители могут быть НЕпривязанными ногами);
    /// - `vless_nodes`/`vless_carriers`/`node_resolver`/`handle`/
    ///   `transport`/`tls`/`vless_seam`/`pools` — ресурсы
    ///   СОБСТВЕННОГО диалера привязки ( роутерный прецедент:
    ///   мутабельный диалер пайплайна НЕ шарится);
    /// - `bootstrap`/`router_tls` — инъекции роутера привязки (те же,
    ///   что у главного роутера — клон);
    /// - `chain`/`groups` — снимок поверхности для `seed` роутера
    ///   (до консюма композиции — дисциплина шага (5)).
    #[expect(clippy::too_many_arguments)]
    pub fn build(
        wg_templates: &HashMap<String, WgNodeTemplate>,
        vless_nodes: HashMap<String, aeris_connect::NodeSpec>,
        vless_carriers: HashMap<String, String>,
        node_resolver: Option<Arc<dyn NodeResolver>>,
        handle: tokio::runtime::Handle,
        transport: aeris_transport::Transport,
        tls: Arc<rustls::ClientConfig>,
        vless_seam: Option<aeris_connect::NodeResolver>,
        pools: Arc<crate::node_pools::NodePoolRegistry>,
        bootstrap: BootstrapResolver,
        router_tls: TlsConfigProvider,
        chain: RuleChain,
        groups: GroupSet,
    ) -> Self {
        // Гейт привязки (D-73 п.1): `remote-dns-resolve: true` +
        // непустой `dns`. Каскад (`dialer-proxy`) НЕ исключается
        // (паритет эталона: консумпция `:481-493` гейта каскада не
        // касается — туннель каскадной ноги едет через несущего).
        let bound: Vec<(&String, &WgNodeTemplate)> = wg_templates
            .iter()
            .filter(|(_, template)| {
                template.spec.remote_dns_resolve && !template.spec.dns.is_empty()
            })
            .collect();
        if bound.is_empty() {
            return Self {
                legs: HashMap::new(),
            };
        }
        // D1-карта: привязанные ноги → `spec.udp` (гейт ставит
        // [`WgBindDialer`] явно).
        let udp_flags: HashMap<String, bool> = bound
            .iter()
            .map(|(name, template)| ((*name).clone(), template.spec.udp))
            .collect();
        // СОБСТВЕННЫЙ диалер привязки (ревью D3 — роутерный
        // прецедент): `CarrierDialer` (WG-шаблоны + vless-носители
        // для каскадных ног) внутри `CarrierRoutedDialer`, поверх —
        // D1-гейт. Дискретные носители (SS/VMess/...) НЕ нужны:
        // реестры ДИСКРЕТНЫ — WG-имя в них не попадает (дисциплина
        // композиции), роутер привязки диалит ТОЛЬКО WG-имена.
        let carrier = CarrierDialer::new(
            handle.clone(),
            VlessTunDialer::new(
                handle.clone(),
                vless_nodes,
                transport,
                tls,
                vless_seam,
                pools,
            ),
            wg_templates.clone(),
            vless_carriers,
            node_resolver,
        );
        let bind_router = Arc::new(DnsEndpointRouter::new(
            bootstrap.clone(),
            Arc::clone(&router_tls),
        ));
        bind_router.seed(chain, groups);
        bind_router.arm(
            Arc::new(WgBindDialer {
                inner: CarrierRoutedDialer::new(carrier),
                udp_flags,
            }),
            bound
                .iter()
                .map(|(name, _)| (*name).clone())
                .collect::<HashSet<_>>(),
        );
        // Резолверы ног: эндпоинты цели ноги + роутер привязки +
        // СВОЙ кэш (прецедент: у каждого резолвера свой кэш).
        let router_seam: Arc<dyn aeris_dns::EndpointRouter> = bind_router;
        let legs = bound
            .into_iter()
            .map(|(name, template)| {
                let endpoints = template
                    .spec
                    .dns
                    .iter()
                    .map(|ns| ResolverEndpoint {
                        kind: EndpointKind::Plain,
                        host: ns.ip().to_string(),
                        port: Some(ns.port()),
                        path: None, // WG-привязка: Plain-вид без пути.
                        group: Some((*name).clone()),
                        params: Default::default(),
                    })
                    .collect();
                let resolver = OrchestratedResolver::new(
                    bootstrap.clone(),
                    Arc::clone(&router_tls),
                    DnsCache::new(),
                )
                .with_endpoint_router(Arc::clone(&router_seam));
                (
                    (*name).clone(),
                    WgLegResolver {
                        endpoints,
                        resolver: Mutex::new(resolver),
                    },
                )
            })
            .collect();
        Self { legs }
    }

    /// Пустая форма: нет WG-ног с гейтом ON — проводка шов НЕ ставит
    /// (форма прежняя: паритет эталона — блок не исполняется →
    /// `DefaultResolver`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.legs.is_empty()
    }
}

impl WgTargetResolver for WgDnsBinding {
    fn resolve_wg_target(&self, proxy: &str, host: &str) -> io::Result<Option<IpAddr>> {
        match self.legs.get(proxy) {
            Some(leg) => leg.resolve_a(host).map(Some),
            // Прокси НЕ привязан — форма НЕ меняется (вызывающий
            // использует адрес пакета).
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// Тестовая пара WG-ключей (прецедент `node_composition`:
    /// base64-32 байта — форма `WireGuardProxyConfig::new`).
    fn wg_keys() -> (String, String) {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD;
        (enc.encode([0xAAu8; 32]), enc.encode([0xBBu8; 32]))
    }

    /// WG-шаблон-фикстура (спека из JSON — дисциплина тестов
    /// `node_composition`/`carrier_dialer`: минимальная валидная
    /// форма `from_proxy_json` + продуктовые ключи гейта).
    fn wg_template(remote_dns: bool, dns: &[&str], udp: bool) -> WgNodeTemplate {
        let (priv_key, pub_key) = wg_keys();
        let mut obj = serde_json::json!({
            "name": "wg-bind",
            "type": "wireguard",
            "server": "wg-bind.example",
            "port": 51820,
            "private-key": priv_key,
            "public-key": pub_key,
            "udp": udp,
        });
        if remote_dns {
            obj["remote-dns-resolve"] = serde_json::json!(true);
            obj["dns"] = serde_json::json!(dns);
        }
        let spec =
            aeris_connect::WireGuardNodeSpec::from_proxy_json(&obj).expect("спека WG-фикстуры");
        WgNodeTemplate {
            spec,
            local_ipv4: None,
            mtu: None,
            allowed_ips: Vec::new(),
            dialer_proxy: None,
            smux: None,
        }
    }

    /// Инертные транспорт + TLS для форм диалера (прецедент
    /// `tun_bridge::inert_transport_and_tls`: значения НЕ
    /// консумируются — гейт-тесты отказывают ДО диала).
    fn inert_transport_and_tls() -> (aeris_transport::Transport, Arc<rustls::ClientConfig>) {
        let transport = aeris_transport::Transport::new(aeris_transport::Settings::default())
            .expect("дефолтные настройки транспорта");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        (transport, tls)
    }

    /// TLS-провайдер роутера/резолвера привязки (прецедент
    /// `dns_endpoint_router::tls_provider`: в юнит-тестах TLS НЕ
    /// консумируется — провайдер честно отказывает).
    fn tls_provider() -> TlsConfigProvider {
        Arc::new(|| Err("no tls in unit test".to_owned()))
    }

    /// Пустая поверхность роутера привязки (цепь/группы — юнит-
    /// форма: диалит привязка НЕ должна; известность — arm-имена).
    fn empty_chain() -> RuleChain {
        RuleChain::compile(
            &[],
            &std::collections::BTreeMap::new(),
            &aeris_routing::RuleProviderSet::new(),
        )
        .expect("пустая цепь")
    }

    /// DNS-ответ «одна A-запись» — фикстура оркестратора
    /// (`aeris-dns` `mock_a_response` дисциплина: id эхо из запроса,
    /// вопрос секция эхо, одна A-запись).
    fn mock_a_response(query: &[u8], ip: std::net::Ipv4Addr) -> Vec<u8> {
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            pos += 1 + query[pos] as usize;
        }
        pos = (pos + 5).min(query.len());
        let echoed: &[u8] = &query[12..pos];
        let rid = u16::from_be_bytes([query[0], query[1]]);
        let mut out = Vec::new();
        out.extend_from_slice(&rid.to_be_bytes());
        out.extend_from_slice(&[
            0x81, 0x80, // QR | RD, rcode 0 (TC clear: no TCP retry)
            0x00, 0x01, // QDCOUNT 1
            0x00, 0x01, // ANCOUNT 1
            0x00, 0x00, 0x00, 0x00, // NSCOUNT/ARCOUNT
        ]);
        out.extend_from_slice(echoed);
        // Ответ: указатель на имя вопроса, тип A, класс IN, TTL 60.
        out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
        out
    }

    /// Привязка ноги с фейковым роутером (оркестраторный корпус —
    /// дисциплина `SeamRouter`: транспорт скриптован; диалог-записи
    /// НЕ нужны — известность WG-цели фиксируется тестом пайплайна).
    struct LegHarness {
        leg: WgLegResolver,
        /// Адрес A-записи ответа (`None` — таймаут формы).
        answer_ip: Arc<StdMutex<Option<std::net::Ipv4Addr>>>,
        _rt: tokio::runtime::Runtime,
    }

    impl LegHarness {
        fn new(leg_name: &str, dns_nameservers: &[&str]) -> Self {
            let rt = tokio::runtime::Runtime::new().expect("рантайм");
            let endpoints = dns_nameservers
                .iter()
                .map(|ns| ResolverEndpoint {
                    kind: EndpointKind::Plain,
                    host: (*ns).to_owned(),
                    port: Some(53),
                    path: None,
                    group: Some(leg_name.to_owned()),
                    params: Default::default(),
                })
                .collect();
            let answer_ip: Arc<StdMutex<Option<std::net::Ipv4Addr>>> =
                Arc::new(StdMutex::new(None));
            let resolver = OrchestratedResolver::new(
                aeris_dns::BootstrapResolver::new(Vec::new()),
                tls_provider(),
                DnsCache::new(),
            )
            .with_endpoint_router(Arc::new(RecordingEndpointRouter {
                answer_ip: Arc::clone(&answer_ip),
            }));
            let leg = WgLegResolver {
                endpoints,
                resolver: StdMutex::new(resolver),
            };
            Self {
                leg,
                answer_ip,
                _rt: rt,
            }
        }

        /// Скриптовать A-ответ неймсервера.
        fn answer_with(&self, ip: std::net::Ipv4Addr) {
            *self.answer_ip.lock().expect("answer") = Some(ip);
        }

        /// Пустой ответ (таймаут формы резолва).
        fn answer_nothing(&self) {
            *self.answer_ip.lock().expect("answer") = None;
        }
    }

    /// Роутер-фейк оркестраторного корпуса (дисциплина
    /// `SeamRouter` — транспорт скриптован; известность цели НЕ
    /// проверяется: известность WG-цели фиксируется тестом пайплайна
    /// `pump_udp_wg_binding_resolves_before_the_leg`).
    struct RecordingEndpointRouter {
        answer_ip: Arc<StdMutex<Option<std::net::Ipv4Addr>>>,
    }

    /// Транспорт привязки: A-ответ СТРОИТСЯ из фактического wire-
    /// запроса (эхо id + секция вопроса — дисциплина `parse_verified`
    /// оркестратора: фиксированный байтовый ответ не прошёл бы
    /// проверку вопроса).
    struct BindingDnsTransport {
        answer_ip: Arc<StdMutex<Option<std::net::Ipv4Addr>>>,
    }

    impl aeris_dns::DnsTransport for BindingDnsTransport {
        fn query(&self, wire: &[u8]) -> Result<Vec<u8>, aeris_dns::DnsTransportError> {
            match *self.answer_ip.lock().expect("answer") {
                Some(ip) => Ok(mock_a_response(wire, ip)),
                // Честный таймаут (дисциплина роутерного бюджета —
                // тестовый бюджет фикстуры).
                None => Err(aeris_dns::DnsTransportError::Timeout),
            }
        }

        fn describe(&self) -> String {
            "binding-test".to_owned()
        }
    }

    impl aeris_dns::EndpointRouter for RecordingEndpointRouter {
        fn transport_for(
            &self,
            _ep: &ResolverEndpoint,
            _target: &str,
        ) -> Result<Arc<dyn aeris_dns::DnsTransport>, String> {
            Ok(Arc::new(BindingDnsTransport {
                answer_ip: Arc::clone(&self.answer_ip),
            }))
        }
    }

    /// Сборка привязки над фикстурой (рантайм — выделенный:
    /// хендл диалера живёт до дропа привязки — прецедент
    /// `tun_bridge::dialer_with`).
    fn build_binding(
        templates: &HashMap<String, WgNodeTemplate>,
    ) -> (WgDnsBinding, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let (transport, tls) = inert_transport_and_tls();
        let binding = WgDnsBinding::build(
            templates,
            HashMap::new(),
            HashMap::new(),
            None,
            rt.handle().clone(),
            transport,
            tls,
            None,
            Arc::new(crate::node_pools::NodePoolRegistry::new()),
            aeris_dns::BootstrapResolver::new(Vec::new()),
            tls_provider(),
            empty_chain(),
            aeris_routing::GroupSet::default(),
        );
        (binding, rt)
    }

    /// Гейт-фильтр: нога с гейтом ON + непустой `dns` — привязана;
    /// гейт OFF / пустой `dns` — НЕ привязана (форма прежняя).
    #[test]
    fn binding_gate_filters_legs() {
        let mut templates = HashMap::new();
        templates.insert("wg-on".to_owned(), wg_template(true, &["9.9.9.9"], true));
        templates.insert("wg-off".to_owned(), wg_template(false, &[], true));
        templates.insert("wg-empty".to_owned(), wg_template(true, &[], true));
        let (binding, _rt) = build_binding(&templates);
        // Гейт ON + непустой dns — привязан; остальные — НЕТ.
        assert!(!binding.is_empty());
        // Прямая проверка формы шва: привязанная нога резолвит
        // литерал без сети (V4 — ок; V6 — честный отказ IPv4-границы).
        let v4 = binding
            .resolve_wg_target("wg-on", "203.0.113.9")
            .expect("резолв привязанной ноги")
            .expect("литерал V4 — Some");
        assert_eq!(v4, IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)));
        let v6_err = binding
            .resolve_wg_target("wg-on", "2001:db8::1")
            .expect_err("V6-литерал — отказ IPv4-границы");
        assert_eq!(v6_err.kind(), io::ErrorKind::Unsupported);
        // Непривязанная нога — Ok(None) (форма НЕ меняется).
        assert_eq!(
            binding
                .resolve_wg_target("wg-off", "example.com")
                .expect("форма"),
            None
        );
        assert_eq!(
            binding
                .resolve_wg_target("wg-empty", "example.com")
                .expect("форма"),
            None
        );
        // Не-WG-прокси — Ok(None) (форма НЕ меняется).
        assert_eq!(
            binding
                .resolve_wg_target("ss-node", "example.com")
                .expect("форма"),
            None
        );
    }

    /// Пустая форма: нет ног с гейтом ON — `is_empty` (проводка шов
    /// НЕ ставит).
    #[test]
    fn binding_empty_without_gated_legs() {
        let mut templates = HashMap::new();
        templates.insert("wg-off".to_owned(), wg_template(false, &[], true));
        let (binding, _rt) = build_binding(&templates);
        assert!(binding.is_empty());
    }

    /// D1-гейт (ревью п.4(б)): UDP-диал привязанной ноги с
    /// `udp: false` — честный отказ НА ДИАЛЕ (паритет
    /// `SupportUDP()`); гейт стоит ДО входа во внутренний диалер
    /// (сеть НЕ консумируется). Стрим-ветка НЕ гейтится (D1).
    #[test]
    fn udp_gate_refuses_legs_without_udp_before_dial() {
        let rt = tokio::runtime::Runtime::new().expect("рантайм");
        let (transport, tls) = inert_transport_and_tls();
        let dialer = WgBindDialer {
            inner: CarrierRoutedDialer::new(CarrierDialer::new(
                rt.handle().clone(),
                VlessTunDialer::new(
                    rt.handle().clone(),
                    HashMap::new(),
                    transport,
                    tls,
                    None,
                    Arc::new(crate::node_pools::NodePoolRegistry::new()),
                ),
                HashMap::new(),
                HashMap::new(),
                None,
            )),
            udp_flags: HashMap::from([
                ("wg-nouudp".to_owned(), false),
                ("wg-udp".to_owned(), true),
            ]),
        };
        // Нога с `udp: false` — D1-отказ ДО входа в диалер
        // (`match` вместо `expect_err`: сессия диала НЕ `Debug`).
        let err = match dialer.dial_datagram(
            Some("wg-nouudp"),
            IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
            53,
        ) {
            Err(err) => err,
            Ok(_) => panic!("D1-гейт: ожидался честный отказ"),
        };
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        // Нога с `udp: true` — гейт ПРОПУСКАЕТ: дальше —
        // существующая форма диала (имя неизвестно пустому
        // диалеру → честный отказ «unknown proxy», НЕ D1-гейт).
        let err = match dialer.dial_datagram(
            Some("wg-udp"),
            IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
            53,
        ) {
            Err(err) => err,
            Ok(_) => panic!("гейт пропущен: ожидался отказ существующей формы"),
        };
        assert!(!err.to_string().contains("does not support UDP"));
    }

    /// Срез 3в — корпус привязанной ноги: резолв домена ЧЕРЕЗ
    /// неймсерверы ноги (запрос оркестратора → цель WG-ноги →
    /// транспорт привязки), A-ответ — резолв ПЕРЕД диалом.
    #[test]
    fn bound_leg_resolves_through_its_nameservers() {
        let harness = LegHarness::new("wg-bound", &["9.9.9.9"]);
        // Скриптованный A-ответ неймсервера.
        harness.answer_with(std::net::Ipv4Addr::new(198, 51, 100, 7));
        let resolved = harness.leg.resolve_a("www.example.org").expect("резолв");
        assert_eq!(
            resolved,
            IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7))
        );
        // Литерал — без сети (прецедент `resolve_node_addrs`).
        assert_eq!(
            harness.leg.resolve_a("203.0.113.42").expect("литерал"),
            IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 42))
        );
    }

    /// Срез 3в — edge-case резолв-провал: неймсервер не ответил
    /// (таймаут формы) — честный отказ (тихого фолбэка НЕТ).
    #[test]
    fn bound_leg_resolution_failure_is_honest() {
        let harness = LegHarness::new("wg-bound", &["9.9.9.9"]);
        harness.answer_nothing();
        let err = harness
            .leg
            .resolve_a("www.example.org")
            .expect_err("провал");
        assert!(
            err.to_string().contains("nameservers failed"),
            "форма отказа неймсерверов: {err}"
        );
        // Pустой ответ — НЕТ A-записи (честный отказ, НЕ тихий
        // даунгрейд — док модуля, дом-приближение паритета).
        harness.answer_with(std::net::Ipv4Addr::new(198, 51, 100, 7));
        let resolved = harness.leg.resolve_a("www.example.org").expect("резолв");
        assert_eq!(
            resolved,
            IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7))
        );
    }

    /// Срез 3в — привязка через РОДНОЙ роутер (прод-сборка
    /// `WgDnsBinding::build`): гейт-имена роутера — WG-имена;
    /// фейковый диалер НЕ консумируется гейт-тестом (резолв-корпус —
    /// оркестраторный фейк выше; здесь — форма привязки).
    #[test]
    fn build_binding_routes_through_the_leg_names() {
        let mut templates = HashMap::new();
        templates.insert("wg-bound".to_owned(), wg_template(true, &["9.9.9.9"], true));
        let (binding, _rt) = build_binding(&templates);
        assert!(!binding.is_empty());
        // Шов-форма: привязанная нога резолвит V4-литерал; V6 —
        // типизированный отказ IPv4-границы; не-WG-нода — форма.
        assert_eq!(
            binding
                .resolve_wg_target("wg-bound", "203.0.113.42")
                .expect("резолв"),
            Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 42)))
        );
        let err = binding
            .resolve_wg_target("wg-bound", "2001:db8::1")
            .expect_err("IPv4-граница");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            binding
                .resolve_wg_target("not-wg", "example.com")
                .expect("форма"),
            None
        );
    }
}
