//! Стадия 4 (срез 12-17-iv) — `carrier_dialer`: композитный диалер
//! «vless + WG-ноги» для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`) раскладывает записи
//! документа по двум носителям:
//!
//! 1. **vless** — шаблоны нод для [`VlessTunDialer`] (носитель
//!    12-12-iii);
//! 2. **wireguard** — шаблоны ног [`WgNodeTemplate`] (срез 12-17-iv).
//!
//! WG-нога подключается **лениво**: при первом диале на её имя
//! ([`WgLeg::connect`] — резолв эндпоинта через рантайм-хендл, тот же
//! DNS-путь, что и one-shot `handshake()`). Подключённая нога
//! кэшируется в диалере (мультипуть: N независимых ног — 12-17-ii).
//! Провал диала — fail-closed io-ошибка (payload падает со счётчиком
//! пайплайна, контрактное решение 6).
//!
//! # Границы
//!
//! - WG — IPv4 only (срез 12-17-i): V6-dst — типизированный отказ
//!   [`WgLegError::UnsupportedFamily`](crate::wg_leg::WgLegError).
//! - `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7): памп пайплайна живёт на
//!   выделенном std::thread.
//! - Скрытых fallback'ов нет: имя вне обоих носителей — vless
//!   fail-closed отказ («unknown proxy»).
//!
//! Композиция несущих `dialer-proxy` — подрез 12-17-ii-b (решение
//! владельца 30.12) + срез 12-40 C23c (каскад для vless-носителя:
//! внешняя нода диалится поверх сессии несущего — паритет mihomo
//! `base.go:212-215`; носители каскада — WG-нога / vless-нода, имя
//! вне носителей — честный отказ).

use crate::carrier_stream::CarrierStreamKind;
use crate::dns_runtime::NodeResolver;
use crate::node_composition::WgNodeTemplate;
use crate::tun_bridge::{
    BridgeTcpSession, BridgeUdpSession, DEFAULT_QUEUE_DEPTH, VlessTunDialer, spawn_tcp_bridge,
    spawn_udp_bridge,
};
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer, TcpProxySession, UdpProxySession};
use crate::wg_leg::{WgLeg, WgLegError, WgTcpLeg, WgUdpLeg};
use aeris_connect::wireguard::{WgTransport, WireGuardSession};
use aeris_connect::{SmuxDialer, SmuxOptions, TargetSpec};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;

// ===================== D2: цикл-предохранитель бутстрапа =====================

// D2 (D-73 срез 2в — ревью п.4(б)): имена WG-ног, ПОДКЛЮЧАЕМЫЕ
// ПРЯМО СЕЙЧАС на ТЕКУЩЕМ потоке — набор посещений для
// предохранителя рекурсивного бутстрап-цикла
// (`CarrierDialer::ensure_leg`). Форма и граница — док модуля
// `crate::wg_dns_binding` (раздел Edge-cases): глобальный реестр
// имён ОТКЛОНЁН — он ложно отказал бы легитимной дупликации D3
// (два экземпляра диалера подключают ОДНУ WG-ногу с РАЗНЫХ
// потоков — существующее архитектурное свойство); цепочки,
// прыгающие между потоками, гарантируются одноразовой
// консюмпцией `pending` (второй вход = типизированный отказ
// «unknown proxy», глубина ограничена числом WG-имён).
thread_local! {
    static LEG_VISITING: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
}

/// RAII-pop (D2): снимает имя ноги из набора посещений потока при
/// выходе из области попытки connect (успех ИЛИ провал — включая
/// раскрутку на панике). Рамка отказа цикла набор НЕ трогает —
/// имя принадлежит ВНЕШНЕЙ рамке цепочки.
struct LegVisitGuard(String);

impl Drop for LegVisitGuard {
    fn drop(&mut self) {
        LEG_VISITING.with(|cell| {
            cell.borrow_mut().remove(&self.0);
        });
    }
}

// ===================== мост несущего (12-17-ii-b) =====================

/// Синхронный мост: транспорт WG-сессии поверх UDP-сессии несущего
/// прокси (срез 12-17-ii-b — каскад `dialer-proxy`, паритет mihomo
/// `net.Dialer` @ `af0c8cd6`: `option.NewDialer(DialOptions())` —
/// шов к нижнему `net.Conn` эндпоинта).
///
/// Семантика — опросная модель легального драйвера ноги (прецедент
/// моста `tun_bridge`): очереди БЕЗ новых потоков; `Ok(None)` при
/// пустой очереди = «сейчас пусто» (период опроса — вызывающая
/// сторона, `WireGuardSession::set_recv_timeout`-политика драйвера).
///
/// Generic по `U: UdpProxySession` — тесты драйвят фейковой
/// очередью (детерминизм без сети).
pub struct WgCarrierBridge<U: UdpProxySession> {
    udp: U,
    /// IP эндпоинта WG-сервера (源-адрес деинкапсуляции —
    /// реплей-защита/анти-сплайсинг boringtun).
    peer_ip: IpAddr,
}

impl<U: UdpProxySession> WgCarrierBridge<U> {
    /// Мост над UDP-сессией несущего прокси + IP эндпоинта WG.
    #[must_use]
    pub fn new(udp: U, peer_ip: IpAddr) -> Self {
        Self { udp, peer_ip }
    }
}

impl<U: UdpProxySession> WgTransport for WgCarrierBridge<U> {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.udp.send_payload(buf)
    }

    fn recv_datagram(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.udp.recv_response(buf) {
            // «Сейчас пусто» — семантика решения 3 пайплайна.
            Ok(0) => Ok(None),
            Ok(n) => Ok(Some(n)),
            Err(err) => Err(err),
        }
    }

    fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    fn set_recv_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
        // Опросная модель: простоем владеет период опроса
        // вызывающей стороны (таймаут сокета здесь не нужен).
        Ok(())
    }

    fn set_endpoint(&mut self, _addr: std::net::SocketAddr) -> io::Result<()> {
        // 12-47A P7-A3 граница (задокументирована): эндпоинт каскадной
        // ноги принадлежит транспорту сессии несущего (vless UDP-
        // сессия `dialer-proxy`) — пере-резолв WG-ноги невозможен;
        // типизированный отказ (не тихий no-op — AGENTS §3).
        // План пере-резолва для каскада НЕ ставится
        // (`WgNodeTemplate::leg_options`) — отказ защитный.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "wg carrier: the endpoint is owned by the carrier session",
        ))
    }
}

/// IP эндпоинта WG-сервера для моста: литерал — как есть; хост —
/// резолв (блокирующий, на потоке диала — прецедент DNS-пути
/// `VlessTunDialer`/`WireGuardSession::connect`). Порядок ветвей
/// (M-15б-2a): литерал → НОДНЫЙ РЕЗОЛВЕР (паритет
/// `ProxyServerHostResolver` @ executor.go:290-294; `None` — шов не
/// поставлен: DNS выключен) → системный путь. IPv4-приоритет
/// (нога 12-17-i — IPv4).
fn resolve_peer_ip(
    host: &str,
    port: u16,
    node_resolver: Option<&dyn NodeResolver>,
) -> io::Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    if let Some(resolver) = node_resolver {
        return resolver.resolve_node_addr(host, port).map(|addr| addr.ip());
    }
    let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs()?.collect();
    addrs
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| addrs.first())
        .map(|addr| addr.ip())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "wg carrier: the endpoint host resolved to nothing",
            )
        })
}

/// Комозитный диалер (vless + ленивые WG-ноги). Владение: шаблоны
/// (pending) и подключённые ноги живут внутри диалера.
pub struct CarrierDialer {
    handle: Handle,
    vless: VlessTunDialer,
    /// WG-шаблоны, ожидающие первого диала (ленивый connect).
    pending: HashMap<String, WgNodeTemplate>,
    /// Подключённые ноги (имя → нога; мультипуть — 12-17-ii).
    /// `Arc` (срез 12-50C): фабрика WG-пула sing-mux захватывает
    /// клон ноги на сессию (паритет: каждая mux-сессия = НОВЫЙ
    /// TCP-поток внутри туннеля).
    legs: HashMap<String, Arc<WgLeg>>,
    /// Потреблённые шаблоны (имя → копия; срез 12-50C): нога
    /// консумируется при первом диале, но поля шаблона (`smux`/
    /// `dialer_proxy`) нужны ПРИ КАЖДОМ диале (реестр пулов,
    /// границы) — копия живёт до конца генерации диалера.
    consumed: HashMap<String, WgNodeTemplate>,
    /// WG-пулы sing-mux (срез 12-50C P6): ЛЕНИВАЯ сборка на имя
    /// WG-ноги (дисциплина C8 — как у `VlessTunDialer`); паритет
    /// mihomo `parser.go:234-248` — обёртка НЕзависима от типа
    /// адаптера (эталон оборачивает и wireguard-адаптер).
    wg_smux_pools: HashMap<String, Arc<SmuxDialer>>,
    /// vless-нода → имя несущего `dialer-proxy` (срез 12-40 C23c —
    /// каскад по образцу WG 12-17-ii-b; композиция
    /// `node_composition::vless_carriers`).
    vless_carriers: HashMap<String, String>,
    /// Нодный резолвер (M-15б-2a — паритет `ProxyServerHostResolver`
    /// @ executor.go:290-294): консумируется каскадным резолвом
    /// WG-эндпоинтов ([`resolve_peer_ip`]) + проводкой в ноги
    /// ([`WgLeg::connect`] пере-резолв); `None` — шов не поставлен
    /// (DNS выключен) → системный путь (форма прежняя).
    node_resolver: Option<Arc<dyn NodeResolver>>,
}

impl CarrierDialer {
    /// Диалер над рантайм-хендлом, vless-носителем, WG-шаблонами
    /// ног из композиции и картой несущих vless-нод (12-40 C23c).
    #[must_use]
    pub fn new(
        handle: Handle,
        vless: VlessTunDialer,
        wg_templates: HashMap<String, WgNodeTemplate>,
        vless_carriers: HashMap<String, String>,
        node_resolver: Option<Arc<dyn NodeResolver>>,
    ) -> Self {
        Self {
            handle,
            vless,
            pending: wg_templates,
            legs: HashMap::new(),
            consumed: HashMap::new(),
            wg_smux_pools: HashMap::new(),
            vless_carriers,
            node_resolver,
        }
    }

    /// Принадлежит ли имя WG-носителю (pending ИЛИ подключённая
    /// нога). Имя вне обоих носителей — vless fail-closed отказ
    /// (скрытых ветвей нет).
    fn is_wg_name(&self, proxy: &str) -> bool {
        self.pending.contains_key(proxy) || self.legs.contains_key(proxy)
    }

    /// Активный `smux`-блок WG-ноги (срез 12-50C): консумированный
    /// шаблон (нога подключена) ИЛИ pending-шаблон (до первого
    /// диала); `None` — блок не задан / инертен.
    fn wg_smux_options(&self, proxy: &str) -> Option<SmuxOptions> {
        self.consumed
            .get(proxy)
            .or_else(|| self.pending.get(proxy))
            .and_then(|template| template.smux.as_ref())
            .filter(|options| options.enabled)
            .cloned()
    }

    /// IPv4 для PLACEHOLDER-цели underlying-диала WG-пула (срез
    /// 12-50C): паритет — эталонный WG-адаптер резолвит
    /// placeholder-FQDN resolver-веткой (`wireguard.go:822-830`) и
    /// открывает стек-TCP на резолвнутый IP. WG-нога — IPv4 only
    /// (срез 12-17-i): V6-резолв — ЧЕСТНЫЙ отказ (типизированная
    /// причина, не тихий даунгрейд). Вызывается из фабрики пула —
    /// НА КАЖДЫЙ underlying-диал (паритет: эталон резолвит
    /// resolver-веткой WG-адаптера на КАЖДЫЙ `DialContext`);
    /// блокирующий резолв легален в `spawn_blocking`-фазе фабрики
    /// (прецедент DNS-пути `resolve_peer_ip`).
    fn smux_placeholder_ipv4() -> io::Result<std::net::Ipv4Addr> {
        let addrs: Vec<std::net::SocketAddr> = (
            aeris_singmux::protocol::SESSION_PLACEHOLDER_DOMAIN,
            aeris_singmux::protocol::SESSION_PLACEHOLDER_PORT,
        )
            .to_socket_addrs()?
            .collect();
        addrs
            .iter()
            .find(|addr| addr.is_ipv4())
            .map(|addr| match addr.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => unreachable!("filtered above"),
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "wg smux: the sing-mux placeholder resolved to IPv6 only (WG leg is IPv4-only)",
                )
            })
    }

    /// Каскадная WG-нога + активный `smux` (пул-форма `pool_shape`)
    /// — ЧЕСТНЫЙ отказ (граница P7-A3: эндпоинт WG-ноги принадлежит
    /// транспорту сессии несущего — вложенная каскадная обёртка
    /// отдельная архитектура; AEONS: тихая инертность недопустима).
    /// Вызывается ДО потребления ноги (fail-closed: DNS/handshake
    /// несущего НЕ долбим при отказанной форме).
    fn wg_cascade_smux_refusal(&self, proxy: &str, pool_shape: bool) -> io::Result<()> {
        if !pool_shape {
            return Ok(());
        }
        let cascaded = self
            .pending
            .get(proxy)
            .or_else(|| self.consumed.get(proxy))
            .is_some_and(|template| template.dialer_proxy.is_some());
        if cascaded && self.wg_smux_options(proxy).is_some() {
            return Err(io::Error::other(format!(
                "wg leg '{proxy}': the smux wrapper on a cascaded WG leg is not consumed (the endpoint is owned by the carrier session — P7-A3 boundary)"
            )));
        }
        Ok(())
    }

    /// WG-пул sing-mux (срез 12-50C P6): ЛЕНИВАЯ сборка на имя
    /// WG-ноги. Underlying-фабрика — НОВЫЙ TCP-поток внутри туннеля
    /// на PLACEHOLDER-цель НА КАЖДУЮ сессию (паритет: пул
    /// `offerNew` диалит через обёрнутый WG-адаптер на константу
    /// `Destination` = `sp.mux.sing-box.arpa:444`,
    /// `sing-mux@v0.3.12 client.go:192-198` + `protocol.go:27-30`;
    /// REAL-цель едет в `StreamRequest` — диалится mux-СЕРВЕРОМ).
    /// Резолв PLACEHOLDER-FQDN — ВНУТРИ фабрики (на КАЖДЫЙ
    /// underlying-диал — паритет: эталонный WG-адаптер резолвит
    /// resolver-веткой на КАЖДЫЙ `DialContext`); СБОРКА пула
    /// офлайн-безопасна (сети не требует).
    ///
    /// # Errors
    /// Отказ сборки пула (`SmuxDialer::with_factory`); повторный
    /// вызов — ПЕРВЫЙ пул реестра (дисциплина гонки C8). Резолв
    /// placeholder'а — на фазе фабрики (не сборки).
    fn wg_smux_dialer(
        &mut self,
        proxy: &str,
        leg: &Arc<WgLeg>,
        options: &SmuxOptions,
    ) -> io::Result<Arc<SmuxDialer>> {
        if let Some(existing) = self.wg_smux_pools.get(proxy) {
            return Ok(Arc::clone(existing));
        }
        // Фабрика: НОВЫЙ TCP-поток туннеля на сессию. Резолв
        // placeholder'а + `open_tcp` (блокирующий ack драйвера) —
        // синхронная фаза: легальна на потоке пайплайна; фабрика
        // живёт В рантайме (воркеры) — синхронная фаза уезжает в
        // `spawn_blocking` (честный асинхронный дисциплина-шов; сам
        // `WgLegCarrierStream` — чистый async-опрос очередей).
        let leg = Arc::clone(leg);
        let options_for_build = options.clone();
        let factory =
            move |deadline: Duration| -> aeris_singmux::session::BoxStreamFuture<'static> {
                let leg = Arc::clone(&leg);
                Box::pin(async move {
                    // Дедлайн паритета TCPTimeout: синхронная фаза
                    // открытия (резолв + блокирующий ack драйвера)
                    // уезжает в `spawn_blocking` (легально: воркеры
                    // не штормит) и ограничена дедлайном пула.
                    // Edge-аппроксимация (задокументирована):
                    // таймаут ОТМЕНЯЕТ будущее, но не блокирующий
                    // таск — поток внутри туннеля может открыться
                    // позже (визитёр ack-канала пал — драйверный
                    // ответ лоссируется; редкий edge дедлайна
                    // WG-открытия).
                    let stream = tokio::time::timeout(
                        deadline,
                        tokio::task::spawn_blocking(move || {
                            // Резолв PLACEHOLDER-FQDN — НА КАЖДЫЙ
                            // underlying-диал (паритет: эталонный
                            // WG-адаптер резолвит resolver-веткой на
                            // КАЖДЫЙ `DialContext`; WG IPv4-only —
                            // V6-резолв честный отказ).
                            let placeholder_ip = CarrierDialer::smux_placeholder_ipv4()?;
                            leg.dial_tcp_carrier(
                                placeholder_ip,
                                aeris_singmux::protocol::SESSION_PLACEHOLDER_PORT,
                            )
                            .map_err(|err| io::Error::other(err.to_string()))
                        }),
                    )
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the wg smux underlying open timed out",
                        )
                    })?
                    .map_err(|err| io::Error::other(err.to_string()))??;
                    Ok::<Box<dyn aeris_singmux::session::Stream>, io::Error>(Box::new(stream))
                })
            };
        let dialer = Arc::new(
            SmuxDialer::with_factory(factory, &options_for_build)
                .map_err(|err| io::Error::other(err.to_string()))?,
        );
        Ok(Arc::clone(
            self.wg_smux_pools.entry(proxy.to_owned()).or_insert(dialer),
        ))
    }

    /// Нога по имени: ленивый connect при первом диале (шаблон
    /// потребляется — повторный диал использует кэш; копия
    /// шаблона живёт в `consumed` — поля `smux`/`dialer_proxy`
    /// нужны при КАЖДОМ диале, срез 12-50C). Провал
    /// connect — fail-closed io-ошибка (шаблон НЕ возвращается в
    /// pending: повторные попытки долбили бы DNS/handshake —
    /// контракт «fail-closed on any error»).
    ///
    /// D2 (D-73 срез 2в): предохранитель рекурсивного бутстрап-
    /// цикла — набор посещаемых имён ТЕКУЩЕГО потока
    /// ([`LEG_VISITING`], обёртка попытки connect, RAII-pop);
    /// повторное имя в цепочке — честный отказ ДО вложенного
    /// connect (рекурсия достижима только после среза 2а — до
    /// него WG-имена не известны роутеру). Форма и граница — док
    /// [`LEG_VISITING`].
    fn ensure_leg(&mut self, name: &str) -> io::Result<Arc<WgLeg>> {
        if let Some(template) = self.pending.remove(name) {
            // D2-предохранитель: отказ следует дисциплине
            // консюмпции (шаблон НЕ возвращается в pending —
            // повторные попытки не долбят резолв/хендшейк).
            let already_visiting =
                LEG_VISITING.with(|cell| !cell.borrow_mut().insert(name.to_owned()));
            if already_visiting {
                return Err(io::Error::other(format!(
                    "wg leg: recursive bootstrap cycle on '{name}' (the leg resolution depends on the leg itself)"
                )));
            }
            let _visit = LegVisitGuard(name.to_owned());
            let opts = template.leg_options()?;
            let leg = match template.dialer_proxy.as_deref() {
                // Прямая нога (прод-дефолт): резолв + сокет внутри
                // `WgLeg::connect` (пере-резолв — нодный резолвер,
                // M-15б-2a).
                None => WgLeg::connect(
                    &template.spec,
                    opts,
                    &self.handle,
                    self.node_resolver.clone(),
                )?,
                // Несущее (12-17-ii-b): UDP-сессия несущего прокси +
                // синхронный мост поверх неё.
                Some(carrier) => {
                    let session = self.carrier_session(&template, carrier)?;
                    WgLeg::from_session(session, opts, self.node_resolver.clone())?
                }
            };
            self.consumed.insert(name.to_owned(), template);
            let leg = Arc::new(leg);
            self.legs.insert(name.to_owned(), Arc::clone(&leg));
            return Ok(leg);
        }
        self.legs.get(name).cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("wg leg: unknown proxy '{name}'"),
            )
        })
    }

    /// WG-сессия поверх несущего (12-17-ii-b): таргет UDP-туннеля —
    /// адрес WG-сервера (паритет mihomo `net.Dialer`); носитель —
    /// vless-нода документа (второй каскад WG-через-WG — вне
    /// подреза, честный отказ по имени).
    fn carrier_session(
        &self,
        template: &WgNodeTemplate,
        carrier: &str,
    ) -> io::Result<WireGuardSession> {
        let host = template.spec.config.server.as_str();
        let port = template.spec.config.port;
        let peer_ip = resolve_peer_ip(host, port, self.node_resolver.as_deref())?;
        let udp = self.vless.dial_udp_to(carrier, host, port)?;
        let bridge = WgCarrierBridge::new(udp, peer_ip);
        WireGuardSession::with_transport(&template.spec, Box::new(bridge))
            .map_err(|err| io::Error::other(err.to_string()))
    }

    /// Каскадный стрим несущего для vless-ноды (срез 12-40 C23c —
    /// паритет mihomo `base.go:212-215`: `DialerProxy != ""` ⇒ нижний
    /// `net.Conn` из `proxydialer.NewByName`). Таргет несущего —
    /// ЭНДПОИНТ ВНЕШНЕЙ ноды (сервер/порт шаблона). Носители:
    ///
    /// - **WG-нога** — TCP-поток ноги внутри туннеля
    ///   ([`WgLeg::dial_tcp_carrier`]; WG — IPv4 only, 12-17-i:
    ///   эндпоинт внешней ноды должен резолвиться в IPv4 — честный
    ///   отказ, не тихий даунгрейд);
    /// - **vless-нода** — мостовые очереди сессии несущего
    ///   ([`VlessTunDialer::dial_tcp_to_carrier`]);
    /// - имя вне обоих носителей — честный отказ по имени (прецедент
    ///   WG-каскада 12-17-ii-b: скрытых ветвей нет).
    fn resolve_carrier_stream(
        &mut self,
        proxy: &str,
        carrier: &str,
    ) -> io::Result<CarrierStreamKind> {
        let (host, port) = self.vless.node_endpoint(proxy)?;
        if self.is_wg_name(carrier) {
            let ip = resolve_peer_ip(&host, port, self.node_resolver.as_deref())?;
            let IpAddr::V4(v4) = ip else {
                return Err(WgLegError::UnsupportedFamily.into_io());
            };
            let leg = self.ensure_leg(carrier)?;
            let session = leg.dial_tcp_carrier(v4, port)?;
            return Ok(CarrierStreamKind::Wg(session));
        }
        if self.vless.has_node(carrier) {
            let session = self.vless.dial_tcp_to_carrier(carrier, &host, port)?;
            return Ok(CarrierStreamKind::Bridge(session));
        }
        Err(io::Error::other(format!(
            "vless node '{proxy}': unknown dialer-proxy carrier '{carrier}'"
        )))
    }
}

impl ProxyDialer for CarrierDialer {
    type Tcp = CarrierTcpSession;
    type Udp = CarrierUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<CarrierTcpSession> {
        if self.is_wg_name(proxy) {
            // AUD-T2-01: WG-нога — IP-only (туннельная цель — адрес;
            // 12-17-i): привязанная WG-нога резолвит домен ДО диала
            // (D-73 срез 2в) — доменная цель сюда не должна
            // достигать (честный отказ, тихой подмены НЕТ).
            let ip = match target {
                ProxyDialTarget::Ip(ip) => *ip,
                ProxyDialTarget::Domain(name) => {
                    return Err(io::Error::other(format!(
                        "wg leg '{proxy}': the wg tunnel leg is IP-only; the domain target {name:?} requires the wg-bound resolution (D-73)"
                    )));
                }
            };
            // WG — IPv4 only (срез 12-17-i): V6-dst — типизированный
            // отказ.
            let IpAddr::V4(v4) = ip else {
                return Err(WgLegError::UnsupportedFamily.into_io());
            };
            // 12-50C: каскадная WG-нога + активный `smux` (пул-
            // форма) — ЧЕСТНЫЙ отказ ДО потребления ноги (граница
            // P7-A3: эндпоинт WG-ноги принадлежит транспорту
            // сессии несущего; fail-closed — DNS/handshake
            // несущего НЕ долбим).
            self.wg_cascade_smux_refusal(proxy, true)?;
            let leg = self.ensure_leg(proxy)?;
            // 12-50C P6: активный `smux` WG-ноги — пул (паритет
            // `parser.go:234-248`: обёртка НЕзависима от типа
            // адаптера; underlying = НОВЫЙ TCP-поток внутри
            // туннеля на PLACEHOLDER-цель на каждую сессию — REAL-
            // цель едет в `StreamRequest`).
            if let Some(options) = self.wg_smux_options(proxy) {
                let dialer = self.wg_smux_dialer(proxy, &leg, &options)?;
                let target = TargetSpec {
                    host: v4.to_string(),
                    port: dst_port,
                };
                let stream = self
                    .handle
                    .block_on(dialer.dial_tcp(&target))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let (reader, writer) = stream.split();
                let (bridge, uplink_task, downlink_task) =
                    spawn_tcp_bridge(&self.handle, reader, writer, DEFAULT_QUEUE_DEPTH);
                // Производственная дисциплина: задачи детачатся.
                drop((uplink_task, downlink_task));
                return Ok(CarrierTcpSession::Bridge(bridge));
            }
            return Ok(CarrierTcpSession::Wg(leg.dial_tcp(v4, dst_port)?));
        }
        // Каскад `dialer-proxy` (срез 12-40 C23c — паритет mihomo
        // base.go:212-215): внешняя нода диалится поверх сессии
        // несущего (протокольный стек — ПОВЕРХ нет-сокета несущего).
        if let Some(carrier) = self.vless_carriers.get(proxy).cloned() {
            // 12-50B P6: внешний `smux` консумируется каскадным
            // пулом — underlying-фабрика порождает НОВУЮ цепочку
            // (несущий + стек внешней ноды) на каждую сессию
            // (паритет: каждая mux-сессия = новый диал через
            // цепочку). Границы (WG-несущее / вложенный smux
            // несущего) — честный отказ существующим путём.
            if self.vless.cascade_smux_applicable(proxy, &carrier, false) {
                return Ok(CarrierTcpSession::Vless(
                    self.vless
                        .dial_tcp_cascade_smux(proxy, &carrier, target, dst_port)?,
                ));
            }
            let stream = self.resolve_carrier_stream(proxy, &carrier)?;
            return Ok(CarrierTcpSession::Vless(
                self.vless
                    .dial_tcp_carried(proxy, target, dst_port, stream)?,
            ));
        }
        Ok(CarrierTcpSession::Vless(
            self.vless.dial_tcp(proxy, target, dst_port)?,
        ))
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<CarrierUdpSession> {
        if self.is_wg_name(proxy) {
            // AUD-T2-01: WG-нога — IP-only (дисциплина `dial_tcp`).
            let ip = match target {
                ProxyDialTarget::Ip(ip) => *ip,
                ProxyDialTarget::Domain(name) => {
                    return Err(io::Error::other(format!(
                        "wg leg '{proxy}': the wg tunnel leg is IP-only; the domain target {name:?} requires the wg-bound resolution (D-73)"
                    )));
                }
            };
            let IpAddr::V4(v4) = ip else {
                return Err(WgLegError::UnsupportedFamily.into_io());
            };
            // 12-50C: каскадная WG-нога + активный `smux` БЕЗ
            // `only-tcp` (пул-форма) — ЧЕСТНЫЙ отказ ДО потребления
            // ноги (граница P7-A3); `only-tcp` — пул НЕ строится
            // (прямая UDP-нога) — отказ НЕ применяется.
            let pool_shape = self
                .wg_smux_options(proxy)
                .is_some_and(|options| !options.only_tcp);
            self.wg_cascade_smux_refusal(proxy, pool_shape)?;
            let leg = self.ensure_leg(proxy)?;
            // 12-50C P6: активный `smux` WG-ноги — UDP фреймится в
            // mux-стрим WG-TCP-сессии пула (паритет
            // `ListenPacketContext` без `onlyTcp`: underlying —
            // ВСЕГДА TCP-сессия того же пула); `only-tcp` — UDP
            // уходит в адаптер ноды напрямую (паритет
            // `singmux.go:49-52`).
            if let Some(options) = self.wg_smux_options(proxy)
                && !options.only_tcp
            {
                let dialer = self.wg_smux_dialer(proxy, &leg, &options)?;
                let target = TargetSpec {
                    host: v4.to_string(),
                    port: dst_port,
                };
                let stream = self
                    .handle
                    .block_on(dialer.dial_udp(&target))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let (reader, writer) = stream.split();
                let (bridge, uplink_task, downlink_task) =
                    spawn_udp_bridge(&self.handle, reader, writer, DEFAULT_QUEUE_DEPTH);
                // Производственная дисциплина: задачи детачатся.
                drop((uplink_task, downlink_task));
                return Ok(CarrierUdpSession::Bridge(bridge));
            }
            return Ok(CarrierUdpSession::Wg(leg.dial_udp(v4, dst_port)?));
        }
        // Каскад `dialer-proxy` (срез 12-40 C23c): UDP-ассоциация
        // внешней ноды — поверх стрима несущего (нижний `net.Conn` —
        // из `proxydialer`, сессия — поверх; паритет mihomo).
        if let Some(carrier) = self.vless_carriers.get(proxy).cloned() {
            // 12-50B P6: внешний `smux` (НЕ `only-tcp`) консумируется
            // каскадным пулом — UDP-стрим фреймится в mux-стрим
            // цепочки (паритет `ListenPacketContext`); `only-tcp` —
            // UDP-ассоциация едет carried-путём (паритет
            // `singmux.go:49-52`: при `onlyTcp` — в адаптер ноды).
            if self.vless.cascade_smux_applicable(proxy, &carrier, true) {
                return Ok(CarrierUdpSession::Vless(
                    self.vless
                        .dial_udp_cascade_smux(proxy, &carrier, target, dst_port)?,
                ));
            }
            let stream = self.resolve_carrier_stream(proxy, &carrier)?;
            return Ok(CarrierUdpSession::Vless(
                self.vless
                    .dial_udp_carried(proxy, target, dst_port, stream)?,
            ));
        }
        Ok(CarrierUdpSession::Vless(
            self.vless.dial_udp(proxy, target, dst_port)?,
        ))
    }
}

/// TCP-сессия композитного диалера (enum носителей — делегирование).
pub enum CarrierTcpSession {
    /// vless-мостовая сессия (носитель `VlessTunDialer`).
    Vless(BridgeTcpSession),
    /// Сессия WG-ноги (срез 12-17-iv).
    Wg(WgTcpLeg),
    /// Мостовая сессия поверх пула sing-mux (срез 12-50C: WG-нога +
    /// `smux` — пул-ветка; продукт тот же, что и vless-ветки, —
    /// `BridgeTcpSession` поверх полов обёртки).
    Bridge(BridgeTcpSession),
}

impl TcpProxySession for CarrierTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Vless(session) => session.write_payload(buf),
            Self::Wg(session) => session.write_payload(buf),
            Self::Bridge(session) => session.write_payload(buf),
        }
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vless(session) => session.read_response(buf),
            Self::Wg(session) => session.read_response(buf),
            Self::Bridge(session) => session.read_response(buf),
        }
    }
}

/// UDP-путь композитного диалера (enum носителей — делегирование).
pub enum CarrierUdpSession {
    /// vless-мостовой путь (носитель `VlessTunDialer`).
    Vless(BridgeUdpSession),
    /// Путь WG-ноги (срез 12-17-iv).
    Wg(WgUdpLeg),
    /// Мостовой путь поверх пула sing-mux (срез 12-50C: WG-нога +
    /// `smux` без `only-tcp` — UDP фреймится в mux-стрим).
    Bridge(BridgeUdpSession),
}

impl UdpProxySession for CarrierUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Vless(session) => session.send_payload(buf),
            Self::Wg(session) => session.send_payload(buf),
            Self::Bridge(session) => session.send_payload(buf),
        }
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vless(session) => session.recv_response(buf),
            Self::Wg(session) => session.recv_response(buf),
            Self::Bridge(session) => session.recv_response(buf),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_composition::compose_nodes;

    /// Тестовая пара WG-ключей (base64-32 байта).
    fn wg_keys() -> (String, String) {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD;
        (enc.encode([0xAAu8; 32]), enc.encode([0xBBu8; 32]))
    }

    /// WG-запись-фикстура: эндпоинт — лупбэк-литерал (резолв
    /// эндпоинта НЕ требует сети: `connect` биндит `0.0.0.0:0`).
    fn wg_entry(name: &str, server: &str) -> serde_json::Value {
        wg_entry_on(name, server, 51820)
    }

    /// WG-запись-фикстура с явным портом эндпоинта (тесты, которым
    /// нужна ЖИЗНЬ драйвера-лупа после диала — см.
    /// [`silent_udp_listener`]).
    fn wg_entry_on(name: &str, server: &str, port: u16) -> serde_json::Value {
        let (priv_key, pub_key) = wg_keys();
        serde_json::json!({
            "name": name,
            "type": "wireguard",
            "server": server,
            "port": port,
            "private-key": priv_key,
            "public-key": pub_key,
        })
    }

    /// Тихий UDP-слушатель лупбэка (эндпоинт ног, которым нужна
    /// ЖИЗНЬ драйвера-лупа): датаграммы в ОТКРЫТЫЙ порт не порождают
    /// ICMP/сокетных ошибок — ЗАКРЫТЫЙ порт гонится с драйвером
    /// (посылка сессии — хендшейк/SYN-flush; ответ ОС —
    /// WSAECONNRESET на последующем recv/send; `pump_session` ЛЮБУЮ
    /// ошибку приёма считает фатальной → драйвер завершается →
    /// второй диал получает `DriverDead`; под параллельной нагрузкой
    /// зазор между диалами растягивается за поллинг 20 мс — флаки).
    /// Слушатель НЕ отвечает: сессия кадров не получает (лупе нужен
    /// только живой сокет); переполнение буфера приёма datagram'ы
    /// ДРОПАЕТ (UDP — недостоверный), ошибки отправителю НЕТ.
    /// Сокет держится до конца теста (вызывающая сторона).
    fn silent_udp_listener() -> (std::net::UdpSocket, u16) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("бинд лупбэка");
        let port = socket.local_addr().expect("адрес слушателя").port();
        (socket, port)
    }

    /// Документ из фикстуры `proxies` (форма тестов
    /// `node_composition` — инлайн-YAML).
    fn document(proxies: serde_json::Value) -> aeris_config::ConfigDocument {
        let source = format!("mode: rule\nproxies: {proxies}\n");
        aeris_config::ConfigDocument::parse(source).expect("парсинг")
    }

    /// Тестовый диалер + владеющий рантайм (хендл должен жить во
    /// время диала; `block_on` из главного потока теста — легален:
    /// поток не воркер).
    fn test_dialer(
        wg_templates: HashMap<String, WgNodeTemplate>,
    ) -> (CarrierDialer, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().expect("тестовый рантайм");
        // TLS/транспорт — в данных тестах не используются (WG-ноги),
        // но конструктор требует форму.
        let tls = std::sync::Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let vless = VlessTunDialer::new(
            rt.handle().clone(),
            HashMap::new(),
            aeris_connect::default_transport().expect("транспорт"),
            tls,
            // M-15б-2б: тест — шов не ставится (системный путь).
            None,
            // 5б: тестовый реестр пулов (ноды WG — пул не консумируется).
            std::sync::Arc::new(crate::node_pools::NodePoolRegistry::new()),
        );
        let dialer = CarrierDialer::new(
            rt.handle().clone(),
            vless,
            wg_templates,
            HashMap::new(),
            None,
        );
        (dialer, rt)
    }

    /// D2 (D-73 срез 2в): цикл-предохранитель рекурсивного
    /// бутстрапа — повторное имя WG-ноги НА ТЕКУЩЕМ потоке во
    /// время подключения — честный отказ ДО вложенного connect
    /// (сеть НЕ консумируется). Форма и граница — док
    /// [`crate::wg_dns_binding`] (Edge-cases, D2).
    #[test]
    fn ensure_leg_fuses_recursive_bootstrap_cycle() {
        let doc = document(serde_json::json!([wg_entry("wg-cycle", "127.0.0.1")]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        // Прим: имя уже «посещается» этим потоком (эмуляция
        // ВНЕШНЕЙ рамки цепочки — вложенный вход в `ensure_leg`).
        LEG_VISITING.with(|cell| {
            cell.borrow_mut().insert("wg-cycle".to_owned());
        });
        // `match` вместо `expect_err`: сессия диала НЕ `Debug`.
        let err = match dialer.dial_tcp(
            "wg-cycle",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
            443,
        ) {
            Err(err) => err,
            Ok(_) => panic!("цикл-предохранитель: ожидался честный отказ"),
        };
        assert!(
            err.to_string().contains("recursive bootstrap cycle"),
            "отказ формы цикла: {err}"
        );
        // RAII-дисциплина: рамка ОТКАЗА набор НЕ снимает — имя
        // принадлежит внешней рамке (её pop — на выходе из её
        // области connect).
        LEG_VISITING.with(|cell| {
            assert!(cell.borrow().contains("wg-cycle"));
        });
    }

    #[test]
    fn wg_name_routes_to_the_leg_carrier_offline() {
        // Эндпоинт — лупбэк-литерал: `connect` офлайн (bind
        // 0.0.0.0:0); нога подключается лениво при первом диале.
        // Порт — ТИХИЙ слушатель (детерминизм жизни драйвера:
        // закрытый порт гонится с лупом — док
        // `silent_udp_listener`).
        let (_listener, port) = silent_udp_listener();
        let doc = document(serde_json::json!([wg_entry_on("wg-a", "127.0.0.1", port)]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        // Первый диал: ленивый connect + TCP-нога.
        let session = dialer
            .dial_tcp(
                "wg-a",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                443,
            )
            .expect("диал WG-ноги");
        assert!(matches!(session, CarrierTcpSession::Wg(_)));
        // Второй диал — кэш (нога не переподключается).
        let session = dialer
            .dial_udp(
                "wg-a",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
                53,
            )
            .expect("диал UDP");
        assert!(matches!(session, CarrierUdpSession::Wg(_)));
    }

    #[test]
    fn v6_destination_to_wg_refuses_typed() {
        // WG — IPv4 only (12-17-i): V6-dst — типизированный отказ.
        let doc = document(serde_json::json!([wg_entry("wg-a", "127.0.0.1")]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        // (Сессия без `Debug` — извлечение ошибки через match.)
        let error = match dialer.dial_tcp(
            "wg-a",
            &ProxyDialTarget::Ip(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            443,
        ) {
            Ok(_) => panic!("V6-dst в WG-носитель должен быть отклонён"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), WgLegError::UnsupportedFamily.into_io().kind());
    }

    /// Фейковая UDP-сессия несущего (очередь без сети — детерминизм
    /// мостовых тестов).
    #[derive(Default)]
    struct FakeCarrierUdp {
        sent: Vec<Vec<u8>>,
        inbox: std::collections::VecDeque<Vec<u8>>,
    }

    impl UdpProxySession for FakeCarrierUdp {
        fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
            self.sent.push(buf.to_vec());
            Ok(())
        }

        fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.inbox.pop_front() {
                Some(msg) => {
                    let n = msg.len().min(buf.len());
                    buf[..n].copy_from_slice(&msg[..n]);
                    Ok(n)
                }
                None => Ok(0),
            }
        }
    }

    /// Мост (подрез 12-17-ii-b): отправка → очередь несущего; приём —
    /// опросная модель («сейчас пусто» = `Ok(None)`); таймаут — no-op.
    #[test]
    fn carrier_bridge_delegates_datagrams() {
        let peer = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));
        let mut bridge = WgCarrierBridge::new(FakeCarrierUdp::default(), peer);
        assert_eq!(WgTransport::peer_ip(&bridge), peer);
        // Таймаут-политика: опросная модель — no-op (честно).
        WgTransport::set_recv_timeout(&mut bridge, Some(Duration::from_millis(20)))
            .expect("таймаут — no-op");
        // Пусто → «сейчас пусто».
        let mut buf = [0u8; 64];
        assert!(
            WgTransport::recv_datagram(&mut bridge, &mut buf)
                .expect("приём")
                .is_none()
        );
        // Отправка → в очередь несущего.
        WgTransport::send_datagram(&mut bridge, b"initiation").expect("отправка");
        let inner = &bridge.udp;
        assert_eq!(inner.sent, vec![b"initiation".to_vec()]);
        // Входящий датаграмм → приём.
        bridge.udp.inbox.push_back(b"response".to_vec());
        let n = WgTransport::recv_datagram(&mut bridge, &mut buf)
            .expect("приём")
            .expect("датаграмма");
        assert_eq!(&buf[..n], b"response");
    }

    /// WG-нога с несущим, которого нет в документе, — честный отказ
    /// по имени (детерминизм без сети: эндпоинт — литерал).
    #[test]
    fn unknown_carrier_refuses_honestly() {
        let mut entry = wg_entry("wg-a", "127.0.0.1");
        entry["dialer-proxy"] = serde_json::json!("ghost");
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        let error = match dialer.dial_tcp(
            "wg-a",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            53,
        ) {
            Ok(_) => panic!("несущее-призрак должно быть отклонено"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("ghost"),
            "отказ атрибутирует несущее: {error}"
        );
    }

    /// vless-запись-фикстура (форма тестов `node_composition` —
    /// минимальная валидная: uuid/server/port/tls).
    fn vless_entry(name: &str, server: &str, port: u16) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": true,
        })
    }

    /// Тестовый диалер с vless-нодами и картой несущих (срез
    /// 12-40 C23c): шаблоны + несущие из композиции.
    fn test_dialer_vless(
        vless_nodes: HashMap<String, aeris_connect::NodeSpec>,
        vless_carriers: HashMap<String, String>,
        wg_templates: HashMap<String, WgNodeTemplate>,
    ) -> (CarrierDialer, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().expect("тестовый рантайм");
        let tls = std::sync::Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let vless = VlessTunDialer::new(
            rt.handle().clone(),
            vless_nodes,
            aeris_connect::default_transport().expect("транспорт"),
            tls,
            // M-15б-2б: тест — шов не ставится (системный путь).
            None,
            // 5б: тестовый реестр пулов (WG-ноги пул не консумируют).
            std::sync::Arc::new(crate::node_pools::NodePoolRegistry::new()),
        );
        let dialer = CarrierDialer::new(
            rt.handle().clone(),
            vless,
            wg_templates,
            vless_carriers,
            None,
        );
        (dialer, rt)
    }

    /// vless-нода с несущим-призраком: честный отказ по имени —
    /// TCP И UDP (скрытых ветвей нет; прецедент WG-каскада
    /// `unknown_carrier_refuses_honestly`).
    #[test]
    fn vless_cascade_unknown_carrier_refuses_tcp_and_udp() {
        let mut entry = vless_entry("vx", "127.0.0.1", 443);
        entry["dialer-proxy"] = serde_json::json!("ghost");
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer_vless(
            comp.nodes().clone(),
            comp.vless_carriers().clone(),
            HashMap::new(),
        );
        // TCP: отказ атрибутирует несущее.
        let error = match dialer.dial_tcp(
            "vx",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            53,
        ) {
            Ok(_) => panic!("несущее-призрак должно быть отклонено (TCP)"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("ghost"),
            "отказ атрибутирует несущее: {error}"
        );
        // UDP: то же (паритет: нижний net.Conn — из proxydialer).
        let error = match dialer.dial_udp(
            "vx",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            53,
        ) {
            Ok(_) => panic!("несущее-призрак должно быть отклонено (UDP)"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("ghost"),
            "отказ атрибутирует несущее: {error}"
        );
    }

    /// vless-несущее офлайн: каскад диалит сессию несущего —
    /// эндпоинт несущего — закрытый лупбэк-порт, отказ мгновенный
    /// (детерминизм без сети; путь каскада ПРОЙДЕН: отказ НЕ
    /// «unknown carrier»).
    #[test]
    fn vless_cascade_vless_carrier_offline_refuses() {
        let mut vx = vless_entry("vx", "127.0.0.1", 9);
        vx["dialer-proxy"] = serde_json::json!("vy");
        let vy = vless_entry("vy", "127.0.0.1", 10);
        let doc = document(serde_json::json!([vx, vy]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer_vless(
            comp.nodes().clone(),
            comp.vless_carriers().clone(),
            HashMap::new(),
        );
        let error = match dialer.dial_tcp(
            "vx",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            53,
        ) {
            Ok(_) => panic!("офлайн-несущее должно быть отклонено"),
            Err(error) => error,
        };
        assert!(
            !error.to_string().contains("unknown dialer-proxy"),
            "путь каскада пройден (несущее найдено): {error}"
        );
    }

    /// WG-несущее каскада: TCP-поток ноги — команда в очередь
    /// драйвера (офлайн-детерминизм: эндпоинты — лупбэк-литералы;
    /// прецедент `wg_name_routes_to_the_leg_carrier_offline`).
    #[test]
    fn vless_cascade_wg_carrier_queues_leg_command() {
        // Тихий слушатель — детерминизм жизни драйвера-лупа
        // (прецедент `wg_name_routes_to_the_leg_carrier_offline`).
        let (_listener, port) = silent_udp_listener();
        let mut vx = vless_entry("vx", "127.0.0.1", 443);
        vx["dialer-proxy"] = serde_json::json!("wg-a");
        let doc = document(serde_json::json!([
            wg_entry_on("wg-a", "127.0.0.1", port),
            vx
        ]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer_vless(
            comp.nodes().clone(),
            comp.vless_carriers().clone(),
            comp.wg_nodes().clone(),
        );
        let stream = dialer
            .resolve_carrier_stream("vx", "wg-a")
            .expect("каскадный стрим WG-ноги");
        assert!(matches!(stream, CarrierStreamKind::Wg(_)));
    }

    /// Резолв IP эндпоинта: литерал — как есть (детерминизм).
    #[test]
    fn resolve_peer_ip_literal() {
        let ip = resolve_peer_ip("203.0.113.7", 51820, None).expect("литерал");
        assert_eq!(ip, IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)));
    }

    /// M-15б-2a (срез 15): шов нодного резолвера — литерал ПЕРВЫЙ
    /// (порядок ветвей прежний), хост — ИЗ ШВА (паритет
    /// `ProxyServerHostResolver` @ executor.go:290-294).
    #[test]
    fn resolve_peer_ip_prefers_node_resolver_seam() {
        /// Фейковый шов нодного резолвера (детерминизм без сети).
        struct FakeNodeResolver(std::net::SocketAddr);

        impl crate::dns_runtime::NodeResolver for FakeNodeResolver {
            fn resolve_node_addr(
                &self,
                _host: &str,
                _port: u16,
            ) -> io::Result<std::net::SocketAddr> {
                Ok(self.0)
            }
        }

        let fake = FakeNodeResolver(std::net::SocketAddr::from(([203, 0, 113, 9], 51820)));
        // Хост — адрес ИЗ ШВА (системный путь не консумируется).
        let ip = resolve_peer_ip("wg-endpoint.example", 51820, Some(&fake)).expect("шов");
        assert_eq!(ip, IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)));
        // Литерал — short-circuit ДО шва.
        let ip = resolve_peer_ip("203.0.113.7", 51820, Some(&fake)).expect("литерал");
        assert_eq!(ip, IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)));
    }

    #[test]
    fn unknown_name_refuses_fail_closed() {
        // Имя вне обоих носителей — vless-отказ (скрытых ветвей нет).
        let (mut dialer, _rt) = test_dialer(HashMap::new());
        let error = match dialer.dial_tcp(
            "nope",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            80,
        ) {
            Ok(_) => panic!("неизвестное имя должно быть отклонено"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("nope"),
            "отказ атрибутирует имя: {error}"
        );
    }

    // ===== WG-пул sing-mux (срез 12-50C P6) =====

    /// WG-запись-фикстура с `smux`-блоком (паритет parser.go:
    /// обёртка НЕзависима от типа адаптера — эталон оборачивает и
    /// wireguard-адаптер).
    fn wg_entry_smux(name: &str, server: &str, port: u16, only_tcp: bool) -> serde_json::Value {
        let mut entry = wg_entry_on(name, server, port);
        entry["smux"] = serde_json::json!({
            "enabled": true,
            "protocol": "smux",
            "max-connections": 4,
            "only-tcp": only_tcp,
        });
        entry
    }

    /// Пул WG-ноги собирается ЛЕНИВО и офлайн-безопасно (резолв
    /// placeholder'а — на фазе фабрики, не сборки): реестр
    /// name-keyed, повторная сборка — ПЕРВУЮ (дисциплина гонки C8,
    /// прецедент 12-50B `dialer_cascade_smux_pool_reuse_is_name_keyed`).
    #[test]
    fn wg_smux_pool_assembles_offline_name_keyed() {
        // Тихий слушатель — детерминизм жизни драйвера-лупа
        // (ленивый `ensure_leg` коннектит сессию; прецедент
        // `wg_name_routes_to_the_leg_carrier_offline`).
        let (_listener, port) = silent_udp_listener();
        let doc = document(serde_json::json!([wg_entry_smux(
            "wg-s",
            "127.0.0.1",
            port,
            false
        )]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        // Опции — из PENDING-шаблона (до потребления ноги).
        let options = dialer.wg_smux_options("wg-s").expect("активный smux-блок");
        // Ленивый connect (офлайн: эндпоинт — лупбэк-литерал).
        let leg = dialer.ensure_leg("wg-s").expect("офлайн-нога");
        let first = dialer
            .wg_smux_dialer("wg-s", &leg, &options)
            .expect("сборка пула офлайн");
        let second = dialer
            .wg_smux_dialer("wg-s", &leg, &options)
            .expect("повторная сборка");
        assert!(Arc::ptr_eq(&first, &second), "реестр name-keyed");
        assert_eq!(dialer.wg_smux_pools.len(), 1);
        // После потребления ноги опции читаются из `consumed`.
        assert!(dialer.wg_smux_options("wg-s").is_some());
    }

    /// Каскадная WG-нога + активный `smux` — ЧЕСТНЫЙ отказ ДО
    /// потребления ноги (граница P7-A3: эндпоинт WG-ноги
    /// принадлежит транспорту сессии несущего; fail-closed —
    /// DNS/handshake несущего НЕ долбим).
    #[test]
    fn wg_cascade_smux_refuses_before_consuming_the_leg() {
        let mut entry = wg_entry_smux("wg-c", "127.0.0.1", 51820, false);
        entry["dialer-proxy"] = serde_json::json!("ghost");
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        let error = match dialer.dial_tcp(
            "wg-c",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            443,
        ) {
            Ok(_) => panic!("каскадная WG-нога со smux должна быть отклонена"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("P7-A3"),
            "отказ атрибутирует границу: {error}"
        );
        // Fail-closed: нога НЕ потреблена (шаблон в pending, пула
        // нет — DNS/handshake несущего не тронуты).
        assert!(dialer.pending.contains_key("wg-c"));
        assert!(dialer.legs.is_empty());
        assert!(dialer.wg_smux_pools.is_empty());
    }

    /// `only-tcp` + каскад: пул-форма НЕ строится (UDP — прямая
    /// нога, паритет `singmux.go:49-52`) — отказ P7-A3 НЕ
    /// применяется; путь доходит до потребления несущего (тут —
    /// честный отказ «ghost»).
    #[test]
    fn wg_cascade_smux_udp_only_tcp_skips_the_refusal() {
        let mut entry = wg_entry_smux("wg-o", "127.0.0.1", 51820, true);
        entry["dialer-proxy"] = serde_json::json!("ghost");
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        let error = match dialer.dial_udp(
            "wg-o",
            &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            53,
        ) {
            Ok(_) => panic!("офлайн-несущее должно быть отклонено"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("ghost"),
            "отказ атрибутирует несущее (отказ P7-A3 НЕ применён): {error}"
        );
        assert!(
            !error.to_string().contains("P7-A3"),
            "only-tcp: пул-форма не строится — граница не срабатывает"
        );
        assert!(dialer.wg_smux_pools.is_empty());
    }

    /// Инертный блок (`enabled: false`) — пул НЕ строится: TCP
    /// идёт прямой WG-ногой (дисциплина C8: неактивный блок
    /// инертен ЦЕЛИКОМ).
    #[test]
    fn wg_inactive_smux_block_routes_direct_leg() {
        // Тихий слушатель — детерминизм жизни драйвера-лупа
        // (прецедент `wg_name_routes_to_the_leg_carrier_offline`).
        let (_listener, port) = silent_udp_listener();
        let mut entry = wg_entry_on("wg-i", "127.0.0.1", port);
        entry["smux"] = serde_json::json!({
            "enabled": false,
            "protocol": "smux",
        });
        let doc = document(serde_json::json!([entry]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        let session = dialer
            .dial_tcp(
                "wg-i",
                &ProxyDialTarget::Ip(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                443,
            )
            .expect("диал WG-ноги");
        assert!(
            matches!(session, CarrierTcpSession::Wg(_)),
            "инертный блок — прямая нога"
        );
        assert!(dialer.wg_smux_pools.is_empty());
    }
}
