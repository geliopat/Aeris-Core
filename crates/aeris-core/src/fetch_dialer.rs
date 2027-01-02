//! Named-proxy fetch dial over the node composition (срез 12-46 P12).
//!
//! # Shape
//!
//! The production [`FetchDialer`](aeris_reload::FetchDialer) implementation
//! for provider fetches: the composition owns the node inventory
//! ([`compose_nodes`](crate::node_composition::compose_nodes) — vless
//! носители), the dial resolves the proxy NAME against it and carries the
//! connection over the node protocol (C.7d4b precedent:
//! [`connect_node`](aeris_connect::connect_node) → session halves → the
//! pump pair onto a duplex the vehicle drives).
//!
//! Parity anchors (mihomo `af0c8cd6`):
//!
//! - Name resolution — `resolveMetadata` (tunnel/tunnel.go:324-331):
//!   `proxies[name]`; unknown name → error → the connection fails → the
//!   fetch fails (honest cascade outcome, never a session failure).
//! - Target override — the fetch target is the URL coordinates (host:port
//!   from the vehicle's [`SeamConnector`](aeris_reload) adapter); the
//!   semantics mirror `VlessTunDialer::spec_for` (tun_bridge.rs): the
//!   template target is replaced by the flow destination. Domains ride
//!   `Address::Domain` (remote resolution at the proxy server — the
//!   reference `net.Dial` semantics).
//! - Per-node TLS — the 12-43d P3/P4 override set (trust/ech/shadow-tls)
//!   rebuilds the client config via
//!   [`vless_client_tls`](aeris_connect::vless_client_tls); INACTIVE set →
//!   the shared system config (zero behaviour change). The rebuild is
//!   AWAITED (never `block_on`): the fetch stream lives on the owner
//!   runtime — decision-7 home boundary intact (tun_bridge's pump-thread
//!   `block_on` precedent does NOT apply here).
//! - The pipe — duplex + two pump tasks (C.7d4b partial-write discipline:
//!   the write half advances by the returned count; the downlink ends on
//!   stream EOF/error; the vehicle dropping the duplex end closes the
//!   pumps → the stream drops → the node connection closes). The pump
//!   pair is generic over [`BridgeTcpReader`](crate::tun_bridge::
//!   BridgeTcpReader)/[`BridgeTcpWriter`](crate::tun_bridge::
//!   BridgeTcpWriter) (срез 12-50A P6) — both half families implement
//!   them: the VLESS session halves AND the smux wrapper halves.
//! - Active `smux` block — POOL CONSUMPTION (срез 12-50A P6; паритет
//!   `NewSingMux`: эталон оборачивает адаптер ПОСЛЕ разбора, поэтому
//!   провайдерский фетч через обёрнутый адаптер едет пулом). Lazy
//!   name-keyed реестр SMUX-пулов (дисциплина C8/`VlessTunDialer`:
//!   первый вставивший сохраняет ПЕРВЫЙ, проигравший дропается).
//!   5б (паритет-фоллоу-аут, решения владельца 01.01 узлы 5/6):
//!   underlying-диалы фабрик и сессионная ветка консумируют XMUX-
//!   пул НОДЫ из ОБЩЕГО реестра генерации
//!   ([`NodePoolRegistry`](crate::node_pools::NodePoolRegistry) —
//!   параметр конструктора; ОДИН пул на ноду-идентичность для всех
//!   потребителей — TUN-мост + smux-фабрика/carrier + фетч +
//!   диагностика). Approximation 12-50A «реестр у каждого
//!   консюмера свой» СНЯТА (пер-генерационная пересборка —
//!   ReCreate: реестр — на generation, дроп последнего поколения
//!   потребителей закрывает пулы).
//! - Каскад `dialer-proxy` (AUD-T3A-02; паритет mihomo
//!   `adapter/outbound/base.go:212-215`: `DialerProxy != ""` ⇒ нижний
//!   `net.Conn` из `proxydialer.NewByName`, протокольный стек внешней
//!   ноды — ПОВЕРХ сессии несущего; `tunnel/tunnel.go:324-331` —
//!   маршрутизация имени провайдера НЕ различает источник ноды).
//!   Карта несущих (`vless_carriers` композиции) консумируется ОБЕИМА
//!   диалерами генерации: TUN (`tun_direction` → [`CarrierDialer`](
//!   crate::carrier_dialer::CarrierDialer)) и фетч (этот модуль —
//!   проводка `provider_wiring::fetch_dialer_from_document`).
//!   Семантика — зеркало TUN-каскада (срез 12-40 C23c / 12-50B):
//!   таргет сессии несущего = ЭНДПОИНТ ВНЕШНЕЙ ноды (сервер/порт
//!   шаблона); внешний `smux` — каскадный пул
//!   ([`SmuxDialer::new_cascade`](aeris_connect::SmuxDialer::new_cascade),
//!   ключ реестра `cascade:{нода}`); без `smux` — PLAIN-сессия
//!   несущего мостится ([`bridge_vless_session`](
//!   aeris_connect::bridge_vless_session)) и стек внешней ноды ложится
//!   на неё ([`connect_node_carried`](aeris_connect::connect_node_carried)).
//!
//! # Boundaries (журнал 12-46; 12-50A P6; AUD-T3A-02)
//!
//! - WG-ноги и отложенные протоколы — «неизвестное имя» на диале:
//!   носитель шва — vless-ноды композиции (последовательно границе
//!   `VlessTunDialer`). Каскадный несущий — та же граница: WG-нога
//!   во фетч-состав НЕ входит → «неизвестное имя несущего» (честный
//!   отказ, зеркало [`CarrierDialer::resolve_carrier_stream`](
//!   crate::carrier_dialer::CarrierDialer)).
//! - Вложенный `smux` каскада (несущее СО своим активным `smux`-
//!   блоком) — ЧЕСТНЫЙ отказ (граница C8, зеркало
//!   `VlessTunDialer::dial_tcp_to_carrier`: вложенные пулы каскадной
//!   фабрикой НЕ консумируются).
//! - `xhttp`/`mkcp`-внешняя нода каскада — ЧЕСТНЫЙ отказ
//!   ([`connect_node_carried`](aeris_connect::connect_node_carried):
//!   поверхность HTTP-клиента над ВНЕШНИМ конном несущего не
//!   заведена — паритет-вопрос к эталону, фоллоу-аут).
//! - Per-node TLS rebuild happens PER DIAL (no cache): provider fetches
//!   ride the refresh cadence — the rebuild frequency stays negligible;
//!   the tun-bridge cache precedent (pump-thread sync) does not transfer.
//!   Исключение (12-50A P6): smux-нода — TLS запечён в underlying-
//!   фабрику ПУЛА, а пул кэшируется по имени в пределах генерации
//!   (дисциплина C8-реестра). 5б: пул XMUX строится из ТОГО ЖЕ
//!   пер-диал TLS (первый построитель побеждает — дисциплина
//!   `NodePoolRegistry`; адресное направление туннеля фиксирует
//!   установившийся — семантика `install_target` 4б).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::node_pools::NodePoolRegistry;
use crate::tun_bridge::{BridgeTcpReader, BridgeTcpWriter};
use aeris_connect::{
    NodeResolver, NodeSpec, SmuxDialer, TargetSpec, XhttpPool, bridge_vless_session, connect_node,
    connect_node_carried, vless_client_tls,
};
use aeris_reload::{FetchDialer, FetchStream};
use aeris_transport::Transport;
use rustls::ClientConfig;

/// The fetch bridge duplex capacity (C.7d4b precedent: bounded queues —
/// the pipeline cap order; provider payloads ride HTTP framing, the
/// backpressure is the node session itself).
const FETCH_DIAL_QUEUE: usize = 64;

/// The pump task buffer (mirror: the TCP bridge downlink buffer order).
const FETCH_DIAL_BUF: usize = 16 * 1024;

/// The composition-backed fetch dialer (D-54 production implementation):
/// immutable per generation (the owner loop rebuilds it per applied
/// document — the wiring generation ReCreate discipline).
pub struct CompositionFetchDialer {
    /// The vless node inventory (имя → шаблон; `compose_nodes` носители).
    nodes: HashMap<String, NodeSpec>,
    /// The shared transport lifecycle (Clone — Arc-контрол).
    transport: Transport,
    /// The shared system TLS config (пер-нода перестройка — на диале).
    tls: Arc<ClientConfig>,
    /// Нодные пулы sing-mux (срез 12-50A P6; дисциплина C8/
    /// [`VlessTunDialer`](crate::tun_bridge::VlessTunDialer)): ЛЕНИВАЯ
    /// сборка на имя ноды; лок НЕ держится через точки ожидания
    /// (сборка синхронна); `or_insert` сохраняет ПЕРВЫЙ (проигравший
    /// пул дропается — `Client::drop` закрывает сессии). `Arc` —
    /// фетч-будущее живёт на рантайме владельца (ссылка на реестр
    /// внутри `Box::pin`-будущего).
    smux_pools: Arc<Mutex<HashMap<String, Arc<SmuxDialer>>>>,
    /// Общий реестр XMUX-пулов генерации (паритет-фоллоу-аут 5б —
    /// решения владельца 01.01 узлы 5/6: ОДИН пул на ноду-
    /// идентичность для ВСЕХ потребителей; владение — вызывающая
    /// сторона: `RuntimeHost::snapshot` → `AppliedSnapshot`).
    /// Консюмируется ОБЕМА ветками диала: underlying-фабрика
    /// smux-пула (`SmuxDialer::new` параметром) и сессионная ветка
    /// (`connect_node` параметром).
    pools: Arc<NodePoolRegistry>,
    /// Фетч-шов нодного резолвера (находка-фикс M-15б-2в — паритет
    /// `ProxyServerHostResolver` @ executor.go:290-294 +
    /// `adapter/outbound/util.go:54` — ВСЕ диалы адаптеров): хост
    /// СЕРВЕРА ноды фетч-диала резолвит политика-цепь документа;
    /// `None` — системный путь (DNS выключен / сбой сборки шва —
    /// форма прежняя, честный пропуск наблюдателем).
    node_resolver: Option<NodeResolver>,
    /// AUD-T3A-02: карта несущих `dialer-proxy` vless-записей
    /// (`node_composition::vless_carriers`) — та же карта, что
    /// TUN-диалеры генерации (`tun_direction` → [`CarrierDialer`](
    /// crate::carrier_dialer::CarrierDialer)): фетч-путь НЕ
    /// пропускает каскад распознанной ноды (паритет mihomo
    /// `base.go:212-215` — `DialerProxy` консумируется ВСЕМИ
    /// адаптерами, включая провайдерские vehicles).
    vless_carriers: HashMap<String, String>,
}

impl CompositionFetchDialer {
    /// Build the dialer over the generation inputs. `pools` — общий
    /// реестр XMUX-пулов генерации (5б — док модуля). `vless_carriers`
    /// — карта несущих `dialer-proxy` (AUD-T3A-02 — каскад
    /// консумируется фетч-путём наравне с TUN-диалерами).
    #[must_use]
    pub fn new(
        nodes: HashMap<String, NodeSpec>,
        transport: Transport,
        tls: Arc<ClientConfig>,
        node_resolver: Option<NodeResolver>,
        pools: Arc<NodePoolRegistry>,
        vless_carriers: HashMap<String, String>,
    ) -> Self {
        Self {
            nodes,
            transport,
            tls,
            node_resolver,
            smux_pools: Arc::new(Mutex::new(HashMap::new())),
            pools,
            vless_carriers,
        }
    }
}

impl FetchDialer for CompositionFetchDialer {
    fn dial(
        &self,
        proxy: &str,
        host: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<aeris_reload::FetchStream>> + Send>> {
        // Name resolution (parity resolveMetadata, tunnel.go:324-331):
        // unknown name → I/O error → the vehicle read fails (honest
        // cascade outcome). WG-ноги/отложенные протоколы — та же ветка
        // (граница носителя, доки модуля).
        let Some(template) = self.nodes.get(proxy) else {
            let message = format!("unknown proxy: {proxy}");
            return Box::pin(async move { Err(io::Error::other(message)) });
        };
        // Target override (spec_for semantics): the fetch target = URL
        // coordinates; домены едут `Address::Domain` (удалённый резолв —
        // `target_address` держит доменную форму).
        let mut spec = template.clone();
        spec.target = TargetSpec {
            host: host.to_owned(),
            port,
        };
        let transport = self.transport.clone();
        let shared_tls = Arc::clone(&self.tls);
        let smux_pools = Arc::clone(&self.smux_pools);
        // 5б: общий реестр XMUX-пулов генерации — клон в фетч-
        // будущее (подключение из рантайма владельца — await-путь).
        let pools = Arc::clone(&self.pools);
        // Фетч-шов нодного резолвера (находка-фикс M-15б-2в): клон в
        // фетч-будущее (underlying-фабрика пула консумирует на диале).
        let node_resolver = self.node_resolver.clone();
        let label = proxy.to_owned();
        // AUD-T3A-02: каскад `dialer-proxy` — карта несущих
        // консумируется фетч-путём наравне с TUN-диалерами
        // (паритет mihomo base.go:212-215 — `DialerProxy`
        // консумируется ВСЕМИ адаптерами). Гейт имени — СИНХРОННО
        // (зеркало CarrierDialer::resolve_carrier_stream: несущее
        // вне носителей фетч-состава — честный отказ, тихих прямых
        // фолбэков нет).
        let carrier = self.vless_carriers.get(proxy).cloned();
        let carrier_spec = match carrier.as_deref() {
            Some(carrier) => {
                let Some(carrier_template) = self.nodes.get(carrier) else {
                    let message =
                        format!("vless node '{proxy}': unknown dialer-proxy carrier '{carrier}'");
                    return Box::pin(async move { Err(io::Error::other(message)) });
                };
                // Таргет сессии несущего = ЭНДПОИНТ ВНЕШНЕЙ ноды
                // (паритет mihomo base.go:212-215 / vless.go:350 —
                // сессия несущего туннелирует байты к серверу
                // внешней ноды; зеркало
                // `VlessTunDialer::dial_tcp_to_carrier`).
                let mut carrier_spec = carrier_template.clone();
                carrier_spec.target = TargetSpec {
                    host: template.server.clone(),
                    port: template.port,
                };
                Some(carrier_spec)
            }
            None => None,
        };
        Box::pin(async move {
            // P6 12-50A (паритет `NewSingMux` parser.go:234-248): эталон
            // оборачивает адаптер ПОСЛЕ разбора — провайдерский фетч
            // через обёрнутый адаптер едет пулом. Активный smux-блок =
            // ленивый пул по имени (дисциплина C8-реестра), REAL-цель =
            // координаты URL (первая запись `StreamRequest`).
            let smux_options = spec
                .smux
                .as_ref()
                .filter(|options| options.enabled)
                .cloned();
            // Пер-нода TLS при АКТИВНОМ наборе переопределений
            // (12-43d P3/P4 семантика; AWAIT — дом-граница решения 7:
            // фетч-поток живёт на рантайме owner-потока). REALITY-
            // композиция ClientConfig НЕ принимает (прецедент C6).
            // Общий для всех ветвей диала (smux/каскадные ветки
            // пекут конфиг в underlying-фабрику пула — док модуля;
            // несущее имеет СВОЮ пер-нода-перестройку — AUD-T3A-02).
            let tls = if spec.tls_overrides_active() {
                vless_client_tls(&spec, None, false)
                    .await
                    .map_err(|err| io::Error::other(err.to_string()))?
            } else {
                Arc::clone(&shared_tls)
            };
            // AUD-T3A-02: каскадный путь несущего (карта
            // `dialer-proxy` — зеркало TUN-каскада 12-40 C23c /
            // 12-50B, `CarrierDialer::dial_tcp`). Обе ветки
            // RETURN — прежний путь ниже НЕ меняется (нулевое
            // вмешательство в форму ноды без несущего).
            if let (Some(carrier), Some(carrier_spec)) = (carrier, carrier_spec) {
                // C8-граница (зеркало `VlessTunDialer::
                // dial_tcp_to_carrier`): несущее СО своим
                // активным `smux` — ЧЕСТНЫЙ отказ (вложенный пул
                // НЕ консумируется — граница док-модуля
                // `aeris_connect::smux`; тихая инертность
                // недопустима).
                if carrier_spec
                    .smux
                    .as_ref()
                    .is_some_and(|options| options.enabled)
                {
                    return Err(io::Error::other(format!(
                        "proxy {label}: the carrier '{carrier}' with its own smux block is not consumed by the fetch cascade (nested pools are a separate slice boundary)"
                    )));
                }
                // 12-50B P6 паритет: ВНЕШНИЙ активный `smux` +
                // несущее — каскадный пул (underlying-фабрика
                // порождает НОВУЮ цепочку на каждую сессию —
                // каждая mux-сессия = новый диал через цепочку;
                // REAL-цель едет в `StreamRequest`).
                if let Some(options) = smux_options {
                    let dialer = {
                        // TLS обеих нод — ДО лока реестра (дисциплина
                        // C8: лок НЕ держится через точки
                        // ожидания; зеркало
                        // `VlessTunDialer::cascade_smux_dialer`).
                        let tls_carrier = if carrier_spec.tls_overrides_active() {
                            vless_client_tls(&carrier_spec, None, false)
                                .await
                                .map_err(|err| io::Error::other(err.to_string()))?
                        } else {
                            Arc::clone(&shared_tls)
                        };
                        // 5б: XMUX-пул НОДЫ-НЕСУЩЕГО (PLAIN-диал
                        // несущего едет пулом ноды-несущего;
                        // ВНЕШНЯЯ нода каскада пул НЕ консумирует —
                        // док `SmuxDialer::new_cascade`).
                        let pool_carrier =
                            node_xhttp_pool(&pools, &carrier, &carrier_spec, &tls_carrier).await?;
                        // Ключ реестра — `cascade:{нода}` (префикс:
                        // имя ноды может нести и ПРЯМОЙ пул —
                        // коллизий ключей нет; зеркало TUN-дисциплины
                        // `VlessTunDialer::cascade_smux_dialer`).
                        let key = format!("cascade:{label}");
                        let mut guard = smux_pools.lock().map_err(|_| {
                            io::Error::other("the fetch smux pool registry is poisoned")
                        })?;
                        if let Some(existing) = guard.get(&key) {
                            Arc::clone(existing)
                        } else {
                            let built = Arc::new(
                                SmuxDialer::new_cascade(
                                    &spec,
                                    &carrier_spec,
                                    &transport,
                                    &tls,
                                    &tls_carrier,
                                    &options,
                                    node_resolver.as_ref(),
                                    pool_carrier,
                                )
                                .map_err(|err| io::Error::other(err.to_string()))?,
                            );
                            // Дисциплина гонки: второй вставивший
                            // сохраняет ПЕРВЫЙ.
                            Arc::clone(guard.entry(key).or_insert(built))
                        }
                    };
                    let stream = dialer.dial_tcp(&spec.target).await?;
                    let (reader, writer) = stream.split();
                    return Ok(fetch_pipe(reader, writer));
                }
                // Carried-ветка (внешний `smux` НЕ активен):
                // PLAIN-сессия несущего → мостовой адаптер
                // (`bridge_vless_session` — та же механика, что
                // underlying пула) → стек ВНЕШНЕЙ ноды поверх
                // (`connect_node_carried` — паритет
                // `base.go:212-215`: TLS + апгрейд + VLESS-
                // заголовок ложатся ПОВЕРХ нет-сокета несущего).
                let tls_carrier = if carrier_spec.tls_overrides_active() {
                    vless_client_tls(&carrier_spec, None, false)
                        .await
                        .map_err(|err| io::Error::other(err.to_string()))?
                } else {
                    Arc::clone(&shared_tls)
                };
                // 5б: XMUX-пул НОДЫ-НЕСУЩЕГО (зеркало TUN-пути
                // `VlessTunDialer::dial_tcp_to_carrier`).
                let pool_carrier =
                    node_xhttp_pool(&pools, &carrier, &carrier_spec, &tls_carrier).await?;
                let carrier_session = connect_node(
                    &carrier_spec,
                    &transport,
                    tls_carrier,
                    node_resolver.as_ref(),
                    pool_carrier,
                )
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
                let carrier_stream = bridge_vless_session(carrier_session);
                let session = connect_node_carried(&spec, carrier_stream, Arc::clone(&tls))
                    .await
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let (reader, writer) = session.split();
                return Ok(fetch_pipe(reader, writer));
            }
            // 5б: XMUX-пул ноды (при активном `xhttp_reuse`) — из
            // ОБЩЕГО реестра генерации (решения владельца узлы 5/6:
            // фетч консумирует бюджет переиспользования рабочего
            // пула). Сборка — из ТОГО ЖЕ пер-диал TLS (дисциплина
            // `NodePoolRegistry`: первый построитель побеждает).
            let node_pool = node_xhttp_pool(&pools, &label, &spec, &tls).await?;
            if let Some(options) = smux_options {
                // Реестр пулов: лок НЕ держится через точки ожидания
                // (сборка пула синхронна — дисциплина C8).
                let dialer = {
                    let mut guard = smux_pools.lock().map_err(|_| {
                        io::Error::other("the fetch smux pool registry is poisoned")
                    })?;
                    if let Some(existing) = guard.get(&label) {
                        Arc::clone(existing)
                    } else {
                        let built = Arc::new(
                            // Фетч-шов нодного резолвера (находка-фикс
                            // M-15б-2в — паритет `ProxyServerHostResolver`):
                            // underlying-диал ноды резолвит хост СЕРВЕРА
                            // политика-цепью документа; `None` — системный
                            // путь (DNS выкл / сбой сборки шва).
                            // 5б: XMUX-пул ноды — параметром
                            // (`SmuxDialer::new`: underlying-диалы едут
                            // пулом ноды-хоста).
                            SmuxDialer::new(
                                &spec,
                                &transport,
                                &tls,
                                &options,
                                node_resolver.as_ref(),
                                node_pool,
                            )
                            .map_err(|err| io::Error::other(err.to_string()))?,
                        );
                        // Дисциплина гонки: второй вставивший
                        // сохраняет ПЕРВЫЙ (проигравший дропается).
                        Arc::clone(guard.entry(label.clone()).or_insert(built))
                    }
                };
                let stream = dialer.dial_tcp(&spec.target).await?;
                let (reader, writer) = stream.split();
                return Ok(fetch_pipe(reader, writer));
            }
            // The node session (C.7d4b: connect → split → pump).
            // Фетч-шов нодного резолвера (находка-фикс M-15б-2в):
            // резолв СЕРВЕРА ноды — политика-цепь документа; `None` —
            // системный путь (форма прежняя). 5б: XMUX-пул ноды
            // протакивается параметром (решение владельца узлы 5/6 —
            // сессионная ветка консумирует пул ноды из общего
            // реестра).
            let session = connect_node(&spec, &transport, tls, node_resolver.as_ref(), node_pool)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (reader, writer) = session.split();
            Ok(fetch_pipe(reader, writer))
        })
    }
}

/// XMUX-пул ноды для фетч-веток (паритет-фоллоу-аут 5б): ЛЕНИВАЯ
/// сборка на имя ноды при АКТИВНОМ `xhttp_reuse` из ОБЩЕГО реестра
/// генерации; `None` — пул не запрошен (ветки едут на свежих
/// исполнителях — дисциплина прежняя). TLS-параметр — пер-диал
/// перестройка (дисциплина модуля): пул строится из ТОГО ЖЕ
/// пер-диал TLS; сборка — ВНЕ лока реестра (дисциплина
/// [`NodePoolRegistry`]: `or_insert` сохраняет ПЕРВЫЙ).
async fn node_xhttp_pool(
    pools: &NodePoolRegistry,
    name: &str,
    spec: &NodeSpec,
    tls: &Arc<ClientConfig>,
) -> io::Result<Option<Arc<XhttpPool>>> {
    if spec.xhttp_reuse.is_none() {
        return Ok(None);
    }
    pools
        .get_or_build(name, || async move {
            aeris_connect::xhttp_pool_for_node(spec, tls).await
        })
        .await
}

/// Фетч-провод (срез 12-50A P6): duplex + две насосные задачи —
/// обобщение C.7d4b-проводa по мостовым трейтам (обе семьи половин
/// их реализуют: половины VLESS-сессии И половины smux-обёртки).
///
/// Частичная-дисциплина записи: `bridge_write` продвигается по
/// возвращённому счётчику; нисходящий конец завершается на EOF/ошибке
/// потока; дроп транспортного конца транспортом закрывает насосы →
/// поток дропается → соединение ноды закрывается.
fn fetch_pipe<R, W>(reader: R, writer: W) -> FetchStream
where
    R: BridgeTcpReader,
    W: BridgeTcpWriter,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (client_side, tunnel_side) = tokio::io::duplex(FETCH_DIAL_QUEUE);
    // Split the tunnel end: the uplink task reads the vehicle
    // writes, the downlink task writes the stream reads (one duplex
    // end pair serves BOTH directions — tokio duplex semantics;
    // `io::split` gives the tasks independent halves).
    let (mut tunnel_read, mut tunnel_write) = tokio::io::split(tunnel_side);
    // Uplink pump: duplex → stream write half (EOF/error ends the
    // task — the vehicle dropped the duplex end, the stream closes).
    tokio::spawn(async move {
        let mut writer = writer;
        let mut buf = vec![0u8; FETCH_DIAL_BUF];
        loop {
            match tunnel_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut offset = 0;
                    while offset < n {
                        match writer.bridge_write(&buf[offset..n]).await {
                            Ok(0) | Err(_) => return,
                            Ok(moved) => offset += moved,
                        }
                    }
                }
            }
        }
    });
    // Downlink pump: stream read half → duplex (EOF/error ends the
    // task; a dropped vehicle end fails the writes → the task ends →
    // the stream drops → the node connection closes).
    tokio::spawn(async move {
        let mut reader = reader;
        let mut buf = vec![0u8; FETCH_DIAL_BUF];
        loop {
            match reader.bridge_read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tunnel_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    client_side
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The minimal node template (aeris-connect spec tests mirror).
    fn node_spec(server: &str, port: u16) -> NodeSpec {
        NodeSpec {
            uuid: "11223344-5566-7788-9900-aabbccddeeff".to_owned(),
            server: server.to_owned(),
            port,
            tls: true,
            server_name: None,
            reality: None,
            network: aeris_connect::NodeNetwork::Tcp,
            vision: false,
            encryption: None,
            udp: true,
            xudp: false,
            packet_addr: false,
            fingerprint: None,
            ws_opts: None,
            http_opts: None,
            grpc_opts: None,
            h2_opts: None,
            mkcp_opts: None,
            xhttp_opts: None,
            xhttp_download: None,
            xhttp_reuse: None,
            alpn: None,
            dial: Default::default(),
            smux: None,
            ech: None,
            shadow_tls: None,
            trust: Default::default(),
            target: TargetSpec {
                host: "127.0.0.1".to_owned(),
                port: 80,
            },
        }
    }

    /// The inert transport + TLS pair (тun_bridge precedent): the forms
    /// refuse before/within the dial — the values are never touched
    /// (empty root store: no handshake is possible).
    fn inert_transport_and_tls() -> (Transport, Arc<ClientConfig>) {
        let transport =
            Transport::new(aeris_transport::Settings::default()).expect("default settings");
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

    fn dialer(nodes: HashMap<String, NodeSpec>) -> CompositionFetchDialer {
        let (transport, tls) = inert_transport_and_tls();
        // Шов не ставится (системный путь) — форма прежняя; шов-тесты
        // конструируют диалер напрямую с записывающим швом.
        // 5б: реестр пулов — тестовый экземпляр (шва-тесты ниже
        // делят ОДИН реестр на диалер).
        // AUD-T3A-02: карта несущих — пуста (форма ноды без
        // `dialer-proxy` — прежнее поведение).
        CompositionFetchDialer::new(
            nodes,
            transport,
            tls,
            None,
            Arc::new(NodePoolRegistry::new()),
            HashMap::new(),
        )
    }

    /// AUD-T3A-02: диалер с картой несущих и записывающим швом
    /// (кассовые тесты каскада).
    fn dialer_with_carriers(
        nodes: HashMap<String, NodeSpec>,
        vless_carriers: HashMap<String, String>,
        calls: &Arc<Mutex<Vec<(String, u16)>>>,
    ) -> CompositionFetchDialer {
        let (transport, tls) = inert_transport_and_tls();
        CompositionFetchDialer::new(
            nodes,
            transport,
            tls,
            Some(recording_seam(calls)),
            Arc::new(NodePoolRegistry::new()),
            vless_carriers,
        )
    }

    /// Записывающий фетч-шов (находка-фикс M-15б-2в): пишет (host,
    /// port) каждого вызова и возвращает ЗАКРЫТЫЙ порт loopback —
    /// резолв швом успешен, диал падает честно на TCP-отказе.
    fn recording_seam(calls: &Arc<Mutex<Vec<(String, u16)>>>) -> NodeResolver {
        let recorder = Arc::clone(calls);
        Arc::new(move |host: &str, port: u16| {
            recorder
                .lock()
                .expect("тестовый лок")
                .push((host.to_owned(), port));
            Ok(vec![std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(127, 0, 0, 1),
                1,
            ))])
        })
    }

    #[tokio::test]
    async fn fetch_dial_resolves_node_server_through_the_seam() {
        // Находка-фикс M-15б-2в: хост СЕРВЕРА ноды фетч-диала резолвит
        // шов (паритет `ProxyServerHostResolver` @
        // adapter/outbound/util.go:54 — все диалы адаптеров резолвят
        // сервер через хук).
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), node_spec("aeris-fetch-seam.invalid", 443));
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let (transport, tls) = inert_transport_and_tls();
        let dialer = CompositionFetchDialer::new(
            nodes,
            transport,
            tls,
            Some(recording_seam(&calls)),
            Arc::new(NodePoolRegistry::new()),
            HashMap::new(),
        );
        // Диал падает честно (TCP-отказ резолвнутого адреса — порт 1
        // закрыт), НО шов получил координаты ноды.
        let err = dialer.dial("p", "example.com", 443).await.unwrap_err();
        assert_eq!(
            *calls.lock().unwrap(),
            vec![("aeris-fetch-seam.invalid".to_owned(), 443)]
        );
        assert!(!err.to_string().contains("unknown proxy"), "{err}");
    }

    #[tokio::test]
    async fn fetch_dial_smux_underlying_uses_the_seam() {
        // Каскадный smux-путь: underlying-фабрика пула консумирует шов
        // (резолв СЕРВЕРА ноды — на диале фабрики, не конструкторе).
        let mut spec = node_spec("aeris-fetch-seam-smux.invalid", 443);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), spec);
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let (transport, tls) = inert_transport_and_tls();
        let dialer = CompositionFetchDialer::new(
            nodes,
            transport,
            tls,
            Some(recording_seam(&calls)),
            Arc::new(NodePoolRegistry::new()),
            HashMap::new(),
        );
        let _ = dialer.dial("p", "example.com", 443).await;
        // Фабрика исполняется на диале → шов звался координатами ноды
        // (число вызовов — внутренняя механика пула: повторные
        // попытки underlying-диало после TCP-отказа).
        let calls = calls.lock().unwrap();
        assert!(!calls.is_empty(), "фабрика звалась — шов НЕ консумируется");
        assert!(
            calls
                .iter()
                .all(|(host, port)| host == "aeris-fetch-seam-smux.invalid" && *port == 443),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn unknown_name_fails_the_dial() {
        // Parity resolveMetadata (tunnel.go:324-331): неизвестное имя →
        // ошибка → соединение падает (честный исход каскада, НЕ отказ
        // сессии). WG-ноги/отложенные протоколы — та же ветка (носитель).
        let dialer = dialer(HashMap::new());
        let err = dialer.dial("nope", "example.com", 443).await.unwrap_err();
        assert!(err.to_string().contains("unknown proxy"), "{err}");
    }

    #[tokio::test]
    async fn smux_node_rides_the_pool_on_the_fetch_dial() {
        // P6 12-50A (паритет `NewSingMux`): активный smux-блок —
        // КОНСУМПЦИЯ пула, НЕ отказ. Инертный транспорт (пустой root
        // store): пул строится (синхронно — фабрика не исполняется),
        // реестр заселяется, диал падает честно на TCP-отказе
        // underlying-диало (loopback:1 — refused), НЕ на «not
        // supported» (прежняя C8-граница снята директивой паритета).
        let mut spec = node_spec("127.0.0.1", 1);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), spec);
        let dialer = dialer(nodes);
        let err = dialer.dial("p", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("not supported"), "{text}");
        assert!(!text.contains("unknown proxy"), "{text}");
        // Реестр заселён (пул построен ДО исполняемой фабрики).
        assert_eq!(dialer.smux_pools.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn smux_pool_registry_is_name_keyed() {
        // Дисциплина C8-реестра (зеркало `VlessTunDialer`): один
        // ключ — один пул; два имени — два пула. Диалы падают на
        // underlying-отказе (инертный транспорт), НО реестр
        // заселяется до исполняемой фабрики.
        let mut spec = node_spec("127.0.0.1", 1);
        spec.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("a".to_owned(), spec.clone());
        nodes.insert("b".to_owned(), spec);
        let dialer = dialer(nodes);
        // Два диала под ОДНИМ именем — пул строится один раз.
        let _ = dialer.dial("a", "example.com", 443).await;
        let _ = dialer.dial("a", "example.com", 443).await;
        assert_eq!(dialer.smux_pools.lock().unwrap().len(), 1);
        // Второе имя — второй пул.
        let _ = dialer.dial("b", "example.com", 443).await;
        assert_eq!(dialer.smux_pools.lock().unwrap().len(), 2);
    }

    /// Read-адаптер эхо-пира для [`BridgeTcpReader`] (тестовая
    /// scaffolding: провод `fetch_pipe` обобщён по мостовым трейтам —
    /// тест не зависит от живой VLESS/smux-сессии).
    struct EchoReader(tokio::io::ReadHalf<tokio::io::DuplexStream>);

    impl BridgeTcpReader for EchoReader {
        fn bridge_read<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                use tokio::io::AsyncReadExt as _;
                self.0.read(buf).await.map_err(io::Error::other)
            })
        }
    }

    /// Write-адаптер эхо-пира для [`BridgeTcpWriter`].
    struct EchoWriter(tokio::io::WriteHalf<tokio::io::DuplexStream>);

    impl BridgeTcpWriter for EchoWriter {
        fn bridge_write<'a>(
            &'a mut self,
            buf: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                use tokio::io::AsyncWriteExt as _;
                self.0.write(buf).await.map_err(io::Error::other)
            })
        }
    }

    #[tokio::test]
    async fn fetch_pipe_round_trip_over_the_bridge_traits() {
        // Провод C.7d4b/12-50A: duplex + две насосные задачи —
        // частичная-дисциплина записи, эхо до EOF. Пайплайн-форма
        // одинакова для обеих семей половин (сессия/smux) — здесь
        // эхо-пир через трейты (детерминированно, без стенда).
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut peer = a;
            let mut buf = [0u8; 4096];
            loop {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                match peer.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if peer.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let (read_half, write_half) = tokio::io::split(b);
        let mut vehicle = fetch_pipe(EchoReader(read_half), EchoWriter(write_half));
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        vehicle
            .write_all(b"provider payload")
            .await
            .expect("vehicle write");
        let mut buf = [0u8; 64];
        let n = vehicle.read(&mut buf).await.expect("vehicle read");
        assert_eq!(&buf[..n], b"provider payload", "the echoed fetch");
    }

    #[tokio::test]
    async fn inactive_overrides_reach_the_dial_with_the_shared_tls() {
        // НЕактивный набор переопределений → общий конфиг (нулевое
        // изменение поведения): диал доходит до connect_node и падает
        // отказом соединения (loopback:1 — refused), НЕ перестройкой TLS
        // и НЕ отказом имени.
        let mut nodes = HashMap::new();
        nodes.insert("p".to_owned(), node_spec("127.0.0.1", 1));
        let dialer = dialer(nodes);
        let err = dialer.dial("p", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("unknown proxy"), "{text}");
        assert!(!text.contains("smux"), "{text}");
        // Неактивный smux — реестр НЕ заселяется (нулевое
        // изменение поведения нулевой формы).
        assert!(dialer.smux_pools.lock().unwrap().is_empty());
    }

    /// AUD-T3A-02 регрессия 1: несущее ВНЕ носителей фетч-состава —
    /// честный отказ по имени (зеркало
    /// [`CarrierDialer::resolve_carrier_stream`](
    /// crate::carrier_dialer::CarrierDialer): WG-ноги во фетч-состав
    /// НЕ входят — тихих прямых фолбэков нет).
    #[tokio::test]
    async fn carrier_unknown_to_the_inventory_refuses_the_dial() {
        let mut nodes = HashMap::new();
        nodes.insert("outer".to_owned(), node_spec("127.0.0.1", 1));
        let mut carriers = HashMap::new();
        carriers.insert("outer".to_owned(), "missing".to_owned());
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let dialer = dialer_with_carriers(nodes, carriers, &calls);
        let err = dialer.dial("outer", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("unknown dialer-proxy carrier 'missing'"),
            "{text}"
        );
        // Отказ ДО диала: шов НЕ звался (тихого прямого фолбэка нет).
        assert!(calls.lock().unwrap().is_empty());
    }

    /// AUD-T3A-02 регрессия 2: вложенный `smux` каскада (несущее СО
    /// своим активным `smux`-блоком) — честный отказ (граница C8,
    /// зеркало `VlessTunDialer::dial_tcp_to_carrier`: вложенные пулы
    /// каскадной фабрикой НЕ консумируются).
    #[tokio::test]
    async fn carrier_with_its_own_smux_is_refused() {
        let mut outer = node_spec("127.0.0.1", 1);
        outer.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut carrier = node_spec("127.0.0.1", 2);
        carrier.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("outer".to_owned(), outer);
        nodes.insert("carrier".to_owned(), carrier);
        let mut carriers = HashMap::new();
        carriers.insert("outer".to_owned(), "carrier".to_owned());
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let dialer = dialer_with_carriers(nodes, carriers, &calls);
        let err = dialer.dial("outer", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(text.contains("smux block is not consumed"), "{text}");
        // Отказ ДО потребления несущего: шов НЕ звался.
        assert!(calls.lock().unwrap().is_empty());
    }

    /// AUD-T3A-02 регрессия 3 (офлайн-трасса матрицы): провайдерская
    /// загрузка через распознанную VLESS-ноду с `dialer-proxy`
    /// консумирует КАСКАД — шов резолвит СЕРВЕР НЕСУЩЕГО (НЕ внешней
    /// ноды): нижний диал несущего едет на эндпоинт внешней ноды
    /// (таргет сессии несущего), а стек внешней ноды ложится ПОВЕРХ
    /// сессии несущего (`connect_node_carried`). ДО фикса: фетч-путь
    /// терял карту несущих — обычный диал внешней ноды (шов получил
    /// БЫ сервер внешней ноды).
    #[tokio::test]
    async fn carried_cascade_resolves_the_carrier_server_through_the_seam() {
        let mut nodes = HashMap::new();
        nodes.insert(
            "outer".to_owned(),
            node_spec("aeris-fetch-outer.invalid", 8443),
        );
        nodes.insert(
            "carrier".to_owned(),
            node_spec("aeris-fetch-carrier.invalid", 443),
        );
        let mut carriers = HashMap::new();
        carriers.insert("outer".to_owned(), "carrier".to_owned());
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let dialer = dialer_with_carriers(nodes, carriers, &calls);
        // Диал падает честно (резолв швом → 127.0.0.1:1 — TCP-отказ),
        // НО шов получил координаты НЕСУЩЕГО.
        let err = dialer.dial("outer", "example.com", 443).await.unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("unknown dialer-proxy carrier"), "{text}");
        let calls = calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|(host, port)| host == "aeris-fetch-carrier.invalid" && *port == 443),
            "каскад: шов резолвит сервер несущего: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|(host, _)| host == "aeris-fetch-outer.invalid"),
            "каскад: сервер ВНЕШНЕЙ ноды НЕ диалится напрямую: {calls:?}"
        );
    }

    /// AUD-T3A-02 регрессия 4: внешний `smux` + несущее — каскадный
    /// пул (паритет 12-50B P6 / `dial_tcp_cascade_smux`: ключ реестра
    /// `cascade:{нода}` — коллизий с прямым ключом нет; пул строится
    /// ДО исполняемой underlying-фабрики).
    #[tokio::test]
    async fn cascade_smux_pool_is_built_for_the_carrying_pair() {
        let mut outer = node_spec("127.0.0.1", 1);
        outer.smux = Some(aeris_connect::SmuxOptions {
            enabled: true,
            ..Default::default()
        });
        let mut nodes = HashMap::new();
        nodes.insert("outer".to_owned(), outer);
        nodes.insert("carrier".to_owned(), node_spec("127.0.0.1", 2));
        let mut carriers = HashMap::new();
        carriers.insert("outer".to_owned(), "carrier".to_owned());
        let calls: Arc<Mutex<Vec<(String, u16)>>> = Arc::new(Mutex::new(Vec::new()));
        let dialer = dialer_with_carriers(nodes, carriers, &calls);
        // Диал падает честно (инертный транспорт — underlying-цепочка
        // отказывает), НО каскадный пул построен.
        let _ = dialer.dial("outer", "example.com", 443).await;
        let pools = dialer.smux_pools.lock().unwrap();
        assert!(
            pools.contains_key("cascade:outer"),
            "каскадный пул в реестре: {:?}",
            pools.keys().collect::<Vec<_>>()
        );
        assert!(
            !pools.contains_key("outer"),
            "прямой ключ НЕ заселён (внешняя нода едет каскадом)"
        );
    }
}
