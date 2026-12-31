//! M-16в (паритет-программа отложенных протоколов): `trojan_dialer` —
//! носитель Trojan для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `trojan`)
//! раскладывает Trojan-записи документа в реестр `trojan_nodes`
//! (`TrojanNodeSpec` — сессионные столбцы TLS/REALITY/транспорт/
//! SS-слой/shadow-tls/ECH). Диал-форма заменяет `target` шаблона на
//! IP потока (прецедент `VmessTunDialer::spec_for` /
//! `SsTunDialer::spec_for`), шов нодного резолвера (M-15б-2б/M-16а/
//! M-16б/M-16в) консумируется ПРЯМЫМ диалом (`connect_trojan*` —
//! профиль `connect_node`).
//!
//! Таблица решений спеки (модуль-док `aeris-connect::trojan`):
//! `reality-opts` → REALITY-туннель (дедлайн
//! [`REALITY_HANDSHAKE_DEADLINE`]); иначе TLS вызывающей стороны
//! (Trojan требует `tls: true` — гейт `aeris-config`/спеки);
//! транспортная сеть узла (tcp/ws/grpc) консумируется ВНУТРИ
//! `dial_stream` (аэрейс-проводка не дублирует апгрейды); http/h2/
//! mkcp/quic — `Unsupported` на разборе спеки (mihomo-курёзности,
//! Aeris строже).
//!
//! Мост (прецедент `vmess_dialer`): сессии расщепляются на
//! конкурентные HALF-пары (M-16в сплит-хирургия `aeris-trojan`):
//!
//! * TCP — [`aeris_trojan::TrojanTcpReadHalf`] /
//!   [`aeris_trojan::TrojanTcpWriteHalf`] (ответ-заголовка у Trojan
//!   НЕТ — стрим после request-заголовка есть сырые двусторонние
//!   байты, сплит прямой);
//! * UDP (ассоциация команды 3) — send/recv-половины
//!   [`aeris_trojan::TrojanUdpSendHalf`] / [`aeris_trojan::TrojanUdpRecvHalf`].
//!
//! АСИММЕТРИЯ с VMess-диспетчем (задокументирована): у Trojan НЕТ
//! sugar-диспетча UDP (ни `packet-addr`, ни XUDP-аналога) — единственная
//! UDP-форма это ассоциация команды 3 с ПЕР-ПАКЕТНОЙ адресацией и
//! ФИКСИРОВАННЫМ назначением = цель ассоциации (семантика
//! Mihomo-клиента). Назначение едет ВНУТРИ send-половины (закрыто на
//! диале через `spec.target`) — обёртка `FixedDestSend` (прецедент
//! VMess packet-addr/XUDP) НЕ требуется: мост-контракт
//! `send_payload(payload)` уже совпадает с сигнатурой половины.
//! Эхо-назначение recv-половины мост ОТБРАСЫВАЕТ (прецедент
//! классического SS в `ss_dialer`: сокет привязан к соединению).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * VMess/Trojan+`tls` — TLS-конфиг вызывающей стороны (системный
//!   траст — `tun_direction`); `None` при требующемся TLS — честный
//!   io-отказ (прецедент ss2022+`tls` / VMess+`tls`).
//! * Гейт `spec.udp` — внутри connect-функций (честный отказ
//!   «UDP association requires udp: true»; дисциплина ветвей
//!   `SsTunDialer::dial_udp` / `VmessTunDialer::dial_udp`).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` Trojan-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; каскад/пул Trojan — паритет-фоллоу-ауты).

use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::ProxyDialer;
use aeris_connect::{
    NodeResolver, TargetSpec, TrojanNodeSpec, connect_trojan, connect_trojan_reality,
    connect_trojan_reality_udp, connect_trojan_udp, trojan_client_tls,
};
use aeris_transport::Transport;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;

/// Дедлайн REALITY-хендшейка Trojan-нод (конвенция single-exchange
/// форм — 15s; прецедент дедлайнов `aeris-connect` / `ss_dialer` /
/// `vmess_dialer`).
const REALITY_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// Мостовые импл: половины Trojan-сессий → трейты моста `tun_bridge`
// ---------------------------------------------------------------------------

/// TCP: read-половина сплита (сырые байты стрима — у Trojan НЕТ
/// ответ-заголовка; 0 = EOF-семантика тела).
impl<S> BridgeTcpReader for aeris_trojan::TrojanTcpReadHalf<S>
where
    S: AsyncRead + Unpin + Send + 'static,
{
    fn bridge_read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.read(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

/// TCP: write-половина сплита (запись — полный вызов, `Ok(len)`;
/// прецедент `SsTcpWriteHalf`/`VmessTcpWriteHalf`).
impl<S> BridgeTcpWriter for aeris_trojan::TrojanTcpWriteHalf<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.write(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(buf.len())
        })
    }
}

/// Копия датаграммы в буфер моста. Мост-контракт несёт ТОЛЬКО
/// payload; датаграмма длиннее буфера обрезается (граница моста —
/// TUN-MTU на порядок меньше потолка датаграммы Trojan 8192).
fn copy_datagram(datagram: &[u8], buf: &mut [u8]) -> usize {
    let n = datagram.len().min(buf.len());
    buf[..n].copy_from_slice(&datagram[..n]);
    n
}

/// UDP (ассоциация команды 3): send-половина. Назначение ФИКСИРОВАНО
/// внутри половины (закрыто на диале — `spec.target`; семантика
/// Mihomo-клиента) — обёртка `FixedDestSend` НЕ требуется (асимметрия
/// с VMess packet-addr/XUDP — модуль-док выше).
impl<S> BridgeUdpWriter for aeris_trojan::TrojanUdpSendHalf<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send(payload)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

/// UDP (ассоциация команды 3): recv-половина (эхо-назначение
/// ОТБРАСЫВАЕТСЯ — прецедент классического SS в `ss_dialer`: сокет
/// привязан к соединению).
impl<S> BridgeUdpReader for aeris_trojan::TrojanUdpRecvHalf<S>
where
    S: AsyncRead + Unpin + Send + 'static,
{
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let (_, _, payload) = self
                .recv()
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(copy_datagram(&payload, buf))
        })
    }
}

// ---------------------------------------------------------------------------
// Диалер
// ---------------------------------------------------------------------------

/// Trojan-носитель TUN-пайплайна (M-16в). Владение: шаблоны живут
/// внутри диалера (диал-форма клонирует шаблон и подменяет `target` —
/// прецедент `VmessTunDialer`).
pub struct TrojanTunDialer {
    handle: Handle,
    nodes: HashMap<String, TrojanNodeSpec>,
    transport: Transport,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется Trojan+TLS композицией
    /// (REALITY-ноды конфиг НЕ консумируют — туннель самодостаточен).
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а/M-16б/M-16в); `None` — системный путь (DNS
    /// выключен).
    node_resolver: Option<NodeResolver>,
    /// Пер-нодовый кэш TLS (гибрид M-16г — решение владельца
    /// 01.01.2027): ноды с активным `tls_overrides_active()` —
    /// пер-нода `trojan_client_tls` (строится ОДИН раз на ноду);
    /// инертные — конфиг вызывающей стороны (кэш НЕ консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl TrojanTunDialer {
    /// Диалер над рантайм-хендлом, реестром Trojan-шаблонов (из
    /// [`trojan_nodes`](crate::node_composition::NodeComposition::
    /// trojan_nodes) композиции), транспортом, TLS-конфигом
    /// (системный траст) и швом резолвера.
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, TrojanNodeSpec>,
        transport: Transport,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        Self {
            handle,
            nodes,
            transport,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            node_resolver,
            tls_cache: HashMap::new(),
        }
    }

    /// Потреблённая глубина очередей моста (тесты — мелкая глубина
    /// для наблюдения бэкпрешн-маппинга; прецедент
    /// `VmessTunDialer::with_queue_depth`).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// Принадлежит ли имя Trojan-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид M-16г — решение владельца
    /// 01.01.2027): активный гейт `tls_overrides_active()` → пер-нода
    /// [`trojan_client_tls`] (кэш — строится ОДИН раз на ноду);
    /// инертный набор → конфиг вызывающей стороны (честный отказ при
    /// `None` — Trojan требует `tls: true`; гейт спеки —
    /// `aeris-config` + `trojan.rs`). REALITY-ветка конфиг НЕ
    /// консумирует (туннель самодостаточен) — метод вызывается
    /// ТОЛЬКО из не-REALITY ветки.
    fn node_tls(&mut self, proxy: &str, spec: &TrojanNodeSpec) -> io::Result<Arc<ClientConfig>> {
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Arc::clone(tls));
            }
            let tls = self
                .handle
                .block_on(trojan_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(tls)
        } else {
            self.tls
                .clone()
                .ok_or_else(|| io::Error::other("trojan tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — IP потока;
    /// прецедент `VmessTunDialer::spec_for`). Вызывается ТОЛЬКО после
    /// `has_node` ветки диспетча (иначе — неизвестное имя: честный
    /// отказ, скрытых переходов между носителями нет).
    fn spec_for(
        map: &HashMap<String, TrojanNodeSpec>,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<TrojanNodeSpec> {
        let mut spec = map
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.target = TargetSpec {
            host: dst_ip.to_string(),
            port: dst_port,
        };
        Ok(spec)
    }

    /// Мост TCP-сессии (сплит — половины M-16в; обобщение над стримом
    /// покрывает ОБЕ ветки: транспорт+TLS и REALITY-туннель).
    fn bridge_tcp<S>(
        &self,
        session: aeris_trojan::TrojanTcpSession<S>,
    ) -> io::Result<BridgeTcpSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Мост UDP-сессии ассоциации команды 3 (send/recv-половины;
    /// обобщение — обе ветки REALITY/транспорт).
    fn bridge_udp<S>(
        &self,
        session: aeris_trojan::TrojanUdpSession<S>,
    ) -> io::Result<BridgeUdpSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, receiver) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

impl ProxyDialer for TrojanTunDialer {
    type Tcp = BridgeTcpSession;
    type Udp = BridgeUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<BridgeTcpSession> {
        // C.7d4b decision 7: block_on из не-воркер-потока пампа.
        let spec = Self::spec_for(&self.nodes, proxy, dst_ip, dst_port)?;
        // Таблица решений спеки (модуль-док `aeris-connect::trojan`):
        // `reality-opts` → REALITY-туннель (дедлайн-конвенция);
        // иначе TLS (гибрид M-16г: `node_tls`; транспортные сети
        // tcp/ws/grpc — консумпция ВНУТРИ `dial_stream`, здесь не
        // дублируется).
        if spec.reality.is_some() {
            let seam = self.node_resolver.as_ref();
            let session = self
                .handle
                .block_on(connect_trojan_reality(
                    &spec,
                    Instant::now() + REALITY_HANDSHAKE_DEADLINE,
                    seam,
                ))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_tcp(session);
        }
        // Порядок заимствований: мутация кэша (`node_tls` — `&mut self`)
        // ЗАВЕРшена ДО взятия шва резолвера (иначе E0499).
        let tls = self.node_tls(proxy, &spec)?;
        let seam = self.node_resolver.as_ref();
        let session = self
            .handle
            .block_on(connect_trojan(&spec, &self.transport, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_tcp(session)
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = Self::spec_for(&self.nodes, proxy, dst_ip, dst_port)?;
        // Sugar-диспетча НЕТ (асимметрия с VMess — модуль-док): единственная
        // UDP-форма — ассоциация команды 3 (пер-пакетная адресация,
        // фикс-назначение = цель диала внутри send-половины). Гейт
        // `spec.udp` — внутри connect (честный отказ; дисциплина ветвей
        // `SsTunDialer::dial_udp` / `VmessTunDialer::dial_udp`).
        if spec.reality.is_some() {
            let seam = self.node_resolver.as_ref();
            let session = self
                .handle
                .block_on(connect_trojan_reality_udp(
                    &spec,
                    Instant::now() + REALITY_HANDSHAKE_DEADLINE,
                    seam,
                ))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_udp(session);
        }
        // Порядок заимствований: мутация кэша (`node_tls` — `&mut self`)
        // ЗАВЕРшена ДО взятия шва резолвера (иначе E0499).
        let tls = self.node_tls(proxy, &spec)?;
        let seam = self.node_resolver.as_ref();
        let session = self
            .handle
            .block_on(connect_trojan_udp(&spec, &self.transport, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_udp(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trojan-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `vmess_dialer`; гейты
    /// `trojan.rs`: password обязателен непустым, `tls: true`).
    fn trojan_spec(name: &str) -> TrojanNodeSpec {
        let entry = serde_json::json!({
            "name": name,
            "type": "trojan",
            "server": "node.example",
            "port": 443,
            "password": "k9Jx2mQpL7vR4wNs",
            "tls": true,
        });
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 443,
        };
        TrojanNodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, TrojanNodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("tj".to_owned(), trojan_spec("tj"));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = TrojanTunDialer::spec_for(&nodes, "no-such", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("вне реестра — отказ");
        assert!(err.to_string().contains("unknown"), "честный отказ: {err}");
    }

    #[test]
    fn dial_form_replaces_target() {
        let nodes = registry();
        let spec = TrojanTunDialer::spec_for(&nodes, "tj", IpAddr::from([10, 0, 0, 2]), 443)
            .expect("spec");
        // Диал-форма: target — IP потока (прецедент `spec_for`).
        assert_eq!(spec.target.host, "10.0.0.2");
        assert_eq!(spec.target.port, 443);
        // Эндпоинт ноды НЕ подменяется (сервер — для резолва).
        assert_eq!(spec.server, "node.example");
    }

    #[test]
    fn missing_tls_config_is_honest_refusal() {
        // Trojan+TLS без конфига вызывающей стороны — честный io-отказ
        // ДО диала (прецедент ss2022+`tls` / VMess+`tls`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = TrojanTunDialer::new(
            runtime.handle().clone(),
            registry(),
            aeris_connect::default_transport().expect("транспорт"),
            None,
            None,
        );
        let err = dialer
            .dial_tcp("tj", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = TrojanTunDialer::new(
            runtime.handle().clone(),
            registry(),
            aeris_connect::default_transport().expect("транспорт"),
            None,
            None,
        );
        assert!(dialer.has_node("tj"));
        assert!(!dialer.has_node("vm"));
    }
}
