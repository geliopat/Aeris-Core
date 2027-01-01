//! M-16а (паритет-программа отложенных протоколов): `ss_dialer` —
//! носитель SS-семейства (классический Shadowsocks + Shadowsocks 2022)
//! для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `ss`/`ss2022`)
//! раскладывает SS-записи документа в [`SsNodeTemplate`]
//! ([`SsNodeTemplate::Classic`] / [`SsNodeTemplate::V2022`] —
//! дискриминатор: метод карточки). Диал-форма заменяет `target` шаблона
//! на IP потока (прецедент `VlessTunDialer::spec_for`), шов нодного
//! резолвера (M-15б-2б/M-16а) консумируется ПРЯМЫМ диалом
//! (`connect_shadowsocks*` — профиль `connect_node`).
//!
//! Мост (прецедент `tun_bridge`): сессии расщепляются на
//! конкурентный HALF-пары (M-16а сплит-хирургия кодека):
//!
//! * классический TCP — `tokio::io::split` сессии (`AsyncRead`/
//!   `AsyncWrite`);
//! * ss2022 TCP — [`aeris_connect::SsTcpReadHalf`]/
//!   [`aeris_connect::SsTcpWriteHalf`] (сплит кодека — каунт-
//!   дисциплина AEAD направленно-независима);
//! * UDP (обе семьи) — `split` соединения: send/recv-половины
//!   (кодек направленно-раздельный; сокет — `Arc`, методы `&self`).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * ss2022+`tls` — TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при `tls: true` — честный io-отказ.
//! * ss2022+`reality-opts` — REALITY-хендшейк с дедлайном
//!   [`REALITY_HANDSHAKE_DEADLINE`] (конвенция single-exchange форм —
//!   15s; рекорд-памп персистентности — фоллоу-аут XHTTP-дисциплины).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `VlessTunDialer`).
//! * `smux`/`dialer-proxy` SS-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят).

use crate::node_composition::SsNodeTemplate;
use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer};
use aeris_connect::{
    NodeResolver, Shadowsocks2022NodeSpec, Shadowsocks2022UdpConnection, ShadowsocksNodeSpec,
    ShadowsocksTcpSession, TargetSpec, connect_shadowsocks, connect_shadowsocks_udp,
    connect_shadowsocks2022, connect_shadowsocks2022_reality, connect_shadowsocks2022_tls,
    connect_shadowsocks2022_udp,
};
use aeris_transport::Transport;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;

/// Дедлайн REALITY-хендшейка ss2022-нод (конвенция single-exchange
/// форм — 15s; прецедент дедлайнов `aeris-connect`).
const REALITY_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// Мостовые импл: половины SS-сессий → трейты моста `tun_bridge`
// ---------------------------------------------------------------------------

/// Classic TCP: половины `tokio::io::split` сессии (нативная
/// семантика `AsyncRead`/`AsyncWrite` — маппинг ошибки по прецеденту
/// VLESS-половин).
impl<S> BridgeTcpReader for tokio::io::ReadHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            self.read(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<S> BridgeTcpWriter for tokio::io::WriteHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn bridge_write<'a>(
        &'a mut self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            self.write(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(buf.len())
        })
    }
}

/// ss2022 TCP: половины сплита кодека (собственные `read`/`write` —
/// не `AsyncRead`/`AsyncWrite`; запись — полный фрейм, `Ok(len)`).
impl<S> BridgeTcpReader for aeris_connect::SsTcpReadHalf<S>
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

impl<S> BridgeTcpWriter for aeris_connect::SsTcpWriteHalf<S>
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

/// UDP-половины классического SS (кодек безсостоятелен на
/// датаграмму — разделение safe; эхо-назначение мост ОТБРАСЫВАЕТ:
/// сокет привязан к соединению, AEAD-гейт — верификация).
impl BridgeUdpWriter for aeris_connect::ShadowsocksUdpSendHalf {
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

impl BridgeUdpReader for aeris_connect::ShadowsocksUdpRecvHalf {
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let (_, n) = self
                .recv(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(n)
        })
    }
}

/// UDP-половины ss2022 (состояния направленно-раздельны — сплит
/// кодека M-16а).
impl BridgeUdpWriter for aeris_connect::Shadowsocks2022UdpSendHalf {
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

impl BridgeUdpReader for aeris_connect::Shadowsocks2022UdpRecvHalf {
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let (_, n) = self
                .recv(buf)
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(n)
        })
    }
}

// ---------------------------------------------------------------------------
// Диалер
// ---------------------------------------------------------------------------

/// SS-носитель TUN-пайплайна (M-16а): классический SS + ss2022.
/// Владение: шаблоны живут внутри диалера (диал-форма клонирует
/// шаблон и подменяет `target` — прецедент `VlessTunDialer`).
pub struct SsTunDialer {
    handle: Handle,
    classic: HashMap<String, ShadowsocksNodeSpec>,
    v2022: HashMap<String, Shadowsocks2022NodeSpec>,
    transport: Transport,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется ss2022+`tls` композицией.
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (M-16а: профиль `connect_node` —
    /// M-15б-2б); `None` — системный путь (DNS выключен).
    node_resolver: Option<NodeResolver>,
}

impl SsTunDialer {
    /// Диалер над рантайм-хендлом, реестрами SS-шаблонов (из
    /// [`SsNodeTemplate`] композиции), транспортом, TLS-конфигом
    /// (системный траст) и швом резолвера.
    #[must_use]
    pub fn new(
        handle: Handle,
        classic: HashMap<String, ShadowsocksNodeSpec>,
        v2022: HashMap<String, Shadowsocks2022NodeSpec>,
        transport: Transport,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        Self {
            handle,
            classic,
            v2022,
            transport,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            node_resolver,
        }
    }

    /// Потреблённые шаблоны из композиции (дисциплина отложения —
    /// `tun_direction` раскладывает [`SsNodeTemplate`] по реестрам).
    #[must_use]
    pub fn from_templates(
        handle: Handle,
        templates: HashMap<String, SsNodeTemplate>,
        transport: Transport,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        let mut classic = HashMap::new();
        let mut v2022 = HashMap::new();
        for (name, template) in templates {
            match template {
                SsNodeTemplate::Classic(spec) => {
                    classic.insert(name, spec);
                }
                SsNodeTemplate::V2022(spec) => {
                    v2022.insert(name, spec);
                }
            }
        }
        Self::new(handle, classic, v2022, transport, tls, node_resolver)
    }

    /// Потреблённый глубина очередей моста (тесты — мелкая глубина
    /// для наблюдения бэкпрешн-маппинга; прецедент
    /// `VlessTunDialer::with_queue_depth`).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// Принадлежит ли имя SS-носителю (классика ИЛИ ss2022) —
    /// консумирует [`CompositionDialer`](crate::composition_dialer)
    /// (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.classic.contains_key(proxy) || self.v2022.contains_key(proxy)
    }

    /// Шаблон с подменённым `target` (диал-форма — цель потока
    /// [`ProxyDialTarget`]: IP-литерал ИЛИ домен подтверждённого
    /// фейкового IP — AUD-T2-01; прецедент `VlessTunDialer::spec_for`).
    /// Вызывается ТОЛЬКО после `contains_key` ветки (иначе —
    /// неизвестное имя: честный отказ, скрытых переходов между
    /// реестрами нет).
    fn spec_for<T>(
        map: &HashMap<String, T>,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<T>
    where
        T: Clone + SpecTarget,
    {
        let mut spec = map
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.set_target(TargetSpec {
            host: target.target_host(),
            port: dst_port,
        });
        Ok(spec)
    }

    /// Мост TCP-сессии классического SS (сплит — `tokio::io::split`).
    fn bridge_classic(&self, session: ShadowsocksTcpSession) -> io::Result<BridgeTcpSession> {
        let (reader, writer) = tokio::io::split(session);
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Мост TCP-сессии ss2022 (сплит — кодековая половина-пара).
    fn bridge_ss2022<S>(
        &self,
        session: aeris_shadowsocks2022::TcpSession<S>,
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
}

/// Подмена `target` шаблона (диал-форма — обобщённый
/// `spec_for`): трейт-шейв для двух форм спеки.
trait SpecTarget {
    fn set_target(&mut self, target: TargetSpec);
}

impl SpecTarget for ShadowsocksNodeSpec {
    fn set_target(&mut self, target: TargetSpec) {
        self.target = target;
    }
}

impl SpecTarget for Shadowsocks2022NodeSpec {
    fn set_target(&mut self, target: TargetSpec) {
        self.target = target;
    }
}

impl ProxyDialer for SsTunDialer {
    type Tcp = BridgeTcpSession;
    type Udp = BridgeUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeTcpSession> {
        // C.7d4b decision 7: block_on из не-воркер-потока пампа.
        let seam = self.node_resolver.as_ref();
        // Ветки реестров ДИСКРЕТНЫ (имя принадлежит ровно одному —
        // композиция раскладывает запись по одному реестру); переход
        // между ветками при промахе НЕ выполняется (скрытых
        // fallback'ов нет — имя вне обоих реестров: «unknown proxy»).
        if self.classic.contains_key(proxy) {
            let spec = Self::spec_for(&self.classic, proxy, target, dst_port)?;
            let session = self
                .handle
                .block_on(connect_shadowsocks(&spec, &self.transport, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_classic(session);
        }
        if self.v2022.contains_key(proxy) {
            let spec = Self::spec_for(&self.v2022, proxy, target, dst_port)?;
            // Таблица решений спеки (модуль-док ss2022):
            // `reality-opts` → REALITY; иначе `tls: true` → rustls
            // TLS; иначе — сырой SIP022.
            if spec.reality.is_some() {
                let session = self
                    .handle
                    .block_on(connect_shadowsocks2022_reality(
                        &spec,
                        Instant::now() + REALITY_HANDSHAKE_DEADLINE,
                        seam,
                    ))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                return self.bridge_ss2022(session);
            }
            if spec.tls {
                let tls = self.tls.clone().ok_or_else(|| {
                    io::Error::other("ss2022 tls composition requires a TLS config")
                })?;
                let session = self
                    .handle
                    .block_on(connect_shadowsocks2022_tls(
                        &spec,
                        &self.transport,
                        tls,
                        seam,
                    ))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                return self.bridge_ss2022(session);
            }
            let session = self
                .handle
                .block_on(connect_shadowsocks2022(&spec, &self.transport, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_ss2022(session);
        }
        Err(io::Error::other(format!("unknown proxy: {proxy}")))
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let seam = self.node_resolver.as_ref();
        // Дискретность веток — дисциплина `dial_tcp` (те же гейты).
        if self.classic.contains_key(proxy) {
            let spec = Self::spec_for(&self.classic, proxy, target, dst_port)?;
            // Гейт `spec.udp` — внутри connect (честный отказ).
            let conn = self
                .handle
                .block_on(connect_shadowsocks_udp(&spec, &self.transport, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (writer, reader) = conn.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        if self.v2022.contains_key(proxy) {
            let spec = Self::spec_for(&self.v2022, proxy, target, dst_port)?;
            let conn: Shadowsocks2022UdpConnection = self
                .handle
                .block_on(connect_shadowsocks2022_udp(&spec, &self.transport, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            let (writer, reader) = conn.split();
            let (bridge, uplink_task, downlink_task) =
                spawn_udp_bridge(&self.handle, reader, writer, self.queue_depth);
            drop((uplink_task, downlink_task));
            return Ok(bridge);
        }
        Err(io::Error::other(format!("unknown proxy: {proxy}")))
    }
}
