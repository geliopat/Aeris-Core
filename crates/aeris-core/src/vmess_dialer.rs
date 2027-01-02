//! M-16б (паритет-программа отложенных протоколов): `vmess_dialer` —
//! носитель VMess для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `vmess`)
//! раскладывает VMess-записи документа в реестр `vmess_nodes`
//! (`VmessNodeSpec` — сессионные столбцы TLS/REALITY/transport).
//! Диал-форма заменяет `target` шаблона на IP потока (прецедент
//! `VlessTunDialer::spec_for` / `SsTunDialer::spec_for`), шов нодного
//! резолвера (M-15б-2б/M-16а/M-16б) консумируется ПРЯМЫМ диалом
//! (`connect_vmess*` — профиль `connect_node`).
//!
//! Таблица решений спеки (модуль-док `aeris-connect::vmess`):
//! `reality-opts` → REALITY-туннель (дедлайн
//! [`REALITY_HANDSHAKE_DEADLINE`]); иначе TLS вызывающей стороны
//! (AUD-T3A-09: `tls: false` — легальная plaintext-нода, CONFIGURATION
//! дефолт; гейты security-режимов — на разборе спеки); транспортная
//! сеть узла (ws/http/grpc/h2/mkcp) консумируется ВНУТРИ
//! `dial_stream` (аэрейс-проводка не дублирует апгрейды).
//!
//! Мост (прецедент `ss_dialer`): сессии расщепляются на конкурентные
//! HALF-пары (M-16б сплит-хирургия `aeris-vmess`):
//!
//! * TCP — [`aeris_vmess::VmessTcpReadHalf`] /
//!   [`aeris_vmess::VmessTcpWriteHalf`] (ленивый ответ-хендшейк +
//!   каунт-дисциплина тела направленно-независима);
//! * UDP (классическая ассоциация) — send/recv-половины
//!   [`aeris_vmess::VmessUdpSendHalf`] / [`aeris_vmess::VmessUdpRecvHalf`];
//! * packet-addr / XUDP —send-половины с ФИКСИРОВАННЫМ назначением
//!   ([`FixedDestSend`]: мост-контракт несёт ТОЛЬКО payload —
//!   назначение фиксируется на диале, семантика ассоциации mihomo);
//!   эхо-назначение recv-половины мост ОТБРАСЫВАЕТ (прецедент
//!   классического SS в `ss_dialer`).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * VMess+`tls` — TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при требующемся TLS — честный io-отказ
//!   (прецедент ss2022+`tls`). AUD-T3A-09: plaintext-нода
//!   (`tls: false`) конфиг вызывающей стороны НЕ требует (диал
//!   инертен к нему — [`VmessTunDialer::node_tls`]).
//! * XUDP globalID — ВСЕГДА нулевой (документированная аппроксимация,
//!   прецедент vless `connect_node_xudp`: мост не протакивает
//!   source-адрес → поле опущено = семантика эталона «источник
//!   невалиден»).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` VMess-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; каскад/пул VMess — паритет-фоллоу-ауты).

use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, copy_datagram, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer};
use aeris_connect::{
    NodeResolver, TargetSpec, VmessNodeSpec, connect_vmess, connect_vmess_packet_addr,
    connect_vmess_reality, connect_vmess_reality_packet_addr, connect_vmess_reality_udp,
    connect_vmess_reality_xudp, connect_vmess_udp, connect_vmess_xudp, vmess_client_tls,
};
use aeris_transport::Transport;
use aeris_vmess::Address;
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

/// Дедлайн REALITY-хендшейка VMess-нод (конвенция single-exchange
/// форм — 15s; прецедент дедлайнов `aeris-connect` / `ss_dialer`).
const REALITY_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------
// Мостовые импл: половины VMess-сессий → трейты моста `tun_bridge`
// ---------------------------------------------------------------------------

/// TCP: read-половина сплита кодека (ленивый ответ-хендшейк —
/// внутри [`aeris_vmess::VmessTcpReadHalf::read`]).
impl<S> BridgeTcpReader for aeris_vmess::VmessTcpReadHalf<S>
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

/// TCP: write-половина сплита кодека (запись — полный вызов, `Ok(len)`;
/// прецедент `SsTcpWriteHalf` в `ss_dialer`).
impl<S, R> BridgeTcpWriter for aeris_vmess::VmessTcpWriteHalf<S, R>
where
    S: AsyncWrite + Unpin + Send + 'static,
    R: aeris_vmess::Rng + Send + 'static,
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

/// UDP (классическая ассоциация): send-половина.
impl<S, R> BridgeUdpWriter for aeris_vmess::VmessUdpSendHalf<S, R>
where
    S: AsyncWrite + Unpin + Send + 'static,
    R: aeris_vmess::Rng + Send + 'static,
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

/// UDP (классическая ассоциация): recv-половина.
impl<S> BridgeUdpReader for aeris_vmess::VmessUdpRecvHalf<S>
where
    S: AsyncRead + Unpin + Send + 'static,
{
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let datagram = self
                .recv()
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(copy_datagram(&datagram, buf))
        })
    }
}

/// Send-половина с фиксированным назначением (packet-addr / XUDP):
/// мост-контракт несёт ТОЛЬКО payload — назначение фиксируется на
/// диале (семантика ассоциации mihomo: назначение едет в заголовке
/// запроса / первом фрейме, мост source-адрес не протакивает).
struct FixedDestSend<H> {
    half: H,
    dest: Address,
    port: u16,
}

/// Поверхность send-половины с фиксированным назначением (единая
/// сигнатура packet-addr и XUDP-половин — обёртка НЕ дублирует
/// логику, только привязывает назначение).
trait DestFramedSend: Send {
    fn send_frame<'a>(
        &'a mut self,
        dest: &'a Address,
        port: u16,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

impl<S, R> DestFramedSend for aeris_vmess::VmessPacketAddrSendHalf<S, R>
where
    S: AsyncWrite + Unpin + Send,
    R: aeris_vmess::Rng + Send,
{
    fn send_frame<'a>(
        &'a mut self,
        dest: &'a Address,
        port: u16,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send(port, dest, payload)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<S, R> DestFramedSend for aeris_vmess::VmessXudpSendHalf<S, R>
where
    S: AsyncWrite + Unpin + Send,
    R: aeris_vmess::Rng + Send,
{
    fn send_frame<'a>(
        &'a mut self,
        dest: &'a Address,
        port: u16,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.send(port, dest, payload)
                .await
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

impl<H> BridgeUdpWriter for FixedDestSend<H>
where
    H: DestFramedSend + 'static,
{
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { self.half.send_frame(&self.dest, self.port, payload).await })
    }
}

/// packet-addr: recv-половина (эхо-назначение ОТБРАСЫВАЕТСЯ —
/// прецедент классического SS в `ss_dialer`: сокет привязан к
/// соединению).
impl<S> BridgeUdpReader for aeris_vmess::VmessPacketAddrRecvHalf<S>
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

/// XUDP: recv-половина (эхо-назначение/статус-фреймы — мост-контракт
/// несёт ТОЛЬКО payload; `StatusEnd` — EOF-семантика половины).
impl<S> BridgeUdpReader for aeris_vmess::VmessXudpRecvHalf<S>
where
    S: AsyncRead + Unpin + Send + 'static,
{
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let (_, payload) = self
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

/// VMess-носитель TUN-пайплайна (M-16б). Владение: шаблоны живут
/// внутри диалера (диал-форма клонирует шаблон и подменяет `target` —
/// прецедент `SsTunDialer`).
pub struct VmessTunDialer {
    handle: Handle,
    nodes: HashMap<String, VmessNodeSpec>,
    transport: Transport,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется VMess+TLS композицией
    /// (REALITY-ноды конфиг НЕ консумируют — туннель самодостаточен).
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а/M-16б); `None` — системный путь (DNS выключен).
    node_resolver: Option<NodeResolver>,
    /// Пер-нодовый кэш TLS (гибрид M-16г — решение владельца
    /// 01.01.2027): ноды с активным `tls_overrides_active()` —
    /// пер-нода `vmess_client_tls` (строится ОДИН раз на ноду);
    /// инертные — конфиг вызывающей стороны (кэш НЕ консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl VmessTunDialer {
    /// Диалер над рантайм-хендлом, реестром VMess-шаблонов (из
    /// [`vmess_nodes`](crate::node_composition::NodeComposition::
    /// vmess_nodes) композиции), транспортом, TLS-конфигом (системный
    /// траст) и швом резолвера.
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, VmessNodeSpec>,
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
    /// `SsTunDialer::with_queue_depth`).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// Принадлежит ли имя VMess-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид M-16г — решение владельца
    /// 01.01.2027): активный гейт `tls_overrides_active()` → пер-нода
    /// [`vmess_client_tls`] (кэш — строится ОДИН раз на ноду);
    /// инертный набор → конфиг вызывающей стороны (честный отказ при
    /// `None` — гейт спеки — `aeris-config`). REALITY-ветка конфиг НЕ
    /// консумирует (туннель самодостаточен) — метод вызывается ТОЛЬКО
    /// из не-REALITY ветки.
    ///
    /// AUD-T3A-09: plaintext-нода (`tls: false` — CONFIGURATION
    /// дефолт) — TLS-конфиг ИНЕРТЕН (диал-путь берёт сырой TCP;
    /// паритет mihomo `streamTLSConn` @ `vmess.go:346-379`): конфиг
    /// вызывающей стороны НЕ требуется (прежний «VMess требует
    /// `tls: true`» — СНЯТ); если он есть — возвращаем его (диал его
    /// проигнорирует), иначе — инертный конфиг с ПУТЫМ хранилищем
    /// корней (в хендшейк НИКОГДА не уходит).
    fn node_tls(&mut self, proxy: &str, spec: &VmessNodeSpec) -> io::Result<Arc<ClientConfig>> {
        if !spec.tls {
            if let Some(tls) = self.tls.clone() {
                return Ok(tls);
            }
            return Ok(Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|_| io::Error::other("inert plaintext tls config"))?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
            ));
        }
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Arc::clone(tls));
            }
            let tls = self
                .handle
                .block_on(vmess_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(tls)
        } else {
            self.tls
                .clone()
                .ok_or_else(|| io::Error::other("vmess tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — цель потока
    /// [`ProxyDialTarget`]: IP-литерал ИЛИ домен подтверждённого
    /// фейкового IP — AUD-T2-01; прецедент `SsTunDialer::spec_for`).
    /// Вызывается ТОЛЬКО после `has_node` ветки диспетча (иначе —
    /// неизвестное имя: честный отказ, скрытых переходов между
    /// носителями нет).
    fn spec_for(
        map: &HashMap<String, VmessNodeSpec>,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<VmessNodeSpec> {
        let mut spec = map
            .get(proxy)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unknown proxy: {proxy}")))?;
        spec.target = TargetSpec {
            host: target.target_host(),
            port: dst_port,
        };
        Ok(spec)
    }

    /// Мост TCP-сессии (сплит — половины кодека M-16б; обобщение над
    /// стримом покрывает ОБЕ ветки: транспорт+TLS и REALITY-туннель).
    fn bridge_tcp<S>(
        &self,
        session: aeris_vmess::VmessTcpSession<S, aeris_vmess::OsRng>,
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

    /// Мост UDP-сессии классической ассоциации (send/recv-половины).
    fn bridge_udp_plain<S>(
        &self,
        session: aeris_vmess::VmessUdpSession<S, aeris_vmess::OsRng>,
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

    /// Мост packet-addr-сессии (send — с фиксированным назначением
    /// диала; recv — эхо-назначение отбрасывается).
    fn bridge_udp_packet_addr<S>(
        &self,
        session: aeris_vmess::VmessPacketAddrSession<S, aeris_vmess::OsRng>,
        dest: Address,
        port: u16,
    ) -> io::Result<BridgeUdpSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, receiver) = session.split();
        let sender = FixedDestSend {
            half: sender,
            dest,
            port,
        };
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Мост XUDP-сессии (дисциплина [`Self::bridge_udp_packet_addr`]).
    fn bridge_udp_xudp<S>(
        &self,
        session: aeris_vmess::VmessXudpSession<S, aeris_vmess::OsRng>,
        dest: Address,
        port: u16,
    ) -> io::Result<BridgeUdpSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, receiver) = session.split();
        let sender = FixedDestSend {
            half: sender,
            dest,
            port,
        };
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

/// Wire-адрес из IP (кадры packet-addr/XUDP: V4/V6 — домен в форме
/// назначения TUN невозможен).
fn wire_address(ip: IpAddr) -> Address {
    match ip {
        IpAddr::V4(v4) => Address::V4(v4.octets()),
        IpAddr::V6(v6) => Address::V6(v6.octets()),
    }
}

impl ProxyDialer for VmessTunDialer {
    type Tcp = BridgeTcpSession;
    type Udp = BridgeUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeTcpSession> {
        // C.7d4b decision 7: block_on из не-воркер-потока пампа.
        let spec = Self::spec_for(&self.nodes, proxy, target, dst_port)?;
        // Таблица решений спеки (модуль-док `aeris-connect::vmess`):
        // `reality-opts` → REALITY-туннель (дедлайн-конвенция);
        // иначе TLS (гибрид M-16г: `node_tls` — транспортная сеть узла
        // консумируется ВНУТРИ `dial_stream`, здесь не дублируется).
        if spec.reality.is_some() {
            let seam = self.node_resolver.as_ref();
            let session = self
                .handle
                .block_on(connect_vmess_reality(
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
            .block_on(connect_vmess(&spec, &self.transport, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_tcp(session)
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = Self::spec_for(&self.nodes, proxy, target, dst_port)?;
        // Назначение-кадр (packet-addr/XUDP) фиксируется на диале
        // (семантика ассоциации mihomo — мост source-адрес не несёт).
        // AUD-T2-01: домен подтверждённого фейкового IP — целевая
        // форма кадра назначения: сериализация заголовка/XUDP НЕСЁТ
        // домен (atyp=2, address.rs); packet-addr-сериализация
        // протокола эталона домены ОТКАЗЫВАЕТ (ErrFqdnUnsupported) —
        // честный отказ на диале (граница задокументирована, тихой
        // подмены IP-формой НЕТ).
        let dest = match target {
            ProxyDialTarget::Ip(ip) => wire_address(*ip),
            ProxyDialTarget::Domain(name) => {
                Address::domain(name).map_err(|err| io::Error::other(err.to_string()))?
            }
        };
        if spec.packet_addr && matches!(dest, Address::Domain(_)) {
            return Err(io::Error::other(
                "vmess packet-addr association does not carry domain destinations (reference ErrFqdnUnsupported)",
            ));
        }
        // Sugar-вердикт спеки (разбор `aeris-connect::vmess`): xudp
        // ПЕРВИЧЕН (XUDP гасит packet-addr — дисциплина инвентаря);
        // иначе packet-addr; иначе классическая ассоциация.
        if spec.reality.is_some() {
            let seam = self.node_resolver.as_ref();
            let deadline = Instant::now() + REALITY_HANDSHAKE_DEADLINE;
            if spec.xudp {
                let session = self
                    .handle
                    .block_on(connect_vmess_reality_xudp(&spec, deadline, &[0u8; 8], seam))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                return self.bridge_udp_xudp(session, dest, dst_port);
            }
            if spec.packet_addr {
                let session = self
                    .handle
                    .block_on(connect_vmess_reality_packet_addr(&spec, deadline, seam))
                    .map_err(|err| io::Error::other(err.to_string()))?;
                return self.bridge_udp_packet_addr(session, dest, dst_port);
            }
            let session = self
                .handle
                .block_on(connect_vmess_reality_udp(&spec, deadline, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_udp_plain(session);
        }
        // Порядок заимствований: мутация кэша (`node_tls` — `&mut self`)
        // ЗАВЕРшена ДО взятия шва резолвера (иначе E0499).
        let tls = self.node_tls(proxy, &spec)?;
        let seam = self.node_resolver.as_ref();
        if spec.xudp {
            // globalID — ВСЕГДА нулевой (документированная
            // аппроксимация, прецедент vless `connect_node_xudp`).
            let session = self
                .handle
                .block_on(connect_vmess_xudp(
                    &spec,
                    &self.transport,
                    tls,
                    &[0u8; 8],
                    seam,
                ))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_udp_xudp(session, dest, dst_port);
        }
        if spec.packet_addr {
            let session = self
                .handle
                .block_on(connect_vmess_packet_addr(&spec, &self.transport, tls, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            return self.bridge_udp_packet_addr(session, dest, dst_port);
        }
        // Гейт `spec.udp` — внутри connect (честный отказ; дисциплина
        // ветвей `SsTunDialer::dial_udp`).
        let session = self
            .handle
            .block_on(connect_vmess_udp(&spec, &self.transport, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_udp_plain(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VMess-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition`).
    fn vmess_spec(name: &str) -> VmessNodeSpec {
        let entry = serde_json::json!({
            "name": name,
            "type": "vmess",
            "server": "node.example",
            "port": 8443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "cipher": "auto",
            "tls": true,
        });
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 8443,
        };
        VmessNodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, VmessNodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("vm".to_owned(), vmess_spec("vm"));
        nodes
    }

    #[test]
    fn wire_address_maps_families() {
        assert_eq!(
            wire_address(IpAddr::from([127, 0, 0, 1])),
            Address::V4([127, 0, 0, 1])
        );
        assert_eq!(
            wire_address(IpAddr::from([0u8; 16])),
            Address::V6([0u8; 16])
        );
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = VmessTunDialer::spec_for(
            &nodes,
            "no-such",
            &ProxyDialTarget::Ip(IpAddr::from([127, 0, 0, 1])),
            80,
        )
        .expect_err("вне реестра — отказ");
        assert!(err.to_string().contains("unknown"), "честный отказ: {err}");
    }

    #[test]
    fn dial_form_replaces_target() {
        let nodes = registry();
        let spec = VmessTunDialer::spec_for(
            &nodes,
            "vm",
            &ProxyDialTarget::Ip(IpAddr::from([10, 0, 0, 2])),
            443,
        )
        .expect("spec");
        // Диал-форма: target — IP потока (прецедент `spec_for`).
        assert_eq!(spec.target.host, "10.0.0.2");
        assert_eq!(spec.target.port, 443);
        // Эндпоинт ноды НЕ подменяется (сервер — для резолва).
        assert_eq!(spec.server, "node.example");
    }

    #[test]
    fn missing_tls_config_is_honest_refusal() {
        // VMess+TLS без конфига вызывающей стороны — честный io-отказ
        // ДО диала (прецедент ss2022+`tls` в `ss_dialer`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = VmessTunDialer::new(
            runtime.handle().clone(),
            registry(),
            aeris_connect::default_transport().expect("транспорт"),
            None,
            None,
        );
        let err = dialer
            .dial_tcp("vm", &ProxyDialTarget::Ip(IpAddr::from([127, 0, 0, 1])), 80)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = VmessTunDialer::new(
            runtime.handle().clone(),
            registry(),
            aeris_connect::default_transport().expect("транспорт"),
            None,
            None,
        );
        assert!(dialer.has_node("vm"));
        assert!(!dialer.has_node("ss-old"));
    }
}
