//! M-16д (паритет-программа отложенных протоколов): `hysteria2_dialer` —
//! носитель Hysteria2 для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `hysteria2`)
//! раскладывает Hysteria2-записи документа в реестр `hysteria2_nodes`
//! (`Hysteria2NodeSpec` — сессионные столбцы TLS/ECH/trust/obfs/hop/
//! realm/CC/окна). Диал-форма заменяет `target` шаблона на IP потока
//! (прецедент `VmessTunDialer::spec_for` / `AnytlsTunDialer::spec_for`),
//! шов нодного резолвера (M-15б-2б/M-16а-г/д) консумируется ПРЯМЫМ
//! диалом (`connect_hysteria2` — профиль `connect_node`; realm-делегат
//! консумирует тот же шов — D-A4.3-1).
//!
//! **Пул на ноду** (решение оркестратора — mihomo «1 адаптер = 1
//! пул»): диалер владеет ОДНИМ [`Hysteria2Connection`] на ноду
//! (`conns`) — И TCP-туннели, И UDP-сессии суть потоки ОДНОГО
//! QUIC-соединения (TCP — новый би-стрим `dial_tcp` на том же
//! соединении; UDP — сессии менеджера `udp()` того же соединения;
//! сессии мультиплексированы). Соединение создаётся ЛЕНИВО при
//! первом диале ноды (`connect_hysteria2` — полный QUIC+TLS+auth
//! цикл; владение диалера — Drop закрывает соединение).
//!
//! **АСИММЕТРИЯ с VMess/Trojan/AnyTLS-диалерами** (задокументирована):
//! у Hysteria2 НЕТ `Transport`-параметра (крейт владеет QUIC-транспортом
//! сам) и НЕТ REALITY-ветки; таблица решений спеки — модуль-док
//! `aeris-connect::hysteria2`.
//!
//! **Гибридный TLS** (решение владельца 01.01.2027 — прецедент M-16г):
//! * гейт [`Hysteria2NodeSpec::tls_overrides_active`] НЕактивен →
//!   TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при требующемся TLS — честный
//!   io-отказ (прецедент ss2022+`tls` / VMess+`tls` / Trojan+TLS /
//!   AnyTLS+`tls`);
//! * гейт активен (ECH/trust-поля ноды) → пер-нода конфиг
//!   [`hysteria2_client_tls`] (кэш `tls_cache` — строится ОДИН раз на
//!   ноду). SNI/obfs/hop/CC/окна консумируются через `connect_options`
//!   спеки при ЛЮБОМ варианте.
//!
//! **UDP-гейт**: у Hysteria2 НЕТ нодного `udp`-столбца спеки (UDP
//! включается СЕРВЕРОМ через auth — `Hysteria-UDP`); честный отказ —
//! [`Hysteria2Connection::udp`] (`ErrorKind::Unsupported`, «udp not
//! enabled by server») на диале. Индекс UDP-способности
//! (`tun_direction`) объявляет `(name, true)` — паритет хардкода mihomo
//! `UDP: true` (адаптер QUIC-семейства; фактическая способность —
//! серверная).
//!
//! Мост (прецедент `anytls_dialer`): сессии расщепляются на
//! конкурентные HALF-пары (M-16д сплит-хирургия `aeris-hysteria2`):
//!
//! * TCP — [`TcpReadHalf`] / [`TcpWriteHalf`] (сплит — простая полевая
//!   разборка; FIN-семантика полов — контракт quinn);
//! * UDP — [`UdpSendHalf`] / [`UdpRecvHalf`].
//!
//! Назначение UDP-датаграмм ФИКСИРУЕТСЯ на диале (`spec.target` —
//! диал-форма = IP потока; семантика mihomo-клиента): сигнатура
//! [`UdpSendHalf::send`] несёт `addr`-строку КАЖДЫЙ вызов — обёртка
//! [`FixedDestSend`] привязывает строковое назначение
//! ([`hysteria2_target_addr`] — IPv6-литералы в скобках, паритет
//! `JoinHostPort`); эхо-назначение recv-половины мост ОТБРАСЫВАЕТ
//! (прецедент Trojan-ассоциации / классического SS).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` Hysteria2-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; mihomo: smux/`dialer-proxy` независимы от
//!   типа адаптера — паритет-фоллоу-ауты).
//! * `copy_datagram` — четвёртый по счёту приватный модульный хелпер
//!   (прецедент `vmess_dialer`/`trojan_dialer`/`anytls_dialer`):
//!   обобщение в общий модуль — паритет-фоллоу-аут (scope-дисциплина:
//!   молчаливый рефакторинг вне границ среза).

use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::ProxyDialer;
use aeris_connect::{
    Hysteria2NodeSpec, NodeResolver, TargetSpec, connect_hysteria2, hysteria2_client_tls,
    hysteria2_target_addr,
};
use aeris_hysteria2::{
    Hysteria2Connection, OsRng, TcpReadHalf, TcpWriteHalf, UdpRecvHalf, UdpSendHalf,
};
use rustls::ClientConfig;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::runtime::Handle;

/// Копия датаграммы в буфер моста. Мост-контракт несёт ТОЛЬКО
/// payload; датаграмма длиннее буфера обрезается (граница моста —
/// TUN-MTU на порядок меньше потолка UDP-сообщения Hysteria2).
/// (Приватный модульный хелпер — прецедент `vmess_dialer`/
/// `trojan_dialer`/`anytls_dialer`; см. модуль-док.)
fn copy_datagram(datagram: &[u8], buf: &mut [u8]) -> usize {
    let n = datagram.len().min(buf.len());
    buf[..n].copy_from_slice(&datagram[..n]);
    n
}

// ---------------------------------------------------------------------------
// Мостовые импл: половины Hysteria2-сессий → трейты моста
// ---------------------------------------------------------------------------

/// TCP: read-половина сплита (доставка байт туннеля — единое тело
/// `tcp_body_read`).
impl BridgeTcpReader for TcpReadHalf {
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
/// прецедент `AnytlsStreamWriteHalf`/`TrojanTcpWriteHalf`).
impl BridgeTcpWriter for TcpWriteHalf {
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

/// UDP: send-половина с фиксированным СТРОКОВЫМ назначением:
/// мост-контракт несёт ТОЛЬКО payload — назначение фиксируется на
/// диале (`spec.target` → [`hysteria2_target_addr`]; семантика
/// mihomo-клиента: одноназначенный контекст сессии).
struct FixedDestSend {
    half: UdpSendHalf,
    dest: String,
}

impl BridgeUdpWriter for FixedDestSend {
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // `UdpSendHalf::send` — синхронная (квinn-датграммная
            // семантика: unreliable, oldest-discarded); обёртка
            // привязывает назначение, логику НЕ дублирует.
            self.half
                .send(payload, &self.dest)
                .map_err(|err| io::Error::other(err.to_string()))
        })
    }
}

/// UDP: recv-половина (эхо-назначение ОТБРАСЫВАЕТСЯ — прецедент
/// Trojan-ассоциации / классического SS в `ss_dialer`: сокет
/// привязан к соединению).
impl BridgeUdpReader for UdpRecvHalf {
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let msg = self
                .recv()
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(copy_datagram(&msg.data, buf))
        })
    }
}

// ---------------------------------------------------------------------------
// Диалер
// ---------------------------------------------------------------------------

/// Hysteria2-носитель TUN-пайплайна (M-16д). Владение: шаблоны живут
/// внутри диалера (диал-форма клонирует шаблон и подменяет `target` —
/// прецедент `VmessTunDialer`); соединения — по ОДНОМУ на ноду
/// (ленивое создание — модуль-док выше).
pub struct Hysteria2TunDialer {
    handle: Handle,
    nodes: HashMap<String, Hysteria2NodeSpec>,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется инертными Hysteria2-нодами
    /// (гейт `tls_overrides_active` НЕактивен).
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а-г/д); `None` — системный путь (DNS
    /// выключен).
    node_resolver: Option<NodeResolver>,
    /// Соединение ноды (mihomo «1 адаптер = 1 пул»): ленивое создание
    /// (`connect_hysteria2` — полный QUIC+TLS+auth цикл), соединение
    /// переживает сессии (владение диалера). И TCP-туннели, И
    /// UDP-сессии — потоки ОДНОГО соединения (мультиплексированы).
    conns: HashMap<String, Hysteria2Connection>,
    /// Пер-нодовый кэш TLS (гибрид — решение владельца 01.01.2027,
    /// прецедент M-16г): активный гейт `tls_overrides_active` →
    /// `hysteria2_client_tls` строится ОДИН раз на ноду; инертный —
    /// конфиг вызывающей стороны (кэш не консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl Hysteria2TunDialer {
    /// Диалер над рантайм-хендлом, реестром Hysteria2-шаблонов (из
    /// [`hysteria2_nodes`](crate::node_composition::NodeComposition::
    /// hysteria2_nodes) композиции), TLS-конфигом (системный траст) и
    /// швом резолвера. `Transport`-параметра НЕТ (крейт владеет
    /// QUIC-транспортом — асимметрия с VMess/Trojan — модуль-док).
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, Hysteria2NodeSpec>,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        Self {
            handle,
            nodes,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            node_resolver,
            conns: HashMap::new(),
            tls_cache: HashMap::new(),
        }
    }

    /// Потреблённая глубина очередей моста (тесты — мелкая глубина
    /// для наблюдения бэкпрешн-маппинга; прецедент
    /// `AnytlsTunDialer::with_queue_depth`).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// Принадлежит ли имя Hysteria2-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид — решение владельца 01.01.2027,
    /// прецедент `AnytlsTunDialer::node_tls`): активный гейт
    /// `tls_overrides_active` → пер-нода [`hysteria2_client_tls`]
    /// (кэш — строится ОДИН раз на ноду); инертный набор → конфиг
    /// вызывающей стороны (честный отказ при `None` — Hysteria2
    /// ВСЕГДА TLS-протокол: `tls: false` отвергается парсером
    /// `aeris-connect`; дисциплина ветвей
    /// `SsTunDialer`/`VmessTunDialer`/`TrojanTunDialer`/
    /// `AnytlsTunDialer`).
    fn node_tls(&mut self, proxy: &str, spec: &Hysteria2NodeSpec) -> io::Result<Arc<ClientConfig>> {
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Arc::clone(tls));
            }
            let tls = self
                .handle
                .block_on(hysteria2_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(tls)
        } else {
            self.tls
                .clone()
                .ok_or_else(|| io::Error::other("hysteria2 tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — IP потока;
    /// прецедент `AnytlsTunDialer::spec_for`). Вызывается ТОЛЬКО после
    /// `has_node` ветки диспетча (иначе — неизвестное имя: честный
    /// отказ, скрытых переходов между носителями нет).
    fn spec_for(
        map: &HashMap<String, Hysteria2NodeSpec>,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<Hysteria2NodeSpec> {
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

    /// Соединение ноды (ленивое создание — `connect_hysteria2`:
    /// QUIC+TLS+auth; mihomo «1 адаптер = 1 пул»). Заимствования
    /// разнесены по НЕзависимым полям: `handle`/`node_resolver` —
    /// совместные (внутри выражения), `conns` — мутация ПОСЛЕ (NLL
    /// гасит шов резолвера; прецедент `AnytlsTunDialer::ensure_client`).
    fn ensure_conn(
        &mut self,
        proxy: &str,
        spec: &Hysteria2NodeSpec,
        tls: Arc<ClientConfig>,
    ) -> io::Result<()> {
        if !self.conns.contains_key(proxy) {
            let seam = self.node_resolver.as_ref();
            let conn = self
                .handle
                .block_on(connect_hysteria2(spec, tls, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.conns.insert(proxy.to_owned(), conn);
        }
        Ok(())
    }

    /// Мост TCP-сессии (сплит — половины M-16д; QUIC-би-стрим уже
    /// туннель: сплит полевой).
    fn bridge_tcp(&self, session: aeris_hysteria2::TcpSession) -> io::Result<BridgeTcpSession> {
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

impl ProxyDialer for Hysteria2TunDialer {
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
        let tls = self.node_tls(proxy, &spec)?;
        // Мутация кэша (`node_tls`) завершена ДО взятия шва —
        // порядок заимствований (модуль-док «Границы»).
        self.ensure_conn(proxy, &spec, tls)?;
        let addr =
            hysteria2_target_addr(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        // Соединение вставлено `ensure_conn` (владение — диалер);
        // отсутствие — честный отказ (скрытых состояний нет).
        let Some(conn) = self.conns.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: hysteria2 connection missing for {proxy}"
            )));
        };
        // OsRng: продакшн-случайность паддинга запроса (дисциплина
        // крейта: Rng инжектируется; прод — OS CSPRNG, D-30).
        let mut rng = OsRng;
        let session = self
            .handle
            .block_on(conn.dial_tcp(&addr, &mut rng))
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
        let tls = self.node_tls(proxy, &spec)?;
        self.ensure_conn(proxy, &spec, tls)?;
        let dest =
            hysteria2_target_addr(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        let Some(conn) = self.conns.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: hysteria2 connection missing for {proxy}"
            )));
        };
        // UDP-гейт: нодного `udp`-столбца НЕТ — UDP включается
        // сервером через auth; честный отказ `ErrorKind::Unsupported`
        // (модуль-док).
        let manager = conn
            .udp()
            .map_err(|err| io::Error::other(err.to_string()))?;
        let session = manager
            .new_session()
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (sender, receiver) = session.split();
        let sender = FixedDestSend { half: sender, dest };
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hysteria2-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `anytls_dialer`; гейты
    /// `hysteria2.rs`: `password` обязателен непустым, `server`/`port`
    /// обязательны, `tls: false` отвергается). `trust_skip` — активный
    /// trust-гейт (гибридный TLS-тест).
    fn hysteria2_spec(name: &str, trust_skip: bool) -> Hysteria2NodeSpec {
        let mut entry = serde_json::json!({
            "name": name,
            "type": "hysteria2",
            "server": "node.example",
            "port": 443,
            "password": "k9Jx2mQpL7vR4wNs",
        });
        if trust_skip {
            entry["skip-cert-verify"] = serde_json::json!(true);
        }
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 443,
        };
        Hysteria2NodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, Hysteria2NodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("hy2".to_owned(), hysteria2_spec("hy2", false));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = Hysteria2TunDialer::spec_for(&nodes, "no-such", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("вне реестра — отказ");
        assert!(err.to_string().contains("unknown"), "честный отказ: {err}");
    }

    #[test]
    fn dial_form_replaces_target() {
        let nodes = registry();
        let spec = Hysteria2TunDialer::spec_for(&nodes, "hy2", IpAddr::from([10, 0, 0, 2]), 443)
            .expect("spec");
        // Диал-форма: target — IP потока (прецедент `spec_for`).
        assert_eq!(spec.target.host, "10.0.0.2");
        assert_eq!(spec.target.port, 443);
        // Эндпоинт ноды НЕ подменяется (сервер — для резолва).
        assert_eq!(spec.server, "node.example");
    }

    #[test]
    fn missing_tls_config_is_honest_refusal() {
        // Инертный гейт + `None` вызывающей стороны — честный io-отказ
        // ДО диала (прецедент ss2022+`tls` / VMess+`tls` / Trojan+TLS /
        // AnyTLS+`tls`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = Hysteria2TunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = dialer
            .dial_tcp("hy2", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = Hysteria2TunDialer::new(runtime.handle().clone(), registry(), None, None);
        assert!(dialer.has_node("hy2"));
        assert!(!dialer.has_node("at"));
    }

    #[test]
    fn tls_overrides_cache_reuses_per_node_config() {
        // Гибрид (решение владельца 01.01.2027, прецедент M-16г):
        // активный гейт (trust-поля ноды) → пер-нода конфиг строится
        // ОДИН раз (кэш — `Arc::ptr_eq` двух вызовов); инертный гейт —
        // конфиг вызывающей стороны (тот же `Arc`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let caller_tls: Arc<ClientConfig> =
            Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let mut dialer = Hysteria2TunDialer::new(
            runtime.handle().clone(),
            registry(),
            Some(Arc::clone(&caller_tls)),
            None,
        );
        // Активный гейт: первый вызов строит пер-нода конфиг, второй —
        // из кэша (тот же `Arc`).
        let active = hysteria2_spec("hy2-active", true);
        let first = dialer
            .node_tls("hy2-active", &active)
            .expect("пер-нода TLS");
        let second = dialer.node_tls("hy2-active", &active).expect("кэш TLS");
        assert!(Arc::ptr_eq(&first, &second), "кэш пер-нодового TLS");
        // Инертный гейт: конфиг вызывающей стороны (тот же `Arc`).
        let inert = hysteria2_spec("hy2-inert", false);
        assert!(!inert.tls_overrides_active(), "инертный гейт");
        let got = dialer
            .node_tls("hy2-inert", &inert)
            .expect("TLS вызывающей стороны");
        assert!(
            Arc::ptr_eq(&got, &caller_tls),
            "инертный гейт — конфиг вызывающей стороны"
        );
        // Инертный гейт + `None` вызывающей стороны — честный отказ.
        let mut bare = Hysteria2TunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = bare
            .node_tls("hy2-inert", &inert)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn fixed_dest_send_formats_wire_address() {
        // Строковое назначение — паритет `JoinHostPort` mihomo:
        // IPv4/домейн — `host:port`; IPv6-литерал — `[host]:port`
        // ([`hysteria2_target_addr`]).
        let v4 = hysteria2_target_addr(&TargetSpec {
            host: "10.0.0.2".to_owned(),
            port: 443,
        })
        .expect("IPv4-назначение");
        assert_eq!(v4, "10.0.0.2:443");
        let v6 = hysteria2_target_addr(&TargetSpec {
            host: "fd00::1".to_owned(),
            port: 53,
        })
        .expect("IPv6-назначение");
        assert_eq!(v6, "[fd00::1]:53");
        let empty = hysteria2_target_addr(&TargetSpec {
            host: String::new(),
            port: 80,
        });
        assert!(empty.is_err(), "пустое назначение — отказ");
    }
}
