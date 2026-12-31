//! M-16г (паритет-программа отложенных протоколов): `anytls_dialer` —
//! носитель AnyTLS для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `anytls`)
//! раскладывает AnyTLS-записи документа в реестр `anytls_nodes`
//! (`AnytlsNodeSpec` — сессионные столбцы TLS/ECH/trust/пул/udp).
//! Диал-форма заменяет `target` шаблона на IP потока (прецедент
//! `VmessTunDialer::spec_for` / `SsTunDialer::spec_for` /
//! `TrojanTunDialer::spec_for`), шов нодного резолвера (M-15б-2б/
//! M-16а/б/в/г) консумируется ПРЯМЫМ диалом (`connect_anytls` —
//! профиль `connect_node`; клиент привязан к ОДНОМУ адресу —
//! документированное отклонение модуля `aeris-connect::anytls`).
//!
//! **Пул на ноду** (решение оркестратора по доказательствам —
//! mihomo «1 адаптер = 1 пул»): диалер владеет ОДНИМ
//! [`AnytlsClient`] на ноду (`clients`) — И TCP-туннели, И
//! UoT-ассоциации суть стримы ОДНОГО пула (сессии
//! мультиплексированы; UoT-ассоциация — стрим к магическому
//! FQDN-назначению, реальное назначение несёт ленивый запрос при
//! первой отправке). Пул создаётся ЛЕНИВО при первом диале ноды
//! (`connect_anytls` — БЕЗ TCP/TLS I/O; сессии — ленивы до первого
//! `create_stream`); клиент ПЕРЕЖИВАЕТ стримы (владение диалера —
//! Drop закрывает пул; стримы, созданные из пула, не могут его
//! пережить по контракту `aeris-anytls`).
//!
//! **АСИММЕТРИЯ с VMess/Trojan-диалерами** (задокументирована): у
//! AnyTLS НЕТ `Transport`-параметра (крейт владеет транспортом —
//! `connect_anytls` строит TLS-стрим сам) и НЕТ REALITY-ветки;
//! таблица решений спеки — модуль-док `aeris-connect::anytls`.
//!
//! **Гибридный TLS** (решение владельца 01.01.2027 — M-16г):
//! * гейт [`AnytlsNodeSpec::tls_overrides_active`] НЕактивен →
//!   TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при требующемся TLS — честный
//!   io-отказ (прецедент ss2022+`tls` / VMess+`tls` / Trojan+TLS);
//! * гейт активен (ECH/trust-поля ноды) → пер-нода конфиг
//!   [`anytls_client_tls`] (кэш `tls_cache` — строится ОДИН раз на
//!   ноду). SNI/alpn/пул-параметры консумируются через
//!   `ConnectOptions` при ЛЮБОМ варианте (`connect_options` спеки).
//!
//! Мост (прецедент `trojan_dialer`): сессии расщепляются на
//! конкурентные HALF-пары (M-16г сплит-хирургия `aeris-anytls`):
//!
//! * TCP — [`AnytlsStreamReadHalf`] / [`AnytlsStreamWriteHalf`]
//!   (стрим уже канал-мультиплексор: сплит — полевая разборка);
//! * UDP (UoT-ассоциация) — [`UdpSendHalf`] / [`UdpRecvHalf`].
//!
//! Назначение UoT-датаграмм ФИКСИРУЕТСЯ на диале (`spec.target` —
//! диал-форма = IP потока): пер-пакетный `UotAddr`-префикс кодируется
//! из фикс-назначения (байт-идентично mihomo для одноназначенного
//! listen-контекста; `IsConnect=false` — паритет). Обёртка
//! `FixedDestSend` НЕ требуется: сигнатура [`UdpSendHalf::send`]
//! уже совпадает с мост-контрактом `send_payload(payload)`;
//! эхо-назначение recv-половины мост ОТБРАСЫВАЕТ (прецедент
//! Trojan-ассоциации / классического SS).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * Гейт `spec.udp` консумируется ВНУТРИ [`AnytlsTunDialer::dial_udp`]
//!   (честный отказ «UDP association requires udp: true» — байт-в-байт
//!   сообщение `connect_anytls_udp`; диалер консумирует пул напрямую,
//!   поэтому гейт дублируется СЛОВО В СЛОВО, а не веткой вызова).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` AnyTLS-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; mihomo: smux/`dialer-proxy` независимы от
//!   типа адаптера — паритет-фоллоу-ауты).
//! * `copy_datagram` — третий по счёту приватный модульный хелпер
//!   (прецедент `vmess_dialer`/`trojan_dialer`): обобщение в общий
//!   модуль — паритет-фоллоу-аут (scope-дисциплина M-16г: молчаливый
//!   рефакторинг M-16б/в вне границ среза).

use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::ProxyDialer;
use aeris_anytls::{
    AnytlsClient, AnytlsStream, AnytlsStreamReadHalf, AnytlsStreamWriteHalf, UdpRecvHalf,
    UdpSendHalf,
};
use aeris_connect::{
    AnytlsNodeSpec, NodeResolver, TargetSpec, anytls_client_tls, anytls_target_address,
    connect_anytls,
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
/// TUN-MTU на порядок меньше потолка UoT u16). (Приватный модульный
/// хелпер — прецедент `vmess_dialer`/`trojan_dialer`; см. модуль-док.)
fn copy_datagram(datagram: &[u8], buf: &mut [u8]) -> usize {
    let n = datagram.len().min(buf.len());
    buf[..n].copy_from_slice(&datagram[..n]);
    n
}

// ---------------------------------------------------------------------------
// Мостовые импл: половины AnyTLS-сессий/ассоциаций → трейты моста
// ---------------------------------------------------------------------------

/// TCP: read-половина сплита (доставка PSH-кадров стрима — единое
/// тело `stream_body_read`).
impl BridgeTcpReader for AnytlsStreamReadHalf {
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
/// прецедент `SsTcpWriteHalf`/`VmessTcpWriteHalf`/`TrojanTcpWriteHalf`).
impl BridgeTcpWriter for AnytlsStreamWriteHalf {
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

/// UDP (UoT-ассоциация): send-половина. Назначение ФИКСИРОВАНО
/// внутри половины (закрыто на диале — `spec.target`; семантика
/// mihomo-клиента) — обёртка `FixedDestSend` НЕ требуется (асимметрия
/// с VMess packet-addr/XUDP — модуль-док выше).
impl BridgeUdpWriter for UdpSendHalf {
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

/// UDP (UoT-ассоциация): recv-половина (эхо-назначение ОТБРАСЫВАЕТСЯ
/// — прецедент Trojan-ассоциации / классического SS в `ss_dialer`:
/// сокет привязан к соединению).
impl BridgeUdpReader for UdpRecvHalf {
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

/// AnyTLS-носитель TUN-пайплайна (M-16г). Владение: шаблоны живут
/// внутри диалера (диал-форма клонирует шаблон и подменяет `target` —
/// прецедент `VmessTunDialer`); пулы — по ОДНОМУ на ноду и
/// направление (ленивое создание — модуль-док выше).
pub struct AnytlsTunDialer {
    handle: Handle,
    nodes: HashMap<String, AnytlsNodeSpec>,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется инертными AnyTLS-нодами
    /// (гейт `tls_overrides_active` НЕактивен).
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а/б/в/г); `None` — системный путь (DNS
    /// выключен).
    node_resolver: Option<NodeResolver>,
    /// Пул ноды (mihomo «1 адаптер = 1 пул»): ленивое создание
    /// (`connect_anytls` — БЕЗ TCP/TLS I/O), клиент переживает
    /// стримы (владение диалера). И TCP-туннели, И UoT-ассоциации —
    /// стримы ОДНОГО пула (сессии мультиплексированы).
    clients: HashMap<String, AnytlsClient>,
    /// Пер-нодовый кэш TLS (гибрид M-16г — решение владельца
    /// 01.01.2027): активный гейт `tls_overrides_active` →
    /// `anytls_client_tls` строится ОДИН раз на ноду; инертный —
    /// конфиг вызывающей стороны (кэш не консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl AnytlsTunDialer {
    /// Диалер над рантайм-хендлом, реестром AnyTLS-шаблонов (из
    /// [`anytls_nodes`](crate::node_composition::NodeComposition::
    /// anytls_nodes) композиции), TLS-конфигом (системный траст) и
    /// швом резолвера. `Transport`-параметра НЕТ (крейт владеет
    /// транспортом — асимметрия с VMess/Trojan — модуль-док).
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, AnytlsNodeSpec>,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        Self {
            handle,
            nodes,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            node_resolver,
            clients: HashMap::new(),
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

    /// Принадлежит ли имя AnyTLS-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид M-16г — решение владельца 01.01.2027):
    /// активный гейт `tls_overrides_active` → пер-нода
    /// [`anytls_client_tls`] (кэш — строится ОДИН раз на ноду);
    /// инертный набор → конфиг вызывающей стороны (честный отказ при
    /// `None` — AnyTLS-нода с `tls`-композицией без переопределений
    /// TLS-конфигурация обязательна; дисциплина ветвей
    /// `SsTunDialer`/`VmessTunDialer`/`TrojanTunDialer`).
    fn node_tls(&mut self, proxy: &str, spec: &AnytlsNodeSpec) -> io::Result<Arc<ClientConfig>> {
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Arc::clone(tls));
            }
            let tls = self
                .handle
                .block_on(anytls_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(tls)
        } else {
            self.tls
                .clone()
                .ok_or_else(|| io::Error::other("anytls tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — IP потока;
    /// прецедент `VmessTunDialer::spec_for`). Вызывается ТОЛЬКО после
    /// `has_node` ветки диспетча (иначе — неизвестное имя: честный
    /// отказ, скрытых переходов между носителями нет).
    fn spec_for(
        map: &HashMap<String, AnytlsNodeSpec>,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<AnytlsNodeSpec> {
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

    /// Пул ноды (ленивое создание — `connect_anytls` БЕЗ TCP/TLS I/O;
    /// клиент переживает стримы — mihomo «1 адаптер = 1 пул»).
    /// Заимствования разнесены по НЕзависимым полям: `handle`/
    /// `node_resolver` — совместные (внутри выражения), `clients` —
    /// мутация ПОСЛЕ (NLL гасит шов резолвера).
    fn ensure_client(
        &mut self,
        proxy: &str,
        spec: &AnytlsNodeSpec,
        tls: Arc<ClientConfig>,
    ) -> io::Result<()> {
        if !self.clients.contains_key(proxy) {
            let seam = self.node_resolver.as_ref();
            let client = self
                .handle
                .block_on(connect_anytls(spec, tls, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.clients.insert(proxy.to_owned(), client);
        }
        Ok(())
    }

    /// Мост TCP-сессии (сплит — половины M-16г; стрим — уже
    /// канал-мультиплексор, сплит полевой).
    fn bridge_tcp(&self, stream: AnytlsStream) -> io::Result<BridgeTcpSession> {
        let (reader, writer) = stream.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    /// Мост UDP-ассоциации UoT (send/recv-половины; фикс-назначение —
    /// внутри send-половины — модуль-док выше).
    fn bridge_udp(&self, session: aeris_anytls::UdpStream) -> io::Result<BridgeUdpSession> {
        let (sender, receiver) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

impl ProxyDialer for AnytlsTunDialer {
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
        self.ensure_client(proxy, &spec, tls)?;
        let dest =
            anytls_target_address(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        // Пул вставлен `ensure_client` (клиент НЕ Clone: владение —
        // диалер); отсутствие — честный отказ (скрытых состояний нет).
        let Some(client) = self.clients.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: anytls pool missing for {proxy}"
            )));
        };
        let stream = self
            .handle
            .block_on(client.create_stream(&dest))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_tcp(stream)
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = Self::spec_for(&self.nodes, proxy, dst_ip, dst_port)?;
        // Гейт `spec.udp` — ЗДЕСЬ (диалер консумирует пул напрямую,
        // МИМО `connect_anytls_udp`): сообщение паритета байт-в-байт
        // (модуль-док «Границы»).
        if !spec.udp {
            return Err(io::Error::other("UDP association requires udp: true"));
        }
        let tls = self.node_tls(proxy, &spec)?;
        self.ensure_client(proxy, &spec, tls)?;
        let dest =
            anytls_target_address(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        // Пул вставлен `ensure_client` (клиент НЕ Clone: владение —
        // диалер); отсутствие — честный отказ (скрытых состояний нет).
        let Some(client) = self.clients.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: anytls pool missing for {proxy}"
            )));
        };
        let session = self
            .handle
            .block_on(client.create_udp_stream(&dest))
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.bridge_udp(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AnyTLS-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `trojan_dialer`; гейты
    /// `anytls.rs`: `password` обязателен непустым, `tls` НЕ обязателен,
    /// `udp` absent = false). `trust_skip` — активный trust-гейт
    /// (гибридный TLS-тест).
    fn anytls_spec(name: &str, trust_skip: bool) -> AnytlsNodeSpec {
        let mut entry = serde_json::json!({
            "name": name,
            "type": "anytls",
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
        AnytlsNodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, AnytlsNodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("at".to_owned(), anytls_spec("at", false));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = AnytlsTunDialer::spec_for(&nodes, "no-such", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("вне реестра — отказ");
        assert!(err.to_string().contains("unknown"), "честный отказ: {err}");
    }

    #[test]
    fn dial_form_replaces_target() {
        let nodes = registry();
        let spec = AnytlsTunDialer::spec_for(&nodes, "at", IpAddr::from([10, 0, 0, 2]), 443)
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
        // ДО диала (прецедент ss2022+`tls` / VMess+`tls` / Trojan+TLS).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = AnytlsTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = dialer
            .dial_tcp("at", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = AnytlsTunDialer::new(runtime.handle().clone(), registry(), None, None);
        assert!(dialer.has_node("at"));
        assert!(!dialer.has_node("vm"));
    }

    #[test]
    fn udp_flag_gate_refuses_without_flag() {
        // Гейт `spec.udp` (absent = false) — честный отказ ДО диала,
        // сообщение байт-в-байт паритета `connect_anytls_udp`.
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = AnytlsTunDialer::new(
            runtime.handle().clone(),
            registry(),
            Some(Arc::new(
                aeris_tls::system_client_config().expect("системный траст"),
            )),
            None,
        );
        let err = dialer
            .dial_udp("at", IpAddr::from([127, 0, 0, 1]), 53)
            .expect_err("гейт udp обязателен");
        assert_eq!(
            err.to_string(),
            "UDP association requires udp: true",
            "сообщение паритета гейта"
        );
    }

    #[test]
    fn tls_overrides_cache_reuses_per_node_config() {
        // Гибрид M-16г (решение владельца 01.01.2027): активный гейт
        // (trust-поля ноды) → пер-нода конфиг строится ОДИН раз
        // (кэш — `Arc::ptr_eq` двух вызовов); инертный гейт —
        // конфиг вызывающей стороны (тот же `Arc`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let caller_tls: Arc<ClientConfig> =
            Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let mut dialer = AnytlsTunDialer::new(
            runtime.handle().clone(),
            registry(),
            Some(Arc::clone(&caller_tls)),
            None,
        );
        // Активный гейт: первый вызов строит пер-нода конфиг, второй —
        // из кэша (тот же `Arc`).
        let active = anytls_spec("at-active", true);
        let first = dialer.node_tls("at-active", &active).expect("пер-нода TLS");
        let second = dialer.node_tls("at-active", &active).expect("кэш TLS");
        assert!(Arc::ptr_eq(&first, &second), "кэш пер-нодового TLS");
        // Инертный гейт: конфиг вызывающей стороны (тот же `Arc`).
        let inert = anytls_spec("at-inert", false);
        assert!(!inert.tls_overrides_active(), "инертный гейт");
        let got = dialer
            .node_tls("at-inert", &inert)
            .expect("TLS вызывающей стороны");
        assert!(
            Arc::ptr_eq(&got, &caller_tls),
            "инертный гейт — конфиг вызывающей стороны"
        );
        // Инертный гейт + `None` вызывающей стороны — честный отказ.
        let mut bare = AnytlsTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = bare
            .node_tls("at-inert", &inert)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }
}
