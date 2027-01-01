//! Паритет-фоллоу-аут 1а (паритет-программа отложенных протоколов):
//! `socks5_dialer` — носитель SOCKS5 для TUN-пайплайна
//! ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `socks5`)
//! раскладывает SOCKS5-записи документа в реестр `socks5_nodes`
//! (`Socks5NodeSpec` — учётные данные/tls/udp/trust/диал-столбцы).
//! Диал-форма заменяет `target` шаблона на IP потока (прецедент
//! `TuicTunDialer::spec_for`), шов нодного резолвера (M-15б-2б/
//! M-16а-д/е) консумируется ПРЯМЫМ диалом (`connect_socks5` /
//! `connect_socks5_udp` — профиль `connect_node`).
//!
//! **БЕЗ пула соединений** (паритет mihomo `af0c8cd6`:
//! `Socks5.DialContext` диалит НА КАЖДЫЙ вызов — соединения не
//! кэшируются; в отличие от QUIC-семейства «1 адаптер = 1 пул»
//! (`TuicTunDialer::conns`)). Каждый TCP-туннель — НОВЫЙ
//! CONNECT-хендшейк; каждая UDP-сессия — НОВАЯ ASSOCIATE (с
//! собственным control-каналом и relay-сокетом).
//!
//! **Plaintext легален** (асимметрия с TUIC/Trojan-диалерами —
//! задокументирована): `tls: false` (дефолт mihomo `Socks5Option.TLS`
//! `omitempty`) консумируется как plaintext SOCKS5 — `node_tls`
//! возвращает `None`, хендшейк идёт по голому сокету. Гибридный TLS
//! (решение владельца 01.01.2027 — прецедент M-16д/е):
//! * `tls: true` + гейт [`Socks5NodeSpec::tls_overrides_active`]
//!   НЕактивен → TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при `tls: true` — честный io-отказ
//!   (прецедент `TuicTunDialer::node_tls`);
//! * гейт активен (trust-поля ноды) → пер-нода конфиг
//!   [`socks5_client_tls`] (кэш `tls_cache` — строится ОДИН раз на
//!   ноду). SNI = хост ноды (у socks5-адаптера mihomo НЕТ поля
//!   `sni` — `NewSocks5` передаёт `ServerName: option.Server`).
//!
//! **UDP-гейт**: нодный столбец `udp` ПУБЛИЧНЫЙ — индекс UDP-
//! способности (`tun_direction`) объявляет `(name, spec.udp)`;
//! ASSOCIATE резолвится только на UDP-нодах (прецедент
//! [`connect_socks5_udp`](aeris_connect::connect_socks5_udp) —
//! `Unsupported` при `udp: false`; защита в глубину дублируется
//! диал-слоем крейта).
//!
//! Мост (прецедент `ss_dialer`/`hysteria2_dialer`):
//!
//! * TCP — [`tokio::io::split`] сессии (трейты моста для полов
//!   `ReadHalf`/`WriteHalf` уже импл в `ss_dialer` — общие для
//!   крейта, дублирование НЕ требуется);
//! * UDP — [`Socks5UdpSession::split`] (импл ниже): send-половина
//!   с ФИКСИРОВАННЫМ назначением (мост-контракт несёт ТОЛЬКО
//!   payload — назначение фиксируется на диале, прецедент
//!   `FixedDestSend` TUIC); recv-половина владеет control-каналом —
//!   его EOF завершает ассоциацию (RFC 1928 §7; паритет
//!   мостовой логики mihomo — `socksPacketConn`).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` SOCKS5-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; mihomo: smux/`dialer-proxy` независимы от
//!   типа адаптера — паритет-фоллоу-ауты).
//! * `copy_datagram` — общий хелпер мост-контракта
//!   (`tun_bridge::copy_datagram`): фрейминг/копия датаграмм
//!   консумируются половинами `aeris-connect` (дисциплина
//!   AGENTS §3.3 «Не оставлять дублирующий код»).

use crate::tun_bridge::{
    BridgeTcpSession, BridgeUdpReader, BridgeUdpSession, BridgeUdpWriter, DEFAULT_QUEUE_DEPTH,
    spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer};
use aeris_connect::{
    NodeResolver, Socks5NodeSpec, Socks5UdpRecvHalf, Socks5UdpSendHalf, TargetSpec, connect_socks5,
    connect_socks5_udp, socks5_client_tls,
};
use rustls::ClientConfig;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::runtime::Handle;

// ---------------------------------------------------------------------------
// Мостовые импл: половины UDP-ассоциаций → трейты моста
// ---------------------------------------------------------------------------

/// UDP: send-половина с фиксированным назначением (мост-контракт
/// несёт ТОЛЬКО payload — назначение фиксируется на диале
/// (`spec.target` → [`aeris_connect::socks5_target_address`];
/// фрейминг `{RSV, FRAG, BND.ADDR, payload}` консумируется
/// `send_datagram` крейта — паритет `EncodeUDPPacket`).
impl BridgeUdpWriter for Socks5UdpSendHalf {
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { self.send_datagram(payload).await })
    }
}

/// UDP: recv-половина (фрейминг/эхо-назначение консумируются
/// `recv_datagram` крейта — паритет `DecodeUDPPacket`; лизайфклл
/// control-канала — там же: EOF control-канала завершает
/// ассоциацию, RFC 1928 §7).
impl BridgeUdpReader for Socks5UdpRecvHalf {
    fn bridge_recv_datagram<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move { self.recv_datagram(buf).await })
    }
}

// ---------------------------------------------------------------------------
// Диалер
// ---------------------------------------------------------------------------

/// SOCKS5-носитель TUN-пайплайна (паритет-фоллоу-аут 1а). Владение:
/// шаблоны живут внутри диалера (диал-форма клонирует шаблон и
/// подменяет `target` — прецедент `TuicTunDialer`). СОЕДИНЕНИЙ НЕТ:
/// каждый диал — НОВОЕ соединение (паритет mihomo — модуль-док).
pub struct Socks5TunDialer {
    handle: Handle,
    nodes: HashMap<String, Socks5NodeSpec>,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется `tls: true`-нодами с
    /// НЕактивным гейтом `tls_overrides_active`. Plaintext-ноды
    /// (`tls: false`) конфиг НЕ консумируют.
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а-д/е); `None` — системный путь (DNS
    /// выключен).
    node_resolver: Option<NodeResolver>,
    /// Пер-нодовый кэш TLS (гибрид — решение владельца 01.01.2027,
    /// прецедент M-16д/е): активный гейт `tls_overrides_active` →
    /// `socks5_client_tls` строится ОДИН раз на ноду; инертный —
    /// конфиг вызывающей стороны (кэш не консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl Socks5TunDialer {
    /// Диалер над рантайм-хендлом, реестром SOCKS5-шаблонов (из
    /// [`socks5_nodes`](crate::node_composition::NodeComposition::
    /// socks5_nodes) композиции), TLS-конфигом (системный траст) и
    /// швом резолвера.
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, Socks5NodeSpec>,
        tls: Option<Arc<ClientConfig>>,
        node_resolver: Option<NodeResolver>,
    ) -> Self {
        Self {
            handle,
            nodes,
            tls,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            node_resolver,
            tls_cache: HashMap::new(),
        }
    }

    /// Потреблённая глубина очередей моста (тесты — мелкая глубина
    /// для наблюдения бэкпрешн-маппинга; прецедент
    /// `TuicTunDialer::with_queue_depth`).
    #[must_use]
    pub fn with_queue_depth(mut self, depth: usize) -> Self {
        self.queue_depth = depth;
        self
    }

    /// Принадлежит ли имя SOCKS5-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид — решение владельца 01.01.2027,
    /// прецедент `TuicTunDialer::node_tls`; ОСОБЕННОСТЬ носителя:
    /// `tls: false` — LEGAL plaintext (дефолт mihomo `Socks5Option`)
    /// → `None` ДО гейта). `tls: true`: активный гейт → пер-нода
    /// [`socks5_client_tls`] (кэш — ОДИН раз на ноду); инертный →
    /// конфиг вызывающей стороны (честный отказ при `None` —
    /// дисциплина ветвей `TuicTunDialer`/`Hysteria2TunDialer`).
    fn node_tls(
        &mut self,
        proxy: &str,
        spec: &Socks5NodeSpec,
    ) -> io::Result<Option<Arc<ClientConfig>>> {
        if !spec.tls {
            // Plaintext SOCKS5 (паритет `omitempty`): TLS не
            // консумируется вовсе.
            return Ok(None);
        }
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Some(Arc::clone(tls)));
            }
            let tls = self
                .handle
                .block_on(socks5_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(Some(tls))
        } else {
            self.tls
                .clone()
                .map(Some)
                .ok_or_else(|| io::Error::other("socks5 tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — цель потока
    /// [`ProxyDialTarget`]: IP-литерал ИЛИ домен подтверждённого
    /// фейкового IP — AUD-T2-01; прецедент `TuicTunDialer::spec_for`).
    /// Вызывается ТОЛЬКО после `has_node` ветки диспетча (иначе —
    /// неизвестное имя: честный отказ, скрытых переходов между
    /// носителями нет).
    fn spec_for(
        map: &HashMap<String, Socks5NodeSpec>,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<Socks5NodeSpec> {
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
}

impl ProxyDialer for Socks5TunDialer {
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
        let tls = self.node_tls(proxy, &spec)?;
        // НОВОЕ соединение на КАЖДЫЙ диал (паритет mihomo —
        // пула НЕТ; модуль-док).
        let seam = self.node_resolver.as_ref();
        let stream = self
            .handle
            .block_on(connect_socks5(&spec, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        // Мост TCP: `tokio::io::split` (трейты полов — общие импл
        // `ss_dialer`, дублирование не требуется).
        let (reader, writer) = tokio::io::split(stream);
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        let spec = Self::spec_for(&self.nodes, proxy, target, dst_port)?;
        let tls = self.node_tls(proxy, &spec)?;
        // НОВАЯ ASSOCIATE на КАЖДУЮ сессию (паритет: у mihomo-
        // адаптера ASSOCIATE привязана к control-соединению;
        // UDP-гейт `udp: true` — публичный столбец индекса
        // `tun_direction`; защита в глубину — `connect_socks5_udp`).
        let seam = self.node_resolver.as_ref();
        let session = self
            .handle
            .block_on(connect_socks5_udp(&spec, tls, seam))
            .map_err(|err| io::Error::other(err.to_string()))?;
        let (sender, receiver) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_udp_bridge(&self.handle, receiver, sender, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// SOCKS5-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `tuic_dialer`; гейты
    /// `socks5.rs`: server/port обязательны, tls/udp ОПЦИОНАЛЬНЫ —
    /// plaintext легален). `trust_skip` — активный trust-гейт
    /// (гибридный TLS-тест); `tls` — нодный TLS-флаг.
    fn socks5_spec(name: &str, tls: bool, trust_skip: bool) -> Socks5NodeSpec {
        let mut entry = serde_json::json!({
            "name": name,
            "type": "socks5",
            "server": "node.example",
            "port": 1080,
        });
        if tls {
            entry["tls"] = serde_json::json!(true);
        }
        if trust_skip {
            entry["skip-cert-verify"] = serde_json::json!(true);
        }
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 1080,
        };
        Socks5NodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, Socks5NodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("s5".to_owned(), socks5_spec("s5", false, false));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = Socks5TunDialer::spec_for(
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
        let spec = Socks5TunDialer::spec_for(
            &nodes,
            "s5",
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
    fn plaintext_nodes_need_no_tls_config() {
        // `tls: false` — LEGAL plaintext (паритет `omitempty`):
        // `node_tls` возвращает `None` БЕЗ требования конфига
        // (асимметрия с TUIC/Trojan-диалерами — модуль-док).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = Socks5TunDialer::new(runtime.handle().clone(), registry(), None, None);
        let spec = socks5_spec("s5-plain", false, false);
        let tls = dialer
            .node_tls("s5-plain", &spec)
            .expect("plaintext — None");
        assert!(tls.is_none(), "plaintext-нода без TLS-конфига");
    }

    #[test]
    fn missing_tls_config_is_honest_refusal() {
        // `tls: true` + инертный гейт + `None` вызывающей стороны —
        // честный io-отказ ДО диала (прецедент
        // `TuicTunDialer::missing_tls_config_is_honest_refusal`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut nodes = registry();
        nodes.insert("s5-tls".to_owned(), socks5_spec("s5-tls", true, false));
        let mut dialer = Socks5TunDialer::new(runtime.handle().clone(), nodes, None, None);
        let err = dialer
            .dial_tcp(
                "s5-tls",
                &ProxyDialTarget::Ip(IpAddr::from([127, 0, 0, 1])),
                80,
            )
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = Socks5TunDialer::new(runtime.handle().clone(), registry(), None, None);
        assert!(dialer.has_node("s5"));
        assert!(!dialer.has_node("tu"));
    }

    #[test]
    fn tls_overrides_cache_reuses_per_node_config() {
        // Гибрид (решение владельца 01.01.2027, прецедент
        // `TuicTunDialer::tls_overrides_cache_reuses_per_node_config`):
        // активный гейт (trust-поля ноды) → пер-нода конфиг строится
        // ОДИН раз (кэш — `Arc::ptr_eq` двух вызовов); инертный гейт
        // — конфиг вызывающей стороны (тот же `Arc`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let caller_tls: Arc<ClientConfig> =
            Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let mut nodes = registry();
        nodes.insert("s5-active".to_owned(), socks5_spec("s5-active", true, true));
        nodes.insert("s5-inert".to_owned(), socks5_spec("s5-inert", true, false));
        let mut dialer = Socks5TunDialer::new(
            runtime.handle().clone(),
            nodes,
            Some(Arc::clone(&caller_tls)),
            None,
        );
        // Активный гейт: первый вызов строит пер-нода конфиг, второй —
        // из кэша (тот же `Arc`).
        let active = socks5_spec("s5-active", true, true);
        let first = dialer
            .node_tls("s5-active", &active)
            .expect("пер-нода TLS")
            .expect("tls: true");
        let second = dialer
            .node_tls("s5-active", &active)
            .expect("кэш TLS")
            .expect("tls: true");
        assert!(Arc::ptr_eq(&first, &second), "кэш пер-нодового TLS");
        // Инертный гейт: конфиг вызывающей стороны (тот же `Arc`).
        let inert = socks5_spec("s5-inert", true, false);
        assert!(!inert.tls_overrides_active(), "инертный гейт");
        let got = dialer
            .node_tls("s5-inert", &inert)
            .expect("TLS вызывающей стороны")
            .expect("tls: true");
        assert!(
            Arc::ptr_eq(&got, &caller_tls),
            "инертный гейт — конфиг вызывающей стороны"
        );
        // Инертный гейт + `None` вызывающей стороны — честный отказ.
        let mut bare = Socks5TunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = bare
            .node_tls("s5-inert", &inert)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }
}
