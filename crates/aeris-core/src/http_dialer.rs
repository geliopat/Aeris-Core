//! Паритет-фоллоу-аут 1б (паритет-программа отложенных протоколов):
//! `http_dialer` — носитель HTTP-прокси для TUN-пайплайна
//! ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `http`)
//! раскладывает HTTP-записи документа в реестр `http_nodes`
//! (`HttpNodeSpec` — учётные данные/tls/sni/кастомные заголовки/
//! trust/диал-столбцы). Диал-форма заменяет `target` шаблона на IP
//! потока (прецедент `TuicTunDialer::spec_for`), шов нодного
//! резолвера (M-15б-2б/M-16а-д/е) консумируется ПРЯМЫМ диалом
//! (`connect_http` — профиль `connect_node`).
//!
//! **БЕЗ пула соединений** (паритет mihomo `af0c8cd6`:
//! `Http.DialContext` диалит НА КАЖДЫЙ вызов — соединения не
//! кэшируются; в отличие от QUIC-семейства «1 адаптер = 1 пул»).
//! Каждый TCP-туннель — НОВЫЙ CONNECT-хендшейк.
//!
//! **Plaintext легален** (асимметрия с TUIC/Trojan-диалерами —
//! задокументирована): `tls: false` (дефолт mihomo `HttpOption.TLS`
//! `omitempty`) консумируется как plaintext HTTP-прокси — `node_tls`
//! возвращает `None`, CONNECT-хендшейк идёт по голому сокету.
//! Гибридный TLS (решение владельца 01.01.2027 — прецедент M-16д/е):
//! * `tls: true` + гейт [`HttpNodeSpec::tls_overrides_active`]
//!   НЕактивен → TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при `tls: true` — честный io-отказ
//!   (прецедент `TuicTunDialer::node_tls`);
//! * гейт активен (trust-поля ноды) → пер-нода конфиг
//!   [`http_client_tls`] (кэш `tls_cache` — строится ОДИН раз на
//!   ноду). SNI = `sni ?? server` (у HTTP-адаптера mihomo поле
//!   `sni` ЕСТЬ — `NewHttp`: `sni := option.Server; if
//!   option.SNI != "" { sni = option.SNI }`; в отличие от SOCKS5).
//!
//! **UDP ОТСУТСТВУЕТ** (паритет, фиксация причины): `NewHttp`
//! НИКОГДА не передаёт UDP-флаг в `Base` (http.go:174-190) —
//! `SupportUDP()` false, `ListenPacketContext` наследует
//! `ErrNotSupport` (base.go:96-98). Индекс UDP-способности
//! (`tun_direction`) объявляет `(name, false)` — UDP-правило для
//! такой ноды ПРОПУСКАЕТСЯ (паритет гейта `tunnel.go:691-694`).
//! `dial_udp` — честный io-отказ (защита в глубину; до сюда ветка
//! не должна доводить).
//!
//! Мост (прецедент `ss_dialer`/`socks5_dialer`): TCP —
//! [`tokio::io::split`] сессии (трейты моста для полов
//! `ReadHalf`/`WriteHalf` уже импл в `ss_dialer` — общие для
//! крейта, дублирование НЕ требуется).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` HTTP-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; mihomo: smux/`dialer-proxy` независимы от
//!   типа адаптера — паритет-фоллоу-ауты).

use crate::tun_bridge::{
    BridgeTcpSession, BridgeUdpSession, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge,
};
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer};
use aeris_connect::{HttpNodeSpec, NodeResolver, TargetSpec, connect_http, http_client_tls};
use rustls::ClientConfig;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use tokio::runtime::Handle;

// ---------------------------------------------------------------------------
// Диалер
// ---------------------------------------------------------------------------

/// HTTP-носитель TUN-пайплайна (паритет-фоллоу-аут 1б). Владение:
/// шаблоны живут внутри диалера (диал-форма клонирует шаблон и
/// подменяет `target` — прецедент `TuicTunDialer`). СОЕДИНЕНИЙ НЕТ:
/// каждый диал — НОВОЕ соединение (паритет mihomo — модуль-док).
pub struct HttpTunDialer {
    handle: Handle,
    nodes: HashMap<String, HttpNodeSpec>,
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
    /// `http_client_tls` строится ОДИН раз на ноду; инертный —
    /// конфиг вызывающей стороны (кэш не консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl HttpTunDialer {
    /// Диалер над рантайм-хендлом, реестром HTTP-шаблонов (из
    /// [`http_nodes`](crate::node_composition::NodeComposition::
    /// http_nodes) композиции), TLS-конфигом (системный траст) и
    /// швом резолвера.
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, HttpNodeSpec>,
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

    /// Принадлежит ли имя HTTP-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид — решение владельца 01.01.2027,
    /// прецедент `TuicTunDialer::node_tls`; ОСОБЕННОСТЬ носителя:
    /// `tls: false` — LEGAL plaintext (дефолт mihomo `HttpOption`)
    /// → `None` ДО гейта). `tls: true`: активный гейт → пер-нода
    /// [`http_client_tls`] (кэш — ОДИН раз на ноду); инертный →
    /// конфиг вызывающей стороны (честный отказ при `None` —
    /// дисциплина ветвей `TuicTunDialer`/`Hysteria2TunDialer`).
    fn node_tls(
        &mut self,
        proxy: &str,
        spec: &HttpNodeSpec,
    ) -> io::Result<Option<Arc<ClientConfig>>> {
        if !spec.tls {
            // Plaintext HTTP-прокси (паритет `omitempty`): TLS не
            // консумируется вовсе.
            return Ok(None);
        }
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Some(Arc::clone(tls)));
            }
            let tls = self
                .handle
                .block_on(http_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(Some(tls))
        } else {
            self.tls
                .clone()
                .map(Some)
                .ok_or_else(|| io::Error::other("http tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — цель потока
    /// [`ProxyDialTarget`]: IP-литерал ИЛИ домен подтверждённого
    /// фейкового IP — AUD-T2-01; прецедент `TuicTunDialer::spec_for`).
    /// Вызывается ТОЛЬКО после `has_node` ветки диспетча (иначе —
    /// неизвестное имя: честный отказ, скрытых переходов между
    /// носителями нет).
    fn spec_for(
        map: &HashMap<String, HttpNodeSpec>,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<HttpNodeSpec> {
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

impl ProxyDialer for HttpTunDialer {
    type Tcp = BridgeTcpSession;
    // UDP-сессий у носителя НЕТ (паритет `SupportUDP()=false` —
    // модуль-док); associated-тип — общий мостовой тип, `dial_udp`
    // возвращает честный io-отказ ДО любой работы.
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
        // НОВОЕ соединение на КАЖДЫЙ диал (паритет mihomo — пула
        // НЕТ; модуль-док).
        let seam = self.node_resolver.as_ref();
        let stream = self
            .handle
            .block_on(connect_http(&spec, tls, seam))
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
        _proxy: &str,
        _target: &ProxyDialTarget,
        _dst_port: u16,
    ) -> io::Result<BridgeUdpSession> {
        // Паритет: `HttpOption` НЕ несёт UDP (`NewHttp` не передаёт
        // `Base.udp`; `ListenPacketContext` → `ErrNotSupport` —
        // base.go:96-98). Индекс `tun_direction` объявляет
        // `(name, false)` — ветка НЕ должна доводить сюда; честный
        // io-отказ — защита в глубину.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "http nodes do not carry UDP (reference SupportUDP()=false)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// HTTP-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `tuic_dialer`; гейты
    /// `http_proxy.rs`: server/port обязательны, tls/учётные
    /// данные/sni/headers ОПЦИОНАЛЬНЫ — plaintext легален).
    /// `trust_skip` — активный trust-гейт (гибридный TLS-тест);
    /// `tls` — нодный TLS-флаг.
    fn http_spec(name: &str, tls: bool, trust_skip: bool) -> HttpNodeSpec {
        let mut entry = serde_json::json!({
            "name": name,
            "type": "http",
            "server": "node.example",
            "port": 8080,
        });
        if tls {
            entry["tls"] = serde_json::json!(true);
        }
        if trust_skip {
            entry["skip-cert-verify"] = serde_json::json!(true);
        }
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 8080,
        };
        HttpNodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, HttpNodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("h1".to_owned(), http_spec("h1", false, false));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = HttpTunDialer::spec_for(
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
        let spec = HttpTunDialer::spec_for(
            &nodes,
            "h1",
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
        let mut dialer = HttpTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let spec = http_spec("h1-plain", false, false);
        let tls = dialer
            .node_tls("h1-plain", &spec)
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
        nodes.insert("h1-tls".to_owned(), http_spec("h1-tls", true, false));
        let mut dialer = HttpTunDialer::new(runtime.handle().clone(), nodes, None, None);
        let err = dialer
            .dial_tcp(
                "h1-tls",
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
        let dialer = HttpTunDialer::new(runtime.handle().clone(), registry(), None, None);
        assert!(dialer.has_node("h1"));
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
        nodes.insert("h1-active".to_owned(), http_spec("h1-active", true, true));
        nodes.insert("h1-inert".to_owned(), http_spec("h1-inert", true, false));
        let mut dialer = HttpTunDialer::new(
            runtime.handle().clone(),
            nodes,
            Some(Arc::clone(&caller_tls)),
            None,
        );
        // Активный гейт: первый вызов строит пер-нода конфиг, второй —
        // из кэша (тот же `Arc`).
        let active = http_spec("h1-active", true, true);
        let first = dialer
            .node_tls("h1-active", &active)
            .expect("пер-нода TLS")
            .expect("tls: true");
        let second = dialer
            .node_tls("h1-active", &active)
            .expect("кэш TLS")
            .expect("tls: true");
        assert!(Arc::ptr_eq(&first, &second), "кэш пер-нодового TLS");
        // Инертный гейт: конфиг вызывающей стороны (тот же `Arc`).
        let inert = http_spec("h1-inert", true, false);
        assert!(!inert.tls_overrides_active(), "инертный гейт");
        let got = dialer
            .node_tls("h1-inert", &inert)
            .expect("TLS вызывающей стороны")
            .expect("tls: true");
        assert!(
            Arc::ptr_eq(&got, &caller_tls),
            "инертный гейт — конфиг вызывающей стороны"
        );
        // Инертный гейт + `None` вызывающей стороны — честный отказ.
        let mut bare = HttpTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = bare
            .node_tls("h1-inert", &inert)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn udp_is_an_honest_refusal() {
        // Паритет: `SupportUDP()=false` (модуль-док) — `dial_udp`
        // НЕ несёт UDP-семантику; честный `Unsupported` (защита в
        // глубину — индекс `tun_direction` объявляет `(name, false)`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = HttpTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = dialer
            .dial_udp("h1", &ProxyDialTarget::Ip(IpAddr::from([127, 0, 0, 1])), 53)
            .expect_err("UDP — отказ");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
