//! M-16е (паритет-программа отложенных протоколов): `tuic_dialer` —
//! носитель TUIC v5 для TUN-пайплайна ([`ProxyDialer`]).
//!
//! # Shape
//!
//! Композиция (`node_composition::compose_nodes`, ветка `tuic`)
//! раскладывает TUIC-записи документа в реестр `tuic_nodes`
//! (`TuicNodeSpec` — сессионные столбцы TLS/ECH/trust/ALPN/heartbeat/
//! UDP-режим/транспорт-тюнинг). Диал-форма заменяет `target` шаблона
//! на IP потока (прецедент `VmessTunDialer::spec_for` /
//! `AnytlsTunDialer::spec_for`), шов нодного резолвера (M-15б-2б/
//! M-16а-д/е) консумируется ПРЯМЫМ диалом (`connect_tuic` — профиль
//! `connect_node`).
//!
//! **Пул на ноду** (решение оркестратора — mihomo «1 адаптер = 1
//! пул»): диалер владеет ОДНИМ [`TuicConnection`] на ноду (`conns`) —
//! И TCP-туннели, И UDP-сессии суть потоки ОДНОГО QUIC-соединения
//! (TCP — новый би-стрим `dial_tcp` на том же соединении; UDP —
//! сессии менеджера `udp()` того же соединения; сессии
//! мультиплексированы). Соединение создаётся ЛЕНИВО при первом диале
//! ноды (`connect_tuic` — полный QUIC+TLS+auth цикл; владение
//! диалера — Drop закрывает соединение).
//!
//! **АСИММЕТРИЯ с VMess/Trojan/AnyTLS-диалерами** (задокументирована):
//! у TUIC НЕТ `Transport`-параметра (крейт владеет QUIC-транспортом
//! сам) и НЕТ REALITY-ветки; таблица решений спеки — модуль-док
//! `aeris-connect::tuic`.
//!
//! **Гибридный TLS** (решение владельца 01.01.2027 — прецедент M-16д):
//! * гейт [`TuicNodeSpec::tls_overrides_active`] НЕактивен →
//!   TLS-конфиг вызывающей стороны (системный траст —
//!   `tun_direction`); `None` при требующемся TLS — честный
//!   io-отказ (прецедент ss2022+`tls` / VMess+`tls` / Trojan+TLS /
//!   AnyTLS+`tls` / Hysteria2+`tls`);
//! * гейт активен (ECH/trust-поля ноды ИЛИ `disable-sni` —
//!   TUIC-особенность гейта: `disable-sni` КОНСТРУИРУЕТ TLS-конфиг
//!   иначе — D-A5-4) → пер-нода конфиг [`tuic_client_tls`] (кэш
//!   `tls_cache` — строится ОДИН раз на ноду). SNI/ALPN/heartbeat/
//!   UDP-режим/тюнинг консумируются через `connect_options` спеки
//!   при ЛЮБОМ варианте.
//!
//! **UDP-гейт**: у TUIC НЕТ нодного `udp`-столбца спеки И НЕТ
//! серверного auth-гейта (в отличие от Hysteria2 `Hysteria-UDP`):
//! сессии UDP доступны ВСЕГДА (`TuicConnection::udp` — без
//! `Unsupported`-ветки). Индекс UDP-способности (`tun_direction`)
//! объявляет `(name, true)` — паритет хардкода mihomo `UDP: true`
//! (tuic.go:254; адаптер QUIC-семейства).
//!
//! Мост (прецедент `hysteria2_dialer`): сессии расщепляются на
//! конкурентные HALF-пары (M-16е сплит-хирургия `aeris-tuic`):
//!
//! * TCP — [`TcpReadHalf`] / [`TcpWriteHalf`] (сплит — простая
//!   полевая разборка; FIN-семантика полов — контракт quinn);
//! * UDP — [`UdpSendHalf`] / [`UdpRecvHalf`] (дерегистрация —
//!   Drop send-половины).
//!
//! Назначение UDP-датаграмм ФИКСИРУЕТСЯ на диале (`spec.target` —
//! диал-форма = IP потока; семантика mihomo-клиента): сигнатура
//! [`UdpSendHalf::send`] несёт ТИПОВЫЙ [`aeris_tuic::wire::Address`]
//! КАЖДЫЙ вызов — обёртка [`FixedDestSend`] привязывает назначение
//! ([`tuic_target_address`] — IPv6-литералы в скобках, паритет
//! `JoinHostPort`); ОТЛИЧИЕ от Hysteria2: назначение ТИПОВОЕ
//! (`wire::Address`), а не строка; эхо-назначение recv-половины
//! мост ОТБРАСЫВАЕТ (прецедент Trojan-ассоциации / классического SS).
//!
//! # Границы
//!
//! * `block_on` — легален только из НЕворкер-потока пампа (дом-граница
//!   `tun_bridge` контракт решение 7).
//! * Скрытых fallback'ов нет: имя вне реестра — fail-closed
//!   «unknown proxy» (прецедент `SsTunDialer`).
//! * `smux`/`dialer-proxy` TUIC-нод — ОТЛОЖЕНЫ на композиции
//!   ([`DeferredReason::SmuxUnsupported`] /
//!   [`DeferredReason::CarrierUnsupported`] — честное отложение,
//!   до сюда не доходят; mihomo: smux/`dialer-proxy` независимы от
//!   типа адаптера — паритет-фоллоу-ауты).
//! * `copy_datagram` — пятый по счёту приватный модульный хелпер
//!   (прецедент `vmess_dialer`/`trojan_dialer`/`anytls_dialer`/
//!   `hysteria2_dialer`): обобщение в общий модуль — паритет-
//!   фоллоу-аут (scope-дисциплина: молчаливый рефакторинг вне
//!   границ среза).

use crate::tun_bridge::{
    BridgeTcpReader, BridgeTcpSession, BridgeTcpWriter, BridgeUdpReader, BridgeUdpSession,
    BridgeUdpWriter, DEFAULT_QUEUE_DEPTH, spawn_tcp_bridge, spawn_udp_bridge,
};
use crate::tun_pipeline::ProxyDialer;
use aeris_connect::{
    NodeResolver, TargetSpec, TuicNodeSpec, connect_tuic, tuic_client_tls, tuic_target_address,
};
use aeris_tuic::{TcpReadHalf, TcpWriteHalf, TuicConnection, UdpRecvHalf, UdpSendHalf};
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
/// TUN-MTU на порядок меньше потолка UDP-сообщения TUIC).
/// (Приватный модульный хелпер — прецедент `vmess_dialer`/
/// `trojan_dialer`/`anytls_dialer`/`hysteria2_dialer`; см. модуль-док.)
fn copy_datagram(datagram: &[u8], buf: &mut [u8]) -> usize {
    let n = datagram.len().min(buf.len());
    buf[..n].copy_from_slice(&datagram[..n]);
    n
}

// ---------------------------------------------------------------------------
// Мостовые импл: половины TUIC-сессий → трейты моста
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
/// прецедент `AnytlsStreamWriteHalf`/`TrojanTcpWriteHalf`/
/// `hysteria2_dialer`).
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

/// UDP: send-половина с фиксированным ТИПОВЫМ назначением:
/// мост-контракт несёт ТОЛЬКО payload — назначение фиксируется на
/// диале (`spec.target` → [`tuic_target_address`]; семантика
/// mihomo-клиента: одноназначенный контекст сессии). ОТЛИЧИЕ от
/// Hysteria2-обёртки: [`UdpSendHalf::send`] несёт
/// [`aeris_tuic::wire::Address`] (не строку) — типизированное
/// назначение, декодирование на пути нет.
struct FixedDestSend {
    half: UdpSendHalf,
    dest: aeris_tuic::wire::Address,
}

impl BridgeUdpWriter for FixedDestSend {
    fn bridge_send_datagram<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // [`UdpSendHalf::send`] — асинхронная (режим сессии:
            // датаграммы Native / uni-стримы Quic); обёртка
            // привязывает назначение, логику НЕ дублирует.
            self.half
                .send(&self.dest, payload)
                .await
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

/// TUIC-носитель TUN-пайплайна (M-16е). Владение: шаблоны живут
/// внутри диалера (диал-форма клонирует шаблон и подменяет `target` —
/// прецедент `VmessTunDialer`); соединения — по ОДНОМУ на ноду
/// (ленивое создание — модуль-док выше).
pub struct TuicTunDialer {
    handle: Handle,
    nodes: HashMap<String, TuicNodeSpec>,
    /// TLS-конфиг вызывающей стороны (системный траст —
    /// `tun_direction`): консумируется инертными TUIC-нодами
    /// (гейт `tls_overrides_active` НЕактивен).
    tls: Option<Arc<ClientConfig>>,
    queue_depth: usize,
    /// Шов резолва нод-эндпоинтов (профиль `connect_node` —
    /// M-15б-2б/M-16а-д/е); `None` — системный путь (DNS
    /// выключен).
    node_resolver: Option<NodeResolver>,
    /// Соединение ноды (mihomo «1 адаптер = 1 пул»): ленивое
    /// создание (`connect_tuic` — полный QUIC+TLS+auth цикл),
    /// соединение переживает сессии (владение диалера). И TCP-
    /// туннели, И UDP-сессии — потоки ОДНОГО соединения
    /// (мультиплексированы).
    conns: HashMap<String, TuicConnection>,
    /// Пер-нодовый кэш TLS (гибрид — решение владельца 01.01.2027,
    /// прецедент M-16д): активный гейт `tls_overrides_active` →
    /// `tuic_client_tls` строится ОДИН раз на ноду; инертный —
    /// конфиг вызывающей стороны (кэш не консумируется).
    tls_cache: HashMap<String, Arc<ClientConfig>>,
}

impl TuicTunDialer {
    /// Диалер над рантайм-хендлом, реестром TUIC-шаблонов (из
    /// [`tuic_nodes`](crate::node_composition::NodeComposition::
    /// tuic_nodes) композиции), TLS-конфигом (системный траст) и
    /// швом резолвера. `Transport`-параметра НЕТ (крейт владеет
    /// QUIC-транспортом — асимметрия с VMess/Trojan — модуль-док).
    #[must_use]
    pub fn new(
        handle: Handle,
        nodes: HashMap<String, TuicNodeSpec>,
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

    /// Принадлежит ли имя TUIC-носителю — консумирует
    /// [`CompositionDialer`](crate::composition_dialer::
    /// CompositionDialer) (диспетч по имени ноды).
    #[must_use]
    pub fn has_node(&self, proxy: &str) -> bool {
        self.nodes.contains_key(proxy)
    }

    /// TLS-конфиг ноды (гибрид — решение владельца 01.01.2027,
    /// прецедент `Hysteria2TunDialer::node_tls`): активный гейт
    /// `tls_overrides_active` (ECH/trust-поля ИЛИ `disable-sni` —
    /// TUIC-особенность гейта) → пер-нода [`tuic_client_tls`]
    /// (кэш — строится ОДИН раз на ноду); инертный набор → конфиг
    /// вызывающей стороны (честный отказ при `None` — TUIC
    /// ВСЕГДА TLS-протокол: `tls: false` отвергается парсером
    /// `aeris-connect`; дисциплина ветвей
    /// `SsTunDialer`/`VmessTunDialer`/`TrojanTunDialer`/
    /// `AnytlsTunDialer`/`Hysteria2TunDialer`).
    fn node_tls(&mut self, proxy: &str, spec: &TuicNodeSpec) -> io::Result<Arc<ClientConfig>> {
        if spec.tls_overrides_active() {
            if let Some(tls) = self.tls_cache.get(proxy) {
                return Ok(Arc::clone(tls));
            }
            let tls = self
                .handle
                .block_on(tuic_client_tls(spec, None, false))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.tls_cache.insert(proxy.to_owned(), Arc::clone(&tls));
            Ok(tls)
        } else {
            self.tls
                .clone()
                .ok_or_else(|| io::Error::other("tuic tls composition requires a TLS config"))
        }
    }

    /// Шаблон с подменённым `target` (диал-форма — IP потока;
    /// прецедент `AnytlsTunDialer::spec_for`). Вызывается ТОЛЬКО
    /// после `has_node` ветки диспетча (иначе — неизвестное имя:
    /// честный отказ, скрытых переходов между носителями нет).
    fn spec_for(
        map: &HashMap<String, TuicNodeSpec>,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<TuicNodeSpec> {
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

    /// Соединение ноды (ленивое создание — `connect_tuic`:
    /// QUIC+TLS+auth; mihomo «1 адаптер = 1 пул»). Заимствования
    /// разнесены по НЕзависимым полям: `handle`/`node_resolver` —
    /// совместные (внутри выражения), `conns` — мутация ПОСЛЕ (NLL
    /// гасит шов резолвера; прецедент `Hysteria2TunDialer::
    /// ensure_conn`).
    fn ensure_conn(
        &mut self,
        proxy: &str,
        spec: &TuicNodeSpec,
        tls: Arc<ClientConfig>,
    ) -> io::Result<()> {
        if !self.conns.contains_key(proxy) {
            let seam = self.node_resolver.as_ref();
            let conn = self
                .handle
                .block_on(connect_tuic(spec, tls, seam))
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.conns.insert(proxy.to_owned(), conn);
        }
        Ok(())
    }

    /// Мост TCP-сессии (сплит — половины M-16е; QUIC-би-стрим уже
    /// туннель: сплит полевой).
    fn bridge_tcp(&self, session: aeris_tuic::TcpSession) -> io::Result<BridgeTcpSession> {
        let (reader, writer) = session.split();
        let (bridge, uplink_task, downlink_task) =
            spawn_tcp_bridge(&self.handle, reader, writer, self.queue_depth);
        drop((uplink_task, downlink_task));
        Ok(bridge)
    }
}

impl ProxyDialer for TuicTunDialer {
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
            tuic_target_address(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        // Соединение вставлено `ensure_conn` (владение — диалер);
        // отсутствие — честный отказ (скрытых состояний нет).
        let Some(conn) = self.conns.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: tuic connection missing for {proxy}"
            )));
        };
        // SPEC: сервер не отвечает на Connect — отказ диала
        // поверхности сессии (закрытие стрима до данных).
        let session = self
            .handle
            .block_on(conn.dial_tcp(&addr))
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
            tuic_target_address(&spec.target).map_err(|err| io::Error::other(err.to_string()))?;
        let Some(conn) = self.conns.get(proxy) else {
            return Err(io::Error::other(format!(
                "internal: tuic connection missing for {proxy}"
            )));
        };
        // UDP-гейт: нодного `udp`-столбца НЕТ И серверного auth-
        // гейта НЕТ (в отличие от Hysteria2): сессии UDP доступны
        // ВСЕГДА (`TuicConnection::udp` — без `Unsupported`-ветки;
        // модуль-док).
        let session = conn
            .udp()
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

    /// TUIC-шаблон-фикстура (минимальная валидная форма парсера —
    /// прецедент фикстур `node_composition` / `hysteria2_dialer`;
    /// гейты `tuic.rs`: `uuid` канонический, `password` обязателен
    /// непустым, `server`/`port` обязательны, `tls: false`
    /// отвергается). `trust_skip` — активный trust-гейт (гибридный
    /// TLS-тест).
    fn tuic_spec(name: &str, trust_skip: bool) -> TuicNodeSpec {
        let mut entry = serde_json::json!({
            "name": name,
            "type": "tuic",
            "server": "node.example",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "k9Jx2mQpL7vR4wNs",
        });
        if trust_skip {
            entry["skip-cert-verify"] = serde_json::json!(true);
        }
        let target = TargetSpec {
            host: "node.example".to_owned(),
            port: 443,
        };
        TuicNodeSpec::from_proxy_json(&entry, target).expect("spec")
    }

    fn registry() -> HashMap<String, TuicNodeSpec> {
        let mut nodes = HashMap::new();
        nodes.insert("tu".to_owned(), tuic_spec("tu", false));
        nodes
    }

    #[test]
    fn unknown_name_fails_closed() {
        let nodes = registry();
        let err = TuicTunDialer::spec_for(&nodes, "no-such", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("вне реестра — отказ");
        assert!(err.to_string().contains("unknown"), "честный отказ: {err}");
    }

    #[test]
    fn dial_form_replaces_target() {
        let nodes = registry();
        let spec =
            TuicTunDialer::spec_for(&nodes, "tu", IpAddr::from([10, 0, 0, 2]), 443).expect("spec");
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
        // AnyTLS+`tls` / Hysteria2+`tls`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let mut dialer = TuicTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = dialer
            .dial_tcp("tu", IpAddr::from([127, 0, 0, 1]), 80)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn has_node_is_registry_scoped() {
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = TuicTunDialer::new(runtime.handle().clone(), registry(), None, None);
        assert!(dialer.has_node("tu"));
        assert!(!dialer.has_node("hy2"));
    }

    #[test]
    fn tls_overrides_cache_reuses_per_node_config() {
        // Гибрид (решение владельца 01.01.2027, прецедент M-16д):
        // активный гейт (trust-поля ноды) → пер-нода конфиг строится
        // ОДИН раз (кэш — `Arc::ptr_eq` двух вызовов); инертный гейт —
        // конфиг вызывающей стороны (тот же `Arc`).
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let caller_tls: Arc<ClientConfig> =
            Arc::new(aeris_tls::system_client_config().expect("системный траст"));
        let mut dialer = TuicTunDialer::new(
            runtime.handle().clone(),
            registry(),
            Some(Arc::clone(&caller_tls)),
            None,
        );
        // Активный гейт: первый вызов строит пер-нода конфиг, второй —
        // из кэша (тот же `Arc`).
        let active = tuic_spec("tu-active", true);
        let first = dialer.node_tls("tu-active", &active).expect("пер-нода TLS");
        let second = dialer.node_tls("tu-active", &active).expect("кэш TLS");
        assert!(Arc::ptr_eq(&first, &second), "кэш пер-нодового TLS");
        // Инертный гейт: конфиг вызывающей стороны (тот же `Arc`).
        let inert = tuic_spec("tu-inert", false);
        assert!(!inert.tls_overrides_active(), "инертный гейт");
        let got = dialer
            .node_tls("tu-inert", &inert)
            .expect("TLS вызывающей стороны");
        assert!(
            Arc::ptr_eq(&got, &caller_tls),
            "инертный гейт — конфиг вызывающей стороны"
        );
        // Инертный гейт + `None` вызывающей стороны — честный отказ.
        let mut bare = TuicTunDialer::new(runtime.handle().clone(), registry(), None, None);
        let err = bare
            .node_tls("tu-inert", &inert)
            .expect_err("TLS-конфиг обязателен");
        assert!(
            err.to_string().contains("TLS config"),
            "честный отказ: {err}"
        );
    }

    #[test]
    fn fixed_dest_send_formats_wire_address() {
        // ТИПОВОЕ назначение — паритет `JoinHostPort` mihomo:
        // IPv4/домейн — `host:port`; IPv6-литерал — скобочная
        // нотация ([`tuic_target_address`] → `wire::parse_host_port`).
        // ОТЛИЧИЕ от Hysteria2: типизированный `wire::Address`, а не
        // строка (модуль-док).
        let v4 = tuic_target_address(&TargetSpec {
            host: "10.0.0.2".to_owned(),
            port: 443,
        })
        .expect("IPv4-назначение");
        assert_eq!(v4.to_display(), "10.0.0.2:443");
        assert_eq!(v4.port(), Some(443));
        let v6 = tuic_target_address(&TargetSpec {
            host: "fd00::1".to_owned(),
            port: 53,
        })
        .expect("IPv6-назначение");
        assert_eq!(v6.to_display(), "[fd00::1]:53");
        let domain = tuic_target_address(&TargetSpec {
            host: "target.example".to_owned(),
            port: 80,
        })
        .expect("домен-назначение");
        assert_eq!(domain.to_display(), "target.example:80");
        let empty = tuic_target_address(&TargetSpec {
            host: String::new(),
            port: 80,
        });
        assert!(empty.is_err(), "пустое назначение — отказ");
    }
}
