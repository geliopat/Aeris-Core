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
//! владельца 30.12).

use crate::node_composition::WgNodeTemplate;
use crate::tun_bridge::{BridgeTcpSession, BridgeUdpSession, VlessTunDialer};
use crate::tun_pipeline::{ProxyDialer, TcpProxySession, UdpProxySession};
use crate::wg_leg::{WgLeg, WgLegError, WgTcpLeg, WgUdpLeg};
use aeris_connect::wireguard::{WgTransport, WireGuardSession};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;
use tokio::runtime::Handle;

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
}

/// IP эндпоинта WG-сервера для моста: литерал — как есть; хост —
/// резолв (блокирующий, на потоке диала — прецедент DNS-пути
/// `VlessTunDialer`/`WireGuardSession::connect`). IPv4-приоритет
/// (нога 12-17-i — IPv4).
fn resolve_peer_ip(host: &str, port: u16) -> io::Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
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
    legs: HashMap<String, WgLeg>,
}

impl CarrierDialer {
    /// Диалер над рантайм-хендлом, vless-носителем и WG-шаблонами
    /// ног из композиции.
    #[must_use]
    pub fn new(
        handle: Handle,
        vless: VlessTunDialer,
        wg_templates: HashMap<String, WgNodeTemplate>,
    ) -> Self {
        Self {
            handle,
            vless,
            pending: wg_templates,
            legs: HashMap::new(),
        }
    }

    /// Принадлежит ли имя WG-носителю (pending ИЛИ подключённая
    /// нога). Имя вне обоих носителей — vless fail-closed отказ
    /// (скрытых ветвей нет).
    fn is_wg_name(&self, proxy: &str) -> bool {
        self.pending.contains_key(proxy) || self.legs.contains_key(proxy)
    }

    /// Нога по имени: ленивый connect при первом диале (шаблон
    /// потребляется — повторный диал использует кэш). Провал
    /// connect — fail-closed io-ошибка (шаблон НЕ возвращается в
    /// pending: повторные попытки долбили бы DNS/handshake —
    /// контракт «fail-closed on any error»).
    fn ensure_leg(&mut self, name: &str) -> io::Result<&WgLeg> {
        if let Some(template) = self.pending.remove(name) {
            let opts = template.leg_options()?;
            let leg = match template.dialer_proxy.as_deref() {
                // Прямая нога (прод-дефолт): резолв + сокет внутри
                // `WgLeg::connect`.
                None => WgLeg::connect(&template.spec, opts, &self.handle)?,
                // Несущее (12-17-ii-b): UDP-сессия несущего прокси +
                // синхронный мост поверх неё.
                Some(carrier) => {
                    let session = self.carrier_session(&template, carrier)?;
                    WgLeg::from_session(session, opts)?
                }
            };
            self.legs.insert(name.to_owned(), leg);
        }
        self.legs.get(name).ok_or_else(|| {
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
        let peer_ip = resolve_peer_ip(host, port)?;
        let udp = self.vless.dial_udp_to(carrier, host, port)?;
        let bridge = WgCarrierBridge::new(udp, peer_ip);
        WireGuardSession::with_transport(&template.spec, Box::new(bridge))
            .map_err(|err| io::Error::other(err.to_string()))
    }
}

impl ProxyDialer for CarrierDialer {
    type Tcp = CarrierTcpSession;
    type Udp = CarrierUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<CarrierTcpSession> {
        if self.is_wg_name(proxy) {
            // WG — IPv4 only (срез 12-17-i): V6-dst — типизированный
            // отказ.
            let IpAddr::V4(v4) = dst_ip else {
                return Err(WgLegError::UnsupportedFamily.into_io());
            };
            let leg = self.ensure_leg(proxy)?;
            return Ok(CarrierTcpSession::Wg(leg.dial_tcp(v4, dst_port)?));
        }
        Ok(CarrierTcpSession::Vless(
            self.vless.dial_tcp(proxy, dst_ip, dst_port)?,
        ))
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<CarrierUdpSession> {
        if self.is_wg_name(proxy) {
            let IpAddr::V4(v4) = dst_ip else {
                return Err(WgLegError::UnsupportedFamily.into_io());
            };
            let leg = self.ensure_leg(proxy)?;
            return Ok(CarrierUdpSession::Wg(leg.dial_udp(v4, dst_port)?));
        }
        Ok(CarrierUdpSession::Vless(
            self.vless.dial_udp(proxy, dst_ip, dst_port)?,
        ))
    }
}

/// TCP-сессия композитного диалера (enum носителей — делегирование).
pub enum CarrierTcpSession {
    /// vless-мостовая сессия (носитель `VlessTunDialer`).
    Vless(BridgeTcpSession),
    /// Сессия WG-ноги (срез 12-17-iv).
    Wg(WgTcpLeg),
}

impl TcpProxySession for CarrierTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Vless(session) => session.write_payload(buf),
            Self::Wg(session) => session.write_payload(buf),
        }
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vless(session) => session.read_response(buf),
            Self::Wg(session) => session.read_response(buf),
        }
    }
}

/// UDP-путь композитного диалера (enum носителей — делегирование).
pub enum CarrierUdpSession {
    /// vless-мостовой путь (носитель `VlessTunDialer`).
    Vless(BridgeUdpSession),
    /// Путь WG-ноги (срез 12-17-iv).
    Wg(WgUdpLeg),
}

impl UdpProxySession for CarrierUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Vless(session) => session.send_payload(buf),
            Self::Wg(session) => session.send_payload(buf),
        }
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vless(session) => session.recv_response(buf),
            Self::Wg(session) => session.recv_response(buf),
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
        let (priv_key, pub_key) = wg_keys();
        serde_json::json!({
            "name": name,
            "type": "wireguard",
            "server": server,
            "port": 51820,
            "private-key": priv_key,
            "public-key": pub_key,
        })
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
        );
        let dialer = CarrierDialer::new(rt.handle().clone(), vless, wg_templates);
        (dialer, rt)
    }

    #[test]
    fn wg_name_routes_to_the_leg_carrier_offline() {
        // Эндпоинт — лупбэк-литерал: `connect` офлайн (bind
        // 0.0.0.0:0); нога подключается лениво при первом диале.
        let doc = document(serde_json::json!([wg_entry("wg-a", "127.0.0.1")]));
        let comp = compose_nodes(&doc).expect("композиция");
        let (mut dialer, _rt) = test_dialer(comp.wg_nodes().clone());
        // Первый диал: ленивый connect + TCP-нога.
        let session = dialer
            .dial_tcp(
                "wg-a",
                IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
                443,
            )
            .expect("диал WG-ноги");
        assert!(matches!(session, CarrierTcpSession::Wg(_)));
        // Второй диал — кэш (нога не переподключается).
        let session = dialer
            .dial_udp("wg-a", IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53)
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
        let error = match dialer.dial_tcp("wg-a", IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 443) {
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
        let error =
            match dialer.dial_tcp("wg-a", IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53) {
                Ok(_) => panic!("несущее-призрак должно быть отклонено"),
                Err(error) => error,
            };
        assert!(
            error.to_string().contains("ghost"),
            "отказ атрибутирует несущее: {error}"
        );
    }

    /// Резолв IP эндпоинта: литерал — как есть (детерминизм).
    #[test]
    fn resolve_peer_ip_literal() {
        let ip = resolve_peer_ip("203.0.113.7", 51820).expect("литерал");
        assert_eq!(ip, IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)));
    }

    #[test]
    fn unknown_name_refuses_fail_closed() {
        // Имя вне обоих носителей — vless-отказ (скрытых ветвей нет).
        let (mut dialer, _rt) = test_dialer(HashMap::new());
        let error = match dialer.dial_tcp("nope", IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80) {
            Ok(_) => panic!("неизвестное имя должно быть отклонено"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("nope"),
            "отказ атрибутирует имя: {error}"
        );
    }
}
