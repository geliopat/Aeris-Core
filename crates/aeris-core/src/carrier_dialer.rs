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
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use tokio::runtime::Handle;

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
            let leg = WgLeg::connect(&template.spec, opts, &self.handle)?;
            self.legs.insert(name.to_owned(), leg);
        }
        self.legs.get(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("wg leg: unknown proxy '{name}'"),
            )
        })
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
