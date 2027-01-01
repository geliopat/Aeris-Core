//! M-16а (паритет-программа отложенных протоколов): `composition_dialer`
//! — роутер носителей TUN-пайплайна по ИМЕНИ ноды (решение владельца
//! М-16-0(1): «роутер по типу ноды»).
//!
//! # Shape
//!
//! [`CompositionDialer`] — носители под одним [`ProxyDialer`]-
//! контрактом (M-16а — два; M-16б — третий; M-16в — четвёртый;
//! M-16г — пятый; M-16д — шестой; M-16е — седьмой; паритет-
//! фоллоу-аут 1а — восьмой):
//!
//! * [`SsTunDialer`] — SS-семейство (классический Shadowsocks +
//!   ss2022; реестры раскладывает композиция `node_composition`);
//! * [`VmessTunDialer`] — VMess (M-16б; реестр `vmess_nodes`
//!   композиции);
//! * [`TrojanTunDialer`] — Trojan (M-16в; реестр `trojan_nodes`
//!   композиции);
//! * [`AnytlsTunDialer`] — AnyTLS (M-16г; реестр `anytls_nodes`
//!   композиции);
//! * [`Hysteria2TunDialer`] — Hysteria2 (M-16д; реестр
//!   `hysteria2_nodes` композиции);
//! * [`TuicTunDialer`] — TUIC (M-16е; реестр `tuic_nodes`
//!   композиции);
//! * [`Socks5TunDialer`] — SOCKS5 (паритет-фоллоу-аут 1а; реестр
//!   `socks5_nodes` композиции);
//! * [`CarrierDialer`] — несущий композит vless + WG-ноги
//!   (прежняя прод-форма; не изменён).
//!
//! Диспетч — по ПРИНАДЛЕЖНОСТИ имени: имя в SS-реестре → SS-носитель,
//! иначе в VMess-реестре → VMess-носитель, иначе в Trojan-реестре →
//! Trojan-носитель, иначе в AnyTLS-реестре → AnyTLS-носитель, иначе в
//! Hysteria2-реестре → Hysteria2-носитель, иначе в TUIC-реестре →
//! TUIC-носитель, иначе в SOCKS5-реестре → SOCKS5-носитель, иначе →
//! несущий. Реестры ДИСКРЕТНЫ (композиция кладёт запись `proxies[]`
//! в РОВНО ОДИН носитель;
//! ss/vmess/trojan/anytls/hysteria2/tuic/socks5+`dialer-proxy`/ss/
//! vmess/trojan/anytls/hysteria2/tuic/socks5+`smux` — ОТЛОЖЕНЫ
//! на композиции, [`DeferredReason`](crate::node_composition::
//! DeferredReason)), поэтому пересечения имён невозможны по
//! конструкции — скрытых приоритетов нет.
//!
//! # Продукты сессий
//!
//! `ProxyDialer` требует ЕДИНЫЙ тип продукта — enum-носители
//! ([`CompositionTcpSession`]/[`CompositionUdpSession`], прецедент
//! `CarrierTcpSession`): делегирование без дублирования логики
//! (AGENTS §3).
//!
//! # Границы
//!
//! * Имя вне всех носителей — честный «unknown proxy» от носителя
//!   (fail-closed; диалер не угадывает).
//! * SSD-гейты (UDP-флаг ноды) живут в `connect_shadowsocks*` —
//!   честный отказ на диале (прецедент ветвей носителей).

use crate::anytls_dialer::AnytlsTunDialer;
use crate::carrier_dialer::{CarrierDialer, CarrierTcpSession, CarrierUdpSession};
use crate::dns_endpoint_router::{PollDatagram, PollSession};
use crate::hysteria2_dialer::Hysteria2TunDialer;
use crate::socks5_dialer::Socks5TunDialer;
use crate::ss_dialer::SsTunDialer;
use crate::trojan_dialer::TrojanTunDialer;
use crate::tuic_dialer::TuicTunDialer;
use crate::tun_bridge::{BridgeTcpSession, BridgeUdpSession};
use crate::tun_pipeline::{ProxyDialer, TcpProxySession, UdpProxySession};
use crate::vmess_dialer::VmessTunDialer;
use std::io;
use std::net::IpAddr;

/// Роутер носителей по имени ноды (решение М-16-0(1)).
pub struct CompositionDialer {
    ss: SsTunDialer,
    /// VMess-носитель (M-16б — паритет-программа).
    vmess: VmessTunDialer,
    /// Trojan-носитель (M-16в — паритет-программа).
    trojan: TrojanTunDialer,
    /// AnyTLS-носитель (M-16г — паритет-программа).
    anytls: AnytlsTunDialer,
    /// Hysteria2-носитель (M-16д — паритет-программа).
    hysteria2: Hysteria2TunDialer,
    /// TUIC-носитель (M-16е — паритет-программа).
    tuic: TuicTunDialer,
    /// SOCKS5-носитель (паритет-фоллоу-аут 1а).
    socks5: Socks5TunDialer,
    carrier: CarrierDialer,
}

impl CompositionDialer {
    /// Роутер над SS-носителем, VMess-носителем (M-16б), Trojan-
    /// носителем (M-16в), AnyTLS-носителем (M-16г), Hysteria2-
    /// носителем (M-16д), TUIC-носителем (M-16е), SOCKS5-носителем
    /// (паритет-фоллоу-аут 1а) и несущим композитом (реестры
    /// ДИСКРЕТНЫ — композиция; приоритеты не нужны).
    ///
    /// `too_many_arguments` — вход-инъекционная композиция (семь
    /// носителей + несущий композит — диспетч-форма М-16-0(1));
    /// прецедент дома — `worker_runtime.rs:86` (тот же профиль:
    /// композиционный вход с инъекциями, а не «интерфейс с
    /// раздутым списком»).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        ss: SsTunDialer,
        vmess: VmessTunDialer,
        trojan: TrojanTunDialer,
        anytls: AnytlsTunDialer,
        hysteria2: Hysteria2TunDialer,
        tuic: TuicTunDialer,
        socks5: Socks5TunDialer,
        carrier: CarrierDialer,
    ) -> Self {
        Self {
            ss,
            vmess,
            trojan,
            anytls,
            hysteria2,
            tuic,
            socks5,
            carrier,
        }
    }

    /// Принадлежит ли имя SS-носителю (диагностика/тесты —
    /// диспетч-форма).
    #[must_use]
    pub fn owns_ss(&self, proxy: &str) -> bool {
        self.ss.has_node(proxy)
    }

    /// Принадлежит ли имя VMess-носителю (M-16б; диагностика/тесты —
    /// диспетч-форма).
    #[must_use]
    pub fn owns_vmess(&self, proxy: &str) -> bool {
        self.vmess.has_node(proxy)
    }

    /// Принадлежит ли имя Trojan-носителю (M-16в; диагностика/тесты —
    /// диспетч-форма).
    #[must_use]
    pub fn owns_trojan(&self, proxy: &str) -> bool {
        self.trojan.has_node(proxy)
    }

    /// Принадлежит ли имя AnyTLS-носителю (M-16г; диагностика/тесты —
    /// диспетч-форма).
    #[must_use]
    pub fn owns_anytls(&self, proxy: &str) -> bool {
        self.anytls.has_node(proxy)
    }

    /// Принадлежит ли имя Hysteria2-носителю (M-16д; диагностика/
    /// тесты — диспетч-форма).
    #[must_use]
    pub fn owns_hysteria2(&self, proxy: &str) -> bool {
        self.hysteria2.has_node(proxy)
    }

    /// Принадлежит ли имя TUIC-носителю (M-16е; диагностика/тесты —
    /// диспетч-форма).
    #[must_use]
    pub fn owns_tuic(&self, proxy: &str) -> bool {
        self.tuic.has_node(proxy)
    }

    /// Принадлежит ли имя SOCKS5-носителю (паритет-фоллоу-аут 1а;
    /// диагностика/тесты — диспетч-форма).
    #[must_use]
    pub fn owns_socks5(&self, proxy: &str) -> bool {
        self.socks5.has_node(proxy)
    }
}

/// TCP-сессия композитного роутера (enum носителей — делегирование;
/// прецедент `CarrierTcpSession`).
pub enum CompositionTcpSession {
    /// SS-мостовая сессия (носитель [`SsTunDialer`]).
    Ss(BridgeTcpSession),
    /// VMess-мостовая сессия (носитель [`VmessTunDialer`], M-16б).
    Vmess(BridgeTcpSession),
    /// Trojan-мостовая сессия (носитель [`TrojanTunDialer`], M-16в).
    Trojan(BridgeTcpSession),
    /// AnyTLS-мостовая сессия (носитель [`AnytlsTunDialer`], M-16г).
    Anytls(BridgeTcpSession),
    /// Hysteria2-мостовая сессия (носитель [`Hysteria2TunDialer`], M-16д).
    Hysteria2(BridgeTcpSession),
    /// TUIC-мостовая сессия (носитель [`TuicTunDialer`], M-16е).
    Tuic(BridgeTcpSession),
    /// SOCKS5-мостовая сессия (носитель [`Socks5TunDialer`],
    /// паритет-фоллоу-аут 1а).
    Socks5(BridgeTcpSession),
    /// Сессия несущего композита (носитель [`CarrierDialer`]).
    Carrier(CarrierTcpSession),
}

impl TcpProxySession for CompositionTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            // SS, VMess, Trojan, AnyTLS, Hysteria2, TUIC и SOCKS5 —
            // один мост-продукт (`BridgeTcpSession`): делегирование
            // без дублирования (AGENTS §3).
            Self::Ss(session)
            | Self::Vmess(session)
            | Self::Trojan(session)
            | Self::Anytls(session)
            | Self::Hysteria2(session)
            | Self::Tuic(session)
            | Self::Socks5(session) => session.write_payload(buf),
            // Явная квалификация: у `CarrierTcpSession` ЕСТЬ и
            // поллинг-контракт роутера (одинаковые имена методов).
            Self::Carrier(session) => {
                <CarrierTcpSession as TcpProxySession>::write_payload(session, buf)
            }
        }
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Ss(session)
            | Self::Vmess(session)
            | Self::Trojan(session)
            | Self::Anytls(session)
            | Self::Hysteria2(session)
            | Self::Tuic(session)
            | Self::Socks5(session) => session.read_response(buf),
            Self::Carrier(session) => {
                <CarrierTcpSession as TcpProxySession>::read_response(session, buf)
            }
        }
    }
}

/// UDP-путь композитного роутера (enum носителей — делегирование).
pub enum CompositionUdpSession {
    /// SS-мостовой путь (носитель [`SsTunDialer`]).
    Ss(BridgeUdpSession),
    /// VMess-мостовой путь (носитель [`VmessTunDialer`], M-16б).
    Vmess(BridgeUdpSession),
    /// Trojan-мостовой путь (носитель [`TrojanTunDialer`], M-16в).
    Trojan(BridgeUdpSession),
    /// AnyTLS-мостовой путь (носитель [`AnytlsTunDialer`], M-16г).
    Anytls(BridgeUdpSession),
    /// Hysteria2-мостовой путь (носитель [`Hysteria2TunDialer`], M-16д).
    Hysteria2(BridgeUdpSession),
    /// TUIC-мостовой путь (носитель [`TuicTunDialer`], M-16е).
    Tuic(BridgeUdpSession),
    /// SOCKS5-мостовой путь (носитель [`Socks5TunDialer`],
    /// паритет-фоллоу-аут 1а).
    Socks5(BridgeUdpSession),
    /// Путь несущего композита (носитель [`CarrierDialer`]).
    Carrier(CarrierUdpSession),
}

impl UdpProxySession for CompositionUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            // Дисциплина делегирования — см. [`CompositionTcpSession`].
            Self::Ss(session)
            | Self::Vmess(session)
            | Self::Trojan(session)
            | Self::Anytls(session)
            | Self::Hysteria2(session)
            | Self::Tuic(session)
            | Self::Socks5(session) => session.send_payload(buf),
            // Явная квалификация — см. [`CompositionTcpSession`].
            Self::Carrier(session) => {
                <CarrierUdpSession as UdpProxySession>::send_payload(session, buf)
            }
        }
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Ss(session)
            | Self::Vmess(session)
            | Self::Trojan(session)
            | Self::Anytls(session)
            | Self::Hysteria2(session)
            | Self::Tuic(session)
            | Self::Socks5(session) => session.recv_response(buf),
            Self::Carrier(session) => {
                <CarrierUdpSession as UdpProxySession>::recv_response(session, buf)
            }
        }
    }
}

// Поллинг-контракты роутера диал-поверхности (`dns_endpoint_router`:
// DoH-сервер, привязанный к SS-ноде, консумирует роутерный шов).
impl PollSession for CompositionTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as TcpProxySession>::write_payload(self, buf)
    }
    fn read_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as TcpProxySession>::read_response(self, buf)
    }
}

impl PollDatagram for CompositionUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as UdpProxySession>::send_payload(self, buf)
    }
    fn recv_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as UdpProxySession>::recv_response(self, buf)
    }
}

impl ProxyDialer for CompositionDialer {
    type Tcp = CompositionTcpSession;
    type Udp = CompositionUdpSession;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<CompositionTcpSession> {
        if self.ss.has_node(proxy) {
            return Ok(CompositionTcpSession::Ss(
                self.ss.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // VMess-носитель (M-16б): ветка ДИСКРЕТНА (реестры раздельны —
        // композиция); имя вне всех носителей — отказ носителя
        // (fail-closed).
        if self.vmess.has_node(proxy) {
            return Ok(CompositionTcpSession::Vmess(
                self.vmess.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // Trojan-носитель (M-16в): та же дисциплина дискретных веток.
        if self.trojan.has_node(proxy) {
            return Ok(CompositionTcpSession::Trojan(
                self.trojan.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // AnyTLS-носитель (M-16г): та же дисциплина дискретных веток.
        if self.anytls.has_node(proxy) {
            return Ok(CompositionTcpSession::Anytls(
                self.anytls.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // Hysteria2-носитель (M-16д): та же дисциплина дискретных веток.
        if self.hysteria2.has_node(proxy) {
            return Ok(CompositionTcpSession::Hysteria2(
                self.hysteria2.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // TUIC-носитель (M-16е): та же дисциплина дискретных веток.
        if self.tuic.has_node(proxy) {
            return Ok(CompositionTcpSession::Tuic(
                self.tuic.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        // SOCKS5-носитель (паритет-фоллоу-аут 1а): та же дисциплина
        // дискретных веток.
        if self.socks5.has_node(proxy) {
            return Ok(CompositionTcpSession::Socks5(
                self.socks5.dial_tcp(proxy, dst_ip, dst_port)?,
            ));
        }
        Ok(CompositionTcpSession::Carrier(
            self.carrier.dial_tcp(proxy, dst_ip, dst_port)?,
        ))
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<CompositionUdpSession> {
        if self.ss.has_node(proxy) {
            return Ok(CompositionUdpSession::Ss(
                self.ss.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // Дисциплина веток — см. [`ProxyDialer::dial_tcp`].
        if self.vmess.has_node(proxy) {
            return Ok(CompositionUdpSession::Vmess(
                self.vmess.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // Trojan-носитель (M-16в): та же дисциплина дискретных веток.
        if self.trojan.has_node(proxy) {
            return Ok(CompositionUdpSession::Trojan(
                self.trojan.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // AnyTLS-носитель (M-16г): та же дисциплина дискретных веток.
        if self.anytls.has_node(proxy) {
            return Ok(CompositionUdpSession::Anytls(
                self.anytls.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // Hysteria2-носитель (M-16д): та же дисциплина дискретных веток.
        if self.hysteria2.has_node(proxy) {
            return Ok(CompositionUdpSession::Hysteria2(
                self.hysteria2.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // TUIC-носитель (M-16е): та же дисциплина дискретных веток.
        if self.tuic.has_node(proxy) {
            return Ok(CompositionUdpSession::Tuic(
                self.tuic.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        // SOCKS5-носитель (паритет-фоллоу-аут 1а): та же дисциплина
        // дискретных веток.
        if self.socks5.has_node(proxy) {
            return Ok(CompositionUdpSession::Socks5(
                self.socks5.dial_udp(proxy, dst_ip, dst_port)?,
            ));
        }
        Ok(CompositionUdpSession::Carrier(
            self.carrier.dial_udp(proxy, dst_ip, dst_port)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_composition::{SsNodeTemplate, compose_nodes};
    use aeris_config::ConfigDocument;

    /// Документ-фикстура (прецедент тестов `node_composition`).
    fn document(proxies: serde_json::Value) -> ConfigDocument {
        let source = format!("mode: rule\nproxies: {proxies}\n");
        ConfigDocument::parse(source).expect("parse")
    }

    /// SS-запись классики (метод вне префикса `2022-` → реестр
    /// классики; парсер fail-closed — форма валидна).
    fn ss_classic_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "ss",
            "server": "127.0.0.1",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "k9Jx2mQpL7vR4wNs",
            "udp": true,
        })
    }

    /// SS-запись ss2022 (дискриминатор — префикс метода `2022-
    /// blake3-`). PSK — строгий base64 ровно 16 байт (гейт
    /// `2022-blake3-aes-128-gcm`; парсер fail-closed на длине).
    fn ss2022_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "ss2022",
            "server": "127.0.0.1",
            "port": 8389,
            "cipher": "2022-blake3-aes-128-gcm",
            "password": "QWVyaXNUZXN0S2V5MTIzNA==",
            "udp": true,
        })
    }

    fn vless_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vless",
            "server": "127.0.0.1",
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": true,
        })
    }

    /// VMess-запись (минимальная валидная форма парсера — прецедент
    /// фикстур `node_composition`; M-16б).
    fn vmess_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vmess",
            "server": "127.0.0.1",
            "port": 8443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "cipher": "auto",
            "tls": true,
        })
    }

    /// Trojan-запись (минимальная валидная форма парсера — гейты
    /// `trojan.rs`: `password` обязателен непустым, `tls: true`;
    /// M-16в).
    fn trojan_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "trojan",
            "server": "127.0.0.1",
            "port": 8443,
            "password": "k9Jx2mQpL7vR4wNs",
            "tls": true,
        })
    }

    /// AnyTLS-запись (минимальная валидная форма парсера — гейты
    /// `anytls.rs`: `password` обязателен непустым, `tls` НЕ обязателен;
    /// M-16г).
    fn anytls_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "anytls",
            "server": "127.0.0.1",
            "port": 8443,
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// Hysteria2-запись (минимальная валидная форма парсера — гейты
    /// `hysteria2.rs`: `password` обязателен непустым; M-16д).
    fn hysteria2_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "hysteria2",
            "server": "127.0.0.1",
            "port": 8443,
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// TUIC-запись (минимальная валидная форма парсера — гейты
    /// `tuic.rs`: `uuid` канонический, `password` обязателен
    /// непустым; M-16е).
    fn tuic_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "tuic",
            "server": "127.0.0.1",
            "port": 8443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "k9Jx2mQpL7vR4wNs",
        })
    }

    /// SOCKS5-запись (минимальная валидная форма парсера — гейты
    /// `socks5.rs`: server/port обязательны, tls/udp ОПЦИОНАЛЬНЫ —
    /// plaintext легален; паритет-фоллоу-аут 1а).
    fn socks5_entry(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "socks5",
            "server": "127.0.0.1",
            "port": 1080,
        })
    }

    /// Диспетч-форма: имя → носитель (дискретность реестров —
    /// запись попадает в РОВНО один; переключений нет).
    #[test]
    fn dispatch_is_disjoint_by_name() {
        let doc = document(serde_json::json!([
            ss_classic_entry("ss-old"),
            ss2022_entry("ss-new"),
            vmess_entry("vm"),
            trojan_entry("tj"),
            anytls_entry("at"),
            hysteria2_entry("hy"),
            tuic_entry("tu"),
            socks5_entry("s5"),
            vless_entry("vl"),
        ]));
        let composition = compose_nodes(&doc).expect("композиция");
        // Реестры дискретны: девять имён — восемь носителей.
        let ss_templates = composition.ss_nodes();
        assert!(ss_templates.contains_key("ss-old"));
        assert!(ss_templates.contains_key("ss-new"));
        assert!(!ss_templates.contains_key("vl"));
        assert!(composition.nodes().contains_key("vl"));
        // M-16б: VMess-реестр дискретен (имя НЕ попадает в SS/vless).
        assert!(composition.vmess_nodes().contains_key("vm"));
        assert!(!composition.vmess_nodes().contains_key("ss-old"));
        assert!(!composition.nodes().contains_key("vm"));
        // M-16в: Trojan-реестр дискретен (имя НЕ попадает в остальные).
        assert!(composition.trojan_nodes().contains_key("tj"));
        assert!(!composition.trojan_nodes().contains_key("vm"));
        assert!(!composition.nodes().contains_key("tj"));
        // M-16г: AnyTLS-реестр дискретен (имя НЕ попадает в остальные).
        assert!(composition.anytls_nodes().contains_key("at"));
        assert!(!composition.anytls_nodes().contains_key("tj"));
        assert!(!composition.nodes().contains_key("at"));
        // M-16д: Hysteria2-реестр дискретен (имя НЕ попадает в остальные).
        assert!(composition.hysteria2_nodes().contains_key("hy"));
        assert!(!composition.hysteria2_nodes().contains_key("at"));
        assert!(!composition.nodes().contains_key("hy"));
        // M-16е: TUIC-реестр дискретен (имя НЕ попадает в остальные).
        assert!(composition.tuic_nodes().contains_key("tu"));
        assert!(!composition.tuic_nodes().contains_key("hy"));
        assert!(!composition.nodes().contains_key("tu"));
        // Паритет-фоллоу-аут 1а: SOCKS5-реестр дискретен (имя НЕ
        // попадает в остальные).
        assert!(composition.socks5_nodes().contains_key("s5"));
        assert!(!composition.socks5_nodes().contains_key("tu"));
        assert!(!composition.nodes().contains_key("s5"));

        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = CompositionDialer::new(
            SsTunDialer::from_templates(
                runtime.handle().clone(),
                composition.ss_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::vmess_dialer::VmessTunDialer::new(
                runtime.handle().clone(),
                composition.vmess_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::trojan_dialer::TrojanTunDialer::new(
                runtime.handle().clone(),
                composition.trojan_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::anytls_dialer::AnytlsTunDialer::new(
                runtime.handle().clone(),
                composition.anytls_nodes().clone(),
                None,
                None,
            ),
            crate::hysteria2_dialer::Hysteria2TunDialer::new(
                runtime.handle().clone(),
                composition.hysteria2_nodes().clone(),
                None,
                None,
            ),
            crate::tuic_dialer::TuicTunDialer::new(
                runtime.handle().clone(),
                composition.tuic_nodes().clone(),
                None,
                None,
            ),
            crate::socks5_dialer::Socks5TunDialer::new(
                runtime.handle().clone(),
                composition.socks5_nodes().clone(),
                None,
                None,
            ),
            crate::carrier_dialer::CarrierDialer::new(
                runtime.handle().clone(),
                crate::tun_bridge::VlessTunDialer::new(
                    runtime.handle().clone(),
                    composition.nodes().clone(),
                    aeris_connect::default_transport().expect("транспорт"),
                    std::sync::Arc::new(
                        aeris_tls::system_client_config().expect("системный траст"),
                    ),
                    None,
                ),
                composition.wg_nodes().clone(),
                composition.vless_carriers().clone(),
                None,
            ),
        );
        assert!(dialer.owns_ss("ss-old"));
        assert!(dialer.owns_ss("ss-new"));
        assert!(dialer.owns_vmess("vm"));
        assert!(!dialer.owns_vmess("vl"));
        assert!(!dialer.owns_ss("vm"));
        // M-16в: принадлежность — по реестру Trojan.
        assert!(dialer.owns_trojan("tj"));
        assert!(!dialer.owns_trojan("vm"));
        // M-16г: принадлежность — по реестру AnyTLS.
        assert!(dialer.owns_anytls("at"));
        assert!(!dialer.owns_anytls("tj"));
        // M-16д: принадлежность — по реестру Hysteria2.
        assert!(dialer.owns_hysteria2("hy"));
        assert!(!dialer.owns_hysteria2("at"));
        // M-16е: принадлежность — по реестру TUIC.
        assert!(dialer.owns_tuic("tu"));
        assert!(!dialer.owns_tuic("hy"));
        // Паритет-фоллоу-аут 1а: принадлежность — по реестру SOCKS5.
        assert!(dialer.owns_socks5("s5"));
        assert!(!dialer.owns_socks5("tu"));
    }

    /// Имя вне обоих носителей — честный «unknown proxy» (скрытых
    /// fallback'ов нет; форма отказа — носительная).
    #[test]
    fn unknown_name_fails_closed() {
        let doc = document(serde_json::json!([ss_classic_entry("ss-old")]));
        let composition = compose_nodes(&doc).expect("композиция");
        let runtime = tokio::runtime::Runtime::new().expect("рантайм");
        let dialer = CompositionDialer::new(
            SsTunDialer::from_templates(
                runtime.handle().clone(),
                composition.ss_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::vmess_dialer::VmessTunDialer::new(
                runtime.handle().clone(),
                composition.vmess_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::trojan_dialer::TrojanTunDialer::new(
                runtime.handle().clone(),
                composition.trojan_nodes().clone(),
                aeris_connect::default_transport().expect("транспорт"),
                None,
                None,
            ),
            crate::anytls_dialer::AnytlsTunDialer::new(
                runtime.handle().clone(),
                composition.anytls_nodes().clone(),
                None,
                None,
            ),
            crate::hysteria2_dialer::Hysteria2TunDialer::new(
                runtime.handle().clone(),
                composition.hysteria2_nodes().clone(),
                None,
                None,
            ),
            crate::tuic_dialer::TuicTunDialer::new(
                runtime.handle().clone(),
                composition.tuic_nodes().clone(),
                None,
                None,
            ),
            crate::socks5_dialer::Socks5TunDialer::new(
                runtime.handle().clone(),
                composition.socks5_nodes().clone(),
                None,
                None,
            ),
            crate::carrier_dialer::CarrierDialer::new(
                runtime.handle().clone(),
                crate::tun_bridge::VlessTunDialer::new(
                    runtime.handle().clone(),
                    composition.nodes().clone(),
                    aeris_connect::default_transport().expect("транспорт"),
                    std::sync::Arc::new(
                        aeris_tls::system_client_config().expect("системный траст"),
                    ),
                    None,
                ),
                composition.wg_nodes().clone(),
                composition.vless_carriers().clone(),
                None,
            ),
        );
        let mut dialer = dialer;
        match dialer.dial_tcp("no-such-node", std::net::IpAddr::from([127, 0, 0, 1]), 80) {
            Err(err) => assert!(
                err.to_string().contains("unknown"),
                "ожидался честный отказ: {err}"
            ),
            Ok(_) => panic!("вне реестров — отказ обязателен"),
        }
    }

    /// Шаблон SS-ноги: дискриминатор метода (классика ↔ ss2022).
    #[test]
    fn ss_template_discriminates_by_method() {
        let doc = document(serde_json::json!([
            ss_classic_entry("a"),
            ss2022_entry("b"),
        ]));
        let composition = compose_nodes(&doc).expect("композиция");
        let templates = composition.ss_nodes();
        assert!(matches!(
            templates.get("a"),
            Some(SsNodeTemplate::Classic(_))
        ));
        assert!(matches!(templates.get("b"), Some(SsNodeTemplate::V2022(_))));
    }
}
