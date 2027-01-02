//! AUD-Q11-a (D-07 / DNS-05 / ARCHITECTURE:61): ВНЕШНИЙ DNS-слушатель
//! поколения — путь обслуживания `dns.listen` (срез Q11-a, утверждён
//! владельцем 02.01.2027).
//!
//! # Shape (паритет mihomo `af0c8cd6`)
//!
//! - [`DnsListener::start`] — UDP+TCP слушатели на адресе
//!   (`dns/server.go:64-130` `ReCreateServer`: адрес → UDP-даттограмм
//!   и TCP-поток); путь запроса — СУЩЕСТВУЮЩАЯ DNS-машина поколения
//!   через слот ([`DnsRelaySlot::accept_datagram`] /
//!   [`DnsRelaySlot::serve_tcp`] — реле-машина
//!   [`crate::dns_relay`], паритет `dns/service.go:17-39` `ServeMsg`
//!   и EDNS0 echo-back внутри реле).
//! - [`DnsListenerHandle`] — владение поколением: [`Self::stop`]
//!   гасит лупы (UDP-поллинг / TCP-accept-поллинг — ограниченные
//!   дедлайны); живёт ДО сброса поколения
//!   ([`crate::dns_direction::DnsDirection::reset`]).
//! - [`spawn_generation_listener`] — гейты сборки: `dns.listen`
//!   пусто → слушателя НЕТ (ноль-значение Go — паритет
//!   `updateDNS` @ `executor.go:239-246`); `dns.enable: false` →
//!   слушателя НЕТ (то же потребление гейта); Kill Switch
//!   strict/persistent + порт 53/853 + не-loopback адрес →
//!   честный [`DnsListenerError::KillSwitchConflict`] (правило
//!   дизайна Q11-a: WFP-строгий режим блокирует ВНЕШНИЕ 53/853 —
//!   слушатель на них недостижим; localhost не затронут).
//!
//! # Грамматика адреса (документированная строгость)
//!
//! [`parse_listen_address`]: `:port` (wildcard v4 `0.0.0.0`),
//! `IPv4:port`, `[IPv6]:port`; порт 0..=65535 (0 = эфемерный —
//! тестовая форма). ДИВЕРГЕНЦИЯ от эталона (задокументирована):
//! Go `net.Listen("udp", ":53")` поднимает DUAL-STACK (v4+v6);
//! Aeris `:port` — явно v4-wildcard, IPv6 — только явная
//! `[IPv6]:port`-форма (честная адресация без скрытого v6-слота).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **Потоки**: UDP-луп — один поток (поллинг-дедлайн
//!   [`LISTENER_POLL_MS`] — остановка ограничена); TCP-accept-луп —
//!   один поток (поллинг [`LISTENER_ACCEPT_POLL_MS`]); НА
//!   соединение — отдельный поток (паритет эталонного goroutine-на-
//!   соединение `server.go:103-130`), ЖИЗНЬ ограничена
//!   [`crate::dns_relay::DNS_READ_TIMEOUT_SECS`] (дедлайн чтения
//!   реле). [`DnsListenerHandle::stop`] НЕ дожидается активных
//!   TCP-соединений (детач-потоки — ограничены дедлайном чтения;
//!   честная граница: слушатель гаснет, доживающие соединения —
//!   до дедлайна).
//! - **Счётчики/диагностика**: атрибуция запросов — счётчики реле-
//!   машины (слот); луп-уровень — беззначная диагностика (статическая
//!   лексика + адрес — конфиг оператора, stderr-уровень).
//! - **`dns.enable` — SERVICE-гейт и слушателя** (паритет
//!   `updateDNS`): при `false` слушатель НЕ создаётся (машина
//!   поколения при этом ЖИВЁТ — честный `ServerFailure`-эхо для
//!   hijack-пути, AUD-T2-04; внешний вход просто отсутствует).
//! - `listen-routing-mark` — ОТЛОЖЕН (KeyDeferred — отдельный срез).

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use aeris_tun::KillSwitchMode;

use crate::dns_relay::{DNS_READ_TIMEOUT_SECS, SAFE_DNS_PACKET_SIZE};
use crate::dns_runtime::DnsRelaySlot;

/// UDP-поллинг-дедлайн приёмного лупа (остановка слушателя —
/// ограничена этим горизонтом; дом-прецедент поллинга:
/// `SESSIONLESS_DPI_POLL_MS`).
const LISTENER_POLL_MS: u64 = 250;

/// TCP-accept поллинг-дедлайн (тот же дом-прецедент —
/// nonblocking-принятие + горизонт остановки).
const LISTENER_ACCEPT_POLL_MS: u64 = 50;

// ---------------------------------------------------------------------------
// ошибка (беззначковая лексика — дисциплина DIAGNOSTICS)
// ---------------------------------------------------------------------------

/// Отказ поверхности `dns.listen` (типизированный; значения профиля
/// в вариантах НЕ несут — адрес едет только в stderr-диагностике
/// старта/стопа).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsListenerError {
    /// Грамматика адреса отклонена (статическая лексика — значение
    /// не рискует).
    BadAddress,
    /// UDP-bind отказал (сообщение OS — текущий адрес оператора, не
    /// значение профиля).
    BindUdp(String),
    /// TCP-bind отказал (то же).
    BindTcp(String),
    /// Kill Switch strict/persistent + порт 53/853 + не-loopback
    /// адрес — честный конфликт (правило дизайна Q11-a).
    KillSwitchConflict,
}

impl std::fmt::Display for DnsListenerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadAddress => write!(f, "the dns listen address is malformed"),
            Self::BindUdp(reason) => write!(f, "the dns listen udp bind refused: {reason}"),
            Self::BindTcp(reason) => write!(f, "the dns listen tcp bind refused: {reason}"),
            Self::KillSwitchConflict => write!(
                f,
                "the dns listen address conflicts with the kill switch (strict/persistent blocks external 53/853)"
            ),
        }
    }
}

impl std::error::Error for DnsListenerError {}

// ---------------------------------------------------------------------------
// grammatika adresa
// ---------------------------------------------------------------------------

/// Грамматика `dns.listen` (документированная строгость — module
/// docs): `:port` (wildcard v4), `IPv4:port`, `[IPv6]:port`;
/// порт 0..=65535 (0 = эфемерный — тестовая форма).
pub fn parse_listen_address(listen: &str) -> Result<SocketAddr, DnsListenerError> {
    let parse_port = |raw: &str| -> Result<u16, DnsListenerError> {
        raw.parse::<u16>().map_err(|_| DnsListenerError::BadAddress)
    };
    if let Some(rest) = listen.strip_prefix('[') {
        // `[IPv6]:port`
        let (host, port) = rest.split_once("]:").ok_or(DnsListenerError::BadAddress)?;
        let ip = host
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| DnsListenerError::BadAddress)?;
        return Ok(SocketAddr::new(std::net::IpAddr::V6(ip), parse_port(port)?));
    }
    if let Some((host, port)) = listen.split_once(':') {
        if host.is_empty() {
            // `:port` — wildcard v4 (divergence ot Go dual-stack —
            // module docs).
            return Ok(SocketAddr::from((
                std::net::Ipv4Addr::UNSPECIFIED,
                parse_port(port)?,
            )));
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Ok(SocketAddr::from((ip, parse_port(port)?)));
        }
        return Err(DnsListenerError::BadAddress);
    }
    Err(DnsListenerError::BadAddress)
}

/// Конфликт-гейт Kill Switch (правило дизайна Q11-a, утверждено
/// владельцем 02.01.2027): strict/persistent блокируют ВНЕШНИЕ
/// 53/853 (`aeris-tun/killswitch.rs` — DNS_LEAK_PORTS); слушатель
/// на этих портах недостижим — честный отказ. loopback-адреса не
/// затронуты.
pub fn kill_switch_listen_conflict(
    addr: SocketAddr,
    mode: KillSwitchMode,
) -> Result<(), DnsListenerError> {
    let strict = matches!(mode, KillSwitchMode::Strict | KillSwitchMode::Persistent);
    let blocked_port = matches!(addr.port(), 53 | 853);
    if strict && blocked_port && !addr.ip().is_loopback() {
        return Err(DnsListenerError::KillSwitchConflict);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// slushatel
// ---------------------------------------------------------------------------

/// Внешний DNS-слушатель поколения (`dns.listen` — AUD-Q11-a).
pub struct DnsListener;

impl DnsListener {
    /// Старт: UDP+TCP bind на адресе + лупы (module docs —
    /// параллельная структура `ReCreateServer`). Ошибка binda —
    /// честный отказ (поколение отказывает — дисциплина «гейты до
    /// эффектов»).
    pub fn start(slot: DnsRelaySlot, listen: &str) -> Result<DnsListenerHandle, DnsListenerError> {
        let addr = parse_listen_address(listen)?;
        let udp =
            UdpSocket::bind(addr).map_err(|error| DnsListenerError::BindUdp(error.to_string()))?;
        let udp_addr = udp
            .local_addr()
            .map_err(|error| DnsListenerError::BindUdp(error.to_string()))?;
        let tcp = TcpListener::bind(addr)
            .map_err(|error| DnsListenerError::BindTcp(error.to_string()))?;
        let tcp_addr = tcp
            .local_addr()
            .map_err(|error| DnsListenerError::BindTcp(error.to_string()))?;
        udp.set_read_timeout(Some(Duration::from_millis(LISTENER_POLL_MS)))
            .map_err(|error| DnsListenerError::BindUdp(error.to_string()))?;
        tcp.set_nonblocking(true)
            .map_err(|error| DnsListenerError::BindTcp(error.to_string()))?;
        // Диагностика старта (адрес — конфиг оператора, stderr-
        // уровень).
        eprintln!("aeris-core: the dns listen is up (udp {udp_addr}, tcp {tcp_addr})");
        let shutdown = Arc::new(AtomicBool::new(false));
        // КЛОН слота на UDP-луп (TCP-луп консумирует оригинал —
        // ЕДИНСТВЕННЫЙ владелец машины — дисциплина 12-14-ii).
        let udp_slot = slot.clone();
        let udp_handle = {
            let shutdown = Arc::clone(&shutdown);
            std::thread::Builder::new()
                .name("aeris-dns-listen-udp".to_owned())
                .spawn(move || udp_loop(udp, udp_slot, shutdown))
                .map_err(|error| DnsListenerError::BindUdp(error.to_string()))?
        };
        let tcp_handle = {
            let shutdown = Arc::clone(&shutdown);
            std::thread::Builder::new()
                .name("aeris-dns-listen-tcp".to_owned())
                .spawn(move || tcp_loop(tcp, slot, shutdown))
                .map_err(|error| DnsListenerError::BindTcp(error.to_string()))?
        };
        Ok(DnsListenerHandle {
            shutdown,
            udp: Some(udp_handle),
            tcp: Some(tcp_handle),
            addr: udp_addr,
            tcp_addr,
        })
    }
}

/// Владение слушателя поколения: `stop` гасит лупы (ограниченный
/// горизонтом поллинга); Drop — то же (ошибка пути сборки —
/// слушатель НЕ течёт). JoinHandle в `Option` — частичное
/// извлечение в `stop` (тип с Drop не отдаёт поля на move).
pub struct DnsListenerHandle {
    shutdown: Arc<AtomicBool>,
    udp: Option<JoinHandle<()>>,
    tcp: Option<JoinHandle<()>>,
    addr: SocketAddr,
    tcp_addr: SocketAddr,
}

// Ручной Debug (JoinHandle Debug-не рееструется): лексика статична.
impl std::fmt::Debug for DnsListenerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsListenerHandle")
            .field("addr", &self.addr)
            .field("udp_alive", &self.udp.is_some())
            .field("tcp_alive", &self.tcp.is_some())
            .finish()
    }
}

impl DnsListenerHandle {
    /// UDP-адрес (фактический — после эфемерного binda). При
    /// явном порте в конфиге UDP и TCP совпадают; при `:0` —
    /// РАЗНЫЕ эфемерные порты (честная адресация — доке модуля).
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// TCP-адрес (фактический — после эфемерного binda; при `:0`
    /// может отличаться от [`Self::addr`]).
    #[must_use]
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Остановка: сигнал + join лупов (TCP-соединения — detach,
    /// ограничены DNS_READ_TIMEOUT_SECS — module docs).
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.udp.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.tcp.take() {
            let _ = handle.join();
        }
        eprintln!("aeris-core: the dns listen is down");
    }
}

impl Drop for DnsListenerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.udp.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.tcp.take() {
            let _ = handle.join();
        }
    }
}

/// UDP-луп: приём → реле-машина → ответ (параллельна
/// `server.go:103-117`; polling-дедлайн — ограниченная
/// остановка).
fn udp_loop(socket: UdpSocket, slot: DnsRelaySlot, shutdown: Arc<AtomicBool>) {
    let mut buf = [0u8; SAFE_DNS_PACKET_SIZE];
    while !shutdown.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((len, peer)) => {
                // Over-size даттограмм: `recv_from` ограничен буфером
                // SAFE_DNS_PACKET_SIZE — реле-машина атрибутирует
                // (счётчики oversized/unparseable).
                if let Some(response) = slot.accept_datagram(&buf[..len]) {
                    // Ответ: ошибка отправки — честный дроп (клиент
                    // ушёл; реле-машина уже ответила).
                    let _ = socket.send_to(&response, peer);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => {
                eprintln!("aeris-core: the dns listen udp loop stopped: {error}");
                break;
            }
        }
    }
}

/// TCP-accept-луп: принятие (nonblocking + poll) → на соединение
/// отдельный поток (параллельна `server.go:119-130`; жизнь
/// соединения ограничена DNS_READ_TIMEOUT_SECS).
fn tcp_loop(listener: TcpListener, slot: DnsRelaySlot, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(DNS_READ_TIMEOUT_SECS)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(DNS_READ_TIMEOUT_SECS)));
                let mut reader = match stream.try_clone() {
                    Ok(reader) => reader,
                    Err(error) => {
                        eprintln!("aeris-core: the dns listen tcp connection refused: {error}");
                        continue;
                    }
                };
                // КЛОН слота на соединение (ЕДИНСТВЕННЫЙ владелец —
                // дисциплина 12-14-ii: клон — Arc, не вторая машина).
                let connection_slot = slot.clone();
                std::thread::spawn(move || {
                    let mut writer = stream;
                    if let Err(error) = connection_slot.serve_tcp(&mut reader, &mut writer) {
                        eprintln!("aeris-core: the dns listen tcp session ended: {error}");
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(LISTENER_ACCEPT_POLL_MS));
            }
            Err(error) => {
                eprintln!("aeris-core: the dns listen tcp loop stopped: {error}");
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// geyty sborki
// ---------------------------------------------------------------------------

/// Сборка слушателя поколения (единственная точка решения —
/// оба пути: сессионный и сессионный-без-TUN):
///
/// 1. `dns.listen` пуст → `None` (слушателя НЕТ — ноль-значение Go);
/// 2. `dns.enable: false` → `None` (SERVICE-гейт — параллельный
///    `updateDNS` @ `executor.go:239-246`);
/// 3. Kill Switch strict/persistent + 53/853 + не-loopback →
///    [`DnsListenerError::KillSwitchConflict`];
/// 4. иначе — [`DnsListener::start`].
pub fn spawn_generation_listener(
    slot: DnsRelaySlot,
    listen: &str,
    enabled: bool,
    kill_switch: KillSwitchMode,
) -> Result<Option<DnsListenerHandle>, DnsListenerError> {
    if listen.is_empty() || !enabled {
        return Ok(None);
    }
    let addr = parse_listen_address(listen)?;
    kill_switch_listen_conflict(addr, kill_switch)?;
    Ok(Some(DnsListener::start(slot, listen)?))
}

// ---------------------------------------------------------------------------
// tests (офлайн-матрицы + живой loopback — рана домена `rcode://`
// синтетична: СЕТИ нет)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_bundle::compose_resolver_injections;
    use crate::dns_config::map_from_document;
    use crate::dns_runtime::{DnsRelaySlot, build_relay_resolver};
    use aeris_config::ConfigDocument;

    /// Fixture-слот: та же цепочка, что в проде (маппер → инъекции →
    /// фабрика реле); домен `rcode://success` синтетичен — сети нет.
    fn fixture_slot() -> DnsRelaySlot {
        let doc = ConfigDocument::parse(
            "dns:\n  enable: true\n  nameserver:\n    - \"rcode://success\"\n".to_owned(),
        )
        .expect("parse");
        let mapping = map_from_document(&doc, &[]).expect("маппинг");
        let injections = compose_resolver_injections(&mapping.raw, None).expect("инъекции");
        let adapter = build_relay_resolver(&mapping.raw, injections).expect("сборка");
        DnsRelaySlot::new_with_service(adapter, mapping.enabled)
    }

    /// Грамматика адреса — матрица (документированная строгость).
    #[test]
    fn parse_address_matrix() {
        // `:port` — wildcard v4.
        assert_eq!(
            parse_listen_address(":53").expect("parse"),
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 53))
        );
        // IPv4 literal.
        assert_eq!(
            parse_listen_address("127.0.0.1:1053").expect("parse"),
            "127.0.0.1:1053".parse::<SocketAddr>().expect("addr")
        );
        // IPv6 — явные скобки.
        assert_eq!(
            parse_listen_address("[::1]:5353").expect("parse"),
            "[::1]:5353".parse::<SocketAddr>().expect("addr")
        );
        // Эфемерный порт — тестовая форма.
        assert_eq!(
            parse_listen_address("127.0.0.1:0").expect("parse"),
            "127.0.0.1:0".parse::<SocketAddr>().expect("addr")
        );
        // Отказы (честно).
        for bad in [
            "",
            "abc",
            "1.2.3.4",
            "[::1]",
            "[::1]53",
            "127.0.0.1:99999",
            "::1:53",
            "localhost:53",
        ] {
            assert!(parse_listen_address(bad).is_err(), "адрес {bad:?} — отказ");
        }
    }

    /// Kill Switch-конфликт-гейт — матрица (правило дизайна Q11-a).
    #[test]
    fn kill_switch_conflict_matrix() {
        let any53 = "0.0.0.0:53".parse::<SocketAddr>().expect("addr");
        let any853 = "0.0.0.0:853".parse::<SocketAddr>().expect("addr");
        let loop53 = "127.0.0.1:53".parse::<SocketAddr>().expect("addr");
        let loop_v6_53 = "[::1]:53".parse::<SocketAddr>().expect("addr");
        let any1053 = "0.0.0.0:1053".parse::<SocketAddr>().expect("addr");
        // Strict/persistent + внешние 53/853 — конфликт.
        assert_eq!(
            kill_switch_listen_conflict(any53, KillSwitchMode::Strict),
            Err(DnsListenerError::KillSwitchConflict)
        );
        assert_eq!(
            kill_switch_listen_conflict(any853, KillSwitchMode::Persistent),
            Err(DnsListenerError::KillSwitchConflict)
        );
        // loopback — НЕ затронут.
        assert!(kill_switch_listen_conflict(loop53, KillSwitchMode::Strict).is_ok());
        assert!(kill_switch_listen_conflict(loop_v6_53, KillSwitchMode::Persistent).is_ok());
        // Строгие режимы + другой порт — OK.
        assert!(kill_switch_listen_conflict(any1053, KillSwitchMode::Strict).is_ok());
        // ProxyOnly/off — 53/853 разрешены (блокирует только WFP-сессия).
        assert!(kill_switch_listen_conflict(any53, KillSwitchMode::ProxyOnly).is_ok());
        assert!(kill_switch_listen_conflict(any53, KillSwitchMode::Off).is_ok());
    }

    /// Гейты сборки: пустой listen / disable → None (слушателя НЕТ —
    /// честнее: сокет не создан).
    #[test]
    fn spawn_gates_without_sockets() {
        // Пустой listen — None.
        let handle = spawn_generation_listener(fixture_slot(), "", true, KillSwitchMode::ProxyOnly)
            .expect("gate");
        assert!(handle.is_none(), "пустой listen — слушателя НЕТ");
        // disable — None (SERVICE-гейт).
        let handle = spawn_generation_listener(
            fixture_slot(),
            "127.0.0.1:0",
            false,
            KillSwitchMode::ProxyOnly,
        )
        .expect("gate");
        assert!(handle.is_none(), "dns.enable: false — слушателя НЕТ");
        // Kill-switch-конфликт — честный отказ.
        let err =
            spawn_generation_listener(fixture_slot(), "0.0.0.0:53", true, KillSwitchMode::Strict)
                .expect_err("конфликт");
        assert_eq!(err, DnsListenerError::KillSwitchConflict);
    }

    /// Живой UDP roundtrip: даттограмм клиент → слушатель →
    /// реле-машина (`rcode://success` — синтетика) → ответ.
    #[test]
    fn live_udp_roundtrip() {
        let handle = DnsListener::start(fixture_slot(), "127.0.0.1:0").expect("start");
        let addr = handle.addr();
        let query =
            aeris_dns::encode_query(0xABCD, "example.com", aeris_dns::Qtype::A).expect("encode");
        let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client.send_to(&query, addr).expect("send");
        let mut buf = [0u8; SAFE_DNS_PACKET_SIZE];
        let len = client.recv(&mut buf).expect("recv");
        // ID эхо + rcode 0 (синтетика `rcode://success`).
        assert_eq!(&buf[..2], &[0xAB, 0xCD], "ID эхо");
        assert_eq!(buf[3] & 0x0F, 0, "rcode NOERROR");
        assert!(len >= 12, "минимальный формат");
        handle.stop();
    }

    /// Живой TCP roundtrip: длина-префикс + запрос → ответ
    /// (параллельный `RelayDnsConn`).
    #[test]
    fn live_tcp_roundtrip() {
        use std::io::{Read, Write};
        let handle = DnsListener::start(fixture_slot(), "127.0.0.1:0").expect("start");
        // TCP-адрес — ОТДЕЛЬНЫЙ от UDP при эфемерном `:0`.
        let addr = handle.tcp_addr();
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let query =
            aeris_dns::encode_query(0x1234, "example.com", aeris_dns::Qtype::A).expect("encode");
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(&query);
        stream.write_all(&frame).expect("write");
        // Длина-префикс ответа.
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).expect("read head");
        let resp_len = u16::from_be_bytes(head) as usize;
        assert!(resp_len >= 12, "минимальный формат");
        let mut body = vec![0u8; resp_len];
        stream.read_exact(&mut body).expect("read body");
        assert_eq!(&body[..2], &[0x12, 0x34], "ID эхо");
        assert_eq!(body[3] & 0x0F, 0, "rcode NOERROR");
        handle.stop();
    }

    /// Остановка освобождает порты (повторный bind UDP И TCP
    /// успешен — генерационный цикл чист).
    #[test]
    fn stop_releases_the_ports() {
        let handle = DnsListener::start(fixture_slot(), "127.0.0.1:0").expect("start");
        let udp_addr = handle.addr();
        let tcp_addr = handle.tcp_addr();
        handle.stop();
        let udp = std::net::UdpSocket::bind(udp_addr);
        assert!(udp.is_ok(), "UDP-порт освобождён: {udp:?}");
        let tcp = std::net::TcpListener::bind(tcp_addr);
        assert!(tcp.is_ok(), "TCP-порт освобождён: {tcp:?}");
    }
}
