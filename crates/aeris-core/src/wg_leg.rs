//! 12-17-i: the WireGuard netstack leg — the WG proxy product of the
//! live TUN path (стадия 4; PROJECT-запись WG/AWG, решение владельца
//! 30.12: WG включается YAML-конфигурацией, наблюдение — `wg.status`).
//!
//! # Audit basis (12-17-0, зафиксировано ДО кода — журнал этапа 12)
//!
//! The reference shape comes from `MetaCubeX/mihomo` @ `af0c8cd6`
//! (`adapter/outbound/wireguard.go`, полный файл прочитан): WG — это
//! `ProxyAdapter` с ПОТОКОВОЙ рантайм-обработкой поверх собственного
//! userspace IP-стека на каждую ногу (`newIPStack`: `auto → mips`;
//! локальные `ip`/`ipv6` обязательны; MTU-дефолт 1408). `IsL3Protocol`
//! — только DNS-сигнал, НЕ форма пересылки. Каскады — через
//! `dialer-proxy` (несущее соединение ноги едет через вышестоящий
//! прокси). Дом-маппинг (D-04 в редакции): роль нетстак-ядра исполняет
//! собственный `aeris-rips` (сравнение с MIPS — обязательное на этапе
//! 9, C.6/TUN-01/D-26); сессия — `WireGuardSession` (aeris-connect,
//! однопировая by design — мультипуть есть N независимых ног).
//!
//! # Architecture
//!
//! ```text
//! pipeline (pump)                    driver thread "aeris-wg-leg"
//! ─────────────────                  ─────────────────────────────
//! WgTcpLeg.write_payload ──cmd──▶    WgLegCore.dispatch
//!                                     ├─ Engine::write (RIPS, часы
//!                                     │   инжектируются)
//!                                     ├─ OutSegment → TCP-заголовок
//!                                     │   + IPv4 (aeris-tun::
//!                                     │   tcp_wire::encode_reply_frame
//!                                     │   — направление-агностик)
//!                                     └─ WireGuardSession::send
//!                                        (шифрование + обфускация)
//! WgTcpLeg.read_response ◀──down────  приём: recv → IPv4-демульти-
//!   (очередь payload'ов соединения)     плекс → Engine::ingest →
//!                                     payload в очередь соединения
//! ```
//!
//! - [`WgLegCore`] — детерминистическое ЯДРО (без потока, без таймеров:
//!   все входы принимают решения по данным, часы — инжектируемый
//!   монотонный счётчик): тесты драйвят его напрямую (D-54).
//! - [`WgLeg`] — владелец: сессия + поток-драйвер + команды/очереди
//!   (прецедент `tun_bridge`: синхронный пайплайн ↔ фоновый владелец
//!   транспорта через ограниченные очереди).
//! - [`WgProxyDialer`] — [`ProxyDialer`]-реализация: имя прокси → нога
//!   (карта ног — мультипуть 12-17-ii; в 12-17-i одна нога на имя).
//!
//! # Semantics (дом-прецеденты `tun_bridge`, контракт решение 3)
//!
//! - `write_payload`: `try_send` команды записи; ПОЛНАЯ очередь →
//!   `WouldBlock` (бэкпрешл — пайплайн закрывает сессию/вытесняет),
//!   мёртвый драйвер → `BrokenPipe`.
//! - `read_response`: `try_recv`; `Empty` → `Ok(0)` («сейчас нет
//!   данных» — общая семантика пайплайна и моста); `Disconnected` →
//!   `Err` (соединение/путь закрыт — кэш вытесняется).
//! - Переполнение нижней очереди соединения — НЕ тихий дроп: нога
//!   закрывается (драйвер выкидывает поток; хендл получает `Err`) —
//!   целостность потока не искажается (AGENTS §2, без скрытых
//!   потерь).
//!
//! # Boundaries (документированные, 12-17-i)
//!
//! - IPv4-нога: IPv6-назначение отклоняется типизированно
//!   (`WgLegError::UnsupportedFamily`) — v6-семейство стековой ноги
//!   (локальный v6-префикс + NDPA) — отдельная работа;
//! - входящий TCP-checksum НЕ проверяется (дом-постура доверенного
//!   туннеля, C.7d1 контракт решение 8 — паритет); исходящий —
//!   ВСЕГДА вычисляется (tcp_wire);
//! - входящий UDP-checksum не проверяется (та же дому=postура;
//!   исходящий UDP-checksum ВСЕГДА вычисляется — udp_reply);
//! - MTU/локальный адрес: [`WgLegOptions`] — явные; дефолт локального
//!   адреса 10.8.0.2 (конвенция wg-quick; mihomo требует `ip` явно —
//!   конфиг-проводка `ip:`-поля ноды придёт в 12-17-iv);
//! - `dialer-proxy`-несущее (каскады) — 12-17-ii (композиция ног);
//!   живой TUN-прогон + `AERIS_WG_LIVE` — 12-17-iv.
//!
//! # Security
//!
//! Секреты (ключи) не логируются и не попадают в диагностику —
//! редация уже в типизированном `Debug` `WireGuardProxyConfig`
//! (WG-SEC-1/TD-7); ошибки несут путь/вид, никогда значение.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aeris_connect::wireguard::{WireGuardConnectError, WireGuardNodeSpec, WireGuardSession};
use aeris_rips::engine::{Engine, EngineConfig};
use aeris_rips::rto::TCP_TICK_NS;
use aeris_rips::seqnum::Value;
use aeris_rips::udp_transport::UdpAddr;
use aeris_rips::{ipv4 as ipv4_grammar, tcp as tcp_grammar, udp as udp_grammar};
use aeris_tun::{
    IpCidr, Ipv4Cidr, Ipv6Cidr, IssSource, RandomIss, ReplyTarget, TcpAddr, TcpTerminationProfile,
    TcpWireFamily, build_udp_reply_frame, encode_reply_frame, parse_tcp_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::{
    self, Receiver, Sender,
    error::{TryRecvError, TrySendError},
};

use crate::dns_runtime::NodeResolver;
use crate::tun_pipeline::{ProxyDialTarget, ProxyDialer, TcpProxySession, UdpProxySession};
use crate::tun_wg::WG_TUNNEL_DEFAULT_MTU;

// ===================== константы профиля =====================

/// Дефолтный локальный (виртуальный) IPv4-адрес ноги: конвенция
/// wg-quick/amneziawg-tools (10.8.0.2). mihomo требует `ip` явно —
/// конфиг-проводка поля ноды `ip:` — 12-17-iv (граница 12-17-i).
pub const WG_LEG_DEFAULT_LOCAL_IPV4: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);

/// Нижняя граница пула локальных портов ног (диапазон 49152..=65535 —
/// динамические порты, RFC 6335).
const LOCAL_PORT_BASE: u32 = 49152;
/// Объём пула локальных портов (динамический диапазон).
const LOCAL_PORT_SPAN: u32 = 65536 - LOCAL_PORT_BASE;

/// Период опроса сессии (поллинг сокета) — драйвер-луп.
const RECV_POLL_MS: u64 = 20;
/// Глубина очереди команд (ограниченная — AGENTS §4).
const CMD_QUEUE_DEPTH: usize = 256;
/// Глубина нижней (исходящей пайплайну) очереди соединения.
const DOWN_QUEUE_DEPTH: usize = 64;

// ===================== ошибки =====================

/// Типизированные отказы ноги (никогда не несут значений секретов —
/// путь/вид только, AGENTS §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WgLegError {
    /// Назначение не-IPv4: v6-нога — граница 12-17-i (модуль-док).
    UnsupportedFamily,
    /// Драйвер мёртв (ошибка сессии) — все потоки закрываются.
    DriverDead,
}

impl WgLegError {
    /// Отражение в `io::Error` для границ трейтов пайплайна
    /// (`ProxyDialer`/`TcpProxySession` — `io::Result`-контракт).
    #[must_use]
    pub fn into_io(self) -> io::Error {
        match self {
            Self::UnsupportedFamily => io::Error::new(
                io::ErrorKind::InvalidInput,
                "wg leg: IPv6 destination is not carried in this slice",
            ),
            Self::DriverDead => {
                io::Error::new(io::ErrorKind::NotConnected, "wg leg: driver is gone")
            }
        }
    }
}

/// Mapping ошибки сессии в `io::Error` (вид, НЕ значение — секреты).
fn session_error(err: WireGuardConnectError) -> io::Error {
    let kind = match err {
        WireGuardConnectError::Resolve(_) => io::ErrorKind::AddrNotAvailable,
        WireGuardConnectError::Io(_) => io::ErrorKind::Other,
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, "wg session: connect failed")
}

// ===================== статистика =====================

/// Счётчики ноги (каждый дроп — счётчик, AGENTS §2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WgLegStats {
    /// TCP-потоги, открытые драйвером.
    pub tcp_opened: u64,
    /// TCP-потоги, закрытые (ошибка движка/переполнение/закрытие).
    pub tcp_closed: u64,
    /// UDP-потоки, открытые драйвером.
    pub udp_opened: u64,
    /// UDP-потоки, закрытые.
    pub udp_closed: u64,
    /// IP-кадров, принятых из сессии.
    pub rx_frames: u64,
    /// TCP-payload'ов, доставленных в очереди соединений.
    pub rx_tcp_payloads: u64,
    /// UDP-датаграмм, доставленных в очереди потоков.
    pub rx_udp_datagrams: u64,
    /// IP-кадров, отправленных через сессию.
    pub tx_frames: u64,
    /// Кадров, отвергнутых грамматикой (битый IP/TCP-заголовок).
    pub dropped_malformed: u64,
    /// Кадров не на локальный адрес ноги.
    pub dropped_not_local: u64,
    /// Кадров без совпадения с активным потоком.
    pub dropped_unmatched: u64,
    /// Кадров чужого протокола (не TCP/UDP).
    pub dropped_other_protocol: u64,
    /// UDP-исходящих сверх u16-грамматики (кадр не собран).
    pub dropped_oversized_udp: u64,
    /// Переполнений нижних очередей (поток закрыт честно).
    pub downlink_overflows: u64,
    /// Ошибок сессии (драйвер закрывает все потоки).
    pub session_errors: u64,
    /// Свопов эндпоинта по интервалу пере-резолва (12-47A P7-A3 —
    /// паритет mihomo `updateServerAddr` @ `wireguard.go:609-626`).
    pub endpoint_swaps: u64,
    /// Ошибок пере-резолва/свопа эндпоинта (старый эндпоинт
    /// сохраняется; ретрай на следующем интервале — паритет
    /// `wireguard.go:613-621`).
    pub endpoint_refresh_errors: u64,
}

// ===================== команды =====================

/// Команды хендлов драйверу (единый ограниченный канал).
enum LegCmd {
    /// Открыть TCP-поток: локальный порт + назначение; ack несёт
    /// приёмник payload'ов соединения.
    TcpOpen {
        /// Идентификатор соединения.
        id: u64,
        /// Локальный (виртуальный) порт.
        local_port: u16,
        /// IPv4-назначение (октеты).
        dst_ip: [u8; 4],
        /// Порт назначения.
        dst_port: u16,
        /// Подтверждение (приёмник или типизированный отказ) —
        /// std-канал: блокирующий recv на потоке пайплайна легален
        /// (dial — синхронная операция).
        ack: std_mpsc::Sender<io::Result<Receiver<Vec<u8>>>>,
    },
    /// Запись payload'а в TCP-поток.
    TcpWrite {
        /// Идентификатор соединения.
        id: u64,
        /// Байты приложения.
        data: Vec<u8>,
    },
    /// Закрыть TCP-поток.
    TcpClose {
        /// Идентификатор соединения.
        id: u64,
    },
    /// Открыть UDP-поток.
    UdpOpen {
        /// Идентификатор потока.
        id: u64,
        /// Локальный (виртуальный) порт.
        local_port: u16,
        /// IPv4-назначение (октеты).
        dst_ip: [u8; 4],
        /// Порт назначения.
        dst_port: u16,
        /// Подтверждение (приёмник датаграмм или отказ) — std-канал
        /// (см. [`LegCmd::TcpOpen`]).
        ack: std_mpsc::Sender<io::Result<Receiver<Vec<u8>>>>,
    },
    /// Запись датаграммы в UDP-поток.
    UdpWrite {
        /// Идентификатор потока.
        id: u64,
        /// Байты датаграммы.
        data: Vec<u8>,
    },
    /// Закрыть UDP-поток.
    UdpClose {
        /// Идентификатор потока.
        id: u64,
    },
    /// Снимок состояния (статус-поверхность `wg.status`).
    Snapshot {
        /// Приёмник снимка — std-канал (см. [`LegCmd::TcpOpen`]).
        ack: std_mpsc::Sender<WgLegSnapshot>,
    },
    /// Останов драйвера (поток завершается, все потоки закрываются).
    Shutdown,
}

// ===================== состояние потоков =====================

/// TCP-поток в драйвере: движок + исходящая адресация + приёмник.
struct TcpFlow {
    engine: Engine,
    /// Исходящая адресация кадров (src = локальный адрес ноги).
    target: ReplyTarget,
    /// Метка последнего тика (ns).
    last_tick_ns: u64,
    /// Приёмник payload'ов (хендл читает).
    down: Sender<Vec<u8>>,
}

/// UDP-поток в драйвере.
struct UdpFlowState {
    /// Исходящий кадр-строитель: локальный адрес+порт.
    local_port: u16,
    /// IPv4-назначение (октеты).
    dst_ip: [u8; 4],
    /// Порт назначения.
    dst_port: u16,
    /// Приёмник датаграмм (хендл читает).
    down: Sender<Vec<u8>>,
}

// ===================== детерминистическое ядро =====================

/// Ядро ноги БЕЗ потока и таймеров: все решения — по данным и
/// инжектированным часам (D-54; тесты драйвят напрямую).
///
/// Инварианты:
/// - часы — монотонные ns от [`WgLegCore::boot`];
/// - исходящие кадры уходят ТОЛЬКО через `session.send` (шифрование +
///   обфускация — ответственность сессии, не ядра);
/// - входящий грамматический мусор — счётчик, никогда паника.
struct WgLegCore {
    session: WireGuardSession,
    opts: WgLegOptions,
    iss: Box<dyn IssSource + Send>,
    tcp: HashMap<u64, TcpFlow>,
    /// Демультиплекс: локальный порт → идентификатор TCP-потока.
    tcp_by_port: HashMap<u16, u64>,
    udp: HashMap<u64, UdpFlowState>,
    /// Демультиплекс: локальный порт → идентификатор UDP-потока.
    udp_by_port: HashMap<u16, u64>,
    stats: WgLegStats,
    boot: Instant,
    /// Нодный резолвер (M-15б-2a — паритет `ProxyServerHostResolver`
    /// @ executor.go:290-294): консумируется пере-резолвом эндпоинта
    /// ([`WgLegCore::refresh_endpoint`]); `None` — шов не поставлен
    /// (DNS выключен) → системный путь (форма прежняя).
    node_resolver: Option<Arc<dyn NodeResolver>>,
}

impl WgLegCore {
    /// Ядро над готовой сессией (локальный адрес — из опций).
    fn new(session: WireGuardSession, opts: WgLegOptions) -> Self {
        Self {
            session,
            opts,
            iss: Box::new(RandomIss),
            tcp: HashMap::new(),
            tcp_by_port: HashMap::new(),
            udp: HashMap::new(),
            udp_by_port: HashMap::new(),
            stats: WgLegStats::default(),
            boot: Instant::now(),
            node_resolver: None,
        }
    }

    /// Ядро с инжектированным источником ISS (тесты, D-54).
    #[cfg(test)]
    fn with_iss(
        session: WireGuardSession,
        opts: WgLegOptions,
        iss: Box<dyn IssSource + Send>,
    ) -> Self {
        let mut core = Self::new(session, opts);
        core.iss = iss;
        core
    }

    /// Монотонные ns ядра.
    fn now_ns(&self) -> u64 {
        self.boot
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    /// Локальный адрес ноги октетами.
    fn local_octets(&self) -> [u8; 4] {
        self.opts.local_ipv4.octets()
    }

    /// Открыть TCP-поток (активный open: SYN уходит в сессию —
    /// staging сессии сам инициирует хендшейк, [`WireGuardSession::
    /// send`] докем).
    fn open_tcp(
        &mut self,
        id: u64,
        local_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> io::Result<Receiver<Vec<u8>>> {
        let iss = self
            .iss
            .next_u32()
            .map_err(|_| io::Error::other("wg leg: iss entropy source failed"))?;
        let mss = self.opts.profile.mss_for(TcpWireFamily::V4);
        let config = EngineConfig::try_new(
            mss,
            self.opts.profile.recv_window,
            self.opts.profile.stack_window,
            Value::from_raw(iss),
            true,
            self.opts.profile.keepalive,
        )
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("wg leg: engine config: {err}"),
            )
        })?
        .with_window_scale(self.opts.profile.window_scale);
        let engine = Engine::dial(config, self.now_ns());
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4(self.local_octets()),
            dst: TcpAddr::V4(dst_ip),
            src_port: local_port,
            dst_port,
            v6_wrap: None,
        };
        let (down_tx, down_rx) = mpsc::channel(DOWN_QUEUE_DEPTH);
        let mut flow = TcpFlow {
            engine,
            target,
            last_tick_ns: self.now_ns(),
            down: down_tx,
        };
        Self::flush_flow(&mut self.session, &mut self.stats, &mut flow);
        self.tcp.insert(id, flow);
        self.tcp_by_port.insert(local_port, id);
        self.stats.tcp_opened += 1;
        Ok(down_rx)
    }

    /// Запись payload'а в TCP-поток (движок квантует сам — MSS/pacing).
    fn write_tcp(&mut self, id: u64, data: &[u8]) -> io::Result<()> {
        let now = self.now_ns();
        if !self.tcp.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "wg leg: tcp flow is gone",
            ));
        }
        let flow = self.tcp.get_mut(&id).expect("поток проверен выше");
        flow.engine.write(data, now);
        Self::flush_flow(&mut self.session, &mut self.stats, flow);
        let ended = flow.engine.error().is_some();
        if ended {
            self.close_tcp(id);
        }
        Ok(())
    }

    /// Закрыть TCP-поток (FIN — движок; приёмник drops).
    fn close_tcp(&mut self, id: u64) {
        if let Some(flow) = self.tcp.remove(&id) {
            self.tcp_by_port.remove(&flow.target.src_port);
            self.stats.tcp_closed += 1;
        }
    }

    /// Открыть UDP-поток.
    fn open_udp(
        &mut self,
        id: u64,
        local_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> io::Result<Receiver<Vec<u8>>> {
        let (down_tx, down_rx) = mpsc::channel(DOWN_QUEUE_DEPTH);
        self.udp.insert(
            id,
            UdpFlowState {
                local_port,
                dst_ip,
                dst_port,
                down: down_tx,
            },
        );
        self.udp_by_port.insert(local_port, id);
        self.stats.udp_opened += 1;
        Ok(down_rx)
    }

    /// Запись датаграммы в UDP-поток (кадр строится direction-
    /// агностиком `build_udp_reply_frame`; исходящий UDP-checksum
    /// ВСЕГДА вычисляется — udp_reply докем).
    fn write_udp(&mut self, id: u64, data: &[u8]) -> io::Result<()> {
        let frame = {
            let Some(flow) = self.udp.get(&id) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "wg leg: udp flow is gone",
                ));
            };
            build_udp_reply_frame(
                UdpAddr::V4(self.local_octets()),
                UdpAddr::V4(flow.dst_ip),
                flow.local_port,
                flow.dst_port,
                data,
            )
        };
        match frame {
            Some(frame) => self.send_frame(&frame),
            None => {
                // Грамматика отказа (u16-переполнение) — честный
                // счётчик.
                self.stats.dropped_oversized_udp += 1;
            }
        }
        Ok(())
    }

    /// Закрыть UDP-поток.
    fn close_udp(&mut self, id: u64) {
        if let Some(flow) = self.udp.remove(&id) {
            self.udp_by_port.remove(&flow.local_port);
            self.stats.udp_closed += 1;
        }
    }

    /// one прогон приёма сессии (до пустоты): кадры → демультиплекс.
    fn pump_session(&mut self) {
        loop {
            match self.session.recv() {
                Ok(Some(frame)) => {
                    self.stats.rx_frames += 1;
                    self.handle_frame(&frame);
                }
                Ok(None) => break,
                Err(_) => {
                    // Ошибка сокета/граммастики сессии — честный
                    // отказ: все потоки закрываются (хендлы получают
                    // Disconnected), драйвер завершается.
                    self.stats.session_errors += 1;
                    self.fail_all();
                    break;
                }
            }
        }
    }

    /// Тик-сетка: движки соединений + проверка терминальных состояний.
    fn tick(&mut self) {
        let now = self.now_ns();
        let mut ended: Vec<u64> = Vec::new();
        for (&id, flow) in self.tcp.iter_mut() {
            if now.saturating_sub(flow.last_tick_ns) >= TCP_TICK_NS {
                flow.engine.tick(now);
                flow.last_tick_ns = now;
                Self::flush_flow(&mut self.session, &mut self.stats, flow);
            }
            if flow.engine.error().is_some() {
                ended.push(id);
            }
        }
        for id in ended {
            self.close_tcp(id);
        }
    }

    /// Обработка одного входящего IP-кадра (из сессии = уже
    /// расшифрованного; демультиплекс по локальному адресу + порту).
    fn handle_frame(&mut self, frame: &[u8]) {
        let header = match ipv4_grammar::Ipv4Header::parse(frame) {
            Ok(header) => header,
            Err(_) => {
                self.stats.dropped_malformed += 1;
                return;
            }
        };
        // Граница 12-17-i: фрагментация не обслуживается ядром —
        // PMTUD/фрагменты — отдельная работа (честный счётчик).
        if header.is_fragment() {
            self.stats.dropped_other_protocol += 1;
            return;
        }
        if header.dst_addr() != self.local_octets() {
            self.stats.dropped_not_local += 1;
            return;
        }
        match header.protocol() {
            tcp_grammar::PROTOCOL_NUMBER => self.handle_tcp_frame(frame),
            udp_grammar::PROTOCOL_NUMBER => self.handle_udp_frame(frame, &header),
            _ => {
                self.stats.dropped_other_protocol += 1;
            }
        }
    }

    /// TCP-кадр: парсинг через дом-грамматику (`tcp_wire` — опции,
    /// SACK, 4in6) + демультиплекс по локальному порту + ingest +
    /// доставка payload'а.
    fn handle_tcp_frame(&mut self, frame: &[u8]) {
        let Some(parsed) = parse_tcp_frame(frame) else {
            self.stats.dropped_malformed += 1;
            return;
        };
        // v6-кадры (включая 4in6) — граница 12-17-i (IPv4-нога).
        if parsed.family != TcpWireFamily::V4 {
            self.stats.dropped_not_local += 1;
            return;
        }
        // Демультиплекс: локальный порт → идентификатор потока.
        let Some(&id) = self.tcp_by_port.get(&parsed.dst_port) else {
            self.stats.dropped_unmatched += 1;
            return;
        };
        if !self.tcp.contains_key(&id) {
            self.tcp_by_port.remove(&parsed.dst_port);
            self.stats.dropped_unmatched += 1;
            return;
        }
        // ingest + доставка payload'а (часы — ДО борроу flow:
        // `now_ns` — неизменяемое рассогласованное поле).
        let now = self.now_ns();
        let mut overflowed = false;
        {
            let flow = self.tcp.get_mut(&id).expect("поток проверен выше");
            let in_seg = parsed.to_in_segment();
            flow.engine.ingest(&in_seg, now);
            flow.last_tick_ns = now;
            if !in_seg.payload.is_empty() {
                match flow.down.try_send(in_seg.payload.to_vec()) {
                    Ok(()) => self.stats.rx_tcp_payloads += 1,
                    Err(TrySendError::Full(_)) => {
                        // Переполнение нижней очереди — НЕ тихий
                        // дроп: поток закрывается честно
                        // (целостность потока не искажается;
                        // AGENTS §2).
                        self.stats.downlink_overflows += 1;
                        overflowed = true;
                    }
                    Err(TrySendError::Closed(_)) => {
                        // Хендл мёртв — закрываем поток.
                        overflowed = true;
                    }
                }
            }
            if !overflowed {
                Self::flush_flow(&mut self.session, &mut self.stats, flow);
            }
            if flow.engine.error().is_some() {
                overflowed = true;
            }
        }
        if overflowed {
            self.close_tcp(id);
        }
    }

    /// UDP-кадр: демультиплекс по локальному порту + доставка.
    fn handle_udp_frame(&mut self, frame: &[u8], header: &ipv4_grammar::Ipv4Header<'_>) {
        let hdr_len = header.header_len();
        let total = usize::from(header.total_len()).min(frame.len());
        if total <= hdr_len {
            self.stats.dropped_malformed += 1;
            return;
        }
        let Ok(udp) = udp_grammar::UdpHeader::parse(&frame[hdr_len..total]) else {
            self.stats.dropped_malformed += 1;
            return;
        };
        // Дом-постура: входящий UDP-checksum не проверяется (паритет
        // C.7d1 контракт решение 8 — доверенный туннель).
        // Демультиплекс: локальный порт → идентификатор потока.
        let Some(&id) = self.udp_by_port.get(&udp.destination_port()) else {
            self.stats.dropped_unmatched += 1;
            return;
        };
        let Some(flow) = self.udp.get_mut(&id) else {
            self.udp_by_port.remove(&udp.destination_port());
            self.stats.dropped_unmatched += 1;
            return;
        };
        match flow.down.try_send(udp.payload().to_vec()) {
            Ok(()) => self.stats.rx_udp_datagrams += 1,
            Err(TrySendError::Full(_)) => {
                self.stats.downlink_overflows += 1;
            }
            Err(TrySendError::Closed(_)) => {
                // Хендл мёртв — закрываем поток.
                self.close_udp(id);
            }
        }
    }

    /// Сериализация owed-сегментов потока в IP-кадры + отправка
    /// (исходящий TCP-checksum ВСЕГДА вычисляется — tcp_wire).
    ///
    /// ЯВНЫЕ части вместо `&mut self` (борроу-дисциплина: вызывается
    /// из итераций по `self.tcp` — рассогласованные поля
    /// `session`/`stats`/`tcp` борроутся одновременно легально).
    fn flush_flow(session: &mut WireGuardSession, stats: &mut WgLegStats, flow: &mut TcpFlow) {
        let outbox = flow.engine.take_outbox();
        let target = flow.target;
        for seg in outbox {
            match encode_reply_frame(&seg, &target) {
                Some(frame) => match session.send(&frame) {
                    Ok(()) => stats.tx_frames += 1,
                    Err(_) => {
                        // Ошибка сессии — счётчик; драйвер-луп
                        // обнаружит на следующем приёме.
                        stats.session_errors += 1;
                    }
                },
                None => {
                    // Грамматика отказа (u16-переполнение) — честный
                    // счётчик, сегмент не «дотягивается».
                    stats.dropped_malformed += 1;
                }
            }
        }
    }

    /// Отправка одного IP-кадра через сессию (ошибка сессии —
    /// счётчик; драйвер-луп обнаружит на следующем приёме).
    fn send_frame(&mut self, frame: &[u8]) {
        match self.session.send(frame) {
            Ok(()) => self.stats.tx_frames += 1,
            Err(_) => {
                self.stats.session_errors += 1;
            }
        }
    }

    /// Закрыть все потоки (драйвер умирает / shutdown).
    fn fail_all(&mut self) {
        self.tcp.clear();
        self.tcp_by_port.clear();
        self.udp.clear();
        self.udp_by_port.clear();
    }

    /// Снимок состояния для статус-поверхности (БЕЗ секретов).
    #[must_use]
    fn snapshot(&self) -> WgLegSnapshot {
        WgLegSnapshot {
            local_ipv4: self.opts.local_ipv4,
            allowed_ips: self.opts.allowed_ips.clone(),
            stats: self.stats,
        }
    }
}

// ===================== опции =====================

/// План пере-резолва эндпоинта WG-сервера (12-47A P7-A3 — паритет
/// mihomo `updateServerAddr` @ `wireguard.go:609-626`): поток-драйвер
/// по интервалу пере-резолвчивает домен эндпоинта; адрес сменился →
/// `WireGuardSession::set_endpoint` (своп транспорта + сброс хвостового
/// окна), не сменился → no-op (`wireguard.go:768-770`), ошибка →
/// предупреждение + старый эндпоинт + ретрай на следующем интервале
/// (`wireguard.go:613-621`).
///
/// ГРАНИЦА (задокументирована): каскад `dialer-proxy` — план НЕ
/// ставится (`WgNodeTemplate::leg_options`): эндпоинт WG-ноги
/// принадлежит транспорту сессии несущего (`WgCarrierBridge`),
/// `set_endpoint` которого типизированно отказывает — ре-резолв
/// каскадной ноги невозможен (носитель владения).
///
/// D-73 срез 2б: поля `remote_dns`/`dns` УДАЛЕНЫ — ветка прямого
/// remote-dns резолва пере-резолва (BootstrapResolver НАПРЯМУМ мимо
/// туннеля) отвергнута (иная интерпретация паритета); порядок
/// ветвей унифицирован: литерал → шов → система (образец —
/// `resolve_peer_ip`, carrier_dialer). Гейт `remote-dns-resolve`
/// консумируется DNS-привязкой WG-ноги (aeris-core `wg_dns_binding`,
/// срез 2в) — на пере-резолв эндпоинта НЕ влияет.
#[derive(Clone, Debug)]
pub struct EndpointRefresh {
    /// Домен (или литерал) хоста эндпоинта WG-сервера.
    pub host: String,
    /// Порт эндпоинта.
    pub port: u16,
    /// Интервал пере-резолва (`refresh-server-ip-interval`, секунды).
    pub interval: Duration,
}

/// Опции ноги (явные; конфиг-проводка полей ноды — 12-17-iv).
#[derive(Clone, Debug)]
pub struct WgLegOptions {
    /// Локальный (виртуальный) IPv4-адрес ноги.
    pub local_ipv4: Ipv4Addr,
    /// Объявление allowed-ips ноги (паритет mihomo: одиночный пир —
    /// `0.0.0.0/0` + `::/0`; `peers[]`-allowed-ips на пир обязателен
    /// — конфиг-проводка полей ноды 12-17-iv). Deklaration среза
    /// 12-17-ii: объявление + статус-поверхность; форсирование
    /// назначения по списку — рантайм-проводка (12-17-iv, паритет
    /// L3-сигнала mihomo `IsL3Protocol`).
    pub allowed_ips: Vec<IpCidr>,
    /// Профиль терминации TCP (MTU/MSS/окна/keepalive — дом-дефолты
    /// `TcpTerminationProfile`; MTU ноги = якорь WG-профиля 1420).
    pub profile: TcpTerminationProfile,
    /// План пере-резолва эндпоинта (12-47A P7-A3 — паритет mihomo
    /// `updateServerAddr`); `None` — эндпоинт неизменен (дефолт:
    /// `refresh-server-ip-interval` отсутствует/0; каскад
    /// `dialer-proxy` — граница владения, докем [`EndpointRefresh`]).
    pub endpoint_refresh: Option<EndpointRefresh>,
}

impl Default for WgLegOptions {
    fn default() -> Self {
        Self {
            local_ipv4: WG_LEG_DEFAULT_LOCAL_IPV4,
            // Паритет mihomo: дефолт одиночного пира — весь IPv4+IPv6.
            allowed_ips: vec![
                IpCidr::V4(Ipv4Cidr {
                    addr: Ipv4Addr::UNSPECIFIED,
                    bits: 0,
                }),
                IpCidr::V6(Ipv6Cidr {
                    addr: Ipv6Addr::UNSPECIFIED,
                    bits: 0,
                }),
            ],
            profile: TcpTerminationProfile {
                mtu: WG_TUNNEL_DEFAULT_MTU,
                ..TcpTerminationProfile::default()
            },
            // 12-47A P7-A3: дефолт — эндпоинт неизменен (план ставит
            // конфиг-проводка `WgNodeTemplate::leg_options`).
            endpoint_refresh: None,
        }
    }
}

// ===================== статус-снимок =====================

/// Снимок состояния ноги для статус-поверхности (`wg.status` —
/// 12-17-iii): БЕЗ секретов (ключей) — только адресация/объявление/
/// счётчики (редация структурна, WG-SEC-1/TD-7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgLegSnapshot {
    /// Локальный (виртуальный) IPv4-адрес ноги.
    pub local_ipv4: Ipv4Addr,
    /// Объявление allowed-ips (см. [`WgLegOptions::allowed_ips`]).
    pub allowed_ips: Vec<IpCidr>,
    /// Счётчики ноги.
    pub stats: WgLegStats,
}

// ===================== драйвер (поток) =====================

/// Поток-драйвер ноги: команды → ядро; приём сессии; тик-сетка;
/// сервис таймеров сессии (реkey/keepalive — `WireGuardSession::
/// service`).
fn leg_driver(mut core: WgLegCore, mut cmd_rx: Receiver<LegCmd>) {
    // Таймаут приёма сессии — часть инициализации драйвера: отказ =
    // драйвер не стартует (честный закрытие всех потоков).
    if core
        .session
        .set_recv_timeout(Some(Duration::from_millis(RECV_POLL_MS)))
        .is_err()
    {
        core.stats.session_errors += 1;
        core.fail_all();
        return;
    }
    // 12-47A P7-A3: интервал пере-резолва эндпоинта (если план
    // поставлен конфиг-проводкой): тик на лупе драйвера;
    // блокирующий резолв легален — драйвер выделенный std-поток.
    let refresh_interval = core
        .opts
        .endpoint_refresh
        .as_ref()
        .map(|plan| plan.interval);
    let mut next_refresh = refresh_interval.map(|interval| Instant::now() + interval);
    // Poll-луп: команды draining + приём сессии + тик-сетка.
    // Токio-каналы без рантайма: try_recv/try_send легальны вне
    // async-контекста (дом-дисциплина: драйвер — std::thread).
    loop {
        let mut stop = false;
        while !stop {
            match cmd_rx.try_recv() {
                Ok(cmd) => stop = dispatch(&mut core, cmd),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    stop = true;
                    break;
                }
            }
        }
        if stop || core.session_errors_seen() {
            break;
        }
        core.pump_session();
        core.tick();
        core.session.service(Instant::now());
        if let Some(at) = next_refresh
            && Instant::now() >= at
        {
            core.refresh_endpoint();
            next_refresh = refresh_interval.map(|interval| Instant::now() + interval);
        }
    }
    core.fail_all();
}

impl WgLegCore {
    /// Видел ли ядро ошибку сессии (драйвер-луп завершается).
    fn session_errors_seen(&self) -> bool {
        self.stats.session_errors > 0
    }

    /// Пере-резолв эндпоинта по интервалу (12-47A P7-A3 — паритет
    /// mihomo `updateServerAddr` @ `wireguard.go:609-626`): адрес
    /// сменился → `WireGuardSession::set_endpoint` (своп транспорта +
    /// сброс хвостового окна); не сменился → no-op
    /// (`wireguard.go:768-770`); ошибка → предупреждение + старый
    /// эндпоинт (ретрай — следующий интервал, `wireguard.go:613-621`).
    ///
    /// Блокирующий резолв легален: вызывающий контекст — выделенный
    /// std-поток драйвера (дом-граница `block_on`, решение 7).
    fn refresh_endpoint(&mut self) {
        let Some(plan) = self.opts.endpoint_refresh.clone() else {
            return;
        };
        let addr = match resolve_refresh_target(&plan, self.node_resolver.as_deref()) {
            Ok(addr) => addr,
            Err(err) => {
                // Провал ре-резолва → warn + старый эндпоинт
                // (паритет wireguard.go:613-621: log.Warnln + retry).
                self.stats.endpoint_refresh_errors += 1;
                eprintln!(
                    "aeris-core: wg leg endpoint refresh failed: kind={:?}",
                    err.kind()
                );
                return;
            }
        };
        if addr.ip() == self.session.peer_ip() {
            // Адрес не сменился — no-op (паритет wireguard.go:768-770).
            return;
        }
        match self.session.set_endpoint(addr) {
            Ok(()) => {
                self.stats.endpoint_swaps += 1;
                eprintln!("aeris-core: wg leg endpoint re-pointed (transport swapped)");
            }
            Err(err) => {
                self.stats.endpoint_refresh_errors += 1;
                eprintln!(
                    "aeris-core: wg leg endpoint swap failed: kind={:?}",
                    err.kind()
                );
            }
        }
    }
}

/// Цель пере-резолва эндпоинта (12-47A P7-A3; D-73 срез 2б —
/// унифицированный порядок): литерал → нодный резолвер (M-15б-2a —
/// паритет `ProxyServerHostResolver` @ executor.go:290-294) →
/// системный std-путь с IPv4-приоритетом (нога IPv4 — прецедент
/// `carrier_dialer::resolve_peer_ip`). Ветка прямого remote-dns
/// резолва (BootstrapResolver НАПРЯМУМ мимо туннеля) УДАЛЕНА — иная
/// интерпретация паритета отвергнута (D-73 п.1); гейт
/// `remote-dns-resolve` консумируется DNS-привязкой WG-ноги
/// (`wg_dns_binding`, срез 2в) — на пере-резолв эндпоинта НЕ влияет.
/// Блокирующий std IO — легален только на потоке-драйвере
/// (выделенный std::thread).
fn resolve_refresh_target(
    plan: &EndpointRefresh,
    node_resolver: Option<&dyn NodeResolver>,
) -> io::Result<SocketAddr> {
    if let Ok(ip) = plan.host.parse::<IpAddr>() {
        // Литерал — short-circuit (прецедент bootstrap/resolve_peer_ip).
        return Ok(SocketAddr::new(ip, plan.port));
    }
    // M-15б-2a: нодный резолвер (шов поставлен — DNS включён);
    // `None` — системный путь (форма прежняя).
    if let Some(resolver) = node_resolver {
        return resolver.resolve_node_addr(&plan.host, plan.port);
    }
    let addrs: Vec<SocketAddr> = (plan.host.as_str(), plan.port).to_socket_addrs()?.collect();
    addrs
        .iter()
        .find(|addr| addr.is_ipv4())
        .copied()
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "wg leg: endpoint host resolved to nothing",
            )
        })
}

/// Диспетч одной команды; `true` — драйвер завершается.
fn dispatch(core: &mut WgLegCore, cmd: LegCmd) -> bool {
    match cmd {
        LegCmd::TcpOpen {
            id,
            local_port,
            dst_ip,
            dst_port,
            ack,
        } => {
            let res = core.open_tcp(id, local_port, dst_ip, dst_port);
            let _ = ack.send(res);
            false
        }
        LegCmd::TcpWrite { id, data } => {
            let _ = core.write_tcp(id, &data);
            false
        }
        LegCmd::TcpClose { id } => {
            core.close_tcp(id);
            false
        }
        LegCmd::UdpOpen {
            id,
            local_port,
            dst_ip,
            dst_port,
            ack,
        } => {
            let res = core.open_udp(id, local_port, dst_ip, dst_port);
            let _ = ack.send(res);
            false
        }
        LegCmd::UdpWrite { id, data } => {
            let _ = core.write_udp(id, &data);
            false
        }
        LegCmd::UdpClose { id } => {
            core.close_udp(id);
            false
        }
        LegCmd::Snapshot { ack } => {
            let _ = ack.send(core.snapshot());
            false
        }
        LegCmd::Shutdown => true,
    }
}

// ===================== хендлы =====================

/// TCP-сессия ноги (продукт `dial_tcp`): тонкий хендл — команды
/// вверх, payload'ы вниз (семантика — докем модуля).
pub struct WgTcpLeg {
    cmd_tx: Sender<LegCmd>,
    down: Receiver<Vec<u8>>,
    id: u64,
}

impl TcpProxySession for WgTcpLeg {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self.cmd_tx.try_send(LegCmd::TcpWrite {
            id: self.id,
            data: buf.to_vec(),
        }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "wg leg: write queue full",
            )),
            Err(TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wg leg: driver is gone",
            )),
        }
    }

    fn read_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.down.try_recv() {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    // Хвост сверх буфера пайплайна — честный счётчик
                    // невозможен здесь (хендл без статистики); нога
                    // закрывается: буфер пайплайна не может терять
                    // байты потока молча (AGENTS §2).
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "wg leg: response exceeds the pipeline buffer",
                    ));
                }
                Ok(n)
            }
            Err(TryRecvError::Empty) => Ok(0),
            Err(TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "wg leg: tcp flow closed",
            )),
        }
    }
}

impl Drop for WgTcpLeg {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(LegCmd::TcpClose { id: self.id });
    }
}

/// UDP-путь ноги (продукт `dial_udp`).
pub struct WgUdpLeg {
    cmd_tx: Sender<LegCmd>,
    down: Receiver<Vec<u8>>,
    id: u64,
}

impl UdpProxySession for WgUdpLeg {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        match self.cmd_tx.try_send(LegCmd::UdpWrite {
            id: self.id,
            data: buf.to_vec(),
        }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "wg leg: write queue full",
            )),
            Err(TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wg leg: driver is gone",
            )),
        }
    }

    fn recv_response(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.down.try_recv() {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Err(TryRecvError::Empty) => Ok(0),
            Err(TryRecvError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "wg leg: udp flow closed",
            )),
        }
    }
}

impl Drop for WgUdpLeg {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(LegCmd::UdpClose { id: self.id });
    }
}

// ===================== каскадный стрим ноги (12-40 C23c) =====================

/// Асинхронная поверхность TCP-потога WG-ноги как несущего каскада
/// `dialer-proxy` (срез 12-40 C23c — образ vless-носителя): команды
/// вверх (`LegCmd::TcpWrite`), payload'ы вниз (очередь `down`) — те
/// же каналы, что и у [`WgTcpLeg`], но асинхронная семантика
/// (`Pending`/бэкпрешинг вместо опросной модели пайплайна).
/// Конструктор — [`WgLeg::dial_tcp_carrier`] (парный `dial_tcp`;
/// Drop-семантика — та же: `TcpClose` потока).
pub struct WgLegCarrierStream {
    cmd_tx: Sender<LegCmd>,
    down: Receiver<Vec<u8>>,
    id: u64,
    /// Хвост сообщения сверх буфера приёма (частичный `poll_read`).
    carry: Vec<u8>,
    /// Незавершённая запись: `send()`-future (семантика
    /// [`BridgeCarrierStream`](crate::carrier_stream) — у
    /// `mpsc::Sender` нет `poll_send`, будущее `send()` не `Unpin`).
    send_fut:
        Option<std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send>>>,
}

impl WgLegCarrierStream {
    fn new(cmd_tx: Sender<LegCmd>, down: Receiver<Vec<u8>>, id: u64) -> Self {
        Self {
            cmd_tx,
            down,
            id,
            carry: Vec::new(),
            send_fut: None,
        }
    }
}

impl Drop for WgLegCarrierStream {
    fn drop(&mut self) {
        // Семантика WgTcpLeg::Drop: поток внутри туннеля закрывается.
        let _ = self.cmd_tx.try_send(LegCmd::TcpClose { id: self.id });
    }
}

impl AsyncRead for WgLegCarrierStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Хвост прошлого сообщения (частичный приём).
        if !this.carry.is_empty() {
            let n = this.carry.len().min(buf.remaining());
            buf.put_slice(&this.carry[..n]);
            this.carry.drain(..n);
            return std::task::Poll::Ready(Ok(()));
        }
        match this.down.poll_recv(cx) {
            std::task::Poll::Ready(Some(msg)) => {
                let n = msg.len().min(buf.remaining());
                buf.put_slice(&msg[..n]);
                if n < msg.len() {
                    this.carry.extend_from_slice(&msg[n..]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            // Драйвер ноги завершился (очередь drained): EOF.
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for WgLegCarrierStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Асинхронный бэкпрешинг (семантика BridgeCarrierStream):
        // у `mpsc::Sender` нет `poll_send`, будущее `send()` не
        // `Unpin` — храним его в поле и поллим повторно (тот же
        // waker; отменяемость: drop до завершения место НЕ занимает).
        let this = self.get_mut();
        if let Some(fut) = this.send_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(result) => {
                    this.send_fut = None;
                    std::task::Poll::Ready(result)
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            };
        }
        let len = buf.len();
        let data = buf.to_vec();
        let tx = this.cmd_tx.clone();
        let id = this.id;
        let mut fut = Box::pin(async move {
            tx.send(LegCmd::TcpWrite { id, data })
                .await
                .map(|_| len)
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "wg leg carrier: driver is gone",
                    )
                })
        });
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            // Полная очередь команд: храним будущее — пробуждение
            // придёт от дрейвящего драйвера.
            std::task::Poll::Pending => {
                this.send_fut = Some(fut);
                std::task::Poll::Pending
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Очередь атомарна по сообщениям (драйвер пишет поток целиком):
        // flush-фаза пуста.
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Write-сторона гасится: Drop стрима шлёт TcpClose (поток
        // внутри туннеля закрывается — семантика WgTcpLeg).
        // Отложенная запись отменяется (drop `send()`-future данные
        // не теряет — очередь не занята).
        let this = self.get_mut();
        this.send_fut = None;
        std::task::Poll::Ready(Ok(()))
    }
}

// ===================== нога (владелец) =====================

///WG-нога: сессия + поток-драйвер + ресурсы аллокации.
pub struct WgLeg {
    cmd_tx: Sender<LegCmd>,
    next_port: Arc<AtomicU32>,
    next_id: Arc<AtomicU64>,
    join: Option<JoinHandle<()>>,
}

impl WgLeg {
    /// Нога над готовой сессией (тесты/проводка с уже подключённой
    /// сессией): поток-драйвер спавнится здесь. `node_resolver` —
    /// шов нодного резолвера для пере-резолва эндпоинта (M-15б-2a);
    /// `None` — системный путь (DNS выключен).
    pub fn from_session(
        session: WireGuardSession,
        opts: WgLegOptions,
        node_resolver: Option<Arc<dyn NodeResolver>>,
    ) -> io::Result<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel(CMD_QUEUE_DEPTH);
        let mut core = WgLegCore::new(session, opts);
        core.node_resolver = node_resolver;
        let join = std::thread::Builder::new()
            .name("aeris-wg-leg".to_owned())
            .spawn(|| leg_driver(core, cmd_rx))
            .map_err(|err| io::Error::other(format!("wg leg spawn: {err}")))?;
        Ok(Self {
            cmd_tx,
            next_port: Arc::new(AtomicU32::new(LOCAL_PORT_BASE)),
            next_id: Arc::new(AtomicU64::new(1)),
            join: Some(join),
        })
    }

    /// Нога с резолвом эндпоинта (прод-проводка): резолв через
    /// `WireGuardSession::connect` (тот же DNS-путь, что и
    /// one-shot `handshake()`), затем [`Self::from_session`].
    ///
    /// # Panics
    ///
    /// `block_on` — легален только из НЕворкер-потока рантайма
    /// (дом-граница `tun_bridge` контракт решение 7: pамп-луп живёт
    /// на выделенном std::thread).
    pub fn connect(
        spec: &WireGuardNodeSpec,
        opts: WgLegOptions,
        handle: &tokio::runtime::Handle,
        node_resolver: Option<Arc<dyn NodeResolver>>,
    ) -> io::Result<Self> {
        // M-15б-2б: начальный резолв сессии — closure-шов (поверхность
        // aeris-connect) ИЗ ТОГО ЖЕ трейт-объекта (`resolve_node_addrs` —
        // полный список; выбор семейства — `resolve_endpoint`). `None` —
        // системный путь (DNS выключен). Пере-резолв — ниже, через трейт.
        let seam: Option<aeris_connect::NodeResolver> = node_resolver.clone().map(|r| {
            let seam: aeris_connect::NodeResolver =
                Arc::new(move |host: &str, port: u16| r.resolve_node_addrs(host, port));
            seam
        });
        let session = handle
            .block_on(WireGuardSession::connect(spec, seam.as_ref()))
            .map_err(session_error)?;
        Self::from_session(session, opts, node_resolver)
    }

    /// Следующий локальный порт (пул 49152..=65535, RFC 6335 —
    /// динамические порты; пул wrap'ится честно: виртуальный адрес
    /// belongs ноге, коллизии с чужим процессом невозможны).
    fn alloc_port(&self) -> io::Result<u16> {
        let candidate = self.next_port.fetch_add(1, Ordering::Relaxed);
        let port = LOCAL_PORT_BASE + candidate % LOCAL_PORT_SPAN;
        Ok(port as u16)
    }

    /// Dial: TCP-нога к IPv4-назначению.
    pub fn dial_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> io::Result<WgTcpLeg> {
        let (id, down) = self.open_tcp(dst_ip, dst_port)?;
        Ok(WgTcpLeg {
            cmd_tx: self.cmd_tx.clone(),
            down,
            id,
        })
    }

    /// Dial: TCP-поток ноги как КАСКАДНЫЙ стрим несущего `dialer-proxy`
    /// (срез 12-40 C23c — образ vless-носителя 12-17-ii-b: паритет
    /// mihomo `base.go:212-215` — нижний `net.Conn` из
    /// `proxydialer.NewByName`). Асинхронная поверхность —
    /// [`WgLegCarrierStream`] (команды/очереди те же, что у
    /// [`WgTcpLeg`]; Drop — `TcpClose` потока).
    pub fn dial_tcp_carrier(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> io::Result<WgLegCarrierStream> {
        let (id, down) = self.open_tcp(dst_ip, dst_port)?;
        Ok(WgLegCarrierStream::new(self.cmd_tx.clone(), down, id))
    }

    /// Открытие TCP-потога ноги (общая фаза `dial_tcp` /
    /// `dial_tcp_carrier`): id + нижняя очередь потока.
    fn open_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> io::Result<(u64, Receiver<Vec<u8>>)> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let local_port = self.alloc_port()?;
        // ack — std-канал: блокирующий recv на потоке пайплайна
        // легален (dial — синхронная операция); команда — try_send
        // (токio-канал вне рантайма: блокирующий send недоступен;
        // полная очередь = драйвер не дрейвит — честный отказ).
        let (ack_tx, ack_rx) = std_mpsc::channel();
        self.cmd_tx
            .try_send(LegCmd::TcpOpen {
                id,
                local_port,
                dst_ip: dst_ip.octets(),
                dst_port,
                ack: ack_tx,
            })
            .map_err(|_| WgLegError::DriverDead.into_io())?;
        let down = ack_rx
            .recv()
            .map_err(|_| WgLegError::DriverDead.into_io())??;
        Ok((id, down))
    }

    /// Dial: UDP-путь ноги к IPv4-назначению.
    pub fn dial_udp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> io::Result<WgUdpLeg> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let local_port = self.alloc_port()?;
        let (ack_tx, ack_rx) = std_mpsc::channel();
        self.cmd_tx
            .try_send(LegCmd::UdpOpen {
                id,
                local_port,
                dst_ip: dst_ip.octets(),
                dst_port,
                ack: ack_tx,
            })
            .map_err(|_| WgLegError::DriverDead.into_io())?;
        let down = ack_rx
            .recv()
            .map_err(|_| WgLegError::DriverDead.into_io())??;
        Ok(WgUdpLeg {
            cmd_tx: self.cmd_tx.clone(),
            down,
            id,
        })
    }

    /// Снимок состояния (для `wg.status` — 12-17-iii; БЕЗ секретов).
    pub fn snapshot(&self) -> io::Result<WgLegSnapshot> {
        let (ack_tx, ack_rx) = std_mpsc::channel();
        self.cmd_tx
            .try_send(LegCmd::Snapshot { ack: ack_tx })
            .map_err(|_| WgLegError::DriverDead.into_io())?;
        ack_rx.recv().map_err(|_| WgLegError::DriverDead.into_io())
    }

    /// Останов: команда + join (драйвер bounded — опрос 20 мс).
    pub fn shutdown(mut self) {
        let _ = self.cmd_tx.try_send(LegCmd::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for WgLeg {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(LegCmd::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

// ===================== диалер =====================

/// [`ProxyDialer`]-реализация WG-ног: имя прокси → нога (карта —
/// мультипуть 12-17-ii; 12-17-i: одна нога на имя).
pub struct WgProxyDialer {
    legs: HashMap<String, WgLeg>,
}

impl WgProxyDialer {
    /// Диалер над картой ног (владение — у диалера).
    pub fn new(legs: HashMap<String, WgLeg>) -> Self {
        Self { legs }
    }

    /// mutable-доступ к карте (композиция ног — 12-17-ii).
    pub fn legs_mut(&mut self) -> &mut HashMap<String, WgLeg> {
        &mut self.legs
    }
}

impl ProxyDialer for WgProxyDialer {
    type Tcp = WgTcpLeg;
    type Udp = WgUdpLeg;

    fn dial_tcp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<Self::Tcp> {
        let leg = self.legs.get(proxy).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("wg leg: unknown proxy '{proxy}'"),
            )
        })?;
        match target {
            ProxyDialTarget::Ip(IpAddr::V4(v4)) => leg.dial_tcp(*v4, dst_port),
            ProxyDialTarget::Ip(IpAddr::V6(_)) => Err(WgLegError::UnsupportedFamily.into_io()),
            // AUD-T2-01: WG-нога — IP-only (туннельная цель — адрес;
            // 12-17-i): привязанная WG-нога резолвит домен ДО диала
            // (D-73 срез 2в — `WgTargetResolver`) — доменная цель
            // сюда не должна достигать (честный отказ, тихой
            // подмены IP-формой НЕТ).
            ProxyDialTarget::Domain(name) => Err(io::Error::other(format!(
                "wg leg '{proxy}': the wg tunnel leg is IP-only; the domain target {name:?} requires the wg-bound resolution (D-73)"
            ))),
        }
    }

    fn dial_udp(
        &mut self,
        proxy: &str,
        target: &ProxyDialTarget,
        dst_port: u16,
    ) -> io::Result<Self::Udp> {
        let leg = self.legs.get(proxy).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("wg leg: unknown proxy '{proxy}'"),
            )
        })?;
        match target {
            ProxyDialTarget::Ip(IpAddr::V4(v4)) => leg.dial_udp(*v4, dst_port),
            ProxyDialTarget::Ip(IpAddr::V6(_)) => Err(WgLegError::UnsupportedFamily.into_io()),
            // AUD-T2-01: дисциплина `dial_tcp` (тот же IP-only гейт).
            ProxyDialTarget::Domain(name) => Err(io::Error::other(format!(
                "wg leg '{proxy}': the wg tunnel leg is IP-only; the domain target {name:?} requires the wg-bound resolution (D-73)"
            ))),
        }
    }
}

// ===================== тесты =====================

#[cfg(test)]
mod tests {
    use super::*;

    /// Тестовая пара ключей (паттерн loopback-теста aeris-wireguard).
    fn test_keys() -> (String, String) {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD;
        (enc.encode([0xAAu8; 32]), enc.encode([0xBBu8; 32]))
    }

    /// Тестовая нога-спека над лупбэк-эндпоинтом.
    fn test_spec() -> WireGuardNodeSpec {
        use aeris_wireguard::WireGuardProxyConfig;
        let (priv_a, pub_b) = test_keys();
        let config =
            WireGuardProxyConfig::new(&priv_a, &pub_b, "127.0.0.1", 1, &[], None, None, None)
                .expect("тестовая конфиг-форма");
        WireGuardNodeSpec {
            config,
            amnezia: Default::default(),
            dial: Default::default(),
            udp: false,
            remote_dns_resolve: false,
            dns: Vec::new(),
            refresh_server_ip_interval: None,
        }
    }

    /// Сессия над лупбэк-сокетом (эндпоинт — никуда; транспорт не
    /// проверяется ядром — только грамматика/движок/очереди).
    fn loopback_session() -> WireGuardSession {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("лупбэк-сокет");
        let peer = socket.local_addr().expect("локальный адрес");
        WireGuardSession::with_socket(&test_spec(), socket, peer).expect("тестовая сессия")
    }

    /// 12-47A P7-A3: дефолт — эндпоинт неизменен (план НЕ ставится;
    /// план конфиг-проводки — `WgNodeTemplate::leg_options`).
    #[test]
    fn default_options_carry_no_refresh_plan() {
        assert!(WgLegOptions::default().endpoint_refresh.is_none());
    }

    /// 12-47A P7-A3: план с литеральным эндпоинтом — пере-резолв
    /// short-circuit'ится (без сети): своп происходит, счётчик растёт;
    /// адрес не сменился — no-op (паритет `wireguard.go:768-770`).
    #[test]
    fn refresh_endpoint_swaps_on_literal_plan() {
        let mut core = WgLegCore::new(loopback_session(), WgLegOptions::default());
        core.opts.endpoint_refresh = Some(EndpointRefresh {
            host: "192.0.2.7".to_owned(),
            port: 51820,
            interval: Duration::from_secs(1800),
        });
        core.refresh_endpoint();
        assert_eq!(core.stats.endpoint_swaps, 1);
        assert_eq!(core.stats.endpoint_refresh_errors, 0);
        assert_eq!(
            core.session.peer_ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
        );
        // Повторный тик: адрес не сменился — no-op (счётчики не растут).
        core.refresh_endpoint();
        assert_eq!(core.stats.endpoint_swaps, 1);
        assert_eq!(core.stats.endpoint_refresh_errors, 0);
    }

    /// Инжектированный ISS (детерминизм, D-54).
    struct FixedIss(u32);
    impl IssSource for FixedIss {
        fn next_u32(&mut self) -> Result<u32, aeris_tun::IssError> {
            Ok(self.0)
        }
    }

    fn core_with_fixed_iss(iss: u32) -> WgLegCore {
        let opts = WgLegOptions::default();
        WgLegCore::with_iss(loopback_session(), opts, Box::new(FixedIss(iss)))
    }

    /// Открытие TCP-потока: SYN-кадр собран и ушёл в сессию (staging
    /// сессии сам инициирует хендшейк; сокет-пира можно не читать —
    /// ядро не ждёт транспорта).
    #[test]
    fn open_tcp_builds_the_syn_and_sends_it() {
        let mut core = core_with_fixed_iss(0x1122_3344);
        let mut rx = core
            .open_tcp(1, 50000, [93, 184, 216, 34], 443)
            .expect("открытие TCP-потока");
        assert_eq!(core.snapshot().stats.tcp_opened, 1);
        assert_eq!(core.snapshot().stats.tx_frames, 1, "ровно один SYN-кадр");
        // Поток жив: данных нет (Empty — «сейчас пусто», контракт 3).
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    /// SYN-ACK → ESTABLISHED: рукописный SYN-ACK (детерминированный
    /// ISS) доводит движок до установления; данные приложения уходят
    /// сегментом с корректной адресацией.
    #[test]
    fn synack_establishes_and_payload_leaves_as_a_frame() {
        let mut core = core_with_fixed_iss(0x1122_3344);
        let rx = core
            .open_tcp(1, 50000, [93, 184, 216, 34], 443)
            .expect("открытие");
        // Рукописный SYN-ACK: seq = серверный ISS, ack = наш ISS+1.
        let server_iss = 0x5566_7788u32;
        let synack = build_synack(server_iss, 0x1122_3344 + 1, 50000, [93, 184, 216, 34]);
        core.handle_frame(&synack);
        // Payload приложения: движок в ESTABLISHED — сегмент данных
        // (кадры: SYN + ACK на SYN-ACK + данные = 3 tx).
        core.write_tcp(1, b"hello wg leg").expect("запись");
        let stats = core.snapshot().stats;
        assert_eq!(stats.tx_frames, 3, "SYN + ACK + данные");
        assert_eq!(stats.dropped_malformed, 0);
        drop(rx);
    }

    /// Рукописный SYN-ACK-кадр (обратная адресация: src = сервер).
    fn build_synack(seq: u32, ack: u32, local_port: u16, remote: [u8; 4]) -> Vec<u8> {
        use aeris_rips::engine::OutSegment;
        use aeris_rips::tcp::Flags;
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4(remote),
            dst: TcpAddr::V4(WG_LEG_DEFAULT_LOCAL_IPV4.octets()),
            src_port: 443,
            dst_port: local_port,
            v6_wrap: None,
        };
        let seg = OutSegment {
            seq: Value::from_raw(seq),
            ack: Value::from_raw(ack),
            flags: Flags::SYN | Flags::ACK,
            window: 65535,
            payload: Vec::new(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        encode_reply_frame(&seg, &target).expect("кадр SYN-ACK")
    }

    /// Входящий payload доставляется в очередь соединения; чужой
    /// порт — счётчик unmatched, поток не трогается.
    #[test]
    fn inbound_payload_delivers_and_unmatched_counts() {
        let mut core = core_with_fixed_iss(0x1122_3344);
        let mut rx = core
            .open_tcp(1, 50000, [93, 184, 216, 34], 443)
            .expect("открытие");
        // Установим соединение (тот же рукописный SYN-ACK).
        let synack = build_synack(0x5566_7788, 0x1122_3344 + 1, 50000, [93, 184, 216, 34]);
        core.handle_frame(&synack);
        // Кадр данных от сервера: SYN сервера потребил один байт
        // последовательности — данные стартуют с server_iss+1.
        let data_frame = build_data_frame(b"answer", 0x5566_7789, 0x1122_3345, 50000);
        core.handle_frame(&data_frame);
        let mut buf = [0u8; 64];
        match rx.try_recv() {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                assert_eq!(&buf[..n], b"answer");
            }
            Err(err) => panic!("payload должен быть доставлен: {err:?}"),
        }
        assert_eq!(core.snapshot().stats.rx_tcp_payloads, 1);
        // Чужой порт — unmatched, без паники.
        let stray = build_data_frame(b"stray", 0x5566_7788, 1, 59999);
        core.handle_frame(&stray);
        assert_eq!(core.snapshot().stats.dropped_unmatched, 1);
    }

    /// Кадр данных от сервера (рукописный).
    fn build_data_frame(payload: &[u8], seq: u32, ack: u32, local_port: u16) -> Vec<u8> {
        use aeris_rips::engine::OutSegment;
        use aeris_rips::tcp::Flags;
        let target = ReplyTarget {
            family: TcpWireFamily::V4,
            src: TcpAddr::V4([93, 184, 216, 34]),
            dst: TcpAddr::V4(WG_LEG_DEFAULT_LOCAL_IPV4.octets()),
            src_port: 443,
            dst_port: local_port,
            v6_wrap: None,
        };
        let seg = OutSegment {
            seq: Value::from_raw(seq),
            ack: Value::from_raw(ack),
            flags: Flags::ACK,
            window: 65535,
            payload: payload.to_vec(),
            sack_blocks: Vec::new(),
            syn: None,
        };
        encode_reply_frame(&seg, &target).expect("кадр данных")
    }

    /// UDP: открытие + запись собирают кадр (счётчик tx) и
    /// демультиплекс доставки.
    #[test]
    fn udp_flow_roundtrip() {
        let mut core = core_with_fixed_iss(0);
        let mut rx = core
            .open_udp(7, 50100, [93, 184, 216, 34], 53)
            .expect("открытие UDP");
        core.write_udp(7, b"dns query").expect("запись UDP");
        assert_eq!(core.snapshot().stats.tx_frames, 1);
        // Входящая датаграмма: рукописный IP/UDP-кадр на локальный
        // порт потока.
        let frame = build_udp_frame(
            [93, 184, 216, 34],
            53,
            WG_LEG_DEFAULT_LOCAL_IPV4,
            50100,
            b"reply",
        );
        core.handle_frame(&frame);
        let mut buf = [0u8; 64];
        match rx.try_recv() {
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                assert_eq!(&buf[..n], b"reply");
            }
            Err(err) => panic!("датаграмма должна быть доставлена: {err:?}"),
        }
        assert_eq!(core.snapshot().stats.rx_udp_datagrams, 1);
    }

    /// Рукописный IP/UDP-кадр (входящее направление).
    fn build_udp_frame(
        src: [u8; 4],
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        use aeris_rips::{ipv4, udp};
        let total = 20 + 8 + payload.len();
        let mut frame = vec![0u8; total];
        ipv4::encode(
            &ipv4::EncodeFields {
                tos: 0,
                identification: 0,
                df: false,
                ttl: 64,
                protocol: udp::PROTOCOL_NUMBER,
                src,
                dst: dst.octets(),
            },
            8 + payload.len(),
            &mut frame,
        )
        .expect("IPv4-кадр");
        udp::encode(
            &udp::Fields {
                src_port,
                dst_port,
                length: (8 + payload.len()) as u16,
                checksum: 0,
            },
            &mut frame[20..],
        )
        .expect("UDP-заголовок");
        frame[28..28 + payload.len()].copy_from_slice(payload);
        frame
    }

    /// Кадр не на локальный адрес — счётчик, без паники.
    #[test]
    fn frame_to_a_foreign_address_counts() {
        let mut core = core_with_fixed_iss(0);
        let frame = build_udp_frame(
            [93, 184, 216, 34],
            53,
            Ipv4Addr::new(192, 168, 1, 5),
            50100,
            b"x",
        );
        core.handle_frame(&frame);
        assert_eq!(core.snapshot().stats.dropped_not_local, 1);
    }

    /// Битый кадр — счётчик malformed.
    #[test]
    fn malformed_frame_counts() {
        let mut core = core_with_fixed_iss(0);
        core.handle_frame(&[0x00, 0x01, 0x02]);
        assert_eq!(core.snapshot().stats.dropped_malformed, 1);
    }

    /// Дефолты опций: локальный адрес + MTU-якорь + allowed-ips
    /// (паритет mihomo: одиночный пир — `0.0.0.0/0` + `::/0`).
    #[test]
    fn options_defaults() {
        let opts = WgLegOptions::default();
        assert_eq!(opts.local_ipv4, WG_LEG_DEFAULT_LOCAL_IPV4);
        assert_eq!(opts.profile.mtu, WG_TUNNEL_DEFAULT_MTU);
        assert_eq!(
            opts.allowed_ips,
            vec![
                IpCidr::V4(Ipv4Cidr {
                    addr: Ipv4Addr::UNSPECIFIED,
                    bits: 0,
                }),
                IpCidr::V6(Ipv6Cidr {
                    addr: Ipv6Addr::UNSPECIFIED,
                    bits: 0,
                }),
            ],
            "дефолт allowed-ips — паритет mihomo (весь v4+v6)"
        );
    }

    /// Снимок ядра: адресация + объявление + счётчики (форма
    /// статус-поверхности `wg.status`; БЕЗ секретов).
    #[test]
    fn snapshot_shape_carries_declaration_and_counters() {
        let opts = WgLegOptions {
            allowed_ips: vec![IpCidr::V4(Ipv4Cidr {
                addr: Ipv4Addr::new(10, 9, 0, 0),
                bits: 24,
            })],
            ..WgLegOptions::default()
        };
        let mut core = WgLegCore::new(loopback_session(), opts);
        let _rx = core
            .open_udp(1, 50200, [93, 184, 216, 34], 53)
            .expect("открытие UDP");
        let snap = core.snapshot();
        assert_eq!(snap.local_ipv4, WG_LEG_DEFAULT_LOCAL_IPV4);
        assert_eq!(snap.allowed_ips.len(), 1);
        assert_eq!(snap.stats.udp_opened, 1);
    }

    /// M-15б-2a (срез 15); D-73 срез 2б (унифицированный порядок):
    /// пере-резолв эндпоинта — порядок ветвей литерал → НОДНЫЙ
    /// РЕЗОЛВЕР → система (паритет `ProxyServerHostResolver` @
    /// executor.go:290-294); ветка прямого remote-dns резолва
    /// УДАЛЕНА (иная интерпретация отвергнута — D-73 п.1).
    #[test]
    fn refresh_target_node_resolver_seam_ordering() {
        /// Фейковый шов нодного резолвера (детерминизм без сети).
        struct FakeNodeResolver(SocketAddr);

        impl crate::dns_runtime::NodeResolver for FakeNodeResolver {
            fn resolve_node_addr(&self, _host: &str, _port: u16) -> io::Result<SocketAddr> {
                Ok(self.0)
            }
        }

        let plan = EndpointRefresh {
            host: "wg-endpoint.example".to_owned(),
            port: 51820,
            interval: Duration::from_secs(30),
        };
        let fake = FakeNodeResolver(SocketAddr::from(([203, 0, 113, 9], 51820)));
        // Шов поставлен → адрес ИЗ ШВА (системный путь НЕ консумируется).
        let addr = resolve_refresh_target(&plan, Some(&fake)).expect("адрес шва");
        assert_eq!(addr, SocketAddr::from(([203, 0, 113, 9], 51820)));
        // Литерал — short-circuit ДО шва (порядок ветвей прежний).
        let literal = EndpointRefresh {
            host: "198.51.100.7".to_owned(),
            ..plan.clone()
        };
        let addr = resolve_refresh_target(&literal, Some(&fake)).expect("литерал");
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        // Шва нет (DNS выключен) + литерал — прежняя форма.
        let addr = resolve_refresh_target(&literal, None).expect("литерал без шва");
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    }

    /// Мультипуть (композиция 12-17-ii): N независимых ног в диалере
    /// — каждая со своей сессией и счётчиками; демультиплекс по
    /// имени прокси.
    #[test]
    fn multipath_dialer_routes_by_name_with_independent_counters() {
        let mut legs = HashMap::new();
        legs.insert(
            "wg-a".to_owned(),
            WgLeg::from_session(loopback_session(), WgLegOptions::default(), None).expect("нога A"),
        );
        let opts_b = WgLegOptions {
            local_ipv4: Ipv4Addr::new(10, 8, 0, 3),
            allowed_ips: vec![IpCidr::V4(Ipv4Cidr {
                addr: Ipv4Addr::new(172, 16, 0, 0),
                bits: 16,
            })],
            ..WgLegOptions::default()
        };
        legs.insert(
            "wg-b".to_owned(),
            WgLeg::from_session(loopback_session(), opts_b, None).expect("нога B"),
        );
        let mut dialer = WgProxyDialer::new(legs);

        // Нога A: TCP-dial; счётчики независимы.
        let mut tcp_a = dialer
            .dial_tcp(
                "wg-a",
                &ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                443,
            )
            .expect("dial A");
        tcp_a.write_payload(b"ping").expect("write A");
        // Нога B: UDP-dial; своё объявление allowed-ips.
        let mut udp_b = dialer
            .dial_udp(
                "wg-b",
                &ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))),
                53,
            )
            .expect("dial B");
        udp_b.send_payload(b"query").expect("send B");

        let snap_a = dialer.legs["wg-a"].snapshot().expect("снимок A");
        let snap_b = dialer.legs["wg-b"].snapshot().expect("снимок B");
        assert_eq!(snap_a.stats.tcp_opened, 1);
        assert_eq!(snap_a.stats.tx_frames, 1, "SYN ноги A");
        assert_eq!(snap_a.stats.udp_opened, 0, "счётчики независимы");
        assert_eq!(snap_b.stats.udp_opened, 1);
        assert_eq!(snap_b.stats.tx_frames, 1, "UDP-кадр ноги B");
        assert_eq!(snap_b.stats.tcp_opened, 0);
        assert_eq!(snap_b.local_ipv4, Ipv4Addr::new(10, 8, 0, 3));
        assert_eq!(
            snap_b.allowed_ips,
            vec![IpCidr::V4(Ipv4Cidr {
                addr: Ipv4Addr::new(172, 16, 0, 0),
                bits: 16,
            })]
        );

        // Неизвестное имя — честный отказ (не тихий).
        match dialer.dial_tcp(
            "wg-z",
            &ProxyDialTarget::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            80,
        ) {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::InvalidInput),
            Ok(_) => panic!("неизвестное имя прокси должно отклоняться"),
        }
        // IPv6-назначение — типизированный отказ границы среза.
        match dialer.dial_tcp(
            "wg-a",
            &ProxyDialTarget::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            80,
        ) {
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::InvalidInput),
            Ok(_) => panic!("IPv6-назначение должно отклоняться (граница 12-17-i)"),
        }
    }

    /// Маппинг ошибок в io::Error (виды, без значений).
    #[test]
    fn error_mapping_shapes() {
        assert_eq!(
            WgLegError::UnsupportedFamily.into_io().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            WgLegError::DriverDead.into_io().kind(),
            io::ErrorKind::NotConnected
        );
    }

    /// Хендл TCP: dead-драйвер → BrokenPipe/ConnectionReset.
    #[test]
    fn handles_fail_honestly_when_the_driver_is_gone() {
        // Драйвер не спавним (сессия требует токен) — проверяем
        // семантику хендлов на мёртвом канале напрямую.
        let (cmd_tx, cmd_rx) = mpsc::channel::<LegCmd>(4);
        let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(4);
        drop(cmd_rx);
        let mut leg = WgTcpLeg {
            cmd_tx,
            down: down_rx,
            id: 1,
        };
        let mut buf = [0u8; 16];
        assert_eq!(
            leg.write_payload(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(down_tx);
        assert_eq!(
            leg.read_response(&mut buf).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}
