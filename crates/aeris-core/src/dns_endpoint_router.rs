//! Срез 12-38b (D13, D-66 п.5): aeris-core — прод-реализация шва
//! [`EndpointRouter`](aeris_dns::EndpointRouter) для оркестратора
//! aeris-dns. DNS-эндпоинты с EFFECTIVE-целью маршрутизации
//! (`#Группа`-фрагмент или сенинал [`RESPECT_RULES_SENTINEL`])
//! диалются ЧЕРЕЗ прокси-группу/прокси/правила — паритет
//! `tunnel/dns_dialer.go` (`DNSDialer`):
//!
//! - **RULES** (эталон :57-69/:155-159): точное совпадение с сениналом;
//!   метаданные строки запроса (Host/DstIP/DstPort/Network — :36-53;
//!   UDP-нога и RULES-TCP обязаны ПРЕД-РЕЗОЛВИТЬ DstIP через
//!   bootstrap — :44-53/:58-65) → [`route_target`] (цепь правил →
//!   [`RouteOutcome`]).
//! - **Именованная цель** (эталон :71-78): известность-проверка
//!   «зарезервированные написания ∪ группы ∪ ноды» (аналог `Proxies()`
//!   lookup) → [`resolve_route_target`] (разворачивание группы/прокси).
//!   НЕизвестное имя — interface-ветка эталона (`dialer.WithInterface`,
//!   :76/:166): привязка сокета к именованному интерфейсу — ВНЕ среза
//!   12-38b (находка; честный отказ ниже — тишина недопустима,
//!   AGENTS §2/§3).
//! - **Ноги вида** (эталон :81-127): TCP-нога — стрим-сессия (виды
//!   Tcp/Dot/Doh/DohPlain — фрейминг/TLS-ядра aeris-dns НАД сессионном
//!   адаптере: поведение идентично прямым путям по построению);
//!   UDP-нога (Plain) — датаграмм-путь (эталон `SupportUDP`-гейт
//!   :113-115/:175-177 — сессионный диалер несёт UDP-ногу).
//! - **Итоги маршрутизации**: `Proxy(name)` — диал через прокси;
//!   `Direct` — прямой диал(system-стек, эталон :82-84/:109-110);
//!   `Reject`/`Zapret` — честный отказ (REJECT-адаптер эталона не
//!   диалится; ZAPRET — пакетная нога, DNS-over-ZAPRET вне среза).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **Interface-ветка** (имя ∉ известные — привязка по имени):
//!   отказ + находка следующего раунда (нужен name→index-резолв +
//!   бинд-машинерия `direct_leg` — вне бюджета среза).
//! - **DoQ через сессию**: отказ (QUIC требует реальный сокет;
//!   сессионная датаграмма — не QUIC-транспорт).
//! - **Таблица здоровья**: СОБСТВЕННАЯ (`MemberHealthTable::new()`) —
//!   выбор группы в роутере не видит живые проверки пайплайна;
//!   разделение — находка следующего раунда (решение владельца).
//! - **Polling-бюджет**: сессионные чтения НЕблокирующие (`Ok(0)` —
//!   пусто); стрим-адаптер поллит с дедлайном (бюджет диалога —
//!   [`ROUTED_DNS_IO_TIMEOUT`], прецедент aeris-dns `IO_TIMEOUT` 8с;
//!   сон 200мкС между поллами — CPU-жёсткий спин недопустим);
//!   датаграмм-транспорт поллит приёмOwn-лупом с тем же бюджетом.
//! - **Владение**: роутеру — СОБСТВЕННЫЙ экземпляр диалера
//!   (прецедент слота `DnsRelaySlot`; мутабельный диалер пайплайна НЕ
//!   шарится). Слот стартует «не взведён» (fail-closed): проводка
//!   `tun_direction` взводит его в шаге (5) `run_session` (диалер +
//!   имена нод + снимок поверхности) и ставит хот-своп-хук
//!   ([`Pipeline::consume_runtime_seams`](crate::tun_pipeline::
//!   Pipeline::consume_runtime_seams) — одна пара chain+groups с
//!   пайплайном).
//! - `block_on` внутри диалера легален: DNS-запросы исполняются в
//!   PUMP-потоке (выделенный std::thread — решение 7 дом-границ).

use std::cell::Cell;
use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aeris_dns::{
    BootstrapResolver, DEFAULT_DOH_PATH, DnsTransport, DnsTransportError, EndpointKind,
    EndpointRouter, RESPECT_RULES_SENTINEL, ResolverEndpoint, TlsConfigProvider, doh_plain_query,
    doh_query, dot_query, tcp_query,
};
use aeris_routing::{GroupSet, MemberHealthTable, Metadata, Network, RuleChain};

use crate::carrier_dialer::{CarrierDialer, CarrierTcpSession, CarrierUdpSession};
use crate::direct_leg::{
    DirectDialer, SystemDirectDialer, SystemDirectTcpSession, SystemDirectUdpSession,
};
use crate::tun_pipeline::{
    ProxyDialTarget, ProxyDialer, RouteOutcome, TcpProxySession, UdpProxySession,
    is_reserved_spelling, resolve_route_target, route_target,
};

/// The response-read budget of ONE routed DNS query over a session
/// (прецедент aeris-dns `IO_TIMEOUT` 8с): сессионные чтения
/// НЕблокирующие (`Ok(0)` — пусто), поллинг конечен этим бюджетом.
pub const ROUTED_DNS_IO_TIMEOUT: Duration = Duration::from_secs(8);

/// Пауза между поллами пустого сессионного чтения (CPU-жёсткий спин
/// недопустим; DNS-ответ приходит за единицы миллисекунд — 200мкС
/// достаточно отзывчиво).
const POLL_SLEEP: Duration = Duration::from_micros(200);

// ---------------------------------------------------------------------------
// сессионные мосты (единый поллинг-контракт носителей)
// ---------------------------------------------------------------------------

/// Поллинг-контракт стрим-сессии (прокси ИЛИ прямой путь): запись
/// пэйлоада + чтение «сейчас доступных» байтов (`Ok(0)` — пусто,
/// `Err` — путь закрыт). Мосты:
/// [`crate::tun_pipeline::TcpProxySession`] /
/// [`crate::direct_leg::DirectTcpSession`] (формы идентичны —
/// C.7d4b решение 3).
pub trait PollSession {
    /// Записать пэйлоад к удалённой стороне.
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Прочитать доступные байты ответа (`Ok(0)` — пусто).
    fn read_pending(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

impl PollSession for CarrierTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as TcpProxySession>::write_payload(self, buf)
    }
    fn read_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as TcpProxySession>::read_response(self, buf)
    }
}

impl PollSession for SystemDirectTcpSession {
    fn write_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as crate::direct_leg::DirectTcpSession>::write_payload(self, buf)
    }
    fn read_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as crate::direct_leg::DirectTcpSession>::read_response(self, buf)
    }
}

/// Поллинг-контракт датаграмм-пути (прокси ИЛИ прямой): отправка
/// датаграммы + приём (`Ok(0)` — пусто, `Err` — путь закрыт).
pub trait PollDatagram {
    /// Отправить одну датаграмму к удалённой стороне.
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Прочитать одну датуграмму-ответ (`Ok(0)` — пусто).
    fn recv_pending(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

impl PollDatagram for CarrierUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as UdpProxySession>::send_payload(self, buf)
    }
    fn recv_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as UdpProxySession>::recv_response(self, buf)
    }
}

impl PollDatagram for SystemDirectUdpSession {
    fn send_payload(&mut self, buf: &[u8]) -> io::Result<()> {
        <Self as crate::direct_leg::DirectUdpSession>::send_payload(self, buf)
    }
    fn recv_pending(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <Self as crate::direct_leg::DirectUdpSession>::recv_response(self, buf)
    }
}

// ---------------------------------------------------------------------------
// шов диалера (инъекция тестов — D-54 дисциплина)
// ---------------------------------------------------------------------------

/// Стрим-продукт роутера: `Read + Write` над сессионным адаптером
/// (генерические ядра aeris-dns — `tcp_query`/`dot_query`/`doh_query`/
/// `doh_plain_query` — потребляют ЛЮБОЙ `Read + Write`).
pub trait RoutedStream: Read + Write + Send {}

impl<T: Read + Write + Send> RoutedStream for T {}

/// Датаграмм-продукт роутера (UDP-нога вида Plain).
pub trait RoutedDatagram: Send {
    /// Отправить одну датаграмму (DNS-запрос).
    fn send(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Прочитать одну датуграмму-ответ (`Ok(0)` — пусто).
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

struct DatagramWrapper<D: PollDatagram>(D);

impl<D: PollDatagram + Send> RoutedDatagram for DatagramWrapper<D> {
    fn send(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.send_payload(buf)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv_pending(buf)
    }
}

/// Шов диалера роутера (прецедент [`ProxyDialer`](crate::tun_pipeline::
/// ProxyDialer) минус associated-типы — объект-форма для слота):
/// `proxy: None` — прямой диал (системный стек; эталон
/// `dialer.DialContext` при `proxyAdapter == nil`). Бюджет стрим-
/// диала — дедлайн сессионного адаптера (поллинг-дисциплина).
pub trait RoutedDialer: Send + Sync {
    /// Стрим-сессия к именованному прокси (или прямая — `None`);
    /// `budget` — дедлайн чтения ответа сессии.
    fn dial_stream(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        budget: Duration,
    ) -> io::Result<Box<dyn RoutedStream>>;
    /// Датаграмм-путь к именованному прокси (или прямой — `None`);
    /// поллинг приёма живёт в датаграмм-транспорте (свой бюджет).
    fn dial_datagram(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<Box<dyn RoutedDatagram>>;
}

// ---------------------------------------------------------------------------
// сессионный адаптер стрима (поллинг с дедлайном)
// ---------------------------------------------------------------------------

/// Стрим-адаптер над поллинг-сессией: `Read + Write` для генерических
/// ядер. Чтение — поллинг `read_pending` с дедлайном: `Ok(0)` — сон
/// [`POLL_SLEEP`]; `Err` — EOF-дисциплина (закрытие пути честно
/// всплывает: `read_exact` — `UnexpectedEof`, DoH-луп — частичный
/// разбор/отказ).
pub struct StreamAdapter<S: PollSession> {
    session: S,
    pending: VecDeque<u8>,
    closed: bool,
    deadline: Instant,
}

impl<S: PollSession> StreamAdapter<S> {
    /// Адаптер над сессией с дедлайном ответа.
    #[must_use]
    pub fn new(session: S, deadline: Instant) -> Self {
        Self {
            session,
            pending: VecDeque::new(),
            closed: false,
            deadline,
        }
    }
}

impl<S: PollSession> Read for StreamAdapter<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(byte) = self.pending.pop_front() {
                buf[0] = byte;
                return Ok(1);
            }
            if self.closed {
                return Ok(0);
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the routed dns stream response budget is exhausted",
                ));
            }
            let mut chunk = [0u8; 4096];
            match self.session.read_pending(&mut chunk) {
                Ok(0) => std::thread::sleep(POLL_SLEEP),
                Ok(n) => {
                    self.pending.extend(&chunk[..n]);
                }
                Err(_) => {
                    // Путь закрыт: EOF-дисциплина (см. док типа).
                    self.closed = true;
                    return Ok(0);
                }
            }
        }
    }
}

impl<S: PollSession> Write for StreamAdapter<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.session.write_payload(buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// AUD-T2-03 — предохранитель ре-входа роутерного диала (цикл bootstrap)
// ---------------------------------------------------------------------------

// Thread-флаг «ТЕКУЩИЙ поток исполняет прокси-диал роутера»
// (AUD-T2-03). Мьютекс несущего удерживается на ВЕСЬ диал —
// включая резолв имени ноды внутри node-connect (шов
// `NodeResolver`); если вложенный путь резолва достигнет роутера
// СНОВА на том же потоке, он ждёт ТОТ ЖЕ мьютекс — ДЕДЛОК
// (нарушена эталонная дисциплина bootstrap: CONFIGURATION §5
// «bootstrap не должен зациклиться», ARCHITECTURE §3 «избегать
// циклов DNS↔proxy bootstrap»). Прецедент формы —
// `carrier_dialer::LEG_VISITING`: честный отказ, скрытых
// фолбэков НЕТ (failover эндпоинтов оркестратора — легитимный
// путь вызывающей стороны, не фолбэк роутера).
thread_local! {
    /// Текущий поток исполняет прокси-диал роутера (`RoutedDialGuard`).
    static ROUTED_DIAL_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

/// RAII-рамка: флаг ставится на входе, снимается на выходе (успех
/// ИЛИ провал — включая раскрутку на панике). Второй вход того же
/// потока — честный отказ (рамка отказа флаг НЕ трогает —
/// дисциплина `LEG_VISITING`). Прямая ветвь роутера рамкой НЕ
/// покрыта: системный сокет не резолвит имён — вложенного пути к
/// роутеру у неё нет.
#[derive(Debug)]
struct RoutedDialGuard;

impl RoutedDialGuard {
    fn enter() -> io::Result<Self> {
        let entered = ROUTED_DIAL_ACTIVE.with(|cell| {
            if cell.get() {
                false
            } else {
                cell.set(true);
                true
            }
        });
        if entered {
            Ok(Self)
        } else {
            Err(io::Error::other(
                "routed dns dial re-entry: the nested resolution depends on the router itself on the same thread (bootstrap cycle guard — AUD-T2-03)",
            ))
        }
    }
}

impl Drop for RoutedDialGuard {
    fn drop(&mut self) {
        ROUTED_DIAL_ACTIVE.with(|cell| cell.set(false));
    }
}

// ---------------------------------------------------------------------------
// прод-диалер (собственный экземпляр — владение роутера)
// ---------------------------------------------------------------------------

/// Прод-диалер роутера: СОБСТВЕННЫЙ прокси-диалер (M-16а:
/// обобщён — `D = CarrierDialer` по умолчанию (прежняя прод-форма),
/// `D = CompositionDialer` — роутер SS+несущий; прокси-ноги:
/// vless + WG + SS-семейство) + [`SystemDirectDialer`] (прямая нога —
/// системный стек). Мутабельный диалер пайплайна НЕ шарится
/// (владение — документ модуля).
pub struct CarrierRoutedDialer<D = CarrierDialer> {
    carrier: Mutex<D>,
    direct: Mutex<SystemDirectDialer>,
}

impl<D> CarrierRoutedDialer<D> {
    /// Диалер над композитным прокси-диалером (прямая нога — своя).
    #[must_use]
    pub fn new(carrier: D) -> Self {
        Self {
            carrier: Mutex::new(carrier),
            direct: Mutex::new(SystemDirectDialer::new()),
        }
    }
}

impl<D> RoutedDialer for CarrierRoutedDialer<D>
where
    D: ProxyDialer + Send + Sync,
    D::Tcp: PollSession + Send + 'static,
    D::Udp: PollDatagram + Send + 'static,
{
    fn dial_stream(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
        budget: Duration,
    ) -> io::Result<Box<dyn RoutedStream>> {
        let deadline = Instant::now() + budget;
        match proxy {
            Some(name) => {
                // AUD-T2-03: предохранитель ре-входа — ДО мьютекса
                // несущего (вложенный диал того же потока — честный
                // отказ, а не дедлок на том же мьютексе).
                let _guard = RoutedDialGuard::enter()?;
                let mut carrier = self
                    .carrier
                    .lock()
                    .map_err(|_| io::Error::other("the router dialer lock is poisoned"))?;
                // AUD-T2-01: роутер диалит DNS-эндпоинты по АДРЕСУ
                // (литерал датаграммы/резолва — доменная форма здесь
                // не достигается: путь без metadata соединения).
                let session = carrier.dial_tcp(name, &ProxyDialTarget::Ip(dst_ip), dst_port)?;
                Ok(Box::new(StreamAdapter::new(session, deadline)))
            }
            None => {
                let mut direct = self
                    .direct
                    .lock()
                    .map_err(|_| io::Error::other("the router dialer lock is poisoned"))?;
                let session = direct.connect_tcp(dst_ip, dst_port)?;
                Ok(Box::new(StreamAdapter::new(session, deadline)))
            }
        }
    }

    fn dial_datagram(
        &self,
        proxy: Option<&str>,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> io::Result<Box<dyn RoutedDatagram>> {
        match proxy {
            Some(name) => {
                // AUD-T2-03: дисциплина `dial_stream` (предохранитель
                // ре-входа — ДО мьютекса несущего).
                let _guard = RoutedDialGuard::enter()?;
                let mut carrier = self
                    .carrier
                    .lock()
                    .map_err(|_| io::Error::other("the router dialer lock is poisoned"))?;
                // AUD-T2-01: дисциплина `dial_stream` (IP-литерал).
                let session = carrier.dial_udp(name, &ProxyDialTarget::Ip(dst_ip), dst_port)?;
                Ok(Box::new(DatagramWrapper(session)))
            }
            None => {
                let mut direct = self
                    .direct
                    .lock()
                    .map_err(|_| io::Error::other("the router dialer lock is poisoned"))?;
                let session = direct.connect_udp(dst_ip, dst_port)?;
                Ok(Box::new(DatagramWrapper(session)))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// сессионные транспорты (ядра aeris-dns НАД сессиями)
// ---------------------------------------------------------------------------

/// Вид стрим-уровня поверх сессии (фрейминг/_tls-ядро).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WireKind {
    Tcp,
    Dot,
    Doh,
    DohPlain,
}

/// Стрим-транспорт: диал при КАЖДОМ запросе (connect-per-query —
/// дисциплина оркестратора; сессия живёт ровно один запрос).
struct StreamTransport {
    dialer: Arc<dyn RoutedDialer>,
    proxy: Option<String>,
    dst_ip: IpAddr,
    dst_port: u16,
    wire_kind: WireKind,
    /// AUD-T2-07: явный URL-путь DoH-GET (виды Doh/DohPlain;
    /// `None` — дефолт [`DEFAULT_DOH_PATH`]). Прочие виды пути
    /// несут (URL-семантики нет).
    path: Option<String>,
    server_name: String,
    tls: TlsConfigProvider,
    budget: Duration,
}

impl StreamTransport {
    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, DnsTransportError> {
        (self.tls)().map_err(DnsTransportError::Tls)
    }
}

impl DnsTransport for StreamTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut stream = self
            .dialer
            .dial_stream(
                self.proxy.as_deref(),
                self.dst_ip,
                self.dst_port,
                self.budget,
            )
            .map_err(|error| DnsTransportError::Io(error.to_string()))?;
        match self.wire_kind {
            WireKind::Tcp => tcp_query(&mut stream, wire),
            WireKind::Dot => dot_query(&mut stream, &self.server_name, self.tls_config()?, wire),
            WireKind::Doh => doh_query(
                &mut stream,
                &self.server_name,
                self.tls_config()?,
                // AUD-T2-07: явный путь эндпоинта вместо жёсткого
                // дефолта (паритет doh.go:217-221 — GET-запрос
                // строится по URL эндпоинта).
                self.path.as_deref().unwrap_or(DEFAULT_DOH_PATH),
                wire,
            ),
            WireKind::DohPlain => doh_plain_query(
                &mut stream,
                &self.server_name,
                self.path.as_deref().unwrap_or(DEFAULT_DOH_PATH),
                wire,
            ),
        }
    }
    fn describe(&self) -> String {
        format!(
            "routed-session://{}/{}:{}",
            self.proxy.as_deref().unwrap_or("direct"),
            self.dst_ip,
            self.dst_port
        )
    }
}

/// Датаграмм-транспорт UDP-ноги (вид Plain): диал при каждом
/// запросе, поллинг приёма с собственным бюджетом.
struct DatagramTransport {
    dialer: Arc<dyn RoutedDialer>,
    proxy: Option<String>,
    dst_ip: IpAddr,
    dst_port: u16,
    budget: Duration,
}

impl DnsTransport for DatagramTransport {
    fn query(&self, wire: &[u8]) -> Result<Vec<u8>, DnsTransportError> {
        let mut datagram = self
            .dialer
            .dial_datagram(self.proxy.as_deref(), self.dst_ip, self.dst_port)
            .map_err(|error| DnsTransportError::Io(error.to_string()))?;
        datagram
            .send(wire)
            .map_err(|error| DnsTransportError::Io(error.to_string()))?;
        let deadline = Instant::now() + self.budget;
        let mut buf = [0u8; 4096];
        loop {
            if Instant::now() >= deadline {
                return Err(DnsTransportError::Timeout);
            }
            match datagram.recv(&mut buf) {
                Ok(0) => std::thread::sleep(POLL_SLEEP),
                Ok(n) => return Ok(buf[..n].to_vec()),
                Err(error) => return Err(DnsTransportError::Io(error.to_string())),
            }
        }
    }
    fn describe(&self) -> String {
        format!(
            "routed-session://{}/{}:{}",
            self.proxy.as_deref().unwrap_or("direct"),
            self.dst_ip,
            self.dst_port
        )
    }
}

// ---------------------------------------------------------------------------
// роутер
// ---------------------------------------------------------------------------

/// Поверхность маршрутизации роутера (снимок — хот-своп хук
/// заменяет пары chain+groups одной тик-проходкой с пайплайном).
struct Surface {
    chain: Option<RuleChain>,
    groups: Option<GroupSet>,
    health: MemberHealthTable,
}

/// Взведённая диал-поверхность (шаг (5) `run_session`).
struct Armed {
    dialer: Arc<dyn RoutedDialer>,
    node_names: HashSet<String>,
}

/// Прод-роутер DNS-эндпоинтов (D13 — паритет `DNSDialer`).
///
/// Жизненный цикл (проводка `tun_direction::run_session`):
/// `new` (шаг (3) — инъекция в резолвер; старт «не взведён» —
/// fail-closed) → `seed` + `arm` (шаг (5): снимок поверхности +
/// собственный диалер + имена нод) → `update` (хот-своп из
/// `Pipeline::consume_runtime_seams`).
pub struct DnsEndpointRouter {
    bootstrap: BootstrapResolver,
    tls: TlsConfigProvider,
    surface: Mutex<Surface>,
    armed: Mutex<Option<Armed>>,
    budget: Duration,
}

impl DnsEndpointRouter {
    /// Роутер над bootstrap-картой и TLS-провайдером (те же
    /// инъекции, что и резолвер — пред-резолв эндпоинт-хостов).
    #[must_use]
    pub fn new(bootstrap: BootstrapResolver, tls: TlsConfigProvider) -> Self {
        Self {
            bootstrap,
            tls,
            surface: Mutex::new(Surface {
                chain: None,
                groups: None,
                health: MemberHealthTable::new(),
            }),
            armed: Mutex::new(None),
            budget: ROUTED_DNS_IO_TIMEOUT,
        }
    }

    /// Тестовый бюджет ответа (продакшн — [`ROUTED_DNS_IO_TIMEOUT`]).
    #[must_use]
    pub fn with_io_budget(mut self, budget: Duration) -> Self {
        self.budget = budget;
        self
    }

    /// Снимок поверхности: initial-цепь/группы сессии (шаг (5) — ДО
    /// консюма [`WorkerSession::compose`](crate::worker_session::
    /// WorkerSession::compose)).
    pub fn seed(&self, chain: RuleChain, groups: GroupSet) {
        self.update(chain, groups);
    }

    /// Хот-своп поверхности (хук `dns_router_hook` пайплайна — одна
    /// пара chain+groups с [`Pipeline::swap_routing`](crate::tun_pipeline::
    /// Pipeline::swap_routing); горячее применение без разрыва).
    pub fn update(&self, chain: RuleChain, groups: GroupSet) {
        let mut surface = self.surface.lock().expect("the router surface lock");
        surface.chain = Some(chain);
        surface.groups = Some(groups);
    }

    /// Взведение диал-поверхности (шаг (5): собственный экземпляр
    /// диалера + имена нод для известность-проверки).
    pub fn arm(&self, dialer: Arc<dyn RoutedDialer>, node_names: HashSet<String>) {
        *self.armed.lock().expect("the router arm lock") = Some(Armed { dialer, node_names });
    }

    /// Пред-резолв DstIP эндпоинта (эталон dns_dialer.go:44-53/:58-65:
    /// UDP-нога и RULES обязаны резолвить ДО маршрутизации;
    /// именованная TCP-нога L3-прокси — тоже, эталон :87-96).
    fn resolve_dst_ip(&self, ep: &ResolverEndpoint) -> Result<IpAddr, String> {
        if let Ok(literal) = ep.host.parse::<IpAddr>() {
            return Ok(literal);
        }
        let port = default_port(&ep.kind);
        self.bootstrap
            .resolve(&ep.host, port)
            .map(|address| address.addr.ip())
            .map_err(|error| {
                format!(
                    "routed dns endpoint {:?}: bootstrap resolution failed: {error}",
                    ep.host
                )
            })
    }

    /// Маршрутное решение цели (RULES — цепь правил; именованная —
    /// разворачивание группы/прокси; неизвестная — interface-ветка —
    /// отказ + находка).
    fn route_decision(
        &self,
        target: &str,
        network: Network,
        dst_ip: IpAddr,
        dst_port: u16,
        host: &str,
    ) -> Result<RouteOutcome, String> {
        let mut surface = self
            .surface
            .lock()
            .map_err(|_| "the router surface lock is poisoned".to_owned())?;
        // Деструктуризация гарда: поля chain/groups/health — РАЗНЫЕ
        // заимствования одного объёма (через DerefMut гарда поля не
        // сплитятся — E0502).
        let Surface {
            chain,
            groups,
            health,
        } = &mut *surface;
        if target == RESPECT_RULES_SENTINEL {
            // Эталон :57-69 — ТОЧНОЕ совпадение с сениналом; DstIP
            // пред-резолвлен (resolve_dst_ip); метаданные — форма
            // эталона (:36-53).
            let chain = chain.as_ref().ok_or_else(|| {
                "the dns endpoint router surface is not seeded (chain — шаг (5) сессии)".to_owned()
            })?;
            let groups = groups
                .as_mut()
                .ok_or_else(|| "not seeded (groups)".to_owned())?;
            let mut md = Metadata::new()
                .with_network(network)
                .with_dst_ip(dst_ip)
                .with_dst_port(dst_port)
                .with_domain(host);
            Ok(route_target(chain, groups, health, now_ms(), &mut md))
        } else {
            // Известность-проверка (эталон :71-78 — `Proxies()`
            // lookup): зарезервированные написания ∪ группы ∪ ноды.
            let known = is_reserved_spelling(target)
                || groups
                    .as_ref()
                    .is_some_and(|groups| groups.get(target).is_some())
                || {
                    let armed = self
                        .armed
                        .lock()
                        .map_err(|_| "the router arm lock is poisoned".to_owned())?;
                    armed
                        .as_ref()
                        .is_some_and(|armed| armed.node_names.contains(target))
                };
            if !known {
                // Interface-ветка эталона (`dialer.WithInterface`,
                // :76/:166) — ВНЕ среза 12-38b (находка): честный
                // отказ вместо тихой привязки не к тому интерфейсу.
                return Err(format!(
                    "routed dns endpoint {host:?}: the interface branch (bind by name {target:?}) is outside the 12-38b slice — fail closed"
                ));
            }
            let groups = groups
                .as_mut()
                .ok_or_else(|| "not seeded (groups)".to_owned())?;
            Ok(resolve_route_target(groups, health, now_ms(), target))
        }
    }
}

impl EndpointRouter for DnsEndpointRouter {
    fn transport_for(
        &self,
        ep: &ResolverEndpoint,
        target: &str,
    ) -> Result<Arc<dyn DnsTransport>, String> {
        // (1) Сетевая нога вида.
        let network = match ep.kind {
            EndpointKind::Plain => Network::Udp,
            EndpointKind::Tcp | EndpointKind::Dot | EndpointKind::Doh | EndpointKind::DohPlain => {
                Network::Tcp
            }
            EndpointKind::Doq => {
                return Err(format!(
                    "routed dns endpoint {:?}: DoQ over a routed session requires a real QUIC socket — fail closed (вне среза 12-38b)",
                    ep.host
                ));
            }
            EndpointKind::System | EndpointKind::Dhcp(_) | EndpointKind::Rcode(_) => {
                return Err(format!(
                    "routed dns endpoint {:?}: a non-network kind reached the router seam — fail closed",
                    ep.host
                ));
            }
        };
        // (2) Пред-резолв DstIP (эталон :44-53/:58-65/:87-96).
        let dst_ip = self.resolve_dst_ip(ep)?;
        // AUD-T2-07 (паритет `hostWithDefaultPort(u.Host, …)`,
        // config.go:1230-1243): ЯВНЫЙ порт эндпоинта едет в диал
        // (`udp://192.0.2.1:8853#DIRECT` — порт 8853, НЕ 53);
        // дефолт — по виду.
        let dst_port = ep.port.unwrap_or_else(|| default_port(&ep.kind));
        // (3) Маршрутное решение.
        let outcome = self.route_decision(target, network, dst_ip, dst_port, &ep.host)?;
        // (4) Диал-план.
        let proxy = match outcome {
            RouteOutcome::Direct => None,
            RouteOutcome::Proxy(name) => Some(name),
            RouteOutcome::Reject => {
                return Err(format!(
                    "routed dns endpoint {:?}: the routing decision rejects it — fail closed",
                    ep.host
                ));
            }
            RouteOutcome::Zapret => {
                return Err(format!(
                    "routed dns endpoint {:?}: ZAPRET — a packet-plane outbound; DNS-over-ZAPRET is outside the 12-38b slice — fail closed",
                    ep.host
                ));
            }
        };
        // (5) Взведение диал-поверхности (fail-closed до шага (5)).
        let guard = self
            .armed
            .lock()
            .map_err(|_| "the router arm lock is poisoned".to_owned())?;
        let armed = guard.as_ref().ok_or_else(|| {
            "the dns endpoint router is not armed (dial surface — шаг (5) сессии)".to_owned()
        })?;
        let dialer = Arc::clone(&armed.dialer);
        drop(guard);
        // (6) Транспорт вида.
        match ep.kind {
            EndpointKind::Plain => Ok(Arc::new(DatagramTransport {
                dialer,
                proxy,
                dst_ip,
                dst_port,
                budget: self.budget,
            })),
            EndpointKind::Tcp => Ok(Arc::new(StreamTransport {
                dialer,
                proxy,
                dst_ip,
                dst_port,
                wire_kind: WireKind::Tcp,
                path: None, // TCP-фрейминг без URL-пути (AUD-T2-07).
                server_name: ep.host.clone(),
                tls: Arc::clone(&self.tls),
                budget: self.budget,
            })),
            EndpointKind::Dot => Ok(Arc::new(StreamTransport {
                dialer,
                proxy,
                dst_ip,
                dst_port,
                wire_kind: WireKind::Dot,
                path: None, // DoT — 2-байтный фрейминг, без пути.
                server_name: ep.host.clone(),
                tls: Arc::clone(&self.tls),
                budget: self.budget,
            })),
            EndpointKind::Doh => Ok(Arc::new(StreamTransport {
                dialer,
                proxy,
                dst_ip,
                dst_port,
                wire_kind: WireKind::Doh,
                // AUD-T2-07: явный путь эндпоинта (паритет
                // config.go:1244-1247).
                path: ep.path.clone(),
                server_name: ep.host.clone(),
                tls: Arc::clone(&self.tls),
                budget: self.budget,
            })),
            EndpointKind::DohPlain => Ok(Arc::new(StreamTransport {
                dialer,
                proxy,
                dst_ip,
                dst_port,
                wire_kind: WireKind::DohPlain,
                // AUD-T2-07: явный путь эндпоинта.
                path: ep.path.clone(),
                server_name: ep.host.clone(),
                tls: Arc::clone(&self.tls),
                budget: self.budget,
            })),
            // Недостижимо: гейт (1) отказал на Doq/System/Dhcp/Rcode.
            _ => Err(format!(
                "routed dns endpoint {:?}: the transport kind escaped the router gate — fail closed",
                ep.host
            )),
        }
    }
}

/// Дефолтный порт вида (эталонные дефолты `ResolverEndpoint.port`).
fn default_port(kind: &EndpointKind) -> u16 {
    match kind {
        EndpointKind::Plain | EndpointKind::Tcp => 53,
        EndpointKind::Doh => 443,
        EndpointKind::DohPlain => 80,
        EndpointKind::Dot | EndpointKind::Doq => 853,
        // Недостижимо: гейты роутера отказывают не-сетевым видам.
        _ => 53,
    }
}

/// Миллисекунды эпохи (контекст выбора группы — `SelectionContext`).
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ===== фейковый диалер (D-54 дисциплина) =====

    /// Запись диала роутера: (прокси, IP, порт).
    type DialRecord = (Option<String>, IpAddr, u16);

    /// Стрим-фейк: скриптованный ответ на чтение + лог записей.
    struct FakeStream {
        response: Vec<u8>,
        cursor: usize,
        log: Arc<Mutex<Vec<u8>>>,
        fail_reads: bool,
    }

    impl Read for FakeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail_reads {
                return Err(io::Error::other("the fake session closed"));
            }
            let n = (self.response.len() - self.cursor).min(buf.len());
            buf[..n].copy_from_slice(&self.response[self.cursor..self.cursor + n]);
            self.cursor += n;
            Ok(n)
        }
    }

    impl Write for FakeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.log.lock().expect("log").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Датаграмм-фейк: скриптованный ответ (пустой — «всегда пусто»).
    struct FakeDatagram {
        response: Vec<u8>,
        log: Arc<Mutex<Vec<u8>>>,
    }

    impl RoutedDatagram for FakeDatagram {
        fn send(&mut self, buf: &[u8]) -> io::Result<()> {
            self.log.lock().expect("log").extend_from_slice(buf);
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.response.len().min(buf.len());
            if n == 0 {
                return Ok(0);
            }
            buf[..n].copy_from_slice(&self.response[..n]);
            self.response = Vec::new();
            Ok(n)
        }
    }

    /// Фейковый диалер роутера: записи + скриптованные продукты.
    struct FakeRoutedDialer {
        calls: Mutex<Vec<DialRecord>>,
        stream_response: Mutex<Vec<u8>>,
        stream_log: Arc<Mutex<Vec<u8>>>,
        stream_fail_reads: AtomicUsize,
        datagram_response: Mutex<Vec<u8>>,
    }

    impl FakeRoutedDialer {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                stream_response: Mutex::new(Vec::new()),
                stream_log: Arc::new(Mutex::new(Vec::new())),
                stream_fail_reads: AtomicUsize::new(0),
                datagram_response: Mutex::new(Vec::new()),
            })
        }
    }

    impl RoutedDialer for FakeRoutedDialer {
        fn dial_stream(
            &self,
            proxy: Option<&str>,
            dst_ip: IpAddr,
            dst_port: u16,
            _budget: Duration,
        ) -> io::Result<Box<dyn RoutedStream>> {
            self.calls
                .lock()
                .expect("calls")
                .push((proxy.map(str::to_owned), dst_ip, dst_port));
            Ok(Box::new(FakeStream {
                response: self.stream_response.lock().expect("resp").clone(),
                cursor: 0,
                log: Arc::clone(&self.stream_log),
                fail_reads: self.stream_fail_reads.load(Ordering::Relaxed) == 1,
            }))
        }
        fn dial_datagram(
            &self,
            proxy: Option<&str>,
            dst_ip: IpAddr,
            dst_port: u16,
        ) -> io::Result<Box<dyn RoutedDatagram>> {
            self.calls
                .lock()
                .expect("calls")
                .push((proxy.map(str::to_owned), dst_ip, dst_port));
            Ok(Box::new(FakeDatagram {
                response: self.datagram_response.lock().expect("resp").clone(),
                log: Arc::new(Mutex::new(Vec::new())),
            }))
        }
    }

    // ===== AUD-T2-03 — предохранитель ре-входа (цикл bootstrap) =====

    /// Инертная сессия (форма для Bound-проверки `RoutedDialer`-импла —
    /// тесты ре-входа не консумируют сессию: диал отказывает РАНО).
    struct InertSession;

    impl PollSession for InertSession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_pending(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl PollDatagram for InertSession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_pending(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    // Associated-типы `ProxyDialer` (`Tcp`/`Udp`) обязаны
    // реализовывать `TcpProxySession`/`UdpProxySession` — инертная
    // сессия дублирует те же пустые формы.
    impl crate::tun_pipeline::TcpProxySession for InertSession {
        fn write_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl crate::tun_pipeline::UdpProxySession for InertSession {
        fn send_payload(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn recv_response(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    /// Несущий-фейк: `reenter` — диал пытается войти в рамку роутера
    /// СНОВА на том же потоке (эмуляция вложенного пути резолва:
    /// `dial_tcp` → шов `NodeResolver` имени ноды → оркестратор →
    /// `DnsEndpointRouter` → ТОТ ЖЕ `CarrierRoutedDialer`).
    struct ReentrantCarrier {
        reenter: bool,
    }

    impl ProxyDialer for ReentrantCarrier {
        type Tcp = InertSession;
        type Udp = InertSession;

        fn dial_tcp(
            &mut self,
            _proxy: &str,
            _target: &ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Tcp> {
            if self.reenter {
                // Вложенный вход — ЧЕСТНЫЙ отказ (не дедлок на том же
                // мьютексе несущего): дисциплина [`RoutedDialGuard`].
                let _nested = RoutedDialGuard::enter()?;
            }
            Ok(InertSession)
        }

        fn dial_udp(
            &mut self,
            _proxy: &str,
            _target: &ProxyDialTarget,
            _dst_port: u16,
        ) -> io::Result<Self::Udp> {
            if self.reenter {
                let _nested = RoutedDialGuard::enter()?;
            }
            Ok(InertSession)
        }
    }

    #[test]
    fn routed_dial_guard_rejects_same_thread_reentry() {
        // Примитив: второй вход того же потока — честный отказ; рамка
        // отказа флаг НЕ трогает (дисциплина `LEG_VISITING`) — после
        // снятия внешней рамки вход снова легитимен.
        let outer = RoutedDialGuard::enter().expect("первый вход легитимен");
        let err = RoutedDialGuard::enter().expect_err("ре-вход должен быть отклонён");
        assert!(
            err.to_string().contains("bootstrap cycle guard"),
            "форма отказа цикла: {err}"
        );
        drop(outer);
        let _again = RoutedDialGuard::enter().expect("вход после снятия рамки");
    }

    #[test]
    fn carrier_routed_proxy_dial_reentry_refuses_honestly() {
        // Трассировка, редуцированная до рамки: ВНЕШНИЙ `dial_stream`
        // ставит рамку; вложенный путь (диал имени ноды) пытается войти
        // СНОВА — ЧЕСТНЫЙ отказ вместо дедлока на том же мьютексе.
        let router = CarrierRoutedDialer::new(ReentrantCarrier { reenter: true });
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let err = match router.dial_stream(Some("p"), dst, 443, Duration::from_secs(1)) {
            Err(err) => err,
            Ok(_) => panic!("ре-вход должен отклоняться честно (не дедлок)"),
        };
        assert!(
            err.to_string().contains("bootstrap cycle guard"),
            "форма отказа цикла (TCP): {err}"
        );
        let err = match router.dial_datagram(Some("p"), dst, 53) {
            Err(err) => err,
            Ok(_) => panic!("ре-вход должен отклоняться честно (не дедлок)"),
        };
        assert!(
            err.to_string().contains("bootstrap cycle guard"),
            "форма отказа цикла (UDP): {err}"
        );
    }

    #[test]
    fn carrier_routed_guard_releases_between_dials() {
        // Последовательные диалы одного потока: RAII-рамка снимается на
        // выходе — второй диал легитимен (ложных срабатываний НЕТ).
        let router = CarrierRoutedDialer::new(ReentrantCarrier { reenter: false });
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        for _ in 0..2 {
            router
                .dial_stream(Some("p"), dst, 443, Duration::from_secs(1))
                .expect("диал после снятия прежней рамки");
        }
    }

    // ===== фикстуры =====

    fn endpoint(kind: EndpointKind, host: &str, target: &str) -> ResolverEndpoint {
        ResolverEndpoint {
            kind,
            host: host.to_owned(),
            port: None,
            path: None,
            group: Some(target.to_owned()),
            params: Default::default(),
        }
    }

    fn chain_of(rules: &[&str]) -> RuleChain {
        use aeris_routing::{ChainRule, RuleProviderSet, RuleSource};
        RuleChain::compile(
            &rules
                .iter()
                .map(|text| ChainRule::new((*text).to_owned(), RuleSource::User))
                .collect::<Vec<_>>(),
            &std::collections::BTreeMap::new(),
            &RuleProviderSet::new(),
        )
        .expect("compile")
    }

    fn tls_provider() -> TlsConfigProvider {
        Arc::new(|| Err("no tls in unit test".to_owned()))
    }

    /// Роутер с пустой bootstrap-картой (литеральные хосты — без
    /// резолва; доменные — честный отказ) и коротким тестовым
    /// бюджетом.
    fn router() -> DnsEndpointRouter {
        DnsEndpointRouter::new(BootstrapResolver::new(vec![]), tls_provider())
            .with_io_budget(Duration::from_millis(300))
    }

    const DST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 53));

    ///_Boxed-клон фейкового диалера (коэрсия unsizing — явный
    /// возврат: `Arc::clone` — дженерик, в аргументной позиции не
    /// коэрцируется).
    fn boxed(dialer: &Arc<FakeRoutedDialer>) -> Arc<dyn RoutedDialer> {
        let cloned: Arc<FakeRoutedDialer> = Arc::clone(dialer);
        cloned
    }

    fn seed_armed(router: &DnsEndpointRouter, nodes: &[&str]) {
        router.seed(
            chain_of(&["IP-CIDR,203.0.113.0/24,NodeA"]),
            GroupSet::default(),
        );
        router.arm(
            FakeRoutedDialer::new(),
            nodes.iter().map(|name| (*name).to_owned()).collect(),
        );
    }

    // ===== тесты =====

    #[test]
    fn unarmed_router_fails_closed() {
        // Слот стартует «не взведён» (шаг (5) — взведение):
        // маршрутизация БЕЗ поверхности/диалера — честный отказ.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", "DIRECT");
        let error = router
            .transport_for(&ep, "DIRECT")
            .err()
            .expect("unarmed — fail closed");
        assert!(
            error.contains("not armed") || error.contains("not seeded"),
            "{error}"
        );
        assert!(dialer.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn rules_sentinel_routes_through_the_chain() {
        // RULES (эталон :57-69): цепь → Proxy-цель → диал через
        // прокси-имя (запись фейкового диалера).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        router.seed(
            chain_of(&["IP-CIDR,203.0.113.0/24,NodeA"]),
            GroupSet::default(),
        );
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", RESPECT_RULES_SENTINEL);
        let transport = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .expect("rules routing");
        // Запрос проходит ЧЕРЕЗ сессию (датаграмма — UDP-нога).
        *dialer.datagram_response.lock().expect("resp") = b"ANSWER".to_vec();
        let raw = transport.query(b"QUERY").expect("query");
        assert_eq!(raw, b"ANSWER");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(
            calls.as_slice(),
            &[(Some("NodeA".to_owned()), DST, 53u16)][..]
        );
    }

    #[test]
    fn rules_reject_outcome_fails_closed() {
        // REJECT-решение цепи — отказ (эталон REJECT-адаптер не
        // диалится; тишина недопустима).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        router.seed(
            chain_of(&["IP-CIDR,203.0.113.0/24,REJECT"]),
            GroupSet::default(),
        );
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", RESPECT_RULES_SENTINEL);
        let error = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .err()
            .expect("reject — fail closed");
        assert!(error.contains("rejects"), "{error}");
    }

    #[test]
    fn rules_zapret_target_fails_closed() {
        // ZAPRET — пакетная нога; DNS-over-ZAPRET вне среза.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        router.seed(
            chain_of(&["IP-CIDR,203.0.113.0/24,ZAPRET"]),
            GroupSet::default(),
        );
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", RESPECT_RULES_SENTINEL);
        let error = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .err()
            .expect("zapret — fail closed");
        assert!(error.contains("ZAPRET"), "{error}");
    }

    #[test]
    fn named_node_dials_through_the_proxy() {
        // Именованная цель ∈ известные ноды → диал через прокси.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &["NodeA", "NodeB"]);
        // Поверхность — ДРУГОЙ фейк не нужна: именованная цель
        // минует цепь; диал-запись — у СВОЕГО диалера роутера.
        // (seed_armed взвёл свой фейк — перестрахуем явным arm.)
        router.arm(boxed(&dialer), HashSet::from(["NodeB".to_owned()]));
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", "NodeB");
        let transport = router.transport_for(&ep, "NodeB").expect("named node");
        *dialer.datagram_response.lock().expect("resp") = b"ANSWER".to_vec();
        transport.query(b"QUERY").expect("query");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(
            calls.as_slice(),
            &[(Some("NodeB".to_owned()), DST, 53u16)][..]
        );
    }

    #[test]
    fn named_reserved_direct_rides_the_direct_leg() {
        // DIRECT (зарезервированное написание) → прямой диал
        // (системный стек; прокси = None — запись фейка).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", "DIRECT");
        let transport = router.transport_for(&ep, "DIRECT").expect("direct");
        *dialer.datagram_response.lock().expect("resp") = b"ANSWER".to_vec();
        transport.query(b"QUERY").expect("query");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(calls.as_slice(), &[(None, DST, 53u16)][..]);
    }

    #[test]
    fn named_unknown_refuses_the_interface_branch() {
        // Имя ∉ известные — interface-ветка эталона ВНЕ среза:
        // честный отказ (не тихая привязка).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &["NodeA"]);
        router.arm(boxed(&dialer), HashSet::from(["NodeA".to_owned()]));
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", "Ethernet");
        let error = router
            .transport_for(&ep, "Ethernet")
            .err()
            .expect("interface branch — вне среза");
        assert!(error.contains("interface branch"), "{error}");
        assert!(dialer.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn reject_and_zapret_named_targets_fail_closed() {
        // Зарезервированные REJECT/ZAPRET как ИМЕНОВАННЫЕ цели —
        // отказ (тихий диал недопустим).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        for target in ["REJECT", "ZAPRET"] {
            let ep = endpoint(EndpointKind::Plain, "203.0.113.53", target);
            let error = router
                .transport_for(&ep, target)
                .err()
                .expect("built-in — fail closed");
            assert!(
                error.contains("rejects") || error.contains("ZAPRET"),
                "{target}: {error}"
            );
        }
    }

    #[test]
    fn doq_over_session_refuses_honestly() {
        // QUIC требует реальный сокет — честный отказ.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Doq, "203.0.113.53", "DIRECT");
        let error = router
            .transport_for(&ep, "DIRECT")
            .err()
            .expect("doq — отказ");
        assert!(error.contains("QUIC"), "{error}");
    }

    #[test]
    fn tcp_kind_rides_rfc7766_framing_over_the_session() {
        // TCP-нога: ядро RFC 7766 НАД сессионным адаптером —
        // запись = фреймированный запрос, чтение = раз-framed ответ.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Tcp, "203.0.113.53", "DIRECT");
        let transport = router.transport_for(&ep, "DIRECT").expect("tcp transport");
        // Скриптованный фреймированный ответ.
        let answer = b"ANSWER";
        let mut framed = vec![0u8; 2 + answer.len()];
        framed[..2].copy_from_slice(&(answer.len() as u16).to_be_bytes());
        framed[2..].copy_from_slice(answer);
        *dialer.stream_response.lock().expect("resp") = framed;
        let raw = transport.query(b"QUERY").expect("query");
        assert_eq!(raw, answer);
        // Запись — фрейм длина+пэйлоад.
        let log = dialer.stream_log.lock().expect("log");
        let mut expected = vec![0u8; 2 + 5];
        expected[..2].copy_from_slice(&5u16.to_be_bytes());
        expected[2..].copy_from_slice(b"QUERY");
        assert_eq!(log.as_slice(), expected.as_slice());
    }

    #[test]
    fn doh_plain_kind_rides_the_http_grammar_over_the_session() {
        // DoH-plain: GET-грамматика НАД сессией; тело ответа —
        // после \r\n\r\n, EOF закрывает чтение.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::DohPlain, "203.0.113.53", "DIRECT");
        let transport = router
            .transport_for(&ep, "DIRECT")
            .expect("doh-plain transport");
        let mut response =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".to_vec();
        response.extend_from_slice(b"DNSBODY");
        *dialer.stream_response.lock().expect("resp") = response;
        let raw = transport.query(b"wire").expect("query");
        assert_eq!(raw, b"DNSBODY");
        let log = dialer.stream_log.lock().expect("log");
        let text = String::from_utf8_lossy(&log);
        assert!(text.starts_with("GET /dns-query?dns="), "{text}");
    }

    #[test]
    fn explicit_endpoint_port_rides_the_routed_dial() {
        // AUD-T2-07 (аудиторская форма `udp://192.0.2.1:8853#DIRECT`):
        // явный порт едет в диал (паритет `hostWithDefaultPort`,
        // config.go:1230-1243), НЕ дефолт вида.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = ResolverEndpoint {
            kind: EndpointKind::Plain,
            host: "203.0.113.53".to_owned(),
            port: Some(8853),
            path: None,
            group: Some("DIRECT".to_owned()),
            params: Default::default(),
        };
        let transport = router.transport_for(&ep, "DIRECT").expect("direct");
        *dialer.datagram_response.lock().expect("resp") = b"ANSWER".to_vec();
        transport.query(b"QUERY").expect("query");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(calls.as_slice(), &[(None, DST, 8853u16)][..]);
    }

    #[test]
    fn doh_kind_rides_the_explicit_endpoint_path_and_port() {
        // AUD-T2-07 (аудиторская форма: `/one` и `/two` — РАЗНЫЕ
        // эндпоинты): явный путь едет в GET-запрос (паритет
        // doh.go:217-221), явный порт — в диал.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        response.extend_from_slice(b"DNSBODY");
        *dialer.stream_response.lock().expect("resp") = response;
        let mut ep = ResolverEndpoint {
            kind: EndpointKind::DohPlain,
            host: "203.0.113.53".to_owned(),
            port: Some(8443),
            path: Some("/one".to_owned()),
            group: Some("DIRECT".to_owned()),
            params: Default::default(),
        };
        let transport = router
            .transport_for(&ep, "DIRECT")
            .expect("doh-plain transport");
        let raw = transport.query(b"wire").expect("query");
        assert_eq!(raw, b"DNSBODY");
        let log = dialer.stream_log.lock().expect("log");
        let text = String::from_utf8_lossy(&log);
        assert!(text.starts_with("GET /one?dns="), "{text}");
        drop(log);
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(calls.as_slice(), &[(None, DST, 8443u16)][..]);
        drop(calls);
        // `/two` — ДРУГОЙ эндпоинт: свой GET-лог.
        ep.path = Some("/two".to_owned());
        let transport = router
            .transport_for(&ep, "DIRECT")
            .expect("doh-plain transport two");
        transport.query(b"wire").expect("query");
        let log = dialer.stream_log.lock().expect("log");
        let text = String::from_utf8_lossy(&log);
        assert!(text.contains("GET /two?dns="), "{text}");
    }

    #[test]
    fn dot_kind_fails_honestly_on_a_refusing_tls_provider() {
        // DoT: диал состоялся (запись есть), TLS-провайдер отказал —
        // честная Tls-ошибка запроса.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Dot, "203.0.113.53", "DIRECT");
        let transport = router.transport_for(&ep, "DIRECT").expect("dot transport");
        let error = transport.query(b"QUERY").expect_err("tls отказ");
        assert!(matches!(error, DnsTransportError::Tls(_)), "{error:?}");
        assert_eq!(dialer.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn datagram_budget_exhaustion_surfaces_timeout() {
        // Пустой сессионный приём → бюджет → DnsTransportError::Timeout.
        let dialer = FakeRoutedDialer::new();
        let router = router().with_io_budget(Duration::from_millis(50));
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", "DIRECT");
        let transport = router.transport_for(&ep, "DIRECT").expect("transport");
        let error = transport.query(b"QUERY").expect_err("бюджет — таймаут");
        assert!(matches!(error, DnsTransportError::Timeout), "{error:?}");
    }

    #[test]
    fn stream_session_close_surfaces_an_error() {
        // Закрытие сессии при чтении — честная ошибка (для
        // TCP-фрейминга тихий EOF с частичными данными недопустим).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        dialer.stream_fail_reads.store(1, Ordering::Relaxed);
        let ep = endpoint(EndpointKind::Tcp, "203.0.113.53", "DIRECT");
        let transport = router.transport_for(&ep, "DIRECT").expect("transport");
        assert!(transport.query(b"QUERY").is_err());
    }

    #[test]
    fn domain_host_without_bootstrap_fails_honestly() {
        // Доменный хост при пустой bootstrap-карте — честный отказ
        // пред-резолва (эталон :44-53/:58-65 — резолв ДО маршрута).
        let dialer = FakeRoutedDialer::new();
        let router = router();
        seed_armed(&router, &[]);
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "dns.example", "DIRECT");
        let error = router
            .transport_for(&ep, "DIRECT")
            .err()
            .expect("bootstrap отказ");
        assert!(error.contains("bootstrap"), "{error}");
    }

    #[test]
    fn hot_swap_updates_the_routing_surface() {
        // Хот-своп (хук пайплайна): новая цепь → новое решение.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        router.seed(
            chain_of(&["IP-CIDR,203.0.113.0/24,NodeA"]),
            GroupSet::default(),
        );
        router.arm(boxed(&dialer), HashSet::new());
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", RESPECT_RULES_SENTINEL);
        let first = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .expect("первая цепь");
        *dialer.datagram_response.lock().expect("resp") = b"ONE".to_vec();
        assert_eq!(first.query(b"Q").expect("q1"), b"ONE");
        // Свап: цель цепи — NodeB.
        router.update(
            chain_of(&["IP-CIDR,203.0.113.0/24,NodeB"]),
            GroupSet::default(),
        );
        let second = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .expect("вторая цепь");
        *dialer.datagram_response.lock().expect("resp") = b"TWO".to_vec();
        assert_eq!(second.query(b"Q").expect("q2"), b"TWO");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(
            calls.iter().map(|(p, ..)| p.clone()).collect::<Vec<_>>(),
            vec![Some("NodeA".to_owned()), Some("NodeB".to_owned())]
        );
    }

    #[test]
    fn udp_leg_metadata_carries_the_network_match() {
        // RULES + UDP-нога: метаданные несут Network::Udp — правило
        // NETWORK,UDP матчится (паритет формы эталона :44-53). TCP-
        // запрос к той же цепи — правило НЕ матчится → дефолт DIRECT.
        let dialer = FakeRoutedDialer::new();
        let router = router();
        router.seed(chain_of(&["NETWORK,UDP,NodeA"]), GroupSet::default());
        router.arm(boxed(&dialer), HashSet::new());
        // UDP-нога: правило матчится → Proxy(NodeA) → датаграмм-диал.
        let ep = endpoint(EndpointKind::Plain, "203.0.113.53", RESPECT_RULES_SENTINEL);
        *dialer.datagram_response.lock().expect("resp") = b"OK".to_vec();
        let udp_transport = router
            .transport_for(&ep, RESPECT_RULES_SENTINEL)
            .expect("udp — матч");
        assert_eq!(udp_transport.query(b"Q").expect("q"), b"OK");
        let calls = dialer.calls.lock().expect("calls");
        assert_eq!(
            calls.as_slice(),
            &[(Some("NodeA".to_owned()), DST, 53u16)][..]
        );
    }
}
