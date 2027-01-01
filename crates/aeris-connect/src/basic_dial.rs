//! C7 (срез 12-40c): нодный `BasicOption` — пять ключей диал-опций
//! (mihomo `adapter/outbound/base.go:193-207`), которые референсный
//! слабый декодер прокси принимает для КАЖДОГО исходящего типа
//! (`adapter/parser.go:11-27` — `WeaklyTypedInput: true`).
//!
//! # Матрица консумпции (решение C7, владелец 30.12)
//!
//! - `ip-version` — предпочтение семейства (`constant.DNSPrefer`,
//!   `dns.go:54-100`): консумируется фильтром адресов резолва
//!   ([`IpVersion::select`] → `resolve_server`) и резолвом WG-эндпоинта;
//! - `interface-name` — бинд исходящего интерфейса (`IP_UNICAST_IF`,
//!   паритет `component/dialer/bind_windows.go:15-37`): консумируется
//!   TCP-диал-сайтами через [`connect_node_stream`] и
//!   `aeris-transport::Transport::connect_tcp_bound`. QUIC/WG-UDP
//!   поверхности — документированный разрыв (решение C7);
//! - `tfo` — TCP Fast Open: ПАРСИНГ здесь, консумпция — ленивой
//!   early-data обёрткой (срез 12-40d): прямые REALITY-сайты получают
//!   [`NodeStream::Tfo`] (`aeris_transport::LazyTfoStream` — диал
//!   отложен до первого Write, байты записи едут early-данными
//!   ConnectEx — паритет mihomo `component/dialer/tfo.go`),
//!   транспортные сайты — `Transport::connect_tcp_tfo`. Гейт хоста
//!   `supports_tfo()` (Win<1607 — тихий no-op: инертный путь);
//!   гейт-решение C7 (ошибки пропагируют, `Fallback=false` паритет);
//! - `mptcp` — тихий no-op (решение C7 — ни механизма на Windows, ни
//!   предупреждения);
//! - `routing-mark` — консумируется честным предупреждением слоя
//!   композиции (решение C7 — FFI-механики в ядре нет).
//!
//! # Формы значений (паритет слабого декодера)
//!
//! Семантика типов точно по эталону (`common/structure/structure.go`):
//! нулл = НЕ задано для всех пяти ключей (`decode` пропускает nil —
//! `structure.go:54-59`, D-66 п.1); `tfo`/`mptcp` — bool | целое
//! (`decodeBool`: ≠0 → true; строка/флот — отказ); `interface-name` —
//! строка | целое (`decodeString` строки/интегеры; флот/бул — отказ);
//! `ip-version` — строка | целое через `DNSPrefer.UnmarshalText`
//! (`structure.go:607-627` → `dns.go:93-100`: неизвестное написание и
//! ЛЮБОЕ целое → DualStack молча; бул/карта/список — отказ);
//! `routing-mark` — только целое (D12-прецедент: домовой строгий гейт
//! строже слабого декодера — документированное расхождение).
//!
//! Гейт `aeris-config` отклоняет мусорные формы на загрузке; парсинг
//! здесь остаётся fail-closed для прямых вызывающих сторон (диспетчеры
//! читают прокси-JSON сами).
//!
//! # 12-43c (решения владельца 30.12/31.12)
//!
//! - **N1** — TCP keepalive: процесс-глобальная
//!   [`aeris_winsock::TcpKeepAlivePolicy`] применяется на инертном
//!   пути [`connect_node_stream`] (фасад `apply_tcp_keepalive`);
//!   привязанный/TFO-пути покрыты внутри `aeris_winsock::dial_bound`/
//!   `dial_tfo`;
//! - **N2** — `tcp-concurrent`: [`race_dial`] гонит ВСЕ адреса
//!   TCP-поверхности (первый успех побеждает, проигравшие
//!   абортируются); UDP/QUIC-сайты (tuic/hysteria2/WG/mkcp/UDP-bind) —
//!   СЕРИЙНО + документированный разрыв (шов dial/handshake —
//!   кандидат P-queue);
//! - **F** — верхнеуровневый `interface-name`-фолбэк:
//!   [`effective_interface_name`] (нодный ключ приоритетен; пустая
//!   строка = НЕ задан — паритет `!= ""`, `dialer.go:106/163`).

use serde_json::Value;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::ConnectError;

/// connect бюджет привязанного диала (эталонный `DefaultTCPTimeout` =
/// 5s — mihomo `constant/constant.go`; инертный путь остаётся без
/// прикладного таймаута как до среза — документированное расхождение
/// только для привязанной ветки).
const BOUND_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// AUD-T3A-04: бюджет ХЕНДШЕЙКА прокси (HTTP CONNECT / SOCKS5
/// CONNECT / SOCKS5 UDP ASSOCIATE). Эталон: mihomo
/// `tunnel/tunnel.go:581-584` — контекст `DefaultTCPTimeout` (5s,
/// `component/dialer/dialer.go:22`) охватывает ДИАЛ ЦЕЛИКОМ, ВМЕСТЕ
/// С ХЕНДШЕЙКОМ (`DialContext` → `NeedHandshake` → shakeHand внутри
/// того же ctx); `:473-475` — UDP-путь (ASSOCIATE) в том же
/// `DefaultUDPTimeout = DefaultTCPTimeout`. Прежняя форма: таймаут
/// только на привязанный TCP-диал (D-66 п.9) — подключившийся, но
/// НЕЗАВЕРШАЮЩИХ хендшейк прокси мог задержать синхронный насос TUN
/// (`block_on` без дедлайна на чтении ответа). Значение — тот же
/// паритет 5s (единый эталонный бюджет).
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Предпочтение IP-семейства (mihomo `constant.DNSPrefer` —
/// `dns.go:54-100`: dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpVersion {
    /// Обе семьи в порядке резолва (дефолт — `DualStack = 0`).
    #[default]
    DualStack,
    /// Только IPv4 (`WithOnlySingleStack(true)` → сеть `tcp4` —
    /// `dialer.go:43-51`: несопоставленное семейство не диалится).
    V4Only,
    /// Только IPv6 (`WithOnlySingleStack(false)` → `tcp6`).
    V6Only,
    /// IPv4 первично (`WithPreferIPv4` — гонка семейств с приоритетом;
    /// последовательный домовой цикл зеркалит это стабильной
    /// перестановкой: предпочитаемое семейство первым).
    V4Prefer,
    /// IPv6 первично (`WithPreferIPv6`).
    V6Prefer,
}

impl IpVersion {
    /// Слабый парсинг эталона: ЛЮБАЯ строка или ЛЮБОЕ целое проходят;
    /// строка приводится к нижнему регистру и сопоставляется с
    /// словатором; неизвестные написания И ЛЮБОЕ целое → DualStack
    /// (молчание эталона — промах `dnsPreferMap` сохраняет дефолт,
    /// `dns.go:93-100`). Бул/карта/список — отказ (у слабого
    /// `decodeString` нет кейса для них — гейт отклоняет те же формы).
    pub(crate) fn from_json(value: Option<&Value>) -> Result<Self, ConnectError> {
        match value {
            None | Some(Value::Null) => Ok(Self::DualStack),
            Some(Value::String(text)) => Ok(match text.to_ascii_lowercase().as_str() {
                "ipv4" => Self::V4Only,
                "ipv6" => Self::V6Only,
                "ipv4-prefer" => Self::V4Prefer,
                "ipv6-prefer" => Self::V6Prefer,
                // "dual" + неизвестные написания — молчание эталона.
                _ => Self::DualStack,
            }),
            // Целое проходит слабый строковый декод (строится в текст)
            // и никогда не совпадает со словатором — DualStack.
            Some(Value::Number(number))
                if number.as_i64().is_some() || number.as_u64().is_some() =>
            {
                Ok(Self::DualStack)
            }
            Some(_) => Err(ConnectError::InvalidField("ip-version")),
        }
    }

    /// Фильтр/перестановка семейств над адресами резолва (матрица
    /// паритета — док модуля). Пустой результат — ошибка резолва
    /// вызывающей стороны (форма эталона `ErrorNoIpAddress` —
    /// `dialer.go:226-227`).
    ///
    /// Граница: 4-in-6 форма (`::ffff:a.b.c.d`) едет по std-семейству
    /// V6 (резолв Windows-хоста её не порождает — документированная
    /// граница, не паритетная ветка).
    pub(crate) fn select(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        match self {
            Self::DualStack => addrs,
            Self::V4Only => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
            Self::V6Only => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
            Self::V4Prefer | Self::V6Prefer => {
                // Стабильный раздел (порядок резолва внутри семьи
                // сохраняется — эталонный racer держит порядок семьи).
                let preferred_v4 = matches!(self, Self::V4Prefer);
                let (first, second): (Vec<_>, Vec<_>) =
                    addrs.into_iter().partition(|a| a.is_ipv4() == preferred_v4);
                first.into_iter().chain(second).collect()
            }
        }
    }
}

/// Нодные диал-опции (консумпция `BasicOption` — матрица в доке
/// модуля). [`Default`] — инертный набор (ключи не заданы).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DialOptions {
    /// `ip-version` (фильтр семейств резолва).
    pub ip_version: IpVersion,
    /// `interface-name` (бинд `IP_UNICAST_IF`; `None` — не задан/пуст).
    pub interface_name: Option<String>,
    /// `tfo` (консумпция — срез 12-40d: ленивая early-data обёртка
    /// [`NodeStream::Tfo`] / `Transport::connect_tcp_tfo`).
    pub tfo: bool,
    /// `mptcp` (тихий no-op — решение C7).
    pub mptcp: bool,
    /// `routing-mark` (честное предупреждение композиции).
    pub routing_mark: i64,
}

impl DialOptions {
    /// Парсинг пяти ключей `BasicOption` из прокси-JSON (слабые формы
    /// эталона — док модуля). Fail-closed для прямых вызывающих
    /// сторон; гейт `aeris-config` отклоняет мусорные формы раньше.
    /// Принимает карту объекта прокси (все вызывающие стороны держат
    /// `value.as_object()`-результат).
    pub(crate) fn from_proxy(
        proxy: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Self, ConnectError> {
        // Путь ошибки = имя ключа (дом-дисциплина C7: пути плоские —
        // блок-вложенные формы (smux) несут полные пути).
        Ok(Self {
            ip_version: IpVersion::from_json(proxy.get("ip-version"))?,
            interface_name: optional_weak_string(proxy, "interface-name", "interface-name")?,
            tfo: weak_bool(proxy, "tfo", "tfo")?,
            mptcp: weak_bool(proxy, "mptcp", "mptcp")?,
            routing_mark: strict_int(proxy, "routing-mark", "routing-mark")?,
        })
    }

    /// Требует ли диал raw-пути winsock-границы (активен бинд
    /// интерфейса). TFO здесь инертен (консумпция — ленивая обёртка,
    /// док модуля); mptcp — тихий no-op; routing-mark — предупреждение
    /// композиции.
    ///
    /// 12-43c F: ПУСТОЙ строковый ключ = НЕ задан (эталонная
    /// консумпция `!= ""`, `dialer.go:106/163`) — нодный `Some("")`
    /// НЕ требует raw-пути сам по себе (фолбечет глобальный, если он
    /// непуст — [`effective_interface_name`]).
    #[must_use]
    pub fn requires_raw_dial(&self) -> bool {
        effective_interface_name(self).is_some()
    }
}

/// Эффективный интерфейс бинда (12-43c F — решение владельца 31.12
/// N6: КОНСУМПЦИЯ верхнеуровневого `interface-name` (дефолт-фолбэк)):
/// нодный ключ ПРИОРИТЕТЕН; пустая строка (и `None`) = НЕ задан
/// (эталонная проверка `!= ""` — `dialer.go:106/163`); при отсутствии
/// нодного — глобальный [`crate::dial_policy::default_interface`];
/// глобальный пуст — `None` (ИЕРТИЧНО: ОС маршрутизирует сама —
/// паритет «ключей нет»).
pub(crate) fn effective_interface_name(dial: &DialOptions) -> Option<String> {
    if let Some(name) = dial
        .interface_name
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        return Some(name.to_owned());
    }
    let global = crate::dial_policy::default_interface();
    if global.is_empty() {
        None
    } else {
        Some(global)
    }
}

/// Нодный TCP-стрим с учётом диал-опций (C7 12-40d): инертный/
/// привязанный путь — установленный сокет; `tfo` — отложенная
/// ConnectEx-обёртка ([`aeris_transport::LazyTfoStream`]: диал
/// Отложен до первого Write, байты записи едут early-данными —
/// паритет mihomo `component/dialer/tfo.go` tfoConn).
///
/// I/O-поверхность делегируется (паритет-обёрток нет — один источник
/// лени в [`aeris_transport`]); стрим `Send + Unpin` (дисциплина
/// reality-пумпа: таск-кадр `'static`).
pub(crate) enum NodeStream {
    /// Установленный сокет (инертный/привязанный путь).
    Established(tokio::net::TcpStream),
    /// Ленивая TFO-обёртка (диал отложен до первого Write).
    Tfo(aeris_transport::LazyTfoStream),
}

impl AsyncRead for NodeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            NodeStream::Established(stream) => Pin::new(stream).poll_read(cx, buf),
            NodeStream::Tfo(lazy) => Pin::new(lazy).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for NodeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            NodeStream::Established(stream) => Pin::new(stream).poll_write(cx, buf),
            NodeStream::Tfo(lazy) => Pin::new(lazy).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            NodeStream::Established(stream) => Pin::new(stream).poll_flush(cx),
            NodeStream::Tfo(lazy) => Pin::new(lazy).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            NodeStream::Established(stream) => Pin::new(stream).poll_shutdown(cx),
            NodeStream::Tfo(lazy) => Pin::new(lazy).poll_shutdown(cx),
        }
    }
}

// Все варианты — Unpin (сокет и ленивая обёртка); явный импл
// документирует намерение (прецедент `RealityStream`).
impl Unpin for NodeStream {}

/// Индекс интерфейса для диал-опций (C7 12-40c; 12-43c F — эффективное
/// имя через [`effective_interface_name`]): `None` — инертные опции
/// (ни нодный, ни глобальный ключ не заданы); ошибка резолва имени
/// ПРОПАГИРУЕТ (форма эталона `ErrIfaceNotFound` — тихого
/// разбинженного фолбэка нет, AGENTS §3); не-Windows хосты отклоняют
/// честно.
pub(crate) fn resolve_bind_index(dial: &DialOptions) -> Result<Option<u32>, ConnectError> {
    let name = match effective_interface_name(dial) {
        Some(name) => name,
        None => return Ok(None),
    };
    #[cfg(windows)]
    {
        aeris_winsock::interface_index_by_name(&name)
            .map(Some)
            .map_err(|error| {
                ConnectError::Transport(aeris_transport::Error::Io(
                    aeris_transport::Operation::Connect,
                    error.kind(),
                ))
            })
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Err(ConnectError::Unsupported(
            "interface-name (non-Windows hosts)",
        ))
    }
}

/// Нодный TCP-диал с учётом диал-опций (C7 12-40c/12-40d):
/// - `tfo` + гейт хоста — ленивая ConnectEx-обёртка [`NodeStream::Tfo`]
///   (диал Отложен до первого Write; байты записи едут early-данными —
///   паритет tfoConn; гейт `supports_tfo()`: Win<1607 тихий no-op →
///   инертный путь);
/// - инертные опции — обычный tokio-коннект (побайтово идентично
///   предсоровому пути);
/// - активный бинд интерфейса — последовательность winsock-границы
///   ([`aeris_winsock::dial_bound`] на выделенном блокирующем потоке —
///   сетка завершения привязанного диала блокирующая).
///
/// Форма ошибки зеркалит диал-сайты: транспортные отказы несут
/// [`aeris_transport::Error::Io`] с операцией Connect — вызывающие
/// стороны сворачивают их в `last_err` цикла адресов ровно как
/// обычный путь.
pub(crate) async fn connect_node_stream(
    addr: SocketAddr,
    dial: &DialOptions,
) -> Result<NodeStream, ConnectError> {
    // C7 tfo (12-40d): ленивая обёртка — диал Отложен до первого
    // Write. tfo+interface-name: резолв индекса авансом (ошибка
    // пропагирует — паритет фазы конфиг-диала эталона), сам бинд
    // отложен до диала.
    if dial.tfo && aeris_winsock::supports_tfo() {
        let if_index = resolve_bind_index(dial)?;
        return Ok(NodeStream::Tfo(aeris_transport::LazyTfoStream::new(
            addr,
            if_index,
            Instant::now() + aeris_transport::LazyTfoStream::timeout(),
        )));
    }
    if !dial.requires_raw_dial() {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(transport_io)?;
        // 12-43c N1: инертный путь — процесс-глобальная keepalive-
        // политика (паритет Go `newTCPConn`; best-effort — ошибки не
        // пропагируют). Bound/TFO-пути покрыты внутри winsock-границы.
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            aeris_winsock::apply_tcp_keepalive(stream.as_raw_socket() as usize);
        }
        return Ok(NodeStream::Established(stream));
    }
    #[cfg(windows)]
    {
        // Копия имени: `spawn_blocking` требует `'static` (12-43c F —
        // эффективное имя: нодный ключ → глобальный фолбэк).
        let name = effective_interface_name(dial).expect("requires_raw_dial проверен гардом");
        // Резолв имени и привязанная последовательность едут в одном
        // блокирующем потоке (перечисление адаптеров — синхронный
        // IP Helper вызов).
        let std_stream = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
            let if_index = aeris_winsock::interface_index_by_name(&name)?;
            aeris_winsock::dial_bound(addr, if_index, Instant::now() + BOUND_DIAL_TIMEOUT)
        })
        .await
        .map_err(|_| transport_io(io::Error::other("the bound dial task failed")))?
        .map_err(transport_io)?;
        tokio::net::TcpStream::from_std(std_stream)
            .map(NodeStream::Established)
            .map_err(transport_io)
    }
    #[cfg(not(windows))]
    {
        Err(ConnectError::Unsupported(
            "interface-name (non-Windows hosts)",
        ))
    }
}

/// Транспортный нодный диал (C7 12-40d): инертный путь —
/// `connect_tcp`/`connect_tcp_bound` + `into_stream` (учёт
/// capacity/таймаутов транспорта); `tfo` + гейт хоста — отложенный
/// `connect_tcp_tfo` (тип хендла сохранён — [`NodeStream`]-эквивалент
/// на транспортный поверхности: `TcpStreamHandle` с ленивым ядром).
///
/// Форма ошибки — [`aeris_transport::Error`] (сайты сворачивают её в
/// `last_err` цикла адресов).
pub(crate) async fn connect_transport_stream(
    transport: &aeris_transport::Transport,
    addr: SocketAddr,
    dial: &DialOptions,
    bind_index: Option<u32>,
) -> Result<aeris_transport::TcpStreamHandle, aeris_transport::Error> {
    if dial.tfo && aeris_winsock::supports_tfo() {
        return transport.connect_tcp_tfo(addr, bind_index).await;
    }
    let conn = match bind_index {
        Some(if_index) => transport.connect_tcp_bound(addr, if_index).await?,
        None => transport.connect_tcp(addr).await?,
    };
    Ok(conn.into_stream())
}

/// Транспортная форма ошибки диала (единая с диал-сайтами).
fn transport_io(error: io::Error) -> ConnectError {
    ConnectError::Transport(aeris_transport::Error::Io(
        aeris_transport::Operation::Connect,
        error.kind(),
    ))
}

/// Гонка/серийный диал адресов (12-43c N2 — паритет mihomo
/// `component/dialer/dialer.go` `parallelDialContext` + домовая
/// агрегация ошибок):
///
/// - `concurrent == true` — гонка ВСЕХ адресов: первый успех побеждает,
///   проигравшие абортируются (их сокеты закрываются вместе с таском —
///   паритет «проигравшие дропаются»); все ошибки → детерминированная
///   ошибка МИНИМАЛЬНОГО индекса (домовая форма; эталон агрегирует
///   `errors.Join` — документированная дивергенция, домовая форма
///   сохранена решением подсреза);
/// - `concurrent == false` — серийно: ТЕКУЩАЯ дом-форма `last_err`
///   (последняя ошибка побеждает — форма до среза побайтово).
///
/// `resolve_server` гарантирует непустой список (fail-closed — форма
/// `ErrorNoIpAddress`, `dialer.go:226-227`): пустой список недостижим.
///
/// # Контракт замыкания
///
/// `dial_one` вызывается ПО РАЗУ на адрес; для ветки гонки будущее
/// обязано владеть всеми захватами (`'static` + `Send`) — сайт клонирует
/// `DialOptions`/`Transport` ВНУТРИ замыкания на каждый вызов
/// (`move |addr| { let dial = dial.clone(); async move { … } }`).
/// Паника внутри диал-таска НЕ глотается (дом-дисциплина: скрытые
/// ошибки запрещены — AGENTS §3).
pub(crate) async fn race_dial<T, E, F, Fut>(
    addrs: Vec<SocketAddr>,
    concurrent: bool,
    dial_one: F,
) -> Result<T, E>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
{
    if !concurrent {
        // Серийная дом-форма (побайтово текущий цикл сайтов).
        let mut last_err: Option<E> = None;
        for addr in addrs {
            match dial_one(addr).await {
                Ok(value) => return Ok(value),
                Err(error) => last_err = Some(error),
            }
        }
        return Err(last_err.expect("адреса резолва непусты (resolve_server)"));
    }
    // Гонка: будущее на адрес (строятся РАЗДЕЛЬНО — `F` вызывается
    // последовательно; каждое будущее владеет своими клон-захватами —
    // контракт замыкания выше), затем спавн тасков.
    let mut pending = Vec::with_capacity(addrs.len());
    for (idx, addr) in addrs.into_iter().enumerate() {
        pending.push((idx, dial_one(addr)));
    }
    let mut set = tokio::task::JoinSet::new();
    for (idx, future) in pending {
        set.spawn(async move { (idx, future.await) });
    }
    let mut errors: Vec<(usize, E)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((_idx, Ok(value))) => {
                // Первый успех побеждает: проигравшие абортируются
                // (паритет — их сокеты закрываются).
                set.abort_all();
                return Ok(value);
            }
            Ok((idx, Err(error))) => errors.push((idx, error)),
            Err(join_error) => {
                if join_error.is_cancelled() {
                    // Наш же `abort_all` (победный путь уже вышел) —
                    // отменённый хвост игнорируется.
                    continue;
                }
                // Паника диал-таска — ре-анвинд (скрытые ошибки
                // запрещены; диал-функции крейта паникуют по контракту).
                std::panic::resume_unwind(join_error.into_panic());
            }
        }
    }
    // Все ошибки — детерминированная минимального индекса.
    errors.sort_by_key(|(idx, _)| *idx);
    Err(errors
        .into_iter()
        .next()
        .expect("адреса резолва непусты (resolve_server)")
        .1)
}

/// Слабая булева форма (эталонный `decodeBool` — `structure.go`:
/// бул | целое ≠0; строка/флот — отказ: у декодера нет кейса). Нулл =
/// НЕ задано → false (D-66 п.1).
///
/// `path` — путь поля в ошибке (дом-дисциплина DIAGNOSTICS: блок-
/// вложенные формы несут полный путь, плоские — имя ключа).
pub(crate) fn weak_bool(
    proxy: &serde_json::Map<String, serde_json::Value>,
    field: &'static str,
    path: &'static str,
) -> Result<bool, ConnectError> {
    match proxy.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(Value::Number(number)) => {
            if let Some(value) = number.as_i64() {
                return Ok(value != 0);
            }
            if let Some(value) = number.as_u64() {
                return Ok(value != 0);
            }
            Err(ConnectError::InvalidField(path))
        }
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Слабая строковая форма (эталонный `decodeString`: строка —
/// дословно; целое — строится в текст; флот — отказ домовой границы
/// (прецедент A8.5: написание эталона было бы мусором
/// `FormatFloat('E')` вида `1.5E+00` — документированное ужесточение);
/// бул/карта/список — отказ: у слабого декодера нет кейса). Нулл = НЕ
/// задано → None; пустая строка нормализуется в None (потребление
/// эталона проверяет `iface != ""` — `base.go:147`).
pub(crate) fn optional_weak_string(
    proxy: &serde_json::Map<String, serde_json::Value>,
    field: &'static str,
    path: &'static str,
) -> Result<Option<String>, ConnectError> {
    match proxy.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok((!text.is_empty()).then(|| text.to_owned())),
        Some(Value::Number(number)) => {
            // Эталон строит целое в текст; значение затем едет в
            // ТОЧНЫЙ резолв имени (целочисленное имя почти никогда не
            // совпадает с адаптером — ошибка диала пропагирует).
            if let Some(value) = number.as_i64() {
                return Ok(Some(value.to_string()));
            }
            if let Some(value) = number.as_u64() {
                return Ok(Some(value.to_string()));
            }
            Err(ConnectError::InvalidField(path))
        }
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Строгая целая форма (D12-прецедент — гейт `listen-routing-mark`):
/// тип эталона Go `int`; любое i64-целое декодируется (отрицательные
/// включительно), флоты/строки/булы отклоняются (домовой строгий гейт
/// — документированное расхождение: слабый декодер взял бы
/// числовые строки/обрезал флот). Нулл = НЕ задано → 0 (D-66 п.1).
///
/// `path` — путь поля в ошибке (дом-дисциплина DIAGNOSTICS).
pub(crate) fn strict_int(
    proxy: &serde_json::Map<String, serde_json::Value>,
    field: &'static str,
    path: &'static str,
) -> Result<i64, ConnectError> {
    match proxy.get(field) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number.as_i64().ok_or(ConnectError::InvalidField(path)),
        Some(_) => Err(ConnectError::InvalidField(path)),
    }
}

/// Строгая НЕОТРИЦАТЕЛЬНАЯ целая форма дом-домена `usize` (прецедент
/// [`strict_int`]: D12 — домовой строгий гейт). Отрицательные
/// отклоняются (дегенеративная ветка: дом-домен неотрицателен —
/// лимиты пула `smux`, решение C8). Нулл = НЕ задано → 0 (D-66 п.1).
///
/// # Errors
/// [`ConnectError::InvalidField`] — не-целая форма или отрицательное
/// значение (путь в ошибке).
pub(crate) fn strict_u64(
    proxy: &serde_json::Map<String, serde_json::Value>,
    field: &'static str,
    path: &'static str,
) -> Result<usize, ConnectError> {
    let value = strict_int(proxy, field, path)?;
    usize::try_from(value).map_err(|_| ConnectError::InvalidField(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Тестовый хелпер: JSON-значение → карта объекта прокси
    /// (`from_proxy` принимает карту — формы вызывающих сторон).
    fn proxy_map(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        value.as_object().cloned().expect("object")
    }

    /// Матрица слабых форм × пять ключей (зеркало гейта
    /// `aeris-config::basic_option_keys_ride_the_weak_reference_shapes`
    /// — здесь формы проверяются на уровне парсинга).
    #[test]
    fn dial_options_parse_the_weak_reference_shapes() {
        let proxy = proxy_map(json!({
            "ip-version": "IPv4-Prefer",
            "interface-name": "Ethernet",
            "tfo": 1,
            "mptcp": false,
            "routing-mark": -7,
        }));
        let dial = DialOptions::from_proxy(&proxy).expect("weak shapes");
        assert_eq!(dial.ip_version, IpVersion::V4Prefer);
        assert_eq!(dial.interface_name.as_deref(), Some("Ethernet"));
        assert!(dial.tfo);
        assert!(!dial.mptcp);
        assert_eq!(dial.routing_mark, -7);
        assert!(dial.requires_raw_dial());

        // Нулл = НЕ задано для всех пяти (D-66 п.1).
        let proxy = proxy_map(json!({
            "ip-version": null,
            "interface-name": null,
            "tfo": null,
            "mptcp": null,
            "routing-mark": null,
        }));
        let dial = DialOptions::from_proxy(&proxy).expect("nulls");
        assert_eq!(dial, DialOptions::default());
        assert!(!dial.requires_raw_dial());

        // Absent keys — инертный набор.
        let proxy = proxy_map(json!({}));
        let dial = DialOptions::from_proxy(&proxy).expect("absent");
        assert_eq!(dial, DialOptions::default());

        // Целые формы: tfo ≠0 → true; interface-name → текст;
        // ip-version (любое целое) → DualStack молча.
        let proxy = proxy_map(json!({ "tfo": 0, "interface-name": 7, "ip-version": 4 }));
        let dial = DialOptions::from_proxy(&proxy).expect("integer forms");
        assert!(!dial.tfo);
        assert_eq!(dial.interface_name.as_deref(), Some("7"));
        assert_eq!(dial.ip_version, IpVersion::DualStack);
    }

    /// Отказы слабых форм (fail-closed для прямых вызывающих — гейт
    /// отклоняет те же формы на загрузке).
    #[test]
    fn dial_options_refuse_the_junk_shapes() {
        // `ConnectError` без `PartialEq` — сверка через форму отказа.
        let assert_invalid = |result: Result<DialOptions, ConnectError>,
                              field: &'static str,
                              junk: serde_json::Value| {
            match result {
                Ok(dial) => panic!("{field}: {junk} — принято: {dial:?}"),
                Err(ConnectError::InvalidField(rejected)) => {
                    assert_eq!(rejected, field, "{field}: {junk}");
                }
                Err(other) => panic!("{field}: {junk} — unexpected: {other:?}"),
            }
        };
        for field in ["tfo", "mptcp"] {
            for junk in [json!("yes"), json!(1.5), json!({}), json!([])] {
                let proxy = proxy_map(json!({ field: junk }));
                assert_invalid(DialOptions::from_proxy(&proxy), field, junk);
            }
        }
        for field in ["interface-name", "ip-version"] {
            for junk in [json!(1.5), json!(true), json!({}), json!([])] {
                let proxy = proxy_map(json!({ field: junk }));
                assert_invalid(DialOptions::from_proxy(&proxy), field, junk);
            }
        }
        // routing-mark — строгая целая форма (D12-прецедент).
        for junk in [json!("7"), json!(1.5), json!(true), json!({})] {
            let proxy = proxy_map(json!({ "routing-mark": junk }));
            assert_invalid(DialOptions::from_proxy(&proxy), "routing-mark", junk);
        }
    }

    /// Пустая строка interface-name нормализуется в None (потребление
    /// эталона проверяет `iface != ""`).
    #[test]
    fn empty_interface_name_is_unset() {
        let proxy = proxy_map(json!({ "interface-name": "" }));
        let dial = DialOptions::from_proxy(&proxy).expect("empty");
        assert_eq!(dial.interface_name, None);
        assert!(!dial.requires_raw_dial());
    }

    /// Матрица `IpVersion::select` (фильтр/перестановка семейств).
    #[test]
    fn ip_version_selects_families() {
        let v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let v6: SocketAddr = "[2606:4700::1111]:443".parse().unwrap();
        let both = vec![v6, v4];

        assert_eq!(IpVersion::DualStack.select(both.clone()), both);
        assert_eq!(IpVersion::V4Only.select(both.clone()), vec![v4]);
        assert_eq!(IpVersion::V6Only.select(both.clone()), vec![v6]);
        // Prefer — стабильная перестановка (предпочитаемое семейство
        // первым; порядок внутри семьи сохраняется).
        assert_eq!(IpVersion::V4Prefer.select(both.clone()), vec![v4, v6]);
        assert_eq!(IpVersion::V6Prefer.select(both.clone()), vec![v6, v4]);
        // Фильтр пустеет честно (ошибка резолва — за вызывающей).
        assert!(IpVersion::V4Only.select(vec![v6]).is_empty());
        assert!(IpVersion::V6Only.select(vec![v4]).is_empty());
    }

    /// Инертный путь [`connect_node_stream`] — обычный диал (живой
    /// лупбэк-пир).
    #[tokio::test]
    async fn inert_dial_connects_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(stream);
        });
        let stream = connect_node_stream(addr, &DialOptions::default())
            .await
            .expect("inert dial");
        drop(stream);
        server.await.expect("server");
    }

    /// 12-43c N2: [`race_dial`] — серийная дом-форма (`last_err`) и
    /// гонка (первый успех побеждает; все ошибки → минимальный
    /// индекс). Живой пир — лупбэк-листнер; мёртвый адрес — порт
    /// освобождённого листнера (connection refused).
    #[tokio::test]
    async fn race_dial_serial_and_concurrent_shapes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let alive = listener.local_addr().expect("addr");
        // Accept-петля НЕ нужна: TCP-коннект завершается на backlog
        // листнера (протокольный пир в этом тесте не участвует —
        // проверяется форма гонки/агрегации, не данные).
        let dead = {
            let spare = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind spare");
            let addr = spare.local_addr().expect("addr spare");
            drop(spare);
            addr
        };
        let dial_one = |addr: SocketAddr| async move {
            tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|error| format!("{addr}: {error}"))
        };

        // Серийно: первый мёртвый → второй живой побеждает.
        let _: tokio::net::TcpStream = race_dial(vec![dead, alive], false, &dial_one)
            .await
            .expect("serial win");
        // Гонка: тот же расклад — живой побеждает.
        let _: tokio::net::TcpStream = race_dial(vec![dead, alive], true, &dial_one)
            .await
            .expect("race win");
        // Все ошибки → детерминированная ошибка МИНИМАЛЬНОГО индекса
        // (дом-агрегация; эталон errors.Join — документированная
        // дивергенция).
        let second_dead = {
            let spare = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind spare2");
            let addr = spare.local_addr().expect("addr spare2");
            drop(spare);
            addr
        };
        let error: String = race_dial(vec![dead, second_dead], true, &dial_one)
            .await
            .expect_err("all dead");
        assert!(
            error.starts_with(&dead.to_string()),
            "минимальный индекс: {error}"
        );
    }
}
