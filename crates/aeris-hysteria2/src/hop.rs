//! Port hopping (Mihomo `ports` + `hop-interval`) — срез A4.2.
//!
//! Официальная udphop-семантика (протокольный владелец — HyNetworks/
//! hysteria, `extras/transport/udphop/{addr,conn}.go`; контракт A4 R1):
//! на каждый хоп (1) создаётся НОВЫЙ локальный сокет (ephemeral-порт),
//! (2) старый `current → prev` (продолжает RECEIVE до следующего хопа —
//! защита от потерь в переходном окне), (3) `current = новый`, (4)
//! `addr_index = новый случайный` порт из списка, (5) сбой создания
//! сокета → хоп пропускается (не фатален). `WriteTo` игнорирует
//! переданный адрес — всегда `Addrs[addrIndex]`; `ReadFrom` из
//! source-адреса НЕ фильтрует (оффициально: «performance reasons»).
//!
//! Интервал каждого хопа — равномерный случай [min, max] включительно
//! (оффициальный `HopIntervalConfig` + mihomo `nextHopInterval`:
//! `hopInterval + rand[0, hopIntervalMax−hopInterval]`). Нормализация
//! полей — на стороне диспетчера (mihomo-клэмп R3: 0→30, <5→5,
//! end<start→end=start); крейт валидирует инварианты fail-closed.
//!
//! # Отклонение R1 от mihomo (сознательное усиление)
//!
//! mihomo-линия (sing-quic `hopLoop`) меняет ТОЛЬКО порт назначения
//! (`SetRemoteAddr` — расширение форка quic-go, в quinn отсутствует);
//! официальный udphop дополнительно меняет ЛОКАЛЬНЫЙ порт (новый сокет)
//! — строгo сильнее для DPI-эvasion (принцип владельца «Rips не хуже»).
//! Задокументировано в PARITY/STATUS.
//!
//! # RX-rewrite source (адаптация к quinn; стенд-раунд A4.2)
//!
//! quinn (в отличие от форкнутого quic-go, используемого sing-quic/
//! mihomo) НЕ имеет API `SetRemoteAddr`: `path.remote` соединения
//! фиксируется при `Endpoint::connect(server_addr)`. quinn-proto 0.11.19
//! (`src/connection/mod.rs`) молча ОТБРАСЫВАЕТ все пакеты клиента с
//! source, отличным от `path.remote`, на всём жизненном цикле:
//! - `handle_event`: `remote != path.remote && !remote_may_migrate()`
//!   → «discarding packet from unrecognized peer» (для `Side::Client`
//!   `remote_may_migrate() == false` — миграции клиента не бывает);
//! - `handle_packet`: во время хендшейка `remote != path.remote` →
//!   «discarding packet with unexpected remote during handshake».
//!
//! Эмпирическое подтверждение (стенд-раунд A4.2, 80.87.199.150):
//! хоп-порт == порт подключения (source == connect) — PASS; хоп-порт
//! через DNAT (source != connect, reverse-NAT conntrack) — FAIL на
//! начальном handshake; DNAT-транспорт исправен (эхо-изоляция).
//! mihomo-линия решает это `SetRemoteAddr`-ом на каждый хоп; в quinn
//! единственный эквивалент — RX-rewrite: [`HopSocket`] репорит
//! `logical_addr` (= `server_addr`, адрес подключения эндпоинта) как
//! source в [`WireSocket::poll_recv_wire`], тогда как TX по-прежнему
//! идёт на РЕАЛЬНЫЙ хоп-порт (wire-level port hopping — DPI-evasion-
//! польза сохранена). Свойство «без фильтрации» сохранено:
//! пакеты ЛЮБОГО source доставляются (официальная `ReadFrom`-семантика);
//! меняется только репортуемый адрес.
//!
//! # Порядок обёрток (контракт R2)
//!
//! quinn → `ObfsSocket` → `HopSocket` → net: [`HopSocket`] реализует
//! [`WireSocket`](crate::wire::WireSocket) (для вложенности в обфускацию)
//! и [`AsyncUdpSocket`](quinn::AsyncUdpSocket) (для эндпоинта напрямую).
//!
//! # Пробуждения после хопа (квинн-специфика)
//!
//! Драйвер эндпоинта паркуется на waker-е токio-сокета текущего
//! поколения; после подмены сокета пакеты могут приходить на НОВЫЙ
//! сокет, а парк-вый waker — на старом. [`HopSocket`] хранит последний
//! RX-waker и реестр write-waker-ов с эпохой (общий мьютекс поколений):
//! хоп пробуждает оба. Гонка регистрации исключена мьютексом (регистрация
//! и инкремент эпохи — под одной блокировкой).

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::AsyncUdpSocket;
use quinn::udp::{RecvMeta, Transmit};

use crate::wire::{WireSocket, recv_error_tolerable};
use crate::{Error, ErrorKind, OsRng, Result, Rng};

/// Буфер приёма сырых датаграмм (паритет [`obfs`](crate::obfs):
/// официальные `geckoBufferSize` = `udpBufferSize` = 2048).
const RAW_BUF_SIZE: usize = 2048;

/// Garbage-guard: максимум 100 лет в секундах (диспетчер клэмпит
/// mihomo-значения; крейт защищается от абсурдных хвостов — иначе
/// `as_nanos`-каст saturating и интервал вырождается).
const MAX_INTERVAL_SECS: u64 = 3_153_600_000;

/// Конфигурация port hopping для [`ConnectOptions::hop`]
/// (диспетчер маппит Mihomo `ports` + `hop-interval` с нормализацией
/// mihomo-клэмп R3).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct HopConfig {
    /// Порты назначения (материализованный юнион; НЕ пуст —
    /// валидация [`HopSocket::new`]). Дубликаты сохранены (паритет
    /// mihomo `NewUnsignedRanges` + `Range()` материализация).
    pub ports: Vec<u16>,
    /// Минимальный интервал хопа (нормализовано: 0→30s, <5s→5s).
    pub interval: Duration,
    /// Максимальный интервал хопа (≥ [`Self::interval`]; нормализация
    /// end<start→end=start выполнена диспетчером).
    pub interval_max: Duration,
}

/// Состояние поколений сокетов + адресный индекс + реестры пробуждений
/// (общий мьютекс: хоп, TX и RX-регистрации атомарны между собой).
struct HopState {
    current: Arc<crate::wire::NetSocket>,
    /// Prev-поколение: продолжает принимать до следующего хопа
    /// (оффициальная семантика: защита от потерь в переходном окне).
    prev: Option<Arc<crate::wire::NetSocket>>,
    /// Индекс текущего хоп-адреса в `addrs` (случайный; официальный
    /// `addrIndex`).
    addr_index: usize,
    /// Последний RX-waker (драйвер эндпоинта): пробуждается после хопа,
    /// иначе парк-вый waker старого сокета не поймаёт пакеты нового.
    rx_waker: Option<Waker>,
    /// Реестр write-waker-ов с эпохой регистрации (контракт
    /// `create_io_poller`: каждый poller хранит свой waker).
    write_wakers: Vec<(Waker, u64)>,
    /// Epoch-счётчик реестра: хоп инкрементит и пробуждает
    /// зарегистрированное; регистрация — под тем же мьютексом (гонка
    /// исключена: поток либо видит старую эпоху и будет пробуждён, либо
    /// регистрируется с новой).
    write_epoch: u64,
}

/// UDP-сокет port hopping: обёртка [`WireSocket`] +
/// [`AsyncUdpSocket`] (модуль-док).
pub(crate) struct HopSocket {
    state: Mutex<HopState>,
    /// Хоп-адреса (IP сервера × порты; индекс = `addr_index`).
    addrs: Vec<SocketAddr>,
    /// Логический remote соединения (= `server_addr`, адрес
    /// `Endpoint::connect`): RX-rewrite source (модуль-док «RX-rewrite
    /// source») — quinn отбрасывает пакеты клиента с source ≠
    /// подключённого remote, `SetRemoteAddr`-аналога в quinn нет.
    logical_addr: SocketAddr,
    /// Bind-адрес нового поколения (семейство серверного адреса).
    bind: SocketAddr,
    min: Duration,
    max: Duration,
    closed: AtomicBool,
    rng: Mutex<Box<dyn Rng + Send>>,
    rx_scratch: Mutex<[u8; RAW_BUF_SIZE]>,
}

impl HopSocket {
    /// Конструкция с fail-closed валидацией: порты непусты, интервалы
    /// корректны (мин > 0, макс ≥ мин, оба ≤ 100 лет). Начальный
    /// `addr_index` — случайный (оффициальная инициализация
    /// `addrIndex = rand.Intn(len(addrs))`; sing-quic: начальный порт —
    /// случайный из serverPorts).
    pub(crate) fn new(server_addr: SocketAddr, cfg: &HopConfig) -> Result<Arc<Self>> {
        if cfg.ports.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "hop: ports must not be empty",
            ));
        }
        if cfg.interval.is_zero() || cfg.interval_max < cfg.interval {
            return Err(Error::new(
                ErrorKind::InvalidConfig,
                "hop: interval must be positive and interval_max >= interval",
            ));
        }
        for (name, d) in [
            ("interval", cfg.interval),
            ("interval_max", cfg.interval_max),
        ] {
            if d.as_secs() > MAX_INTERVAL_SECS {
                return Err(Error::with_context(
                    ErrorKind::InvalidConfig,
                    "hop: interval exceeds the 100-year garbage guard",
                    name,
                ));
            }
        }
        let addrs: Vec<SocketAddr> = cfg
            .ports
            .iter()
            .map(|p| SocketAddr::new(server_addr.ip(), *p))
            .collect();
        let bind = match server_addr.ip() {
            std::net::IpAddr::V4(_) => "0.0.0.0:0".parse().expect("static bind addr"),
            std::net::IpAddr::V6(_) => "[::]:0".parse().expect("static bind addr"),
        };
        let current =
            Arc::new(crate::wire::NetSocket::bind(bind).map_err(|e| {
                Error::with_context(ErrorKind::Io, "hop socket bind", e.to_string())
            })?);
        let mut rng = OsRng;
        let addr_index = random_below(&mut rng, addrs.len() as u64)? as usize;
        Ok(Arc::new(Self {
            state: Mutex::new(HopState {
                current,
                prev: None,
                addr_index,
                rx_waker: None,
                write_wakers: Vec::new(),
                write_epoch: 0,
            }),
            addrs,
            logical_addr: server_addr,
            bind,
            min: cfg.interval,
            max: cfg.interval_max,
            closed: AtomicBool::new(false),
            rng: Mutex::new(Box::new(OsRng)),
            rx_scratch: Mutex::new([0u8; RAW_BUF_SIZE]),
        }))
    }

    /// Цикл хопа (оффициальный `hopLoop`): таймер интервала
    /// [min, max] включительно; выход — `close()` или abort задачи
    /// (соединение закрыто). Стартует ПОСЛЕ auth (оффициальная
    /// семантика: `go hopLoop(conn)` после успешной аутентификации).
    pub(crate) fn start_hop_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let interval = {
                    let mut rng = Self::lock_rng(&self.rng);
                    match sample_interval(&mut **rng, self.min, self.max) {
                        Ok(d) => d,
                        // Сбой CSPRNG — не роняем соединение: хоп
                        // опционален, соединение живёт без него.
                        Err(_) => break,
                    }
                };
                tokio::time::sleep(interval).await;
                if self.closed.load(Ordering::Relaxed) {
                    break;
                }
                self.hop();
            }
        })
    }

    /// Один хоп (оффициальная последовательность; модуль-док). Сбой
    /// создания нового сокета → хоп пропускается (не фатален).
    pub(crate) fn hop(&self) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let mut state = Self::lock_state(&self.state);
        // Оффициальная семантика: сбой создания сокета → хоп
        // пропускается (не фатален); предыдущее поколение сохраняется.
        if let Ok(generation) = crate::wire::NetSocket::bind(self.bind) {
            // (2)+(3): старый current → prev (продолжает RECEIVE до
            // следующего хопа), current = новый.
            state.prev = Some(std::mem::replace(&mut state.current, Arc::new(generation)));
            // (4): новый случайный порт из списка.
            let mut rng = Self::lock_rng(&self.rng);
            state.addr_index = match random_below(&mut **rng, self.addrs.len() as u64) {
                Ok(v) => v as usize,
                // Сбой CSPRNG — индекс сохраняется (сокет уже
                // подменён — не откатываем).
                Err(_) => state.addr_index,
            };
            // Пробуждения: RX-драйвер + зарегистрированные писатели
            // (эпоха инкрементится ДО пробуждений — регистрации
            // под тем же мьютексом видят новую эпоху).
            state.write_epoch = state.write_epoch.wrapping_add(1);
            if let Some(w) = &state.rx_waker {
                w.wake_by_ref();
            }
            for (w, _) in state.write_wakers.drain(..) {
                w.wake();
            }
        }
    }

    /// Сигнал закрытия (вызывается `Hysteria2Connection::close`/`Drop`):
    /// цикл хопа завершается на следующей итерации; abort задачи —
    /// немедленный.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Хоп-адрес текущего индекса (TX-переписывание; тесты).
    #[cfg(test)]
    pub(crate) fn current_hop_addr(&self) -> SocketAddr {
        let state = Self::lock_state(&self.state);
        self.addrs[state.addr_index]
    }

    fn lock_state(state: &Mutex<HopState>) -> std::sync::MutexGuard<'_, HopState> {
        state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_rng(
        rng: &Mutex<Box<dyn Rng + Send>>,
    ) -> std::sync::MutexGuard<'_, Box<dyn Rng + Send>> {
        rng.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for HopSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopSocket")
            .field("ports", &self.addrs.len())
            .field("interval", &self.min)
            .field("interval_max", &self.max)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WireSocket for HopSocket {
    /// Отправка одной wire-датаграммы: порт назначения ПЕРЕЗАПИСЫВАЕТСЯ
    /// на текущий хоп-адрес (оффициальный `WriteTo`: переданный адрес
    /// игнорируется — всегда `Addrs[addrIndex]`).
    fn send_wire(&self, wire: &[u8], _destination: SocketAddr) -> io::Result<()> {
        let state = Self::lock_state(&self.state);
        let destination = self.addrs[state.addr_index];
        state.current.send_wire(wire, destination)
    }

    /// Приём: сначала текущее поколение, при `Pending` — prev (оба
    /// waker-а регистрируются; source-адрес НЕ фильтруется — пакеты
    /// любого source доставляются). Репортуемый source ПЕРЕПИСЫВАЕТСЯ
    /// на `logical_addr` (модуль-док «RX-rewrite source»: quinn
    /// отбрасывает клиентские пакеты с source ≠ подключённого remote;
    /// `SetRemoteAddr`-аналога в quinn нет). Rewrite выполняется на
    /// уровне WireSocket, чтобы покрыть оба пути: прямое использование
    /// [`AsyncUdpSocket`] и обёртывание в [`ObfsSocket`](crate::obfs).
    fn poll_recv_wire(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut state = Self::lock_state(&self.state);
        state.rx_waker = Some(cx.waker().clone());
        let recv = match state.current.poll_recv_wire(cx, buf) {
            Poll::Ready(v) => v,
            Poll::Pending => match &state.prev {
                Some(prev) => match prev.poll_recv_wire(cx, buf) {
                    Poll::Ready(v) => v,
                    Poll::Pending => return Poll::Pending,
                },
                None => return Poll::Pending,
            },
        };
        // RX-rewrite: фактический source (хоп-порт × N поколений сокетов)
        // заменяется логическим remote соединения; ошибки пробрасываются
        // как есть (толерантность — на уровне потребителя).
        match recv {
            Ok((len, _src)) => Poll::Ready(Ok((len, self.logical_addr))),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Готовность к записи: текущее поколение; на `Pending` —
    /// регистрация (waker, эпоха) в реестр (модуль-док: гонка исключена
    /// мьютексом).
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = Self::lock_state(&self.state);
        let epoch = state.write_epoch;
        match state.current.poll_send_ready(cx) {
            Poll::Ready(v) => Poll::Ready(v),
            Poll::Pending => {
                state.write_wakers.retain(|(_, e)| *e == epoch);
                state.write_wakers.push((cx.waker().clone(), epoch));
                Poll::Pending
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let state = Self::lock_state(&self.state);
        // Дизамбигуация: NetSocket реализует И WireSocket, И
        // AsyncUdpSocket (оба `local_addr`) — явный путь трейта +
        // явный дереф Arc (UFCS не коэрцитирует через Arc).
        WireSocket::local_addr(&*state.current)
    }
}

impl AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(HopIoPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let contents = transmit.contents;
        if contents.is_empty() {
            // Пустые датаграммы quinn не отправляет — защитный паритет
            // (прецедент `ObfsSocket::try_send`).
            return Ok(());
        }
        // Многосегментные Transmit обрабатываются тотально: каждый
        // сегмент — отдельная датаграмма на хоп-адрес (сегментация —
        // паритет `ObfsSocket::try_send`).
        let segment_size = transmit.segment_size.unwrap_or(contents.len());
        if segment_size == 0 || segment_size > contents.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hop: malformed transmit segments",
            ));
        }
        for chunk in contents.chunks(segment_size) {
            // `send_wire` перезаписывает порт назначения (модуль-док).
            self.send_wire(chunk, transmit.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut filled = 0usize;
        loop {
            if filled == bufs.len() {
                return Poll::Ready(Ok(filled));
            }
            let mut raw_guard = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
            let read = match self.poll_recv_wire(cx, &mut raw_guard[..]) {
                Poll::Ready(Ok(v)) => v,
                Poll::Ready(Err(e)) => {
                    // Толерантность ошибок — паритет `ObfsSocket`
                    // (инъекции фильтров / ICMP / мусор не роняют
                    // endpoint).
                    if recv_error_tolerable(&e) {
                        continue;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    return if filled > 0 {
                        Poll::Ready(Ok(filled))
                    } else {
                        Poll::Pending
                    };
                }
            };
            let (len, src) = read;
            if len == 0 {
                // Defensive: датаграммы нулевой длины — пропуск
                // (прецедент `ObfsSocket::poll_recv`).
                continue;
            }
            let Some(dst) = bufs.get_mut(filled) else {
                break;
            };
            // DerefMut-коэрция: &mut IoSliceMut → &mut [u8] (стабильно).
            let dst: &mut [u8] = dst;
            if len > dst.len() {
                // Не помещается в слот — дроп (QUIC ретрансмиттит;
                // легитимный трафик помещается).
                filled += 1;
                continue;
            }
            dst[..len].copy_from_slice(&raw_guard[..len]);
            meta[filled] = RecvMeta {
                // RX-rewrite: `src` из `poll_recv_wire` — логический
                // remote соединения (модуль-док «RX-rewrite source»);
                // фактический source (хоп-порт) quinn отбросил бы.
                addr: src,
                len,
                // Одна датаграмма на буфер: границы = весь буфер (GRO
                // отключён обфускацией/хопом одинаково — прецедент
                // `ObfsSocket::deliver`).
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            filled += 1;
        }
        Poll::Ready(Ok(filled))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        WireSocket::local_addr(self)
    }
}

/// Poller готовности к записи для [`HopSocket`]: по одному waker на
/// poller (контракт `create_io_poller` quinn); делегирует реестру
/// поколений [`HopSocket`] (модуль-док «Пробуждения после хопа»).
#[derive(Debug)]
struct HopIoPoller {
    socket: Arc<HopSocket>,
}

impl quinn::UdpPoller for HopIoPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Метод-синтаксис: авто-deref Arc → единственная реализация
        // `poll_send_ready` (WireSocket); UFCS с `&Arc` не разрешается.
        self.get_mut().socket.poll_send_ready(cx)
    }
}

// ---------------------------------------------------------------------------
// Случайность (безотbiasный rejection-sampling — прецедент
// `udp::random_packet_id`; официальные `rand.Intn` / `randv2.Int64N`)
// ---------------------------------------------------------------------------

/// Равномерное целое [0, bound) — безотbiasный rejection-sampling из
/// CSPRNG-байтов (прецедент `udp::random_packet_id`: точное совпадение
/// распределения с официальным `rand.Intn`).
fn random_below<R: Rng + ?Sized>(rng: &mut R, bound: u64) -> Result<u64> {
    debug_assert!(bound > 0);
    if bound <= 1 {
        return Ok(0);
    }
    // Порог: максимальное кратное bound, меньшее u64::MAX — значения
    // ≥ порога отбрасываются (хвостовое смещение устранено).
    let threshold = u64::MAX - (u64::MAX % bound);
    loop {
        let mut b = [0u8; 8];
        rng.fill_random(&mut b)?;
        let v = u64::from_be_bytes(b);
        if v < threshold {
            return Ok(v % bound);
        }
    }
}

/// Интервал хопа: равномерный [min, max] НАКЛЮЧИТЕЛЬНО (оффициальный
/// `HopIntervalConfig` + mihomo `nextHopInterval`:
/// `hopInterval + rand[0, hopIntervalMax−hopInterval]`).
fn sample_interval<R: Rng + ?Sized>(rng: &mut R, min: Duration, max: Duration) -> Result<Duration> {
    // as_nanos → u128; валидация `new` ограничивает 100 годами —
    // u64-каст безопасен (3.15e18 < u64::MAX ≈ 1.8e19).
    let min_nanos = min.as_nanos() as u64;
    let max_nanos = max.as_nanos() as u64;
    debug_assert!(max_nanos >= min_nanos);
    let span = max_nanos - min_nanos;
    // span + 1 может переполниться только при span = u64::MAX
    // (недостижимо при валидации ≤ 100 лет) — saturating как защита.
    let extra = random_below(rng, span.saturating_add(1))?;
    Ok(Duration::from_nanos(min_nanos + extra))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Wake;

    /// Детерминированный Rng: циклически отдаёт байты из заданной
    /// последовательности u64 (тесты rejection-sampling/интервалов).
    struct CyclingRng {
        values: Vec<u64>,
        next: usize,
    }

    impl CyclingRng {
        fn new(values: &[u64]) -> Self {
            Self {
                values: values.to_vec(),
                next: 0,
            }
        }
    }

    impl Rng for CyclingRng {
        fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
            assert_eq!(buf.len(), 8, "тестовый Rng — только u64-выборки");
            let v = self.values[self.next % self.values.len()];
            self.next += 1;
            buf.copy_from_slice(&v.to_be_bytes());
            Ok(())
        }
    }

    /// Waker-счётчик (пробуждения после хопа).
    #[derive(Debug)]
    struct WakeFlag {
        wakes: std::sync::atomic::AtomicUsize,
    }

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn wake_flag() -> Arc<WakeFlag> {
        Arc::new(WakeFlag {
            wakes: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Свободный локальный порт (для тест-листенеров).
    fn ephemeral_udp() -> std::net::UdpSocket {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        s.set_nonblocking(true).expect("nonblocking");
        s
    }

    fn cfg_with_ports(ports: &[u16]) -> HopConfig {
        HopConfig {
            ports: ports.to_vec(),
            interval: Duration::from_secs(30),
            interval_max: Duration::from_secs(30),
        }
    }

    fn server_addr() -> SocketAddr {
        "127.0.0.1:9".parse().expect("static test addr")
    }

    // --- валидация конфигурации (fail-closed) ---

    #[test]
    fn hop_config_validation_empty_ports() {
        let err = HopSocket::new(server_addr(), &cfg_with_ports(&[])).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    #[test]
    fn hop_config_validation_zero_interval() {
        let cfg = HopConfig {
            ports: vec![1],
            interval: Duration::ZERO,
            interval_max: Duration::from_secs(30),
        };
        let err = HopSocket::new(server_addr(), &cfg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    #[test]
    fn hop_config_validation_max_below_min() {
        let cfg = HopConfig {
            ports: vec![1],
            interval: Duration::from_secs(10),
            interval_max: Duration::from_secs(5),
        };
        let err = HopSocket::new(server_addr(), &cfg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    #[test]
    fn hop_config_validation_garbage_guard() {
        // > 100 лет — отклонение (диспетчерский garbage-guard дублируется
        // в крейте: защита от абсурдных хвостов).
        let cfg = HopConfig {
            ports: vec![1],
            interval: Duration::from_secs(MAX_INTERVAL_SECS + 1),
            interval_max: Duration::from_secs(MAX_INTERVAL_SECS + 1),
        };
        let err = HopSocket::new(server_addr(), &cfg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    }

    // --- адреса и начальный индекс ---

    #[tokio::test]
    async fn hop_addrs_are_server_ip_times_ports() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[500, 600, 700])).unwrap();
        assert_eq!(hop.addrs.len(), 3);
        for (i, p) in [500u16, 600, 700].iter().enumerate() {
            assert_eq!(hop.addrs[i], SocketAddr::new(server_addr().ip(), *p));
        }
        // Начальный индекс — в диапазоне (случайный; официализация
        // `addrIndex = rand.Intn(len)`).
        let idx = hop.current_hop_addr();
        assert!([500, 600, 700].contains(&idx.port()));
        assert_eq!(idx.ip(), server_addr().ip());
    }

    // --- случайность ---

    #[test]
    fn random_below_boundaries() {
        // bound = 1 → всегда 0 (без обращений к Rng).
        let mut rng = CyclingRng::new(&[42]);
        assert_eq!(random_below(&mut rng, 1).unwrap(), 0);
        // Хвостовой отбрас: u64::MAX ≥ порога (u64::MAX-1) → отброшено;
        // следующее значение 1 → 1 % 2 = 1.
        let mut rng = CyclingRng::new(&[u64::MAX, 1]);
        assert_eq!(random_below(&mut rng, 2).unwrap(), 1);
    }

    #[test]
    fn random_below_distribution_bounds() {
        // Значения строго [0, bound): циклический Rng с крайними u64.
        let mut rng = CyclingRng::new(&[u64::MAX, u64::MAX - 1, 7]);
        for _ in 0..50 {
            let v = random_below(&mut rng, 10).unwrap();
            assert!(v < 10);
        }
    }

    #[test]
    fn sample_interval_inclusive_bounds() {
        let min = Duration::from_secs(5);
        let max = Duration::from_secs(10);
        let span = max.as_nanos() as u64 - min.as_nanos() as u64;
        // Крайние CSPRNG-значения: хвост отбрасывается → обе границы
        // достижимы (0 → min; span → max).
        let mut rng = CyclingRng::new(&[u64::MAX, 0, span]);
        for _ in 0..30 {
            let d = sample_interval(&mut rng, min, max).unwrap();
            assert!(d >= min, "{d:?} < {min:?}");
            assert!(d <= max, "{d:?} > {max:?}");
        }
        // min == max → детерминированно min.
        let mut rng = CyclingRng::new(&[123]);
        let d = sample_interval(&mut rng, min, min).unwrap();
        assert_eq!(d, min);
    }

    // --- хоп: подмена поколений, prev-приём, пробуждения ---

    /// RX-поллинг с yield-циклом (прецедент obfs-тестов): реактор
    /// токio регистрирует готовность не мгновенно — одиночный poll
    /// сразу после `send_to` может вернуть `Pending`.
    async fn poll_recv_wire_yield(
        hop: &HopSocket,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        let flag = wake_flag();
        let waker = Waker::from(flag);
        let mut cx = Context::from_waker(&waker);
        for _ in 0..100 {
            match hop.poll_recv_wire(&mut cx, buf) {
                Poll::Ready(v) => return v,
                Poll::Pending => tokio::task::yield_now().await,
            }
        }
        panic!("RX не готов после 100 yield-итераций");
    }

    #[tokio::test]
    async fn hop_swaps_generation_and_keeps_prev_receiving() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2])).unwrap();
        let before = WireSocket::local_addr(&*hop).unwrap();
        hop.hop();
        let after = WireSocket::local_addr(&*hop).unwrap();
        assert_ne!(before, after, "хоп обязан сменить локальный сокет");
        // Prev-поколение сохраняет приём: пакет на его локальный адрес.
        let prev_local = {
            let state = HopSocket::lock_state(&hop.state);
            WireSocket::local_addr(&**state.prev.as_ref().expect("prev установлен")).unwrap()
        };
        let sender = ephemeral_udp();
        // Сокект биндится на 0.0.0.0:0 — `local_addr()` отдаёт
        // 0.0.0.0:port, который Windows ОТКЛОНЯЕТ как назначение
        // sendto (WSAEADDRNOTAVAIL 10049). Целевой адрес —
        // 127.0.0.1:<порт> (loopback-доставка на 0.0.0.0-сокет).
        let prev_target = SocketAddr::from(([127, 0, 0, 1], prev_local.port()));
        sender
            .send_to(b"to-prev", prev_target)
            .expect("send to prev");
        // RX через WireSocket: пакет из prev возвращается (пакеты
        // ЛЮБОГО source доставляются — фильтрации нет, официальная
        // ReadFrom-семантика), репортуемый source — логический remote
        // (RX-rewrite; модуль-док «RX-rewrite source»).
        let mut buf = [0u8; 64];
        let (len, src) = poll_recv_wire_yield(&hop, &mut buf)
            .await
            .expect("RX из prev-поколения");
        assert_eq!(&buf[..len], b"to-prev");
        assert_eq!(src, server_addr(), "RX-rewrite: source = logical_addr");
    }

    #[tokio::test]
    async fn hop_wakes_rx_waker() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2])).unwrap();
        let flag = wake_flag();
        // RX-регистрация: poll с waker-флагом → Pending (сокет пуст).
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 64];
        assert!(hop.poll_recv_wire(&mut cx, &mut buf).is_pending());
        let wakes_before = flag.wakes.load(Ordering::Relaxed);
        hop.hop();
        let wakes_after = flag.wakes.load(Ordering::Relaxed);
        assert!(
            wakes_after > wakes_before,
            "хоп обязан пробудить зарегистрированный RX-waker"
        );
    }

    #[tokio::test]
    async fn hop_loop_runs_and_close_stops_it() {
        let cfg = HopConfig {
            ports: vec![1, 2],
            interval: Duration::from_millis(20),
            interval_max: Duration::from_millis(20),
        };
        let hop = HopSocket::new(server_addr(), &cfg).unwrap();
        let before = WireSocket::local_addr(&*hop).unwrap();
        let task = hop.clone().start_hop_loop();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let after = WireSocket::local_addr(&*hop).unwrap();
        assert_ne!(before, after, "цикл хопа не сменил сокет за 150 мс");
        hop.close();
        task.abort();
        let _ = task.await;
        // close() → hop() no-op.
        let closed_local = WireSocket::local_addr(&*hop).unwrap();
        hop.hop();
        assert_eq!(closed_local, WireSocket::local_addr(&*hop).unwrap());
    }

    // --- TX: переписывание порта назначения ---

    #[tokio::test]
    async fn send_wire_rewrites_destination_port() {
        let l1 = ephemeral_udp();
        let l2 = ephemeral_udp();
        let p1 = l1.local_addr().unwrap().port();
        let p2 = l2.local_addr().unwrap().port();
        let cfg = cfg_with_ports(&[p1, p2]);
        let hop = HopSocket::new(server_addr(), &cfg).unwrap();
        // Индекс форсируем детерминированно (случайный — не для этого теста).
        {
            let mut state = HopSocket::lock_state(&hop.state);
            state.addr_index = 0;
        }
        assert_eq!(hop.current_hop_addr().port(), p1);
        hop.send_wire(b"hop-p1", server_addr()).unwrap();
        let mut buf = [0u8; 32];
        l1.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let n = l1.recv(&mut buf).expect("пакет на порту p1");
        assert_eq!(&buf[..n], b"hop-p1");
        {
            let mut state = HopSocket::lock_state(&hop.state);
            state.addr_index = 1;
        }
        assert_eq!(hop.current_hop_addr().port(), p2);
        hop.send_wire(b"hop-p2", server_addr()).unwrap();
        let n = l2.recv(&mut buf).expect("пакет на порту p2");
        assert_eq!(&buf[..n], b"hop-p2");
    }

    // --- RX: поколения + отсутствие фильтрации + RX-rewrite ---

    #[tokio::test]
    async fn poll_recv_reads_current_generation_and_rewrites_source() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2])).unwrap();
        let current_local = WireSocket::local_addr(&*hop).unwrap();
        let sender = ephemeral_udp();
        // См. комментарий в `hop_swaps_generation_and_keeps_prev_receiving`:
        // назначение — 127.0.0.1:<порт> (0.0.0.0 как назначение
        // отклоняется Windows).
        let target = SocketAddr::from(([127, 0, 0, 1], current_local.port()));
        sender.send_to(b"cur", target).unwrap();
        let mut buf = [0u8; 64];
        let (len, src) = poll_recv_wire_yield(&hop, &mut buf)
            .await
            .expect("RX текущего поколения");
        assert_eq!(&buf[..len], b"cur");
        // Пакет ЛЮБОГО source доставлен (отбрасывания нет — официальная
        // ReadFrom-семантика), но репортуемый source — логический remote
        // (RX-rewrite; модуль-док «RX-rewrite source»).
        assert_eq!(src, server_addr());
    }

    #[tokio::test]
    async fn async_udp_poll_recv_reports_logical_addr() {
        // Уровень AsyncUdpSocket (то, что потребляет quinn): RecvMeta.addr
        // — логический remote, а не фактический source хоп-сокета.
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2])).unwrap();
        let current_local = WireSocket::local_addr(&*hop).unwrap();
        let sender = ephemeral_udp();
        let target = SocketAddr::from(([127, 0, 0, 1], current_local.port()));
        sender.send_to(b"meta", target).unwrap();
        let flag = wake_flag();
        let waker = Waker::from(flag);
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        let mut meta = [RecvMeta::default(); 1];
        let mut filled = 0;
        for _ in 0..100 {
            match AsyncUdpSocket::poll_recv(&*hop, &mut cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(n)) => {
                    filled = n;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("poll_recv: {e}"),
                Poll::Pending => tokio::task::yield_now().await,
            }
        }
        assert_eq!(filled, 1, "датаграмма доставлена");
        assert_eq!(&buf[..meta[0].len], b"meta");
        assert_eq!(
            meta[0].addr,
            server_addr(),
            "RecvMeta.addr — логический remote (RX-rewrite)"
        );
        assert_eq!(meta[0].stride, meta[0].len);
    }

    #[tokio::test]
    async fn logical_addr_stable_across_hops() {
        // logical_addr (= server_addr) неизменен через хопы; RX-rewrite
        // сохраняется для prev-поколения.
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2, 3])).unwrap();
        assert_eq!(hop.logical_addr, server_addr());
        hop.hop();
        assert_eq!(hop.logical_addr, server_addr());
        let prev_local = {
            let state = HopSocket::lock_state(&hop.state);
            WireSocket::local_addr(&**state.prev.as_ref().expect("prev установлен")).unwrap()
        };
        let sender = ephemeral_udp();
        sender
            .send_to(
                b"prev2",
                SocketAddr::from(([127, 0, 0, 1], prev_local.port())),
            )
            .unwrap();
        let mut buf = [0u8; 64];
        let (len, src) = poll_recv_wire_yield(&hop, &mut buf)
            .await
            .expect("RX из prev-поколения после хопа");
        assert_eq!(&buf[..len], b"prev2");
        assert_eq!(src, server_addr(), "RX-rewrite переживает хоп");
    }

    #[tokio::test]
    async fn obfs_stack_preserves_logical_source_rewrite() {
        // Комбинированный стек R2: quinn → ObfsSocket → HopSocket → net.
        // Форма DNAT-стенда: logical remote ≠ хоп-порт (сервер на
        // отдельном порту); эхо приходит С Портa сервера — стек обязан
        // репортить logical_addr (RX-rewrite переживает obfs-слой:
        // ObfsSocket::deliver берёт source из нижележащего WireSocket).
        use crate::obfs::{ObfsConfig, ObfsSocket};
        let pw = ObfsConfig::Salamander {
            password: "combined-stack-pw".into(),
        };
        // «Сервер»: obfs-сокет на отдельном порту.
        let server_net: Arc<dyn crate::wire::WireSocket> =
            Arc::new(crate::wire::NetSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap());
        let server_wire_addr = server_net.local_addr().unwrap();
        let server = Arc::new(ObfsSocket::new(server_net, &pw).unwrap());
        // Клиент: logical remote ≠ хоп-порт (форма DNAT).
        let logical: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let hop = HopSocket::new(logical, &cfg_with_ports(&[server_wire_addr.port()])).unwrap();
        let client = Arc::new(ObfsSocket::new(hop, &pw).unwrap());
        // Пакет в стиле QUIC (длинный заголовок).
        let mut packet: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
        packet[0] |= 0xc0;
        let transmit = Transmit {
            destination: logical, // хоп перезапишет на хоп-порт
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        client.try_send(&transmit).unwrap();
        // Сервер получает деобфусцированные данные; source = хоп-сокет
        // клиента (фактический — обёртка сервера над NetSocket без rewrite).
        let mut buf = vec![0u8; 2048];
        let mut bufs = [IoSliceMut::new(&mut buf[..])];
        let mut meta = [RecvMeta::default()];
        let client_hop_local = {
            let mut got = 0;
            for _ in 0..100 {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                match server.poll_recv(&mut cx, &mut bufs, &mut meta) {
                    Poll::Ready(Ok(n)) => {
                        got = n;
                        break;
                    }
                    Poll::Ready(Err(e)) => panic!("server poll_recv: {e}"),
                    Poll::Pending => tokio::task::yield_now().await,
                }
            }
            assert_eq!(got, 1, "датаграмма не доставлена серверу");
            meta[0].addr
        };
        assert_eq!(buf[..meta[0].len], packet[..], "деобфускация не совпала");
        // Эхо С ПОРТА сервера (source ≠ logical на клиенте).
        let echo = Transmit {
            destination: client_hop_local,
            ecn: None,
            contents: &packet,
            segment_size: None,
            src_ip: None,
        };
        server.try_send(&echo).unwrap();
        // Стек клиента: RecvMeta.addr = logical (RX-rewrite переживает obfs).
        let mut buf_rx = vec![0u8; 2048];
        let mut bufs_rx = [IoSliceMut::new(&mut buf_rx[..])];
        let mut got = 0;
        for _ in 0..100 {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match client.poll_recv(&mut cx, &mut bufs_rx, &mut meta) {
                Poll::Ready(Ok(n)) => {
                    got = n;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("client poll_recv: {e}"),
                Poll::Pending => tokio::task::yield_now().await,
            }
        }
        assert_eq!(got, 1, "эхо не доставлено стеку клиента");
        assert_eq!(buf_rx[..meta[0].len], packet[..], "эхо не совпало");
        assert_ne!(
            meta[0].addr, server_wire_addr,
            "source не должен остаться портом сервера"
        );
        assert_eq!(
            meta[0].addr, logical,
            "RX-rewrite через obfs: source = logical_addr"
        );
    }

    // --- AsyncUdpSocket: сегментация try_send ---

    #[tokio::test]
    async fn try_send_empty_contents_is_noop() {
        // Пустой Transmit — Ok(()) (защитный паритет обфускации).
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1])).unwrap();
        let t = Transmit {
            destination: server_addr(),
            ecn: None,
            contents: &[],
            segment_size: None,
            src_ip: None,
        };
        assert!(hop.try_send(&t).is_ok());
    }

    #[tokio::test]
    async fn try_send_malformed_segments_rejected() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1])).unwrap();
        let contents = [1u8; 4];
        let t = Transmit {
            destination: server_addr(),
            ecn: None,
            contents: &contents,
            segment_size: Some(0),
            src_ip: None,
        };
        let err = hop.try_send(&t).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn hop_debug_reports_ports_without_secrets() {
        let hop = HopSocket::new(server_addr(), &cfg_with_ports(&[1, 2, 3])).unwrap();
        let dbg = format!("{hop:?}");
        assert!(dbg.contains("ports"), "{dbg}");
        assert!(dbg.contains('3'), "{dbg}");
    }
}
