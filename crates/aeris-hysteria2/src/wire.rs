//! Абстракция нижележащего UDP-сокета для обёрток транспорт-стека (срез
//! A4.2): [`WireSocket`] — минимальный интерфейс «одна датаграмма TX /
//! одна датаграмма RX», которым владеют [`NetSocket`] (прямой сокет) и
//! [`HopSocket`](crate::hop::HopSocket) (port hopping: несколько
//! поколений сокетов + переписывание порта назначения).
//!
//! Порядок обёрток (контракт A4 R2): quinn → `ObfsSocket` → `HopSocket` →
//! net. Обфускация преобразует байты пакета пер-пакетно (без состояния
//! между пакетами — salamander/gecko), хоп решает адресацию/сокет; при
//! чтении хоп отдаёт пакеты из current/prev в обф. [`ObfsSocket`]
//! делегирует сетевой доступ [`WireSocket`], [`HopSocket`] —
//! [`NetSocket`]-поколениям.
//!
//! Семантика толерантности ошибок отправки — паритет quinn-udp
//! (`windows.rs` `send`) и [`ObfsSocket::send_wire`]: всё кроме
//! `WouldBlock` = потеря пакета (инъекции фильтров / ICMP), соединение
//! не роняем.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// Буфер сырого приёма (тот же размер, что у поколений [`HopSocket`]
/// и обфускации — прецедент `RAW_BUF_SIZE`).
const RAW_BUF_SIZE: usize = 2048;

/// Исход приёма с дедлайном (фаза realm: STUN-дедлайны попыток).
pub(crate) enum RecvError {
    /// Дедлайн истёк (паритет Go `E.IsTimeout` — НЕ ошибка).
    Timeout,
    /// Иная ошибка приёма (паритет: фатальна для попыток STUN).
    Io(io::Error),
}

/// Минимальный сетевой интерфейс одного поколения сокета (см. модуль-док).
pub(crate) trait WireSocket: Send + Sync + std::fmt::Debug + 'static {
    /// Отправка одной СЫРОЙ wire-датаграммы (сегментация — на вызывающей
    /// стороне). `destination` — адрес, переданный вызывающей стороной
    /// (для [`HopSocket`](crate::hop::HopSocket) порт может быть
    /// перезаписан на хоп-адрес).
    fn send_wire(&self, wire: &[u8], destination: SocketAddr) -> io::Result<()>;

    /// Приём одной сырой датаграммы в `buf`; на `Pending` — регистрация
    /// waker-а вызывающего. Возвращает `(len, src)` — src-адрес НЕ
    /// фильтруется (оффициальная udphop-семантика: «performance
    /// reasons»).
    fn poll_recv_wire(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>>;

    /// Готовность к записи (контракт `quinn::UdpPoller`): на `Pending` —
    /// регистрация waker-а.
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Локальный адрес текущего поколения.
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// Windows WSAEMSGSIZE: входящий датаграмм больше буфера приёма (мусор —
/// дроп, не ошибка соединения).
#[cfg(windows)]
pub(crate) const WSAEMSGSIZE: i32 = 10040;

/// Толерантность ошибок приёма (паритет quinn `poll_socket` + прецедент
/// `ObfsSocket::poll_recv`): инъекции фильтров / ICMP (`ConnectionReset`),
/// гонка готовностей (`WouldBlock`) и мусор (WSAEMSGSIZE) — не роняют
/// endpoint.
pub(crate) fn recv_error_tolerable(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::ConnectionReset || e.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(windows)]
    if e.raw_os_error() == Some(WSAEMSGSIZE) {
        return true;
    }
    false
}

/// Прямой UDP-сокет: два дескриптора одного эндпоинта — `io` (tokio,
/// приём через реактор) + `raw` (std, `try_clone`/`WSADuplicateSocketW` —
/// отправка сырым `send_to`: ядро докладывает `WSAEWOULDBLOCK` напрямую,
/// без зависимости от состояния готовности реактора токio — прецедент
/// [`ObfsSocket`](crate::obfs::ObfsSocket) до рефакторинга A4.2).
#[derive(Debug)]
pub(crate) struct NetSocket {
    io: tokio::net::UdpSocket,
    raw: std::net::UdpSocket,
    /// Scratch сырого приёма для [`AsyncUdpSocket`] импл (паттерн
    /// поколений [`HopSocket`](crate::hop::HopSocket) — один буфер на
    /// сокет; гонка блокировок невозможна: один poll-владелец).
    rx_scratch: Mutex<[u8; RAW_BUF_SIZE]>,
}

impl NetSocket {
    /// Bind + nonblocking + duplicate-дескриптор (порядок операций — как
    /// в `connect` до A4.2: tokio требует nonblocking до `from_std`).
    pub(crate) fn bind(bind: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let raw = socket.try_clone()?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self {
            io,
            raw,
            rx_scratch: Mutex::new([0u8; RAW_BUF_SIZE]),
        })
    }

    /// Сырая отправка с толерантностью ошибок (модуль-док): всё кроме
    /// `WouldBlock` = потеря пакета.
    fn send_raw(&self, wire: &[u8], destination: SocketAddr) -> io::Result<()> {
        match self.raw.send_to(wire, destination) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(_) => Ok(()),
        }
    }

    /// Строгая отправка (фаза realm: STUN-дискавери — ошибки
    /// transmit-а накапливаются, паритет `transmitSTUNRequests`:
    /// `conn.WriteTo` с обработкой ошибки).
    pub(crate) fn send_strict(&self, wire: &[u8], destination: SocketAddr) -> io::Result<()> {
        self.raw.send_to(wire, destination).map(|_| ())
    }

    /// Приём одной датаграммы с абсолютным дедлайном (фаза realm:
    /// попытки STUN и цикл punch). `Timeout` — дедлайн истёк (паритет
    /// Go `E.IsTimeout`); `Io` — иная ошибка (паритет: фатальна).
    pub(crate) async fn recv_until(
        &self,
        deadline: tokio::time::Instant,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr), RecvError> {
        match tokio::time::timeout_at(deadline, self.io.recv_from(buf)).await {
            Err(_) => Err(RecvError::Timeout),
            Ok(Err(e)) => Err(RecvError::Io(e)),
            Ok(Ok((len, addr))) => Ok((len, addr)),
        }
    }
}

impl WireSocket for NetSocket {
    fn send_wire(&self, wire: &[u8], destination: SocketAddr) -> io::Result<()> {
        self.send_raw(wire, destination)
    }

    fn poll_recv_wire(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        match self.io.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => {
                let len = read_buf.filled().len();
                Poll::Ready(Ok((len, addr)))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_send_ready(cx)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

// ---------------------------------------------------------------------------
// AsyncUdpSocket для NetSocket (фаза realm A4.3): победивший punch
// сокет становится сокетом QUIC-эндпоинта напрямую (когда обфускация
// НЕ включена). Паттерн — [`HopSocket`](crate::hop::HopSocket) (тот же
// scratch-буфер, та же толерантность ошибок приёма).
// ---------------------------------------------------------------------------

impl AsyncUdpSocket for NetSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(NetIoPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let contents = transmit.contents;
        if contents.is_empty() {
            // Пустые датаграммы quinn не отправляет — защитный паритет
            // (прецедент `HopSocket::try_send` / `ObfsSocket::try_send`).
            return Ok(());
        }
        // raw-сокет: quinn НЕ выставляет segment_size (сегментация —
        // фича обёрток); ветка — защитный паритет с `HopSocket`.
        let segment_size = transmit.segment_size.unwrap_or(contents.len());
        if segment_size == 0 || segment_size > contents.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "net: malformed transmit segments",
            ));
        }
        for chunk in contents.chunks(segment_size) {
            // Толерантность отправки — паритет quinn-udp (модуль-док).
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
                    // Толерантность — паритет `HopSocket::poll_recv`
                    // (инъекции фильтров / ICMP / мусор).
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
                continue;
            }
            let Some(dst) = bufs.get_mut(filled) else {
                break;
            };
            let dst: &mut [u8] = dst;
            if len > dst.len() {
                // Не помещается в слот — дроп (QUIC ретрансмиттит).
                filled += 1;
                continue;
            }
            dst[..len].copy_from_slice(&raw_guard[..len]);
            meta[filled] = RecvMeta {
                addr: src,
                len,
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

/// Poller готовности к записи для [`NetSocket`]: делегирует
/// `poll_send_ready` (контракт `create_io_poller` quinn — по одному
/// waker на poller; паттерн [`HopSocket`](crate::hop::HopSocket)).
#[derive(Debug)]
struct NetIoPoller {
    socket: Arc<NetSocket>,
}

impl UdpPoller for NetIoPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().socket.poll_send_ready(cx)
    }
}
