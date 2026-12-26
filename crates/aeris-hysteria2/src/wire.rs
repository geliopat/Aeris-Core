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

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};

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
}

impl NetSocket {
    /// Bind + nonblocking + duplicate-дескриптор (порядок операций — как
    /// в `connect` до A4.2: tokio требует nonblocking до `from_std`).
    pub(crate) fn bind(bind: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let raw = socket.try_clone()?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self { io, raw })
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
