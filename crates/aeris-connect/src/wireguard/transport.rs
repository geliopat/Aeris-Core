//! Шов датаграммного транспорта WG-сессии (срез 12-17-ii-b, стадия 4):
//! сессия [`WireGuardSession`](super::WireGuardSession) говорит
//! ДАТАГРАММАМИ — носитель решает, КУДА они идут:
//!
//! 1. [`SocketTransport`] — прод-дефолт: привязанный UDP-сокет +
//!    зарезолвленный эндпоинт (форма до 12-17-ii-b; `send_to`/`recv`
//!    с политикой таймаута вызывающей стороны);
//! 2. синхронный мост поверх UDP-сессии несущего прокси
//!    (каскад `dialer-proxy`, паритет mihomo `net.Dialer` @
//!    `af0c8cd6`: `option.NewDialer(DialOptions())` — шов к нижнему
//!    `net.Conn` эндпоинта) — носитель живёт в `aeris-core`
//!    (прецедент моста `tun_bridge`: очереди без новых потоков).
//!
//! Границы (честные, НЕ выдуманные):
//! - таймаут-политика присваивается вызывающей стороной
//!   (`set_recv_timeout`): сокет-транспорт владеет ею, очневые мосты
//!   игнорируют (период опроса вызывающей стороны владеет простоем —
//!   `Ok(None)` при пустой очереди);
//! - `peer_ip` — IP эндпоинта для源-адреса деинкапсуляции
//!   (boringtun: реплей-защита/анти-сплайсинг).

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Датаграммный транспорт WG-сессии (шов 12-17-ii-b).
///
/// Семантика — контракт `WireGuardSession` (докем сессии): сессия
/// никогда не спавнит задач и не блокируется дольше одного `recv`;
/// `Ok(None)` = «сейчас пусто» (политика дедлайна вызывающей
/// стороны), ошибки транспорта — типизированы (скрытых путей нет,
/// AGENTS §3.3).
pub trait WgTransport {
    /// Отправить один датаграмм к эндпоинту туннеля.
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()>;

    /// Принять один датаграмм; `Ok(None)` — сейчас пусто (таймаут
    /// сокета/пустая очередь моста).
    fn recv_datagram(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// IP эндпоинта пира (源-адрес деинкапсуляции boringtun).
    fn peer_ip(&self) -> IpAddr;

    /// Политика read-таймаута (см. докем модуля).
    fn set_recv_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;

    /// Смена эндпоинта датаграмм (12-47A P7-A3 — паритет mihomo
    /// `updateServerAddr` @ `wireguard.go:609-626`: пере-резолв домена
    /// по интервалу + ре-адресовка устройства). Сокет-транспорт меняет
    /// `peer_addr`; носители, НЕ владеющие эндпоинтом (каскад
    /// `dialer-proxy`), отказывают типизированно. Swap согласован с
    /// boringtun без её коаперации: `peer_ip` консумируется
    /// ПОДАТУФЕКТНО (`decapsulate(Some(transport.peer_ip()), ...)`,
    /// сессия) — реплей-защита опирается на текущий адрес.
    fn set_endpoint(&mut self, addr: SocketAddr) -> io::Result<()>;
}

/// Сокет-транспорт (прод-дефолт): привязанный UDP-сокет +
/// зарезолвленный эндпоинт (форма до 12-17-ii-b).
pub struct SocketTransport {
    socket: UdpSocket,
    peer_addr: SocketAddr,
}

impl SocketTransport {
    /// Транспорт над парой «сокет + эндпоинт» (форма
    /// `WireGuardSession::with_socket` до шва).
    #[must_use]
    pub fn new(socket: UdpSocket, peer_addr: SocketAddr) -> Self {
        Self { socket, peer_addr }
    }
}

impl WgTransport for SocketTransport {
    fn send_datagram(&mut self, buf: &[u8]) -> io::Result<()> {
        self.socket.send_to(buf, self.peer_addr).map(|_| ())
    }

    fn recv_datagram(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.socket.recv(buf) {
            Ok(n) => Ok(Some(n)),
            // Политика дедлайна вызывающей стороны владеет таймаутом
            // (контракт сессии): «сейчас пусто», НЕ ошибка.
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn peer_ip(&self) -> IpAddr {
        self.peer_addr.ip()
    }

    fn set_recv_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn set_endpoint(&mut self, addr: SocketAddr) -> io::Result<()> {
        // 12-47A P7-A3: ре-адресовка — `send_to` консумирует
        // `peer_addr` на каждый датаграмм (своп виден сразу).
        self.peer_addr = addr;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Лупбэк-датаграммы: send → recv (форма сокета-транспорта).
    #[test]
    fn socket_transport_roundtrips_datagrams() {
        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let receiver_addr = receiver.local_addr().expect("addr receiver");
        let mut tx = SocketTransport::new(sender, receiver_addr);
        tx.send_datagram(b"wg frame").expect("отправка");
        // Приёмник: `recv` не использует эндпоинт — форма формальна.
        let mut rx = SocketTransport::new(receiver, "127.0.0.1:1".parse().expect("эндпоинт"));
        let mut buf = [0u8; 64];
        let n = rx
            .recv_datagram(&mut buf)
            .expect("приём")
            .expect("датаграмма");
        assert_eq!(n, b"wg frame".len());
        assert_eq!(&buf[..n], b"wg frame");
    }

    /// Таймаут сокета → `Ok(None)` (политика вызывающей стороны).
    #[test]
    fn socket_timeout_maps_to_none() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let mut transport = SocketTransport::new(socket, "127.0.0.1:9".parse().expect("эндпоинт"));
        transport
            .set_recv_timeout(Some(Duration::from_millis(1)))
            .expect("таймаут");
        let mut buf = [0u8; 64];
        assert!(transport.recv_datagram(&mut buf).expect("приём").is_none());
    }

    /// 12-47A P7-A3: `set_endpoint` — ре-адресовка транспорта
    /// (паритет mihomo `updateServerAddr`): `peer_ip` консумируется
    /// новым сразу (бессокетный своп — без перепривязки).
    #[test]
    fn set_endpoint_repoints_transport() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let mut transport =
            SocketTransport::new(socket, "203.0.113.7:51820".parse().expect("эндпоинт"));
        transport
            .set_endpoint("198.51.100.9:443".parse().expect("новый эндпоинт"))
            .expect("своп");
        assert_eq!(
            transport.peer_ip(),
            IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9))
        );
    }

    /// `peer_ip` — IP эндпоинта (не порт).
    #[test]
    fn peer_ip_is_the_endpoint_address() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let transport =
            SocketTransport::new(socket, "203.0.113.7:51820".parse().expect("эндпоинт"));
        assert_eq!(
            transport.peer_ip(),
            IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7))
        );
    }
}
