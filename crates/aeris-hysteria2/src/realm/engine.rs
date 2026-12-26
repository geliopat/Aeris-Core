//! Punch-движок Hysteria2 Realms (срез A4.3; чистая комната — эталон
//! `sing-quic/hysteria2/realm/punch_engine.go`).
//!
//! * `candidate_punch_addrs`: валидный AddrPort, порт ≠ 0, дедуп
//!   (порядок сохраняется); затем symmetric-NAT-экспансия.
//! * Symmetric-NAT-экспансия (ТОЛЬКО IPv4): порты по IP; сортировка
//!   и дедуп; если ≥ 2 порта и макс. разрыв ≤ 4 («predictable
//!   группа») → диапазон `[min, max+4]` (кап 65535), добавить
//!   невиданные, ≤ 32 новых на IP.
//! * `Punch`: таймаут 10s; интервал 100ms; сразу (nextSend = now) —
//!   Hello всем кандидатам, далее каждый интервал; приём с
//!   дедлайном = min(nextSend, общий дедлайн); таймаут приёма →
//!   цикл; декод-ошибка → пропуск; валидный пакет → если Hello —
//!   ответить Ack пирову; вернуть (peer, type) — ПЕРВЫЙ валидный.
//!   Буфер приёма 1057 (MAX_PACKET_LEN).
//!
//! Отклонения (задокументированы):
//! * Длительности таймаута/интервала — инъектируемы ([`PunchTiming`],
//!   D-54 тестируемость); прод-значения = константы паритета.
//! * Экспансия: Go-порядок итерации `map[netip.Addr]` СЛУЧАЙН; мы
//!   используем порядок первого появления IP (детерминизм; множество
//!   результатов идентично).
//! * Отправка punch-пакетов: ошибки игнорируются (паритет `_, _ =
//!   conn.WriteTo`); не-блокирующий `send_to` при переполнении буфера
//!   ядра вернул бы `WouldBlock` → пакет потерян (Go блокировался бы);
//!   крайний случай под давлением буфера.
//! * Случайность кодирования пакетов — внутренний [`crate::OsRng`]
//!   (parallel-задачи гонки не могут шарить `&mut dyn Rng`; качество
//!   = OS CSPRNG, паритет глобального rand эталона).
//! * Читающая ошибка не-тайп-класса — фатальна «punch read» (паритет
//!   `E.Cause(readErr, "punch read")`): на Windows датаграмма больше
//!   буфера даёт WSAEMSGSIZE — BOTH эталон и мы падаем (parity).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::realm::punch::{
    MAX_PACKET_LEN, PUNCH_ACK, PUNCH_HELLO, PunchMetadata, decode_punch_packet, encode_punch_packet,
};
use crate::wire::{NetSocket, WireSocket};
use crate::{Error, ErrorKind, Result};

/// Таймаут гонки punch (эталон `punchTimeout`).
pub(crate) const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Интервал ретрансляции Hello (эталон `punchInterval`).
pub(crate) const PUNCH_INTERVAL: Duration = Duration::from_millis(100);

/// Максимальный разрыв портов «predictable группы» (эталон
/// `symmetricNATPortGap`).
const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
/// Extra-порты за максимумом группы (эталон `symmetricNATExtraPorts`).
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
/// Максимум добавлений на один IPv4 (эталон
/// `symmetricNATMaxPortsPerHost`).
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

/// Длительности цикла punch (инъекция для тестов; прод — константы
/// паритета [`PUNCH_TIMEOUT`] / [`PUNCH_INTERVAL`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PunchTiming {
    pub(crate) timeout: Duration,
    pub(crate) interval: Duration,
}

impl PunchTiming {
    /// Значения паритета (эталонные константы).
    #[must_use]
    pub(crate) fn production() -> Self {
        Self {
            timeout: PUNCH_TIMEOUT,
            interval: PUNCH_INTERVAL,
        }
    }
}

/// Результат успешного punch (эталон `PunchResult`): адрес пира +
/// тип принятого пакета.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PunchResult {
    pub(crate) peer_addr: SocketAddr,
    pub(crate) packet_type: u8,
}

/// Отправка одного punch-пакета; ошибки кодирования/отправки
/// игнорируются (паритет `sendPunchPacket`: `_, _ =`).
fn send_punch_packet(
    socket: &NetSocket,
    address: SocketAddr,
    packet_type: u8,
    metadata: &PunchMetadata,
) {
    let mut rng = crate::OsRng;
    let Ok(packet) = encode_punch_packet(&mut rng, packet_type, metadata) else {
        return;
    };
    // Паритет `_, _ = conn.WriteTo(...)`: ошибки отправки игнорируются.
    let _ = WireSocket::send_wire(socket, &packet, address);
}

/// Отправка Hello всем кандидатам (паритет `sendPunchPackets`).
fn send_punch_packets(
    socket: &NetSocket,
    addresses: &[SocketAddr],
    packet_type: u8,
    metadata: &PunchMetadata,
) {
    for address in addresses {
        send_punch_packet(socket, *address, packet_type, metadata);
    }
}

/// Кандидаты punch (эталон `candidatePunchAddrs`): валидный адрес,
/// порт ≠ 0, дедуп с сохранением порядка + symmetric-NAT-экспансия.
#[must_use]
pub(crate) fn candidate_punch_addrs(peer_addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(peer_addresses.len());
    let mut candidates: Vec<SocketAddr> = Vec::with_capacity(peer_addresses.len());
    for address in peer_addresses {
        if address.port() == 0 {
            continue;
        }
        if seen.contains(address) {
            continue;
        }
        seen.push(*address);
        candidates.push(*address);
    }
    expand_symmetric_nat_candidates(&mut candidates, &mut seen);
    candidates
}

/// Symmetric-NAT-экспансия (эталон `expandSymmetricNATCandidates`):
/// только IPv4; группы «predictable» портов (≥ 2, разрыв ≤ 4)
/// расширяются до `[min, max+4]` (кап 65535), ≤ 32 добавлений на IP.
///
/// Порядок групп — первое появление IP (отклонение: Go-порядок map
/// случаен; множество результатов идентично — см. модуль-док).
fn expand_symmetric_nat_candidates(candidates: &mut Vec<SocketAddr>, seen: &mut Vec<SocketAddr>) {
    // Порты по IPv4 в порядке первого появления IP.
    let mut groups: Vec<(Ipv4Addr, Vec<u16>)> = Vec::new();
    for address in candidates.iter() {
        if let SocketAddr::V4(v4) = address {
            let ip = *v4.ip();
            match groups.iter_mut().find(|(g, _)| *g == ip) {
                Some((_, ports)) => ports.push(v4.port()),
                None => groups.push((ip, vec![v4.port()])),
            }
        }
    }
    for (ip, ports) in groups {
        // uniqueSortedPorts: сортировка + дедуп.
        let mut sorted = ports;
        sorted.sort_unstable();
        sorted.dedup();
        if !predictable_port_group(&sorted) {
            continue;
        }
        let start = usize::from(sorted[0]);
        let end = (usize::from(*sorted.last().expect("предикат ≥ 2"))
            + usize::from(SYMMETRIC_NAT_EXTRA_PORTS))
        .min(65535);
        let mut added = 0usize;
        for port in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            // port ≤ end ≤ 65535 — сужение безопасно.
            let address = SocketAddr::V4(SocketAddrV4::new(ip, port as u16));
            if seen.contains(&address) {
                continue;
            }
            seen.push(address);
            candidates.push(address);
            added += 1;
        }
    }
}

/// «Predictable группа» (эталон `predictablePortGroup`): ≥ 2 порта и
/// каждый соседний разрыв ≤ [`SYMMETRIC_NAT_PORT_GAP`].
fn predictable_port_group(ports: &[u16]) -> bool {
    if ports.len() < 2 {
        return false;
    }
    ports
        .windows(2)
        .all(|w| w[1].saturating_sub(w[0]) <= SYMMETRIC_NAT_PORT_GAP)
}

/// Цикл punch (эталон `Punch`): ретрансляция Hello каждые
/// [`PunchTiming::interval`] до [`PunchTiming::timeout`]; приём с
/// дедлайном min(nextSend, общий дедлайн); первый валидный пакет —
/// результат (Hello → ответный Ack пирову).
///
/// # Errors
/// [`ErrorKind::Io`] — «no compatible peer addresses» (пустые
/// кандидаты), «punch timeout» (дедлайн), «punch read» (ошибка
/// приёма не-тайп-класса).
pub(crate) async fn punch(
    socket: &NetSocket,
    peer_addresses: &[SocketAddr],
    metadata: &PunchMetadata,
    timing: PunchTiming,
) -> Result<PunchResult> {
    let candidates = candidate_punch_addrs(peer_addresses);
    if candidates.is_empty() {
        return Err(Error::new(ErrorKind::Io, "no compatible peer addresses"));
    }

    let start = Instant::now();
    let deadline = start + timing.timeout;
    let mut next_send = start;
    let mut buffer = [0u8; MAX_PACKET_LEN];
    loop {
        if Instant::now() >= deadline {
            return Err(Error::new(ErrorKind::Io, "punch timeout"));
        }
        let now = Instant::now();
        if now >= next_send {
            send_punch_packets(socket, &candidates, PUNCH_HELLO, metadata);
            next_send = now + timing.interval;
        }
        // Дедлайн приёма = min(nextSend, общий дедлайн) — паритет
        // `deadline := nextSend; ctxDeadline.Before(deadline) → ...`.
        let recv_deadline = tokio::time::Instant::from_std(next_send.min(deadline));
        match socket.recv_until(recv_deadline, &mut buffer).await {
            Err(crate::wire::RecvError::Timeout) => continue,
            Err(crate::wire::RecvError::Io(e)) => {
                return Err(Error::with_context(
                    ErrorKind::Io,
                    "punch read",
                    e.to_string(),
                ));
            }
            Ok((len, peer_addr)) => {
                let packet_type = match decode_punch_packet(&buffer[..len], metadata) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if packet_type == PUNCH_HELLO {
                    send_punch_packet(socket, peer_addr, PUNCH_ACK, metadata);
                }
                return Ok(PunchResult {
                    peer_addr,
                    packet_type,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
    }

    #[test]
    fn candidates_dedup_and_port_zero() {
        // Дедуп с сохранением порядка; порт 0 — пропуск.
        let peers = vec![
            v4([1, 1, 1, 1], 100),
            v4([1, 1, 1, 1], 100), // дубликат
            v4([2, 2, 2, 2], 0),   // порт 0 — пропуск
            v4([1, 1, 1, 1], 101),
        ];
        let c = candidate_punch_addrs(&peers);
        // Экспансия: группа [100,101] predictable (разрыв 1 ≤ 4) →
        // диапазон 100..=105, новые: 102..105 (4 порта).
        assert_eq!(c.len(), 2 + 4);
        assert_eq!(c[0], v4([1, 1, 1, 1], 100));
        assert_eq!(c[1], v4([1, 1, 1, 1], 101));
        assert!(c.contains(&v4([1, 1, 1, 1], 105)));
        assert!(!c.contains(&v4([2, 2, 2, 2], 0)));
    }

    #[test]
    fn candidates_empty() {
        assert!(candidate_punch_addrs(&[]).is_empty());
        assert!(candidate_punch_addrs(&[v4([9, 9, 9, 9], 0)]).is_empty());
    }

    #[test]
    fn expansion_threshold_gap_4() {
        // Разрыв ровно 4 — predictable: группа {1000, 1004} →
        // диапазон [1000, 1008]; видены 1000/1004 → новых 7
        // (1001..1003, 1005..1008).
        let peers = vec![v4([3, 3, 3, 3], 1000), v4([3, 3, 3, 3], 1004)];
        let c = candidate_punch_addrs(&peers);
        assert_eq!(c.len(), 2 + 7);
        assert!(c.contains(&v4([3, 3, 3, 3], 1008)));
        // Разрыв 5 — НЕ predictable: только исходные.
        let peers = vec![v4([4, 4, 4, 4], 1000), v4([4, 4, 4, 4], 1005)];
        let c = candidate_punch_addrs(&peers);
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn expansion_single_port_not_predictable() {
        // < 2 порта → без экспансии.
        let c = candidate_punch_addrs(&[v4([5, 5, 5, 5], 4000)]);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn expansion_ipv6_not_expanded() {
        // IPv6 — НЕ участвует в экспансии (паритет: только IPv4).
        let peers = vec![
            v4([6, 6, 6, 6], 1000),
            v4([6, 6, 6, 6], 1004),
            "[2001:db8::1]:443"
                .parse::<SocketAddr>()
                .expect("static v6"),
        ];
        let c = candidate_punch_addrs(&peers);
        // v4-группа {1000, 1004} → 2 + 7 новых; v6 — без экспансии.
        assert_eq!(c.len(), 2 + 7 + 1);
        assert!(c.contains(&"[2001:db8::1]:443".parse().expect("static")));
    }

    #[test]
    fn expansion_cap_32_per_ip() {
        // Кап 32 достижим: разреженная «predictable» группа с шагом
        // ровно 4 (разрыв ≤ 4) даёт большой диапазон. 11 портов
        // 100, 104, ..., 1040 → диапазон [100, 1044] (945 портов);
        // видены только 11 → потенциально 934 новых, КАП ограничивает
        // 32.
        let peers: Vec<SocketAddr> = (0..11u16).map(|i| v4([8, 8, 8, 8], 100 + 4 * i)).collect();
        let c = candidate_punch_addrs(&peers);
        assert_eq!(c.len(), 11 + 32);
        // Added-порты — первые 32 невиденных в порядке обхода
        // диапазона: 101, 102, 103, 105, ..., до 100+4·11=144? Нет:
        // обход 100..1044, видены 100/104/.../1040; первые 32
        // невиденных заканчиваются на 100+32·4/... — проверяем
        // только кап и присутствие граничных.
        assert!(c.contains(&v4([8, 8, 8, 8], 101)));
        // Границу вычисляет тот же обход (оркестр-паритет): блоки
        // по 4 порта дают 3 новых на блок (101-103, 105-107, ...);
        // 10 блоков = 30 новых (до 139), затем 141 (#31), 142
        // (#32) — ЦИКЛ ОСТАНОВЛЕН (added >= 32), 143 НЕ добавлен.
        let mut seen_sorted: Vec<u16> = (0..11u16).map(|i| 100 + 4 * i).collect();
        seen_sorted.sort_unstable();
        let mut added = 0u16;
        let mut last_added = 0u16;
        for port in 100u16..=1044 {
            if seen_sorted.contains(&port) {
                continue;
            }
            added += 1;
            last_added = port;
            if added == 32 {
                break;
            }
        }
        assert_eq!(last_added, 142);
        assert!(c.contains(&v4([8, 8, 8, 8], last_added)));
        // Следующий невиденный (143) — за капом, НЕ добавлен.
        assert!(!c.contains(&v4([8, 8, 8, 8], 143)));
    }

    #[test]
    fn expansion_no_early_cap_continuous_group() {
        // Непрерывная группа 200..299 (разрыв 1) → диапазон
        // [200, 303]; новых 300..303 = 4 (< 32 — кап не сработал
        // преждевременно).
        let mut candidates: Vec<SocketAddr> = (200..300u16).map(|p| v4([7, 7, 7, 7], p)).collect();
        let mut seen: Vec<SocketAddr> = candidates.clone();
        expand_symmetric_nat_candidates(&mut candidates, &mut seen);
        assert_eq!(candidates.len(), 100 + 4);
        assert!(candidates.contains(&v4([7, 7, 7, 7], 303)));
    }

    #[test]
    fn predictable_group_edge_cases() {
        assert!(!predictable_port_group(&[]));
        assert!(!predictable_port_group(&[5]));
        assert!(predictable_port_group(&[5, 9])); // разрыв 4 — ок
        assert!(!predictable_port_group(&[5, 10])); // разрыв 5 — нет
        assert!(predictable_port_group(&[1, 2, 3, 4, 5]));
        // unsaturated разница (u16): 65535 - 0 не переполняется.
        assert!(!predictable_port_group(&[0, 65535]));
    }

    #[tokio::test]
    async fn punch_no_compatible_peers() {
        let socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let meta = crate::realm::punch::tests::fixed_metadata_pub();
        let err = punch(
            &socket,
            &[v4([1, 1, 1, 1], 0)], // порт 0 → нет кандидатов
            &meta,
            PunchTiming {
                timeout: Duration::from_millis(50),
                interval: Duration::from_millis(10),
            },
        )
        .await
        .expect_err("пустые кандидаты");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "no compatible peer addresses");
    }

    #[tokio::test]
    async fn punch_timeout_without_peer() {
        let socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        // «Молчаливый» пир: привязанный сокет, который НИКОГДА не
        // читает (пакеты копятся в буфере приёма, ICMP нет).
        // Закрытый порт (127.0.0.1:9) НЕ годится как blackhole:
        // Windows loopback генерирует ICMP port unreachable →
        // WSAECONNRESET на следующем recv → фатальный «punch read»
        // (паритет с эталоном: не-тайп-ошибка приёма фатальна —
        // WSAECONNRESET на Windows получает И эталон).
        let silent = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let silent_addr = crate::wire::WireSocket::local_addr(&silent).expect("addr");
        let meta = crate::realm::punch::tests::fixed_metadata_pub();
        let start = Instant::now();
        let err = punch(
            &socket,
            &[silent_addr], // «пир»-blackhole: никто не ответит
            &meta,
            PunchTiming {
                timeout: Duration::from_millis(120),
                interval: Duration::from_millis(20),
            },
        )
        .await
        .expect_err("таймаут");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "punch timeout");
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn punch_hello_ack_exchange_real_sockets() {
        // Два реальных UDP-сокета 127.0.0.1: punch-цикл слалет Hello
        // кандидату; «пир» получает Hello, отвечает Ack вручную
        // (паритет: punch отвечает Ack на Hello — здесь зеркалим);
        // punch-цикл принимает Ack и возвращает пир-адрес.
        let punch_socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let peer_socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let peer_addr = WireSocket::local_addr(&peer_socket).expect("peer addr");
        let punch_addr = WireSocket::local_addr(&punch_socket).expect("punch addr");
        let meta = crate::realm::punch::tests::fixed_metadata_pub();

        // join!: обе стороны bor'ят РАЗНЫЕ сокеты (spawn не нужен —
        // 'static-границы отпадают).
        let peers = [peer_addr];
        let (punch_result, peer_seen) = tokio::join!(
            punch(
                &punch_socket,
                &peers,
                &meta,
                PunchTiming {
                    timeout: Duration::from_secs(5),
                    interval: Duration::from_millis(20),
                },
            ),
            async {
                // Пир: ждём Hello → отвечаем Ack.
                let mut buf = [0u8; MAX_PACKET_LEN];
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match punch_socket_ignore(&peer_socket, deadline, &mut buf).await {
                        Some((n, from)) => {
                            let ptype =
                                decode_punch_packet(&buf[..n], &meta).expect("валидный пакет");
                            assert_eq!(ptype, PUNCH_HELLO);
                            send_punch_packet(&peer_socket, from, PUNCH_ACK, &meta);
                            return from;
                        }
                        None => continue,
                    }
                }
            }
        );
        let result = punch_result.expect("punch ok");
        assert_eq!(result.peer_addr, peer_addr);
        assert_eq!(result.packet_type, PUNCH_ACK);
        // Пир видел Hello ОТ punch-сокета.
        assert_eq!(peer_seen, punch_addr);
    }

    /// Приём с дедлайном, игнорирующий таймауты (тестовый хелпер:
    /// пир-сторона ждёт первый валидный пакет).
    async fn punch_socket_ignore(
        socket: &NetSocket,
        deadline: tokio::time::Instant,
        buf: &mut [u8],
    ) -> Option<(usize, SocketAddr)> {
        loop {
            let step = tokio::time::Instant::now() + Duration::from_millis(200);
            let until = step.min(deadline);
            match socket.recv_until(until, buf).await {
                Ok(v) => return Some(v),
                Err(crate::wire::RecvError::Timeout) => {
                    if tokio::time::Instant::now() >= deadline {
                        return None;
                    }
                }
                Err(crate::wire::RecvError::Io(e)) => panic!("recv: {e}"),
            }
        }
    }
}
