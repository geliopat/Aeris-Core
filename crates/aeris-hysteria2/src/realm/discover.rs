//! STUN-дискавери Hysteria2 Realms (срез A4.3; чистая комната — эталон
//! `sing-quic/hysteria2/realm/stun.go` `Discover` /
//! `runDiscoveryAttempts` / `transmitSTUNRequests`).
//!
//! Семантика (точный паритет):
//! * Пустой список серверов → ошибка «no STUN servers».
//! * Запросы: по одному Binding Request на сервер (случайный txn ID);
//!   `pending` — множество ID, на которые ещё нет ответа.
//! * Попытки: три с растущими дедлайнами ([`DiscoverTiming`] — прод
//!   500ms / 2s / 4s; RFC 5389-стиль, кап ~6.5s — комментарий эталона).
//!   Попытка пропускается, если `pending` пуст.
//! * Transmit: шлются ТОЛЬКО запросы с ID в `pending`; ошибка отправки
//!   накапливается в `lastErr` (попытка НЕ прерывается); `sent == 0` →
//!   ошибка отправки (если были) либо «no STUN requests sent».
//! * Приём: до дедлайна попытки; таймаут → собранные адреса (успех);
//!   ошибка приёма НЕ-тайп-класса → ФАТАЛЬНО («read STUN response»);
//!   декод-ошибка / чужой txn ID / ошибка XOR-MAPPED → пропуск пакета;
//!   ответ с pending-ID → удалить из `pending`, добавить адрес.
//! * Дедупликация собранных адресов (`seen`) между попытками.
//! * Итог: непустой результат → результат; иначе `lastErr`; иначе
//!   «no STUN responses received».
//!
//! Отклонения (задокументированы):
//! * Длительности попыток инъектируемы ([`DiscoverTiming`], D-54
//!   тестируемость); прод-значения = константы паритета.
//! * Эталон накапливает НЕСКОЛЬКО ошибок отправки (`E.Errors`); наш
//!   [`Error`] однотипен → хранится ПЕРВАЯ ошибка отправки.
//! * У эталона есть `ctx` (отмена); наши попытки конечны (≤ 6.5s) —
//!   отмена не нужна (решение дизайна A4.3).
//! * `SetReadDeadline` эталона — persistent-состояние сокета; наш
//!   [`NetSocket::recv_until`] — дедлайн на вызов (сбрасывать нечего).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::realm::stun::{TXN_ID_SIZE, decode, new_binding_request};
use crate::wire::NetSocket;
use crate::{Error, ErrorKind, Result};

/// Дедлайны попыток STUN-дискавери (эталон `attemptTimeouts`).
pub(crate) const ATTEMPT_TIMEOUTS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// Буфер приёма STUN (эталон `buffer := make([]byte, 1500)`).
const RECV_BUFFER: usize = 1500;

/// Длительности попыток (инъекция для тестов; прод — [`ATTEMPT_TIMEOUTS`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DiscoverTiming {
    pub(crate) attempt_timeouts: [Duration; 3],
}

impl DiscoverTiming {
    /// Значения паритета (эталонные константы).
    #[must_use]
    pub(crate) fn production() -> Self {
        Self {
            attempt_timeouts: ATTEMPT_TIMEOUTS,
        }
    }
}

/// Запрос: raw-сообщение + transaction ID (эталон `stunRequest`).
struct StunRequest {
    server: SocketAddr,
    raw: Vec<u8>,
    transaction_id: [u8; TXN_ID_SIZE],
}

/// STUN-дискавери публичных адресов (эталон `Discover`).
///
/// # Errors
/// [`ErrorKind::Io`] — «no STUN servers» (пустой список), ошибка приёма
/// («read STUN response», фатальна), «no STUN requests sent» /
/// «no STUN responses received» / первая ошибка отправки;
/// [`ErrorKind::CsprngFailure`] — сборка запроса.
pub(crate) async fn discover(
    socket: &NetSocket,
    servers: &[SocketAddr],
    timing: &DiscoverTiming,
) -> Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        return Err(Error::new(ErrorKind::Io, "no STUN servers"));
    }

    // buildSTUNRequests: случайный txn ID на сервер (OsRng — качество
    // OS CSPRNG; параллельные задачи гонки не шарят &mut dyn Rng).
    let mut requests: Vec<StunRequest> = Vec::with_capacity(servers.len());
    for server in servers {
        let (raw, transaction_id) = new_binding_request(&mut crate::OsRng)
            .map_err(|e| Error::with_context(ErrorKind::Io, "build STUN request", e.to_string()))?;
        requests.push(StunRequest {
            server: *server,
            raw,
            transaction_id,
        });
    }

    let mut pending: Vec<[u8; TXN_ID_SIZE]> = requests.iter().map(|r| r.transaction_id).collect();
    let mut seen: Vec<SocketAddr> = Vec::new();
    let mut result: Vec<SocketAddr> = Vec::new();
    let mut last_err: Option<Error> = None;

    for attempt_timeout in timing.attempt_timeouts {
        if pending.is_empty() {
            break;
        }

        // transmitSTUNRequests: только pending-ID; ошибки — в lastErr.
        let mut sent = 0usize;
        for request in &requests {
            if !pending.contains(&request.transaction_id) {
                continue;
            }
            match socket.send_strict(&request.raw, request.server) {
                Ok(()) => sent += 1,
                Err(e) => {
                    // Отклонение: эталон накапливает все ошибки
                    // (E.Errors); храним ПЕРВУЮ (см. модуль-док).
                    if last_err.is_none() {
                        last_err = Some(Error::with_context(
                            ErrorKind::Io,
                            "send STUN request",
                            format!("{}: {e}", request.server),
                        ));
                    }
                }
            }
        }
        if sent == 0 && last_err.is_none() {
            last_err = Some(Error::new(ErrorKind::Io, "no STUN requests sent"));
        }

        // runAttempt: приём до дедлайна попытки.
        let deadline = Instant::now() + attempt_timeout;
        let deadline_tokio = tokio::time::Instant::from_std(deadline);
        let mut buffer = [0u8; RECV_BUFFER];
        let mut addresses: Vec<SocketAddr> = Vec::new();
        loop {
            if Instant::now() >= deadline || pending.is_empty() {
                break;
            }
            match socket.recv_until(deadline_tokio, &mut buffer).await {
                Err(crate::wire::RecvError::Timeout) => break,
                Err(crate::wire::RecvError::Io(e)) => {
                    return Err(Error::with_context(
                        ErrorKind::Io,
                        "read STUN response",
                        e.to_string(),
                    ));
                }
                Ok((len, _from)) => {
                    let message = match decode(&buffer[..len]) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    let Some(pos) = pending.iter().position(|t| *t == message.transaction_id)
                    else {
                        continue;
                    };
                    pending.remove(pos);
                    match message.xor_mapped_address() {
                        Ok(address) => addresses.push(address),
                        Err(_) => continue,
                    }
                }
            }
        }
        // Дедуп между попытками (паритет `seen`/`result`).
        for address in addresses {
            if !seen.contains(&address) {
                seen.push(address);
                result.push(address);
            }
        }
    }

    if !result.is_empty() {
        return Ok(result);
    }
    if let Some(e) = last_err {
        return Err(e);
    }
    Err(Error::new(ErrorKind::Io, "no STUN responses received"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn discover_no_servers() {
        let socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let err = discover(
            &socket,
            &[],
            &DiscoverTiming {
                attempt_timeouts: [Duration::from_millis(10); 3],
            },
        )
        .await
        .expect_err("пустой список");
        assert_eq!(err.kind(), ErrorKind::Io);
        assert_eq!(err.detail(), "no STUN servers");
    }

    #[tokio::test]
    async fn discover_no_response_timeout() {
        // Тестовый STUN-сервер: «молчаливый» сокет (привязан, но НЕ
        // читает) → все три попытки истекают → «no STUN responses
        // received». Закрытый порт (127.0.0.1:9) НЕ годится:
        // Windows loopback дал бы ICMP → WSAECONNRESET → фатальную
        // ошибку приёма вместо таймаута (см. комментарий в
        // engine::tests::punch_timeout_without_peer). Дедлайны
        // сжаты (D-54): 3×20ms.
        let socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let silent = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let silent_addr = crate::wire::WireSocket::local_addr(&silent).expect("addr");
        let start = Instant::now();
        let err = discover(
            &socket,
            &[silent_addr],
            &DiscoverTiming {
                attempt_timeouts: [Duration::from_millis(20); 3],
            },
        )
        .await
        .expect_err("нет ответов");
        assert_eq!(err.detail(), "no STUN responses received");
        assert!(start.elapsed() >= Duration::from_millis(50));
    }

    #[tokio::test]
    async fn discover_real_stun_server_v4() {
        // Мини-STUN-сервер на 127.0.0.1: принимает Binding Request →
        // отвечает XOR-MAPPED-ADDRESS (наш публичный «адрес» = адрес
        // сокета-отправителя). Паритет-кодек — из realm::stun.
        use crate::realm::stun::HEADER_SIZE;
        let server = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let server_addr = crate::wire::WireSocket::local_addr(&server).expect("addr");

        let server_task = tokio::spawn({
            async move {
                let mut buf = [0u8; RECV_BUFFER];
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                while tokio::time::Instant::now() < deadline {
                    let until =
                        (tokio::time::Instant::now() + Duration::from_millis(100)).min(deadline);
                    let Ok((n, from)) = server.recv_until(until, &mut buf).await else {
                        continue;
                    };
                    // Валидный STUN-запрос?
                    let Ok(msg) = decode(&buf[..n]) else {
                        continue;
                    };
                    // Ответ: XOR-MAPPED-ADDRESS c адресом отправителя.
                    let mut raw = vec![0u8; HEADER_SIZE];
                    raw[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
                    raw[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
                    raw[8..HEADER_SIZE].copy_from_slice(&msg.transaction_id);
                    let ip = match from {
                        std::net::SocketAddr::V4(v4) => {
                            raw[2..4].copy_from_slice(&((4 + 4 + 4) as u16).to_be_bytes());
                            let mut value = vec![0u8; 8];
                            value[1] = 0x01;
                            let xport = from.port() ^ ((0x2112A442 >> 16) as u16);
                            value[2..4].copy_from_slice(&xport.to_be_bytes());
                            let mut key = [0u8; 16];
                            key[..4].copy_from_slice(&0x2112A442u32.to_be_bytes());
                            key[4..].copy_from_slice(&msg.transaction_id);
                            for i in 0..4 {
                                value[4 + i] = v4.ip().octets()[i] ^ key[i];
                            }
                            raw.extend_from_slice(&0x0020u16.to_be_bytes());
                            raw.extend_from_slice(&8u16.to_be_bytes());
                            raw.extend_from_slice(&value);
                            raw
                        }
                        std::net::SocketAddr::V6(_) => panic!("тест только v4"),
                    };
                    let _ = crate::wire::WireSocket::send_wire(&server, &ip, from);
                }
            }
        });

        let client = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let addrs = discover(
            &client,
            &[server_addr],
            &DiscoverTiming {
                attempt_timeouts: [Duration::from_millis(300); 3],
            },
        )
        .await
        .expect("дискавери");
        server_task.abort();
        // Сервер ответил адресом КЛИЕНТА (его source).
        assert_eq!(addrs.len(), 1);
        let client_addr = crate::wire::WireSocket::local_addr(&client).expect("addr");
        assert_eq!(addrs[0], client_addr);
    }
}
