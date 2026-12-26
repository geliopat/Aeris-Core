//! Семейства сокетов и оркестрация дискавери/гонки punch (срез A4.3;
//! чистая комната — эталон `sing-quic/hysteria2/client.go`
//! `realmOpenFamilies` / `realmDiscoverFamilies` / `realmRacePunch`).
//!
//! * [`open_families`]: bind «0.0.0.0:0» (v4) / «[::]:0» (v6) по
//!   IPVersion {0: оба, 4, 6}; частичный сбой — семья отбрасывается;
//!   ноль семейств → «listen UDP for realm».
//! * [`discover_families`]: на каждую семью — STUN-серверы ТОГОЖЕ
//!   семьи (`server.Is4() == family.ipv4`); параллельный
//!   [`discover`](crate::realm::discover::discover); ошибка семьи →
//!   семья закрывается (drop), ошибки накапливаются; ноль
//!   выживших → «realm STUN discovery»; юнион локальных адресов —
//!   в порядке семейств (v4, v6).
//! * [`race_punch`]: на каждую семью — пиры ТОЙЖЕ семьи;
//!   `JoinSet`; ПЕРВЫЙ успех → `abort_all` остальных (паритет
//!   закрытия проигравших); все ошибки → «realm punch» (агрегат).
//!
//! Отклонения (задокументированы):
//! * Go-ошибки MULTI (`E.Errors`) — наш [`Error`] однотипен:
//!   агрегат склеивается «; » в context.
//! * Bind семейств последователен (Go — параллельно): локальная
//!   операция, порядок/результат идентичны.
//! * goroutine-гонка Go (канал результатов) = `JoinSet` (порядок
//!   завершения = порядок результатов канала).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::realm::discover::{DiscoverTiming, discover};
use crate::realm::engine::{PunchResult, PunchTiming, punch};
use crate::realm::punch::PunchMetadata;
use crate::wire::NetSocket;
use crate::{Error, ErrorKind, Result};

/// Сокет семьи (эталон `realmFamilyConn`): флаг семейства +
/// привязанный UDP-сокет (Arc — гонка punch шарит его между
/// задачей и владельцем).
#[derive(Debug)]
pub(crate) struct FamilySocket {
    pub(crate) ipv4: bool,
    pub(crate) socket: Arc<NetSocket>,
}

impl FamilySocket {
    fn name(&self) -> &'static str {
        if self.ipv4 { "v4" } else { "v6" }
    }
}

/// Открытие семейств (паритет `realmOpenFamilies`).
///
/// # Errors
/// [`ErrorKind::Io`] — «listen UDP for realm» (ни одно семейство не
/// открылось; имена семейств + ошибки в context).
pub(crate) fn open_families(ip_version: u8) -> Result<Vec<FamilySocket>> {
    // Specs паритета: порядок (v4, v6) + фильтр IPVersion.
    // IPVersion валидирован на входе ({0,4,6}); catch-all —
    // защитный fail-closed.
    let specs: Vec<(&str, bool)> = match ip_version {
        0 => vec![("0.0.0.0:0", true), ("[::]:0", false)],
        4 => vec![("0.0.0.0:0", true)],
        6 => vec![("[::]:0", false)],
        _ => vec![],
    };
    let mut families: Vec<FamilySocket> = Vec::with_capacity(specs.len());
    let mut errs: Vec<String> = Vec::new();
    for (bind, ipv4) in specs {
        let address = bind.parse().expect("статический bind-адрес");
        match NetSocket::bind(address) {
            Ok(socket) => families.push(FamilySocket {
                ipv4,
                socket: Arc::new(socket),
            }),
            Err(e) => errs.push(format!("{}: {e}", if ipv4 { "v4" } else { "v6" })),
        }
    }
    if families.is_empty() {
        return Err(Error::with_context(
            ErrorKind::Io,
            "listen UDP for realm",
            errs.join("; "),
        ));
    }
    Ok(families)
}

/// Дискавери семейств (паритет `realmDiscoverFamilies`): выжившие
/// семьи + юнион локальных адресов.
///
/// # Errors
/// [`ErrorKind::Io`] — «realm STUN discovery» (ни одна семья не
/// выжила; имена + ошибки в context).
pub(crate) async fn discover_families(
    families: &[FamilySocket],
    stun_servers: &[SocketAddr],
    timing: &DiscoverTiming,
) -> Result<(Vec<FamilySocket>, Vec<SocketAddr>)> {
    // Параллельный дискавери (JoinSet); результаты — в порядке
    // семейств (паритет индексных results Go).
    let mut set = tokio::task::JoinSet::new();
    for (idx, family) in families.iter().enumerate() {
        // Серверы ТОЙЖЕ семьи (паритет `server.Addr().Is4() == family.ipv4`).
        let servers: Vec<SocketAddr> = stun_servers
            .iter()
            .copied()
            .filter(|s| s.is_ipv4() == family.ipv4)
            .collect();
        let socket = Arc::clone(&family.socket);
        let timing = *timing;
        set.spawn(async move {
            let result = discover(&socket, &servers, &timing).await;
            (idx, result)
        });
    }
    let mut collected: Vec<Option<Result<Vec<SocketAddr>>>> = vec![None; families.len()];
    while let Some(joined) = set.join_next().await {
        let (idx, result) = joined.expect("задача дискавери не паникует");
        collected[idx] = Some(result);
    }
    let mut surviving: Vec<FamilySocket> = Vec::new();
    let mut union: Vec<SocketAddr> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    for (idx, family) in families.iter().enumerate() {
        match collected[idx]
            .take()
            .expect("все задачи завершены до разбора")
        {
            Ok(addrs) => {
                union.extend(addrs);
                surviving.push(FamilySocket {
                    ipv4: family.ipv4,
                    socket: Arc::clone(&family.socket),
                });
            }
            Err(e) => {
                // Паритет: семья закрывается (drop — здесь явный
                // пропуск; исходный сокет умрёт с families).
                errs.push(format!("{}: {e}", family.name()));
            }
        }
    }
    if surviving.is_empty() {
        return Err(Error::with_context(
            ErrorKind::Io,
            "realm STUN discovery",
            errs.join("; "),
        ));
    }
    Ok((surviving, union))
}

/// Гонка punch (паритет `realmRacePunch`): победивший сокет +
/// флаг его семейства (v4/v6 — для QUIC-бинда и диагностики) +
/// результат.
///
/// # Errors
/// [`ErrorKind::Io`] — «realm punch» (ни одна семья не пробилась;
/// имена + ошибки в context).
pub(crate) async fn race_punch(
    families: &[FamilySocket],
    peer_addresses: &[SocketAddr],
    metadata: &PunchMetadata,
    timing: PunchTiming,
) -> Result<(Arc<NetSocket>, bool, PunchResult)> {
    let mut set = tokio::task::JoinSet::new();
    for (idx, family) in families.iter().enumerate() {
        // Пиры ТОЙЖЕ семьи (паритет фильтрации `peer.Addr().Is4()`).
        let peers: Vec<SocketAddr> = peer_addresses
            .iter()
            .copied()
            .filter(|p| p.is_ipv4() == family.ipv4)
            .collect();
        let socket = Arc::clone(&family.socket);
        let metadata = *metadata;
        set.spawn(async move {
            let result = punch(&socket, &peers, &metadata, timing).await;
            (idx, result)
        });
    }
    let mut errs: Vec<String> = Vec::new();
    let mut winner: Option<(usize, PunchResult)> = None;
    while let Some(joined) = set.join_next().await {
        // abort_all после победителя → отменённые задачи
        // (JoinedError::is_cancelled) — пропускаем.
        let Ok((idx, result)) = joined else {
            continue;
        };
        match result {
            Ok(punch_result) => {
                if winner.is_none() {
                    winner = Some((idx, punch_result));
                    // Паритет: проигравшие семьи закрываются.
                    set.abort_all();
                }
            }
            Err(e) => errs.push(format!("{}: {e}", families[idx].name())),
        }
    }
    match winner {
        Some((idx, punch_result)) => Ok((
            Arc::clone(&families[idx].socket),
            families[idx].ipv4,
            punch_result,
        )),
        None => Err(Error::with_context(
            ErrorKind::Io,
            "realm punch",
            errs.join("; "),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_families_by_ip_version() {
        // IPVersion 4 → только v4.
        let families = open_families(4).expect("v4");
        assert_eq!(families.len(), 1);
        assert!(families[0].ipv4);
        // IPVersion 6 → только v6.
        let families = open_families(6).expect("v6");
        assert_eq!(families.len(), 1);
        assert!(!families[0].ipv4);
        // IPVersion 0 → оба (порядок v4, v6).
        let families = open_families(0).expect("оба");
        assert_eq!(families.len(), 2);
        assert!(families[0].ipv4);
        assert!(!families[1].ipv4);
        // Невалидный → защитный отказ (вход валидирует раньше).
        assert!(open_families(5).is_err());
        // Сокеты привязаны (порт ≠ 0).
        for f in open_families(0).expect("оба") {
            let addr = crate::wire::WireSocket::local_addr(&*f.socket).expect("addr");
            assert_ne!(addr.port(), 0);
        }
    }

    #[tokio::test]
    async fn discover_families_filters_by_family() {
        // v4-семья получает только v4-серверы: тестовый «сервер» =
        // «молчаливый» сокет (привязан, НЕ читает — закрытый порт
        // дал бы ICMP → WSAECONNRESET вместо таймаута; см.
        // engine::tests::punch_timeout_without_peer) → дискавери
        // v4-семьи завершается таймаутом → семья отбрасывается →
        // ноль выживших → «realm STUN discovery».
        let families = open_families(4).expect("v4");
        let silent_socket = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let silent: SocketAddr = crate::wire::WireSocket::local_addr(&silent_socket).expect("addr");
        let start = std::time::Instant::now();
        let err = discover_families(
            &families,
            &[silent],
            &DiscoverTiming {
                attempt_timeouts: [std::time::Duration::from_millis(20); 3],
            },
        )
        .await
        .expect_err("нет выживших");
        assert_eq!(err.detail(), "realm STUN discovery");
        assert!(err.context().is_some_and(|c| c.contains("v4")));
        assert!(start.elapsed() >= std::time::Duration::from_millis(50));
    }

    #[tokio::test]
    async fn race_punch_no_peers_of_family() {
        // v6-семья без v6-пиров → «no compatible peer addresses»
        // (ошибка семьи) → ноль победителей → «realm punch».
        let families = open_families(6).expect("v6");
        let v4_peer: SocketAddr = "127.0.0.1:12345".parse().expect("static");
        let err = race_punch(
            &families,
            &[v4_peer],
            &crate::realm::punch::tests::fixed_metadata_pub(),
            PunchTiming {
                timeout: std::time::Duration::from_millis(50),
                interval: std::time::Duration::from_millis(10),
            },
        )
        .await
        .expect_err("нет пиров v6");
        assert_eq!(err.detail(), "realm punch");
        assert!(
            err.context()
                .is_some_and(|c| c.contains("no compatible peer addresses"))
        );
    }

    #[tokio::test]
    async fn race_punch_winner_v4_ignores_v6() {
        // Обе семьи; пир только v4 → v4-семья пробивается через
        // реальный UDP-обмен (эталон-логика punch из engine-тестов),
        // v6-семья падает (нет пиров) → победитель v4.
        let families = open_families(0).expect("оба");
        let peer = NetSocket::bind("127.0.0.1:0".parse().expect("static")).expect("bind");
        let peer_addr = crate::wire::WireSocket::local_addr(&peer).expect("addr");
        let meta = crate::realm::punch::tests::fixed_metadata_pub();

        // Пир-сторона: отвечает Ack на Hello (зеркало engine-теста).
        let peer_task = tokio::spawn(async move {
            use crate::realm::punch::{
                PUNCH_ACK, PUNCH_HELLO, decode_punch_packet, encode_punch_packet,
            };
            use crate::wire::WireSocket;
            let mut buf = [0u8; crate::realm::punch::MAX_PACKET_LEN];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let until = (tokio::time::Instant::now() + std::time::Duration::from_millis(100))
                    .min(deadline);
                if let Ok((n, from)) = peer.recv_until(until, &mut buf).await
                    && let Ok(ptype) = decode_punch_packet(&buf[..n], &meta)
                    && ptype == PUNCH_HELLO
                {
                    let packet = encode_punch_packet(&mut crate::OsRng, PUNCH_ACK, &meta)
                        .expect("encode ack");
                    let _ = WireSocket::send_wire(&peer, &packet, from);
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
            }
        });

        let (_winner_socket, winner_ipv4, result) = race_punch(
            &families,
            &[peer_addr],
            &meta,
            PunchTiming {
                timeout: std::time::Duration::from_secs(5),
                interval: std::time::Duration::from_millis(20),
            },
        )
        .await
        .expect("punch");
        peer_task.abort();
        // Победитель — v4-семья (пир только v4).
        assert!(winner_ipv4);
        assert_eq!(result.peer_addr, peer_addr);
        // v6-семья: пиров нет → «no compatible peer addresses»
        // (ошибка не должна мешать победителю).
    }
}
