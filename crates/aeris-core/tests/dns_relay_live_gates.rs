//! Стадия 4, срезы 12-14-ii/12-14-iii — живые гейты DNS-реле:
//! сквозной путь хостовый сокет → маршрут через TUN-адаптер (фаза
//! route) → сессия-реле (hijack :53 → ин-процессный резолвер →
//! ответный фрейм) → хостовый сокет. ДВА гейта: UDP-даттограмма
//! (12-14-ii — паритет `relayDnsPacket`, mihomo `sing_tun/dns.go`)
//! и TCP длина-префикс-поток (12-14-iii — паритет `RelayDnsConn`,
//! mihomo `component/resolver/relay.go`).
//!
//! # Гейты (обе обязательны, иначе явный SKIP)
//!
//! 1. `AERIS_DNS_LIVE=1` — ЯВНОЕ согласие владельца: нога создаёт
//!    реальный адаптер/маршруты (OS-эффекты). Прецедент решения
//!    владельца 29.12: перед первым живым прогоном с TUN — FlClashZ
//!    выключается ШТАТНО (его файлы/службы не трогаются).
//! 2. `AERIS_WINTUN_DLL` — путь к существующему wintun.dll (прецедент
//!    `tun_direction_live_gates`/WINTUN-SEC-1: env-переопределение
//!    не TOFU-пинится — оператор явно называет файл).
//!
//! # Доказательство
//!
//! DNS-запрос «dns.test» (hosts-запись гейт-документа → синтетическая
//! A-запись 10.0.0.1) получает ОТВЕТ через живую сессию: ЭХО
//! transaction-id + rcode 0 + одна A-запись — в ОБОИХ формах (UDP-
//! даттограмма обратной адресации; TCP длина-префикс-фрейм).
//! Ин-процессный резолвер обслуживает перехваченный :53-путь;
//! скрытых дропов нет (AGENTS §2 — счётчики пайплайна атрибутируют
//! объёмы).

#![cfg(windows)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeris_config::ConfigDocument;

/// The wintun prerequisite (the live-gate precedent): the env
/// override must point at an existing, loadable DLL — else SKIP.
fn wintun_prerequisite() -> bool {
    let Some(path) = std::env::var_os("AERIS_WINTUN_DLL") else {
        eprintln!("skip: no AERIS_WINTUN_DLL");
        return false;
    };
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINTUN_DLL points at a missing file: {}",
            path.display()
        );
        return false;
    }
    match aeris_wintun::WintunLibrary::load_from(&path) {
        Ok(_) => true,
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            false
        }
    }
}

/// The gated document (прецедент `tun_direction_live_gates`):
/// pid-scoped device name (коллизий нет), IPv6 OFF, documentation-
/// range маршруты, kill-switch ЯВНО выключен (минимальные OS-эффекты)
/// и hosts-запись «dns.test» (синтетический ответ реле — БЕЗ сети:
/// гейт не зависит от внешнего DNS).
fn gated_doc(device_name: &str) -> ConfigDocument {
    ConfigDocument::parse(format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
         hosts:\n  dns.test: 10.0.0.1\n\n\
         proxies:\n  - {{name: node-a, type: socks5, server: 192.0.2.10, port: 1080}}\n\
         proxy-groups:\n  - {{name: Final, type: select, proxies: [node-a]}}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         kill-switch:\n  mode: off\n\n\
         tun:\n  enable: true\n  stack: rips\n  device: {device_name}\n\
         \x20 route-address: [203.0.113.0/24]\n  route-exclude-address: [203.0.113.128/25]\n"
    ))
    .expect("the gated document parses")
}

#[test]
fn dns_relay_answers_a_query_through_the_live_session() {
    if std::env::var_os("AERIS_DNS_LIVE").is_none() {
        eprintln!("skip: no AERIS_DNS_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }

    // Имя устройства УНИКАЛЬНО на тест (параллельные тесты одного
    // бинарника — коллизия невозможна).
    let device_name = format!("AerisDnsUdpGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    // Сессия-поток поднимается (устройство + фазы + луп) — состояние
    // честно становится `running` ПРЕД лупом (прецедент гейта
    // направления). Бюджет ожидания — фазы реального хоста.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !handle.session_running() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.session_running(),
        "the session never reached running within the budget"
    );

    // Маршруты фазы успели лечь (оседание после `running`).
    std::thread::sleep(Duration::from_millis(500));

    // Хостовый UDP-сокет: запрос к 203.0.113.10:53 — стек
    // маршрутизирует через TUN-адаптер (route-address фазы);
    // цель ВНЕ exclude-подсети (203.0.113.128/25).
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
    socket.connect("203.0.113.10:53").expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("read timeout");
    let query = aeris_dns::encode_query(0xBEEF, "dns.test", aeris_dns::Qtype::A).expect("encode");
    socket.send(&query).expect("send");

    // Ответ — паритет `relayDnsPacket`: ЭХО transaction-id + rcode 0
    // + A-запись из hosts-таблицы живой сессии.
    let mut buf = [0u8; 2048];
    let len = match socket.recv(&mut buf) {
        Ok(len) => len,
        Err(err) => {
            // Стоп сессии в любом случае — честный отчёт.
            drop(handle);
            let _ = owner.join();
            let _ = dns_owner.join();
            panic!("the live relay never answered: {err}");
        }
    };
    let parsed = aeris_dns::parse_response(&buf[..len]).expect("the response parses");
    assert_eq!(parsed.id, 0xBEEF, "the transaction id echoes the query");
    assert_eq!(parsed.rcode, 0, "the hosts layer answers success");
    assert_eq!(parsed.answers.len(), 1, "one A record");

    // Закрытие канала (воркер-экзит): дисциплина стопа гейта
    // направления (адаптер снимается ПОСЛЕДНЕЕ); контрольный
    // владелец DNS — после директора (AUD-T2-15).
    drop(handle);
    let _ = owner.join();
    let _ = dns_owner.join();
}

#[test]
fn dns_tcp_relay_answers_a_query_through_the_live_session() {
    // Стадия 4, срез 12-14-iii: TCP-форма паритета `RelayDnsConn` —
    // длина-префикс-поток через живую сессию (TCP-нагрузка в живых
    // гейтах — НОВАЯ территория: механика «запрос через TUN-адаптер
    // + recv с таймаутом» проверялась на UDP; здесь подтверждается
    // сквозной путь сессийного движка (SYN-handshake → payload →
    // ответный фрейм реестра)).
    if std::env::var_os("AERIS_DNS_LIVE").is_none() {
        eprintln!("skip: no AERIS_DNS_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }

    let device_name = format!("AerisDnsTcpGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !handle.session_running() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.session_running(),
        "the session never reached running within the budget"
    );

    // Маршруты фазы успели лечь (оседание после `running`).
    std::thread::sleep(Duration::from_millis(500));

    // Хостовый TCP-поток: TCP-handshake + длина-префикс-запрос едут
    // через TUN-адаптер (route-address фазы); цель ВНЕ
    // exclude-подсети (203.0.113.128/25).
    let target: std::net::SocketAddr = "203.0.113.10:53".parse().expect("the target parses");
    let mut stream =
        std::net::TcpStream::connect_timeout(&target, Duration::from_secs(20)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .expect("write timeout");
    let query = aeris_dns::encode_query(0xCAFE, "dns.test", aeris_dns::Qtype::A).expect("encode");
    let mut request = Vec::with_capacity(2 + query.len());
    request.extend_from_slice(&(query.len() as u16).to_be_bytes());
    request.extend_from_slice(&query);
    stream.write_all(&request).expect("write the request");

    // Ответ — паритет `RelayDnsConn`: длина-префикс-фрейм. Стоп
    // сессии в любом провале — честный отчёт (не тихий PASS).
    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).is_err() {
        drop(handle);
        let _ = owner.join();
        let _ = dns_owner.join();
        panic!("the live tcp relay never answered");
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        drop(handle);
        let _ = owner.join();
        let _ = dns_owner.join();
        panic!("the live tcp relay answered a broken frame");
    }
    let parsed = aeris_dns::parse_response(&buf).expect("the response parses");
    assert_eq!(parsed.id, 0xCAFE, "the transaction id echoes the query");
    assert_eq!(parsed.rcode, 0, "the hosts layer answers success");
    assert_eq!(parsed.answers.len(), 1, "one A record");

    // Закрытие канала (воркер-экзит): дисциплина стопа гейта
    // направления (адаптер снимается ПОСЛЕДНЕЕ); контрольный
    // владелец DNS — после директора (AUD-T2-15).
    drop(handle);
    let _ = owner.join();
    let _ = dns_owner.join();
}
