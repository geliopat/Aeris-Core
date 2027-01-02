//! 12-17-iv (стадия 4, WG/AWG) — живой гейт рантайм-контура WG-ног:
//! полный путь `spawn_tun_direction` → пуш tun-документа С WG-нодой
//! (`proxies[] type: wireguard`) → сессия-поток (устройство → пробы
//! → сборка → DNS → композитный диалер → луп) → стоп по закрытию
//! канала.
//!
//! # Гейты (обе обязательны, иначе явный SKIP)
//!
//! 1. `AERIS_WG_LIVE=1` — ЯВНОЕ согласие владельца: нога создаёт
//!    реальный адаптер/маршруты (OS-эффекты — семантика
//!    `AERIS_TUN_DIRECTION_LIVE`; решение владельца 29.12 +
//!    подтверждение 30.12).
//! 2. `AERIS_WINTUN_DLL` — путь к существующему wintun.dll
//!    (прецедент `sniffer_live_gates`: env-переопределение не
//!    TOFU-пинится по решению WINTUN-SEC-1).
//!
//! # Доказательство гейта (честное, НЕ выдуманное)
//!
//! Сессия ДОСТИГЛА состояния `running` при WG-ноде в документе:
//! WG-нога подключается ЛЕНИВО (при первом диале — `carrier_dialer`
//! 12-17-iv), поэтому старт сессии НЕ требует WG-сервера/трафика:
//! гейт фиксирует КОМПОЗИЦИЮ (документ → шаблоны ноги → композитный
//! диалер → сессия поднята). Реальный хендшейк/трафик WG — предмет
//! стенда (курируемый сервер), НЕ структурного гейта: счётчики ноги
//! честны по определению (ноль трафика — ноль кадров, выдумки нет).

#![cfg(windows)]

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

/// The gated document: pid-scoped device name (коллизий нет), IPv6
/// OFF, kill-switch ЯВНО выключен (минимальные OS-эффекты —
/// прецедент `sniffer_live_gates::gated_doc`) + WG-нода
/// (`type: wireguard`, продуктовые поля `ip`/`mtu`/`allowed-ips`) +
/// маршрут на неё. Эндпоинт — документальный диапазон TEST-NET-1
/// (реального транспорта НЕТ: нога ленива, диалов в гейте нет).
fn gated_doc(device_name: &str) -> ConfigDocument {
    use base64::Engine as _;
    let enc = base64::engine::general_purpose::STANDARD;
    let private_key = enc.encode([0xAAu8; 32]);
    let public_key = enc.encode([0xBBu8; 32]);
    ConfigDocument::parse(format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
         proxies:\n  - {{name: wg-node, type: wireguard, server: 192.0.2.11, \
         port: 51820, private-key: {private_key}, public-key: {public_key}, \
         allowed-ips: 0.0.0.0/0, ip: 10.8.0.2, mtu: 1420}}\n\
         proxy-groups:\n  - {{name: Final, type: select, proxies: [wg-node]}}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         kill-switch:\n  mode: off\n\n\
         tun:\n  enable: true\n  stack: rips\n  device: {device_name}\n\
         \x20 route-address: [203.0.113.0/24]\n"
    ))
    .expect("the gated document parses")
}

/// Офлайн-структурный пин формы гейта (без OS-эффектов): WG-нода
/// документа смапчивается в шаблон ноги (композиция 12-17-iv —
/// отложение РОНЯЛО бы сессию в живом пути через диалер-фазу),
/// продуктовые поля закартированы.
#[test]
fn the_gated_document_maps_the_wg_node() {
    let document = gated_doc(&format!("AerisWgGate{}", std::process::id()));
    document.check().expect("the structural gate passes");
    let comp =
        aeris_core::node_composition::compose_nodes(&document).expect("the composition succeeds");
    assert!(
        comp.deferred().is_empty(),
        "WG-нода не отложена: {:?}",
        comp.deferred()
    );
    let template = comp.wg_nodes().get("wg-node").expect("wg-node");
    assert_eq!(
        template.local_ipv4,
        Some(std::net::Ipv4Addr::new(10, 8, 0, 2))
    );
    assert_eq!(template.mtu, Some(1420));
    assert_eq!(template.allowed_ips, vec!["0.0.0.0/0".to_owned()]);
    assert_eq!(template.spec.config.server, "192.0.2.11");
    assert_eq!(template.spec.config.port, 51820);
}

#[test]
fn the_wg_leg_rides_the_live_session_up() {
    if std::env::var_os("AERIS_WG_LIVE").is_none() {
        eprintln!("skip: no AERIS_WG_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }

    let device_name = format!("AerisWgGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    // Сессия-поток поднимается (устройство + фазы + луп): WG-нога
    // ЛЕНИВА — старт не ждёт WG-сервера (композиция диалера —
    // 12-17-iv). Бюджет ожидания — фазы реального хоста.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !handle.session_running() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.session_running(),
        "the session never reached running within the budget"
    );

    // Закрытие канала (воркер-экзит): директор стопит сессию —
    // дисциплина слива в драйвере (адаптер ПОСЛЕДНЕЕ).
    drop(handle);
    let _ = owner.join();
    let _ = dns_owner.join();
}
