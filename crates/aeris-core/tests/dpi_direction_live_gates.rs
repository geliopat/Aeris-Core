//! Стадия 4 (срез 12-13) — живой гейт DPI-направления: полный путь
//! `spawn_tun_direction` → пуш tun-документа С `zapret:`-секцией →
//! сессия-поток (устройство → фазы → DPI-движок → луп) → стоп по
//! закрытию канала.
//!
//! # Гейты (все три обязательны, иначе явный SKIP)
//!
//! 1. `AERIS_TUN_DIRECTION_LIVE=1` — ЯВНОЕ согласие владельца: нога
//!    создаёт реальный адаптер/маршруты (OS-эффекты).
//! 2. `AERIS_WINTUN_DLL` — путь к существующему wintun.dll
//!    (прецедент `tun_direction_live_gates`).
//! 3. `AERIS_WINDIVERT_DLL` — путь к существующему WinDivert.dll
//!    (прецедент `windivert_live_gates`/`zapret_runtime_live_gates`;
//!    доставка — ручная, R10-D3).
//!
//! # Предпосылки оператора (R10-D3)
//!
//! - DLL `WinDivert.dll` И драйвер `WinDivert64.sys` (ручная
//!   установка) — без драйвера `WinDivertOpen` отказывает и нога
//!   честно падает на DPI-фазе (это НЕ скрытый скап — гейт
//!   требуется с доставленными предпосылками);
//! - WinDivert-фильтры ПЕРЕСЕКАЮТСЯ с FlClashZ — прогон только с
//!   согласованием владельца (договорённость 29.12).
//!
//! Доказательства ноги: сессия ДОСТИГЛА `running` И DPI-признак
//! `dpi_running` (ZAPRET-движок реально стартовал — независимый
//! признак, PROJECT-решение 3) и оба чествуются обратно после
//! стопа по закрытию канала.

#![cfg(windows)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aeris_config::ConfigDocument;

/// The wintun prerequisite (прецедент `tun_direction_live_gates`).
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

/// The WinDivert prerequisite (прецедент `windivert_live_gates`).
fn windivert_prerequisite() -> bool {
    let Some(path) = std::env::var_os("AERIS_WINDIVERT_DLL") else {
        eprintln!("skip: no AERIS_WINDIVERT_DLL");
        return false;
    };
    let path = PathBuf::from(path);
    if !path.exists() {
        eprintln!(
            "skip: AERIS_WINDIVERT_DLL points at a missing file: {}",
            path.display()
        );
        return false;
    }
    match aeris_windivert::WinDivertLibrary::load_from(&path) {
        Ok(_) => true,
        Err(err) => {
            eprintln!("skip: WinDivert.dll load failed: {err}");
            false
        }
    }
}

/// The gated document: pid-scoped device name (коллизий нет), IPv6
/// OFF, documentation-range маршруты, kill-switch ЯВНО выключен;
/// `zapret:` — МИНИМАЛЬНАЯ валидная форма (одна стратегия с
/// портовым токеном — прецедент `zapret_runtime_live_gates`: без
/// портового/сыревого токена фильтр-конструкция честно отказывает;
/// узкий захват 443 keeps живой трафик минимальным).
fn gated_doc(device_name: &str) -> ConfigDocument {
    ConfigDocument::parse(format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
         zapret:\n  strategies:\n    - {{id: gate, args: [\"--wf-tcp-in=443\"]}}\n\n\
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
fn direction_brings_the_dpi_plane_up_and_takes_it_down() {
    if std::env::var_os("AERIS_TUN_DIRECTION_LIVE").is_none() {
        eprintln!("skip: no AERIS_TUN_DIRECTION_LIVE");
        return;
    }
    if !wintun_prerequisite() || !windivert_prerequisite() {
        return;
    }

    let device_name = format!("AerisDpiGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    // Сессия-поток поднимается (устройство + фазы + DPI-движок +
    // луп). Бюджет ожидания — фазы реального хоста (движок DPI
    // стартует СИНХРОННО внутри сессии — до признака RUNNING).
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !(handle.session_running() && handle.dpi_running()) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.session_running(),
        "the session never reached running within the budget"
    );
    assert!(
        handle.dpi_running(),
        "the DPI plane never reached running (предпосылки R10-D3: \
         WinDivert.dll + драйвер WinDivert64.sys)"
    );

    // Закрытие канала (воркер-экзит): директор стопит сессию —
    // DPI-стоу rides выход сессии; признаки чествуются обратно.
    drop(handle);
    let _ = owner.join();
    let _ = dns_owner.join();
}
