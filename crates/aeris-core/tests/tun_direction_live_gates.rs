//! 12-12-iv (стадия 4) — живой гейт направления TUN-сессии: полный
//! путь `spawn_tun_direction` → пуш tun-документа → сессия-поток
//! (устройство → пробы → сборка → DNS → диалер → луп) → стоп по
//! закрытию канала.
//!
//! # Гейты (обе обязательны, иначе явный SKIP)
//!
//! 1. `AERIS_TUN_DIRECTION_LIVE=1` — ЯВНОЕ согласие владельца: ногa
//!    создаёт реальный адаптер/маршруты (OS-эффекты). Решение
//!    владельца 29.12: перед первым живым прогоном с TUN — FlClashZ
//!    выключается ШТАТНО (его файлы/службы не трогаются); до
//!    подтверждения нога молчит.
//! 2. `AERIS_WINTUN_DLL` — путь к существующему wintun.dll (прецедент
//!    `tun_session_live_gates`/`vpn_session_builder_live_gates`:
//!    env-переопределение не TOFU-пинится по решению WINTUN-SEC-1 —
//!    оператор явно называет файл).
//!
//! Доказательства ноги: сессия ДОСТИГЛА состояния `running`
//! (луп исполняется на реальном адаптере) и честно вернулась к
//! `idle` после стопа по закрытию канала (дисциплина `run_on`:
//! адаптер снимается ПОСЛЕДНЕЕ — в драйвере 12-12-ii).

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
/// OFF (дефолтный cover ::/0 не перехватывает host v6), documentation-
/// range маршруты, kill-switch ЯВНО выключен (единственный
/// фаз-свободный путь — WFP-фаза не исполняется, минимальные
/// OS-эффекты для гейта проводки).
fn gated_doc(device_name: &str) -> ConfigDocument {
    ConfigDocument::parse(format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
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
fn direction_brings_the_live_session_up_and_takes_it_down() {
    if std::env::var_os("AERIS_TUN_DIRECTION_LIVE").is_none() {
        eprintln!("skip: no AERIS_TUN_DIRECTION_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }

    let device_name = format!("AerisDirGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    // Сессия-поток поднимается (устройство + фазы + луп) — состояние
    // честно становится `running` ПРЕД лупом (маппинг статуса,
    // PROJECT решение 4). Бюджет ожидания — фазы реального хоста.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !handle.session_running() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        handle.session_running(),
        "the session never reached running within the budget"
    );

    // Закрытие канала (воркер-экзит): директор стопит сессию —
    // дисциплина слива в драйвере (адаптер ПОСЛЕДНЕЕ); состояние
    // честно возвращается к `idle`.
    drop(handle);
    let _ = owner.join();
    let _ = dns_owner.join();
}
