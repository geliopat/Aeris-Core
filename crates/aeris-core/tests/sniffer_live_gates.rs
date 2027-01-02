//! 12-16-iii (стадия 4) — живой гейт рантайм-контура сниффера:
//! полный путь `spawn_tun_direction` → пуш tun-документа С
//! секцией `sniffer:` → сессия-поток (устройство → пробы → сборка
//! → DNS → диалер → шов сниффера инъецирован → луп) → стоп по
//! закрытию канала.
//!
//! # Гейты (обе обязательны, иначе явный SKIP)
//!
//! 1. `AERIS_SNIFFER_LIVE=1` — ЯВНОЕ согласие владельца: нога
//!    создаёт реальный адаптер/маршруты (OS-эффекты — семантика
//!    `AERIS_TUN_DIRECTION_LIVE`; решение владельца 29.12: до
//!    подтверждения FlClashZ выключается ШТАТНО).
//! 2. `AERIS_WINTUN_DLL` — путь к существующему wintun.dll
//!    (прецедент `tun_direction_live_gates`: env-переопределение
//!    не TOFU-пинится по решению WINTUN-SEC-1).
//!
//! # Доказательство гейта (честное, НЕ выдуманное)
//!
//! Сессия ДОСТИГЛА состояния `running` с инъецированным швом
//! сниффера: прод-проводка `tun_direction` (5a-блок) ставит шов
//! ДО запуска драйвера; отказ маппера РОНЯЕТ сессию (fail-closed
//! — дисциплина `ZapretSettings::from_document`), поэтому
//! состояние `running` = секция смаппилась и шов инъецирован.
//! Обнаружение доменов на живом трафике — предмет стенда
//! (курируемый трафик), НЕ структурного гейта: этот гейт фиксирует
//! КОМПОЗИЦИЮ, счётчики шва честны по определению (ноль трафика —
//! ноль обнаружений, выдумки нет).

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
/// прецедент `tun_direction_live_gates::gated_doc`) + секция
/// `sniffer:` (мастер-гейт истинен; REPORTED-полей нет —
/// предупреждения молчат, эхо в выводе — только отложения).
fn gated_doc(device_name: &str) -> ConfigDocument {
    ConfigDocument::parse(format!(
        "mode: rule\n\n\
         ipv6: false\n\n\
         proxies:\n  - {{name: node-a, type: socks5, server: 192.0.2.10, port: 1080}}\n\
         proxy-groups:\n  - {{name: Final, type: select, proxies: [node-a]}}\n\n\
         rules:\n  - DOMAIN-SUFFIX,example.com,Final\n\n\
         kill-switch:\n  mode: off\n\n\
         tun:\n  enable: true\n  stack: rips\n  device: {device_name}\n\
         \x20 route-address: [203.0.113.0/24]\n\n\
         sniffer:\n  enable: true\n  sniffing: [tls, http, quic]\n  \
         port-whitelist:\n    - '443'\n    - '80'\n    - '8080'\n"
    ))
    .expect("the gated document parses")
}

/// Офлайн-структурный пин формы гейта (без OS-эффектов): документ
/// гейта парсится, структурный гейт проходит, маппер смапчивает
/// секцию (истинный enable + порты) — отказ маппера РОНЯЛ БЫ
/// сессию в живом пути, поэтому эта инерция проверяема офлайн.
#[test]
fn the_gated_document_maps_the_sniffer_section() {
    let document = gated_doc(&format!("AerisSniffGate{}", std::process::id()));
    document.check().expect("the structural gate passes");
    let settings = aeris_core::sniffer_config::SnifferSettings::from_document(&document)
        .expect("the mapping succeeds")
        .expect("the section is present");
    assert!(settings.enabled);
    assert_eq!(
        settings.sniffing,
        vec![
            aeris_core::sniffer_config::SnifferProtocol::Tls,
            aeris_core::sniffer_config::SnifferProtocol::Http,
            aeris_core::sniffer_config::SnifferProtocol::Quic,
        ]
    );
    assert_eq!(
        settings.port_whitelist,
        vec![
            aeris_core::sniffer_config::PortRange {
                start: 443,
                end: 443
            },
            aeris_core::sniffer_config::PortRange { start: 80, end: 80 },
            aeris_core::sniffer_config::PortRange {
                start: 8080,
                end: 8080
            },
        ]
    );
    assert!(
        settings.warnings.is_empty(),
        "REPORTED-полей нет — предупреждения молчат"
    );
}

#[test]
fn the_sniffer_seam_rides_the_live_session_up() {
    if std::env::var_os("AERIS_SNIFFER_LIVE").is_none() {
        eprintln!("skip: no AERIS_SNIFFER_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }

    let device_name = format!("AerisSniffGate{}", std::process::id());
    let document = gated_doc(&device_name);

    let (handle, owner, dns_owner) = aeris_core::tun_direction::spawn_tun_direction(None);
    handle.push(aeris_core::node_pools::AppliedSnapshot {
        document: Arc::new(document),
        pools: Arc::new(aeris_core::node_pools::NodePoolRegistry::new()),
    });

    // Сессия-поток поднимается (устройство + фазы + луп) — состояние
    // честно становится `running` ПРЕД лупом. Отказ маппера сниффера
    // РОНЯЛ БЫ сессию (5a-блок, fail-closed) — `running` = шов
    // инъецирован. Бюджет ожидания — фазы реального хоста.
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
