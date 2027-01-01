#![cfg(windows)]
//! Этап 12 (стадия 4, срез 12-15) — живые гейты рантайм-проводки
//! восстановления (`recovery_runtime`): реальные источники событий
//! 12-8a/12-8b + полный план восстановления над ЖИВЫМ устройством.
//!
//! # Гейты (обе под `AERIS_RECOVERY_LIVE=1`, иначе явный SKIP)
//!
//! 1. **структурный** (БЕЗ элевации): подписка ОБЕИХ источников
//!    (регистрация без админ-прав — граница 12-8a/12-8b) + тишина —
//!    инертный тик (планов НЕТ, счётчики нулевые).
//! 2. **полный план** (КЛАСС ELEVATED — прецедент
//!    `tun_session_live_gates`): реальное устройство + реальные пробы
//!    хоста + DNS-слот + интерфейсный план; триггер — СИНТЕТИЧЕСКОЕ
//!    событие (реальные OS-события в тестах не генерируются — граница
//!    12-8a/12-8b, MANUAL-протокол `network_recovery`).
//!
//! # Доказательство
//!
//! - структурный: источники ЖИВЫ (подписка прошла), тихий тик НЕ
//!   выдумывает работу (честные счётчики — AGENTS §2);
//! - полный: событие композит и исполняет план из ТРЁХ живых шагов
//!   (ре-проба хоста → ребинд резолвера с retention → интерфейсный
//!   план идемпотентным ensure) — `plans_ok = 1`, `plans_failed = 0`;
//!   hosts-запись «dns.test» ОТВЕЧАЕТ до И после ребинда (пересборка
//!   не теряет живую поверхность — пин 11-5).
//!
//! Run manually on an elevated shell (полный гейт):
//! `$env:AERIS_RECOVERY_LIVE = "1"; $env:AERIS_WINTUN_DLL = "C:\path\wintun.dll"; cargo test -p aeris-core --test recovery_live_gates -- --nocapture --test-threads=1`

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use aeris_config::ConfigDocument;
use aeris_core::dns_bundle::{compose_resolver_injections, probe_lan_addresses};
use aeris_core::dns_config::map_from_document;
use aeris_core::dns_pipeline::assemble_dns;
use aeris_core::network_recovery::{NetworkEvent, NetworkEventSource, RecoveryStep};
use aeris_core::recovery_runtime::{
    LiveRecoveryRunner, RecoveryCounters, RecoveryRuntime, RecoveryStepRunner,
    build_recovery_runtime,
};
use aeris_core::vpn_session_builder::{assemble_vpn_session, resolve_vpn_host_probes};
use aeris_tun::{DeviceStartRequest, WintunTunDevice};
use aeris_wintun::WintunLibrary;

/// The wintun prerequisite (прецедент `dns_relay_live_gates`):
/// env-переопределение указывает на существующую, загружаемую DLL.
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
    match WintunLibrary::load_from(&path) {
        Ok(_) => true,
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            false
        }
    }
}

/// The gated document (прецедент `dns_relay_live_gates`): hosts-
/// запись «dns.test» (синтетический ответ реле — БЕЗ сети) + tun-
/// секция + kill-switch ЯВНО выключен (минимальные OS-эффекты).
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

/// The recorder runner (структурный гейт: раннер НЕ INTERESует —
/// событий нет, шаги не зываются; лог — честная проверка инертности).
#[derive(Default)]
struct RecorderRunner {
    calls: std::rc::Rc<std::cell::RefCell<Vec<RecoveryStep>>>,
}

impl RecoveryStepRunner for RecorderRunner {
    fn run_step(&mut self, step: RecoveryStep) -> Result<(), String> {
        self.calls.borrow_mut().push(step);
        Ok(())
    }
}

/// The synthetic event source (полный гейт: реальное OS-событие в
/// автотесте недостижимо — триггер планa ЯВНО инъецируется; граница
/// 12-8a/12-8b задокументирована).
struct SyntheticSource {
    queue: VecDeque<NetworkEvent>,
}

impl NetworkEventSource for SyntheticSource {
    fn poll_events(&mut self, sink: &mut dyn FnMut(NetworkEvent)) {
        while let Some(event) = self.queue.pop_front() {
            sink(event);
        }
    }
}

/// hosts-запрос через живой слот реле (доказательная поверхность:
/// рebuild не должен терять hosts-таблицу).
fn hosts_query_replies(slot: &aeris_core::dns_runtime::DnsRelaySlot) -> bool {
    let query = aeris_dns::encode_query(0xA11E, "dns.test", aeris_dns::Qtype::A).expect("encode");
    match slot.accept_datagram(&query) {
        Some(reply) => {
            let parsed = aeris_dns::parse_response(&reply).expect("the reply parses");
            parsed.id == 0xA11E && parsed.rcode == 0 && parsed.answers.len() == 1
        }
        None => false,
    }
}

#[test]
fn recovery_sources_subscribe_and_a_quiet_tick_is_inert() {
    if std::env::var_os("AERIS_RECOVERY_LIVE").is_none() {
        eprintln!("skip: no AERIS_RECOVERY_LIVE");
        return;
    }
    // Структурный гейт — БЕЗ элевации: подписка источников
    // (12-8a/12-8b) — регистрация без админ-прав.
    let runner = RecorderRunner::default();
    let log = std::rc::Rc::clone(&runner.calls);
    let mut runtime = build_recovery_runtime(
        Box::new(runner),
        "AerisRecoveryStructural".to_owned(),
        aeris_tun::KillSwitchMode::Off,
    )
    .expect("the production sources subscribe without elevation");
    // Тишина: три тика — планов НЕТ, счётчики НУЛЕВЫЕ (инертность —
    // фаза не выдумывает работу).
    for _ in 0..3 {
        runtime.on_tick();
    }
    assert_eq!(runtime.counters(), RecoveryCounters::default());
    assert!(log.borrow().is_empty(), "the quiet tick ran no steps");
}

#[test]
fn recovery_runs_the_full_plan_over_a_live_device() {
    if std::env::var_os("AERIS_RECOVERY_LIVE").is_none() {
        eprintln!("skip: no AERIS_RECOVERY_LIVE");
        return;
    }
    if !wintun_prerequisite() {
        return;
    }
    let library = match WintunLibrary::load_from(&PathBuf::from(
        std::env::var_os("AERIS_WINTUN_DLL").expect("checked above"),
    )) {
        Ok(library) => library,
        Err(err) => {
            eprintln!("skip: wintun.dll load failed: {err}");
            return;
        }
    };

    // (1) Реальное устройство (имя уникально на тест — коллизий нет).
    let device_name = format!("AerisRecoveryGate{}", std::process::id());
    let document = gated_doc(&device_name);
    let request = DeviceStartRequest {
        device: device_name.clone(),
        occupied_names: Vec::new(),
        ring_capacity: None,
    };
    let device = match WintunTunDevice::start(&library, &request, 1500) {
        Ok(device) => device,
        Err(err) => {
            // Явный скап без элевации/драйвера (прецедент
            // `tun_wg_live_gates` — D-35: никогда не паниковать).
            eprintln!("skip: the device start refused ({err}) — elevation required");
            return;
        }
    };
    eprintln!("the device started: {device_name}");

    // (2) Реальные пробы + чистая сборка (рецепт `run_session`).
    let resolved = match resolve_vpn_host_probes(&device_name) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("skip: the host probes refused ({error})");
            drop(device);
            return;
        }
    };
    let probes = resolved.as_probes();
    let assembly = match assemble_vpn_session(&document, None, &probes) {
        Ok(assembly) => assembly,
        Err(error) => {
            eprintln!("skip: the session assembly refused ({error})");
            drop(device);
            return;
        }
    };
    let iface_plan = assembly.iface_plan().clone();
    let kill_switch_mode = assembly.kill_switch_mode();

    // (3) DNS-бундл (прод-форма `run_session`): LAN-проба + маппер +
    // бундл + слот реле.
    let lan = match probe_lan_addresses() {
        Ok(lan) => lan,
        Err(error) => {
            eprintln!("skip: the lan probe refused ({error})");
            drop(device);
            return;
        }
    };
    let mapping = map_from_document(&document, &lan).expect("the mapping builds");
    let hosts_env = std::env::var("DISABLE_SYSTEM_HOSTS").ok();
    let injections = compose_resolver_injections(&mapping.raw, hosts_env.as_deref())
        .expect("the resolver bundle builds");
    let dns = assemble_dns(&document, injections, &lan).expect("the dns assembly builds");

    // (4) ДОказательная база: hosts-запись ОТВЕЧАЕТ до восстановления.
    assert!(
        hosts_query_replies(&dns.relay),
        "the hosts layer must answer BEFORE the recovery plan"
    );

    // (5) Рантайм: ЖИВЫЕ компоненты + СИНТЕТИЧЕСКОЕ событие.
    // AUD-T2-02: роутер-шов DNS-эндпоинтов — `None` (тест-гейт не
    // моделирует сессионный хот-своп роутера; прод-проводка передаёт
    // ЖИВОЙ роутер сессии).
    let runner = LiveRecoveryRunner::new(
        &document,
        device_name.clone(),
        dns.relay.clone(),
        iface_plan,
        hosts_env,
        None,
    );
    let mut runtime = RecoveryRuntime::new(
        vec![Box::new(SyntheticSource {
            queue: VecDeque::from([NetworkEvent::InterfaceChange]),
        })],
        Box::new(runner),
        device_name.clone(),
        kill_switch_mode,
        Box::new(|delay: Duration| std::thread::sleep(delay)),
    );
    runtime.on_tick();

    // (6) Честные счётчики: план из ТРЁХ живых шагов исполнен
    // (Off-форма — KS-фазы нет, отсрочка 0).
    let counters = runtime.counters();
    eprintln!("the recovery counters: {counters:?}");
    assert_eq!(counters.events_polled, 1);
    assert_eq!(counters.plans_run, 1);
    assert_eq!(counters.plans_ok, 1, "the full plan must succeed");
    assert_eq!(counters.plans_failed, 0);
    assert_eq!(counters.kill_switch_deferred, 0);

    // (7) После ребинда hosts-запись всё ещё ОТВЕЧАЕТ (пересборка не
    // теряет живую поверхность — retention-пин 11-5).
    assert!(
        hosts_query_replies(&dns.relay),
        "the hosts layer must answer AFTER the rebind"
    );

    // (8) Демонтаж: адаптер снимается (устройство — последний владелец).
    drop(runtime);
    drop(device);
    eprintln!("the device stopped");
}
