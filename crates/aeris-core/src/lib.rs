//! C.7d3/C.7d4: the aeris-core library surface — the reusable
//! components the CLI binary and the threaded runtime consume.
//!
//! - [`assembly`]: the config→routing adapter (11-1a, D-45) — the
//!   document surfaces (chain, rule-provider set, sub-rule sets, group
//!   set) assembled with the ordering discipline (enabled user rules
//!   first), the deferral reports (provider vehicles, group fields) and
//!   the geodata injection point.
//! - [`provider_runtime`]: the runtime provider binding (11-4a,
//!   D-45 п.4 рантайм-применение) — vehicle dispatch by type over the
//!   п.4 vehicles/fetcher (inline/file/http), the strategy-swap rebuild
//!   over the loaded strategies, the geo-cache reload composition and
//!   the BundleReader seam (the D-54 injection seams default to
//!   production; the этап-12 boundary rides the update cycle).
//! - [`deferred_apply`]: the deferred group-field application + the
//!   health-check execution composition (11-4b, D-45 п.3/п.6
//!   рантайм-применение) — the dialer-proxy chain plan over the
//!   compiled group set (cycle fail-closed, payload-free errors), the
//!   chain dial seam (D-54) and the group health rounds over the
//!   UrlProber seam; the age-secret-key/NTP boundaries are documented,
//!   the runtime dial cycle + the health timer loop ride этап 12.
//! - [`ntp_hub`]: the NTP runtime hub (11-6, CFG-01) — the document
//!   `ntp:` section → typed settings (the reference defaults resolved)
//!   → `NtpServiceConfig` → the `aeris_ntp::service::spawn`
//!   composition seam behind the enable gate; the hostname resolution
//!   and the handle ownership/recreation cycle ride этап 12 (the
//!   service runtime).
//! - [`core_root`]: the lifecycle composition root (11-1b, P3-E) —
//!   the independent VPN/DNS/DPI cycles (SPEC §4:43), the serialized
//!   operations (ARCHITECTURE §1), the per-module state machine and
//!   the best-effort shutdown discipline; the module seams ride the
//!   D-54 injections (the production implementations gate on Windows
//!   inside the module).
//! - [`dns_config`]: the YAML `dns:` → `RawDnsConfig` mapper (11-2a) —
//!   the config-boundary mapping of the dns/hosts sections onto the
//!   typed mirror (the `tun_command` precedent: fail-closed standalone,
//!   field-path diagnostics without values, the deferral warnings for
//!   the reference keys without a mirror slot).
//! - [`dns_runtime`]: the resolver factory + the production DnsModule
//!   handle (11-2b) — the `RawDnsConfig` → `OrchestratedResolver`
//!   wiring behind the D-54 injections (the D-51 dnssec gate, the
//!   fake-ip front, the OS hosts layer) and the lifecycle handle of
//!   the synchronous resolver service (the pipeline integration rides
//!   11-2c).
//! - [`direct_leg`]: the DIRECT outbound leg (11-3a) — the injectable
//!   dialer seam (`DirectDialer`, D-54) + the production synchronous
//!   std::net dialer over the system stack; the pipeline routes
//!   `RouteOutcome::Direct` flows through it instead of dropping them
//!   (the contract decision 6 closure).
//! - [`pipeline_composition`]: the production composition bindings of
//!   the payload plane (11-3a + 11-3b) — the DNS assembly report rides
//!   into the pipeline construction (`with_host_lookup(
//!   ResolverHostLookup)` + the hijack plan; the borrowing form is the
//!   safe-Rust shape) and the DPI bindings join the document `zapret:`
//!   section → the DPI start form (`zapret_start_inputs`) + the
//!   module-state snapshot → the pipeline DPI-plane injection
//!   (`dpi_plane_from_states`).
//! - [`vpn_session_builder`]: the production VPN session assembly
//!   (11-1c, P3-E) — the config → TUN derivation → RoutePlan →
//!   interface/WFP plan surfaces behind the injected host probes, the
//!   module-inputs feed (contract decision 1) and the Windows runtime
//!   probe resolution.
//! - [`tun_command`]: the `YAML → RawTunConfig → TunConfig → wiring →
//!   политика` derivation behind the `aeris tun plan` diagnostic.
//! - [`tun_pipeline`]: the synchronous payload pipeline bridging the
//!   TUN session layer and the proxy dialer (rule chain, group set and
//!   dialer injected); its runtime wiring landed with C.7d4. The ZAPRET
//!   payload leg (11-3b) resolves to the DIRECT-leg carry with the
//!   injected DPI-plane snapshot attribution ([`tun_pipeline::DpiPlane`]
//!   — CONFIGURATION:81); the desync half rides the independent DPI
//!   packet plane (D-g15).
//! - [`tun_runtime`]: the event loop (tick grid, idle reclamation,
//!   graceful shutdown) + the composition surfaces (the clock/pause
//!   injection, the AVTO occupied-names scan).
//! - [`tun_wg`]: the WireGuard tunnel bridge (parity A8.2 part 2) —
//!   the runtime driver of the connect-layer `WireGuardSession` in the
//!   TUN shape (owner decision 26.12): device frames → session TX,
//!   session RX → device write-back, the timer service on the tick
//!   grid under the `tun_runtime` discipline.
//! - [`tun_wg_command`]: the `aeris tun wg FILE PROXY` command layer
//!   (parity A8.4, owner decision 26.12) — the diagnostic foreground
//!   run of the tunnel profile over [`tun_wg`] with the graceful stop
//!   discipline (duration watchdog + console handler).
//! - [`log`]: the kernel log channel (C.7e e-2, the minimal OBS-01
//!   subset): typed levels, the bounded buffer with the drop counter,
//!   the redaction hook, the backend attach point, and the Wintun
//!   bridge guard (the single `set_logger` call in the tun
//!   composition).
//! - [`zapret_outbound`]: the ZAPRET-outbound bridge (10g-2, D-g1) —
//!   the core→dpi edge: the engine assembly from the D-55 `zapret:`
//!   schema, the RawSink implementation (verdict → injection), the
//!   engine loop over the injected transport seam and the
//!   DlogSink→log binding (D2).
//! - [`zapret_divert`]: the WinDivert transport adapter (10g-3а,
//!   D-g8..D-g13) — the concrete `PacketTransport` over the WinDivert
//!   boundary (the FFI edge the bridge deferred here): the open/recv/
//!   send parity (darkmagic.c), the impostor loop guard and the
//!   port abstraction for the deterministic tests.
//! - [`zapret_runtime`]: the DPI runtime composition (10g-3б-1,
//!   D-g21) — the thread that owns the engine (the Rc-clock
//!   discipline — !Send) and drives the step grid on the slice
//!   cadence (D-g19), with the boot-time clocks (D-g20) and the
//!   per-step diagnostics snapshot.
//!
//! The split keeps the binary a thin CLI over the library: the
//! pipeline and the runtime are public components of the crate
//! (reachable by the production composition and by integration
//! tests), not dead code awaiting a caller.

#![warn(unsafe_code)] // M-06: граница unsafe — только в boundary-модулях (allow там)
mod console_ctrl;
// 10g-3б-1 (D-g20): the boot-time clock source — consumed solely by
// the capture runtime (Windows-only); NO non-Windows stub (the
// console_ctrl precedent keeps the crate cross-compilable).
#[cfg(windows)]
mod boot_clock;
// 11-1a (D-45): the config→routing adapter — the document→chain/
// provider/group assembly for the stage-11 runtime composition
// (platform-neutral: pure data mapping, no I/O — the tun_pipeline
// precedent).
pub mod assembly;
// 12-20: the group-membership filters (backtick-separated patterns,
// leading `(?i)` flag) — consumed solely by the assembly group mapping
// (parser.go:89-121 parity); the RE2-subset engine rides
// aeris-routing::geodata::Regex (D-40), case-insensitive via the
// additive 12-20 constructor.
mod group_filter;
// 11-4a (D-45 п.4 рантайм-применение): the runtime provider binding —
// vehicle dispatch by type (inline/file/http over the п.4 vehicles +
// fetcher lifecycle), the strategy-swap rebuild over the loaded
// strategies, the geo-cache reload composition and the BundleReader
// seam. Platform-neutral pure composition (the assembly precedent); the
// D-54 injection seams (vehicle dispatch, geo validation, proxy parser)
// default to production.
pub mod provider_runtime;
// 12-9a (стадия 3): the provider update-cycle owner machine — the
// ReCreate document cycle + the refresh cycle + the geo step over the
// п.4 handles, publishing the immutable snapshot for the stage-4
// consumer (the 11-4a этап-12 boundaries). Platform-neutral pure
// composition (the provider_runtime/health_runtime precedents); the
// live pipeline consumption rides стадия 4, the service_mode wiring —
// `provider_wiring` (12-9b; the module Boundaries — 12-9 PROJECT).
pub mod provider_cycle;
// 12-9b (стадия 3): the provider cycle live wiring — the detached
// owner thread (12-6b `spawn_owner_thread` precedent) + the п.4
// onUpdate change ping seam + the geo composition driver + the
// документ→настройки фабрики + the worker home derivation (owner
// decision 29.12.2026 (a)). The status surface stays eprintln (12-6
// precedent — the `status.get` wire shape never changes); `user_rules`
// stays `None` (явный остаток — IPC-форма).
pub mod provider_wiring;
// 12-46 P12 (стадия 12): the named-proxy fetch dial over the node
// composition — D-54 production implementation of the
// aeris-reload `FetchDialer` seam (имя → vless-нода композиции;
// таргет-оверрайд URL-координатами; пер-нода TLS; C.7d4b памп-мост
// на duplex). Границы: WG-ноги/отложенные протоколы — «неизвестное
// имя»; активный smux — честный отказ; TLS-перестройка на диале.
pub mod fetch_dialer;
// 12-10-i (стадия 3): the DPI owner machine — ZAPRET ReCreate
// lifecycle over the DpiModule seam (решение оркестратора 12-10
// PROJECT: рестарт движка на смену поколения — D-g25; пер-роутинг
// выбор НЕ вводится — D-55/CONFIGURATION §6 + референс-факты;
// DpiPlane-наблюдатель — событийный шов, потребитель стадии 4).
// Platform-neutral (только швы ядра); живая проводка в воркер —
// стадия 4 (прецедент отложения 12-8c).
pub mod dpi_runtime;
// 11-4b (D-45 п.3/п.6 рантайм-применение): the deferred group-field
// application + the health-check execution composition — the dialer-proxy
// chain plan over the compiled group set (cycle fail-closed), the chain
// dial seam (D-54) and the group health rounds over the UrlProber seam.
// Platform-neutral pure composition (the assembly/provider_runtime
// precedent); the runtime dial cycle + the health timer loop ride этап 12
// (the module Boundaries).
pub mod deferred_apply;
// 11-6 (CFG-01): the NTP runtime hub — the document `ntp:` factory +
// the `NtpServiceConfig`/spawn composition seam (the reference defaults
// resolved; the deferred dialer-proxy/write-to-system stored).
// Platform-neutral pure composition (the assembly precedent); the
// hostname resolution + the handle ownership/recreation cycle ride
// этап 12 (the service runtime — план-риск #5).
pub mod ntp_hub;

/// 12-6b — the NTP runtime wiring: the handle owner machine + the
/// system resolution + the detached owner thread (12-6b PROJECT).
pub mod ntp_runtime;
// 12-7 (стадия 3, направление 2): the health-check decision machine —
// the snapshot extraction over the assembly group surfaces + the ReCreate
// owner over the approved gate composition (health_check_due → check_group
// → finish_health_check; the AUTO gate parity). The production UrlProber +
// the fan-out limit 10 + the live owner thread ride the P3-E composition
// (the module Boundaries — the 12-7 PROJECT decision).
pub mod health_runtime;
// 11-1b (P3-E): the lifecycle composition root — the independent
// VPN/DNS/DPI cycles (SPEC §4:43), the operation serialization
// (ARCHITECTURE §1), the state machine + the best-effort shutdown
// discipline. Platform-neutral core (the seams ride the D-54
// injections); the production module implementations gate on Windows
// inside the module (the zapret_runtime module-gate precedent).
pub mod core_root;
// Этап 12 (срез 12-1b): маппинг CoreRoot → IPC-шов рантайм-состояний
// (`aeris_ipc::runtime::RuntimeStatus`): status.get отдаёт реальные
// состояния модулей через общий хэндл рута. Платформенно-нейтральный
// рендеринг снимка (границы: transport/tun — стадия 3, service — 12-3).
pub mod ipc_status;
// Этап 12 (срез 12-3b): worker-сторона канала B — service-режим ядра
// (`aeris-core.exe service`, запускается AerisSvc): подключение к
// endpoint B, `core.register` (§7 сверка версии с согласованной на
// Hello), диспетчеризация команд до обрыва сессии (core.ping /
// status.get / core.shutdown; неизвестный метод → UnknownMethod).
// Windows-only: клиентская часть aeris-ipc (named pipes) платформенно
// недоступна (модульный прецедент zapret_runtime).
#[cfg(windows)]
pub mod service_mode;
// Этап 12 (срез 12-6a): рантайм-хост ядра — владелец снимка конфига в
// процессе ядра (решение владельца (а), 29.12.2026: служба пушит
// снимок по каналу B — `core.config.sync`). Платформенно-нейтральный
// скелет владения (применение/генерация/доступ к документу); слот NTP —
// 12-6b (граница дословно в модуле).
pub mod runtime_host;
// Этап 12 (срез 12-2b, D-60 решение 4): локальные диагностики
// (config check / connect / resolve) — перенесены из скаффолд-бинаря
// БЕЗ изменения поведения; оба бинаря (скаффолд `aeris-core.exe` и
// продукт-CLI `aeris`) делегируют В ОДНУ копию (AGENTS §3: без
// дублирующего кода). Дисциплина командного слоя — прецедент
// tun_command/tun_wg_command (usage-ошибки 2, отказы рантайма 1).
pub mod diagnostics;
// 11-3a: the DIRECT outbound leg — the injectable dialer seam
// (DirectDialer, D-54) + the production synchronous std::net dialer
// over the system stack (NEVER through the tunnel; the contract
// decision 6 closes: the pipeline no longer drops DIRECT flows).
// Platform-neutral (the sockets are ordinary process sockets — the
// WFP filters apply; the zapret_probe sync-socket precedent).
pub mod direct_leg;
// 11-3a + 11-3b: the production composition bindings of the payload
// plane — the DNS assembly report (resolver handle + hijack plan)
// rides INTO the pipeline construction (with_host_lookup(
// ResolverHostLookup) + with_dns_hijack; the borrowing form is the
// safe-Rust shape — the caller owns the assembly scope); the DPI
// bindings join the document `zapret:` section → the DPI start form
// (zapret_start_inputs) and the module-state snapshot → the pipeline
// DPI-plane injection (dpi_plane_from_states → with_dpi_plane;
// CONFIGURATION:81). Platform-neutral pure wiring.
pub mod pipeline_composition;
// 11-2a: the YAML dns: → RawDnsConfig mapper — the config-boundary
// mapping (the tun_command map_raw_tun precedent: the structural gate
// types the section, the mapper turns the decoded values into the
// typed mirror, fail-closed standalone; the hosts section rides the
// top-level accessor; the lan marker takes the injected address list).
// Platform-neutral pure data mapping (the assembly precedent).
pub mod dns_config;
// 11-2c: the DNS ↔ TUN payload pipeline integration — the host feed
// injection seam (the fake-IP destination recovers its name into
// Metadata.domain), the dns-hijack classification plan (the reference
// normalization + match; no dial, counters ride the pipeline), the
// separate cleaning surfaces (cache vs fake-ip table) and the one
// production composition binding (document → mapper → factory →
// handle + report; the enable gate reports AND gates the relay
// SERVICE — AUD-T2-04, the listener boundary and the CLI ride
// этап 12). Platform-neutral pure data surfaces (the
// dns_config precedent; the D-54 injections).
pub mod dns_pipeline;
// AUD-T2-15 (стадия 12 триаж): DNS-направление рабочего режима —
// НЕЗАВИСИМЫЙ lifecycle DNS-машины (AGENTS §2 «DNS имеет собственный
// lifecycle»; ARCHITECTURE:61 — DNS Always On при отключённом
// пользовательском VPN: время жизни машины = generations, не TUN-
// сессии) + управляющие операции `dns restart|flush`
// (ARCHITECTURE:27; UI-SPECIFICATION:49; ReCreate-паритет
// executor.go:283-304; раздельная очистка — паритет cache.go:11-30).
// IPC-команды — отдельная граница (T7-05); пути обслуживания
// (hijack/listen) — свои срезы (границы в модуле).
pub mod dns_direction;
// 12-10-ii (стадия 3): the dns-hijack relay machine — байтовый
// реле-конвейер (паритет mihomo relayDnsPacket/RelayDnsConn:
// decode→резолв-шов→encode; ServerFailure-паритет; UDP-лимит 2048;
// TCP длина-префикс). `dns.enable` — НЕ гейт установки TUN-реле
// (классификация безусловна), но гейт ОБСЛУЖИВАНИЯ: выключен →
// честный SERVFAIL-эхо без консумации резолвера (AUD-T2-04;
// паритет executor.go:238-246 → service.go:16-21 → relay.go:94-98).
// Живая привязка к TUN-пути + prod-адаптер
// резолвера + таймауты-на-сокете — стадия 4 (границы в модуле).
pub mod dns_relay;
// 11-2b: the resolver factory + the production DnsModule handle — the
// RawDnsConfig → OrchestratedResolver wiring behind the D-54 runtime
// injections (bootstrap/TLS/cache; the D-51 dnssec gate; the fake-ip
// front from the policy; the OS hosts layer gated by
// use-system-hosts + the injection) and the lifecycle handle for the
// synchronous resolver service (the core_root skeleton seam filled in;
// the pipeline integration rides 11-2c).
pub mod dns_runtime;
// Этап 12 (стадия 4 — прод-бундл резолвера, синхронно с 12-14):
// композиция «отмапленный сырец + значение env-гейта →
// ResolverInjections» для фабрики (фабрика инъекции НЕ строит —
// dns_runtime.rs:11): bootstrap-карта (только plain-виды, честный
// fail-closed отказ), системный траст TLS, кэш, слой системных
// hosts под чистым гейтом. Env-чтение — проводка `service_mode`
// (следующий срез); граница — в модуле.
pub mod dns_bundle;
// 12-38b (D13, D-66 п.5): прод-реализация шва `EndpointRouter` для
// оркестратора aeris-dns — DNS-эндпоинты с EFFECTIVE-целью
// маршрутизации диалются через группу/прокси/правила (паритет
// `tunnel/dns_dialer.go`). Сессионные адаптеры + генерические ядра
// aeris-dns; находки вне среза (interface-ветка, DNS-over-ZAPRET,
// DoQ-через-сессию) — честные отказы.
pub mod dns_endpoint_router;
// AUD-Q11-a (D-07/DNS-05, утверждено владельцем 02.01.2027):
// внешний DNS-слушатель поколения `dns.listen` — Always On путь
// обслуживания (паритет `ReCreateServer`/`updateDNS` mihomo);
// грамматика адреса + Kill Switch-конфликт-гейт + лупы UDP/TCP.
pub mod dns_listener;
// 12-11 (стадия 4): the live-session orchestration owner — the
// оркестрационный каркас ЖИВОЙ сессии воркера: композиционный объём
// (пайплайн над BORROWED DNS-ассембли) + потребительские швы
// (снимок провайдера — коалесцирующий drain, DpiPlane-наблюдатель) +
// мутабельный доступ драйвера (pump-грид — 12-12). OS-эффектов нет
// (фейковые диалеры — D-54); проводка в `service_mode` — 12-12
// (живая TUN-сессия; согласование с владельцем перед первым живым
// прогоном — PROJECT стадии 4).
pub mod worker_session;
// 12-12-ii (стадия 4): the live-session driver — композия фаз
// (a)→(б)→(в)→(г) `tun_session` над ЖИВОЙ сессией (`WorkerSession`):
// форвардер-владелец устройства рождается в драйвере (порядок слива
// — прецедент `tun_session_live_gates`: удаление адаптера ПОСЛЕДНЕЕ),
// луп — `tun_runtime::run` (швы потребляются на tick-гриде — 12-12-i).
// OS-эффектов в тестах нет (D-54); поток-владелец/проводка в
// `service_mode` — после прод-композиции диалера (12-12-iii) и
// прод-бундла резолвера (границы в модуле).
pub mod worker_runtime;
// 12-12-iii (стадия 4 — P3-E приземление; решение владельца
// 30.12): композиция «документ → шаблоны нод» для VlessTunDialer —
// bulk-маппинг proxies() → HashMap<String, NodeSpec> + честная
// атрибуция отложенных записей; дубликаты имён — ОТКАЗ (паритет
// mihomo config.go:910-912). TLS/транспорт/рантайм — вызывающая
// сторона (прод-рецепт diagnostics.rs:259-282).
pub mod node_composition;
// Паритет-фоллоу-аут 5б (хвост 2): общий реестр пер-нодовых
// XMUX-пулов (решения владельца 01.01 узлы 5/6 — ОДИН пул на
// ноду-идентичность для ВСЕХ потребителей генерации: TUN-мост +
// smux-фабрика/carrier + фетч + диагностика; владение — вызывающие,
// aeris-connect пул-агностичен).
pub mod node_pools;
// M-16а (паритет-программа отложенных протоколов): SS-семейство
// (классический Shadowsocks + ss2022) — носитель TUN-пайплайна
// (диспетч-форма `SsTunDialer`) + роутер-композиция носителей
// (`CompositionDialer`: имя ноды → SS-реестр либо несущий vless+WG).
// M-16б: второй носитель роутера — VMess (`VmessTunDialer`).
// M-16в: третий носитель роутера — Trojan (`TrojanTunDialer`).
// M-16г: четвёртый носитель роутера — AnyTLS (`AnytlsTunDialer`).
// M-16д: пятый носитель роутера — Hysteria2 (`Hysteria2TunDialer`).
// M-16е: шестой носитель роутера — TUIC (`TuicTunDialer`).
// Паритет-фоллоу-аут 1а: седьмой носитель роутера — SOCKS5
// (`Socks5TunDialer`).
// Паритет-фоллоу-аут 1б: HTTP-прокси — носитель роутера
// (`HttpTunDialer`, реестр `http_nodes`).
pub mod anytls_dialer;
pub mod composition_dialer;
pub mod http_dialer;
pub mod hysteria2_dialer;
pub mod socks5_dialer;
pub mod ss_dialer;
pub mod trojan_dialer;
pub mod tuic_dialer;
pub mod vmess_dialer;
// 12-17-iv (стадия 4, WG/AWG): композитный диалер «vless + WG-ноги»
// для TUN-пайплайна — WG-нога подключается лениво при первом диале
// (кэш — мультипуть 12-17-ii); WG — IPv4 only (типизированный отказ
// V6-dst); имя вне носителей — vless fail-closed. Композиция
// несущих dialer-proxy — подрез 12-17-ii-b.
pub mod carrier_dialer;
// 12-40 C23c (каскад dialer-proxy для vless-носителя): асинхронные
// адаптеры поверх мостовых очередей несущего (WG-нога / vless-сессия)
// — нижний «нет-сокет» протокольного стека над сессией несущего
// (паритет mihomo base.go:212-215: proxydialer.NewByName).
pub mod carrier_stream;
// 12-12-iv (стадия 4): направление ЖИВОЙ TUN-сессии в воркере —
// третье направление-владелец (рецепт NTP 12-6b / провайдер 12-9b):
// директор-поток (ReCreate по генерациям, стоп по закрытию канала)
// + поток-сессии (D-g21: устройство и луп на ОДНОМ потоке):
// конфиг-гейты → устройство (TOFU-пины — общий resolve_wintun_library)
// → пробы → assemble_vpn_session → DNS-бундл → прод-диалер →
// WorkerSession → drive_live_session. Честный статус-признак для
// `worker_status` (форма wire НЕ меняется). Windows-only (пробы хоста
// / иффейс-опс / WFP-сессия — Windows-поверхности).
#[cfg(windows)]
pub mod tun_direction;
// 12-42 (TUN-D2/TUN-D3, владелец 30.12 Q14a/Q14b): честная отчётность
// инертных ключей — верхнеуровневые ключи, прошедшие гейт, но без
// рантайм-консумпции + немаппленные ключи словаря эталона `tun`.
// PURE-проход по документу (детерминированный порядок — словарь);
// рендер — eprintln-сервитут композиции `tun_direction`.
pub mod general_config;
// 11-5: the sleep/network-switch recovery — the event seam
// (NetworkEventSource, D-54) + the pure recovery plan (ARCHITECTURE §8:
// configured resolver/policy/pools с ограниченными повторами, без
// скрытых fallback) + the retention-surface pins + the persistent
// Kill Switch startup frame (STATUS:3746 перезапуск-переприменение).
// Platform-neutral pure composition; the production interface-change
// subscription LANDED в срезе 12-8a (регистрация в ЯДРЕ —
// SERVICE-BOUNDARY-решение 12-8: HWND не нужен, мост живёт в
// `aeris-iphlpapi`); класс «питание» — 12-8b, рантайм-проводка —
// 12-8c (срез 12-15 — модуль `recovery_runtime`).
pub mod log;
pub mod network_recovery;
// 12-15 (стадия 4): рантайм-проводка восстановления 12-8c —
// владелец источников (12-8a/12-8b) + луп поллинга на tick-гриде
// + исполнение плана 11-5 над живыми поверхностями (ре-проба хоста,
// ребинд резолвера с retention-транплантом 11-5, интерфейсный план
// идемпотентным ensure). Граница ReapplyKillSwitch — видная отсрочка
// (DrainGuard C.7d4c + стабильность TUN-индекса + P3-E, STATUS:3746;
// одобрено владельцем 30.12).
pub mod recovery_runtime;
// 12-16-i (стадия 4): СЕМАНТИЧЕСКИЙ маппер секции `sniffer:` в
// тип-план рантайм-контура сниффера (D-38-ссылка → PARITY §Sniffer +
// DNS-07; PROJECT-план 12-16 в журнале этапа). Структурная форма
// секции закрыта в `aeris-config` (11-6) — элементные грамматики
// (протоколы/порты/домены/CIDR) и честные решения маппера
// (перенос `geoip:`/`rule-set:`-форм, REPORTED-поля дивергенции
// «KEEPs dst») живут здесь; серверный QUIC Initial (D-46) —
// ОТЛОЖЕН до закрытия этапа 12 (решение владельца 30.12).
pub mod sniffer_config;
// 12-4 (Fwpm-шов WFP-сирот): the production driver of the Kill Switch
// startup sequence — the `network_recovery::WfpStartupOps` seam mapped
// onto the `aeris-wfp` enumeration surface (срез 12-4) + the plan
// application (the `aeris-tun::wfp_runtime` discipline). Windows-only
// (WFP); the pure teardown-plan computation is unit-testable without
// the host (D-54).
#[cfg(windows)]
pub mod killswitch_startup;
// 12-26 (паритет-фикс D1 30.12): the process-identity lookup seam
// (socket→PID→image, reference process_windows.go parity) — the
// pipeline enriches `Metadata.process_name`/`process_path` before the
// rule match, gated on `RuleChain::requires_process` +
// `find-process-mode`.
pub mod process_lookup;
// 12-48C (V6): транспорт System-стека — рантайм header-релея
// (паритет sing-tun `stack_system.go`: диспатчер NAT-релея + accept-
// мост + перенос принятых/kernel-сессий в пайплайн).
pub mod system_stack;
pub mod tun_bridge;
pub mod tun_command;
pub mod tun_pipeline;
pub mod tun_runtime;
pub mod tun_session;
// 12-45 P8: индекс UDP-способности имён адаптеров — паритет mihomo
// `tunnel.go:691-694` (гейт на разборе правил: пропуск адаптера →
// СЛЕДУЮЩЕЕ правило, НЕ отказ сессии).
pub mod tun_wg;
pub mod tun_wg_command;
pub mod udp_support;
// 12-17-i: WG-нога нетстака (поток → RIPS → IPv4 → WireGuardSession;
// аудит mihomo af0c8cd6 — журнал этапа 12, PROJECT-запись WG/AWG).
pub mod wg_leg;
// D-73 срез 2в (п.4(б)): DNS-привязка WG-ног — неймсерверы ноды
// `dns` консумируются ЧЕРЕЗ WG-туннель (паритет mihomo
// `ProxyAdapter = outbound` @ wireguard.go:481-493); шов
// потребления WG-цели — симметрия DNS-1 `direct_dst`.
pub mod wg_dns_binding;
// 11-1c (P3-E): the production VPN session assembly — the config →
// RoutePlan → interface/WFP plan surfaces behind the injected host
// probes (the pure assembly stays platform-neutral, D-54; the
// if_index/AppId/IPv6 probe resolution gates on Windows inside the
// module — the core_root production-section precedent).
pub mod vpn_session_builder;
pub mod zapret_outbound;
// 10g-3б-3 (D-g16 AMENDED): the alignment diagnostic — the honest
// overlap report between the kill-switch plane and the DPI capture
// plane («тихое пересечение запрещено»). Platform-neutral: every
// input is neutral data (the tun_pipeline/zapret_outbound precedent).
pub mod zapret_alignment;
// 10g-4а (D-g23): the concrete probe transport — HTTPS-over-DIRECT
// through the core DNS (the ProbeTransport seam of aeris-dpi, decision
// D1). Platform-neutral: the sync diagnostic class (std sockets +
// rustls + aeris-dns wire; no FFI, no runtime ownership — the
// tun_pipeline/zapret_alignment precedent).
pub mod zapret_probe;
// 10g-3а (D-g8): the WinDivert transport adapter — the FFI edge rides
// the windows-only boundary crate (the aeris-wintun consumption
// precedent); the bridge module stays platform-neutral.
#[cfg(windows)]
pub mod zapret_divert;
// 10g-6а (D-g28..D-g32): the core-service singleton guard — the
// dedup mutex + the open serialization + the `--wf-save` writer
// (the module-level unsafe discipline — the boot_clock precedent;
// the runtime composition consumes them around the capture open).
#[cfg(windows)]
pub mod zapret_singleton;
// 10g-3б-1 (D-g21): the DPI runtime composition — the thread that
// owns the engine (the Rc-clock discipline — !Send; born on the
// thread) and drives the step grid on the slice cadence (D-g19).
#[cfg(windows)]
pub mod zapret_runtime;
// 10g-4в (D-g25): the lifecycle bridge — the concrete CandidateTransport
// over ZapretRuntime (per-candidate engine restart) + the headless
// escalation-cycle API (the core bridge owns the cycle execution —
// escalation.rs:67-72). Windows-gated: the bridge restarts the
// WinDivert-backed engine per candidate.
#[cfg(windows)]
pub mod zapret_lifecycle;
// AUD-T5-13 (D-75): the watchdog scheduling bridge — the core-bridge
// seam consuming `zapret.cadence-minutes` (D-55 правка): the cadence
// rides the pure due-decision machine (aeris-dpi watchdog), the cycle
// lock is SHARED with the manual cycle (fact 8). Platform-neutral
// (pure logic over the aeris-dpi primitives + ZapretSettings — the
// zapret_alignment/zapret_probe precedent); the async cycle EXECUTION
// stays the composition's (service/API stage).
pub mod zapret_watchdog;
