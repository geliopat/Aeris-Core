//! Этап 12 (срез 12-42) — `general_config`: честная отчётность
//! инертных ключей документа (TUN-D2/TUN-D3 — решения владельца
//! 30.12, Q14a «аналоги + предупреждения» / Q14b «все —
//! предупреждения»).
//!
//! # Зачем
//!
//! Эталон (mihomo/FlClashX) консумирует верхнеуровневый набор ключей
//! (`mode`, `log-level`, порты, ключи контроллера, LAN-списки, флаги
//! профиля) и полный набор `RawTun`. Часть этого словаря в Aeris НЕ
//! консумируется — тихие потери данных являются ДЕФЕКТОМИ (AGENTS §3),
//! поэтому решения владельца: ключи с ПОЛНОЙ цепочкой консумпции
//! подключаются (TUN-D3 — 5 ключей, `tun_command::map_raw_tun`),
//! остальное — REPORTED-предупреждения слоя композиции (гейт-канал
//! предупреждений не имеет — `CheckReport` только счётчики).
//!
//! # Shape
//!
//! - [`GeneralWarning`] — предупреждение несёт ТОЛЬКО идентичность
//!   ключа (словарь схемы), никогда значение (дисциплина DIAGNOSTICS;
//!   форма — прецедент [`crate::dns_config::DnsWarning::KeyDeferred`]).
//! - [`report_inert_keys`] — чистый проход по документу: ключ
//!   ПРИСУТСТВУЕТ и не-null → предупреждение. Порядок детерминирован:
//!   фиксированный порядок словаря (верхний уровень → removed (N7) →
//!   `profile` → `tun`; НЕ порядок ключей документа).
//! - Рендер — eprintln-сервитут композиции (`tun_direction`).
//!
//! # Null-дисциплина
//!
//! Null читается как «не задано» для отчётности (D-66 п.1 — эталон
//! но-op на null-скалярах). Nuance TUN-C3 (явный null slice-поля
//! ОБНУЛЯЕТ дефолтный срез — владелец Q14c) закреплён гейт-тестами
//! `aeris-config`; когда консумпция приземлится, ключ покидает
//! инертный словарь и правило отчётности пересматривается.

use aeris_config::ConfigDocument;
use serde_json::Value;

/// Предупреждение отчётного прохода инертных ключей (TUN-D2/TUN-D3,
/// срез 12-42): ключ разобран и прошёл гейт, но НЕ имеет
/// рантайм-консумпции в Aeris (владелец Q14a/Q14b — тихих потерь нет,
/// AGENTS §3). Несёт ТОЛЬКО идентичность ключа (словарь схемы),
/// никогда значение. Форма — прецедент
/// [`crate::dns_config::DnsWarning::KeyDeferred`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralWarning {
    /// TUN-D2: верхнеуровневый ключ (под-ключи `profile` — с
    /// секционным префиксом) ПРИСУТСТВУЕТ (не-null), но не
    /// консумируется.
    InertKey {
        /// Путь YAML-ключа (статический словарь).
        key: &'static str,
    },
    /// TUN-D3: ключ словаря эталона `RawTun` ПРИСУТСТВУЕТ в секции
    /// `tun` (не-null), но маппер его не читает — цепочка консумпции
    /// отсутствует (Q14a «остальное — REPORTED-предупреждение»).
    UnmappedTunKey {
        /// Путь YAML-ключа (статический словарь).
        key: &'static str,
    },
    /// N7 (срез 12-43): ключ УДАЛЁН из эталона — mihomo
    /// `config.go:764-766` при непустом значении логирует error
    /// («configuration is removed, please set client-fingerprint
    /// directly on the proxy») и ПРОДОЛЖАЕТ парсинг (NON-FATAL, ключ
    /// мёртв). Aeris эхо-предупреждение (решение владельца 31.12 (a)):
    /// видимость + указание поддерживаемого пути (нодовый
    /// `client-fingerprint` — гейтнут и консумируется,
    /// `protocol.rs`/`aeris-tls`). Подсказка — статический текст
    /// (дисциплина DIAGNOSTICS: значение НИКОГДА не эхоится).
    RemovedKey {
        /// Путь YAML-ключа (статический словарь).
        key: &'static str,
        /// Указание поддерживаемого пути (статический текст).
        hint: &'static str,
    },
}

/// TUN-D2 словарь: верхнеуровневые ключи БЕЗ рантайм-консумпции
/// (реестр 12-42 + ключи, гейтнутые B1/B3 в ЭТОМ ЖЕ срезе —
/// `external-ui-name`/`external-ui-url` (B1) и `skip-auth-prefixes`
/// (B3): Q14b «все инертные валидированные ключи → REPORTED»).
/// **Расширение 12-43 (решения владельца 30-31.12, матрица §2.5):**
/// N5 — верхнеуровневый `routing-mark` (видимость как нодный уровень
/// RoutingMarkUnsupported; fwmark — Linux-механизм, на Windows
/// применять нечего); N6 группы B/C/E — `authentication`,
/// `inbound-tfo`, `inbound-mptcp`, семейство контроллера
/// (pipe/unix/tls/cors/routing-mark — «провод» под фичу контроллера;
/// Linux-специфичные — «не применимо на Windows», зеркально N5) и
/// `external-doh-server`. N7 (`global-client-fingerprint`) в этот
/// словарь НЕ входит — у него собственный эхо-вариант с подсказкой
/// ([`GeneralWarning::RemovedKey`]). `find-process-mode`/`ipv6`/
/// `global-ua`/`geodata-mode`/`geo-auto-update`/`geox-url` —
/// консумируются (aeris-core `process_lookup`, `tun_command::build_options`,
/// aeris-reload geo/http) — В словарь НЕ входят. **12-43c N6/F
/// (решение владельца 31.12):** верхнеуровневый `interface-name`
/// УБРАН из словаря — консумируется дефолт-фолбэком нодного диала
/// (aeris-connect `DialPolicy::default_interface`: нодный диал без
/// собственного `interface-name` берёт верхнеуровневый; пустая
/// строка ИЕРТИЧНА — паритет `!= ""`, `dialer.go:106/163`).
/// **12-43c N2 (решение владельца 31.12 — «заранее как провод»):**
/// `unified-delay` — «провод» под фичу (прецедент N6-контроллер):
/// точка консумпции эталона (вторая тёплая проба прод-хелс-замера,
/// `adapter/adapter.go:259-274`) живёт в P3-E композиции прод-проб
/// (`health_runtime` Boundaries); до её появления ключ виден в
/// инерт-отчёте честно (AGENTS §3 — тихих потерь нет).
/// Фиксированный порядок — порядок эмиссии детерминирован.
const INERT_TOP_LEVEL_KEYS: &[&str] = &[
    "mode",
    "log-level",
    "allow-lan",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "external-controller",
    "external-controller-pipe",
    "external-controller-unix",
    "external-controller-tls",
    "external-controller-cors",
    "external-controller-routing-mark",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "external-doh-server",
    "secret",
    "authentication",
    "bind-address",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "skip-auth-prefixes",
    "inbound-tfo",
    "inbound-mptcp",
    "routing-mark",
    // 12-43c N2 «провод» (решение владельца 31.12): консумпция —
    // с прод-пробером P3-E (вторая тёплая проба эталона,
    // `adapter/adapter.go:259-274`); до этого ключ виден честно.
    "unified-delay",
];

/// TUN-D2 словарь: под-ключи `profile` БЕЗ рантайм-консумпции
/// (реестр 12-42). Пары: ( bare-ключ в секции, путь предупреждения ).
const INERT_PROFILE_KEYS: &[(&str, &str)] = &[
    ("store-selected", "profile.store-selected"),
    ("store-fake-ip", "profile.store-fake-ip"),
];

/// TUN-D3 словарь: ключи эталонного `RawTun` (config.go:276-334 @
/// af0c8cd6), которые `tun_command::map_raw_tun` НЕ читает — цепочка
/// консумпции отсутствует (Q14a «остальное — REPORTED»). Порядок
/// объявлений эталона — порядок эмиссии детерминирован. 5 ключей с
/// ПОЛНОЙ цепочкой (TUN-D3 подключение): `inet6-address`,
/// `inet4-route-address`, `inet4-route-exclude-address`,
/// `inet6-route-address`, `inet6-route-exclude-address` — в словарь
/// НЕ входят (читаются маппером). `route-exclude-action` —
/// расширение Aeris (D-58) с полной консумпцией — тоже вне словаря.
/// 12-48C (V6): `udp-timeout`/`loopback-address` — System-стек
/// консумирует (NAT-горизонт / loopback-ветвь диспатча) — вне
/// словаря (цепочка полная: маппер → `from_raw` → плоскость).
/// Платформенные ключи (darwin/Android/Linux) входят: на Windows
/// консумпции нет в обеих сторонах, но честная видимость дороже
/// (тихих потерь нет — AGENTS §3).
const UNMAPPED_TUN_KEYS: &[(&str, &str)] = &[
    ("dns-mode", "tun.dns-mode"),
    ("gso", "tun.gso"),
    ("gso-max-size", "tun.gso-max-size"),
    ("iproute2-table-index", "tun.iproute2-table-index"),
    ("iproute2-rule-index", "tun.iproute2-rule-index"),
    ("auto-redirect", "tun.auto-redirect"),
    ("auto-redirect-input-mark", "tun.auto-redirect-input-mark"),
    ("auto-redirect-output-mark", "tun.auto-redirect-output-mark"),
    (
        "auto-redirect-iproute2-fallback-rule-index",
        "tun.auto-redirect-iproute2-fallback-rule-index",
    ),
    ("route-address-set", "tun.route-address-set"),
    ("route-exclude-address-set", "tun.route-exclude-address-set"),
    ("include-interface", "tun.include-interface"),
    ("exclude-interface", "tun.exclude-interface"),
    ("include-uid", "tun.include-uid"),
    ("include-uid-range", "tun.include-uid-range"),
    ("exclude-uid", "tun.exclude-uid"),
    ("exclude-uid-range", "tun.exclude-uid-range"),
    ("exclude-src-port", "tun.exclude-src-port"),
    ("exclude-src-port-range", "tun.exclude-src-port-range"),
    ("exclude-dst-port", "tun.exclude-dst-port"),
    ("exclude-dst-port-range", "tun.exclude-dst-port-range"),
    ("include-android-user", "tun.include-android-user"),
    ("include-package", "tun.include-package"),
    ("exclude-package", "tun.exclude-package"),
    ("include-mac-address", "tun.include-mac-address"),
    ("exclude-mac-address", "tun.exclude-mac-address"),
    ("endpoint-independent-nat", "tun.endpoint-independent-nat"),
    ("icmp-timeout", "tun.icmp-timeout"),
    ("disable-icmp-forwarding", "tun.disable-icmp-forwarding"),
    ("file-descriptor", "tun.file-descriptor"),
    ("recvmsgx", "tun.recvmsgx"),
    ("sendmsgx", "tun.sendmsgx"),
    ("processors-per-channel", "tun.processors-per-channel"),
];

/// Отчётный проход: сканирует документ на ключи, разобранные и
/// гейтнутые, но без рантайм-консумпции (TUN-D2/TUN-D3, срез 12-42;
/// расширение N5/N6 + эхо N7 — срез 12-43).
///
/// PURE-функция, порядок детерминирован (фиксированный порядок
/// словаря: верхний уровень → removed (N7) → `profile` → `tun`).
/// Присутствие + не-null даёт предупреждение (null — «не задано»,
/// D-66 п.1). Значение НИКОГДА не попадает в предупреждение —
/// только идентичность ключа (дисциплина DIAGNOSTICS).
#[must_use]
pub fn report_inert_keys(document: &ConfigDocument) -> Vec<GeneralWarning> {
    let mut warnings = Vec::new();
    let root = document.root_section();
    for key in INERT_TOP_LEVEL_KEYS {
        if root.get(*key).is_some_and(|value| !value.is_null()) {
            warnings.push(GeneralWarning::InertKey { key });
        }
    }
    // N7 (срез 12-43, решение владельца 31.12 (a)): `global-client-
    // fingerprint` — ключ УДАЛЁН из эталона (config.go:764-766 —
    // error-лог, парсинг продолжается); эхо-предупреждение с
    // указателем поддерживаемого пути (нодовый `client-fingerprint`).
    // В INERT_TOP_LEVEL_KEYS НЕ входит — отдельный вариант, эмиссия
    // после верхнеуровневых InertKey (порядок детерминирован).
    if root
        .get("global-client-fingerprint")
        .is_some_and(|value| !value.is_null())
    {
        warnings.push(GeneralWarning::RemovedKey {
            key: "global-client-fingerprint",
            hint: "set client-fingerprint directly on the proxy node",
        });
    }
    if let Some(profile) = root.get("profile").and_then(Value::as_object) {
        for (key, path) in INERT_PROFILE_KEYS {
            if profile.get(*key).is_some_and(|value| !value.is_null()) {
                warnings.push(GeneralWarning::InertKey { key: path });
            }
        }
    }
    if let Some(tun) = document.tun_section() {
        for (key, path) in UNMAPPED_TUN_KEYS {
            if tun.get(*key).is_some_and(|value| !value.is_null()) {
                warnings.push(GeneralWarning::UnmappedTunKey { key: path });
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document_of(source: &str) -> ConfigDocument {
        ConfigDocument::parse(source.to_owned()).expect("parse fixture")
    }

    #[test]
    fn consumed_keys_stay_silent_inert_ones_report() {
        // Консумируемые ключи (find-process-mode/ipv6 — рантайм,
        // global-ua/geodata-mode — aeris-reload, interface-name —
        // 12-43c N6/F дефолт-фолбэк нодного диала) в отчёт НЕ
        // попадают; инертный `mode` — попадает.
        let document =
            document_of("find-process-mode: strict\nipv6: true\ninterface-name: Ethernet\n");
        assert!(report_inert_keys(&document).is_empty());

        let document = document_of(
            "mode: rule\n\
             find-process-mode: strict\n\
             ipv6: true\n\
             global-ua: Aeris\n\
             geodata-mode: true\n",
        );
        let warnings = report_inert_keys(&document);
        assert_eq!(warnings, vec![GeneralWarning::InertKey { key: "mode" }]);
    }

    #[test]
    fn null_values_stay_silent() {
        // Null — «не задано» для отчётности (D-66 п.1): ключ
        // ПРИСУТСТВУЕТ, но значение null — предупреждения нет.
        let document = document_of("mode: null\nsecret: null\n");
        assert!(report_inert_keys(&document).is_empty());
    }

    #[test]
    fn profile_sub_keys_report_with_section_prefix() {
        let document = document_of(
            "mode: rule\n\
             profile:\n\
             \x20 store-selected: true\n\
             \x20 store-fake-ip: false\n",
        );
        let warnings = report_inert_keys(&document);
        assert_eq!(
            warnings,
            vec![
                GeneralWarning::InertKey { key: "mode" },
                GeneralWarning::InertKey {
                    key: "profile.store-selected"
                },
                GeneralWarning::InertKey {
                    key: "profile.store-fake-ip"
                },
            ]
        );
    }

    #[test]
    fn unmapped_tun_keys_report_mapped_stay_silent() {
        // `enable`/`mtu`/`inet6-address` — читаются маппером (не
        // словарь); `gso`/`icmp-timeout` — немаппленные (словарь);
        // 12-48C: `udp-timeout`/`loopback-address` — консумируемые
        // System-стек ключи (цепочка полная — вне словаря).
        let document = document_of(
            "mode: rule\n\
             tun:\n\
             \x20 enable: true\n\
             \x20 mtu: 1500\n\
             \x20 inet6-address: [fdfe:dcba:9876::1/126]\n\
             \x20 gso: true\n\
             \x20 icmp-timeout: 30000\n\
             \x20 udp-timeout: 60000\n\
             \x20 loopback-address: [127.0.0.1]\n",
        );
        let warnings = report_inert_keys(&document);
        assert_eq!(
            warnings,
            vec![
                GeneralWarning::InertKey { key: "mode" },
                GeneralWarning::UnmappedTunKey { key: "tun.gso" },
                GeneralWarning::UnmappedTunKey {
                    key: "tun.icmp-timeout"
                },
            ]
        );
    }

    #[test]
    fn emission_order_is_vocabulary_deterministic() {
        // Порядок ЭМИССИИ — порядок словаря, НЕ порядок ключей в
        // документе (документ составлен в обратном порядке).
        let document = document_of(
            "tun:\n\
             \x20 processors-per-channel: 2\n\
             profile:\n\
             \x20 store-fake-ip: false\n\
             secret: s\n\
             mode: rule\n",
        );
        let warnings = report_inert_keys(&document);
        assert_eq!(
            warnings,
            vec![
                GeneralWarning::InertKey { key: "mode" },
                GeneralWarning::InertKey { key: "secret" },
                GeneralWarning::InertKey {
                    key: "profile.store-fake-ip"
                },
                GeneralWarning::UnmappedTunKey {
                    key: "tun.processors-per-channel"
                },
            ]
        );
    }

    #[test]
    fn full_vocabulary_kitchen_sink() {
        // Каждый ключ словаря ПРИСУТСТВУЕТ (не-null) — каждый даёт
        // предупреждение; порядок — фиксированный (словарь).
        let source = "mode: rule\n\
             log-level: info\n\
             allow-lan: true\n\
             port: 7890\n\
             socks-port: 7891\n\
             mixed-port: 7892\n\
             redir-port: 7893\n\
             tproxy-port: 7894\n\
             external-controller: 127.0.0.1:9090\n\
             external-ui: ui\n\
             external-ui-name: yacd\n\
             external-ui-url: https://example.invalid/ui\n\
             secret: s\n\
             bind-address: 0.0.0.0\n\
             lan-allowed-ips: [0.0.0.0/0]\n\
             lan-disallowed-ips: []\n\
             skip-auth-prefixes: [127.0.0.1/32]\n\
             authentication: ['user']\n\
             inbound-tfo: true\n\
             inbound-mptcp: true\n\
             external-controller-pipe: aeris-pipe\n\
             external-controller-unix: /run/aeris.sock\n\
             external-controller-tls: true\n\
             external-controller-cors: true\n\
             external-controller-routing-mark: 1\n\
             external-doh-server: https://example.invalid/doh\n\
             routing-mark: 1\n\
             unified-delay: true\n\
             profile:\n\
             \x20 store-selected: true\n\
             \x20 store-fake-ip: false\n\
             tun:\n\
             \x20 enable: true\n\
             \x20 dns-mode: redir-host\n\
             \x20 gso: true\n\
             \x20 gso-max-size: 65520\n\
             \x20 iproute2-table-index: 1\n\
             \x20 iproute2-rule-index: 1\n\
             \x20 auto-redirect: true\n\
             \x20 auto-redirect-input-mark: 1\n\
             \x20 auto-redirect-output-mark: 2\n\
             \x20 auto-redirect-iproute2-fallback-rule-index: 3\n\
             \x20 loopback-address: [127.0.0.1]\n\
             \x20 route-address-set: [a]\n\
             \x20 route-exclude-address-set: [b]\n\
             \x20 include-interface: [i]\n\
             \x20 exclude-interface: [e]\n\
             \x20 include-uid: [1]\n\
             \x20 include-uid-range: ['100-200']\n\
             \x20 exclude-uid: [2]\n\
             \x20 exclude-uid-range: ['300-400']\n\
             \x20 exclude-src-port: [1]\n\
             \x20 exclude-src-port-range: ['10-20']\n\
             \x20 exclude-dst-port: [3]\n\
             \x20 exclude-dst-port-range: ['30-40']\n\
             \x20 include-android-user: [0]\n\
             \x20 include-package: [p]\n\
             \x20 exclude-package: [q]\n\
             \x20 include-mac-address: [m]\n\
             \x20 exclude-mac-address: [n]\n\
             \x20 endpoint-independent-nat: true\n\
             \x20 udp-timeout: 60000\n\
             \x20 icmp-timeout: 30000\n\
             \x20 disable-icmp-forwarding: true\n\
             \x20 file-descriptor: 5\n\
             \x20 recvmsgx: true\n\
             \x20 sendmsgx: false\n\
             \x20 processors-per-channel: 2\n";
        let document = document_of(source);
        let warnings = report_inert_keys(&document);
        // 28 верхних + 2 profile + 33 tun = 63 (`interface-name`
        // консумируется 12-43c N6/F — вне словаря; `unified-delay`
        // — «провод под фичу» 12-43c N2, в словаре; `udp-timeout`/
        // `loopback-address` — консумируемые System-стек ключи
        // 12-48C — вне словаря; в источнике ПРИСУТСТВУЮТ, но
        // предупреждения не дают).
        assert_eq!(warnings.len(), 63);
        // Точный порядок — словарь.
        let expected_keys: Vec<&str> = INERT_TOP_LEVEL_KEYS
            .iter()
            .copied()
            .chain(INERT_PROFILE_KEYS.iter().map(|(_, path)| *path))
            .chain(UNMAPPED_TUN_KEYS.iter().map(|(_, path)| *path))
            .collect();
        assert_eq!(warnings.len(), expected_keys.len());
        for (warning, expected) in warnings.iter().zip(expected_keys.iter()) {
            let key = match warning {
                GeneralWarning::InertKey { key }
                | GeneralWarning::UnmappedTunKey { key }
                | GeneralWarning::RemovedKey { key, .. } => key,
            };
            assert_eq!(key, expected);
        }
        // Null-значение ключа словаря — БЕЗ предупреждения (63 - 1).
        let source = source.replace("gso: true", "gso: null");
        let document = document_of(&source);
        let warnings = report_inert_keys(&document);
        assert!(!warnings.contains(&GeneralWarning::UnmappedTunKey { key: "tun.gso" }));
        assert_eq!(warnings.len(), 62);
    }

    #[test]
    fn removed_global_client_fingerprint_reports_with_hint() {
        // N7 (срез 12-43): ключ УДАЛЁН из эталона (config.go:764-766 —
        // error-лог, парсинг продолжается); Aeris эхо-предупреждение
        // с указателем поддерживаемого пути (нодовый
        // `client-fingerprint`). Порядок эмиссии: верхнеуровневые
        // InertKey СНАЧАЛА (словарь), затем RemovedKey.
        let document = document_of("global-client-fingerprint: chrome\nmode: rule\n");
        let warnings = report_inert_keys(&document);
        assert_eq!(
            warnings,
            vec![
                GeneralWarning::InertKey { key: "mode" },
                GeneralWarning::RemovedKey {
                    key: "global-client-fingerprint",
                    hint: "set client-fingerprint directly on the proxy node",
                },
            ]
        );
        // Null — «не задано» (D-66 п.1): предупреждения нет.
        let document = document_of("global-client-fingerprint: null\n");
        assert!(report_inert_keys(&document).is_empty());
    }
}
