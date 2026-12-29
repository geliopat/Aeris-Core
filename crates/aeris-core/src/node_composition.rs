//! Этап 12 (стадия 4, срез 12-12-iii — P3-E приземление) —
//! `node_composition`: композиция «документ → шаблоны нод» для
//! [`VlessTunDialer`](crate::tun_bridge::VlessTunDialer) (решение
//! владельца 30.12 — сборка в этапе 12).
//!
//! # Shape
//!
//! [`compose_nodes`] — bulk-маппинг `ConfigDocument::proxies()` →
//! `HashMap<String, NodeSpec>` (по-нодовый разбор — УЖЕ существующий
//! [`NodeSpec::from_proxy_json`](aeris_connect::NodeSpec::from_proxy_json);
//! THIS срез — недостающий МАССОВЫЙ слой + честная атрибуция):
//!
//! 1. **поддержанный носитель** — vless-формат (`from_proxy_json`):
//!    запись маппится в [`NodeSpec`]; `target` — честная стартовая
//!    пара (сервер/порт узла): диал-форма ЗАМЕНЯет target на IP
//!    потока (`VlessTunDialer::spec_for` — `tun_bridge.rs:458-469`);
//! 2. **отложенные записи** — честная атрибуция по записи
//!    (прецедент `AssemblyWarning`/провайдер-цикл 12-9b):
//!    неподдерживаемый протокол (носитель `VlessTunDialer` — vless;
//!    vmess/trojan/… — диал-функции существуют в `aeris-connect`,
//!    НО не в этом диалере), встроенные цели (DIRECT/REJECT/…),
//!    провал разбора (типизированный `ConnectError` — структурная
//!    причина, БЕЗ значений профиля), отсутствующее имя;
//! 3. **дубликаты имён** — ОТКАЗ композиции (паритет: mihomo
//!    `config.go:910-912` — дубль имени — ошибка конфигурации;
//!    тихий «последний победитель» — скрытая подмена маршрута).
//!
//! # Boundaries (задокументированы, НЕ выдуманы)
//!
//! - **TLS/транспорт/рантайм — вызывающая сторона** (тот же рецепт,
//!   что прод-прецедент `diagnostics.rs:259-282`:
//!   `aeris_tls::system_client_config` — системный траст Windows;
//!   `default_transport()`; `tokio::runtime::Runtime::new()` на
//!   потоке-владельце диалера). Per-node `client-fingerprint` на
//!   ПЛОСКОМ vless-пути `connect_node` — существующая граница
//!   `aeris-connect` (TLS-база вызывающей стороны; SNI/ALPN — по
//!   ноде): НЕ изобретается здесь (честный PARITY-остаток);
//! - **`check()` НЕ предполагается** (дисциплина билдеров —
//!   `vpn_session_builder` :60-63: «never assumes the gate ran»):
//!   отсутствующие поля — отложенная запись, не паника;
//! - **подписки/фильтры/`dialer-proxy`** — территория провайдер-
//!   цикла/маршрутов (12-9b/паритет subscription) — НЕ здесь.
//!
//! No new external dependencies; no new graph edges (aeris-connect
//! предшествовал).

use std::collections::HashMap;

use aeris_config::ConfigDocument;
use aeris_connect::{NodeSpec, TargetSpec};

/// The deferred-entry reason (честная атрибуция: структурная
/// причина, НИКОГДА значения профиля — дисциплина DIAGNOSTICS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredReason {
    /// The entry's `type` is absent (не разбирался — имя неизвестно).
    MissingName,
    /// The entry carries no `type` (носитель неизвестен).
    MissingType,
    /// The protocol is outside the vless-shaped node carrier
    /// (`VlessTunDialer` dials vless; другие носители —
    /// отдельная проводка диал-функций `aeris-connect`).
    UnsupportedProtocol,
    /// A built-in target (DIRECT/REJECT/…) — не диал-нода.
    BuiltinTarget,
    /// The vless-shaped parse refused the entry (типизированный
    /// `ConnectError` — структурная причина: поле/режим).
    ParseRefused,
}

/// A deferred entry (honest attribution: имя — если разобрано,
/// причина — структурная).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredNode {
    /// The entry name (когда разобран — `None` для записей без имени).
    pub name: Option<String>,
    /// The structural reason.
    pub reason: DeferredReason,
}

/// The composition outcome: the mapped node templates (dialer-ready)
/// plus the deferred entries in document order (детерминизм —
/// дисциплина отчётов дома). (`NodeSpec` — без `PartialEq`: сравнение
/// тестов — по полям/ключам, не по целому.)
#[derive(Clone, Debug, Default)]
pub struct NodeComposition {
    nodes: HashMap<String, NodeSpec>,
    deferred: Vec<DeferredNode>,
}

impl NodeComposition {
    /// The mapped node templates (имя → шаблон; `target` — стартовая
    /// пара сервер/порт узла — диал-форма заменяет на IP потока).
    #[must_use]
    pub fn nodes(&self) -> &HashMap<String, NodeSpec> {
        &self.nodes
    }

    /// The deferred entries (документный порядок — детерминизм).
    #[must_use]
    pub fn deferred(&self) -> &[DeferredNode] {
        &self.deferred
    }
}

/// The composition error: дубликат имени — ОТКАЗ (паритет mihomo
/// `config.go:910-912`); структурная причина, без значений.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCompositionError {
    /// The duplicated proxy name (имя — идентификатор записи, не
    /// значение профиля: дисциплина DIAGNOSTICS).
    pub duplicate_name: String,
}

impl std::fmt::Display for NodeCompositionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "duplicate proxy name: {}", self.duplicate_name)
    }
}

impl std::error::Error for NodeCompositionError {}

/// Built-in targets (mihomo `config.go:895-900` — те же строки:
/// встроенные цели не диал-ноды).
fn builtin_target(type_name: &str) -> bool {
    matches!(
        type_name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
    )
}

/// The «документ → шаблоны нод» composition (срез 12-12-iii):
/// `proxies()` → `HashMap<String, NodeSpec>` + честная атрибуция
/// отложенных записей. Присутствие секции НЕ обязательно (отсутствует
/// — пустая композиция: прокси-ноль честно, маршруты решают цепи).
///
/// The caller contract: `check()` НЕ предполагается (дисциплина
/// билдеров) — отсутствующие поля откладывают запись, не паникуют.
pub fn compose_nodes(doc: &ConfigDocument) -> Result<NodeComposition, NodeCompositionError> {
    let mut nodes: HashMap<String, NodeSpec> = HashMap::new();
    let mut deferred = Vec::new();
    let Some(entries) = doc.proxies() else {
        return Ok(NodeComposition { nodes, deferred });
    };
    for entry in entries {
        // Имя: обязательный идентификатор записи (check-поле —
        // но билдер НЕ предполагает гейт).
        let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
            deferred.push(DeferredNode {
                name: None,
                reason: DeferredReason::MissingName,
            });
            continue;
        };
        // Дубликаты — ОТКАЗ (паритет: тихий «последний победитель»
        // подменил бы маршрут без ведома владельца).
        if nodes.contains_key(name) {
            return Err(NodeCompositionError {
                duplicate_name: name.to_owned(),
            });
        }
        // Носитель: встроенные цели — не диал-ноды.
        let Some(type_name) = entry.get("type").and_then(|v| v.as_str()) else {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::MissingType,
            });
            continue;
        };
        if builtin_target(type_name) {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::BuiltinTarget,
            });
            continue;
        }
        // Носитель-маппинг: vless-форма (единственный носитель
        // `VlessTunDialer`); прочие протоколы — отложены (диал-
        // функции `aeris-connect` существуют — отдельная проводка).
        if type_name != "vless" {
            deferred.push(DeferredNode {
                name: Some(name.to_owned()),
                reason: DeferredReason::UnsupportedProtocol,
            });
            continue;
        }
        // Стартовый target — честная пара сервер/порт узла (диал-
        // форма заменяет на IP потока — `spec_for`).
        let target = TargetSpec {
            host: entry
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
            port: entry
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(0),
        };
        match NodeSpec::from_proxy_json(entry, target) {
            Ok(spec) => {
                nodes.insert(name.to_owned(), spec);
            }
            Err(_) => {
                // Структурная причина НЕ рендерится в текст (значения
                // профиля недопустимы) — типизированное знамя.
                deferred.push(DeferredNode {
                    name: Some(name.to_owned()),
                    reason: DeferredReason::ParseRefused,
                });
            }
        }
    }
    Ok(NodeComposition { nodes, deferred })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vless-запись-фикстура (минимальная валидная форма
    /// `from_proxy_json`: uuid/server/port/network-дефолт/tls).
    fn vless(name: &str, server: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "type": "vless",
            "server": server,
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": true,
        })
    }

    fn document(proxies: serde_json::Value) -> ConfigDocument {
        let source = format!("mode: rule\nproxies: {proxies}\n");
        ConfigDocument::parse(source).expect("parse")
    }

    // ===== тесты =====

    #[test]
    fn vless_entries_map_to_node_templates() {
        let doc = document(serde_json::json!([
            vless("node-a", "a.example"),
            vless("node-b", "b.example"),
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 2, "{:?}", comp.deferred());
        assert!(comp.deferred().is_empty());
        let spec = comp.nodes().get("node-a").expect("node-a");
        assert_eq!(spec.server, "a.example");
        assert_eq!(spec.port, 443);
        // Стартовый target — честная пара сервер/порт (диал-форма
        // заменит — `spec_for`).
        assert_eq!(spec.target.host, "a.example");
        assert_eq!(spec.target.port, 443);
    }

    #[test]
    fn foreign_protocols_are_deferred_honestly() {
        let doc = document(serde_json::json!([
            vless("node-a", "a.example"),
            { "name": "vm1", "type": "vmess", "server": "v.example", "port": 80,
              "uuid": "11111111-2222-3333-4444-555555555555", "tls": true },
            { "name": "built", "type": "DIRECT" },
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 1, "валидная нода выжила");
        // Отложенные — в документном порядке (детерминизм).
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: Some("vm1".to_owned()),
                    reason: DeferredReason::UnsupportedProtocol,
                },
                DeferredNode {
                    name: Some("built".to_owned()),
                    reason: DeferredReason::BuiltinTarget,
                },
            ]
        );
    }

    #[test]
    fn a_refused_entry_defers_and_the_siblings_survive() {
        // tls: false → ParseRefused (отложен), валидные соседи живут.
        let mut broken = vless("bad", "b.example");
        broken["tls"] = serde_json::json!(false);
        let doc = document(serde_json::json!([broken, vless("good", "g.example")]));
        let comp = compose_nodes(&doc).expect("compose");
        assert_eq!(comp.nodes().len(), 1);
        assert!(comp.nodes().contains_key("good"));
        assert_eq!(
            comp.deferred(),
            &[DeferredNode {
                name: Some("bad".to_owned()),
                reason: DeferredReason::ParseRefused,
            }]
        );
    }

    #[test]
    fn duplicate_names_refuse_the_composition() {
        // Паритет mihomo config.go:910-912: дубль имени — ошибка
        // конфигурации (НЕ тихий «последний победитель»).
        let doc = document(serde_json::json!([
            vless("dup", "a.example"),
            vless("dup", "b.example"),
        ]));
        let error = compose_nodes(&doc).expect_err("duplicate refuses");
        assert_eq!(error.duplicate_name, "dup");
    }

    #[test]
    fn an_absent_section_composes_empty() {
        // Секция отсутствует — пустая композиция (честно: прокси-
        // ноль; маршруты решают цепи).
        let doc = ConfigDocument::parse("mode: rule\n".to_owned()).expect("parse");
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.nodes().is_empty());
        assert!(comp.deferred().is_empty());
    }

    #[test]
    fn unnamed_and_typeless_entries_defer() {
        // Имя отсутствует — запись не разбиралась (имени нет);
        // тип отсутствует — носитель неизвестен.
        let doc = document(serde_json::json!([
            { "server": "x.example", "port": 443, "type": "vless",
              "uuid": "11111111-2222-3333-4444-555555555555", "tls": true },
            { "name": "no-type", "server": "y.example", "port": 443 },
        ]));
        let comp = compose_nodes(&doc).expect("compose");
        assert!(comp.nodes().is_empty());
        assert_eq!(
            comp.deferred(),
            &[
                DeferredNode {
                    name: None,
                    reason: DeferredReason::MissingName,
                },
                DeferredNode {
                    name: Some("no-type".to_owned()),
                    reason: DeferredReason::MissingType,
                },
            ]
        );
    }
}
