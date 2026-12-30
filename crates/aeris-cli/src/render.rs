//! Human-readable rendering of contract results (D-60 decision 3: the
//! CLI prints human rendering, not JSON).
//!
//! Discipline:
//! - rendering NEVER panics on an unexpected shape — every field access
//!   is defensive with a `?` placeholder (the contract is the server's;
//!   a future server change must degrade the output, not crash the CLI);
//! - rendering never adds values the contract did not return (no
//!   invented defaults beyond the `?` placeholder);
//! - rule text is echoed to the user's own console on request (`rules
//!   list`) — it is the user's own configuration; the redaction rules
//!   (contract §5.2) govern IPC errors and logs, not this surface.

use aeris_ipc::contract::{IpcError, methods};
use serde_json::Value;

/// Renders a successful invoke result for the contract method.
#[must_use]
pub fn result(method: &str, value: &Value) -> String {
    match method {
        methods::CORE_PING => ping(value),
        methods::STATUS_GET => status(value),
        methods::WG_STATUS => wg_status(value),
        methods::CORE_SHUTDOWN => "OK: shutdown requested".to_owned(),
        methods::CONFIG_TEST => config_test(value),
        methods::CONFIG_SNAPSHOT_GET => snapshot(value),
        methods::PROFILE_LIST => profile_list(value),
        methods::PROFILE_SELECT | methods::PROFILE_REFRESH | methods::PROFILE_ROLLBACK => {
            generation(value)
        }
        methods::RULES_USER_LIST => rules_list(value),
        methods::RULES_USER_ADD
        | methods::RULES_USER_UPDATE
        | methods::RULES_USER_MOVE
        | methods::RULES_USER_REMOVE => generation(value),
        // Unknown method results (future contract versions) degrade to
        // compact JSON instead of crashing — honest and parseable.
        _ => value.to_string(),
    }
}

/// Renders one server-pushed event (`aeris events`).
#[must_use]
pub fn event(stream: &str, seq: u64, payload: &Value) -> String {
    format!("[{stream} #{seq}] {payload}")
}

/// Renders a typed IPC error for the console (the message is already
/// sanitized by the server — contract §5.2).
#[must_use]
pub fn error(error: &IpcError) -> String {
    let retryable = if error.retryable { " (retryable)" } else { "" };
    format!("error[{}]: {}{retryable}", error.code_name(), error.message)
}

// ---------------------------------------------------------------------------
// Per-method renderers (defensive: missing fields degrade to '?')
// ---------------------------------------------------------------------------

fn ping(value: &Value) -> String {
    let time = value.get("time_utc").and_then(Value::as_str).unwrap_or("?");
    format!("core ping: OK\nserver time (UTC): {time}")
}

fn status(value: &Value) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "mode: {}",
        value.get("mode").and_then(Value::as_str).unwrap_or("?")
    ));
    let core = value.get("core");
    lines.push("core:".to_owned());
    lines.push(format!(
        "  version: {}",
        core.and_then(|core| core.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("?")
    ));
    lines.push(format!(
        "  core version: {}",
        core.and_then(|core| core.get("core_version"))
            .and_then(Value::as_str)
            .unwrap_or("?")
    ));
    lines.push(format!(
        "  instance: {}",
        core.and_then(|core| core.get("instance_id"))
            .and_then(Value::as_str)
            .unwrap_or("?")
    ));
    lines.push("modules:".to_owned());
    let modules = value.get("modules");
    for module in ["vpn", "transport", "dns", "dpi", "tun"] {
        lines.push(format!(
            "  {module}: {}",
            modules
                .and_then(|modules| modules.get(module))
                .and_then(Value::as_str)
                .unwrap_or("?")
        ));
    }
    let config = value.get("config");
    lines.push("config:".to_owned());
    lines.push(format!("  generation: {}", number(config, "generation")));
    lines.push(format!("  profiles: {}", number(config, "profiles")));
    lines.push(format!(
        "service hosted: {}",
        value
            .get("service")
            .and_then(|service| service.get("hosted"))
            .and_then(Value::as_bool)
            .map(|hosted| hosted.to_string())
            .unwrap_or_else(|| "?".to_owned())
    ));
    lines.join("\n")
}

fn config_test(value: &Value) -> String {
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let mut lines = vec![format!("config test: {}", if ok { "OK" } else { "NOT OK" })];
    lines.push(report_block(value.get("report")));
    lines.join("\n")
}

fn snapshot(value: &Value) -> String {
    let mut lines = vec![
        format!("generation: {}", number(Some(value), "generation")),
        format!("profiles: {}", number(Some(value), "profiles")),
        format!("rules: {}", number(Some(value), "rules")),
        format!("user rules: {}", number(Some(value), "user_rules")),
    ];
    lines.push(report_block(value.get("report")));
    lines.join("\n")
}

fn profile_list(value: &Value) -> String {
    let profiles = value.get("profiles").and_then(Value::as_array);
    let count = profiles.map_or(0, Vec::len);
    let mut lines = vec![format!("profiles ({count}):")];
    if let Some(profiles) = profiles {
        for profile in profiles {
            let id = profile.get("id").and_then(Value::as_str).unwrap_or("?");
            let name = profile.get("name").and_then(Value::as_str).unwrap_or("?");
            let kind = profile.get("kind").and_then(Value::as_str).unwrap_or("?");
            let selected = profile
                .get("selected")
                .and_then(Value::as_bool)
                .map(|selected| if selected { "selected" } else { "" })
                .unwrap_or("");
            lines.push(format!(
                "  {id}: \"{name}\" (kind={kind}, generation={}, {selected})",
                number(Some(profile), "generation")
            ));
        }
    }
    lines.join("\n")
}

fn rules_list(value: &Value) -> String {
    let rules = value.get("rules").and_then(Value::as_array);
    let count = rules.map_or(0, Vec::len);
    let mut lines = vec![format!("user rules ({count}):")];
    if let Some(rules) = rules {
        for rule in rules {
            let id = rule.get("id").and_then(Value::as_str).unwrap_or("?");
            let enabled = rule
                .get("enabled")
                .and_then(Value::as_bool)
                .map(|enabled| if enabled { "enabled" } else { "disabled" })
                .unwrap_or("?");
            let text = rule.get("text").and_then(Value::as_str).unwrap_or("?");
            lines.push(format!("  {id} [{enabled}] {text}"));
        }
    }
    lines.join("\n")
}

fn generation(value: &Value) -> String {
    format!("OK: generation={}", number(Some(value), "generation"))
}

/// `wg.status` (slice 12-17-iii): the WG legs table. Defensive like
/// every renderer: missing fields degrade to `?`; an empty legs list is
/// the honest skeleton answer (no legs wired — 12-17-iv).
fn wg_status(value: &Value) -> String {
    let legs = value.get("legs").and_then(Value::as_array);
    let count = legs.map_or(0, Vec::len);
    let mut lines = vec![format!("wg legs ({count}):")];
    if let Some(legs) = legs {
        for leg in legs {
            let name = leg.get("name").and_then(Value::as_str).unwrap_or("?");
            let local = leg.get("local_ipv4").and_then(Value::as_str).unwrap_or("?");
            let transport = leg.get("transport").and_then(Value::as_str).unwrap_or("?");
            let endpoint = leg.get("endpoint").and_then(Value::as_str).unwrap_or("-");
            let allowed = leg
                .get("allowed_ips")
                .and_then(Value::as_array)
                .map(|ips| {
                    ips.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<&str>>()
                        .join(", ")
                })
                .unwrap_or_else(|| "?".to_owned());
            lines.push(format!(
                "  {name}: {local} ({transport}, endpoint={endpoint})"
            ));
            lines.push(format!("    allowed-ips: {allowed}"));
            lines.push(format!(
                "    tx_frames={} rx_frames={}",
                number(Some(leg), "tx_frames"),
                number(Some(leg), "rx_frames"),
            ));
        }
    }
    lines.join("\n")
}

fn report_block(report: Option<&Value>) -> String {
    let mut lines = vec!["report:".to_owned()];
    lines.push(format!(
        "  unchecked top-level fields: {}",
        report.map_or_else(
            || "?".to_owned(),
            |report| number(Some(report), "unchecked_top_level_fields")
        )
    ));
    lines.push(format!(
        "  unchecked rule matchers: {}",
        report.map_or_else(
            || "?".to_owned(),
            |report| number(Some(report), "unchecked_rule_matchers")
        )
    ));
    lines.push(format!(
        "  user rules after match: {}",
        report.map_or_else(
            || "?".to_owned(),
            |report| number(Some(report), "user_rules_after_match")
        )
    ));
    lines.push(format!(
        "  rules after match: {}",
        report.map_or_else(
            || "?".to_owned(),
            |report| number(Some(report), "rules_after_match")
        )
    ));
    lines.join("\n")
}

fn number(value: Option<&Value>, field: &str) -> String {
    value
        .and_then(|value| value.get(field))
        .and_then(Value::as_u64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "?".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ping_renders() {
        let value = json!({ "time_utc": "2026-12-29T12:00:00Z" });
        let rendered = result(methods::CORE_PING, &value);
        assert!(rendered.contains("core ping: OK"), "{rendered}");
        assert!(rendered.contains("2026-12-29T12:00:00Z"), "{rendered}");
    }

    #[test]
    fn status_renders_modules_and_mode() {
        let value = json!({
            "mode": "standalone",
            "core": { "version": "0.1.0", "core_version": "0.1.0", "instance_id": "abc" },
            "modules": {
                "vpn": "unavailable", "transport": "unavailable",
                "dns": "unavailable", "dpi": "unavailable", "tun": "unavailable",
            },
            "config": { "generation": 3, "profiles": 1 },
            "service": { "hosted": false },
        });
        let rendered = result(methods::STATUS_GET, &value);
        assert!(rendered.contains("mode: standalone"), "{rendered}");
        assert!(rendered.contains("vpn: unavailable"), "{rendered}");
        assert!(rendered.contains("generation: 3"), "{rendered}");
        assert!(rendered.contains("service hosted: false"), "{rendered}");
    }

    #[test]
    fn status_degrades_on_missing_fields() {
        // A future server shape must not crash the renderer.
        let rendered = result(methods::STATUS_GET, &json!({}));
        assert!(rendered.contains("mode: ?"), "{rendered}");
        assert!(rendered.contains("vpn: ?"), "{rendered}");
    }

    #[test]
    fn config_test_and_snapshot_render() {
        let report = json!({
            "unchecked_top_level_fields": 0,
            "unchecked_rule_matchers": 2,
            "user_rules_after_match": 1,
            "rules_after_match": 10,
        });
        let rendered = result(
            methods::CONFIG_TEST,
            &json!({ "ok": true, "report": report.clone() }),
        );
        assert!(rendered.contains("config test: OK"), "{rendered}");
        assert!(
            rendered.contains("unchecked rule matchers: 2"),
            "{rendered}"
        );

        let rendered = result(
            methods::CONFIG_SNAPSHOT_GET,
            &json!({
                "generation": 7, "profiles": 1, "rules": 10, "user_rules": 1,
                "report": report,
            }),
        );
        assert!(rendered.contains("generation: 7"), "{rendered}");
        assert!(rendered.contains("user rules: 1"), "{rendered}");
        assert!(rendered.contains("rules after match: 10"), "{rendered}");
    }

    #[test]
    fn profile_and_rules_lists_render() {
        let rendered = result(
            methods::PROFILE_LIST,
            &json!({
                "profiles": [{
                    "id": "local", "name": "Active configuration",
                    "kind": "local", "generation": 2, "selected": true,
                }],
            }),
        );
        assert!(rendered.contains("profiles (1):"), "{rendered}");
        assert!(
            rendered.contains("local: \"Active configuration\""),
            "{rendered}"
        );
        assert!(rendered.contains("generation=2, selected"), "{rendered}");

        let rendered = result(
            methods::RULES_USER_LIST,
            &json!({
                "rules": [
                    { "id": "rule:0", "text": "DOMAIN,a.example,DIRECT", "enabled": true, "order": 0 },
                    { "id": "rule:1", "text": "DOMAIN,b.example,PROXY", "enabled": false, "order": 1 },
                ],
            }),
        );
        assert!(rendered.contains("user rules (2):"), "{rendered}");
        assert!(
            rendered.contains("rule:0 [enabled] DOMAIN,a.example,DIRECT"),
            "{rendered}"
        );
        assert!(
            rendered.contains("rule:1 [disabled] DOMAIN,b.example,PROXY"),
            "{rendered}"
        );
    }

    #[test]
    fn generation_and_shutdown_render() {
        assert_eq!(
            result(methods::PROFILE_SELECT, &json!({ "generation": 4 })),
            "OK: generation=4"
        );
        assert_eq!(
            result(methods::RULES_USER_ADD, &json!({ "generation": 5 })),
            "OK: generation=5"
        );
        assert_eq!(
            result(methods::CORE_SHUTDOWN, &json!({})),
            "OK: shutdown requested"
        );
    }

    #[test]
    fn unknown_method_degrades_to_json() {
        let value = json!({ "future": true });
        assert_eq!(result("future.method", &value), value.to_string());
    }

    /// `wg.status` (slice 12-17-iii): legs table + honest empty list.
    #[test]
    fn wg_status_renders_legs_and_degrades() {
        let value = json!({
            "legs": [{
                "name": "wg-a",
                "local_ipv4": "10.8.0.2",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "transport": "established",
                "endpoint": "203.0.113.7:51820",
                "tx_frames": 12,
                "rx_frames": 34,
            }]
        });
        let rendered = result(methods::WG_STATUS, &value);
        assert!(rendered.contains("wg legs (1):"), "{rendered}");
        assert!(
            rendered.contains("wg-a: 10.8.0.2 (established"),
            "{rendered}"
        );
        assert!(
            rendered.contains("allowed-ips: 0.0.0.0/0, ::/0"),
            "{rendered}"
        );
        assert!(rendered.contains("tx_frames=12 rx_frames=34"), "{rendered}");

        // Пустой список — честный скелетный ответ (ноги не заведены).
        let rendered = result(methods::WG_STATUS, &json!({ "legs": [] }));
        assert!(rendered.contains("wg legs (0):"), "{rendered}");
        // Будущая форма сервера не роняет рендерер.
        let rendered = result(methods::WG_STATUS, &json!({}));
        assert!(rendered.contains("wg legs (0):"), "{rendered}");
    }

    #[test]
    fn event_renders_stream_seq_payload() {
        let rendered = event("config", 3, &json!({ "generation": 8 }));
        assert_eq!(rendered, "[config #3] {\"generation\":8}");
    }

    #[test]
    fn error_renders_code_message_and_retryability() {
        let conflict = IpcError::new(
            aeris_ipc::contract::ErrorCode::Conflict,
            "profile generation changed; current generation is 4",
        );
        let rendered = error(&conflict);
        assert!(rendered.contains("error[conflict]"), "{rendered}");
        assert!(rendered.contains("current generation is 4"), "{rendered}");
        assert!(!rendered.contains("retryable"), "{rendered}");

        let timed_out = IpcError::new(
            aeris_ipc::contract::ErrorCode::Timeout,
            "operation timed out",
        );
        assert!(error(&timed_out).contains("(retryable)"));
    }
}
