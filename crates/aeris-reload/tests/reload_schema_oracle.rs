//! Oracle fixture test for the weak-typed provider schema decoder
//! (stage 8 п.4 срез R4).
//!
//! Vectors + expected outcomes were produced by the verification-only Go
//! harness running the reference decoder (mihomo v1.19.35 `af0c8cd6`,
//! `common/structure`) — see docs/DECISIONS.md D-26 (oracle tooling is a
//! generator/verifier, not committed code). The fixtures under
//! `tests/fixtures/reload_schema_*` ARE committed (data, not code).
//!
//! Parity level:
//! - accept/reject decision: byte parity for every vector;
//! - decoded field values: byte parity;
//! - error text: byte parity for every error class EXCEPT `cannot parse
//!   … as int` (the reference embeds the offending value; Aeris carries
//!   field name + failure class only — AGENTS §2 logging policy);
//! - divergence pin P15: the reference fails on a malformed `override`
//!   block; Aeris ignores the field (D-45 — override is not part of the
//!   Aeris schema).

use aeris_reload::schema::{
    HealthCheckSchema, ProxyProviderSchema, RuleProviderSchema, decode_proxy_provider,
    decode_rule_provider,
};
use serde_json::Value;

#[derive(serde::Deserialize)]
struct Vector {
    id: String,
    schema: String,
    #[serde(default)]
    note: String,
    input: Value,
}

#[derive(serde::Deserialize)]
struct OracleResult {
    id: String,
    schema: String,
    ok: bool,
    #[serde(default)]
    error: String,
    fields: Option<Value>,
}

fn fixture(name: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    std::fs::read(format!("{path}{name}")).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn load<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    serde_json::from_slice(&fixture(name)).expect("fixture parses")
}

#[test]
fn oracle_vectors_decide_and_decode_in_parity() {
    let vectors: Vec<Vector> = load("reload_schema_vectors.json");
    let results: Vec<OracleResult> = load("reload_schema_results.json");
    assert_eq!(vectors.len(), results.len(), "fixture sizes match");
    assert!(vectors.len() >= 78, "fixture coverage grows");

    for (vector, expected) in vectors.iter().zip(results.iter()) {
        assert_eq!(vector.id, expected.id, "fixture alignment");
        assert_eq!(vector.schema, expected.schema, "fixture alignment");

        // Divergence pin P15: reference errors on a malformed override;
        // Aeris ignores the field entirely (D-45).
        if vector.id == "P15" {
            let schema = decode_proxy_provider(&vector.input)
                .unwrap_or_else(|e| panic!("P15 divergence: Aeris must ignore override: {e}"));
            assert_eq!(schema.provider_type, "file");
            continue;
        }

        // The two schema kinds decode to distinct types, so each gets its
        // own branch (the decision/field/error assertions are shared via
        // the helper below, parameterised by the stringified outcome).
        match vector.schema.as_str() {
            "rule" => {
                let decoded = decode_rule_provider(&vector.input).map_err(|e| e.to_string());
                check_rule_parity(vector, expected, decoded);
            }
            "proxy" => {
                let decoded = decode_proxy_provider(&vector.input).map_err(|e| e.to_string());
                check_parity_proxy(vector, expected, decoded);
            }
            other => panic!("vector {}: unknown schema {other}", vector.id),
        }
    }
}

/// Shared decision/field/error assertions for one decoded vector. The
/// schema-specific field comparison is dispatched by `vector.schema`.
fn check_rule_parity(
    vector: &Vector,
    expected: &OracleResult,
    decoded_rule: Result<RuleProviderSchema, String>,
) {
    assert_eq!(
        decoded_rule.is_ok(),
        expected.ok,
        "vector {} decision (note: {})",
        vector.id,
        vector.note
    );
    if !expected.ok {
        let text = decoded_rule.expect_err("decision asserted");
        assert_error_parity(vector, expected, &text);
        return;
    }
    let fields = expected
        .fields
        .as_ref()
        .unwrap_or_else(|| panic!("vector {}: fields expected", vector.id));
    let schema = decoded_rule.expect("decision asserted");
    assert_rule_fields(&schema, fields, &vector.id);
}

fn check_parity_proxy(
    vector: &Vector,
    expected: &OracleResult,
    decoded: Result<ProxyProviderSchema, String>,
) {
    assert_eq!(
        decoded.is_ok(),
        expected.ok,
        "vector {} decision (note: {})",
        vector.id,
        vector.note
    );
    if !expected.ok {
        let text = decoded.expect_err("decision asserted");
        assert_error_parity(vector, expected, &text);
        return;
    }
    let fields = expected
        .fields
        .as_ref()
        .unwrap_or_else(|| panic!("vector {}: fields expected", vector.id));
    let schema = decoded.expect("decision asserted");
    assert_proxy_fields(&schema, fields, &vector.id);
}

/// Error-text parity: byte-identical for value-free error classes; the
/// `cannot parse … as int` class carries field + class only (the reference
/// quotes the input value — Aeris policy).
fn assert_error_parity(vector: &Vector, expected: &OracleResult, actual: &str) {
    let id = &vector.id;
    if let Some(rest) = expected.error.strip_prefix("cannot parse '") {
        let Some(field) = rest.split('\'').next() else {
            panic!("{id}: unparsable oracle error");
        };
        assert!(
            actual.starts_with(&format!("cannot parse '{field}' as int:")),
            "{id}: error class/field parity, oracle=[{}] aeris=[{}]",
            expected.error,
            actual
        );
        assert!(
            actual.ends_with("invalid syntax") || actual.ends_with("value out of range"),
            "{id}: failure class parity, aeris=[{actual}]"
        );
        return;
    }
    // Every other reference error class is value-free → byte parity.
    assert_eq!(actual, expected.error, "{id}: error text parity");
}

fn field<'a>(fields: &'a Value, key: &str, id: &str) -> &'a Value {
    fields
        .get(key)
        .unwrap_or_else(|| panic!("{id}: fixture field {key} missing"))
}

fn assert_rule_fields(schema: &RuleProviderSchema, fields: &Value, id: &str) {
    assert_eq!(
        field(fields, "type", id).as_str(),
        Some(schema.provider_type.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "behavior", id).as_str(),
        Some(schema.behavior.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "path", id).as_str(),
        Some(schema.path.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "url", id).as_str(),
        Some(schema.url.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "proxy", id).as_str(),
        Some(schema.proxy.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "format", id).as_str(),
        Some(schema.format.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "interval", id).as_i64(),
        Some(schema.interval),
        "{id}"
    );
    assert_eq!(
        field(fields, "size_limit", id).as_i64(),
        Some(schema.size_limit),
        "{id}"
    );
    assert_eq!(
        field(fields, "path_in_bundle", id).as_str(),
        Some(schema.path_in_bundle.as_str()),
        "{id}"
    );

    let expected_payload: Vec<String> = field(fields, "payload", id)
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| item.as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(expected_payload, schema.payload, "{id} payload");

    let expected_header = serde_json::to_value(&schema.header).expect("header serializes");
    assert_eq!(field(fields, "header", id), &expected_header, "{id} header");
}

fn assert_proxy_fields(schema: &ProxyProviderSchema, fields: &Value, id: &str) {
    assert_eq!(
        field(fields, "type", id).as_str(),
        Some(schema.provider_type.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "path", id).as_str(),
        Some(schema.path.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "url", id).as_str(),
        Some(schema.url.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "proxy", id).as_str(),
        Some(schema.proxy.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "interval", id).as_i64(),
        Some(schema.interval),
        "{id}"
    );
    assert_eq!(
        field(fields, "filter", id).as_str(),
        Some(schema.filter.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "exclude_filter", id).as_str(),
        Some(schema.exclude_filter.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "exclude_type", id).as_str(),
        Some(schema.exclude_type.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "dialer_proxy", id).as_str(),
        Some(schema.dialer_proxy.as_str()),
        "{id}"
    );
    assert_eq!(
        field(fields, "size_limit", id).as_i64(),
        Some(schema.size_limit),
        "{id}"
    );
    assert_eq!(
        field(fields, "age_secret_key", id).as_str(),
        Some(schema.age_secret_key.as_str()),
        "{id}"
    );

    // Payload: element count parity (null elements preserved) + deep equality.
    assert_eq!(
        field(fields, "payload_count", id).as_u64(),
        Some(schema.payload.len() as u64),
        "{id} payload_count"
    );
    if let Some(items) = field(fields, "payload", id).as_array() {
        assert_eq!(items.len(), schema.payload.len(), "{id} payload length");
        for (expected_item, actual_item) in items.iter().zip(schema.payload.iter()) {
            assert_eq!(expected_item, actual_item, "{id} payload element");
        }
    }

    let health = field(fields, "health_check", id);
    let expected_health = HealthCheckSchema {
        enable: health
            .get("enable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        url: health
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        interval: health.get("interval").and_then(Value::as_i64).unwrap_or(0),
        test_timeout: health
            .get("test_timeout")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        lazy: health.get("lazy").and_then(Value::as_bool).unwrap_or(false),
        expected_status: health
            .get("expected_status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    };
    assert_eq!(&expected_health, &schema.health_check, "{id} health-check");

    let expected_header = serde_json::to_value(&schema.header).expect("header serializes");
    assert_eq!(field(fields, "header", id), &expected_header, "{id} header");
}
