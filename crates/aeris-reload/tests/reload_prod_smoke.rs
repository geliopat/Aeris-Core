//! Prod smoke for the stage 8 п.4 reload pipeline (срез R5, D-37).
//!
//! Gated tests that exercise the full reload surface against the owner's
//! real configuration: real provider URLs, real payloads, real compilation
//! (MRS/yaml/text), real geodata refresh + validation. They complement the
//! committed oracle/unit tests (which run anywhere) with the one thing they
//! cannot cover: the actual endpoints the owner's setup talks to.
//!
//! # Env gates (D-37 — prod runs when possible; dumps never committed)
//!
//! - `AERIS_RELOAD_PROD_CONFIG` — path to the real config YAML (read-only;
//!   never committed). Enables the rule/proxy-provider smoke.
//! - `AERIS_RELOAD_PROD_GEO_CONFIG` — path to the real config YAML carrying
//!   `geox-url`. Enables the geo-refresh smoke (may be the same file).
//! - `AERIS_RELOAD_PROD_RESULTS` — directory for the results JSON (outside
//!   the repository).
//!
//! A missing gate skips the test (printed, not failed) — CI never runs
//! these; they are local prod runs.
//!
//! # Security (AGENTS §2)
//!
//! Provider/subscription URLs may carry tokens: they are **never** recorded
//! or printed. Failures record the error *class* (variant discriminants
//! walked down the `source()` chain), never error text — `VehicleError::
//! InvalidUrl` embeds the URL by design, so its text must not leak.
//!
//! # What is and is not covered
//!
//! - Rule providers: construction + `initial()` cascade (local → bundle →
//!   remote) + strategy compilation + `count() > 0`. The pull loop is
//!   started and closed like production; interval refresh timing is a unit
//!   test concern (R2).
//! - Proxy providers: structural construction only — the payload parser is
//!   the stage 11 connection-mapping layer (D-45), so the smoke stub
//!   accepts the Aeris inline JSON spelling and performs no fetch.
//! - Geo: `GeoUpdater::update_databases()` (single-flight orchestration,
//!   enabled set, geodata-mode slot) + the individual `update_*` function
//!   for the database the mode flag did not pick, so all four databases
//!   are downloaded and validated. The scheduler timing surface is a unit
//!   test concern (R4).

use aeris_config::ConfigDocument;
use aeris_reload::{
    BoxError, GeoError, GeoSettings, GeoUpdater, HttpWiring, PathLayout, ProviderError,
    ProxyPayloadParser, VehicleError, parse_proxy_provider, parse_rule_provider, update_geoip,
    update_mmdb,
};
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;

const CONFIG_GATE: &str = "AERIS_RELOAD_PROD_CONFIG";
const GEO_CONFIG_GATE: &str = "AERIS_RELOAD_PROD_GEO_CONFIG";
const RESULTS_GATE: &str = "AERIS_RELOAD_PROD_RESULTS";

/// One smoke record. URLs are absent by construction (security above).
#[derive(Serialize)]
struct Record {
    name: String,
    /// `"rule"` | `"proxy"` | `"geo"`.
    kind: &'static str,
    vehicle: Option<String>,
    behavior: Option<String>,
    ok: bool,
    /// Variant discriminants of the error chain (`"A+B"`), never text.
    error_class: Option<String>,
    count: Option<usize>,
    /// Geo: file size in bytes after the update.
    bytes: Option<u64>,
    elapsed_ms: u128,
}

/// Walk the error chain and collect variant discriminants. The chain can
/// nest (fetcher → provider → vehicle → io); every known type contributes
/// its variant name, unknown types collapse to `"Other"`. No Display text
/// ever crosses this boundary.
fn error_class(err: &(dyn std::error::Error + 'static)) -> String {
    let mut classes: Vec<&'static str> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(pe) = e.downcast_ref::<ProviderError>() {
            classes.push(match pe {
                ProviderError::Schema(_) => "ProviderError::Schema",
                ProviderError::UnsupportedVehicle => "ProviderError::UnsupportedVehicle",
                ProviderError::UnsafePath(_) => "ProviderError::UnsafePath",
                ProviderError::Vehicle(_) => "ProviderError::Vehicle",
                ProviderError::Behavior(_) => "ProviderError::Behavior",
                ProviderError::Format(_) => "ProviderError::Format",
                ProviderError::ExpectedStatus(_) => "ProviderError::ExpectedStatus",
                ProviderError::InlinePayload(_) => "ProviderError::InlinePayload",
                ProviderError::Parser(_) => "ProviderError::Parser",
                ProviderError::RuleCompile(_) => "ProviderError::RuleCompile",
            });
        } else if let Some(ve) = e.downcast_ref::<VehicleError>() {
            classes.push(match ve {
                VehicleError::Io(_) => "VehicleError::Io",
                VehicleError::HttpStatus { .. } => "VehicleError::HttpStatus",
                VehicleError::Timeout => "VehicleError::Timeout",
                VehicleError::Tls(_) => "VehicleError::Tls",
                VehicleError::InvalidUrl(_) => "VehicleError::InvalidUrl",
                VehicleError::InvalidHeader(_) => "VehicleError::InvalidHeader",
                VehicleError::TooManyRedirects => "VehicleError::TooManyRedirects",
                VehicleError::FetchDialUnavailable { .. } => "VehicleError::FetchDialUnavailable",
            });
        } else if e.is::<GeoError>() {
            classes.push("GeoError");
        } else if e.is::<aeris_routing::ProviderError>() {
            classes.push("aeris_routing::ProviderError");
        } else {
            classes.push("Other");
        }
        current = e.source();
    }
    if classes.is_empty() {
        "None".to_owned()
    } else {
        classes.join("+")
    }
}

/// Wire the HTTP parameters from the config accessors (reference defaults
/// when absent; the owner's real `global-ua`/`etag-support` are used —
/// faithful prod reproduction). No ETag cache: the cache path is covered
/// by the R1/R3 unit tests; the smoke covers endpoints + payloads.
fn wiring_from(doc: &ConfigDocument) -> HttpWiring {
    HttpWiring {
        etag_support: doc.etag_support().unwrap_or(true),
        user_agent: doc.global_ua().unwrap_or_default().to_owned(),
        etag_cache: None,
    }
}

/// Unique temp home per run (repeated runs never collide); callers clean up.
fn temp_home(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aeris-reload-prod-{tag}-{}-{nanos}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_results(results_dir: &std::path::Path, file: &str, records: &[Record]) {
    std::fs::create_dir_all(results_dir).expect("create results dir");
    let out = serde_json::to_vec_pretty(records).expect("serialize records");
    std::fs::write(results_dir.join(file), out).expect("write results");
}

/// Load + parse the gated config file. Panics with a URL-free message (the
/// path is local config, but the parse failure must not echo content).
fn load_config(gate: &str) -> Option<ConfigDocument> {
    let path = std::env::var_os(gate)?;
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{gate}: read config failed ({})", e.kind()));
    Some(ConfigDocument::parse(text).unwrap_or_else(|e| panic!("{gate}: parse config failed: {e}")))
}

// ---------------------------------------------------------------------------
// Rule + proxy providers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prod_providers_smoke() {
    let Some(doc) = load_config(CONFIG_GATE) else {
        eprintln!("SKIP: {CONFIG_GATE} not set");
        return;
    };
    let Some(results_dir) = std::env::var_os(RESULTS_GATE) else {
        eprintln!("SKIP: {RESULTS_GATE} not set");
        return;
    };
    let results_dir = results_dir.into_string().unwrap();

    let home = temp_home("providers");
    // Safety stays ON (default): relative provider paths resolve inside
    // `home`; escaping paths fail closed and surface as record failures.
    let layout = PathLayout::new(home.to_str().unwrap());
    let wiring = wiring_from(&doc);

    let mut records: Vec<Record> = Vec::new();
    let mut failed: Vec<String> = Vec::new();

    // -- Rule providers: full pipeline (construct + initial + compile). ----
    if let Some(providers) = doc.rule_providers() {
        for (name, mapping) in providers {
            let t0 = Instant::now();
            let handle = match parse_rule_provider(name, mapping, &layout, &wiring, None, None) {
                Err(e) => {
                    let class = error_class(&e);
                    failed.push(format!("{name}: construct {class}"));
                    records.push(Record {
                        name: name.clone(),
                        kind: "rule",
                        vehicle: None,
                        behavior: None,
                        ok: false,
                        error_class: Some(class),
                        count: None,
                        bytes: None,
                        elapsed_ms: t0.elapsed().as_millis(),
                    });
                    continue;
                }
                Ok(h) => h,
            };
            let vehicle = Some(handle.vehicle_type().as_str().to_owned());
            let behavior = Some(format!("{:?}", handle.behavior()));
            let outcome = handle.initial().await;
            let (ok, class, count) = match outcome {
                Ok(_) => (true, None, Some(handle.count())),
                Err(e) => {
                    let class = error_class(e.as_ref());
                    failed.push(format!("{}: initial {class}", name));
                    (false, Some(class.clone()), None)
                }
            };
            handle.close().await;
            records.push(Record {
                name: name.clone(),
                kind: "rule",
                vehicle,
                behavior,
                ok,
                error_class: class,
                count,
                bytes: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }
    } else {
        eprintln!("note: rule-providers absent in the gated config");
    }

    // -- Proxy providers: structural construction only (stage 11 parser
    // absent, D-45). No fetch: the parser stub covers the inline spelling.
    let parser: ProxyPayloadParser = Arc::new(|bytes: &[u8]| {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| -> BoxError { Box::new(e) })?;
        match value.get("proxies") {
            Some(serde_json::Value::Array(items)) => Ok(items.clone()),
            _ => Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "stub parser: no proxies array",
            ))),
        }
    });
    if let Some(providers) = doc.proxy_providers() {
        for (name, mapping) in providers {
            let t0 = Instant::now();
            let outcome = parse_proxy_provider(name, mapping, &layout, &wiring, parser.clone())
                .map(|handle| handle.proxies().len());
            let (ok, class, count) = match outcome {
                Ok(count) => (true, None, Some(count)),
                Err(e) => {
                    let class = error_class(&e);
                    failed.push(format!("{name}: proxy construct {class}"));
                    (false, Some(class), None)
                }
            };
            records.push(Record {
                name: name.clone(),
                kind: "proxy",
                vehicle: None,
                behavior: None,
                ok,
                error_class: class,
                count,
                bytes: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }
    } else {
        eprintln!("note: proxy-providers absent in the gated config");
    }

    // -- Assertions (fail closed; messages carry names/classes only). ------
    assert!(
        failed.is_empty(),
        "prod providers failed: {}",
        failed.join("; ")
    );
    for record in &records {
        if record.kind == "rule" && record.ok {
            assert!(
                record.count.unwrap_or(0) > 0,
                "prod rule provider {} compiled 0 rules",
                record.name
            );
        }
    }

    let ok_count = records.iter().filter(|r| r.ok).count();
    println!("prod providers: {ok_count}/{} ok", records.len());
    write_results(
        std::path::Path::new(&results_dir),
        "reload_prod_providers.json",
        &records,
    );

    let _ = std::fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// Geo refresh
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prod_geo_refresh_smoke() {
    let Some(doc) = load_config(GEO_CONFIG_GATE) else {
        eprintln!("SKIP: {GEO_CONFIG_GATE} not set");
        return;
    };
    let Some(results_dir) = std::env::var_os(RESULTS_GATE) else {
        eprintln!("SKIP: {RESULTS_GATE} not set");
        return;
    };
    let results_dir = results_dir.into_string().unwrap();

    let home = temp_home("geo");
    let layout = PathLayout::new(home.to_str().unwrap());
    let wiring = wiring_from(&doc);

    // Settings from the config accessors. The runtime enable flags are
    // approximated as "all on": the integration sets them from rule usage
    // (GEOIP/IP-ASN/GEOSITE references); the smoke covers the full surface.
    let mut settings = GeoSettings::default();
    if let Some(geox) = doc.geox_url() {
        for (key, slot) in [
            ("geoip", &mut settings.geo_ip_url),
            ("mmdb", &mut settings.mmdb_url),
            ("asn", &mut settings.asn_url),
            ("geosite", &mut settings.geo_site_url),
        ] {
            if let Some(url) = geox.get(key).and_then(|v| v.as_str()) {
                *slot = url.to_owned();
            }
        }
    }
    settings.auto_update = doc.geo_auto_update().unwrap_or(false);
    settings.update_interval_hours = doc.geo_update_interval().unwrap_or(24);
    settings.geodata_mode = doc.geodata_mode().unwrap_or(false);
    settings.geo_ip_enable = true;
    settings.asn_enable = true;
    settings.geo_site_enable = true;

    let mut records: Vec<Record> = Vec::new();
    let mut failed: Vec<String> = Vec::new();

    // -- Orchestration path: single-flight enabled-set refresh. ------------
    let updater = GeoUpdater::new(settings.clone(), layout.clone(), wiring.clone());
    let t0 = Instant::now();
    let outcome = updater.update_databases().await;
    match outcome {
        Ok(()) => {
            records.push(Record {
                name: "update_databases".to_owned(),
                kind: "geo",
                vehicle: None,
                behavior: None,
                ok: true,
                error_class: None,
                count: None,
                bytes: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }
        Err(e) => {
            let class = error_class(&e);
            failed.push(format!("update_databases: {class}"));
            records.push(Record {
                name: "update_databases".to_owned(),
                kind: "geo",
                vehicle: None,
                behavior: None,
                ok: false,
                error_class: Some(class),
                count: None,
                bytes: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }
    }

    // -- Coverage completion: the database the mode flag did not pick. -----
    // Reference parity (update_geo.go: `GeodataMode() → UpdateGeoIp`,
    // otherwise `UpdateMMDB`): geodata_mode=true → the orchestration
    // refreshed GeoIP.dat, leaving the MMDB slot untouched; the reverse
    // otherwise. Run the individual updater for the missing one so all
    // four databases are exercised end to end. (The two updaters have
    // distinct future types, so each arm awaits inline.)
    let (slot, url) = if settings.geodata_mode {
        ("mmdb", settings.mmdb_url.as_str())
    } else {
        ("geoip", settings.geo_ip_url.as_str())
    };
    let t0 = Instant::now();
    let outcome = if slot == "geoip" {
        update_geoip(&layout, &wiring, url).await
    } else {
        update_mmdb(&layout, &wiring, url).await
    };
    match outcome {
        Ok(()) => records.push(Record {
            name: format!("update_{slot}"),
            kind: "geo",
            vehicle: None,
            behavior: None,
            ok: true,
            error_class: None,
            count: None,
            bytes: None,
            elapsed_ms: t0.elapsed().as_millis(),
        }),
        Err(e) => {
            let class = error_class(&e);
            failed.push(format!("update_{slot}: {class}"));
            records.push(Record {
                name: format!("update_{slot}"),
                kind: "geo",
                vehicle: None,
                behavior: None,
                ok: false,
                error_class: Some(class),
                count: None,
                bytes: None,
                elapsed_ms: t0.elapsed().as_millis(),
            });
        }
    }

    // -- File assertions: every database present and non-empty. The pair
    // (orchestration + the completion updater) always covers all four
    // databases, so a missing/empty file is a failure.
    for (slot, path) in [
        ("geoip.dat", layout.geo_ip()),
        ("mmdb", layout.mmdb()),
        ("asn", layout.asn()),
        ("geosite", layout.geo_site()),
    ] {
        match std::fs::metadata(path) {
            Ok(meta) if meta.len() > 0 => {
                records.push(Record {
                    name: slot.to_owned(),
                    kind: "geo",
                    vehicle: None,
                    behavior: None,
                    ok: true,
                    error_class: None,
                    count: None,
                    bytes: Some(meta.len()),
                    elapsed_ms: 0,
                });
            }
            Ok(_) => failed.push(format!("{slot}: empty file")),
            Err(_) => failed.push(format!("{slot}: not written")),
        }
    }

    assert!(
        failed.is_empty(),
        "prod geo refresh failed: {}",
        failed.join("; ")
    );

    let ok_count = records.iter().filter(|r| r.ok).count();
    println!("prod geo: {ok_count}/{} records ok", records.len());
    write_results(
        std::path::Path::new(&results_dir),
        "reload_prod_geo.json",
        &records,
    );

    let _ = std::fs::remove_dir_all(&home);
}
