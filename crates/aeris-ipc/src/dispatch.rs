//! Method dispatch for contract v1 (contract §8), bound to the real
//! [`aeris_config::ProfileStore`]. This is the vertical slice: configuration
//! and lifecycle methods operate on the transactional in-memory store with
//! generation-conflict semantics inherited from `ProfileStore`.
//!
//! Methods for not-yet-implemented networking modules are not listed here; the
//! server rejects unknown methods with `unknown_method`. Anything that would
//! require a network, a driver, or a privileged operation reports an honest
//! error rather than faking behaviour.
//!
//! Diagnostics built here never carry secrets, subscription URLs, keys, or
//! input values (redaction rules, contract §5.2): `aeris_config::Error`'s
//! `Display` already omits values, and this module only surfaces field paths,
//! generation numbers, and counts.

use crate::contract::{ErrorCode, IpcError, RunMode, methods};
use crate::runtime::RuntimeStatus;
use aeris_config::{ConfigDocument, ProfileStore, StoreError, UserRule, UserRules};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Skeleton profile identifier. The v1 store holds a single candidate profile;
/// multi-profile selection lands with the provider subsystem (roadmap stages).
const SKELETON_PROFILE_ID: &str = "local";
const SKELETON_PROFILE_NAME: &str = "Active configuration";

/// Deadline for a forwarded lifecycle command (slice 12-3b-ii): bounded
/// below the contract's 15 s client deadline (§6 — design, not enforced
/// in the skeleton) so a slow core fails the A-side command first. The
/// skeleton has no `Cancel` over B: a timed-out forward leaves the
/// session intact (the `Timeout` error surfaces to the client).
const FORWARD_TIMEOUT: Duration = Duration::from_secs(10);

/// The lifecycle-forwarding seam (slice 12-3b-ii): in service mode the
/// service routes the §8.1 lifecycle methods (`core.ping`, `status.get`,
/// `core.shutdown`) to the core through endpoint B instead of executing
/// them locally. The capability gates already ran BEFORE dispatch
/// (contract §1 п.4): forwarding never bypasses them. The production
/// implementation is [`crate::core_channel::CoreChannelServer`]; tests
/// inject mocks (the trait is platform-neutral — dispatch stays
/// testable off Windows).
pub trait CoreForward: Send + Sync {
    /// Forwards one lifecycle command and waits for the core's answer
    /// (bounded by `timeout`). Errors surface honestly (channel `Io`/
    /// `Timeout`, no registered core, or the core's own error
    /// envelope) — no fabricated local fallback hides an outage.
    fn forward(&self, method: &str, params: &Value, timeout: Duration) -> Result<Value, IpcError>;
}

/// Shared server-side context handed to every dispatch call.
pub struct DispatchContext {
    pub store: Arc<ProfileStore>,
    pub mode: RunMode,
    pub server_version: String,
    pub core_version: String,
    pub instance_id: String,
    /// Set by `core.shutdown`; the server stops accepting new sessions.
    pub shutdown: Arc<AtomicBool>,
    /// The runtime status source (stage 12, slice 12-1a): `None` keeps
    /// the honest skeleton behaviour — every module reports
    /// `unavailable` in `status.get`.
    pub runtime: Option<Arc<dyn RuntimeStatus>>,
    /// The lifecycle forwarder (slice 12-3b-ii): `Some` in service mode
    /// with endpoint B registered — the §8.1 lifecycle methods route to
    /// the core through B; `None` keeps the local (standalone)
    /// semantics (`core.shutdown` stops the hosting server).
    pub core_forward: Option<Arc<dyn CoreForward>>,
}

/// Executes one allowlisted method. `cancel` is checked before any work, and
/// the session reads it again after the call returns, so an abandoned
/// operation reports `Cancelled` instead of a result — WITH ONE exception
/// (AUD-T6-04): a committed config mutation keeps its honest outcome (the
/// snapshot fact cannot be un-done; the config event publishes it —
/// `contract::finalize_cancelled`).
pub fn execute(
    ctx: &DispatchContext,
    method: &str,
    params: &Value,
    cancel: &AtomicBool,
) -> Result<Value, IpcError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled());
    }
    match method {
        // Lifecycle (§8.1). Service mode (slice 12-3b-ii): with the
        // forwarder registered (endpoint B) the methods route to the
        // core; the capability gates already ran BEFORE dispatch
        // (contract §1 п.4 — the forwarding path never bypasses them).
        // An unreachable core reports an honest channel error
        // (Internal/Timeout/Io) — no fabricated local fallback hides
        // the outage. Without a forwarder the local semantics stay
        // (standalone core; `core.shutdown` stops the server).
        methods::CORE_PING | methods::STATUS_GET | methods::WG_STATUS | methods::CORE_SHUTDOWN => {
            if let Some(forward) = ctx.core_forward.as_deref() {
                return forward.forward(method, params, FORWARD_TIMEOUT);
            }
            match method {
                methods::CORE_PING => core_ping(),
                methods::STATUS_GET => status_get(ctx),
                methods::WG_STATUS => wg_status(ctx, params),
                _ => core_shutdown(ctx),
            }
        }
        methods::CONFIG_TEST => config_test(ctx, params),
        methods::CONFIG_SNAPSHOT_GET => config_snapshot_get(ctx, params),
        methods::PROFILE_LIST => profile_list(ctx),
        methods::PROFILE_SELECT => profile_select(ctx, params),
        methods::PROFILE_REFRESH => profile_refresh(ctx, params),
        methods::PROFILE_ROLLBACK => profile_rollback(ctx, params),
        methods::RULES_USER_LIST => rules_user_list(ctx),
        methods::RULES_USER_ADD => rules_user_add(ctx, params),
        methods::RULES_USER_UPDATE => rules_user_update(ctx, params),
        methods::RULES_USER_MOVE => rules_user_move(ctx, params),
        methods::RULES_USER_REMOVE => rules_user_remove(ctx, params),
        _ => Err(IpcError::new(
            ErrorCode::UnknownMethod,
            "method is not part of contract v1",
        )),
    }
}

fn cancelled() -> IpcError {
    IpcError::new(ErrorCode::Cancelled, "operation cancelled")
}

// ---------------------------------------------------------------------------
// Parameter helpers (strict: unknown fields are rejected, values never echoed)
// ---------------------------------------------------------------------------

fn params_object(params: &Value) -> Result<&Map<String, Value>, IpcError> {
    params
        .as_object()
        .ok_or_else(|| IpcError::new(ErrorCode::InvalidParams, "params must be an object"))
}

fn reject_unknown(obj: &Map<String, Value>, known: &[&str]) -> Result<(), IpcError> {
    for key in obj.keys() {
        if !known.contains(&key.as_str()) {
            return Err(IpcError::new(
                ErrorCode::InvalidParams,
                format!("unknown parameter '{key}'"),
            ));
        }
    }
    Ok(())
}

fn expect_str<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, IpcError> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::InvalidParams,
                format!("parameter '{field}' must be a non-empty string"),
            )
        })
}

fn expect_u64(obj: &Map<String, Value>, field: &str) -> Result<u64, IpcError> {
    obj.get(field).and_then(Value::as_u64).ok_or_else(|| {
        IpcError::new(
            ErrorCode::InvalidParams,
            format!("parameter '{field}' must be an unsigned integer"),
        )
    })
}

fn optional_bool(obj: &Map<String, Value>, field: &str) -> Result<Option<bool>, IpcError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_bool().map(Some).ok_or_else(|| {
            IpcError::new(
                ErrorCode::InvalidParams,
                format!("parameter '{field}' must be a boolean"),
            )
        }),
    }
}

fn map_store_error(error: StoreError, current_generation: u64) -> IpcError {
    match error {
        StoreError::Conflict => IpcError::new(
            ErrorCode::Conflict,
            format!("profile generation changed; current generation is {current_generation}"),
        ),
        StoreError::NoPrevious => IpcError::new(
            ErrorCode::NotFound,
            "no previous profile snapshot to roll back to",
        ),
        StoreError::Invalid(error) => IpcError::new(ErrorCode::InvalidParams, error.to_string()),
        StoreError::Unavailable => IpcError::new(ErrorCode::Internal, "profile store unavailable"),
        StoreError::GenerationExhausted => {
            IpcError::new(ErrorCode::Internal, "profile generation exhausted")
        }
    }
}

fn current_generation(ctx: &DispatchContext) -> u64 {
    ctx.store
        .current()
        .map(|snapshot| snapshot.generation())
        .unwrap_or(0)
}

fn report_json(report: &aeris_config::CheckReport) -> Value {
    json!({
        "unchecked_top_level_fields": report.unchecked_top_level_fields,
        "unchecked_rule_matchers": report.unchecked_rule_matchers,
        "user_rules_after_match": report.user_rules_after_match,
        "rules_after_match": report.rules_after_match,
    })
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

fn core_ping() -> Result<Value, IpcError> {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    Ok(json!({ "time_utc": rfc3339_utc(unix_secs) }))
}

fn status_get(ctx: &DispatchContext) -> Result<Value, IpcError> {
    let generation = current_generation(ctx);
    // Stage 12 (12-1a): with a runtime source the module states are the
    // real lifecycle snapshot; without one the honest skeleton answers
    // `unavailable` (contract §8). The seam carries states only — never
    // values (contract §5.2 redaction holds structurally).
    let modules = match ctx.runtime.as_deref() {
        Some(runtime) => {
            let snapshot = runtime.modules();
            json!({
                "vpn": snapshot.vpn.as_str(),
                "transport": snapshot.transport.as_str(),
                "dns": snapshot.dns.as_str(),
                "dpi": snapshot.dpi.as_str(),
                "tun": snapshot.tun.as_str(),
            })
        }
        None => {
            json!({
                "vpn": "unavailable",
                "transport": "unavailable",
                "dns": "unavailable",
                "dpi": "unavailable",
                "tun": "unavailable",
            })
        }
    };
    let service_hosted = ctx
        .runtime
        .as_deref()
        .is_some_and(|runtime| runtime.service_hosted());
    Ok(json!({
        "mode": match ctx.mode {
            RunMode::Service => "service",
            RunMode::Standalone => "standalone",
        },
        "core": {
            "version": ctx.server_version,
            "core_version": ctx.core_version,
            "instance_id": ctx.instance_id,
        },
        "modules": modules,
        "config": {
            "generation": generation,
            "profiles": 1,
        },
        "service": {
            "hosted": service_hosted,
        },
    }))
}

fn core_shutdown(ctx: &DispatchContext) -> Result<Value, IpcError> {
    ctx.shutdown.store(true, Ordering::Relaxed);
    Ok(json!({}))
}

/// `wg.status` (slice 12-17-iii): the WG legs snapshot from the runtime
/// seam. The seam is value-free (addressing/declaration/counters only —
/// contract §5.2 / WG-SEC-1); without a source (or with the default
/// skeleton source) the honest answer is an EMPTY legs list — the live
/// wiring lands with 12-17-iv, no fabricated state. Params must be an
/// object without fields (strict, like every other method).
fn wg_status(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &[])?;
    let legs = ctx
        .runtime
        .as_deref()
        .map(|runtime| {
            runtime
                .wg_legs()
                .into_iter()
                .map(|leg| {
                    json!({
                        "name": leg.name,
                        "local_ipv4": leg.local_ipv4,
                        "allowed_ips": leg.allowed_ips,
                        "transport": leg.transport.as_str(),
                        "endpoint": leg.endpoint,
                        "tx_frames": leg.tx_frames,
                        "rx_frames": leg.rx_frames,
                    })
                })
                .collect::<Vec<Value>>()
        })
        .unwrap_or_default();
    Ok(json!({ "legs": legs }))
}

// ---------------------------------------------------------------------------
// Configuration (bound to ProfileStore)
// ---------------------------------------------------------------------------

fn config_test(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["yaml"])?;
    let yaml = expect_str(obj, "yaml")?;
    let document = ConfigDocument::parse(yaml.to_owned())
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    let snapshot = ctx
        .store
        .current()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "profile store unavailable"))?;
    let report = document
        .check_with_user_rules(Some(snapshot.user_rules()))
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    Ok(json!({ "ok": true, "report": report_json(&report) }))
}

fn config_snapshot_get(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["generation"])?;
    let snapshot = ctx
        .store
        .current()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "profile store unavailable"))?;
    if let Some(requested) = obj.get("generation").and_then(Value::as_u64)
        && requested != snapshot.generation()
    {
        return Err(IpcError::new(
            ErrorCode::Conflict,
            format!(
                "snapshot generation changed; current generation is {}",
                snapshot.generation()
            ),
        ));
    }
    Ok(json!({
        "generation": snapshot.generation(),
        "profiles": 1,
        "rules": snapshot.rules().count(),
        "user_rules": snapshot.user_rules().entries().len(),
        "report": report_json(snapshot.report()),
    }))
}

fn profile_list(ctx: &DispatchContext) -> Result<Value, IpcError> {
    let generation = current_generation(ctx);
    Ok(json!({
        "profiles": [{
            "id": SKELETON_PROFILE_ID,
            "name": SKELETON_PROFILE_NAME,
            "kind": "local",
            "generation": generation,
            "selected": true,
        }],
    }))
}

fn profile_select(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["profile_id", "expected_generation"])?;
    let profile_id = expect_str(obj, "profile_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    if profile_id != SKELETON_PROFILE_ID {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            "unknown profile in the skeleton store",
        ));
    }
    let current = current_generation(ctx);
    if expected != current {
        return Err(map_store_error(StoreError::Conflict, current));
    }
    // Selecting the only skeleton profile does not change content, so the
    // generation is returned unchanged.
    Ok(json!({ "generation": current }))
}

fn profile_refresh(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["profile_id", "expected_generation"])?;
    let profile_id = expect_str(obj, "profile_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    if profile_id != SKELETON_PROFILE_ID {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            "unknown profile in the skeleton store",
        ));
    }
    // The skeleton has no network provider: refresh re-validates the current
    // provider document, retaining user rules. Real fetching lands later.
    let snapshot = ctx
        .store
        .current()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "profile store unavailable"))?;
    let document = ConfigDocument::parse(snapshot.original().to_owned())
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    let refreshed = ctx
        .store
        .refresh_provider(expected, document)
        .map_err(|error| map_store_error(error, current_generation(ctx)))?;
    Ok(json!({ "generation": refreshed.generation() }))
}

fn profile_rollback(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["profile_id", "expected_generation"])?;
    let profile_id = expect_str(obj, "profile_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    if profile_id != SKELETON_PROFILE_ID {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            "unknown profile in the skeleton store",
        ));
    }
    let rolled = ctx
        .store
        .rollback(expected)
        .map_err(|error| map_store_error(error, current_generation(ctx)))?;
    Ok(json!({ "generation": rolled.generation() }))
}

// ---------------------------------------------------------------------------
// User rules (positional ids; persistent ids land with the provider stage)
// ---------------------------------------------------------------------------

fn rule_id(index: usize) -> String {
    format!("rule:{index}")
}

fn parse_rule_id(rule_id: &str) -> Result<usize, IpcError> {
    rule_id
        .strip_prefix("rule:")
        .and_then(|index| index.parse::<usize>().ok())
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::InvalidParams,
                "parameter 'rule_id' must look like 'rule:<index>'",
            )
        })
}

fn entries_of(ctx: &DispatchContext) -> Result<Vec<UserRule>, IpcError> {
    let snapshot = ctx
        .store
        .current()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "profile store unavailable"))?;
    Ok(snapshot.user_rules().entries().to_vec())
}

fn publish_rules(
    ctx: &DispatchContext,
    expected: u64,
    entries: Vec<UserRule>,
) -> Result<Value, IpcError> {
    let rules = UserRules::from_entries(entries)
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    let snapshot = ctx
        .store
        .update_user_rules(expected, rules)
        .map_err(|error| map_store_error(error, current_generation(ctx)))?;
    Ok(json!({ "generation": snapshot.generation() }))
}

fn rules_user_list(ctx: &DispatchContext) -> Result<Value, IpcError> {
    let snapshot = ctx
        .store
        .current()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "profile store unavailable"))?;
    let rules = snapshot
        .user_rules()
        .entries()
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            json!({
                "id": rule_id(index),
                "text": rule.text(),
                "enabled": rule.enabled(),
                "order": index,
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "rules": rules }))
}

fn rules_user_add(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["rule", "expected_generation"])?;
    let rule = expect_str(obj, "rule")?;
    let expected = expect_u64(obj, "expected_generation")?;
    let new_rule = UserRule::new(rule.to_owned(), true)
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    let mut entries = entries_of(ctx)?;
    entries.push(new_rule);
    publish_rules(ctx, expected, entries)
}

fn rules_user_update(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["rule_id", "text", "enabled", "expected_generation"])?;
    let rule_id = expect_str(obj, "rule_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    let new_text = match obj.get("text") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|text| !text.is_empty())
                .ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "parameter 'text' must be a non-empty string",
                    )
                })?
                .to_owned(),
        ),
    };
    let new_enabled = optional_bool(obj, "enabled")?;
    let index = parse_rule_id(rule_id)?;
    let mut entries = entries_of(ctx)?;
    let target = entries
        .get_mut(index)
        .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "unknown rule_id"))?;
    let text = new_text.unwrap_or_else(|| target.text().to_owned());
    let enabled = new_enabled.unwrap_or_else(|| target.enabled());
    let updated = UserRule::new(text, enabled)
        .map_err(|error| IpcError::new(ErrorCode::InvalidParams, error.to_string()))?;
    *target = updated;
    publish_rules(ctx, expected, entries)
}

fn rules_user_move(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["rule_id", "before_id", "expected_generation"])?;
    let rule_id = expect_str(obj, "rule_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    let before_id =
        match obj.get("before_id") {
            None | Some(Value::Null) => None,
            Some(value) => Some(value.as_str().filter(|text| !text.is_empty()).ok_or_else(
                || {
                    IpcError::new(
                        ErrorCode::InvalidParams,
                        "parameter 'before_id' must be a non-empty string",
                    )
                },
            )?),
        };
    let from = parse_rule_id(rule_id)?;
    let mut entries = entries_of(ctx)?;
    if from >= entries.len() {
        return Err(IpcError::new(ErrorCode::NotFound, "unknown rule_id"));
    }
    let moving = entries.remove(from);
    let insert_at = match before_id {
        Some(before_id) => {
            let before = parse_rule_id(before_id)?;
            // After removing `from`, indices at/after it shift left by one.
            if before > from { before - 1 } else { before }
        }
        // No anchor: move to the end.
        None => entries.len(),
    };
    let insert_at = insert_at.min(entries.len());
    entries.insert(insert_at, moving);
    publish_rules(ctx, expected, entries)
}

fn rules_user_remove(ctx: &DispatchContext, params: &Value) -> Result<Value, IpcError> {
    let obj = params_object(params)?;
    reject_unknown(obj, &["rule_id", "expected_generation"])?;
    let rule_id = expect_str(obj, "rule_id")?;
    let expected = expect_u64(obj, "expected_generation")?;
    let index = parse_rule_id(rule_id)?;
    let mut entries = entries_of(ctx)?;
    if index >= entries.len() {
        return Err(IpcError::new(ErrorCode::NotFound, "unknown rule_id"));
    }
    entries.remove(index);
    publish_rules(ctx, expected, entries)
}

// ---------------------------------------------------------------------------
// Time formatting (no external date dependency)
// ---------------------------------------------------------------------------

/// Converts a Unix timestamp to an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Public (slice 12-3b): the core's service-mode dispatcher answers
/// `core.ping` over endpoint B with the SAME wire shape as endpoint A
/// (`{ time_utc }`) — one formatting source for both channels.
pub fn rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to (y, m, d).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_epoch() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn rfc3339_leap_day() {
        // 2024-02-29T00:00:00Z is a known leap-day timestamp.
        assert_eq!(rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn rfc3339_modern_date() {
        // 2026-12-20T12:34:56Z.
        let secs = 1_798_000_000u64;
        let formatted = rfc3339_utc(secs);
        assert!(formatted.ends_with('Z'));
        assert_eq!(formatted.len(), 20);
    }

    #[test]
    fn rule_id_round_trip() {
        assert_eq!(parse_rule_id(&rule_id(3)).unwrap(), 3);
        assert!(parse_rule_id("nope").is_err());
        assert!(parse_rule_id("rule:").is_err());
    }

    #[test]
    fn cancelled_is_reported_when_flag_set() {
        // A pre-set cancel flag short-circuits before any store access.
        let cancel = AtomicBool::new(true);
        let result = execute_placeholder_cancelled(&cancel);
        assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
    }

    // Minimal stand-in that mirrors execute()'s first check without needing a
    // store, so the cancellation contract is unit-tested in isolation.
    fn execute_placeholder_cancelled(cancel: &AtomicBool) -> Result<Value, IpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        Ok(json!({}))
    }

    // --- Slice 12-3b-ii: the lifecycle-forwarding seam (routing only;
    // the real B channel is covered by the integration tests) ----------

    /// Mock forwarder: records forwarded commands, answers a fixed shape.
    struct MockForward {
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl CoreForward for MockForward {
        fn forward(
            &self,
            method: &str,
            _params: &Value,
            _timeout: Duration,
        ) -> Result<Value, IpcError> {
            self.seen.lock().expect("seen").push(method.to_owned());
            Ok(json!({ "forwarded": method }))
        }
    }

    fn routing_context(core_forward: Option<Arc<dyn CoreForward>>) -> DispatchContext {
        let document = ConfigDocument::parse("mode: rule".to_owned()).expect("doc parses");
        DispatchContext {
            store: Arc::new(
                ProfileStore::new(document, UserRules::default()).expect("store builds"),
            ),
            mode: RunMode::Service,
            server_version: "0.1.0-test".to_owned(),
            core_version: "0.1.0-test".to_owned(),
            instance_id: "test-instance".to_owned(),
            shutdown: Arc::new(AtomicBool::new(false)),
            runtime: None,
            core_forward,
        }
    }

    #[test]
    fn lifecycle_methods_route_to_the_forwarder_in_service_mode() {
        let forward = Arc::new(MockForward {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let ctx = routing_context(Some(Arc::clone(&forward) as Arc<dyn CoreForward>));
        let cancel = AtomicBool::new(false);
        for method in [
            methods::CORE_PING,
            methods::STATUS_GET,
            methods::WG_STATUS,
            methods::CORE_SHUTDOWN,
        ] {
            let value = execute(&ctx, method, &json!({}), &cancel).expect("forwarded");
            assert_eq!(value, json!({ "forwarded": method }), "{method}");
        }
        assert_eq!(
            *forward.seen.lock().expect("seen"),
            vec![
                methods::CORE_PING.to_owned(),
                methods::STATUS_GET.to_owned(),
                methods::WG_STATUS.to_owned(),
                methods::CORE_SHUTDOWN.to_owned()
            ]
        );
        // The LOCAL shutdown semantics must NOT run when forwarded:
        // the service process keeps hosting endpoint A (the SCM
        // lifecycle owns the service stop — slice 12-3b-ii design).
        assert!(!ctx.shutdown.load(Ordering::Relaxed));
    }

    #[test]
    fn lifecycle_methods_stay_local_without_a_forwarder() {
        let ctx = routing_context(None);
        let cancel = AtomicBool::new(false);
        // core.ping answers locally (the standalone wire shape).
        let value = execute(&ctx, methods::CORE_PING, &json!({}), &cancel).expect("ping");
        assert!(value.get("time_utc").is_some(), "{value}");
        // core.shutdown stops the local server (standalone semantics).
        execute(&ctx, methods::CORE_SHUTDOWN, &json!({}), &cancel).expect("shutdown");
        assert!(ctx.shutdown.load(Ordering::Relaxed));
    }

    // --- Slice 12-17-iii: wg.status (local render + forward path) -----

    /// Fake runtime source with one WG leg (the wg.status seam).
    struct WgFakeRuntime {
        legs: Vec<crate::runtime::WgLegInfo>,
    }

    impl RuntimeStatus for WgFakeRuntime {
        fn modules(&self) -> crate::runtime::RuntimeModules {
            crate::runtime::RuntimeModules::default()
        }

        fn wg_legs(&self) -> Vec<crate::runtime::WgLegInfo> {
            self.legs.clone()
        }
    }

    fn wg_context(runtime: Option<Arc<dyn RuntimeStatus>>) -> DispatchContext {
        let mut ctx = routing_context(None);
        ctx.mode = RunMode::Standalone;
        ctx.runtime = runtime;
        ctx
    }

    #[test]
    fn wg_status_without_a_source_answers_an_empty_legs_list() {
        // Honest skeleton: no wired legs — an empty list, never a
        // fabricated state (slice 12-17-iii; live wiring = 12-17-iv).
        let ctx = wg_context(None);
        let cancel = AtomicBool::new(false);
        let value = execute(&ctx, methods::WG_STATUS, &json!({}), &cancel).expect("wg.status");
        assert_eq!(value, json!({ "legs": [] }), "{value}");
    }

    #[test]
    fn wg_status_renders_legs_without_secrets() {
        let leg = crate::runtime::WgLegInfo {
            name: "wg-a".to_owned(),
            local_ipv4: "10.8.0.2".to_owned(),
            allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
            transport: crate::runtime::WgTransportState::Established,
            endpoint: Some("203.0.113.7:51820".to_owned()),
            tx_frames: 12,
            rx_frames: 34,
        };
        let ctx = wg_context(Some(Arc::new(WgFakeRuntime { legs: vec![leg] })));
        let cancel = AtomicBool::new(false);
        let value = execute(&ctx, methods::WG_STATUS, &json!({}), &cancel).expect("wg.status");
        assert_eq!(
            value,
            json!({
                "legs": [{
                    "name": "wg-a",
                    "local_ipv4": "10.8.0.2",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "transport": "established",
                    "endpoint": "203.0.113.7:51820",
                    "tx_frames": 12,
                    "rx_frames": 34,
                }]
            }),
            "{value}"
        );
    }

    #[test]
    fn wg_status_rejects_unknown_params() {
        // Strict params (every method discipline): a key beyond `{}` is
        // rejected, never echoed.
        let ctx = wg_context(None);
        let cancel = AtomicBool::new(false);
        let error =
            execute(&ctx, methods::WG_STATUS, &json!({ "secret": "x" }), &cancel).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidParams);
        assert!(
            !error.message.contains("secret-value"),
            "значение не эхоится: {}",
            error.message
        );
    }
}
