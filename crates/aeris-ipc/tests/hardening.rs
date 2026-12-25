//! Wave-1 hardening tests for the IPC surfaces (D-52/D-53): codec corpus
//! and boundary frames, event-lane invariants under stress, dispatch
//! parameter validation and redaction, and MessagePack nesting depth.
//! No real pipe is opened — dispatch is exercised through the public
//! `dispatch::execute` over the synthetic fixture store.

use aeris_config::{ConfigDocument, ProfileStore, UserRule, UserRules};
use aeris_ipc::codec;
use aeris_ipc::contract::{
    BULK_LANE_CAPACITY, CONTROL_LANE_CAPACITY, ClientMessage, ErrorCode, MAX_FRAME_BYTES,
    RESULT_LANE_CAPACITY, RunMode, ServerMessage, methods, streams,
};
use aeris_ipc::{dispatch, lanes};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shared synthetic fixture (same file the `aeris-config` suite uses).
const BASIC_YAML: &str = include_str!("../../aeris-config/tests/fixtures/basic.yaml");

/// Deterministic LCG for reproducible "fuzz" corpora (no external fuzz
/// dependency — DEPENDENCY-POLICY).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn test_store(rules: Vec<UserRule>) -> Arc<ProfileStore> {
    let document = ConfigDocument::parse(BASIC_YAML.to_owned()).expect("fixture parses");
    Arc::new(
        ProfileStore::new(
            document,
            UserRules::from_entries(rules).expect("rules build"),
        )
        .expect("store builds"),
    )
}

fn four_rules() -> Vec<UserRule> {
    // UserRule text must carry the rule shape (a comma separator is the
    // validation floor); single-letter payloads keep the movement
    // assertions compact.
    vec![
        UserRule::new("a,x".to_owned(), true).expect("rule"),
        UserRule::new("b,x".to_owned(), true).expect("rule"),
        UserRule::new("c,x".to_owned(), true).expect("rule"),
        UserRule::new("d,x".to_owned(), true).expect("rule"),
    ]
}

fn test_ctx(rules: Vec<UserRule>) -> dispatch::DispatchContext {
    dispatch::DispatchContext {
        store: test_store(rules),
        mode: RunMode::Standalone,
        server_version: "0.1.0".to_owned(),
        core_version: "0.1.0".to_owned(),
        instance_id: "hardening-test".to_owned(),
        shutdown: Arc::new(AtomicBool::new(false)),
    }
}

fn no_cancel() -> AtomicBool {
    AtomicBool::new(false)
}

fn call(
    ctx: &dispatch::DispatchContext,
    method: &str,
    params: Value,
) -> Result<Value, aeris_ipc::contract::IpcError> {
    dispatch::execute(ctx, method, &params, &no_cancel())
}

// ---------------------------------------------------------------------------
// Codec: corpus robustness (no panic, typed errors) and frame boundaries.
// ---------------------------------------------------------------------------

/// Decodes without allowing a panic to escape as a bare abort: a panic on
/// adversarial input is itself the finding, reported with the exact input.
fn try_decode<T: serde::de::DeserializeOwned>(buf: &[u8], round: usize, kind: &str) -> Option<T> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        codec::decode_frame::<T>(buf)
    }));
    match result {
        Ok(decoded) => decoded.ok(),
        Err(_) => panic!("{kind} panicked at round {round} on input: {buf:?}"),
    }
}

#[test]
fn empty_and_tiny_frames_never_panic() {
    for len in 0..8usize {
        let buf = vec![0u8; len];
        let _ = try_decode::<ClientMessage>(&buf, len, "empty/tiny");
    }
}

#[test]
fn garbage_corpus_never_panics() {
    let mut lcg = Lcg(0x5566_5566_0000_0001);
    let valid = codec::encode_frame(&ClientMessage::Ping { correlation_id: 1 }).expect("encode");
    for round in 0..3000usize {
        // Alternate pure garbage and mutations of a valid frame.
        let mut buf = if round % 3 == 0 {
            let start = lcg.below(valid.len());
            let take = 1 + lcg.below(valid.len() - start);
            valid[start..start + take].to_vec()
        } else {
            let len = lcg.below(129);
            let mut garbage = vec![0u8; len];
            for byte in garbage.iter_mut() {
                *byte = lcg.next() as u8;
            }
            garbage
        };
        if round % 5 == 0 && !buf.is_empty() {
            let pos = lcg.below(buf.len());
            buf[pos] ^= 1u8 << lcg.below(8);
        }
        let _ = try_decode::<ClientMessage>(&buf, round, "garbage corpus");
        let _ = try_decode::<Value>(&buf, round, "garbage corpus (value)");
    }
}

#[test]
fn truncated_valid_frame_never_panics() {
    let message = ServerMessage::Event {
        stream: streams::TRAFFIC.to_owned(),
        seq: 42,
        payload: json!({ "up": 1024, "down": 2048, "text": "обрезка" }),
    };
    let valid = codec::encode_frame(&message).expect("encode");
    for cut in 0..valid.len() {
        let _ = try_decode::<ServerMessage>(&valid[..cut], cut, "truncation");
    }
    // The full frame still decodes after all the truncation attempts.
    assert!(codec::decode_frame::<ServerMessage>(&valid).is_ok());
}

#[test]
fn wrong_type_and_trailing_bytes_are_typed_errors() {
    // A bare integer where a ClientMessage map is expected.
    let integer = vec![0x2au8]; // msgpack positive fixint 42
    let error = codec::decode_frame::<ClientMessage>(&integer).expect_err("wrong type");
    assert_eq!(error.code, ErrorCode::Protocol);

    // A valid frame plus trailing garbage must not decode silently.
    let mut frame =
        codec::encode_frame(&ClientMessage::Ping { correlation_id: 7 }).expect("encode");
    frame.push(0x00);
    let error = codec::decode_frame::<ClientMessage>(&frame).expect_err("trailing bytes");
    assert_eq!(error.code, ErrorCode::Protocol);
}

#[test]
fn frame_exactly_at_max_bytes_is_accepted() {
    // Hand-built msgpack str32: 0xdb + u32be length + data. The gate is
    // `> MAX_FRAME_BYTES`, so a frame of exactly MAX must pass the size
    // check (and decode fine as a String).
    let data_len = MAX_FRAME_BYTES - 5;
    let mut frame = vec![0xdbu8];
    frame.extend_from_slice(&(data_len as u32).to_be_bytes());
    frame.extend(std::iter::repeat_n(b'a', data_len));
    assert_eq!(frame.len(), MAX_FRAME_BYTES);
    let decoded: String = codec::decode_frame(&frame).expect("exact-max frame decodes");
    assert_eq!(decoded.len(), data_len);

    // One byte over the limit: size rejection, not a decode attempt.
    frame.push(0x00);
    let error = codec::decode_frame::<String>(&frame).expect_err("max+1 rejected");
    assert_eq!(error.code, ErrorCode::Protocol);
}

// ---------------------------------------------------------------------------
// MessagePack nesting depth: deep containers must be rejected gracefully,
// never exhaust the stack (the pipe peer controls the input).
// ---------------------------------------------------------------------------

#[test]
fn deep_nesting_is_rejected_not_fatal() {
    // Hand-built: D nested single-element fixarrays terminated by nil.
    fn nested(depth: usize) -> Vec<u8> {
        let mut frame = vec![0x91u8; depth];
        frame.push(0xf0);
        frame
    }
    // The documented limit is accepted...
    let at_limit = nested(codec::MAX_NESTING_DEPTH);
    assert!(
        codec::decode_frame::<Value>(&at_limit).is_ok(),
        "nesting at MAX_NESTING_DEPTH must decode"
    );
    // ...one level over is a typed rejection, not an abort.
    let error = codec::decode_frame::<Value>(&nested(codec::MAX_NESTING_DEPTH + 1))
        .expect_err("depth over the limit must be rejected");
    assert_eq!(error.code, ErrorCode::Protocol);
    // Extreme depth must not abort the process (stack overflow is an
    // abort, not a catchable panic — the guard runs iteratively, so
    // reaching the line below is the proof the pre-scan caught it).
    let result = std::panic::catch_unwind(|| codec::decode_frame::<Value>(&nested(50_000)));
    assert!(result.is_ok(), "the depth guard itself must not panic");
    // A structure truncated below the depth limit is rejected cleanly
    // (open containers with no bytes left).
    let truncated = nested(16);
    let error = codec::decode_frame::<Value>(&truncated[..truncated.len() - 1])
        .expect_err("truncated frame");
    assert_eq!(error.code, ErrorCode::Protocol);
}

// ---------------------------------------------------------------------------
// Event lanes: capacity independence, reliable-lane overflow, drop
// accounting, close semantics, and conservation under stress.
// ---------------------------------------------------------------------------

fn event(stream: &str, seq: u64) -> ServerMessage {
    ServerMessage::Event {
        stream: stream.to_owned(),
        seq,
        payload: json!({ "n": seq }),
    }
}

#[test]
fn lane_capacities_are_independent() {
    let queue = lanes::EventQueue::new();
    // Saturate the bulk lane first.
    for seq in 0..BULK_LANE_CAPACITY as u64 {
        assert_eq!(
            queue.push(lanes::Lane::Bulk, event(streams::TRAFFIC, seq)),
            lanes::PushOutcome::Accepted
        );
    }
    // Control and Result lanes keep their own capacity untouched.
    for seq in 0..CONTROL_LANE_CAPACITY as u64 {
        assert_eq!(
            queue.push(lanes::Lane::Control, event(streams::STATUS, seq)),
            lanes::PushOutcome::Accepted
        );
    }
    assert_eq!(
        queue.push(lanes::Lane::Control, event(streams::STATUS, 999)),
        lanes::PushOutcome::ControlOverflow
    );
    for seq in 0..RESULT_LANE_CAPACITY as u64 {
        assert_eq!(
            queue.push(lanes::Lane::Result, event(streams::TRAFFIC, seq)),
            lanes::PushOutcome::Accepted
        );
    }
    assert_eq!(
        queue.push(lanes::Lane::Result, event(streams::TRAFFIC, 999)),
        lanes::PushOutcome::ControlOverflow
    );
    // Bulk keeps accepting by dropping the oldest even while everything
    // else is saturated.
    assert_eq!(
        queue.push(lanes::Lane::Bulk, event(streams::TRAFFIC, 1000)),
        lanes::PushOutcome::Accepted
    );
}

#[test]
fn control_events_are_delivered_before_a_bulk_backlog() {
    // Contract §6 (IPC-CONTRACT): control is immediate — a control event
    // must not wait behind the bulk backlog. Saturate the bulk lane, push
    // one control event: it must be the NEXT message delivered, and the
    // bulk backlog must then drain in push order (D-53 resolution).
    let queue = lanes::EventQueue::new();
    for seq in 0..BULK_LANE_CAPACITY as u64 {
        assert_eq!(
            queue.push(lanes::Lane::Bulk, event(streams::TRAFFIC, seq)),
            lanes::PushOutcome::Accepted
        );
    }
    assert_eq!(
        queue.push(lanes::Lane::Control, event(streams::STATUS, 999)),
        lanes::PushOutcome::Accepted
    );
    // The control event jumps ahead of the whole bulk backlog.
    let first = queue.pop().expect("queued");
    match first {
        ServerMessage::Event { stream, seq, .. } => {
            assert_eq!(stream, streams::STATUS);
            assert_eq!(seq, 999);
        }
        other => panic!("unexpected {other:?}"),
    }
    // The bulk backlog then drains in push order (FIFO within the lane).
    let second = queue.pop().expect("queued");
    match second {
        ServerMessage::Event { seq, .. } => assert_eq!(seq, 0),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn result_events_are_delivered_before_a_bulk_backlog() {
    // Result (responses/Pong) is reliable and must not queue behind bulk
    // telemetry either — the client's in-flight request deadline depends
    // on it.
    let queue = lanes::EventQueue::new();
    for seq in 0..BULK_LANE_CAPACITY as u64 {
        queue.push(lanes::Lane::Bulk, event(streams::AGGREGATES, seq));
    }
    queue.push(lanes::Lane::Result, event(streams::TRAFFIC, 777));
    let first = queue.pop().expect("queued");
    match first {
        ServerMessage::Event { seq, .. } => assert_eq!(seq, 777),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn bulk_drops_are_counted_per_stream_exactly() {
    let queue = lanes::EventQueue::new();
    let total = BULK_LANE_CAPACITY + 50;
    for seq in 0..total as u64 {
        let stream = if seq % 2 == 0 {
            streams::TRAFFIC
        } else {
            streams::AGGREGATES
        };
        assert_eq!(
            queue.push(lanes::Lane::Bulk, event(stream, seq)),
            lanes::PushOutcome::Accepted
        );
    }
    // 50 displacements, strictly alternating streams -> 25 each.
    let dropped = queue.drain_dropped();
    let traffic = dropped
        .iter()
        .find(|(s, _)| s == streams::TRAFFIC)
        .map(|(_, c)| *c)
        .unwrap_or(0);
    let aggregates = dropped
        .iter()
        .find(|(s, _)| s == streams::AGGREGATES)
        .map(|(_, c)| *c)
        .unwrap_or(0);
    assert_eq!(traffic + aggregates, 50);
    assert_eq!(traffic, 25);
    assert_eq!(aggregates, 25);
    // A second drain sees nothing (counters reset on take).
    assert!(queue.drain_dropped().is_empty());
}

#[test]
fn push_after_close_is_reported() {
    let queue = lanes::EventQueue::new();
    queue.close();
    // Documented semantics: after close every push reports overflow so the
    // dispatch side shuts the session down instead of writing to a dead pipe.
    assert_eq!(
        queue.push(lanes::Lane::Control, event(streams::STATUS, 1)),
        lanes::PushOutcome::ControlOverflow
    );
    assert_eq!(
        queue.push(lanes::Lane::Bulk, event(streams::TRAFFIC, 1)),
        lanes::PushOutcome::ControlOverflow
    );
    assert!(queue.pop().is_none());
}

#[test]
fn concurrent_stress_conserves_every_event() {
    // Producers push bulk events; one consumer drains until close. Every
    // pushed event must be either delivered or counted as dropped — never
    // silently lost, and never a deadlock.
    let queue = Arc::new(lanes::EventQueue::new());
    const PRODUCERS: usize = 4;
    const PER_PRODUCER: usize = 500;

    let mut producers = Vec::new();
    for producer in 0..PRODUCERS {
        let queue = Arc::clone(&queue);
        producers.push(std::thread::spawn(move || {
            let stream = if producer % 2 == 0 {
                streams::TRAFFIC
            } else {
                streams::AGGREGATES
            };
            for seq in 0..PER_PRODUCER as u64 {
                queue.push(lanes::Lane::Bulk, event(stream, seq));
            }
        }));
    }

    let consumer_queue = Arc::clone(&queue);
    let consumer = std::thread::spawn(move || {
        let mut delivered = 0usize;
        while let Some(message) = consumer_queue.pop() {
            if let ServerMessage::Event { .. } = message {
                delivered += 1;
            }
        }
        delivered
    });

    for producer in producers {
        producer.join().expect("producer thread");
    }
    queue.close();
    let delivered = consumer.join().expect("consumer thread");
    let dropped: u64 = queue
        .drain_dropped()
        .into_iter()
        .map(|(_, count)| count)
        .sum();
    assert_eq!(
        delivered as u64 + dropped,
        (PRODUCERS * PER_PRODUCER) as u64,
        "every pushed event must be delivered or counted as dropped"
    );
}

// ---------------------------------------------------------------------------
// Dispatch: parameter validation, generation conflicts, rule movement,
// cancellation, and redaction discipline.
// ---------------------------------------------------------------------------

#[test]
fn unknown_method_is_rejected() {
    let ctx = test_ctx(Vec::new());
    let error = call(&ctx, "core.no_such_method", json!({})).expect_err("unknown method");
    assert_eq!(error.code, ErrorCode::UnknownMethod);
}

#[test]
fn params_must_be_an_object() {
    let ctx = test_ctx(Vec::new());
    for params in [json!(42), json!("text"), json!([]), Value::Null] {
        let error = call(&ctx, methods::CONFIG_TEST, params).expect_err("non-object params");
        assert_eq!(error.code, ErrorCode::InvalidParams);
    }
}

#[test]
fn unknown_and_empty_params_are_rejected() {
    let ctx = test_ctx(Vec::new());
    let error = call(
        &ctx,
        methods::CONFIG_TEST,
        json!({ "yaml": "x", "extra": 1 }),
    )
    .expect_err("unknown param");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    let error = call(&ctx, methods::CONFIG_TEST, json!({ "yaml": "" })).expect_err("empty yaml");
    assert_eq!(error.code, ErrorCode::InvalidParams);
}

#[test]
fn generation_conflict_is_reported() {
    let ctx = test_ctx(Vec::new());
    let error = call(
        &ctx,
        methods::PROFILE_SELECT,
        json!({ "profile_id": "local", "expected_generation": 999 }),
    )
    .expect_err("stale generation");
    assert_eq!(error.code, ErrorCode::Conflict);
    // Unknown profile id is a distinct honest error.
    let error = call(
        &ctx,
        methods::PROFILE_SELECT,
        json!({ "profile_id": "nope", "expected_generation": 0 }),
    )
    .expect_err("unknown profile");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn rule_movement_shifts_indices_correctly() {
    let ctx = test_ctx(four_rules());
    // move rule:3 (delta) before rule:1 (bravo) -> [alpha, delta, bravo, charlie]
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:3", "before_id": "rule:1", "expected_generation": generation }),
    )
    .expect("move succeeds");
    let texts = rule_texts(&ctx);
    assert_eq!(texts, vec!["a,x", "d,x", "b,x", "c,x"]);

    // No-op: rule:1 before itself keeps the order.
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:1", "before_id": "rule:1", "expected_generation": generation }),
    )
    .expect("no-op move succeeds");
    assert_eq!(rule_texts(&ctx), vec!["a,x", "d,x", "b,x", "c,x"]);

    // Without an anchor: move to the end.
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:0", "expected_generation": generation }),
    )
    .expect("move-to-end succeeds");
    assert_eq!(rule_texts(&ctx), vec!["d,x", "b,x", "c,x", "a,x"]);
}

#[test]
fn rule_id_edge_cases() {
    let ctx = test_ctx(four_rules());
    // Malformed ids are typed InvalidParams.
    for bad in [
        "nope",
        "rule:",
        "RULE:0",
        "rule:-1",
        "rule: 0",
        "rule:99999999999999999999999999",
    ] {
        let generation = ctx.store.current().expect("snapshot").generation();
        let error = call(
            &ctx,
            methods::RULES_USER_UPDATE,
            json!({ "rule_id": bad, "expected_generation": generation }),
        )
        .expect_err(&format!("bad rule id {bad:?}"));
        assert_eq!(error.code, ErrorCode::InvalidParams, "rule id {bad:?}");
    }
    // Out-of-range but well-formed id is NotFound.
    let generation = ctx.store.current().expect("snapshot").generation();
    let error = call(
        &ctx,
        methods::RULES_USER_REMOVE,
        json!({ "rule_id": "rule:99", "expected_generation": generation }),
    )
    .expect_err("out of range");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn rule_move_before_greater_index_shifts_correctly() {
    let ctx = test_ctx(four_rules());
    // Fresh order [a, b, c, d]. Move rule:0 (a) before rule:3 (d): after
    // removing `a`, the anchor `d` shifts left by one, so the insert index
    // is before - 1. Result: [b, c, a, d].
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:0", "before_id": "rule:3", "expected_generation": generation }),
    )
    .expect("move succeeds");
    assert_eq!(rule_texts(&ctx), vec!["b,x", "c,x", "a,x", "d,x"]);

    // The opposite direction: last rule before the first — no shift for the
    // anchor (before < from): [a, b, c, d] -> [d, a, b, c].
    let ctx = test_ctx(four_rules());
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:3", "before_id": "rule:0", "expected_generation": generation }),
    )
    .expect("move succeeds");
    assert_eq!(rule_texts(&ctx), vec!["d,x", "a,x", "b,x", "c,x"]);
}

#[test]
fn parameter_type_validation_is_typed() {
    let ctx = test_ctx(four_rules());
    // expect_str: rule_id must be a non-empty string (wrong type, empty,
    // null are all typed InvalidParams, never a panic or a silent accept).
    for bad_rule_id in [json!(42), json!(true), json!([]), json!(""), Value::Null] {
        let generation = ctx.store.current().expect("snapshot").generation();
        let error = call(
            &ctx,
            methods::RULES_USER_REMOVE,
            json!({ "rule_id": bad_rule_id, "expected_generation": generation }),
        )
        .expect_err("rule_id must be a non-empty string");
        assert_eq!(
            error.code,
            ErrorCode::InvalidParams,
            "rule_id {bad_rule_id}"
        );
    }
    // expect_u64: expected_generation must be an unsigned integer.
    for bad_generation in [json!("3"), json!(-1), json!(1.5), Value::Null] {
        let error = call(
            &ctx,
            methods::RULES_USER_REMOVE,
            json!({ "rule_id": "rule:0", "expected_generation": bad_generation }),
        )
        .expect_err("expected_generation must be u64");
        assert_eq!(
            error.code,
            ErrorCode::InvalidParams,
            "generation {bad_generation}"
        );
    }
    // optional_bool: enabled accepts bool or absent/null; other types fail.
    for bad_enabled in [json!("yes"), json!(1), json!([])] {
        let generation = ctx.store.current().expect("snapshot").generation();
        let error = call(
            &ctx,
            methods::RULES_USER_UPDATE,
            json!({ "rule_id": "rule:0", "enabled": bad_enabled, "expected_generation": generation }),
        )
        .expect_err("enabled must be a boolean");
        assert_eq!(
            error.code,
            ErrorCode::InvalidParams,
            "enabled {bad_enabled}"
        );
    }
    // Legal optional forms: enabled true and enabled null (absent) succeed.
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_UPDATE,
        json!({ "rule_id": "rule:0", "enabled": true, "expected_generation": generation }),
    )
    .expect("enabled true succeeds");
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_UPDATE,
        json!({ "rule_id": "rule:0", "enabled": null, "expected_generation": generation }),
    )
    .expect("enabled null (absent) succeeds");
}

#[test]
fn cancellation_short_circuits_every_method() {
    let ctx = test_ctx(Vec::new());
    let cancel = AtomicBool::new(true);
    let error =
        dispatch::execute(&ctx, methods::CORE_PING, &json!({}), &cancel).expect_err("cancelled");
    assert_eq!(error.code, ErrorCode::Cancelled);
}

#[test]
fn diagnostics_never_echo_input_values() {
    // Redaction discipline (contract §5.2): an invalid YAML value must not
    // appear in the error message — only field paths are allowed.
    let ctx = test_ctx(Vec::new());
    let error = call(
        &ctx,
        methods::CONFIG_TEST,
        json!({ "yaml": "port: SECRET-NOT-A-NUMBER-42\n" }),
    )
    .expect_err("invalid yaml");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    let rendered = format!("{error}");
    assert!(
        !rendered.contains("SECRET-NOT-A-NUMBER-42"),
        "error echoed the input value: {rendered}"
    );
}

fn rule_texts(ctx: &dispatch::DispatchContext) -> Vec<String> {
    let value = call(ctx, methods::RULES_USER_LIST, json!({})).expect("list rules");
    value["rules"]
        .as_array()
        .expect("rules array")
        .iter()
        .map(|rule| rule["text"].as_str().expect("text").to_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// D-54 gap closure: dispatch arms no existing test exercised.
// ---------------------------------------------------------------------------

#[test]
fn core_shutdown_sets_the_flag() {
    // D-54: core.shutdown is the only Admin method; at the dispatch level
    // it must set the flag and return the empty object (the capability
    // gate lives in the server layer, covered by contract tests).
    let ctx = test_ctx(Vec::new());
    assert!(!ctx.shutdown.load(Ordering::Relaxed));
    let value = call(&ctx, methods::CORE_SHUTDOWN, json!({})).expect("shutdown");
    assert_eq!(value, json!({}));
    assert!(ctx.shutdown.load(Ordering::Relaxed));
}

#[test]
fn status_get_reports_service_mode() {
    // D-54: the RunMode::Service arm of status.get — existing tests only
    // exercise the Standalone default.
    let mut ctx = test_ctx(Vec::new());
    ctx.mode = RunMode::Service;
    let value = call(&ctx, methods::STATUS_GET, json!({})).expect("status");
    assert_eq!(value["mode"], json!("service"));
}

#[test]
fn config_test_distinguishes_parse_from_check_errors() {
    // D-54: syntactically broken YAML must fail at the parse step, not the
    // check step — both surface as InvalidParams, but the parse arm had no
    // test at all (existing tests hit valid-YAML check failures).
    let ctx = test_ctx(Vec::new());
    let error = call(&ctx, methods::CONFIG_TEST, json!({ "yaml": "[unclosed\n" }))
        .expect_err("broken YAML must not parse");
    assert_eq!(error.code, ErrorCode::InvalidParams);
}

#[test]
fn profile_select_success_returns_current_generation() {
    // D-54: the happy path of profile.select — the conflict and unknown
    // arms are covered; the success arm returning the unchanged generation
    // was never tested.
    let ctx = test_ctx(Vec::new());
    let generation = ctx.store.current().expect("snapshot").generation();
    let value = call(
        &ctx,
        methods::PROFILE_SELECT,
        json!({ "profile_id": "local", "expected_generation": generation }),
    )
    .expect("select succeeds");
    assert_eq!(value["generation"], json!(generation));
}

#[test]
fn profile_refresh_conflict_and_unknown_profile() {
    // D-54: the refresh conflict path through map_store_error and the
    // unknown-profile arm — the existing conflict test covers select only.
    let ctx = test_ctx(Vec::new());
    let error = call(
        &ctx,
        methods::PROFILE_REFRESH,
        json!({ "profile_id": "local", "expected_generation": 999 }),
    )
    .expect_err("stale generation");
    assert_eq!(error.code, ErrorCode::Conflict);
    let error = call(
        &ctx,
        methods::PROFILE_REFRESH,
        json!({ "profile_id": "nope", "expected_generation": 0 }),
    )
    .expect_err("unknown profile");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn profile_rollback_unknown_profile_and_missing_snapshot() {
    // D-54: the rollback arms — unknown profile id and the NoPrevious
    // mapping (a fresh skeleton store has no prior snapshot).
    let ctx = test_ctx(Vec::new());
    let error = call(
        &ctx,
        methods::PROFILE_ROLLBACK,
        json!({ "profile_id": "nope", "expected_generation": 0 }),
    )
    .expect_err("unknown profile");
    assert_eq!(error.code, ErrorCode::NotFound);
    let generation = ctx.store.current().expect("snapshot").generation();
    let error = call(
        &ctx,
        methods::PROFILE_ROLLBACK,
        json!({ "profile_id": "local", "expected_generation": generation }),
    )
    .expect_err("no previous snapshot");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn rule_update_text_validation_is_typed() {
    // D-54: the `text` field had no test at all — wrong type, empty string
    // and comma-less content must all be typed InvalidParams; a valid
    // update must be applied; an out-of-range id is NotFound.
    let ctx = test_ctx(four_rules());
    let generation = ctx.store.current().expect("snapshot").generation();
    for bad_text in [json!(42), json!([]), json!("")] {
        let error = call(
            &ctx,
            methods::RULES_USER_UPDATE,
            json!({ "rule_id": "rule:0", "text": bad_text, "expected_generation": generation }),
        )
        .expect_err("bad text");
        assert_eq!(error.code, ErrorCode::InvalidParams, "text {bad_text}");
    }
    // Comma-less content fails the UserRule shape validation.
    let error = call(
        &ctx,
        methods::RULES_USER_UPDATE,
        json!({ "rule_id": "rule:0", "text": "no-comma", "expected_generation": generation }),
    )
    .expect_err("rule shape");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    // A valid update is applied.
    let generation = ctx.store.current().expect("snapshot").generation();
    call(
        &ctx,
        methods::RULES_USER_UPDATE,
        json!({ "rule_id": "rule:0", "text": "alpha,x", "expected_generation": generation }),
    )
    .expect("valid update");
    assert_eq!(rule_texts(&ctx)[0], "alpha,x");
    // Out-of-range well-formed id is NotFound (remove had this test, update
    // did not).
    let generation = ctx.store.current().expect("snapshot").generation();
    let error = call(
        &ctx,
        methods::RULES_USER_UPDATE,
        json!({ "rule_id": "rule:99", "text": "x,y", "expected_generation": generation }),
    )
    .expect_err("out of range");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn rule_move_anchor_validation_is_typed() {
    // D-54: the before_id validation had no test — wrong type, empty
    // string and a malformed anchor are typed InvalidParams; an
    // out-of-range `from` id is NotFound.
    let ctx = test_ctx(four_rules());
    let generation = ctx.store.current().expect("snapshot").generation();
    for bad_before in [json!(42), json!("")] {
        let error = call(
            &ctx,
            methods::RULES_USER_MOVE,
            json!({ "rule_id": "rule:0", "before_id": bad_before, "expected_generation": generation }),
        )
        .expect_err("bad before_id");
        assert_eq!(
            error.code,
            ErrorCode::InvalidParams,
            "before_id {bad_before}"
        );
    }
    let error = call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:0", "before_id": "nope", "expected_generation": generation }),
    )
    .expect_err("malformed anchor");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    // Out-of-range `from` is NotFound (remove had this test, move did not).
    let error = call(
        &ctx,
        methods::RULES_USER_MOVE,
        json!({ "rule_id": "rule:99", "expected_generation": generation }),
    )
    .expect_err("out of range");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn rule_add_rejects_rules_outside_the_provider_graph() {
    // D-54: a rule with a comma (shape-valid) but a proxy target absent
    // from the fixture provider graph must surface as InvalidParams through
    // the store validation — existing tests cover codec/shape errors only.
    let ctx = test_ctx(Vec::new());
    let generation = ctx.store.current().expect("snapshot").generation();
    let error = call(
        &ctx,
        methods::RULES_USER_ADD,
        json!({ "rule": "DOMAIN,example.org,NOSUCHPROXY", "expected_generation": generation }),
    )
    .expect_err("unknown proxy target");
    assert_eq!(error.code, ErrorCode::InvalidParams);
}
