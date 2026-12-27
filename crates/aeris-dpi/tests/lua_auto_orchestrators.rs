//! Behavioral orchestrator parity (10f-3, план «10f»): the real
//! pinned `zapret-auto.lua` orchestrators and failure/success
//! detectors driven through our sandbox over synthetic desync tables.
//!
//! Provenance: the same pinned fixtures as `lua_fixtures.rs`
//! (zapret-lib.lua + zapret-auto.lua, hashes recorded there;
//! DEPENDENCY-POLICY rule 7 / D-47 pattern — compatibility test
//! infrastructure only, NOT part of the product graph).
//!
//! ## What this suite proves (behavioral parity, NOT duplication)
//!
//! Native equivalents are NOT duplicated: the packet-side failure
//! facts (auto_hostlist_retrans / process_udp_fail / TCP-incoming)
//! are already implemented in 10e — the DPI-04 engine consumes them
//! directly. This suite pins the ORCHESTRATOR behavioral contract
//! on top of the real upstream scripts:
//!
//! 1. `circular` — strategy rotation via the fails/time thresholds,
//!    `final` stop, strategy-number validation (zero/gap/missing
//!    tag), only the current strategy's instance executes;
//! 2. `stopif` — plan clear on iff-true, untouched on iff-false,
//!    iff validation (missing/invalid);
//! 3. `repeater` — repeats × instances with plan rollback, `stop`
//!    argument, iff break, remaining-plan replay;
//! 4. `per_instance_condition` — per-instance cond with preapply
//!    (the cond reads the instance args), `cond_neg` inversion,
//!    instances cap (the rest replays unconditionally);
//! 5. failure/success detectors — `automate_failure_counter`
//!    (threshold + counter reset, per-connection duplicate guard,
//!    maxtime window), `standard_failure_detector` (RST inseq
//!    window, retransmission threshold, UDP out/in),
//!    `standard_success_detector` (seq beyond windows, UDP in-count,
//!    success resets the counter + nocheck latch), `standard_hostkey`
//!    (hostname/nld cut/fallback/reqhost/IP fallback/hostname_is_ip),
//!    `automate_host_record` (key sharing, custom/invalid hostkey
//!    functions, honest nil when no key is available);
//! 6. the DLOG seam receives the orchestrator lines
//!    (RecordingDlogSink test — the `aeris-core::log` binding is 10g,
//!    decision D2).
//!
//! ## Method (divergences, documented — D-36 discipline)
//!
//! - **Synthetic desync tables**: the orchestrators consume table
//!   SHAPES (plan/arg/track/dis/outgoing/l7payload/target); the
//!   packet-side population of those shapes is the 10e packet-path
//!   concern (plan: «нативные эквиваленты НЕ дублируются»);
//! - **Pre-set `desync.plan`** bypasses the host `execution_plan`
//!   (real nfqws2 builds the plan from the `--lua-desync` argument
//!   list; the fixture builds the same shape directly — the plan
//!   instance layout matches `execution_plan`'s output:
//!   func/func_n/func_instance/arg/payload_filter/range);
//! - **Argument value shapes follow the parser parity**: bare flags
//!   arrive as `""` (parity desync_lua `pushf_args_table` :1811 —
//!   str2 NULL → ""), values are strings/numbers (never booleans —
//!   `apply_arg_prefix` runs `string.sub` over every instance arg);
//! - **Fake `os.time`** closure for the maxtime-window tests (the
//!   sandbox keeps `os.time`; the driver overrides it inside the
//!   chunk — the real clock stays for everything else);
//! - **The http_reply detector branch** (redirect detection via
//!   `http_dissect_reply`) is packet-side dissection territory (the
//!   10e machinery) — not driven here; the non-http paths pin the
//!   contract.

use std::path::PathBuf;
use std::sync::Arc;

use aeris_dpi::blobs::BlobCollection;
use aeris_dpi::l7::L7PMask;
use aeris_dpi::lua::{LuaDesyncCall, LuaInitSource};
use aeris_dpi::lua_runtime::{
    DlogLevel, DlogSink, LuaRuntime, LuaRuntimeConfig, RecordingDlogSink,
};
use aeris_dpi::ranges::{RANGE_ALWAYS, RANGE_NEVER};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zapret-lua")
}

/// File reference: the `@` prefix is the parity marker
/// (`LuaInitSource::is_file_ref`).
fn file_source(name: &str) -> LuaInitSource {
    LuaInitSource {
        raw: format!("@{}", fixtures_dir().join(name).display()),
    }
}

fn inline_source(code: &str) -> LuaInitSource {
    LuaInitSource {
        raw: code.to_string(),
    }
}

fn desync_call(func: &str) -> LuaDesyncCall {
    LuaDesyncCall {
        func: func.to_string(),
        args: vec![],
        payload_type: L7PMask::ALL,
        range_in: RANGE_NEVER,
        range_out: RANGE_ALWAYS,
    }
}

/// The compat gate of zapret-lib.lua requires NFQWS2_COMPAT_VER == 6
/// (the host sets it in real nfqws2; same prelude as lua_fixtures.rs).
const COMPAT_PRELUDE: &str = "NFQWS2_COMPAT_VER = 6\n";

/// The synthetic-desync driver prelude: spy instance function, cond
/// functions, plan-instance factory, desync factory. Everything the
/// Rust drivers need lives here (globals persist across chunks in the
/// same Lua state).
///
/// Argument value discipline (parity note 3): instance args carry
/// strings/numbers ONLY — `apply_arg_prefix` runs `string.sub` over
/// every value, and booleans would raise. Bare flags follow the
/// parser parity: `""` (truthy — the inversion semantics of
/// `logical_xor` rely on it).
const DRIVER_PRELUDE: &str = r#"
-- spy instance function: records the call (func_instance + arg.v).
-- Instance functions are called as `_G[func](ctx, desync)` — the ctx
-- slot comes first (parity plan_instance_execute_preapplied).
spy_calls = {}
function spy(ctx, desync)
    table.insert(spy_calls, desync.func_instance)
    if desync.arg.v ~= nil then
        table.insert(spy_calls, tostring(desync.arg.v))
    end
end

-- cond function reading the instance args (preapply proof: the cond
-- sees what apply_execution_plan copied from the instance)
function cond_arg_flag(desync)
    return desync.arg.flag == 'yes'
end

-- always-range instance factory: 'a' modes pass pos_check_range
-- unconditionally; payload_filter 'all' passes payload_match_filter
function mk_instance(func_n, func_instance, arg)
    return {
        func = 'spy',
        func_n = func_n,
        func_instance = func_instance,
        arg = arg,
        payload_filter = 'all',
        range = {
            from = { mode = 'a', pos = 0 },
            to = { mode = 'a', pos = 0 },
            upper_cutoff = false,
        },
    }
end

-- synthetic desync with track/pos defaults. The orchestrators consume
-- table shapes only; packet-side population is the 10e concern.
function mk_desync(opts)
    local track = opts.track or {
        hostname = 'example.com',
        lua_state = {},
        pos = {
            direct = { pcounter = 0, pdcounter = 0, pbcounter = 0,
                       tcp = { rseq = 0, pos = 0, uppos_prev = 0, winsize = 64 } },
            reverse = { pcounter = 0, pdcounter = 0, pbcounter = 0,
                        tcp = { rseq = 0, pos = 0, uppos_prev = 0, winsize = 64 } },
        },
    }
    local d = {
        plan = opts.plan or {},
        func_instance = opts.func_instance or 'driver',
        arg = opts.arg or {},
        outgoing = opts.outgoing or false,
        l7payload = opts.l7payload or 'quic',
        dis = opts.dis or {},
        track = track,
        target = opts.target or {},
    }
    if opts.target_ip then
        d.target = { ip = pton(opts.target_ip) }
    end
    return d
end

-- incoming RST failure packet within the default inseq window (4096):
-- th_flags TH_RST, relative seq >= 1 and <= inseq
function rst_failure_desync(seq)
    local d = mk_desync({
        dis = { tcp = { th_flags = TH_RST } },
        outgoing = false,
    })
    d.track.pos.direct.tcp.rseq = seq or 100
    return d
end
"#;

/// Every orchestrator/detector/helper name the reference surface
/// consumes must exist after the real scripts load (binding parity —
/// the same check the engine init performs for `--lua-desync`).
const BIND_NAMES: &[&str] = &[
    // zapret-auto.lua orchestrators + detectors + storage
    "circular",
    "stopif",
    "repeater",
    "per_instance_condition",
    "condition",
    "standard_failure_detector",
    "standard_success_detector",
    "standard_detector_defaults",
    "standard_hostkey",
    "automate_host_record",
    "automate_conn_record",
    "automate_failure_counter",
    "automate_failure_counter_reset",
    "automate_failure_check",
    "is_dpi_redirect",
    "cond_true",
    "cond_false",
    "cond_random",
    "cond_payload_str",
    "cond_tcp_has_ts",
    "cond_lua",
    "require_iff",
    // zapret-lib.lua plan machinery + detector helpers
    "luaexec",
    "pass",
    "orchestrate",
    "replay_execution_plan",
    "apply_execution_plan",
    "get_desync_instance_id",
    "verdict_aggregate",
    "plan_instance_pop",
    "plan_instance_execute",
    "plan_instance_execute_preapplied",
    "plan_clear",
    "pos_get",
    "pos_get_pos",
    "pos_check_range",
    "pos_range_str",
    "pos_str",
    "is_retransmission",
    "seq_ge",
    "logical_xor",
    "deepcopy",
    "in_list",
    "dissect_nld",
    "host_ip",
    "host_or_ip",
    "cutoff_shim_check",
    "payload_match_filter",
    "apply_arg_prefix",
    "var_debug",
];

/// Init the runtime with the real reference scripts + the driver
/// prelude; bind every orchestrator/detector name (the binding check
/// proves they all exist after load).
fn orchestrator_runtime(sink: Option<RecordingDlogSink>) -> LuaRuntime {
    let config = match sink {
        Some(s) => LuaRuntimeConfig {
            dlog_sink: Arc::new(s) as Arc<dyn DlogSink>,
            ..LuaRuntimeConfig::default()
        },
        None => LuaRuntimeConfig::default(),
    };
    let rt = LuaRuntime::new(config).expect("runtime new");
    let blobs = BlobCollection::with_defaults();
    let sources = [
        inline_source(COMPAT_PRELUDE),
        inline_source(DRIVER_PRELUDE),
        file_source("zapret-lib.lua"),
        file_source("zapret-auto.lua"),
    ];
    let calls: Vec<LuaDesyncCall> = BIND_NAMES.iter().map(|n| desync_call(n)).collect();
    rt.init(&blobs, &sources, &calls)
        .expect("reference scripts + binding parity must hold");
    rt
}

/// Unwrap the mlua error chain to the bare runtime-error text (same
/// helper as lua_fixtures.rs — divergence 21).
fn err_text(e: &mlua::Error) -> String {
    match e {
        mlua::Error::CallbackError { cause, .. } => err_text(cause),
        mlua::Error::RuntimeError(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Run a driver chunk (asserts inside Lua; returns true).
fn eval_driver(rt: &LuaRuntime, src: &str) {
    rt.lua()
        .load(src)
        .eval::<()>()
        .unwrap_or_else(|e| panic!("driver: {}", err_text(&e)));
}

// ---------------------------------------------------------------------------
// circular — strategy rotation orchestrator
// ---------------------------------------------------------------------------

/// First tick: starts at strategy 1, executes ONLY the strategy-1
/// instance, drains the plan (parity: the pop loop consumes the whole
/// plan; unmatched instances are dropped — the next packet rebuilds
/// the plan through execution_plan).
#[test]
fn circular_first_tick_starts_at_strategy_one() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'circular',
            plan = {
                mk_instance(1, 'inst1', { strategy = 1 }),
                mk_instance(2, 'inst2', { strategy = 2 }),
                mk_instance(3, 'inst3', { strategy = 3 }),
            },
        })
        local verdict = circular(nil, d)
        assert(verdict == VERDICT_PASS, 'verdict must be PASS')
        assert(#spy_calls == 1, 'exactly one instance executed, got ' .. #spy_calls)
        assert(spy_calls[1] == 'inst1', 'strategy-1 instance must execute')
        assert(#d.plan == 0, 'plan drained by the pop loop')
        local hrec = autostate['circular']['example.com']
        assert(hrec ~= nil, 'host record created')
        assert(hrec.nstrategy == 1, 'starts at strategy 1')
        assert(hrec.ctstrategy == 3, 'three strategies counted')
    "#,
    );
}

/// Rotation after the fails threshold (default 3): three consecutive
/// failure ticks (fresh connections — fresh crec per tick; the host
/// record persists per-host) rotate 1 → 2. Parity: `automate_failure_
/// counter` threshold + `(nstrategy % ctstrategy) + 1`.
#[test]
fn circular_rotates_after_fails_threshold() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local function failure_tick()
            -- incoming RST within the inseq window = failure evidence
            -- (fresh track per tick = fresh connection = fresh crec)
            local d = rst_failure_desync(100)
            d.func_instance = 'circular'
            d.plan = {
                mk_instance(1, 'inst1', { strategy = 1 }),
                mk_instance(2, 'inst2', { strategy = 2 }),
                mk_instance(3, 'inst3', { strategy = 3 }),
            }
            circular(nil, d)
        end
        failure_tick()
        local hrec = autostate['circular']['example.com']
        assert(hrec.nstrategy == 1, 'failure 1: no rotation yet')
        failure_tick()
        assert(hrec.nstrategy == 1, 'failure 2: no rotation yet')
        failure_tick()
        assert(hrec.nstrategy == 2, 'failure 3 (fails=3): rotate to strategy 2')
    "#,
    );
}

/// The `time` window (parity: `maxtime` between failures — exceeding
/// it resets the counter). Fake clock: tick1 t=1000 (counter 1),
/// tick2 t=1007 (> 1000+5 → reset → counter 1), tick3 t=1008 (2),
/// tick4 t=1013 (1013 > 1008+5 is FALSE — strict `>` → counter 3 →
/// rotate).
#[test]
fn circular_time_window_resets_counter() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local fake_now = 1000
        os.time = function() return fake_now end
        local function failure_tick()
            local d = rst_failure_desync(100)
            d.func_instance = 'circular'
            d.arg = { time = 5 }
            d.plan = {
                mk_instance(1, 'inst1', { strategy = 1 }),
                mk_instance(2, 'inst2', { strategy = 2 }),
            }
            circular(nil, d)
        end
        failure_tick() -- t=1000: counter 1
        fake_now = 1007 -- 1007 > 1000+5 → reset
        failure_tick() -- counter 1 (reset then count)
        fake_now = 1008
        failure_tick() -- counter 2
        fake_now = 1013 -- 1013 > 1008+5 = 1013? NO (strict >)
        failure_tick() -- counter 3 → rotate
        local hrec = autostate['circular']['example.com']
        assert(hrec.nstrategy == 2, 'rotation only after the window closed')
    "#,
    );
}

/// `final` stops the rotation (parity: the failure check is skipped
/// once `hrec.final == hrec.nstrategy` — «final strategy reached.
/// will rotate no more»).
#[test]
fn circular_final_stops_rotation() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local function failure_tick()
            local d = rst_failure_desync(100)
            d.func_instance = 'circular'
            d.plan = {
                mk_instance(1, 'inst1', { strategy = 1 }),
                mk_instance(2, 'inst2', { strategy = 2, final = '' }),
            }
            circular(nil, d)
        end
        -- three failures: rotate 1 → 2 (final reached)
        failure_tick()
        failure_tick()
        failure_tick()
        local hrec = autostate['circular']['example.com']
        assert(hrec.final == 2, 'final recorded from the plan')
        assert(hrec.nstrategy == 2, 'rotated to the final strategy')
        -- three more failures: NO further rotation (final == current)
        failure_tick()
        failure_tick()
        failure_tick()
        assert(hrec.nstrategy == 2, 'final strategy holds — no more rotation')
    "#,
    );
}

/// Strategy-number validation (parity errors): zero/negative number,
/// gaps, missing tag.
#[test]
fn circular_strategy_number_validation() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- strategy 0 → invalid
        local ok1, err1 = pcall(circular, nil, mk_desync({
            func_instance = 'circular',
            plan = { mk_instance(1, 'inst1', { strategy = 0 }) },
        }))
        assert(not ok1, 'strategy 0 must error')
        assert(string.find(err1, "strategy number '0' is invalid", 1, true), 'zero error: ' .. tostring(err1))
        -- gap (1, 3) → not allowed
        local ok2, err2 = pcall(circular, nil, mk_desync({
            func_instance = 'circular',
            plan = {
                mk_instance(1, 'inst1', { strategy = 1 }),
                mk_instance(2, 'inst2', { strategy = 3 }),
            },
        }))
        assert(not ok2, 'gap must error')
        assert(string.find(err2, 'gaps are not allowed', 1, true), 'gap error: ' .. tostring(err2))
        -- missing strategy tag → ctstrategy 0 → the tag error
        local ok3, err3 = pcall(circular, nil, mk_desync({
            func_instance = 'circular',
            plan = { mk_instance(1, 'inst1', {}) },
        }))
        assert(not ok3, 'missing strategy tag must error')
        assert(string.find(err3, 'add strategy=N tag', 1, true), 'tag error: ' .. tostring(err3))
    "#,
    );
}

// ---------------------------------------------------------------------------
// stopif — conditional plan clear
// ---------------------------------------------------------------------------

/// iff-true: the plan is cleared (the instances never execute —
/// stopif takes over and drops the rest); iff-false: the plan stays
/// untouched («allow other orchestrator to finish the plan» — the
/// driver replays it manually to prove the rest survives).
#[test]
fn stopif_clears_or_keeps_plan_by_iff() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- iff true → clear
        local d = mk_desync({
            func_instance = 'stopif_inst',
            arg = { iff = 'cond_true' },
            plan = { mk_instance(1, 'i1', {}), mk_instance(2, 'i2', {}) },
        })
        stopif(nil, d)
        assert(#d.plan == 0, 'plan cleared on iff-true')
        assert(#spy_calls == 0, 'stopif-true executes nothing itself')
        -- iff false → untouched
        spy_calls = {}
        local d2 = mk_desync({
            func_instance = 'stopif_inst',
            arg = { iff = 'cond_false' },
            plan = { mk_instance(1, 'i1', {}), mk_instance(2, 'i2', {}) },
        })
        stopif(nil, d2)
        assert(#d2.plan == 2, 'plan untouched on iff-false')
        assert(#spy_calls == 0, 'nothing executed yet')
        local verdict = replay_execution_plan(d2)
        assert(verdict == VERDICT_PASS, 'replay verdict')
        assert(#spy_calls == 2 and spy_calls[1] == 'i1' and spy_calls[2] == 'i2', 'the rest survived')
    "#,
    );
}

/// iff validation (parity `require_iff`): missing function name and
/// invalid (non-function) name both raise.
#[test]
fn stopif_requires_valid_iff() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local ok1, err1 = pcall(stopif, nil, mk_desync({
            func_instance = 'stopif_inst', arg = {}, plan = {},
        }))
        assert(not ok1, 'missing iff must error')
        assert(string.find(err1, "missing 'iff' function", 1, true), 'missing error: ' .. tostring(err1))
        local ok2, err2 = pcall(stopif, nil, mk_desync({
            func_instance = 'stopif_inst', arg = { iff = 'no_such_func' }, plan = {},
        }))
        assert(not ok2, 'invalid iff must error')
        assert(string.find(err2, "invalid 'iff' function 'no_such_func'", 1, true), 'invalid error: ' .. tostring(err2))
    "#,
    );
}

// ---------------------------------------------------------------------------
// repeater — repeated instance execution
// ---------------------------------------------------------------------------

/// repeats × instances with plan rollback, then the remaining plan
/// replays (parity test-case shape: repeats=2, instances=2 over
/// [v1,v2,v3] → calls 1,2 twice, then 3 once; plan drained).
#[test]
fn repeater_repeats_then_replays_rest() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'repeater_inst',
            arg = { repeats = 2, instances = 2 },
            plan = {
                mk_instance(1, 'i1', { v = 1 }),
                mk_instance(2, 'i2', { v = 2 }),
                mk_instance(3, 'i3', { v = 3 }),
            },
        })
        local verdict = repeater(nil, d)
        assert(verdict == VERDICT_PASS, 'verdict')
        local expect = { 'i1', '1', 'i2', '2', 'i1', '1', 'i2', '2', 'i3', '3' }
        assert(#spy_calls == #expect, 'call count: ' .. #spy_calls .. ' != ' .. #expect)
        for i, v in ipairs(expect) do
            assert(spy_calls[i] == v, 'call ' .. i .. ': expected ' .. v .. ', got ' .. tostring(spy_calls[i]))
        end
        assert(#d.plan == 0, 'plan drained after the replay')
    "#,
    );
}

/// `stop` argument: after the repeats the repeated instances are
/// removed but the remaining plan is NOT replayed (parity: `stop` —
/// «do not replay remaining execution plan»).
#[test]
fn repeater_stop_keeps_remaining_plan() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'repeater_inst',
            arg = { repeats = 2, instances = 2, stop = '' },
            plan = {
                mk_instance(1, 'i1', { v = 1 }),
                mk_instance(2, 'i2', { v = 2 }),
                mk_instance(3, 'i3', { v = 3 }),
            },
        })
        local verdict = repeater(nil, d)
        assert(verdict == VERDICT_PASS, 'verdict')
        -- repeats only: 1,2 twice — no replay of v3
        local expect = { 'i1', '1', 'i2', '2', 'i1', '1', 'i2', '2' }
        assert(#spy_calls == #expect, 'call count: ' .. #spy_calls)
        for i, v in ipairs(expect) do
            assert(spy_calls[i] == v, 'call ' .. i .. ': expected ' .. v)
        end
        assert(#d.plan == 1, 'the remaining plan stays (stop)')
    "#,
    );
}

/// iff break (the condition fails before the first repeat → the
/// repeated instances are removed and the rest replays) + missing
/// `repeats` error (parity).
#[test]
fn repeater_iff_break_and_missing_repeats() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- iff false → break before repeating; the rest replays
        local d = mk_desync({
            func_instance = 'repeater_inst',
            arg = { repeats = 3, instances = 2, iff = 'cond_false' },
            plan = {
                mk_instance(1, 'i1', { v = 1 }),
                mk_instance(2, 'i2', { v = 2 }),
                mk_instance(3, 'i3', { v = 3 }),
            },
        })
        repeater(nil, d)
        assert(#spy_calls == 2 and spy_calls[1] == 'i3', 'only v3 replayed after the iff break')
        -- missing repeats → error
        local ok, err = pcall(repeater, nil, mk_desync({
            func_instance = 'repeater_inst', arg = {}, plan = {},
        }))
        assert(not ok, 'missing repeats must error')
        assert(string.find(err, "repeater: missing 'repeats'", 1, true), 'error: ' .. tostring(err))
        -- invalid iff → error
        local ok2, err2 = pcall(repeater, nil, mk_desync({
            func_instance = 'repeater_inst',
            arg = { repeats = 1, iff = 'no_such_func' },
            plan = { mk_instance(1, 'i1', {}) },
        }))
        assert(not ok2, 'invalid iff must error')
        assert(string.find(err2, "invalid 'iff' function 'no_such_func'", 1, true), 'error: ' .. tostring(err2))
    "#,
    );
}

// ---------------------------------------------------------------------------
// per_instance_condition — per-instance conditional execution
// ---------------------------------------------------------------------------

/// Preapply proof: the cond function reads the INSTANCE args (the
/// plan was applied before the cond call); instances without `cond`
/// are skipped (parity DLOG «no 'cond' arg ... skipping»).
#[test]
fn per_instance_condition_cond_and_preapply() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'pic_inst',
            plan = {
                mk_instance(1, 'a', { flag = 'yes' }),
                mk_instance(2, 'b', { flag = 'no' }),
                mk_instance(3, 'c', {}),
            },
        })
        -- cond='cond_arg_flag' per instance: set via the arg table the
        -- instance carries (the orchestrator reads instance.arg.cond)
        d.plan[1].arg.cond = 'cond_arg_flag'
        d.plan[2].arg.cond = 'cond_arg_flag'
        local verdict = per_instance_condition(nil, d)
        assert(verdict == VERDICT_PASS, 'verdict')
        assert(#spy_calls == 1 and spy_calls[1] == 'a', 'only the cond-true instance executed (preapply proof)')
        assert(#d.plan == 0, 'plan drained')
    "#,
    );
}

/// `instances` cap: only the first N instances get the conditional
/// treatment; the rest replays UNCONDITIONALLY (parity: «executing
/// remaining N instance(s) unconditionally» — replay_execution_plan
/// does not consult conds).
#[test]
fn per_instance_condition_instances_cap_replays_rest() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'pic_inst',
            arg = { instances = 1 },
            plan = {
                mk_instance(1, 'a', { flag = 'yes', cond = 'cond_arg_flag' }),
                mk_instance(2, 'b', { flag = 'no', cond = 'cond_arg_flag' }),
                mk_instance(3, 'c', {}),
            },
        })
        per_instance_condition(nil, d)
        -- a: cond true → executed; b, c: replayed unconditionally
        assert(#spy_calls == 3, 'all three executed, got ' .. #spy_calls)
        assert(spy_calls[1] == 'a' and spy_calls[2] == 'b' and spy_calls[3] == 'c', 'order: a, b, c')
    "#,
    );
}

/// `cond_neg` inverts the condition result (parity `logical_xor`
/// with the bare-flag `""` shape — truthy, so the inversion holds);
/// invalid cond name raises.
#[test]
fn per_instance_condition_neg_and_invalid_cond() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local d = mk_desync({
            func_instance = 'pic_inst',
            plan = {
                mk_instance(1, 'a', { cond = 'cond_true' }),
                mk_instance(2, 'b', { cond = 'cond_true', cond_neg = '' }),
            },
        })
        per_instance_condition(nil, d)
        assert(#spy_calls == 1 and spy_calls[1] == 'a', 'cond_neg inverts: only a executed')
        -- invalid cond name → error
        local ok, err = pcall(per_instance_condition, nil, mk_desync({
            func_instance = 'pic_inst',
            plan = { mk_instance(1, 'x', { cond = 'no_such_cond' }) },
        }))
        assert(not ok, 'invalid cond must error')
        assert(string.find(err, "invalid 'iff' function 'no_such_cond'", 1, true), 'error: ' .. tostring(err))
    "#,
    );
}

// ---------------------------------------------------------------------------
// failure counter — threshold, duplicate guard, maxtime window
// ---------------------------------------------------------------------------

/// `automate_failure_counter` parity: threshold reached → true +
/// counter reset; duplicate in the same connection not counted;
/// maxtime window exceeded → counter reset before counting (fake
/// clock).
#[test]
fn failure_counter_threshold_duplicate_and_maxtime() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        local fake_now = 1000
        os.time = function() return fake_now end
        -- threshold + reset (ONE crec across the counted calls)
        local hrec = {}
        local crec = {}
        assert(automate_failure_counter(hrec, crec, 3, 60) == false)
        assert(hrec.failure_counter == 1, 'first failure counted')
        -- duplicate in the SAME connection: NOT counted (crec.failure)
        assert(automate_failure_counter(hrec, crec, 3, 60) == false)
        assert(hrec.failure_counter == 1, 'duplicate not counted')
        -- fresh connections keep counting → threshold
        assert(automate_failure_counter(hrec, {}, 3, 60) == false)
        assert(hrec.failure_counter == 2)
        assert(automate_failure_counter(hrec, {}, 3, 60) == true)
        assert(hrec.failure_counter == nil, 'counter reset on threshold')
        -- maxtime window: within → counted; exceeded → reset first
        local h2 = { failure_time_last = 1000, failure_counter = 2 }
        fake_now = 1004 -- 1004 > 1000+5? NO → counted
        assert(automate_failure_counter(h2, {}, 5, 5) == false)
        assert(h2.failure_counter == 3, 'within window: counted')
        fake_now = 1010 -- 1010 > 1004+5 = 1009 → reset
        assert(automate_failure_counter(h2, {}, 5, 5) == false)
        assert(h2.failure_counter == 1, 'window exceeded: counter reset before counting')
        -- explicit reset helper
        automate_failure_counter_reset(h2)
        assert(h2.failure_counter == nil, 'reset helper clears the counter')
    "#,
    );
}

// ---------------------------------------------------------------------------
// standard detectors — TCP/UDP shapes
// ---------------------------------------------------------------------------

/// `standard_failure_detector` TCP shapes: incoming RST within the
/// inseq window triggers; beyond the window not; `no_rst` disables;
/// seq 0 guarded out; retransmission counting via `is_retransmission`
/// (uppos_prev >= pos) with the crec.retrans threshold; non-
/// retransmission outgoing packets not counted.
#[test]
fn standard_failure_detector_tcp_shapes() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- RST within window (default inseq 4096)
        assert(standard_failure_detector(rst_failure_desync(100), {}) == true)
        -- beyond window: not counted
        assert(standard_failure_detector(rst_failure_desync(5000), {}) == false)
        -- seq 0: the seq>=1 guard
        assert(standard_failure_detector(rst_failure_desync(0), {}) == false)
        -- no_rst disables the trigger
        local d = rst_failure_desync(100)
        d.arg.no_rst = true
        assert(standard_failure_detector(d, {}) == false)
        -- retransmissions: outgoing payload within maxseq, uppos_prev >= pos
        local function retrans_desync()
            local dd = mk_desync({
                outgoing = true,
                dis = { tcp = { th_flags = TH_ACK }, payload = 'abc' },
                arg = { retrans = 2 },
            })
            dd.track.pos.direct.tcp.rseq = 100
            dd.track.pos.direct.tcp.uppos_prev = 200
            dd.track.pos.direct.tcp.pos = 100
            return dd
        end
        local crec_r = {}
        assert(standard_failure_detector(retrans_desync(), crec_r) == false)
        assert(crec_r.retrans == 1, 'first retransmission counted')
        assert(standard_failure_detector(retrans_desync(), crec_r) == true)
        assert(crec_r.retrans == 2, 'threshold reached on the second')
        -- non-retransmission outgoing: not counted
        local dd3 = retrans_desync()
        dd3.track.pos.direct.tcp.uppos_prev = 50 -- 50 >= 100? NO
        local crec_n = {}
        assert(standard_failure_detector(dd3, crec_n) == false)
        assert(crec_n.retrans == nil, 'non-retransmission not counted')
    "#,
    );
}

/// `standard_failure_detector` UDP shapes: too much out with too
/// few in triggers (pcounter direct/reverse); enough in does not.
#[test]
fn standard_failure_detector_udp_shapes() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- out 5 >= udp_out 4, in 0 <= udp_in 1 → trigger
        local du = mk_desync({ outgoing = true, dis = { udp = {} } })
        du.track.pos.direct.pcounter = 5
        du.track.pos.reverse.pcounter = 0
        assert(standard_failure_detector(du, {}) == true)
        -- in 2 > udp_in 1 → no trigger
        local du2 = mk_desync({ outgoing = true, dis = { udp = {} } })
        du2.track.pos.direct.pcounter = 5
        du2.track.pos.reverse.pcounter = 2
        assert(standard_failure_detector(du2, {}) == false)
    "#,
    );
}

/// `standard_success_detector` shapes: outgoing seq beyond maxseq,
/// incoming seq beyond inseq, UDP in-count beyond udp_in; within
/// windows → no success.
#[test]
fn standard_success_detector_shapes() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- outgoing beyond maxseq (32768)
        local so = mk_desync({ outgoing = true, dis = { tcp = { th_flags = TH_ACK } } })
        so.track.pos.direct.tcp.rseq = 40000
        assert(standard_success_detector(so, {}) == true)
        -- incoming beyond inseq (4096)
        local si = mk_desync({ outgoing = false, dis = { tcp = { th_flags = TH_ACK } } })
        si.track.pos.direct.tcp.rseq = 5000
        assert(standard_success_detector(si, {}) == true)
        -- within windows: no success
        local sn = mk_desync({ outgoing = false, dis = { tcp = { th_flags = TH_ACK } } })
        sn.track.pos.direct.tcp.rseq = 100
        assert(standard_success_detector(sn, {}) == false)
        -- UDP incoming count beyond udp_in
        local su = mk_desync({ outgoing = false, dis = { udp = {} } })
        su.track.pos.direct.pcounter = 2
        assert(standard_success_detector(su, {}) == true)
    "#,
    );
}

/// `automate_failure_check` integration: success resets the counter
/// and latches `crec.nocheck` (further checks short-circuit); failure
/// path counts toward the threshold; custom detector names via args.
#[test]
fn failure_check_success_reset_and_nocheck() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- success path: counter reset + nocheck latch
        local hrec = { failure_counter = 2 }
        local d = mk_desync({
            func_instance = 'chk',
            outgoing = false,
            dis = { tcp = { th_flags = TH_ACK } },
        })
        d.track.pos.direct.tcp.rseq = 5000 -- beyond inseq → success
        local crec = automate_conn_record(d)
        assert(automate_failure_check(d, hrec, crec) == false)
        assert(hrec.failure_counter == nil, 'success reset the counter')
        assert(crec.nocheck == true, 'nocheck latched')
        -- nocheck short-circuits even a failing packet
        d.dis.tcp.th_flags = TH_RST
        d.track.pos.direct.tcp.rseq = 100
        assert(automate_failure_check(d, hrec, crec) == false)
        assert(hrec.failure_counter == nil, 'nocheck: counter untouched')
        -- failure path: counts toward the threshold (fails=1 → immediate)
        local h2 = {}
        local d2 = rst_failure_desync(100)
        d2.arg = { fails = 1 }
        local crec2 = automate_conn_record(d2)
        assert(automate_failure_check(d2, h2, crec2) == true)
        assert(h2.failure_counter == nil, 'threshold reached → reset')
        -- custom failure detector by name
        _G.my_fail_detector = function(desync) return desync.arg.det_fail == 'yes' end
        local d3 = mk_desync({ func_instance = 'chk3', arg = { failure_detector = 'my_fail_detector', fails = 1 } })
        d3.arg.det_fail = 'yes'
        local h3 = {}
        assert(automate_failure_check(d3, h3, automate_conn_record(d3)) == true)
        -- invalid detector name → error
        local ok, err = pcall(automate_failure_check, mk_desync({
            func_instance = 'chk4', arg = { failure_detector = 'no_such_detector' },
        }), {}, {})
        assert(not ok, 'invalid detector must error')
        assert(string.find(err, "invalid failure detector function", 1, true), 'error: ' .. tostring(err))
    "#,
    );
}

// ---------------------------------------------------------------------------
// host record + hostkey
// ---------------------------------------------------------------------------

/// `standard_hostkey` variants: hostname as-is; nld cut; nld
/// fallback (domain shorter than NLD); reqhost (no hostname → nil);
/// IP fallback via host_ip/ntop; hostname_is_ip skips the nld cut.
#[test]
fn standard_hostkey_variants() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- hostname as-is
        local d1 = mk_desync({ track = { hostname = 'example.com', lua_state = {} } })
        assert(standard_hostkey(d1) == 'example.com')
        -- nld cut (parity dissect_nld: last NLD levels)
        local d2 = mk_desync({
            track = { hostname = 'static.intranet.microsoft.com', lua_state = {} },
            arg = { nld = 2 },
        })
        assert(standard_hostkey(d2) == 'microsoft.com')
        -- nld fallback: domain shorter than NLD → dissect_nld nil → original
        local d3 = mk_desync({
            track = { hostname = 'com', lua_state = {} },
            arg = { nld = 2 },
        })
        assert(standard_hostkey(d3) == 'com')
        -- reqhost: no hostname → nil (do not work with ip)
        local d4 = mk_desync({ track = { lua_state = {} }, arg = { reqhost = true } })
        assert(standard_hostkey(d4) == nil)
        -- IP fallback (no hostname, no reqhost)
        local d5 = mk_desync({ track = { lua_state = {} }, target_ip = '93.184.216.34' })
        assert(standard_hostkey(d5) == '93.184.216.34')
        -- hostname_is_ip: the nld cut is skipped
        local d6 = mk_desync({
            track = { hostname = '1.2.3.4', hostname_is_ip = true, lua_state = {} },
            arg = { nld = 2 },
        })
        assert(standard_hostkey(d6) == '1.2.3.4')
    "#,
    );
}

/// `automate_host_record`: key sharing across instances (same `key`
/// arg → same record), default askey = func_instance, custom
/// hostkey function, invalid hostkey function error, honest nil when
/// no key is available (DLOG «host record key unavailable»).
#[test]
fn host_record_key_sharing_and_errors() {
    let rt = orchestrator_runtime(None);
    eval_driver(
        &rt,
        r#"
        -- key sharing: two instances, same key → same record
        local d1 = mk_desync({ func_instance = 'inst_a', arg = { key = 'shared' } })
        local d2 = mk_desync({ func_instance = 'inst_b', arg = { key = 'shared' } })
        local r1 = automate_host_record(d1)
        local r2 = automate_host_record(d2)
        assert(r1 == r2, 'same key → same host record')
        assert(autostate['shared']['example.com'] == r1, 'storage layout autostate[key][hostkey]')
        -- default askey = func_instance
        local d3 = mk_desync({ func_instance = 'solo' })
        local r3 = automate_host_record(d3)
        assert(autostate['solo']['example.com'] == r3)
        -- custom hostkey function by name
        _G.my_hostkey = function(desync) return 'custom-key' end
        local d4 = mk_desync({ func_instance = 'custom', arg = { hostkey = 'my_hostkey' } })
        local r4 = automate_host_record(d4)
        assert(autostate['custom']['custom-key'] == r4)
        -- invalid hostkey function → error
        local ok, err = pcall(automate_host_record, mk_desync({
            func_instance = 'bad', arg = { hostkey = 'no_such_func' },
        }))
        assert(not ok, 'invalid hostkey must error')
        assert(string.find(err, "invalid hostkey function 'no_such_func'", 1, true), 'error: ' .. tostring(err))
        -- no key available (no hostname, no target ip) → honest nil
        local d5 = mk_desync({ func_instance = 'nokey', track = { lua_state = {} } })
        assert(automate_host_record(d5) == nil)
    "#,
    );
}

// ---------------------------------------------------------------------------
// DLOG seam (decision D2 — the aeris-core::log binding is 10g)
// ---------------------------------------------------------------------------

/// The orchestrator lines reach the injected DLOG sink (parity: the
/// reference logs through the DLOG family). The concrete log-channel
/// binding (`aeris-core::log`) lands in 10g — this test proves the
/// seam carries the real scripts' lines.
#[test]
fn dlog_sink_receives_orchestrator_lines() {
    let sink = RecordingDlogSink::new();
    let rt = orchestrator_runtime(Some(sink.clone()));
    eval_driver(
        &rt,
        r#"
        -- circular first tick (unconditional «start from strategy 1»)
        local d = mk_desync({
            func_instance = 'circular',
            plan = { mk_instance(1, 'inst1', { strategy = 1 }) },
        })
        circular(nil, d)
        -- success detection (unconditional «automate: success detected»)
        local d2 = mk_desync({
            func_instance = 'chk',
            outgoing = false,
            dis = { tcp = { th_flags = TH_ACK } },
        })
        d2.track.pos.direct.tcp.rseq = 5000 -- beyond inseq → success
        automate_failure_check(d2, {}, automate_conn_record(d2))
    "#,
    );
    let lines = sink.lines();
    let has = |needle: &str| lines.iter().any(|(_, _, m)| m.contains(needle));
    assert!(
        has("circular: start from strategy 1"),
        "circular start line missing; got {} lines",
        lines.len()
    );
    assert!(
        has("automate: success detected"),
        "success line missing; got {} lines",
        lines.len()
    );
    // the DLOG family parity: these are LOG_DEBUG lines (condup false)
    assert!(
        lines
            .iter()
            .any(|(level, condup, m)| *level == DlogLevel::Debug
                && !condup
                && m.contains("circular: start from strategy 1")),
        "level/condup parity for the debug line"
    );
}
