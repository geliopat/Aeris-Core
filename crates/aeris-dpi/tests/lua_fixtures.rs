//! Lua compatibility fixtures: the pinned reference scripts loaded
//! into the sandbox (plan_stage10_dpi FACT, 27.12).
//!
//! Provenance (see also docs/UPSTREAM-LICENSES.md):
//!
//! | Fixture | SHA256 | Bytes | Source |
//! |---|---|---|---|
//! | zapret-lib.lua | e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944 | 96738 | bol-van/zapret2@b2be05b == Flowseal@25e5ea9 |
//! | zapret-antidpi.lua | 89f7185d50f9313fd0678ee71edfee96b1d5a88925226067824ee0396f2d9bee | 55907 | both upstreams |
//! | zapret-auto.lua | 9c38c9544ceb8d0914bbf4ef2d47ffee693c45f6d44017a2e533a972143425d6 | 23093 | bol-van/zapret2@b2be05b (absent in Flowseal@25e5ea9) |
//!
//! Per-artifact review (DEPENDENCY-POLICY rule 7): MIT on both
//! upstreams, hashes pinned, surface scanned — compatibility test
//! infrastructure only, NOT part of the product graph (D-47 pattern).
//!
//! The fixtures exercise the sandbox against REAL upstream scripts:
//! - loading `zapret-lib.lua` runs its executable top-level lines
//!   only: the compat gate (`NFQWS2_COMPAT_VER` — set by the host in
//!   real nfqws2, injected here as a prelude), HEXDUMP_DLOG_MAX,
//!   the bitnot constants and
//!   `math.randomseed(bitxor(getpid(), gettid(), clock_gettime()))`
//!   (the `gettid` counter shim, lib.rs divergence 21); everything
//!   else in the file is function definitions, so loading must
//!   SUCCEED;
//! - the synthetic blob stand-in covers `blobs.lua` (upstream file
//!   is 404 in both revisions — distribution content, seed for
//!   stage 12);
//! - the desync-call binding matches real function names defined by
//!   the scripts;
//! - sandbox escape surface (removed globals, pruned `os`/`io`,
//!   path confinement) is verified separately.

use std::path::PathBuf;

use aeris_dpi::blobs::BlobCollection;
use aeris_dpi::l7::L7PMask;
use aeris_dpi::lua::{LuaDesyncCall, LuaInitSource};
use aeris_dpi::lua_runtime::{LuaRuntime, LuaRuntimeConfig};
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

fn runtime() -> LuaRuntime {
    LuaRuntime::new(LuaRuntimeConfig::default()).expect("runtime new")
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
/// (the host sets it in real nfqws2); without the prelude the script
/// errors with its "Incompatible NFQWS2_COMPAT_VER" message.
const COMPAT_PRELUDE: &str = "NFQWS2_COMPAT_VER = 6\n";

/// Unwrap the mlua error chain to the bare runtime-error text (host
/// errors raised inside a chunk arrive as `CallbackError { traceback,
/// cause }`; divergence 21).
fn err_text(e: &mlua::Error) -> String {
    match e {
        mlua::Error::CallbackError { cause, .. } => err_text(cause),
        mlua::Error::RuntimeError(s) => s.clone(),
        other => other.to_string(),
    }
}

fn eval_bool(rt: &LuaRuntime, src: &str) -> bool {
    rt.lua()
        .load(src)
        .eval::<bool>()
        .unwrap_or_else(|e| panic!("eval {src:?}: {}", err_text(&e)))
}

/// All three reference scripts load into the sandbox and the real
/// functions they define are bound for the desync-call check.
#[test]
fn reference_scripts_load_and_bind() {
    let rt = runtime();
    let mut blobs = BlobCollection::with_defaults();
    // synthetic blobs.lua stand-in (upstream 404 — distribution
    // content; the name space is ours, not the upstream's)
    blobs
        .add_const("fixture_blob", vec![0xAA, 0xBB, 0xCC, 0xDD])
        .expect("add_const");
    let sources = [
        inline_source(COMPAT_PRELUDE),
        file_source("zapret-lib.lua"),
        file_source("zapret-antidpi.lua"),
        file_source("zapret-auto.lua"),
    ];
    // functions defined by the scripts (scan of the pinned files)
    let calls = [
        desync_call("luaexec"),          // zapret-lib.lua
        desync_call("orchestrate"),      // zapret-lib.lua
        desync_call("seq_ge"),           // zapret-lib.lua
        desync_call("standard_hostkey"), // zapret-auto.lua
    ];
    rt.init(&blobs, &sources, &calls)
        .expect("reference scripts must load");

    // top-level side effects of zapret-lib.lua ran:
    // bitnot constant — compare against the host function itself
    // (bit-width agnostic)
    assert!(eval_bool(&rt, "return NOT3 == bitnot(3)"));
    assert!(eval_bool(&rt, "return NOT7 == bitnot(7)"));
    // HEXDUMP_DLOG_MAX default
    assert!(eval_bool(&rt, "return HEXDUMP_DLOG_MAX == 32"));
    // synthetic blob registered as a Lua global string
    assert!(eval_bool(
        &rt,
        "return fixture_blob == string.char(170, 187, 204, 221)"
    ));
    // real functions are bound
    for name in ["luaexec", "orchestrate", "seq_ge", "standard_hostkey"] {
        assert!(
            eval_bool(&rt, &format!("return type({name}) == 'function'")),
            "{name} must be a function"
        );
    }
}

/// A `--lua-desync` name the reference scripts do NOT define fails
/// the init binding check (parity `lua_desync_functions_exist`).
#[test]
fn desync_binding_rejects_missing_names() {
    let rt = runtime();
    let blobs = BlobCollection::with_defaults();
    let sources = [inline_source(COMPAT_PRELUDE), file_source("zapret-lib.lua")];
    let err = rt
        .init(
            &blobs,
            &sources,
            &[desync_call("definitely_not_a_function")],
        )
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "desync function 'definitely_not_a_function' does not exist"
    );
}

/// Sandbox escape surface against the reference hardening target:
/// removed globals, pruned `os`/`io`, mode whitelist and path
/// confinement (divergence 16 — stricter than upstream).
#[test]
fn sandbox_blocks_reference_script_escapes() {
    let dir = std::env::temp_dir().join("aeris-lua-fixture-sandbox");
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = LuaRuntimeConfig {
        writable_dir: Some(dir.clone()),
        ..LuaRuntimeConfig::default()
    };
    let rt = LuaRuntime::new(cfg).unwrap();

    // removed globals (reference blacklist parity)
    for gone in ["dofile", "loadfile", "package", "require", "debug"] {
        let v: mlua::Value = rt.lua().globals().get(gone).unwrap();
        assert!(v.is_nil(), "{gone} must be removed");
    }
    // os pruned to {getenv, time}; io.popen gone
    let os = rt.lua().globals().get::<mlua::Table>("os").unwrap();
    assert!(!os.contains_key("execute").unwrap());
    let io = rt.lua().globals().get::<mlua::Table>("io").unwrap();
    assert!(!io.contains_key("popen").unwrap());

    // mode whitelist
    let e = rt
        .lua()
        .load("return io.open('inside.txt', 'r')")
        .exec()
        .unwrap_err();
    assert!(
        err_text(&e).contains("io.open: mode must be \"rb\" or \"wb\""),
        "mode error: {e:?}"
    );
    // absolute path outside the writable dir
    let outside = if cfg!(windows) {
        "C:\\Windows\\aeris-fixture-evil.txt"
    } else {
        "/etc/aeris-fixture-evil.txt"
    };
    let e = rt
        .lua()
        .load(format!("return io.open({outside:?}, 'rb')"))
        .exec()
        .unwrap_err();
    assert!(
        err_text(&e).contains("sandbox: path"),
        "confinement error: {e:?}"
    );
    // relative traversal out of the writable dir (forward slashes:
    // valid Lua string literal AND a Win32 separator for std::path)
    let e = rt
        .lua()
        .load("return io.open('../../../aeris-fixture-evil.txt', 'rb')")
        .exec()
        .unwrap_err();
    assert!(
        err_text(&e).contains("sandbox: path"),
        "traversal error: {e:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Gzip branch end-to-end on a real reference script: the runtime
/// probes the gzip magic (regardless of the passed suffix), decodes
/// and executes (parity `z_readfile`; divergence 14 superset).
#[test]
fn gzip_reference_script_loads() {
    let plain = std::fs::read(fixtures_dir().join("zapret-auto.lua")).unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write;
    encoder.write_all(&plain).unwrap();
    let gz = encoder.finish().unwrap();
    let dir = std::env::temp_dir().join("aeris-lua-fixture-gz");
    std::fs::create_dir_all(&dir).unwrap();
    // the runtime appends ".gz" when the plain path is absent
    let base = dir.join("aeris-fixture-zapret-auto.lua");
    std::fs::write(format!("{}.gz", base.display()), &gz).unwrap();

    let rt = runtime();
    let blobs = BlobCollection::with_defaults();
    let sources = [LuaInitSource {
        raw: format!("@{}", base.display()),
    }];
    // zapret-auto.lua defines standard_hostkey at top level; no
    // compat gate in this file
    rt.init(&blobs, &sources, &[desync_call("standard_hostkey")])
        .expect("gz reference script must load");
    assert!(eval_bool(
        &rt,
        "return type(standard_hostkey) == 'function'"
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Auto-hostlist append shape (fixture (г)): the runtime-side
/// appender writes one host per line (parity `append_to_list_file`;
/// the packet-path verdict wiring lands in slice 10e).
#[test]
fn auto_list_append_fixture_shape() {
    let dir = std::env::temp_dir().join("aeris-lua-fixture-autohost");
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("hostlist-auto.txt");
    std::fs::write(&list, "example.com\n").unwrap();

    aeris_dpi::sources::append_auto_host(&list, "appended.example").unwrap();
    let text = std::fs::read_to_string(&list).unwrap();
    assert!(text.contains("appended.example"));
    let _ = std::fs::remove_dir_all(&dir);
}
