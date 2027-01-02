//! Lua compatibility fixtures: the pinned reference scripts loaded
//! into the sandbox (plan_stage10_dpi FACT, 27.12).
//!
//! Provenance (see also docs/UPSTREAM-LICENSES.md):
//!
//! | Fixture | SHA256 | Bytes | Source |
//! |---|---|---|---|
//! | zapret-lib.lua | e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944 | 96738 | bol-van/zapret2@b2be05b == Flowseal@25e5ea9 |
//! | zapret-antidpi.lua | cd02e6a420a86e713547f6a79ded8a7d12dcedf996da91368046717a30b1f69e | 58209 | both upstreams (pin¹); current bytes carry local diagnostic probes |
//! | zapret-auto.lua | 9c38c9544ceb8d0914bbf4ef2d47ffee693c45f6d44017a2e533a972143425d6 | 23093 | bol-van/zapret2@b2be05b (absent in Flowseal@25e5ea9) |
//! | blobs.lua | 6894e66aa1814ee6808363b7eb6ae63c9261e90c4a655604c60ebe07ac735e0c | 3420 | Flowseal@25e5ea9 ONLY (404 in zapret2@b2be05b); current bytes add the tls_retext blob¹ |
//! | wssize-retry.lua | e7741078ea28d4100c0ccf1c2e308a740ceb2c35494001a810179f8a27926200 | 3132 | Flowseal@25e5ea9 (strategy companion script) |
//!
//! ¹ AUD-T5-12: the pin-time upstream hashes (`89f7185d…`/55907 B for
//! zapret-antidpi.lua, `86365d08…`/3368 B for blobs.lua) were
//! byte-exact at Core `6bc0750`, but the fixtures were changed after
//! the pin — antidpi: local diagnostic probes (commits `4223887`,
//! `11a3bce`); blobs: the `tls_retext` blob from the reference
//! distribution (commit `ebf1d43`). The table above records the
//! CURRENT bytes (verified by
//! `fixture_integrity_matches_recorded_provenance`); the pin-time
//! upstream hashes live in docs/UPSTREAM-LICENSES.md as history.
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
//! - the desync-call binding covers ALL `--lua-desync` names used by
//!   the pinned Flowseal strategies (fixture (б)): `fake`,
//!   `multisplit`, `multidisorder`, `wssize_fixer` (zapret-antidpi)
//!   and `wssize_first_retry` (wssize-retry);
//! - `blobs.lua` is the real distribution blob LOADER: its top level
//!   `io.open`s one external `.bin` file per blob name and errors
//!   when any is missing — it is exercised against synthetic `.bin`
//!   content in a dedicated test (negative + positive); the
//!   `--blob`-parameter mechanism itself is covered by the synthetic
//!   stand-in in the load test and by the `blobs` unit suite;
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

/// All reference scripts load into the sandbox and the real
/// functions they define are bound for the desync-call check.
/// Covers fixture (б): EVERY `--lua-desync` name used by the pinned
/// Flowseal strategies (tests/flowseal_fixtures.rs) must exist after
/// the script set loads.
#[test]
fn reference_scripts_load_and_bind() {
    let rt = runtime();
    let mut blobs = BlobCollection::with_defaults();
    // synthetic stand-in for the `--blob` PARAMETER mechanism (the
    // real distribution loader blobs.lua is exercised in
    // `blobs_lua_distribution_loader` below; the name space here is
    // ours, not the upstream's)
    blobs
        .add_const("fixture_blob", vec![0xAA, 0xBB, 0xCC, 0xDD])
        .expect("add_const");
    let sources = [
        inline_source(COMPAT_PRELUDE),
        file_source("zapret-lib.lua"),
        file_source("zapret-antidpi.lua"),
        file_source("zapret-auto.lua"),
        file_source("wssize-retry.lua"),
    ];
    // functions defined by the scripts (scan of the pinned files)
    let mut calls = vec![
        desync_call("luaexec"),          // zapret-lib.lua
        desync_call("orchestrate"),      // zapret-lib.lua
        desync_call("seq_ge"),           // zapret-lib.lua
        desync_call("standard_hostkey"), // zapret-auto.lua
    ];
    // fixture (б): the Flowseal strategy desync names
    calls.push(desync_call("fake")); // zapret-antidpi.lua
    calls.push(desync_call("multisplit")); // zapret-antidpi.lua
    calls.push(desync_call("multidisorder")); // zapret-antidpi.lua
    calls.push(desync_call("wssize_fixer")); // zapret-antidpi.lua
    calls.push(desync_call("wssize_first_retry")); // wssize-retry.lua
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
    for name in [
        "luaexec",
        "orchestrate",
        "seq_ge",
        "standard_hostkey",
        "fake",
        "multisplit",
        "multidisorder",
        "wssize_fixer",
        "wssize_first_retry",
    ] {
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

/// The real distribution blob loader (`blobs.lua`, Flowseal@25e5ea9
/// ONLY — 404 in zapret2@b2be05b): its top level `io.open`s one
/// external `.bin` per blob name and aggregates failures into its
/// own `error(...)`. The fixture proves the guarded `io.open`
/// interop with real distribution code: a missing file INSIDE the
/// writable dir returns nil+err (the script collects and reports
/// it — divergence 16 raises only for confinement violations), and
/// with synthetic content present every blob global is set.
///
/// Assumes `EXEDIR` is unset (a distribution variable set by the
/// Flowseal BAT layer, not a system one; the script appends it to
/// its folder search list).
#[test]
fn blobs_lua_distribution_loader() {
    // file names copied byte-exact from the fixture's `blobs` table;
    // the CONTENT is synthetic (distribution .bin bytes are
    // per-distribution resources — stage 12 seed, NOT upstream
    // artifacts of this repo)
    let bins = [
        "ACTIVE_DISCORD_UDP.bin",
        "ACTIVE_GAME_UDP.bin",
        "quic_initial_4pda_to.bin",
        "quic_initial_5ka_ru.bin",
        "quic_initial_lemana_pro.bin",
        "quic_initial_rutube_ru.bin",
        "quic_initial_steam_chat_com.bin",
        "quic_initial_steamcommunity_com.bin",
        "quic_initial_steamstatic_com.bin",
        "quic_initial_tencent_com.bin",
        "quic_initial_www_google_com.bin",
        "quic_initial_www_google_com_2.bin",
        "quic_initial_www_google_com_3.bin",
        "stun.bin",
        "stun2.bin",
        "tls_clienthello_4pda_to.bin",
        "tls_clienthello_5ka_ru.bin",
        "tls_clienthello_awswaf_com.bin",
        "tls_clienthello_max_ru.bin",
        "tls_clienthello_retext_ai.bin",
        "tls_clienthello_sochi_park.bin",
        "tls_clienthello_steam_chat_com.bin",
        "tls_clienthello_steamstatic_com.bin",
        "tls_clienthello_teamspeak_com.bin",
        "tls_clienthello_www_google_com.bin",
        "tls_clienthello_www_google_com_2.bin",
        "tls_clienthello_www_google_com_3.bin",
        "tls_clienthello_www_sferum_ru.bin",
    ];
    let dir = std::env::temp_dir().join("aeris-lua-fixture-blobs");
    std::fs::create_dir_all(&dir).unwrap();

    // negative: empty writable dir -> every load fails -> the
    // script's own aggregated error (nil+err interop, no raise)
    let rt = LuaRuntime::new(LuaRuntimeConfig {
        writable_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    let err = rt
        .init(&BlobCollection::new(), &[file_source("blobs.lua")], &[])
        .unwrap_err();
    assert!(
        err.to_string().contains("blobs.lua: 28 of 28 blobs failed"),
        "negative path must surface the script error: {err}"
    );
    // AUD-T5-05: агрегат несёт ОСМЫСЛЕННУЮ причину по каждому файлу
    // (второй ретёрн io.open `nil, err` доходит до скрипта — раньше
    // `call::<Value>` терял err и в агрегате было «... : nil»)
    assert!(
        !err.to_string().contains(": nil"),
        "per-file reason must be the io.open error text, not nil: {err}"
    );
    assert!(
        err.to_string().contains("ACTIVE_DISCORD_UDP.bin"),
        "per-file reason must name the missing resource: {err}"
    );

    // positive: synthetic content for every blob file
    for name in bins {
        std::fs::write(dir.join(name), format!("synthetic {name}")).unwrap();
    }
    let rt2 = LuaRuntime::new(LuaRuntimeConfig {
        writable_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    rt2.init(&BlobCollection::new(), &[file_source("blobs.lua")], &[])
        .expect("blobs.lua must load with content present");
    for name in ["tls_google", "quic_google", "ACTIVE_DISCORD", "stun"] {
        assert!(
            eval_bool(
                &rt2,
                &format!("return type({name}) == 'string' and #{name} > 0")
            ),
            "{name} must be a non-empty string global"
        );
    }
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

/// AUD-T5-12 регрессия: побайтовая целостность фикстур. Таблица
/// provenance (заголовок этого файла + docs/UPSTREAM-LICENSES.md)
/// закрепляет ТЕКУЩИЕ байты — дрейф без обновления таблицы =
/// провал теста. `zapret-antidpi.lua` и `blobs.lua` намеренно
/// отклонились от апстрим-пина (диагностические пробы `4223887`/
/// `11a3bce`; блоб `tls_retext` `ebf1d43`) — апстрим-пины сохранены
/// в UPSTREAM-LICENSES.md как исторические; возврат к побайтовой
/// точности апстрима — отдельное решение с повторной скачкой.
#[test]
fn fixture_integrity_matches_recorded_provenance() {
    use sha2::{Digest, Sha256};

    // (имя, ожидаемый SHA-256 текущих байт, ожидаемый размер)
    const EXPECTED: &[(&str, &str, u64)] = &[
        (
            "zapret-lib.lua",
            "e5a0e83ca363f8df8ff8e7460fa1dc5e3b4a930932be1048593a9465fffbd944",
            96738,
        ),
        (
            "zapret-antidpi.lua",
            "cd02e6a420a86e713547f6a79ded8a7d12dcedf996da91368046717a30b1f69e",
            58209,
        ),
        (
            "zapret-auto.lua",
            "9c38c9544ceb8d0914bbf4ef2d47ffee693c45f6d44017a2e533a972143425d6",
            23093,
        ),
        (
            "blobs.lua",
            "6894e66aa1814ee6808363b7eb6ae63c9261e90c4a655604c60ebe07ac735e0c",
            3420,
        ),
        (
            "wssize-retry.lua",
            "e7741078ea28d4100c0ccf1c2e308a740ceb2c35494001a810179f8a27926200",
            3132,
        ),
    ];

    for (name, expected_hash, expected_len) in EXPECTED {
        let path = fixtures_dir().join(name);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            panic!("фикстура {name} недоступна ({e}) — побайтовая привязка нарушена")
        });
        assert_eq!(
            bytes.len() as u64,
            *expected_len,
            "размер фикстуры {name} дрейфует — обновить таблицу provenance"
        );
        let digest = Sha256::digest(&bytes);
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            actual, *expected_hash,
            "SHA-256 фикстуры {name} дрейфует — обновить таблицу provenance (и UPSTREAM-LICENSES.md)"
        );
    }
}
