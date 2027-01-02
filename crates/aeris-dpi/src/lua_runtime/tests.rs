//! Slice-10c parity suite for [`super::LuaRuntime`].
//!
//! Coverage map (journal «10c — ПЛАН» фикстуры (а)–(ж) subset +
//! registry parity): sandbox surface, constants, blobs, the io.open
//! guard + path confinement units, the full host-function registry
//! (bit/u*/bu*/swap/divint, brandom, parse_hex, bop, ntop/pton,
//! zstream, stat, time, DLOG family, system), the stub registry
//! surface, init ordering/scripts (inline + `@file` + `.gz` + magic,
//! exact chunk names), the desync-function check and `maybe_gc`.
//!
//! Error-text assertions unwrap the mlua `CallbackError` chain to the
//! bare runtime-error text (host errors raised inside a chunk arrive
//! wrapped; divergence 21).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::l7::L7PMask;
use crate::lua::LuaInitSource;
use crate::ranges::{RANGE_ALWAYS, RANGE_NEVER};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Unique temp directory; removed on Drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!("aeris-dpi-lua-{tag}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&path).expect("tempdir create");
        Self { path }
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Runtime with the recording sink injected.
fn sink_runtime(cfg: LuaRuntimeConfig) -> (LuaRuntime, RecordingDlogSink) {
    let sink = RecordingDlogSink::new();
    let cfg = LuaRuntimeConfig {
        dlog_sink: Arc::new(sink.clone()),
        ..cfg
    };
    let rt = LuaRuntime::new(cfg).expect("runtime new");
    (rt, sink)
}

/// Default runtime, init()'d with empty inputs; the sink is cleared so
/// tests start from a clean slate.
fn inited(cfg: LuaRuntimeConfig) -> (LuaRuntime, RecordingDlogSink) {
    let (rt, sink) = sink_runtime(cfg);
    rt.init(&BlobCollection::new(), &[], &[])
        .expect("empty init");
    sink.clear();
    (rt, sink)
}

fn inited_runtime() -> LuaRuntime {
    inited(LuaRuntimeConfig::default()).0
}

/// Unwrap the mlua error chain to the bare runtime-error text. Host
/// errors raised inside a chunk arrive as `CallbackError { traceback,
/// cause }`; the cause chain bottoms out in the exact text (divergence
/// 21). Other error kinds render via Display.
fn err_text(e: &LuaError) -> String {
    match e {
        LuaError::CallbackError { cause, .. } => err_text(cause),
        // the bare runtime text (parity script_error extraction)
        LuaError::RuntimeError(s) => s.clone(),
        other => other.to_string(),
    }
}

fn eval_i64(rt: &LuaRuntime, src: &str) -> i64 {
    rt.lua()
        .load(src)
        .eval::<i64>()
        .unwrap_or_else(|e| panic!("eval {src:?}: {}", err_text(&e)))
}

fn eval_bool(rt: &LuaRuntime, src: &str) -> bool {
    rt.lua()
        .load(src)
        .eval::<bool>()
        .unwrap_or_else(|e| panic!("eval {src:?}: {}", err_text(&e)))
}

fn eval_string(rt: &LuaRuntime, src: &str) -> String {
    let s: mlua::LuaString = rt
        .lua()
        .load(src)
        .eval()
        .unwrap_or_else(|e| panic!("eval {src:?}: {}", err_text(&e)));
    String::from_utf8_lossy(&s.as_bytes()).into_owned()
}

/// Byte-exact string result (binary-safe; mlua strings own their bytes).
fn eval_bytes(rt: &LuaRuntime, src: &str) -> Vec<u8> {
    let s: mlua::LuaString = rt
        .lua()
        .load(src)
        .eval()
        .unwrap_or_else(|e| panic!("eval {src:?}: {}", err_text(&e)));
    s.as_bytes().to_vec()
}

fn eval_ok(rt: &LuaRuntime, src: &str) {
    if let Err(e) = rt.lua().load(src).exec() {
        panic!("exec {src:?}: {}", err_text(&e));
    }
}

fn eval_err_text(rt: &LuaRuntime, src: &str) -> String {
    match rt.lua().load(src).exec() {
        Err(e) => err_text(&e),
        Ok(()) => panic!("expected an error from {src:?}, got ok"),
    }
}

fn global(rt: &LuaRuntime, name: &str) -> Value {
    rt.lua().globals().get::<Value>(name).unwrap_or(Value::Nil)
}

fn set_global_bytes(rt: &LuaRuntime, name: &str, bytes: &[u8]) {
    let s = rt.lua().create_string(bytes).expect("create_string");
    rt.lua().globals().set(name, s).expect("global set");
}

fn gzip_bytes(payload: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(payload).expect("gz write");
    enc.finish().expect("gz finish")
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

// ---------------------------------------------------------------------------
// sandbox surface (divergence 16 — whitelist form)
// ---------------------------------------------------------------------------

#[test]
fn sandbox_removed_globals() {
    let rt = inited_runtime();
    // reference blacklist parity: these must NOT exist
    for gone in ["dofile", "loadfile", "debug", "package", "require"] {
        assert!(
            matches!(global(&rt, gone), Value::Nil),
            "{gone} must be removed"
        );
    }
    // Lua 5.4: no global unpack (table.unpack only)
    assert!(matches!(global(&rt, "unpack"), Value::Nil));

    // os pruned to {getenv, time}
    let os = rt.lua().globals().get::<Table>("os").unwrap();
    assert!(os.contains_key("getenv").unwrap());
    assert!(os.contains_key("time").unwrap());
    for gone in [
        "exit",
        "remove",
        "rename",
        "tmpname",
        "clock",
        "setlocale",
        "date",
    ] {
        assert!(!os.contains_key(gone).unwrap(), "os.{gone} must be pruned");
    }

    // io pruned to {stderr, open(guarded)}
    let io = rt.lua().globals().get::<Table>("io").unwrap();
    assert!(io.contains_key("stderr").unwrap());
    assert!(io.contains_key("open").unwrap());
    for gone in [
        "read", "lines", "write", "close", "flush", "input", "output", "type", "tmpfile",
    ] {
        assert!(!io.contains_key(gone).unwrap(), "io.{gone} must be pruned");
    }
}

#[test]
fn sandbox_kept_surface() {
    let rt = inited_runtime();
    for kept in [
        "load",
        "print",
        "pairs",
        "ipairs",
        "type",
        "tostring",
        "tonumber",
        "error",
        "pcall",
        "xpcall",
        "select",
        "rawget",
        "rawset",
        "setmetatable",
        "getmetatable",
        "rawequal",
        "rawlen",
        "assert",
        "next",
        "warn",
        "string",
        "table",
        "math",
        "coroutine",
        "utf8",
    ] {
        assert!(!matches!(global(&rt, kept), Value::Nil), "{kept} must stay");
    }
    // table.unpack exists (the 5.4 location)
    let table = rt.lua().globals().get::<Table>("table").unwrap();
    assert!(matches!(
        table.get::<Value>("unpack").unwrap(),
        Value::Function(_)
    ));
}

// ---------------------------------------------------------------------------
// io.open guard + confinement units
// ---------------------------------------------------------------------------

#[test]
fn io_open_mode_errors() {
    let rt = inited_runtime();
    let mode_err = "io.open: mode must be \"rb\" or \"wb\"";
    assert_eq!(eval_err_text(&rt, "return io.open('x')"), mode_err);
    assert_eq!(eval_err_text(&rt, "return io.open('x', nil)"), mode_err);
    assert_eq!(eval_err_text(&rt, "return io.open('x', 'r')"), mode_err);
    assert_eq!(eval_err_text(&rt, "return io.open('x', 'w')"), mode_err);
    assert_eq!(
        eval_err_text(&rt, "return io.open('x', 123)"),
        "io.open: mode must be \"rb\" or \"wb\", got integer"
    );
    assert_eq!(
        eval_err_text(&rt, "return io.open()"),
        "io.open expect from 1 to 2 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return io.open('x', 'rb', 'y')"),
        "io.open expect from 1 to 2 arguments, got 3"
    );
}

#[test]
fn io_open_confined_roundtrip() {
    let dir = TempDir::new("iook");
    std::fs::write(dir.join("f.bin"), [0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    let cfg = LuaRuntimeConfig {
        writable_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let rt = LuaRuntime::new(cfg).unwrap();
    rt.init(&BlobCollection::new(), &[], &[]).unwrap();

    // relative path joins onto the writable dir; handle methods work
    let out = eval_bytes(
        &rt,
        "local f = io.open('f.bin', 'rb'); local b = f:read('a'); f:close(); return b",
    );
    assert_eq!(out, vec![0xDE, 0xAD, 0xBE, 0xEF]);

    // write mode creates inside the dir
    eval_ok(
        &rt,
        "local f = io.open('new.bin', 'wb'); f:write('hi'); f:close()",
    );
    assert_eq!(std::fs::read(dir.join("new.bin")).unwrap(), b"hi");

    // lexical containment: '.' and inner '..' stay inside
    eval_ok(&rt, "local f = io.open('./f.bin', 'rb'); f:close()");
    eval_ok(&rt, "local f = io.open('sub/../f.bin', 'rb'); f:close()");

    // escapes are rejected (typed sandbox text carries the raw path)
    let sandbox = DpiError::SandboxPathOutside("../evil.bin".to_string()).to_string();
    assert_eq!(
        eval_err_text(&rt, "return io.open('../evil.bin', 'rb')"),
        sandbox
    );
    let sandbox2 = DpiError::SandboxPathOutside("../../evil.bin".to_string()).to_string();
    assert_eq!(
        eval_err_text(&rt, "return io.open('../../evil.bin', 'rb')"),
        sandbox2
    );

    // absolute inside (forward slashes; Windows accepts both);
    // io.open returns a handle — read+close to get the bytes back
    let abs_in = dir
        .path()
        .join("f.bin")
        .to_string_lossy()
        .replace('\\', "/");
    let lit = format!(
        "local f = io.open('{}', 'rb'); local b = f:read('a'); f:close(); return b",
        abs_in
    );
    assert_eq!(eval_bytes(&rt, &lit), vec![0xDE, 0xAD, 0xBE, 0xEF]);

    // case-insensitive containment on Windows
    #[cfg(windows)]
    {
        let upper = abs_in.to_uppercase();
        let lit = format!(
            "local f = io.open('{}', 'rb'); local b = f:read('a'); f:close(); return b",
            upper
        );
        assert_eq!(eval_bytes(&rt, &lit), vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    // absolute outside rejected
    let mut outside = dir.path().parent().unwrap().to_path_buf();
    outside.push("aeris-dpi-outside-probe.bin");
    let outside_str = outside.to_string_lossy().replace('\\', "/");
    let lit = format!("return io.open('{}', 'rb')", outside_str);
    let sandbox3 = DpiError::SandboxPathOutside(outside_str).to_string();
    assert_eq!(eval_err_text(&rt, &lit), sandbox3);
}

#[test]
fn io_open_without_writable_dir() {
    let rt = inited_runtime(); // writable_dir: None
    let sandbox = DpiError::SandboxPathOutside("f.bin".to_string()).to_string();
    assert_eq!(eval_err_text(&rt, "return io.open('f.bin', 'rb')"), sandbox);
    let sandbox2 = DpiError::SandboxPathOutside("/abs/f.bin".to_string()).to_string();
    assert_eq!(
        eval_err_text(&rt, "return io.open('/abs/f.bin', 'rb')"),
        sandbox2
    );
}

/// AUD-T5-05: оба значения нативного `io.open` доходят до скрипта —
/// при отсутствии файла внутри root первый ретёрн `nil`, второй —
/// текст ошибки (раньше `call::<Value>` терял второй ретёрн, и
/// загрузчики вида `blobs.lua` получали `err == nil`).
#[test]
fn io_open_missing_file_returns_nil_and_err() {
    let dir = TempDir::new("iook_err");
    let cfg = LuaRuntimeConfig {
        writable_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let rt = LuaRuntime::new(cfg).unwrap();
    rt.init(&BlobCollection::new(), &[], &[]).unwrap();

    // первый ретёрн: nil (файл отсутствует)
    eval_ok(
        &rt,
        "local f = io.open('nope.bin', 'rb'); assert(f == nil, 'f must be nil')",
    );
    // второй ретёрн: осмысленный текст с именем пути (паритет
    // (file, err) нативного io.open — MultiValue-проведка)
    let err = eval_string(&rt, "local f, err = io.open('nope.bin', 'rb'); return err");
    assert!(
        err.contains("nope.bin"),
        "err must carry the path, got: {err}"
    );
    // успех: только файл (второй ретёрн отсутствует — f ~= nil)
    std::fs::write(dir.join("ok.bin"), b"x").unwrap();
    eval_ok(
        &rt,
        "local f, err = io.open('ok.bin', 'rb'); assert(f ~= nil and err == nil, \
         'success must be (file, nil)')",
    );
}

#[test]
fn lexical_normalize_unit() {
    let n = lexical_normalize(Path::new("a/./b/../c")).unwrap();
    assert_eq!(n, Path::new("a").join("c"));
    assert!(lexical_normalize(Path::new("../x")).is_none());
    assert!(lexical_normalize(Path::new("a/../../x")).is_none());
    #[cfg(windows)]
    {
        let n = lexical_normalize(Path::new("C:/a/./b")).unwrap();
        assert_eq!(n, Path::new("C:/").join("a").join("b"));
        assert!(lexical_normalize(Path::new("C:/../x")).is_none());
    }
}

#[test]
fn path_contains_unit() {
    let dir = Path::new("C:/base/dir");
    assert!(path_contains(dir, Path::new("C:/base/dir/f.bin")));
    assert!(path_contains(dir, Path::new("C:/base/dir")));
    assert!(!path_contains(dir, Path::new("C:/base")));
    assert!(!path_contains(dir, Path::new("C:/base/dir2/f.bin")));
    assert!(!path_contains(dir, Path::new("C:/other/dir/f.bin")));
    #[cfg(windows)]
    assert!(path_contains(dir, Path::new("c:/BASE/DIR/f.bin")));
}

#[test]
fn is_abs_raw_unit() {
    assert!(is_abs_raw("/etc/passwd"));
    assert!(is_abs_raw("\\Windows\\system.ini"));
    assert!(is_abs_raw("C:/x"));
    assert!(is_abs_raw("c:\\x"));
    assert!(!is_abs_raw("rel/path"));
    assert!(!is_abs_raw("./x"));
    assert!(!is_abs_raw("1:/x")); // a digit is not a drive letter
    assert!(!is_abs_raw(""));
    assert!(!is_abs_raw("C")); // no colon
}

#[test]
fn resolve_guarded_unit() {
    // None dir → everything rejected
    assert!(matches!(
        resolve_guarded("x", None),
        Err(DpiError::SandboxPathOutside(_))
    ));
    // relative joins onto the (absolute) dir
    let cwd = std::env::current_dir().unwrap();
    let rel = resolve_guarded("sub/f.bin", Some(&cwd)).unwrap();
    assert_eq!(rel, cwd.join("sub").join("f.bin"));
    // escape rejected; the error carries the raw path
    let e = resolve_guarded("../escape-probe", Some(&cwd)).unwrap_err();
    assert!(matches!(e, DpiError::SandboxPathOutside(ref p) if p == "../escape-probe"));
}

// ---------------------------------------------------------------------------
// constants
// ---------------------------------------------------------------------------

#[test]
fn constants_parity() {
    let rt = inited_runtime();
    // string constant (parity cstr)
    assert_eq!(
        eval_string(&rt, "return NFQWS2_VER"),
        env!("CARGO_PKG_VERSION")
    );
    // integer constants (parity cuint; the exhaustive Windows-build list)
    let ints: &[(&str, i64)] = &[
        ("desync_fwmark", 0),
        ("NFQWS2_COMPAT_VER", 6),
        ("VERDICT_PASS", 0),
        ("VERDICT_MODIFY", 1),
        ("VERDICT_DROP", 2),
        ("VERDICT_MASK", 3),
        ("VERDICT_PRESERVE_NEXT", 4),
        ("DEFAULT_MSS", 1220),
        ("IP_BASE_LEN", 20),
        ("IP6_BASE_LEN", 40),
        ("TCP_BASE_LEN", 20),
        ("UDP_BASE_LEN", 8),
        ("ICMP_BASE_LEN", 8),
        ("TCP_KIND_END", 0),
        ("TCP_KIND_NOOP", 1),
        ("TCP_KIND_MSS", 2),
        ("TCP_KIND_SCALE", 3),
        ("TCP_KIND_SACK_PERM", 4),
        ("TCP_KIND_SACK", 5),
        ("TCP_KIND_TS", 8),
        ("TCP_KIND_MD5", 19),
        ("TCP_KIND_AO", 29),
        ("TCP_KIND_FASTOPEN", 34),
        ("TH_FIN", 0x01),
        ("TH_SYN", 0x02),
        ("TH_RST", 0x04),
        ("TH_PUSH", 0x08),
        ("TH_ACK", 0x10),
        ("TH_URG", 0x20),
        ("TH_ECE", 0x40),
        ("TH_CWR", 0x80),
        ("IP_RF", 0x8000),
        ("IP_DF", 0x4000),
        ("IP_MF", 0x2000),
        ("IP_OFFMASK", 0x1FFF),
        ("IP_FLAGMASK", 0xE000),
        ("IPTOS_ECN_MASK", 0x03),
        ("IPTOS_ECN_NOT_ECT", 0),
        ("IPTOS_ECN_ECT1", 0x01),
        ("IPTOS_ECN_ECT0", 0x02),
        ("IPTOS_ECN_CE", 0x03),
        ("IPTOS_DSCP_MASK", 0xFC),
        ("IP6F_MORE_FRAG", 0x0001),
        ("IPV6_FLOWLABEL_MASK", 0x000F_FFFF),
        ("IPV6_FLOWINFO_MASK", 0x0FFF_FFFF),
        ("IPPROTO_IP", 0),
        ("IPPROTO_IPIP", 4),
        ("IPPROTO_IPV6", 41),
        ("IPPROTO_ICMP", 1),
        ("IPPROTO_TCP", 6),
        ("IPPROTO_UDP", 17),
        ("IPPROTO_ICMPV6", 58),
        ("IPPROTO_SCTP", 132),
        ("IPPROTO_HOPOPTS", 0),
        ("IPPROTO_ROUTING", 43),
        ("IPPROTO_FRAGMENT", 44),
        ("IPPROTO_AH", 51),
        ("IPPROTO_ESP", 50),
        ("IPPROTO_DSTOPTS", 60),
        ("IPPROTO_MH", 135),
        ("IPPROTO_HIP", 139),
        ("IPPROTO_SHIM6", 140),
        ("IPPROTO_NONE", 59),
        ("ICMP_ECHOREPLY", 0),
        ("ICMP_DEST_UNREACH", 3),
        ("ICMP_REDIRECT", 5),
        ("ICMP_ECHO", 8),
        ("ICMP_TIME_EXCEEDED", 11),
        ("ICMP_PARAMETERPROB", 12),
        ("ICMP_TIMESTAMP", 13),
        ("ICMP_TIMESTAMPREPLY", 14),
        ("ICMP_INFO_REQUEST", 15),
        ("ICMP_INFO_REPLY", 16),
        ("ICMP_UNREACH_NET", 0),
        ("ICMP_UNREACH_HOST", 1),
        ("ICMP_UNREACH_PROTOCOL", 2),
        ("ICMP_UNREACH_PORT", 3),
        ("ICMP_UNREACH_NEEDFRAG", 4),
        ("ICMP_UNREACH_SRCFAIL", 5),
        ("ICMP_UNREACH_NET_UNKNOWN", 6),
        ("ICMP_UNREACH_HOST_UNKNOWN", 7),
        ("ICMP_UNREACH_NET_PROHIB", 9),
        ("ICMP_UNREACH_HOST_PROHIB", 10),
        ("ICMP_UNREACH_TOSNET", 11),
        ("ICMP_UNREACH_TOSHOST", 12),
        ("ICMP_UNREACH_FILTER_PROHIB", 13),
        ("ICMP_UNREACH_HOST_PRECEDENCE", 14),
        ("ICMP_UNREACH_PRECEDENCE_CUTOFF", 15),
        ("ICMP_REDIRECT_NET", 0),
        ("ICMP_REDIRECT_HOST", 1),
        ("ICMP_REDIRECT_TOSNET", 2),
        ("ICMP_REDIRECT_TOSHOST", 3),
        ("ICMP_TIMXCEED_INTRANS", 0),
        ("ICMP_TIMXCEED_REASS", 1),
        ("ICMP6_ECHO_REQUEST", 128),
        ("ICMP6_ECHO_REPLY", 129),
        ("ICMP6_DST_UNREACH", 1),
        ("ICMP6_PACKET_TOO_BIG", 2),
        ("ICMP6_TIME_EXCEEDED", 3),
        ("ICMP6_PARAM_PROB", 4),
        ("MLD_LISTENER_QUERY", 130),
        ("MLD_LISTENER_REPORT", 131),
        ("MLD_LISTENER_REDUCTION", 132),
        ("ND_ROUTER_SOLICIT", 133),
        ("ND_ROUTER_ADVERT", 134),
        ("ND_NEIGHBOR_SOLICIT", 135),
        ("ND_NEIGHBOR_ADVERT", 136),
        ("ND_REDIRECT", 137),
        ("ICMP6_DST_UNREACH_NOROUTE", 0),
        ("ICMP6_DST_UNREACH_ADMIN", 1),
        ("ICMP6_DST_UNREACH_BEYONDSCOPE", 2),
        ("ICMP6_DST_UNREACH_ADDR", 3),
        ("ICMP6_DST_UNREACH_NOPORT", 4),
        ("ICMP6_TIME_EXCEED_TRANSIT", 0),
        ("ICMP6_TIME_EXCEED_REASSEMBLY", 1),
        ("ICMP6_PARAMPROB_HEADER", 0),
        ("ICMP6_PARAMPROB_NEXTHEADER", 1),
        ("ICMP6_PARAMPROB_OPTION", 2),
    ];
    for (name, want) in ints {
        assert_eq!(eval_i64(&rt, &format!("return {name}")), *want, "{name}");
    }
    // Windows build parity: qnum/divert_port/ICMP_UNREACH_ISOLATED absent
    for absent in ["qnum", "divert_port", "ICMP_UNREACH_ISOLATED"] {
        assert!(
            matches!(global(&rt, absent), Value::Nil),
            "{absent} must be absent"
        );
    }
    // booleans are REAL booleans (parity cbool)
    for b in [
        "b_debug",
        "b_daemon",
        "b_server",
        "b_ipcache_hostname",
        "b_ctrack_disable",
    ] {
        assert!(
            matches!(global(&rt, b), Value::Boolean(false)),
            "{b} default must be false"
        );
    }
}

#[test]
fn constants_from_config() {
    let cfg = LuaRuntimeConfig {
        b_debug: true,
        b_ctrack_disable: true,
        desync_fwmark: 42,
        ..Default::default()
    };
    let (rt, _sink) = inited(cfg);
    assert_eq!(eval_i64(&rt, "return desync_fwmark"), 42);
    assert!(matches!(global(&rt, "b_debug"), Value::Boolean(true)));
    assert!(matches!(
        global(&rt, "b_ctrack_disable"),
        Value::Boolean(true)
    ));
    assert!(matches!(global(&rt, "b_daemon"), Value::Boolean(false)));
}

// ---------------------------------------------------------------------------
// blobs
// ---------------------------------------------------------------------------

#[test]
fn blobs_registered_as_globals() {
    let mut blobs = BlobCollection::new();
    blobs
        .add_const("MY_BLOB", vec![0x00, 0xFF, 0x7F, 0x80])
        .unwrap();
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.init(&blobs, &[], &[]).unwrap();
    // binary-safe global roundtrip
    assert_eq!(
        eval_bytes(&rt, "return MY_BLOB"),
        vec![0x00, 0xFF, 0x7F, 0x80]
    );
    assert!(sink.lines().contains(&(
        DlogLevel::Debug,
        false,
        "LUA BLOB: MY_BLOB (size=4)\n".to_string()
    )));
}

#[test]
fn default_blobs_registered() {
    let blobs = BlobCollection::with_defaults();
    let (rt, _sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.init(&blobs, &[], &[]).unwrap();
    for blob in blobs.iter() {
        assert_eq!(
            eval_bytes(&rt, &format!("return {}", blob.name())),
            blob.data().to_vec()
        );
    }
    // registration order parity (nfqws.c ApplyDefaultBlobs: tls, http, quic)
    let names: Vec<&str> = blobs.iter().map(|b| b.name()).collect();
    assert_eq!(
        names,
        vec!["fake_default_tls", "fake_default_http", "fake_default_quic"]
    );
}

// ---------------------------------------------------------------------------
// init ordering + DLOG family + warning hook
// ---------------------------------------------------------------------------

#[test]
fn init_empty_sink_order() {
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.init(&BlobCollection::new(), &[], &[]).unwrap();
    assert_eq!(
        sink.lines(),
        vec![
            (DlogLevel::Debug, false, "\nLUA INIT\n".to_string()),
            (DlogLevel::Debug, false, "LUA INIT DONE\n\n".to_string()),
        ]
    );
}

#[test]
fn dlog_family_lines() {
    let (rt, sink) = inited(LuaRuntimeConfig::default());
    eval_ok(&rt, "DLOG('hello')");
    eval_ok(&rt, "DLOG_ERR('e')");
    eval_ok(&rt, "DLOG_CONDUP('c')");
    eval_ok(&rt, "DLOG(123)"); // numbers coerce (parity lua_tolstring)
    assert_eq!(
        sink.lines(),
        vec![
            (DlogLevel::Debug, false, "LUA: hello\n".to_string()),
            (DlogLevel::Error, true, "LUA: e\n".to_string()),
            (DlogLevel::Debug, true, "LUA: c\n".to_string()),
            (DlogLevel::Debug, false, "LUA: 123\n".to_string()),
        ]
    );
    assert_eq!(
        eval_err_text(&rt, "DLOG()"),
        "DLOG expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "DLOG('a', 'b')"),
        "DLOG expect exactly 1 arguments, got 2"
    );
    assert_eq!(
        eval_err_text(&rt, "DLOG_ERR()"),
        "DLOG_ERR expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "DLOG_CONDUP()"),
        "DLOG_CONDUP expect exactly 1 arguments, got 0"
    );
}

#[test]
fn warn_hook_dlog_condup() {
    // parity lua_setwarnf → lua_warn → DLOG_CONDUP("LUA WARNING: %s\n")
    let (rt, sink) = inited(LuaRuntimeConfig::default());
    eval_ok(&rt, "warn('careful')");
    assert_eq!(
        sink.lines(),
        vec![(DlogLevel::Debug, true, "LUA WARNING: careful\n".to_string())]
    );
}

// ---------------------------------------------------------------------------
// scripts: inline / @file / .gz / magic / errors / chunk names
// ---------------------------------------------------------------------------

#[test]
fn init_script_inline_parity() {
    let cfg = LuaRuntimeConfig {
        b_debug: true,
        ..Default::default()
    };
    let (rt, sink) = sink_runtime(cfg);
    rt.init(
        &BlobCollection::new(),
        &[LuaInitSource::parse("INLINE_VAR = 42")],
        &[],
    )
    .unwrap();
    assert_eq!(eval_i64(&rt, "return INLINE_VAR"), 42);
    assert!(sink.lines().contains(&(
        DlogLevel::Debug,
        false,
        "LUA RUN STR: INLINE_VAR = 42\n".to_string()
    )));
}

#[test]
fn init_run_str_truncates_127() {
    // parity: snprintf s[128] keeps 127 chars of the inline source
    let cfg = LuaRuntimeConfig {
        b_debug: true,
        ..Default::default()
    };
    let (rt, sink) = sink_runtime(cfg);
    // Lua comments start with `--` (NOT `#` — that is the length
    // operator and illegal at statement start)
    let script = format!("-- {}", "x".repeat(197)); // 200 chars, valid comment
    assert_eq!(script.chars().count(), 200);
    rt.init(
        &BlobCollection::new(),
        &[LuaInitSource::parse(&script)],
        &[],
    )
    .unwrap();
    let truncated: String = script.chars().take(127).collect();
    let want = (
        DlogLevel::Debug,
        false,
        format!("LUA RUN STR: {truncated}\n"),
    );
    let lines = sink.lines();
    assert!(lines.contains(&want), "actual lines: {lines:?}");
}

#[test]
fn init_script_file_parity() {
    let dir = TempDir::new("file");
    let s1 = dir.join("s1.lua");
    std::fs::write(&s1, "FILE_VAR = 7\n").unwrap();
    let cfg = LuaRuntimeConfig {
        b_debug: true,
        ..Default::default()
    };
    let (rt, sink) = sink_runtime(cfg);
    let path_str = s1.to_string_lossy().to_string();
    rt.init(
        &BlobCollection::new(),
        &[LuaInitSource::parse(&format!("@{path_str}"))],
        &[],
    )
    .unwrap();
    assert_eq!(eval_i64(&rt, "return FILE_VAR"), 7);
    assert!(sink.lines().contains(&(
        DlogLevel::Debug,
        false,
        format!("LUA RUN FILE: {path_str}\n")
    )));
    // no RUN STR line for file sources
    assert!(
        !sink
            .lines()
            .iter()
            .any(|(_, _, m)| m.starts_with("LUA RUN STR"))
    );
}

#[test]
fn init_script_file_error_chunk_name() {
    // plain file → chunk name "@path" → renders as the BARE path (@ stripped)
    let dir = TempDir::new("fileerr");
    let s1 = dir.join("s1.lua");
    std::fs::write(&s1, "error('fileboom')\n").unwrap();
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let path_str = s1.to_string_lossy().to_string();
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse(&format!("@{path_str}"))],
            &[],
        )
        .unwrap_err();
    match &err {
        DpiError::LuaScript { path, .. } => assert_eq!(path, &path_str),
        other => panic!("expected LuaScript, got {other:?}"),
    }
    let err_line = sink
        .lines()
        .into_iter()
        .find(|(_, c, m)| *c && m.starts_with("LUA ERROR: "))
        .expect("LUA ERROR line");
    let msg = &err_line.2;
    assert!(msg.ends_with(":1: fileboom\n"), "actual: {msg:?}");
    assert!(!msg.starts_with("LUA ERROR: [string"), "actual: {msg:?}");
    // fatal: no INIT DONE after a script failure
    assert!(!sink.lines().iter().any(|(_, _, m)| m.contains("INIT DONE")));
}

#[test]
fn init_script_inline_error_exact() {
    // inline → chunk name = the script text → [string "..."] rendering
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse("error('boom')")],
            &[],
        )
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "lua script 'error('boom')' failed: runtime error: [string \"error('boom')\"]:1: boom"
    );
    assert!(sink.lines().contains(&(
        DlogLevel::Error,
        true,
        "LUA ERROR: [string \"error('boom')\"]:1: boom\n".to_string()
    )));
}

#[test]
fn init_script_syntax_error() {
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse("local x = (")],
            &[],
        )
        .unwrap_err();
    match &err {
        DpiError::LuaScript { path, .. } => assert_eq!(path, "local x = ("),
        other => panic!("expected LuaScript, got {other:?}"),
    }
    // SyntaxError message carries the chunk-name position
    let prefix = "LUA ERROR: [string \"local x = (\"";
    assert!(
        sink.lines()
            .iter()
            .any(|(_, c, m)| *c && m.starts_with(prefix))
    );
    assert!(!sink.lines().iter().any(|(_, _, m)| m.contains("INIT DONE")));
}

#[test]
fn init_script_gzip_parity() {
    let dir = TempDir::new("gz");
    // real .gz-suffixed file
    let gz_path = dir.join("s2.lua.gz");
    std::fs::write(&gz_path, gzip_bytes(b"GZ_VAR = 9\n")).unwrap();
    // gzip MAGIC without the suffix
    let magic_path = dir.join("s3");
    std::fs::write(&magic_path, gzip_bytes(b"MAGIC_VAR = 5\n")).unwrap();
    let (rt, _sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.init(
        &BlobCollection::new(),
        &[
            LuaInitSource::parse(&format!("@{}", gz_path.to_string_lossy())),
            LuaInitSource::parse(&format!("@{}", magic_path.to_string_lossy())),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(eval_i64(&rt, "return GZ_VAR"), 9);
    assert_eq!(eval_i64(&rt, "return MAGIC_VAR"), 5);

    // source WITHOUT the .gz suffix resolves to the .gz variant
    let dir2 = TempDir::new("gz2");
    let plain_name = dir2.join("s4.lua"); // does NOT exist
    let gz_name = dir2.join("s4.lua.gz");
    std::fs::write(&gz_name, gzip_bytes(b"S4_VAR = 4\n")).unwrap();
    let (rt2, _s2) = sink_runtime(LuaRuntimeConfig::default());
    rt2.init(
        &BlobCollection::new(),
        &[LuaInitSource::parse(&format!(
            "@{}",
            plain_name.to_string_lossy()
        ))],
        &[],
    )
    .unwrap();
    assert_eq!(eval_i64(&rt2, "return S4_VAR"), 4);
}

#[test]
fn init_script_gzip_error_chunk_name() {
    // gzip branch → chunk name = the BARE resolved fname → [string "..."] form
    let dir = TempDir::new("gzerr");
    let gz_path = dir.join("bad.lua.gz");
    std::fs::write(&gz_path, gzip_bytes(b"error('gzb')\n")).unwrap();
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse(&format!(
                "@{}",
                gz_path.to_string_lossy()
            ))],
            &[],
        )
        .unwrap_err();
    match &err {
        DpiError::LuaScript { path, .. } => {
            assert!(path.ends_with("bad.lua.gz"), "path={path}");
        }
        other => panic!("expected LuaScript, got {other:?}"),
    }
    let err_line = sink
        .lines()
        .into_iter()
        .find(|(_, c, m)| *c && m.starts_with("LUA ERROR: "))
        .expect("LUA ERROR line");
    let msg = &err_line.2;
    // long TempDir paths truncate (LUA_IDSIZE); assert the shape, not the middle
    assert!(msg.starts_with("LUA ERROR: [string \""), "actual: {msg:?}");
    assert!(msg.ends_with("\"]:1: gzb\n"), "actual: {msg:?}");
}

#[test]
fn init_script_broken_gzip() {
    // gzip magic passes the probe; decoding fails → parity doZfile text
    let dir = TempDir::new("gzbad");
    let bad_path = dir.join("broken.gz");
    std::fs::write(
        &bad_path,
        [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
    )
    .unwrap();
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse(&format!(
                "@{}",
                bad_path.to_string_lossy()
            ))],
            &[],
        )
        .unwrap_err();
    match &err {
        DpiError::LuaScript { path, .. } => assert!(path.ends_with("broken.gz")),
        other => panic!("expected LuaScript, got {other:?}"),
    }
    let err_line = sink
        .lines()
        .into_iter()
        .find(|(_, c, m)| *c && m.starts_with("LUA ERROR: "))
        .expect("LUA ERROR line");
    assert!(
        err_line
            .2
            .starts_with("LUA ERROR: could not unzip lua file '")
    );
    assert!(err_line.2.ends_with("broken.gz'\n"));
}

// ---------------------------------------------------------------------------
// desync-function existence check
// ---------------------------------------------------------------------------

#[test]
fn desync_functions_exist_check() {
    // function defined by an init script passes
    let (rt, _sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.init(
        &BlobCollection::new(),
        &[LuaInitSource::parse("function my_desync() end")],
        &[desync_call("my_desync")],
    )
    .unwrap();
    // host-registered DLOG passes too (it IS a function global)
    let (rt2, _s2) = sink_runtime(LuaRuntimeConfig::default());
    rt2.init(&BlobCollection::new(), &[], &[desync_call("DLOG")])
        .unwrap();

    // missing → typed error + DLOG_ERR line
    let (rt3, sink3) = sink_runtime(LuaRuntimeConfig::default());
    let err = rt3
        .init(&BlobCollection::new(), &[], &[desync_call("no_such_func")])
        .unwrap_err();
    match &err {
        DpiError::LuaFunctionMissing(f) => assert_eq!(f, "no_such_func"),
        other => panic!("expected LuaFunctionMissing, got {other:?}"),
    }
    assert!(sink3.lines().contains(&(
        DlogLevel::Error,
        true,
        "desync function 'no_such_func' does not exist\n".to_string()
    )));

    // a non-function global also fails
    let (rt4, _s4) = sink_runtime(LuaRuntimeConfig::default());
    let err4 = rt4
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse("NOTFUNC = 'x'")],
            &[desync_call("NOTFUNC")],
        )
        .unwrap_err();
    assert!(matches!(err4, DpiError::LuaFunctionMissing(_)));
}

#[test]
fn init_missing_script_file_checked_first() {
    let dir = TempDir::new("missing");
    let missing = dir.join("no_such.lua");
    let missing_str = missing.to_string_lossy().to_string();
    let (rt, sink) = sink_runtime(LuaRuntimeConfig::default());
    let src = LuaInitSource::parse(&format!("@{missing_str}"));

    // direct test_script_files: typed error + parity DLOG_ERR text
    let err = rt
        .test_script_files(std::slice::from_ref(&src))
        .unwrap_err();
    match &err {
        DpiError::LuaScriptFileMissing(p) => assert_eq!(p, &missing_str),
        other => panic!("expected LuaScriptFileMissing, got {other:?}"),
    }
    assert!(sink.lines().contains(&(
        DlogLevel::Error,
        true,
        format!("LUA file '{missing_str}' or '{missing_str}.gz' not accessible\n")
    )));

    // init: the file test runs BEFORE the INIT log line
    sink.clear();
    let err = rt.init(&BlobCollection::new(), &[src], &[]).unwrap_err();
    assert!(matches!(err, DpiError::LuaScriptFileMissing(_)));
    assert!(!sink.lines().iter().any(|(_, _, m)| m.contains("LUA INIT")));

    // inline sources are never file-checked
    let (rt2, sink2) = sink_runtime(LuaRuntimeConfig::default());
    rt2.test_script_files(&[LuaInitSource::parse("INLINE = 1")])
        .unwrap();
    assert!(sink2.lines().is_empty());
}

// ---------------------------------------------------------------------------
// bit family
// ---------------------------------------------------------------------------

#[test]
fn bitnot_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_i64(&rt, "return bitnot(0)"), 0xFFFF_FFFF_FFFF);
    assert_eq!(eval_i64(&rt, "return bitnot(-1)"), 0);
    assert_eq!(eval_i64(&rt, "return bitnot8(0)"), 0xFF);
    assert_eq!(eval_i64(&rt, "return bitnot8(-1)"), 0);
    assert_eq!(eval_i64(&rt, "return bitnot8(255)"), 0);
    assert_eq!(eval_i64(&rt, "return bitnot16(0)"), 0xFFFF);
    assert_eq!(eval_i64(&rt, "return bitnot24(0)"), 0xFFFFFF);
    assert_eq!(eval_i64(&rt, "return bitnot32(0)"), 0xFFFFFFFF);
    assert_eq!(eval_i64(&rt, "return bitnot48(0)"), 0xFFFF_FFFF_FFFF);
    // range gates (±max)
    assert_eq!(eval_err_text(&rt, "return bitnot8(256)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return bitnot8(-256)"), "out of range");
    assert_eq!(
        eval_err_text(&rt, "return bitnot48(281474976710656)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitnot48(-281474976710656)"),
        "out of range"
    );
    // argc errors carry each function's OWN name
    assert_eq!(
        eval_err_text(&rt, "return bitnot()"),
        "bitnot expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitnot(1, 2)"),
        "bitnot expect exactly 1 arguments, got 2"
    );
    for name in ["bitnot8", "bitnot16", "bitnot24", "bitnot32", "bitnot48"] {
        assert_eq!(
            eval_err_text(&rt, &format!("return {name}()")),
            format!("{name} expect exactly 1 arguments, got 0")
        );
        assert_eq!(
            eval_err_text(&rt, &format!("return {name}(1, 2)")),
            format!("{name} expect exactly 1 arguments, got 2")
        );
    }
}

#[test]
fn bitshift_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_i64(&rt, "return bitlshift(1, 0)"), 1);
    assert_eq!(eval_i64(&rt, "return bitlshift(0xFFFF, 4)"), 0xFFFF0);
    assert_eq!(eval_i64(&rt, "return bitlshift(1, 48)"), 0); // masked to 48 bits
    assert_eq!(eval_i64(&rt, "return bitrshift(0xFF, 4)"), 0xF);
    assert_eq!(eval_i64(&rt, "return bitrshift(-1, 0)"), 0xFFFF_FFFF_FFFF);
    assert_eq!(eval_i64(&rt, "return bitrshift(-1, 47)"), 1);
    // value range gate (±48-bit)
    assert_eq!(
        eval_err_text(&rt, "return bitlshift(281474976710656, 0)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitrshift(-281474976710656, 0)"),
        "out of range"
    );
    // shift range gate
    assert_eq!(
        eval_err_text(&rt, "return bitlshift(1, 49)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitrshift(1, -1)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitlshift(1)"),
        "bitlshift expect exactly 2 arguments, got 1"
    );
}

#[test]
fn bitlogic_family_parity() {
    let rt = inited_runtime();
    // bitand starts at the 48-bit mask; negatives sign-extend then mask
    assert_eq!(eval_i64(&rt, "return bitand(0xF0F0, 0xFF00)"), 0xF000);
    assert_eq!(eval_i64(&rt, "return bitand(-1, 0xFF)"), 0xFF);
    // bitor/bitxor mask each operand to 48 bits (reference lua.c:145-174)
    assert_eq!(eval_i64(&rt, "return bitor(-1, 0)"), 0xFFFF_FFFF_FFFF);
    assert_eq!(eval_i64(&rt, "return bitxor(-1, -1)"), 0);
    assert_eq!(eval_i64(&rt, "return bitxor(0xF0F0, 0x0FF0)"), 0xFF00);
    assert_eq!(eval_i64(&rt, "return bitor(1, 2, 4, 8)"), 15);
    assert_eq!(eval_i64(&rt, "return bitxor(1, 2, 4, 8)"), 15);
    // operand range gate
    assert_eq!(
        eval_err_text(&rt, "return bitor(281474976710656, 0)"),
        "out of range"
    );
    // argc ranges
    assert_eq!(
        eval_err_text(&rt, "return bitand(1)"),
        "bitand expect from 2 to 100 arguments, got 1"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitor()"),
        "bitor expect from 1 to 100 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitxor()"),
        "bitxor expect from 1 to 100 arguments, got 0"
    );
    // 100 args ok, 101 rejected
    let mut many = String::new();
    for i in 0..100 {
        if i > 0 {
            many.push_str(", ");
        }
        many.push('1');
    }
    assert_eq!(eval_i64(&rt, &format!("return bitor({many})")), 1);
    let mut many101 = many.clone();
    many101.push_str(", 1");
    assert_eq!(
        eval_err_text(&rt, &format!("return bitor({many101})")),
        "bitor expect from 1 to 100 arguments, got 101"
    );
}

#[test]
fn bitget_bitset_parity() {
    let rt = inited_runtime();
    // reference lua.c:208-247 exact semantics
    assert_eq!(eval_i64(&rt, "return bitget(0xABCD, 0, 3)"), 0xD);
    assert_eq!(eval_i64(&rt, "return bitget(0xABCD, 4, 7)"), 0xC);
    assert_eq!(eval_i64(&rt, "return bitget(0xABCD, 0, 47)"), 0xABCD);
    assert_eq!(eval_i64(&rt, "return bitset(0xABCD, 4, 7, 0xFF)"), 0xABFD);
    assert_eq!(eval_i64(&rt, "return bitset(0, 0, 7, 0xAB)"), 0xAB);
    assert_eq!(eval_i64(&rt, "return bitset(0, 40, 47, 0xFF)"), 0xFF << 40);
    // error precedence: what range → set range → bit range (reference order)
    assert_eq!(
        eval_err_text(&rt, "return bitset(281474976710656, 0, 7, 0)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitset(0, 0, 7, 281474976710656)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitset(0, 0, 48, 0)"),
        "bit range invalid"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitset(0, 5, 3, 0)"),
        "bit range invalid"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitset(0, -1, 7, 0)"),
        "bit range invalid"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitget(0, 0, 48)"),
        "bit range invalid"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitget(281474976710656, 0, 7)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitget(1, 2)"),
        "bitget expect exactly 3 arguments, got 2"
    );
    assert_eq!(
        eval_err_text(&rt, "return bitset(1, 2, 3)"),
        "bitset expect exactly 4 arguments, got 3"
    );
}

// ---------------------------------------------------------------------------
// u*/bu*/swap/divint families
// ---------------------------------------------------------------------------

#[test]
fn u_read_family_parity() {
    let rt = inited_runtime();
    set_global_bytes(&rt, "G4", &[0x01, 0x02, 0x03, 0x04]);
    set_global_bytes(&rt, "G6", &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    assert_eq!(eval_i64(&rt, "return u8(G4)"), 1);
    assert_eq!(eval_i64(&rt, "return u16(G4)"), 0x0102);
    assert_eq!(eval_i64(&rt, "return u24(G4)"), 0x010203);
    assert_eq!(eval_i64(&rt, "return u32(G4)"), 0x01020304);
    assert_eq!(eval_i64(&rt, "return u48(G6)"), 0x010203040506);
    // 1-based offset; nil offset tolerated (parity)
    assert_eq!(eval_i64(&rt, "return u8(G4, 1)"), 1);
    assert_eq!(eval_i64(&rt, "return u16(G4, 2)"), 0x0203);
    assert_eq!(eval_i64(&rt, "return u24(G6, 2)"), 0x020304);
    assert_eq!(eval_i64(&rt, "return u16(G4, nil)"), 0x0102);
    // float with an exact integer value converts (parity luaL_checkinteger)
    assert_eq!(eval_i64(&rt, "return u8(G4, 2.0)"), 2);
    // strict string: numbers rejected
    assert_eq!(
        eval_err_text(&rt, "return u16(123)"),
        "string expected, got integer"
    );
    // offset gates
    assert_eq!(eval_err_text(&rt, "return u8(G4, 0)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return u8(G4, 5)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return u16(G4, 4)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return u48(G4)"), "out of range");
    // boundary ok
    assert_eq!(eval_i64(&rt, "return u8(G4, 4)"), 4);
    assert_eq!(eval_i64(&rt, "return u16(G4, 3)"), 0x0304);
    // argc
    assert_eq!(
        eval_err_text(&rt, "return u8()"),
        "u8 expect from 1 to 2 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return u8(G4, 1, 2)"),
        "u8 expect from 1 to 2 arguments, got 3"
    );
    // offset conversion errors
    assert_eq!(
        eval_err_text(&rt, "return u8(G4, 1.5)"),
        "number has no integer representation"
    );
    assert_eq!(
        eval_err_text(&rt, "return u8(G4, 'x')"),
        "integer expected, got string"
    );
}

#[test]
fn u_add_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_i64(&rt, "return u8add(255, 1)"), 0);
    assert_eq!(eval_i64(&rt, "return u8add(-1)"), 255);
    assert_eq!(eval_i64(&rt, "return u8add(128, 128)"), 0);
    assert_eq!(eval_i64(&rt, "return u16add(0xFFFF, 2)"), 1);
    assert_eq!(eval_i64(&rt, "return u24add(0xFFFFFF, 1)"), 0);
    assert_eq!(eval_i64(&rt, "return u32add(0xFFFFFFFF, 1)"), 0);
    assert_eq!(eval_i64(&rt, "return u48add(0xFFFFFFFFFFFF, 1)"), 0);
    assert_eq!(eval_i64(&rt, "return u8add(1, 2, 3)"), 6);
    // range gate per width
    assert_eq!(eval_err_text(&rt, "return u8add(256)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return u8add(-256)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return u16add(65536)"), "out of range");
    // boundary
    assert_eq!(eval_i64(&rt, "return u8add(255)"), 255);
    assert_eq!(eval_i64(&rt, "return u8add(-255)"), 1);
    assert_eq!(
        eval_err_text(&rt, "return u8add()"),
        "u8add expect from 1 to 100 arguments, got 0"
    );
}

/// 10g-16ж паритет: PUC `luaL_checkinteger` конвертирует ЧИСЛОВЫЕ
/// СТРОКИ (lua_tointegerx → luaV_tointeger → l_strton → luaO_str2num).
/// Значения `--lua-desync` аргументов — строки (lua.c:1814-1840),
/// поэтому `tcp_ts=-600000` приходит в `u32add` строкой; строгая
/// экстракция отвергала её и тихий Err→PASS (desync.rs:4013) рвал
/// живую цепочку fake→multisplit (ALT15 youtube паритет-гэп).
#[test]
fn as_integer_numeric_string_coercion_parity() {
    let rt = inited_runtime();
    // десятичная строка — точный живой кейс (tcp_ts=-600000):
    // u32add(1, -600000) = (-599999) & 0xFFFFFFFF
    assert_eq!(eval_i64(&rt, "return u32add(1, '-600000')"), 4294367297);
    // пробелы (грамматика l_str2int: leading + trailing)
    assert_eq!(eval_i64(&rt, "return u8add(1, ' 2 ')"), 3);
    // hex-строка (0x-грамматика)
    assert_eq!(eval_i64(&rt, "return bitand('0xF', '0x3')"), 3);
    // float-строка → floor (LUA_FLOORN2I)
    assert_eq!(eval_i64(&rt, "return u8add(1, '2.9')"), 3);
    // floor(-2.5) = -3 → u8-маска
    assert_eq!(eval_i64(&rt, "return u8add(0, '-2.5')"), 253);
    // границы i64 через строку: i64::MAX проходит конверсию (гейт
    // ширины срабатывает позже), переполнение → float-путь → вне
    // диапазона → ошибка
    assert_eq!(
        eval_err_text(&rt, "return u48add('9223372036854775807')"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return u48add('-9223372036854775808')"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return u8add('9223372036854775808')"),
        "integer expected, got string"
    );
    assert_eq!(
        eval_err_text(&rt, "return u8add('99999999999999999999')"),
        "integer expected, got string"
    );
    // нечисловые строки — по-прежнему ошибка (существующие пины
    // 'x'-тестов остаются зелёными)
    assert_eq!(
        eval_err_text(&rt, "return u8add('x')"),
        "integer expected, got string"
    );
    // inf/nan отвергаются ('n'/'N' где угодно — паритет l_str2d)
    assert_eq!(
        eval_err_text(&rt, "return u8add('inf')"),
        "integer expected, got string"
    );
    assert_eq!(
        eval_err_text(&rt, "return u8add('nan')"),
        "integer expected, got string"
    );
    // хвостовой мусор — ошибка
    assert_eq!(
        eval_err_text(&rt, "return u8add('2abc')"),
        "integer expected, got string"
    );
    // паритетный каприз: хвостовой пробел ПОСЛЕ float отвергается
    // (strtod endptr не пропускает пробелы на float-пути)
    assert_eq!(
        eval_err_text(&rt, "return u8add('2.5 ')"),
        "integer expected, got string"
    );
    // пустая строка — ошибка
    assert_eq!(
        eval_err_text(&rt, "return u8add('')"),
        "integer expected, got string"
    );
}

#[test]
fn bu_write_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_bytes(&rt, "return bu8(255)"), vec![0xFF]);
    assert_eq!(eval_bytes(&rt, "return bu8(-1)"), vec![0xFF]); // wrapping cast parity
    assert_eq!(eval_bytes(&rt, "return bu8(0)"), vec![0x00]);
    assert_eq!(eval_bytes(&rt, "return bu16(0x0102)"), vec![0x01, 0x02]);
    assert_eq!(
        eval_bytes(&rt, "return bu24(0x010203)"),
        vec![0x01, 0x02, 0x03]
    );
    assert_eq!(
        eval_bytes(&rt, "return bu32(0x01020304)"),
        vec![0x01, 0x02, 0x03, 0x04]
    );
    assert_eq!(
        eval_bytes(&rt, "return bu48(0x010203040506)"),
        vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
    );
    // roundtrip with the u* readers
    assert_eq!(eval_i64(&rt, "return u24(bu24(0x010203))"), 0x010203);
    assert_eq!(eval_i64(&rt, "return u16(bu16(4660))"), 4660);
    // gates
    assert_eq!(eval_err_text(&rt, "return bu8(256)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return bu8(-256)"), "out of range");
    assert_eq!(eval_err_text(&rt, "return bu16(65536)"), "out of range");
    assert_eq!(
        eval_err_text(&rt, "return bu48(281474976710656)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return bu8()"),
        "bu8 expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return bu8(1, 2)"),
        "bu8 expect exactly 1 arguments, got 2"
    );
}

#[test]
fn swap_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_i64(&rt, "return swap16(0x0102)"), 0x0201);
    assert_eq!(eval_i64(&rt, "return swap16(-1)"), 0xFFFF); // zero-extended widening
    assert_eq!(eval_i64(&rt, "return swap24(0x010203)"), 0x030201);
    assert_eq!(eval_i64(&rt, "return swap24(-1)"), 0xFFFFFF);
    assert_eq!(eval_i64(&rt, "return swap32(0x01020304)"), 0x04030201);
    assert_eq!(eval_i64(&rt, "return swap32(-1)"), 0xFFFFFFFF);
    assert_eq!(
        eval_i64(&rt, "return swap48(0x010203040506)"),
        0x0000060504030201
    );
    // reference bswap48 masks each byte into the 48-bit window
    // (helpers.c:382-385): -1 -> 0x0000FFFFFFFFFFFF
    assert_eq!(eval_i64(&rt, "return swap48(-1)"), 0x0000_FFFF_FFFF_FFFF);
    assert_eq!(eval_i64(&rt, "return swap48(0)"), 0);
    // gates
    assert_eq!(eval_err_text(&rt, "return swap16(65536)"), "out of range");
    assert_eq!(
        eval_err_text(&rt, "return swap48(281474976710656)"),
        "out of range"
    );
    // negative boundary: the gate is symmetric ±0xFFFF (lua.c:324)
    assert_eq!(eval_err_text(&rt, "return swap16(-65536)"), "out of range");
    assert_eq!(eval_i64(&rt, "return swap16(-65535)"), 0x0100);
    assert_eq!(
        eval_err_text(&rt, "return swap16()"),
        "swap16 expect exactly 1 arguments, got 0"
    );
}

#[test]
fn divint_family_parity() {
    let rt = inited_runtime();
    assert_eq!(eval_i64(&rt, "return divint(7, 2)"), 3);
    assert_eq!(eval_i64(&rt, "return divint(-7, 2)"), -3); // C truncation
    assert_eq!(eval_i64(&rt, "return divint(7, -2)"), -3);
    assert_eq!(eval_i64(&rt, "return divint(-7, -2)"), 3);
    assert!(eval_bool(&rt, "return divint(7, 0) == nil"));
    // i64::MIN / -1: UB in C — typed "out of range" (divergence note)
    assert_eq!(
        eval_err_text(&rt, "return divint(math.mininteger, -1)"),
        "out of range"
    );
    assert_eq!(
        eval_err_text(&rt, "return divint(7)"),
        "divint expect exactly 2 arguments, got 1"
    );
    assert_eq!(
        eval_err_text(&rt, "return divint(7, 1.5)"),
        "number has no integer representation"
    );
}

// ---------------------------------------------------------------------------
// parse_hex / bop / brandom
// ---------------------------------------------------------------------------

#[test]
fn parse_hex_parity() {
    let rt = inited_runtime();
    assert_eq!(
        eval_bytes(&rt, "return parse_hex('0102ff')"),
        vec![0x01, 0x02, 0xFF]
    );
    assert_eq!(eval_bytes(&rt, "return parse_hex('')"), vec![]); // parity: empty → empty
    assert_eq!(
        eval_bytes(&rt, "return parse_hex('ABCDEF')"),
        vec![0xAB, 0xCD, 0xEF]
    );
    assert_eq!(
        eval_bytes(&rt, "return parse_hex('abcdef')"),
        vec![0xAB, 0xCD, 0xEF]
    );
    // odd length / bad digits → nil
    for bad in ["a", "abc", "zz", "0G", "0x01", " 01"] {
        assert!(
            eval_bool(&rt, &format!("return parse_hex('{bad}') == nil")),
            "parse_hex({bad:?}) must be nil"
        );
    }
    assert_eq!(
        eval_err_text(&rt, "return parse_hex(123)"),
        "string expected, got integer"
    );
    assert_eq!(
        eval_err_text(&rt, "return parse_hex()"),
        "parse_hex expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return parse_hex('01', '02')"),
        "parse_hex expect exactly 1 arguments, got 2"
    );
}

#[test]
fn bop_parity() {
    let rt = inited_runtime();
    assert_eq!(
        eval_bytes(
            &rt,
            "return bxor(string.char(0x0F, 0xF0), string.char(0xFF, 0x00))"
        ),
        vec![0xF0, 0xF0]
    );
    assert_eq!(
        eval_bytes(
            &rt,
            "return bor(string.char(0x0F, 0x00), string.char(0xF0, 0xFF))"
        ),
        vec![0xFF, 0xFF]
    );
    assert_eq!(
        eval_bytes(
            &rt,
            "return band(string.char(0xFF, 0x00), string.char(0x0F, 0xFF))"
        ),
        vec![0x0F, 0x00]
    );
    // length mismatch: parity text WITH the trailing newline
    assert_eq!(
        eval_err_text(&rt, "return bxor('ab', 'abc')"),
        "string lengths must be the same\n"
    );
    // strict strings
    assert_eq!(
        eval_err_text(&rt, "return bxor(1, 2)"),
        "string expected, got integer"
    );
    assert_eq!(
        eval_err_text(&rt, "return bxor('a')"),
        "bxor expect exactly 2 arguments, got 1"
    );
    assert_eq!(
        eval_err_text(&rt, "return bor()"),
        "bor expect exactly 2 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return band('a', 'b', 'c')"),
        "band expect exactly 2 arguments, got 3"
    );
}

#[test]
fn brandom_family_parity() {
    let rt = inited_runtime();
    // lengths
    assert_eq!(eval_bytes(&rt, "return brandom(8)").len(), 8);
    assert_eq!(eval_bytes(&rt, "return brandom(0)"), vec![]);
    // alphabets
    let az = eval_bytes(&rt, "return brandom_az(64)");
    assert_eq!(az.len(), 64);
    assert!(az.iter().all(|b| b.is_ascii_lowercase()));
    let az09 = eval_bytes(&rt, "return brandom_az09(64)");
    assert_eq!(az09.len(), 64);
    assert!(
        az09.iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    );
    // negative length; reference quirk (lua.c:485, lua.c:498):
    // brandom_az/brandom_az09 raise "brandom: invalid arg" — no
    // suffix (copy-paste in the reference; parity keeps it)
    assert_eq!(
        eval_err_text(&rt, "return brandom(-1)"),
        "brandom: invalid arg"
    );
    assert_eq!(
        eval_err_text(&rt, "return brandom_az(-5)"),
        "brandom: invalid arg"
    );
    assert_eq!(
        eval_err_text(&rt, "return brandom_az09(-5)"),
        "brandom: invalid arg"
    );
    // argc
    assert_eq!(
        eval_err_text(&rt, "return brandom()"),
        "brandom expect exactly 1 arguments, got 0"
    );
    // integer conversion
    assert_eq!(
        eval_err_text(&rt, "return brandom(1.5)"),
        "number has no integer representation"
    );
}

// ---------------------------------------------------------------------------
// ntop / pton
// ---------------------------------------------------------------------------

#[test]
fn ntop_parity() {
    let rt = inited_runtime();
    set_global_bytes(&rt, "V4", &[127, 0, 0, 1]);
    set_global_bytes(
        &rt,
        "V6_LOOP",
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    );
    set_global_bytes(
        &rt,
        "V6_MAP",
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 1, 2, 3, 4],
    );
    // groups [0,0,1,0,0,2,0,0] as BYTES (16): three maximal zero
    // runs of 2 → RFC 5952 leftmost tie-break compresses the first
    set_global_bytes(
        &rt,
        "V6_TIE",
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0],
    );
    // groups [0,1,0,2,0,3,0,4] as BYTES (16): single-zero runs
    // stay uncompressed (RFC 5952 §4.2.2)
    set_global_bytes(
        &rt,
        "V6_ONE",
        &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4],
    );
    set_global_bytes(&rt, "V6_ZERO", &[0; 16]);
    set_global_bytes(&rt, "SHORT", &[1, 2, 3]);
    assert_eq!(eval_string(&rt, "return ntop(V4)"), "127.0.0.1");
    assert_eq!(eval_string(&rt, "return ntop(V6_LOOP)"), "::1");
    assert_eq!(eval_string(&rt, "return ntop(V6_MAP)"), "::ffff:1.2.3.4");
    // RFC 5952: longest run >= 2, leftmost on ties
    assert_eq!(eval_string(&rt, "return ntop(V6_TIE)"), "::1:0:0:2:0:0");
    // no compression for runs of 1
    assert_eq!(eval_string(&rt, "return ntop(V6_ONE)"), "0:1:0:2:0:3:0:4");
    // all zeros
    assert_eq!(eval_string(&rt, "return ntop(V6_ZERO)"), "::");
    // wrong length → nil
    assert!(eval_bool(&rt, "return ntop(SHORT) == nil"));
    // strict string
    assert_eq!(
        eval_err_text(&rt, "return ntop(123)"),
        "string expected, got integer"
    );
    assert_eq!(
        eval_err_text(&rt, "return ntop()"),
        "ntop expect exactly 1 arguments, got 0"
    );
}

#[test]
fn pton_parity_and_v6_fix_regression() {
    let rt = inited_runtime();
    // v4
    assert_eq!(
        eval_bytes(&rt, "return pton('127.0.0.1')"),
        vec![127, 0, 0, 1]
    );
    assert_eq!(eval_bytes(&rt, "return pton('0.0.0.0')"), vec![0, 0, 0, 0]);
    assert_eq!(
        eval_bytes(&rt, "return pton('255.255.255.255')"),
        vec![255, 255, 255, 255]
    );
    // v6 basics
    assert_eq!(eval_bytes(&rt, "return pton('::')"), vec![0; 16]);
    // REGRESSION (this slice): the compression gap is counted in GROUPS and
    // placed at BYTE offset — '::1' used to land at 0:0:0:1:: (byte bug)
    assert_eq!(eval_bytes(&rt, "return pton('::1')"), {
        let mut v = vec![0u8; 16];
        v[15] = 1;
        v
    });
    assert_eq!(eval_bytes(&rt, "return pton('1::2')"), {
        let mut v = vec![0u8; 16];
        v[1] = 1;
        v[15] = 2;
        v
    });
    // v4-mapped and embedded
    assert_eq!(eval_bytes(&rt, "return pton('::ffff:1.2.3.4')"), {
        let mut v = vec![0u8; 16];
        v[10] = 0xFF;
        v[11] = 0xFF;
        v[12..].copy_from_slice(&[1, 2, 3, 4]);
        v
    });
    assert_eq!(
        eval_bytes(&rt, "return pton('1:2:3:4:5:6:1.2.3.4')"),
        vec![0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 1, 2, 3, 4]
    );
    // full form: no compression → 8 explicit groups
    assert_eq!(eval_bytes(&rt, "return pton('1:2:3:4:5:6:7:8')"), {
        let mut v = Vec::new();
        for g in [0x0001u16, 2, 3, 4, 5, 6, 7, 8] {
            v.extend_from_slice(&g.to_be_bytes());
        }
        v
    });
    // strictness: leading zeros, wrong group counts, double '::', v4 not last
    for bad in [
        "01.2.3.4",
        "1.2.3.256",
        "1.2.3",
        "1.2.3.4.5",
        "1::2::3",
        "12345::",
        "1:2:3:4:5:6:7:8:9",
        "1.2.3.4::",
        ":1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:",
        "",
    ] {
        assert!(
            eval_bool(&rt, &format!("return pton('{bad}') == nil")),
            "pton({bad:?}) must be nil"
        );
    }
    // roundtrip: ntop(pton(s)) == s for canonical forms
    for good in [
        "::",
        "::1",
        "1::2",
        "::ffff:1.2.3.4",
        "1:2:3:4:5:6:7:8",
        "2001:db8::1",
    ] {
        assert_eq!(
            eval_string(&rt, &format!("return ntop(pton('{good}'))")),
            good
        );
    }
    assert_eq!(
        eval_err_text(&rt, "return pton(123)"),
        "string expected, got integer"
    );
    assert_eq!(
        eval_err_text(&rt, "return pton()"),
        "pton expect exactly 1 arguments, got 0"
    );
}

// ---------------------------------------------------------------------------
// zstream
// ---------------------------------------------------------------------------

#[test]
fn zstream_roundtrip_parity() {
    let rt = inited_runtime();
    let payload: Vec<u8> = (0..200u32)
        .map(|i| (i.wrapping_mul(31) % 256) as u8)
        .collect();
    set_global_bytes(&rt, "DATA", &payload);
    // parity usage pattern: feed data, then Z_FINISH (no data), then inflate
    let eof = eval_bool(
        &rt,
        r#"
        local dz = gzip_init()
        local c1 = gzip_deflate(dz, DATA)
        local c2 = gzip_deflate(dz)
        gzip_end(dz)
        local iz = gunzip_init()
        local out, stream_eof = gunzip_inflate(iz, c1 .. c2)
        gunzip_end(iz)
        if out ~= DATA then error('roundtrip mismatch') end
        return stream_eof
        "#,
    );
    assert!(eof);
}

#[test]
fn zstream_roles_and_validity() {
    let rt = inited_runtime();
    // role mismatch both ways
    assert_eq!(
        eval_err_text(&rt, "local zs = gzip_init(); gunzip_end(zs)"),
        "gzip stream role mismatch"
    );
    assert_eq!(
        eval_err_text(&rt, "local zs = gunzip_init(); gzip_end(zs)"),
        "gzip stream role mismatch"
    );
    assert_eq!(
        eval_err_text(&rt, "local zs = gzip_init(); gunzip_inflate(zs, 'x')"),
        "gzip stream role mismatch"
    );
    assert_eq!(
        eval_err_text(&rt, "local zs = gunzip_init(); gzip_deflate(zs, 'x')"),
        "gzip stream role mismatch"
    );
    // validity AFTER end; validity is checked BEFORE argument parsing
    // (parity lua_uzs order — a nil 3rd arg would raise otherwise)
    assert_eq!(
        eval_err_text(
            &rt,
            "local zs = gunzip_init(); gunzip_end(zs); gunzip_inflate(zs, 'x', nil)"
        ),
        "gzip stream is not valid"
    );
    assert_eq!(
        eval_err_text(
            &rt,
            "local zs = gzip_init(); gzip_end(zs); gzip_deflate(zs, 'x')"
        ),
        "gzip stream is not valid"
    );
    assert_eq!(
        eval_err_text(
            &rt,
            "local zs = gunzip_init(); gunzip_end(zs); gunzip_end(zs)"
        ),
        "gzip stream is not valid"
    );
    // non-userdata argument
    assert_eq!(
        eval_err_text(&rt, "return gunzip_end(123)"),
        "error converting Lua integer to userdata"
    );
    // argc shapes
    assert_eq!(
        eval_err_text(&rt, "return gzip_deflate()"),
        "gzip_deflate expect from 1 to 3 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return gunzip_inflate(gunzip_init(), 'x', 1, 2)"),
        "gunzip_inflate expect from 2 to 3 arguments, got 4"
    );
    assert_eq!(
        eval_err_text(&rt, "return gunzip_end()"),
        "gunzip_end expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return gzip_init(1, 2, 3, 4)"),
        "gzip_init expect from 0 to 3 arguments, got 4"
    );
}

#[test]
fn zstream_codec_errors_are_nil_pairs() {
    let rt = inited_runtime();
    // garbage into auto-detect inflate: codec error → (nil, nil), NOT a Lua error
    assert!(eval_bool(
        &rt,
        "local a, b = gunzip_inflate(gunzip_init(), 'not gzip at all'); return a == nil and b == nil"
    ));
    // gzip-only window on non-gzip data: header check fails → (nil, nil)
    assert!(eval_bool(
        &rt,
        "local a, b = gunzip_inflate(gunzip_init(31), 'not gzip at all'); return a == nil and b == nil"
    ));
}

#[test]
fn zstream_init_matrix_parity() {
    let rt = inited_runtime();
    // gunzip_init: None/47 auto, 31/25..31 gzip-only, 8..15+0 zlib, -15..-8 raw
    for ok in [
        "()", "(47)", "(31)", "(25)", "(8)", "(15)", "(0)", "(-15)", "(-8)", "(40)",
    ] {
        assert!(
            eval_bool(&rt, &format!("return type(gunzip_init{ok}) == 'userdata'")),
            "gunzip_init{ok} must build"
        );
    }
    for bad in [
        "(5)", "(1)", "(7)", "(17)", "(23)", "(33)", "(39)", "(48)", "(100)", "(-16)", "(-100)",
    ] {
        assert!(
            eval_bool(&rt, &format!("return gunzip_init{bad} == nil")),
            "gunzip_init{bad} must be nil"
        );
    }
    // gzip_init: defaults, 25..31 gzip, 8..15 zlib, -15..-8 raw, levels 0..9
    for ok in [
        "()",
        "(nil, nil, nil)",
        "(31)",
        "(25)",
        "(8)",
        "(15)",
        "(-15)",
        "(-8)",
        "(nil, 0)",
        "(nil, 9)",
    ] {
        assert!(
            eval_bool(&rt, &format!("return type(gzip_init{ok}) == 'userdata'")),
            "gzip_init{ok} must build"
        );
    }
    for bad in [
        "(24)",
        "(16)",
        "(32)",
        "(7)",
        "(100)",
        "(-16)",
        "(nil, 10)",
        "(nil, -1)",
    ] {
        assert!(
            eval_bool(&rt, &format!("return gzip_init{bad} == nil")),
            "gzip_init{bad} must be nil"
        );
    }
    // integer conversion errors
    assert_eq!(
        eval_err_text(&rt, "return gunzip_init('x')"),
        "integer expected, got string"
    );
    assert_eq!(
        eval_err_text(&rt, "return gzip_init(1.5)"),
        "number has no integer representation"
    );
}

// ---------------------------------------------------------------------------
// stat
// ---------------------------------------------------------------------------

#[test]
fn stat_parity() {
    let dir = TempDir::new("stat");
    std::fs::write(dir.join("s.bin"), [1u8; 4]).unwrap();
    std::fs::create_dir(dir.join("subdir")).unwrap();
    let cfg = LuaRuntimeConfig {
        writable_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let rt = LuaRuntime::new(cfg).unwrap();
    rt.init(&BlobCollection::new(), &[], &[]).unwrap();

    // existing file → table
    assert_eq!(
        eval_string(&rt, "local t = stat('s.bin'); return t.type"),
        "file"
    );
    assert_eq!(eval_i64(&rt, "local t = stat('s.bin'); return t.size"), 4);
    // dev/inode: 0 (divergence note — no portable std API)
    assert_eq!(eval_i64(&rt, "local t = stat('s.bin'); return t.dev"), 0);
    assert_eq!(eval_i64(&rt, "local t = stat('s.bin'); return t.inode"), 0);
    // mtime: positive float seconds
    assert!(eval_bool(
        &rt,
        "local t = stat('s.bin'); return t.mtime > 1600000000.0"
    ));
    // directory
    assert_eq!(
        eval_string(&rt, "local t = stat('subdir'); return t.type"),
        "dir"
    );
    // missing → (nil, msg, code); the exact OS code is not asserted
    assert!(eval_bool(
        &rt,
        "local t, e, c = stat('nope.bin'); return t == nil and type(e) == 'string' and type(c) == 'number'"
    ));
    // confinement: absolute outside rejected
    let sandbox = DpiError::SandboxPathOutside("/etc/passwd".to_string()).to_string();
    assert_eq!(eval_err_text(&rt, "return stat('/etc/passwd')"), sandbox);
    // argc
    assert_eq!(
        eval_err_text(&rt, "return stat()"),
        "stat expect exactly 1 arguments, got 0"
    );
}

// ---------------------------------------------------------------------------
// time
// ---------------------------------------------------------------------------

#[test]
fn gmtime_fields_parity() {
    let rt = inited_runtime();
    // epoch: 1970-01-01T00:00:00Z was a Thursday
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.year"), 1970);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.mon"), 0);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.mday"), 1);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.hour"), 0);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.wday"), 4);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.yday"), 0);
    assert_eq!(eval_i64(&rt, "local t = gmtime(0); return t.isdst"), 0);
    assert_eq!(
        eval_string(&rt, "local t = gmtime(0); return t.zone"),
        "UTC"
    );
    assert_eq!(
        eval_string(&rt, "local t = gmtime(0); return t.str"),
        "01.01.1970 00:00:00"
    );
    // 2024-02-29T00:00:00Z (Thursday, yday 59)
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1709164800); return t.year"),
        2024
    );
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1709164800); return t.mon"),
        1
    );
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1709164800); return t.mday"),
        29
    );
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1709164800); return t.wday"),
        4
    );
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1709164800); return t.yday"),
        59
    );
    assert_eq!(
        eval_string(&rt, "local t = gmtime(1709164800); return t.str"),
        "29.02.2024 00:00:00"
    );
    // Sunday parity: 2024-02-25T00:00:00Z
    assert_eq!(
        eval_i64(&rt, "local t = gmtime(1708819200); return t.wday"),
        0
    );
    // pre-epoch: -1 = 1969-12-31T23:59:59Z (Wednesday)
    assert_eq!(eval_i64(&rt, "local t = gmtime(-1); return t.year"), 1969);
    assert_eq!(eval_i64(&rt, "local t = gmtime(-1); return t.mday"), 31);
    assert_eq!(eval_i64(&rt, "local t = gmtime(-1); return t.hour"), 23);
    assert_eq!(eval_i64(&rt, "local t = gmtime(-1); return t.wday"), 3);
}

#[test]
fn timegm_timelocal_roundtrip() {
    let rt = inited_runtime();
    // timegm(gmtime(t)) == t (offset 0 → timelocal == timegm)
    assert_eq!(
        eval_i64(&rt, "return timegm(gmtime(1709164800))"),
        1709164800
    );
    assert_eq!(
        eval_i64(&rt, "return timelocal(gmtime(1709164800))"),
        1709164800
    );
    // normalization: mon=12 → January of the next year (parity mktime/timegm)
    assert_eq!(
        eval_i64(
            &rt,
            "return timegm({year=2024, mon=12, mday=1, hour=0, min=0, sec=0, isdst=0})"
        ),
        eval_i64(
            &rt,
            "return timegm({year=2025, mon=0, mday=1, hour=0, min=0, sec=0, isdst=0})"
        )
    );
    // 2024-01-01T00:00:00Z
    assert_eq!(
        eval_i64(
            &rt,
            "return timegm({year=2024, mon=0, mday=1, hour=0, min=0, sec=0, isdst=0})"
        ),
        1704067200
    );
    // overflow → nil (parity -1)
    assert!(eval_bool(
        &rt,
        "return timegm({year=1099511627776, mon=0, mday=1, hour=0, min=0, sec=0, isdst=0}) == nil"
    ));
    // wday/yday are NOT extracted (parity TIMEX_VAL field list)
    assert_eq!(
        eval_i64(
            &rt,
            "return timegm({year=1970, mon=0, mday=1, hour=0, min=0, sec=0, isdst=0, wday=99, yday=99})"
        ),
        0
    );
}

#[test]
fn time_error_texts() {
    let rt = inited_runtime();
    assert_eq!(
        eval_err_text(&rt, "return gmtime(1.5)"),
        "number has no integer representation"
    );
    assert_eq!(
        eval_err_text(&rt, "return gmtime('x')"),
        "integer expected, got string"
    );
    assert_eq!(
        eval_err_text(&rt, "return timelocal(123)"),
        "invalid tm structure"
    );
    assert_eq!(
        eval_err_text(
            &rt,
            "return timelocal({year='2024', mon=0, mday=1, hour=0, min=0, sec=0, isdst=0})"
        ),
        "invalid tm.year"
    );
    assert_eq!(
        eval_err_text(
            &rt,
            "return timelocal({year=2024, mon=0.5, mday=1, hour=0, min=0, sec=0, isdst=0})"
        ),
        "number has no integer representation"
    );
    assert_eq!(eval_err_text(&rt, "return timelocal({})"), "invalid tm.sec");
    assert_eq!(
        eval_err_text(&rt, "return timelocal()"),
        "timelocal expect exactly 1 arguments, got 0"
    );
    assert_eq!(
        eval_err_text(&rt, "return gmtime()"),
        "gmtime expect exactly 1 arguments, got 0"
    );
    // float with an exact integer value converts (parity luaL_checkinteger)
    assert_eq!(
        eval_i64(
            &rt,
            "return timegm({year=2024.0, mon=0, mday=1, hour=0, min=0, sec=0, isdst=0})"
        ),
        1704067200
    );
}

#[test]
fn localtime_offset_zone() {
    // injected UTC offset (divergence note: no tz database)
    let cfg = LuaRuntimeConfig {
        utc_offset_secs: 3600,
        ..Default::default()
    };
    let rt = LuaRuntime::new(cfg).unwrap();
    rt.init(&BlobCollection::new(), &[], &[]).unwrap();
    // gmtime unaffected by the offset
    assert_eq!(
        eval_string(&rt, "local t = gmtime(3700); return t.zone"),
        "UTC"
    );
    // localtime applies it
    assert_eq!(eval_i64(&rt, "local t = localtime(3700); return t.hour"), 2);
    assert_eq!(
        eval_string(&rt, "local t = localtime(3700); return t.zone"),
        "+0100"
    );
    // timelocal with offset: local fields → utc
    assert_eq!(
        eval_i64(
            &rt,
            "return timelocal({year=1970, mon=0, mday=1, hour=2, min=0, sec=0, isdst=0})"
        ),
        3600
    );
    // negative offset form
    let cfg2 = LuaRuntimeConfig {
        utc_offset_secs: -18000, // -0500
        ..Default::default()
    };
    let rt2 = LuaRuntime::new(cfg2).unwrap();
    rt2.init(&BlobCollection::new(), &[], &[]).unwrap();
    assert_eq!(
        eval_string(&rt2, "local t = localtime(0); return t.zone"),
        "-0500"
    );
    assert_eq!(eval_i64(&rt2, "local t = localtime(0); return t.hour"), 19);
}

// ---------------------------------------------------------------------------
// system functions + stub registry surface
// ---------------------------------------------------------------------------

#[test]
fn system_functions_parity() {
    let rt = inited_runtime();
    // getpid
    assert_eq!(eval_i64(&rt, "return getpid()"), std::process::id() as i64);
    // gettid: stable per-thread shim counter (divergence 21)
    let t1 = eval_i64(&rt, "return gettid()");
    let t2 = eval_i64(&rt, "return gettid()");
    assert_eq!(t1, t2);
    assert!(t1 >= 1);
    // uname: compat shim (divergence 18)
    assert_eq!(
        eval_string(&rt, "local u = uname(); return u.sysname"),
        "CYGWIN"
    );
    assert_eq!(
        eval_string(&rt, "local u = uname(); return u.version"),
        "windows"
    );
    assert_eq!(
        eval_string(&rt, "local u = uname(); return u.machine"),
        std::env::consts::ARCH
    );
    assert_eq!(
        eval_string(&rt, "local u = uname(); return u.release"),
        env!("CARGO_PKG_VERSION")
    );
    assert!(!eval_string(&rt, "local u = uname(); return u.nodename").is_empty());
    // clock_gettime: (sec, nsec)
    let sec = eval_i64(&rt, "local s, ns = clock_gettime(); return s");
    let ns = eval_i64(&rt, "local s, ns = clock_gettime(); return ns");
    assert!(sec > 1_600_000_000);
    assert!(ns < 1_000_000_000);
    // clock_getfloattime
    assert!(eval_bool(&rt, "return clock_getfloattime() > 1600000000.0"));
    // argc shapes
    assert_eq!(
        eval_err_text(&rt, "return uname(1)"),
        "uname expect exactly 0 arguments, got 1"
    );
    assert_eq!(
        eval_err_text(&rt, "return getpid(1)"),
        "getpid expect exactly 0 arguments, got 1"
    );
}

#[test]
fn stub_registry_surface() {
    let rt = inited_runtime();
    // every stub exists as a global function (registry parity)
    for name in STUB_FUNCTIONS {
        assert!(
            matches!(global(&rt, name), Value::Function(_)),
            "{name} must be registered"
        );
    }
    // calling one raises the honest slice error
    for name in STUB_FUNCTIONS {
        assert_eq!(
            eval_err_text(&rt, &format!("return {name}()")),
            format!("{name}: not bound in this slice")
        );
    }
    // the registry count is pinned (journal «10c — ПЛАН» п.8;
    // 10e-единца 6б: the five packet-control names left the list;
    // 10e-единца 6в: the sixteen packet-conversion names left it too;
    // 10e-единца 6г(i): the three position-marker names left it too;
    // 10e-единца 6г(ii-a): the four send/info/tls names left it;
    // 10e-единца 6д(i): the four timer names left it;
    // 10e-единца 6д(iii-b): `conntrack_feed` left it;
    // 10g-5а: the six crypto names left it;
    // 10g-5б: `get_ifaddrs` left it — the stub surface is EMPTY)
    assert_eq!(STUB_FUNCTIONS.len(), 0);
    // the 6б/6в/6г(i)/6г(ii-a)/6д(i) families are registered as REAL
    // functions: calling them outside a run raises their own errors,
    // NOT the stub error
    for name in [
        "instance_cutoff",
        "lua_cutoff",
        "execution_plan",
        "execution_plan_cancel",
        "raw_packet",
        "dissect",
        "dissect_iphdr",
        "dissect_ip6hdr",
        "dissect_tcphdr",
        "dissect_udphdr",
        "dissect_icmphdr",
        "reconstruct_iphdr",
        "reconstruct_ip6hdr",
        "reconstruct_tcphdr",
        "reconstruct_udphdr",
        "reconstruct_icmphdr",
        "reconstruct_dissect",
        "csum_ip4_fix",
        "csum_tcp_fix",
        "csum_udp_fix",
        "csum_icmp_fix",
        "resolve_pos",
        "resolve_multi_pos",
        "resolve_range",
        "rawsend",
        "rawsend_dissect",
        "get_source_ip",
        "tls_mod",
        // 6д(iii-b): the conntrack host family is registered as a
        // REAL function — the zero-arg call raises its own argc
        // error, NOT the stub error
        "conntrack_feed",
        // 10g-5а: the crypto host family is registered as REAL
        // functions — the zero/one-arg calls raise their own argc
        // errors, NOT the stub error
        "bcryptorandom",
        "hash",
        "aes",
        "aes_gcm",
        "aes_ctr",
        "hkdf",
    ] {
        assert!(
            matches!(global(&rt, name), Value::Function(_)),
            "{name} must be registered"
        );
        let err = eval_err_text(&rt, &format!("return {name}()"));
        assert_ne!(err, format!("{name}: not bound in this slice"));
    }
    // the 6д(i) timer family is registered as REAL functions: the
    // three one-arg functions raise their own argc errors, while
    // `timer_enum()` legitimately takes zero args and succeeds on
    // the empty pool (empty table)
    for name in ["timer_set", "timer_del", "timer_info"] {
        assert!(
            matches!(global(&rt, name), Value::Function(_)),
            "{name} must be registered"
        );
        let err = eval_err_text(&rt, &format!("return {name}()"));
        assert_ne!(err, format!("{name}: not bound in this slice"));
    }
    assert!(eval_bool(&rt, "return type(timer_enum()) == 'table'"));
    // 10g-5б: `get_ifaddrs` is registered as a REAL function — the
    // one-arg call raises its own argc error, NOT the stub error;
    // the zero-arg call returns a table or nil (parity lua.c:3325-
    // 3330; the live enumeration is structural-only — the exact
    // adapter set is environment-defined, and the deep shape gates
    // live in the lua_ifaddrs tests)
    assert!(
        matches!(global(&rt, "get_ifaddrs"), Value::Function(_)),
        "get_ifaddrs must be registered"
    );
    let err = eval_err_text(&rt, "return get_ifaddrs(1)");
    assert_ne!(err, "get_ifaddrs: not bound in this slice");
    assert!(
        err.contains("get_ifaddrs expect exactly 0 arguments, got 1"),
        "{err}"
    );
    assert!(eval_bool(
        &rt,
        "local t = get_ifaddrs(); return t == nil or type(t) == 'table'"
    ));
}

// ---------------------------------------------------------------------------
// timer family wiring (10e-единца 6д(i))
// ---------------------------------------------------------------------------

#[test]
fn timer_family_runtime_wiring() {
    // the runtime registers the REAL timer family; the clock holder
    // stays unbound until injected (divergence 1 — the same
    // discipline as the raw_sink holder)
    let rt = inited_runtime();
    assert!(
        eval_err_text(&rt, "return timer_set('t', function() end, 100)")
            .contains("timer clock is not bound")
    );
    // inject the fake clock at 1000 ms → the family works
    let cell = std::rc::Rc::new(std::cell::Cell::new(1000u64));
    let handle_cell = cell.clone();
    rt.set_timer_clock(std::rc::Rc::new(move || handle_cell.get()));
    eval_i64(
        &rt,
        "fires = 0 \nfunction cb() fires = fires + 1 end \n\
         timer_set('t', 'cb', 100) \nreturn 0",
    );
    assert_eq!(
        eval_i64(
            &rt,
            "local c = 0; for _, v in ipairs(timer_enum()) do c = c + 1 end return c"
        ),
        1
    );
    // the engine pass over the pool handle fires the due timer
    // (bt_next = 1000 + 100 = 1100) and reschedules from the current
    // bt (parity timer.c:136)
    let timers = rt.timer_pool();
    crate::timer::run(rt.lua(), &timers, 1100);
    assert_eq!(eval_i64(&rt, "return fires"), 1);
    // the clock advanced → the rescheduled deadline (2100) is due
    cell.set(2000);
    crate::timer::run(rt.lua(), &timers, 2100);
    assert_eq!(eval_i64(&rt, "return fires"), 2);
}

#[test]
fn conntrack_feed_runtime_wiring() {
    // 6д(iii-b): the runtime registers the REAL conntrack host
    // family; the boot clock stays unbound until injected (the
    // timer clock discipline)
    let rt = inited_runtime();
    assert!(
        eval_err_text(&rt, "return conntrack_feed('x')").contains("conntrack clock is not bound")
    );
    // inject the fake boot clock (seconds — the pool unit, NOT the
    // millisecond timer clock)
    let cell = std::rc::Rc::new(std::cell::Cell::new(1000u64));
    let handle_cell = cell.clone();
    rt.set_conntrack_clock(std::rc::Rc::new(move || handle_cell.get()));
    // the disable flag → (nil, nil) WITHOUT raise (parity :3071-3072)
    rt.set_conntrack_flags(true, false);
    assert!(eval_bool(
        &rt,
        "local a, b = conntrack_feed('x') return a == nil and b == nil"
    ));
    // re-enable → the honest feed path works: a SYN packet creates
    // the track and returns (table, outgoing=true) — parity :3104-3105
    rt.set_conntrack_flags(false, false);
    // minimal IPv4/TCP SYN (10.0.0.1:1111 → 10.0.0.2:443)
    let mut syn = vec![0u8; 40];
    syn[0] = 0x45;
    syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn[9] = 6; // IPPROTO_TCP
    syn[12..16].copy_from_slice(&[10, 0, 0, 1]);
    syn[16..20].copy_from_slice(&[10, 0, 0, 2]);
    syn[20..22].copy_from_slice(&1111u16.to_be_bytes());
    syn[22..24].copy_from_slice(&443u16.to_be_bytes());
    syn[32] = 5 << 4;
    syn[33] = 0x02; // SYN
    rt.lua()
        .globals()
        .set("syn", rt.lua().create_string(&syn).unwrap())
        .unwrap();
    assert!(eval_bool(
        &rt,
        "local track, outgoing = conntrack_feed(syn) \
         return track ~= nil and outgoing == true"
    ));
    // the pool holds the record (the prolog feed discipline: the
    // host feed CREATES the entry — parity ConntrackPoolFeed)
    assert_eq!(rt.conntrack_binding().borrow().pool.len(), 1);
}

#[test]
fn lua_req_quit_interrupts_and_is_one_shot() {
    let rt = inited_runtime();
    assert!(!rt.quit_requested());
    rt.lua_req_quit();
    assert!(rt.quit_requested());
    // the shield makes repeat calls no-ops (parity nfqws.c:118)
    rt.lua_req_quit();
    // the armed hook unwinds the running chunk with "INTERRUPT"
    // (parity the interrupt hook lua.c:4767-4772; the hook fires at
    // the very next VM instruction — count=1)
    let e = rt
        .lua()
        .load("while true do local x = 1 end")
        .exec()
        .unwrap_err();
    assert!(err_text(&e).contains("INTERRUPT"));
    // the hook removed itself on firing (parity lua_sethook(NULL)) →
    // subsequent chunks run normally
    assert_eq!(eval_i64(&rt, "return 42"), 42);
    // the shield prevents re-arming → still normal
    rt.lua_req_quit();
    assert_eq!(eval_i64(&rt, "return 1 + 1"), 2);
}

#[test]
fn lua_req_quit_aborts_init_scripts() {
    // parity lua.c:4225: a quit request during startup aborts the
    // remaining init scripts (LuaScript shape, INTERRUPT source)
    let (rt, _sink) = sink_runtime(LuaRuntimeConfig::default());
    rt.lua_req_quit();
    let err = rt
        .init(
            &BlobCollection::new(),
            &[LuaInitSource::parse("return 1")],
            &[],
        )
        .unwrap_err();
    match err {
        DpiError::LuaScript { path, source } => {
            assert_eq!(path, "return 1");
            assert!(source.to_string().contains("INTERRUPT"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// maybe_gc
// ---------------------------------------------------------------------------

#[test]
fn maybe_gc_interval_parity() {
    let cfg = LuaRuntimeConfig {
        gc_interval_ms: 1000,
        ..Default::default()
    };
    let (mut rt, sink) = sink_runtime(cfg);
    // last_gc starts at 0: the first due call collects
    assert!(!rt.maybe_gc(0));
    assert!(!rt.maybe_gc(999));
    assert!(rt.maybe_gc(1000));
    assert!(!rt.maybe_gc(1500));
    assert!(rt.maybe_gc(2000));
    // no init ran: the sink holds exactly the two GC lines
    let lines = sink.lines();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line.0, DlogLevel::Debug);
        assert!(!line.1);
        assert!(line.2.starts_with("\nLUA GARBAGE COLLECT: "));
        assert!(line.2.contains("K => "));
        assert!(line.2.ends_with("K\n"));
    }
}

#[test]
fn maybe_gc_disabled() {
    let cfg = LuaRuntimeConfig {
        gc_interval_ms: 0,
        ..Default::default()
    };
    let (mut rt, sink) = sink_runtime(cfg);
    for now in [0, 1, 1000, 1_000_000] {
        assert!(!rt.maybe_gc(now));
    }
    assert!(
        sink.lines()
            .iter()
            .all(|(_, _, m)| !m.contains("GARBAGE COLLECT"))
    );
}

// ---------------------------------------------------------------------------
// Rng: D5 регрессии (xoshiro256** state-update ОБЯЗАН включать
// `s[0] ^= s[3]`; без него отображение вырождено — орбиты схлопываются
// в цикл длины 128 при ЛЮБЫХ сидах, клавиатура конечна. Локализация:
// журнал 10g-19; якоря — канонические векторы Blackman/Vigna
// (семейство xoshiro256+/**, сверено с тест-векторами криейта rand).
// ---------------------------------------------------------------------------

/// Канонический переход состояния от референсного сида [1,2,3,4]:
/// t = 2<<17; s2 ^= 1; s3 ^= 2; s1 ^= s2; s0 ^= s3; s2 ^= t;
/// s3 = rotl(s3, 45) → [0x7, 0x0, 0x40002, 0xC00000000000].
/// Первый ** draw: rotl(s1*5, 7)*9 при s1 == 2 → 11520.
#[test]
fn rng_state_update_parity_canonical_anchor() {
    let mut rng = Rng::from_state([1, 2, 3, 4]);
    assert_eq!(rng.next_u64(), 11520);
    assert_eq!(rng.state_peek(), [0x7, 0x0, 0x40002, 0xC00000000000]);
}

/// Орбиты НЕ вырождены: до D5-фикса КАЖДАЯ орбита схлопывалась в цикл
/// длины 128 при любых сидах (замер 10g-19: 8/8 случайных сидов).
/// Требование: ни одного возврата состояния за 4096 шагов от четырёх
/// независимых стартов (литералы — splitmix64 от фикс. сидов).
#[test]
fn rng_orbit_not_degenerate() {
    let starts: [[u64; 4]; 4] = [
        [
            0xC1EAF5AD129AD6D6,
            0xB7E96D10CEBDF4C7,
            0xFBE2984530C6DF57,
            0xB660E8BC4FD4880A,
        ],
        [
            0x92BC5C61D2A2443A,
            0xB0B9C4EDFE3DA37A,
            0xB33099AF3283FCFC,
            0x0A95F892B4D1F488,
        ],
        [
            0x3E97901F6AB22EFB,
            0x2CCFB2C7437597D2,
            0x309302266AF96DC7,
            0x173F8CB0B159B668,
        ],
        [
            0xD2B27EEBB11F95AD,
            0x295690BCE3A338B8,
            0xC2FB94B8B83FD2D5,
            0x0AED5335448D27748,
        ],
    ];
    for (i, start) in starts.iter().enumerate() {
        let mut rng = Rng::from_state(*start);
        let mut seen = std::collections::HashSet::new();
        assert!(seen.insert(rng.state_peek()), "start #{i} revisit");
        for step in 0..4096 {
            rng.next_u64();
            assert!(
                seen.insert(rng.state_peek()),
                "start #{i}: orbit revisit at step {step} (дегенеративный маппинг — регрессия D5)"
            );
        }
    }
}

/// Живой симптом 10g-18/19: клавиатура была конечной (орбита стейта
/// 128 → out11 чередовал 2 значения). 2000 draw свежего Rng обязаны
/// быть попарно различны.
#[test]
fn rng_keystream_unique_over_long_draws() {
    let mut rng = Rng::new();
    let mut seen = std::collections::HashSet::new();
    for i in 0..2000 {
        assert!(seen.insert(rng.next_u64()), "keystream repeat at draw {i}");
    }
}
