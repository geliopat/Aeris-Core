//! 10e-единца 6б: the REAL mlua surface of the desync() driver
//! ([`DesyncBackend`](crate::desync::DesyncBackend)).
//!
//! Parity sources (zapret2@b2be05b5b98):
//! - the argument table build — desync.c:1036-1074 (dis/track tables,
//!   profile fields, target, replay, l7 strings, reasm, tcp_mss);
//! - the per-technique call block — desync.c:1099-1129 (global lookup,
//!   the per-call fields merged into the persistent table, the valid
//!   gate, pcall nargs=2 MULTRET);
//! - the result protocol — `desync_get_result` desync.c:884-920;
//! - the host-function family — lua.c:898-1109 (`instance_cutoff`,
//!   `lua_cutoff`, `execution_plan`, `execution_plan_cancel`,
//!   `raw_packet`) + `lua_pushf_args` lua.c:1791-1852 (the `%`/`#`/
//!   `-\#` blob substitutions) + `lua_pushf_dissect`/`lua_push_ctrack`
//!   lua.c:1662-1789.
//!
//! Divergences (documented per type):
//! 1. **Cutoff writes are QUEUED, not direct**: the reference host
//!    functions write `ctx->ctrack` state directly; Aeris queues
//!    [`CutoffRequest`]s and the driver applies them (the track
//!    borrow lives in the driver — see [`CutoffRequest`]).
//! 2. **`lua_state` lives in a runtime registry** keyed by
//!    [`Track::lua_state_id`](crate::conntrack::Track::lua_state_id)
//!    instead of a Lua registry ref inside the struct (conntrack stays
//!    Lua-free — 6а decision); scripts observe the same per-connection
//!    table semantics (wssize-retry keeps cross-packet state there).
//!    Stale-entry cleanup on track purge is the engine wiring's
//!    (6д) responsibility — [`LuaStateRegistry::forget`].
//! 3. ~~The `dis` table carries the scalar fields only~~ — RESOLVED
//!    with 6в: the ip/ip6/tcp/udp/icmp header sections (incl. the
//!    ip6 `exthdr` chain and the tcp `options` walk) landed with the
//!    dissect family. Absent keys still read as nil — the same
//!    observable value the reference pushes for a NULL section.
//! 4. ~~`reconstruct_modifying` is an interim stub~~ — RESOLVED with
//!    6в: the real `lua_reconstruct_dissect` transcription (the
//!    MODIFY branch rebuilds from the script-mutated `dis` table).
//!    Remaining 6в divergences are documented at the item level:
//!    the badsum PRNG (divergence 7), the numeric `payload` coercion
//!    (divergence 8) and the reconstruct buffer allocation (9).
//! 5. **`t_start`/`dt` precision**: the reference keeps timespec
//!    nanoseconds; the Aeris track model carries boot seconds (u64) —
//!    the float seconds pushed to Lua have integer precision.
//! 6. **The DLOG family is dropped** (4c decision 4) — errors are
//!    typed [`DpiError`]s instead; the driver maps any call error to
//!    PASS (desync.c:1197-1201).
//! 7. **The badsum PRNG** (6в): the reference corrupts checksums with
//!    libc `random() % 0xFFFF`; Aeris uses an in-state xorshift64*
//!    seeded with a fixed constant (the registry shares one state —
//!    parity the process-global `random()`). The badsum values are
//!    deliberately invalid — no strategy depends on their exact
//!    value; the driver path never requests badsum (desync.c:1177
//!    passes `false`).
//! 8. **The `payload` key coercion** (6в): the reference reads it via
//!    `lua_tolstring` (numbers coerce to their string form); Aeris
//!    accepts strings only — a non-string payload reads as absent
//!    (no reference strategy passes a numeric payload — the dis table
//!    pushes the raw packet bytes).
//! 9. **The reconstruct buffer** (6в): the reference host function
//!    uses a 64 KiB stack buffer (`RECONSTRUCT_MAX_SIZE`); Aeris
//!    heap-allocates the per-call buffer (the reconstruct host call
//!    is rare — script-driven MODIFY rebuilds).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use mlua::{
    Error as LuaError, Function, Lua, MultiValue, Result as LuaResult, Table, UserData, Value,
    Variadic,
};

use crate::checksum::{
    icmp_fix_checksum, icmp6_fix_checksum, ip4_fix_checksum, tcp4_fix_checksum, tcp6_fix_checksum,
    udp4_fix_checksum, udp6_fix_checksum,
};
use crate::conntrack::{ConnKey, ConntrackHandle, Position, Positions, Track};
use crate::desync::{
    AdoptedTrack, CutoffRequest, DesyncArgs, DesyncBackend, VERDICT_MASK_VALID_LUA, VERDICT_PASS,
    desync_instance,
};
use crate::dissect::{
    Dissect, Family, IP_MF, IP_OFFMASK, IP6F_MORE_FRAG, IP6F_OFF_MASK, IPPROTO_AH, IPPROTO_DSTOPTS,
    IPPROTO_FRAGMENT, IPPROTO_HIP, IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_MH,
    IPPROTO_NONE, IPPROTO_ROUTING, IPPROTO_SHIM6, IPPROTO_TCP, IPPROTO_UDP, IpAddrView,
    TCP_KIND_END, TCP_KIND_NOOP,
};
use crate::error::DpiError;
use crate::l7::{L7PAYLOAD_NAMES, L7Payload};
use crate::lua::{LuaCallParam, LuaDesyncCall};
use crate::lua_runtime::Rng;
use crate::packet_queue::{RawSink, rawsend_rep};
use crate::protocol::{
    is_tls_client_hello, is_tls_client_hello_partial, posmarker_list_parse, posmarker_parse,
    resolve_multi_pos, resolve_pos, tls_find_ext_len, tls_find_ext_with_offset, tls_sni_location,
};
use crate::ranges::{PacketRange, PosMode};

// ---------------------------------------------------------------------------
// session — parity t_lua_desync_context (lua.h:120-129)
// ---------------------------------------------------------------------------

/// Per-run shared state — parity `t_lua_desync_context` PLUS the
/// sources the `execution_plan`/`raw_packet` host functions read
/// (`ctx->dp->lua_desync` / `ctx->dis->data_pkt`).
///
/// DIVERGENCE (6б): the reference keeps a C struct behind a userdata
/// singleton with borrowed pointers; Aeris owns the state behind
/// `Rc<RefCell<..>>` shared with the registered host closures (the
/// runtime is single-threaded — parity the reference's single Lua
/// state; mlua closures here need `'static` only, the `send` feature
/// is NOT enabled). The track itself stays OUT of the session —
/// cutoff writes are queued as [`CutoffRequest`]s for the driver
/// (divergence 1 above).
#[derive(Debug, Default)]
pub struct DesyncSession {
    // -- parity ctx fields --
    /// Parity `valid`: the object may only be used INSIDE a technique
    /// call (the :1118-1121 gate — «prevent use of desync ctx object
    /// outside of function call»).
    valid: bool,
    /// Parity `incoming` (:989).
    incoming: bool,
    /// Parity `cancel` — set by `execution_plan_cancel` (:1093),
    /// observed by the driver (:1156).
    cancel: bool,
    /// Parity `func_n` (1-based; set per call by the driver loop).
    func_n: u32,
    /// Parity `instance` (set per call — desync.c:1081).
    instance: String,
    /// Parity `dp->n` (the profile number the cutoff writes key on).
    profile_n: u32,
    // -- execution_plan source (parity ctx->dp->lua_desync) --
    /// The technique list, cloned at run start (the reference holds a
    /// borrowed pointer; the clone keeps the session 'static — the
    /// list is a handful of entries per profile).
    functions: Vec<LuaDesyncCall>,
    // -- raw_packet source (parity ctx->dis->data_pkt/len_pkt) --
    /// The packet bytes, cloned at run start (parity `lua_pushlstring`
    /// copies into the Lua state anyway).
    packet: Vec<u8>,
    // -- cutoff requests queued by the host functions (divergence 1) --
    cutoff_requests: Vec<CutoffRequest>,
    // -- 6д(iii-b): the adoption channel (parity `ctx->ctrack`,
    // desync.c:986 + lua.c:3107-3113) --
    /// Parity `ctx->ctrack == NULL` at the run entry (:986): the run
    /// is trackless — the host `conntrack_feed` may adopt a track
    /// for it. Set by [`LuaDesyncBackend::prepare_args`] (the arming
    /// point).
    ctx_trackless: bool,
    /// The purge-protection list (6д(iii) parity note 3a): the run
    /// track's `lua_state_id` (set at the arming) + every adopted
    /// track (appended by the host AT ADOPTION TIME — a purge cannot
    /// happen between the adoption and the driver drain: purges live
    /// inside `conntrack_feed` calls, which end before the drain).
    protect: Vec<u64>,
    /// The adoption slot (parity `ctx->ctrack` written by the host
    /// mid-call, lua.c:3107-3113; drained by the driver after each
    /// successful call, desync.c:1133-1142).
    adopt: Option<AdoptedTrack>,
}

impl DesyncSession {
    /// An idle session (no run armed).
    pub fn new() -> Self {
        Self::default()
    }
}

/// The opaque `ctx` object pushed to every technique call (parity:
/// the userdata singleton with the "desync_ctx" metatable,
/// lua.c:860-882; scripts only nil-check it and pass it to the host
/// functions). DIVERGENCE: the reference ctx userdata carries the
/// context pointer; the Aeris host closures capture the session
/// handle instead (one session per runtime — a script cannot
/// construct a foreign ctx), so the userdata is a pure type marker
/// for the parity `luaL_checkudata` validation.
pub struct DesyncCtx;

impl UserData for DesyncCtx {}

// ---------------------------------------------------------------------------
// lua_state registry (divergence 2)
// ---------------------------------------------------------------------------

/// Runtime-owned per-track `lua_state` tables (divergence 2 — parity
/// the `lua_state` registry refs inside `t_ctrack`, conntrack.h:70;
/// created at `ConntrackInitTrack`, conntrack.c:119-120). Keyed by
/// [`Track::lua_state_id`](crate::conntrack::Track::lua_state_id).
///
/// Lifecycle: the reference unrefs the table at track free; Aeris has
/// no free event visible to the runtime — the engine wiring (6д)
/// drops stale entries via [`LuaStateRegistry::forget`] when the pool
/// purges. Id 0 (literal-constructed tracks, tests) shares one
/// scratch table — the engine never creates tracks outside the pool
/// (Track::default assigns unique ids).
#[derive(Debug, Default)]
pub struct LuaStateRegistry {
    tables: HashMap<u64, Table>,
}

impl LuaStateRegistry {
    /// The table for `id`, created on first access (parity: the table
    /// exists from track init; lazy creation is observationally equal
    /// — scripts only reach it through the pushed track table).
    pub fn get_or_create(&mut self, lua: &Lua, id: u64) -> LuaResult<Table> {
        if let Some(t) = self.tables.get(&id) {
            return Ok(t.clone()); // Table clone = a handle reference
        }
        let t = lua.create_table()?;
        self.tables.insert(id, t.clone());
        Ok(t)
    }

    /// Drop the entry for a purged track (engine wiring, 6д).
    pub fn forget(&mut self, id: u64) {
        self.tables.remove(&id);
    }

    /// Drop every entry (runtime teardown/tests).
    pub fn clear(&mut self) {
        self.tables.clear();
    }

    /// Number of live entries (test/observability helper).
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    /// Whether the entry for `id` exists (test/observability helper
    /// — 6д(iii-b): the purge-forget tests).
    pub fn contains(&self, id: u64) -> bool {
        self.tables.contains_key(&id)
    }

    /// Whether the registry is empty (test/observability helper).
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }
}

// ---------------------------------------------------------------------------
// host-function helpers
// ---------------------------------------------------------------------------

/// Parity `lua_desync_ctx` (lua.c:865-871): arg1 must be the ctx
/// userdata and the session must be armed (the `valid` gate). The
/// type check doubles as the parity `luaL_checkudata` metatable check.
fn ctx_check(session: &Rc<RefCell<DesyncSession>>, arg: &Value) -> LuaResult<()> {
    match arg {
        Value::Nil => Err(LuaError::RuntimeError("missing ctx".to_string())),
        Value::UserData(ud) => {
            // parity luaL_checkudata: a wrong-typed userdata raises
            let _ctx = ud.borrow::<DesyncCtx>()?;
            // parity :869: the object is only usable inside a call
            if session.borrow().valid {
                Ok(())
            } else {
                Err(LuaError::RuntimeError("ctx is invalid".to_string()))
            }
        }
        other => Err(LuaError::RuntimeError(format!(
            "desync ctx expected, got {}",
            other.type_name()
        ))),
    }
}

/// Parity the direction protocol of `instance_cutoff`/`lua_cutoff`
/// (lua.c:916-923 / :992-999): an absent/nil second argument raises
/// BOTH directions; a boolean argument means `b_out = value`,
/// `b_in = !value`; any other type raises (parity
/// `luaL_checktype(LUA_TBOOLEAN)`). Returns `(b_in, b_out)`.
fn direction_args(args: &Variadic<Value>, idx: usize) -> LuaResult<(bool, bool)> {
    match args.get(idx) {
        None | Some(Value::Nil) => Ok((true, true)),
        Some(Value::Boolean(b)) => Ok((!b, *b)),
        Some(other) => Err(LuaError::RuntimeError(format!(
            "boolean expected, got {}",
            other.type_name()
        ))),
    }
}

/// Resolve a blob name — parity `lua_push_blob` (lua.c:1246-1262):
/// the desync (argument) table field first, then the global; both
/// missing → unavailable (the call fails). The resolved value is
/// coerced to a string (parity `lua_tostring`); a value with no string
/// form maps to None (the reference would feed NULL into `lua_rawlen`
/// — an unreachable surface in practice; the honest error replaces
/// it).
fn resolve_blob(lua: &Lua, desync: Option<&Table>, name: &str) -> LuaResult<Option<Value>> {
    let coerce = |v: &Value| -> LuaResult<Option<Value>> {
        match v {
            Value::String(s) => Ok(Some(Value::String(s.clone()))),
            Value::Integer(i) => Ok(Some(Value::String(lua.create_string(i.to_string())?))),
            Value::Number(n) => Ok(Some(Value::String(lua.create_string(n.to_string())?))),
            Value::Boolean(b) => Ok(Some(Value::String(lua.create_string(b.to_string())?))),
            _ => Ok(None),
        }
    };
    if let Some(d) = desync {
        let v = d.raw_get::<Value>(name)?;
        if !matches!(v, Value::Nil) {
            return coerce(&v);
        }
    }
    let v = lua.globals().get::<Value>(name)?;
    if matches!(v, Value::Nil) {
        return Ok(None);
    }
    coerce(&v)
}

/// Parity `lua_pushf_args` (lua.c:1791-1852): build the `arg`
/// sub-table of `var = val` entries.
///
/// Substitution grammar (parity :1793-1797):
/// - `var = val`        — the raw string;
/// - `var = \%val` / `\#val` / `\-#val` — no substitution, the
///   leading backslash is skipped;
/// - `var = %val`       — the `val` blob substituted (string form);
/// - `var = #val` / `-#val` — the blob length as a string (possibly
///   negative).
///
/// `desync` is the main argument table for blob resolution (parity
/// `idx_desync`); `subst = false` (execution_plan, :1041) pushes raw
/// strings — substitution cannot fail there. A failed resolution
/// raises (parity :1819-1823 `goto err` — the caller maps it to the
/// call error).
fn pushf_args_table(
    lua: &Lua,
    args: &[LuaCallParam],
    desync: Option<&Table>,
    subst: bool,
) -> LuaResult<Table> {
    let t = lua.create_table()?;
    for param in args {
        // parity :1811: str2 NULL → ""
        let val = param.value.as_deref().unwrap_or("");
        let bytes = val.as_bytes();
        let escaped = bytes.first() == Some(&b'\\')
            && (bytes.get(1) == Some(&b'%')
                || bytes.get(1) == Some(&b'#')
                || (bytes.get(1) == Some(&b'-') && bytes.get(2) == Some(&b'#')));
        if !subst || escaped {
            // parity :1814-1816: skip the escape backslash
            let value = if escaped { &val[1..] } else { val };
            t.raw_set(param.key.as_str(), value)?;
        } else if bytes.first() == Some(&b'%') {
            // parity :1817-1824: blob substitution
            let blob = &val[1..];
            match resolve_blob(lua, desync, blob)? {
                Some(v) => t.raw_set(param.key.as_str(), v)?,
                None => {
                    return Err(LuaError::RuntimeError(format!("blob '{blob}' unavailable")));
                }
            }
        } else if bytes.first() == Some(&b'#') || bytes.starts_with(b"-#") {
            // parity :1825-1838: blob length as a string
            let negative = bytes.first() == Some(&b'-');
            let blob = if negative { &val[2..] } else { &val[1..] };
            match resolve_blob(lua, desync, blob)? {
                Some(v) => {
                    let len = match &v {
                        Value::String(s) => s.as_bytes().len(),
                        _ => 0, // coerce() already stringified; unreachable
                    };
                    let rendered = if negative {
                        (len as i64).wrapping_neg()
                    } else {
                        len as i64
                    };
                    t.raw_set(param.key.as_str(), lua.create_string(rendered.to_string())?)?;
                }
                None => {
                    return Err(LuaError::RuntimeError(format!("blob '{blob}' unavailable")));
                }
            }
        } else {
            // parity :1839-1840: the raw string
            t.raw_set(param.key.as_str(), val)?;
        }
    }
    Ok(t)
}

// ---------------------------------------------------------------------------
// table builders — parity lua_push_dissect / lua_push_ctrack family
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 6в: byte-order + Lua coercion helpers
// ---------------------------------------------------------------------------

/// Big-endian u16 read (parity `ntohs` over the wire bytes).
#[inline]
fn be16(data: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([data[off], data[off + 1]])
}

/// Big-endian u32 read (parity `ntohl`).
#[inline]
fn be32(data: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

/// Parity `lua_tointeger` coercion (C `lua_tonumber` + cast to
/// `lua_Integer`): numbers → integer part (truncation); booleans →
/// 0/1; strings → the leading numeric prefix (`luaO_str2num`
/// approximation); everything else (nil/table/userdata) → 0.
fn lua_tointeger_compat(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        Value::Number(n) => *n as i64,
        Value::Boolean(b) => i64::from(*b),
        Value::String(s) => parse_numeric_prefix(&s.as_bytes()),
        _ => 0,
    }
}

/// The numeric-prefix parse behind [`lua_tointeger_compat`] — leading
/// whitespace, optional sign, digits, optional fraction/exponent
/// (the `luaO_str2num` grammar approximation; unparseable → 0).
fn parse_numeric_prefix(bytes: &[u8]) -> i64 {
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    let mut end = i;
    if end < bytes.len() && matches!(bytes[end], b'+' | b'-') {
        end += 1;
    }
    let mut digits = false;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
        digits = true;
    }
    if end < bytes.len() && bytes[end] == b'.' {
        end += 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
            digits = true;
        }
    }
    if !digits {
        return 0;
    }
    // optional exponent (only consumed when it carries digits)
    if end < bytes.len() && matches!(bytes[end], b'e' | b'E') {
        let mut j = end + 1;
        if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
            j += 1;
        }
        let mut k = j;
        let mut edigits = false;
        while k < bytes.len() && bytes[k].is_ascii_digit() {
            k += 1;
            edigits = true;
        }
        if edigits {
            end = k;
        }
    }
    // slice WITHOUT the skipped leading whitespace — the Rust float
    // parser rejects it
    match std::str::from_utf8(&bytes[i..end]) {
        Ok(txt) => txt.parse::<f64>().map(|f| f as i64).unwrap_or(0),
        Err(_) => 0,
    }
}

/// The `LUA_TNUMBER`-checked field read: numbers only (integer part,
/// truncation); anything else → None (the reference `goto err`s).
fn lua_tonumber_checked(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => Some(*i),
        Value::Number(n) => Some(*n as i64),
        _ => None,
    }
}

/// Raw field read (parity `lua_getfield` on a plain table — a missing
/// key yields nil). `raw_get` cannot fail on a plain table; the error
/// fallback keeps the infallible shape.
fn field(table: &Table, key: &str) -> Value {
    table.raw_get::<Value>(key).unwrap_or(Value::Nil)
}

/// Numeric field read with the parity TNUMBER gate.
fn field_number(table: &Table, key: &str) -> Option<i64> {
    lua_tonumber_checked(&field(table, key))
}

/// Parity `lua_reconstruct_extract_options` boolean semantics
/// (lua.c:1894-1910): present-and-not-nil AND (not boolean OR
/// truthy) — so 0 and "" are TRUE for the C flags.
fn extract_flag(v: &Value) -> bool {
    match v {
        Value::Nil => false,
        Value::Boolean(b) => *b,
        _ => true,
    }
}

/// Parity `lua_reqlstring` (lua.c:98-102): the required-string
/// argument reader (`luaL_checktype(LUA_TSTRING)`).
fn require_string_arg(args: &Variadic<Value>, idx: usize) -> LuaResult<Vec<u8>> {
    match args.get(idx) {
        Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
        Some(other) => Err(LuaError::RuntimeError(format!(
            "string expected, got {}",
            other.type_name()
        ))),
        None => Err(LuaError::RuntimeError(
            "string expected, got nothing".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// 6в: dissect section builders (parity lua_push_*hdr family)
// ---------------------------------------------------------------------------

/// Parity `lua_push_iphdr` (lua.c:1498-1523): the IPv4 section. The
/// caller gates `data.len() >= 20` (the reference `len>=sizeof(struct
/// ip)` check).
fn push_iphdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let hl = ((data[0] & 0x0F) as usize) * 4;
    // parity :1504: options only when the header carries them
    let has_opt = hl > 20 && hl <= data.len();
    let t = lua.create_table()?;
    t.raw_set("ip_v", data[0] >> 4)?;
    t.raw_set("ip_hl", data[0] & 0x0F)?;
    t.raw_set("ip_tos", data[1])?;
    t.raw_set("ip_len", be16(data, 2))?;
    t.raw_set("ip_id", be16(data, 4))?;
    t.raw_set("ip_off", be16(data, 6))?;
    t.raw_set("ip_ttl", data[8])?;
    t.raw_set("ip_p", data[9])?;
    t.raw_set("ip_sum", be16(data, 10))?;
    t.raw_set("ip_src", lua.create_string(&data[12..16])?)?;
    t.raw_set("ip_dst", lua.create_string(&data[16..20])?)?;
    if has_opt {
        t.raw_set("options", lua.create_string(&data[20..hl])?)?;
    }
    Ok(t)
}

/// Parity `lua_pushf_ip6exthdr` (lua.c:1547-1616): the extension
/// header chain walk. `data` spans the whole L3 section (base header
/// + chain); the walk clamps by the declared `ip6_plen`.
fn push_ip6exthdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    if data.len() >= 40 {
        let mut header_type = data[6]; // ip6_nxt
        let mut off = 40usize;
        let mut len = data.len() - 40;
        // parity :1560-1561: the plen clamp
        let plen = be16(data, 4) as usize;
        if plen < len {
            len = plen;
        }
        let mut idx = 1i64;
        let mut fr = false;
        let mut fr_off = 0u16;
        // parity :1562: stop after a fragment header when not the
        // first fragment (need at least one byte for NextHeader).
        while len != 0 && !(fr && fr_off != 0) {
            let hdrlen;
            match header_type {
                IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS | IPPROTO_MH | IPPROTO_HIP
                | IPPROTO_SHIM6 => {
                    if len < 2 {
                        break; // parity :1566-1567: error → end
                    }
                    hdrlen = 8 + ((data[off + 1] as usize) << 3);
                }
                IPPROTO_FRAGMENT => {
                    // parity :1569-1574: fixed 8 bytes
                    hdrlen = 8;
                    if len < hdrlen {
                        break;
                    }
                    let oflg = be16(data, off + 2);
                    fr_off = oflg & IP6F_OFF_MASK;
                    fr = (oflg & (IP6F_OFF_MASK | IP6F_MORE_FRAG)) != 0;
                }
                IPPROTO_AH => {
                    // parity :1576-1579: the length field is 32-bit
                    // words minus 2
                    if len < 2 {
                        break;
                    }
                    hdrlen = 8 + ((data[off + 1] as usize) << 2);
                }
                // parity :1581-1584: NONE / meaningful payload → end
                _ => break,
            }
            if len < hdrlen {
                break; // parity :1586: error → end
            }
            let entry = lua.create_table()?;
            entry.raw_set("type", header_type)?;
            // parity :1594-1596: the first byte of the current header
            // holds the next header type
            let next = data[off];
            entry.raw_set("next", next)?;
            entry.raw_set("data", lua.create_string(&data[off + 2..off + hdrlen])?)?;
            t.raw_set(idx, entry)?;
            idx += 1;
            len -= hdrlen;
            header_type = next;
            off += hdrlen;
        }
    }
    Ok(t)
}

/// Parity `lua_push_ip6hdr` (lua.c:1618-1637): the IPv6 section
/// (caller gates `data.len() >= 40`), incl. the `exthdr` chain.
fn push_ip6hdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("ip6_flow", be32(data, 0) as i64)?;
    t.raw_set("ip6_plen", be16(data, 4))?;
    t.raw_set("ip6_nxt", data[6])?;
    t.raw_set("ip6_hlim", data[7])?;
    t.raw_set("ip6_src", lua.create_string(&data[8..24])?)?;
    t.raw_set("ip6_dst", lua.create_string(&data[24..40])?)?;
    t.raw_set("exthdr", push_ip6exthdr_table(lua, data)?)?;
    Ok(t)
}

/// Parity `lua_pushf_tcphdr_options` (lua.c:1302-1366): the options
/// walk — trailing END padding stripped, malformed entries stop the
/// dissection.
fn push_tcphdr_options_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    let total = data.len();
    // parity :1310-1312: the options span, clamped by the length
    let mut end = ((data[12] >> 4) as usize) * 4; // th_off << 2
    if end > total {
        end = total;
    }
    // parity :1314-1336: strip ending 0x00 options (padding) — the
    // end marker moves to the first END after the last non-END byte
    let mut ee = end;
    let mut p = 20usize;
    while p < end {
        let opt = data[p];
        if opt == TCP_KIND_END {
            if ee == end {
                ee = p; // set the end marker only once
            }
        } else {
            ee = end; // clear it — ENDs inside other options are dissected
        }
        if opt == TCP_KIND_NOOP || opt == TCP_KIND_END {
            p += 1;
        } else {
            if p + 1 >= end || data[p + 1] < 2 || p + data[p + 1] as usize > end {
                break;
            }
            p += data[p + 1] as usize;
        }
    }
    end = ee;
    // parity :1339-1364: the dissection loop
    let mut idx = 1i64;
    let mut p = 20usize;
    while p < end {
        let opt = data[p];
        let entry = lua.create_table()?;
        if opt == TCP_KIND_NOOP || opt == TCP_KIND_END {
            entry.raw_set("kind", opt)?;
            p += 1;
        } else {
            if p + 1 >= end || data[p + 1] < 2 || p + data[p + 1] as usize > end {
                break;
            }
            let l = data[p + 1] as usize;
            entry.raw_set("kind", opt)?;
            entry.raw_set("data", lua.create_string(&data[p + 2..p + l])?)?;
            p += l;
        }
        t.raw_set(idx, entry)?;
        idx += 1;
    }
    Ok(t)
}

/// Parity `lua_push_tcphdr` (lua.c:1368-1391): the TCP section (the
/// caller gates `data.len() >= 20`), incl. the options table.
///
/// Bitfield note: the reference `struct tcphdr` keeps `th_off`/`th_x2`
/// as nibble bitfields of byte 12 (BE layout: offset = the high
/// nibble) — the wire semantics fixed by `th_off<<2` usage.
fn push_tcphdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("th_sport", be16(data, 0))?;
    t.raw_set("th_dport", be16(data, 2))?;
    t.raw_set("th_seq", be32(data, 4) as i64)?;
    t.raw_set("th_ack", be32(data, 8) as i64)?;
    t.raw_set("th_x2", data[12] & 0x0F)?;
    t.raw_set("th_off", data[12] >> 4)?;
    t.raw_set("th_flags", data[13])?;
    t.raw_set("th_win", be16(data, 14))?;
    t.raw_set("th_sum", be16(data, 16))?;
    t.raw_set("th_urp", be16(data, 18))?;
    t.raw_set("options", push_tcphdr_options_table(lua, data)?)?;
    Ok(t)
}

/// Parity `lua_push_udphdr` (lua.c:1416-1432): the UDP section (the
/// caller gates `data.len() >= 8`).
fn push_udphdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("uh_sport", be16(data, 0))?;
    t.raw_set("uh_dport", be16(data, 2))?;
    t.raw_set("uh_ulen", be16(data, 4))?;
    t.raw_set("uh_sum", be16(data, 6))?;
    Ok(t)
}

/// Parity `lua_push_icmphdr` (lua.c:1457-1472): the ICMP section (the
/// caller gates `data.len() >= 8`).
fn push_icmphdr_table(lua: &Lua, data: &[u8]) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("icmp_type", data[0])?;
    t.raw_set("icmp_code", data[1])?;
    t.raw_set("icmp_cksum", be16(data, 2))?;
    t.raw_set("icmp_data", be32(data, 4) as i64)?;
    Ok(t)
}

/// Parity `lua_push_dissect` (lua.c:1662-1685): the full dis table —
/// scalars + the header sections. A section the parse did not produce
/// stays ABSENT (reads as nil — the same observable value the
/// reference pushes for a NULL section pointer).
fn push_dis_table(lua: &Lua, dis: &Dissect<'_>) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("l4proto", dis.proto())?;
    t.raw_set("transport_len", dis.transport_len())?;
    t.raw_set("l3_len", dis.l3_len())?;
    t.raw_set("l4_len", dis.l4_len())?;
    // parity :1673 + lua_push_raw (:1204-1211): the NULL data_payload
    // (the parse produced nothing — divergence 8 note) pushes nil;
    // an empty-but-valid payload is "".
    if dis.family() != Family::None {
        t.raw_set("payload", lua.create_string(dis.payload())?)?;
    }
    if dis.is_frag() {
        // parity :1674: frag_off only for fragments
        t.raw_set("frag_off", dis.frag_off())?;
    }
    // parity :1675-1676: the L3 sections (family-gated)
    let pkt = dis.packet();
    match dis.family() {
        Family::V4 if dis.l3_len() >= 20 => {
            t.raw_set("ip", push_iphdr_table(lua, &pkt[..dis.l3_len()])?)?;
        }
        Family::V6 if dis.l3_len() >= 40 => {
            t.raw_set("ip6", push_ip6hdr_table(lua, &pkt[..dis.l3_len()])?)?;
        }
        _ => {}
    }
    // parity :1677-1679: the L4 sections (non-fragment only — the
    // reference leaves dis->tcp/udp/icmp NULL for fragments)
    if !dis.is_frag() && dis.l4_len() > 0 {
        let l4 = dis.l4();
        match dis.proto() {
            IPPROTO_TCP => t.raw_set("tcp", push_tcphdr_table(lua, l4)?)?,
            IPPROTO_UDP => t.raw_set("udp", push_udphdr_table(lua, l4)?)?,
            IPPROTO_ICMP | IPPROTO_ICMPV6 => t.raw_set("icmp", push_icmphdr_table(lua, l4)?)?,
            _ => {}
        }
    }
    Ok(t)
}

/// Parity `lua_pushf_ctrack_pos` (lua.c:1693-1720): one direction's
/// position block. The `tcp` sub-table keys on the TRACK's ipproto
/// (parity :1701 — `ctrack->pos.ipproto`, not the position block).
fn push_ctrack_pos(lua: &Lua, track: &Track, pos: &Position) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("pcounter", pos.pcounter)?;
    t.raw_set("pdcounter", pos.pdcounter)?;
    t.raw_set("pbcounter", pos.pbcounter)?;
    if pos.ip6flow != 0 {
        t.raw_set("ip6_flow", pos.ip6flow)?;
    }
    if track.positions.ipproto == IPPROTO_TCP {
        let tcp = lua.create_table()?;
        tcp.raw_set("seq0", pos.seq0)?;
        tcp.raw_set("seq", pos.seq_last)?;
        // parity :1707: relative to seq0 (wrapping u32 — parity C)
        tcp.raw_set("rseq", pos.seq_last.wrapping_sub(pos.seq0))?;
        tcp.raw_set("rseq_over_2G", pos.rseq_over_2g)?;
        tcp.raw_set("pos", pos.pos.wrapping_sub(pos.seq0))?;
        tcp.raw_set("uppos", pos.uppos.wrapping_sub(pos.seq0))?;
        tcp.raw_set("uppos_prev", pos.uppos_prev.wrapping_sub(pos.seq0))?;
        tcp.raw_set("winsize", pos.winsize)?;
        tcp.raw_set("winsize_calc", pos.winsize_calc)?;
        tcp.raw_set("scale", pos.scale)?;
        tcp.raw_set("mss", pos.mss)?;
        t.raw_set("tcp", tcp)?;
    }
    Ok(t)
}

/// Parity `lua_push_ctrack` (lua.c:1722-1778): the `track` table.
/// `tpos = None` falls back to the track's own positions (parity
/// :1728). The `lua_state` field resolves through the runtime
/// registry (divergence 2); the reference's `lua_state` push is the
/// registry ref (:1737).
fn push_ctrack_table(
    lua: &Lua,
    track: &Track,
    tpos: Option<&Positions>,
    server: bool,
    b_incoming: bool,
    lua_states: &Rc<RefCell<LuaStateRegistry>>,
) -> LuaResult<Table> {
    let positions = tpos.unwrap_or(&track.positions); // parity :1728
    let t = lua.create_table()?;
    if track.incoming_ttl != 0 {
        // parity :1732-1733: 0 = unknown → skipped
        t.raw_set("incoming_ttl", track.incoming_ttl)?;
    }
    t.raw_set("l7proto", track.l7proto.as_str())?;
    if let Some(hostname) = &track.hostname {
        // parity :1735-1736: the flag only when a hostname exists
        t.raw_set("hostname", hostname.as_str())?;
        t.raw_set("hostname_is_ip", track.hostname_is_ip)?;
    }
    let lua_state = lua_states
        .borrow_mut()
        .get_or_create(lua, track.lua_state_id)?;
    t.raw_set("lua_state", lua_state)?;
    t.raw_set("lua_in_cutoff", track.b_lua_in_cutoff)?;
    t.raw_set("lua_out_cutoff", track.b_lua_out_cutoff)?;
    // divergence 5: boot seconds as float (the reference has ns)
    t.raw_set("t_start", track.t_start as f64)?;

    let pos = lua.create_table()?;
    // parity :1745-1747: dt = t_last - t_start (float seconds)
    pos.raw_set("dt", positions.t_last as f64 - track.t_start as f64)?;
    pos.raw_set("client", push_ctrack_pos(lua, track, &positions.client)?)?;
    pos.raw_set("server", push_ctrack_pos(lua, track, &positions.server)?)?;
    // parity :1763-1770: direct/reverse adjusted for server mode —
    // the SAME table objects (a script mutating pos.direct observes
    // pos.client; parity lua_getfield keeps the reference).
    let (direct_key, reverse_key) = if server ^ b_incoming {
        ("server", "client")
    } else {
        ("client", "server")
    };
    pos.raw_set("direct", pos.raw_get::<Table>(direct_key)?)?;
    pos.raw_set("reverse", pos.raw_get::<Table>(reverse_key)?)?;
    t.raw_set("pos", pos)?;
    Ok(t)
}

/// Parity `lua_pushf_pos` (lua.c:1853-1866): one range endpoint.
fn pushf_pos(lua: &Lua, p: &crate::ranges::PacketPos) -> LuaResult<Table> {
    let mode = match p.mode {
        PosMode::N => "n",
        PosMode::D => "d",
        PosMode::S => "s",
        PosMode::P => "p",
        PosMode::B => "b",
        PosMode::X => "x",
        PosMode::A => "a",
    };
    let t = lua.create_table()?;
    t.raw_set("mode", mode)?;
    t.raw_set("pos", p.pos)?;
    Ok(t)
}

/// Parity `lua_pushf_range` (lua.c:1867-1879).
fn pushf_range(lua: &Lua, range: &PacketRange) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("upper_cutoff", range.upper_cutoff)?;
    t.raw_set("from", pushf_pos(lua, &range.from)?)?;
    t.raw_set("to", pushf_pos(lua, &range.to)?)?;
    Ok(t)
}

/// Parity the payload table + `payload_filter` of execution_plan
/// (lua.c:1048-1077 + protocol.c:81-109): mask 0 = `L7P_ALL`
/// (protocol.h:32) → `{all = true}` / filter "all"; otherwise one
/// key per set bit (bit index = [`L7PAYLOAD_NAMES`] index) and a
/// comma-joined filter string.
fn pushf_payload(lua: &Lua, mask: crate::l7::L7PMask) -> LuaResult<(Table, Option<String>)> {
    let t = lua.create_table()?;
    if mask.0 == 0 {
        t.raw_set("all", true)?;
        return Ok((t, Some("all".to_string())));
    }
    let mut filter = String::new();
    for (pl, name) in L7PAYLOAD_NAMES.iter().enumerate() {
        if pl >= 31 {
            // parity L7P_LAST = 31 (protocol.h:63)
            break;
        }
        if mask.0 & (1u64 << pl) != 0 {
            t.raw_set(*name, true)?;
            if !filter.is_empty() {
                filter.push(',');
            }
            filter.push_str(name);
        }
    }
    // parity :1073-1076: the list helper returns true even for an
    // empty set — the filter is then "" (an empty string, not nil).
    let filter_str = if filter.is_empty() {
        None // an all-bits-clear mask cannot parse; honest nil
    } else {
        Some(filter)
    };
    Ok((t, filter_str))
}

// ---------------------------------------------------------------------------
// 6в: reconstruct builders (parity lua_reconstruct_* family)
// ---------------------------------------------------------------------------

/// Parity `lua_reconstruct_extract_options` (lua.c:1882-1918): the
/// optional reconstruct options table (`keepsum`/`badsum`/
/// `ip6_preserve_next`/`ip6_last_proto`). Absent/nil → defaults.
struct ReconstructOpts {
    keepsum: bool,
    badsum: bool,
    ip6_preserve_next: bool,
    ip6_last_proto: u8,
}

fn extract_reconstruct_opts(v: Option<&Value>) -> LuaResult<ReconstructOpts> {
    // parity :1884-1890: none/nil → the defaults
    let table = match v {
        None | Some(Value::Nil) => {
            return Ok(ReconstructOpts {
                keepsum: false,
                badsum: false,
                ip6_preserve_next: false,
                ip6_last_proto: IPPROTO_NONE,
            });
        }
        Some(Value::Table(t)) => t.clone(),
        Some(other) => {
            // parity luaL_checktype(LUA_TTABLE)
            return Err(LuaError::RuntimeError(format!(
                "table expected, got {}",
                other.type_name()
            )));
        }
    };
    Ok(ReconstructOpts {
        keepsum: extract_flag(&field(&table, "keepsum")),
        badsum: extract_flag(&field(&table, "badsum")),
        ip6_preserve_next: extract_flag(&field(&table, "ip6_preserve_next")),
        // parity :1912-1916: nil → IPPROTO_NONE, else the bare coercion
        ip6_last_proto: match field(&table, "ip6_last_proto") {
            Value::Nil => IPPROTO_NONE,
            other => lua_tointeger_compat(&other) as u8,
        },
    })
}

/// Parity `lua_reconstruct_iphdr` (lua.c:2082-2157): build an IPv4
/// header from the table into `buf` (capacity = the parity `*len`).
/// Returns the header length (20 + the padded options).
fn reconstruct_iphdr(table: &Table, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < 20 {
        return None;
    }
    // parity :2090: ip_v = IPVERSION (the hl nibble lands last)
    buf[0] = 0x40;
    // parity :2092-2105: the bare-coerced fields
    buf[1] = lua_tointeger_compat(&field(table, "ip_tos")) as u8;
    buf[2..4]
        .copy_from_slice(&(lua_tointeger_compat(&field(table, "ip_len")) as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&(lua_tointeger_compat(&field(table, "ip_id")) as u16).to_be_bytes());
    buf[6..8]
        .copy_from_slice(&(lua_tointeger_compat(&field(table, "ip_off")) as u16).to_be_bytes());
    // parity :2107-2117: the TNUMBER-checked fields
    buf[8] = field_number(table, "ip_ttl")? as u8;
    buf[9] = field_number(table, "ip_p")? as u8;
    // parity :2119-2133: the addresses — strings of exactly 4 bytes
    let src = field(table, "ip_src");
    match &src {
        Value::String(s) if s.as_bytes().len() == 4 => buf[12..16].copy_from_slice(&s.as_bytes()),
        _ => return None,
    }
    let dst = field(table, "ip_dst");
    match &dst {
        Value::String(s) if s.as_bytes().len() == 4 => buf[16..20].copy_from_slice(&s.as_bytes()),
        _ => return None,
    }
    // parity :2135-2146: the optional options string (4-byte aligned,
    // zero-padded)
    let mut lopt = 0usize;
    if let Value::String(s) = field(table, "options") {
        let bytes = s.as_bytes();
        if !bytes.is_empty() {
            if bytes.len() > 40 || 20 + ((bytes.len() + 3) & !3) > buf.len() {
                return None;
            }
            buf[20..20 + bytes.len()].copy_from_slice(&bytes);
            let pad = (4 - (bytes.len() & 3)) & 3;
            for b in &mut buf[20 + bytes.len()..20 + bytes.len() + pad] {
                *b = 0;
            }
            lopt = (bytes.len() + 3) & !3;
        }
    }
    let len_out = 20 + lopt;
    // parity :2148-2149: ip_hl = len >> 2
    buf[0] = 0x40 | (((len_out >> 2) as u8) & 0x0F);
    // parity :2151: ip4_fix_checksum
    ip4_fix_checksum(&mut buf[..len_out]).ok()?;
    Some(len_out)
}

/// Parity `lua_reconstruct_ip6exthdr` (lua.c:1922-1998): write the
/// extension-header chain from the `exthdr` array into `buf[40..]`.
/// Returns the total length (base + chain).
fn reconstruct_ip6exthdr(
    table: &Table,
    buf: &mut [u8],
    proto: u8,
    preserve_next: bool,
) -> Option<usize> {
    // parity :1928: `last_proto` tracks the byte holding the next
    // header type — the base header's nxt field first
    let mut last_proto_off = 6usize;
    let mut filled = 40usize;
    let mut left = buf.len() - 40;
    if let Value::Table(exthdr) = field(table, "exthdr") {
        let mut idx = 0i64;
        let mut data_off = 40usize;
        loop {
            idx += 1;
            let entry = match exthdr.raw_get::<Value>(idx) {
                Ok(Value::Nil) => break,
                Ok(v) => match v {
                    Value::Table(t) => t,
                    _ => return None,
                },
                Err(_) => return None,
            };
            // parity :1951-1954: type — TNUMBER required
            let hdr_type = field_number(&entry, "type")? as u8;
            // parity :1956-1958: next — bare coercion, IPPROTO_NONE default
            let next = lua_tointeger_compat(&field(&entry, "next")) as u8;
            // parity :1960-1962: data — string required
            let data_v = field(&entry, "data");
            let bb = match &data_v {
                Value::String(s) => s.as_bytes(),
                _ => return None,
            };
            let data_bytes: &[u8] = &bb;
            let l = data_bytes.len();
            // parity :1964: the minimum exthdr size + the fit check
            if l < 6 || l + 2 > left {
                return None;
            }
            let total = l + 2;
            // parity :1966-1979: the AH length field counts 32-bit
            // words minus 2; the others — 64-bit words minus 1
            if hdr_type == IPPROTO_AH {
                if l >= 1024 || (total & 3) != 0 {
                    return None;
                }
                buf[data_off + 1] = ((total >> 2) - 2) as u8;
            } else {
                if l >= 2048 || (total & 7) != 0 {
                    return None;
                }
                buf[data_off + 1] = ((total >> 3) - 1) as u8;
            }
            buf[data_off + 2..data_off + total].copy_from_slice(data_bytes);
            // parity :1981-1983: the next-header chaining — the first
            // byte may be overwritten by the following header's type
            buf[data_off] = next;
            if !preserve_next {
                buf[last_proto_off] = hdr_type;
            }
            last_proto_off = data_off;
            left -= total;
            filled += total;
            data_off += total;
        }
    }
    // parity :1991-1992: the last header's proto
    if !preserve_next {
        buf[last_proto_off] = proto;
    }
    Some(filled)
}

/// Parity `lua_reconstruct_ip6hdr` (lua.c:2000-2060): build an IPv6
/// header + extension chain from the table. Returns the total length.
fn reconstruct_ip6hdr(
    table: &Table,
    buf: &mut [u8],
    last_proto: u8,
    preserve_next: bool,
) -> Option<usize> {
    if buf.len() < 40 {
        return None;
    }
    // parity :2008-2010: ip6_flow — number or the 0x60000000 default
    let flow_v = field(table, "ip6_flow");
    let flow = lua_tonumber_checked(&flow_v)
        .map(|i| i as u32)
        .unwrap_or(0x6000_0000);
    buf[0..4].copy_from_slice(&flow.to_be_bytes());
    // parity :2012-2019: nxt/hlim — the bare coercion
    buf[6] = lua_tointeger_compat(&field(table, "ip6_nxt")) as u8;
    buf[7] = lua_tointeger_compat(&field(table, "ip6_hlim")) as u8;
    // parity :2021-2035: the addresses — strings of exactly 16 bytes
    let src = field(table, "ip6_src");
    match &src {
        Value::String(s) if s.as_bytes().len() == 16 => buf[8..24].copy_from_slice(&s.as_bytes()),
        _ => return None,
    }
    let dst = field(table, "ip6_dst");
    match &dst {
        Value::String(s) if s.as_bytes().len() == 16 => buf[24..40].copy_from_slice(&s.as_bytes()),
        _ => return None,
    }
    // parity :2037-2049: ip6_plen — nil skips, a number sets, else err
    let mut have_plen = false;
    match field(table, "ip6_plen") {
        Value::Nil => {}
        v => {
            let p = lua_tonumber_checked(&v)?; // parity default: goto err
            buf[4..6].copy_from_slice(&(p as u16).to_be_bytes());
            have_plen = true;
        }
    }
    // parity :2051-2057: the exthdr chain + the plen fallback
    let filled = reconstruct_ip6exthdr(table, buf, last_proto, preserve_next)?;
    if !have_plen {
        buf[4..6].copy_from_slice(&((filled - 40) as u16).to_be_bytes());
    }
    Some(filled)
}

/// Parity `lua_reconstruct_tcphdr` (lua.c:2252-2310) + the options
/// walk (`lua_reconstruct_tcphdr_options`, :2174-2250). Returns the
/// header length (20 + the padded options).
fn reconstruct_tcphdr(table: &Table, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < 20 {
        return None;
    }
    // parity :2258-2280: the TNUMBER-checked fields
    let sport = field_number(table, "th_sport")? as u16;
    let dport = field_number(table, "th_dport")? as u16;
    let seq = field_number(table, "th_seq")? as u32;
    let ack = field_number(table, "th_ack")? as u32;
    let flags = field_number(table, "th_flags")? as u8;
    let win = field_number(table, "th_win")? as u16;
    // parity :2282-2299: the bare-coerced fields (th_x2 truncates to
    // the nibble — the LE bitfield layout)
    let x2 = (lua_tointeger_compat(&field(table, "th_x2")) & 0x0F) as u8;
    let sum = lua_tointeger_compat(&field(table, "th_sum")) as u16;
    let urp = lua_tointeger_compat(&field(table, "th_urp")) as u16;

    buf[0..2].copy_from_slice(&sport.to_be_bytes());
    buf[2..4].copy_from_slice(&dport.to_be_bytes());
    buf[4..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..12].copy_from_slice(&ack.to_be_bytes());
    buf[13] = flags;
    buf[14..16].copy_from_slice(&win.to_be_bytes());
    buf[16..18].copy_from_slice(&sum.to_be_bytes());
    buf[18..20].copy_from_slice(&urp.to_be_bytes());

    // parity :2180-2247: the options array + the 4-byte padding
    let mut filled = 20usize;
    if let Value::Table(options) = field(table, "options") {
        let mut left = buf.len() - 20;
        if left > 40 {
            left = 40; // parity :2191: the maximum options size
        }
        let mut data_off = 20usize;
        let mut idx = 0i64;
        loop {
            idx += 1;
            let entry = match options.raw_get::<Value>(idx) {
                Ok(Value::Nil) => break,
                Ok(v) => match v {
                    Value::Table(t) => t,
                    _ => return None,
                },
                Err(_) => return None,
            };
            // parity :2205: no room left → err
            if left == 0 {
                return None;
            }
            // parity :2207-2210: kind — TNUMBER required
            let kind = field_number(&entry, "kind")? as u8;
            if kind == TCP_KIND_END || kind == TCP_KIND_NOOP {
                // parity :2215-2218: single-byte kinds
                buf[data_off] = kind;
                data_off += 1;
                left -= 1;
                filled += 1;
            } else {
                // parity :2220-2235: kind + length + data
                let data_bytes: Vec<u8> = match field(&entry, "data") {
                    Value::String(s) => s.as_bytes().to_vec(),
                    _ => Vec::new(), // parity :2222: non-string → l=0
                };
                let total = 2 + data_bytes.len();
                if total > left {
                    return None;
                }
                buf[data_off] = kind;
                buf[data_off + 1] = total as u8;
                buf[data_off + 2..data_off + total].copy_from_slice(&data_bytes);
                data_off += total;
                left -= total;
                filled += total;
            }
        }
        // parity :2238-2242: pad to the 4-byte boundary
        let pad = (4 - (filled & 3)) & 3;
        if pad > left {
            return None;
        }
        for b in &mut buf[data_off..data_off + pad] {
            *b = 0;
        }
        filled += pad;
    }
    // parity :2244-2245: th_off = filled >> 2 (the x2 nibble keeps
    // the bare-coerced value)
    buf[12] = (((filled >> 2) << 4) as u8) | x2;
    Some(filled)
}

/// Parity `lua_reconstruct_udphdr` (lua.c:2327-2356): the 8-byte UDP
/// header (no checksum fix — the caller's concern).
fn reconstruct_udphdr(table: &Table, buf: &mut [u8]) -> Option<()> {
    let sport = field_number(table, "uh_sport")? as u16;
    let dport = field_number(table, "uh_dport")? as u16;
    // parity :2343-2350: the bare-coerced fields
    let ulen = lua_tointeger_compat(&field(table, "uh_ulen")) as u16;
    let sum = lua_tointeger_compat(&field(table, "uh_sum")) as u16;
    buf[0..2].copy_from_slice(&sport.to_be_bytes());
    buf[2..4].copy_from_slice(&dport.to_be_bytes());
    buf[4..6].copy_from_slice(&ulen.to_be_bytes());
    buf[6..8].copy_from_slice(&sum.to_be_bytes());
    Some(())
}

/// Parity `lua_reconstruct_icmphdr` (lua.c:2371-2401): the 8-byte
/// ICMP header.
fn reconstruct_icmphdr(table: &Table, buf: &mut [u8]) -> Option<()> {
    let itype = field_number(table, "icmp_type")? as u8;
    let icode = field_number(table, "icmp_code")? as u8;
    let idata = field_number(table, "icmp_data")? as u32;
    // parity :2389-2391: the bare-coerced checksum
    let icheck = lua_tointeger_compat(&field(table, "icmp_cksum")) as u16;
    buf[0] = itype;
    buf[1] = icode;
    buf[2..4].copy_from_slice(&icheck.to_be_bytes());
    buf[4..8].copy_from_slice(&idata.to_be_bytes());
    Some(())
}

/// Parity `lua_ip6_l4proto_from_dissect` (lua.c:2405-2447): the L4
/// protocol guess from the dis-table sections (for the v6 chain's
/// final next-header field).
fn lua_ip6_l4proto_from_dissect(idx: &Table) -> u8 {
    if matches!(field(idx, "tcp"), Value::Table(_)) {
        return IPPROTO_TCP;
    }
    if matches!(field(idx, "udp"), Value::Table(_)) {
        return IPPROTO_UDP;
    }
    if matches!(field(idx, "icmp"), Value::Table(_)) {
        if matches!(field(idx, "ip"), Value::Table(_)) {
            return IPPROTO_ICMP;
        }
        if matches!(field(idx, "ip6"), Value::Table(_)) {
            return IPPROTO_ICMPV6;
        }
    }
    IPPROTO_NONE
}

/// Parity `proto_find_ip6_exthdr` (darkmagic.c:504-553): the
/// extension-chain walk looking for `proto`. Returns the header's
/// offset within `buf` (parity: the pointer past the base header).
///
/// Divergence (dissect module note 1 precedent): the fragment offset
/// reads as the semantic byte offset (`be16 & IP6F_OFF_MASK`) — the
/// reference's v6 reconstruct quirk masks before swapping, polluting
/// the offset with the reserved/MF bits.
fn find_ip6_exthdr(buf: &[u8], len: usize, proto: u8) -> Option<usize> {
    if len < 40 {
        return None;
    }
    let plen = be16(buf, 4) as usize;
    let mut last_proto = buf[6];
    let mut off = 40usize;
    let mut len = len - 40;
    if plen < len {
        len = plen;
    }
    let mut fr = false;
    let mut fr_off = 0u16;
    // parity :518: stop after a fragment header when not the first
    // fragment
    while len != 0 && !(fr && fr_off != 0) {
        if last_proto == proto {
            return Some(off);
        }
        let hdrlen;
        match last_proto {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS | IPPROTO_MH | IPPROTO_HIP
            | IPPROTO_SHIM6 => {
                if len < 2 {
                    return None;
                }
                hdrlen = 8 + ((buf[off + 1] as usize) << 3);
            }
            IPPROTO_FRAGMENT => {
                hdrlen = 8;
                if len < hdrlen {
                    return None;
                }
                let oflg = be16(buf, off + 2);
                fr_off = oflg & IP6F_OFF_MASK;
                fr = (oflg & (IP6F_OFF_MASK | IP6F_MORE_FRAG)) != 0;
            }
            IPPROTO_AH => {
                if len < 2 {
                    return None;
                }
                hdrlen = 8 + ((buf[off + 1] as usize) << 2);
            }
            _ => return None, // parity :546-550: meaningful payload
        }
        if len < hdrlen {
            return None;
        }
        last_proto = buf[off];
        len -= hdrlen;
        off += hdrlen;
    }
    None
}

/// The payload copy (parity :2517-2530 / :2589-2607): the `payload`
/// key string, bounds-checked, appended at `data_off`. Returns the
/// payload length (divergence 8: non-strings read as absent).
fn copy_payload(
    idx: &Table,
    buf: &mut [u8],
    data_off: &mut usize,
    left: &mut usize,
) -> Option<usize> {
    match field(idx, "payload") {
        Value::String(s) => {
            let bytes = s.as_bytes();
            if bytes.len() > 0xFFFF {
                return None; // parity :2520-2524: «payload too large»
            }
            if bytes.len() > *left {
                return None; // parity :2525-2528: «does not fit»
            }
            buf[*data_off..*data_off + bytes.len()].copy_from_slice(&bytes);
            *data_off += bytes.len();
            *left -= bytes.len();
            Some(bytes.len())
        }
        _ => Some(0), // parity :2529/:2606: no payload → 0
    }
}

/// The badsum corruption step (parity `field ^= 1 + (random() % 0xFFFF)`):
/// C XORs the raw field in HOST order — the LE byte-level
/// transcription (divergence 7: the values are deliberately invalid).
fn xor_sum_field(field_bytes: &mut [u8], r: u16) {
    let v = u16::from_le_bytes([field_bytes[0], field_bytes[1]]) ^ (1 + r);
    field_bytes.copy_from_slice(&v.to_le_bytes());
}

/// The badsum PRNG step — parity `random() % 0xFFFF` (divergence 7:
/// xorshift64* in place of libc `random()`).
fn badsum_rand(state: &mut u64) -> u16 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    ((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u16) % 0xFFFF
}

/// Parity `lua_reconstruct_dissect` (lua.c:2450-2726): rebuild the
/// packet from the (possibly script-modified) dis table into `buf`
/// (capacity bound — «packet size cannot grow», desync.c:1163-1164).
/// `last_proto == IPPROTO_NONE` → auto-detect from the sections.
/// Returns the new length, or None on any parity `goto err` path.
#[allow(clippy::too_many_arguments)]
fn reconstruct_dissect_into(
    idx: &Table,
    buf: &mut [u8],
    keepsum: bool,
    badsum: bool,
    last_proto: u8,
    ip6_preserve_next: bool,
    rng: &mut dyn FnMut() -> u16,
) -> Option<usize> {
    // parity :2467-2469: frag = the frag_off key is a number
    let frag = matches!(field(idx, "frag_off"), Value::Integer(_) | Value::Number(_));

    // parity :2471-2489: the ip6_preserve_next forcing
    let mut ip6_preserve_next = ip6_preserve_next;
    if !ip6_preserve_next {
        if frag {
            // :2475-2476: no other source of next — raw ip payload
            ip6_preserve_next = true;
        } else if last_proto == IPPROTO_NONE {
            let known = matches!(field(idx, "tcp"), Value::Table(_))
                || matches!(field(idx, "udp"), Value::Table(_))
                || matches!(field(idx, "icmp"), Value::Table(_));
            // :2488: force when no known L4 headers exist
            ip6_preserve_next = !known;
        }
    }

    // parity :2491-2513: the L3 reconstruct
    let l3;
    let mut is_ip4 = false;
    let mut is_ip6 = false;
    if let Value::Table(t) = field(idx, "ip") {
        l3 = reconstruct_iphdr(&t, buf)?;
        // parity :2501: ip4_fix_checksum
        ip4_fix_checksum(&mut buf[..l3]).ok()?;
        is_ip4 = true;
    } else if let Value::Table(t) = field(idx, "ip6") {
        // parity :2508: the v6 chain's last proto — auto-detect
        let lp = if last_proto == IPPROTO_NONE {
            lua_ip6_l4proto_from_dissect(idx)
        } else {
            last_proto
        };
        l3 = reconstruct_ip6hdr(&t, buf, lp, ip6_preserve_next)?;
        is_ip6 = true;
    } else {
        // parity :2507: «bad ip6» — neither table present
        return None;
    }
    let mut data_off = l3; // parity `data` pointer
    let mut left = buf.len() - l3; // parity *len

    // parity :2515-2543: the fragment path — payload only, the length
    // fields follow, no L4, no checksum block
    if frag {
        let lpayload = copy_payload(idx, buf, &mut data_off, &mut left)?;
        let l = data_off;
        if is_ip4 {
            // parity :2537-2540
            buf[2..4].copy_from_slice(&(l as u16).to_be_bytes());
            ip4_fix_checksum(&mut buf[..l]).ok()?;
        } else if is_ip6 {
            // parity :2541
            buf[4..6].copy_from_slice(&((l - 40) as u16).to_be_bytes());
        }
        let _ = lpayload;
        return Some(l);
    }

    // parity :2544-2587: the L4 reconstruct (tcp → udp → icmp)
    let mut transport_len = 0usize;
    let mut has_tcp = false;
    let mut has_udp = false;
    let mut has_icmp = false;
    if let Value::Table(t) = field(idx, "tcp") {
        // parity :2548-2556: l = left (the options clamp inside)
        transport_len = reconstruct_tcphdr(&t, &mut buf[l3..])?;
        has_tcp = true;
    } else if let Value::Table(t) = field(idx, "udp") {
        // parity :2559-2570
        if left < 8 {
            return None; // «no space for udp header»
        }
        reconstruct_udphdr(&t, &mut buf[l3..l3 + 8])?;
        transport_len = 8;
        has_udp = true;
    } else if let Value::Table(t) = field(idx, "icmp") {
        // parity :2573-2584
        if left < 8 {
            return None; // «no space for icmp header»
        }
        reconstruct_icmphdr(&t, &mut buf[l3..l3 + 8])?;
        transport_len = 8;
        has_icmp = true;
    }
    data_off += transport_len;
    left -= transport_len;

    // parity :2589-2607: the payload
    let lpayload = copy_payload(idx, buf, &mut data_off, &mut left)?;
    let l = data_off;

    // parity :2631-2662: the checksum block (keepsum gate)
    if !keepsum {
        // the pseudo-header addresses snapshot out of the L3 header
        // (borrow checker: the checksum functions mutate the
        // transport slice in place)
        let mut v4_src = [0u8; 4];
        let mut v4_dst = [0u8; 4];
        let mut v6_src = [0u8; 16];
        let mut v6_dst = [0u8; 16];
        if is_ip4 {
            v4_src.copy_from_slice(&buf[12..16]);
            v4_dst.copy_from_slice(&buf[16..20]);
        } else if is_ip6 {
            v6_src.copy_from_slice(&buf[8..24]);
            v6_dst.copy_from_slice(&buf[24..40]);
        }
        if has_tcp {
            // parity :2633-2637: tcp_fix_checksum(tcp, l-l3, ip, ip6)
            if is_ip4 {
                tcp4_fix_checksum(&mut buf[l3..l], &v4_src, &v4_dst).ok()?;
            } else {
                tcp6_fix_checksum(&mut buf[l3..l], &v6_src, &v6_dst).ok()?;
            }
            if badsum {
                xor_sum_field(&mut buf[l3 + 16..l3 + 18], rng());
            }
        } else if has_udp {
            // parity :2638-2656: uh_ulen follows the payload length
            let sz = lpayload + 8;
            if sz > 0xFFFF {
                return None; // «invalid payload length»
            }
            buf[l3 + 4..l3 + 6].copy_from_slice(&(sz as u16).to_be_bytes());
            if is_ip4 {
                udp4_fix_checksum(&mut buf[l3..l], &v4_src, &v4_dst).ok()?;
            } else {
                udp6_fix_checksum(&mut buf[l3..l], &v6_src, &v6_dst).ok()?;
            }
            if badsum {
                // parity :2650-2655: the do-while != old_sum — the
                // native-order store quirk (LE transcription)
                let old = u16::from_le_bytes([buf[l3 + 6], buf[l3 + 7]]);
                loop {
                    let v = 1 + rng();
                    if v != old {
                        buf[l3 + 6..l3 + 8].copy_from_slice(&v.to_le_bytes());
                        break;
                    }
                }
            }
        } else if has_icmp {
            // parity :2657-2661: icmp_fix_checksum(icmp, l-l3, ip6)
            if is_ip6 {
                let mut ip6_copy = [0u8; 40];
                ip6_copy.copy_from_slice(&buf[..40]);
                icmp6_fix_checksum(&mut buf[l3..l], &ip6_copy).ok()?;
            } else {
                icmp_fix_checksum(&mut buf[l3..l], l - l3, None).ok()?;
            }
            if badsum {
                xor_sum_field(&mut buf[l3 + 2..l3 + 4], rng());
            }
        }
    }

    // parity :2664-2716: the final L3 fixup
    if is_ip4 {
        let ip_off = be16(buf, 6);
        if ip_off & (IP_OFFMASK | IP_MF) != 0 {
            // fragmentation shrink (parity :2666-2683)
            let iplen = be16(buf, 2) as usize;
            let off = ((ip_off & IP_OFFMASK) as usize) * 8; // parity <<3
            let frag_start = l3 + off;
            if iplen < l3 || iplen > l {
                return None; // «invalid ip_len»
            }
            let frag_len = iplen - l3;
            if frag_start + frag_len > l {
                return None; // «fragment end is outside»
            }
            if off != 0 {
                buf.copy_within(frag_start..frag_start + frag_len, l3);
            }
            // l = iplen (the packet shrinks to the declared length)
            ip4_fix_checksum(&mut buf[..iplen]).ok()?;
            return Some(iplen);
        }
        buf[2..4].copy_from_slice(&(l as u16).to_be_bytes());
        ip4_fix_checksum(&mut buf[..l]).ok()?;
    } else if is_ip6 {
        // parity :2688-2714: the fragment exthdr shrink
        let frag_hdr = find_ip6_exthdr(buf, l, IPPROTO_FRAGMENT);
        let oflg = frag_hdr.and_then(|off| {
            let o = be16(buf, off + 2);
            (o & (IP6F_OFF_MASK | IP6F_MORE_FRAG) != 0).then_some(o)
        });
        match (frag_hdr, oflg) {
            (Some(frag_off_abs), Some(oflg)) => {
                let plen = be16(buf, 4) as usize;
                let off = (oflg & IP6F_OFF_MASK) as usize;
                let endfrag = frag_off_abs + 8;
                let size_unfragmentable = endfrag - 40;
                if size_unfragmentable > plen {
                    return None; // «invalid ip6_plen»
                }
                let size_fragmentable = plen - size_unfragmentable;
                if endfrag + off + size_fragmentable > l {
                    return None; // «fragmentable part is outside»
                }
                if off != 0 {
                    buf.copy_within(endfrag + off..endfrag + off + size_fragmentable, endfrag);
                }
                return Some(40 + plen);
            }
            _ => {
                buf[4..6].copy_from_slice(&((l - 40) as u16).to_be_bytes());
            }
        }
    }
    Some(l)
}

// ---------------------------------------------------------------------------
// result protocol — parity desync_get_result (desync.c:884-920)
// ---------------------------------------------------------------------------

/// The result protocol of a technique call: more than one result →
/// error; no result or nil → PASS; a non-integer → error; an integer
/// outside [`VERDICT_MASK_VALID_LUA`] (negative included — parity the
/// i64 bit test :905) → error; otherwise the verdict.
fn get_result(results: &MultiValue) -> Result<u8, String> {
    if results.len() > 1 {
        return Err(format!(
            "desync function returned more than one result : {}",
            results.len()
        ));
    }
    let Some(v) = results.front() else {
        // parity :913-914: no return value → PASS
        return Ok(VERDICT_PASS);
    };
    match v {
        // parity :895-896: nil → PASS
        Value::Nil => Ok(VERDICT_PASS),
        Value::Integer(lv) => {
            // parity :899-909: integer + the MASK_VALID_LUA gate (the
            // reference tests the full lua_Integer: a negative value
            // fails the bit test too)
            let invalid_bits = !(VERDICT_MASK_VALID_LUA as i64);
            if *lv < 0 || (*lv & invalid_bits) != 0 {
                Err("desync function returned bad int result".to_string())
            } else {
                Ok(*lv as u8)
            }
        }
        // parity :899-903: non-integer → error
        other => Err(format!(
            "desync function returned non-int result ({})",
            other.type_name()
        )),
    }
}

// ---------------------------------------------------------------------------
// host-function registration
// ---------------------------------------------------------------------------

/// Register the 6б host-function family (replacing the 10c stubs):
/// `instance_cutoff`, `lua_cutoff`, `execution_plan`,
/// `execution_plan_cancel`, `raw_packet` (lua.c:898-1109). The
/// closures share the run session; the `valid` gate keeps them
/// usable only inside a technique call (parity :1118-1121).
pub fn register_desync_functions(
    lua: &Lua,
    session: Rc<RefCell<DesyncSession>>,
    dlog: Arc<dyn crate::lua_runtime::DlogSink>,
    b_debug: bool,
) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- instance_cutoff (parity lua.c:898-951) ------------------------
    {
        let session = session.clone();
        let dlog = dlog.clone();
        reg(
            "instance_cutoff",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                // parity lua_check_argc_range(L,"instance_cutoff",1,2)
                crate::lua_runtime::check_argc_range("instance_cutoff", args.len(), 1, 2)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                let (b_in, b_out) = direction_args(&args, 1)?;
                // parity :924: the ctx->ctrack guard — the driver
                // drops requests without a track; queue unconditionally
                // (divergence 1). The instance name is the run's
                // current one (parity ctx->instance, :928).
                let instance = session.borrow().instance.clone();
                // parity lua.c:926: DLOG("instance cutoff for '%s'
                // in=%u out=%u\n") — b_debug-gated (10g-34: the
                // cutoff observability gap — the reference prints on
                // every raise, Aeris was silent). CAVEAT (6б): the
                // host QUEUES unconditionally, so the reference's
                // track-presence split (:926 with-ctrack vs :947
                // without) is not distinguishable here; the driver
                // apply point stays silent per 4c-решение 4. The
                // trace signals the REQUESTED cutoff — with a track
                // (the live case) it is exactly the reference :926.
                if b_debug {
                    dlog.log(
                        crate::lua_runtime::DlogLevel::Debug,
                        false,
                        &format!(
                            "instance cutoff for '{instance}' in={} out={}\n",
                            b_in as u8, b_out as u8
                        ),
                    );
                }
                session
                    .borrow_mut()
                    .cutoff_requests
                    .push(CutoffRequest::Instance {
                        instance,
                        b_out,
                        b_in,
                    });
                Ok(())
            })?,
        );
    }

    // -- lua_cutoff (parity lua.c:982-1012) ----------------------------
    {
        let session = session.clone();
        let dlog = dlog.clone();
        reg(
            "lua_cutoff",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("lua_cutoff", args.len(), 1, 2)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                let (b_in, b_out) = direction_args(&args, 1)?;
                // parity lua.c:1003: DLOG("lua cutoff from '%s'
                // in=%u out=%u\n") — b_debug-gated (10g-34). Same
                // 6б caveat as instance_cutoff: the reference splits
                // :1003 (with-ctrack) vs :1009 (without); the trace
                // signals the REQUEST.
                let instance = session.borrow().instance.clone();
                if b_debug {
                    dlog.log(
                        crate::lua_runtime::DlogLevel::Debug,
                        false,
                        &format!(
                            "lua cutoff from '{instance}' in={} out={}\n",
                            b_in as u8, b_out as u8
                        ),
                    );
                }
                // parity :1001-1006: one-way direction flags; no
                // track → no-op (the driver drops the request).
                session
                    .borrow_mut()
                    .cutoff_requests
                    .push(CutoffRequest::Lua { b_in, b_out });
                Ok(())
            })?,
        );
    }

    // -- execution_plan (parity lua.c:1014-1084) -----------------------
    {
        let session = session.clone();
        reg(
            "execution_plan",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("execution_plan", args.len(), 1)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                // parity :1022-1081: the table of the functions LEFT
                // (n > ctx->func_n), keyed by `n - func_n`.
                let s = session.borrow();
                let plan = lua.create_table()?;
                for (idx, call) in s.functions.iter().enumerate() {
                    let n = (idx + 1) as u32; // parity: func_n starts at 1
                    if n > s.func_n {
                        let instance = desync_instance(&call.func, s.profile_n, n);
                        let range = if s.incoming {
                            &call.range_in
                        } else {
                            &call.range_out
                        }; // parity :1036
                        let entry = lua.create_table()?;
                        // parity :1041: subst_prefix=false — cannot fail
                        entry.raw_set("arg", pushf_args_table(lua, &call.args, None, false)?)?;
                        entry.raw_set("func", call.func.clone())?;
                        entry.raw_set("func_n", n)?;
                        entry.raw_set("func_instance", instance)?;
                        entry.raw_set("range", pushf_range(lua, range)?)?;
                        let (payload, filter) = pushf_payload(lua, call.payload_type)?;
                        entry.raw_set("payload", payload)?;
                        entry.raw_set("payload_filter", filter)?;
                        plan.raw_set(n - s.func_n, entry)?;
                    }
                }
                Ok(Value::Table(plan))
            })?,
        );
    }

    // -- execution_plan_cancel (parity lua.c:1085-1095) ----------------
    {
        let session = session.clone();
        reg(
            "execution_plan_cancel",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("execution_plan_cancel", args.len(), 1)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                // parity :1093: the driver observes it at :1156
                session.borrow_mut().cancel = true;
                Ok(())
            })?,
        );
    }

    // -- raw_packet (parity lua.c:1098-1109) ---------------------------
    {
        let session = session.clone();
        reg(
            "raw_packet",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("raw_packet", args.len(), 1)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                // parity :1106: ctx->dis->data_pkt / len_pkt
                let bytes = session.borrow().packet.clone();
                Ok(Value::String(lua.create_string(bytes)?))
            })?,
        );
    }

    Ok(())
}

/// Parity `luaL_checktype(LUA_TTABLE)` for the reconstruct family.
fn require_table_arg(args: &Variadic<Value>, idx: usize) -> LuaResult<Table> {
    match args.get(idx) {
        Some(Value::Table(t)) => Ok(t.clone()),
        Some(other) => Err(LuaError::RuntimeError(format!(
            "table expected, got {}",
            other.type_name()
        ))),
        None => Err(LuaError::RuntimeError(
            "table expected, got nothing".to_string(),
        )),
    }
}

/// Register the 6в packet-conversion family (replacing the 10c
/// stubs): the dissect section parsers + the full `dissect`, the
/// reconstruct builders + `reconstruct_dissect`, and the csum family
/// (lua.c registry section «convert table representation to blob or
/// vise versa»). Standalone converters — no session, no `valid` gate
/// (parity: the reference host functions take no ctx).
pub fn register_packet_functions(lua: &Lua) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };
    // divergence 7: one in-state xorshift serves the whole registry
    // (parity the process-global libc `random()`)
    let rng = Rc::new(Cell::new(0x9E37_79B9_7F4A_7C15));

    // -- dissect_iphdr (parity lua.c:1533-1546) -------------------------
    reg(
        "dissect_iphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("dissect_iphdr", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            // parity lua_push_iphdr: the len gate → nil
            if data.len() < 20 {
                return Ok(Value::Nil);
            }
            Ok(Value::Table(push_iphdr_table(lua, &data)?))
        })?,
    );

    // -- dissect_ip6hdr (parity lua.c:1648-1661) ------------------------
    reg(
        "dissect_ip6hdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("dissect_ip6hdr", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            if data.len() < 40 {
                return Ok(Value::Nil);
            }
            Ok(Value::Table(push_ip6hdr_table(lua, &data)?))
        })?,
    );

    // -- dissect_tcphdr (parity lua.c:1402-1415) ------------------------
    reg(
        "dissect_tcphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("dissect_tcphdr", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            if data.len() < 20 {
                return Ok(Value::Nil);
            }
            Ok(Value::Table(push_tcphdr_table(lua, &data)?))
        })?,
    );

    // -- dissect_udphdr (parity lua.c:1443-1455) ------------------------
    reg(
        "dissect_udphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("dissect_udphdr", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            if data.len() < 8 {
                return Ok(Value::Nil);
            }
            Ok(Value::Table(push_udphdr_table(lua, &data)?))
        })?,
    );

    // -- dissect_icmphdr (parity lua.c:1484-1497) -----------------------
    reg(
        "dissect_icmphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("dissect_icmphdr", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            if data.len() < 8 {
                return Ok(Value::Nil);
            }
            Ok(Value::Table(push_icmphdr_table(lua, &data)?))
        })?,
    );

    // -- dissect (parity lua.c:2745-2762 + proto_dissect_l3l4) ----------
    reg(
        "dissect",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc_range("dissect", args.len(), 1, 2)?;
            let data = require_string_arg(&args, 0)?;
            // parity :2755: no_payload_check = arg 2 truthy
            let no_payload_check = args.get(1).map(extract_flag).unwrap_or(false);
            let dis = Dissect::parse(&data, no_payload_check);
            // parity lua_push_dissect: the struct pointer is never
            // NULL (stack struct) → always a table
            Ok(Value::Table(push_dis_table(lua, &dis)?))
        })?,
    );

    // -- reconstruct_iphdr (parity lua.c:2159-2172) ---------------------
    reg(
        "reconstruct_iphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("reconstruct_iphdr", args.len(), 1)?;
            let table = require_table_arg(&args, 0)?;
            // parity :2165: the 60-byte buffer
            let mut buf = [0u8; 60];
            match reconstruct_iphdr(&table, &mut buf) {
                Some(len) => Ok(Value::String(lua.create_string(&buf[..len])?)),
                None => Err(LuaError::RuntimeError("invalid data for iphdr".to_string())),
            }
        })?,
    );

    // -- reconstruct_ip6hdr (parity lua.c:2062-2080) --------------------
    reg(
        "reconstruct_ip6hdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc_range("reconstruct_ip6hdr", args.len(), 1, 2)?;
            let table = require_table_arg(&args, 0)?;
            // parity :2073: keepsum/badsum are NULL here
            let opts = extract_reconstruct_opts(args.get(1))?;
            // parity :2067: the 512-byte buffer
            let mut buf = [0u8; 512];
            match reconstruct_ip6hdr(
                &table,
                &mut buf,
                opts.ip6_last_proto,
                opts.ip6_preserve_next,
            ) {
                Some(len) => Ok(Value::String(lua.create_string(&buf[..len])?)),
                None => Err(LuaError::RuntimeError(
                    "invalid data for ip6hdr".to_string(),
                )),
            }
        })?,
    );

    // -- reconstruct_tcphdr (parity lua.c:2312-2325) --------------------
    reg(
        "reconstruct_tcphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("reconstruct_tcphdr", args.len(), 1)?;
            let table = require_table_arg(&args, 0)?;
            // parity :2317: the 60-byte buffer
            let mut buf = [0u8; 60];
            match reconstruct_tcphdr(&table, &mut buf) {
                Some(len) => Ok(Value::String(lua.create_string(&buf[..len])?)),
                None => Err(LuaError::RuntimeError(
                    "invalid data for tcphdr".to_string(),
                )),
            }
        })?,
    );

    // -- reconstruct_udphdr (parity lua.c:2358-2369) --------------------
    reg(
        "reconstruct_udphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("reconstruct_udphdr", args.len(), 1)?;
            let table = require_table_arg(&args, 0)?;
            let mut buf = [0u8; 8];
            match reconstruct_udphdr(&table, &mut buf) {
                Some(()) => Ok(Value::String(lua.create_string(buf)?)),
                None => Err(LuaError::RuntimeError(
                    "invalid data for udphdr".to_string(),
                )),
            }
        })?,
    );

    // -- reconstruct_icmphdr (parity lua.c:2403-2414) -------------------
    reg(
        "reconstruct_icmphdr",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("reconstruct_icmphdr", args.len(), 1)?;
            let table = require_table_arg(&args, 0)?;
            let mut buf = [0u8; 8];
            match reconstruct_icmphdr(&table, &mut buf) {
                Some(()) => Ok(Value::String(lua.create_string(buf)?)),
                None => Err(LuaError::RuntimeError(
                    "invalid data for icmphdr".to_string(),
                )),
            }
        })?,
    );

    // -- reconstruct_dissect (parity lua.c:2727-2748) -------------------
    {
        let rng = rng.clone();
        reg(
            "reconstruct_dissect",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("reconstruct_dissect", args.len(), 1, 2)?;
                let table = require_table_arg(&args, 0)?;
                let opts = extract_reconstruct_opts(args.get(1))?;
                // divergence 9: the heap buffer (the reference uses a
                // 64 KiB stack one — RECONSTRUCT_MAX_SIZE)
                let mut buf = vec![0u8; 65536];
                let rng_cell = rng.clone();
                let mut next_r = move || -> u16 {
                    let mut st = rng_cell.get();
                    let v = badsum_rand(&mut st);
                    rng_cell.set(st);
                    v
                };
                match reconstruct_dissect_into(
                    &table,
                    &mut buf,
                    opts.keepsum,
                    opts.badsum,
                    opts.ip6_last_proto,
                    opts.ip6_preserve_next,
                    &mut next_r,
                ) {
                    Some(len) => Ok(Value::String(lua.create_string(&buf[..len])?)),
                    None => Err(LuaError::RuntimeError("invalid dissect data".to_string())),
                }
            })?,
        );
    }

    // -- csum_ip4_fix (parity lua.c:2770-2789) --------------------------
    reg(
        "csum_ip4_fix",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("csum_ip4_fix", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            // parity :2779-2780
            if data.len() > 60 || !Dissect::check_ipv4(&data) {
                return Err(LuaError::RuntimeError("invalid ip header".to_string()));
            }
            // parity :2782-2784: the fixed copy
            let mut fixed = data;
            ip4_fix_checksum(&mut fixed).map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            Ok(Value::String(lua.create_string(fixed)?))
        })?,
    );

    // -- csum_tcp_fix (parity lua.c:2790-2829) --------------------------
    reg(
        "csum_tcp_fix",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("csum_tcp_fix", args.len(), 3)?;
            let b_ip = require_string_arg(&args, 0)?;
            let b_tcp = require_string_arg(&args, 1)?;
            let b_pl = require_string_arg(&args, 2)?;
            // parity :2802-2807: the ip family gate
            let is4 = Dissect::check_ipv4(&b_ip);
            let is6 = Dissect::check_ipv6(&b_ip);
            if !is4 && !is6 {
                return Err(LuaError::RuntimeError("invalid ip header".to_string()));
            }
            // parity :2809-2812
            if !Dissect::check_tcp(&b_tcp) {
                return Err(LuaError::RuntimeError("invalid tcp header".to_string()));
            }
            // parity :2814-2816
            if b_pl.len() > 0xFFFF {
                return Err(LuaError::RuntimeError("invalid payload length".to_string()));
            }
            // parity :2818-2825: tcp+payload buffer, fix, return the
            // header part only
            let l_tcp = b_tcp.len();
            let mut tpl = b_tcp;
            tpl.extend_from_slice(&b_pl);
            if is4 {
                let src: [u8; 4] = b_ip[12..16].try_into().unwrap();
                let dst: [u8; 4] = b_ip[16..20].try_into().unwrap();
                tcp4_fix_checksum(&mut tpl, &src, &dst)
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            } else {
                let src: [u8; 16] = b_ip[8..24].try_into().unwrap();
                let dst: [u8; 16] = b_ip[24..40].try_into().unwrap();
                tcp6_fix_checksum(&mut tpl, &src, &dst)
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            }
            Ok(Value::String(lua.create_string(&tpl[..l_tcp])?))
        })?,
    );

    // -- csum_udp_fix (parity lua.c:2830-2869) --------------------------
    reg(
        "csum_udp_fix",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("csum_udp_fix", args.len(), 3)?;
            let b_ip = require_string_arg(&args, 0)?;
            let b_udp = require_string_arg(&args, 1)?;
            let b_pl = require_string_arg(&args, 2)?;
            let is4 = Dissect::check_ipv4(&b_ip);
            let is6 = Dissect::check_ipv6(&b_ip);
            if !is4 && !is6 {
                return Err(LuaError::RuntimeError("invalid ip header".to_string()));
            }
            // parity :2855-2858
            if !Dissect::check_udp(&b_udp) {
                return Err(LuaError::RuntimeError("invalid udp header".to_string()));
            }
            if b_pl.len() > 0xFFFF {
                return Err(LuaError::RuntimeError("invalid payload length".to_string()));
            }
            let l_udp = b_udp.len();
            let mut tpl = b_udp;
            tpl.extend_from_slice(&b_pl);
            if is4 {
                let src: [u8; 4] = b_ip[12..16].try_into().unwrap();
                let dst: [u8; 4] = b_ip[16..20].try_into().unwrap();
                udp4_fix_checksum(&mut tpl, &src, &dst)
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            } else {
                let src: [u8; 16] = b_ip[8..24].try_into().unwrap();
                let dst: [u8; 16] = b_ip[24..40].try_into().unwrap();
                udp6_fix_checksum(&mut tpl, &src, &dst)
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            }
            Ok(Value::String(lua.create_string(&tpl[..l_udp])?))
        })?,
    );

    // -- csum_icmp_fix (parity lua.c:2870-2909) -------------------------
    reg(
        "csum_icmp_fix",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("csum_icmp_fix", args.len(), 3)?;
            let b_ip = require_string_arg(&args, 0)?;
            let b_icmp = require_string_arg(&args, 1)?;
            let b_pl = require_string_arg(&args, 2)?;
            let is4 = Dissect::check_ipv4(&b_ip);
            let is6 = Dissect::check_ipv6(&b_ip);
            if !is4 && !is6 {
                return Err(LuaError::RuntimeError("invalid ip header".to_string()));
            }
            // parity :2895-2898
            if !Dissect::check_icmp(&b_icmp) {
                return Err(LuaError::RuntimeError("invalid icmp header".to_string()));
            }
            if b_pl.len() > 0xFFFF {
                return Err(LuaError::RuntimeError("invalid payload length".to_string()));
            }
            let l_icmp = b_icmp.len();
            let mut tpl = b_icmp;
            tpl.extend_from_slice(&b_pl);
            // parity :2905: icmp_fix_checksum(icmp, l_tpl, ip6) —
            // the v4 header is unused (the reference passes NULL)
            let l_tpl = tpl.len();
            if is6 {
                icmp_fix_checksum(&mut tpl, l_tpl, Some(&b_ip))
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            } else {
                icmp_fix_checksum(&mut tpl, l_tpl, None)
                    .map_err(|e| LuaError::RuntimeError(e.to_string()))?;
            }
            Ok(Value::String(lua.create_string(&tpl[..l_icmp])?))
        })?,
    );

    Ok(())
}

/// Parity `l7payload_from_name` (lua.c:3346-3348): the payload-name
/// reader with the reference error text.
///
/// Divergence (safety): the reference passes the raw C string to
/// strcmp; Aeris lossily decodes (script names are ASCII in practice —
/// a non-UTF8 name simply fails the lookup either way).
fn l7_payload_or_err(name: &[u8]) -> LuaResult<L7Payload> {
    let name = String::from_utf8_lossy(name);
    L7Payload::from_name(&name)
        .ok_or_else(|| LuaError::RuntimeError(format!("bad payload type : '{name}'")))
}

/// Register the 6г(i) position-marker family (replacing the 10c
/// stubs): the DSL marker resolvers over any supported payload
/// (lua.c registry «resolve position markers in any supported
/// payload»). Standalone converters — no session, no `valid` gate
/// (parity: the reference host functions take no ctx).
pub fn register_resolve_functions(lua: &Lua) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- resolve_pos (parity lua.c:3332-3361) ---------------------------
    reg(
        "resolve_pos",
        lua.create_function(|_lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc_range("resolve_pos", args.len(), 3, 4)?;
            let data = require_string_arg(&args, 0)?;
            let l7name = require_string_arg(&args, 1)?;
            let smarker = require_string_arg(&args, 2)?;
            // parity :3344: `argc>=4 && lua_toboolean(L,4)`
            let zero_based = args.get(3).map(extract_flag).unwrap_or(false);
            let l7 = l7_payload_or_err(&l7name)?;
            let marker = posmarker_parse(&smarker).ok_or_else(|| {
                LuaError::RuntimeError(format!(
                    "bad marker : '{}'",
                    String::from_utf8_lossy(&smarker)
                ))
            })?;
            match resolve_pos(&data, l7, &marker) {
                // parity :3358: `pos + !bZeroBased`
                Some(p) => Ok(Value::Integer(p as i64 + i64::from(!zero_based))),
                None => Ok(Value::Nil),
            }
        })?,
    );

    // -- resolve_multi_pos (parity lua.c:3362-3391) ---------------------
    reg(
        "resolve_multi_pos",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc_range("resolve_multi_pos", args.len(), 3, 4)?;
            let data = require_string_arg(&args, 0)?;
            let l7name = require_string_arg(&args, 1)?;
            let smarkers = require_string_arg(&args, 2)?;
            let zero_based = args.get(3).map(extract_flag).unwrap_or(false);
            let l7 = l7_payload_or_err(&l7name)?;
            // parity :3380-3384: the 128-marker cap + the list error
            let markers = posmarker_list_parse(&smarkers, 128)
                .ok_or_else(|| LuaError::RuntimeError("bad marker list".to_string()))?;
            let pos = resolve_multi_pos(&data, l7, &markers);
            // parity :3387-3388: the 1-based sorted+unique table
            let t = lua.create_table()?;
            for (i, p) in pos.iter().enumerate() {
                t.raw_set(i + 1, *p as i64 + i64::from(!zero_based))?;
            }
            Ok(Value::Table(t))
        })?,
    );

    // -- resolve_range (parity lua.c:3392-3439) -------------------------
    reg(
        "resolve_range",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc_range("resolve_range", args.len(), 3, 5)?;
            let data = require_string_arg(&args, 0)?;
            let l7name = require_string_arg(&args, 1)?;
            let smarkers = require_string_arg(&args, 2)?;
            // parity :3405-3406: strict / zero_based truthiness
            let strict = args.get(3).map(extract_flag).unwrap_or(false);
            let zero_based = args.get(4).map(extract_flag).unwrap_or(false);
            let l7 = l7_payload_or_err(&l7name)?;
            // parity :3412-3418: exactly 2 markers
            let markers = posmarker_list_parse(&smarkers, 2)
                .ok_or_else(|| LuaError::RuntimeError("bad marker list".to_string()))?;
            if markers.len() != 2 {
                return Err(LuaError::RuntimeError(
                    "resolve_range require 2 markers".to_string(),
                ));
            }
            let pos0 = resolve_pos(&data, l7, &markers[0]);
            let pos1 = resolve_pos(&data, l7, &markers[1]);
            // parity :3421: both miss → nil; strict + any miss → nil
            if pos0.is_none() && pos1.is_none() || strict && (pos0.is_none() || pos1.is_none()) {
                return Ok(Value::Nil);
            }
            // parity :3426-3427: pos[0]=0; pos[1]=len-1 — the size_t
            // wrap of an empty buffer lands as -1 in ssize_t (the
            // p0>p1 gate below then yields nil)
            let p0 = pos0.unwrap_or(0) as isize;
            let p1 = pos1.unwrap_or(data.len().wrapping_sub(1)) as isize;
            if p0 > p1 {
                return Ok(Value::Nil);
            }
            let t = lua.create_table()?;
            t.raw_set(1, p0 as i64 + i64::from(!zero_based))?;
            t.raw_set(2, p1 as i64 + i64::from(!zero_based))?;
            Ok(Value::Table(t))
        })?,
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// 6г(ii-a): the send / info / tls host family (parity lua.c:2969-3484)
// ---------------------------------------------------------------------------
//
// Design decisions: journal «6г(ii): ДИЗАЙН-РЕШЕНИЯ» пп.1-8 — the
// sink holder injection (absent sink → the honest `false`), the
// std::net route lookup for `get_source_ip` (no FFI), the shared
// runtime RNG for `tls_mod`, the local xorshift badsum state for
// `rawsend_dissect` (divergence 7 class).

/// Parity `lua_rawsend_extract_options` (lua.c:2969-3001): the
/// optional options table `{repeats, fwmark, ifout}`. Absent/nil →
/// the defaults (1 / the fwmark base / NULL).
struct RawSendOpts {
    repeats: i32,
    fwmark: u32,
    /// Divergence (minor): the reference keeps a C string; Aeris owns
    /// the lossy-UTF8 form (Windows interface names are ASCII — the
    /// reference passes them through verbatim).
    ifout: Option<Vec<u8>>,
}

fn extract_rawsend_opts(
    args: &Variadic<Value>,
    idx: usize,
    fwmark_base: u32,
) -> LuaResult<RawSendOpts> {
    let table = match args.get(idx) {
        None | Some(Value::Nil) => {
            return Ok(RawSendOpts {
                repeats: 1,
                fwmark: fwmark_base,
                ifout: None,
            });
        }
        Some(Value::Table(t)) => t.clone(),
        Some(other) => {
            // parity :2979: luaL_checktype(LUA_TTABLE)
            return Err(LuaError::RuntimeError(format!(
                "table expected, got {}",
                other.type_name()
            )));
        }
    };
    // parity :2982-2986: (int)lua_tointeger; <0 → error; 0 → 1
    let repeats = lua_tointeger_compat(&field(&table, "repeats")) as i32;
    if repeats < 0 {
        return Err(LuaError::RuntimeError(
            "rawsend: negative repeats".to_string(),
        ));
    }
    let repeats = if repeats == 0 { 1 } else { repeats };
    // parity :2991: (uint32_t)lua_tolint | params.desync_fwmark
    let fwmark = lua_tointeger_compat(&field(&table, "fwmark")) as u32 | fwmark_base;
    // parity :2997: the string or NULL (anything else → NULL)
    let ifout = match field(&table, "ifout") {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        _ => None,
    };
    Ok(RawSendOpts {
        repeats,
        fwmark,
        ifout,
    })
}

/// Parity `extract_dst` (darkmagic.c:113-134): the destination
/// address from the raw IP header (v4: bytes 16..20, v6: 24..40 —
/// the same offsets as [`Dissect::dst_addr`]). The family gates
/// guarantee the minimum lengths (20/40).
fn extract_dst_view(data: &[u8]) -> Option<IpAddrView> {
    if Dissect::check_ipv4(data) {
        Some(IpAddrView::V4(data[16..20].try_into().unwrap()))
    } else if Dissect::check_ipv6(data) {
        Some(IpAddrView::V6(data[24..40].try_into().unwrap()))
    } else {
        None
    }
}

/// Register the 6г(ii-a) send/info/tls family (replacing the four
/// 10c stubs): `rawsend`/`rawsend_dissect` (the raw injection over
/// the [`RawSink`] holder), `get_source_ip` (the route lookup) and
/// `tls_mod` (the fake TLS mutation).
///
/// `pub(crate)`: the only caller is [`crate::lua_runtime`], and the
/// `rng` parameter is the crate-private [`Rng`] (a `pub` signature
/// would leak it — the `private_interfaces` lint).
pub(crate) fn register_send_functions(
    lua: &Lua,
    sink: Rc<RefCell<Option<Box<dyn RawSink>>>>,
    rng: Arc<Mutex<Rng>>,
    fwmark_base: u32,
    dlog: Arc<dyn crate::lua_runtime::DlogSink>,
    b_debug: bool,
) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };
    // divergence 7 class: the local xorshift badsum state for the
    // rawsend_dissect reconstruct (the same pattern as
    // register_packet_functions — the reference draws from the
    // process-global random()).
    let badsum_state = Rc::new(Cell::new(0x9E37_79B9_7F4A_7C15));

    // -- rawsend (parity lua.c:3003-3029) --------------------------------
    {
        let sink = sink.clone();
        let dlog = dlog.clone();
        reg(
            "rawsend",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("rawsend", args.len(), 1, 2)?;
                let data = require_string_arg(&args, 0)?;
                let opts = extract_rawsend_opts(&args, 1, fwmark_base)?;
                // parity :3021-3022: the dst extraction BEFORE the send
                let dst = extract_dst_view(&data)
                    .ok_or_else(|| LuaError::RuntimeError("bad ip4/ip6 header".to_string()))?;
                // design decision 1: absent sink → the honest false
                let ifout = opts
                    .ifout
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                // parity lua.c:3023: DLOG("rawsend repeats=%d size=%zu
                // ifout=%s fwmark=%08X\n") BEFORE the send (the DLOG
                // macro gates on params.debug — b_debug here). WHY
                // (10g-16н YouTube-диагностика): это C-уровневая
                // wire-картина инъекций — по ней сверяют сегментацию
                // MSS multisplit-частей против реф-ленты.
                if b_debug {
                    dlog.log(
                        crate::lua_runtime::DlogLevel::Debug,
                        false,
                        &format!(
                            "rawsend repeats={} size={} ifout={} fwmark={:08X}\n",
                            opts.repeats,
                            data.len(),
                            ifout.as_deref().unwrap_or(""),
                            opts.fwmark
                        ),
                    );
                }
                let ok = match sink.borrow_mut().as_mut() {
                    Some(sink) => rawsend_rep(
                        sink.as_mut(),
                        dst,
                        opts.fwmark,
                        ifout.as_deref(),
                        &data,
                        opts.repeats,
                    ),
                    None => false,
                };
                Ok(Value::Boolean(ok))
            })?,
        );
    }

    // -- rawsend_dissect (parity lua.c:3031-3062) ------------------------
    {
        let sink = sink.clone();
        let dlog = dlog.clone();
        let badsum_state = badsum_state.clone();
        reg(
            "rawsend_dissect",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("rawsend_dissect", args.len(), 1, 3)?;
                let table = require_table_arg(&args, 0)?;
                let opts = extract_rawsend_opts(&args, 1, fwmark_base)?;
                let ropts = extract_reconstruct_opts(args.get(2))?;
                // divergence 9: the heap buffer (the reference uses a
                // 64 KiB stack one — RECONSTRUCT_MAX_SIZE)
                let mut buf = vec![0u8; 65536];
                let state = badsum_state.clone();
                let mut next_r = move || -> u16 {
                    let mut st = state.get();
                    let v = badsum_rand(&mut st);
                    state.set(st);
                    v
                };
                // parity :3051-3053
                let len = match reconstruct_dissect_into(
                    &table,
                    &mut buf,
                    ropts.keepsum,
                    ropts.badsum,
                    ropts.ip6_last_proto,
                    ropts.ip6_preserve_next,
                    &mut next_r,
                ) {
                    Some(len) => len,
                    None => return Err(LuaError::RuntimeError("invalid dissect data".to_string())),
                };
                // parity :3055-3056
                let dst = extract_dst_view(&buf[..len])
                    .ok_or_else(|| LuaError::RuntimeError("bad ip4/ip6 header".to_string()))?;
                let ifout = opts
                    .ifout
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                // parity lua.c:3057: DLOG("rawsend_dissect repeats=%d
                // size=%zu badsum=%u ifout=%s fwmark=%08X\n") BEFORE
                // the send (b_debug-gated — see the rawsend probe).
                if b_debug {
                    dlog.log(
                        crate::lua_runtime::DlogLevel::Debug,
                        false,
                        &format!(
                            "rawsend_dissect repeats={} size={} badsum={} ifout={} fwmark={:08X}\n",
                            opts.repeats,
                            len,
                            u8::from(ropts.badsum),
                            ifout.as_deref().unwrap_or(""),
                            opts.fwmark
                        ),
                    );
                }
                let ok = match sink.borrow_mut().as_mut() {
                    Some(sink) => rawsend_rep(
                        sink.as_mut(),
                        dst,
                        opts.fwmark,
                        ifout.as_deref(),
                        &buf[..len],
                        opts.repeats,
                    ),
                    None => false,
                };
                Ok(Value::Boolean(ok))
            })?,
        );
    }

    // -- get_source_ip (parity lua.c:3127-3161 + darkmagic.c:668-722) ----
    reg(
        "get_source_ip",
        lua.create_function(|lua, args: Variadic<Value>| {
            crate::lua_runtime::check_argc("get_source_ip", args.len(), 1)?;
            let data = require_string_arg(&args, 0)?;
            // parity :3142-3157: exactly 4 / 16 bytes
            let target: std::net::IpAddr = match data.len() {
                4 => {
                    let a: [u8; 4] = data[..4].try_into().unwrap();
                    std::net::IpAddr::V4(a.into())
                }
                16 => {
                    let a: [u8; 16] = data[..16].try_into().unwrap();
                    std::net::IpAddr::V6(a.into())
                }
                n => return Err(LuaError::RuntimeError(format!("invalid IP length {n}"))),
            };
            // design decision 4: std::net is exactly the reference
            // socket/connect/getsockname sequence — connect triggers
            // the kernel route lookup, local_addr reads the source.
            // Divergence: the reference never binds explicitly (the
            // implicit bind happens at connect); Aeris binds
            // family-matched UNSPECIFIED:0 — observationally the
            // same.
            let sock = match target {
                std::net::IpAddr::V4(_) => std::net::UdpSocket::bind("0.0.0.0:0"),
                std::net::IpAddr::V6(_) => std::net::UdpSocket::bind("[::]:0"),
            };
            let Ok(sock) = sock else {
                return Ok(Value::Nil); // parity: socket() < 0 → false
            };
            // parity: the target port 0xFFFF is irrelevant for the
            // route lookup — kept for literal parity
            if sock
                .connect(std::net::SocketAddr::new(target, 0xFFFF))
                .is_err()
            {
                return Ok(Value::Nil); // parity: connect failure → false
            }
            match sock.local_addr() {
                Ok(local) => {
                    let bytes: Vec<u8> = match local.ip() {
                        std::net::IpAddr::V4(a) => a.octets().to_vec(),
                        std::net::IpAddr::V6(a) => a.octets().to_vec(),
                    };
                    Ok(Value::String(lua.create_string(&bytes)?))
                }
                Err(_) => Ok(Value::Nil), // parity: getsockname failure
            }
        })?,
    );

    // -- tls_mod (parity lua.c:3441-3484) --------------------------------
    {
        let rng = rng.clone();
        reg(
            "tls_mod",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("tls_mod", args.len(), 2, 3)?;
                let fake_tls = require_string_arg(&args, 0)?;
                let modlist = require_string_arg(&args, 1)?;
                // parity :3454-3457: the optional payload (nil → absent)
                let payload: Option<Vec<u8>> =
                    if args.len() >= 3 && !matches!(args.get(2), Some(Value::Nil)) {
                        Some(require_string_arg(&args, 2)?)
                    } else {
                        None
                    };
                // parity :3460-3461
                let m = tls_mod_parse_list(&modlist).ok_or_else(|| {
                    LuaError::RuntimeError(format!(
                        "invalid tls mod list : '{}'",
                        String::from_utf8_lossy(&modlist)
                    ))
                })?;
                // parity :3463/:3477-3481: no flags → the input unchanged
                if m.flags == 0 {
                    return Ok(Value::String(lua.create_string(&fake_tls)?));
                }
                // design decision 6: the shared runtime RNG (the
                // reference fills from the process-global random()).
                // Poison cannot occur (single-threaded runtime); the
                // guard recovers anyway.
                let mut rng = rng.lock().unwrap_or_else(|e| e.into_inner());
                // the parity buffer (lua.c:3465-3469): maxlen =
                // len + sizeof(mod.sni) + 4
                let mut buf = fake_tls.clone();
                let maxlen = fake_tls.len() + 256 + 4;
                match tls_mod_apply(&m, payload.as_deref(), &mut buf, maxlen, &mut rng) {
                    Some(new_size) => Ok(Value::String(lua.create_string(&buf[..new_size])?)),
                    None => Ok(Value::Nil),
                }
            })?,
        );
    }

    Ok(())
}

/// Parity `fake_tls_mod` flags (protocol.h:140-144).
const FAKE_TLS_MOD_RND: u32 = 0x01;
const FAKE_TLS_MOD_RND_SNI: u32 = 0x02;
const FAKE_TLS_MOD_SNI: u32 = 0x04;
const FAKE_TLS_MOD_DUP_SID: u32 = 0x08;
const FAKE_TLS_MOD_PADENCAP: u32 = 0x10;

/// Parity `tld` (params.c:90): the rndsni TLD pool.
const TLS_MOD_TLD: [&[u8]; 6] = [b"com", b"org", b"net", b"edu", b"gov", b"biz"];

/// Parity `struct fake_tls_mod` (protocol.h:135-139): the flag set +
/// the SNI bytes. Divergence (minor): the reference keeps `char
/// sni[256]` (a C string — NUL terminates); mlua strings are byte
/// strings, so an embedded NUL does not truncate a token. No
/// reference test covers that case.
struct FakeTlsMod {
    flags: u32,
    sni: Vec<u8>,
}

/// Parity `TLSMod_parse_list` (protocol.c:745-788): the comma-
/// separated option list; `None` = the parse failure (the caller
/// raises «invalid tls mod list : '%s'»).
fn tls_mod_parse_list(modlist: &[u8]) -> Option<FakeTlsMod> {
    let mut m = FakeTlsMod {
        flags: 0,
        sni: Vec::new(),
    };
    let mut p = 0usize;
    while p < modlist.len() {
        // parity :755-757: the token up to ',' or the end
        let e = modlist[p..]
            .iter()
            .position(|&c| c == b',')
            .map_or(modlist.len(), |i| p + i);
        // parity :759: the opt[140] truncation
        let mut token = &modlist[p..e];
        if token.len() >= 140 {
            token = &token[..139];
        }
        // parity :763-764: the '=' split (name / value)
        let (name, val) = match token.iter().position(|&c| c == b'=') {
            Some(i) => (&token[..i], Some(&token[i + 1..])),
            None => (token, None),
        };
        match name {
            b"rnd" => m.flags |= FAKE_TLS_MOD_RND,
            b"rndsni" => m.flags |= FAKE_TLS_MOD_RND_SNI,
            b"dupsid" => m.flags |= FAKE_TLS_MOD_DUP_SID,
            b"padencap" => m.flags |= FAKE_TLS_MOD_PADENCAP,
            b"sni" => {
                m.flags |= FAKE_TLS_MOD_SNI;
                // parity :777: the missing/empty value → false
                let v = val.filter(|v| !v.is_empty())?;
                // parity :778-779: strncpy sni[256] - 1
                m.sni = v[..v.len().min(255)].to_vec();
            }
            b"none" => {}
            _ => return None, // parity :781-782
        }
        // parity :784: p = e + !!*e (skip the comma)
        p = e + usize::from(e < modlist.len());
    }
    Some(m)
}

/// The wrapping u16 add at an offset (parity `(uint16_t)(pntoh16 +
/// delta)` — protocol.c:843-848/947-948: the C int arithmetic
/// truncated to u16 == mod 2^16).
fn add_u16(buf: &mut [u8], off: usize, delta: isize) {
    let v = be16(buf, off);
    buf[off..off + 2].copy_from_slice(&v.wrapping_add(delta as u16).to_be_bytes());
}

/// The wrapping 24-bit add at an offset (parity phton24 over
/// `(uint32_t)(pntoh24 + delta)` — protocol.c:844/949: the low 3
/// bytes == mod 2^24).
fn add_u24(buf: &mut [u8], off: usize, delta: isize) {
    let v = ((buf[off] as u32) << 16) | ((buf[off + 1] as u32) << 8) | buf[off + 2] as u32;
    let v = v.wrapping_add(delta as u32);
    buf[off..off + 3].copy_from_slice(&v.to_be_bytes()[1..]);
}

/// The 24-bit big-endian read at an offset (parity `pntoh24`).
fn be24(data: &[u8], off: usize) -> u32 {
    ((data[off] as u32) << 16) | ((data[off + 1] as u32) << 8) | data[off + 2] as u32
}

/// Parity `TLSMod` (protocol.c:793-972): apply the flag set to the
/// fake TLS record IN PLACE (the caller pre-copied it — parity the
/// userdata buffer, lua.c:3467-3469). `Some(new_size)` = applied
/// (the caller pushes the bytes), `None` = the FATAL failure (the
/// caller pushes nil). The non-fatal payload branches (dupsid
/// mismatches, padencap length overflow) skip silently — parity the
/// DLOG warnings.
fn tls_mod_apply(
    m: &FakeTlsMod,
    payload: Option<&[u8]>,
    buf: &mut Vec<u8>,
    maxlen: usize,
    rng: &mut Rng,
) -> Option<usize> {
    // `buf` stays exactly the logical length throughout: every parse
    // gate below (`is_tls_client_hello`, `tls_find_ext_*`) reads
    // `buf.len()` as the record size (parity the reference passing
    // `*fake_tls_size`, not the buffer capacity). The SNI rebuild and
    // the padding-ext append resize it to the new logical length.
    let mut size = buf.len();
    // parity :798: the structural gate (CH + >= 44 + the sid fits)
    if !is_tls_client_hello(buf, false) || size < 44 || size < 44 + buf[43] as usize {
        return None;
    }
    // parity :803-811: the extensions-length offset for the
    // SNI/padencap flags
    let mut extlen_offset = 0usize;
    if m.flags & (FAKE_TLS_MOD_RND_SNI | FAKE_TLS_MOD_SNI | FAKE_TLS_MOD_PADENCAP) != 0 {
        extlen_offset = tls_find_ext_len(buf)?;
    }
    // parity :812-893: the SNI family
    if m.flags & (FAKE_TLS_MOD_RND_SNI | FAKE_TLS_MOD_SNI) != 0 {
        // parity :814/:820: the SNI ext + the host gates
        let (ext_off, host_off, slen0) = tls_sni_location(buf)?;
        let mut slen = slen0 as usize;
        if m.flags & FAKE_TLS_MOD_SNI != 0 {
            // parity :826-855: the SNI replacement
            let slen_new = m.sni.len();
            let delta = slen_new as isize - slen as isize;
            if delta != 0 {
                // parity :836-841: the buffer space gate
                if size as isize + delta > maxlen as isize {
                    return None;
                }
                // parity :842: the memmove of the tail — the rebuild
                // form (every length field lives BEFORE host_off, so
                // the shifts below cannot be clobbered)
                let mut rebuilt = Vec::with_capacity(size + usize::try_from(delta).unwrap_or(0));
                rebuilt.extend_from_slice(&buf[..host_off]);
                rebuilt.extend_from_slice(&m.sni);
                rebuilt.extend_from_slice(&buf[host_off + slen..size]);
                *buf = rebuilt;
                // parity :843-848: the length recalculation
                add_u16(buf, 3, delta); // the record length
                add_u24(buf, 6, delta); // the handshake length
                add_u16(buf, extlen_offset, delta);
                add_u16(buf, ext_off - 2, delta); // the ext length
                add_u16(buf, ext_off, delta); // the list length
                add_u16(buf, host_off - 2, delta); // the name length
                // parity :849: `*fake_tls_size += slen_delta` — the
                // signed delta (C size_t wrap == the gated non-negative
                // result; the :836 gate proved size+delta <= maxlen and
                // size+delta >= host_off >= 0)
                size = (size as isize + delta) as usize;
            }
            // parity :854: the name bytes
            buf[host_off..host_off + slen_new].copy_from_slice(&m.sni);
            slen = slen_new;
        }
        if m.flags & FAKE_TLS_MOD_RND_SNI != 0 {
            // parity :856-892
            if slen == 0 {
                return None; // :858-861: the zero-sized SNI
            }
            // :872: fill_random_az(sni, 1)
            buf[host_off..host_off + 1].copy_from_slice(&rng.fill_az(1));
            if slen >= 7 {
                // :873-878: the xxx.tld randomization (the domain
                // name must keep >= 3 chars)
                let mid = rng.fill_az09(slen - 5);
                buf[host_off + 1..host_off + slen - 4].copy_from_slice(&mid);
                buf[host_off + slen - 4] = b'.';
                let tld = TLS_MOD_TLD[(rng.next_u64() % 6) as usize];
                buf[host_off + slen - 3..host_off + slen].copy_from_slice(tld);
            } else {
                // :880
                let mid = rng.fill_az09(slen - 1);
                buf[host_off + 1..host_off + slen].copy_from_slice(&mid);
            }
        }
    }
    // parity :894-899: the random fields (the sid length byte at 43
    // is NOT touched; the :798 gate guarantees 44+sid <= size)
    if m.flags & FAKE_TLS_MOD_RND != 0 {
        buf[11..43].copy_from_slice(&rng.fill_bytes(32));
        let sid_len = buf[43] as usize;
        buf[44..44 + sid_len].copy_from_slice(&rng.fill_bytes(sid_len));
    }
    // parity :900-969: the payload-dependent options (dupsid /
    // padencap) — the payload absence skips BOTH (the reference
    // `if (payload)` gate wraps them)
    if let Some(payload) = payload {
        let payload_len = payload.len();
        if m.flags & FAKE_TLS_MOD_DUP_SID != 0 {
            // parity :904-921: the non-fatal chain — every mismatch
            // skips the copy silently
            if is_tls_client_hello_partial(payload) {
                let sid_len = buf[43] as usize;
                if payload_len >= 44
                    && sid_len == payload[43] as usize
                    && payload_len >= 44 + sid_len
                {
                    buf[44..44 + sid_len].copy_from_slice(&payload[44..44 + sid_len]);
                }
            }
        }
        if m.flags & FAKE_TLS_MOD_PADENCAP != 0 {
            // parity :923-968
            let padlen_offset = match tls_find_ext_with_offset(buf, 21, false) {
                // parity :925-934: present — it MUST sit at the end
                // (fatal otherwise)
                Some((off21, ext21)) => {
                    if off21 + ext21.len() != size {
                        return None;
                    }
                    off21 - 2
                }
                // parity :935-951: absent — append (4 bytes: type 21
                // + zero length) and recalc the length chain
                None => {
                    if size + 4 > maxlen {
                        return None;
                    }
                    // grow the logical buffer by 4 (parity: the
                    // reference writes inside the pre-allocated
                    // userdata; `buf` tracks the logical length)
                    buf.resize(size + 4, 0);
                    buf[size..size + 2].copy_from_slice(&21u16.to_be_bytes());
                    size += 2;
                    let pad_off = size;
                    buf[size..size + 2].copy_from_slice(&0u16.to_be_bytes());
                    size += 2;
                    add_u16(buf, extlen_offset, 4);
                    add_u16(buf, 3, 4);
                    add_u24(buf, 6, 4);
                    pad_off
                }
            };
            // parity :952-967: the length increase by payload_len —
            // the overflow check is non-fatal (skip the writes)
            let sz_rec = be16(buf, 3) as usize + payload_len;
            let sz_hs = be24(buf, 6) as usize + payload_len;
            let sz_ext = be16(buf, extlen_offset) as usize + payload_len;
            let sz_pad = be16(buf, padlen_offset) as usize + payload_len;
            if sz_rec <= 0xFFFF && sz_hs <= 0xFFFFFF && sz_ext <= 0xFFFF && sz_pad <= 0xFFFF {
                buf[3..5].copy_from_slice(&(sz_rec as u16).to_be_bytes());
                buf[6..9].copy_from_slice(&(sz_hs as u32).to_be_bytes()[1..]);
                buf[extlen_offset..extlen_offset + 2]
                    .copy_from_slice(&(sz_ext as u16).to_be_bytes());
                buf[padlen_offset..padlen_offset + 2]
                    .copy_from_slice(&(sz_pad as u16).to_be_bytes());
            }
        }
    }
    Some(size)
}

// ---------------------------------------------------------------------------
// 6д(iii-b): the conntrack host family — parity lua.c:3064-3125
// ---------------------------------------------------------------------------

/// Register the conntrack host family (replacing the 6д(iii) stub):
/// `conntrack_feed(dissect/raw_packet[, reconstruct_opts])` — the
/// PRIMARY deobfuscation scenario (manual.md:2537-2551: the receiving
/// end gets the packet WITHOUT a track; the script feeds the
/// deobfuscated packet and the returned track table rides the run —
/// the table push is synchronous). Parity lua.c:3064-3125.
///
/// The closures share the run session (the adoption gate reads
/// `valid`/`ctx_trackless`/`adopt`), the conntrack binding holder
/// (the pool + the disable/server flags + the clock) and the
/// `lua_state` registry (the purge report drops the stale tables —
/// 6д(iii) п.7).
pub fn register_conntrack_functions(
    lua: &Lua,
    session: Rc<RefCell<DesyncSession>>,
    binding: ConntrackHandle,
    lua_states: Rc<RefCell<LuaStateRegistry>>,
) -> LuaResult<()> {
    let globals = lua.globals();
    // divergence 7: one in-state xorshift serves the reconstruct
    // step (parity the process-global libc `random()`) — the same
    // discipline as `register_packet_functions`.
    let rng = Rc::new(Cell::new(0x9E37_79B9_7F4A_7C15));
    let session_c = session.clone();
    let binding_c = binding.clone();
    let lua_states_c = lua_states.clone();
    globals
        .set(
            "conntrack_feed",
            lua.create_function(move |lua, args: Variadic<Value>| {
                // parity lua_check_argc_range(L,"conntrack_feed",1,2)
                crate::lua_runtime::check_argc_range("conntrack_feed", args.len(), 1, 2)?;
                // parity :3071-3072: disabled → (nil, nil) WITHOUT raise
                if binding_c.borrow().disable {
                    return Ok(MultiValue::from_vec(vec![Value::Nil, Value::Nil]));
                }
                // parity :3083-3097: the packet source — dissect table
                // (reconstruct) or raw string
                let buf: Vec<u8> = match args.first() {
                    Some(Value::Table(t)) => {
                        // parity :3086-3088: the options table + the
                        // reconstruct (divergence 9: the heap buffer —
                        // the parity RECONSTRUCT_MAX_SIZE 64 KiB stack
                        // one)
                        let opts = extract_reconstruct_opts(args.get(1))?;
                        let mut buf = vec![0u8; 65536];
                        let rng_cell = rng.clone();
                        let mut next_r = move || -> u16 {
                            let mut st = rng_cell.get();
                            let v = badsum_rand(&mut st);
                            rng_cell.set(st);
                            v
                        };
                        match reconstruct_dissect_into(
                            t,
                            &mut buf,
                            opts.keepsum,
                            opts.badsum,
                            opts.ip6_last_proto,
                            opts.ip6_preserve_next,
                            &mut next_r,
                        ) {
                            Some(len) => buf[..len].to_vec(),
                            // parity :3089: luaL_error
                            None => {
                                return Err(LuaError::RuntimeError(
                                    "invalid dissect data".to_string(),
                                ));
                            }
                        }
                    }
                    // parity :3092-3093: lua_tolstring
                    Some(Value::String(s)) => s.as_bytes().to_vec(),
                    // parity :3095-3096: luaL_error
                    Some(other) => {
                        return Err(LuaError::RuntimeError(format!(
                            "invalid packet data type, got {}",
                            other.type_name()
                        )));
                    }
                    // unreachable: the argc gate guarantees arg1
                    None => {
                        return Err(LuaError::RuntimeError(
                            "invalid packet data type".to_string(),
                        ));
                    }
                };
                // parity :3099: proto_dissect_l3l4(pbuf, len, &dis, false)
                let dis = Dissect::parse(&buf, false);
                // parity :3101-3102: the PROTECTED purge (6д(iii)
                // note 3a — the run tracks survive their own run)
                // THEN the feed.
                let now = {
                    let b = binding_c.borrow();
                    match &b.clock {
                        // the honest error (the timer_clock precedent)
                        None => {
                            return Err(LuaError::RuntimeError(
                                "conntrack clock is not bound".to_string(),
                            ));
                        }
                        Some(clock) => clock(),
                    }
                };
                let protect = session_c.borrow().protect.clone();
                let mut b = binding_c.borrow_mut();
                let removed = b.pool.purge_protected(now, &protect);
                // 6д(iii) п.7: the purge report drops the stale
                // `lua_state` registry tables.
                {
                    let mut states = lua_states_c.borrow_mut();
                    for id in &removed {
                        states.forget(*id);
                    }
                }
                let server = b.server;
                match b.pool.feed(&dis, now) {
                    Some((tr, reverse)) => {
                        // 6д(iii) п.3: the adoption key — direct
                        // hit/SYN/UDP creation → the direct key;
                        // reverse hit/SYN-ACK → the swapped one
                        // (the feed resolved the same rule;
                        // `reverse` carries it). feed Some → the
                        // extract succeeded.
                        let conn =
                            ConnKey::extract(&dis).expect("feed success implies key extract");
                        let key = if reverse { conn.swap() } else { conn };
                        // parity :3104-3105: the track table + the
                        // outgoing flag (the table's incoming sense
                        // is the feed's reverse flag — :3104 passes
                        // bReverse as bIncoming).
                        let table =
                            push_ctrack_table(lua, tr, None, server, reverse, &lua_states_c)?;
                        // 6д(iii) п.5: the adoption gate (parity :3108
                        // `!ctx->ctrack` — the run slot is empty AND
                        // the run is trackless AND nothing adopted
                        // yet). The protect append lands AT ADOPTION
                        // TIME: a purge cannot happen between here
                        // and the driver drain (purges live inside
                        // feed calls — which end before the drain).
                        {
                            let mut s = session_c.borrow_mut();
                            if s.valid && s.ctx_trackless && s.adopt.is_none() {
                                s.protect.push(tr.lua_state_id);
                                s.adopt = Some(AdoptedTrack {
                                    key,
                                    incoming: reverse,
                                });
                            }
                        }
                        Ok(MultiValue::from_vec(vec![
                            Value::Table(table),
                            Value::Boolean(!reverse),
                        ]))
                    }
                    // parity :3115-3116 + manual:2543-2545: the feed
                    // declined (not TCP/UDP, no creation rule) →
                    // (nil, nil)
                    None => Ok(MultiValue::from_vec(vec![Value::Nil, Value::Nil])),
                }
            })?,
        )
        .unwrap_or_else(|e| panic!("register lua function conntrack_feed: {e}"));
    Ok(())
}

// ---------------------------------------------------------------------------
// the backend — parity desync.c argument build + call block
// ---------------------------------------------------------------------------

/// The real [`DesyncBackend`] over an mlua state. One instance per
/// desync() run: [`DesyncBackend::prepare_args`] builds the
/// persistent argument table (parity `ref_arg`, desync.c:1035-1075)
/// and arms the session; [`DesyncBackend::call_technique`] performs
/// the per-technique call block (desync.c:1099-1129).
pub struct LuaDesyncBackend {
    lua: Lua,
    session: Rc<RefCell<DesyncSession>>,
    lua_states: Rc<RefCell<LuaStateRegistry>>,
    /// The persistent argument table (parity `ref_arg`).
    args_table: Option<Table>,
    /// The ctx userdata (created once per run — parity the registry
    /// singleton lua.c:872-888).
    ctx_value: Option<Value>,
}

impl LuaDesyncBackend {
    /// A backend for one run. The session/registry handles come from
    /// the [`LuaRuntime`](crate::lua_runtime::LuaRuntime) that owns
    /// them (shared with the registered host closures).
    pub fn new(
        lua: &Lua,
        session: Rc<RefCell<DesyncSession>>,
        lua_states: Rc<RefCell<LuaStateRegistry>>,
    ) -> Self {
        Self {
            lua: lua.clone(),
            session,
            lua_states,
            args_table: None,
            ctx_value: None,
        }
    }
}

impl DesyncBackend for LuaDesyncBackend {
    fn prepare_args(&mut self, args: &DesyncArgs<'_, '_>) {
        let lua = self.lua.clone();
        // parity desync.c:1036-1074. mlua failures here are OOM-only
        // (D-36 drops the alloc-failure surface — the trait contract
        // is infallible); the reference build has no failure path.
        let d = lua.create_table().expect("arg table");

        // parity :1037: the dis table (divergence 3: scalars only)
        d.raw_set("dis", push_dis_table(&lua, args.dis).expect("dis table"))
            .expect("raw_set dis");

        // parity :1038: the track table (nil without a track —
        // lua.c:1774-1775)
        match args.track {
            Some(track) => {
                let t = push_ctrack_table(
                    &lua,
                    track,
                    args.tpos,
                    args.server,
                    args.b_incoming,
                    &self.lua_states,
                )
                .expect("track table");
                d.raw_set("track", t).expect("track field");
            }
            None => d.raw_set("track", Value::Nil).expect("track nil"),
        }

        // parity :1039-1041: profile fields
        d.raw_set("profile_n", args.dp.n).expect("profile_n");
        if let Some(name) = &args.dp.name {
            d.raw_set("profile_name", name.as_str())
                .expect("profile_name");
        }
        if let Some(cookie) = &args.dp.cookie {
            d.raw_set("cookie", cookie.as_str()).expect("cookie");
        }

        // parity :1042-1045: direction + interfaces + RAW fwmark
        d.raw_set("outgoing", !args.b_incoming).expect("outgoing");
        // parity :1043-1044: an empty string pushes NULL → nil
        d.raw_set("ifin", args.ifin.filter(|s| !s.is_empty()))
            .expect("ifin");
        d.raw_set("ifout", args.ifout.filter(|s| !s.is_empty()))
            .expect("ifout");
        d.raw_set("fwmark", args.fwmark).expect("fwmark");

        // parity :1046-1051: the target table
        let target = lua.create_table().expect("target table");
        if args.sdport != 0 {
            target.raw_set("port", args.sdport).expect("target.port");
        }
        match args.sdip {
            Some(IpAddrView::V4(bytes)) => {
                target
                    .raw_set("ip", lua.create_string(bytes).expect("target.ip"))
                    .expect("raw_set target.ip");
            }
            Some(IpAddrView::V6(bytes)) => {
                target
                    .raw_set("ip6", lua.create_string(bytes).expect("target.ip6"))
                    .expect("raw_set target.ip6");
            }
            None => {}
        }
        d.raw_set("target", target).expect("target");

        // parity :1052-1058: the replay fields
        d.raw_set("replay", args.replay_piece_count != 0)
            .expect("replay");
        if args.replay_piece_count != 0 {
            d.raw_set("replay_piece", args.replay_piece + 1)
                .expect("replay_piece");
            d.raw_set("replay_piece_count", args.replay_piece_count)
                .expect("replay_piece_count");
            d.raw_set(
                "replay_piece_last",
                (args.replay_piece + 1) >= args.replay_piece_count,
            )
            .expect("replay_piece_last");
        }

        // parity :1059-1063: the l7 strings + reasm fields
        d.raw_set("l7payload", args.l7payload.as_str())
            .expect("l7payload");
        d.raw_set("l7proto", args.l7proto.as_str())
            .expect("l7proto");
        d.raw_set("reasm_offset", args.reasm_offset)
            .expect("reasm_offset");
        d.raw_set(
            "reasm_data",
            lua.create_string(args.rdata).expect("reasm_data"),
        )
        .expect("raw_set reasm_data");
        // parity :1063 + lua.c:1196-1208: decrypt_data — NULL → nil;
        // otherwise a raw string. UDP-1(d): the TCP surface passes
        // None (parity :1713 NULL/0); the UDP lane carries the
        // decrypted QUIC hello (parity :2056).
        match args.decrypt_data {
            Some(b) => {
                let s = lua.create_string(b).expect("decrypt_data");
                d.raw_set("decrypt_data", s).expect("decrypt_data");
            }
            None => {
                d.raw_set("decrypt_data", Value::Nil).expect("decrypt_data");
            }
        }

        // parity :1065-1074: tcp_mss — the `dis->tcp` gate: the exact
        // section presence (6в): non-fragment, TCP protocol, parsed
        // L4 header (the reference leaves dis->tcp NULL otherwise)
        if !args.dis.is_frag() && args.dis.proto() == IPPROTO_TCP && args.dis.l4_len() > 0 {
            let mss = match (args.pos, args.rpos) {
                (Some(p), Some(r)) if p.mss != 0 && r.mss != 0 => {
                    // parity :1070: the minimum of the two ends
                    Some(p.mss.min(r.mss))
                }
                _ => None,
            };
            match mss {
                Some(m) => d.raw_set("tcp_mss", m).expect("tcp_mss"),
                None => {
                    // parity :1073: the DEFAULT_MSS global reference
                    let v = lua
                        .globals()
                        .get::<Value>("DEFAULT_MSS")
                        .expect("DEFAULT_MSS global");
                    d.raw_set("tcp_mss", v).expect("tcp_mss");
                }
            }
        }

        self.args_table = Some(d);

        // parity lua.c:872-888: the ctx userdata (once per run)
        self.ctx_value = Some(Value::UserData(
            lua.create_userdata(DesyncCtx).expect("ctx userdata"),
        ));

        // parity :985-992 + :1076: arm the session
        let mut s = self.session.borrow_mut();
        s.valid = false; // armed, but usable only inside a call
        s.incoming = args.b_incoming;
        s.cancel = false;
        s.func_n = 1;
        s.instance = String::new(); // set per call
        s.profile_n = args.dp.n;
        s.functions = args.dp.lua_desync.clone();
        s.packet = args.dis.packet().to_vec();
        s.cutoff_requests.clear();
        // 6д(iii-b): parity :986 — the run slot OVERWRITES at the run
        // entry: the trackless flag, the purge-protection list and
        // the adoption slot reset (a stale adoption from a previous
        // run or an init-script feed never leaks into this one).
        // DIVERGENCE note: the reference sets the ctx fields BEFORE
        // pass 1 (:985-992); the host adoption gate also requires
        // `valid` (set per call — lua.c:1119-1121), so arming here
        // (after the cutoff/payload gates) is observationally equal.
        s.ctx_trackless = args.track.is_none();
        s.protect = args.track.map(|t| t.lua_state_id).into_iter().collect();
        s.adopt = None;
    }

    fn call_technique(
        &mut self,
        call: &LuaDesyncCall,
        instance: &str,
        func_n: u32,
    ) -> Result<u8, DpiError> {
        let fail = |reason: String| DpiError::LuaDesyncCallFailed {
            func: call.func.clone(),
            reason,
        };
        let d = self
            .args_table
            .clone()
            .ok_or_else(|| fail("internal: prepare_args was not called".to_string()))?;
        let ctx = self
            .ctx_value
            .clone()
            .ok_or_else(|| fail("internal: no ctx object".to_string()))?;

        // parity :1079-1081: the session fields per call
        {
            let mut s = self.session.borrow_mut();
            s.instance = instance.to_owned();
            s.func_n = func_n;
        }

        // parity :1099-1105: the global function lookup
        let func: Function = self
            .lua
            .globals()
            .get::<Function>(call.func.as_str())
            .map_err(|_| DpiError::LuaFunctionMissing(call.func.clone()))?;

        // parity :1108-1113: the arg sub-table with the blob
        // substitution (idx_desync = the argument table itself)
        let arg_table = pushf_args_table(&self.lua, &call.args, Some(&d), true)
            .map_err(|e| fail(e.to_string()))?;
        d.raw_set("arg", arg_table)
            .map_err(|e| fail(e.to_string()))?;
        // parity :1114-1116: the per-call fields merged into the
        // PERSISTENT table (the :1035 quirk — they survive across the
        // calls of one run)
        d.raw_set("func", call.func.clone())
            .map_err(|e| fail(e.to_string()))?;
        d.raw_set("func_n", func_n)
            .map_err(|e| fail(e.to_string()))?;
        d.raw_set("func_instance", instance)
            .map_err(|e| fail(e.to_string()))?;

        // parity :1118-1121: the valid gate around the call; the
        // gate closes even on error (the reference resets valid after
        // pcall regardless of status).
        let results: MultiValue = {
            self.session.borrow_mut().valid = true;
            // `d` moves into the call: the handle is not needed after
            // (the persistent table lives on in `self.args_table`).
            let res = func.call::<MultiValue>((ctx, d));
            self.session.borrow_mut().valid = false;
            res.map_err(|e| fail(e.to_string()))?
        };

        // parity :1128-1129: the result protocol
        get_result(&results).map_err(fail)
    }

    fn cancel_requested(&self) -> bool {
        self.session.borrow().cancel
    }

    fn take_cutoff_requests(&mut self) -> Vec<CutoffRequest> {
        std::mem::take(&mut self.session.borrow_mut().cutoff_requests)
    }

    fn take_adopted(&mut self) -> Option<AdoptedTrack> {
        // 6д(iii-b): parity desync.c:1133 — the drain reads the
        // adoption slot the host `conntrack_feed` wrote mid-call
        // (lua.c:3107-3113).
        self.session.borrow_mut().adopt.take()
    }

    fn reconstruct_modifying(&mut self, mod_buf: &mut [u8], preserve_next: bool) -> Option<usize> {
        // parity desync.c:1167-1177: the `dis` sub-table of the
        // PERSISTENT argument table — the script may have mutated it
        // during the calls (the reference reads ref_arg → "dis").
        let d = self.args_table.as_ref()?;
        let dis = match d.raw_get::<Value>("dis") {
            Ok(Value::Table(t)) => t,
            // parity :1169-1174: «dissect data is bad» → the driver
            // PASSes (the trait doc folds both paths into None).
            _ => return None,
        };
        // parity :1177: keepsum=false, badsum=false, last_proto=NONE
        // (auto-detect), ip6_preserve_next = the VERDICT_PRESERVE_NEXT
        // bit. badsum=false → the rng never fires (divergence 7).
        let mut never = || 0u16;
        reconstruct_dissect_into(
            &dis,
            mod_buf,
            false,
            false,
            IPPROTO_NONE,
            preserve_next,
            &mut never,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntrack::{ConnKey, ConntrackHandle};
    use crate::desync::{
        DesyncHandles, DesyncRun, PlayState, VERDICT_DROP, VERDICT_MODIFY, VERDICT_NOCSUM,
        lua_desync_run,
    };
    use crate::l7::{L7PMask, L7Payload, L7Proto, PAYLOAD_DISABLE_DEFAULT};
    use crate::profile::DesyncProfile;
    use crate::ranges::RANGE_ALWAYS;

    // -- fixtures ------------------------------------------------------

    /// Minimal IPv4/TCP packet (parity the desync.rs test builder).
    fn tcp_pkt(seq: u32, payload: &[u8]) -> Vec<u8> {
        let hdr_len = 20usize + 20;
        let total = 20 + hdr_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64; // ttl
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let t = 20;
        p[t..t + 2].copy_from_slice(&1111u16.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&443u16.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 12] = 5 << 4; // data offset
        p[t + 13] = 0x18; // PSH+ACK
        p[t + hdr_len..].copy_from_slice(payload);
        p
    }

    /// Embeds binary bytes into a Lua script through a global —
    /// `String::from_utf8_lossy` would corrupt non-UTF8 packets, while
    /// the reference host functions receive raw bytes.
    fn set_bin(lua: &Lua, name: &str, bytes: &[u8]) {
        lua.globals()
            .set(name, lua.create_string(bytes).unwrap())
            .unwrap();
    }

    fn technique(func: &str, args: &[(&str, Option<&str>)]) -> LuaDesyncCall {
        LuaDesyncCall {
            func: func.to_owned(),
            args: args
                .iter()
                .map(|&(k, v)| LuaCallParam {
                    key: k.to_owned(),
                    value: v.map(|s| s.to_owned()),
                })
                .collect(),
            payload_type: L7PMask::ALL,
            range_in: RANGE_ALWAYS,
            range_out: RANGE_ALWAYS,
        }
    }

    struct Fixture {
        lua: Lua,
        session: Rc<RefCell<DesyncSession>>,
        lua_states: Rc<RefCell<LuaStateRegistry>>,
    }

    fn fixture() -> Fixture {
        fixture_with_log(Arc::new(crate::lua_runtime::NoopDlogSink), false)
    }

    /// [`fixture`] with an injected DLOG sink + the b_debug gate
    /// (10g-34: the cutoff parity traces lua.c:926/:1003 — the tests
    /// record into a [`crate::lua_runtime::RecordingDlogSink`]).
    fn fixture_with_log(dlog: Arc<dyn crate::lua_runtime::DlogSink>, b_debug: bool) -> Fixture {
        let lua = Lua::new();
        let session = Rc::new(RefCell::new(DesyncSession::new()));
        let lua_states = Rc::new(RefCell::new(LuaStateRegistry::default()));
        register_desync_functions(&lua, session.clone(), dlog, b_debug).expect("register");
        register_packet_functions(&lua).expect("register packet");
        register_resolve_functions(&lua).expect("register resolve");
        Fixture {
            lua,
            session,
            lua_states,
        }
    }

    fn mk_backend(fx: &Fixture) -> LuaDesyncBackend {
        LuaDesyncBackend::new(&fx.lua, fx.session.clone(), fx.lua_states.clone())
    }

    /// A track with TCP positions (parity the desync.rs fwd_track).
    fn track_tcp() -> Track {
        let mut tr = Track::fresh();
        tr.positions.ipproto = IPPROTO_TCP;
        tr.positions.client.mss = 1400;
        tr.positions.server.mss = 1300;
        tr.positions.client.pcounter = 10;
        tr.positions.server.pcounter = 20;
        tr
    }

    /// 6д(iii-a) фикстура драйвера: держатель с подготовленным треком
    /// под ключом (`insert_track_for_test`). Трекless-случай —
    /// пустой держатель (драйвер ходит с `track_key = None`).
    fn driver_binding(key: Option<ConnKey>, tr: Option<Track>) -> ConntrackHandle {
        let h: ConntrackHandle = std::default::Default::default();
        if let (Some(key), Some(tr)) = (key, tr) {
            h.borrow_mut().pool.insert_track_for_test(key, tr);
        }
        h
    }

    /// Ключ фикстурного пакета `tcp_pkt(1000, b"hello")` — ключ пула
    /// внутри [`run_with_script`] (тот же пакет → тот же ключ).
    fn fixture_key() -> ConnKey {
        ConnKey::extract(&Dissect::parse(&tcp_pkt(1000, b"hello"), false)).unwrap()
    }

    /// 6д(iii-a): два времени жизни — `'a` (профиль) и `'p` (продольная
    /// ссылка трека); фикстуры инстанцируют их разными параметрами.
    fn mk_ps<'a, 'p>(dp: &'a DesyncProfile, track: Option<&'p mut Track>) -> PlayState<'a, 'p> {
        PlayState {
            verdict: VERDICT_PASS,
            b_reverse: false,
            b_reverse_fixed: false,
            sdip: None,
            sdport: 0,
            host: String::new(),
            l7proto: L7Proto::Unknown,
            l7payload: L7Payload::Unknown,
            fwmark: 0,
            dp,
            dp_index: Some(0),
            tpos: None,
            track,
            // плей-фикстуры: ключ не разрешается; драйвер-фикстуры
            // выставляют его явно (6д(iii-a)).
            track_key: None,
        }
    }

    fn run_with_script(
        script: &str,
        calls: Vec<LuaDesyncCall>,
        track: Option<Track>,
    ) -> (
        u8,
        ConntrackHandle,
        Lua,
        Rc<RefCell<DesyncSession>>,
        Rc<RefCell<LuaStateRegistry>>,
    ) {
        let (v, binding, lua, session, lua_states, _dlog) = run_with_script_log(
            script,
            calls,
            track,
            Arc::new(crate::lua_runtime::NoopDlogSink),
            false,
        );
        (v, binding, lua, session, lua_states)
    }

    /// [`run_with_script`] с инжектом DLOG-канала + b_debug-гейта
    /// (10g-34: паритет-трейсы cutoff — тест пишет в
    /// [`crate::lua_runtime::RecordingDlogSink`]).
    #[allow(clippy::type_complexity)]
    fn run_with_script_log(
        script: &str,
        calls: Vec<LuaDesyncCall>,
        track: Option<Track>,
        dlog: Arc<dyn crate::lua_runtime::DlogSink>,
        b_debug: bool,
    ) -> (
        u8,
        ConntrackHandle,
        Lua,
        Rc<RefCell<DesyncSession>>,
        Rc<RefCell<LuaStateRegistry>>,
        Arc<dyn crate::lua_runtime::DlogSink>,
    ) {
        let fx = fixture_with_log(dlog.clone(), b_debug);
        fx.lua.load(script).exec().expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: calls,
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"hello");
        let dis = Dissect::parse(&pkt, false);
        // 6д(iii-a): трек живёт в пуле под ключом пакета; play state —
        // без продольной ссылки (ключ выставляется явно).
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let has_track = track.is_some();
        let binding = driver_binding(Some(key), track);
        let mut ps = mk_ps(&dp, None);
        ps.track_key = has_track.then_some(key);
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"hello",
            &binding,
        );
        (v, binding, fx.lua, fx.session, fx.lua_states, dlog)
    }

    // -- tests ---------------------------------------------------------

    #[test]
    fn ctx_gate_missing_and_invalid() {
        // parity lua.c:865-871: missing ctx / unarmed object /
        // wrong-typed userdata.
        let fx = fixture();
        // nil arg → "missing ctx" (mlua prefixes "runtime error: ")
        let e = ctx_check(&fx.session, &Value::Nil).unwrap_err();
        assert!(e.to_string().contains("missing ctx"));
        // unarmed session (no run) → "ctx is invalid"
        let ctx = fx.lua.create_userdata(DesyncCtx).unwrap();
        let e = ctx_check(&fx.session, &Value::UserData(ctx)).unwrap_err();
        assert!(e.to_string().contains("ctx is invalid"));
        // a wrong-typed userdata raises (parity luaL_checkudata)
        struct WrongCtx;
        impl UserData for WrongCtx {}
        let other = fx.lua.create_userdata(WrongCtx).unwrap();
        assert!(ctx_check(&fx.session, &Value::UserData(other)).is_err());
        // a non-userdata, non-nil value raises
        let e = ctx_check(&fx.session, &Value::Integer(5)).unwrap_err();
        assert!(e.to_string().contains("desync ctx expected"));
    }

    #[test]
    fn instance_cutoff_queues_flags_driver_applies() {
        // a technique calls instance_cutoff(ctx) → the per-technique
        // flags land on the track (parity lua.c:942-943 via the
        // driver's deferred application — divergence 1).
        let (v, binding, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                instance_cutoff(ctx)
                return 0
            end
            "#,
            vec![technique("a", &[])],
            Some(track_tcp()),
        );
        assert_eq!(v, VERDICT_PASS);
        // instance name: desync_instance("a", dp_n=1, func_n=1)
        let guard = binding.borrow();
        let tr = guard.pool.track(&fixture_key()).unwrap();
        assert!(tr.lua_instance_cutoff.get("a_1_1", 1, true)); // in
        assert!(tr.lua_instance_cutoff.get("a_1_1", 1, false)); // out
    }

    #[test]
    fn instance_cutoff_direction_argument() {
        // parity lua.c:916-923: b_out=false argument → IN only.
        let (_v, binding, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                instance_cutoff(ctx, false)
            end
            "#,
            vec![technique("a", &[])],
            Some(track_tcp()),
        );
        let guard = binding.borrow();
        let tr = guard.pool.track(&fixture_key()).unwrap();
        assert!(tr.lua_instance_cutoff.get("a_1_1", 1, true)); // in
        assert!(!tr.lua_instance_cutoff.get("a_1_1", 1, false)); // out NOT set
    }

    #[test]
    fn instance_cutoff_is_per_instance() {
        // parity desync.c:1083: the cutoff flag keys on the INSTANCE
        // name — technique 1 cutting ITS instance does not skip
        // technique 2 (a different instance still runs).
        let (v, binding, lua, _s, _r) = run_with_script(
            r#"
            calls = {}
            function a(ctx, desync)
                table.insert(calls, "a")
                instance_cutoff(ctx) -- cuts a_1_1 only
            end
            function b(ctx, desync)
                table.insert(calls, "b")
            end
            "#,
            vec![technique("a", &[]), technique("b", &[])],
            Some(track_tcp()),
        );
        assert_eq!(v, VERDICT_PASS);
        let calls: Vec<String> = lua.globals().get("calls").unwrap();
        assert_eq!(calls, vec!["a".to_string(), "b".to_string()]);
        // a_1_1 cut in both directions; b_1_2 untouched
        let guard = binding.borrow();
        let tr = guard.pool.track(&fixture_key()).unwrap();
        assert!(tr.lua_instance_cutoff.get("a_1_1", 1, true));
        assert!(tr.lua_instance_cutoff.get("a_1_1", 1, false));
        assert!(!tr.lua_instance_cutoff.get("b_1_2", 1, true));
    }

    #[test]
    fn lua_cutoff_sets_direction_flags() {
        // parity lua.c:1005-1006: one-way direction flags.
        let (_v, binding, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                lua_cutoff(ctx, false)
            end
            "#,
            vec![technique("a", &[])],
            Some(track_tcp()),
        );
        // b_out=false argument → b_in=true only
        let guard = binding.borrow();
        let tr = guard.pool.track(&fixture_key()).unwrap();
        assert!(tr.b_lua_in_cutoff);
        assert!(!tr.b_lua_out_cutoff);
    }

    #[test]
    fn lua_cutoff_without_track_is_dropped() {
        // parity lua.c:1001/:1008-1009: no conntrack → no-op.
        let (v, _binding, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                lua_cutoff(ctx)
            end
            "#,
            vec![technique("a", &[])],
            None,
        );
        assert_eq!(v, VERDICT_PASS); // no panic, no track writes
    }

    #[test]
    fn cutoff_host_functions_parity_dlog() {
        // 10g-34: паритет-трейсы lua.c:926 ("instance cutoff for
        // '<inst>' in=%u out=%u") / lua.c:1003 ("lua cutoff from
        // '<inst>' in=%u out=%u") — b_debug-гейтнутые (та же
        // дисциплина, что у rawsend-пробы 10g-16н). Имя инстанса —
        // текущее для прогона (a_1_1: desync_instance("a", dp_n=1,
        // func_n=1)); направления: instance_cutoff(ctx,false) →
        // IN-only (b_out=false → bIn=true), lua_cutoff(ctx) без
        // аргумента → оба направления (паритет lua.c:922-923).
        let build = |b_debug: bool| {
            let sink = Arc::new(crate::lua_runtime::RecordingDlogSink::new());
            let (v, _binding, _lua, _s, _r, _dlog) = run_with_script_log(
                r#"
            function a(ctx, desync)
                instance_cutoff(ctx, false)
                lua_cutoff(ctx)
            end
            "#,
                vec![technique("a", &[])],
                Some(track_tcp()),
                sink.clone(),
                b_debug,
            );
            assert_eq!(v, VERDICT_PASS);
            sink
        };
        // b_debug=true → обе паритетные строки (формат lua.c)
        let dlog = build(true);
        let lines = dlog.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, crate::lua_runtime::DlogLevel::Debug);
        assert_eq!(lines[0].2, "instance cutoff for 'a_1_1' in=1 out=0\n");
        assert_eq!(lines[1].2, "lua cutoff from 'a_1_1' in=1 out=1\n");
        // b_debug=false → молчание (паритет DLOG-макроса)
        let dlog2 = build(false);
        assert!(dlog2.lines().is_empty());
    }

    #[test]
    fn execution_plan_lists_remaining_functions() {
        // parity lua.c:1014-1084: the plan of the functions LEFT
        // (n > func_n) with the full entry shape.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            plan_dump = nil
            function a(ctx, desync)
                local plan = execution_plan(ctx)
                local parts = {}
                for k, v in pairs(plan) do
                    table.insert(parts, string.format("%d:%s:%d:%s:%s",
                        k, v.func, v.func_n, v.func_instance,
                        v.payload_filter or "?"))
                end
                table.sort(parts)
                plan_dump = table.concat(parts, ",")
                -- range/arg shape checks (RANGE_ALWAYS: mode "a")
                local e = plan[1]
                assert(e.range.upper_cutoff == false, "upper_cutoff")
                assert(e.range.from.mode == "a", "from mode")
                assert(e.range.to.mode == "a", "to mode")
                assert(type(e.arg) == "table", "arg table")
            end
            "#,
            )
            .exec()
            .expect("script");
        let dp = DesyncProfile {
            n: 5,
            lua_desync: vec![
                technique("a", &[("x", Some("1"))]),
                technique("b", &[]),
                technique("c", &[]),
            ],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"hi");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"hi",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        let dump: String = fx.lua.globals().get("plan_dump").unwrap();
        // called at func_n=1 → the plan holds functions 2 and 3
        // (keys n - func_n = 1, 2); payload ALL → filter "all".
        assert_eq!(dump, "1:b:2:b_5_2:all,2:c:3:c_5_3:all");
    }

    #[test]
    fn execution_plan_cancel_breaks_the_loop() {
        // parity desync.c:1156: the cancel flag breaks after the call.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            seen = {}
            function a(ctx, desync)
                table.insert(seen, "a")
                execution_plan_cancel(ctx)
            end
            function b(ctx, desync)
                table.insert(seen, "b")
            end
            "#,
            )
            .exec()
            .expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[]), technique("b", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        let seen: Vec<String> = fx.lua.globals().get("seen").unwrap();
        assert_eq!(seen, vec!["a".to_string()]); // "b" skipped
    }

    #[test]
    fn raw_packet_returns_the_bytes() {
        // parity lua.c:1098-1109.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            got = nil
            function a(ctx, desync)
                got = raw_packet(ctx)
            end
            "#,
            )
            .exec()
            .expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"payload-bytes");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"payload-bytes",
            &binding,
        );
        // parity lua_pushlstring: the bytes arrive as a Lua string
        let got: mlua::LuaString = fx.lua.globals().get("got").unwrap();
        assert_eq!(got.as_bytes(), pkt.as_slice());
    }

    #[test]
    fn decrypt_data_argument_parity() {
        // parity desync.c:1063 (lua_pushf_raw в таблицу `desync`):
        // decrypt_data — NULL → ключ отсутствует (nil), иначе
        // raw-строка. UDP-1(d): :2056 — UDP-лэйн несёт
        // расшифрованный QUIC-хеллоу; TCP-поверхность — None
        // (parity :1713 NULL/0; см. также arg_table_fields_parity).
        let fx = fixture();
        fx.lua
            .load(
                r#"
            seen = {}
            function a(ctx, desync)
                table.insert(seen, "type=" .. type(desync.decrypt_data))
                table.insert(seen, "val=" .. tostring(desync.decrypt_data))
                if desync.decrypt_data then
                    table.insert(seen, "len=" .. #desync.decrypt_data)
                end
            end
            "#,
            )
            .exec()
            .expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let binding: ConntrackHandle = Default::default();

        // 1) TCP-поверхность: None → nil.
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );

        // 2) UDP-лэйн: Some(slice) → raw-строка.
        let mut run = DesyncRun::from_ps(&ps);
        run.decrypt_data = Some(b"hello-bytes");
        let mut buf2 = [0u8; 32];
        let mut handles2 = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf2,
            mod_len: 0,
        };
        let mut backend2 = mk_backend(&fx);
        lua_desync_run(&mut backend2, run, &dis, true, &mut handles2, b"", &binding);

        let seen: Vec<String> = fx.lua.globals().get("seen").unwrap();
        assert_eq!(
            seen,
            vec![
                "type=nil".to_owned(),
                "val=nil".to_owned(),
                "type=string".to_owned(),
                "val=hello-bytes".to_owned(),
                "len=11".to_owned(),
            ]
        );
    }

    #[test]
    fn result_protocol_variants() {
        // parity desync_get_result (desync.c:884-920).
        let cases: Vec<(&str, u8)> = vec![
            ("", VERDICT_PASS),           // no return → PASS
            ("return nil", VERDICT_PASS), // nil → PASS
            ("return 0", VERDICT_PASS),   // 0 → PASS
            ("return 1", VERDICT_MODIFY), // 1 → MODIFY (reconstruct None → PASS, see below)
            ("return 2", VERDICT_DROP),   // 2 → DROP
            ("return 4", 4),              // PRESERVE_NEXT alone
            ("return 5", 5),              // MODIFY|PRESERVE_NEXT
        ];
        for (body, expect) in cases {
            let fx = fixture();
            fx.lua
                .load(format!("function a(ctx, desync) {body} end"))
                .exec()
                .expect("script");
            let dp = DesyncProfile {
                n: 1,
                lua_desync: vec![technique("a", &[])],
                ..Default::default()
            };
            let pkt = tcp_pkt(1000, b"");
            let dis = Dissect::parse(&pkt, false);
            let ps = mk_ps(&dp, None);
            let mut buf = [0u8; 32];
            let mut handles = DesyncHandles {
                applied: false,
                server: false,
                ifin: None,
                ifout: None,
                replay_piece: 0,
                replay_piece_count: 0,
                reasm_offset: 0,
                mod_buf: &mut buf,
                mod_len: 0,
            };
            let mut backend = mk_backend(&fx);
            let binding: ConntrackHandle = Default::default();
            let v = lua_desync_run(
                &mut backend,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding,
            );
            if expect == VERDICT_MODIFY || expect == 5 {
                // MODIFY → reconstruct stub returns None → PASS
                assert_eq!(v, VERDICT_PASS, "body: {body}");
            } else {
                assert_eq!(v, expect, "body: {body}");
            }
        }
        // error cases → the driver PASSes (desync.c:1197-1201)
        let bad = vec![
            "return 8",      // bit outside MASK_VALID_LUA
            "return -1",     // negative
            "return 1.5",    // non-integer
            "return 1, 2",   // more than one result
            "return 'x'",    // string
            "error('boom')", // runtime error
        ];
        for body in bad {
            let fx = fixture();
            fx.lua
                .load(format!("function a(ctx, desync) {body} end"))
                .exec()
                .expect("script");
            let dp = DesyncProfile {
                n: 1,
                lua_desync: vec![technique("a", &[])],
                ..Default::default()
            };
            let pkt = tcp_pkt(1000, b"");
            let dis = Dissect::parse(&pkt, false);
            let ps = mk_ps(&dp, None);
            let mut buf = [0u8; 32];
            let mut handles = DesyncHandles {
                applied: false,
                server: false,
                ifin: None,
                ifout: None,
                replay_piece: 0,
                replay_piece_count: 0,
                reasm_offset: 0,
                mod_buf: &mut buf,
                mod_len: 0,
            };
            let mut backend = mk_backend(&fx);
            let binding: ConntrackHandle = Default::default();
            let v = lua_desync_run(
                &mut backend,
                DesyncRun::from_ps(&ps),
                &dis,
                true,
                &mut handles,
                b"",
                &binding,
            );
            assert_eq!(v, VERDICT_PASS, "body: {body}");
        }
    }

    #[test]
    fn missing_function_passes() {
        // parity desync.c:1099-1105: the global is not a function.
        let fx = fixture();
        // no script defines `a`
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
    }

    #[test]
    fn pushf_args_substitutions() {
        // parity lua_pushf_args (lua.c:1791-1852): %/#/-# blobs,
        // escapes, raw strings.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            seen = {}
            function a(ctx, desync)
                local a = desync.arg
                seen.raw = a.raw
                seen.pct = a.pct
                seen.hash = a.hash
                seen.nhash = a.nhash
                seen.esc_pct = a.esc_pct
                seen.esc_hash = a.esc_hash
                seen.esc_nhash = a.esc_nhash
                seen.noval = a.noval
            end
            "#,
            )
            .exec()
            .expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique(
                "a",
                &[
                    ("raw", Some("plain")),
                    ("pct", Some("%reasm_data")),
                    ("hash", Some("#reasm_data")),
                    ("nhash", Some("-#reasm_data")),
                    ("esc_pct", Some("\\%reasm_data")),
                    ("esc_hash", Some("\\#reasm_data")),
                    ("esc_nhash", Some("\\-#reasm_data")),
                    ("noval", None),
                ],
            )],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(&dp, None);
        ps.l7payload = L7Payload::Unknown;
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        // rdata = "12345" → reasm_data resolves to it (5 bytes)
        let binding: ConntrackHandle = Default::default();
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"12345",
            &binding,
        );
        let seen: Table = fx.lua.globals().get("seen").unwrap();
        let get = |k: &str| seen.get::<Option<String>>(k).unwrap();
        assert_eq!(get("raw").as_deref(), Some("plain"));
        assert_eq!(get("pct").as_deref(), Some("12345"));
        assert_eq!(get("hash").as_deref(), Some("5"));
        assert_eq!(get("nhash").as_deref(), Some("-5"));
        assert_eq!(get("esc_pct").as_deref(), Some("%reasm_data"));
        assert_eq!(get("esc_hash").as_deref(), Some("#reasm_data"));
        assert_eq!(get("esc_nhash").as_deref(), Some("-#reasm_data"));
        // parity :1811: a None value pushes "" (NOT nil)
        assert_eq!(get("noval").as_deref(), Some(""));
    }

    #[test]
    fn pushf_args_none_value_is_empty_string() {
        // parity :1811: str2 NULL → "".
        let fx = fixture();
        fx.lua
            .load(
                r#"
            got = nil
            function a(ctx, desync)
                got = desync.arg.x
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[("x", None)])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let got: String = fx.lua.globals().get("got").unwrap();
        assert_eq!(got, "");
    }

    #[test]
    fn blob_unavailable_fails_the_call() {
        // parity :1108-1113: an unresolvable %blob → the call errors
        // → the driver PASSes (the packet unmodified).
        let (v, _binding, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                return 2
            end
            "#,
            vec![technique("a", &[("x", Some("%nosuchblob"))])],
            Some(track_tcp()),
        );
        // the DROP verdict never lands (the call failed at substitution)
        assert_eq!(v, VERDICT_PASS);
    }

    #[test]
    fn blob_resolves_from_globals_too() {
        // parity lua.c:1252-1258: the desync field first, then the
        // global.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            myblob = "global-blob"
            got = nil
            function a(ctx, desync)
                got = desync.arg.x
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[("x", Some("%myblob"))])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let got: String = fx.lua.globals().get("got").unwrap();
        assert_eq!(got, "global-blob");
    }

    #[test]
    fn arg_table_fields_parity() {
        // parity desync.c:1036-1074: the argument table shape.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            dump = {}
            function a(ctx, desync)
                dump.profile_n = desync.profile_n
                dump.outgoing = desync.outgoing
                dump.fwmark = desync.fwmark
                dump.ifin = desync.ifin
                dump.target_port = desync.target.port
                dump.replay = desync.replay
                dump.replay_piece = desync.replay_piece
                dump.replay_piece_count = desync.replay_piece_count
                dump.replay_piece_last = desync.replay_piece_last
                dump.l7payload = desync.l7payload
                dump.l7proto = desync.l7proto
                dump.reasm_offset = desync.reasm_offset
                dump.reasm_data = desync.reasm_data
                dump.decrypt_data = desync.decrypt_data
                dump.tcp_mss = desync.tcp_mss
                dump.track_nil = desync.track == nil
                dump.dis_l4proto = desync.dis.l4proto
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 3,
            name: Some("test-profile".to_string()),
            cookie: Some("ck".to_string()),
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let mut track = track_tcp();
        track.t_start = 100;
        // the driver contract: the prolog resolves `tpos` (the fallback
        // to track.positions — divergence 3); the test emulates it so
        // the driver's pos/rpos selection sees the positions.
        let tpos = track.positions;
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        // 6д(iii-a): трек в пуле под ключом, play state — без ссылки.
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(&dp, None);
        ps.tpos = Some(tpos);
        ps.track_key = Some(key);
        ps.fwmark = 0xFF;
        ps.sdport = 443;
        ps.sdip = Some(IpAddrView::V4([9, 9, 9, 9]));
        ps.l7payload = L7Payload::TlsClientHello;
        ps.l7proto = L7Proto::Tls;
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: Some("eth0"),
            ifout: Some(""),
            replay_piece: 1,
            replay_piece_count: 3,
            reasm_offset: 7,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"RD",
            &binding,
        );
        let dump: Table = fx.lua.globals().get("dump").unwrap();
        assert_eq!(dump.get::<i64>("profile_n").unwrap(), 3);
        assert!(dump.get::<bool>("outgoing").unwrap()); // b_incoming=false
        assert_eq!(dump.get::<i64>("fwmark").unwrap(), 0xFF);
        assert_eq!(
            dump.get::<Option<String>>("ifin").unwrap().as_deref(),
            Some("eth0")
        );
        // ifout = "" → nil (parity :1044)
        assert_eq!(dump.get::<Option<String>>("ifout").unwrap(), None);
        assert_eq!(dump.get::<i64>("target_port").unwrap(), 443);
        assert!(dump.get::<bool>("replay").unwrap());
        assert_eq!(dump.get::<i64>("replay_piece").unwrap(), 2); // +1
        assert_eq!(dump.get::<i64>("replay_piece_count").unwrap(), 3);
        assert!(!dump.get::<bool>("replay_piece_last").unwrap());
        assert_eq!(
            dump.get::<Option<String>>("l7payload").unwrap().as_deref(),
            Some("tls_client_hello")
        );
        assert_eq!(
            dump.get::<Option<String>>("l7proto").unwrap().as_deref(),
            Some("tls")
        );
        assert_eq!(dump.get::<i64>("reasm_offset").unwrap(), 7);
        assert_eq!(
            dump.get::<Option<String>>("reasm_data").unwrap().as_deref(),
            Some("RD")
        );
        assert_eq!(dump.get::<Option<String>>("decrypt_data").unwrap(), None);
        // tcp_mss: min(1400, 1300) = 1300 (both ends have MSS)
        assert_eq!(dump.get::<i64>("tcp_mss").unwrap(), 1300);
        assert!(!dump.get::<bool>("track_nil").unwrap());
        assert_eq!(dump.get::<i64>("dis_l4proto").unwrap(), IPPROTO_TCP as i64);
    }

    #[test]
    fn tcp_mss_default_when_ends_unknown() {
        // parity :1071-1073: no end MSS → the DEFAULT_MSS global.
        let fx = fixture();
        fx.lua.globals().set("DEFAULT_MSS", 1220).unwrap();
        fx.lua
            .load(
                r#"
            got = nil
            function a(ctx, desync)
                got = desync.tcp_mss
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let mut track = Track::fresh();
        track.positions.ipproto = IPPROTO_TCP; // mss = 0 on both ends
        let tpos = track.positions; // the prolog-resolved tpos (divergence 3)
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(&dp, None);
        ps.tpos = Some(tpos);
        ps.track_key = Some(key);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let got: i64 = fx.lua.globals().get("got").unwrap();
        assert_eq!(got, 1220);
    }

    #[test]
    fn ctrack_table_shape_and_direct_reverse() {
        // parity lua.c:1722-1778: the track table.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            dump = {}
            function a(ctx, desync)
                local tr = desync.track
                dump.hostname = tr.hostname
                dump.hostname_is_ip = tr.hostname_is_ip
                dump.incoming_ttl = tr.incoming_ttl
                dump.l7proto = tr.l7proto
                dump.lua_in = tr.lua_in_cutoff
                dump.lua_out = tr.lua_out_cutoff
                dump.t_start = tr.t_start
                dump.pos_dt = tr.pos.dt
                dump.pos_client_pcounter = tr.pos.client.pcounter
                dump.pos_server_pcounter = tr.pos.server.pcounter
                dump.direct_is_client = tr.pos.direct == tr.pos.client
                dump.reverse_is_server = tr.pos.reverse == tr.pos.server
                dump.tcp_seq = tr.pos.client.tcp and tr.pos.client.tcp.seq or "no-tcp"
                dump.rseq = tr.pos.client.tcp and tr.pos.client.tcp.rseq or -1
                dump.lua_state_table = type(tr.lua_state)
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let mut track = track_tcp();
        track.hostname = Some("example.com".to_string());
        track.hostname_is_ip = false;
        track.incoming_ttl = 55;
        track.t_start = 50;
        track.positions.t_last = 80;
        track.positions.client.seq0 = 1000;
        track.positions.client.seq_last = 1500;
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(&dp, None);
        ps.track_key = Some(key);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        // b_incoming=false, server=false → 0^0=0 → direct=client
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"",
            &binding,
        );
        let dump: Table = fx.lua.globals().get("dump").unwrap();
        assert_eq!(
            dump.get::<Option<String>>("hostname").unwrap().as_deref(),
            Some("example.com")
        );
        assert!(!dump.get::<bool>("hostname_is_ip").unwrap());
        assert_eq!(dump.get::<i64>("incoming_ttl").unwrap(), 55);
        assert_eq!(
            dump.get::<Option<String>>("l7proto").unwrap().as_deref(),
            Some("unknown")
        );
        assert!(!dump.get::<bool>("lua_in").unwrap());
        assert!(!dump.get::<bool>("lua_out").unwrap());
        assert_eq!(dump.get::<f64>("t_start").unwrap(), 50.0);
        assert_eq!(dump.get::<f64>("pos_dt").unwrap(), 30.0); // 80-50
        assert_eq!(dump.get::<i64>("pos_client_pcounter").unwrap(), 10);
        assert_eq!(dump.get::<i64>("pos_server_pcounter").unwrap(), 20);
        assert!(dump.get::<bool>("direct_is_client").unwrap());
        assert!(dump.get::<bool>("reverse_is_server").unwrap());
        assert_eq!(dump.get::<i64>("tcp_seq").unwrap(), 1500);
        assert_eq!(dump.get::<i64>("rseq").unwrap(), 500); // 1500-1000
        assert_eq!(
            dump.get::<Option<String>>("lua_state_table")
                .unwrap()
                .as_deref(),
            Some("table")
        );
    }

    #[test]
    fn server_mode_swaps_direct_reverse() {
        // parity lua.c:1765/:1769: server ^ bIncoming.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            direct_is_server = nil
            function a(ctx, desync)
                direct_is_server = desync.track.pos.direct == desync.track.pos.server
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let track = track_tcp();
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(&dp, None);
        ps.track_key = Some(key);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            // server=true, b_incoming=false (the run below) →
            // server ^ b_incoming = 1 → direct=server (parity :1765)
            server: true,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            false,
            &mut handles,
            b"",
            &binding,
        );
        let got: bool = fx.lua.globals().get("direct_is_server").unwrap();
        assert!(got);
    }

    #[test]
    fn lua_state_persists_across_runs_same_track() {
        // divergence 2: the registry keeps the per-track table — the
        // wssize-retry pattern (cross-packet state).
        let track = track_tcp();
        let script = r#"
            function a(ctx, desync)
                local st = desync.track.lua_state
                st.count = (st.count or 0) + 1
                last_count = st.count
            end
            "#;
        // run 1
        let fx = fixture();
        fx.lua.load(script).exec().unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        // 6д(iii-a): ОДИН держатель на все прогоны — пул ключуется
        // соединением; прогоны последовательны, поэтому прогон 3
        // подменяет запись пула другим треком (другой lua_state_id).
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let binding = driver_binding(Some(key), Some(track));
        let mut ps = mk_ps(&dp, None);
        ps.track_key = Some(key);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let c1: i64 = fx.lua.globals().get("last_count").unwrap();
        assert_eq!(c1, 1);
        // run 2 — SAME track (same lua_state_id), NEW runtime: the
        // registry is per-runtime, so simulate persistence within one
        // runtime: re-run with a fresh backend on the same state.
        let mut ps2 = mk_ps(&dp, None);
        ps2.track_key = Some(key);
        let mut backend2 = mk_backend(&fx);
        lua_desync_run(
            &mut backend2,
            DesyncRun::from_ps(&ps2),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let c2: i64 = fx.lua.globals().get("last_count").unwrap();
        assert_eq!(c2, 2); // the table persisted
        // a DIFFERENT track gets a different table (Track::fresh()
        // выдаёт уникальный lua_state_id — реестр разделит таблицы).
        let track2 = track_tcp();
        binding.borrow_mut().pool.insert_track_for_test(key, track2);
        let mut ps3 = mk_ps(&dp, None);
        ps3.track_key = Some(key);
        let mut backend3 = mk_backend(&fx);
        lua_desync_run(
            &mut backend3,
            DesyncRun::from_ps(&ps3),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let c3: i64 = fx.lua.globals().get("last_count").unwrap();
        assert_eq!(c3, 1); // fresh table for the fresh track
        assert_eq!(fx.lua_states.borrow().len(), 2);
    }

    #[test]
    fn registry_forget_drops_entries() {
        let fx = fixture();
        let t1 = fx
            .lua_states
            .borrow_mut()
            .get_or_create(&fx.lua, 42)
            .unwrap();
        let t2 = fx
            .lua_states
            .borrow_mut()
            .get_or_create(&fx.lua, 42)
            .unwrap();
        // same object: a mutation through one handle is visible on
        // the other (Table handles reference the same Lua table)
        t1.raw_set("marker", 1).unwrap();
        assert_eq!(t2.get::<i64>("marker").unwrap(), 1);
        fx.lua_states.borrow_mut().forget(42);
        assert!(fx.lua_states.borrow().is_empty());
        // after forget: a NEW table for the same id
        let t3 = fx
            .lua_states
            .borrow_mut()
            .get_or_create(&fx.lua, 42)
            .unwrap();
        assert_eq!(t3.get::<Option<i64>>("marker").unwrap(), None);
    }

    #[test]
    fn trackless_run_has_nil_track_and_no_writes() {
        // parity lua.c:1774-1775: no track → nil; cutoff requests
        // dropped (divergence 1 — the driver's guard).
        let fx = fixture();
        fx.lua
            .load(
                r#"
            track_nil = nil
            function a(ctx, desync)
                track_nil = desync.track == nil
                instance_cutoff(ctx) -- dropped (no track)
                lua_cutoff(ctx)      -- dropped
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
        let track_nil: bool = fx.lua.globals().get("track_nil").unwrap();
        assert!(track_nil);
        // the requests were drained (nothing pending)
        assert!(backend.take_cutoff_requests().is_empty());
    }

    #[test]
    fn payload_table_and_filter() {
        // parity lua.c:1048-1077: the ALL mask → {all=true}/"all";
        // specific bits → names + the comma-joined filter.
        let fx = fixture();
        fx.lua
            .load(
                r#"
            f_all = nil
            f_tls = nil
            function a(ctx, desync)
                local plan = execution_plan(ctx)
            end
            "#,
            )
            .exec()
            .unwrap();
        // direct helper test instead of a full run (the plan shape is
        // covered by execution_plan_lists_remaining_functions).
        let (t, filter) = pushf_payload(&fx.lua, L7PMask::ALL).unwrap();
        assert_eq!(filter.as_deref(), Some("all"));
        assert!(t.get::<bool>("all").unwrap());
        let mask = L7PMask(1u64 << L7Payload::TlsClientHello as u8);
        let (t2, filter2) = pushf_payload(&fx.lua, mask).unwrap();
        assert_eq!(filter2.as_deref(), Some("tls_client_hello"));
        assert!(t2.get::<bool>("tls_client_hello").unwrap());
        // PAYLOAD_DISABLE_DEFAULT (bit 31) is outside the names table
        let (t3, filter3) = pushf_payload(&fx.lua, L7PMask(PAYLOAD_DISABLE_DEFAULT)).unwrap();
        assert_eq!(filter3, None);
        assert_eq!(t3.len().unwrap(), 0);
    }

    #[test]
    fn persistent_arg_table_quirk() {
        // parity :1035/:1114-1116: the argument table persists across
        // the calls of one run — func/func_instance from a PREVIOUS
        // call are still readable until overwritten (the reference's
        // quirk; the fields are merged into the same table).
        let fx = fixture();
        fx.lua
            .load(
                r#"
            seen = {}
            function a(ctx, desync)
                table.insert(seen, desync.func_instance)
            end
            function b(ctx, desync)
                table.insert(seen, desync.func_instance)
            end
            "#,
            )
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 2,
            lua_desync: vec![technique("a", &[]), technique("b", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        let seen: Vec<String> = fx.lua.globals().get("seen").unwrap();
        assert_eq!(seen, vec!["a_2_1".to_string(), "b_2_2".to_string()]);
    }

    #[test]
    fn reconstruct_modify_success_and_failure() {
        // 6в: the real reconstruct — MODIFY + a fitting buffer →
        // the packet rebuilds from the dis table (NOCSUM OR-ed);
        // a too-small buffer → the driver PASSes (desync.c:1179-1184).
        let script = "function a(ctx, desync) return 1 end";
        let pkt = tcp_pkt(1000, b"");

        // -- success: 64-byte buffer fits the 60-byte packet (the
        // fixture carries 20 bytes of zero payload) --
        let fx = fixture();
        fx.lua.load(script).exec().unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        // parity :1185-1187: MODIFY | NOCSUM, the length updated
        assert_eq!(v, VERDICT_MODIFY | VERDICT_NOCSUM);
        assert_eq!(handles.mod_len, 60);
        // the rebuilt header: v4 + the TCP fields survive the roundtrip
        assert_eq!(buf[0] >> 4, 4);
        assert_eq!((buf[0] & 0x0F) as usize, 5);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 60); // ip_len
        assert_eq!(buf[9], IPPROTO_TCP);
        assert_eq!(
            u16::from_be_bytes([buf[20], buf[21]]),
            1111 // th_sport
        );
        assert_eq!(
            u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            1000 // th_seq
        );
        // the checksums recomputed (the fixture packet carries zeros)
        assert_ne!(buf[10..12], [0, 0]);
        assert_ne!(buf[36..38], [0, 0]);
        // the IPv4 checksum validates: the full-header partial sum is
        // all-ones (the complement invariant)
        assert_eq!(crate::checksum::csum_partial(&buf[..20]), 0xFFFF);

        // -- failure: a 32-byte buffer cannot hold 60 bytes --
        let fx = fixture();
        fx.lua.load(script).exec().unwrap();
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_PASS);
    }

    #[test]
    fn reconstruct_modify_uses_script_mutations() {
        // parity desync.c:1167-1177: the MODIFY branch rebuilds from
        // the PERSISTENT argument table — the script's mutations of
        // the dis table are observed.
        let script = r#"
            function a(ctx, desync)
                desync.dis.tcp.th_seq = 777
                return 1
            end"#;
        let fx = fixture();
        fx.lua.load(script).exec().unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None);
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = mk_backend(&fx);
        let binding: ConntrackHandle = Default::default();
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"",
            &binding,
        );
        assert_eq!(v, VERDICT_MODIFY | VERDICT_NOCSUM);
        assert_eq!(
            u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            777 // the mutated th_seq landed in the rebuilt packet
        );
    }

    // -- 6в: dissect section hosts ------------------------------------

    /// A minimal UDP/IPv4 packet (payload included in uh_ulen).
    fn udp_pkt(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17; // IPPROTO_UDP
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    /// A minimal IPv6 packet: base header + one HOPOPTS exthdr + the
    /// payload (ICMPv6-shaped bytes).
    fn v6_pkt_with_exthdr(payload: &[u8]) -> Vec<u8> {
        // exthdr: 8 bytes — next=58 (ICMPV6), hdrlen units=0, 6 data bytes
        let mut p = vec![0u8; 40 + 8 + payload.len()];
        p[0] = 0x60;
        p[0..4].copy_from_slice(&0x6000_0000u32.to_be_bytes()); // flow
        p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes()); // plen
        p[6] = 0; // nxt = HOPOPTS
        p[7] = 64; // hlim
        p[8..24].fill(0x20); // src
        p[24..40].fill(0x30); // dst
        p[40] = 58; // exthdr next = ICMPV6
        p[41] = 0; // hdrlen units
        p[42..48].copy_from_slice(b"exthdr"); // 6 data bytes
        p[48..].copy_from_slice(payload);
        p
    }

    #[test]
    fn dissect_section_hosts_and_nil_gates() {
        let fx = fixture();
        // dissect_iphdr on a valid header (binary via a global — the
        // lossy string route would corrupt the bytes)
        let pkt = tcp_pkt(1000, b"");
        set_bin(&fx.lua, "iphdr", &pkt[..20]);
        let ok: bool = fx
            .lua
            .load("return dissect_iphdr(iphdr) ~= nil")
            .eval()
            .unwrap();
        assert!(ok);
        // the len gate: < 20 bytes → nil
        let nil: Value = fx.lua.load("return dissect_iphdr('short')").eval().unwrap();
        assert!(nil.is_nil());
        // dissect_udphdr / dissect_icmphdr fields
        let up = udp_pkt(53, 5353, b"q");
        set_bin(&fx.lua, "udphdr", &up[20..28]);
        let t = fx
            .lua
            .load("return dissect_udphdr(udphdr)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u16>("uh_sport").unwrap(), 53);
        assert_eq!(t.raw_get::<u16>("uh_dport").unwrap(), 5353);
        assert_eq!(t.raw_get::<u16>("uh_ulen").unwrap(), 9); // 8 + 1
        // the UDP len gate
        let nil: Value = fx.lua.load("return dissect_udphdr('x')").eval().unwrap();
        assert!(nil.is_nil());
        // dissect_icmphdr
        let icmp = [8u8, 0, 0, 0, 0, 0, 0, 0]; // echo request
        set_bin(&fx.lua, "icmphdr", &icmp);
        let t = fx
            .lua
            .load("return dissect_icmphdr(icmphdr)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u8>("icmp_type").unwrap(), 8);
        assert_eq!(t.raw_get::<u8>("icmp_code").unwrap(), 0);
    }

    #[test]
    fn dissect_tcp_options_walk_and_padding_strip() {
        // a TCP header with MSS + NOP + trailing END padding
        let mut tcp = vec![0u8; 28];
        tcp[0..2].copy_from_slice(&1111u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 7 << 4; // th_off = 7 → 28 bytes
        tcp[13] = 0x10; // ACK
        // options: MSS(2,4,05,B0) NOP(1) END(0) END(0)
        tcp[20] = 2;
        tcp[21] = 4;
        tcp[22..24].copy_from_slice(&[0x05, 0xB0]);
        tcp[24] = 1; // NOP
        tcp[25] = 0; // END (padding — stripped)
        tcp[26] = 0;
        let fx = fixture();
        set_bin(&fx.lua, "tcphdr", &tcp);
        let t = fx
            .lua
            .load("return dissect_tcphdr(tcphdr)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u8>("th_off").unwrap(), 7);
        assert_eq!(t.raw_get::<u8>("th_flags").unwrap(), 0x10);
        let opts: Table = t.raw_get("options").unwrap();
        // parity lua_pushf_tcphdr_options: the trailing ENDs stripped,
        // the NOP inside kept
        let e1: Table = opts.raw_get(1).unwrap();
        assert_eq!(e1.raw_get::<u8>("kind").unwrap(), 2);
        match e1.raw_get::<Value>("data").unwrap() {
            Value::String(s) => assert_eq!(s.as_bytes(), &[0x05, 0xB0]),
            other => panic!("mss data: {other:?}"),
        }
        let e2: Table = opts.raw_get(2).unwrap();
        assert_eq!(e2.raw_get::<u8>("kind").unwrap(), 1); // NOP
        // no third entry (the END padding was stripped)
        assert!(opts.raw_get::<Value>(3).unwrap().is_nil());
    }

    #[test]
    fn dissect_ip6hdr_exthdr_chain() {
        // payload ≥ 8 bytes — the ICMP section needs a full L4 header
        let pkt = v6_pkt_with_exthdr(b"icmpv6!!");
        let fx = fixture();
        set_bin(&fx.lua, "v6pkt", &pkt);
        let t = fx
            .lua
            .load("return dissect_ip6hdr(v6pkt)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u8>("ip6_nxt").unwrap(), 0); // HOPOPTS
        assert_eq!(t.raw_get::<u16>("ip6_plen").unwrap(), 16); // 8 + 8
        let ex: Table = t.raw_get("exthdr").unwrap();
        let e1: Table = ex.raw_get(1).unwrap();
        assert_eq!(e1.raw_get::<u8>("type").unwrap(), 0); // HOPOPTS
        assert_eq!(e1.raw_get::<u8>("next").unwrap(), 58); // ICMPV6
        let data: Value = e1.raw_get("data").unwrap();
        match data {
            Value::String(s) => assert_eq!(s.as_bytes(), b"exthdr"),
            other => panic!("exthdr data: {other:?}"),
        }
        // the full dissect: the v6 walk lands on ICMPV6 + the section set
        let d = fx
            .lua
            .load("return dissect(v6pkt)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(d.raw_get::<u8>("l4proto").unwrap(), 58);
        assert!(d.raw_get::<Value>("ip6").unwrap().is_table());
        assert!(d.raw_get::<Value>("icmp").unwrap().is_table());
        assert!(d.raw_get::<Value>("ip").unwrap().is_nil());
    }

    #[test]
    fn dissect_full_table_sections_and_garbage() {
        let fx = fixture();
        // a full TCP packet → all sections present
        let pkt = tcp_pkt(1000, b"hello");
        set_bin(&fx.lua, "fullpkt", &pkt);
        let d = fx
            .lua
            .load("return dissect(fullpkt)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(d.raw_get::<u8>("l4proto").unwrap(), IPPROTO_TCP);
        assert_eq!(d.raw_get::<usize>("l3_len").unwrap(), 20);
        assert_eq!(d.raw_get::<usize>("l4_len").unwrap(), 20);
        // transport_len = всё после L3: 20 padding фикстуры + payload
        assert_eq!(d.raw_get::<usize>("transport_len").unwrap(), 45);
        assert!(d.raw_get::<Value>("ip").unwrap().is_table());
        assert!(d.raw_get::<Value>("tcp").unwrap().is_table());
        assert!(d.raw_get::<Value>("udp").unwrap().is_nil());
        let payload: Value = d.raw_get("payload").unwrap();
        match payload {
            Value::String(s) => {
                assert!(s.as_bytes()[..20].iter().all(|&b| b == 0));
                assert_eq!(&s.as_bytes()[20..], b"hello");
            }
            other => panic!("payload: {other:?}"),
        }
        // garbage → the parse produced nothing: payload ABSENT (the
        // reference pushes nil for the NULL data_payload), scalars 0
        let d = fx
            .lua
            .load("return dissect('garbage data here!!')")
            .eval::<Table>()
            .unwrap();
        assert!(d.raw_get::<Value>("payload").unwrap().is_nil());
        assert_eq!(d.raw_get::<u8>("l4proto").unwrap(), 0);
        assert_eq!(d.raw_get::<usize>("l3_len").unwrap(), 0);
        assert!(d.raw_get::<Value>("ip").unwrap().is_nil());
        assert!(d.raw_get::<Value>("tcp").unwrap().is_nil());
    }

    // -- 6в: reconstruct builders --------------------------------------

    #[test]
    fn reconstruct_iphdr_roundtrip_and_errors() {
        let fx = fixture();
        // roundtrip: table → bytes → dissect again
        let out = fx
            .lua
            .load(
                "local t = { ip_len = 40, ip_id = 7, ip_off = 0, ip_ttl = 64, \
                 ip_p = 6, ip_src = string.char(10,0,0,1), ip_dst = string.char(10,0,0,2) }\n\
                 return reconstruct_iphdr(t)",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("reconstruct_iphdr: {other:?}"),
        };
        assert_eq!(s.len(), 20);
        assert_eq!(s[0], 0x45); // v4 + hl 5
        assert_eq!(u16::from_be_bytes([s[2], s[3]]), 40);
        assert_eq!(s[8], 64);
        assert_eq!(s[9], 6);
        assert_eq!(&s[12..16], &[10, 0, 0, 1]);
        // the checksum validates
        assert_eq!(crate::checksum::csum_partial(&s), 0xFFFF);
        // errors: a non-number ttl / a short src
        let e = fx
            .lua
            .load(
                "return reconstruct_iphdr({ ip_ttl = 'x', ip_p = 6, \
                 ip_src = string.char(1,2,3,4), ip_dst = string.char(1,2,3,4) })",
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for iphdr"));
        let e = fx
            .lua
            .load(
                "return reconstruct_iphdr({ ip_ttl = 64, ip_p = 6, \
                 ip_src = 'short', ip_dst = string.char(1,2,3,4) })",
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for iphdr"));
        // bare coercion: a missing ip_tos/ip_len reads as 0
        let out = fx
            .lua
            .load(
                "return reconstruct_iphdr({ ip_ttl = 64, ip_p = 6, \
                 ip_src = string.char(1,2,3,4), ip_dst = string.char(1,2,3,4) })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(u16::from_be_bytes([s[2], s[3]]), 0); // ip_len absent → 0
    }

    #[test]
    fn reconstruct_tcphdr_options_alignment() {
        let fx = fixture();
        // MSS(4) + NOP(1) + END(1) = 6 → pad 2 → filled 28, th_off 7
        let out = fx
            .lua
            .load(
                "return reconstruct_tcphdr({ th_sport = 80, th_dport = 8080, \
                 th_seq = 1, th_ack = 2, th_flags = 16, th_win = 65535, \
                 options = { { kind = 2, data = string.char(5,176) }, \
                 { kind = 1 }, { kind = 0 } } })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 28);
        assert_eq!(s[12] >> 4, 7); // th_off = filled >> 2
        assert_eq!(s[20], 2); // MSS kind
        assert_eq!(s[21], 4); // MSS len
        assert_eq!(&s[22..24], &[5, 176]);
        assert_eq!(s[24], 1); // NOP
        assert_eq!(s[25], 0); // END
        assert_eq!(&s[26..28], &[0, 0]); // padding
        // the dissect walk reads it back (binary via a global)
        set_bin(&fx.lua, "tcp_out", &s);
        let t = fx
            .lua
            .load("return dissect_tcphdr(tcp_out)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u8>("th_off").unwrap(), 7);
        let opts: Table = t.raw_get("options").unwrap();
        let e1: Table = opts.raw_get(1).unwrap();
        assert_eq!(e1.raw_get::<u8>("kind").unwrap(), 2);
        // errors: a non-number sport
        let e = fx
            .lua
            .load("return reconstruct_tcphdr({ th_sport = 'x' })")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for tcphdr"));
    }

    #[test]
    fn reconstruct_udp_icmp_roundtrips() {
        let fx = fixture();
        let out = fx
            .lua
            .load(
                "return reconstruct_udphdr({ uh_sport = 53, uh_dport = 5353, \
                 uh_ulen = 9, uh_sum = 0 })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 8);
        assert_eq!(u16::from_be_bytes([s[0], s[1]]), 53);
        assert_eq!(u16::from_be_bytes([s[2], s[3]]), 5353);
        assert_eq!(u16::from_be_bytes([s[4], s[5]]), 9);
        // the dissect roundtrip (binary via a global — see set_bin)
        set_bin(&fx.lua, "udphdr_out", &s);
        let t = fx
            .lua
            .load("return dissect_udphdr(udphdr_out)")
            .eval::<Table>()
            .unwrap();
        assert_eq!(t.raw_get::<u16>("uh_ulen").unwrap(), 9);

        let out = fx
            .lua
            .load(
                "return reconstruct_icmphdr({ icmp_type = 8, icmp_code = 0, \
                 icmp_data = 0, icmp_cksum = 0 })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 8);
        assert_eq!(s[0], 8);
        // errors
        let e = fx
            .lua
            .load("return reconstruct_udphdr({ uh_sport = 1 })")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for udphdr"));
        let e = fx
            .lua
            .load("return reconstruct_icmphdr({ icmp_type = 'x' })")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for icmphdr"));
    }

    #[test]
    fn reconstruct_ip6hdr_roundtrip() {
        let fx = fixture();
        // no exthdr, no plen → the plen fallback = filled - 40 = 0
        let out = fx
            .lua
            .load(
                "return reconstruct_ip6hdr({ ip6_nxt = 58, ip6_hlim = 64, \
                 ip6_src = string.rep('\\32', 16), ip6_dst = string.rep('\\48', 16) })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 40);
        assert_eq!(s[0] & 0xF0, 0x60);
        // parity quirk (lua.c:1990): the default ip6_last_proto is
        // IPPROTO_NONE — the post-chain write lands on the base header's
        // nxt byte when no exthdr chain exists
        assert_eq!(s[6], 59);
        assert_eq!(s[7], 64);
        assert_eq!(u16::from_be_bytes([s[4], s[5]]), 0); // plen fallback
        // the default flow when the field is absent: 0x60000000
        assert_eq!(&s[0..4], &0x6000_0000u32.to_be_bytes());
        // with an exthdr chain + explicit plen + explicit last_proto:
        // each header's first byte gets the PREVIOUS type; the final
        // next points at ip6_last_proto
        let out = fx
            .lua
            .load(
                "return reconstruct_ip6hdr({ ip6_nxt = 0, ip6_hlim = 64, ip6_plen = 8, \
                 ip6_src = string.rep('\\32', 16), ip6_dst = string.rep('\\48', 16), \
                 exthdr = { { type = 0, next = 58, data = 'exthdr' } } }, \
                 { ip6_last_proto = 58 })",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 48); // 40 + 8
        assert_eq!(s[6], 0); // base nxt rewritten to the first header type
        assert_eq!(s[40], 58); // the final next = ip6_last_proto
        assert_eq!(&s[42..48], b"exthdr");
        // errors: a short address / a non-table exthdr entry
        let e = fx
            .lua
            .load(
                "return reconstruct_ip6hdr({ ip6_nxt = 6, ip6_hlim = 64, \
                 ip6_src = 'short', ip6_dst = string.rep('\\48', 16) })",
            )
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid data for ip6hdr"));
    }

    #[test]
    fn reconstruct_dissect_host_udp_packet() {
        // the full host path: dissect → reconstruct_dissect → the bytes
        // rebuild (the UDP lane exercises uh_ulen + the checksum block)
        let fx = fixture();
        let pkt = udp_pkt(53, 5353, b"q");
        set_bin(&fx.lua, "udppkt", &pkt);
        let out = fx
            .lua
            .load(
                "local dis = dissect(udppkt)\n\
                 dis.tcp = nil\n\
                 return reconstruct_dissect(dis)",
            )
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 20 + 8 + 1);
        assert_eq!(s[9], 17); // ip_p survives
        // uh_ulen = payload + 8 (parity :2640-2646)
        assert_eq!(u16::from_be_bytes([s[24], s[25]]), 9);
        // the UDP checksum computed (the fixture carries zeros)
        assert_ne!(s[26..28], [0, 0]);
        // errors: a table without ip/ip6
        let e = fx
            .lua
            .load("return reconstruct_dissect({})")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid dissect data"));
    }

    // -- 6в: csum family ------------------------------------------------

    #[test]
    fn csum_ip4_fix_host() {
        let fx = fixture();
        let pkt = tcp_pkt(1000, b"");
        set_bin(&fx.lua, "iphdr", &pkt[..20]);
        let out = fx
            .lua
            .load("return csum_ip4_fix(iphdr)")
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 20);
        assert_eq!(s[..10], pkt[..10]); // the fields survive
        // the complement invariant: the full-header partial sum is all-ones
        assert_eq!(crate::checksum::csum_partial(&s), 0xFFFF);
        // errors: > 60 bytes / a non-v4 header
        let e = fx
            .lua
            .load("return csum_ip4_fix(string.rep('x', 61))")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid ip header"));
        let e = fx
            .lua
            .load("return csum_ip4_fix(string.rep('\\0', 20))")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid ip header"));
    }

    #[test]
    fn csum_tcp_udp_icmp_fix_hosts() {
        let fx = fixture();
        let pkt = tcp_pkt(1000, b"pay");
        // binary parts via globals (set_bin — the lossy route corrupts)
        set_bin(&fx.lua, "ip4", &pkt[..20]);
        set_bin(&fx.lua, "tcp4", &pkt[20..40]);
        set_bin(&fx.lua, "pl4", &pkt[40..]);
        // csum_tcp_fix returns the HEADER only (the payload stays out)
        let out = fx
            .lua
            .load("return csum_tcp_fix(ip4, tcp4, pl4)")
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 20);
        assert_ne!(s[16..18], [0, 0]); // the checksum computed
        // the wiring oracle: the same addresses/len the reference passes
        let expect = {
            let mut seg = pkt[20..].to_vec();
            seg[16] = 0;
            seg[17] = 0;
            let sum = crate::checksum::csum_partial(&seg);
            let src: [u8; 4] = pkt[12..16].try_into().unwrap();
            let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
            crate::checksum::csum_tcpudp_magic(&src, &dst, seg.len() as u32, 6, sum)
        };
        assert_eq!(u16::from_be_bytes([s[16], s[17]]), expect);
        // csum_udp_fix
        let up = udp_pkt(53, 5353, b"q");
        set_bin(&fx.lua, "ip4u", &up[..20]);
        set_bin(&fx.lua, "udp4h", &up[20..28]);
        set_bin(&fx.lua, "pl4u", &up[28..]);
        let out = fx
            .lua
            .load("return csum_udp_fix(ip4u, udp4h, pl4u)")
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 8);
        assert_ne!(s[6..8], [0, 0]);
        // csum_icmp_fix (v4 lane — the pseudo-header unused)
        let icmp = [8u8, 0, 0, 0, 0, 0, 0, 0];
        set_bin(&fx.lua, "icmp4h", &icmp);
        let out = fx
            .lua
            .load("return csum_icmp_fix(ip4u, icmp4h, '')")
            .eval::<Value>()
            .unwrap();
        let s = match out {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(s.len(), 8);
        // the v4 ICMP checksum validates (the complement invariant)
        assert_eq!(crate::checksum::csum_partial(&s), 0xFFFF);
        // errors: a bad ip / a bad transport header / a huge payload
        let e = fx
            .lua
            .load("return csum_tcp_fix('x', string.rep('\\0', 20), '')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid ip header"));
        let e = fx
            .lua
            .load("return csum_tcp_fix(ip4, 'short', '')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid tcp header"));
        let e = fx
            .lua
            .load("return csum_udp_fix(ip4, string.rep('\\0', 8), string.rep('x', 65536))")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid payload length"));
    }

    #[test]
    fn tointeger_compat_coercion() {
        // parity lua_tointeger: nil/tables → 0, booleans → 0/1,
        // strings → the numeric prefix
        assert_eq!(lua_tointeger_compat(&Value::Nil), 0);
        assert_eq!(lua_tointeger_compat(&Value::Boolean(true)), 1);
        assert_eq!(lua_tointeger_compat(&Value::Boolean(false)), 0);
        assert_eq!(lua_tointeger_compat(&Value::Integer(-5)), -5);
        assert_eq!(lua_tointeger_compat(&Value::Number(3.7)), 3); // truncation
        let fx = fixture();
        for (src, expect) in [
            ("'42'", 42),
            ("'  -7abc'", -7),
            ("'3.9'", 3),
            ("'nope'", 0),
            ("'1e3'", 1000),
        ] {
            let v = fx
                .lua
                .load(format!("return {src}"))
                .eval::<Value>()
                .unwrap();
            assert_eq!(lua_tointeger_compat(&v), expect, "src={src}");
        }
        // the extract_flag semantics (keepsum/badsum gates): only
        // nil/false are false — 0 and "" are TRUE (parity :1894-1910)
        assert!(!extract_flag(&Value::Nil));
        assert!(!extract_flag(&Value::Boolean(false)));
        assert!(extract_flag(&Value::Boolean(true)));
        assert!(extract_flag(&Value::Integer(0)));
    }

    // -- 6г(i): resolve family (position markers) ----------------------

    #[test]
    fn resolve_pos_host() {
        let fx = fixture();
        set_bin(
            &fx.lua,
            "httpblob",
            b"GET / HTTP/1.1\r\nHost: censor.net\r\n\r\n",
        );
        // паритет-смещения: значение хоста — 22 (0-based); хост-функция
        // по умолчанию прибавляет 1 (не zero_based)
        let v: i64 = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req', 'host')")
            .eval()
            .unwrap();
        assert_eq!(v, 23);
        // zero_based=true → 0-based
        let v: i64 = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req', 'host', true)")
            .eval()
            .unwrap();
        assert_eq!(v, 22);
        // сдвиг маркера
        let v: i64 = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req', 'host+2')")
            .eval()
            .unwrap();
        assert_eq!(v, 25);
        // не найден → nil
        let v: Value = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req', '500')")
            .eval()
            .unwrap();
        assert!(v.is_nil());
        // generic-payload ветка: только абсолютный маркер
        let v: i64 = fx
            .lua
            .load("return resolve_pos(httpblob, 'all', '5')")
            .eval()
            .unwrap();
        assert_eq!(v, 6);
        // ошибки: плохой тип payload / плохой маркер / не-строка
        let e = fx
            .lua
            .load("return resolve_pos(httpblob, 'no_such_payload', 'host')")
            .eval::<Value>()
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("bad payload type : 'no_such_payload'")
        );
        let e = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req', 'zzz')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("bad marker : 'zzz'"));
        let e = fx
            .lua
            .load("return resolve_pos(42, 'http_req', 'host')")
            .eval::<Value>()
            .unwrap_err();
        // паритет-текст: mlua печатает целые как «integer»
        assert!(e.to_string().contains("string expected, got integer"));
        // argc
        let e = fx
            .lua
            .load("return resolve_pos(httpblob, 'http_req')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("resolve_pos expect from 3 to 4"));
    }

    #[test]
    fn resolve_multi_pos_host() {
        let fx = fixture();
        set_bin(
            &fx.lua,
            "httpblob",
            b"GET / HTTP/1.1\r\nHost: censor.net\r\n\r\n",
        );
        // 5, 5 (дубль), host (22), -1 (sz-1=35) → сортировка+уникальность,
        // +1 к каждому (не zero_based)
        let t: Table = fx
            .lua
            .load("return resolve_multi_pos(httpblob, 'http_req', '5,5,host,-1')")
            .eval()
            .unwrap();
        assert_eq!(t.len().unwrap(), 3);
        assert_eq!(t.raw_get::<i64>(1).unwrap(), 6);
        assert_eq!(t.raw_get::<i64>(2).unwrap(), 23);
        assert_eq!(t.raw_get::<i64>(3).unwrap(), 36);
        // zero_based
        let t: Table = fx
            .lua
            .load("return resolve_multi_pos(httpblob, 'http_req', 'host', true)")
            .eval()
            .unwrap();
        assert_eq!(t.len().unwrap(), 1);
        assert_eq!(t.raw_get::<i64>(1).unwrap(), 22);
        // все мимо → пустая таблица
        let t: Table = fx
            .lua
            .load("return resolve_multi_pos(httpblob, 'http_req', '500,600')")
            .eval()
            .unwrap();
        assert_eq!(t.len().unwrap(), 0);
        // плохой список
        let e = fx
            .lua
            .load("return resolve_multi_pos(httpblob, 'http_req', 'host,zzz')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("bad marker list"));
    }

    #[test]
    fn resolve_range_host() {
        let fx = fixture();
        set_bin(
            &fx.lua,
            "httpblob",
            b"GET / HTTP/1.1\r\nHost: censor.net\r\n\r\n",
        );
        // оба маркера найдены: host=22 (+1), endhost=32 (+1)
        let t: Table = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'host,endhost')")
            .eval()
            .unwrap();
        assert_eq!(t.raw_get::<i64>(1).unwrap(), 23);
        assert_eq!(t.raw_get::<i64>(2).unwrap(), 33);
        // расширение к границам при пропуске одного маркера (не strict)
        let t: Table = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'host,500')")
            .eval()
            .unwrap();
        assert_eq!(t.raw_get::<i64>(1).unwrap(), 23);
        assert_eq!(t.raw_get::<i64>(2).unwrap(), 36); // len-1+1 = len
        // strict + пропуск → nil
        let v: Value = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'host,500', true)")
            .eval()
            .unwrap();
        assert!(v.is_nil());
        // оба мимо → nil
        let v: Value = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', '500,600')")
            .eval()
            .unwrap();
        assert!(v.is_nil());
        // перевернутый диапазон → nil
        let v: Value = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'endhost,host')")
            .eval()
            .unwrap();
        assert!(v.is_nil());
        // не 2 маркера → ошибка
        let e = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'host')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("resolve_range require 2 markers"));
        // zero_based
        let t: Table = fx
            .lua
            .load("return resolve_range(httpblob, 'http_req', 'host,endhost', false, true)")
            .eval()
            .unwrap();
        assert_eq!(t.raw_get::<i64>(1).unwrap(), 22);
        assert_eq!(t.raw_get::<i64>(2).unwrap(), 32);
    }

    #[test]
    fn argc_and_type_errors() {
        // parity lua_check_argc/argc_range + luaL_checktype.
        let fx = fixture();
        // wrong argc (0) → the range error
        let e = fx
            .lua
            .load("return instance_cutoff()")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("instance_cutoff expect from 1 to 2"));
        // execution_plan wants exactly 1
        let e = fx
            .lua
            .load("return execution_plan()")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("execution_plan expect exactly 1"));
        // raw_packet wants exactly 1
        let e = fx
            .lua
            .load("return raw_packet(1, 2)")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("raw_packet expect exactly 1"));
    }

    // -- 6г(ii-a): send / info / tls host family ------------------------

    /// One recorded injection: (dst, fwmark, ifout, data).
    type SendRecord = (IpAddrView, u32, Option<String>, Vec<u8>);

    /// The sink holder handle — matches the `register_send_functions`
    /// parameter (a type alias keeps the clippy `type_complexity`
    /// score sane for the test helpers).
    type SinkHolder = Rc<RefCell<Option<Box<dyn RawSink>>>>;

    /// Shared record of every injection a [`TestSink`] delivers — the
    /// test keeps a clone so it can inspect the sends after the call.
    #[derive(Clone, Default)]
    struct SentLog(Rc<RefCell<Vec<SendRecord>>>);

    /// Mock [`RawSink`]: records each send; optionally fails on the
    /// N-th (1-based) call (the `rawsend_rep` short-circuit parity).
    struct TestSink {
        log: SentLog,
        fail_at_nth: Option<usize>,
    }

    impl RawSink for TestSink {
        fn rawsend(
            &mut self,
            dst: IpAddrView,
            fwmark: u32,
            ifout: Option<&str>,
            data: &[u8],
        ) -> bool {
            self.log
                .0
                .borrow_mut()
                .push((dst, fwmark, ifout.map(str::to_owned), data.to_vec()));
            !matches!(self.fail_at_nth, Some(n) if self.log.0.borrow().len() == n)
        }
    }

    /// A Lua state with ONLY the send family registered (no sink
    /// injected) + the sink holder handle for the test to fill.
    fn send_fixture() -> (Lua, SinkHolder) {
        let lua = Lua::new();
        let sink: SinkHolder = Rc::new(RefCell::new(None));
        let rng = Arc::new(Mutex::new(Rng::new()));
        register_send_functions(
            &lua,
            sink.clone(),
            rng,
            0,
            Arc::new(crate::lua_runtime::NoopDlogSink),
            false,
        )
        .expect("register send");
        (lua, sink)
    }

    /// Reads a `tls_mod` result as raw bytes: `Some` = the string,
    /// `None` = nil (the fatal-failure push).
    fn eval_tls(lua: &Lua, script: &str) -> Option<Vec<u8>> {
        match lua.load(script).eval::<Value>().unwrap() {
            Value::String(s) => Some(s.as_bytes().to_vec()),
            Value::Nil => None,
            other => panic!("expected string or nil, got {other:?}"),
        }
    }

    #[test]
    fn rawsend_host_no_sink_returns_false() {
        // design decision 1: absent sink → the honest false
        let (lua, _sink) = send_fixture();
        set_bin(&lua, "pkt", &tcp_pkt(1000, b"hello"));
        let v: bool = lua.load("return rawsend(pkt)").eval().unwrap();
        assert!(!v);
    }

    #[test]
    fn rawsend_host_delivers_and_options() {
        let (lua, sink) = send_fixture();
        let log = SentLog::default();
        *sink.borrow_mut() = Some(Box::new(TestSink {
            log: log.clone(),
            fail_at_nth: None,
        }));
        let pkt = tcp_pkt(1000, b"hello");
        set_bin(&lua, "pkt", &pkt);
        // default opts: repeats=1, fwmark=0|0, ifout=None
        let v: bool = lua.load("return rawsend(pkt)").eval().unwrap();
        assert!(v);
        {
            let sent = log.0.borrow();
            assert_eq!(sent.len(), 1);
            // parity extract_dst: the dst from the packet header (10.0.0.2)
            assert_eq!(sent[0].0, IpAddrView::V4([10, 0, 0, 2]));
            assert_eq!(sent[0].1, 0);
            assert_eq!(sent[0].3, pkt);
        }
        // repeats=3 → three copies (short-circuit loop)
        let v: bool = lua.load("return rawsend(pkt, {repeats=3})").eval().unwrap();
        assert!(v);
        assert_eq!(log.0.borrow().len(), 4);
        // fwmark OR-ed with the base + ifout passthrough
        let v: bool = lua
            .load("return rawsend(pkt, {fwmark=0xFF, ifout='eth0'})")
            .eval()
            .unwrap();
        assert!(v);
        {
            let sent = log.0.borrow();
            assert_eq!(sent[4].1, 0xFF);
            assert_eq!(sent[4].2.as_deref(), Some("eth0"));
        }
    }

    #[test]
    fn rawsend_host_short_circuit() {
        // parity rawsend_rep: the first failure stops the burst
        let (lua, sink) = send_fixture();
        let log = SentLog::default();
        *sink.borrow_mut() = Some(Box::new(TestSink {
            log: log.clone(),
            fail_at_nth: Some(2),
        }));
        set_bin(&lua, "pkt", &tcp_pkt(1000, b"hello"));
        let v: bool = lua.load("return rawsend(pkt, {repeats=5})").eval().unwrap();
        assert!(!v);
        // only 2 of the 5 copies were attempted
        assert_eq!(log.0.borrow().len(), 2);
    }

    #[test]
    fn rawsend_host_errors() {
        let (lua, _sink) = send_fixture();
        set_bin(&lua, "pkt", &tcp_pkt(1000, b"hello"));
        // negative repeats
        let e = lua
            .load("return rawsend(pkt, {repeats=-1})")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("rawsend: negative repeats"));
        // bad ip header (too short for v4/v6)
        set_bin(&lua, "bad", &[0u8; 4]);
        let e = lua.load("return rawsend(bad)").eval::<Value>().unwrap_err();
        assert!(e.to_string().contains("bad ip4/ip6 header"));
        // argc range
        let e = lua.load("return rawsend()").eval::<Value>().unwrap_err();
        assert!(e.to_string().contains("rawsend expect from 1 to 2"));
        // opts must be a table
        let e = lua
            .load("return rawsend(pkt, 42)")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("table expected, got integer"));
    }

    #[test]
    fn rawsend_dissect_host_roundtrip_and_error() {
        // a fixture with the packet functions registered (for dissect)
        let lua = Lua::new();
        register_packet_functions(&lua).expect("packet");
        let sink = Rc::new(RefCell::new(None));
        let log = SentLog::default();
        let rng = Arc::new(Mutex::new(Rng::new()));
        register_send_functions(
            &lua,
            sink.clone(),
            rng,
            0,
            Arc::new(crate::lua_runtime::NoopDlogSink),
            false,
        )
        .expect("send");
        *sink.borrow_mut() = Some(Box::new(TestSink {
            log: log.clone(),
            fail_at_nth: None,
        }));
        set_bin(&lua, "pkt", &tcp_pkt(1000, b"hello"));
        // round-trip: dissect → rawsend_dissect delivers the rebuilt packet
        let v: bool = lua
            .load("return rawsend_dissect(dissect(pkt))")
            .eval()
            .unwrap();
        assert!(v);
        assert_eq!(log.0.borrow().len(), 1);
        // invalid dissect data (empty table → no ip/ip6)
        let e = lua
            .load("return rawsend_dissect({})")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid dissect data"));
    }

    #[test]
    fn rawsend_host_parity_dlog_wire_image() {
        // 10g-16н (YouTube-диагностика): паритет lua.c:3023/:3057 —
        // C-уровневый лог инъекций (`rawsend`/`rawsend_dissect`),
        // b_debug-гейтнутый. WHY: это wire-картина сегментации
        // multisplit-частей — по ней сверяют MSS-раскладку с
        // реф-лентой (`size=1448` + `size=691`).
        let build = |b_debug: bool| {
            let lua = Lua::new();
            register_packet_functions(&lua).expect("packet");
            let sink = Rc::new(RefCell::new(None));
            let log = SentLog::default();
            let rng = Arc::new(Mutex::new(Rng::new()));
            let dlog = Arc::new(crate::lua_runtime::RecordingDlogSink::new());
            register_send_functions(
                &lua,
                sink.clone(),
                rng,
                0,
                dlog.clone() as Arc<dyn crate::lua_runtime::DlogSink>,
                b_debug,
            )
            .expect("send");
            *sink.borrow_mut() = Some(Box::new(TestSink {
                log: log.clone(),
                fail_at_nth: None,
            }));
            set_bin(&lua, "pkt", &tcp_pkt(1000, b"hello"));
            let _: bool = lua.load("return rawsend(pkt)").eval().unwrap();
            let _: bool = lua
                .load("return rawsend_dissect(dissect(pkt))")
                .eval()
                .unwrap();
            (dlog, log)
        };
        // b_debug=true → обе паритетные строки (формат lua.c)
        let (dlog, log) = build(true);
        let lines = dlog.lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].2.starts_with("rawsend repeats=1 size="));
        assert!(lines[0].2.contains(" ifout= fwmark=00000000\n"));
        assert!(lines[1].2.starts_with("rawsend_dissect repeats=1 size="));
        assert!(
            lines[1].2.contains(" badsum=0  ifout= fwmark=00000000\n")
                || lines[1].2.contains(" badsum=0 ifout= fwmark=00000000\n")
        );
        // обе инъекции доставлены (лог — поверх сырого send)
        assert_eq!(log.0.borrow().len(), 2);
        // b_debug=false → молчание (паритет DLOG-макроса)
        let (dlog2, _) = build(false);
        assert!(dlog2.lines().is_empty());
    }

    #[test]
    fn get_source_ip_host() {
        let (lua, _sink) = send_fixture();
        // invalid length
        let e = lua
            .load("return get_source_ip('abc')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid IP length 3"));
        // non-string
        let e = lua
            .load("return get_source_ip(42)")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("string expected, got integer"));
        // argc
        let e = lua
            .load("return get_source_ip()")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("get_source_ip expect exactly 1"));
        // valid 4-byte loopback target: the route lookup resolves (or
        // honestly nil if the environment has no loopback route — the
        // deterministic coverage is the error paths above)
        set_bin(&lua, "t4", &[127, 0, 0, 1]);
        let v: Value = lua.load("return get_source_ip(t4)").eval().unwrap();
        match &v {
            Value::String(s) => assert_eq!(s.as_bytes().len(), 4),
            Value::Nil => {}
            other => panic!("expected string or nil, got {other:?}"),
        }
        // valid 16-byte target
        set_bin(&lua, "t16", &[0u8; 16]);
        let v: Value = lua.load("return get_source_ip(t16)").eval().unwrap();
        match &v {
            Value::String(s) => assert_eq!(s.as_bytes().len(), 16),
            Value::Nil => {}
            other => panic!("expected string or nil, got {other:?}"),
        }
    }

    #[test]
    fn tls_mod_host_noop_and_errors() {
        let (lua, _sink) = send_fixture();
        let fake = crate::blobs::default_tls_clienthello();
        set_bin(&lua, "tls", &fake);
        // "none" / "" → no flags → the input unchanged
        assert_eq!(
            eval_tls(&lua, "return tls_mod(tls, 'none')"),
            Some(fake.clone())
        );
        assert_eq!(
            eval_tls(&lua, "return tls_mod(tls, '')"),
            Some(fake.clone())
        );
        // invalid option → the parse error
        let e = lua
            .load("return tls_mod(tls, 'bogus')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid tls mod list : 'bogus'"));
        // sni with an empty value → the parse error
        let e = lua
            .load("return tls_mod(tls, 'sni=')")
            .eval::<Value>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid tls mod list"));
        // malformed fake TLS + a mod → the structural gate → nil
        set_bin(&lua, "badtls", b"not a tls record");
        assert!(eval_tls(&lua, "return tls_mod(badtls, 'rnd')").is_none());
        // argc range
        let e = lua.load("return tls_mod(tls)").eval::<Value>().unwrap_err();
        assert!(e.to_string().contains("tls_mod expect from 2 to 3"));
    }

    #[test]
    fn tls_mod_host_sni_replacement() {
        let (lua, _sink) = send_fixture();
        let fake = crate::blobs::default_tls_clienthello();
        set_bin(&lua, "tls", &fake);
        // replace the 17-byte SNI with a 16-byte one → the lengths
        // recalc, the structure stays valid
        let out = eval_tls(&lua, "return tls_mod(tls, 'sni=new.host.example')").unwrap();
        assert!(crate::protocol::is_tls_client_hello(&out, false));
        assert_eq!(
            crate::protocol::tls_hello_extract_host(&out, false),
            Some(b"new.host.example".to_vec())
        );
        // a longer SNI (delta > 0) also stays valid
        let out = eval_tls(
            &lua,
            "return tls_mod(tls, 'sni=a.much.longer.hostname.example')",
        )
        .unwrap();
        assert!(crate::protocol::is_tls_client_hello(&out, false));
        assert_eq!(
            crate::protocol::tls_hello_extract_host(&out, false),
            Some(b"a.much.longer.hostname.example".to_vec())
        );
    }

    #[test]
    fn tls_mod_host_rnd_and_rndsni() {
        let (lua, _sink) = send_fixture();
        let fake = crate::blobs::default_tls_clienthello();
        set_bin(&lua, "tls", &fake);
        // rnd: the random field changes, the structure + SNI stay
        let out = eval_tls(&lua, "return tls_mod(tls, 'rnd')").unwrap();
        assert!(crate::protocol::is_tls_client_hello(&out, false));
        assert_eq!(
            crate::protocol::tls_hello_extract_host(&out, false),
            Some(b"www.microsoft.com".to_vec())
        );
        // rndsni: the SNI becomes random [0-9a-z] with a '.' + TLD,
        // the same length (no recalc), the structure stays valid
        let out = eval_tls(&lua, "return tls_mod(tls, 'rndsni')").unwrap();
        assert!(crate::protocol::is_tls_client_hello(&out, false));
        let host = crate::protocol::tls_hello_extract_host(&out, false).unwrap();
        assert_eq!(host.len(), 17); // www.microsoft.com length
        assert_eq!(host[13], b'.'); // the fixed dot position (slen-4)
        let tld = &host[14..17];
        let tlds: [&[u8]; 6] = [b"com", b"org", b"net", b"edu", b"gov", b"biz"];
        assert!(
            tlds.contains(&tld),
            "unexpected tld {:?}",
            std::str::from_utf8(tld)
        );
    }

    #[test]
    fn tls_mod_rnd_randomizes_the_full_random_field() {
        // 10g-16н D5: live-лента luaantidpi7 показала, что соседние
        // дампы fake делят байты 2-6/10-14/18-20 random-поля (XOR-
        // маска ненулевая только в позициях ~0,1,7 каждого u64).
        // Паритет protocol.c:872-897: fill_random_bytes(buf+11, 32) —
        // ПОЛНАЯ замена 32 байт; две последовательные вызова не
        // должны делить ни одного байта (кроме редкого совпадения).
        let (lua, _sink) = send_fixture();
        let fake = crate::blobs::default_tls_clienthello();
        set_bin(&lua, "tls", &fake);
        set_bin(&lua, "pl", &fake);
        let out1 = eval_tls(&lua, "return tls_mod(tls, 'rnd,rndsni,dupsid', pl)").unwrap();
        let out2 = eval_tls(&lua, "return tls_mod(tls, 'rnd,rndsni,dupsid', pl)").unwrap();
        assert_eq!(out1.len(), fake.len());
        assert_eq!(out2.len(), fake.len());
        let same = (0..32).filter(|&i| out1[11 + i] == out2[11 + i]).count();
        assert!(
            same <= 4,
            "random field shared {same}/32 bytes between consecutive rnd calls"
        );
    }

    #[test]
    fn tls_mod_apply_dupsid_and_padencap() {
        // direct unit coverage of the payload branches (the Lua path
        // needs a crafted payload; the apply function is the parity core)
        let fake = crate::blobs::default_tls_clienthello();
        let maxlen = fake.len() + 256 + 4;
        let mut rng = Rng::new();
        // dupsid with NO payload → the `if (payload)` gate skips it →
        // the buffer unchanged
        let m = tls_mod_parse_list(b"dupsid").unwrap();
        let mut buf = fake.clone();
        let out = tls_mod_apply(&m, None, &mut buf, maxlen, &mut rng).unwrap();
        assert_eq!(out, fake.len());
        assert_eq!(buf[..out], fake[..]);
        // padencap with a payload → the 10g-16н D1 default blob CARRIES
        // the trailing ext 21 → the present-branch (parity protocol.c:
        // 925-934 + 952-967): NO physical growth — only the length
        // fields (padding/record/handshake/extensions) grow by
        // payload_len; the padding region has pre-allocated slack
        let m = tls_mod_parse_list(b"padencap").unwrap();
        let mut buf = fake.clone();
        let payload = vec![0xAA; 10];
        let out = tls_mod_apply(&m, Some(&payload), &mut buf, maxlen, &mut rng).unwrap();
        assert_eq!(out, fake.len());
        // the trailing ext is still type 21 and its length grew.
        // NB: `tls_find_ext_with_offset` returns the offset of the ext
        // DATA (past the type+len header), parity protocol.c:648-659.
        let (pad_data_off, _) = tls_find_ext_with_offset(&fake, 21, false).unwrap();
        let pad_type_off = pad_data_off - 4;
        assert_eq!(&buf[pad_type_off..pad_type_off + 2], &21u16.to_be_bytes());
        let pad_len_before = u16::from_be_bytes([fake[pad_type_off + 2], fake[pad_type_off + 3]]);
        let pad_len_after = u16::from_be_bytes([buf[pad_type_off + 2], buf[pad_type_off + 3]]);
        assert_eq!(pad_len_after as usize, pad_len_before as usize + 10);
        // the record/handshake lengths grew by 10
        let rec = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        assert_eq!(rec, u16::from_be_bytes([fake[3], fake[4]]) as usize + 10);
        let hs = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | buf[8] as usize;
        let hs0 = ((fake[6] as usize) << 16) | ((fake[7] as usize) << 8) | fake[8] as usize;
        assert_eq!(hs, hs0 + 10);
        // padencap on a CH WITHOUT ext 21 → the absent-branch appends
        // the 4-byte ext and recalcs (strip the whole padding ext —
        // type + length field + data — from the default blob, then
        // recalc the length chain so the structure stays consistent)
        let pad_len = tls_find_ext_with_offset(&fake, 21, false).unwrap().1.len();
        let cut = 4 + pad_len;
        let mut stripped = fake[..pad_type_off].to_vec();
        // record length (bytes 3..5)
        let v = u16::from_be_bytes([stripped[3], stripped[4]]) - cut as u16;
        stripped[3..5].copy_from_slice(&v.to_be_bytes());
        // handshake length (bytes 6..9)
        let hv =
            (((stripped[6] as usize) << 16) | ((stripped[7] as usize) << 8) | stripped[8] as usize)
                - cut;
        stripped[6..9].copy_from_slice(&(hv as u32).to_be_bytes()[1..]);
        // extensions length: fixed layout of the default blob —
        // 9 (hdrs) + 2 (legacy) + 32 (random) + 1+32 (sid) + 2+24 (cs)
        // + 2 (compression) = 104
        let ext_len_off = 9 + 2 + 32 + 1 + 32 + 2 + 24 + 2;
        let ev =
            u16::from_be_bytes([stripped[ext_len_off], stripped[ext_len_off + 1]]) - cut as u16;
        stripped[ext_len_off..ext_len_off + 2].copy_from_slice(&ev.to_be_bytes());
        let mut buf = stripped.clone();
        let out = tls_mod_apply(&m, Some(&payload), &mut buf, maxlen, &mut rng).unwrap();
        assert_eq!(out, stripped.len() + 4);
        // the trailing ext is type 21 (server → padding)
        assert_eq!(&buf[out - 4..out - 2], &21u16.to_be_bytes());
    }

    // -- 6д(iii-b): the conntrack host family + the adoption channel --

    const ADDR_A: [u8; 4] = [10, 0, 0, 1];
    const ADDR_B: [u8; 4] = [10, 0, 0, 2];

    /// Generic TCP segment builder (parity the desync.rs builders —
    /// minimal IPv4/TCP; the addresses/ports/seq/ack/flags
    /// parametrised — the reverse-direction feeds need the addresses
    /// swapped, the ports alone do NOT produce a swapped key).
    /// `addrs` = (src, dst).
    fn tcp_seg(
        addrs: ([u8; 4], [u8; 4]),
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (src, dst) = addrs;
        let hdr_len = 20usize + 20;
        let total = 20 + hdr_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64; // ttl
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let t = 20;
        p[t..t + 2].copy_from_slice(&sport.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 12] = 5 << 4; // data offset
        p[t + 13] = flags;
        p[t + hdr_len..].copy_from_slice(payload);
        p
    }

    const TH_SYN: u8 = 0x02;
    const TH_ACK: u8 = 0x10;

    fn syn_pkt(sport: u16, dport: u16) -> Vec<u8> {
        tcp_seg((ADDR_A, ADDR_B), sport, dport, 1000, 0, TH_SYN, b"")
    }

    /// Minimal UDP/IPv4 with parametrised addresses (the existing
    /// `udp_pkt` fixture keeps the fixed pair — the reverse feeds
    /// need the swapped direction).
    fn udp_pkt_dir(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17; // IPPROTO_UDP
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    fn icmp_pkt() -> Vec<u8> {
        // minimal IPv4/ICMP echo request (no creation rule — parity
        // :293-301: only TCP SYN/SYN-ACK and UDP create)
        let mut p = vec![0u8; 20 + 8];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 1; // IPPROTO_ICMP
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20] = 8; // echo request
        p
    }

    struct HostFixture {
        lua: Lua,
        binding: ConntrackHandle,
        session: Rc<RefCell<DesyncSession>>,
        lua_states: Rc<RefCell<LuaStateRegistry>>,
        clock: Rc<Cell<u64>>,
    }

    /// The host fixture: the desync + packet + conntrack families
    /// registered over a binding with the injectable boot clock
    /// (seconds — the pool unit). `clock: None` leaves the clock
    /// UNBOUND (the honest-error path).
    fn host_fixture(clock: Option<u64>) -> HostFixture {
        let lua = Lua::new();
        let session = Rc::new(RefCell::new(DesyncSession::new()));
        let lua_states = Rc::new(RefCell::new(LuaStateRegistry::default()));
        let binding: ConntrackHandle = std::default::Default::default();
        register_desync_functions(
            &lua,
            session.clone(),
            Arc::new(crate::lua_runtime::NoopDlogSink),
            false,
        )
        .expect("register");
        register_packet_functions(&lua).expect("register packet");
        register_conntrack_functions(&lua, session.clone(), binding.clone(), lua_states.clone())
            .expect("register conntrack");
        let clock_cell = Rc::new(Cell::new(clock.unwrap_or(0)));
        if clock.is_some() {
            let c = clock_cell.clone();
            binding.borrow_mut().clock = Some(Rc::new(move || c.get()));
        }
        HostFixture {
            lua,
            binding,
            session,
            lua_states,
            clock: clock_cell,
        }
    }

    #[test]
    fn conntrack_feed_arity_and_type_gates() {
        let fx = host_fixture(Some(1000));
        // parity lua_check_argc_range(L,"conntrack_feed",1,2)
        let e = fx.lua.load("return conntrack_feed()").exec().unwrap_err();
        assert!(
            e.to_string()
                .contains("conntrack_feed expect from 1 to 2 arguments, got 0")
        );
        let e = fx
            .lua
            .load("return conntrack_feed('x', 1, 2)")
            .exec()
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("conntrack_feed expect from 1 to 2 arguments, got 3")
        );
        // parity :3095-3096: the wrong type RAISES (mlua 0.12 names
        // the integer type "integer")
        let e = fx
            .lua
            .load("return conntrack_feed(123)")
            .exec()
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("invalid packet data type, got integer")
        );
        let e = fx
            .lua
            .load("return conntrack_feed(true)")
            .exec()
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("invalid packet data type, got boolean")
        );
    }

    #[test]
    fn conntrack_feed_disabled_returns_nil_pair() {
        // parity :3071-3072: disabled → (nil, nil) WITHOUT raise
        let fx = host_fixture(Some(1000));
        fx.binding.borrow_mut().disable = true;
        set_bin(&fx.lua, "pkt", &syn_pkt(1111, 443));
        let ok: bool = fx
            .lua
            .load("local a, b = conntrack_feed(pkt) return a == nil and b == nil")
            .eval()
            .unwrap();
        assert!(ok);
        // the pool stays untouched (parity: goto err)
        assert!(fx.binding.borrow().pool.is_empty());
    }

    #[test]
    fn conntrack_feed_syn_string_creates_track() {
        let fx = host_fixture(Some(1000));
        set_bin(&fx.lua, "syn", &syn_pkt(1111, 443));
        // the forward SYN creates on the direct key → outgoing=true
        // (parity :3104-3105 + manual:2543-2545)
        let ok: bool = fx
            .lua
            .load(
                "local track, outgoing = conntrack_feed(syn) \
                 return track ~= nil and outgoing == true",
            )
            .eval()
            .unwrap();
        assert!(ok);
        assert_eq!(fx.binding.borrow().pool.len(), 1);
        // the table shape (parity lua_push_ctrack — the fields the
        // fresh track fills; divergence 5: t_start as float seconds)
        let shape: bool = fx
            .lua
            .load(
                "local track, _ = conntrack_feed(syn) \
                 return track.lua_state ~= nil and track.pos ~= nil \
                        and track.l7proto ~= nil and track.lua_in_cutoff == false \
                        and track.t_start == 1000.0",
            )
            .eval()
            .unwrap();
        assert!(shape);
        // the reverse SYN/ACK (server → client — the addresses swap
        // TOO: the ports alone do NOT produce a swapped key) hits the
        // swapped key → outgoing=false; the SAME record feeds
        // (pool stays 1)
        set_bin(
            &fx.lua,
            "synack",
            &tcp_seg(
                (ADDR_B, ADDR_A),
                443,
                1111,
                5000,
                1001,
                TH_SYN | TH_ACK,
                b"",
            ),
        );
        let ok: bool = fx
            .lua
            .load(
                "local track, outgoing = conntrack_feed(synack) \
                 return track ~= nil and outgoing == false",
            )
            .eval()
            .unwrap();
        assert!(ok);
        assert_eq!(fx.binding.borrow().pool.len(), 1);
    }

    #[test]
    fn conntrack_feed_udp_creates_track() {
        let fx = host_fixture(Some(1000));
        set_bin(
            &fx.lua,
            "udp",
            &udp_pkt_dir(ADDR_A, ADDR_B, 5353, 443, b"q"),
        );
        // the UDP creation rule (parity :293-301 — UDP creates on the
        // forward key)
        let ok: bool = fx
            .lua
            .load(
                "local track, outgoing = conntrack_feed(udp) \
                 return track ~= nil and outgoing == true",
            )
            .eval()
            .unwrap();
        assert!(ok);
        assert_eq!(fx.binding.borrow().pool.len(), 1);
        // the reverse pair (addresses swapped) hits the swapped key
        // → outgoing=false
        set_bin(
            &fx.lua,
            "udp_rev",
            &udp_pkt_dir(ADDR_B, ADDR_A, 443, 5353, b"r"),
        );
        let ok: bool = fx
            .lua
            .load(
                "local track, outgoing = conntrack_feed(udp_rev) \
                 return track ~= nil and outgoing == false",
            )
            .eval()
            .unwrap();
        assert!(ok);
        assert_eq!(fx.binding.borrow().pool.len(), 1);
    }

    #[test]
    fn conntrack_feed_table_reconstruct() {
        let fx = host_fixture(Some(1000));
        set_bin(&fx.lua, "syn", &syn_pkt(1111, 443));
        // the dissect table round-trips through the reconstruct
        // (parity :3086-3090)
        let ok: bool = fx
            .lua
            .load(
                "local d = dissect(syn) \
                 local track, outgoing = conntrack_feed(d) \
                 return track ~= nil and outgoing == true",
            )
            .eval()
            .unwrap();
        assert!(ok);
        // an empty table fails the reconstruct → RAISE (parity :3089)
        let e = fx.lua.load("return conntrack_feed({})").exec().unwrap_err();
        assert!(e.to_string().contains("invalid dissect data"));
    }

    #[test]
    fn conntrack_feed_non_l4_returns_nil_pair() {
        let fx = host_fixture(Some(1000));
        set_bin(&fx.lua, "icmp", &icmp_pkt());
        // ICMP — no creation rule, no existing entry → (nil, nil)
        // (parity :3115-3116)
        let ok: bool = fx
            .lua
            .load("local a, b = conntrack_feed(icmp) return a == nil and b == nil")
            .eval()
            .unwrap();
        assert!(ok);
        assert!(fx.binding.borrow().pool.is_empty());
    }

    #[test]
    fn conntrack_feed_clock_unbound_raises() {
        // the honest error (the timer_clock precedent)
        let fx = host_fixture(None);
        set_bin(&fx.lua, "syn", &syn_pkt(1111, 443));
        let e = fx
            .lua
            .load("return conntrack_feed(syn)")
            .exec()
            .unwrap_err();
        assert!(e.to_string().contains("conntrack clock is not bound"));
    }

    #[test]
    fn conntrack_feed_purge_forgets_registry_tables() {
        // parity :3101 — the host purge runs BEFORE the feed; the
        // report drops the stale `lua_state` registry tables
        // (6д(iii) п.7).
        let fx = host_fixture(Some(0));
        set_bin(&fx.lua, "syn_a", &syn_pkt(1111, 443));
        set_bin(&fx.lua, "syn_b", &syn_pkt(2222, 443));
        // t=0: connection A feeds → the registry table is created
        // (push_ctrack_table resolves lua_state through it)
        let ok: bool = fx
            .lua
            .load("local track, _ = conntrack_feed(syn_a) return track ~= nil")
            .eval()
            .unwrap();
        assert!(ok);
        let key_a = ConnKey::extract(&Dissect::parse(&syn_pkt(1111, 443), false)).unwrap();
        let id_a = fx.binding.borrow().pool.track(&key_a).unwrap().lua_state_id;
        assert!(fx.lua_states.borrow().contains(id_a));
        // t=100: past the purge interval (10s) AND the SYN timeout
        // (60s) — A dies on the feed B's purge pass
        fx.clock.set(100);
        let ok: bool = fx
            .lua
            .load("local track, _ = conntrack_feed(syn_b) return track ~= nil")
            .eval()
            .unwrap();
        assert!(ok);
        // only B survives; A's stale table is forgotten
        assert_eq!(fx.binding.borrow().pool.len(), 1);
        assert!(!fx.lua_states.borrow().contains(id_a));
        let key_b = ConnKey::extract(&Dissect::parse(&syn_pkt(2222, 443), false)).unwrap();
        let id_b = fx.binding.borrow().pool.track(&key_b).unwrap().lua_state_id;
        assert!(fx.lua_states.borrow().contains(id_b));
        assert_eq!(fx.lua_states.borrow().len(), 1);
    }

    #[test]
    fn conntrack_feed_outside_runtime_does_not_adopt() {
        // the unarmed session (no run): the pool mutates, the slot
        // stays empty (the design п.5 gate — `valid`)
        let fx = host_fixture(Some(1000));
        set_bin(&fx.lua, "syn", &syn_pkt(1111, 443));
        let ok: bool = fx
            .lua
            .load("local track, _ = conntrack_feed(syn) return track ~= nil")
            .eval()
            .unwrap();
        assert!(ok);
        assert_eq!(fx.binding.borrow().pool.len(), 1);
        assert!(fx.session.borrow().adopt.is_none());
        assert!(fx.session.borrow().protect.is_empty());
    }

    /// 6д(iii-b): the driver harness with the conntrack family
    /// registered — the run packet is the standard fixture TCP packet
    /// (10.0.0.1:1111 → 10.0.0.2:443); `track: Some(..)` makes the run
    /// keyed (the track inserted under the fixture key), `None` —
    /// trackless. The feed packets ride the globals `FEED0..`.
    fn run_with_conntrack(
        script: &str,
        calls: Vec<LuaDesyncCall>,
        track: Option<Track>,
        feed_pkts: &[Vec<u8>],
    ) -> (u8, ConntrackHandle, Rc<RefCell<DesyncSession>>, Lua) {
        let binding = driver_binding(None, None);
        let clock: crate::conntrack::ConntrackClock = Rc::new(|| 1000);
        binding.borrow_mut().clock = Some(clock);
        let lua = Lua::new();
        let session = Rc::new(RefCell::new(DesyncSession::new()));
        let lua_states = Rc::new(RefCell::new(LuaStateRegistry::default()));
        register_desync_functions(
            &lua,
            session.clone(),
            Arc::new(crate::lua_runtime::NoopDlogSink),
            false,
        )
        .expect("register");
        register_conntrack_functions(&lua, session.clone(), binding.clone(), lua_states.clone())
            .expect("register conntrack");
        lua.load(script).exec().expect("script");
        for (i, pkt) in feed_pkts.iter().enumerate() {
            set_bin(&lua, &format!("FEED{i}"), pkt);
        }
        let dp = DesyncProfile {
            n: 1,
            lua_desync: calls,
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"hello");
        let dis = Dissect::parse(&pkt, false);
        let key = ConnKey::extract(&dis).expect("TCP fixture");
        let has_track = track.is_some();
        if let Some(tr) = track {
            binding.borrow_mut().pool.insert_track_for_test(key, tr);
        }
        let mut ps = mk_ps(&dp, None);
        ps.track_key = has_track.then_some(key);
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let mut backend = LuaDesyncBackend::new(&lua, session.clone(), lua_states);
        let v = lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"hello",
            &binding,
        );
        (v, binding, session, lua)
    }

    /// A SECOND run over the SAME runtime handles (the slot-reset
    /// test — parity :986 overwrite). Trackless, the fixture packet.
    fn rerun_with_conntrack(
        lua: &Lua,
        binding: &ConntrackHandle,
        session: &Rc<RefCell<DesyncSession>>,
        script: &str,
        calls: Vec<LuaDesyncCall>,
    ) -> u8 {
        lua.load(script).exec().expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: calls,
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"hello");
        let dis = Dissect::parse(&pkt, false);
        let ps = mk_ps(&dp, None); // trackless
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
            applied: false,
            server: false,
            ifin: None,
            ifout: None,
            replay_piece: 0,
            replay_piece_count: 0,
            reasm_offset: 0,
            mod_buf: &mut buf,
            mod_len: 0,
        };
        let lua_states = Rc::new(RefCell::new(LuaStateRegistry::default()));
        let mut backend = LuaDesyncBackend::new(lua, session.clone(), lua_states);
        lua_desync_run(
            &mut backend,
            DesyncRun::from_ps(&ps),
            &dis,
            true,
            &mut handles,
            b"hello",
            binding,
        )
    }

    #[test]
    fn adoption_trackless_run_rebinds_run_track() {
        // the PRIMARY deobfuscation scenario (manual.md:2537-2551):
        // the run is trackless; the technique feeds the packet and
        // queues a cutoff — the drain rebinds the run slot BEFORE the
        // cutoff application (design п.5), so the writes land on the
        // adopted track (parity desync.c:1133-1142).
        let feed = syn_pkt(2222, 8443);
        let feed_key = ConnKey::extract(&Dissect::parse(&feed, false)).unwrap();
        let (v, binding, session, _lua) = run_with_conntrack(
            r#"
            function a(ctx, desync)
                local track, outgoing = conntrack_feed(FEED0)
                if not track then error("feed failed") end
                lua_cutoff(ctx)
                return 0
            end
            "#,
            vec![technique("a", &[])],
            None,
            &[feed],
        );
        assert_eq!(v, VERDICT_PASS);
        // the adopted track exists with the cutoff writes landed on
        // it (lua_cutoff default — BOTH directions)
        let guard = binding.borrow();
        let tr = guard.pool.track(&feed_key).expect("adopted track");
        assert!(tr.b_lua_in_cutoff);
        assert!(tr.b_lua_out_cutoff);
        // the fixture key was never created (the run stayed trackless
        // until the adoption)
        assert!(guard.pool.track(&fixture_key()).is_none());
        assert_eq!(guard.pool.len(), 1);
        drop(guard);
        // the slot drained (parity :1133 — the read consumes it)
        assert!(session.borrow().adopt.is_none());
    }

    #[test]
    fn adoption_with_track_does_not_adopt() {
        // parity :3108 gate `!ctx->ctrack` — the run HAS a track: the
        // host feed mutates the pool but does NOT adopt; the cutoff
        // writes stay on the run track.
        let feed = syn_pkt(2222, 8443);
        let feed_key = ConnKey::extract(&Dissect::parse(&feed, false)).unwrap();
        let (v, binding, session, _lua) = run_with_conntrack(
            r#"
            function a(ctx, desync)
                local track, outgoing = conntrack_feed(FEED0)
                if not track then error("feed failed") end
                lua_cutoff(ctx)
                return 0
            end
            "#,
            vec![technique("a", &[])],
            Some(track_tcp()),
            &[feed],
        );
        assert_eq!(v, VERDICT_PASS);
        let guard = binding.borrow();
        // the cutoff landed on the RUN track (the fixture key)
        let tr = guard.pool.track(&fixture_key()).expect("run track");
        assert!(tr.b_lua_in_cutoff);
        assert!(tr.b_lua_out_cutoff);
        // the fed track exists (the pool mutated) but was NOT adopted
        // — no cutoff writes on it
        let fed = guard.pool.track(&feed_key).expect("fed track");
        assert!(!fed.b_lua_in_cutoff);
        assert!(!fed.b_lua_out_cutoff);
        drop(guard);
        assert!(session.borrow().adopt.is_none());
    }

    #[test]
    fn adoption_second_feed_does_not_replace() {
        // parity :3108 — the FIRST adoption sticks: the second feed
        // mutates the pool but the slot stays; the drain takes the
        // first track.
        let feed0 = syn_pkt(2222, 8443);
        let feed1 = syn_pkt(3333, 9443);
        let key0 = ConnKey::extract(&Dissect::parse(&feed0, false)).unwrap();
        let key1 = ConnKey::extract(&Dissect::parse(&feed1, false)).unwrap();
        let (v, binding, session, _lua) = run_with_conntrack(
            r#"
            function a(ctx, desync)
                local t0 = conntrack_feed(FEED0)
                local t1 = conntrack_feed(FEED1)
                if not t0 or not t1 then error("feed failed") end
                lua_cutoff(ctx)
                return 0
            end
            "#,
            vec![technique("a", &[])],
            None,
            &[feed0, feed1],
        );
        assert_eq!(v, VERDICT_PASS);
        let guard = binding.borrow();
        // both feeds created their records
        assert_eq!(guard.pool.len(), 2);
        // the cutoff landed on the FIRST (adopted) track only
        let tr0 = guard.pool.track(&key0).unwrap();
        assert!(tr0.b_lua_in_cutoff);
        let tr1 = guard.pool.track(&key1).unwrap();
        assert!(!tr1.b_lua_in_cutoff);
        drop(guard);
        assert!(session.borrow().adopt.is_none());
    }

    #[test]
    fn adoption_slot_resets_at_next_run() {
        // parity :986 — the run entry OVERWRITES the slot: a stale
        // adoption (previous-run residue) never leaks into the next
        // one; the protect list resets with it.
        let feed = syn_pkt(2222, 8443);
        let (v, binding, session, lua) = run_with_conntrack(
            r#"
            function a(ctx, desync)
                local track, _ = conntrack_feed(FEED0)
                if not track then error("feed failed") end
                return 0
            end
            "#,
            vec![technique("a", &[])],
            None,
            &[feed],
        );
        assert_eq!(v, VERDICT_PASS);
        assert_eq!(binding.borrow().pool.len(), 1);
        // inject a STALE adoption + protect residue
        session.borrow_mut().adopt = Some(AdoptedTrack {
            key: fixture_key(),
            incoming: true,
        });
        session.borrow_mut().protect = vec![999_999];
        // the second run (trackless, the technique feeds NOTHING):
        // the arming (prepare_args) resets the slot + the protect
        let v2 = rerun_with_conntrack(
            &lua,
            &binding,
            &session,
            r#"
            function a(ctx, desync)
                return 0
            end
            "#,
            vec![technique("a", &[])],
        );
        assert_eq!(v2, VERDICT_PASS);
        assert!(session.borrow().adopt.is_none());
        assert!(session.borrow().protect.is_empty());
    }
}
