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
//! 3. **The `dis` table carries the scalar fields only** (6б): the
//!    ip/ip6/tcp/udp/icmp header sections land with 6в (the dissect
//!    family). Absent keys read as nil — the same observable value the
//!    reference pushes for a NULL section.
//! 4. **`reconstruct_modifying` is an interim stub** (returns `None` →
//!    the driver PASSes): `lua_reconstruct_dissect` lands with 6в.
//! 5. **`t_start`/`dt` precision**: the reference keeps timespec
//!    nanoseconds; the Aeris track model carries boot seconds (u64) —
//!    the float seconds pushed to Lua have integer precision.
//! 6. **The DLOG family is dropped** (4c decision 4) — errors are
//!    typed [`DpiError`]s instead; the driver maps any call error to
//!    PASS (desync.c:1197-1201).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use mlua::{
    Error as LuaError, Function, Lua, MultiValue, Result as LuaResult, Table, UserData, Value,
    Variadic,
};

use crate::conntrack::{Position, Positions, Track};
use crate::desync::{
    CutoffRequest, DesyncArgs, DesyncBackend, VERDICT_MASK_VALID_LUA, VERDICT_PASS, desync_instance,
};
use crate::dissect::{Dissect, IpAddrView};
use crate::error::DpiError;
use crate::l7::L7PAYLOAD_NAMES;
use crate::lua::{LuaCallParam, LuaDesyncCall};
use crate::ranges::{PacketRange, PosMode};

/// IPPROTO_TCP (parity nfqws constant; the conntrack module keeps its
/// own private copy — the value is the IANA protocol number).
const IPPROTO_TCP: u8 = 6;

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

/// Parity `lua_push_dissect` (lua.c:1662-1685) — the SCALAR fields
/// only (divergence 3: the header sections land with 6в). A NULL
/// dissect pushes nil in the reference; the call site always passes a
/// dissect (:1713).
fn push_dis_table(lua: &Lua, dis: &Dissect<'_>) -> LuaResult<Table> {
    let t = lua.create_table()?;
    t.raw_set("l4proto", dis.proto())?;
    t.raw_set("transport_len", dis.transport_len())?;
    t.raw_set("l3_len", dis.l3_len())?;
    t.raw_set("l4_len", dis.l4_len())?;
    t.raw_set("payload", lua.create_string(dis.payload())?)?;
    if dis.is_frag() {
        // parity :1674: frag_off only for fragments
        t.raw_set("frag_off", dis.frag_off())?;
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
pub fn register_desync_functions(lua: &Lua, session: Rc<RefCell<DesyncSession>>) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- instance_cutoff (parity lua.c:898-951) ------------------------
    {
        let session = session.clone();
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
        reg(
            "lua_cutoff",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("lua_cutoff", args.len(), 1, 2)?;
                ctx_check(&session, args.first().unwrap_or(&Value::Nil))?;
                let (b_in, b_out) = direction_args(&args, 1)?;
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
        // parity :1063: decrypt_data — the TCP surface passes
        // NULL/0 (:1713) → nil (lua.c:1198-1201)
        d.raw_set("decrypt_data", Value::Nil).expect("decrypt_data");

        // parity :1065-1074: tcp_mss (the dis->tcp gate — Aeris: the
        // L4 protocol number; the exact section presence lands with
        // 6в)
        if args.dis.proto() == IPPROTO_TCP {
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

    fn reconstruct_modifying(&mut self, mod_buf: &mut [u8], preserve_next: bool) -> Option<usize> {
        // Divergence 4 (interim): lua_reconstruct_dissect lands with
        // 6в — until then a VERDICT_MODIFY run passes the packet
        // unmodified (the driver maps None → PASS, desync.c:1179-1184).
        let _ = (mod_buf, preserve_next);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::{DesyncHandles, PlayState, VERDICT_DROP, VERDICT_MODIFY, lua_desync_run};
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
        let lua = Lua::new();
        let session = Rc::new(RefCell::new(DesyncSession::new()));
        let lua_states = Rc::new(RefCell::new(LuaStateRegistry::default()));
        register_desync_functions(&lua, session.clone()).expect("register");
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

    fn mk_ps<'a>(dp: &'a DesyncProfile, track: Option<&'a mut Track>) -> PlayState<'a> {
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
        }
    }

    fn run_with_script(
        script: &str,
        calls: Vec<LuaDesyncCall>,
        track: Option<&mut Track>,
    ) -> (
        u8,
        Lua,
        Rc<RefCell<DesyncSession>>,
        Rc<RefCell<LuaStateRegistry>>,
    ) {
        let fx = fixture();
        fx.lua.load(script).exec().expect("script");
        let dp = DesyncProfile {
            n: 1,
            lua_desync: calls,
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"hello");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(&dp, track);
        let mut buf = [0u8; 64];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"hello");
        (v, fx.lua, fx.session, fx.lua_states)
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
        let mut track = track_tcp();
        let (v, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                instance_cutoff(ctx)
                return 0
            end
            "#,
            vec![technique("a", &[])],
            Some(&mut track),
        );
        assert_eq!(v, VERDICT_PASS);
        // instance name: desync_instance("a", dp_n=1, func_n=1)
        assert!(track.lua_instance_cutoff.get("a_1_1", 1, true)); // in
        assert!(track.lua_instance_cutoff.get("a_1_1", 1, false)); // out
    }

    #[test]
    fn instance_cutoff_direction_argument() {
        // parity lua.c:916-923: b_out=false argument → IN only.
        let mut track = track_tcp();
        run_with_script(
            r#"
            function a(ctx, desync)
                instance_cutoff(ctx, false)
            end
            "#,
            vec![technique("a", &[])],
            Some(&mut track),
        );
        assert!(track.lua_instance_cutoff.get("a_1_1", 1, true)); // in
        assert!(!track.lua_instance_cutoff.get("a_1_1", 1, false)); // out NOT set
    }

    #[test]
    fn instance_cutoff_is_per_instance() {
        // parity desync.c:1083: the cutoff flag keys on the INSTANCE
        // name — technique 1 cutting ITS instance does not skip
        // technique 2 (a different instance still runs).
        let mut track = track_tcp();
        let (v, lua, _s, _r) = run_with_script(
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
            Some(&mut track),
        );
        assert_eq!(v, VERDICT_PASS);
        let calls: Vec<String> = lua.globals().get("calls").unwrap();
        assert_eq!(calls, vec!["a".to_string(), "b".to_string()]);
        // a_1_1 cut in both directions; b_1_2 untouched
        assert!(track.lua_instance_cutoff.get("a_1_1", 1, true));
        assert!(track.lua_instance_cutoff.get("a_1_1", 1, false));
        assert!(!track.lua_instance_cutoff.get("b_1_2", 1, true));
    }

    #[test]
    fn lua_cutoff_sets_direction_flags() {
        // parity lua.c:1005-1006: one-way direction flags.
        let mut track = track_tcp();
        run_with_script(
            r#"
            function a(ctx, desync)
                lua_cutoff(ctx, false)
            end
            "#,
            vec![technique("a", &[])],
            Some(&mut track),
        );
        // b_out=false argument → b_in=true only
        assert!(track.b_lua_in_cutoff);
        assert!(!track.b_lua_out_cutoff);
    }

    #[test]
    fn lua_cutoff_without_track_is_dropped() {
        // parity lua.c:1001/:1008-1009: no conntrack → no-op.
        let (v, _lua, _s, _r) = run_with_script(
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"hi");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
            &mut ps,
            &dis,
            true,
            &mut handles,
            b"payload-bytes",
        );
        // parity lua_pushlstring: the bytes arrive as a Lua string
        let got: mlua::LuaString = fx.lua.globals().get("got").unwrap();
        assert_eq!(got.as_bytes(), pkt.as_slice());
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
            let mut ps = mk_ps(&dp, None);
            let mut buf = [0u8; 32];
            let mut handles = DesyncHandles {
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
            let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
            let mut ps = mk_ps(&dp, None);
            let mut buf = [0u8; 32];
            let mut handles = DesyncHandles {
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
            let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"12345");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
        let got: String = fx.lua.globals().get("got").unwrap();
        assert_eq!(got, "");
    }

    #[test]
    fn blob_unavailable_fails_the_call() {
        // parity :1108-1113: an unresolvable %blob → the call errors
        // → the driver PASSes (the packet unmodified).
        let mut track = track_tcp();
        let (v, _lua, _s, _r) = run_with_script(
            r#"
            function a(ctx, desync)
                return 2
            end
            "#,
            vec![technique("a", &[("x", Some("%nosuchblob"))])],
            Some(&mut track),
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, Some(&mut track));
        ps.tpos = Some(tpos);
        ps.fwmark = 0xFF;
        ps.sdport = 443;
        ps.sdip = Some(IpAddrView::V4([9, 9, 9, 9]));
        ps.l7payload = L7Payload::TlsClientHello;
        ps.l7proto = L7Proto::Tls;
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, false, &mut handles, b"RD");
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
        let mut ps = mk_ps(&dp, Some(&mut track));
        ps.tpos = Some(tpos);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, Some(&mut track));
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, false, &mut handles, b"");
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
        let mut track = track_tcp();
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(&dp, Some(&mut track));
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, false, &mut handles, b"");
        let got: bool = fx.lua.globals().get("direct_is_server").unwrap();
        assert!(got);
    }

    #[test]
    fn lua_state_persists_across_runs_same_track() {
        // divergence 2: the registry keeps the per-track table — the
        // wssize-retry pattern (cross-packet state).
        let mut track = track_tcp();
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
        let mut ps = mk_ps(&dp, Some(&mut track));
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
        let c1: i64 = fx.lua.globals().get("last_count").unwrap();
        assert_eq!(c1, 1);
        // run 2 — SAME track (same lua_state_id), NEW runtime: the
        // registry is per-runtime, so simulate persistence within one
        // runtime: re-run with a fresh backend on the same state.
        let mut ps2 = mk_ps(&dp, Some(&mut track));
        let mut backend2 = mk_backend(&fx);
        lua_desync_run(&mut backend2, &mut ps2, &dis, true, &mut handles, b"");
        let c2: i64 = fx.lua.globals().get("last_count").unwrap();
        assert_eq!(c2, 2); // the table persisted
        // a DIFFERENT track gets a different table
        let mut track2 = track_tcp();
        let mut ps3 = mk_ps(&dp, Some(&mut track2));
        let mut backend3 = mk_backend(&fx);
        lua_desync_run(&mut backend3, &mut ps3, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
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
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
        let seen: Vec<String> = fx.lua.globals().get("seen").unwrap();
        assert_eq!(seen, vec!["a_2_1".to_string(), "b_2_2".to_string()]);
    }

    #[test]
    fn reconstruct_stub_passes_modify() {
        // divergence 4 (interim): MODIFY + the stub reconstruct → the
        // driver PASSes until 6в.
        let fx = fixture();
        fx.lua
            .load("function a(ctx, desync) return 1 end")
            .exec()
            .unwrap();
        let dp = DesyncProfile {
            n: 1,
            lua_desync: vec![technique("a", &[])],
            ..Default::default()
        };
        let pkt = tcp_pkt(1000, b"");
        let dis = Dissect::parse(&pkt, false);
        let mut ps = mk_ps(&dp, None);
        let mut buf = [0u8; 32];
        let mut handles = DesyncHandles {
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
        let v = lua_desync_run(&mut backend, &mut ps, &dis, true, &mut handles, b"");
        assert_eq!(v, VERDICT_PASS);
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
}
