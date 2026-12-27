//! Timer pool — parity `timer.c` + the `lua.c:3888-4015` host family
//! (zapret2 @ `b2be05b5b98`). 10e-единца 6д(i).
//!
//! Clean room (D-26/D-40): an independent transcription of the timer
//! semantics — the named pool, millisecond periods, one-shot timers,
//! the fire scheduling with the bulk-activation protection and the
//! Lua host surface (`timer_set`/`timer_del`/`timer_info`/
//! `timer_enum`). The reference splits the engine (`timer.c`, a uthash
//! pool) from the host functions (`lua.c`); Aeris keeps both here —
//! the family is small and the engine has no other consumer.
//!
//! Parity notes:
//!
//! 1. **Clock injection.** The reference reads `boottime_ms()`
//!    directly (`TimerPoolAdd` timer.c:49, `TimerPoolRun` :98); Aeris
//!    takes `now_ms`/`bt_ms` as parameters on `add`/`run` — the same
//!    discipline as the conntrack divergence 1 (determinism for
//!    tests). The host `timer_set` reads the injected [`TimerClock`]
//!    holder; unbound → the honest "timer clock is not bound" error
//!    (an intermediate state: timer-using scripts only run after the
//!    engine wiring — the same discipline as the `raw_sink` holder).
//! 2. **RAII handles instead of `luaL_ref`/`luaL_unref`.** The
//!    reference stores registry refs (`func_ref`/`lua_ref`) and unrefs
//!    them at `TimerPoolDestroyItem` (timer.c:19-24); Aeris holds
//!    `mlua::Function`/`Value` handles — dropped on removal (the pool
//!    lives and dies with the runtime: equal lifetime).
//! 3. **Absent data fires as `nil`.** The reference leaves
//!    `lua_ref = LUA_NOREF` without the 5th argument and the fire-time
//!    `lua_rawgeti(LUA_NOREF)` pushes nil (registry refs are positive
//!    keys; -2 never exists); an explicit nil becomes `LUA_REFNIL` —
//!    also nil. Aeris normalizes both to `None` → the callback
//!    receives [`Value::Nil`].
//! 4. **Unspecified order.** uthash iteration vs `HashMap` — the
//!    `timer_enum` listing order AND the fire order within one Run
//!    pass are unspecified on both sides; scripts must not depend on
//!    either.
//! 5. **Counters are u64.** The reference `n`/`fires` are `unsigned
//!    int` (timer.c:16/:50-51/:60 — wrapping at 2^32); Aeris uses
//!    u64 — the `n` comparison (recreation detection within one Run
//!    pass) is unaffected, `fires` is observable only through
//!    `timer_info`.
//! 6. **`next_due` sentinel.** The reference returns
//!    `0x7FFFFFFFFFFFFFFF` for an empty pool (timer.c:76); Aeris
//!    returns `u64::MAX` — unobservable (callers gate on pool
//!    non-emptiness: parity `while(params.timers)` nfqws.c:254). The
//!    reference `TimerPoolNext` also resets `timers_dirty` (:72) —
//!    loop bookkeeping; Aeris keeps [`TimerPool::next_due`] pure and
//!    exposes the dirty accessors (the engine loop owns the parity
//!    nfqws.c:556/:604-605 logic).
//! 7. **DLOG lines dropped** (4c decision 4): the "created/replaced/
//!    deleted because of error/oneshot" messages are logging only; a
//!    timer callback error surfaces as the deletion itself (parity —
//!    the reference logs and deletes).
//! 8. **No OOM surface** (D-36): the reference "could not create
//!    timer" (lua.c:3934-3938) and the strdup failure branch
//!    (timer.c:145-158) are allocation failures only — dropped.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use mlua::{Error as LuaError, Function, Lua, Result as LuaResult, Value, Variadic};

/// The boot-time clock source, milliseconds — parity `boottime_ms()`
/// (timer.c:49/:98). Injected (divergence 1): the engine wiring lands
/// the real source, tests a fake.
pub type TimerClock = Rc<dyn Fn() -> u64>;

/// The shared clock holder — `None` until the engine injects the
/// source (divergence 1: `timer_set` raises the honest error).
pub type ClockHolder = Rc<RefCell<Option<TimerClock>>>;

/// The shared pool holder — the runtime owns it, the registered host
/// closures and the engine loop hold clones (the `raw_sink` pattern,
/// journal «6г(ii): ДИЗАЙН-РЕШЕНИЯ» п.1).
pub type TimerHolder = Rc<RefCell<TimerPool>>;

/// One timer entry — parity `timer_pool` (timer.h; the checkout lacks
/// the header — the fields are reconstructed from the timer.c uses).
pub struct TimerEntry {
    /// Period, milliseconds (parity `period`; ≥ 10 — the host gate).
    pub period_ms: u64,
    /// Parity `oneshot`: deleted after the first fire (:122-123).
    pub oneshot: bool,
    /// The next fire moment, boot milliseconds (parity `bt_next`;
    /// `Add` sets `now_ms + period`, :49).
    pub bt_next_ms: u64,
    /// The creation sequence number (parity `n` — :50, the global
    /// `timer_n`): a callback recreation under the same name gets a
    /// NEW `n`, which is how Run detects it (:117-118).
    pub n: u64,
    /// Fire counter (parity `fires` — :60; incremented BEFORE the
    /// pcall, observable through `timer_info`).
    pub fires: u64,
    /// The callback handle (parity `func_ref`).
    pub func: Function,
    /// The optional data handle (parity `lua_ref`; divergence 3).
    pub data: Option<Value>,
}

/// Manual Debug: the mlua handles (`func`/`data`) do not implement
/// it; the observable entry state is the scheduling metadata.
impl std::fmt::Debug for TimerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimerEntry")
            .field("period_ms", &self.period_ms)
            .field("oneshot", &self.oneshot)
            .field("bt_next_ms", &self.bt_next_ms)
            .field("n", &self.n)
            .field("fires", &self.fires)
            .finish_non_exhaustive()
    }
}

/// The timer pool — parity `params.timers` (timer.c engine). The
/// `dirty` flag is parity `timers_dirty` (params.h:225): set by the
/// host functions (lua.c:3927/:3939/:3964), consumed by [`run`].
#[derive(Debug, Default)]
pub struct TimerPool {
    entries: HashMap<Vec<u8>, TimerEntry>,
    dirty: bool,
    /// Parity the process-global `timer_n` (timer.c:16) — starts at
    /// 0, the first entry gets `n = 1` (`++timer_n`, :50).
    next_n: u64,
}

impl TimerPool {
    /// An empty pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parity `TimerPoolAdd` (timer.c:42-53): a fresh entry with
    /// `bt_next = now_ms + period` (the C wrapping add — divergence
    /// 1 takes `now_ms` as a parameter). Infallible (divergence 8).
    pub fn add(
        &mut self,
        name: Vec<u8>,
        period_ms: u64,
        oneshot: bool,
        now_ms: u64,
        func: Function,
        data: Option<Value>,
    ) {
        self.next_n += 1;
        self.entries.insert(
            name,
            TimerEntry {
                period_ms,
                oneshot,
                bt_next_ms: now_ms.wrapping_add(period_ms),
                n: self.next_n,
                fires: 0,
                func,
                data,
            },
        );
    }

    /// Parity `TimerPoolSearch` (timer.c:36-41).
    pub fn get(&self, name: &[u8]) -> Option<&TimerEntry> {
        self.entries.get(name)
    }

    /// Parity `TimerPoolDel` (timer.c:25-30): the removal drops the
    /// handles (divergence 2 — the RAII equivalent of the two
    /// `luaL_unref`s). Returns whether the entry existed. The caller
    /// sets `dirty` (parity: the host functions set `timers_dirty`,
    /// the engine does not).
    pub fn del(&mut self, name: &[u8]) -> bool {
        self.entries.remove(name).is_some()
    }

    /// Parity `TimerPoolNext` (timer.c:70-83): the nearest deadline;
    /// `u64::MAX` for an empty pool (divergence 6). Pure — the
    /// reference's `*dirty = false` side effect (:72) is loop
    /// bookkeeping the engine loop owns.
    pub fn next_due(&self) -> u64 {
        self.entries
            .values()
            .map(|e| e.bt_next_ms)
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Number of entries (diagnostics — parity the DLOG lines).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the pool is empty (parity `while(params.timers)`).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parity `timers_dirty` read (params.h:225).
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Set the dirty flag (parity lua.c:3927/:3939/:3964 — the host
    /// mutation sites).
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Clear the dirty flag (parity timer.c:101/:72 — the pass-start
    /// and Next resets).
    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }
}

/// One due entry snapshot for a Run pass (parity the `strdup`'d name
/// and the remembered `n`, timer.c:106-108 — owned data keeps the
/// re-entrancy discipline: [`run`] never holds a pool borrow across a
/// callback, so a callback may call `timer_set`/`timer_del`).
struct DueItem {
    name: Vec<u8>,
    n: u64,
    oneshot: bool,
    func: Function,
    data: Option<Value>,
}

/// Parity `TimerPoolRun` (timer.c:84-164): fire every due timer at
/// `bt_ms` (divergence 1 — the reference reads `boottime_ms()` when
/// `bt == 0`, :98; the caller supplies the moment). Returns the next
/// deadline (`0` when the pool emptied — parity :162).
///
/// The parity control flow:
/// - each pass starts with a cleared dirty flag and an empty-pool
///   short-circuit (:86-89/:101);
/// - a failed callback marks the entry for deletion (:111-112);
/// - a dirty pass re-searches the entry by name and compares `n` —
///   deleted or recreated → the snapshot is skipped (:114-119);
/// - a surviving entry: error or oneshot → delete (:122-129), else
///   reschedule `bt_next = bt + period` FROM THE CURRENT `bt` — the
///   bulk-activation protection after a freeze (:133-137);
/// - any dirty callback restarts the whole pass (:142-143 — parity
///   `goto again`; the hash may have been mutated under the iterator).
///
/// `fires` increments BEFORE the pcall on both sides (parity :60) —
/// a callback reading its own `timer_info(name).fires` sees the
/// current fire counted (safe: a dirty flag restarts the pass after
/// every mutated item, so the pool cannot have changed since the
/// snapshot).
pub fn run(lua: &Lua, timers: &TimerHolder, bt_ms: u64) -> u64 {
    loop {
        // parity :101 (the pass-start reset) + :86-89 (the empty
        // short-circuit; a restart into an empty pool lands here too
        // — parity :162 on the next iteration).
        let empty = {
            let mut pool = timers.borrow_mut();
            pool.dirty = false;
            pool.is_empty()
        };
        if empty {
            return 0;
        }
        // the due snapshot (parity :104-108: the due filter + the
        // owned name/n; the handles clone out of the borrow)
        let due: Vec<DueItem> = {
            let pool = timers.borrow();
            pool.entries
                .iter()
                .filter(|(_, e)| bt_ms >= e.bt_next_ms)
                .map(|(name, e)| DueItem {
                    name: name.clone(),
                    n: e.n,
                    oneshot: e.oneshot,
                    func: e.func.clone(),
                    data: e.data.clone(),
                })
                .collect()
        };
        let mut restart = false;
        for item in due {
            // parity TimerPoolRunTimer (:55-69): func(name, data),
            // pcall 2 args / 0 results. The error is logged and the
            // entry marked for deletion (divergence 7 — the DLOG is
            // dropped).
            //
            // parity :60: fires++ BEFORE the pcall — a callback
            // reading its own `timer_info(name).fires` sees the
            // current fire counted. Safe to do before the call: a
            // dirty flag restarts the pass after EVERY mutated item
            // (:142-143), so the pool cannot have changed between
            // the snapshot and this increment.
            {
                let mut pool = timers.borrow_mut();
                if let Some(e) = pool.entries.get_mut(&item.name) {
                    e.fires += 1;
                }
            }
            let name_str = lua
                .create_string(&item.name)
                .expect("timer name to a Lua string");
            let failed = item
                .func
                .call::<()>((
                    Value::String(name_str),
                    item.data.clone().unwrap_or(Value::Nil),
                ))
                .is_err();
            // parity :114-137: the post-callback state machine
            {
                let mut pool = timers.borrow_mut();
                // parity :114-119: the re-search happens ONLY when
                // the callback set dirty — then the name+n pair is
                // the identity (n is never reused, divergence 5):
                // deleted or recreated under the same name → the
                // snapshot is invalid. In a !dirty pass nothing
                // mutated the entry (every host mutation sets
                // dirty), so the snapshot is valid as is.
                let valid = if pool.dirty {
                    pool.entries.get(&item.name).is_some_and(|e| e.n == item.n)
                } else {
                    true
                };
                if valid {
                    if failed || item.oneshot {
                        // parity :122-129: delete (the handles drop —
                        // divergence 2)
                        pool.entries.remove(&item.name);
                    } else if let Some(e) = pool.entries.get_mut(&item.name) {
                        // parity :136: reschedule from the CURRENT bt
                        e.bt_next_ms = bt_ms.wrapping_add(e.period_ms);
                    }
                }
            }
            // parity :142-143: a callback mutated the pool → restart
            if timers.borrow().dirty {
                restart = true;
                break;
            }
        }
        if !restart {
            // parity :160-163: the minimum deadline of the survivors
            // (0 when the pool emptied mid-pass)
            return timers
                .borrow()
                .entries
                .values()
                .map(|e| e.bt_next_ms)
                .min()
                .unwrap_or(0);
        }
    }
}

// ---------------------------------------------------------------------------
// the host family (parity lua.c:3888-4015)
// ---------------------------------------------------------------------------

/// Parity `luaL_checkinteger` (lua.c:3898): numbers pass (floats
/// truncate — the Aeris convention shared with `lua_tonumber_checked`),
/// everything else raises the documented type-error text.
fn require_integer_arg(args: &Variadic<Value>, idx: usize) -> LuaResult<i64> {
    match args.get(idx) {
        Some(Value::Integer(i)) => Ok(*i),
        Some(Value::Number(n)) => Ok(*n as i64),
        Some(other) => Err(LuaError::RuntimeError(format!(
            "integer expected, got {}",
            other.type_name()
        ))),
        None => Err(LuaError::RuntimeError(
            "integer expected, got nothing".to_string(),
        )),
    }
}

/// Parity `lua_toboolean` (lua.c:3901): nil/false → false, everything
/// else → true (the same semantics as the desync_lua flag reader).
fn lua_toboolean(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Nil) => false,
        Some(Value::Boolean(b)) => *b,
        Some(_) => true,
    }
}

/// Register the 6д(i) timer family (replacing the four 10c stubs):
/// `timer_set`/`timer_del`/`timer_info`/`timer_enum` over the pool
/// holder + the clock holder (parity `params.timers` +
/// `boottime_ms()`).
pub fn register_timer_functions(
    lua: &Lua,
    timers: TimerHolder,
    clock: ClockHolder,
) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- timer_set (parity lua.c:3888-3950) --------------------------------
    {
        let timers = timers.clone();
        let clock = clock.clone();
        // the globals handle is cloned out: `reg` keeps borrowing the
        // original while the move closure owns the clone
        let globals = globals.clone();
        reg(
            "timer_set",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc_range("timer_set", args.len(), 3, 5)?;
                // parity :3897: luaL_checkstring (numbers coerce —
                // divergence: the name keys are BYTES, the pool is
                // keyed by Vec<u8>)
                let name = crate::lua_runtime::as_coerced_bytes(&args[0])?;
                // parity :3898-3899: luaL_checkinteger + the >= 10 ms
                // gate (a negative period fails here, before the u64
                // cast)
                let period = require_integer_arg(&args, 2)?;
                if period < 10 {
                    return Err(LuaError::RuntimeError(
                        "invalid timer period. must be >=10 ms".to_string(),
                    ));
                }
                // parity :3901: argc>=4 && lua_toboolean
                let oneshot = args.len() >= 4 && lua_toboolean(args.get(3));
                // parity :3903-3920: the function resolution — a
                // string names a global, a function passes through
                let func = match &args[1] {
                    Value::String(s) => {
                        let key = lua.create_string(s.as_bytes())?;
                        match globals.raw_get::<Value>(Value::String(key))? {
                            Value::Function(f) => f,
                            _ => {
                                return Err(LuaError::RuntimeError(format!(
                                    "timer function '{}' does not exist",
                                    String::from_utf8_lossy(&s.as_bytes())
                                )));
                            }
                        }
                    }
                    Value::Function(f) => f.clone(),
                    // parity :3919: the bare message (no type suffix)
                    _ => {
                        return Err(LuaError::RuntimeError(
                            "invalid timer function type".to_string(),
                        ));
                    }
                };
                // divergence 3: an explicit nil data normalizes to
                // None (LUA_REFNIL and LUA_NOREF both fire as nil)
                let data = match args.get(4) {
                    None | Some(Value::Nil) => None,
                    Some(v) => Some(v.clone()),
                };
                // parity :3923-3939: the replace-or-create + the add.
                // The clock read lands HERE (parity TimerPoolAdd's
                // boottime_ms(), timer.c:49) — after the script-level
                // errors, before the mutation.
                let now_ms = clock.borrow().as_ref().map(|c| c()).ok_or_else(|| {
                    LuaError::RuntimeError("timer clock is not bound".to_string())
                })?;
                let mut pool = timers.borrow_mut();
                pool.del(&name); // parity :3926 (the "replaced" action — DLOG dropped)
                pool.add(name, period as u64, oneshot, now_ms, func, data);
                pool.mark_dirty(); // parity :3927/:3939
                // parity :3949: LUA_STACK_GUARD_RETURN(L, 0)
                Ok(())
            })?,
        );
    }

    // -- timer_del (parity lua.c:3951-3970) ---------------------------------
    {
        let timers = timers.clone();
        reg(
            "timer_del",
            lua.create_function(move |_lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("timer_del", args.len(), 1)?;
                let name = crate::lua_runtime::as_coerced_bytes(&args[0])?;
                let mut pool = timers.borrow_mut();
                let found = pool.del(&name);
                if found {
                    // parity :3964: the dirty flag ONLY on a deletion
                    // (the not-found path just logs, :3967)
                    pool.mark_dirty();
                }
                // parity :3968: lua_pushboolean(!!timer)
                Ok(Value::Boolean(found))
            })?,
        );
    }

    // -- timer_info (parity lua.c:3971-4000) --------------------------------
    {
        let timers = timers.clone();
        reg(
            "timer_info",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("timer_info", args.len(), 1)?;
                let name = crate::lua_runtime::as_coerced_bytes(&args[0])?;
                let pool = timers.borrow();
                // parity :3993-3997: the table or nil
                let Some(e) = pool.get(&name) else {
                    return Ok(Value::Nil);
                };
                // parity lua_push_timer_info (:3971-3984)
                let t = lua.create_table()?;
                // parity :3974: the name (always present — `str` is
                // non-NULL for a pool entry)
                t.raw_set("name", lua.create_string(&name)?)?;
                // parity :3975-3980: the func (always set at
                // timer_set — the guard shape is kept)
                t.raw_set("func", e.func.clone())?;
                t.raw_set("period", e.period_ms)?; // parity :3981 (lint)
                t.raw_set("oneshot", e.oneshot)?; // parity :3982
                t.raw_set("fires", e.fires)?; // parity :3983 (lint)
                Ok(Value::Table(t))
            })?,
        );
    }

    // -- timer_enum (parity lua.c:4001-4015) --------------------------------
    {
        let timers = timers.clone();
        reg(
            "timer_enum",
            lua.create_function(move |lua, args: Variadic<Value>| {
                crate::lua_runtime::check_argc("timer_enum", args.len(), 0)?;
                let pool = timers.borrow();
                // parity :4008-4012: the array keys 1..n (the order
                // unspecified — divergence 4)
                let t = lua.create_table()?;
                for (i, name) in pool.entries.keys().enumerate() {
                    t.raw_set(i + 1, lua.create_string(name)?)?;
                }
                Ok(Value::Table(t))
            })?,
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The fake clock: a shared cell the closure reads (divergence 1).
    struct FakeClock(Rc<Cell<u64>>);

    impl FakeClock {
        fn new(start: u64) -> Self {
            Self(Rc::new(Cell::new(start)))
        }
        fn handle(&self) -> TimerClock {
            let cell = self.0.clone();
            Rc::new(move || cell.get())
        }
    }

    /// The fixture: a bare Lua state + the registered family + the
    /// fake clock at 1000 ms.
    fn fixture() -> (Lua, TimerHolder, FakeClock) {
        let lua = Lua::new();
        let timers: TimerHolder = Rc::new(RefCell::new(TimerPool::new()));
        let clock = FakeClock::new(1000);
        let holder: ClockHolder = Rc::new(RefCell::new(Some(clock.handle())));
        register_timer_functions(&lua, timers.clone(), holder).expect("register timers");
        (lua, timers, clock)
    }

    fn global_i64(lua: &Lua, name: &str) -> i64 {
        lua.globals().get::<i64>(name).unwrap()
    }

    fn global_str(lua: &Lua, name: &str) -> String {
        lua.globals().get::<String>(name).unwrap()
    }

    fn err_text(lua: &Lua, code: &str) -> String {
        lua.load(code).exec().unwrap_err().to_string()
    }

    // -- the engine (direct) ------------------------------------------------

    #[test]
    fn pool_add_del_next_due() {
        let lua = Lua::new();
        let f = lua.create_function(|_, ()| Ok(())).unwrap();
        let mut pool = TimerPool::new();
        // divergence 6: the empty sentinel
        assert_eq!(pool.next_due(), u64::MAX);
        assert!(pool.is_empty());
        pool.add(b"slow".to_vec(), 100, false, 1000, f.clone(), None);
        pool.add(b"fast".to_vec(), 50, true, 1000, f.clone(), None);
        // parity :49: bt_next = now + period; Next = the minimum
        assert_eq!(pool.next_due(), 1050);
        assert_eq!(pool.len(), 2);
        // parity TimerPoolDel: true once, false after
        assert!(pool.del(b"fast"));
        assert!(!pool.del(b"fast"));
        assert_eq!(pool.next_due(), 1100);
        pool.del(b"slow");
        assert!(pool.is_empty());
        assert_eq!(pool.next_due(), u64::MAX);
    }

    #[test]
    fn n_is_monotonic_no_reuse() {
        // parity :50: `++timer_n` — a recreation under the same name
        // gets a NEW n (the Run recreation detection, :117-118)
        let lua = Lua::new();
        let f = lua.create_function(|_, ()| Ok(())).unwrap();
        let mut pool = TimerPool::new();
        pool.add(b"t".to_vec(), 100, false, 1000, f.clone(), None);
        let n1 = pool.get(b"t").unwrap().n;
        pool.del(b"t");
        pool.add(b"t".to_vec(), 100, false, 1000, f, None);
        let n2 = pool.get(b"t").unwrap().n;
        assert_eq!(n1, 1);
        assert_eq!(n2, 2);
    }

    #[test]
    fn dirty_flag_lifecycle() {
        let lua = Lua::new();
        let f = lua.create_function(|_, ()| Ok(())).unwrap();
        let mut pool = TimerPool::new();
        assert!(!pool.is_dirty());
        pool.mark_dirty();
        assert!(pool.is_dirty());
        pool.clear_dirty();
        assert!(!pool.is_dirty());
        // `add`/`del` are pure — the HOST sets dirty (parity: the
        // engine sites timer.c:25-35 never touch timers_dirty)
        pool.add(b"t".to_vec(), 100, false, 1000, f, None);
        assert!(!pool.is_dirty());
    }

    // -- run (script-driven) -------------------------------------------------

    #[test]
    fn run_fires_due_and_reschedules_from_current_bt() {
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            fires = 0
            function cb() fires = fires + 1 end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        // bt_next = 1000 + 100 = 1100 (divergence 1: the fixture clock)
        let next = run(&lua, &timers, 1100);
        assert_eq!(global_i64(&lua, "fires"), 1);
        // parity :136: reschedule from the CURRENT bt (not the old
        // bt_next) — 1100 + 100
        assert_eq!(next, 1200);
        // before the new deadline: nothing fires
        let next2 = run(&lua, &timers, 1150);
        assert_eq!(global_i64(&lua, "fires"), 1);
        assert_eq!(next2, 1200);
    }

    #[test]
    fn run_bulk_fire_protection() {
        // parity :133-135: after a freeze the reschedule uses the
        // CURRENT time — one fire, NOT the backlog
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            fires = 0
            function cb() fires = fires + 1 end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        let next = run(&lua, &timers, 100_000);
        assert_eq!(global_i64(&lua, "fires"), 1);
        assert_eq!(next, 100_100);
    }

    #[test]
    fn run_oneshot_deletes_and_empty_returns_zero() {
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            fires = 0
            function cb() fires = fires + 1 end
            timer_set("t", "cb", 100, true)
        "#,
        )
        .exec()
        .unwrap();
        // parity :122-123: oneshot → deleted after the fire
        let next = run(&lua, &timers, 1100);
        assert_eq!(global_i64(&lua, "fires"), 1);
        assert!(timers.borrow().is_empty());
        // parity :162: the empty pool → 0
        assert_eq!(next, 0);
        // parity :86-89: an empty pool at entry → 0 (dirty cleared)
        assert_eq!(run(&lua, &timers, 1200), 0);
    }

    #[test]
    fn run_error_deletes_the_timer() {
        // parity :111-112: a callback error deletes the timer (the
        // DLOG is dropped — divergence 7); the sibling survives
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            fires = 0
            function bad() error("boom") end
            function good() fires = fires + 1 end
            timer_set("bad", "bad", 100, false)
            timer_set("good", "good", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        let next = run(&lua, &timers, 1100);
        assert!(timers.borrow().get(b"bad").is_none());
        assert_eq!(global_i64(&lua, "fires"), 1);
        // the run error does NOT set dirty (parity: TimerPoolDel at
        // :128 never touches timers_dirty) → no restart; the
        // survivor reschedules
        assert_eq!(next, 1200);
    }

    #[test]
    fn run_recreate_same_name_skips_old_entry() {
        // parity :114-119: the callback recreates the timer under the
        // same name — the new `n` invalidates the snapshot; the pass
        // restarts (dirty), the fresh entry keeps its own deadline
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            n = 0
            function cb()
                n = n + 1
                if n == 1 then
                    timer_set("t", "cb2", 500, false)
                end
            end
            function cb2() end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        let next = run(&lua, &timers, 1100);
        // the fresh entry: bt_next = clock(1000) + 500 (the fixture
        // clock did not advance) — NOT due at bt=1100
        assert_eq!(timers.borrow().get(b"t").map(|e| e.bt_next_ms), Some(1500));
        assert_eq!(next, 1500);
        // cb fired exactly once (the recreation did not re-fire it
        // in the restarted pass)
        assert_eq!(global_i64(&lua, "n"), 1);
    }

    #[test]
    fn run_callback_deletes_other_timer_restarts() {
        // parity :142-143: a callback deleting ANOTHER timer dirties
        // the pass → restart; the deleted entry never fires. Only
        // "a" is due at bt=1100 (b's deadline is 6000) — the order
        // within the snapshot is irrelevant (divergence 4).
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            function cb() timer_del("b") end
            function cb_b() end
            timer_set("a", "cb", 100, false)
            timer_set("b", "cb_b", 5000, false)
        "#,
        )
        .exec()
        .unwrap();
        let next = run(&lua, &timers, 1100);
        assert!(timers.borrow().get(b"b").is_none());
        // "a" rescheduled BEFORE the restart (parity :136 before
        // :142-143) — the restarted pass finds nothing due
        assert_eq!(timers.borrow().get(b"a").map(|e| e.bt_next_ms), Some(1200));
        assert_eq!(next, 1200);
    }

    #[test]
    fn fires_counter_increments_and_is_observable() {
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            function cb() end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        run(&lua, &timers, 1100);
        run(&lua, &timers, 1200);
        // parity :60: fires++ per fire; observable via timer_info
        let fires = lua
            .load("return timer_info('t').fires")
            .eval::<i64>()
            .unwrap();
        assert_eq!(fires, 2);
    }

    // -- the host family -----------------------------------------------------

    #[test]
    fn set_argc_and_period_errors() {
        let (lua, _timers, _clock) = fixture();
        lua.load("function cb() end").exec().unwrap();
        // parity lua_check_argc_range (3..5)
        assert!(
            err_text(&lua, r#"timer_set("t")"#).contains("expect from 3 to 5 arguments, got 1")
        );
        assert!(
            err_text(&lua, r#"timer_set("t", "cb", 100, false, "d", 1)"#)
                .contains("expect from 3 to 5 arguments, got 6")
        );
        // parity :3899: the >= 10 ms gate
        assert!(
            err_text(&lua, r#"timer_set("t", "cb", 9)"#)
                .contains("invalid timer period. must be >=10 ms")
        );
        // parity luaL_checkinteger: the type error
        assert!(
            err_text(&lua, r#"timer_set("t", "cb", "x")"#).contains("integer expected, got string")
        );
    }

    #[test]
    fn set_func_resolution() {
        let (lua, _timers, _clock) = fixture();
        // parity :3906-3914: the global string name
        lua.load("function cb() end").exec().unwrap();
        lua.load(r#"timer_set("t1", "cb", 100)"#).exec().unwrap();
        // parity :3912: a missing global raises
        assert!(
            err_text(&lua, r#"return timer_set("t2", "nope", 100)"#)
                .contains("timer function 'nope' does not exist")
        );
        // parity :3919: a wrong type raises
        assert!(
            err_text(&lua, r#"return timer_set("t3", 42, 100)"#)
                .contains("invalid timer function type")
        );
        // parity :3915-3917: a function value passes through
        lua.load(r#"timer_set("t4", function() end, 100)"#)
            .exec()
            .unwrap();
        // t2/t3 raised before any mutation → only t1 + t4 registered
        let count = lua
            .load("local c = 0; for _, v in ipairs(timer_enum()) do c = c + 1 end return c")
            .eval::<i64>()
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn replace_resets_state() {
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            function cb() end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        // fire once (fires = 1)
        run(&lua, &timers, 1100);
        assert_eq!(
            lua.load("return timer_info('t').fires")
                .eval::<i64>()
                .unwrap(),
            1
        );
        // parity :3926/:3933: the replace is del+add — a fresh entry
        lua.load(r#"timer_set("t", "cb", 500, true)"#)
            .exec()
            .unwrap();
        let period = lua
            .load("return timer_info('t').period")
            .eval::<i64>()
            .unwrap();
        let oneshot = lua
            .load("return timer_info('t').oneshot")
            .eval::<bool>()
            .unwrap();
        let fires = lua
            .load("return timer_info('t').fires")
            .eval::<i64>()
            .unwrap();
        assert_eq!(period, 500);
        assert!(oneshot);
        // the replacement resets the observable state
        assert_eq!(fires, 0);
    }

    #[test]
    fn del_host_returns_bool() {
        let (lua, _timers, _clock) = fixture();
        lua.load("function cb() end timer_set('t', 'cb', 100)")
            .exec()
            .unwrap();
        assert!(lua.load("return timer_del('t')").eval::<bool>().unwrap());
        // parity :3966-3968: not found → false (the DLOG only)
        assert!(!lua.load("return timer_del('t')").eval::<bool>().unwrap());
        assert!(!lua.load("return timer_del('x')").eval::<bool>().unwrap());
    }

    #[test]
    fn info_shape_and_nil() {
        let (lua, _timers, _clock) = fixture();
        lua.load(
            r#"
            function cb() end
            timer_set("t", "cb", 250, true, "payload")
        "#,
        )
        .exec()
        .unwrap();
        // parity lua_push_timer_info (:3971-3984)
        assert_eq!(
            lua.load("return timer_info('t').name")
                .eval::<String>()
                .unwrap(),
            "t"
        );
        assert_eq!(
            lua.load("return timer_info('t').period")
                .eval::<i64>()
                .unwrap(),
            250
        );
        assert!(
            lua.load("return timer_info('t').oneshot")
                .eval::<bool>()
                .unwrap()
        );
        assert_eq!(
            lua.load("return timer_info('t').fires")
                .eval::<i64>()
                .unwrap(),
            0
        );
        assert_eq!(
            lua.load("return type(timer_info('t').func)")
                .eval::<String>()
                .unwrap(),
            "function"
        );
        // parity :3997: a missing name → nil
        assert!(
            lua.load("return timer_info('nope') == nil")
                .eval::<bool>()
                .unwrap()
        );
    }

    #[test]
    fn enum_names_array() {
        let (lua, _timers, _clock) = fixture();
        // parity :4008-4012: the array keys 1..n; empty pool first
        let count0 = lua
            .load("local c = 0; for _, v in ipairs(timer_enum()) do c = c + 1 end return c")
            .eval::<i64>()
            .unwrap();
        assert_eq!(count0, 0);
        lua.load(
            r#"
            function cb() end
            timer_set("a", "cb", 100)
            timer_set("b", "cb", 200)
        "#,
        )
        .exec()
        .unwrap();
        let count = lua
            .load("local t = timer_enum(); local c = 0; for _, v in ipairs(t) do c = c + 1 end return c")
            .eval::<i64>()
            .unwrap();
        assert_eq!(count, 2);
        // the order is unspecified (divergence 4) — sort before comparing
        let first = lua
            .load(
                "local t = timer_enum(); local names = {}; \
                 for _, v in ipairs(t) do names[#names+1] = v end \
                 table.sort(names); return names[1]",
            )
            .eval::<String>()
            .unwrap();
        assert_eq!(first, "a");
        // empty pool → the empty table
        lua.load("timer_del('a') timer_del('b')").exec().unwrap();
        let empty = lua
            .load("local t = timer_enum(); local c = 0; for _, v in ipairs(t) do c = c + 1 end return c")
            .eval::<i64>()
            .unwrap();
        assert_eq!(empty, 0);
    }

    #[test]
    fn callback_receives_name_and_data() {
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            got = nil
            function cb(name, data) got = name .. "|" .. tostring(data) end
            timer_set("t", "cb", 100, false, "payload")
            timer_set("t2", "cb", 100, false)
            timer_set("t3", "cb", 100, false, nil)
        "#,
        )
        .exec()
        .unwrap();
        // divergence 3: data present / absent / explicit nil
        run(&lua, &timers, 1100);
        // all three fired in ONE pass (the order is unspecified —
        // `got` holds the LAST fire; assert the set through a list)
        let got = global_str(&lua, "got");
        assert!(got == "t|payload" || got == "t2|nil" || got == "t3|nil");
        // the deterministic check: one dedicated timer
        lua.load(
            r#"
            got = nil
            timer_set("only", "cb", 100, false, "payload")
        "#,
        )
        .exec()
        .unwrap();
        // remove the noise: delete the others through the pool
        timers.borrow_mut().del(b"t");
        timers.borrow_mut().del(b"t2");
        timers.borrow_mut().del(b"t3");
        run(&lua, &timers, 1200);
        assert_eq!(global_str(&lua, "got"), "only|payload");
    }

    #[test]
    fn clock_unbound_honest_error() {
        // divergence 1: the unbound clock raises (the intermediate
        // state — the same discipline as the raw_sink holder)
        let lua = Lua::new();
        let timers: TimerHolder = Rc::new(RefCell::new(TimerPool::new()));
        let holder: ClockHolder = Rc::new(RefCell::new(None));
        register_timer_functions(&lua, timers, holder).unwrap();
        lua.load("function cb() end").exec().unwrap();
        assert!(
            err_text(&lua, r#"return timer_set("t", "cb", 100)"#)
                .contains("timer clock is not bound")
        );
    }

    #[test]
    fn name_coerces_like_checkstring() {
        // parity :3897: luaL_checkstring — a number name coerces
        let (lua, _timers, _clock) = fixture();
        lua.load("function cb() end").exec().unwrap();
        lua.load(r#"timer_set(123, "cb", 100)"#).exec().unwrap();
        assert_eq!(
            lua.load("return timer_info('123').name")
                .eval::<String>()
                .unwrap(),
            "123"
        );
    }

    #[test]
    fn callback_deletes_self() {
        // parity :114-119 + :162: the self-deletion dirties the pass;
        // the re-search finds nothing → the snapshot is skipped; the
        // restarted pass sees the empty pool → 0
        let (lua, timers, _clock) = fixture();
        lua.load(
            r#"
            function cb() timer_del("t") end
            timer_set("t", "cb", 100, false)
        "#,
        )
        .exec()
        .unwrap();
        assert_eq!(run(&lua, &timers, 1100), 0);
        assert!(timers.borrow().is_empty());
    }
}
