//! 10g-5б (D-g7): the `get_ifaddrs` host function — parity
//! `lua.c:3163-3330` (reference `nfq2/lua.c` @b2be05b5b98, the
//! CYGWIN/Windows variant — the winws2-class target) plus the mask
//! grammar `helpers.c:778-801` and the script consumption
//! `zapret-lib.lua:1424-1447` (`update_ifaddrs`/`ip2ifname`).
//!
//! The name LEFT the 10c stub list (the registry surface is now
//! fully real); registration happens in `LuaRuntime::init` after the
//! crypto family. The family is STATELESS — no holders, no engine
//! wiring.
//!
//! # Architecture (D-g7)
//!
//! The boundary stays domain-agnostic: `aeris_iphlpapi::adapters_full`
//! reports the RAW facts (family, address bytes, prefix length, the
//! full adapter field set); ALL byte-shaping lives here (the
//! netmask/broadcast grammar, the field-presence rules, the winws2
//! key form). Non-Windows targets: the boundary compiles to the
//! fail-closed stub, every error maps to nil — parity the reference's
//! nil-on-failure shape (the reference Linux `getifaddrs` branch is
//! out of scope: Aeris ships Windows-only).
//!
//! # Byte-level parity of netmask/broadcast (verified побайтово)
//!
//! The reference computes the v4 grammar in HOST-order u32 and dumps
//! the raw memory bytes (little-endian on the x86_64 target):
//!
//! - `a44 = mask_from_bitcount(prefix) = prefix < 32 ? !((1<<prefix)-1)
//!   : 0` — NOTE: the reference passes the PREFIX length (lua.c:3213),
//!   while the v6 branch passes the HOST-bit count (128 − prefix,
//!   lua.c:3224). The v4 asymmetry is an upstream quirk reproduced
//!   VERBATIM (parity discipline): for byte-aligned prefixes the
//!   broadcast comes out canonical (192.168.1.5/24 →
//!   netmask `00 00 00 ff`, broadcast `c0 a8 01 ff` = 192.168.1.255),
//!   for non-byte-aligned ones it does not (192.168.1.130/25 →
//!   broadcast `c0 a8 01 fe`). The current revision's scripts consume
//!   NEITHER field (`ip2ifname` reads `addr[].addr` + the key only —
//!   zapret-lib.lua:1439-1447), so the quirk is unobservable today;
//!   it is the exact surface future strategies would parity against.
//! - `broadcast = ((~a44) & s_addr) | a44`, where `s_addr` is the
//!   address bytes reinterpreted through the host order.
//! - v6: `netmask = mask_from_bitcount6(128 − prefix)` — the
//!   canonical network-order mask (FF-run + partial byte + zero tail).
//!
//! # Divergences (documented, defensive)
//!
//! - A null `lpSockaddr` reports family 0 with empty bytes (the
//!   reference would dereference null); the record then carries no
//!   fields — the same shape as any non-IP family.
//! - The boundary clamps the physical-address length to the struct
//!   field size (8 — `MAX_ADAPTER_ADDRESS_LENGTH`; the OS never
//!   reports more) and caps the chain walks (the reference walk is
//!   unbounded — the crate safety model).
//! - `AdapterName` NULL reads empty (the reference pushes nil via
//!   `lua_pushstring(NULL)`; the crate string precedent reads empty —
//!   unreachable for real adapters, the OS always fills the GUID).
//! - u64 link speeds convert to Lua integers through the host-order
//!   reinterpretation the reference performs (`int64_t` parameter —
//!   lua.c:3191-3192); realistic bit rates never reach the sign bit.

use mlua::{Lua, Result as LuaResult, Table, Value, Variadic};

use aeris_iphlpapi::{AdapterFullInfo, UnicastAddrInfo};

use crate::lua_runtime::check_argc;

/// Win32 address families (the reference switch cases, lua.c:3210/
/// 3221 — the stable WinSock AF_* values; no windows-sys dependency
/// on the domain side).
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// Register the 10g-5б ifaddrs family (replacing the last 10c stub):
/// `get_ifaddrs` — parity `lua.c:4517-4685` registry name (the
/// `luacall_get_ifaddrs` wrapper shape, lua.c:3325-3330).
pub fn register_ifaddrs_functions(lua: &Lua) -> LuaResult<()> {
    let globals = lua.globals();
    let reg = |name: &str, f: mlua::Function| {
        globals
            .set(name, f)
            .unwrap_or_else(|e| panic!("register lua function {name}: {e}"));
    };

    // -- get_ifaddrs (parity lua.c:3325-3330 + 3165-3243) --------------
    reg("get_ifaddrs", lua.create_function(get_ifaddrs_fn)?);

    Ok(())
}

/// `get_ifaddrs()` — parity lua.c:3325-3330 (argc check) + 3165-3243
/// (the walk): a table keyed `"{IfIndex}.0"`, or nil on ANY failure
/// phase (the reference pushes nil; the boundary error carries no
/// Lua-visible content — D-35).
fn get_ifaddrs_fn(lua: &Lua, args: Variadic<Value>) -> LuaResult<Value> {
    // parity lua.c:3327: lua_check_argc(L, "get_ifaddrs", 0).
    check_argc("get_ifaddrs", args.len(), 0)?;
    // parity: every failure phase (sizing, overflow retry, API error)
    // maps to nil — the reference never raises here.
    let list = match aeris_iphlpapi::adapters_full() {
        Ok(list) => list,
        Err(_) => return Ok(Value::Nil),
    };
    Ok(Value::Table(build_ifaddrs_table(lua, &list)?))
}

/// Build the parity table from the raw boundary records: the
/// reference filter (skip adapters without unicast addresses or not
/// oper-up — lua.c:3178 "disconnected ?"), the winws2 key form
/// `"%u.0"` (lua.c:3180-3182) and the full field set (lua.c:3184-
/// 3198). Pure with respect to the FFI edge (synthetic records are
/// testable without elevation).
fn build_ifaddrs_table(lua: &Lua, list: &[AdapterFullInfo]) -> LuaResult<Table> {
    let out = lua.create_table()?;
    for a in list {
        // parity lua.c:3178: no unicast chain or not Up → skip.
        if !a.oper_up || a.unicast.is_empty() {
            continue;
        }
        // parity lua.c:3180-3182: the winws2 key form "%u.0".
        let key = format!("{}.0", a.if_index);
        let entry = lua.create_table()?;
        // parity lua.c:3184-3196 (the reference field order; the
        // pushf helpers are lua_rawset-based — the family precedent
        // uses raw_set throughout).
        entry.raw_set("guid", a.guid.as_str())?;
        // parity lua.c:3185: phys only when a physical address exists.
        if !a.phys.is_empty() {
            entry.raw_set("phys", lua.create_string(&a.phys)?)?;
        }
        entry.raw_set("index", a.if_index as i64)?;
        entry.raw_set("index6", a.ipv6_if_index as i64)?;
        entry.raw_set("flags", a.flags as i64)?;
        entry.raw_set("mtu", a.mtu as i64)?;
        entry.raw_set("iftype", a.if_type as i64)?;
        entry.raw_set("speed_xmit", a.speed_xmit as i64)?;
        entry.raw_set("speed_recv", a.speed_recv as i64)?;
        entry.raw_set("metric4", a.metric4 as i64)?;
        entry.raw_set("metric6", a.metric6 as i64)?;
        entry.raw_set("conntype", a.connection_type as i64)?;
        entry.raw_set("tunneltype", a.tunnel_type as i64)?;
        // parity lua.c:3197-3230: the addr array (1-based).
        entry.raw_set("addr", build_addr_table(lua, &a.unicast)?)?;
        out.raw_set(key, entry)?;
    }
    Ok(out)
}

/// The `addr` array: one record per unicast address (1-based indices —
/// parity lua.c:3203-3206). Each record carries the raw address bytes
/// (`lua_push_ipaddr`, lua.c:1276-1294: a 4/16-byte blob for v4/v6;
/// nil — i.e. an ABSENT field — for any other family) plus the
/// family-bound netmask/broadcast grammar.
fn build_addr_table(lua: &Lua, unicast: &[UnicastAddrInfo]) -> LuaResult<Table> {
    let addrs = lua.create_table()?;
    for (n, u) in unicast.iter().enumerate() {
        let rec = lua.create_table()?;
        match u.family {
            AF_INET if u.addr.len() == 4 => {
                rec.raw_set("addr", lua.create_string(&u.addr)?)?;
                // parity lua.c:3211-3219: v4 netmask/broadcast for
                // prefixes ≤ 32 (the host-order u32 grammar above).
                if u.prefix_len <= 32 {
                    let mut addr4 = [0u8; 4];
                    addr4.copy_from_slice(&u.addr);
                    let (netmask, broadcast) = v4_netmask_broadcast(u.prefix_len, &addr4);
                    rec.raw_set("netmask", lua.create_string(netmask)?)?;
                    rec.raw_set("broadcast", lua.create_string(broadcast)?)?;
                }
            }
            AF_INET6 if u.addr.len() == 16 => {
                rec.raw_set("addr", lua.create_string(&u.addr)?)?;
                // parity lua.c:3221-3226: v6 netmask for prefixes
                // ≤ 128 (no broadcast field in the reference).
                if u.prefix_len <= 128 {
                    let netmask = mask_v6(128 - u.prefix_len as u32);
                    rec.raw_set("netmask", lua.create_string(netmask)?)?;
                }
            }
            // parity lua.c:1285-1287 (lua_push_ipaddr default) + the
            // rawset-nil semantics: any other family (or a defensive
            // length mismatch) leaves the record EMPTY.
            _ => {}
        }
        addrs.raw_set((n + 1) as i64, rec)?;
    }
    Ok(addrs)
}

/// parity helpers.c:778-781 `mask_from_bitcount`: the reference calls
/// it with the PREFIX length (lua.c:3213 — the v4 asymmetry
/// documented in the module header); the byte shape is reproduced
/// verbatim.
fn mask_v4(prefix: u8) -> u32 {
    if prefix < 32 {
        !((1u32 << prefix) - 1)
    } else {
        0
    }
}

/// parity lua.c:3211-3219 (AF_INET branch): the host-order u32
/// grammar with the raw memory-byte dumps. `to_ne_bytes`/
/// `from_ne_bytes` express exactly the C `(char*)&value` memory-layout
/// semantics (LE on the x86_64 target — the parity host).
fn v4_netmask_broadcast(prefix: u8, addr4: &[u8; 4]) -> ([u8; 4], [u8; 4]) {
    let a44 = mask_v4(prefix);
    let netmask = a44.to_ne_bytes();
    let mut a4: u32 = !a44;
    let s_addr = u32::from_ne_bytes(*addr4);
    a4 &= s_addr;
    a4 |= a44;
    (netmask, a4.to_ne_bytes())
}

/// parity helpers.c:782-793 `mask_from_bitcount6`: `zct` is the
/// HOST-bit count (the reference passes 128 − prefix — lua.c:3224);
/// the canonical network-order mask (FF-run, partial byte, zero
/// tail). The C assigns `~((1u << (zct & 7)) - 1)` to a BYTE (the
/// value truncates to its low 8 bits — identical here since
/// `zct & 7 ≤ 7`).
fn mask_v6(zct: u32) -> [u8; 16] {
    if zct >= 128 {
        return [0u8; 16];
    }
    let n = ((127 - zct) >> 3) as usize; // 0..=15
    let mut out = [0u8; 16];
    for b in out.iter_mut().take(n) {
        *b = 0xFF;
    }
    out[n] = !((1u8 << (zct & 7)) - 1);
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------
// Vector provenance (also recorded in the 10g-5б CLOSED journal
// entry): every netmask/broadcast byte vector below was derived from
// a faithful byte-level simulation of the reference grammar
// (lua.c:3208-3227 + helpers.c:778-801, LE host order) — the python
// probe `ifaddr_semantics_probe.py`/`ifaddr_dbg.py` (the /24
// cross-check: broadcast 192.168.1.255 canonical; the /25 quirk
// 192.168.1.254 reproduced verbatim). The v6 vectors follow the
// canonical mask grammar (FF-run + partial byte + zero tail).
#[cfg(test)]
mod tests {
    use mlua::{Lua, Value};

    use aeris_iphlpapi::{AdapterFullInfo, UnicastAddrInfo};

    use super::{
        build_addr_table, build_ifaddrs_table, mask_v4, mask_v6, register_ifaddrs_functions,
        v4_netmask_broadcast,
    };

    /// Bare runtime with ONLY the ifaddrs family registered (no
    /// engine wiring — the family is stateless; the lua_crypto rt()
    /// precedent).
    fn rt() -> Lua {
        let lua = Lua::new();
        register_ifaddrs_functions(&lua).expect("register ifaddrs functions");
        lua
    }

    fn as_bytes(v: &Value) -> Vec<u8> {
        match v {
            Value::String(s) => s.as_bytes().to_vec(),
            other => panic!("expected string, got {}", other.type_name()),
        }
    }

    /// Bare runtime text (the tests.rs err_text discipline: host
    /// errors raised inside a chunk arrive wrapped in CallbackError).
    fn err_text(e: &mlua::Error) -> String {
        match e {
            mlua::Error::CallbackError { cause, .. } => err_text(cause),
            mlua::Error::RuntimeError(s) => s.clone(),
            other => other.to_string(),
        }
    }

    /// Field-presence check (mlua discipline: `get::<Value>` on a
    /// MISSING key yields Ok(Nil), NOT Err — the helper normalizes
    /// both shapes to None).
    fn get_value(table: &mlua::Table, key: impl mlua::IntoLua) -> Option<Value> {
        match table.get::<Value>(key) {
            Ok(Value::Nil) | Err(_) => None,
            Ok(v) => Some(v),
        }
    }

    /// A synthetic adapter record (the fields the tests vary).
    fn synth(if_index: u32) -> AdapterFullInfo {
        AdapterFullInfo {
            guid: format!("{{guid-{if_index}}}"),
            phys: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            if_index,
            ipv6_if_index: if_index + 100,
            flags: 0x1007,
            oper_up: true,
            mtu: 1500,
            if_type: 6,
            speed_xmit: 1_000_000_000,
            speed_recv: 1_000_000_000,
            metric4: 25,
            metric6: 33,
            connection_type: 0,
            tunnel_type: 0,
            unicast: Vec::new(),
        }
    }

    fn unicast(family: u16, addr: Vec<u8>, prefix: u8) -> UnicastAddrInfo {
        UnicastAddrInfo {
            family,
            addr,
            prefix_len: prefix,
        }
    }

    // -- pure mask grammar (the simulation-verified vectors) --------------

    #[test]
    fn mask_v4_grammar_boundaries() {
        // helpers.c:778: ~((1<<zct)-1) for zct<32, else 0.
        assert_eq!(mask_v4(0), 0xFFFF_FFFF);
        assert_eq!(mask_v4(24), 0xFF00_0000);
        assert_eq!(mask_v4(31), 0x8000_0000);
        assert_eq!(mask_v4(32), 0);
    }

    #[test]
    fn v4_netmask_broadcast_vectors() {
        // The byte-level simulation vectors (LE host order):
        // /24 192.168.1.5 → netmask 00 00 00 ff, broadcast c0 a8 01 ff
        // (192.168.1.255 — canonical); /25 192.168.1.130 → 00 00 00 fe
        // / c0 a8 01 fe (the upstream quirk — 192.168.1.254, NOT the
        // canonical .255; parity verbatim); /8 10.0.0.7; /32 and /0.
        let (nm, bc) = v4_netmask_broadcast(24, &[192, 168, 1, 5]);
        assert_eq!(nm, [0x00, 0x00, 0x00, 0xFF]);
        assert_eq!(bc, [0xC0, 0xA8, 0x01, 0xFF]);
        let (nm, bc) = v4_netmask_broadcast(25, &[192, 168, 1, 130]);
        assert_eq!(nm, [0x00, 0x00, 0x00, 0xFE]);
        assert_eq!(bc, [0xC0, 0xA8, 0x01, 0xFE]);
        let (nm, bc) = v4_netmask_broadcast(8, &[10, 0, 0, 7]);
        assert_eq!(nm, [0x00, 0xFF, 0xFF, 0xFF]);
        assert_eq!(bc, [0x0A, 0xFF, 0xFF, 0xFF]);
        // /32: mask zero, broadcast == the address itself.
        let (nm, bc) = v4_netmask_broadcast(32, &[1, 2, 3, 4]);
        assert_eq!(nm, [0x00, 0x00, 0x00, 0x00]);
        assert_eq!(bc, [1, 2, 3, 4]);
        // /0: mask all-ones, broadcast all-ones.
        let (nm, bc) = v4_netmask_broadcast(0, &[1, 2, 3, 4]);
        assert_eq!(nm, [0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(bc, [0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn mask_v6_grammar_vectors() {
        // helpers.c:782-793 (zct = 128 − prefix): the canonical
        // network-order mask.
        // /64 (zct=64): FF×8 + 00×8.
        assert_eq!(
            mask_v6(64),
            [
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        // /128 (zct=0): all FF.
        assert_eq!(mask_v6(0), [0xFF; 16]);
        // /0 (zct=128): all zero (the zct>=128 branch).
        assert_eq!(mask_v6(128), [0u8; 16]);
        // /1 (zct=127): 0x80 + zero tail.
        let mut expect = [0u8; 16];
        expect[0] = 0x80;
        assert_eq!(mask_v6(127), expect);
        // /120 (zct=8): FF×15 + 0x00 tail byte... zct=8 → n=(127-8)>>3
        // = 14, byte[14] = ~((1<<0)-1) = 0xFF → FF×15 + 00.
        let mut expect = [0u8; 16];
        for b in expect.iter_mut().take(15) {
            *b = 0xFF;
        }
        assert_eq!(mask_v6(8), expect);
    }

    // -- synthetic table shape (no FFI, no elevation) ---------------------

    #[test]
    fn table_shape_and_filtering() {
        let lua = rt();
        let mut up = synth(11);
        up.unicast.push(unicast(2, vec![192, 168, 1, 5], 24));
        // The skipped shapes: not Up, and Up without unicast.
        let mut down = synth(12);
        down.oper_up = false;
        down.unicast.push(unicast(2, vec![10, 0, 0, 1], 8));
        let no_addr = synth(13); // oper_up, empty chain
        let list = vec![up, down, no_addr];

        let table = build_ifaddrs_table(&lua, &list).expect("build table");
        // parity lua.c:3178: only the Up adapter with addresses
        // survives. NB: `table.len()` is the ARRAY length (0 for
        // string keys) — count the pairs instead.
        let mut entries = 0usize;
        for pair in table.pairs::<Value, Value>() {
            pair.expect("pairs");
            entries += 1;
        }
        assert_eq!(entries, 1);

        let entry: mlua::Table = table.get("11.0").expect("get entry");
        assert_eq!(entry.get::<String>("guid").expect("guid"), "{guid-11}");
        // phys rides as a binary Lua string (6 bytes here).
        let phys: Value = entry.get("phys").expect("phys value");
        assert_eq!(as_bytes(&phys), vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(entry.get::<i64>("index").expect("index"), 11);
        assert_eq!(entry.get::<i64>("index6").expect("index6"), 111);
        assert_eq!(entry.get::<i64>("flags").expect("flags"), 0x1007);
        assert_eq!(entry.get::<i64>("mtu").expect("mtu"), 1500);
        assert_eq!(entry.get::<i64>("iftype").expect("iftype"), 6);
        assert_eq!(
            entry.get::<i64>("speed_xmit").expect("speed_xmit"),
            1_000_000_000
        );
        assert_eq!(
            entry.get::<i64>("speed_recv").expect("speed_recv"),
            1_000_000_000
        );
        assert_eq!(entry.get::<i64>("metric4").expect("metric4"), 25);
        assert_eq!(entry.get::<i64>("metric6").expect("metric6"), 33);
        assert_eq!(entry.get::<i64>("conntype").expect("conntype"), 0);
        assert_eq!(entry.get::<i64>("tunneltype").expect("tunneltype"), 0);

        // The addr array: 1-based, the v4 record carries the exact
        // simulation bytes.
        let addrs: mlua::Table = entry.get("addr").expect("addr table");
        assert_eq!(addrs.len().expect("addr len"), 1);
        let rec: mlua::Table = addrs.get(1i64).expect("rec 1");
        let addr_v: Value = rec.get("addr").expect("rec addr");
        assert_eq!(as_bytes(&addr_v), vec![192, 168, 1, 5]);
        let nm: Value = rec.get("netmask").expect("rec netmask");
        assert_eq!(as_bytes(&nm), vec![0x00, 0x00, 0x00, 0xFF]);
        let bc: Value = rec.get("broadcast").expect("rec broadcast");
        assert_eq!(as_bytes(&bc), vec![0xC0, 0xA8, 0x01, 0xFF]);
    }

    #[test]
    fn addr_records_cover_families_and_bounds() {
        let lua = rt();
        let v6_addr: Vec<u8> = (1..=16).collect();
        let unicast = vec![
            // v4 /24 (canonical bytes), v4 /33 (prefix bound — no
            // netmask/broadcast), v6 /64, v6 /129 (bound — no
            // netmask), other family (empty record).
            unicast(2, vec![192, 168, 1, 5], 24),
            unicast(2, vec![10, 0, 0, 1], 33),
            unicast(23, v6_addr.clone(), 64),
            unicast(23, v6_addr, 129),
            unicast(0, Vec::new(), 0),
        ];
        let addrs = build_addr_table(&lua, &unicast).expect("build addr table");
        assert_eq!(addrs.len().expect("len"), 5);

        // 1: v4 /24 — full grammar.
        let rec: mlua::Table = addrs.get(1i64).expect("1");
        assert!(get_value(&rec, "addr").is_some());
        assert!(get_value(&rec, "netmask").is_some());
        assert!(get_value(&rec, "broadcast").is_some());
        // 2: v4 /33 — addr only (the prefix bound).
        let rec: mlua::Table = addrs.get(2i64).expect("2");
        assert!(get_value(&rec, "addr").is_some());
        assert!(get_value(&rec, "netmask").is_none());
        assert!(get_value(&rec, "broadcast").is_none());
        // 3: v6 /64 — addr + netmask, NO broadcast (the reference).
        let rec: mlua::Table = addrs.get(3i64).expect("3");
        let nm = get_value(&rec, "netmask").expect("v6 netmask");
        assert_eq!(as_bytes(&nm), {
            let mut e = [0u8; 16];
            for b in e.iter_mut().take(8) {
                *b = 0xFF;
            }
            e.to_vec()
        });
        assert!(get_value(&rec, "broadcast").is_none());
        // 4: v6 /129 — addr only.
        let rec: mlua::Table = addrs.get(4i64).expect("4");
        assert!(get_value(&rec, "addr").is_some());
        assert!(get_value(&rec, "netmask").is_none());
        // 5: other family — the EMPTY record (nil-push parity).
        let rec: mlua::Table = addrs.get(5i64).expect("5");
        assert_eq!(rec.len().expect("empty rec"), 0);
    }

    #[test]
    fn phys_field_absent_when_empty() {
        // parity lua.c:3185: `phys` only when the length > 0.
        let lua = rt();
        let mut a = synth(7);
        a.phys = Vec::new();
        a.unicast.push(unicast(2, vec![1, 2, 3, 4], 32));
        let table = build_ifaddrs_table(&lua, &[a]).expect("table");
        let entry: mlua::Table = table.get("7.0").expect("entry");
        assert!(get_value(&entry, "phys").is_none());
    }

    // -- Lua surface (argc + the live structural shape) --------------------

    #[test]
    fn get_ifaddrs_argc_parity() {
        // parity lua.c:3327: lua_check_argc(L, "get_ifaddrs", 0).
        let lua = rt();
        let err = lua
            .load("return get_ifaddrs(1)")
            .eval::<Value>()
            .expect_err("argc error");
        let text = err_text(&err);
        assert!(
            text.contains("get_ifaddrs expect exactly 0 arguments, got 1"),
            "{text}"
        );
    }

    #[test]
    fn get_ifaddrs_live_structural() {
        // Live enumeration on the dev machine (no admin rights needed
        // for reads — the C.7d4a precedent): the result is a table or
        // nil (never an error); every carried record obeys the shape
        // invariants (the exact adapter set is environment-defined).
        let lua = rt();
        let v: Value = lua
            .load("return get_ifaddrs()")
            .eval()
            .expect("get_ifaddrs must not raise");
        let table = match v {
            Value::Table(t) => t,
            Value::Nil => return, // no adapters at all — valid shape
            other => panic!("expected table or nil, got {}", other.type_name()),
        };
        for pair in table.pairs::<Value, Value>() {
            let (k, v) = pair.expect("pairs");
            // key form "%u.0" (the winws2 grammar).
            let key = match k {
                Value::String(s) => s.to_str().expect("utf8 key").to_string(),
                other => panic!("key must be a string, got {}", other.type_name()),
            };
            assert!(
                key.ends_with(".0") && key[..key.len() - 2].parse::<u32>().is_ok(),
                "bad key {key}"
            );
            let entry = match v {
                Value::Table(t) => t,
                other => panic!("entry must be a table, got {}", other.type_name()),
            };
            // The integer fields exist and are integers.
            for f in [
                "index",
                "index6",
                "flags",
                "mtu",
                "iftype",
                "speed_xmit",
                "speed_recv",
                "metric4",
                "metric6",
                "conntype",
                "tunneltype",
            ] {
                let fv = get_value(&entry, f).unwrap_or_else(|| panic!("{f} missing in {key}"));
                assert!(
                    matches!(fv, Value::Integer(_)),
                    "{f} must be an integer in {key}"
                );
            }
            // guid is a string; addr is a table of shaped records.
            let _: String = entry.get("guid").expect("guid");
            let addrs: mlua::Table = entry.get("addr").expect("addr");
            for pair in addrs.pairs::<Value, Value>() {
                let (ak, av) = pair.expect("addr pairs");
                assert!(matches!(ak, Value::Integer(_)), "addr key must be integer");
                let rec = match av {
                    Value::Table(t) => t,
                    other => panic!("addr record must be a table, got {}", other.type_name()),
                };
                // Field-length invariants (4/16-byte blobs).
                if let Some(x) = get_value(&rec, "addr") {
                    let len = as_bytes(&x).len();
                    assert!(len == 4 || len == 16, "addr len {len} in {key}");
                }
                if let Some(x) = get_value(&rec, "netmask") {
                    let len = as_bytes(&x).len();
                    assert!(len == 4 || len == 16, "netmask len {len} in {key}");
                }
                if let Some(x) = get_value(&rec, "broadcast") {
                    assert_eq!(as_bytes(&x).len(), 4, "broadcast len in {key}");
                }
            }
        }
    }
}
