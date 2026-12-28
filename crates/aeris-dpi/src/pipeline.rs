//! Packet pipeline — parity `dpi_desync_icmp_packet` /
//! `dpi_desync_ip_packet` / `dpi_desync_packet_play` /
//! `dpi_desync_packet` (desync.c @b2be05b: 2063-2203 / 2208-2276 /
//! 2279-2319 / 2320-2326). 10e-единца 6д(ii).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! ICMP/IP lanes, the L4 dispatch and the single packet entry. The
//! TCP lane composes the existing units ([`crate::desync::play_prolog`]
//! → [`crate::desync::tcp_packet_play`] → [`crate::desync::tcp_packet_tail`]);
//! the lanes call the `desync()` driver
//! ([`crate::desync::lua_desync_run`]) with a hand-built play state
//! (parity: the lanes do NOT run the prolog).
//!
//! Parity notes / divergences (structural, D-36 — журнал 6д(ii)
//! «ДИЗАЙН-РЕШЕНИЯ»):
//!
//! 1. **Контекст вместо глобальных `params`.** The reference reaches
//!    the conntrack pool / ipcache / profiles / Lua state globally;
//!    Aeris threads ONE [`PipelineCtx`] (the engine layer owns the
//!    objects — the `raw_sink`/`desync_session` holder family).
//! 2. **«Реальная рекурсия» — диссч на уровне пайплайна.** The
//!    reference re-injects the delayed queue INLINE inside the TCP
//!    play (:1692 `replay_queue(&ps.ctrack->delayed)`); safe-Rust
//!    ownership forbids the reentrant closure form (the prolog holds
//!    `&mut Track` out of the pool while `PlayState` lives — the
//!    closure capturing the pool conflicts statically). The TCP play
//!    reports [`TcpPlayResult::reasm_replay`] and the pipeline drains
//!    the queue HERE, where the pool borrow is dead. Divergence:
//!    nested pushes during the drain land in `tr.delayed` (drained
//!    at the next trigger / flushed by `send_delayed` on teardown)
//!    instead of the reference's recursive inline drain — in a
//!    sequential packet loop the reference recursion is unreachable
//!    anyway (no concurrent arrivals); no packet loss.
//! 3. **Sink в play-колбэке.** [`crate::desync::replay_queue`]'s
//!    callback carries the injection sink as its last argument (the
//!    reference's `dpi_desync_packet_play` reaches `rawsend`
//!    globally; the injected sink cannot be captured — the drain
//!    holds the borrow across the callback).
//! 4. **`maybe_gc` / часы таймеров — привязка в петле движка
//!    (10g).** Parity places `lua_do_gc` (nfqws.c:579) and
//!    `TimerPoolRun` (nfqws.c:599-606) in the LOOP, not in
//!    `dpi_desync_packet`; the pipeline is generic over
//!    [`DesyncBackend`] — a `LuaRuntime` access would break the trait
//!    purity and the test mocks.
//! 5. **Обёртки `verdict_*_csum_fix` — отложены в слой движка
//!    (10g).** They are a send-path concern (darkmagic.c:2424-2480:
//!    on Windows a PASS without NOCSUM gets its L4 checksum fixed IN
//!    the original buffer); the `*_fix_checksum` primitives live in
//!    [`crate::checksum`]; NOCSUM is unreachable on the Windows
//!    surface (`ct_new_postnat_fix` degenerates — 4b-ii-b); the
//!    reconstruction already produces correct checksums.
//! 6. **SSID не транскрибируется** (`HAS_FILTER_SSID` — Linux-only,
//!    nfqws.h:5-6; [`DpMatchData`] has no ssid field) and the
//!    reference lanes' `extract_endpoints` calls are DEAD (src/dst
//!    never used after :2084/:2223) — both skipped.
//! 7. **UDP-ветка — честный плейсхолдер** (`VERDICT_PASS` +
//!    документированный разрыв промежуточного состояния: ядро QUIC +
//!    UDP-лэйн — UDP-единица, решение 4c(i)).
//! 8. **Семейный гейт**: паритет `!!ip == !!ip6 → PASS` ↔
//!    `family == None → PASS` ([`Dissect`] cannot carry both
//!    families); the dispatcher gate `!!ip != !!ip6` ↔
//!    `family != None`.
//! 9. **ICMP-аксессоры**: [`Dissect::icmp_type`]/[`Dissect::icmp_code`]
//!    map the reference's dereference-through-possibly-missing-pointer
//!    (UB) to `None`; the lane maps that case to the 0xFF
//!    «no ICMP filter» sentinel (IP-lane semantics).
//! 10. DLOG family dropped (4c decision 4).
//! 11. **Pool borrow discipline (6д(iii)).** The pool lives behind
//!     the shared [`ConntrackHandle`] holder (the `raw_sink`/
//!     `timer_*` pattern). Phases take SHORT borrows; the longitudinal
//!     `PlayState.track` reference is derived from a temporary
//!     prolog-phase borrow and stays alive through play/desync — that
//!     pattern is SOUND only under this invariant: **host calls happen
//!     exclusively inside desync() technique calls, and a technique
//!     call never runs while a pipeline phase holds a live derived
//!     reference other than the run's own track slot**. The run-phase
//!     host mutations (`conntrack_feed`, 6д(iii-b)) stay reference-safe
//!     via the pool's boxed entries (insert-stable, conntrack parity
//!     note 3) + the protected purge (the run track and adopted tracks
//!     survive the run's own purges, conntrack parity note 3a).

use std::time::SystemTime;

use crate::auto::HostFailPool;
use crate::conntrack::{ConnKey, ConntrackHandle, Positions, Track};
use crate::desync::{
    AutoHostlistOutcome, DesyncBackend, DesyncHandles, DesyncRun, DpMatchData, L3PROTO_ICMP,
    L3PROTO_ICMPV6, L3PROTO_TCP, L3PROTO_UDP, PlayParams, PlayState, ProfileEntry, PrologParams,
    Rdata, TailOutcome, TailRun, TcpContinuation, UDP_MAX_REASM, UdpContinuation, UdpFailContext,
    VERDICT_DROP, VERDICT_PASS, dp_find_with_index, dp_rediscovery, ipcache_get_hostname,
    lua_desync_run, pass_verdict, play_prolog, reasm_client_cancel, reasm_client_fin, replay_queue,
    tcp_packet_play, tcp_packet_tail_post, tcp_packet_tail_pre, udp_packet_play,
};
use crate::dissect::{Dissect, Family};
use crate::ipcache::IpCache;
use crate::l7::{L7Payload, L7Proto};
use crate::packet_queue::{RawPacketQueue, RawSink};
use crate::profile::DesyncProfile;
use crate::sources::hostlist_check;

/// ICMP types whose payload carries the ATTACHED packet (parity
/// desync.c:2086-2100): v4 DEST_UNREACH(3)/TIME_EXCEEDED(11)/
/// PARAMETERPROB(12)/REDIRECT(5) + v6 DST_UNREACH(1)/PACKET_TOO_BIG
/// (2)/PARAM_PROB(4). ICMP6_TIME_EXCEEDED == ICMP_TIME_EXCEEDED == 3
/// — one arm covers both (the reference comments out the duplicate).
const ICMP_ERROR_TYPES_WITH_ATTACHED: [u8; 7] = [3, 11, 12, 5, 1, 2, 4];

/// The pipeline context — the engine-owned objects the lanes and the
/// dispatcher read (divergence 1). `fail_pools`/`last_purge` run
/// parallel to `entries` (4c decision 2 — the profile-index pattern);
/// the clocks are the injectable ones (the engine loop supplies the
/// real sources — divergence 4).
pub struct PipelineCtx<'a, B> {
    /// The conntrack binding holder (parity `params.conntrack` —
    /// 6д(iii): the shared handle instead of a plain `&mut` borrow;
    /// the pool is reached through short per-phase borrows, the
    /// soundness invariant is the module-header note 11).
    pub binding: ConntrackHandle,
    /// The hostname/TTL cache (parity `params.ipcache`).
    pub ipcache: &'a mut IpCache,
    /// The resolved profiles (parity `params.desync_profiles`).
    pub entries: &'a [ProfileEntry<'a>],
    /// Auto-hostlist fail pools, parallel to `entries`.
    pub fail_pools: &'a mut [HostFailPool],
    /// Fail-pool purge rate-limit state, parallel to `entries`.
    pub last_purge: &'a mut [u64],
    /// The injected Lua surface of the `desync()` driver.
    pub backend: &'a mut B,
    /// Prolog parameters (parity the `params` prolog reads).
    pub prolog: PrologParams,
    /// TCP play parameters (parity the `params` play reads).
    pub play_params: PlayParams,
    /// Parity `params.ipcache_lifetime` (the single-entry purge).
    pub ipcache_lifetime: u64,
    /// The injected wall clock for the fail-pool expiry model
    /// (`HostFailPool` discipline — auto.rs header).
    pub now: SystemTime,
    /// The auto-hostlist learning event out-slot (10g-13 — decision 3
    /// completed): the lanes write AT MOST ONE event per packet here
    /// (the reverse and forward branches are mutually exclusive) and
    /// the engine consumes it after [`dpi_desync_packet`] returns
    /// (the registry-side append + logging live in the engine — the
    /// reference performs them inside `auto_hostlist_failed`,
    /// desync.c:506-535).
    pub auto_hostlist_out: &'a mut Option<AutoHostlistOutcome>,
    /// The desync attribution out-slot (10g-14б — the «какая
    /// стратегия сработала» answer surface): the entries index of the
    /// profile whose technique chain actually APPLIED during this
    /// packet's desync run ([`DesyncHandles::applied`]). AT MOST ONE
    /// per packet — the same last-write-wins discipline as
    /// [`PipelineCtx::auto_hostlist_out`] (replay pieces and the
    /// reasm-complete drain re-entry may overwrite; the engine counts
    /// one attribution per packet).
    pub desync_attribution_out: &'a mut Option<usize>,
}

/// Parity `dpi_desync_packet` (desync.c:2320-2326) — the SINGLE
/// packet entry: the rate-limited ipcache purge + the play at the
/// zero replay position. Returns `(verdict, modlen)` — the parity
/// `len_mod_pkt` out-parameter rides along (the engine layer reads
/// both).
///
/// Divergence 4: the parity `lua_do_gc` binds in the engine LOOP
/// (nfqws.c:579), NOT here.
pub fn dpi_desync_packet<B, S>(
    ctx: &mut PipelineCtx<'_, B>,
    sink: &mut S,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    data: &[u8],
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
    S: RawSink,
{
    // parity :2324: ipcachePurgeRateLimited(&params.ipcache,
    // params.ipcache_lifetime) — the boot clock is injected here.
    ctx.ipcache
        .purge_rate_limited(ctx.prolog.now_boot, ctx.ipcache_lifetime);
    // parity :2325: play(0, 0, 0, fwmark, ifin, ifout, NULL, ...).
    dpi_desync_packet_play(ctx, sink, 0, 0, 0, fwmark, ifin, ifout, None, data, mod_buf)
}

/// Parity `dpi_desync_packet_play` (desync.c:2279-2319) — the L4
/// dispatch. The reference NOTE (:2288): the OS can pass a wrong
/// checksum to the queue — the csum-fix wrappers are the engine
/// layer's concern (divergence 5).
///
/// This function IS the real play callback of
/// [`crate::desync::replay_queue`] (6д(ii): parity desync.c:2355 —
/// the recursion entry; divergence 2/3: the sink travels per call).
#[allow(clippy::too_many_arguments)]
pub fn dpi_desync_packet_play<B, S>(
    ctx: &mut PipelineCtx<'_, B>,
    sink: &mut S,
    replay_piece: usize,
    replay_piece_count: usize,
    reasm_offset: usize,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    tpos: Option<Positions>,
    data: &[u8],
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
    S: RawSink,
{
    // parity :2290: dissect WITH the payload length checks.
    let dis = Dissect::parse(data, false);
    // parity :2291 family gate (divergence 8).
    if !matches!(dis.family(), Family::V4 | Family::V6) {
        // parity :2317 DLOG("invalid packet - neither ipv4 or ipv6")
        // — dropped (divergence 10).
        return (VERDICT_PASS, mod_buf.len());
    }
    match dis.proto() {
        L3PROTO_TCP => tcp_branch(
            ctx,
            sink,
            replay_piece,
            replay_piece_count,
            reasm_offset,
            fwmark,
            ifin,
            ifout,
            tpos,
            &dis,
            mod_buf,
        ),
        L3PROTO_ICMP | L3PROTO_ICMPV6 => {
            dpi_desync_icmp_packet(ctx, fwmark, ifin, ifout, &dis, mod_buf)
        }
        // parity :2303-2307: the UDP lane (10e-единица UDP-1(d) —
        // divergence 7 → LANDED).
        L3PROTO_UDP => udp_branch(
            ctx,
            sink,
            replay_piece,
            replay_piece_count,
            reasm_offset,
            fwmark,
            ifin,
            ifout,
            tpos,
            &dis,
            mod_buf,
        ),
        // parity :2313-2314: any other L4 — the IP lane.
        _ => dpi_desync_ip_packet(ctx, fwmark, ifin, ifout, &dis, mod_buf),
    }
}

/// The TCP branch — parity :2298-2301: the composition
/// prolog → play → (drain) → tail, with the `desync()` call site
/// (:1713) injected as the tail executor.
#[allow(clippy::too_many_arguments)]
fn tcp_branch<B, S>(
    ctx: &mut PipelineCtx<'_, B>,
    sink: &mut S,
    replay_piece: usize,
    replay_piece_count: usize,
    reasm_offset: usize,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    tpos: Option<Positions>,
    dis: &Dissect<'_>,
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
    S: RawSink,
{
    let b_replay = replay_piece_count != 0;
    // parity :1540-1541: a failed prolog returns the initial verdict
    // (PASS — the prolog never changes it).
    // 6д(iii-a): the phase block — ONE pool borrow across
    // prolog/play/tail-pre; the run data is captured INSIDE as an
    // owned bundle and travels out; the borrow releases at scope end
    // (header note 11): the host needs the pool during the run.
    // 6д(iii-a): the `Run` payload is BOXED (`clippy::
    // large_enum_variant` — DesyncRun + Rdata are bulky; the enum
    // sits on the hot-path stack). The allocation lands on the
    // rediscover path only.
    struct PhaseRun<'a, 'd> {
        // TCP surface: decrypt_data = None (parity :1713) — the 'd
        // region is shared with the Rdata payload (covariant slice).
        run: DesyncRun<'a, 'd>,
        b_incoming: bool,
        rdata: Rdata<'d>,
        /// 10g-14б: the resolved profile index (captured at the run
        /// entry — `ps.dp_index`, ALWAYS present after a successful
        /// prolog; the Option rides defensively).
        profile: Option<usize>,
    }
    enum Phase<'a, 'd> {
        Drop { reasm: bool },
        Verdict(u8),
        Run(Box<PhaseRun<'a, 'd>>),
    }

    let phase = {
        let mut binding_b = ctx.binding.borrow_mut();
        let Some(ps) = play_prolog(
            &mut binding_b.pool,
            ctx.entries,
            ctx.ipcache,
            &ctx.prolog,
            dis,
            tpos,
            b_replay,
            ifin,
            ifout,
            fwmark,
        ) else {
            return (VERDICT_PASS, mod_buf.len());
        };
        let res = tcp_packet_play(
            ps,
            replay_piece_count,
            fwmark,
            ifin,
            ifout,
            dis,
            &ctx.play_params,
            ctx.entries,
            ctx.fail_pools,
            ctx.last_purge,
            ctx.now,
            sink,
        );
        // 10g-13: surface the registry-side event BEFORE the
        // continuation match (every arm — including Drop — carries the
        // event; the reference fires `auto_hostlist_failed` inside the
        // play regardless of the verdict).
        if let Some(ev) = res.auto_hostlist {
            *ctx.auto_hostlist_out = Some(ev);
        }
        match res.continuation {
            TcpContinuation::Drop => Phase::Drop {
                reasm: res.reasm_replay,
            },
            TcpContinuation::Rediscover { ps, rdata } => {
                // tail-pre — the borrow is STILL LIVE (rediscovery
                // touches the track through `ps.track`).
                match tcp_packet_tail_pre(
                    TcpContinuation::Rediscover { ps, rdata },
                    b_replay,
                    dis,
                    ctx.entries,
                    ctx.ipcache,
                    ctx.prolog.cache_hostname,
                    ctx.prolog.now_boot,
                    sink,
                ) {
                    TailOutcome::Verdict(v) => Phase::Verdict(v),
                    TailOutcome::Run(run) => {
                        let TailRun { ps, rdata } = *run;
                        // 6д(iii-a) run entry: capture the owned
                        // bundle, KILL the play state (the
                        // longitudinal track reference dies with it —
                        // NLL ends the pool borrow at `drop`).
                        let run_bundle = DesyncRun::from_ps(&ps);
                        let b_incoming = ps.b_reverse_fixed;
                        // 10g-14б: the profile index rides the bundle
                        // (the track reference dies with the play
                        // state — the index is a Copy scalar).
                        let profile = ps.dp_index;
                        drop(ps);
                        Phase::Run(Box::new(PhaseRun {
                            run: run_bundle,
                            b_incoming,
                            rdata,
                            profile,
                        }))
                    }
                }
            }
        }
        // binding_b releases HERE — the host may borrow during the run.
    };
    match phase {
        Phase::Drop { reasm } => {
            // parity :1692-1693 + divergence 2: the reasm-complete
            // drain runs HERE — the pool borrow is dead in this arm
            // (the drain re-borrows; the `PlayState` was consumed by
            // the play).
            if reasm {
                drain_reasm_complete(ctx, sink, dis, mod_buf);
            }
            // parity :1695: the RAW DROP — the `pass:` shield is
            // bypassed.
            (VERDICT_DROP, mod_buf.len())
        }
        Phase::Verdict(v) => (v, mod_buf.len()),
        Phase::Run(phase_run) => {
            let PhaseRun {
                run,
                b_incoming,
                rdata,
                profile,
            } = *phase_run;
            // parity :1713: the `desync()` call site — handles from
            // the pipeline scope, the pool-aware driver with the
            // binding (6д(iii-a)).
            // parity: `mod_len` captured BEFORE the buffer moves in.
            let mod_len = mod_buf.len();
            let mut handles = DesyncHandles {
                server: ctx.play_params.server,
                ifin,
                ifout,
                replay_piece,
                replay_piece_count,
                reasm_offset,
                mod_buf,
                mod_len,
                // 10g-14б: the attribution output starts clean.
                applied: false,
            };
            let verdict = lua_desync_run(
                ctx.backend,
                run,
                dis,
                b_incoming,
                &mut handles,
                rdata.as_bytes(),
                &ctx.binding,
            );
            // 10g-14б: attribute the packet to the profile whose
            // technique chain APPLIED (the engine counts).
            if handles.applied
                && let Some(p) = profile
            {
                *ctx.desync_attribution_out = Some(p);
            }
            // parity :1715-1716: the pass shield.
            (tcp_packet_tail_post(b_incoming, verdict), handles.mod_len)
        }
    }
}

/// The UDP branch — parity :2298-2307 dispatch + the composition
/// prolog → [`udp_packet_play`] → the `rediscover_cancel:` tail
/// (desync.c:2050-2058): label cancel → [`dp_rediscovery`] (failure →
/// `goto pass` with the prolog verdict through the shield) → the
/// `desync()` run with rdata NULL/0 and the `decrypt_data` slice
/// (:2056) → the pass shield (:2058).
///
/// Divergences: the TCP branch notes 1-5 apply (pool borrow discipline,
/// the boxed run payload, the drain placement); additionally:
///
/// 1. The `defrag` scratch is the LANE frame's stack (parity :1912) —
///    the hello slice inside it must outlive the desync call
///    (decision 6), so the buffer is declared OUTSIDE the phase block
///    and the slice rides [`DesyncRun::decrypt_data`].
/// 2. The reasm-complete drain (decision 5 — the TCP divergence 6
///    model): the bReqFull path reports [`UdpPlayResult::reasm_replay`]
///    and returns the RAW DROP; the drain runs in the Drop arm.
/// 3. The RAW DROP verdict maps `ct_new_postnat_fix` (:1995/:2026) —
///    the Linux-only postnat workaround is dropped (module-header
///    note 1; the TCP :1695 precedent), the base verdict is
///    [`VERDICT_DROP`].
#[allow(clippy::too_many_arguments)]
fn udp_branch<B, S>(
    ctx: &mut PipelineCtx<'_, B>,
    sink: &mut S,
    replay_piece: usize,
    replay_piece_count: usize,
    reasm_offset: usize,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    tpos: Option<Positions>,
    dis: &Dissect<'_>,
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
    S: RawSink,
{
    let b_replay = replay_piece_count != 0;
    // parity :1912: `uint8_t defrag[UDP_MAX_REASM]` — the lane frame
    // stack (decision 6: the hello slice lives until the desync call).
    let mut defrag = [0u8; UDP_MAX_REASM];

    // The phase-block shape mirrors [`tcp_branch`] (6д(iii-a)): the run
    // data is captured inside as an owned bundle and travels out; the
    // borrow releases at scope end (header note 11). The UDP run has
    // NO rdata (parity :2056 NULL/0) — the bundle carries the
    // `decrypt_data` slice instead.
    struct PhaseRun<'a, 'd> {
        run: DesyncRun<'a, 'd>,
        b_incoming: bool,
        /// 10g-14б: the resolved profile index (the run-entry
        /// capture — `ps.dp_index`).
        profile: Option<usize>,
    }
    enum Phase<'a, 'd> {
        Drop { reasm: bool },
        Verdict(u8),
        Run(Box<PhaseRun<'a, 'd>>),
    }

    let phase = {
        let mut binding_b = ctx.binding.borrow_mut();
        let Some(ps) = play_prolog(
            &mut binding_b.pool,
            ctx.entries,
            ctx.ipcache,
            &ctx.prolog,
            dis,
            tpos,
            b_replay,
            ifin,
            ifout,
            fwmark,
        ) else {
            // parity :1908-1909: a failed prolog returns ps.verdict
            // (PASS — the prolog never changes it).
            return (VERDICT_PASS, mod_buf.len());
        };
        let res = udp_packet_play(
            ps,
            replay_piece_count,
            fwmark,
            ifin,
            ifout,
            dis,
            &ctx.play_params,
            ctx.ipcache,
            ctx.prolog.cache_hostname,
            ctx.prolog.now_boot,
            &mut defrag,
            sink,
        );
        match res.continuation {
            UdpContinuation::Drop => Phase::Drop {
                reasm: res.reasm_replay,
            },
            UdpContinuation::Rediscover { mut ps, decrypt } => {
                // parity :2051: `reasm_client_cancel(ps.ctrack)` —
                // divergence 1/3 of the lane: the collapsed slot holds
                // the track in both modes; the reference `ctrack` is
                // NULL in replay → the explicit `!b_replay` gate.
                if !b_replay && let Some(tr) = ps.track.as_deref_mut() {
                    reasm_client_cancel(tr, sink);
                }
                // parity :2053-2054: rediscovery; failure → `goto pass`
                // with the prolog verdict through the shield. The
                // `process_udp_fail` context (parity :1508-1509 — 4c
                // decision 9; the TCP surface never reaches the gate).
                let mut udp_outcome: Option<AutoHostlistOutcome> = None;
                let ok = dp_rediscovery(
                    &mut ps,
                    dis,
                    ctx.entries,
                    ctx.ipcache,
                    ctx.prolog.cache_hostname,
                    ctx.prolog.now_boot,
                    Some(UdpFailContext {
                        server: ctx.play_params.server,
                        fail_pools: ctx.fail_pools,
                        now: ctx.now,
                        outcome: &mut udp_outcome,
                    }),
                );
                // 10g-13: surface the outcome to the engine out-slot
                // (decision 3 completed — the registry-side append +
                // logging live in the engine).
                if udp_outcome.is_some() {
                    *ctx.auto_hostlist_out = udp_outcome;
                }
                if !ok {
                    // parity :2054 + :2058: the prolog verdict through
                    // the pass shield (ps.verdict = PASS — parity
                    // :1287; nothing mutates it on this path).
                    Phase::Verdict(pass_verdict(ps.b_reverse_fixed, ps.verdict))
                } else {
                    // parity :2056: the desync() call site — rdata
                    // NULL/0, `decrypt_data` rides the bundle. Capture
                    // the bundle and KILL the play state (the
                    // longitudinal track reference dies with it —
                    // header note 11).
                    let mut run_bundle = DesyncRun::from_ps(&ps);
                    run_bundle.decrypt_data = decrypt;
                    let b_incoming = ps.b_reverse_fixed;
                    // 10g-14б: the profile index rides the bundle.
                    let profile = ps.dp_index;
                    drop(ps);
                    Phase::Run(Box::new(PhaseRun {
                        run: run_bundle,
                        b_incoming,
                        profile,
                    }))
                }
            }
        }
        // binding_b releases HERE — the host may borrow during the run.
    };
    match phase {
        Phase::Drop { reasm } => {
            // parity :1990-1994 (decision 5): the reasm-complete drain
            // runs HERE — the pool borrow is dead in this arm (the
            // drain re-borrows; the `PlayState` was consumed by the
            // play). The partial path (reasm = false) keeps the session
            // — parity :2026.
            if reasm {
                drain_reasm_complete(ctx, sink, dis, mod_buf);
            }
            // parity :1995/:2026: the RAW DROP — the `pass:` shield is
            // bypassed (divergence 3 — the postnat workaround dropped).
            (VERDICT_DROP, mod_buf.len())
        }
        Phase::Verdict(v) => (v, mod_buf.len()),
        Phase::Run(phase_run) => {
            let PhaseRun {
                run,
                b_incoming,
                profile,
            } = *phase_run;
            // parity :2056: the `desync()` call site — handles from the
            // pipeline scope; rdata = NULL/0 (parity `NULL, 0`).
            // parity: `mod_len` captured BEFORE the buffer moves in.
            let mod_len = mod_buf.len();
            let mut handles = DesyncHandles {
                server: ctx.play_params.server,
                ifin,
                ifout,
                replay_piece,
                replay_piece_count,
                reasm_offset,
                mod_buf,
                mod_len,
                // 10g-14б: the attribution output starts clean.
                applied: false,
            };
            let verdict = lua_desync_run(
                ctx.backend,
                run,
                dis,
                b_incoming,
                &mut handles,
                &[],
                &ctx.binding,
            );
            // 10g-14б: attribute the packet to the profile whose
            // technique chain APPLIED (the engine counts).
            if handles.applied
                && let Some(p) = profile
            {
                *ctx.desync_attribution_out = Some(p);
            }
            // parity :2058: the pass shield.
            (tcp_packet_tail_post(b_incoming, verdict), handles.mod_len)
        }
    }
}

/// The reasm-complete drain (parity :1692-1693; divergence 2): detach
/// the track's delayed queue, replay it through the REAL pipeline
/// entry, then finish the session.
fn drain_reasm_complete<B, S>(
    ctx: &mut PipelineCtx<'_, B>,
    sink: &mut S,
    dis: &Dissect<'_>,
    mod_buf: &mut [u8],
) where
    B: DesyncBackend,
    S: RawSink,
{
    // Detach FIRST — the track borrow (and with it the pool borrow)
    // ends before the callback captures the context (divergence 2).
    let mut q = match ctx.binding.borrow_mut().pool.double_search_mut(dis) {
        Some((_key, tr, _)) => std::mem::take(&mut tr.delayed),
        // the track vanished between the play and the drain — parity
        // holds `ps.ctrack` (always set on this path); unreachable in
        // practice, the empty queue is the safe shape.
        None => RawPacketQueue::default(),
    };
    // parity :2355: the real play callback — the pipeline entry. The
    // sink travels per call (divergence 3). `replay_queue` takes the
    // callback by value (rebinds it `mut`), so the local needs none.
    let play = |i: usize,
                count: usize,
                offset: usize,
                fwmark_orig: u32,
                ifin: Option<&str>,
                ifout: Option<&str>,
                tpos: Option<&Positions>,
                packet: &[u8],
                mb: &mut [u8],
                sk: &mut S| {
        dpi_desync_packet_play(
            ctx,
            sk,
            i,
            count,
            offset,
            fwmark_orig,
            ifin,
            ifout,
            tpos.copied(),
            packet,
            mb,
        )
    };
    let _ = replay_queue(sink, &mut q, play, mod_buf);
    // parity :1693: finish the session (the queue flush inside is a
    // no-op — the drain emptied the detached copy; nested pushes
    // landed in `tr.delayed` — divergence 2).
    if let Some((_key, tr, _)) = ctx.binding.borrow_mut().pool.double_search_mut(dis) {
        reasm_client_fin(tr, sink);
    }
}

/// Parity `dpi_desync_icmp_packet` (desync.c:2063-2203) — the ICMP
/// lane: conntrack-backed (the attached packet of an error message
/// finds the base connection), `tpos=NULL`, `rdata=NULL/0`.
///
/// Divergences: 6/8/9 (SSID / dead `extract_endpoints` / family gate
/// / ICMP accessors) + the hostlist gate reads the `bCheckDone`
/// cache READ-ONLY (parity :2175-2186 — no write-back, unlike the
/// TCP lane) and tracks no `excluded` (the reference passes NULL).
#[allow(clippy::too_many_arguments)]
pub fn dpi_desync_icmp_packet<B>(
    ctx: &mut PipelineCtx<'_, B>,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    dis: &Dissect<'_>,
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
{
    // parity :2072: the additional safety check (divergence 8).
    if !matches!(dis.family(), Family::V4 | Family::V6) {
        return (VERDICT_PASS, mod_buf.len());
    }

    let mut l7payload = L7Payload::Icmp;
    let mut b_reverse = false;
    let mut track: Option<&mut Track> = None;
    // 6д(iii-a): ONE pool borrow across the search + the gates + the
    // ps build — the track reference dies at the run entry (below;
    // header note 11). The run-slot key travels with it.
    let mut binding_b = ctx.binding.borrow_mut();
    let mut track_key: Option<ConnKey> = None;
    let mut dp: Option<&DesyncProfile> = None;
    let mut dp_index: Option<usize> = None;

    // parity :2086-2128: the attached packet — error types only;
    // dissected WITHOUT the payload length checks (can be partial,
    // parity :2105).
    let attached = match dis.icmp_type() {
        Some(t) if ICMP_ERROR_TYPES_WITH_ATTACHED.contains(&t) => dis.payload(),
        _ => &[][..],
    };
    if !attached.is_empty() {
        let adis = Dissect::parse(attached, true);
        if matches!(adis.family(), Family::V4 | Family::V6) {
            // parity :2110: the attached family sets the payload type.
            l7payload = if matches!(adis.family(), Family::V4) {
                L7Payload::Ipv4
            } else {
                L7Payload::Ipv6
            };
            // parity :2113-2123: conntrack hit — INVERT the direction
            // (they are answering to this packet); RELATED icmp runs
            // within the base connection profile. The search rides
            // the held borrow (header note 11) — the track reference
            // lives until the run entry.
            if let Some((key, tr, reverse)) = binding_b.pool.double_search_mut(&adis) {
                b_reverse = !reverse;
                // parity :2118-2122: `ctrack->dp` — the profile cache
                // (the index form, Track docs). Read BEFORE `tr` is
                // moved into `track` below.
                dp_index = tr.dp_index;
                dp = dp_index.and_then(|i| ctx.entries.get(i).map(|e| e.profile));
                track = Some(tr);
                track_key = Some(key);
            }
        }
        // parity :2107 DLOG("attached packet is invalid") — dropped.
    }

    // parity :2130: the direction resolution (no track → the ifin
    // heuristic, assigned back to `b_reverse`).
    let server = ctx.play_params.server;
    let b_reverse_fixed = if track.is_some() {
        b_reverse ^ server
    } else {
        b_reverse = ifin.is_some_and(|s| !s.is_empty()) && ifout.is_none_or(|s| s.is_empty());
        b_reverse
    };
    // divergence 6: the SSID search (:2132-2144) — not transcribed.

    // parity :2146-2158: the hostname — the track first, then the
    // cache (dst, then src). OWNED (clone): a `&str` into the track
    // would keep `track` immutably borrowed across the dp-write-back
    // (`track.as_deref_mut()`, parity :2170-2171) — the reference
    // holds a raw `char *` and sees no aliasing. One clone per ICMP
    // packet with a hostname; the reference does the same string work.
    let mut hostname: Option<String> = None;
    let mut hostname_is_ip = false;
    if let Some(tr) = track.as_ref()
        && let Some(h) = tr.hostname.as_deref()
    {
        hostname = Some(h.to_owned());
        hostname_is_ip = tr.hostname_is_ip;
    }
    if hostname.is_none() {
        for addr in [dis.dst_addr(), dis.src_addr()].into_iter().flatten() {
            if let Some((h, is_ip)) =
                ipcache_get_hostname(ctx.ipcache, addr, ctx.prolog.cache_hostname)
            {
                hostname = Some(h.to_owned());
                hostname_is_ip = is_ip;
                break;
            }
        }
    }

    // parity :2160-2172: the profile resolution + the write-back
    // (the write-back runs BEFORE the NULL check — parity :2170-2171).
    if dp.is_none() {
        let m = DpMatchData {
            l3proto: dis.proto(),
            ip: dis.dst_addr(),
            ipr: dis.src_addr(),
            hostname: hostname.as_deref(),
            // parity quirk (prolog note 2): the 11th dp_find argument
            // (bNoSubdom) receives hostname_is_ip.
            b_no_subdom: hostname_is_ip,
            l7proto: L7Proto::Unknown,
            fwmark,
            port: 0,
            // divergence 9: an unparsed L4 maps to the 0xFF sentinel.
            icmp_type: dis.icmp_type().unwrap_or(0xFF),
            icmp_code: dis.icmp_code().unwrap_or(0xFF),
            process_name: track.as_ref().and_then(|tr| tr.process_name.as_deref()),
        };
        match dp_find_with_index(ctx.entries, &m) {
            Some((idx, found)) => {
                dp = Some(found);
                dp_index = Some(idx);
                if let Some(tr) = track.as_deref_mut() {
                    tr.dp_index = Some(idx);
                }
            }
            None => {
                // parity :2170: the write-back runs first (NULL).
                if let Some(tr) = track.as_deref_mut() {
                    tr.dp_index = None;
                }
                // parity :2171 «should never happen» → PASS.
                return (VERDICT_PASS, mod_buf.len());
            }
        }
    }

    // parity :2173-2187: the auto-hostlist gate — the `bCheckDone`
    // cache is READ-ONLY here; no cache (or no track) → check now.
    if let (Some(host), Some(idx)) = (hostname.as_ref(), dp_index)
        && ctx.entries[idx].profile.hostlist_auto.is_some()
    {
        let cached = track
            .as_ref()
            .map(|tr| (tr.b_check_done, tr.b_check_result));
        match cached {
            Some((true, result)) => {
                if !result {
                    // parity :2177-2178: negcheck.
                    return (VERDICT_PASS, mod_buf.len());
                }
            }
            _ => {
                let lists = &ctx.entries[idx].lists;
                let res = hostlist_check(lists.hl_include, lists.hl_exclude, host, hostname_is_ip);
                if !res.matched {
                    // parity :2184-2185: negcheck.
                    return (VERDICT_PASS, mod_buf.len());
                }
            }
        }
    }

    // parity :2189-2192: the target address by the fixed direction.
    let sdip = if b_reverse_fixed {
        dis.src_addr()
    } else {
        dis.dst_addr()
    };

    // parity :2194-2196: `desync()` — the hand-built play state (the
    // lane does NOT run the prolog), tpos=NULL, rdata=NULL/0.
    let l7proto = track.as_ref().map_or(L7Proto::Unknown, |tr| tr.l7proto);
    let ps = PlayState {
        verdict: VERDICT_PASS,
        b_reverse,
        b_reverse_fixed,
        sdip,
        sdport: 0,
        host: hostname.unwrap_or_default(),
        l7proto,
        l7payload,
        fwmark,
        dp: dp.expect("the gates above resolve dp"),
        dp_index,
        tpos: None,
        track,
        // 6д(iii-a): выставляется на сайте поиска (:2113-2123).
        track_key,
    };
    // parity :2194-2196: the run entry — 6д(iii-a): capture the owned
    // bundle, KILL the play state (the longitudinal track reference
    // dies with it — NLL ends the pool borrow), RELEASE the RefCell
    // (the host may borrow during the run), then run the driver.
    let run = DesyncRun::from_ps(&ps);
    let b_incoming = ps.b_reverse_fixed;
    drop(ps);
    drop(binding_b);
    // parity: `mod_len` is the buffer length captured BEFORE the
    // buffer reference moves into the handles (Rust move semantics;
    // the reference reads `len` off the same buffer).
    let mod_len = mod_buf.len();
    let mut handles = DesyncHandles {
        server,
        ifin,
        ifout,
        replay_piece: 0,
        replay_piece_count: 0,
        reasm_offset: 0,
        mod_buf,
        mod_len,
        // 10g-14б: the attribution output starts clean.
        applied: false,
    };
    let verdict = lua_desync_run(
        ctx.backend,
        run,
        dis,
        b_incoming,
        &mut handles,
        &[],
        &ctx.binding,
    );
    // 10g-14б: attribute the packet to the resolved profile whose
    // technique chain APPLIED (the engine counts).
    if handles.applied
        && let Some(p) = dp_index
    {
        *ctx.desync_attribution_out = Some(p);
    }
    (verdict, handles.mod_len)
}

/// Parity `dpi_desync_ip_packet` (desync.c:2208-2276) — the IP lane:
/// NO conntrack («conntrack is unsupported», :2206), the ifin
/// direction heuristic, the `dp_find` sentinels 0/0xFF/0xFF, the
/// hostlist gate without a cache. `l7payload`/`l7proto` = UNKNOWN,
/// `ctrack`/`tpos`/`rdata` = NULL/0.
#[allow(clippy::too_many_arguments)]
pub fn dpi_desync_ip_packet<B>(
    ctx: &mut PipelineCtx<'_, B>,
    fwmark: u32,
    ifin: Option<&str>,
    ifout: Option<&str>,
    dis: &Dissect<'_>,
    mod_buf: &mut [u8],
) -> (u8, usize)
where
    B: DesyncBackend,
{
    // parity :2217: the additional safety check (divergence 8).
    if !matches!(dis.family(), Family::V4 | Family::V6) {
        return (VERDICT_PASS, mod_buf.len());
    }
    // divergence 6: the SSID search (:2224-2234) / the dead
    // `extract_endpoints` (:2223) — not transcribed.

    // parity :2236-2243: the hostname — cache only (no track).
    let mut hostname: Option<&str> = None;
    let mut hostname_is_ip = false;
    for addr in [dis.dst_addr(), dis.src_addr()].into_iter().flatten() {
        if let Some((h, is_ip)) = ipcache_get_hostname(ctx.ipcache, addr, ctx.prolog.cache_hostname)
        {
            hostname = Some(h);
            hostname_is_ip = is_ip;
            break;
        }
    }

    // parity :2244-2252: the profile resolution — no write-back
    // (no ctrack); «should never happen» failure → PASS.
    let m = DpMatchData {
        l3proto: dis.proto(),
        ip: dis.dst_addr(),
        ipr: dis.src_addr(),
        hostname,
        b_no_subdom: hostname_is_ip,
        l7proto: L7Proto::Unknown,
        fwmark,
        port: 0,
        icmp_type: 0xFF,
        icmp_code: 0xFF,
        process_name: None,
    };
    let Some((idx, dp)) = dp_find_with_index(ctx.entries, &m) else {
        return (VERDICT_PASS, mod_buf.len());
    };

    // parity :2253-2262: the auto-hostlist gate (no cache).
    if let Some(host) = hostname
        && dp.hostlist_auto.is_some()
    {
        let lists = &ctx.entries[idx].lists;
        let res = hostlist_check(lists.hl_include, lists.hl_exclude, host, hostname_is_ip);
        if !res.matched {
            // parity :2259-2260: negcheck.
            return (VERDICT_PASS, mod_buf.len());
        }
    }

    // parity :2264: the direction — the ifin heuristic.
    let b_reverse = ifin.is_some_and(|s| !s.is_empty()) && ifout.is_none_or(|s| s.is_empty());
    // parity :2266-2269: the target address.
    let sdip = if b_reverse {
        dis.src_addr()
    } else {
        dis.dst_addr()
    };

    // parity :2271-2273: `desync()` — no conntrack, L7P_UNKNOWN.
    let ps = PlayState {
        verdict: VERDICT_PASS,
        b_reverse,
        // the IP lane has no fixed variant — `bReverse` IS the
        // incoming flag (parity :2272).
        b_reverse_fixed: b_reverse,
        sdip,
        sdport: 0,
        host: hostname.unwrap_or_default().to_owned(),
        l7proto: L7Proto::Unknown,
        l7payload: L7Payload::Unknown,
        fwmark,
        dp,
        dp_index: Some(idx),
        tpos: None,
        track: None,
        // 6д(iii-a): лэйн без conntrack — ключа нет (паритет
        // `ctx->ctrack == NULL`).
        track_key: None,
    };
    // parity: `mod_len` captured BEFORE the buffer moves into handles.
    let mod_len = mod_buf.len();
    let mut handles = DesyncHandles {
        server: ctx.play_params.server,
        ifin,
        ifout,
        replay_piece: 0,
        replay_piece_count: 0,
        reasm_offset: 0,
        mod_buf,
        mod_len,
        // 10g-14б: the attribution output starts clean.
        applied: false,
    };
    // 6д(iii-a): рантайм-бандл (лэйн без conntrack — пул не
    // заимствуется, убийство не требуется).
    let run = DesyncRun::from_ps(&ps);
    let verdict = lua_desync_run(
        ctx.backend,
        run,
        dis,
        b_reverse,
        &mut handles,
        &[],
        &ctx.binding,
    );
    // 10g-14б: attribute the packet to the resolved profile whose
    // technique chain APPLIED (the engine counts).
    if handles.applied {
        *ctx.desync_attribution_out = Some(idx);
    }
    (verdict, handles.mod_len)
}

#[cfg(test)]
mod tests;
