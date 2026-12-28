//! Conntrack pool — parity `conntrack.c` / `conntrack_base.h`
//! (zapret2 @ `b2be05b5b98`).
//!
//! Clean room (D-26/D-40): an independent transcription of the
//! connection-tracking semantics the desync engine consumes —
//! connection keys, the TCP SYN/ESTABLISHED/FIN state machine,
//! per-direction sequence-position bookkeeping (retransmission
//! detection), byte/packet counters, inactivity purge and entry
//! drop. The reference header itself says: «this conntrack is not
//! bullet-proof — it's designed to satisfy dpi desync needs only».
//!
//! Scope of this unit (10e-единца 2): the pool, the state machine,
//! positions, counters, purge/drop/double-search. The engine CACHE
//! group (`incoming_ttl`/`hostname`/`hostname_is_ip`/`dp` cache) was
//! added in 10e-единца 4b-ii for the play_prolog IP-cache flow; the
//! auto-hostlist group (`req_retrans_counter`/
//! `failure_detect_finalized`/`hostname_ah_check`/`l7proto_discovered`)
//! and the reasm/delayed group (`reasm_client*`/`delayed`) landed in
//! 10e-единца 4c(i). Deliberately still NOT modelled here (later
//! units): the hostlist check cache (`bCheck*` — 4d) and the Lua
//! registry refs (`lua_state`/`lua_instance_cutoff` — ед.6;
//! `lua_instance_cutoff` landed as plain storage in 6а, `lua_state`
//! is write-only in the reference — not transcribed). The process
//! name field landed as storage; its WRITER (the live applist
//! resolver seam — [`ApplistResolver`]) is 10g-6б.
//!
//! Parity notes:
//!
//! 1. **Clock injection.** The reference reads `boottime()` (seconds)
//!    directly; Aeris takes `now_boot: u64` (boot seconds) as a
//!    parameter on `feed`/`purge` — determinism for tests, same unit.
//!    The reference's `boottime()==0` guard (purge no-op) has no
//!    analogue: the injected clock is the caller's contract.
//! 2. **`t_last`/`t_start` are whole seconds** (the reference keeps a
//!    `timespec` but every comparison uses `tv_sec` only).
//! 3. **uthash → `HashMap`.** The reference hashes `t_conn` (BER hash);
//!    direction lookup is: direct key, then the key with src/dst and
//!    ports swapped (`bReverse`). Aeris uses a `HashMap<ConnKey,
//!    Box<Track>>` and the identical two-step lookup — structural
//!    divergence only, semantics equal. The `Box` layer (6д(iii)):
//!    the std `HashMap` MOVES its entries on a rehash-grow, while
//!    uthash entries keep stable addresses (bucket array → heap
//!    nodes) — the reference hands out raw `t_ctrack *` pointers that
//!    survive inserts. The boxed value restores that stability for
//!    the references the pipeline holds across a desync run (the
//!    host `conntrack_feed` may insert mid-run). Removal stays the
//!    only dangling risk — covered by the purge protection invariant
//!    below (6д(iii) soundness discipline).
//!    3a. **Purge protection + report (6д(iii)).** [`ConntrackPool::
//!    purge_protected`] keeps the listed `lua_state_id`s alive and
//!    [`ConntrackPool::purge`] reports the removed ids (the runtime
//!    drops the stale `lua_state` registry tables — the reference
//!    unrefs them at track free, conntrack.c:41). The reference's
//!    mid-run purge can free the track the running technique still
//!    points at (`ctx->ctrack` — latent UB there); the protected
//!    purge is the sound transcription: a run's track (and any track
//!    a technique adopts via `conntrack_feed`) survives the run's
//!    own purges and dies at the next unprotected one. The in-place
//!    reset on a NEW connection attempt over a tracked 5-tuple
//!    (parity :194-207) keeps the box — a live reference sees the
//!    fresh state instead of dangling (safer-direction divergence).
//! 4. **TCP flags byte.** The reference uses the `struct tcphdr`
//!    bitfields (`th_flags` packed byte: bit0 FIN, bit1 SYN, bit2
//!    RST, bit3 PSH, bit4 ACK, bit5 URG) and strict masks: SYN-only
//!    and SYN|ACK-only segments (`tcp_syn_segment`/`tcp_synack_segment`,
//!    darkmagic.c:94-103). [`Dissect::tcp_flags`] exposes the byte.
//! 5. **Ports host-ordered, addresses network-ordered** (parity
//!    `extract_ports`/`ConntrackExtractConn`): ports go through
//!    `ntohs` into the key; addresses stay raw bytes.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::dissect::{Dissect, Family, IpAddrView};
use crate::l7::{L7Payload, L7Proto};
use crate::packet_queue::RawPacketQueue;
use crate::reasm::Reassemble;

/// Default SYN-stage inactivity timeout, seconds (parity:
/// conntrack_base.h:6).
pub const TIMEOUT_SYN_DEFAULT: u32 = 60;
/// Default ESTABLISHED inactivity timeout, seconds (parity:
/// conntrack_base.h:8).
pub const TIMEOUT_ESTABLISHED_DEFAULT: u32 = 300;
/// Default FIN inactivity timeout, seconds (parity:
/// conntrack_base.h:7).
pub const TIMEOUT_FIN_DEFAULT: u32 = 60;
/// Default UDP inactivity timeout, seconds (parity:
/// conntrack_base.h:9).
pub const TIMEOUT_UDP_DEFAULT: u32 = 60;
/// Default purge interval, seconds (parity: nfqws.c:3608 hardcode 10).
pub const PURGE_INTERVAL_DEFAULT: u64 = 10;

/// IPPROTO values used by the conntrack key (IANA).
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// TCP flag bits inside the packed flags byte.
const TH_FIN: u8 = 0x01;
const TH_SYN: u8 = 0x02;
const TH_RST: u8 = 0x04;
const TH_ACK: u8 = 0x10;
/// Bits the reference masks before the strict SYN/SYNACK compares.
const TH_MASK: u8 = TH_FIN | TH_SYN | TH_RST | 0x08 /* PSH */ | TH_ACK | 0x20 /* URG */;

/// RFC 7323 hard limit (parity: `scale<14 ? scale : 14`).
const SCALE_MAX: u8 = 14;

/// Retransmission counter stop value (parity `RETRANS_COUNTER_STOP`,
/// conntrack.h:30 — `(uint8_t)-1`).
pub const RETRANS_COUNTER_STOP: u8 = 255;

/// Delayed raw-packet queue limit of a track (parity
/// `RAW_PACKET_QUEUE_DELAYED_MAX`, conntrack.h:32; initialised by
/// `ConntrackInitTrack`, conntrack.c:118).
pub const RAW_PACKET_QUEUE_DELAYED_MAX: usize = 64;

/// L4 transport of a tracked connection (parity: only TCP/UDP are
/// tracked; anything else fails [`ConnKey::extract`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4 {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Connection key — parity `t_conn` (hashes as the whole struct).
///
/// Ports are HOST-ordered (parity `extract_ports`), addresses keep
/// network byte order. The reference stores `l3proto`/`l4proto` as
/// IPPROTO numbers; Aeris uses typed enums with the same information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey {
    family: Family,
    l4: L4,
    src: IpAddrView,
    dst: IpAddrView,
    sport: u16,
    dport: u16,
}

impl ConnKey {
    /// Extract from a dissected packet — parity
    /// `ConntrackExtractConn(&conn, false, dis)`: fails when the L3
    /// family is unknown or L4 is neither TCP nor UDP.
    pub fn extract(dis: &Dissect<'_>) -> Option<Self> {
        let (family, src, dst) = match dis.family() {
            Family::V4 | Family::V6 => (dis.family(), dis.src_addr()?, dis.dst_addr()?),
            Family::None => return None,
        };
        let l4 = match dis.proto() {
            IPPROTO_TCP => L4::Tcp,
            IPPROTO_UDP => L4::Udp,
            _ => return None,
        };
        let (sport, dport) = match l4 {
            L4::Tcp => dis.tcp_ports()?,
            L4::Udp => dis.udp_ports()?,
        };
        Some(Self {
            family,
            l4,
            src,
            dst,
            sport,
            dport,
        })
    }

    /// The swapped key (parity `connswap`: src↔dst, sport↔dport;
    /// l3/l4 protocols unchanged).
    pub fn swap(&self) -> Self {
        Self {
            family: self.family,
            l4: self.l4,
            src: self.dst,
            dst: self.src,
            sport: self.dport,
            dport: self.sport,
        }
    }

    /// The L4 protocol number stored into `pos.ipproto` (parity).
    pub fn ipproto(&self) -> u8 {
        match self.l4 {
            L4::Tcp => IPPROTO_TCP,
            L4::Udp => IPPROTO_UDP,
        }
    }

    // -- 10g-6б accessors (the applist lookup input — the fields
    // stay private; the seam reads through these) --------------

    /// The address family.
    pub fn family(&self) -> Family {
        self.family
    }

    /// The L4 protocol.
    pub fn l4(&self) -> L4 {
        self.l4
    }

    /// The source address view (NETWORK order — parity note 5).
    pub fn src(&self) -> IpAddrView {
        self.src
    }

    /// The destination address view (NETWORK order — parity note 5).
    pub fn dst(&self) -> IpAddrView {
        self.dst
    }

    /// The source port (HOST order — parity `extract_ports`).
    pub fn sport(&self) -> u16 {
        self.sport
    }

    /// The destination port (HOST order — parity `extract_ports`).
    pub fn dport(&self) -> u16 {
        self.dport
    }
}

/// The live-applist resolver seam (10g-6б — D-g33): the pool calls
/// it at track CREATION and at the re-init reset branches (parity
/// `ConntrackInitTrack` conntrack.c:123-129 — the resolver's
/// PRESENCE in the pool IS the `applist_present` gate, «do not
/// waste cpu if not»; the engine wires it from the args — D-g36).
/// The production implementation lives in `applist_live`
/// ([`crate::applist_live::ApplistLive`]); the tests use a fake.
pub trait ApplistResolver {
    /// The normalized process name for the connection (parity
    /// `app_process_for_conn` — `None` = unknown; the ports ride
    /// HOST order, the resolver converts at the table boundary).
    fn process_for_conn(&mut self, key: &ConnKey, now_boot: u64) -> Option<String>;
}

/// Connection state — parity `t_connstate` (SYN=0 is the default;
/// SYN covers «SYN or SYN/ACK received», FIN covers «FIN or RST»).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnState {
    /// SYN stage (default).
    #[default]
    Syn,
    /// Any packet except SYN / SYN-ACK after the handshake.
    Established,
    /// FIN or RST received.
    Fin,
}

/// Per-direction position bookkeeping — parity `t_ctrack_position`.
///
/// TCP-only fields are unused for UDP (parity comment). All seq-space
/// values are HOST-ordered u32 with wrapping arithmetic (parity C).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Position {
    /// Packet counter (parity `pcounter`).
    pub pcounter: u64,
    /// Data-packet counter (parity `pdcounter`).
    pub pdcounter: u64,
    /// Transferred byte counter, includes retransmissions (parity
    /// `pbcounter` — NOT the same as relative seq).
    pub pbcounter: u64,
    /// IPv6 flow label word (parity `ip6flow`).
    pub ip6flow: u32,
    /// seq_last + payload, ack_last + payload (parity `pos`).
    pub pos: u32,
    /// Max seen position — retransmission detection (parity `uppos`).
    pub uppos: u32,
    /// Previous max seen position (parity `uppos_prev`).
    pub uppos_prev: u32,
    /// Last seen seq / ack (parity `seq_last`).
    pub seq_last: u32,
    /// Starting seq / ack (parity `seq0`).
    pub seq0: u32,
    /// Last seen window size (parity `winsize`).
    pub winsize: u16,
    /// MSS option value (parity `mss`).
    pub mss: u16,
    /// Window size scaled by the negotiated scale (parity
    /// `winsize_calc`).
    pub winsize_calc: u32,
    /// Last seen window-scale factor (parity `scale`).
    pub scale: u8,
    /// Seq wrapped past 2G since seq0 (parity C field `rseq_over_2G`;
    /// Rust snake_case).
    pub rseq_over_2g: bool,
}

/// Whole-connection position state — parity `t_ctrack_positions`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Positions {
    /// Last feed time, boot seconds (parity `t_last`).
    pub t_last: u64,
    /// Current state (parity `state`).
    pub state: ConnState,
    /// Client direction.
    pub client: Position,
    /// Server direction.
    pub server: Position,
    /// IPPROTO number of the tracked L4 (parity `ipproto`).
    pub ipproto: u8,
}

/// Per-connection Lua technique cutoff state (parity
/// `lua_instance_cutoff`, conntrack.h:71 — ед.6). The reference keeps
/// it as a Lua registry table `{[instance] = {[profile_n] =
/// {[0]=out, [1]=in}}}` (lua.c:927-944); Aeris keeps a plain Rust
/// list — DIVERGENCE: scripts never access it directly (the reference
/// table is C-internal as well and the sandbox blocks `debug`), the
/// `instance_cutoff` host function (ед.6) is the only writer and the
/// driver check (lua.c:953-980) a pure data read. Flags transition
/// false→true ONLY (parity lua.c:942-943 pushes `true`; absence =
/// false). Linear scan: the table holds at most one entry per
/// technique per direction (a handful), reads stay allocation-free.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InstanceCutoffTable {
    /// `(instance, profile_n, is_in)` — a present tuple means the
    /// flag is true.
    flags: Vec<(String, u32, bool)>,
}

impl InstanceCutoffTable {
    /// Parity lua.c:942-943: raise the OUT/IN flags (false→true only;
    /// an already-set flag stays set).
    pub fn set(&mut self, instance: &str, profile_n: u32, b_out: bool, b_in: bool) {
        if b_out
            && !self
                .flags
                .iter()
                .any(|(i, p, d)| i == instance && *p == profile_n && !*d)
        {
            self.flags.push((instance.to_owned(), profile_n, false));
        }
        if b_in
            && !self
                .flags
                .iter()
                .any(|(i, p, d)| i == instance && *p == profile_n && *d)
        {
            self.flags.push((instance.to_owned(), profile_n, true));
        }
    }

    /// Parity lua.c:953-980 (`lua_instance_cutoff_check` body): read
    /// the direction flag; a missing entry is false.
    pub fn get(&self, instance: &str, profile_n: u32, b_in: bool) -> bool {
        self.flags
            .iter()
            .any(|(i, p, d)| i == instance && *p == profile_n && *d == b_in)
    }
}

/// Tracked connection record — parity `t_ctrack` (minus the deferred
/// fields documented in the module header).
#[derive(Debug, Clone)]
pub struct Track {
    /// Position state block.
    pub positions: Positions,
    /// First feed time, boot seconds (parity `t_start`; set on the
    /// first feed so it equals the first `t_last` exactly).
    pub t_start: u64,
    /// Deletion mark honoured by purge (parity `b_cutoff`).
    pub b_cutoff: bool,

    // -- engine cache group (10e-единца 4b-ii; parity `t_ctrack`
    // cache fields, conntrack.h:64-79).
    /// Incoming TTL cache (parity `incoming_ttl`; 0 = unknown).
    pub incoming_ttl: u8,
    /// Cached hostname (parity `hostname`; NULL = none).
    pub hostname: Option<String>,
    /// Whether the cached hostname is a literal IP (parity
    /// `hostname_is_ip`).
    pub hostname_is_ip: bool,
    /// Desync profile cache (parity `dp` — a `struct desync_profile *`
    /// pointer). Divergence (D-36): Aeris stores the INDEX into the
    /// caller-owned profile list — the reference never frees or
    /// reloads profiles after parsing, so an index into a stable list
    /// is the safe equivalent; the engine unit resolves it.
    pub dp_index: Option<usize>,
    /// L7 protocol detected for the connection (parity `l7proto`;
    /// fresh track = L7_UNKNOWN — `ConntrackInitTrack` memsets and
    /// THEN explicitly sets `L7_UNKNOWN`, conntrack.c:114-115; the
    /// 4d parity audit corrected an earlier wrong «fresh = L7_ALL»
    /// reading that ignored the explicit set). Writers: the
    /// protocol-probe stages (10e-единца 4c) and `dp_rediscovery`
    /// consumers (4d).
    pub l7proto: L7Proto,
    /// Process name (parity `process_name`; NULL = unknown). Writer:
    /// the live-applist resolver at track creation / re-init
    /// (10g-6б — [`ApplistResolver`]; parity ConntrackInitTrack
    /// conntrack.c:123-129). Readers: the desync `dp_match` applist
    /// filters (desync.rs:703-710/:740-754).
    pub process_name: Option<String>,

    // -- auto-hostlist group (10e-единца 4c(i); parity `t_ctrack`
    // conntrack.h:67-68, 76, 79). The `bCheck*` cache lands with
    // 10e-единца 4d (writer: `dp_rediscovery`, desync.c:1468-1490);
    // the Lua cutoff flags land with 4d/ед.6 (decision 9).
    /// Request retransmission counter (parity `req_retrans_counter`;
    /// fresh = 0, the reference memsets; the STOP sentinel
    /// [`RETRANS_COUNTER_STOP`] halts the tracking — desync.c:389-393).
    pub req_retrans_counter: u8,
    /// Failure detection finalized (parity `failure_detect_finalized`;
    /// conntrack.h:68 — set when the retrans window is left or the
    /// threshold fires, desync.c:427/:441).
    pub failure_detect_finalized: bool,
    /// Perform autohostlist checks (parity `hostname_ah_check`;
    /// conntrack.h:79). Writers: `dp_rediscovery` (desync.c:1501 —
    /// 10e-единца 4d); readers: the retrans/UDP fail groups.
    pub hostname_ah_check: bool,
    /// L7 protocol discovered for the connection (parity
    /// `l7proto_discovered`; conntrack.h:76 — set by
    /// `dp_rediscovery`, desync.c:1426-1427 — 4d).
    pub l7proto_discovered: bool,
    /// Auto-hostlist check ran for the connection's hostname (parity
    /// `bCheckDone`; conntrack.h:77). Writer: `dp_rediscovery`
    /// (desync.c:1484-1487 — 10e-единца 4d); cleared by
    /// [`dp_changed`](crate::desync::dp_changed) on a profile change.
    pub b_check_done: bool,
    /// Cached auto-hostlist check result (parity `bCheckResult`;
    /// conntrack.h:78 — `true` = apply fooling). Writer:
    /// `dp_rediscovery` (desync.c:1488 — 4d).
    pub b_check_result: bool,
    /// Cached auto-hostlist EXEMPT match (parity `bCheckExcluded`;
    /// conntrack.h:78 — an EXCEMPT match in an AUTO include list).
    /// Writer: `dp_rediscovery` (desync.c:1489 — 4d).
    pub b_check_excluded: bool,

    // -- Lua cutoff group (10e-единца 4d поля; паритет `t_ctrack`
    // conntrack.h:73-74). The fast-path writers (desync.c:1028-1030)
    // landed with ед.6 (the `lua_desync_run` driver); the clearer
    // ([`dp_changed`](crate::desync::dp_changed), desync.c:1246-1255)
    // is 4d. The Lua registry refs (conntrack.h:70-71):
    // `lua_instance_cutoff` landed as PLAIN storage (6а —
    // [`InstanceCutoffTable`], divergence documented on the type);
    // `lua_state` is NOT transcribed — the reference writes it at
    // track init (conntrack.c:120) and unrefs it at free (:41) but
    // NEVER reads it (verified across the pinned sources: reserved
    // per-connection Lua object).
    /// All Lua desync functions reached cutoff for the INCOMING
    /// direction (parity `b_lua_in_cutoff`; desync.c:964-967 fast
    /// path — a cutoff track skips the Lua machinery entirely).
    pub b_lua_in_cutoff: bool,
    /// All Lua desync functions reached cutoff for the OUTGOING
    /// direction (parity `b_lua_out_cutoff`; desync.c:969-973).
    pub b_lua_out_cutoff: bool,
    /// Per-connection Lua technique cutoff state (parity
    /// `lua_instance_cutoff`; conntrack.h:71 — ед.6). Writer: the
    /// `instance_cutoff` host function (6б); reader: the
    /// [`lua_desync_run`](crate::desync::lua_desync_run) cutoff
    /// check (lua.c:953-980).
    pub lua_instance_cutoff: InstanceCutoffTable,
    /// Per-connection Lua state identity (parity `lua_state`;
    /// conntrack.h:70 — ед.6). DIVERGENCE: the reference stores a
    /// Lua registry ref inside the struct (created at
    /// `ConntrackInitTrack`, conntrack.c:119-120; scripts read/write
    /// it through the pushed `track.lua_state` table — wssize-retry
    /// keeps cross-packet retry state there); Aeris keeps conntrack
    /// Lua-free and stores a unique ID instead — the runtime owns
    /// the `HashMap<id, Table>` registry (`lua_state_id == 0` =
    /// unassigned: literal-constructed tracks in tests). Assigned
    /// by a process-wide monotonic counter at creation (no reuse —
    /// a recycled address could alias a stale script table).
    pub lua_state_id: u64,

    // -- reasm/delayed group (10e-единца 4c(i); parity `t_ctrack`
    // conntrack.h:84-86).
    /// Payload type being reassembled (parity
    /// `reasm_client_payload`; fresh = L7P_UNKNOWN —
    /// `ConntrackInitTrack`, conntrack.c:116).
    pub reasm_client_payload: L7Payload,
    /// Client-direction reassembly session (parity `reasm_client`).
    pub reasm_client: Reassemble,
    /// Delayed raw-packet queue (parity `delayed`; initialised with
    /// [`RAW_PACKET_QUEUE_DELAYED_MAX`] — conntrack.c:118).
    pub delayed: RawPacketQueue,
}

/// Process-wide monotonic track identity counter (6б — the
/// [`Track::lua_state_id`] divergence). Starts at 1: 0 stays the
/// «unassigned» sentinel for literal-constructed tracks (tests).
static NEXT_TRACK_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Default for Track {
    /// Parity `ConntrackInitTrack` (conntrack.c:112-130): memset zero,
    /// then `l7proto = L7_UNKNOWN` (conntrack.c:115 — the explicit set
    /// AFTER the memset carries the parity; the earlier 4b-ii-b
    /// «fresh = L7_ALL» reading missed it and would dead-code the
    /// probe write-back gate, desync.c:40), `reasm_client_payload =
    /// L7P_UNKNOWN`, the position scales cleared and the delayed queue
    /// initialised with its limit. The Lua cutoff table starts empty
    /// (parity: `ConntrackInitTrack` creates a fresh Lua table,
    /// conntrack.c:121-122); the applist lookup is the runtime unit's
    /// (ед.6). The `lua_state_id` divergence: the reference creates
    /// the Lua state table HERE (conntrack.c:119-120); Aeris assigns
    /// the identity and the runtime creates the table lazily (6б).
    fn default() -> Self {
        Self {
            lua_state_id: NEXT_TRACK_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            positions: Positions::default(),
            t_start: 0,
            b_cutoff: false,
            incoming_ttl: 0,
            hostname: None,
            hostname_is_ip: false,
            dp_index: None,
            l7proto: L7Proto::Unknown,
            process_name: None,
            req_retrans_counter: 0,
            failure_detect_finalized: false,
            hostname_ah_check: false,
            l7proto_discovered: false,
            b_check_done: false,
            b_check_result: false,
            b_check_excluded: false,
            b_lua_in_cutoff: false,
            b_lua_out_cutoff: false,
            lua_instance_cutoff: InstanceCutoffTable::default(),
            reasm_client_payload: L7Payload::Unknown,
            reasm_client: Reassemble::default(),
            delayed: RawPacketQueue::new(RAW_PACKET_QUEUE_DELAYED_MAX),
        }
    }
}

impl Track {
    /// A fresh track (parity `ConntrackInitTrack` — see [`Default`]).
    pub fn fresh() -> Self {
        Self::default()
    }
}

/// Pool configuration — parity the timeout fields of `t_conntrack`.
#[derive(Debug, Clone, Copy)]
pub struct ConntrackConfig {
    /// SYN-stage inactivity timeout, seconds.
    pub timeout_syn: u32,
    /// ESTABLISHED inactivity timeout, seconds.
    pub timeout_established: u32,
    /// FIN inactivity timeout, seconds.
    pub timeout_fin: u32,
    /// UDP inactivity timeout, seconds.
    pub timeout_udp: u32,
    /// Purge interval, seconds.
    pub purge_interval: u64,
}

impl Default for ConntrackConfig {
    fn default() -> Self {
        Self {
            timeout_syn: TIMEOUT_SYN_DEFAULT,
            timeout_established: TIMEOUT_ESTABLISHED_DEFAULT,
            timeout_fin: TIMEOUT_FIN_DEFAULT,
            timeout_udp: TIMEOUT_UDP_DEFAULT,
            purge_interval: PURGE_INTERVAL_DEFAULT,
        }
    }
}

/// Result of a successful feed: the track and the reverse-direction
/// flag (parity the out-params `ctrack`/`bReverse`).
pub type Feed<'a> = (&'a mut Track, bool);

/// The conntrack pool — parity `t_conntrack` + pool of
/// `t_conntrack_pool` entries.
pub struct ConntrackPool {
    /// Boxed values — reference-address stability across inserts
    /// (parity note 3, 6д(iii)).
    map: HashMap<ConnKey, Box<Track>>,
    cfg: ConntrackConfig,
    last_purge: u64,
    /// The live-applist resolver (10g-6б — the engine gate wiring,
    /// D-g36): `None` = the `applist_present` gate is closed (parity
    /// «do not waste cpu if not», conntrack.c:124). Manual `Debug`
    /// below — the dyn field is not `Debug` (the ConntrackBinding
    /// precedent for the clock field).
    applist: Option<Box<dyn ApplistResolver>>,
}

impl std::fmt::Debug for ConntrackPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConntrackPool")
            .field("entries", &self.map.len())
            .field("cfg", &self.cfg)
            .field("last_purge", &self.last_purge)
            .field("applist", &self.applist.as_ref().map(|_| ".."))
            .finish()
    }
}

impl Default for ConntrackPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ConntrackPool {
    /// A pool with the reference defaults (60/300/60/60, purge 10s).
    pub fn new() -> Self {
        Self::with_config(ConntrackConfig::default())
    }
    /// A pool with explicit configuration.
    pub fn with_config(cfg: ConntrackConfig) -> Self {
        Self {
            map: HashMap::new(),
            cfg,
            last_purge: 0,
            applist: None,
        }
    }

    /// Attach the live-applist resolver (10g-6б — the engine gate
    /// wiring; parity nfqws.c:3405-3413/:3439 — the engine decides
    /// from the args, D-g36). Builder: consumes the pool.
    pub fn with_applist(mut self, resolver: impl ApplistResolver + 'static) -> Self {
        self.applist = Some(Box::new(resolver));
        self
    }

    /// Whether the live-applist resolver is attached (test /
    /// observability helper — the engine wiring gates).
    pub fn has_applist(&self) -> bool {
        self.applist.is_some()
    }

    /// Number of tracked connections (test/observability helper).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the pool is empty (test/observability helper).
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Feed a packet — parity `ConntrackPoolFeed` (+
    /// `ConntrackFeedPacket`/`ConntrackApplyPos`).
    ///
    /// Lookup: direct key (`reverse=false`), then the swapped key
    /// (`reverse=true`). Creation ONLY for: TCP SYN (forward key),
    /// TCP SYN/ACK (swapped key — the entry anchors on the client
    /// side) and UDP (forward key); any other unmatched packet is not
    /// tracked (parity :293-301). Returns the track and the reverse
    /// flag.
    pub fn feed(&mut self, dis: &Dissect<'_>, now_boot: u64) -> Option<Feed<'_>> {
        let conn = ConnKey::extract(dis)?;
        let swp = conn.swap();

        // Creation rules (parity :293-301).
        let synack = dis.proto() == IPPROTO_TCP && Self::is_synack(dis);
        let syn = dis.proto() == IPPROTO_TCP && Self::is_syn(dis);
        let udp = dis.proto() == IPPROTO_UDP;

        // Resolve direction/key FIRST, then a single mutable borrow —
        // keeps the borrow checker happy without unsafe.
        let direct = self.map.contains_key(&conn);
        let reverse_hit = !direct && self.map.contains_key(&swp);
        if !direct && !reverse_hit && !syn && !synack && !udp {
            return None;
        }
        let key = if direct || reverse_hit {
            if reverse_hit { swp } else { conn }
        } else if synack {
            swp
        } else {
            conn
        };
        let reverse = reverse_hit || synack;
        // 10g-6б: creation-time injection (parity ConntrackInitTrack
        // conntrack.c:123-129 — the resolver's presence IS the
        // gate). The reference stores the key FIRST and InitTrack
        // reads `ctr->conn` (ConntrackNew(pp, b_rev ? &connswp :
        // &conn)) — the STORED (possibly swapped) key rides here;
        // computed BEFORE the insert borrow (disjoint fields).
        let injected = if !self.map.contains_key(&key) {
            self.applist
                .as_mut()
                .map(|resolver| resolver.process_for_conn(&key, now_boot))
        } else {
            None
        };
        let tr = self
            .map
            .entry(key)
            .or_insert_with(|| Box::new(Track::default()));
        // or_insert_with: a fresh Track (parity ConntrackNew →
        // InitTrack; the entry can only be created here because both
        // lookups above missed, so the slot is always vacant). The
        // box layer keeps existing references stable across a
        // rehash-grow (parity note 3).
        if let Some(name) = injected {
            tr.process_name = name;
        }
        // parity ReInitTrack (conntrack.c:196/:204 — FeedPacket
        // receives `&ctr->conn`): the reset branches re-init — the
        // name re-injects with the STORED key (D-g35).
        let reset = Self::feed_track(tr, dis, conn, reverse, now_boot);
        if reset && let Some(resolver) = &mut self.applist {
            tr.process_name = resolver.process_for_conn(&key, now_boot);
        }
        Some((tr, reverse))
    }

    /// Find without feeding or creating — parity
    /// `ConntrackPoolDoubleSearch`. Returns the track and the reverse
    /// flag; no state is touched.
    pub fn double_search(&self, dis: &Dissect<'_>) -> Option<(&Track, bool)> {
        let conn = ConnKey::extract(dis)?;
        if let Some(tr) = self.map.get(&conn) {
            return Some((tr, false));
        }
        self.map.get(&conn.swap()).map(|tr| (&**tr, true))
    }

    /// Mutable variant of [`ConntrackPool::double_search`] — same
    /// lookup semantics, but the returned track is writable. Needed by
    /// the replay-mode play prolog, which writes the cached profile
    /// back through the found track (desync.c:1325
    /// `ps->dp = ps->ctrack_replay->dp = dp_find(...)`).
    ///
    /// 6д(iii-a): also returns the KEY the track lives under — the
    /// desync driver re-derives its run track by key through the
    /// binding (the longitudinal reference is killed at the run
    /// entry; the host needs the pool during the run).
    pub fn double_search_mut(&mut self, dis: &Dissect<'_>) -> Option<(ConnKey, &mut Track, bool)> {
        let conn = ConnKey::extract(dis)?;
        // Direct key first (parity `ConntrackPoolDoubleSearch` order),
        // then the swapped one. `contains_key` + a single `get_mut`
        // keeps the borrow checker happy without unsafe (the two
        // sequential lookups cost one extra hash probe worst-case —
        // the reference does the same two-step search).
        let direct = self.map.contains_key(&conn);
        let key = if direct { conn } else { conn.swap() };
        self.map.get_mut(&key).map(|tr| (key, &mut **tr, !direct))
    }

    /// O(1) read by key (6д(iii-a): the driver's run-track access).
    pub fn track(&self, key: &ConnKey) -> Option<&Track> {
        self.map.get(key).map(|tr| &**tr)
    }

    /// O(1) mutable access by key (6д(iii-a)).
    pub fn track_mut(&mut self, key: &ConnKey) -> Option<&mut Track> {
        self.map.get_mut(key).map(|tr| &mut **tr)
    }

    /// Test-only (6д(iii-a) driver fixtures): insert a prepared track
    /// under a key. The pool creates tracks through [`ConntrackPool::
    /// feed`] only; the driver fixtures need an arbitrary state.
    #[cfg(test)]
    pub(crate) fn insert_track_for_test(&mut self, key: ConnKey, tr: Track) {
        self.map.insert(key, Box::new(tr));
    }

    /// Remove the entry matching the packet (direct, then swapped) —
    /// parity `ConntrackPoolDrop`. No creation, no feed.
    pub fn drop_conn(&mut self, dis: &Dissect<'_>) -> bool {
        let Some(conn) = ConnKey::extract(dis) else {
            return false;
        };
        if self.map.remove(&conn).is_some() {
            return true;
        }
        self.map.remove(&conn.swap()).is_some()
    }

    /// Inactivity purge — parity `ConntrackPoolPurge`. No-op until
    /// `now_boot - last_purge >= purge_interval`. An entry dies on:
    /// `b_cutoff`, or (TCP) the per-state timeout, or (UDP) the UDP
    /// timeout — `t_idle = now_boot - t_last`. Returns the removed
    /// entries' `lua_state_id`s (6д(iii): the runtime drops the
    /// stale `lua_state` registry tables — parity note 3a). No
    /// protection: [`ConntrackPool::purge_protected`] is the run-safe
    /// variant.
    pub fn purge(&mut self, now_boot: u64) -> Vec<u64> {
        self.purge_protected(now_boot, &[])
    }

    /// Purge with the run-protection list (6д(iii) parity note 3a):
    /// entries whose `lua_state_id` is in `protect` survive the pass
    /// (not removed, not reported) — a running technique's track (and
    /// any track it adopted mid-run via `conntrack_feed`) must not
    /// dangle under the live references. The reference has no
    /// analogue: its mid-run purge frees the track `ctx->ctrack`
    /// still points at (latent UB); the protected pass is the sound
    /// transcription (divergence in the safe direction — the entry
    /// dies at the next unprotected purge).
    pub fn purge_protected(&mut self, now_boot: u64, protect: &[u64]) -> Vec<u64> {
        if now_boot.wrapping_sub(self.last_purge) < self.cfg.purge_interval {
            return Vec::new();
        }
        self.last_purge = now_boot;
        let cfg = &self.cfg;
        let mut removed = Vec::new();
        self.map.retain(|_key, tr| {
            if protect.contains(&tr.lua_state_id) {
                return true;
            }
            let idle = now_boot.wrapping_sub(tr.positions.t_last);
            let keep = if tr.b_cutoff {
                false
            } else {
                match tr.positions.ipproto {
                    IPPROTO_TCP => match tr.positions.state {
                        ConnState::Syn => idle < u64::from(cfg.timeout_syn),
                        ConnState::Established => idle < u64::from(cfg.timeout_established),
                        ConnState::Fin => idle < u64::from(cfg.timeout_fin),
                    },
                    IPPROTO_UDP => idle < u64::from(cfg.timeout_udp),
                    _ => true,
                }
            };
            if !keep {
                removed.push(tr.lua_state_id);
            }
            keep
        });
        removed
    }

    // -- internals -----------------------------------------------------

    /// Strict SYN-only segment (parity `tcp_syn_segment`: the masked
    /// flag byte equals TH_SYN exactly).
    fn is_syn(dis: &Dissect<'_>) -> bool {
        dis.tcp_flags().is_some_and(|b| (b & TH_MASK) == TH_SYN)
    }

    /// Strict SYN|ACK segment (parity `tcp_synack_segment`).
    fn is_synack(dis: &Dissect<'_>) -> bool {
        dis.tcp_flags()
            .is_some_and(|b| (b & TH_MASK) == (TH_SYN | TH_ACK))
    }

    /// Feed an existing (or freshly created) track — parity
    /// `ConntrackFeedPacket` (state machine → apply positions →
    /// counters → timestamps). Returns whether a RE-INIT reset fired
    /// (the `Track::fresh()` branches — parity `ConntrackReInitTrack`
    /// conntrack.c:196/:204): the caller re-injects the process name
    /// with the STORED key (10g-6б, D-g35).
    fn feed_track(
        tr: &mut Track,
        dis: &Dissect<'_>,
        conn: ConnKey,
        reverse: bool,
        now_boot: u64,
    ) -> bool {
        let mut reset = false;
        if dis.proto() == IPPROTO_TCP {
            let flags = dis.tcp_flags().unwrap_or(0);
            let seq = dis.tcp_seq().unwrap_or(0);
            let ack = dis.tcp_ack().unwrap_or(0);
            if (flags & TH_MASK) == TH_SYN {
                // Pure SYN: SYN or SYN/ACK stage keeps the entry;
                // anything else means a NEW connection attempt on the
                // same 5-tuple — erase it (parity :194-198; the erase
                // is ReInitTrack — the name re-injects, 10g-6б).
                if tr.positions.state != ConnState::Syn {
                    *tr = Track::fresh();
                    reset = true;
                }
                tr.positions.client.seq0 = seq;
            } else if (flags & TH_MASK) == (TH_SYN | TH_ACK) {
                // SYN/ACK: ignore SA dups (parity :199-207 — the dup
                // branch erases via ReInitTrack, 10g-6б).
                let seq0_cand = ack.wrapping_sub(1);
                if tr.positions.state != ConnState::Syn && tr.positions.client.seq0 != seq0_cand {
                    *tr = Track::fresh();
                    reset = true;
                }
                if tr.positions.client.seq0 == 0 {
                    tr.positions.client.seq0 = seq0_cand;
                }
                tr.positions.server.seq0 = seq;
            } else if flags & (TH_FIN | TH_RST) != 0 {
                tr.positions.state = ConnState::Fin;
            } else if tr.positions.state == ConnState::Syn {
                tr.positions.state = ConnState::Established;
                if !reverse && tr.positions.server.seq0 == 0 {
                    tr.positions.server.seq0 = ack.wrapping_sub(1);
                }
            }
            Self::apply_pos(tr, dis, reverse);
        }

        // Counters (parity :224-235) — both L4 families.
        let payload_len = dis.payload().len() as u64;
        let dir = if reverse {
            &mut tr.positions.server
        } else {
            &mut tr.positions.client
        };
        dir.pcounter += 1;
        dir.pdcounter += u64::from(payload_len != 0);
        dir.pbcounter += payload_len;

        // Timestamps (parity :237-239).
        tr.positions.t_last = now_boot;
        if tr.t_start == 0 {
            tr.t_start = now_boot;
        }
        tr.positions.ipproto = conn.ipproto();
        reset
    }

    /// Position bookkeeping — parity `ConntrackApplyPos`
    /// (conntrack.c:149-188).
    fn apply_pos(tr: &mut Track, dis: &Dissect<'_>, reverse: bool) {
        // direct/reverse split (parity :155-156): disjoint field
        // borrows in one expression.
        let (direct, rev) = if reverse {
            (&mut tr.positions.server, &mut tr.positions.client)
        } else {
            (&mut tr.positions.client, &mut tr.positions.server)
        };

        if dis.family() == Family::V6 {
            direct.ip6flow = dis.ip6_flow().unwrap_or(0);
        }

        let win = dis.tcp_window().unwrap_or(0);
        direct.winsize = win;
        direct.winsize_calc = u32::from(win);
        if tr.positions.state == ConnState::Syn {
            // scale and mss only valid in SYN packets (parity :161-167)
            if let Some(Some(scale)) = dis.tcp_scale() {
                direct.scale = if scale < SCALE_MAX { scale } else { SCALE_MAX };
            }
            direct.mss = dis.tcp_mss().unwrap_or(0);
        } else {
            // apply scale only outside of the SYN stage (:168-170)
            direct.winsize_calc <<= direct.scale;
        }

        // direct side takes seq; reverse side takes ack (parity :172-174).
        let seq_last = dis.tcp_seq().unwrap_or(0);
        direct.seq_last = seq_last;
        direct.pos = seq_last.wrapping_add(dis.payload().len() as u32);
        let ack_last = dis.tcp_ack().unwrap_or(0);
        rev.seq_last = ack_last;
        rev.pos = ack_last;

        if tr.positions.state == ConnState::Syn {
            direct.uppos_prev = direct.pos;
            direct.uppos = direct.pos;
        } else if !dis.payload().is_empty() {
            direct.uppos_prev = direct.uppos;
            // Wrapping guard: only advance when the delta stays in the
            // low half of the seq space (parity :177-182).
            if (direct.pos.wrapping_sub(direct.uppos) & 0x8000_0000) == 0 {
                direct.uppos = direct.pos;
            }
        }

        // rseq_over_2g flags for both sides (parity :184-187).
        if !direct.rseq_over_2g && (direct.seq_last.wrapping_sub(direct.seq0) & 0x8000_0000) != 0 {
            direct.rseq_over_2g = true;
        }
        if !rev.rseq_over_2g && (rev.seq_last.wrapping_sub(rev.seq0) & 0x8000_0000) != 0 {
            rev.rseq_over_2g = true;
        }
    }
}

// ---------------------------------------------------------------------------
// the runtime binding holder (6д(iii))
// ---------------------------------------------------------------------------

/// The boot clock for the pool timestamps — PARITY `boottime()`
/// (seconds; the unit contract of `feed`/`purge` — parity note 1).
/// NOT the millisecond timer clock (6д(i)) — the units differ by
/// design; the engine wiring injects both.
pub type ConntrackClock = Rc<dyn Fn() -> u64>;

/// The conntrack binding — the engine-owned objects the `conntrack_*`
/// host functions read (parity the global `params.conntrack` +
/// `params.ctrack_disable` + `params.server` + `boottime()`). The
/// runtime and the pipeline share ONE handle (the `raw_sink`/
/// `timer_*` holder pattern): the pipeline borrows the pool for the
/// short prolog/play/drain phases, the host closures borrow it
/// inside the desync calls — the soundness invariant lives in the
/// `pipeline` module header (no host calls while a pipeline phase
/// holds a derived track reference).
#[derive(Default)]
pub struct ConntrackBinding {
    /// The pool (parity `params.conntrack`).
    pub pool: ConntrackPool,
    /// Conntrack disabled (parity `params.ctrack_disable` — the
    /// `conntrack_feed` host returns `(nil, nil)` without raising).
    pub disable: bool,
    /// Engine server mode (parity `params.server` — the ctrack
    /// table's `direct`/`reverse` selection, lua.c:1765/:1769).
    pub server: bool,
    /// The injected boot clock (parity `boottime()`); `None` → the
    /// host raises the honest "conntrack clock is not bound" error
    /// (the `timer_clock` holder discipline — divergence 1 of 6д(i)).
    pub clock: Option<ConntrackClock>,
}

impl std::fmt::Debug for ConntrackBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConntrackBinding")
            .field("pool", &self.pool)
            .field("disable", &self.disable)
            .field("server", &self.server)
            .field("clock", &self.clock.as_ref().map(|_| ".."))
            .finish()
    }
}

impl ConntrackBinding {
    /// 10g-6б: attach the live-applist resolver (the engine gate —
    /// parity nfqws.c:3405-3413/:3439; the resolver presence IS the
    /// `applist_present` gate of the injection seams, D-g35/D-g36).
    pub fn enable_applist(&mut self) {
        // Same-module field access (the binding owns the pool).
        self.pool.applist = Some(Box::new(crate::applist_live::ApplistLive::new()));
    }
}

/// The shared binding handle — single-threaded discipline (the
/// runtime is not `Sync`; mlua closures need `'static` only).
pub type ConntrackHandle = Rc<RefCell<ConntrackBinding>>;

#[cfg(test)]
mod tests {
    use super::*;

    const TH_PSH: u8 = 0x08;
    const TCP: u8 = 6;

    #[derive(Clone, Copy)]
    enum Dir {
        C2S,
        S2C,
    }

    /// v4/TCP packet builder: client 10.0.0.1:1234 <-> server
    /// 10.0.0.2:80. Options are padded to a 4-byte boundary (the
    /// data-offset must cover them).
    fn tcp_pkt(
        dir: Dir,
        flags: u8,
        seq: u32,
        ack: u32,
        win: u16,
        payload: &[u8],
        opts: &[u8],
    ) -> Vec<u8> {
        let opt_len = if opts.is_empty() {
            0
        } else {
            opts.len().div_ceil(4) * 4
        };
        let hdr_len = 20 + opt_len;
        let total = 20 + hdr_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = TCP;
        let (src, dst, sport, dport) = match dir {
            Dir::C2S => ([10u8, 0, 0, 1], [10u8, 0, 0, 2], 1234u16, 80u16),
            Dir::S2C => ([10u8, 0, 0, 2], [10u8, 0, 0, 1], 80u16, 1234u16),
        };
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let t = 20;
        p[t..t + 2].copy_from_slice(&sport.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 12] = ((hdr_len / 4) as u8) << 4;
        p[t + 13] = flags;
        p[t + 14..t + 16].copy_from_slice(&win.to_be_bytes());
        p[t + 20..t + 20 + opts.len()].copy_from_slice(opts);
        p[t + hdr_len..].copy_from_slice(payload);
        p
    }

    fn udp_pkt(dir: Dir, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        let (src, dst, sport, dport) = match dir {
            Dir::C2S => ([10u8, 0, 0, 1], [10u8, 0, 0, 2], 5353u16, 53u16),
            Dir::S2C => ([10u8, 0, 0, 2], [10u8, 0, 0, 1], 53u16, 5353u16),
        };
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        let ulen = (8 + payload.len()) as u16;
        p[24..26].copy_from_slice(&ulen.to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    fn d(p: &[u8]) -> Dissect<'_> {
        Dissect::parse(p, false)
    }

    /// Full handshake helper: SYN, SYN/ACK, one data packet each way.
    fn handshake(pool: &mut ConntrackPool, now: u64) {
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        pool.feed(&d(&syn), now);
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 65535, b"", b"");
        pool.feed(&d(&sa), now);
        let cdata = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 5001, 64240, b"abc", b"");
        pool.feed(&d(&cdata), now);
    }

    #[test]
    fn syn_creates_entry_forward_keyed() {
        let mut pool = ConntrackPool::new();
        let p = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        let (tr, rev) = pool.feed(&d(&p), 100).expect("syn creates");
        assert!(!rev);
        assert_eq!(tr.positions.state, ConnState::Syn);
        assert_eq!(tr.positions.client.seq0, 1000);
        assert_eq!(tr.positions.client.pcounter, 1);
        assert_eq!(tr.positions.t_last, 100);
        assert_eq!(tr.t_start, 100);
        assert_eq!(tr.positions.ipproto, TCP);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn synack_anchors_on_client_side() {
        let mut pool = ConntrackPool::new();
        // SYN/ACK arrives FIRST (unknown conn): entry keys on the
        // swapped conn, feed reports reverse=true.
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 65535, b"", b"");
        let (tr, rev) = pool.feed(&d(&sa), 10).expect("synack creates");
        assert!(rev);
        assert_eq!(tr.positions.server.seq0, 5000);
        assert_eq!(tr.positions.client.seq0, 1000); // ack-1
        // Now the client side matches the stored key DIRECTLY.
        let c = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        let (tr2, rev2) = pool.feed(&d(&c), 11).expect("direct hit");
        assert!(!rev2);
        assert_eq!(tr2.positions.state, ConnState::Syn);
        assert_eq!(pool.len(), 1); // same entry, no duplicate
    }

    #[test]
    fn established_and_server_seq0_fallback() {
        let mut pool = ConntrackPool::new();
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        pool.feed(&d(&syn), 0);
        // Data packet straight from the client without a SYN/ACK:
        // state Syn -> Established, server.seq0 = ack-1 fallback.
        let cdata = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 7000, 64240, b"xy", b"");
        let (tr, _) = pool.feed(&d(&cdata), 1).expect("feed");
        assert_eq!(tr.positions.state, ConnState::Established);
        assert_eq!(tr.positions.server.seq0, 6999);
        assert_eq!(tr.positions.client.pos, 1003); // seq + payload
    }

    #[test]
    fn fin_or_rst_enters_fin_state() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0);
        let fin = tcp_pkt(Dir::S2C, TH_FIN | TH_ACK, 5001, 1004, 65535, b"", b"");
        let (tr, _) = pool.feed(&d(&fin), 2).expect("feed");
        assert_eq!(tr.positions.state, ConnState::Fin);
        let rst = tcp_pkt(Dir::C2S, TH_RST | TH_ACK, 1004, 5001, 64240, b"", b"");
        let (tr2, _) = pool.feed(&d(&rst), 3).expect("feed");
        assert_eq!(tr2.positions.state, ConnState::Fin);
    }

    #[test]
    fn new_syn_reinits_established_entry() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0);
        // A fresh SYN on the same 5-tuple erases the entry (parity
        // :194-198) and restarts the bookkeeping.
        let syn2 = tcp_pkt(Dir::C2S, TH_SYN, 2000, 0, 64240, b"", b"");
        let (tr, _) = pool.feed(&d(&syn2), 50).expect("feed");
        assert_eq!(tr.positions.state, ConnState::Syn);
        assert_eq!(tr.positions.client.seq0, 2000);
        assert_eq!(tr.positions.client.pcounter, 1); // reset
        assert_eq!(tr.t_start, 50); // t_start re-anchored
    }

    #[test]
    fn synack_dup_does_not_reinit() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0);
        // Same SYN/ACK again (ack-1 == client.seq0): no reinit.
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 65535, b"", b"");
        let (tr, rev) = pool.feed(&d(&sa), 5).expect("feed");
        assert!(rev);
        assert_eq!(tr.positions.state, ConnState::Established);
        // Handshake left client at 2 (SYN + data); the dup adds only
        // to the server side.
        assert_eq!(tr.positions.client.pcounter, 2);
        assert_eq!(tr.positions.server.pcounter, 2); // SA + this dup
    }

    #[test]
    fn retrans_wrap_guard_blocks_uppos_advance() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0);
        // The handshake data packet (seq 1001 + 3 payload) put the
        // client uppos at 1004.
        let (tr0, _) = {
            let c = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 5001, 64240, b"abc", b"");
            pool.feed(&d(&c), 1).expect("feed")
        };
        let uppos_before = tr0.positions.client.uppos;
        assert_eq!(uppos_before, 1004);
        // Huge forward jump: delta crosses the 0x80000000 boundary ->
        // uppos must NOT advance (parity :177-182).
        let far = tcp_pkt(
            Dir::C2S,
            TH_PSH | TH_ACK,
            3_000_000_000,
            5001,
            64240,
            b"z",
            b"",
        );
        let (tr, _) = pool.feed(&d(&far), 2).expect("feed");
        assert_eq!(tr.positions.client.uppos, uppos_before);
        assert_eq!(tr.positions.client.uppos_prev, uppos_before);
        // A small forward step DOES advance: seq 1007 + 1 payload.
        let step = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1007, 5001, 64240, b"q", b"");
        let (tr2, _) = pool.feed(&d(&step), 3).expect("feed");
        assert_eq!(tr2.positions.client.uppos, 1008);
    }

    #[test]
    fn scale_mss_from_syn_options_and_shift_outside_syn() {
        let mut pool = ConntrackPool::new();
        // MSS=1460 (kind 2, len 4), SCALE=7 (kind 3, len 3).
        let opts = [2u8, 4, 0x05, 0xB4, 3, 3, 7];
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", &opts);
        let (tr, _) = pool.feed(&d(&syn), 0).expect("feed");
        assert_eq!(tr.positions.client.mss, 1460);
        assert_eq!(tr.positions.client.scale, 7);
        assert_eq!(tr.positions.client.winsize_calc, 64240); // no shift in SYN
        // Outside SYN the window scales by the stored factor.
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 300, b"", b"");
        pool.feed(&d(&sa), 1);
        let cdata = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 5001, 100, b"", b"");
        let (tr2, _) = pool.feed(&d(&cdata), 2).expect("feed");
        assert_eq!(tr2.positions.client.winsize_calc, 100u32 << 7);
    }

    #[test]
    fn scale_capped_at_rfc7323_limit() {
        let mut pool = ConntrackPool::new();
        let opts = [3u8, 3, 20]; // SCALE=20 -> clamp 14
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", &opts);
        let (tr, _) = pool.feed(&d(&syn), 0).expect("feed");
        assert_eq!(tr.positions.client.scale, 14);
    }

    #[test]
    fn rseq_over_2g_flag() {
        let mut pool = ConntrackPool::new();
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 10, 0, 100, b"", b"");
        pool.feed(&d(&syn), 0);
        // seq_last far above seq0 with the high bit set in the delta.
        let big = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 0x9000_0000, 5, 100, b"", b"");
        let (tr, _) = pool.feed(&d(&big), 1).expect("feed");
        assert!(tr.positions.client.rseq_over_2g);
    }

    #[test]
    fn counters_both_directions() {
        let mut pool = ConntrackPool::new();
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", b"");
        pool.feed(&d(&syn), 0);
        let c1 = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 0, 100, b"abcd", b"");
        pool.feed(&d(&c1), 1);
        let s1 = tcp_pkt(Dir::S2C, TH_ACK, 0, 1005, 100, b"ef", b"");
        let (tr, rev) = pool.feed(&d(&s1), 2).expect("feed");
        assert!(rev);
        assert_eq!(tr.positions.client.pcounter, 2);
        assert_eq!(tr.positions.client.pdcounter, 1);
        assert_eq!(tr.positions.client.pbcounter, 4);
        assert_eq!(tr.positions.server.pcounter, 1);
        assert_eq!(tr.positions.server.pdcounter, 1);
        assert_eq!(tr.positions.server.pbcounter, 2);
    }

    #[test]
    fn udp_entries_tracked() {
        let mut pool = ConntrackPool::new();
        let q = udp_pkt(Dir::C2S, b"query!");
        let (tr, rev) = pool.feed(&d(&q), 0).expect("udp creates");
        assert!(!rev);
        assert_eq!(tr.positions.ipproto, 17);
        assert_eq!(tr.positions.client.pdcounter, 1);
        assert_eq!(tr.positions.client.pbcounter, 6);
        // UDP has no state machine: state stays Syn default.
        assert_eq!(tr.positions.state, ConnState::Syn);
        let r = udp_pkt(Dir::S2C, b"resp");
        let (_, rev2) = pool.feed(&d(&r), 1).expect("udp reverse");
        assert!(rev2);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn non_tcp_udp_packets_not_tracked() {
        let mut pool = ConntrackPool::new();
        // ICMP packet: proto=1, valid v4 header.
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 1; // ICMP
        assert!(pool.feed(&d(&p), 0).is_none());
        assert!(pool.is_empty());
        // Garbage.
        assert!(pool.feed(&d(&[0xFF; 40]), 0).is_none());
    }

    #[test]
    fn purge_timeouts_and_interval_gate() {
        let mut pool = ConntrackPool::new();
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", b"");
        pool.feed(&d(&syn), 100);
        // Interval gate: first purge before 10s does nothing.
        pool.purge(105);
        assert_eq!(pool.len(), 1);
        // At the interval boundary the sweep runs; SYN idle 5 < 60:
        // kept.
        pool.purge(110);
        assert_eq!(pool.len(), 1);
        // Idle 60 >= timeout_syn: dropped.
        pool.purge(170);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn purge_cutoff_wins_over_state() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0);
        {
            // Mark cutoff through the public API shape used by later
            // units (b_cutoff is a plain field).
            let key =
                ConnKey::extract(&d(&tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", b""))).unwrap();
            pool.map.get_mut(&key).unwrap().b_cutoff = true;
        }
        pool.purge(11);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn purge_per_state_timeouts() {
        let mut pool = ConntrackPool::new();
        handshake(&mut pool, 0); // Established, t_last=0
        let fin = tcp_pkt(Dir::S2C, TH_FIN | TH_ACK, 5001, 1004, 100, b"", b"");
        pool.feed(&d(&fin), 0); // state Fin, t_last=0
        // EST timeout (300) must NOT apply to the Fin entry; FIN
        // timeout is 60.
        pool.purge(61);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn drop_conn_direct_and_swapped() {
        let mut pool = ConntrackPool::new();
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 100, b"", b"");
        pool.feed(&d(&sa), 0);
        assert_eq!(pool.len(), 1);
        // The stored key is the client-side conn; a client packet
        // matches directly.
        let c = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", b"");
        assert!(pool.drop_conn(&d(&c)));
        assert!(pool.is_empty());
        // Swapped path: recreate, drop via the server-side packet.
        pool.feed(&d(&sa), 1);
        assert!(pool.drop_conn(&d(&sa)));
        assert!(pool.is_empty());
        // Unknown conn / non-tcp-udp: no drop.
        assert!(!pool.drop_conn(&d(&c)));
    }

    #[test]
    fn double_search_finds_without_side_effects() {
        let mut pool = ConntrackPool::new();
        let c = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 100, b"", b"");
        assert!(pool.double_search(&d(&c)).is_none()); // no create
        assert!(pool.is_empty());
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 100, b"", b"");
        pool.feed(&d(&sa), 0);
        let (tr, rev) = pool.double_search(&d(&c)).expect("direct");
        assert!(!rev);
        assert_eq!(tr.positions.server.pcounter, 1); // untouched
        let (tr2, rev2) = pool.double_search(&d(&sa)).expect("swapped");
        assert!(rev2);
        assert_eq!(tr2.positions.server.pcounter, 1);
    }

    #[test]
    fn conn_key_swap_and_extract() {
        let p = tcp_pkt(Dir::C2S, TH_SYN, 1, 0, 100, b"", b"");
        let dis = d(&p);
        let k = ConnKey::extract(&dis).unwrap();
        assert_eq!(k.family, Family::V4);
        assert_eq!(k.l4, L4::Tcp);
        assert_eq!(k.sport, 1234); // host order (parity extract_ports)
        assert_eq!(k.dport, 80);
        let sw = k.swap();
        assert_eq!(sw.src, k.dst);
        assert_eq!(sw.dst, k.src);
        assert_eq!(sw.sport, k.dport);
        assert_eq!(sw.dport, k.sport);
        // ICMP key extraction fails.
        let mut icmp = vec![0u8; 28];
        icmp[0] = 0x45;
        icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp[9] = 1;
        assert!(ConnKey::extract(&d(&icmp)).is_none());
    }

    #[test]
    fn defaults_match_reference() {
        let cfg = ConntrackConfig::default();
        assert_eq!(cfg.timeout_syn, 60);
        assert_eq!(cfg.timeout_established, 300);
        assert_eq!(cfg.timeout_fin, 60);
        assert_eq!(cfg.timeout_udp, 60);
        assert_eq!(cfg.purge_interval, 10);
    }

    // -- 10e-единца 6а: InstanceCutoffTable ------------------------------

    #[test]
    fn instance_cutoff_table_direction_and_profile_isolation() {
        let mut t = InstanceCutoffTable::default();
        // Пустая таблица: любой запрос = false (паритет: отсутствие
        // записи в Lua-таблице → nil → false).
        assert!(!t.get("a_1_1", 1, true));
        assert!(!t.get("a_1_1", 1, false));
        // OUT+IN установка (паритет lua.c:942-943: индексы 0/1).
        t.set("a_1_1", 1, true, true);
        assert!(t.get("a_1_1", 1, true));
        assert!(t.get("a_1_1", 1, false));
        // Идемпотентность: повторная установка не дублирует записи.
        t.set("a_1_1", 1, true, true);
        assert_eq!(t.flags.len(), 2); // (out) + (in)
        // Изоляция направления: только IN.
        let mut t2 = InstanceCutoffTable::default();
        t2.set("b_1_2", 1, false, true);
        assert!(t2.get("b_1_2", 1, true));
        assert!(!t2.get("b_1_2", 1, false));
        // Изоляция профиля и инстанса.
        assert!(!t2.get("b_1_2", 2, true));
        assert!(!t2.get("b_1_3", 1, true));
        // Переход только false→true: установка false ничего не пишет.
        let t3 = InstanceCutoffTable::default();
        let mut t4 = t3.clone();
        t4.set("c_1_1", 1, false, false);
        assert!(t4.flags.is_empty());
    }

    // ===== 10g-6б: live-applist injection seams (D-g35) =====

    /// A fake resolver (D-g33): records the keys it saw + the call
    /// count; returns the fixed name. Cloneable through the shared
    /// cells so the test inspects the seam AFTER the feeds.
    #[derive(Clone)]
    struct FakeApplist {
        name: Option<String>,
        calls: Rc<RefCell<usize>>,
        seen: Rc<RefCell<Vec<ConnKey>>>,
    }

    impl FakeApplist {
        fn new(name: Option<&str>) -> Self {
            Self {
                name: name.map(str::to_owned),
                calls: Rc::new(RefCell::new(0)),
                seen: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    impl ApplistResolver for FakeApplist {
        fn process_for_conn(&mut self, key: &ConnKey, _now_boot: u64) -> Option<String> {
            *self.calls.borrow_mut() += 1;
            self.seen.borrow_mut().push(*key);
            self.name.clone()
        }
    }

    #[test]
    fn feed_injects_process_name_on_creation() {
        // parity ConntrackInitTrack (conntrack.c:123-129): the name
        // lands at track CREATION when the resolver is attached.
        let fake = FakeApplist::new(Some("game.exe"));
        let mut pool = ConntrackPool::new().with_applist(fake.clone());
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        let (tr, _) = pool.feed(&d(&syn), 100).expect("the SYN creates");
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        assert_eq!(*fake.calls.borrow(), 1);
    }

    #[test]
    fn feed_without_resolver_injects_nothing() {
        // parity «do not waste cpu if not» (conntrack.c:124): the
        // gate closed — no lookup, no name.
        let mut pool = ConntrackPool::new();
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        let (tr, _) = pool.feed(&d(&syn), 100).expect("the SYN creates");
        assert_eq!(tr.process_name, None);
        assert!(!pool.has_applist());
    }

    #[test]
    fn feed_reset_reinjects_process_name() {
        // parity ReInitTrack (conntrack.c:196/:204 via FeedPacket):
        // the reset branches re-init — the name re-injects with the
        // STORED key (D-g35).
        let fake = FakeApplist::new(Some("game.exe"));
        let mut pool = ConntrackPool::new().with_applist(fake.clone());
        // hand 1: SYN creates the track (call 1).
        let syn = tcp_pkt(Dir::C2S, TH_SYN, 1000, 0, 64240, b"", b"");
        let (tr, _) = pool.feed(&d(&syn), 100).expect("the SYN creates");
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        // hand 2: data moves the state to ESTABLISHED — NO reset.
        let data = tcp_pkt(Dir::C2S, TH_PSH | TH_ACK, 1001, 5001, 64240, b"abc", b"");
        let (tr, _) = pool.feed(&d(&data), 101).expect("the data feeds");
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        assert_eq!(*fake.calls.borrow(), 1, "the data feed does not reset");
        // hand 3: a NEW pure SYN over the tracked 5-tuple — the
        // reset branch (parity :194-198) erases + re-injects
        // (call 2).
        let syn2 = tcp_pkt(Dir::C2S, TH_SYN, 2000, 0, 64240, b"", b"");
        let (tr, _) = pool.feed(&d(&syn2), 102).expect("the SYN feeds");
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        assert_eq!(*fake.calls.borrow(), 2, "the reset re-injects");
    }

    #[test]
    fn feed_synack_creation_uses_the_stored_swapped_key() {
        // parity ConntrackNew(pp, b_rev ? &connswp : &conn) →
        // InitTrack(&ctr->conn): a SYN/ACK-first creation stores the
        // SWAPPED key — the resolver sees the client side as src.
        let fake = FakeApplist::new(Some("game.exe"));
        let mut pool = ConntrackPool::new().with_applist(fake.clone());
        // The S2C packet: src=10.0.0.2:80 → dst=10.0.0.1:1234.
        let sa = tcp_pkt(Dir::S2C, TH_SYN | TH_ACK, 5000, 1001, 65535, b"", b"");
        let (tr, reverse) = pool.feed(&d(&sa), 100).expect("the SYN/ACK creates");
        assert!(reverse);
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        let seen = fake.seen.borrow();
        assert_eq!(seen.len(), 1);
        // The STORED key is swapped: the client side anchors src.
        assert_eq!(seen[0].src(), IpAddrView::V4([10, 0, 0, 1]));
        assert_eq!(seen[0].sport(), 1234);
    }

    #[test]
    fn udp_creation_injects_with_the_forward_key() {
        // UDP creation anchors the FORWARD key (parity :294-297 —
        // no synack swap for UDP).
        let fake = FakeApplist::new(Some("game.exe"));
        let mut pool = ConntrackPool::new().with_applist(fake.clone());
        let pkt = udp_pkt(Dir::C2S, b"query");
        let (tr, reverse) = pool.feed(&d(&pkt), 100).expect("the UDP feeds");
        assert!(!reverse);
        assert_eq!(tr.process_name.as_deref(), Some("game.exe"));
        let seen = fake.seen.borrow();
        assert_eq!(seen[0].src(), IpAddrView::V4([10, 0, 0, 1]));
        assert_eq!(seen[0].sport(), 5353);
    }
}
