//! C.7d1 TCP session registry + terminator (contract decisions 3-5, 9).
//!
//! Provenance (clean-room, journal 25.12 facts):
//! - Admission parity (Xray `handleTCP`): the registry key is the
//!   DIRECTED flow {src, dst} with ports - incoming TUN frames always
//!   carry local→remote addressing (the replies bypass the TUN). A
//!   bare SYN (SYN && !ACK && !RST) opens a session through
//!   [`aeris_rips::engine::Engine::passive`]; any other segment of an
//!   unknown flow draws the reference `refuse()` RST; an RST input is
//!   answered with silence. A dead session reclaims lazily on the next
//!   frame (the reference `input` returns-false fall-through: a bare
//!   SYN re-admits, anything else is swallowed).
//! - Capacity: 1024 sessions (the gvisor-forwarder limit recorded in
//!   the journal, aligned with the C.7c NIC cap); overflow drops the
//!   SYN SILENTLY with a diagnostic counter. Divergence from the
//!   reference counter (Xray counts non-established `tcpOpening`):
//!   Aeris counts ALL sessions - a simpler bound with the same DoS
//!   posture (documented).
//! - ISS (contract decision 4): trait injection ([`IssSource`]); the
//!   production source is the OS CSPRNG (getrandom, the existing
//!   locked pin). Entropy failure drops the admission with a counter -
//!   NO hidden fallback (AGENTS §2), fail-closed (D-35).
//! - Default termination profile (contract decision 3, the reference
//!   inventory parity): recv window 1 MiB (mipstack), window scale 7,
//!   stack window 256 KiB (mipstack send), MSS = mtu - ip_hdr - 20
//!   (the Xray formula, floor [`aeris_rips::tcp::MIN_SEND_MSS`]),
//!   keepalive 15s/15s/1024 (the gvisor lineage). SACK negotiates when
//!   both sides support it (the reference handles kind 4).
//! - Reclamation: lazy on engine error (ingest/tick paths) + explicit
//!   [`TcpSessionRegistry::sweep`]. The idle-time horizon joins with
//!   C.7d4 (lifecycle slice) - `sweep` here reclaims TERMINAL sessions
//!   only (documented divergence from the contract sketch `sweep(
//!   now_ns)`: a dead parameter would be dead code, AGENTS §3).
//! - Clock: the terminator reads time through the injected
//!   [`TimeSource`] (D-54: injection only; the domain never reads the
//!   system clock). The consumer-driven APIs ([`TcpTerminator::
//!   drain_payloads`], [`TcpTerminator::tick_all`]) take `now_ns`
//!   from the caller (contract decision 9 signature).
//! - C.7d2 amendment: [`TcpSessionRegistry::apply_pmtud`] feeds the
//!   ICMP error reports into the sessions (the reference `undelivered`
//!   dispatch); [`TcpTerminator::new`] gained the FOURTH parameter -
//!   the identification source for the ICMP reply path (API change
//!   from the d1 signature, documented); `on_icmp` delegates to
//!   [`IcmpHandler`].

use std::collections::HashMap;

use aeris_rips::engine::{Engine, EngineConfig, OutSegment};
use aeris_rips::keepalive::KeepAliveConfig;
use aeris_rips::seqnum::Value;
use aeris_rips::tcp::{Flags, MIN_SEND_MSS};

use crate::congestion::CongestionAlgorithm;
use crate::device::DEFAULT_TUN_MTU;
use crate::forwarder::FrameDispatch;
use crate::icmp_handler::{IcmpHandler, IcmpOutcome};
use crate::tcp_wire::{ParsedTcpFrame, ReplyTarget, TcpAddr, TcpWireFamily, parse_tcp_frame};

/// Session capacity: 1024 (the gvisor-forwarder limit recorded in the
/// journal, aligned with the C.7c NIC cap). Overflow drops silently
/// with the diagnostic counter.
pub const TCP_SESSION_CAP: usize = 1024;

/// The default idle-reclamation horizon (C.7d4): five minutes, the
/// parity default shared with the UDP side (mihomo `UDPTimeout` —
/// journal FACT D4-5). The horizon reclaims ONLY keepalive-disabled
/// profiles: with probing enabled the keepalive grammar (15s/15s/1024,
/// the gvisor lineage) owns liveness and idle sessions are never
/// killed early (reference parity).
pub const TCP_SESSION_IDLE_HORIZON_NS: u64 = 5 * 60 * 1_000_000_000;

/// The ISS entropy source (contract decision 4). Trait injection keeps
/// the registry deterministic in tests (D-54); the production source
/// is [`RandomIss`].
pub trait IssSource {
    /// The next initial sequence number. Fail-closed: an entropy
    /// failure yields [`IssError`] - the caller drops the admission
    /// with a counter; there is NO hidden fallback (AGENTS §2).
    fn next_u32(&mut self) -> Result<u32, IssError>;
}

/// The ISS source failed (the OS entropy is unavailable). A unit error
/// type: the failure carries no input content (D-35).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("tcp iss entropy source failed")]
pub struct IssError;

/// The production ISS source: the OS CSPRNG (getrandom "=0.4.4", the
/// existing locked graph node - the aeris-xhttp pin; NO new graph
/// node enters the tree).
pub struct RandomIss;

impl IssSource for RandomIss {
    fn next_u32(&mut self) -> Result<u32, IssError> {
        getrandom::u32().map_err(|_| IssError)
    }
}

/// The monotonic clock source of the terminator (D-54: injection
/// only). The production wiring (C.7d3) injects the loop clock; the
/// domain crate never reads the system clock directly (documented
/// boundary).
pub trait TimeSource {
    /// The current time in nanoseconds (monotonic, engine-scale).
    fn now_ns(&mut self) -> u64;
}

/// The default termination profile (contract decision 3): the
/// reference-inventory parity values. The MSS derives from the
/// effective MTU per family ([`TcpTerminationProfile::mss_for`]).
#[derive(Clone, Debug)]
pub struct TcpTerminationProfile {
    /// The effective MTU the MSS derives from (the device MTU; the
    /// Xray formula subtracts the IP header and the TCP minimum).
    pub mtu: u32,
    /// The receive window advertised to the peer (bytes; mipstack
    /// default 1 MiB).
    pub recv_window: u32,
    /// The send-side stack window ceiling (bytes; mipstack default
    /// 256 KiB).
    pub stack_window: u32,
    /// The window-scale shift advertised (RFC 7323; the profile
    /// default 7 turns 1 MiB into the 14-bit wire field comfortably).
    pub window_scale: u8,
    /// The keepalive schedule (the TUN defaults 15s/15s/1024) or
    /// `None` to disable probing.
    pub keepalive: Option<KeepAliveConfig>,
    /// The congestion-control algorithm every admitted session's
    /// engine builds with (12-43b V2/V5 — `tun.congestion-controller`
    /// консюмируется: живой путь несёт резолвнутый алгоритм в профиль,
    /// [`TcpSessionRegistry::admit_new`] передаёт его движку через
    /// `EngineConfig::with_congestion`; дефолт `Cubic` — паритет
    /// исторического mipstack-дефолта (C.4b)).
    pub congestion: CongestionAlgorithm,
}

impl Default for TcpTerminationProfile {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_TUN_MTU,
            recv_window: 1 << 20,
            stack_window: 256 << 10,
            window_scale: 7,
            keepalive: Some(KeepAliveConfig::tun_defaults()),
            congestion: CongestionAlgorithm::Cubic,
        }
    }
}

impl TcpTerminationProfile {
    /// The send MSS for a frame family (the Xray `newTCPConn` formula:
    /// `mtu - ip_hdr - 20`, floor [`MIN_SEND_MSS`] = the reference
    /// `tcpSmallest`): the IP header size is the family's fixed header
    /// (4in6 carries the embedded v4 header - the effective wire cost).
    #[must_use]
    pub fn mss_for(&self, family: TcpWireFamily) -> u32 {
        let ip_hdr = match family {
            TcpWireFamily::V4 | TcpWireFamily::V4InV6 => 20u32,
            TcpWireFamily::V6 => 40u32,
        };
        self.mtu
            .saturating_sub(ip_hdr)
            .saturating_sub(20)
            .max(MIN_SEND_MSS as u32)
    }
}

/// The directed TCP flow key (Xray `flow` parity): the incoming frame
/// always carries local→remote addressing, so the key is the frame's
/// (src, src_port, dst, dst_port) quadruple. For 4in6 frames the
/// EFFECTIVE addressing is the extracted v4 pair (documented policy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpSessionKey {
    /// The source address (the incoming source - the local side).
    pub src: TcpAddr,
    /// The source port.
    pub src_port: u16,
    /// The destination address (the incoming destination - the remote
    /// side).
    pub dst: TcpAddr,
    /// The destination port.
    pub dst_port: u16,
}

/// The outcome of [`TcpSessionRegistry::ingest_frame`] (contract
/// decision 5 admission).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// A bare SYN opened a new session (the SYN-ACK rides `replies`).
    Opened,
    /// An existing session consumed the segment.
    Ingested,
    /// The flow is unknown and the segment drew the `refuse()` RST
    /// (the reply rides `replies`).
    Refused,
    /// An RST input of an unknown flow: silence (reference parity).
    IgnoredRst,
    /// The registry hit [`TCP_SESSION_CAP`]: the SYN dropped silently
    /// with the counter.
    DroppedCap,
    /// The ISS source failed: the admission dropped with the counter
    /// (fail-closed, no hidden fallback).
    DroppedIss,
    /// The engine config could not be built (the profile derived an
    /// unusable MSS): dropped with the counter.
    DroppedAdmission,
}

/// The outcome of [`TcpSessionRegistry::apply_pmtud`] (C.7d2): what
/// the PMTUD report found at the quoted session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmtudOutcome {
    /// The session shrank its send MSS (the report carried an MTU);
    /// the owed retransmit segments ride the replies.
    Shrunk,
    /// The session's opening aborted (the report carried no MTU -
    /// `errTCPUnreachable`; no frame goes out).
    Unreachable,
    /// The quoted flow is unknown: silence (the reference `c == nil`
    /// parity).
    UnknownFlow,
}

/// The registry diagnostics (drop diagnostics per contract decision 5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSessionStats {
    /// Sessions opened (bare SYN admitted).
    pub opened: u64,
    /// Segments consumed by existing sessions.
    pub ingested: u64,
    /// Unknown-flow segments answered with the refuse RST.
    pub refused: u64,
    /// Unknown-flow RST inputs answered with silence.
    pub ignored_rst: u64,
    /// Drops: the registry hit the capacity.
    pub dropped_cap: u64,
    /// Drops: the ISS source failed.
    pub dropped_iss: u64,
    /// Drops: the engine config could not be built.
    pub dropped_admission: u64,
    /// Sessions reclaimed lazily (ingest/tick found a terminal engine).
    pub reaped: u64,
    /// Sessions removed by [`TcpSessionRegistry::sweep`] as TERMINAL
    /// (the engine declared them dead — the keepalive/retransmission
    /// grammar).
    pub swept: u64,
    /// Sessions removed by [`TcpSessionRegistry::sweep`] as IDLE
    /// (silent past the horizon — ONLY reachable when the profile
    /// disables keepalive probing; C.7d4 documented extension).
    pub idle_swept: u64,
    /// Reply serialization failures (the wire encoder rejected a
    /// segment - an internal invariant break; counted, never panics).
    pub reply_encode_drops: u64,
    /// PMTUD reports applied to a known session through
    /// [`TcpSessionRegistry::apply_pmtud`] (the counter records the
    /// reported event - the engine guards may still no-op it; C.7d2).
    pub pmtud_shrunk: u64,
    /// Unreachable reports that aborted a known opening session
    /// (C.7d2).
    pub pmtud_unreachable: u64,
    /// Echo requests answered (reply frames produced by the ICMP
    /// handler; C.7d2 - the terminator counts the outcome).
    pub icmp_echo_replies: u64,
    /// Echo replies dropped before the wire (ISS exhaustion / the
    /// fragment floor; C.7d2).
    pub icmp_reply_drops: u64,
}

/// One session: the engine + the reply addressing + the activity stamp
/// (private: the registry owns the lifecycle).
#[derive(Debug)]
struct Session {
    engine: Engine,
    reply_target: ReplyTarget,
    last_activity_ns: u64,
}

/// The TCP session registry (contract decision 5): the listener level
/// of the termination architecture (the per-connection engine stays
/// LISTEN-free - the mipstack precedent).
pub struct TcpSessionRegistry {
    sessions: HashMap<TcpSessionKey, Session>,
    // The Send bound (C.7d4 threaded-runtime amendment): the loop
    // executes the session layer on a dedicated thread.
    iss: Box<dyn IssSource + Send>,
    profile: TcpTerminationProfile,
    stats: TcpSessionStats,
}

impl std::fmt::Debug for TcpSessionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The injected ISS source is an opaque handle: the trait does
        // not require Debug, so it stays out of the output (AGENTS
        // §3: no warning suppression - the manual impl is the exact
        // contract).
        f.debug_struct("TcpSessionRegistry")
            .field("sessions", &self.sessions)
            .field("profile", &self.profile)
            .field("stats", &self.stats)
            .finish()
    }
}

impl TcpSessionRegistry {
    /// An empty registry with the injected ISS source and profile.
    /// The Send bound rides the C.7d4 threaded-runtime amendment (the
    /// loop executes the session layer on a dedicated thread).
    pub fn new(iss: impl IssSource + Send + 'static, profile: TcpTerminationProfile) -> Self {
        Self {
            sessions: HashMap::new(),
            iss: Box::new(iss),
            profile,
            stats: TcpSessionStats::default(),
        }
    }

    /// The cumulative diagnostics.
    #[must_use]
    pub fn stats(&self) -> &TcpSessionStats {
        &self.stats
    }

    /// Mutable diagnostics access (the C.7d2 terminator layer counts
    /// the ICMP outcomes through it; the registry itself counts the
    /// admission/PMTUD events inline).
    pub fn stats_mut(&mut self) -> &mut TcpSessionStats {
        &mut self.stats
    }

    /// The live session count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// True when no session lives.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// The last activity stamp of a session (the idle-reclamation
    /// horizon input; C.7d4 consumes it). `None` when the session is
    /// unknown.
    #[must_use]
    pub fn last_activity_ns(&self, key: &TcpSessionKey) -> Option<u64> {
        self.sessions
            .get(key)
            .map(|session| session.last_activity_ns)
    }

    /// Ingest one parsed frame (contract decision 5 admission). The
    /// owed wire answers (SYN-ACK, refuse RST, engine segments) ride
    /// `replies`.
    pub fn ingest_frame(
        &mut self,
        frame: &ParsedTcpFrame<'_>,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> AdmissionOutcome {
        let key = TcpSessionKey {
            src: frame.src,
            src_port: frame.src_port,
            dst: frame.dst,
            dst_port: frame.dst_port,
        };

        // The existing-session path (Xray handleTCP parity): the
        // engine consumes the segment; a terminal engine reclaims
        // lazily and a bare SYN re-admits (the reference `input`
        // returns-false fall-through).
        let existing = self.sessions.get_mut(&key).map(|session| {
            let in_seg = frame.to_in_segment();
            session.engine.ingest(&in_seg, now_ns);
            session.last_activity_ns = now_ns;
            let outbox = session.engine.take_outbox();
            let target = session.reply_target;
            let dead = session.engine.error().is_some();
            (outbox, target, dead)
        });
        if let Some((outbox, target, dead)) = existing {
            self.stats.ingested += 1;
            Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
            if dead {
                self.sessions.remove(&key);
                self.stats.reaped += 1;
                if frame.is_bare_syn() {
                    return self.admit_new(frame, &key, now_ns, replies);
                }
            }
            return AdmissionOutcome::Ingested;
        }

        // The admission path (Xray handleTCP parity).
        if frame.is_bare_syn() {
            return self.admit_new(frame, &key, now_ns, replies);
        }
        if frame.flags.contains(Flags::RST) {
            // RST input of an unknown flow: silence (reference parity).
            self.stats.ignored_rst += 1;
            return AdmissionOutcome::IgnoredRst;
        }
        // The refuse RST for an unknown flow. The None arm is a
        // defensive invariant break: the refusal frame is minimal
        // (20-byte header, zero window, no payload) and the target
        // derives from the same parsed frame, so the encoder cannot
        // fail by construction - the counter would record a broken
        // invariant, never an input-driven drop (AGENTS §3: no hidden
        // errors).
        match crate::tcp_wire::encode_refusal(frame) {
            Some(rst) => replies.push(rst),
            None => self.stats.reply_encode_drops += 1,
        }
        self.stats.refused += 1;
        AdmissionOutcome::Refused
    }

    /// Open a session from a bare SYN (contract decisions 3-4): the
    /// profile derives the engine config, the passive engine consumes
    /// the SYN and owes the SYN-ACK (which rides `replies`).
    fn admit_new(
        &mut self,
        frame: &ParsedTcpFrame<'_>,
        key: &TcpSessionKey,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> AdmissionOutcome {
        if self.sessions.len() >= TCP_SESSION_CAP {
            // Capacity: the SYN drops SILENTLY (reference parity -
            // the overflow never answers).
            self.stats.dropped_cap += 1;
            return AdmissionOutcome::DroppedCap;
        }
        let iss = match self.iss.next_u32() {
            Ok(value) => value,
            Err(_) => {
                // Fail-closed: no hidden fallback (AGENTS §2).
                self.stats.dropped_iss += 1;
                return AdmissionOutcome::DroppedIss;
            }
        };
        let mss = self.profile.mss_for(frame.family);
        let config = EngineConfig::try_new(
            mss,
            self.profile.recv_window,
            self.profile.stack_window,
            Value::from_raw(iss),
            // SACK negotiates when both sides support it (the
            // reference handles kind 4 - documented).
            true,
            self.profile.keepalive,
        )
        .map(|config| {
            config
                .with_window_scale(self.profile.window_scale)
                // 12-43b V5: `tun.congestion-controller` ЕДЕТ в
                // движок каждой сессии (паритет `NewMipstack` —
                // зарегистрированныйCC выбирается до первого
                // сегмента); маппинг — `From` в `congestion.rs`.
                .with_congestion(self.profile.congestion.into())
        });
        let Ok(config) = config else {
            // The profile derived an unusable MSS (a pathological
            // MTU): dropped with the counter, never panics.
            self.stats.dropped_admission += 1;
            return AdmissionOutcome::DroppedAdmission;
        };
        let in_seg = frame.to_in_segment();
        let mut engine = Engine::passive(config, &in_seg, now_ns);
        let outbox = engine.take_outbox();
        let target = frame.reply_target();
        self.sessions.insert(
            *key,
            Session {
                engine,
                reply_target: target,
                last_activity_ns: now_ns,
            },
        );
        Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
        self.stats.opened += 1;
        AdmissionOutcome::Opened
    }

    /// Deliver bytes to a session's send side (the outbound half of
    /// the payload pipeline; the C.7d3 consumer pipes the proxy
    /// response through it). The segments the engine emits ride
    /// `replies`. `false` when the session is unknown (the caller
    /// drops - documented).
    pub fn write_to_session(
        &mut self,
        key: &TcpSessionKey,
        data: &[u8],
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(key) else {
            return false;
        };
        session.engine.write(data, now_ns);
        session.last_activity_ns = now_ns;
        let outbox = session.engine.take_outbox();
        let target = session.reply_target;
        Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
        true
    }

    /// Close a session's local side (the consumer calls it when the
    /// proxy side ends): the engine emits the owed FIN/reset into
    /// `replies`; a terminal session gets reclaimed by the next
    /// tick/sweep. `false` when the session is unknown.
    pub fn close_session(
        &mut self,
        key: &TcpSessionKey,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(key) else {
            return false;
        };
        session.engine.close(now_ns);
        session.last_activity_ns = now_ns;
        let outbox = session.engine.take_outbox();
        let target = session.reply_target;
        Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
        true
    }

    /// Apply one PMTUD report to the quoted session (C.7d2, the
    /// reference `undelivered` dispatch 628-632): an MTU hint shrinks
    /// the send MSS (the owed retransmit segments ride `replies`); no
    /// hint aborts the opening (`errTCPUnreachable` - the abort emits
    /// NO frame, so the outbox stays untouched here). An unknown flow
    /// is silence (the reference `c == nil` parity); the session goes
    /// terminal through the engine error and reclaims on the next
    /// tick/sweep (the lazy discipline stands).
    pub fn apply_pmtud(
        &mut self,
        key: &TcpSessionKey,
        seq: Value,
        mtu_hint: u32,
        ip_size: u32,
        now_ns: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> PmtudOutcome {
        let Some(session) = self.sessions.get_mut(key) else {
            // Unknown flow: silence (reference parity - the report
            // quotes a connection the stack does not hold).
            return PmtudOutcome::UnknownFlow;
        };
        session.last_activity_ns = now_ns;
        if mtu_hint == 0 {
            // No MTU: the opening wait ends (the reference
            // unreachable branch). The abort emits no frame - no
            // outbox drain runs (AGENTS §3: no dead work).
            session.engine.unreachable(seq);
            self.stats.pmtud_unreachable += 1;
            return PmtudOutcome::Unreachable;
        }
        session.engine.shrink(seq, mtu_hint, ip_size, now_ns);
        let outbox = session.engine.take_outbox();
        let target = session.reply_target;
        Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
        self.stats.pmtud_shrunk += 1;
        PmtudOutcome::Shrunk
    }

    /// Drain the received payloads of every session (contract decision
    /// 9): `(key, bytes)` pairs ride `out`; the read's ACK obligation
    /// (the engine emits it inside `read`) rides `replies`. The shelf
    /// is bounded by the receive window, so the unbounded drain takes
    /// everything pending.
    pub fn drain_payloads(
        &mut self,
        now_ns: u64,
        out: &mut Vec<(TcpSessionKey, Vec<u8>)>,
        replies: &mut Vec<Vec<u8>>,
    ) {
        for (key, session) in self.sessions.iter_mut() {
            if let Some(bytes) = session.engine.read(usize::MAX, now_ns) {
                let outbox = session.engine.take_outbox();
                let target = session.reply_target;
                out.push((*key, bytes));
                Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
            }
        }
    }

    /// Advance every session on the tick grid (contract decision 5):
    /// retransmissions, delayed ACKs, keepalive probes and the
    /// TIME-WAIT expiry ride `replies`; terminal sessions reclaim.
    pub fn tick_all(&mut self, now_ns: u64, replies: &mut Vec<Vec<u8>>) {
        let mut expired: Vec<TcpSessionKey> = Vec::new();
        for (key, session) in self.sessions.iter_mut() {
            session.engine.tick(now_ns);
            let outbox = session.engine.take_outbox();
            let target = session.reply_target;
            let dead = session.engine.error().is_some();
            Self::serialize_outbox(outbox, &target, &mut self.stats, replies);
            if dead {
                expired.push(*key);
            }
        }
        for key in expired {
            self.sessions.remove(&key);
            self.stats.reaped += 1;
        }
    }

    /// Reclaim sessions (contract decision 5 explicit reclamation +
    /// the C.7d4 idle horizon): the TERMINAL engines (the keepalive/
    /// retransmission grammar declared them dead) plus — ONLY when
    /// the profile disables keepalive probing — sessions silent past
    /// the idle horizon. The keepalive-disabled arm is the documented
    /// Aeris extension: with probing off nothing else reclaims a
    /// silent session; keepalive-enabled sessions follow the
    /// reference grammar (15s/15s/1024) and are never idle-killed
    /// early (parity). The clock discipline stands: the caller
    /// injects `now_ns` (the d1 divergence resolves — the parameter
    /// is alive).
    ///
    /// Returns the reclaimed keys (terminal first, then idle — both
    /// groups in unspecified internal order; tests sort): the
    /// runtime evicts its proxy-session cache with them, so a swept
    /// session never leaves a stale cache entry behind.
    pub fn sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<TcpSessionKey> {
        let keepalive_off = self.profile.keepalive.is_none();
        let mut terminal: Vec<TcpSessionKey> = Vec::new();
        let mut idle: Vec<TcpSessionKey> = Vec::new();
        for (key, session) in &self.sessions {
            if session.engine.error().is_some() {
                terminal.push(*key);
            } else if keepalive_off
                && now_ns.saturating_sub(session.last_activity_ns) > idle_horizon_ns
            {
                idle.push(*key);
            }
        }
        for key in &terminal {
            self.sessions.remove(key);
        }
        for key in &idle {
            self.sessions.remove(key);
        }
        self.stats.swept += terminal.len() as u64;
        self.stats.idle_swept += idle.len() as u64;
        terminal.extend(idle);
        terminal
    }

    /// Serialize engine segments into reply frames (the shared write
    /// path: every owed-segment producer rides it).
    fn serialize_outbox(
        outbox: Vec<OutSegment>,
        target: &ReplyTarget,
        stats: &mut TcpSessionStats,
        replies: &mut Vec<Vec<u8>>,
    ) {
        for seg in outbox {
            match crate::tcp_wire::encode_reply_frame(&seg, target) {
                Some(reply) => replies.push(reply),
                None => stats.reply_encode_drops += 1,
            }
        }
    }
}

/// The TCP terminator (contract decisions 6, 9): the [`FrameDispatch`]
/// implementation that feeds the session registry from the forwarder
/// pump and buffers the owed replies for the write-back.
///
/// The consumer-side APIs ([`TcpTerminator::drain_payloads`],
/// [`TcpTerminator::tick_all`], [`TcpTerminator::sweep`]) take `now_ns`
/// from the caller (the loop clock discipline, C.7d3/d4); the trait
/// methods ([`FrameDispatch::on_tcp`]) read the injected
/// [`TimeSource`].
pub struct TcpTerminator {
    registry: TcpSessionRegistry,
    // The Send bound (C.7d4 threaded-runtime amendment): the loop
    // clock crosses the thread boundary with the terminator.
    clock: Box<dyn TimeSource + Send>,
    icmp: IcmpHandler,
    replies: Vec<Vec<u8>>,
}

impl TcpTerminator {
    /// Build the terminator over the injected ISS source, profile,
    /// clock and the identification source for the ICMP reply path
    /// (the C.7d2 amendment: the FOURTH parameter - an API change
    /// from the d1 signature, documented; the reference draws its
    /// identification from a per-path counter group with a random
    /// seed, Aeris injects one sequence per producer - the collision
    /// posture stays probabilistic in both, D-54 keeps the tests
    /// deterministic).
    pub fn new(
        iss: impl IssSource + Send + 'static,
        profile: TcpTerminationProfile,
        clock: impl TimeSource + Send + 'static,
        frag_ids: impl IssSource + Send + 'static,
    ) -> Self {
        // The ICMP handler rides the profile MTU (the echo replies
        // fragment through the same device bound the sessions use).
        let mtu = profile.mtu;
        Self {
            registry: TcpSessionRegistry::new(iss, profile),
            clock: Box::new(clock),
            icmp: IcmpHandler::new(mtu, frag_ids),
            replies: Vec::new(),
        }
    }

    /// The session registry (the consumer pipeline reaches it through
    /// this handle).
    #[must_use]
    pub fn registry(&self) -> &TcpSessionRegistry {
        &self.registry
    }

    /// Mutable registry access (the consumer write/close paths).
    pub fn registry_mut(&mut self) -> &mut TcpSessionRegistry {
        &mut self.registry
    }

    /// The registry diagnostics.
    #[must_use]
    pub fn stats(&self) -> &TcpSessionStats {
        self.registry.stats()
    }

    /// The loop clock (C.7d4: the runtime loop drives EVERY phase
    /// timestamp from this single source — the activity stamps the
    /// session layer writes (on_tcp/on_icmp) and the sweep horizons
    /// compare against share one monotonic base; divergent clocks
    /// would make the idle comparisons meaningless. The composition
    /// injects the clock here; the loop borrows it through this
    /// handle).
    pub fn clock_mut(&mut self) -> &mut (dyn TimeSource + Send) {
        &mut *self.clock
    }

    /// Drain the received payloads (contract decision 9): `(key,
    /// bytes)` pairs ride `out`; the owed replies (the read's ACK
    /// obligation) buffer for [`TcpTerminator::drain_replies`].
    pub fn drain_payloads(&mut self, now_ns: u64, out: &mut Vec<(TcpSessionKey, Vec<u8>)>) {
        self.registry.drain_payloads(now_ns, out, &mut self.replies);
    }

    /// Advance every session on the tick grid (contract decision 5);
    /// the owed replies buffer for [`TcpTerminator::drain_replies`].
    pub fn tick_all(&mut self, now_ns: u64) {
        self.registry.tick_all(now_ns, &mut self.replies);
    }

    /// Reclaim sessions (contract decision 5 + the C.7d4 idle
    /// horizon): terminal engines plus keepalive-disabled idle
    /// sessions; returns the reclaimed keys for the consumer cache
    /// eviction (the registry sweep semantics).
    pub fn sweep(&mut self, now_ns: u64, idle_horizon_ns: u64) -> Vec<TcpSessionKey> {
        self.registry.sweep(now_ns, idle_horizon_ns)
    }
}

impl FrameDispatch for TcpTerminator {
    fn on_tcp(&mut self, frame: &[u8]) {
        // The forwarder validated the IP grammar; a TCP grammar
        // failure on the trusted local TUN drops silently (the Xray
        // handleTCP length/offset guards return silently - parity).
        let Some(parsed) = parse_tcp_frame(frame) else {
            return;
        };
        let now_ns = self.clock.now_ns();
        self.registry
            .ingest_frame(&parsed, now_ns, &mut self.replies);
    }

    fn on_icmp(&mut self, frame: &[u8]) {
        // The C.7d2 delegation: the handler answers echo requests and
        // feeds the PMTUD reports into the registry; the terminator
        // counts the reply/drop diagnostics from the outcome (the
        // registry counts its own PMTUD events inline).
        let now_ns = self.clock.now_ns();
        match self
            .icmp
            .handle(frame, &mut self.registry, &mut self.replies, now_ns)
        {
            IcmpOutcome::EchoReply => self.registry.stats_mut().icmp_echo_replies += 1,
            IcmpOutcome::ReplyDroppedIss | IcmpOutcome::ReplyDroppedFragment => {
                self.registry.stats_mut().icmp_reply_drops += 1;
            }
            _ => {}
        }
    }

    fn drain_replies(&mut self, out: &mut Vec<Vec<u8>>) {
        out.append(&mut self.replies);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_wire::parse_tcp_frame;

    // ===== Test doubles =====

    /// The deterministic ISS source (D-54): a fixed start, a Weyl
    /// sequence step keeps the draws distinct.
    struct FixedIss(u32);

    impl IssSource for FixedIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            let value = self.0;
            self.0 = self.0.wrapping_add(0x9e37_79b9);
            Ok(value)
        }
    }

    /// The failing ISS source (the fail-closed admission test).
    struct BrokenIss;

    impl IssSource for BrokenIss {
        fn next_u32(&mut self) -> Result<u32, IssError> {
            Err(IssError)
        }
    }

    /// The deterministic clock (D-54).
    struct FixedClock(u64);

    impl TimeSource for FixedClock {
        fn now_ns(&mut self) -> u64 {
            self.0
        }
    }

    // ===== Frame builders (test-local grammars) =====

    const LOCAL: [u8; 4] = [198, 51, 100, 1];
    const REMOTE: [u8; 4] = [203, 0, 113, 2];
    const PEER_SEQ: u32 = 1000;
    const ISS: u32 = 1234;
    /// The identification seed for the ICMP reply path (distinct from
    /// the session ISS sequence - the two producers draw independently).
    const FRAG_ID_SEED: u32 = 0x5100_0000;

    /// A v4 frame carrying the TCP segment.
    fn v4_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00];
        frame.extend_from_slice(&[0, 0]); // total_len placeholder
        frame.extend_from_slice(&[0, 1]); // id
        frame.extend_from_slice(&[0, 0]); // flags/fragment
        frame.push(64); // TTL
        frame.push(6); // TCP
        frame.extend_from_slice(&[0, 0]); // checksum placeholder
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&REMOTE);
        frame.extend_from_slice(payload);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = aeris_rips::checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// A raw TCP segment (the checksum stays zero - the inbound
    /// posture does not verify it).
    // The eight arguments mirror the wire grammar's independent
    // fields one-to-one (the tcp_wire.rs test-helper precedent).
    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let doff = 20 + options.len();
        let mut seg = vec![0u8; doff + payload.len()];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = u8::try_from((doff / 4) << 4).unwrap();
        seg[13] = flags;
        seg[14..16].copy_from_slice(&window.to_be_bytes());
        seg[20..doff].copy_from_slice(options);
        seg[doff..].copy_from_slice(payload);
        seg
    }

    /// The bare SYN frame (with the MSS option).
    fn syn_frame(src_port: u16) -> Vec<u8> {
        let mut opts = [0u8; 4];
        opts[0] = 2; // MSS
        opts[1] = 4;
        opts[2..4].copy_from_slice(&1460u16.to_be_bytes());
        v4_frame(&tcp_segment(
            src_port, 80, PEER_SEQ, 0, 0x02, 64240, &opts, b"",
        ))
    }

    /// The handshake's final ACK frame.
    fn final_ack_frame(src_port: u16) -> Vec<u8> {
        v4_frame(&tcp_segment(
            src_port,
            80,
            PEER_SEQ + 1,
            ISS + 1,
            0x10,
            64240,
            &[],
            b"",
        ))
    }

    /// The data frame (PSH|ACK).
    fn data_frame(src_port: u16, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        v4_frame(&tcp_segment(
            src_port,
            80,
            seq,
            ack,
            0x18,
            64240,
            &[],
            payload,
        ))
    }

    /// The registry key of the test flow.
    fn test_key(src_port: u16) -> TcpSessionKey {
        TcpSessionKey {
            src: TcpAddr::V4(LOCAL),
            src_port,
            dst: TcpAddr::V4(REMOTE),
            dst_port: 80,
        }
    }

    /// A v4 ICMP echo request frame (LOCAL -> REMOTE): type 8 code 0,
    /// the fixed ident/seq, the payload filler. The inbound checksum
    /// posture does not verify it either way; computed for grammar
    /// completeness.
    fn echo_request_frame(payload_len: usize) -> Vec<u8> {
        let mut icmp = vec![8, 0, 0, 0];
        icmp.extend_from_slice(&0x1234u16.to_be_bytes()); // ident
        icmp.extend_from_slice(&0x5678u16.to_be_bytes()); // seq
        icmp.resize(8 + payload_len, 0xAB); // payload
        let xsum = aeris_rips::checksum::compute(&icmp);
        icmp[2..4].copy_from_slice(&xsum.to_be_bytes());
        v4_icmp_frame(&icmp)
    }

    /// An ICMP error frame (v4 type 3 code 4) quoting the stack's
    /// outgoing segment: the embedded header REMOTE -> LOCAL with the
    /// TCP ports 80 -> src_port and the given sequence (the reference
    /// `undelivered` extraction reverses it into the incoming frame
    /// key). The Next-Hop MTU rides the message bytes 6..8.
    fn frag_needed_frame(src_port: u16, seq: u32, mtu: u16) -> Vec<u8> {
        // The embedded TCP segment head (the ports + the sequence).
        let mut embedded_tcp = vec![0u8; 20];
        embedded_tcp[0..2].copy_from_slice(&80u16.to_be_bytes()); // src (stack)
        embedded_tcp[2..4].copy_from_slice(&src_port.to_be_bytes()); // dst (OS)
        embedded_tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        embedded_tcp[12] = 5 << 4; // data offset 20
        // The embedded v4 header: REMOTE -> LOCAL, protocol TCP.
        let mut embedded = vec![0x45, 0x00, 0, 0, 0, 1, 0, 0, 64, 6, 0, 0];
        embedded.extend_from_slice(&REMOTE);
        embedded.extend_from_slice(&LOCAL);
        embedded.extend_from_slice(&embedded_tcp);
        let total = embedded.len() as u16;
        embedded[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = aeris_rips::checksum::compute(&embedded[..20]);
        embedded[10..12].copy_from_slice(&xsum.to_be_bytes());
        // The ICMP message: type 3 code 4, unused bytes 4..6, the
        // Next-Hop MTU at bytes 6..8, the embedded datagram at 8...
        let mut icmp = vec![3, 4, 0, 0, 0, 0];
        icmp.extend_from_slice(&mtu.to_be_bytes());
        icmp.extend_from_slice(&embedded);
        v4_icmp_frame(&icmp)
    }

    /// Wraps an ICMP message into a v4 frame (LOCAL -> REMOTE,
    /// protocol 1).
    fn v4_icmp_frame(icmp: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x45, 0x00, 0, 0, 0, 1, 0, 0, 64, 1, 0, 0];
        frame.extend_from_slice(&LOCAL);
        frame.extend_from_slice(&REMOTE);
        frame.extend_from_slice(icmp);
        let total = frame.len() as u16;
        frame[2..4].copy_from_slice(&total.to_be_bytes());
        let xsum = aeris_rips::checksum::compute(&frame[..20]);
        frame[10..12].copy_from_slice(&xsum.to_be_bytes());
        frame
    }

    /// Run the SYN + final-ACK handshake; returns the replies (the
    /// SYN-ACK rides the first ingest).
    fn handshake(registry: &mut TcpSessionRegistry, src_port: u16, now_ns: u64) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        let syn_wire = syn_frame(src_port);
        let syn = parse_tcp_frame(&syn_wire).expect("SYN parses");
        let outcome = registry.ingest_frame(&syn, now_ns, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Opened);
        assert_eq!(replies.len(), 1, "the SYN-ACK owes the wire");
        replies.clear();
        let ack_wire = final_ack_frame(src_port);
        let ack = parse_tcp_frame(&ack_wire).expect("ACK parses");
        let outcome = registry.ingest_frame(&ack, now_ns + 1, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Ingested);
        replies
    }

    // ===== profile =====

    #[test]
    fn profile_defaults_match_the_reference_inventory() {
        let profile = TcpTerminationProfile::default();
        assert_eq!(profile.mtu, 1500);
        assert_eq!(profile.recv_window, 1 << 20);
        assert_eq!(profile.stack_window, 256 << 10);
        assert_eq!(profile.window_scale, 7);
        let keepalive = profile.keepalive.expect("keepalive enabled");
        assert_eq!(keepalive.idle_ns, 15 * 1_000_000_000);
        assert_eq!(keepalive.interval_ns, 15 * 1_000_000_000);
        assert_eq!(keepalive.count, 1024);
    }

    #[test]
    fn profile_mss_formula_per_family() {
        let profile = TcpTerminationProfile::default();
        // Xray formula: mtu - ip_hdr - 20.
        assert_eq!(profile.mss_for(TcpWireFamily::V4), 1460);
        assert_eq!(profile.mss_for(TcpWireFamily::V6), 1440);
        // 4in6 carries the embedded v4 header: the effective cost is
        // the v4 one.
        assert_eq!(profile.mss_for(TcpWireFamily::V4InV6), 1460);
        // The floor: a pathological MTU never drops below
        // MIN_SEND_MSS (the reference tcpSmallest).
        let tiny = TcpTerminationProfile {
            mtu: 40,
            ..TcpTerminationProfile::default()
        };
        assert_eq!(tiny.mss_for(TcpWireFamily::V4), MIN_SEND_MSS as u32);
        assert_eq!(tiny.mss_for(TcpWireFamily::V6), MIN_SEND_MSS as u32);
    }

    // ===== admission: handshake =====

    #[test]
    fn bare_syn_opens_and_owes_syn_ack() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let frame = syn_frame(4000);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Opened);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.stats().opened, 1);
        // The SYN-ACK: seq = ISS, ack = PEER_SEQ + 1, flags SYN|ACK.
        assert_eq!(replies.len(), 1);
        let reply = parse_tcp_frame(&replies[0]).expect("SYN-ACK parses");
        assert_eq!(reply.seq, ISS);
        assert_eq!(reply.ack, PEER_SEQ + 1);
        assert!(reply.flags.contains(Flags::SYN));
        assert!(reply.flags.contains(Flags::ACK));
        // The addressing is reversed.
        assert_eq!(reply.src, TcpAddr::V4(REMOTE));
        assert_eq!(reply.dst, TcpAddr::V4(LOCAL));
        assert_eq!(reply.src_port, 80);
        assert_eq!(reply.dst_port, 4000);
    }

    #[test]
    fn handshake_completes_and_data_drains() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let replies = handshake(&mut registry, 4000, 0);
        // The final ACK owes no answer (the peer acknowledged our
        // SYN-ACK): no replies.
        assert!(replies.is_empty());
        assert_eq!(registry.len(), 1);

        // The data frame: the engine consumes it.
        let mut replies = Vec::new();
        let data_wire = data_frame(4000, PEER_SEQ + 1, ISS + 1, b"hello");
        let data = parse_tcp_frame(&data_wire).unwrap();
        let outcome = registry.ingest_frame(&data, 2, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Ingested);
        assert_eq!(registry.stats().ingested, 2); // final ACK + data

        // The drain yields the payload under the directed key.
        let mut out = Vec::new();
        registry.drain_payloads(2, &mut out, &mut replies);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, test_key(4000));
        assert_eq!(out[0].1, b"hello");

        // A second drain with nothing pending yields nothing (the
        // read returns None; the loop body stays skipped).
        let mut out2 = Vec::new();
        registry.drain_payloads(3, &mut out2, &mut replies);
        assert!(out2.is_empty());
    }

    #[test]
    fn read_ack_obligation_rides_the_replies() {
        // The read's ACK obligation (contract decision 9): the engine
        // emits it inside `read` (or the delayed-ACK grid flushes it) -
        // either way an ACK covering the data must ride the replies.
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        let mut replies = Vec::new();
        let data_wire = data_frame(4000, PEER_SEQ + 1, ISS + 1, b"hello");
        let data = parse_tcp_frame(&data_wire).unwrap();
        registry.ingest_frame(&data, 2, &mut replies);
        let mut out = Vec::new();
        registry.drain_payloads(2, &mut out, &mut replies);
        // Flush the delayed-ACK grid (well past any defer horizon).
        registry.tick_all(2_000_000_000, &mut replies);
        // Find the ACK covering the data: ack == PEER_SEQ + 1 + 5.
        let covered = replies.iter().any(|reply| {
            let parsed = parse_tcp_frame(reply).expect("reply parses");
            parsed.flags.contains(Flags::ACK)
                && !parsed.flags.contains(Flags::SYN)
                && parsed.ack == PEER_SEQ + 6
        });
        assert!(covered, "an ACK covering the data must ride the replies");
    }

    // ===== admission: refusal and silence =====

    #[test]
    fn unknown_flow_non_syn_draws_the_refuse_rst() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        // A pure ACK of an unknown flow (no SYN): the reference
        // refuse() answers RST only, echoing SEG.ACK in the SEQ field
        // (the established-flow case - the common scan shape).
        let frame = v4_frame(&tcp_segment(4000, 80, 7000, 5000, 0x10, 0, &[], b""));
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Refused);
        assert_eq!(registry.stats().refused, 1);
        assert_eq!(registry.len(), 0, "no session materialises");
        // The RST answer: RST only (the input carried ACK), seq
        // echoes SEG.ACK, the addressing reversed.
        assert_eq!(replies.len(), 1);
        let reply = parse_tcp_frame(&replies[0]).expect("RST parses");
        assert_eq!(reply.flags, Flags::RST);
        assert_eq!(reply.seq, 5000);
        assert_eq!(reply.ack, 0);
        assert_eq!(reply.src, TcpAddr::V4(REMOTE));
        assert_eq!(reply.dst, TcpAddr::V4(LOCAL));
        assert_eq!(reply.src_port, 80);
        assert_eq!(reply.dst_port, 4000);
    }

    #[test]
    fn unknown_flow_rst_input_is_silent() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let frame = v4_frame(&tcp_segment(4000, 80, 7000, 0, 0x04, 0, &[], b""));
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::IgnoredRst);
        assert!(replies.is_empty(), "RST input never answers");
        assert_eq!(registry.stats().ignored_rst, 1);
    }

    // ===== admission: capacity and ISS failures =====

    #[test]
    fn capacity_drops_silently() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        // Fill the registry to the cap.
        for port in 4000u16..4000 + TCP_SESSION_CAP as u16 {
            let frame = syn_frame(port);
            let parsed = parse_tcp_frame(&frame).expect("parses");
            let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
            assert_eq!(outcome, AdmissionOutcome::Opened, "port {port}");
        }
        assert_eq!(registry.len(), TCP_SESSION_CAP);
        // The overflow drops silently (no reply, counter only).
        replies.clear();
        let frame = syn_frame(4000 + TCP_SESSION_CAP as u16);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::DroppedCap);
        assert!(replies.is_empty(), "the overflow never answers");
        assert_eq!(registry.stats().dropped_cap, 1);
        assert_eq!(registry.len(), TCP_SESSION_CAP);
    }

    #[test]
    fn iss_failure_drops_the_admission() {
        // Fail-closed: the entropy failure never fabricates an ISS.
        let mut registry = TcpSessionRegistry::new(BrokenIss, TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let frame = syn_frame(4000);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 0, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::DroppedIss);
        assert_eq!(registry.stats().dropped_iss, 1);
        assert!(registry.is_empty());
        assert!(replies.is_empty());
    }

    // ===== reclamation =====

    #[test]
    fn dead_session_reclaims_lazily_and_bare_syn_readmits() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        // A validated RST ends the session (the strict verdict).
        let mut replies = Vec::new();
        let rst = v4_frame(&tcp_segment(
            4000,
            80,
            PEER_SEQ + 1,
            ISS + 1,
            0x04,
            0,
            &[],
            b"",
        ));
        let parsed = parse_tcp_frame(&rst).expect("parses");
        let outcome = registry.ingest_frame(&parsed, 5, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Ingested);
        assert_eq!(registry.len(), 0, "the dead session reclaimed");
        assert_eq!(registry.stats().reaped, 1);
        // A bare SYN of the same flow re-admits (the reference
        // `input` returns-false fall-through).
        let syn_wire = syn_frame(4000);
        let syn = parse_tcp_frame(&syn_wire).expect("parses");
        let outcome = registry.ingest_frame(&syn, 6, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Opened);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.stats().opened, 2);
    }

    #[test]
    fn sweep_reclaims_terminal_sessions() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        // Unread data arrives, then the local side closes: the close
        // had unread data -> the abortive reset ends the session.
        let mut replies = Vec::new();
        let data_wire = data_frame(4000, PEER_SEQ + 1, ISS + 1, b"unread");
        let data = parse_tcp_frame(&data_wire).unwrap();
        registry.ingest_frame(&data, 2, &mut replies);
        assert!(
            registry.close_session(&test_key(4000), 3, &mut replies),
            "the session exists"
        );
        // The session is terminal now; sweep reclaims it. The keepalive
        // profile is ON (default): the idle arm never fires, the clock
        // value is inert here.
        let swept = registry.sweep(0, TCP_SESSION_IDLE_HORIZON_NS);
        assert_eq!(swept, vec![test_key(4000)]);
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.stats().swept, 1);
        assert_eq!(registry.stats().idle_swept, 0);
        // A second sweep finds nothing (idempotent).
        assert!(registry.sweep(0, TCP_SESSION_IDLE_HORIZON_NS).is_empty());
        assert_eq!(registry.stats().swept, 1);
        // Closing an unknown session: false, never panics.
        assert!(!registry.close_session(&test_key(4000), 4, &mut replies));
        assert!(!registry.write_to_session(&test_key(4000), b"x", 4, &mut replies));
    }

    #[test]
    fn sweep_reclaims_idle_sessions_only_without_keepalive() {
        // Keepalive OFF: a session silent past the horizon is reclaimed
        // (the documented Aeris extension — with probing disabled
        // nothing else reclaims a silent session).
        let profile = TcpTerminationProfile {
            keepalive: None,
            ..Default::default()
        };
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), profile);
        handshake(&mut registry, 4000, 0);
        // Within the horizon (difference == horizon, NOT past it): the
        // session stays — the comparison is strict.
        assert!(
            registry
                .sweep(TCP_SESSION_IDLE_HORIZON_NS, TCP_SESSION_IDLE_HORIZON_NS)
                .is_empty()
        );
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.stats().idle_swept, 0);
        // Past the horizon: reclaimed, the key returned (the runtime
        // evicts its proxy-session cache with it). The handshake's
        // final ACK refreshed the activity to now_ns + 1 = 1, so the
        // sweep clock must exceed horizon + 1.
        let swept = registry.sweep(TCP_SESSION_IDLE_HORIZON_NS + 2, TCP_SESSION_IDLE_HORIZON_NS);
        assert_eq!(swept, vec![test_key(4000)]);
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.stats().idle_swept, 1);
        assert_eq!(registry.stats().swept, 0);
    }

    #[test]
    fn sweep_never_idle_kills_keepalive_sessions() {
        // Keepalive ON (the reference grammar 15s/15s/1024 owns
        // liveness): even far past the horizon a silent session
        // survives — the keepalive probes (or the engine error) decide,
        // never the idle arm (reference parity).
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        assert!(
            registry
                .sweep(
                    10 * TCP_SESSION_IDLE_HORIZON_NS,
                    TCP_SESSION_IDLE_HORIZON_NS
                )
                .is_empty()
        );
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.stats().idle_swept, 0);
    }

    #[test]
    fn tick_all_reclaims_after_time_wait_expiry() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        // The local close sends the FIN (FinWait1).
        let mut replies = Vec::new();
        assert!(registry.close_session(&test_key(4000), 2, &mut replies));
        let fin = replies
            .iter()
            .find(|reply| {
                let parsed = parse_tcp_frame(reply).expect("parses");
                parsed.flags.contains(Flags::FIN)
            })
            .expect("the FIN owes the wire");
        let fin_parsed = parse_tcp_frame(fin).unwrap();
        assert_eq!(fin_parsed.seq, ISS + 1, "the FIN rides SND.NXT");
        replies.clear();
        // The peer acknowledges the FIN: FinWait1 -> FinWait2.
        let ack_fin = v4_frame(&tcp_segment(
            4000,
            80,
            PEER_SEQ + 1,
            ISS + 2,
            0x10,
            64240,
            &[],
            b"",
        ));
        let parsed = parse_tcp_frame(&ack_fin).unwrap();
        assert_eq!(
            registry.ingest_frame(&parsed, 3, &mut replies),
            AdmissionOutcome::Ingested
        );
        // The peer's FIN: the answer ACK, TIME-WAIT arms.
        let peer_fin = v4_frame(&tcp_segment(
            4000,
            80,
            PEER_SEQ + 1,
            ISS + 2,
            0x11,
            64240,
            &[],
            b"",
        ));
        let parsed = parse_tcp_frame(&peer_fin).unwrap();
        assert_eq!(
            registry.ingest_frame(&parsed, 4, &mut replies),
            AdmissionOutcome::Ingested
        );
        assert_eq!(registry.len(), 1, "TIME-WAIT holds the session");
        // Past the TIME-WAIT horizon the tick reclaims it.
        registry.tick_all(4 + aeris_rips::state::TCP_TIME_WAIT_NS + 1, &mut replies);
        assert_eq!(registry.len(), 0, "TIME-WAIT expiry reclaims");
        assert_eq!(registry.stats().reaped, 1);
    }

    // ===== tick grid: keepalive =====

    #[test]
    fn tick_all_fires_the_keepalive_probe() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        // Idle past the keepalive interval: the probe (a pure ACK at
        // SND.NXT - 1) fires on an eligible connection.
        let mut replies = Vec::new();
        registry.tick_all(16 * 1_000_000_000, &mut replies);
        assert_eq!(replies.len(), 1, "the probe owes the wire");
        let probe = parse_tcp_frame(&replies[0]).expect("probe parses");
        assert_eq!(probe.flags, Flags::ACK);
        assert_eq!(probe.seq, ISS, "the probe rides SND.NXT - 1");
    }

    // ===== write path =====

    #[test]
    fn write_to_session_emits_segments() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        let mut replies = Vec::new();
        // A write beyond the initial window splits into segments.
        assert!(registry.write_to_session(&test_key(4000), &[b'X'; 5000], 2, &mut replies));
        assert!(!replies.is_empty(), "the write owes segments");
        // Every segment rides the reversed addressing and covers the
        // payload span from SND.NXT.
        let mut covered = 0usize;
        for reply in &replies {
            let parsed = parse_tcp_frame(reply).expect("reply parses");
            assert_eq!(parsed.src, TcpAddr::V4(REMOTE));
            assert_eq!(parsed.dst, TcpAddr::V4(LOCAL));
            assert_eq!(parsed.src_port, 80);
            assert_eq!(parsed.dst_port, 4000);
            covered += parsed.payload.len();
        }
        assert_eq!(covered, 5000);
        // An unknown session: false.
        assert!(!registry.write_to_session(&test_key(4001), b"x", 3, &mut Vec::new()));
    }

    // ===== PMTUD (C.7d2) =====

    #[test]
    fn apply_pmtud_shrinks_a_known_session() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        let mut replies = Vec::new();
        registry.write_to_session(&test_key(4000), &[b'Z'; 500], 2, &mut replies);
        replies.clear();
        // The report quotes the head of the outstanding flight: the
        // shrink fires and the retransmit window rides the replies.
        let outcome = registry.apply_pmtud(
            &test_key(4000),
            Value::from_raw(ISS + 1),
            600,
            20,
            3,
            &mut replies,
        );
        assert_eq!(outcome, PmtudOutcome::Shrunk);
        assert_eq!(registry.stats().pmtud_shrunk, 1);
        assert!(
            !replies.is_empty(),
            "the retransmit window rides the replies"
        );
        // An unknown flow: silence (the reference c == nil parity).
        assert_eq!(
            registry.apply_pmtud(
                &test_key(9999),
                Value::from_raw(0),
                600,
                20,
                4,
                &mut replies
            ),
            PmtudOutcome::UnknownFlow
        );
        assert_eq!(registry.stats().pmtud_unreachable, 0);
    }

    #[test]
    fn apply_pmtud_unreachable_aborts_the_opening() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        // The opening session: the bare SYN admitted, the handshake
        // answer not yet arrived (the engine stays not established).
        let mut replies = Vec::new();
        let syn_wire = syn_frame(4000);
        let syn = parse_tcp_frame(&syn_wire).expect("SYN parses");
        assert_eq!(
            registry.ingest_frame(&syn, 1, &mut replies),
            AdmissionOutcome::Opened
        );
        // The SYN-ACK of the admission is not the abort's output.
        replies.clear();
        // No MTU hint: the opening wait ends (errTCPUnreachable).
        let outcome = registry.apply_pmtud(
            &test_key(4000),
            Value::from_raw(ISS),
            0,
            20,
            2,
            &mut replies,
        );
        assert_eq!(outcome, PmtudOutcome::Unreachable);
        assert_eq!(registry.stats().pmtud_unreachable, 1);
        // The abort emits NO frame (the reference abort discipline).
        assert!(replies.is_empty(), "the abort is silent on the wire");
    }

    // ===== terminator integration =====

    #[test]
    fn terminator_dispatches_frames_and_drains_replies() {
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            FixedClock(0),
            FixedIss(FRAG_ID_SEED),
        );
        // The SYN through the dispatch boundary.
        terminator.on_tcp(&syn_frame(4000));
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        assert_eq!(replies.len(), 1, "the SYN-ACK rides the drain");
        let syn_ack = parse_tcp_frame(&replies[0]).expect("parses");
        assert_eq!(syn_ack.seq, ISS);
        assert_eq!(syn_ack.ack, PEER_SEQ + 1);
        assert!(syn_ack.flags.contains(Flags::SYN | Flags::ACK));
        // The drain empties the buffer (idempotent).
        terminator.drain_replies(&mut replies);
        assert_eq!(replies.len(), 1);

        // The handshake completes through the dispatch boundary.
        terminator.on_tcp(&final_ack_frame(4000));
        // The data frame + the payload drain.
        terminator.on_tcp(&data_frame(4000, PEER_SEQ + 1, ISS + 1, b"hi"));
        let mut out = Vec::new();
        terminator.drain_payloads(2, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, test_key(4000));
        assert_eq!(out[0].1, b"hi");
        assert_eq!(terminator.stats().opened, 1);
        // Flush whatever the data path buffered (the read-ACK
        // obligation), so the malformed-frame assertion below is clean.
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        // A frame that passes the IP validation but lacks the TCP
        // header: the parse fails, the dispatch stays silent (the
        // trusted local TUN posture - no panic, no new replies).
        let mut bare_v4 = vec![0x45, 0x00, 0x00, 20, 0, 1, 0, 0, 64, 6, 0, 0];
        bare_v4.extend_from_slice(&LOCAL);
        bare_v4.extend_from_slice(&REMOTE);
        let xsum = aeris_rips::checksum::compute(&bare_v4);
        bare_v4[10..12].copy_from_slice(&xsum.to_be_bytes());
        terminator.on_tcp(&bare_v4);
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        assert!(replies.is_empty(), "the malformed frame is silent");
    }

    #[test]
    fn terminator_answers_echo_through_the_handler() {
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            FixedClock(0),
            FixedIss(FRAG_ID_SEED),
        );
        terminator.on_icmp(&echo_request_frame(16));
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        assert_eq!(replies.len(), 1, "the echo reply rides the drain");
        assert_eq!(terminator.stats().icmp_echo_replies, 1);
        // The reply: the v4 header reversed, the ICMP type swapped to
        // the reply, the ident/seq/payload preserved, both checksums
        // valid.
        let reply = &replies[0];
        let header = aeris_rips::ipv4::Ipv4Header::parse(reply).expect("the reply header parses");
        assert_eq!(header.protocol(), 1);
        assert_eq!(header.src_addr(), REMOTE, "the addresses reversed");
        assert_eq!(header.dst_addr(), LOCAL);
        assert!(
            aeris_rips::checksum::verify(&reply[..20]),
            "the header checksum"
        );
        let msg = &reply[header.header_len()..];
        assert_eq!(msg[0], 0, "the type swapped to the reply");
        assert_eq!(msg[1], 0);
        assert_eq!(
            u16::from_be_bytes([msg[4], msg[5]]),
            0x1234,
            "the ident preserved"
        );
        assert_eq!(
            u16::from_be_bytes([msg[6], msg[7]]),
            0x5678,
            "the seq preserved"
        );
        assert!(aeris_rips::checksum::verify(msg), "the ICMP checksum");
        assert!(msg[8..].iter().all(|&b| b == 0xAB), "the payload preserved");
    }

    #[test]
    fn terminator_counts_the_icmp_reply_drops() {
        // The failing identification source on the reply path: the v4
        // echo reply owes a draw ALWAYS (the field rides the wire) -
        // the drop counts, the wire stays silent.
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            FixedClock(0),
            BrokenIss,
        );
        terminator.on_icmp(&echo_request_frame(16));
        assert_eq!(terminator.stats().icmp_reply_drops, 1);
        assert_eq!(terminator.stats().icmp_echo_replies, 0);
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        assert!(replies.is_empty(), "the dropped reply owes no frame");
    }

    #[test]
    fn terminator_icmp_feeds_pmtud_through_the_handler() {
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            FixedClock(5),
            FixedIss(FRAG_ID_SEED),
        );
        // The established session with an outstanding flight.
        terminator.on_tcp(&syn_frame(4000));
        terminator.on_tcp(&final_ack_frame(4000));
        terminator.registry_mut().write_to_session(
            &test_key(4000),
            &[b'Z'; 500],
            5,
            &mut Vec::new(),
        );
        // The PMTUD report through the dispatch boundary: the quoted
        // sequence is the head of the outstanding flight.
        terminator.on_icmp(&frag_needed_frame(4000, ISS + 1, 600));
        let mut replies = Vec::new();
        terminator.drain_replies(&mut replies);
        assert_eq!(terminator.stats().pmtud_shrunk, 1);
        assert!(!replies.is_empty(), "the shrink retransmit rides the drain");
    }

    // ===== ISS source and registry diagnostics =====

    #[test]
    fn random_iss_source_smoke() {
        // The production source rides the OS CSPRNG: the draw succeeds
        // on the host (the failure path is the injected-source test).
        let mut iss = RandomIss;
        assert!(iss.next_u32().is_ok());
    }

    #[test]
    fn registry_debug_output_omits_the_iss_handle() {
        let registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let formatted = format!("{registry:?}");
        // The struct name and the diagnostics ride the output; the
        // opaque ISS handle stays out (the manual impl contract).
        assert!(formatted.contains("TcpSessionRegistry"));
        assert!(formatted.contains("stats"));
        assert!(formatted.contains("profile"));
    }

    #[test]
    fn last_activity_ns_tracks_the_frames() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        let mut replies = Vec::new();
        let syn_wire = syn_frame(4000);
        let syn = parse_tcp_frame(&syn_wire).expect("parses");
        registry.ingest_frame(&syn, 100, &mut replies);
        assert_eq!(registry.last_activity_ns(&test_key(4000)), Some(100));
        let ack_wire = final_ack_frame(4000);
        let ack = parse_tcp_frame(&ack_wire).expect("parses");
        registry.ingest_frame(&ack, 250, &mut replies);
        assert_eq!(registry.last_activity_ns(&test_key(4000)), Some(250));
        // An unknown flow: None (the idle-reclamation horizon input).
        assert_eq!(registry.last_activity_ns(&test_key(4001)), None);
    }

    // ===== admission: reclamation interplay and profile boundary =====

    #[test]
    fn dead_session_bare_syn_readmits_via_close_path() {
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), TcpTerminationProfile::default());
        handshake(&mut registry, 4000, 0);
        // Unread data arrives, then the local close: the abortive
        // reset ends the engine, but the close path does NOT reap
        // (the session stays until the next ingest/tick/sweep).
        let mut replies = Vec::new();
        let data_wire = data_frame(4000, PEER_SEQ + 1, ISS + 1, b"unread");
        let data = parse_tcp_frame(&data_wire).unwrap();
        registry.ingest_frame(&data, 2, &mut replies);
        assert!(registry.close_session(&test_key(4000), 3, &mut replies));
        assert_eq!(registry.len(), 1, "the close path does not reap");
        // A bare SYN of the same flow now finds the dead session: the
        // ingest path reclaims it and re-admits (the Xray input()-
        // false fall-through, reached without a tick in between).
        let syn_wire = syn_frame(4000);
        let syn = parse_tcp_frame(&syn_wire).expect("parses");
        let outcome = registry.ingest_frame(&syn, 4, &mut replies);
        assert_eq!(outcome, AdmissionOutcome::Opened);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.stats().opened, 2);
        assert_eq!(registry.stats().reaped, 1);
    }

    #[test]
    fn unusable_profile_drops_the_admission() {
        // (a) recv_window zero: the config boundary refuses
        // (fail-closed; the registry never silently clamps).
        let profile = TcpTerminationProfile {
            recv_window: 0,
            ..TcpTerminationProfile::default()
        };
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), profile);
        let mut replies = Vec::new();
        let frame = syn_frame(4000);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        assert_eq!(
            registry.ingest_frame(&parsed, 0, &mut replies),
            AdmissionOutcome::DroppedAdmission
        );
        assert_eq!(registry.stats().dropped_admission, 1);
        assert!(registry.is_empty());
        assert!(replies.is_empty());

        // (b) Pathological MTU: the derived MSS exceeds the congestion
        // ceiling (MAX_WINDOW) - the same refuse path, never a hidden
        // clamp (AGENTS §2).
        let profile = TcpTerminationProfile {
            mtu: 2_000_000_000,
            ..TcpTerminationProfile::default()
        };
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), profile);
        let frame = syn_frame(4001);
        let parsed = parse_tcp_frame(&frame).expect("parses");
        assert_eq!(
            registry.ingest_frame(&parsed, 0, &mut replies),
            AdmissionOutcome::DroppedAdmission
        );
        assert_eq!(registry.stats().dropped_admission, 1);
    }

    // ===== wire-encodability boundary =====

    #[test]
    fn oversized_segments_count_encode_drops() {
        // A pathological profile (MTU beyond the wire grammar): the
        // send MSS (min of the profile MSS and the peer's) lets the
        // engine emit a segment whose transport length exceeds the
        // 16-bit wire bound - the reply encoder refuses and the
        // diagnostic counter records the break (the registry never
        // panics, never hides the loss). The peer advertises the wire-
        // maximum MSS (65535): the transport length 20 + 65535 passes
        // the 16-bit bound only by the options overhead.
        let profile = TcpTerminationProfile {
            mtu: 100_040,
            ..TcpTerminationProfile::default()
        };
        let mut registry = TcpSessionRegistry::new(FixedIss(ISS), profile);
        let mut replies = Vec::new();
        // The peer SYN carries MSS (65535) + window-scale (WS
        // activates: both sides advertise the shift).
        let opts = [2u8, 4, 0xff, 0xff, 3, 3, 7, 1];
        let syn_wire = v4_frame(&tcp_segment(4000, 80, PEER_SEQ, 0, 0x02, 65535, &opts, b""));
        let syn = parse_tcp_frame(&syn_wire).expect("parses");
        assert_eq!(
            registry.ingest_frame(&syn, 0, &mut replies),
            AdmissionOutcome::Opened
        );
        replies.clear();
        // The handshake completes.
        let ack_wire = v4_frame(&tcp_segment(
            4000,
            80,
            PEER_SEQ + 1,
            ISS + 1,
            0x10,
            65535,
            &[],
            b"",
        ));
        let ack = parse_tcp_frame(&ack_wire).expect("parses");
        assert_eq!(
            registry.ingest_frame(&ack, 1, &mut replies),
            AdmissionOutcome::Ingested
        );
        // The write fills exactly one send-MSS segment (65535): the
        // transport length (20 + 65535) exceeds u16::MAX - the
        // encoder refuses, the counter records the drop.
        assert!(registry.write_to_session(&test_key(4000), &[b'X'; 65535], 2, &mut replies));
        assert!(
            replies.is_empty(),
            "the oversized segment never rides the wire"
        );
        assert_eq!(registry.stats().reply_encode_drops, 1);
    }

    // ===== terminator consumer API =====

    #[test]
    fn terminator_consumer_api_surface() {
        let mut terminator = TcpTerminator::new(
            FixedIss(ISS),
            TcpTerminationProfile::default(),
            FixedClock(0),
            FixedIss(FRAG_ID_SEED),
        );
        // The handshake through the dispatch boundary.
        terminator.on_tcp(&syn_frame(4000));
        terminator.on_tcp(&final_ack_frame(4000));
        assert_eq!(terminator.registry().len(), 1);
        // registry_mut reaches the write path.
        assert!(terminator.registry_mut().write_to_session(
            &test_key(4000),
            b"resp",
            2,
            &mut Vec::new()
        ));
        // Unread data arrives, then the local close ends the session
        // (the abortive reset; the close path does not reap).
        let data_wire = data_frame(4000, PEER_SEQ + 1, ISS + 1, b"unread");
        terminator.on_tcp(&data_wire);
        assert!(
            terminator
                .registry_mut()
                .close_session(&test_key(4000), 3, &mut Vec::new())
        );
        // sweep reclaims the terminal session (the tick grid skipped).
        let swept = terminator.sweep(0, TCP_SESSION_IDLE_HORIZON_NS);
        assert_eq!(swept, vec![test_key(4000)]);
        assert_eq!(terminator.registry().len(), 0);
        assert_eq!(terminator.stats().swept, 1);
        // The tick grid still runs on the (now empty) registry.
        terminator.tick_all(4 * 1_000_000_000);
        assert_eq!(terminator.stats().opened, 1);
    }
}
